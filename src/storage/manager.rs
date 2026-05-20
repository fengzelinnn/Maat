use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::Instant;

use ark_bn254::{Fr, G1Projective, G2Projective};
use ark_ec::PrimeGroup;
use num_bigint::BigUint;
use parking_lot::Mutex;

use crate::common::datastructures::{Block, DPDPParams, DPDPProof, DPDPTags, FileChunk};
use crate::crypto::deserialize_g2;
use crate::crypto::folding::{
    block_validation_relaxed_r1cs, dpdp_verification_relaxed_r1cs, fr_to_padded_hex,
    state_update_relaxed_r1cs, NovaFinalProof, NovaFoldingCycle, NovaFoldingError, NovaRoundResult,
    RelaxedR1CS,
};
use crate::monitoring::{criterion, run_metrics};
use crate::storage::state::ServerStorage;
use crate::utils::{h_join, sha256_hex};
use serde_json::Value as JsonValue;

type ChunkReplica = (Vec<u8>, Vec<u8>);
type FileChunkMap = HashMap<usize, ChunkReplica>;
type FileReplicaStore = HashMap<String, FileChunkMap>;

struct StorageManagerInner {
    chunk_size: usize,
    max_storage: usize,
    used_space: usize,
    storage: ServerStorage,
    files: FileReplicaStore,
    file_expected_chunks: HashMap<String, usize>,
    file_completed: HashSet<String>,
    file_pk_beta: HashMap<String, Vec<u8>>,
    file_cycles: HashMap<String, FileCycleState>,
    file_owner_contacts: HashMap<String, SocketAddr>,
}

#[derive(Debug, Clone)]
pub struct StoredRoundRecord {
    pub height: u64,
    pub round: usize,
    pub challenge: Vec<(usize, BigUint)>,
    pub proof: DPDPProof,
    pub accumulator: String,
}

#[derive(Debug, Clone)]
struct LeafUpdateRecord {
    index: usize,
    previous: Option<String>,
}

#[derive(Debug, Clone)]
struct RoundHistoryEntry {
    circuits: Vec<RelaxedR1CS<Fr>>,
    leaf_updates: Vec<LeafUpdateRecord>,
    record: StoredRoundRecord,
}

#[derive(Debug, Clone)]
pub struct FinalFoldArtifact {
    pub accumulator: String,
    pub steps: usize,
    pub compressed_snark: String,
    pub verifier_key: String,
}

#[derive(Debug, Clone)]
pub enum FileDataError {
    NotFound,
    Expired,
    Incomplete { missing_indices: Vec<usize> },
}

struct FileCycleState {
    storage_period: usize,
    challenge_size: usize,
    chunk_size: usize,
    nova: NovaFoldingCycle,
    pending_rounds: VecDeque<StoredRoundRecord>,
    final_artifact: Option<FinalFoldArtifact>,
    final_sent: bool,
    released: bool,
    round_history: BTreeMap<u64, RoundHistoryEntry>,
    total_challenged_chunks: usize,
    total_challenged_bytes: usize,
}

impl FileCycleState {
    fn new(storage_period: usize, challenge_size: usize, chunk_size: usize) -> Self {
        Self {
            storage_period,
            challenge_size,
            chunk_size,
            nova: NovaFoldingCycle::new(storage_period),
            pending_rounds: VecDeque::new(),
            final_artifact: None,
            final_sent: false,
            released: false,
            round_history: BTreeMap::new(),
            total_challenged_chunks: 0,
            total_challenged_bytes: 0,
        }
    }

    fn record_round(
        &mut self,
        height: u64,
        result: &NovaRoundResult,
        challenge: Vec<(usize, BigUint)>,
        proof: DPDPProof,
        circuits: Vec<RelaxedR1CS<Fr>>,
        leaf_updates: Vec<LeafUpdateRecord>,
    ) {
        let round_chunks = challenge.len();
        let round_bytes = round_chunks.saturating_mul(self.chunk_size);
        self.total_challenged_chunks = self.total_challenged_chunks.saturating_add(round_chunks);
        self.total_challenged_bytes = self.total_challenged_bytes.saturating_add(round_bytes);
        let record = StoredRoundRecord {
            height,
            round: result.step_index,
            challenge,
            proof,
            accumulator: fr_to_padded_hex(&result.accumulator),
        };
        self.pending_rounds.push_back(record.clone());
        self.round_history.insert(
            height,
            RoundHistoryEntry {
                circuits,
                leaf_updates,
                record,
            },
        );
    }

    fn set_final_artifact(&mut self, proof: NovaFinalProof) {
        self.final_artifact = Some(FinalFoldArtifact {
            accumulator: fr_to_padded_hex(&proof.accumulator),
            steps: proof.steps,
            compressed_snark: hex::encode(&proof.compressed_snark),
            verifier_key: hex::encode(&proof.verifier_key),
        });
        self.final_sent = false;
    }

    fn is_expired(&self) -> bool {
        self.final_artifact.is_some()
    }

    fn rollback_to_height(
        &mut self,
        file_id: &str,
        target_height: u64,
    ) -> (Vec<LeafUpdateRecord>, bool) {
        let to_remove: Vec<u64> = self
            .round_history
            .keys()
            .copied()
            .filter(|h| *h > target_height)
            .collect();
        if to_remove.is_empty() {
            return (Vec::new(), false);
        }

        let mut revert_updates = Vec::new();
        for height in to_remove {
            if let Some(entry) = self.round_history.remove(&height) {
                revert_updates.extend(entry.leaf_updates.into_iter().rev());
            }
        }

        let retained: Vec<(u64, RoundHistoryEntry)> = self
            .round_history
            .iter()
            .map(|(height, entry)| (*height, entry.clone()))
            .collect();

        self.nova = NovaFoldingCycle::new(self.storage_period);
        let mut rebuilt_history = BTreeMap::new();
        for (height, mut entry) in retained {
            match self.nova.absorb_round(entry.circuits.clone()) {
                Ok(result) => {
                    entry.record.round = result.step_index;
                    entry.record.accumulator = fr_to_padded_hex(&result.accumulator);
                    rebuilt_history.insert(height, entry);
                }
                Err(err) => {
                    crate::utils::log_msg(
                        "ERROR",
                        "Nova",
                        None,
                        &format!(
                            "failed to rollback Nova folding state for file {}: {}",
                            file_id, err
                        ),
                    );
                    break;
                }
            }
        }

        self.round_history = rebuilt_history;
        self.pending_rounds
            .retain(|record| record.height <= target_height);
        for record in self.pending_rounds.iter_mut() {
            if let Some(entry) = self.round_history.get(&record.height) {
                record.round = entry.record.round;
                record.accumulator = entry.record.accumulator.clone();
            }
        }
        self.final_artifact = None;
        self.final_sent = false;
        self.recompute_challenge_totals();
        (revert_updates, true)
    }

    fn recompute_challenge_totals(&mut self) {
        let mut total_chunks = 0usize;
        for entry in self.round_history.values() {
            total_chunks = total_chunks.saturating_add(entry.record.challenge.len());
        }
        self.total_challenged_chunks = total_chunks;
        self.total_challenged_bytes = total_chunks.saturating_mul(self.chunk_size);
    }
}

impl StorageManagerInner {
    fn recompute_file_completion(&mut self, file_id: &str) -> bool {
        let expected = match self.file_expected_chunks.get(file_id).copied() {
            Some(v) if v > 0 => v,
            _ => {
                self.file_completed.remove(file_id);
                return false;
            }
        };
        let chunks = match self.files.get(file_id) {
            Some(chunks) => chunks,
            None => {
                self.file_completed.remove(file_id);
                return false;
            }
        };
        if chunks.len() != expected {
            self.file_completed.remove(file_id);
            return false;
        }
        for idx in 0..expected {
            if !chunks.contains_key(&idx) {
                self.file_completed.remove(file_id);
                return false;
            }
        }
        self.file_completed.insert(file_id.to_string());
        true
    }

    fn recompute_all_completions(&mut self) {
        let file_ids: Vec<String> = self.files.keys().cloned().collect();
        self.file_completed.clear();
        for fid in file_ids {
            self.recompute_file_completion(&fid);
        }
    }
}

pub struct StorageManager {
    node_id: String,
    inner: Mutex<StorageManagerInner>,
}

impl StorageManager {
    pub fn new(node_id: String, chunk_size: usize, max_storage: usize) -> Self {
        let inner = StorageManagerInner {
            chunk_size,
            max_storage,
            used_space: 0,
            storage: ServerStorage::default(),
            files: HashMap::new(),
            file_expected_chunks: HashMap::new(),
            file_completed: HashSet::new(),
            file_pk_beta: HashMap::new(),
            file_cycles: HashMap::new(),
            file_owner_contacts: HashMap::new(),
        };
        Self {
            node_id,
            inner: Mutex::new(inner),
        }
    }

    pub fn can_store(&self, size: usize) -> bool {
        let inner = self.inner.lock();
        inner.used_space + size <= inner.max_storage
    }

    pub fn chunk_size(&self) -> usize {
        let inner = self.inner.lock();
        inner.chunk_size
    }

    pub fn receive_chunk(&self, chunk: &FileChunk, total_chunks: Option<usize>) -> bool {
        let mut inner = self.inner.lock();
        if inner.used_space + inner.chunk_size > inner.max_storage {
            crate::utils::log_msg(
                "WARN",
                "STORE",
                Some(self.node_id.clone()),
                &format!(
                    "rejected file chunk {}[{}]: insufficient storage.",
                    chunk.file_id, chunk.index
                ),
            );
            return false;
        }
        if let Some(expected) = total_chunks {
            let entry = inner
                .file_expected_chunks
                .entry(chunk.file_id.clone())
                .or_insert(expected);
            if *entry != expected {
                crate::utils::log_msg(
                    "WARN",
                    "STORE",
                    Some(self.node_id.clone()),
                    &format!(
                        "expected chunk count for file {} adjusted from {} to {}.",
                        chunk.file_id, *entry, expected
                    ),
                );
                *entry = expected;
            }
        }
        let file_entry = inner.files.entry(chunk.file_id.clone()).or_default();
        let is_new_chunk = !file_entry.contains_key(&chunk.index);
        file_entry.insert(chunk.index, (chunk.data.clone(), chunk.tag.clone()));
        let commitment = h_join(["commit", &hex::encode(&chunk.tag), &sha256_hex(&chunk.data)]);
        inner
            .storage
            .add_chunk_commitment(&chunk.file_id, chunk.index, commitment);
        inner.recompute_file_completion(&chunk.file_id);
        if is_new_chunk {
            inner.used_space += inner.chunk_size;
        }
        true
    }

    pub fn set_file_owner_contact(&self, file_id: &str, addr: SocketAddr) {
        let mut inner = self.inner.lock();
        inner
            .file_owner_contacts
            .entry(file_id.to_string())
            .or_insert(addr);
    }

    pub fn get_file_owner_contact(&self, file_id: &str) -> Option<SocketAddr> {
        let inner = self.inner.lock();
        inner.file_owner_contacts.get(file_id).copied()
    }

    pub fn ensure_cycle_metadata(
        &self,
        file_id: &str,
        storage_period: usize,
        challenge_size: usize,
    ) {
        let mut inner = self.inner.lock();
        let chunk_size = inner.chunk_size;
        inner
            .file_cycles
            .entry(file_id.to_string())
            .and_modify(|cycle| {
                if cycle.released {
                    *cycle = FileCycleState::new(storage_period, challenge_size, chunk_size);
                }
            })
            .or_insert_with(|| FileCycleState::new(storage_period, challenge_size, chunk_size));
    }

    pub fn finalize_commitments(&self) {
        let mut inner = self.inner.lock();
        inner.recompute_all_completions();
        let completed = inner.file_completed.clone();
        inner.storage.build_state(Some(&completed));
    }

    pub fn get_storage_root(&self) -> String {
        let inner = self.inner.lock();
        inner.storage.storage_root()
    }

    pub fn get_file_roots(&self) -> HashMap<String, String> {
        let inner = self.inner.lock();
        let mut filtered = HashMap::new();
        if let Some(tree) = inner.storage.storage_tree.as_ref() {
            for (fid, root) in &tree.file_roots {
                if inner.file_completed.contains(fid) {
                    filtered.insert(fid.clone(), root.clone());
                }
            }
        }
        filtered
    }

    pub fn get_num_files(&self) -> usize {
        let inner = self.inner.lock();
        inner.file_completed.len()
    }

    pub fn list_file_ids(&self) -> Vec<String> {
        let inner = self.inner.lock();
        inner
            .files
            .iter()
            .filter_map(|(fid, _)| {
                if inner
                    .file_cycles
                    .get(fid)
                    .map(|cycle| cycle.is_expired())
                    .unwrap_or(false)
                {
                    None
                } else {
                    Some(fid.clone())
                }
            })
            .collect()
    }

    pub fn get_file_data_for_proof(
        &self,
        file_id: &str,
    ) -> Result<(HashMap<usize, Vec<u8>>, DPDPTags), FileDataError> {
        let inner = self.inner.lock();
        if inner
            .file_cycles
            .get(file_id)
            .map(|cycle| cycle.is_expired())
            .unwrap_or(false)
        {
            return Err(FileDataError::Expired);
        }
        let file_data = inner
            .files
            .get(file_id)
            .cloned()
            .ok_or(FileDataError::NotFound)?;
        let expected = inner
            .file_expected_chunks
            .get(file_id)
            .copied()
            .ok_or_else(|| FileDataError::Incomplete {
                missing_indices: Vec::new(),
            })?;
        let mut missing = Vec::new();
        for idx in 0..expected {
            if !file_data.contains_key(&idx) {
                missing.push(idx);
            }
        }
        if !missing.is_empty() {
            return Err(FileDataError::Incomplete {
                missing_indices: missing,
            });
        }
        let mut chunks = HashMap::new();
        let mut tags = Vec::new();
        let mut sorted: Vec<(usize, ChunkReplica)> = file_data.into_iter().collect();
        sorted.sort_by_key(|(idx, _)| *idx);
        for (idx, (data, tag)) in sorted {
            chunks.insert(idx, data);
            tags.push(tag);
        }
        Ok((chunks, DPDPTags { tags }))
    }

    pub fn set_file_pk_beta(&self, file_id: &str, pk_beta: Vec<u8>) {
        let mut inner = self.inner.lock();
        inner.file_pk_beta.insert(file_id.to_string(), pk_beta);
    }

    pub fn get_file_pk_beta(&self, file_id: &str) -> Option<Vec<u8>> {
        let inner = self.inner.lock();
        inner.file_pk_beta.get(file_id).cloned()
    }

    pub fn has_file(&self, file_id: &str) -> bool {
        let inner = self.inner.lock();
        inner.files.contains_key(file_id)
    }

    pub fn is_file_expired(&self, file_id: &str) -> bool {
        let inner = self.inner.lock();
        inner
            .file_cycles
            .get(file_id)
            .map(|cycle| cycle.is_expired())
            .unwrap_or(false)
    }

    pub fn cleanup_completed_files(&self) -> Vec<(String, usize)> {
        let mut inner = self.inner.lock();
        let mut released = Vec::new();
        let chunk_size = inner.chunk_size;

        let completed: Vec<String> = inner
            .file_cycles
            .iter()
            .filter_map(|(fid, cycle)| {
                if cycle.final_artifact.is_some() && !cycle.released {
                    Some(fid.clone())
                } else {
                    None
                }
            })
            .collect();

        if completed.is_empty() {
            return released;
        }

        for fid in completed {
            let mut freed_bytes = 0usize;
            if let Some(chunks) = inner.files.remove(&fid) {
                let chunk_count = chunks.len();
                freed_bytes = chunk_count.saturating_mul(chunk_size);
                inner.used_space = inner.used_space.saturating_sub(freed_bytes);
            }
            inner.file_pk_beta.remove(&fid);
            inner.file_expected_chunks.remove(&fid);
            inner.file_owner_contacts.remove(&fid);
            inner.storage.time_trees.remove(&fid);
            if let Some(tree) = inner.storage.storage_tree.as_mut() {
                tree.file_roots.remove(&fid);
            }
            if let Some(cycle) = inner.file_cycles.get_mut(&fid) {
                cycle.released = true;
            }
            inner.file_completed.remove(&fid);
            released.push((fid, freed_bytes));
        }

        if !released.is_empty() {
            let completed = inner.file_completed.clone();
            inner.storage.build_state(Some(&completed));
        }

        released
    }
    pub fn challenge_size_for(&self, file_id: &str) -> Option<usize> {
        let inner = self.inner.lock();
        inner
            .file_cycles
            .get(file_id)
            .map(|cycle| cycle.challenge_size)
    }

    pub fn rollback_to_height(&self, target_height: u64) {
        let _ctx = criterion::enter_context(Some(self.node_id.clone()), None::<String>);
        let _span = criterion::span(["Nova", "rollback_to_height"]);
        let mut inner = self.inner.lock();
        let mut affected = false;
        let file_ids: Vec<String> = inner.file_cycles.keys().cloned().collect();
        for file_id in file_ids {
            let mut updates_to_apply = Vec::new();
            let mut changed = false;
            if let Some(cycle) = inner.file_cycles.get_mut(&file_id) {
                let before_steps = cycle.nova.steps_completed();
                let (updates, did_change) = cycle.rollback_to_height(&file_id, target_height);
                let after_steps = cycle.nova.steps_completed();
                if did_change {
                    updates_to_apply = updates;
                    changed = true;
                    if after_steps != before_steps {
                        affected = true;
                    }
                }
            }
            if changed {
                affected = true;
                {
                    let tst = inner.storage.time_trees.entry(file_id.clone()).or_default();
                    for update in &updates_to_apply {
                        match &update.previous {
                            Some(prev) => {
                                tst.leaves.insert(update.index, prev.clone());
                            }
                            None => {
                                tst.leaves.remove(&update.index);
                            }
                        }
                    }
                }
                if inner
                    .storage
                    .time_trees
                    .get(&file_id)
                    .map(|tst| tst.leaves.is_empty())
                    .unwrap_or(false)
                {
                    inner.storage.time_trees.remove(&file_id);
                }
            }
        }
        if affected {
            let completed = inner.file_completed.clone();
            inner.storage.build_state(Some(&completed));
        }
    }

    pub fn process_round(
        &self,
        file_id: &str,
        block: &Block,
        proof: &DPDPProof,
        challenge: &[(usize, BigUint)],
        contributions: &[(usize, BigUint, Vec<u8>)],
        round_salt: &str,
    ) -> Option<NovaRoundResult> {
        let _ctx = criterion::enter_context(Some(self.node_id.clone()), None::<String>);
        let _span = criterion::span(["Nova", "process_round"]);
        let mut inner = self.inner.lock();
        let block_height = block.height;
        if inner
            .file_cycles
            .get(file_id)
            .map(|cycle| cycle.is_expired())
            .unwrap_or(false)
        {
            crate::utils::log_msg(
                "DEBUG",
                "Nova",
                Some(self.node_id.clone()),
                &format!(
                    "storage period for file {} complete, skipping new folding round.",
                    file_id
                ),
            );
            return None;
        }
        if inner
            .file_cycles
            .get(file_id)
            .and_then(|cycle| cycle.round_history.get(&block_height))
            .is_some()
        {
            crate::utils::log_msg(
                "WARN",
                "Nova",
                Some(self.node_id.clone()),
                &format!(
                    "file {} already folded at height {}, ignoring duplicate.",
                    file_id, block_height
                ),
            );
            return None;
        }
        let pk_bytes = inner.file_pk_beta.get(file_id)?.clone();
        let cycle = match inner.file_cycles.get(file_id) {
            Some(cycle) => cycle,
            None => return None,
        };
        let total_chunks = inner
            .file_expected_chunks
            .get(file_id)
            .copied()
            .or_else(|| inner.files.get(file_id).map(|chunks| chunks.len()))
            .unwrap_or_default();
        if total_chunks == 0 {
            return None;
        }
        let required = (total_chunks.saturating_mul(3) + 9) / 10;
        let expected_challenge = required.max(cycle.challenge_size).min(total_chunks);
        let round_chunks = challenge.len();
        let round_bytes = round_chunks.saturating_mul(inner.chunk_size);
        if round_chunks != expected_challenge {
            crate::utils::log_msg(
                "WARN",
                "Nova",
                Some(self.node_id.clone()),
                &format!(
                    "challenge size {} for file {} does not match expected {}, ignoring round.",
                    file_id, round_chunks, expected_challenge
                ),
            );
            return None;
        }

        let mut before_state = inner.storage.storage_tree.clone().unwrap_or_default();
        before_state.build();

        let mut pending_leaf_updates = Vec::new();
        let mut history_leaf_updates = Vec::new();
        if let Some(tst) = inner.storage.time_trees.get(file_id) {
            for (idx, mu_i, sigma_bytes) in contributions {
                let prev_value = tst.leaves.get(idx).cloned();
                let prev_leaf = prev_value
                    .clone()
                    .unwrap_or_else(|| h_join(["missing", &idx.to_string()]));
                let sigma_hex = hex::encode(sigma_bytes);
                let new_leaf = h_join([
                    "tleaf",
                    &prev_leaf,
                    "mu",
                    &mu_i.to_string(),
                    "sigma",
                    &sigma_hex,
                    round_salt,
                ]);
                pending_leaf_updates.push((*idx, new_leaf.clone()));
                history_leaf_updates.push(LeafUpdateRecord {
                    index: *idx,
                    previous: prev_value,
                });
            }
        }
        for (idx, new_leaf) in pending_leaf_updates {
            inner.storage.add_chunk_commitment(file_id, idx, new_leaf);
        }
        let completed = inner.file_completed.clone();
        inner.storage.build_state(Some(&completed));

        let after_state = inner.storage.storage_tree.clone().unwrap_or_default();
        let claimed_root = after_state
            .file_roots
            .get(file_id)
            .cloned()
            .unwrap_or_else(|| h_join(["missing_file", file_id]));

        let params = DPDPParams {
            g: G2Projective::generator(),
            u: G1Projective::generator(),
            pk_beta: deserialize_g2(&pk_bytes),
            sk_alpha: BigUint::from(0u32),
        };

        let (dpdp_circuit, valid) = dpdp_verification_relaxed_r1cs(&params, proof, challenge);
        if !valid {
            crate::utils::log_msg(
                "ERROR",
                "Nova",
                Some(self.node_id.clone()),
                &format!(
                    "dPDP proof verification for file {} failed, skipping fold. round challenge chunks {}, challenge data {} bytes.",
                    file_id, round_chunks, round_bytes
                ),
            );
            return None;
        }

        let block_circuit = block_validation_relaxed_r1cs(block, &block.prev_hash, block.height);
        let state_circuit =
            state_update_relaxed_r1cs(&before_state, &[(file_id.to_string(), claimed_root)]);

        let result = {
            let cycle = inner.file_cycles.get_mut(file_id)?;
            let next_step = cycle.nova.steps_completed() + 1;
            let cumulative_chunks = cycle.total_challenged_chunks.saturating_add(round_chunks);
            let cumulative_bytes = cycle.total_challenged_bytes.saturating_add(round_bytes);
            crate::utils::log_msg(
                "DEBUG",
                "Nova",
                Some(self.node_id.clone()),
                &format!(
                    "preparing to absorb folding round {} for file {}. round challenge chunks {}, challenge data {} bytes, cumulative chunks {}, cumulative data {} bytes.",
                    file_id,
                    next_step,
                    round_chunks,
                    round_bytes,
                    cumulative_chunks,
                    cumulative_bytes
                ),
            );
            let circuits = vec![dpdp_circuit, block_circuit, state_circuit];
            let fold_start = Instant::now();
            let result = match cycle.nova.absorb_round(circuits.clone()) {
                Ok(res) => res,
                Err(NovaFoldingError::CycleComplete) => return None,
                Err(err) => {
                    crate::utils::log_msg(
                        "ERROR",
                        "Nova",
                        Some(self.node_id.clone()),
                        &format!("Nova folding for file {} failed: {}", file_id, err),
                    );
                    return None;
                }
            };
            let fold_duration = fold_start.elapsed().as_nanos();
            run_metrics::metrics().record_folding_round_time(
                &self.node_id,
                file_id,
                block_height,
                result.step_index,
                circuits.len(),
                fold_duration,
            );
            crate::utils::log_msg(
                "INFO",
                "Nova",
                Some(self.node_id.clone()),
                &format!(
                    "file {} completed folding round {}, accumulator {}. round challenge chunks {}, challenge data {} bytes, cumulative chunks {}, cumulative data {} bytes.",
                    file_id,
                    result.step_index,
                    fr_to_padded_hex(&result.accumulator),
                    round_chunks,
                    round_bytes,
                    cumulative_chunks,
                    cumulative_bytes
                ),
            );

            cycle.record_round(
                block_height,
                &result,
                challenge.to_vec(),
                proof.clone(),
                circuits,
                history_leaf_updates,
            );
            if let Ok(serialized_proof) = bincode::serialize(proof) {
                run_metrics::metrics().record_folding_proof_size(
                    &self.node_id,
                    file_id,
                    block_height,
                    result.step_index,
                    serialized_proof.len(),
                );
                run_metrics::metrics().record_dpdp_proof_size(
                    &self.node_id,
                    file_id,
                    Some(block_height),
                    Some(result.step_index),
                    serialized_proof.len(),
                );
            }

            if result.step_index >= cycle.storage_period && cycle.final_artifact.is_none() {
                crate::utils::log_msg(
                    "DEBUG",
                    "Nova",
                    Some(self.node_id.clone()),
                    &format!(
                        "file {} reached storage period threshold, attempting final folding proof.",
                        file_id
                    ),
                );
                let finalize_start = Instant::now();
                match cycle.nova.finalize() {
                    Ok(Some(final_proof)) => {
                        let finalize_duration = finalize_start.elapsed().as_nanos();
                        let proof_size = final_proof.compressed_snark.len();
                        let vk_size = final_proof.verifier_key.len();
                        let steps = final_proof.steps;
                        run_metrics::metrics().record_final_folding_proof_artifact(
                            file_id,
                            steps,
                            proof_size,
                            vk_size,
                            finalize_duration,
                        );
                        cycle.set_final_artifact(final_proof)
                    }
                    Ok(None) | Err(NovaFoldingError::CycleComplete) => {}
                    Err(err) => {
                        crate::utils::log_msg(
                            "ERROR",
                            "Nova",
                            Some(self.node_id.clone()),
                            &format!("final folding for file {} failed: {}", file_id, err),
                        );
                    }
                }
                if let Some(artifact) = &cycle.final_artifact {
                    crate::utils::log_msg(
                        "INFO",
                        "Nova",
                        Some(self.node_id.clone()),
                        &format!(
                            "final folding artifact for file {} ready: steps {}, accumulator {}. cumulative chunks {}, cumulative data {} bytes.",
                            file_id,
                            artifact.steps,
                            artifact.accumulator,
                            cycle.total_challenged_chunks,
                            cycle.total_challenged_bytes
                        ),
                    );
                }
            }

            result
        };

        Some(result)
    }

    pub fn drain_pending_rounds(&self) -> HashMap<String, Vec<JsonValue>> {
        let mut inner = self.inner.lock();
        let mut out = HashMap::new();
        for (file_id, cycle) in inner.file_cycles.iter_mut() {
            if cycle.pending_rounds.is_empty() {
                continue;
            }
            let mut rounds = Vec::new();
            while let Some(record) = cycle.pending_rounds.pop_front() {
                let challenge_json: Vec<JsonValue> = record
                    .challenge
                    .iter()
                    .map(|(idx, val)| serde_json::json!([*idx as u64, val.to_string()]))
                    .collect();
                rounds.push(serde_json::json!({
                    "height": record.height,
                    "round": record.round,
                    "challenge": challenge_json,
                    "proof": record.proof,
                    "accumulator": record.accumulator,
                }));
            }
            out.insert(file_id.clone(), rounds);
        }
        out
    }

    pub fn take_final_folds(&self) -> HashMap<String, JsonValue> {
        let mut inner = self.inner.lock();
        let mut out = HashMap::new();
        for (file_id, cycle) in inner.file_cycles.iter_mut() {
            if cycle.final_sent {
                continue;
            }
            if let Some(artifact) = cycle.final_artifact.clone() {
                out.insert(
                    file_id.clone(),
                    serde_json::json!({
                        "accumulator": artifact.accumulator,
                        "steps": artifact.steps,
                        "compressed_snark": artifact.compressed_snark,
                        "verifier_key": artifact.verifier_key,
                    }),
                );
                cycle.final_sent = true;
            }
        }
        out
    }
}
