use std::collections::HashMap;

use crate::common::datastructures::BobtailProof;

use crate::utils::{cpu_poseidon_hash_hex_batch, try_gpu_poseidon_hash_hex_batch};

#[derive(Clone)]
pub struct Miner {
    pub node_id: String,
    pub reward_address: String,
}

impl Miner {
    pub fn new(node_id: String, reward_address: String) -> Self {
        Self {
            node_id,
            reward_address,
        }
    }

    pub fn mine(
        &self,
        seed: &str,
        storage_root: &str,
        file_roots: &HashMap<String, String>,
        num_files: usize,
        max_nonce: u64,
    ) -> Vec<BobtailProof> {
        self.mine_window(seed, storage_root, file_roots, num_files, 0, max_nonce)
            .into_iter()
            .collect()
    }

    pub fn mine_window(
        &self,
        seed: &str,
        storage_root: &str,
        file_roots: &HashMap<String, String>,
        num_files: usize,
        start_nonce: u64,
        window_size: u64,
    ) -> Option<BobtailProof> {
        if window_size == 0 {
            return None;
        }

        let mut best_hash: Option<String> = None;
        let mut best_nonce: Option<u64> = None;
        let mut best_root_idx: Option<usize> = None;

        let end_nonce = start_nonce.saturating_add(window_size);
        if end_nonce == start_nonce {
            return None;
        }

        let candidate_roots: Vec<String> = if file_roots.is_empty() {
            vec![storage_root.to_string()]
        } else {
            file_roots.values().cloned().collect()
        };

        if candidate_roots.is_empty() {
            return None;
        }

        let chunk_size: u64 = 65_536;
        let mut start = start_nonce;
        while start < end_nonce {
            let end = end_nonce.min(start.saturating_add(chunk_size));
            let len = (end - start) as usize;
            if len == 0 {
                break;
            }

            let mut inputs: Vec<Vec<u8>> = Vec::with_capacity(len * candidate_roots.len());
            let mut metadata: Vec<(usize, u64)> = Vec::with_capacity(len * candidate_roots.len());
            for (root_idx, file_root) in candidate_roots.iter().enumerate() {
                for offset in 0..len {
                    let nonce = start + offset as u64;
                    inputs.push(
                        format!("bobtail|{}|{}|{}|{}", seed, file_root, self.node_id, nonce)
                            .into_bytes(),
                    );
                    metadata.push((root_idx, nonce));
                }
            }

            let hashes: Vec<String> = if let Some(hs) = try_gpu_poseidon_hash_hex_batch(&inputs) {
                hs
            } else {
                cpu_poseidon_hash_hex_batch(&inputs)
            };

            for ((root_idx, nonce), hash) in metadata.into_iter().zip(hashes.into_iter()) {
                if best_hash.as_ref().is_none_or(|current| hash < *current) {
                    best_root_idx = Some(root_idx);
                    best_nonce = Some(nonce);
                    best_hash = Some(hash);
                }
            }

            if end == u64::MAX {
                break;
            }
            start = end;
        }

        match (best_hash, best_nonce, best_root_idx) {
            (Some(hash), Some(nonce), Some(root_idx)) => Some(BobtailProof {
                node_id: self.node_id.clone(),
                address: self.reward_address.clone(),
                root: candidate_roots[root_idx].clone(),
                file_roots: file_roots.clone(),
                nonce: nonce.to_string(),
                proof_hash: hash,
                lots: num_files.max(1).to_string(),
            }),
            _ => None,
        }
    }
}
