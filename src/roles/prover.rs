use std::collections::HashMap;

use num_bigint::BigUint;

use crate::common::datastructures::{DPDPProof, DPDPTags};
use crate::crypto::dpdp::DPDP;
use crate::monitoring::{criterion, run_metrics};
use crate::utils::log_msg;
use std::time::Instant;

pub type ChallengeVector = Vec<(usize, BigUint)>;

pub type ContributionVector = Vec<(usize, BigUint, Vec<u8>)>;

pub struct Prover {
    pub node_id: String,
}

impl Prover {
    pub fn new(node_id: String) -> Self {
        Self { node_id }
    }

    pub fn prove(
        &self,
        file_id: &str,
        file_chunks: &HashMap<usize, Vec<u8>>,
        file_tags: &DPDPTags,
        prev_hash: &str,
        timestamp: u64,
        challenge_size: Option<usize>,
    ) -> (DPDPProof, ChallengeVector, ContributionVector) {
        let _ctx = criterion::enter_context(Some(self.node_id.clone()), None::<String>);
        let _span = criterion::span(["dPDP", "prove"]);

        let challenge = DPDP::gen_chal(prev_hash, timestamp, file_tags, challenge_size);

        let prove_start = Instant::now();
        let proof = DPDP::gen_proof(file_tags, file_chunks, &challenge);
        let prove_elapsed = prove_start.elapsed().as_nanos();
        run_metrics::metrics().record_dpdp_proof_latency(
            &self.node_id,
            file_id,
            challenge.len(),
            prove_elapsed,
        );
        if let Ok(serialized) = bincode::serialize(&proof) {
            run_metrics::metrics().record_dpdp_proof_size(
                &self.node_id,
                file_id,
                None,
                None,
                serialized.len(),
            );
        }

        let contributions = DPDP::gen_contributions(file_tags, file_chunks, &challenge);

        let challenged_bytes: usize = challenge
            .iter()
            .map(|(idx, _)| file_chunks.get(idx).map(|chunk| chunk.len()).unwrap_or(0))
            .sum();
        log_msg(
            "DEBUG",
            "dPDP",
            Some(self.node_id.clone()),
            &format!(
                "generated dPDP proof with unaggregated contributions for file {}: challenge chunks {}, challenge data {} bytes.",
                file_id,
                challenge.len(),
                challenged_bytes
            ),
        );

        (proof, challenge, contributions)
    }
}
