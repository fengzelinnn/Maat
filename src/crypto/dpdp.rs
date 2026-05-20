use std::collections::{HashMap, HashSet};

use ark_bn254::{Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{AffineRepr, PrimeGroup};
use ark_ff::{PrimeField, Zero};
use num_bigint::{BigUint, ToBigUint};
use num_traits::cast::ToPrimitive;
use rand::RngCore;

use crate::common::datastructures::{DPDPParams, DPDPProof, DPDPTags};
use crate::crypto::folding::{dpdp_verification_relaxed_r1cs, RelaxedR1CS};
use crate::crypto::{curve_order, deserialize_g1, serialize_g1};
use crate::merkle::MerkleTree;
use crate::monitoring::criterion;
use crate::utils::{hash_to_field, sha256_hex};

pub type MerkleProofPath = Vec<(String, char)>;

pub type ChallengedChunkData = HashMap<usize, (Vec<u8>, MerkleProofPath)>;

pub fn hash_to_g1(message: &[u8]) -> G1Projective {
    let _span = criterion::span(["dPDP", "hash_to_g1"]);
    let field_elem = hash_to_field(message);
    let mut bytes = field_elem.to_bytes_be();
    if bytes.len() > 32 {
        bytes = bytes[bytes.len() - 32..].to_vec();
    }
    if bytes.len() < 32 {
        let mut padded = vec![0u8; 32 - bytes.len()];
        padded.extend_from_slice(&bytes);
        bytes = padded;
    }
    let scalar = Fr::from_be_bytes_mod_order(&bytes);
    let mut point: G1Projective = G1Affine::generator().into();
    point = point.mul_bigint(scalar.into_bigint());
    if point.is_zero() {
        point = G1Affine::generator().into();
    }
    point
}

fn random_scalar() -> BigUint {
    let order = curve_order();
    let mut rng = rand::thread_rng();
    loop {
        let mut buf = [0u8; 32];
        rng.fill_bytes(&mut buf);
        let candidate = BigUint::from_bytes_be(&buf) % &order;
        if !candidate.is_zero() {
            return candidate;
        }
    }
}

fn biguint_to_fr(value: &BigUint) -> Fr {
    let mut bytes = value.to_bytes_be();
    if bytes.len() > 32 {
        bytes = bytes[bytes.len() - 32..].to_vec();
    }
    if bytes.len() < 32 {
        let mut padded = vec![0u8; 32 - bytes.len()];
        padded.extend_from_slice(&bytes);
        bytes = padded;
    }
    Fr::from_be_bytes_mod_order(&bytes)
}

fn chunk_to_int(chunk: &[u8]) -> BigUint {
    let h = sha256_hex(chunk);
    BigUint::parse_bytes(h.as_bytes(), 16).unwrap_or_default()
}

pub struct DPDP;

#[derive(Debug, Clone)]
pub struct DPDPVerificationOutput {
    pub valid: bool,
    pub circuit: RelaxedR1CS<Fr>,
}

impl DPDP {
    pub fn key_gen() -> DPDPParams {
        let _span = criterion::span(["dPDP", "key_gen"]);
        let sk_alpha = random_scalar();
        let g: G2Projective = G2Affine::generator().into();
        let u: G1Projective = G1Affine::generator().into();
        let sk_fr = biguint_to_fr(&sk_alpha);
        let pk_beta = g.mul_bigint(sk_fr.into_bigint());
        DPDPParams {
            g,
            u,
            pk_beta,
            sk_alpha,
        }
    }

    pub fn tag_file(params: &DPDPParams, file_chunks: &[Vec<u8>]) -> DPDPTags {
        let span = criterion::span(["dPDP", "tag_file"]);
        let mut tags_bytes = Vec::with_capacity(file_chunks.len());
        let sk_fr = biguint_to_fr(&params.sk_alpha);
        for (i, chunk) in file_chunks.iter().enumerate() {
            let chunk_label = format!("chunk_{}", i);
            let _chunk_span = span.child(vec![String::from("chunk"), chunk_label]);
            let mut b_i = chunk_to_int(chunk);
            let order = curve_order();
            b_i %= &order;
            let h_i = hash_to_g1(i.to_string().as_bytes());
            let term2 = params.u.mul_bigint(biguint_to_fr(&b_i).into_bigint());
            let base = h_i + term2;
            let sigma = base.mul_bigint(sk_fr.into_bigint());
            tags_bytes.push(serialize_g1(&sigma));
        }
        DPDPTags { tags: tags_bytes }
    }

    pub fn gen_chal(
        prev_hash: &str,
        timestamp: u64,
        tags: &DPDPTags,
        m: Option<usize>,
    ) -> Vec<(usize, BigUint)> {
        let span = criterion::span(["dPDP", "gen_chal"]);
        if tags.is_empty() {
            return Vec::new();
        }
        let n = tags.tags.len();
        let required = ((3 * n) + 9) / 10;
        let count = if let Some(m) = m {
            m.max(required)
        } else {
            let mut base = (timestamp as usize) % n;
            if base == 0 {
                base = 5;
            }
            base = base.max(1);
            base.max(required)
        }
        .min(n);
        let order = curve_order();
        let mut challenges = Vec::new();
        let mut seen = HashSet::new();
        let n_big = n.to_biguint().unwrap();
        let mut j: usize = 0;
        while challenges.len() < count {
            let _round_span = span.child(vec![String::from("entry"), format!("index_{}", j)]);
            let seed = format!("{}:{}:{}", prev_hash, timestamp, j);
            let idx = (hash_to_field(seed.as_bytes()) % &n_big)
                .to_usize()
                .unwrap_or(0)
                % n;
            if seen.insert(idx) {
                let value_seed = format!("chal|{}", seed);
                let v_i = hash_to_field(value_seed.as_bytes()) % &order;
                challenges.push((idx, v_i));
            }
            j += 1;
        }
        challenges
    }

    pub fn gen_contributions(
        tags: &DPDPTags,
        file_chunks: &HashMap<usize, Vec<u8>>,
        challenge: &[(usize, BigUint)],
    ) -> Vec<(usize, BigUint, Vec<u8>)> {
        let span = criterion::span(["dPDP", "gen_contributions"]);
        let order = curve_order();
        let mut contributions = Vec::new();
        for (i, v_i) in challenge {
            let _chunk_span =
                span.child(vec![String::from("contribution"), format!("chunk_{}", i)]);
            let chunk = file_chunks
                .get(i)
                .expect("missing chunk for challenge index");
            let mut b_i = chunk_to_int(chunk);
            b_i %= &order;
            let tag_bytes = tags.tags.get(*i).expect("missing tag for challenge index");
            let sigma_i = deserialize_g1(tag_bytes);
            let mu_i = (v_i * &b_i) % &order;
            let sigma_scaled = sigma_i.mul_bigint(biguint_to_fr(v_i).into_bigint());
            contributions.push((*i, mu_i, serialize_g1(&sigma_scaled)));
        }
        contributions
    }

    pub fn gen_proof(
        tags: &DPDPTags,
        file_chunks: &HashMap<usize, Vec<u8>>,
        challenge: &[(usize, BigUint)],
    ) -> DPDPProof {
        let span = criterion::span(["dPDP", "gen_proof"]);
        let order = curve_order();
        let mut agg_mu = BigUint::from(0u32);
        let mut agg_sigma = G1Projective::zero();
        for (i, v_i) in challenge {
            let _chunk_span = span.child(vec![String::from("aggregate"), format!("chunk_{}", i)]);
            let chunk = file_chunks.get(i).expect("missing chunk");
            let mut b_i = chunk_to_int(chunk);
            b_i %= &order;
            let tag_bytes = tags.tags.get(*i).expect("missing tag");
            let sigma_i = deserialize_g1(tag_bytes);
            agg_mu = (agg_mu + (v_i * &b_i)) % &order;
            agg_sigma += sigma_i.mul_bigint(biguint_to_fr(v_i).into_bigint());
        }
        DPDPProof {
            mu: agg_mu.to_string(),
            sigma: serialize_g1(&agg_sigma),
        }
    }

    pub fn check_proof(
        params: &DPDPParams,
        proof: &DPDPProof,
        challenge: &[(usize, BigUint)],
    ) -> bool {
        let _span = criterion::span(["dPDP", "check_proof"]);
        Self::check_proof_with_relaxed(params, proof, challenge).valid
    }

    pub fn check_proof_with_relaxed(
        params: &DPDPParams,
        proof: &DPDPProof,
        challenge: &[(usize, BigUint)],
    ) -> DPDPVerificationOutput {
        let span = criterion::span(["dPDP", "check_with_relaxed"]);
        let sigma = deserialize_g1(&proof.sigma);
        if sigma.is_zero() {
            let (circuit, _) = {
                let _relaxed_span = span.child(vec![String::from("relaxed_r1cs")]);
                dpdp_verification_relaxed_r1cs(params, proof, challenge)
            };
            return DPDPVerificationOutput {
                valid: challenge.is_empty(),
                circuit,
            };
        }

        let (circuit, valid) = {
            let _relaxed_span = span.child(vec![String::from("relaxed_r1cs")]);
            dpdp_verification_relaxed_r1cs(params, proof, challenge)
        };
        DPDPVerificationOutput { valid, circuit }
    }

    pub fn verify_with_merkle(
        params: &DPDPParams,
        proof: &DPDPProof,
        challenge: &[(usize, BigUint)],
        challenged_data: &ChallengedChunkData,
        merkle_root: &str,
    ) -> bool {
        let span = criterion::span(["dPDP", "verify_with_merkle"]);
        let order = curve_order();
        let mut recomputed_mu = BigUint::from(0u32);
        if challenge.len() != challenged_data.len() {
            return false;
        }
        for (i, v_i) in challenge {
            let _challenge_span =
                span.child(vec![String::from("verify_entry"), format!("chunk_{}", i)]);
            let Some((chunk, proof_path)) = challenged_data.get(i) else {
                return false;
            };
            let leaf = sha256_hex(chunk);
            if !MerkleTree::verify(&leaf, *i, proof_path, merkle_root) {
                return false;
            }
            let mut b_i = chunk_to_int(chunk);
            b_i %= &order;
            recomputed_mu = (recomputed_mu + v_i * &b_i) % &order;
        }
        let mu_big = BigUint::parse_bytes(proof.mu.as_bytes(), 10).unwrap_or_default();
        if mu_big != recomputed_mu {
            return false;
        }
        Self::check_proof(params, proof, challenge)
    }
}
