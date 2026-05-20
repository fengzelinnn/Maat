use rand::{Rng, RngCore};
use std::time::Instant;

use crate::common::datastructures::{DPDPParams, DPDPTags, FileChunk};
use crate::crypto::dpdp::DPDP;
use crate::monitoring::{criterion, run_metrics};
use crate::utils::log_msg;

pub struct FileOwner {
    pub owner_id: String,
    pub chunk_size: usize,
    pub params: DPDPParams,
    pub tags: DPDPTags,
    pub file_id: String,
}

impl FileOwner {
    fn generate_file_id(owner_id: &str) -> String {
        format!("file_{}_{}", owner_id, rand::random::<u64>())
    }

    pub fn new(owner_id: String, chunk_size: usize) -> Self {
        let params = DPDP::key_gen();

        let tags = DPDPTags { tags: Vec::new() };

        let file_id = Self::generate_file_id(&owner_id);
        Self {
            owner_id,
            chunk_size,
            params,
            tags,
            file_id,
        }
    }

    pub fn get_dpdp_params(&self) -> &DPDPParams {
        &self.params
    }

    fn create_file(&self, size_bytes: usize) -> Vec<u8> {
        let mut data = vec![0u8; size_bytes];
        rand::thread_rng().fill_bytes(&mut data);
        data
    }

    fn split_file(&self, data: &[u8]) -> Vec<Vec<u8>> {
        data.chunks(self.chunk_size)
            .map(|chunk| chunk.to_vec())
            .collect()
    }

    pub fn dpdp_setup(&mut self, file_bytes: &[u8]) -> Vec<FileChunk> {
        let _ctx = criterion::enter_context(None::<String>, Some(self.owner_id.clone()));
        let _span = criterion::span(["dPDP", "owner_setup"]);

        let raw_chunks = self.split_file(file_bytes);

        let total_bytes: usize = raw_chunks.iter().map(|chunk| chunk.len()).sum();
        let start = Instant::now();
        let tags = DPDP::tag_file(&self.params, &raw_chunks);
        let elapsed = start.elapsed().as_nanos();
        if total_bytes > 0 {
            run_metrics::metrics().record_dpdp_tag_throughput(
                &self.owner_id,
                &self.file_id,
                total_bytes,
                elapsed,
            );
        }

        let chunks: Vec<FileChunk> = raw_chunks
            .into_iter()
            .enumerate()
            .map(|(i, data)| FileChunk {
                index: i,
                data,
                tag: tags.tags[i].clone(),
                file_id: self.file_id.clone(),
            })
            .collect();

        self.tags = tags;
        chunks
    }

    pub fn get_file_num_chunks(&self) -> usize {
        self.tags.tags.len()
    }

    pub fn prepare_storage_request(
        &mut self,
        min_size_bytes: usize,
        max_size_bytes: usize,
        num_nodes: usize,
    ) -> (Vec<FileChunk>, usize) {
        let _ctx = criterion::enter_context(None::<String>, Some(self.owner_id.clone()));
        let _span = criterion::span(["dPDP", "prepare_request"]);

        self.file_id = Self::generate_file_id(&self.owner_id);

        let file_size = rand::thread_rng().gen_range(min_size_bytes..=max_size_bytes);

        let file_bytes = self.create_file(file_size);
        log_msg(
            "INFO",
            "OWNER",
            Some(self.owner_id.clone()),
            &format!(
                "created random file {} of size {} bytes",
                file_size, self.file_id
            ),
        );

        let chunks = self.dpdp_setup(&file_bytes);
        log_msg(
            "INFO",
            "OWNER",
            Some(self.owner_id.clone()),
            &format!(
                "generated {} chunks and dPDP tags for file {}",
                self.file_id,
                chunks.len()
            ),
        );

        (chunks, num_nodes)
    }
}
