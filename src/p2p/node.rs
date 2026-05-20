use std::collections::{hash_map::Entry, HashMap, HashSet, VecDeque};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream as StdTcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{unbounded, Receiver, Sender};
use num_bigint::BigUint;
use num_traits::{ops::checked::CheckedSub, Zero};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpStream as TokioTcpStream;
use tokio::runtime::{Builder as TokioRuntimeBuilder, Runtime as TokioRuntime};
use tokio::time::{sleep as tokio_sleep, timeout};

use ark_bn254::{G1Affine, G2Affine};
use ark_ec::AffineRepr;

use once_cell::sync::Lazy;

use crate::common::datastructures::{
    Block, BlockBody, BobtailProof, ChallengeEntry, DPDPParams, DPDPProof, FileChunk, ProofSummary,
};
use crate::consensus::blockchain::Blockchain;
use crate::crypto::deserialize_g2;
use crate::crypto::dpdp::DPDP;
use crate::monitoring::{criterion, run_metrics};
use crate::roles::miner::Miner;
use crate::roles::prover::Prover;
use crate::storage::manager::{FileDataError, StorageManager};
use crate::utils::{build_merkle_tree, h_join, log_msg, with_cpu_heavy_limit};

pub const DEFAULT_DIFFICULTY_HEX: &str =
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

static TOKIO_RUNTIME: Lazy<TokioRuntime> = Lazy::new(|| {
    TokioRuntimeBuilder::new_multi_thread()
        .thread_name("bpst-async")
        .enable_all()
        .build()
        .expect("failed to build Tokio runtime")
});

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeReport {
    pub node_id: String,
    pub chain_height: usize,
    pub chain_head: String,
    pub peers: usize,
    pub mempool_size: usize,
    pub proof_pool_size: usize,
    pub is_mining: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CommandRequest {
    cmd: String,
    #[serde(default)]
    data: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CommandResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(flatten)]
    extra: HashMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RoundUpdate {
    file_roots: HashMap<String, String>,
    challenges: HashMap<String, Vec<ChallengeEntry>>,
    dpdp_proofs: HashMap<String, Value>,
}

enum BlockHandlingResult {
    Accepted,
    Deferred(Box<Block>),
    Ignored,
}

enum BranchBuildError {
    MissingAncestor,
    Invalid,
}

pub struct Node {
    pub node_id: String,
    host: String,
    port: u16,
    bootstrap_addr: Option<SocketAddr>,
    storage_manager: StorageManager,
    prover: Prover,
    miner: Miner,
    peers: HashMap<String, SocketAddr>,
    mempool: VecDeque<Value>,
    new_block_buffer: VecDeque<Block>,
    outstanding_proof_requests: HashMap<usize, HashSet<String>>,
    proof_pool: HashMap<usize, HashMap<String, BobtailProof>>,
    known_blocks: HashMap<String, Block>,
    seen_gossip_ids: HashSet<String>,
    seen_gossip_order: VecDeque<String>,
    chain: Blockchain,
    bobtail_k: usize,
    difficulty_threshold: BigUint,
    broadcast_threshold: BigUint,
    election_concluded_for: HashSet<usize>,
    round_tst_updates: HashMap<usize, HashMap<String, RoundUpdate>>,
    stop_flag: Arc<AtomicBool>,
    report_sender: Sender<NodeReport>,
    mined_proof_tx: Sender<(usize, BobtailProof)>,
    mined_proof_rx: Receiver<(usize, BobtailProof)>,
    mining_thread: Option<thread::JoinHandle<()>>,
    mining_stop_flag: Option<Arc<AtomicBool>>,
    current_mining_height: Option<usize>,
    mining_window_size: u64,
}

impl Node {
    const MAX_SEEN_GOSSIP_IDS: usize = 50_000;

    fn has_seen_gossip(&self, gossip_id: &str) -> bool {
        self.seen_gossip_ids.contains(gossip_id)
    }

    fn record_seen_gossip_id(&mut self, gossip_id: String) {
        if self.seen_gossip_ids.insert(gossip_id.clone()) {
            self.seen_gossip_order.push_back(gossip_id);
            if self.seen_gossip_order.len() > Self::MAX_SEEN_GOSSIP_IDS {
                if let Some(oldest) = self.seen_gossip_order.pop_front() {
                    self.seen_gossip_ids.remove(&oldest);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        node_id: String,
        host: String,
        port: u16,
        bootstrap_addr: Option<SocketAddr>,
        initial_peers: Vec<(String, SocketAddr)>,
        chunk_size: usize,
        max_storage: usize,
        bobtail_k: usize,
        difficulty_override: Option<BigUint>,
        report_sender: Sender<NodeReport>,
    ) -> Self {
        let difficulty_threshold = difficulty_override.unwrap_or_else(|| {
            BigUint::parse_bytes(DEFAULT_DIFFICULTY_HEX.as_bytes(), 16).unwrap()
        });
        let broadcast_threshold = Self::calculate_broadcast_threshold(&difficulty_threshold);
        let (mined_proof_tx, mined_proof_rx) = unbounded::<(usize, BobtailProof)>();
        Self {
            storage_manager: StorageManager::new(node_id.clone(), chunk_size, max_storage),
            prover: Prover::new(node_id.clone()),
            miner: Miner::new(node_id.clone(), format!("addr:{}", node_id)),
            node_id,
            host,
            port,
            bootstrap_addr,
            peers: initial_peers.into_iter().collect(),
            mempool: VecDeque::new(),
            proof_pool: HashMap::new(),
            known_blocks: HashMap::new(),
            seen_gossip_ids: HashSet::new(),
            seen_gossip_order: VecDeque::new(),
            chain: Blockchain::new(),
            bobtail_k,
            difficulty_threshold,
            broadcast_threshold,
            election_concluded_for: HashSet::new(),
            round_tst_updates: HashMap::new(),
            stop_flag: Arc::new(AtomicBool::new(false)),
            report_sender,
            mined_proof_tx,
            mined_proof_rx,
            mining_thread: None,
            mining_stop_flag: None,
            current_mining_height: None,
            mining_window_size: 10_000,
            new_block_buffer: VecDeque::new(),
            outstanding_proof_requests: HashMap::new(),
        }
    }

    fn calculate_broadcast_threshold(difficulty_threshold: &BigUint) -> BigUint {
        let mut candidate =
            (difficulty_threshold.clone() * BigUint::from(11u32)) / BigUint::from(10u32);
        if candidate <= *difficulty_threshold {
            candidate = difficulty_threshold.clone() + BigUint::from(1u32);
        }
        candidate
    }

    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop_flag)
    }

    pub fn run(mut self) {
        let addr = SocketAddr::new(self.host.parse().unwrap(), self.port);

        let listener = match TcpListener::bind(addr) {
            Ok(l) => {
                log_msg(
                    "INFO",
                    "P2P_NET",
                    Some(self.node_id.clone()),
                    &format!("listening on {}:{}", self.host, self.port),
                );
                l
            }
            Err(e) => {
                log_msg(
                    "CRITICAL",
                    "P2P_NET",
                    Some(self.node_id.clone()),
                    &format!("failed to start server: {}", e),
                );
                return;
            }
        };

        listener.set_nonblocking(true).expect("set nonblocking");

        let (conn_tx, conn_rx) = unbounded::<StdTcpStream>();
        let listener_stop = Arc::clone(&self.stop_flag);
        let node_id_for_thread = self.node_id.clone();

        let listener_handle = thread::spawn(move || {
            loop {
                if listener_stop.load(Ordering::SeqCst) {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        if conn_tx.send(stream).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(e) => {
                        log_msg(
                            "ERROR",
                            "P2P_NET",
                            Some(node_id_for_thread.clone()),
                            &format!("failed to accept connection: {}", e),
                        );
                        thread::sleep(Duration::from_millis(200));
                    }
                }
            }
            log_msg(
                "DEBUG",
                "NODE",
                Some(node_id_for_thread.clone()),
                "listener thread exited.",
            );
        });

        self.discover_peers();

        let mut next_report = Instant::now() + Duration::from_secs(3);
        let mut next_consensus =
            Instant::now() + Duration::from_millis(rand::thread_rng().gen_range(1000..2000));

        while !self.stop_flag.load(Ordering::SeqCst) {
            match conn_rx.recv_timeout(Duration::from_millis(100)) {
                Ok(stream) => {
                    if let Err(e) = self.handle_connection(stream) {
                        if !matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::BrokenPipe
                        ) {
                            log_msg(
                                "ERROR",
                                "NODE",
                                Some(self.node_id.clone()),
                                &format!("failed to handle connection: {}", e),
                            );
                        }
                    }
                }
                Err(_) => {}
            }

            self.process_new_block_buffer();
            if !self.mempool.is_empty() {
                self.process_mempool();
            }

            self.drain_mined_proofs();

            if Instant::now() >= next_consensus {
                self.attempt_consensus();

                next_consensus = Instant::now()
                    + Duration::from_millis(rand::thread_rng().gen_range(1000..2000));
            }

            if Instant::now() >= next_report {
                self.report_status();
                next_report = Instant::now() + Duration::from_secs(3);
            }
        }

        self.stop_mining_thread();
        self.stop_flag.store(true, Ordering::SeqCst);
        drop(conn_rx);
        if listener_handle.join().is_err() {
            log_msg(
                "WARN",
                "NODE",
                Some(self.node_id.clone()),
                "listener thread join failed.",
            );
        }
        log_msg("DEBUG", "NODE", Some(self.node_id.clone()), "node stopped.");
    }

    fn report_status(&self) {
        let height = self.chain.height();

        let proof_pool_size = self
            .proof_pool
            .get(&(height + 1))
            .map(|m| m.len())
            .unwrap_or(0);
        let report = NodeReport {
            node_id: self.node_id.clone(),
            chain_height: height,
            chain_head: self.chain.last_hash(),
            peers: self.peers.len(),
            mempool_size: self.mempool.len(),
            proof_pool_size,
            is_mining: self.storage_manager.get_num_files() > 0,
        };

        let _ = self.report_sender.send(report);
    }

    fn handle_connection(&mut self, stream: StdTcpStream) -> std::io::Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if line.trim().is_empty() {
            return Ok(());
        }

        let req: CommandRequest = serde_json::from_str(&line).unwrap_or(CommandRequest {
            cmd: String::new(),
            data: Value::Null,
        });

        let response = self.dispatch_command(req);
        let mut writer = stream;
        let resp_json = serde_json::to_string(&response)?;

        writer.write_all(resp_json.as_bytes())?;
        writer.write_all(
            b"
",
        )?;
        Ok(())
    }

    fn dispatch_command(&mut self, req: CommandRequest) -> CommandResponse {
        match req.cmd.as_str() {
            "get_peers" => {
                let mut peers_obj: Map<String, Value> = Map::new();
                peers_obj.insert(
                    self.node_id.clone(),
                    serde_json::json!([self.host.clone(), self.port]),
                );
                for (k, v) in &self.peers {
                    if k == &self.node_id {
                        continue;
                    }
                    let entry = serde_json::json!([v.ip().to_string(), v.port()]);
                    peers_obj.insert(k.clone(), entry);
                }

                let mut extra = HashMap::new();
                extra.insert(String::from("peers"), Value::Object(peers_obj));
                CommandResponse {
                    ok: true,
                    error: None,
                    extra,
                }
            }
            "announce" => {
                if let Some((node_id, addr)) = parse_announce(&req.data) {
                    if node_id != self.node_id {
                        self.peers.insert(node_id, addr);
                    }
                }
                CommandResponse {
                    ok: true,
                    error: None,
                    extra: HashMap::new(),
                }
            }
            "gossip" => {
                self.handle_gossip(&req.data);
                CommandResponse {
                    ok: true,
                    error: None,
                    extra: HashMap::new(),
                }
            }
            "inject_gossip" => {
                self.gossip(req.data, true);
                CommandResponse {
                    ok: true,
                    error: None,
                    extra: HashMap::new(),
                }
            }
            "chunk_distribute" => self.handle_chunk_distribute(&req.data),
            "finalize_storage" => {
                self.storage_manager.finalize_commitments();
                CommandResponse {
                    ok: true,
                    error: None,
                    extra: HashMap::new(),
                }
            }
            "dpdp_challenge" => self.handle_dpdp_challenge(&req.data),
            "query_final_proof" => self.handle_query_final_proof(&req.data),
            _ => CommandResponse {
                ok: false,
                error: Some(String::from("unknown command")),
                extra: HashMap::new(),
            },
        }
    }

    fn handle_chunk_distribute(&mut self, data: &Value) -> CommandResponse {
        let chunk_val = data.get("chunk").cloned().unwrap_or(Value::Null);
        let chunk: FileChunk = match serde_json::from_value(chunk_val) {
            Ok(c) => c,
            Err(e) => {
                return CommandResponse {
                    ok: false,
                    error: Some(format!("invalid chunk: {}", e)),
                    extra: HashMap::new(),
                };
            }
        };
        let total_chunks = data
            .get("total_chunks")
            .and_then(Value::as_u64)
            .map(|v| v as usize);

        let ok = self.storage_manager.receive_chunk(&chunk, total_chunks);

        if let Some(pk_hex) = data.get("owner_pk_beta").and_then(Value::as_str) {
            let pk_bytes = hex::decode(pk_hex).unwrap_or_default();
            if !pk_bytes.is_empty() {
                self.storage_manager
                    .set_file_pk_beta(&chunk.file_id, pk_bytes);
            }
        }
        if let Some(owner_addr) = data
            .get("owner_addr")
            .and_then(Value::as_array)
            .and_then(|arr| {
                let host = arr.first()?.as_str()?;
                let port = arr.get(1)?.as_u64()? as u16;
                Some(SocketAddr::new(host.parse().ok()?, port))
            })
        {
            self.storage_manager
                .set_file_owner_contact(&chunk.file_id, owner_addr);
        }
        if ok {
            if let (Some(period), Some(ch_size)) = (
                data.get("storage_period").and_then(Value::as_u64),
                data.get("challenge_size").and_then(Value::as_u64),
            ) {
                self.storage_manager.ensure_cycle_metadata(
                    &chunk.file_id,
                    period as usize,
                    ch_size as usize,
                );
            }
        }
        CommandResponse {
            ok,
            error: None,
            extra: HashMap::new(),
        }
    }

    fn handle_dpdp_challenge(&mut self, data: &Value) -> CommandResponse {
        let _ctx = criterion::enter_context(Some(self.node_id.clone()), None::<String>);
        let _span = criterion::span(["dPDP", "handle_challenge"]);
        let file_id = data.get("file_id").and_then(Value::as_str).unwrap_or("");
        let indices: Vec<usize> = data
            .get("indices")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_u64().map(|u| u as usize))
                    .collect()
            })
            .unwrap_or_default();
        if file_id.is_empty() || indices.is_empty() {
            return CommandResponse {
                ok: false,
                error: Some(String::from("missing arguments")),
                extra: HashMap::new(),
            };
        }
        if !self.storage_manager.has_file(file_id) {
            return CommandResponse {
                ok: false,
                error: Some(String::from("file not stored or task completed")),
                extra: HashMap::new(),
            };
        }
        if self.storage_manager.is_file_expired(file_id) {
            return CommandResponse {
                ok: false,
                error: Some(String::from(
                    "file storage period ended, stopping proof generation",
                )),
                extra: HashMap::new(),
            };
        }

        let prev_hash = self.chain.last_hash();
        let timestamp = self
            .chain
            .blocks
            .last()
            .map(|b| (b.timestamp / 1_000_000_000) as u64)
            .unwrap_or_else(|| chrono::Utc::now().timestamp() as u64);

        let (chunks, tags) = match self.storage_manager.get_file_data_for_proof(file_id) {
            Ok(data) => data,
            Err(FileDataError::Incomplete { missing_indices }) => {
                self.request_missing_chunks(file_id, &missing_indices);
                let mut extra = HashMap::new();
                extra.insert(
                    String::from("missing_indices"),
                    Value::from(
                        missing_indices
                            .iter()
                            .map(|idx| Value::from(*idx as u64))
                            .collect::<Vec<_>>(),
                    ),
                );
                return CommandResponse {
                    ok: false,
                    error: Some(String::from(
                        "file data incomplete, requested missing chunks",
                    )),
                    extra,
                };
            }
            Err(FileDataError::Expired) => {
                return CommandResponse {
                    ok: false,
                    error: Some(String::from(
                        "file storage period ended, stopping proof generation",
                    )),
                    extra: HashMap::new(),
                };
            }
            Err(FileDataError::NotFound) => {
                return CommandResponse {
                    ok: false,
                    error: Some(String::from("file data unavailable")),
                    extra: HashMap::new(),
                };
            }
        };

        let challenge_len = self
            .storage_manager
            .challenge_size_for(file_id)
            .unwrap_or_else(|| indices.len().max(1));
        let (proof, challenge) = with_cpu_heavy_limit(|| {
            let (proof, challenge, _contributions) = self.prover.prove(
                file_id,
                &chunks,
                &tags,
                &prev_hash,
                timestamp,
                Some(challenge_len),
            );
            (proof, challenge)
        });
        let challenged_bytes: usize = challenge
            .iter()
            .map(|(idx, _)| chunks.get(idx).map(|chunk| chunk.len()).unwrap_or(0))
            .sum();
        log_msg(
            "INFO",
            "dPDP_PROVE",
            Some(self.node_id.clone()),
            &format!(
                "generated dPDP proof for file {}: challenge chunks {}, challenge data {} bytes.",
                file_id,
                challenge.len(),
                challenged_bytes
            ),
        );

        let challenge_json: Vec<Value> = challenge
            .iter()
            .map(|(i, v)| serde_json::json!([*i as u64, v.to_string()]))
            .collect();
        let mut extra = HashMap::new();
        extra.insert(String::from("proof"), serde_json::to_value(&proof).unwrap());
        extra.insert(String::from("challenge"), Value::from(challenge_json));
        CommandResponse {
            ok: true,
            error: None,
            extra,
        }
    }

    fn request_missing_chunks(&self, file_id: &str, missing_indices: &[usize]) {
        if missing_indices.is_empty() {
            return;
        }
        let Some(owner_addr) = self.storage_manager.get_file_owner_contact(file_id) else {
            return;
        };
        let payload = serde_json::json!({
            "cmd": "request_missing_chunks",
            "data": {
                "file_id": file_id,
                "missing_indices": missing_indices.iter().map(|i| *i as u64).collect::<Vec<_>>(),
                "provider_id": self.node_id,
                "provider_addr": [self.host.clone(), self.port],
            }
        });
        let _ = send_json_line(owner_addr, &payload);
    }

    fn handle_query_final_proof(&self, data: &Value) -> CommandResponse {
        let file_id = data
            .get("file_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if file_id.is_empty() {
            return CommandResponse {
                ok: false,
                error: Some(String::from("missing file_id")),
                extra: HashMap::new(),
            };
        }

        let mut result: Option<(u64, String, Value, Value, bool)> = None;
        'outer: for block in self.chain.blocks.iter().rev() {
            for (provider_id, files) in &block.body.dpdp_proofs {
                if let Some(pkg) = files.get(&file_id) {
                    let final_fold = pkg.get("final_fold").cloned().unwrap_or(Value::Null);
                    let has_final = !final_fold.is_null();
                    result = Some((
                        block.height,
                        provider_id.clone(),
                        pkg.clone(),
                        final_fold,
                        has_final,
                    ));
                    if has_final {
                        break 'outer;
                    }
                }
            }
        }

        match result {
            Some((height, provider_id, package, final_fold, has_final)) => {
                let mut extra = HashMap::new();
                extra.insert(String::from("block_height"), Value::from(height));
                extra.insert(String::from("provider_id"), Value::String(provider_id));
                extra.insert(String::from("package"), package);
                extra.insert(String::from("final_fold"), final_fold);
                extra.insert(String::from("has_final_proof"), Value::Bool(has_final));
                CommandResponse {
                    ok: true,
                    error: None,
                    extra,
                }
            }
            None => CommandResponse {
                ok: false,
                error: Some(String::from("corresponding final proof not found")),
                extra: HashMap::new(),
            },
        }
    }

    fn discover_peers(&mut self) {
        if !self.peers.is_empty() {
            log_msg(
                "INFO",
                "P2P_DISCOVERY",
                Some(self.node_id.clone()),
                &format!("loaded {} statically configured peers.", self.peers.len()),
            );
            return;
        }

        if let Some(bootstrap) = self.bootstrap_addr {
            log_msg(
                "DEBUG",
                "P2P_DISCOVERY",
                Some(self.node_id.clone()),
                &format!("contacting bootstrap node {}...", bootstrap),
            );

            let _ = send_json_line(
                bootstrap,
                &serde_json::json!({
                    "cmd": "announce",
                    "data": {
                        "node_id": self.node_id,
                        "host": self.host,
                        "port": self.port,
                    }
                }),
            );

            if let Some(resp) = send_json_line(
                bootstrap,
                &serde_json::json!({"cmd": "get_peers", "data": {}}),
            ) {
                if resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
                    if let Some(map) = resp.get("peers").and_then(Value::as_object) {
                        for (nid, addr_val) in map {
                            if nid == &self.node_id {
                                continue;
                            }

                            if let Some(addr_arr) = addr_val.as_array() {
                                if addr_arr.len() == 2 {
                                    if let (Some(host), Some(port)) = (
                                        addr_arr.first().and_then(Value::as_str),
                                        addr_arr.get(1).and_then(Value::as_u64),
                                    ) {
                                        if let Ok(ip) = host.parse() {
                                            let addr = SocketAddr::new(ip, port as u16);
                                            self.peers.insert(nid.clone(), addr);
                                            continue;
                                        }
                                    }
                                }
                            }

                            if let Some(addr_str) = addr_val.as_str() {
                                if let Ok(addr) = addr_str.parse() {
                                    self.peers.insert(nid.clone(), addr);
                                }
                            }
                        }
                    }
                }
            }
            log_msg(
                "INFO",
                "P2P_DISCOVERY",
                Some(self.node_id.clone()),
                &format!("discovered {} initial peers.", self.peers.len()),
            );
        } else {
            log_msg(
                "DEBUG",
                "P2P_DISCOVERY",
                Some(self.node_id.clone()),
                "running as bootstrap node.",
            );
        }
    }

    fn handle_gossip(&mut self, data: &Value) {
        if let Some(gossip_id) = data.get("gossip_id").and_then(Value::as_str) {
            if self.has_seen_gossip(gossip_id) {
                return;
            }
            self.record_seen_gossip_id(gossip_id.to_string());
        }

        if let Some(msg_type) = data.get("type").and_then(Value::as_str) {
            match msg_type {
                "storage_offer" => {
                    if let Some(total_size) = data.get("total_size").and_then(Value::as_u64) {
                        if self.storage_manager.can_store(total_size as usize) {
                            if let Some(reply) = data.get("reply_addr").and_then(|v| v.as_array()) {
                                if reply.len() == 2 {
                                    if let (Some(host), Some(port)) =
                                        (reply[0].as_str(), reply[1].as_u64())
                                    {
                                        let request_id = data
                                            .get("request_id")
                                            .and_then(Value::as_str)
                                            .unwrap_or("");
                                        let payload = serde_json::json!({
                                            "cmd": "storage_bid",
                                            "data": {
                                                "type": "storage_bid",
                                                "request_id": request_id,
                                                "bidder_id": self.node_id,
                                                "bidder_addr": [self.host, self.port],
                                            }
                                        });
                                        let addr =
                                            SocketAddr::new(host.parse().unwrap(), port as u16);
                                        let _ = send_json_line_without_response(addr, &payload);
                                    }
                                }
                            }
                        }
                    }
                }
                "bobtail_proof" | "proof_request" => {
                    self.mempool.push_back(data.clone());
                }
                "new_block" => {
                    if let Some(block_val) = data.get("block") {
                        match serde_json::from_value::<Block>(block_val.clone()) {
                            Ok(block) => {
                                self.new_block_buffer.push_back(block);
                            }
                            Err(e) => {
                                log_msg(
                                    "WARN",
                                    "BLOCKCHAIN",
                                    Some(self.node_id.clone()),
                                    &format!("failed to parse new block message: {}", e),
                                );
                            }
                        }
                    }
                }
                "tst_update" => {
                    if let Some(height) = data.get("height").and_then(Value::as_u64) {
                        if let Some(node_id) = data.get("node_id").and_then(Value::as_str) {
                            let file_roots = data
                                .get("file_roots")
                                .cloned()
                                .unwrap_or_else(|| Value::Object(Default::default()));
                            let challenges = data
                                .get("challenges")
                                .cloned()
                                .unwrap_or_else(|| Value::Object(Default::default()));
                            let dpdp_proofs = data
                                .get("dpdp_proofs")
                                .cloned()
                                .unwrap_or_else(|| Value::Object(Default::default()));
                            let update = RoundUpdate {
                                file_roots: serde_json::from_value(file_roots).unwrap_or_default(),
                                challenges: serde_json::from_value(challenges).unwrap_or_default(),
                                dpdp_proofs: serde_json::from_value(dpdp_proofs)
                                    .unwrap_or_default(),
                            };
                            self.round_tst_updates
                                .entry(height as usize)
                                .or_default()
                                .insert(node_id.to_string(), update);
                        }
                    }
                }
                _ => {}
            }
        }

        self.gossip(data.clone(), false);
    }

    fn gossip(&mut self, mut message: Value, originator: bool) {
        if originator {
            let gid = format!(
                "{}:{}",
                self.node_id,
                chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
            );
            if let Value::Object(map) = &mut message {
                map.insert(String::from("gossip_id"), Value::from(gid.clone()));
            }
            self.record_seen_gossip_id(gid);
        }

        for addr in self.peers.values() {
            let _ = send_json_line_without_response(
                *addr,
                &serde_json::json!({"cmd": "gossip", "data": message.clone()}),
            );
        }
    }

    fn process_mempool(&mut self) {
        if let Some(msg) = self.mempool.pop_front() {
            let height = msg
                .get("height")
                .and_then(Value::as_u64)
                .map(|h| h as usize)
                .unwrap_or(0);

            if height < self.chain.height() + 1 || self.election_concluded_for.contains(&height) {
                return;
            }
            match msg.get("type").and_then(Value::as_str) {
                Some("bobtail_proof") => {
                    if let Some(proof_val) = msg.get("proof") {
                        if let Ok(proof) = serde_json::from_value::<BobtailProof>(proof_val.clone())
                        {
                            let proof_hash = proof.proof_hash.clone();
                            let miner_id = proof.node_id.clone();
                            self.proof_pool
                                .entry(height)
                                .or_default()
                                .entry(miner_id)
                                .or_insert(proof);
                            if let Some(pending) = self.outstanding_proof_requests.get_mut(&height)
                            {
                                pending.remove(&proof_hash);
                                if pending.is_empty() {
                                    self.outstanding_proof_requests.remove(&height);
                                }
                            }
                            self.on_proof_pool_updated(height);
                        }
                    }
                }
                Some("proof_request") => {
                    let requested: Vec<String> = msg
                        .get("proof_hashes")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();
                    if requested.is_empty() {
                        return;
                    }
                    if let Some(pool) = self.proof_pool.get(&height) {
                        let mut found: Vec<BobtailProof> = Vec::new();
                        for hash in requested {
                            if let Some(proof) =
                                pool.values().find(|p| p.proof_hash == hash).cloned()
                            {
                                found.push(proof);
                            }
                        }
                        for proof in found {
                            log_msg(
                                "DEBUG",
                                "CONSENSUS",
                                Some(self.node_id.clone()),
                                &format!(
                                    "received proof request, replaying proof {} at height {}",
                                    height, proof.proof_hash
                                ),
                            );
                            self.gossip(
                                serde_json::json!({
                                    "type": "bobtail_proof",
                                    "height": height,
                                    "proof": proof,
                                }),
                                true,
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn process_new_block_buffer(&mut self) {
        let mut pending = std::mem::take(&mut self.new_block_buffer);
        let mut progress = true;

        while progress {
            progress = false;
            let mut next_round = VecDeque::new();

            while let Some(block) = pending.pop_front() {
                match self.try_process_block(block) {
                    BlockHandlingResult::Accepted => {
                        progress = true;
                    }
                    BlockHandlingResult::Deferred(block) => {
                        next_round.push_back(*block);
                    }
                    BlockHandlingResult::Ignored => {}
                }
            }

            pending = next_round;
        }

        self.new_block_buffer = pending;
        let current_height = self.chain.height();
        self.new_block_buffer
            .retain(|block| block.height as usize > current_height);
    }

    fn try_process_block(&mut self, block: Block) -> BlockHandlingResult {
        self.accept_block(block)
    }

    fn drain_mined_proofs(&mut self) {
        while let Ok((height, proof)) = self.mined_proof_rx.try_recv() {
            if height < self.chain.height() + 1 {
                continue;
            }

            let pool = self.proof_pool.entry(height).or_default();
            let mut should_broadcast = false;
            match pool.entry(proof.node_id.clone()) {
                Entry::Vacant(entry) => {
                    entry.insert(proof.clone());
                    should_broadcast = true;
                }
                Entry::Occupied(mut entry) => {
                    if proof.proof_hash < entry.get().proof_hash {
                        entry.insert(proof.clone());
                        should_broadcast = true;
                    }
                }
            }

            if should_broadcast {
                log_msg(
                    "DEBUG",
                    "MINER",
                    Some(self.node_id.clone()),
                    &format!(
                        "height {} obtained new local proof {}",
                        height, proof.proof_hash
                    ),
                );
                self.gossip(
                    serde_json::json!({
                        "type": "bobtail_proof",
                        "height": height,
                        "proof": proof,
                    }),
                    true,
                );
                self.on_proof_pool_updated(height);
            }
        }
    }

    fn ensure_mining_thread(&mut self, height: usize) {
        if self.current_mining_height == Some(height) {
            return;
        }

        self.stop_mining_thread();

        let miner = self.miner.clone();
        let seed = self.chain.last_hash();
        let storage_root = self.storage_manager.get_storage_root();
        let file_roots = self.storage_manager.get_file_roots();
        let num_files = self.storage_manager.get_num_files();
        let broadcast_threshold = self.broadcast_threshold.clone();
        let tx = self.mined_proof_tx.clone();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let thread_flag = Arc::clone(&stop_flag);
        let mining_window = self.mining_window_size;
        let node_id = self.node_id.clone();

        match thread::Builder::new()
            .name(format!("mining-{}-{}", node_id, height))
            .spawn(move || {
                let _ctx = criterion::enter_context(Some(node_id.clone()), None::<String>);
                let mut next_start = 0u64;
                let mut best_seen: Option<BigUint> = None;
                while !thread_flag.load(Ordering::SeqCst) {
                    if mining_window == 0 || next_start == u64::MAX {
                        break;
                    }
                    let proof_opt = {
                        let _span = criterion::span(["CONSENSUS", "mining"]);
                        with_cpu_heavy_limit(|| {
                            miner.mine_window(
                                &seed,
                                &storage_root,
                                &file_roots,
                                num_files,
                                next_start,
                                mining_window,
                            )
                        })
                    };
                    if thread_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Some(proof) = proof_opt {
                        if let Some(hash_val) =
                            BigUint::parse_bytes(proof.proof_hash.as_bytes(), 16)
                        {
                            if hash_val <= broadcast_threshold
                                && best_seen.as_ref().is_none_or(|prev| hash_val < *prev)
                            {
                                best_seen = Some(hash_val);
                                if tx.send((height, proof)).is_err() {
                                    break;
                                }
                            }
                        }
                    }

                    let new_start = next_start.saturating_add(mining_window);
                    if new_start == next_start {
                        break;
                    }
                    next_start = new_start;
                }
            }) {
            Ok(handle) => {
                log_msg(
                    "DEBUG",
                    "MINER",
                    Some(self.node_id.clone()),
                    &format!("starting mining thread for height {}", height),
                );
                self.mining_stop_flag = Some(stop_flag);
                self.mining_thread = Some(handle);
                self.current_mining_height = Some(height);
            }
            Err(e) => {
                log_msg(
                    "ERROR",
                    "MINER",
                    Some(self.node_id.clone()),
                    &format!("failed to start mining thread: {}", e),
                );
                self.mining_stop_flag = None;
                self.mining_thread = None;
                self.current_mining_height = None;
            }
        }
    }

    fn stop_mining_thread(&mut self) {
        if let Some(flag) = self.mining_stop_flag.take() {
            flag.store(true, Ordering::SeqCst);
        }
        if let Some(handle) = self.mining_thread.take() {
            if handle.join().is_err() {
                log_msg(
                    "WARN",
                    "MINER",
                    Some(self.node_id.clone()),
                    "mining thread join failed",
                );
            }
        }
        self.current_mining_height = None;
    }

    fn on_proof_pool_updated(&mut self, height: usize) {
        self.evaluate_consensus_for_height(height);
    }

    fn evaluate_consensus_for_height(&mut self, height: usize) {
        let _ctx = criterion::enter_context(Some(self.node_id.clone()), None::<String>);
        let _span = criterion::span(["CONSENSUS", "threshold_judgement"]);
        if self.election_concluded_for.contains(&height) {
            return;
        }
        if self.bobtail_k == 0 {
            return;
        }

        let Some(pool) = self.proof_pool.get(&height) else {
            return;
        };
        if pool.len() < self.bobtail_k {
            return;
        }

        let mut proofs: Vec<BobtailProof> = pool.values().cloned().collect();
        proofs.sort_by(|a, b| a.proof_hash.cmp(&b.proof_hash));
        let selected = proofs[..self.bobtail_k].to_vec();
        let hash_values: Option<Vec<BigUint>> = selected
            .iter()
            .map(|p| BigUint::parse_bytes(p.proof_hash.as_bytes(), 16))
            .collect();
        let Some(values) = hash_values else {
            return;
        };

        let total = values
            .into_iter()
            .fold(BigUint::from(0u32), |acc, x| acc + x);
        let avg_hash = &total / BigUint::from(self.bobtail_k as u64);

        if avg_hash > self.difficulty_threshold {
            return;
        }

        self.stop_mining_thread();
        let leader_id = selected[0].node_id.clone();
        self.election_concluded_for.insert(height);

        if leader_id == self.node_id {
            log_msg(
                "INFO",
                "CONSENSUS",
                Some(self.node_id.clone()),
                &format!(
                    "height {} minimum proof set meets difficulty threshold, this node will produce block.",
                    height
                ),
            );
            self.create_block(height, selected);
        } else {
            log_msg(
                "INFO",
                "CONSENSUS",
                Some(self.node_id.clone()),
                &format!(
                    "height {} minimum proof set meets difficulty threshold, waiting for leader {} to broadcast block.",
                    height, leader_id
                ),
            );
        }
    }

    fn attempt_consensus(&mut self) {
        self.process_new_block_buffer();

        if self.storage_manager.get_num_files() == 0 {
            self.stop_mining_thread();
            return;
        }
        if self.bobtail_k == 0 {
            return;
        }

        let height = self.chain.height() + 1;
        if self.election_concluded_for.contains(&height) {
            self.stop_mining_thread();
            return;
        }

        self.ensure_mining_thread(height);
        self.evaluate_consensus_for_height(height);
    }

    fn create_block(&mut self, height: usize, winning_proofs: Vec<BobtailProof>) {
        let _ctx = criterion::enter_context(Some(self.node_id.clone()), None::<String>);
        let _span = criterion::span(["CONSENSUS", "block_production"]);
        log_msg(
            "SUCCESS",
            "CONSENSUS",
            Some(self.node_id.clone()),
            &format!("elected leader for height {}! creating block...", height),
        );
        let proof_hashes: Vec<String> = winning_proofs
            .iter()
            .map(|p| p.proof_hash.clone())
            .collect();
        let (proofs_merkle_root, proofs_merkle_tree) = build_merkle_tree(&proof_hashes);

        let prev_height = height - 1;
        let updates_for_prev = self
            .round_tst_updates
            .get(&prev_height)
            .cloned()
            .unwrap_or_default();
        let winners_ids: Vec<String> = winning_proofs.iter().map(|p| p.node_id.clone()).collect();
        let mut winners_roots = HashMap::new();
        let mut dpdp_challenges: HashMap<String, HashMap<String, Vec<ChallengeEntry>>> =
            HashMap::new();
        let mut dpdp_proofs = HashMap::new();
        for nid in &winners_ids {
            if let Some(update) = updates_for_prev.get(nid) {
                winners_roots.insert(nid.clone(), update.file_roots.clone());
                dpdp_challenges.insert(nid.clone(), update.challenges.clone());
                dpdp_proofs.insert(nid.clone(), update.dpdp_proofs.clone());
            }
        }

        let chunk_size = self.storage_manager.chunk_size();
        let mut dpdp_verified_rounds = 0usize;
        let mut dpdp_total_chunks = 0usize;
        let mut dpdp_total_bytes = 0usize;
        for nid in &winners_ids {
            if let Some(update) = updates_for_prev.get(nid) {
                for (fid, pkg_val) in &update.dpdp_proofs {
                    let Some(pkg_obj) = pkg_val.as_object() else {
                        log_msg(
                            "ERROR",
                            "CONSENSUS",
                            Some(self.node_id.clone()),
                            &format!(
                                "node {} file {} provided malformed dPDP data, abandoning block production.",
                                nid, fid
                            ),
                        );
                        return;
                    };

                    let pk_hex = pkg_obj.get("pk_beta").and_then(Value::as_str).unwrap_or("");
                    if pk_hex.is_empty() {
                        log_msg(
                            "ERROR",
                            "CONSENSUS",
                            Some(self.node_id.clone()),
                            &format!(
                                "node {} file {} missing pk_beta, abandoning block production.",
                                nid, fid
                            ),
                        );
                        return;
                    }
                    let pk_bytes = match hex::decode(pk_hex) {
                        Ok(bytes) if bytes.len() == 192 => bytes,
                        _ => {
                            log_msg(
                                "ERROR",
                                "CONSENSUS",
                                Some(self.node_id.clone()),
                                &format!(
                                    "node {} file {} pk_beta unparseable, abandoning block production.",
                                    nid, fid
                                ),
                            );
                            return;
                        }
                    };
                    let params = DPDPParams {
                        g: G2Affine::generator().into(),
                        u: G1Affine::generator().into(),
                        pk_beta: deserialize_g2(&pk_bytes),
                        sk_alpha: BigUint::from(0u32),
                    };

                    let pending_rounds = pkg_obj
                        .get("pending_rounds")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    if pending_rounds.is_empty() && pkg_obj.get("final_fold").is_none() {
                        log_msg(
                            "WARN",
                            "CONSENSUS",
                            Some(self.node_id.clone()),
                            &format!(
                                "node {} file {} provided no folding rounds to verify.",
                                nid, fid
                            ),
                        );
                    }

                    for round_val in pending_rounds {
                        let Some(round_obj) = round_val.as_object() else {
                            log_msg(
                                "WARN",
                                "CONSENSUS",
                                Some(self.node_id.clone()),
                                &format!(
                                    "node {} file {} has malformed folding round, ignoring.",
                                    nid, fid
                                ),
                            );
                            continue;
                        };

                        let round_idx = round_obj
                            .get("round")
                            .and_then(Value::as_u64)
                            .unwrap_or_default();
                        let challenge_entries = round_obj
                            .get("challenge")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let challenge: Vec<(usize, BigUint)> = challenge_entries
                            .iter()
                            .filter_map(|entry| match entry.as_array() {
                                Some(inner) if inner.len() == 2 => Some((
                                    inner[0].as_u64().unwrap_or(0) as usize,
                                    BigUint::parse_bytes(
                                        inner[1].as_str().unwrap_or("0").as_bytes(),
                                        10,
                                    )
                                    .unwrap_or_default(),
                                )),
                                _ => None,
                            })
                            .collect();

                        let proof_val = round_obj.get("proof").cloned().unwrap_or(Value::Null);
                        let proof = match serde_json::from_value::<DPDPProof>(proof_val) {
                            Ok(p) => p,
                            Err(e) => {
                                log_msg(
                                    "ERROR",
                                    "CONSENSUS",
                                    Some(self.node_id.clone()),
                                    &format!(
                                        "dPDP proof parse failed: node {} file {} round {} error {}",
                                        nid, fid, round_idx, e
                                    ),
                                );
                                return;
                            }
                        };

                        let challenge_chunks = challenge.len();
                        let challenge_bytes = challenge_chunks.saturating_mul(chunk_size);
                        if !DPDP::check_proof(&params, &proof, &challenge) {
                            log_msg(
                                "CRITICAL",
                                "CONSENSUS",
                                Some(self.node_id.clone()),
                                &format!(
                                    "dPDP proof verification failed: node {} file {} round {}, abandoning block. challenge chunks {}, challenge data {} bytes.",
                                    nid, fid, round_idx, challenge_chunks, challenge_bytes
                                ),
                            );
                            return;
                        } else {
                            log_msg(
                                "DEBUG",
                                "CONSENSUS",
                                Some(self.node_id.clone()),
                                &format!(
                                    "dPDP proof verification passed: node {} file {}. challenge chunks {}, challenge data {} bytes.",
                                    nid, fid, challenge_chunks, challenge_bytes
                                ),
                            );
                            dpdp_verified_rounds = dpdp_verified_rounds.saturating_add(1);
                            dpdp_total_chunks = dpdp_total_chunks.saturating_add(challenge_chunks);
                            dpdp_total_bytes = dpdp_total_bytes.saturating_add(challenge_bytes);
                        }
                    }
                }
            }
        }

        log_msg(
            "INFO",
            "CONSENSUS",
            Some(self.node_id.clone()),
            &format!(
                "height {} dPDP proof verification complete: {} challenge rounds, {} challenge chunks, {} challenge data bytes.",
                height, dpdp_verified_rounds, dpdp_total_chunks, dpdp_total_bytes
            ),
        );

        let body = BlockBody {
            selected_k_proofs: winning_proofs
                .iter()
                .map(|p| ProofSummary {
                    node_id: p.node_id.clone(),
                    proof_hash: p.proof_hash.clone(),
                })
                .collect(),
            coinbase_splits: winning_proofs
                .iter()
                .map(|p| (p.address.clone(), String::from("1")))
                .collect(),
            proofs_merkle_tree,
            dpdp_challenges,
            dpdp_proofs,
        };

        let new_block = Block {
            height: height as u64,
            prev_hash: self.chain.last_hash(),
            seed: self.chain.last_hash(),
            leader_id: self.node_id.clone(),
            accum_proof_hash: String::from("placeholder"),
            merkle_roots: HashMap::from([(String::from("proofs_merkle_root"), proofs_merkle_root)]),
            round_proof_stmt_hash: String::from("placeholder"),
            body,
            time_tree_roots: winners_roots,
            bobtail_k: self.bobtail_k as u64,
            bobtail_target: format!("{:x}", self.difficulty_threshold),
            timestamp: chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0) as u128,
        };

        let gossip_block = new_block.clone();
        let serialized_block = bincode::serialize(&gossip_block);
        let serialized_body = bincode::serialize(&gossip_block.body);

        if let Ok(serialized) = serialized_block.as_ref() {
            run_metrics::metrics().record_block_size(
                &self.node_id,
                gossip_block.height,
                serialized.len(),
            );
        }

        let proof_count = gossip_block.body.selected_k_proofs.len();
        let block_size_info = match (serialized_block.as_ref(), serialized_body.as_ref()) {
            (Ok(block_bytes), Ok(body_bytes)) => Some((
                block_bytes.len().saturating_sub(body_bytes.len()),
                body_bytes.len(),
            )),
            _ => None,
        };

        if !matches!(self.accept_block(new_block), BlockHandlingResult::Accepted) {
            log_msg(
                "ERROR",
                "BLOCKCHAIN",
                Some(self.node_id.clone()),
                &format!("leader failed to create block at height {}", height),
            );
            return;
        }

        match block_size_info {
            Some((header_size, body_size)) => {
                log_msg(
                    "INFO",
                    "BLOCKCHAIN",
                    Some(self.node_id.clone()),
                    &format!(
                        "height {} block produced: header {} bytes, body {} bytes, {} proofs.",
                        height, header_size, body_size, proof_count
                    ),
                );
            }
            None => {
                log_msg(
                    "INFO",
                    "BLOCKCHAIN",
                    Some(self.node_id.clone()),
                    &format!(
                        "height {} block produced with {} proofs. (serialization failed, size unavailable)",
                        height, proof_count
                    ),
                );
            }
        }

        self.gossip(
            serde_json::json!({
                "type": "new_block",
                "height": height,
                "block": gossip_block,
            }),
            true,
        );
    }

    fn register_known_block(&mut self, block: &Block) {
        let hash = block.header_hash();
        self.known_blocks
            .entry(hash)
            .or_insert_with(|| block.clone());
    }

    fn collect_branch(&self, block: &Block) -> Result<(usize, Vec<Block>), BranchBuildError> {
        let mut branch = Vec::new();
        let mut current = block.clone();
        let mut visited = HashSet::new();
        let genesis_hash = h_join(["genesis"]);

        loop {
            let hash = current.header_hash();
            if !visited.insert(hash.clone()) {
                return Err(BranchBuildError::Invalid);
            }

            branch.push(current.clone());
            let parent_hash = current.prev_hash.clone();

            if parent_hash == genesis_hash {
                branch.reverse();
                return Ok((0, branch));
            }

            if let Some((idx, parent_block)) = self
                .chain
                .blocks
                .iter()
                .enumerate()
                .rev()
                .find(|(_, b)| b.header_hash() == parent_hash)
            {
                if parent_block.height + 1 != current.height {
                    return Err(BranchBuildError::Invalid);
                }
                branch.reverse();
                return Ok((idx + 1, branch));
            }

            if let Some(parent_block) = self.known_blocks.get(&parent_hash) {
                if parent_block.height + 1 != current.height {
                    return Err(BranchBuildError::Invalid);
                }
                current = parent_block.clone();
                continue;
            }

            return Err(BranchBuildError::MissingAncestor);
        }
    }

    fn apply_branch(
        &mut self,
        prefix_len: usize,
        branch: Vec<Block>,
        previous_height: usize,
        current_work: &BigUint,
        candidate_work: &BigUint,
    ) {
        let _ctx = criterion::enter_context(Some(self.node_id.clone()), None::<String>);
        let _span = criterion::span(["CONSENSUS", "fork_handling"]);
        let is_reorg = prefix_len < previous_height;

        self.stop_mining_thread();

        while self.chain.blocks.len() > prefix_len {
            self.chain.blocks.pop();
        }

        if is_reorg {
            self.storage_manager.rollback_to_height(prefix_len as u64);
        }

        for block in &branch {
            self.register_known_block(block);
            self.chain.add_block(block.clone(), None);
            self.perform_dpdp_round(block);

            let height = block.height as usize;
            self.proof_pool.remove(&height);
            self.outstanding_proof_requests.remove(&height);
            self.election_concluded_for.insert(height);
        }

        if let Some(tip) = branch.last() {
            let leader_id = tip.leader_id.clone();
            if is_reorg {
                log_msg(
                    "INFO",
                    "BLOCKCHAIN",
                    Some(self.node_id.clone()),
                    &format!(
                        "fork detected at height {}, switching to block from {}. total aggregate work {} -> {}",
                        tip.height, leader_id, current_work, candidate_work
                    ),
                );
            } else {
                log_msg(
                    "INFO",
                    "BLOCKCHAIN",
                    Some(self.node_id.clone()),
                    &format!("accepted block {} from {}", leader_id, tip.height),
                );
            }
        }
    }

    fn accept_block(&mut self, block: Block) -> BlockHandlingResult {
        let block_hash = block.header_hash();
        self.register_known_block(&block);

        if self
            .chain
            .blocks
            .iter()
            .any(|existing| existing.header_hash() == block_hash)
        {
            return BlockHandlingResult::Ignored;
        }

        let (prefix_len, branch) = match self.collect_branch(&block) {
            Ok(result) => result,
            Err(BranchBuildError::MissingAncestor) => {
                return BlockHandlingResult::Deferred(Box::new(block));
            }
            Err(BranchBuildError::Invalid) => {
                self.known_blocks.remove(&block_hash);
                return BlockHandlingResult::Ignored;
            }
        };

        if branch.is_empty() {
            return BlockHandlingResult::Ignored;
        }

        let previous_height = self.chain.height();
        if prefix_len > previous_height {
            return BlockHandlingResult::Ignored;
        }

        let current_work = Self::compute_chain_work(&self.chain.blocks);
        let prefix_work = Self::compute_chain_work(&self.chain.blocks[..prefix_len]);
        let branch_work = Self::compute_chain_work(&branch);
        let mut candidate_work = prefix_work;
        candidate_work += branch_work;

        let extends_tip = prefix_len == previous_height;
        if !extends_tip && candidate_work <= current_work {
            return BlockHandlingResult::Ignored;
        }

        self.apply_branch(
            prefix_len,
            branch,
            previous_height,
            &current_work,
            &candidate_work,
        );

        BlockHandlingResult::Accepted
    }

    fn block_average_proof(block: &Block) -> Option<BigUint> {
        if block.body.selected_k_proofs.is_empty() {
            return None;
        }

        let mut total = BigUint::zero();
        for summary in &block.body.selected_k_proofs {
            let value = BigUint::parse_bytes(summary.proof_hash.as_bytes(), 16)?;
            total += value;
        }

        let divisor = BigUint::from(block.body.selected_k_proofs.len() as u64);
        Some(total / divisor)
    }

    fn block_work(block: &Block) -> Option<BigUint> {
        let avg = Self::block_average_proof(block)?;
        let target = BigUint::parse_bytes(block.bobtail_target.as_bytes(), 16)?;
        Some(target.checked_sub(&avg).unwrap_or_else(BigUint::zero))
    }

    fn compute_chain_work(blocks: &[Block]) -> BigUint {
        let mut total = BigUint::zero();
        for block in blocks {
            if let Some(work) = Self::block_work(block) {
                total += work;
            }
        }
        total
    }

    fn perform_dpdp_round(&mut self, accepted_block: &Block) {
        if self.storage_manager.get_num_files() == 0 {
            return;
        }
        let mut challenges_by_file: HashMap<String, Vec<ChallengeEntry>> = HashMap::new();
        let mut latest_results: HashMap<String, Value> = HashMap::new();
        let file_ids = self.storage_manager.list_file_ids();

        for fid in &file_ids {
            let (chunks, tags) = match self.storage_manager.get_file_data_for_proof(fid) {
                Ok(data) => data,
                Err(FileDataError::Incomplete { missing_indices }) => {
                    self.request_missing_chunks(fid, &missing_indices);
                    continue;
                }
                Err(FileDataError::Expired) => {
                    continue;
                }
                Err(FileDataError::NotFound) => {
                    log_msg(
                        "DEBUG",
                        "dPDP_PROVE",
                        Some(self.node_id.clone()),
                        &format!("file {} data unavailable, skipping proof.", fid),
                    );
                    continue;
                }
            };
            let challenge_len = self
                .storage_manager
                .challenge_size_for(fid)
                .unwrap_or_else(|| tags.len().max(1));
            let (challenge, round_result) = with_cpu_heavy_limit(|| {
                let (proof, challenge, contributions) = self.prover.prove(
                    fid,
                    &chunks,
                    &tags,
                    &accepted_block.prev_hash,
                    (accepted_block.timestamp / 1_000_000_000) as u64,
                    Some(challenge_len),
                );
                let round_salt =
                    format!("{}", chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0));
                let result = self.storage_manager.process_round(
                    fid,
                    accepted_block,
                    &proof,
                    &challenge,
                    &contributions,
                    &round_salt,
                );
                (challenge, result)
            });
            let entries: Vec<ChallengeEntry> = challenge
                .iter()
                .map(|(i, v)| ChallengeEntry(*i, v.to_string()))
                .collect();
            challenges_by_file.insert(fid.clone(), entries);

            if let Some(result) = round_result {
                latest_results.insert(
                    fid.clone(),
                    serde_json::json!({
                        "accumulator": result.accumulator.to_string(),
                        "step": result.step_index,
                    }),
                );
            }
        }

        let mut pending_rounds = self.storage_manager.drain_pending_rounds();
        let mut final_folds = self.storage_manager.take_final_folds();
        let mut dpdp_proofs_by_file: HashMap<String, Value> = HashMap::new();
        for fid in &file_ids {
            let pk_hex = self
                .storage_manager
                .get_file_pk_beta(fid)
                .map(hex::encode)
                .unwrap_or_default();
            let pending = pending_rounds.remove(fid).unwrap_or_default();
            let final_fold = final_folds.remove(fid);
            let latest = latest_results.get(fid).cloned();
            dpdp_proofs_by_file.insert(
                fid.clone(),
                serde_json::json!({
                    "pk_beta": pk_hex,
                    "pending_rounds": pending,
                    "latest": latest,
                    "final_fold": final_fold,
                }),
            );
        }

        let roots = self.storage_manager.get_file_roots();
        let challenges_copy = challenges_by_file.clone();
        let proofs_copy = dpdp_proofs_by_file.clone();
        let msg = serde_json::json!({
            "type": "tst_update",
            "height": accepted_block.height,
            "node_id": self.node_id,
            "file_roots": roots,
            "challenges": challenges_by_file,
            "dpdp_proofs": dpdp_proofs_by_file,
        });
        self.gossip(msg.clone(), true);

        let update = RoundUpdate {
            file_roots: self.storage_manager.get_file_roots(),
            challenges: challenges_copy,
            dpdp_proofs: proofs_copy,
        };
        self.round_tst_updates
            .entry(accepted_block.height as usize)
            .or_default()
            .insert(self.node_id.clone(), update);

        let released = self.storage_manager.cleanup_completed_files();
        for (fid, freed_bytes) in released {
            log_msg(
                "INFO",
                "STORE",
                Some(self.node_id.clone()),
                &format!(
                    "file {} storage period complete, auto-releasing {} bytes.",
                    fid, freed_bytes
                ),
            );
        }
    }
}

fn parse_announce(data: &Value) -> Option<(String, SocketAddr)> {
    let node_id = data.get("node_id")?.as_str()?.to_string();
    let host = data.get("host")?.as_str()?;
    let port = data.get("port")?.as_u64()? as u16;
    Some((node_id, SocketAddr::new(host.parse().ok()?, port)))
}

pub fn send_json_line_without_response(addr: SocketAddr, payload: &Value) -> bool {
    let payload_clone = payload.clone();
    TOKIO_RUNTIME.spawn(async move {
        let _ = send_json_line_async(addr, payload_clone).await;
    });
    true
}

pub fn send_json_line(addr: SocketAddr, payload: &Value) -> Option<Value> {
    let payload_clone = payload.clone();
    TOKIO_RUNTIME.block_on(send_json_line_async(addr, payload_clone))
}

async fn send_json_line_async(addr: SocketAddr, payload: Value) -> Option<Value> {
    let payload_bytes = serde_json::to_vec(&payload).ok()?;
    let max_attempts = 5usize;
    let connect_timeout = Duration::from_secs(2);
    let write_timeout = Duration::from_secs(8);
    let read_timeout = Duration::from_secs(30);

    for attempt in 0..max_attempts {
        let mut stream = match timeout(connect_timeout, TokioTcpStream::connect(addr)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                if attempt + 1 >= max_attempts || !is_retryable_error(err.kind()) {
                    return None;
                }
                tokio_sleep(backoff_duration(attempt)).await;
                continue;
            }
            Err(_) => {
                if attempt + 1 >= max_attempts {
                    return None;
                }
                tokio_sleep(backoff_duration(attempt)).await;
                continue;
            }
        };

        match timeout(write_timeout, stream.write_all(&payload_bytes)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if attempt + 1 >= max_attempts || !is_retryable_error(err.kind()) {
                    return None;
                }
                tokio_sleep(backoff_duration(attempt)).await;
                continue;
            }
            Err(_) => {
                if attempt + 1 >= max_attempts {
                    return None;
                }
                tokio_sleep(backoff_duration(attempt)).await;
                continue;
            }
        }

        match timeout(write_timeout, stream.write_all(b"\n")).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if attempt + 1 >= max_attempts || !is_retryable_error(err.kind()) {
                    return None;
                }
                tokio_sleep(backoff_duration(attempt)).await;
                continue;
            }
            Err(_) => {
                if attempt + 1 >= max_attempts {
                    return None;
                }
                tokio_sleep(backoff_duration(attempt)).await;
                continue;
            }
        }

        let mut reader = TokioBufReader::new(stream);
        let mut line = String::new();
        match timeout(read_timeout, reader.read_line(&mut line)).await {
            Ok(Ok(0)) => return None,
            Ok(Ok(_)) => return serde_json::from_str(&line).ok(),
            Ok(Err(err)) => {
                if attempt + 1 >= max_attempts || !is_retryable_error(err.kind()) {
                    return None;
                }
                tokio_sleep(backoff_duration(attempt)).await;
            }
            Err(_) => {
                if attempt + 1 >= max_attempts {
                    return None;
                }
                tokio_sleep(backoff_duration(attempt)).await;
            }
        }
    }

    None
}

fn backoff_duration(attempt: usize) -> Duration {
    Duration::from_millis(200 * (attempt as u64 + 1))
}

fn is_retryable_error(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::TimedOut
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionRefused
    )
}
