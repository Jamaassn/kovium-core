use crate::blockchain::Block;
use crate::rpc::{RpcNodeContext, MAX_MEMPOOL_TXS};
use crate::storage::validate_canonical_hash;
use crate::transaction::{OutPoint, Transaction};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 4-byte network magic identifying Kovium mainnet P2P traffic.
pub const KOVIUM_P2P_MAGIC: [u8; 4] = *b"KOV1";
pub const P2P_PROTOCOL_VERSION: u32 = 3;

/// Strict DoS and resource boundaries for untrusted P2P peers.
pub const MAX_P2P_FRAME_BYTES: usize = 4 * 1024 * 1024; // 4 MiB hard cap
pub const MAX_INBOUND_PEERS: usize = 64;
pub const MAX_INBOUND_PER_IP: usize = 4;
pub const MAX_OUTBOUND_PEERS: usize = 16;
pub const MAX_BLOCKS_PER_SYNC_BATCH: u64 = 32;
pub const MAX_PEERS_PER_MSG: usize = 32;
pub const MAX_KNOWN_ADDRS: usize = 1_024;
pub const MAX_BANNED_IPS: usize = 4_096;
pub const MAX_USER_AGENT_LEN: usize = 128;
const PEER_OUTBOUND_QUEUE_CAP: usize = 128;
const SEEN_CACHE_CAP: usize = 4_096;
const BAN_THRESHOLD: u32 = 100;
const BAN_DURATION: Duration = Duration::from_secs(600);
const P2P_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const P2P_POLL_INTERVAL: Duration = Duration::from_secs(1);
const P2P_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const P2P_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const P2P_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const GET_BLOCKS_MIN_INTERVAL: Duration = Duration::from_millis(200);
const GET_BLOCK_MIN_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum P2pError {
    BindFailed(String),
    ConnectFailed(String),
    ProtocolViolation(String),
    InvalidState(String),
}

impl fmt::Display for P2pError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BindFailed(msg) => write!(f, "P2P bind failed: {}", msg),
            Self::ConnectFailed(msg) => write!(f, "P2P connect failed: {}", msg),
            Self::ProtocolViolation(msg) => write!(f, "P2P protocol error: {}", msg),
            Self::InvalidState(msg) => write!(f, "P2P node state error: {}", msg),
        }
    }
}

impl std::error::Error for P2pError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum P2pMessage {
    Handshake {
        protocol_version: u32,
        chain_height: u64,
        tip_hash_hex: String,
        listen_port: u16,
        user_agent: String,
        /// Genesis block hash of the sender; peers on a different genesis are rejected.
        #[serde(default)]
        genesis_hash_hex: String,
    },
    HandshakeAck {
        protocol_version: u32,
        chain_height: u64,
        tip_hash_hex: String,
        user_agent: String,
        #[serde(default)]
        genesis_hash_hex: String,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    GetPeers,
    Peers {
        peers: Vec<String>,
    },
    GetBlocks {
        start_height: u64,
        max_count: u64,
    },
    BlocksBatch {
        blocks: Vec<Block>,
    },
    InvTx {
        txid_hex: String,
    },
    GetTx {
        txid_hex: String,
    },
    Tx {
        tx: Transaction,
    },
    InvBlock {
        height: u64,
        hash_hex: String,
    },
    GetBlock {
        hash_hex: String,
    },
    BlockPayload {
        block: Block,
    },
}

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to canonical IPv4 so bans cannot be bypassed.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

/// RAII atomic slot guard ensuring global and per-IP peer limits cannot be bypassed.
struct PeerSlotGuard {
    counter: Arc<AtomicUsize>,
    per_ip_release: Option<(IpAddr, Arc<Mutex<PeerRegistry>>)>,
}

impl PeerSlotGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut current = counter.load(Ordering::SeqCst);
        loop {
            if current >= max {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                        per_ip_release: None,
                    })
                }
                Err(actual) => current = actual,
            }
        }
    }

    fn attach_per_ip(&mut self, ip: IpAddr, registry: Arc<Mutex<PeerRegistry>>) {
        self.per_ip_release = Some((canonical_ip(ip), registry));
    }
}

impl Drop for PeerSlotGuard {
    fn drop(&mut self) {
        if let Some((norm_ip, reg_arc)) = self.per_ip_release.take() {
            if let Ok(mut reg) = reg_arc.lock() {
                reg.release_inbound_ip(norm_ip);
            }
        }
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Stateful TCP stream frame reader that safely buffers partial reads without stream desync.
struct FrameReader {
    buf: Vec<u8>,
    expected_payload_len: Option<usize>,
    partial_frame_since: Option<Instant>,
}

enum FrameReadOutcome {
    Message(P2pMessage),
    Timeout,
    Closed(String),
    ProtocolError(String),
}

impl FrameReader {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
            expected_payload_len: None,
            partial_frame_since: None,
        }
    }

    fn poll_next(&mut self, stream: &mut TcpStream) -> FrameReadOutcome {
        let mut tmp = [0u8; 4096];
        loop {
            if self.expected_payload_len.is_none() && self.buf.len() >= 8 {
                if self.buf[..4] != KOVIUM_P2P_MAGIC {
                    return FrameReadOutcome::ProtocolError(
                        "invalid Kovium P2P network magic bytes".to_string(),
                    );
                }
                let payload_len =
                    u32::from_be_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]])
                        as usize;
                if payload_len == 0 || payload_len > MAX_P2P_FRAME_BYTES {
                    return FrameReadOutcome::ProtocolError(format!(
                        "untrusted P2P frame length {} out of bounds",
                        payload_len
                    ));
                }
                self.buf.drain(..8);
                self.expected_payload_len = Some(payload_len);
            }

            if let Some(payload_len) = self.expected_payload_len {
                if self.buf.len() >= payload_len {
                    let payload_bytes: Vec<u8> = self.buf.drain(..payload_len).collect();
                    self.expected_payload_len = None;
                    self.partial_frame_since = if self.buf.is_empty() {
                        None
                    } else {
                        Some(Instant::now())
                    };
                    return match serde_json::from_slice(&payload_bytes) {
                        Ok(msg) => FrameReadOutcome::Message(msg),
                        Err(e) => FrameReadOutcome::ProtocolError(format!(
                            "malformed P2P JSON message: {}",
                            e
                        )),
                    };
                }
            }

            if let Some(started) = self.partial_frame_since {
                if started.elapsed() >= P2P_HANDSHAKE_TIMEOUT {
                    return FrameReadOutcome::ProtocolError(
                        "stalled partial P2P frame read timeout".to_string(),
                    );
                }
            }

            match stream.read(&mut tmp) {
                Ok(0) => return FrameReadOutcome::Closed("peer closed connection".to_string()),
                Ok(n) => {
                    if self.partial_frame_since.is_none() {
                        self.partial_frame_since = Some(Instant::now());
                    }
                    self.buf.extend_from_slice(&tmp[..n]);
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return FrameReadOutcome::Timeout;
                }
                Err(e) => return FrameReadOutcome::Closed(e.to_string()),
            }
        }
    }
}

struct BoundedDedupeCache {
    order: VecDeque<[u8; 32]>,
    set: HashSet<[u8; 32]>,
    cap: usize,
}

impl BoundedDedupeCache {
    fn new(cap: usize) -> Self {
        Self {
            order: VecDeque::with_capacity(cap),
            set: HashSet::with_capacity(cap),
            cap,
        }
    }

    fn insert(&mut self, item: [u8; 32]) -> bool {
        if self.set.contains(&item) {
            return false;
        }
        if self.order.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        self.order.push_back(item);
        self.set.insert(item);
        true
    }
}

struct PeerHandle {
    addr: SocketAddr,
    tx: SyncSender<P2pMessage>,
    socket: Option<TcpStream>,
}

struct PeerRegistry {
    peers: HashMap<u64, PeerHandle>,
    inbound_per_ip: HashMap<IpAddr, usize>,
    known_addrs: HashSet<SocketAddr>,
    banned_ips: HashMap<IpAddr, Instant>,
    seen_blocks: BoundedDedupeCache,
    seen_txs: BoundedDedupeCache,
}

impl PeerRegistry {
    fn new() -> Self {
        Self {
            peers: HashMap::new(),
            inbound_per_ip: HashMap::new(),
            known_addrs: HashSet::new(),
            banned_ips: HashMap::new(),
            seen_blocks: BoundedDedupeCache::new(SEEN_CACHE_CAP),
            seen_txs: BoundedDedupeCache::new(SEEN_CACHE_CAP),
        }
    }

    fn try_acquire_inbound_ip(&mut self, ip: IpAddr) -> bool {
        let norm = canonical_ip(ip);
        if self.is_ip_banned(norm) {
            return false;
        }
        let count = self.inbound_per_ip.entry(norm).or_insert(0);
        if *count >= MAX_INBOUND_PER_IP {
            return false;
        }
        *count += 1;
        true
    }

    fn release_inbound_ip(&mut self, norm_ip: IpAddr) {
        if let Some(count) = self.inbound_per_ip.get_mut(&norm_ip) {
            if *count <= 1 {
                self.inbound_per_ip.remove(&norm_ip);
            } else {
                *count -= 1;
            }
        }
    }

    fn is_ip_banned(&mut self, ip: IpAddr) -> bool {
        let norm = canonical_ip(ip);
        if let Some(&until) = self.banned_ips.get(&norm) {
            if Instant::now() < until {
                return true;
            }
            self.banned_ips.remove(&norm);
        }
        false
    }

    fn ban_ip(&mut self, ip: IpAddr) {
        let norm = canonical_ip(ip);
        let now = Instant::now();
        self.banned_ips.retain(|_, &mut until| now < until);
        if self.banned_ips.len() >= MAX_BANNED_IPS && !self.banned_ips.contains_key(&norm) {
            if let Some((&soonest_ip, _)) =
                self.banned_ips.iter().min_by_key(|&(_, &until)| until)
            {
                self.banned_ips.remove(&soonest_ip);
            }
        }
        self.banned_ips.insert(norm, now + BAN_DURATION);
    }

    fn remember_addr(&mut self, addr: SocketAddr) {
        if addr.port() > 0 && self.known_addrs.len() < MAX_KNOWN_ADDRS {
            let normalized = SocketAddr::new(canonical_ip(addr.ip()), addr.port());
            self.known_addrs.insert(normalized);
        }
    }

    fn cleanup_expired_bans(&mut self) {
        let now = Instant::now();
        self.banned_ips.retain(|_, &mut until| now < until);
    }
}

fn allocate_peer_id(counter: &AtomicU64) -> Option<u64> {
    counter
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |id| id.checked_add(1))
        .ok()
}

/// Decentralized Peer-to-Peer gossip and block synchronization server for Kovium.
pub struct P2pServer {
    local_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    next_peer_id: Arc<AtomicU64>,
    active_inbound_slots: Arc<AtomicUsize>,
    active_outbound_slots: Arc<AtomicUsize>,
    registry: Arc<Mutex<PeerRegistry>>,
    context: Arc<Mutex<RpcNodeContext>>,
    accept_thread: Option<JoinHandle<()>>,
}

impl P2pServer {
    /// Starts the P2P TCP listener and connects to any initial seed peers.
    pub fn start(
        bind_addr: &str,
        seed_peers: Vec<String>,
        context: Arc<Mutex<RpcNodeContext>>,
    ) -> Result<Self, P2pError> {
        let parsed_addr: SocketAddr = bind_addr
            .parse()
            .map_err(|e| P2pError::BindFailed(format!("invalid P2P bind address: {}", e)))?;

        let listener =
            TcpListener::bind(parsed_addr).map_err(|e| P2pError::BindFailed(e.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| P2pError::BindFailed(e.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| P2pError::BindFailed(e.to_string()))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let next_peer_id = Arc::new(AtomicU64::new(1));
        let active_inbound_slots = Arc::new(AtomicUsize::new(0));
        let active_outbound_slots = Arc::new(AtomicUsize::new(0));
        let registry = Arc::new(Mutex::new(PeerRegistry::new()));

        let thread_stop = Arc::clone(&stop_flag);
        let thread_reg = Arc::clone(&registry);
        let thread_ctx = Arc::clone(&context);
        let thread_ids = Arc::clone(&next_peer_id);
        let thread_in_slots = Arc::clone(&active_inbound_slots);
        let listen_port = local_addr.port();

        let accept_thread = thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, peer_addr)) => {
                        let Some(mut slot_guard) =
                            PeerSlotGuard::try_acquire(&thread_in_slots, MAX_INBOUND_PEERS)
                        else {
                            let _ = stream.shutdown(Shutdown::Both);
                            drop(stream);
                            continue;
                        };

                        let ip_allowed = match thread_reg.lock() {
                            Ok(mut reg) => reg.try_acquire_inbound_ip(peer_addr.ip()),
                            Err(_) => false,
                        };
                        if !ip_allowed {
                            let _ = stream.shutdown(Shutdown::Both);
                            drop(stream);
                            drop(slot_guard);
                            continue;
                        }
                        slot_guard.attach_per_ip(peer_addr.ip(), Arc::clone(&thread_reg));

                        let Some(peer_id) = allocate_peer_id(&thread_ids) else {
                            let _ = stream.shutdown(Shutdown::Both);
                            drop(stream);
                            drop(slot_guard);
                            continue;
                        };

                        spawn_peer_session(
                            peer_id,
                            stream,
                            peer_addr,
                            true,
                            slot_guard,
                            listen_port,
                            Arc::clone(&thread_stop),
                            Arc::clone(&thread_reg),
                            Arc::clone(&thread_ctx),
                        );
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        });

        let server = Self {
            local_addr,
            stop_flag,
            next_peer_id,
            active_inbound_slots,
            active_outbound_slots,
            registry,
            context,
            accept_thread: Some(accept_thread),
        };

        for seed in seed_peers {
            let trimmed = seed.trim();
            if !trimmed.is_empty() {
                let _ = server.connect_peer(trimmed);
            }
        }

        Ok(server)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn peer_count(&self) -> usize {
        self.registry.lock().map(|r| r.peers.len()).unwrap_or(0)
    }

    pub fn active_inbound_slots(&self) -> usize {
        self.active_inbound_slots.load(Ordering::SeqCst)
    }

    pub fn active_outbound_slots(&self) -> usize {
        self.active_outbound_slots.load(Ordering::SeqCst)
    }

    /// Initiates an outbound P2P session to a remote peer address (`host:port`).
    pub fn connect_peer(&self, peer_addr_str: &str) -> Result<(), P2pError> {
        let resolved: SocketAddr = peer_addr_str
            .to_socket_addrs()
            .map_err(|e| P2pError::ConnectFailed(format!("DNS/addr resolution failed: {}", e)))?
            .next()
            .ok_or_else(|| P2pError::ConnectFailed("no socket address resolved".to_string()))?;

        if resolved == self.local_addr {
            return Err(P2pError::ConnectFailed(
                "cannot connect P2P node to itself".to_string(),
            ));
        }

        let slot_guard =
            PeerSlotGuard::try_acquire(&self.active_outbound_slots, MAX_OUTBOUND_PEERS)
                .ok_or_else(|| {
                    P2pError::ConnectFailed("maximum outbound peer connections reached".to_string())
                })?;

        {
            let mut reg = self
                .registry
                .lock()
                .map_err(|_| P2pError::InvalidState("P2P registry lock poisoned".to_string()))?;
            if reg.is_ip_banned(resolved.ip()) {
                return Err(P2pError::ConnectFailed("peer IP is currently banned".to_string()));
            }
            if reg.peers.values().any(|p| p.addr == resolved) {
                return Ok(());
            }
        }

        let stream = TcpStream::connect_timeout(&resolved, P2P_HANDSHAKE_TIMEOUT)
            .map_err(|e| P2pError::ConnectFailed(e.to_string()))?;
        let peer_id = allocate_peer_id(&self.next_peer_id)
            .ok_or_else(|| P2pError::InvalidState("peer ID counter exhausted".to_string()))?;

        spawn_peer_session(
            peer_id,
            stream,
            resolved,
            false,
            slot_guard,
            self.local_addr.port(),
            Arc::clone(&self.stop_flag),
            Arc::clone(&self.registry),
            Arc::clone(&self.context),
        );

        Ok(())
    }

    /// Announces a newly mined or accepted block to all connected peers.
    pub fn broadcast_block(&self, block: &Block) {
        let hash = block.header.hash();
        let inv = P2pMessage::InvBlock {
            height: block.header.height,
            hash_hex: hex::encode(hash),
        };
        if let Ok(mut reg) = self.registry.lock() {
            reg.seen_blocks.insert(hash);
            for peer in reg.peers.values() {
                let _ = peer.tx.try_send(inv.clone());
            }
        }
    }

    /// Announces a valid mempool transaction to all connected peers.
    pub fn broadcast_transaction(&self, tx: &Transaction) {
        let txid = tx.txid();
        let inv = P2pMessage::InvTx {
            txid_hex: hex::encode(txid),
        };
        if let Ok(mut reg) = self.registry.lock() {
            reg.seen_txs.insert(txid);
            for peer in reg.peers.values() {
                let _ = peer.tx.try_send(inv.clone());
            }
        }
    }

    pub fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Ok(reg) = self.registry.lock() {
            for peer in reg.peers.values() {
                if let Some(ref sock) = peer.socket {
                    let _ = sock.shutdown(Shutdown::Both);
                }
            }
        }
        let wakeup_ip = match self.local_addr.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            other => other,
        };
        let wakeup_addr = SocketAddr::new(wakeup_ip, self.local_addr.port());
        let _ = TcpStream::connect_timeout(&wakeup_addr, Duration::from_millis(50));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for P2pServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn write_p2p_frame(stream: &mut TcpStream, msg: &P2pMessage) -> Result<(), P2pError> {
    let payload = serde_json::to_vec(msg)
        .map_err(|e| P2pError::ProtocolViolation(format!("serialization error: {}", e)))?;
    if payload.is_empty() || payload.len() > MAX_P2P_FRAME_BYTES {
        return Err(P2pError::ProtocolViolation(
            "outbound frame exceeds MAX_P2P_FRAME_BYTES".to_string(),
        ));
    }

    let len_u32 = u32::try_from(payload.len())
        .map_err(|_| P2pError::ProtocolViolation("frame length overflow".to_string()))?;

    let mut header = [0u8; 8];
    header[..4].copy_from_slice(&KOVIUM_P2P_MAGIC);
    header[4..8].copy_from_slice(&len_u32.to_be_bytes());

    stream
        .write_all(&header)
        .map_err(|e| P2pError::ConnectFailed(e.to_string()))?;
    stream
        .write_all(&payload)
        .map_err(|e| P2pError::ConnectFailed(e.to_string()))?;
    stream
        .flush()
        .map_err(|e| P2pError::ConnectFailed(e.to_string()))
}

fn read_handshake_frame(stream: &mut TcpStream, reader: &mut FrameReader) -> FrameReadOutcome {
    let deadline = Instant::now() + P2P_HANDSHAKE_TIMEOUT;
    loop {
        match reader.poll_next(stream) {
            FrameReadOutcome::Timeout => {
                if Instant::now() >= deadline {
                    return FrameReadOutcome::Timeout;
                }
            }
            other => return other,
        }
    }
}

fn validate_handshake_metadata(
    protocol_version: u32,
    tip_hash_hex: &str,
    user_agent: &str,
    remote_genesis_hex: &str,
    local_genesis_hex: &str,
) -> Result<(), &'static str> {
    if protocol_version != P2P_PROTOCOL_VERSION {
        return Err("incompatible P2P protocol version");
    }
    if user_agent.len() > MAX_USER_AGENT_LEN {
        return Err("oversized user_agent in P2P handshake");
    }
    if validate_canonical_hash(tip_hash_hex).is_err() {
        return Err("invalid tip_hash_hex in P2P handshake");
    }
    if validate_canonical_hash(remote_genesis_hex).is_err() {
        return Err("invalid genesis_hash_hex in P2P handshake");
    }
    if remote_genesis_hex != local_genesis_hex {
        return Err("peer runs a different genesis block (different network)");
    }
    Ok(())
}

fn node_current_unix_time(state: &RpcNodeContext) -> u64 {
    let wall_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    wall_now.max(state.chain.median_time_past().saturating_add(1))
}

fn mempool_spent_set(state: &RpcNodeContext) -> HashSet<OutPoint> {
    let mut spent = HashSet::new();
    for tx in state.mempool.values() {
        for inp in &tx.inputs {
            spent.insert(inp.previous_outpoint);
        }
    }
    spent
}

fn purge_stale_mempool_txs(state: &mut RpcNodeContext) {
    let next_height = state.chain.height.saturating_add(1);
    let utxo_snapshot = &state.chain.utxo_set;
    state.mempool.retain(|_, tx| {
        tx.validate_against_utxos(next_height, |op| utxo_snapshot.get(op).cloned())
            .is_ok()
    });
}

fn try_apply_and_persist_block(
    context: &Arc<Mutex<RpcNodeContext>>,
    block: &Block,
) -> Result<(bool, u64), String> {
    let mut state = context
        .lock()
        .map_err(|_| "node state lock poisoned".to_string())?;

    if block.header.height <= state.chain.height {
        return Ok((false, state.chain.height));
    }

    let now = node_current_unix_time(&state);
    let mut candidate_chain = state.chain.clone();
    candidate_chain
        .apply_block(block, now)
        .map_err(|e| e.to_string())?;

    let block_hash_hex = hex::encode(block.header.hash());
    if let Some(store) = state.storage.as_mut() {
        store
            .commit_block_and_state(
                block.header.height,
                &block_hash_hex,
                block,
                &candidate_chain,
            )
            .map_err(|e| e.to_string())?;
    }

    state.chain = candidate_chain;
    purge_stale_mempool_txs(&mut state);
    Ok((true, state.chain.height))
}

fn try_insert_mempool_tx(
    context: &Arc<Mutex<RpcNodeContext>>,
    tx: Transaction,
) -> Result<bool, String> {
    tx.checked_signing_digest().map_err(|e| e.to_string())?;
    let txid = tx.txid();

    let mut state = context
        .lock()
        .map_err(|_| "node state lock poisoned".to_string())?;

    if state.mempool.contains_key(&txid) {
        return Ok(false);
    }
    if state.mempool.len() >= MAX_MEMPOOL_TXS {
        return Ok(false);
    }

    let spent = mempool_spent_set(&state);
    for inp in &tx.inputs {
        if spent.contains(&inp.previous_outpoint) {
            return Err("double-spend conflict in mempool".to_string());
        }
    }

    let next_height = state.chain.height.saturating_add(1);
    tx.validate_against_utxos(next_height, |op| state.chain.utxo_set.get(op).cloned())
        .map_err(|e| e.to_string())?;
    state
        .chain
        .check_pending_recipient_limit(&tx, state.mempool.values())
        .map_err(|e| e.to_string())?;

    state.mempool.insert(txid, tx);
    Ok(true)
}

fn relay_accepted_block(
    registry: &Arc<Mutex<PeerRegistry>>,
    source_peer_id: u64,
    height: u64,
    hash: [u8; 32],
) {
    let inv = P2pMessage::InvBlock {
        height,
        hash_hex: hex::encode(hash),
    };
    if let Ok(mut reg) = registry.lock() {
        reg.seen_blocks.insert(hash);
        for (&other_id, peer) in &reg.peers {
            if other_id != source_peer_id {
                let _ = peer.tx.try_send(inv.clone());
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_peer_session(
    peer_id: u64,
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    is_inbound: bool,
    slot_guard: PeerSlotGuard,
    local_listen_port: u16,
    stop_flag: Arc<AtomicBool>,
    registry: Arc<Mutex<PeerRegistry>>,
    context: Arc<Mutex<RpcNodeContext>>,
) {
    thread::spawn(move || {
        let _slot_guard = slot_guard;
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(P2P_POLL_INTERVAL));
        let _ = stream.set_write_timeout(Some(P2P_WRITE_TIMEOUT));

        let mut reader = FrameReader::new();

        let (local_height, local_tip_hex, local_genesis_hex) = match context.lock() {
            Ok(state) => (
                state.chain.height,
                hex::encode(state.chain.tip_hash),
                hex::encode(state.chain.genesis_hash),
            ),
            Err(_) => {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
        };

        let remote_height = if is_inbound {
            match read_handshake_frame(&mut stream, &mut reader) {
                FrameReadOutcome::Message(P2pMessage::Handshake {
                    protocol_version,
                    chain_height,
                    tip_hash_hex,
                    listen_port,
                    user_agent,
                    genesis_hash_hex,
                }) => {
                    if validate_handshake_metadata(
                        protocol_version,
                        &tip_hash_hex,
                        &user_agent,
                        &genesis_hash_hex,
                        &local_genesis_hex,
                    )
                    .is_err()
                    {
                        if let Ok(mut reg) = registry.lock() {
                            reg.ban_ip(peer_addr.ip());
                        }
                        let _ = stream.shutdown(Shutdown::Both);
                        return;
                    }

                    if listen_port > 0 {
                        if let Ok(mut reg) = registry.lock() {
                            reg.remember_addr(SocketAddr::new(peer_addr.ip(), listen_port));
                        }
                    }

                    let ack = P2pMessage::HandshakeAck {
                        protocol_version: P2P_PROTOCOL_VERSION,
                        chain_height: local_height,
                        tip_hash_hex: local_tip_hex,
                        user_agent: "kovium-node/0.1.0".to_string(),
                        genesis_hash_hex: local_genesis_hex.clone(),
                    };
                    if write_p2p_frame(&mut stream, &ack).is_err() {
                        let _ = stream.shutdown(Shutdown::Both);
                        return;
                    }
                    chain_height
                }
                FrameReadOutcome::ProtocolError(_) | FrameReadOutcome::Message(_) => {
                    if let Ok(mut reg) = registry.lock() {
                        reg.ban_ip(peer_addr.ip());
                    }
                    let _ = stream.shutdown(Shutdown::Both);
                    return;
                }
                FrameReadOutcome::Timeout | FrameReadOutcome::Closed(_) => {
                    let _ = stream.shutdown(Shutdown::Both);
                    return;
                }
            }
        } else {
            let hs = P2pMessage::Handshake {
                protocol_version: P2P_PROTOCOL_VERSION,
                chain_height: local_height,
                tip_hash_hex: local_tip_hex,
                listen_port: local_listen_port,
                user_agent: "kovium-node/0.1.0".to_string(),
                genesis_hash_hex: local_genesis_hex.clone(),
            };
            if write_p2p_frame(&mut stream, &hs).is_err() {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }

            match read_handshake_frame(&mut stream, &mut reader) {
                FrameReadOutcome::Message(P2pMessage::HandshakeAck {
                    protocol_version,
                    chain_height,
                    tip_hash_hex,
                    user_agent,
                    genesis_hash_hex,
                }) => {
                    if validate_handshake_metadata(
                        protocol_version,
                        &tip_hash_hex,
                        &user_agent,
                        &genesis_hash_hex,
                        &local_genesis_hex,
                    )
                    .is_err()
                    {
                        if let Ok(mut reg) = registry.lock() {
                            reg.ban_ip(peer_addr.ip());
                        }
                        let _ = stream.shutdown(Shutdown::Both);
                        return;
                    }
                    chain_height
                }
                FrameReadOutcome::ProtocolError(_) | FrameReadOutcome::Message(_) => {
                    if let Ok(mut reg) = registry.lock() {
                        reg.ban_ip(peer_addr.ip());
                    }
                    let _ = stream.shutdown(Shutdown::Both);
                    return;
                }
                FrameReadOutcome::Timeout | FrameReadOutcome::Closed(_) => {
                    let _ = stream.shutdown(Shutdown::Both);
                    return;
                }
            }
        };

        let Ok(mut write_stream) = stream.try_clone() else {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        };
        let registry_socket_handle = stream.try_clone().ok();

        let (out_tx, out_rx): (SyncSender<P2pMessage>, Receiver<P2pMessage>) =
            mpsc::sync_channel(PEER_OUTBOUND_QUEUE_CAP);

        if let Ok(mut reg) = registry.lock() {
            reg.remember_addr(peer_addr);
            reg.peers.insert(
                peer_id,
                PeerHandle {
                    addr: peer_addr,
                    tx: out_tx.clone(),
                    socket: registry_socket_handle,
                },
            );
        } else {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }

        let session_alive = Arc::new(AtomicBool::new(true));
        let writer_alive = Arc::clone(&session_alive);
        let writer_stop = Arc::clone(&stop_flag);
        let writer_handle = thread::spawn(move || {
            while !writer_stop.load(Ordering::SeqCst) && writer_alive.load(Ordering::SeqCst) {
                match out_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(msg) => {
                        if write_p2p_frame(&mut write_stream, &msg).is_err() {
                            break;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            writer_alive.store(false, Ordering::SeqCst);
            let _ = write_stream.shutdown(Shutdown::Both);
        });

        let mut peer_claimed_height = remote_height;
        let mut last_sync_request = Instant::now()
            .checked_sub(Duration::from_secs(10))
            .unwrap_or_else(Instant::now);
        let mut last_served_get_blocks: Option<Instant> = None;
        let mut last_served_get_block: Option<Instant> = None;
        let mut stalled_sync_attempts: u8 = 0;
        let mut last_peer_activity = Instant::now();
        let mut last_ping_sent = Instant::now();
        let mut next_ping_nonce: u64 = 1;

        if peer_claimed_height > local_height {
            if out_tx
                .try_send(P2pMessage::GetBlocks {
                    start_height: local_height.saturating_add(1),
                    max_count: MAX_BLOCKS_PER_SYNC_BATCH,
                })
                .is_ok()
            {
                last_sync_request = Instant::now();
                stalled_sync_attempts = 1;
            }
        }
        let _ = out_tx.try_send(P2pMessage::GetPeers);

        let mut ban_score: u32 = 0;

        while !stop_flag.load(Ordering::SeqCst) && session_alive.load(Ordering::SeqCst) {
            let msg = match reader.poll_next(&mut stream) {
                FrameReadOutcome::Message(m) => {
                    last_peer_activity = Instant::now();
                    m
                }
                FrameReadOutcome::Timeout => {
                    if last_peer_activity.elapsed() >= P2P_IDLE_TIMEOUT {
                        break;
                    }
                    if last_peer_activity.elapsed() >= P2P_KEEPALIVE_INTERVAL
                        && last_ping_sent.elapsed() >= P2P_KEEPALIVE_INTERVAL
                    {
                        let _ = out_tx.try_send(P2pMessage::Ping {
                            nonce: next_ping_nonce,
                        });
                        next_ping_nonce = next_ping_nonce.wrapping_add(1);
                        last_ping_sent = Instant::now();

                        // Periodic tip gossip guarantees delivery even if an earlier broadcast queue was full.
                        if let Ok(st) = context.lock() {
                            if st.chain.height > 0 {
                                let _ = out_tx.try_send(P2pMessage::InvBlock {
                                    height: st.chain.height,
                                    hash_hex: hex::encode(st.chain.tip_hash),
                                });
                            }
                        }
                    }

                    let current_local_h = context.lock().map(|s| s.chain.height).unwrap_or(0);
                    let backoff_secs = 2u64
                        .saturating_mul(u64::from(stalled_sync_attempts.max(1)))
                        .min(16);
                    if peer_claimed_height > current_local_h
                        && last_sync_request.elapsed() >= Duration::from_secs(backoff_secs)
                    {
                        if stalled_sync_attempts >= 3 {
                            ban_score = ban_score.saturating_add(25);
                        }
                        if out_tx
                            .try_send(P2pMessage::GetBlocks {
                                start_height: current_local_h.saturating_add(1),
                                max_count: MAX_BLOCKS_PER_SYNC_BATCH,
                            })
                            .is_ok()
                        {
                            last_sync_request = Instant::now();
                            stalled_sync_attempts = stalled_sync_attempts.saturating_add(1);
                        }
                    }

                    if let Ok(mut reg) = registry.lock() {
                        reg.cleanup_expired_bans();
                    }
                    if ban_score >= BAN_THRESHOLD {
                        break;
                    }
                    continue;
                }
                FrameReadOutcome::ProtocolError(_) => {
                    ban_score = ban_score.saturating_add(BAN_THRESHOLD);
                    break;
                }
                FrameReadOutcome::Closed(_) => break,
            };

            match msg {
                P2pMessage::Ping { nonce } => {
                    let _ = out_tx.try_send(P2pMessage::Pong { nonce });
                }
                P2pMessage::Pong { .. } => {}

                P2pMessage::GetPeers => {
                    let peers_list: Vec<String> = match registry.lock() {
                        Ok(reg) => reg
                            .known_addrs
                            .iter()
                            .take(MAX_PEERS_PER_MSG)
                            .map(|a| a.to_string())
                            .collect(),
                        Err(_) => Vec::new(),
                    };
                    let _ = out_tx.try_send(P2pMessage::Peers { peers: peers_list });
                }

                P2pMessage::Peers { peers } => {
                    if peers.len() > MAX_PEERS_PER_MSG {
                        ban_score = ban_score.saturating_add(50);
                    } else if let Ok(mut reg) = registry.lock() {
                        for addr_str in peers {
                            if let Ok(parsed) = addr_str.parse::<SocketAddr>() {
                                reg.remember_addr(parsed);
                            }
                        }
                    }
                }

                P2pMessage::GetBlocks {
                    start_height,
                    max_count,
                } => {
                    let rate_limited = last_served_get_blocks
                        .map(|prev| prev.elapsed() < GET_BLOCKS_MIN_INTERVAL)
                        .unwrap_or(false);
                    if rate_limited {
                        ban_score = ban_score.saturating_add(10);
                    } else {
                        last_served_get_blocks = Some(Instant::now());
                        let count = max_count.min(MAX_BLOCKS_PER_SYNC_BATCH);
                        let mut batch = Vec::new();
                        if let Ok(state) = context.lock() {
                            if let Some(store) = state.storage.as_ref() {
                                let end_height = start_height
                                    .saturating_add(count)
                                    .min(state.chain.height.saturating_add(1));
                                for h in start_height..end_height {
                                    match store.load_block_by_height(h) {
                                        Ok(blk) => batch.push(blk),
                                        Err(_) => break,
                                    }
                                }
                            }
                        }
                        let _ = out_tx.try_send(P2pMessage::BlocksBatch { blocks: batch });
                    }
                }

                P2pMessage::BlocksBatch { blocks } => {
                    if (blocks.len() as u64) > MAX_BLOCKS_PER_SYNC_BATCH {
                        ban_score = ban_score.saturating_add(BAN_THRESHOLD);
                    } else if blocks.is_empty() {
                        let current_local_h = context.lock().map(|s| s.chain.height).unwrap_or(0);
                        if peer_claimed_height > current_local_h {
                            ban_score = ban_score.saturating_add(25);
                        }
                    } else {
                        let mut applied_any = false;
                        let mut latest_local_height = 0u64;
                        for blk in blocks {
                            let hash = blk.header.hash();
                            let blk_height = blk.header.height;
                            match try_apply_and_persist_block(&context, &blk) {
                                Ok((true, new_h)) => {
                                    applied_any = true;
                                    latest_local_height = new_h;
                                    stalled_sync_attempts = 0;
                                    peer_claimed_height = peer_claimed_height.max(new_h);
                                    relay_accepted_block(&registry, peer_id, blk_height, hash);
                                }
                                Ok((false, cur_h)) => {
                                    latest_local_height = cur_h;
                                }
                                Err(_) => {
                                    ban_score = ban_score.saturating_add(50);
                                    break;
                                }
                            }
                        }

                        if applied_any && latest_local_height < peer_claimed_height {
                            if out_tx
                                .try_send(P2pMessage::GetBlocks {
                                    start_height: latest_local_height.saturating_add(1),
                                    max_count: MAX_BLOCKS_PER_SYNC_BATCH,
                                })
                                .is_ok()
                            {
                                last_sync_request = Instant::now();
                                stalled_sync_attempts = 1;
                            }
                        }
                    }
                }

                P2pMessage::InvBlock { height, hash_hex } => {
                    if validate_canonical_hash(&hash_hex).is_err() {
                        ban_score = ban_score.saturating_add(25);
                    } else if let Ok(hash_bytes) = hex::decode(&hash_hex) {
                        if let Ok(hash_arr) = <[u8; 32]>::try_from(hash_bytes.as_slice()) {
                            let local_h = context.lock().map(|s| s.chain.height).unwrap_or(0);
                            if height > local_h.saturating_add(1) {
                                peer_claimed_height = peer_claimed_height.max(height);
                                if stalled_sync_attempts == 0 {
                                    if out_tx
                                        .try_send(P2pMessage::GetBlocks {
                                            start_height: local_h.saturating_add(1),
                                            max_count: MAX_BLOCKS_PER_SYNC_BATCH,
                                        })
                                        .is_ok()
                                    {
                                        last_sync_request = Instant::now();
                                        stalled_sync_attempts = 1;
                                    }
                                }
                            } else if height == local_h.saturating_add(1) {
                                let already_seen = registry
                                    .lock()
                                    .map(|r| r.seen_blocks.set.contains(&hash_arr))
                                    .unwrap_or(false);
                                if !already_seen {
                                    let _ = out_tx.try_send(P2pMessage::GetBlock { hash_hex });
                                }
                            }
                        }
                    } else {
                        ban_score = ban_score.saturating_add(25);
                    }
                }

                P2pMessage::GetBlock { hash_hex } => {
                    let rate_limited = last_served_get_block
                        .map(|prev| prev.elapsed() < GET_BLOCK_MIN_INTERVAL)
                        .unwrap_or(false);
                    if rate_limited {
                        ban_score = ban_score.saturating_add(10);
                    } else if validate_canonical_hash(&hash_hex).is_err() {
                        ban_score = ban_score.saturating_add(25);
                    } else {
                        last_served_get_block = Some(Instant::now());
                        let maybe_block = context.lock().ok().and_then(|state| {
                            state
                                .storage
                                .as_ref()
                                .and_then(|store| store.load_block_by_hash(&hash_hex).ok())
                        });
                        if let Some(block) = maybe_block {
                            let _ = out_tx.try_send(P2pMessage::BlockPayload { block });
                        }
                    }
                }

                P2pMessage::BlockPayload { block } => {
                    let hash = block.header.hash();
                    let blk_height = block.header.height;
                    match try_apply_and_persist_block(&context, &block) {
                        Ok((true, new_h)) => {
                            peer_claimed_height = peer_claimed_height.max(new_h);
                            stalled_sync_attempts = 0;
                            relay_accepted_block(&registry, peer_id, blk_height, hash);
                        }
                        Ok((false, _)) => {}
                        Err(_) => {
                            ban_score = ban_score.saturating_add(50);
                        }
                    }
                }

                P2pMessage::InvTx { txid_hex } => {
                    if validate_canonical_hash(&txid_hex).is_err() {
                        ban_score = ban_score.saturating_add(25);
                    } else if let Ok(txid_bytes) = hex::decode(&txid_hex) {
                        if let Ok(txid_arr) = <[u8; 32]>::try_from(txid_bytes.as_slice()) {
                            let in_mempool = context
                                .lock()
                                .map(|s| s.mempool.contains_key(&txid_arr))
                                .unwrap_or(true);
                            let seen = registry
                                .lock()
                                .map(|r| r.seen_txs.set.contains(&txid_arr))
                                .unwrap_or(true);
                            if !in_mempool && !seen {
                                let _ = out_tx.try_send(P2pMessage::GetTx { txid_hex });
                            }
                        }
                    } else {
                        ban_score = ban_score.saturating_add(25);
                    }
                }

                P2pMessage::GetTx { txid_hex } => {
                    if validate_canonical_hash(&txid_hex).is_err() {
                        ban_score = ban_score.saturating_add(25);
                    } else if let Ok(bytes) = hex::decode(&txid_hex) {
                        if let Ok(txid_arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                            let found_tx = context
                                .lock()
                                .ok()
                                .and_then(|s| s.mempool.get(&txid_arr).cloned());
                            if let Some(tx) = found_tx {
                                let _ = out_tx.try_send(P2pMessage::Tx { tx });
                            }
                        }
                    }
                }

                P2pMessage::Tx { tx } => {
                    let txid = tx.txid();
                    match try_insert_mempool_tx(&context, tx) {
                        Ok(true) => {
                            let inv = P2pMessage::InvTx {
                                txid_hex: hex::encode(txid),
                            };
                            if let Ok(mut reg) = registry.lock() {
                                reg.seen_txs.insert(txid);
                                for (&other_id, peer) in &reg.peers {
                                    if other_id != peer_id {
                                        let _ = peer.tx.try_send(inv.clone());
                                    }
                                }
                            }
                        }
                        Ok(false) => {}
                        Err(_) => {
                            ban_score = ban_score.saturating_add(25);
                        }
                    }
                }

                P2pMessage::Handshake { .. } | P2pMessage::HandshakeAck { .. } => {
                    ban_score = ban_score.saturating_add(BAN_THRESHOLD);
                }
            }

            if ban_score >= BAN_THRESHOLD {
                break;
            }
        }

        session_alive.store(false, Ordering::SeqCst);

        if let Ok(mut reg) = registry.lock() {
            reg.peers.remove(&peer_id);
            if ban_score >= BAN_THRESHOLD {
                reg.ban_ip(peer_addr.ip());
            }
        }

        let _ = stream.shutdown(Shutdown::Both);
        drop(out_tx);
        let _ = writer_handle.join();
    });
}

/// Runs a deterministic boot-time verification of two local P2P nodes connecting.
pub fn verify_p2p_subsystem() -> Result<(), P2pError> {
    let miner = crate::crypto::QuantumKeypair::generate();
    let miner_addr = miner.address();

    let (chain_a, _genesis_a) = crate::blockchain::BlockchainState::new_genesis(
        &miner_addr,
        1_735_000_000,
        crate::blockchain::DEFAULT_INITIAL_TARGET_BITS,
    )
    .ok_or_else(|| P2pError::InvalidState("failed to construct boot probe genesis".to_string()))?;

    let chain_b = chain_a.clone();
    let ctx_a = Arc::new(Mutex::new(RpcNodeContext::new(chain_a, None)));
    let ctx_b = Arc::new(Mutex::new(RpcNodeContext::new(chain_b, None)));

    let mut node_a = P2pServer::start("127.0.0.1:0", Vec::new(), Arc::clone(&ctx_a))?;
    let mut node_b = P2pServer::start(
        "127.0.0.1:0",
        vec![node_a.local_addr().to_string()],
        Arc::clone(&ctx_b),
    )?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if node_a.peer_count() >= 1 && node_b.peer_count() >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    let connected = node_a.peer_count() >= 1 && node_b.peer_count() >= 1;
    node_b.shutdown();
    node_a.shutdown();

    if !connected {
        return Err(P2pError::ConnectFailed(
            "P2P boot probe nodes failed to establish handshake".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::{
        merkle_root_from_txids, scheduled_block_subsidy, BlockHeader, BlockchainState,
        BLOCK_VERSION_V1, DEFAULT_INITIAL_TARGET_BITS, INITIAL_BLOCK_SUBSIDY_ATOMIC,
    };
    use crate::crypto::QuantumKeypair;
    use crate::storage::NodeStorage;
    use crate::transaction::{
        build_payment, CoinbaseTransaction, SpendInput, TxOutput, COINBASE_MATURITY,
    };
    use std::fs;
    use std::path::PathBuf;

    static TEST_P2P_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct P2pTestDir(PathBuf);

    impl P2pTestDir {
        fn new() -> Self {
            let seq = TEST_P2P_DIR_SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "kovium_p2p_test_{}_{}",
                std::process::id(),
                seq
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for P2pTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mine_next_empty_block(chain: &mut BlockchainState, miner_addr: &str) -> Block {
        let next_height = chain.height + 1;
        let subsidy = scheduled_block_subsidy(next_height, chain.total_minted_atomic);
        let coinbase =
            CoinbaseTransaction::create(next_height, miner_addr.to_string(), subsidy).unwrap();
        let merkle_root = merkle_root_from_txids(&[coinbase.txid()]);
        let ts = chain.median_time_past().saturating_add(60);
        let mut block = Block {
            header: BlockHeader {
                version: BLOCK_VERSION_V1,
                height: next_height,
                prev_hash: chain.tip_hash,
                merkle_root,
                timestamp: ts,
                target_bits: chain.current_target_bits,
                nonce: 0,
            },
            coinbase,
            transactions: Vec::new(),
        };
        for nonce in 0..u64::MAX {
            block.header.nonce = nonce;
            if block.header.meets_pow_target() {
                break;
            }
        }
        chain.apply_block(&block, ts).unwrap();
        block
    }

    #[test]
    fn test_p2p_three_node_multihop_propagation() {
        let dir_a = P2pTestDir::new();
        let dir_b = P2pTestDir::new();
        let dir_c = P2pTestDir::new();
        let miner = QuantumKeypair::generate();
        let miner_addr = miner.address();

        let mut store_a = NodeStorage::<Block, BlockchainState>::open(&dir_a.0).unwrap();
        let mut store_b = NodeStorage::<Block, BlockchainState>::open(&dir_b.0).unwrap();
        let mut store_c = NodeStorage::<Block, BlockchainState>::open(&dir_c.0).unwrap();

        let (chain_a, genesis) =
            BlockchainState::new_genesis(&miner_addr, 1_735_000_000, DEFAULT_INITIAL_TARGET_BITS)
                .unwrap();
        let chain_b = chain_a.clone();
        let chain_c = chain_a.clone();

        let gen_hash_hex = hex::encode(genesis.header.hash());
        store_a
            .commit_block_and_state(0, &gen_hash_hex, &genesis, &chain_a)
            .unwrap();
        store_b
            .commit_block_and_state(0, &gen_hash_hex, &genesis, &chain_b)
            .unwrap();
        store_c
            .commit_block_and_state(0, &gen_hash_hex, &genesis, &chain_c)
            .unwrap();

        let ctx_a = Arc::new(Mutex::new(RpcNodeContext::new(chain_a, Some(store_a))));
        let ctx_b = Arc::new(Mutex::new(RpcNodeContext::new(chain_b, Some(store_b))));
        let ctx_c = Arc::new(Mutex::new(RpcNodeContext::new(chain_c, Some(store_c))));

        let mut node_a = P2pServer::start("127.0.0.1:0", Vec::new(), Arc::clone(&ctx_a)).unwrap();
        let mut node_b = P2pServer::start(
            "127.0.0.1:0",
            vec![node_a.local_addr().to_string()],
            Arc::clone(&ctx_b),
        )
        .unwrap();
        let mut node_c = P2pServer::start(
            "127.0.0.1:0",
            vec![node_b.local_addr().to_string()],
            Arc::clone(&ctx_c),
        )
        .unwrap();

        let mesh_deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < mesh_deadline {
            if node_a.peer_count() == 1 && node_b.peer_count() == 2 && node_c.peer_count() == 1 {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(node_b.peer_count(), 2);

        let block_1 = {
            let mut st_a = ctx_a.lock().unwrap();
            let state_a = &mut *st_a;
            let blk = mine_next_empty_block(&mut state_a.chain, &miner_addr);
            let h_hex = hex::encode(blk.header.hash());
            state_a
                .storage
                .as_mut()
                .unwrap()
                .commit_block_and_state(1, &h_hex, &blk, &state_a.chain)
                .unwrap();
            blk
        };
        node_a.broadcast_block(&block_1);

        let hop_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < hop_deadline {
            if ctx_c.lock().unwrap().chain.height == 1 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(ctx_c.lock().unwrap().chain.height, 1);
        assert_eq!(
            ctx_c.lock().unwrap().chain.tip_hash,
            block_1.header.hash()
        );

        node_c.shutdown();
        node_b.shutdown();
        node_a.shutdown();
    }

    #[test]
    fn test_p2p_mempool_transaction_gossip() {
        let dir_a = P2pTestDir::new();
        let dir_b = P2pTestDir::new();
        let miner = QuantumKeypair::generate();
        let recipient = QuantumKeypair::generate();
        let miner_addr = miner.address();
        let recipient_addr = recipient.address();

        let mut store_a = NodeStorage::<Block, BlockchainState>::open(&dir_a.0).unwrap();
        let mut store_b = NodeStorage::<Block, BlockchainState>::open(&dir_b.0).unwrap();

        let (mut chain_a, genesis) =
            BlockchainState::new_genesis(&miner_addr, 1_735_000_000, DEFAULT_INITIAL_TARGET_BITS)
                .unwrap();
        let chain_b = chain_a.clone();
        let gen_hash_hex = hex::encode(genesis.header.hash());
        store_a
            .commit_block_and_state(0, &gen_hash_hex, &genesis, &chain_a)
            .unwrap();
        store_b
            .commit_block_and_state(0, &gen_hash_hex, &genesis, &chain_b)
            .unwrap();

        for h in 1..=COINBASE_MATURITY {
            let blk = mine_next_empty_block(&mut chain_a, &miner_addr);
            store_a
                .commit_block_and_state(h, &hex::encode(blk.header.hash()), &blk, &chain_a)
                .unwrap();
        }

        let ctx_a = Arc::new(Mutex::new(RpcNodeContext::new(chain_a, Some(store_a))));
        let ctx_b = Arc::new(Mutex::new(RpcNodeContext::new(chain_b, Some(store_b))));

        let mut node_a = P2pServer::start("127.0.0.1:0", Vec::new(), Arc::clone(&ctx_a)).unwrap();
        let mut node_b = P2pServer::start(
            "127.0.0.1:0",
            vec![node_a.local_addr().to_string()],
            Arc::clone(&ctx_b),
        )
        .unwrap();

        let sync_deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < sync_deadline {
            if ctx_b.lock().unwrap().chain.height == COINBASE_MATURITY {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(ctx_b.lock().unwrap().chain.height, COINBASE_MATURITY);

        let genesis_op = OutPoint {
            txid: genesis.coinbase.txid(),
            vout: 0,
        };
        let fee = 10_000;
        let send_val = 50_000_000;
        let tx = build_payment(
            &miner,
            &[SpendInput {
                outpoint: genesis_op,
                amount_atomic: INITIAL_BLOCK_SUBSIDY_ATOMIC,
            }],
            vec![TxOutput::normal(&recipient_addr, send_val)],
            fee,
            &miner_addr,
        )
        .unwrap();

        let txid = tx.txid();
        assert!(try_insert_mempool_tx(&ctx_a, tx.clone()).unwrap());
        node_a.broadcast_transaction(&tx);

        let tx_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < tx_deadline {
            if ctx_b.lock().unwrap().mempool.contains_key(&txid) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(ctx_b.lock().unwrap().mempool.contains_key(&txid));

        node_b.shutdown();
        node_a.shutdown();
    }

    #[test]
    fn test_p2p_fragmented_frames_and_per_ip_slot_limit() {
        let miner = QuantumKeypair::generate();
        let (chain, _) =
            BlockchainState::new_genesis(&miner.address(), 1_735_000_000, DEFAULT_INITIAL_TARGET_BITS)
                .unwrap();
        let tip_hex = hex::encode(chain.tip_hash);
        let genesis_hex = hex::encode(chain.genesis_hash);
        let ctx = Arc::new(Mutex::new(RpcNodeContext::new(chain, None)));
        let mut server = P2pServer::start("127.0.0.1:0", Vec::new(), ctx).unwrap();
        let addr = server.local_addr();

        let mut frag_client = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        let hs_msg = P2pMessage::Handshake {
            protocol_version: P2P_PROTOCOL_VERSION,
            chain_height: 0,
            tip_hash_hex: tip_hex,
            listen_port: 0,
            user_agent: "frag-test/0.1".to_string(),
            genesis_hash_hex: genesis_hex,
        };
        let payload = serde_json::to_vec(&hs_msg).unwrap();
        let mut frame = Vec::with_capacity(8 + payload.len());
        frame.extend_from_slice(&KOVIUM_P2P_MAGIC);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);

        frag_client.write_all(&frame[..3]).unwrap();
        frag_client.flush().unwrap();
        thread::sleep(Duration::from_millis(30));
        frag_client.write_all(&frame[3..]).unwrap();
        frag_client.flush().unwrap();

        let mut ack_reader = FrameReader::new();
        let _ = frag_client.set_read_timeout(Some(Duration::from_secs(2)));
        assert!(matches!(
            ack_reader.poll_next(&mut frag_client),
            FrameReadOutcome::Message(P2pMessage::HandshakeAck { .. })
        ));
        drop(frag_client);

        let drop_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < drop_deadline {
            if server.active_inbound_slots() == 0 {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }

        let mut silent_sockets = Vec::with_capacity(MAX_INBOUND_PER_IP);
        for _ in 0..MAX_INBOUND_PER_IP {
            let s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
            silent_sockets.push(s);
        }

        let slot_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < slot_deadline {
            if server.active_inbound_slots() == MAX_INBOUND_PER_IP {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(server.active_inbound_slots(), MAX_INBOUND_PER_IP);

        let mut extra = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        let _ = extra.set_read_timeout(Some(Duration::from_secs(1)));
        let mut probe = [0u8; 8];
        assert_eq!(extra.read(&mut probe).unwrap_or(0), 0);

        drop(silent_sockets);
        server.shutdown();
    }

    #[test]
    fn test_handshake_rejects_a_different_genesis() {
        let g1 = "11".repeat(32);
        let g2 = "22".repeat(32);
        let tip = "33".repeat(32);
        assert!(validate_handshake_metadata(P2P_PROTOCOL_VERSION, &tip, "node/1", &g1, &g1).is_ok());
        assert!(validate_handshake_metadata(P2P_PROTOCOL_VERSION, &tip, "node/1", &g2, &g1).is_err());
        assert!(validate_handshake_metadata(P2P_PROTOCOL_VERSION, &tip, "node/1", "", &g1).is_err());
    }
}
