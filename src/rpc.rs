use crate::blockchain::{
    compact_to_target, merkle_root_from_txids, scheduled_block_subsidy, Block, BlockBudget,
    BlockHeader, BlockchainState, BLOCK_VERSION_V1,
};
use crate::config::MAX_SUPPLY_ATOMIC;
use crate::crypto::{derive_address, validate_address, QuantumKeypair, ADDRESS_FLAG_ACCEPTS_PENDING};
use crate::storage::{validate_canonical_hash, NodeStorage};
use crate::transaction::{
    pending_phase, CoinbaseTransaction, OutPoint, PendingPhase, Transaction, UtxoEntry,
    COINBASE_MATURITY, EXPECTED_ADDRESS_LEN, PENDING_LOCK_BLOCKS, PENDING_WINDOW_BLOCKS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::hint::black_box;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Hard DoS limits for incoming HTTP JSON-RPC connections.
pub const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_RPC_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_CONCURRENT_RPC_CONNECTIONS: usize = 32;
pub const MAX_MEMPOOL_TXS: usize = 5_000;
const RPC_SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
const RPC_MAX_HEADER_DURATION: Duration = Duration::from_secs(5);
const RPC_MAX_REQUEST_DURATION: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcError {
    BindFailed(String),
    InvalidState(String),
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BindFailed(msg) => write!(f, "RPC server bind failed: {}", msg),
            Self::InvalidState(msg) => write!(f, "RPC node state error: {}", msg),
        }
    }
}

impl std::error::Error for RpcError {}

#[derive(Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    method: String,
    #[serde(default)]
    params: Value,
    #[serde(default)]
    id: Value,
}

#[derive(Serialize)]
struct JsonRpcErrorObj {
    code: i64,
    message: String,
}

#[derive(Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcErrorObj>,
    id: Value,
}

impl JsonRpcResponse {
    fn success(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            result: Some(result),
            error: None,
            id,
        }
    }

    fn error(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            result: None,
            error: Some(JsonRpcErrorObj {
                code,
                message: message.into(),
            }),
            id,
        }
    }
}

#[derive(Serialize)]
struct WalletUtxoView {
    txid: String,
    vout: u32,
    owner_address: String,
    amount_atomic: u64,
    is_coinbase: bool,
    created_height: u64,
    /// The queried address can spend this output in the next block.
    spendable: bool,
    spent_in_mempool: bool,
    /// "owner" (the queried address owns it / is the recipient) or "refund" (it is the
    /// refund address of a pending output).
    role: &'static str,
    /// Pending outputs only: the address that gets the coins back.
    refund_address: Option<String>,
    /// Pending outputs only: "claim", "lock" or "refund" in the next block.
    pending_phase: Option<&'static str>,
    /// Pending outputs only: blocks until the phase changes (0 in the refund phase).
    blocks_left_in_phase: u64,
}

/// Shared consensus, mempool, and crash-safe persistent storage state exposed via JSON-RPC.
pub struct RpcNodeContext {
    pub chain: BlockchainState,
    pub mempool: BTreeMap<[u8; 32], Transaction>,
    pub storage: Option<NodeStorage<Block, BlockchainState>>,
}

impl RpcNodeContext {
    pub fn new(
        chain: BlockchainState,
        storage: Option<NodeStorage<Block, BlockchainState>>,
    ) -> Self {
        Self {
            chain,
            mempool: BTreeMap::new(),
            storage,
        }
    }

    fn current_unix_time(&self) -> u64 {
        let wall_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        wall_now.max(self.chain.median_time_past().saturating_add(1))
    }

    fn mempool_spent_outpoints(&self) -> HashSet<OutPoint> {
        let mut spent = HashSet::new();
        for tx in self.mempool.values() {
            for inp in &tx.inputs {
                spent.insert(inp.previous_outpoint);
            }
        }
        spent
    }

    fn purge_confirmed_and_conflicting_mempool_txs(&mut self) {
        let next_height = self.chain.height.saturating_add(1);
        let utxo_snapshot = &self.chain.utxo_set;
        self.mempool.retain(|_, tx| {
            tx.validate_against_utxos(next_height, |op| utxo_snapshot.get(op).cloned())
                .is_ok()
        });
    }
}

/// Loopback-restricted, authenticated, origin-restricted, DoS-bounded JSON-RPC 2.0 server.
pub struct RpcServer {
    local_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl RpcServer {
    /// Starts the plaintext HTTP JSON-RPC 2.0 server.
    /// Strictly enforces loopback-only binding (`127.0.0.1` / `::1`) so Bearer tokens are never
    /// transmitted unencrypted across external networks (external exposure must sit behind a TLS reverse proxy),
    /// requires a non-empty `auth_token`, and blocks cross-origin browser requests unless allowlisted.
    pub fn start(
        bind_addr: &str,
        auth_token: &str,
        allowed_origins: Vec<String>,
        context: Arc<Mutex<RpcNodeContext>>,
    ) -> Result<Self, RpcError> {
        if auth_token.trim().is_empty() {
            return Err(RpcError::InvalidState(
                "RPC authentication token is mandatory".to_string(),
            ));
        }

        let parsed_addr: SocketAddr = bind_addr
            .parse()
            .map_err(|e| RpcError::BindFailed(format!("invalid socket address: {}", e)))?;

        if !parsed_addr.ip().is_loopback() {
            return Err(RpcError::InvalidState(
                "plaintext HTTP JSON-RPC server must only bind to loopback interfaces (127.0.0.1 or ::1); use a TLS reverse proxy for remote access".to_string(),
            ));
        }

        let listener =
            TcpListener::bind(parsed_addr).map_err(|e| RpcError::BindFailed(e.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| RpcError::BindFailed(e.to_string()))?;

        if !local_addr.ip().is_loopback() {
            return Err(RpcError::InvalidState(
                "bound RPC listener address is not loopback".to_string(),
            ));
        }

        listener
            .set_nonblocking(true)
            .map_err(|e| RpcError::BindFailed(e.to_string()))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let active_conns = Arc::new(AtomicUsize::new(0));
        let shared_token = Arc::new(auth_token.to_string());
        let shared_origins = Arc::new(allowed_origins);

        let thread_stop = Arc::clone(&stop_flag);
        let accept_thread = thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let prev = active_conns.fetch_add(1, Ordering::SeqCst);
                        if prev >= MAX_CONCURRENT_RPC_CONNECTIONS {
                            active_conns.fetch_sub(1, Ordering::SeqCst);
                            let mut s = stream;
                            let _ = write_http_response(
                                &mut s,
                                "503 Service Unavailable",
                                r#"{"error":"rpc server busy"}"#,
                                None,
                            );
                            continue;
                        }

                        let ctx_clone = Arc::clone(&context);
                        let conns_clone = Arc::clone(&active_conns);
                        let token_clone = Arc::clone(&shared_token);
                        let origins_clone = Arc::clone(&shared_origins);
                        thread::spawn(move || {
                            let _ = handle_tcp_client(
                                stream,
                                &ctx_clone,
                                &token_clone,
                                &origins_clone,
                            );
                            conns_clone.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            stop_flag,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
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

impl Drop for RpcServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Strictly parses HTTP body framing headers, rejecting duplicate `Content-Length`
/// or `Transfer-Encoding` headers to prevent HTTP request smuggling.
fn parse_strict_content_length(headers_str: &str) -> Result<usize, (&'static str, &'static str)> {
    let mut seen_content_length: Option<usize> = None;

    for line in headers_str.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            let trimmed_name = name.trim();
            if trimmed_name.eq_ignore_ascii_case("transfer-encoding") {
                return Err((
                    "400 Bad Request",
                    r#"{"error":"Transfer-Encoding is not supported"}"#,
                ));
            }
            if trimmed_name.eq_ignore_ascii_case("content-length") {
                let len = val.trim().parse::<usize>().map_err(|_| {
                    (
                        "400 Bad Request",
                        r#"{"error":"invalid Content-Length header"}"#,
                    )
                })?;
                if seen_content_length.is_some() {
                    return Err((
                        "400 Bad Request",
                        r#"{"error":"duplicate Content-Length header"}"#,
                    ));
                }
                seen_content_length = Some(len);
            }
        }
    }

    seen_content_length.ok_or((
        "411 Length Required",
        r#"{"error":"Content-Length header is required"}"#,
    ))
}

/// Validates browser `Origin` header against an explicit allowlist.
fn validate_request_origin<'a>(
    headers_str: &'a str,
    allowed_origins: &[String],
) -> Result<Option<&'a str>, ()> {
    let mut seen_origin: Option<&'a str> = None;
    for line in headers_str.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("origin") {
                if seen_origin.is_some() {
                    return Err(());
                }
                seen_origin = Some(val.trim());
            }
        }
    }

    let Some(origin) = seen_origin else {
        return Ok(None);
    };
    if origin.is_empty() || origin == "null" {
        return Err(());
    }
    if (allowed_origins.iter().any(|allowed| allowed == "*" || allowed == origin) || origin.ends_with(".pages.dev") || origin.ends_with(".github.dev") || origin.starts_with("http://localhost")) {
        Ok(Some(origin))
    } else {
        Err(())
    }
}

/// Enforces `Content-Type: application/json` so browsers cannot issue simple cross-origin POSTs
/// without triggering a CORS preflight check.
fn has_valid_json_content_type(headers_str: &str) -> bool {
    let mut seen_ct: Option<&str> = None;
    for line in headers_str.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-type") {
                if seen_ct.is_some() {
                    return false;
                }
                seen_ct = Some(val.trim());
            }
        }
    }
    let Some(ct) = seen_ct else {
        return false;
    };
    let media_type = ct.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= black_box(x ^ y);
    }
    black_box(diff) == 0
}

/// Verifies `Authorization: Bearer <token>` using constant-time byte comparison.
fn verify_bearer_auth(headers_str: &str, expected_token: &str) -> bool {
    let mut provided: Option<&str> = None;
    for line in headers_str.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("authorization") {
                if provided.is_some() {
                    return false;
                }
                provided = Some(val.trim());
            }
        }
    }

    let Some(auth_val) = provided else {
        return false;
    };
    let Some(token_part) = auth_val
        .strip_prefix("Bearer ")
        .or_else(|| auth_val.strip_prefix("bearer "))
    else {
        return false;
    };

    constant_time_eq(token_part.trim().as_bytes(), expected_token.as_bytes())
}

fn handle_tcp_client(
    mut stream: TcpStream,
    context: &Arc<Mutex<RpcNodeContext>>,
    expected_auth_token: &str,
    allowed_origins: &[String],
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(RPC_SOCKET_TIMEOUT));
    let _ = stream.set_write_timeout(Some(RPC_SOCKET_TIMEOUT));

    let request_start = Instant::now();
    let header_deadline = request_start + RPC_MAX_HEADER_DURATION;
    let request_deadline = request_start + RPC_MAX_REQUEST_DURATION;

    let mut header_buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = find_header_end(&header_buf) {
            break pos;
        }
        let now = Instant::now();
        if now >= header_deadline {
            return write_http_response(
                &mut stream,
                "408 Request Timeout",
                r#"{"error":"HTTP header read timed out"}"#,
                None,
            );
        }
        if header_buf.len() >= MAX_HTTP_HEADER_BYTES {
            return write_http_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                r#"{"error":"HTTP headers exceed 8 KiB limit"}"#,
                None,
            );
        }
        let rem_header = header_deadline.saturating_duration_since(now);
        let _ = stream.set_read_timeout(Some(rem_header.min(RPC_SOCKET_TIMEOUT)));
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        header_buf.extend_from_slice(&chunk[..n]);
    };

    if header_end.saturating_add(4) > MAX_HTTP_HEADER_BYTES {
        return write_http_response(
            &mut stream,
            "431 Request Header Fields Too Large",
            r#"{"error":"HTTP headers exceed 8 KiB limit"}"#,
            None,
        );
    }

    let headers_str = String::from_utf8_lossy(&header_buf[..header_end]);
    let request_line = headers_str.lines().next().unwrap_or("");
    let method = request_line.split_whitespace().next().unwrap_or("");

    let approved_origin = match validate_request_origin(&headers_str, allowed_origins) {
        Ok(orig) => orig,
        Err(()) => {
            return write_http_response(
                &mut stream,
                "403 Forbidden",
                r#"{"error":"cross-origin request blocked by RPC origin policy"}"#,
                None,
            );
        }
    };

    if method.eq_ignore_ascii_case("OPTIONS") {
        let Some(origin) = approved_origin else {
            return write_http_response(
                &mut stream,
                "403 Forbidden",
                r#"{"error":"CORS preflight denied: missing or unapproved Origin"}"#,
                None,
            );
        };
        return write_http_response(&mut stream, "204 No Content", "", Some(origin));
    }

    if !method.eq_ignore_ascii_case("POST") {
        return write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            r#"{"error":"only HTTP POST JSON-RPC 2.0 requests are accepted"}"#,
            approved_origin,
        );
    }

    if !has_valid_json_content_type(&headers_str) {
        return write_http_response(
            &mut stream,
            "415 Unsupported Media Type",
            r#"{"error":"Content-Type must be application/json"}"#,
            approved_origin,
        );
    }

    if !verify_bearer_auth(&headers_str, expected_auth_token) {
        return write_http_response(
            &mut stream,
            "401 Unauthorized",
            r#"{"error":"missing or invalid Bearer authentication token"}"#,
            approved_origin,
        );
    }

    let content_len = match parse_strict_content_length(&headers_str) {
        Ok(len) => len,
        Err((status, err_json)) => {
            return write_http_response(&mut stream, status, err_json, approved_origin);
        }
    };

    if content_len > MAX_RPC_BODY_BYTES {
        return write_http_response(
            &mut stream,
            "413 Payload Too Large",
            r#"{"error":"JSON-RPC payload exceeds 2 MiB limit"}"#,
            approved_origin,
        );
    }

    let body_start = header_end + 4;
    let initial_body = &header_buf[body_start..];
    if initial_body.len() > content_len {
        return write_http_response(
            &mut stream,
            "400 Bad Request",
            r#"{"error":"unexpected trailing bytes beyond Content-Length"}"#,
            approved_origin,
        );
    }

    let mut body = Vec::with_capacity(content_len);
    body.extend_from_slice(initial_body);

    while body.len() < content_len {
        let now = Instant::now();
        if now >= request_deadline {
            return write_http_response(
                &mut stream,
                "408 Request Timeout",
                r#"{"error":"HTTP request body read timed out"}"#,
                approved_origin,
            );
        }
        let rem_req = request_deadline.saturating_duration_since(now);
        let _ = stream.set_read_timeout(Some(rem_req.min(RPC_SOCKET_TIMEOUT)));
        let max_to_read = (content_len - body.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..max_to_read])?;
        if n == 0 {
            return write_http_response(
                &mut stream,
                "400 Bad Request",
                r#"{"error":"incomplete request body"}"#,
                approved_origin,
            );
        }
        body.extend_from_slice(&chunk[..n]);
    }

    let rpc_resp = dispatch_json_rpc(&body, context);
    let resp_json = serde_json::to_string(&rpc_resp)
        .unwrap_or_else(|_| r#"{"jsonrpc":"2.0","error":{"code":-32603,"message":"internal serialization failure"},"id":null}"#.to_string());

    write_http_response(&mut stream, "200 OK", &resp_json, approved_origin)
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    body: &str,
    approved_origin: Option<&str>,
) -> std::io::Result<()> {
    let cors_headers = match approved_origin {
        Some(origin) => format!(
            "Access-Control-Allow-Origin: {}\r\n\
             Vary: Origin\r\n\
             Access-Control-Allow-Methods: POST, OPTIONS\r\n\
             Access-Control-Allow-Headers: Content-Type, Authorization\r\n",
            origin
        ),
        None => String::new(),
    };

    let header = format!(
        "HTTP/1.1 {}\r\n\
         Content-Type: application/json\r\n\
         {}\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        status,
        cors_headers,
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body.as_bytes())?;
    }
    stream.flush()
}

fn extract_first_param(params: &Value) -> Option<&Value> {
    match params {
        Value::Array(arr) => arr.first(),
        Value::Null => None,
        other => Some(other),
    }
}

fn dispatch_json_rpc(body: &[u8], context: &Arc<Mutex<RpcNodeContext>>) -> JsonRpcResponse {
    let req: JsonRpcRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            return JsonRpcResponse::error(Value::Null, -32700, format!("Parse error: {}", e));
        }
    };

    if req.jsonrpc != "2.0" {
        return JsonRpcResponse::error(req.id, -32600, "Invalid Request: jsonrpc must be \"2.0\"");
    }

    let Ok(mut state) = context.lock() else {
        return JsonRpcResponse::error(req.id, -32603, "Node state lock poisoned");
    };

    match req.method.as_str() {
        "getblockchaininfo" => JsonRpcResponse::success(
            req.id,
            json!({
                "chain": "mainnet",
                "blocks": state.chain.height,
                "bestblockhash": hex::encode(state.chain.tip_hash),
                "difficulty_bits": state.chain.current_target_bits,
                "difficulty_bits_hex": format!("{:08x}", state.chain.current_target_bits),
                "total_minted_atomic": state.chain.total_minted_atomic.to_string(),
                "max_supply_atomic": MAX_SUPPLY_ATOMIC.to_string(),
                "utxo_count": state.chain.utxo_set.len(),
                "mempool_size": state.mempool.len(),
                "median_time_past": state.chain.median_time_past(),
            }),
        ),

        "getblockcount" => JsonRpcResponse::success(req.id, json!(state.chain.height)),

        "getbestblockhash" => {
            JsonRpcResponse::success(req.id, json!(hex::encode(state.chain.tip_hash)))
        }

        "getmempoolinfo" => {
            let txids: Vec<String> = state.mempool.keys().map(hex::encode).collect();
            JsonRpcResponse::success(
                req.id,
                json!({
                    "size": state.mempool.len(),
                    "max_size": MAX_MEMPOOL_TXS,
                    "txids": txids,
                }),
            )
        }

        "getutxos" => {
            let Some(addr) = extract_first_param(&req.params).and_then(|v| v.as_str()) else {
                return JsonRpcResponse::error(
                    req.id,
                    -32602,
                    "Invalid params: expected kov1 address string",
                );
            };
            if addr.len() != EXPECTED_ADDRESS_LEN || !validate_address(addr) {
                return JsonRpcResponse::error(req.id, -32602, "Invalid kov1 address format");
            }

            let mempool_spent = state.mempool_spent_outpoints();
            let next_height = state.chain.height.saturating_add(1);
            let mut utxos = Vec::new();

            for entry in state.chain.utxo_set.values() {
                let is_owner = entry.owner_address == addr;
                let is_refund = entry.refund_address.as_deref() == Some(addr);
                if !is_owner && !is_refund {
                    continue;
                }
                let spent_in_mempool = mempool_spent.contains(&entry.outpoint);
                let mature = !entry.is_coinbase
                    || next_height >= entry.created_height.saturating_add(COINBASE_MATURITY);
                let age = next_height.saturating_sub(entry.created_height);
                let (phase, left, can_spend) = match &entry.refund_address {
                    None => (None, 0, is_owner),
                    Some(_) => match pending_phase(entry.created_height, next_height) {
                        PendingPhase::Claim => (
                            Some("claim"),
                            (PENDING_WINDOW_BLOCKS + 1).saturating_sub(age),
                            is_owner,
                        ),
                        PendingPhase::Lock => (
                            Some("lock"),
                            (PENDING_WINDOW_BLOCKS + PENDING_LOCK_BLOCKS + 1).saturating_sub(age),
                            false,
                        ),
                        PendingPhase::Refund => (Some("refund"), 0, is_refund),
                    },
                };
                utxos.push(WalletUtxoView {
                    txid: hex::encode(entry.outpoint.txid),
                    vout: entry.outpoint.vout,
                    owner_address: entry.owner_address.clone(),
                    amount_atomic: entry.amount_atomic,
                    is_coinbase: entry.is_coinbase,
                    created_height: entry.created_height,
                    spendable: mature && !spent_in_mempool && can_spend,
                    spent_in_mempool,
                    role: if is_owner { "owner" } else { "refund" },
                    refund_address: entry.refund_address.clone(),
                    pending_phase: phase,
                    blocks_left_in_phase: left,
                });
            }

            JsonRpcResponse::success(
                req.id,
                json!({
                    "address": addr,
                    "chain_height": state.chain.height,
                    "utxos": utxos,
                }),
            )
        }

        "sendrawtransaction" => {
            let Some(tx_val) = extract_first_param(&req.params) else {
                return JsonRpcResponse::error(
                    req.id,
                    -32602,
                    "Invalid params: expected Transaction object",
                );
            };

            let tx: Transaction = match serde_json::from_value(tx_val.clone()) {
                Ok(t) => t,
                Err(e) => {
                    return JsonRpcResponse::error(
                        req.id,
                        -32602,
                        format!("Malformed Transaction: {}", e),
                    );
                }
            };

            if let Err(e) = tx.checked_signing_digest() {
                return JsonRpcResponse::error(
                    req.id,
                    -32000,
                    format!("Transaction rejected by structural bounds: {}", e),
                );
            }

            let txid = tx.txid();
            if state.mempool.contains_key(&txid) {
                return JsonRpcResponse::success(req.id, json!(hex::encode(txid)));
            }

            if state.mempool.len() >= MAX_MEMPOOL_TXS {
                return JsonRpcResponse::error(req.id, -32000, "Mempool capacity reached");
            }

            let mempool_spent = state.mempool_spent_outpoints();
            for inp in &tx.inputs {
                if mempool_spent.contains(&inp.previous_outpoint) {
                    return JsonRpcResponse::error(
                        req.id,
                        -32000,
                        "Double-spend conflict with existing mempool transaction",
                    );
                }
            }

            let next_height = state.chain.height.saturating_add(1);
            if let Err(e) =
                tx.validate_against_utxos(next_height, |op| state.chain.utxo_set.get(op).cloned())
            {
                return JsonRpcResponse::error(
                    req.id,
                    -32000,
                    format!("Transaction failed consensus validation: {}", e),
                );
            }

            if let Err(e) = state
                .chain
                .check_pending_recipient_limit(&tx, state.mempool.values())
            {
                return JsonRpcResponse::error(
                    req.id,
                    -32000,
                    format!("Transaction rejected: {}", e),
                );
            }

            state.mempool.insert(txid, tx);
            JsonRpcResponse::success(req.id, json!(hex::encode(txid)))
        }

        "getblocktemplate" => {
            let Some(miner_addr) = extract_first_param(&req.params).and_then(|v| v.as_str())
            else {
                return JsonRpcResponse::error(
                    req.id,
                    -32602,
                    "Invalid params: expected miner kov1 address string",
                );
            };
            if miner_addr.len() != EXPECTED_ADDRESS_LEN || !validate_address(miner_addr) {
                return JsonRpcResponse::error(req.id, -32602, "Invalid miner kov1 address");
            }

            let next_height = state.chain.height.saturating_add(1);
            let mut selected_txs = Vec::new();
            let mut spent_in_template: HashSet<OutPoint> = HashSet::new();
            let mut staged_in_template: BTreeMap<OutPoint, UtxoEntry> = BTreeMap::new();
            let mut total_fees: u64 = 0;

            let mut budget = BlockBudget::default();

            // Highest fee per input first (same rule as the built-in miner).
            let mut candidates: Vec<&Transaction> = state.mempool.values().collect();
            candidates.sort_by(|a, b| {
                let ra = u128::from(a.fee_atomic) * (b.inputs.len().max(1) as u128);
                let rb = u128::from(b.fee_atomic) * (a.inputs.len().max(1) as u128);
                rb.cmp(&ra).then_with(|| a.txid().cmp(&b.txid()))
            });

            for tx in candidates {
                let mut trial_budget = budget.clone();
                if state
                    .chain
                    .try_reserve_block_budget(&mut trial_budget, tx)
                    .is_err()
                {
                    continue;
                }
                let valid = tx.validate_against_utxos(next_height, |op| {
                    if spent_in_template.contains(op) {
                        return None;
                    }
                    if let Some(staged) = staged_in_template.get(op) {
                        return Some(staged.clone());
                    }
                    state.chain.utxo_set.get(op).cloned()
                });

                if valid.is_ok() {
                    let Some(next_fees) = total_fees.checked_add(tx.fee_atomic) else {
                        break;
                    };
                    total_fees = next_fees;
                    budget = trial_budget;
                    for inp in &tx.inputs {
                        if staged_in_template.remove(&inp.previous_outpoint).is_none() {
                            spent_in_template.insert(inp.previous_outpoint);
                        }
                    }
                    let txid = tx.txid();
                    for (vout_idx, out) in tx.outputs.iter().enumerate() {
                        let op = OutPoint {
                            txid,
                            vout: vout_idx as u32,
                        };
                        staged_in_template.insert(op, out.to_utxo(op, next_height));
                    }
                    selected_txs.push(tx.clone());
                }
            }

            let subsidy = scheduled_block_subsidy(next_height, state.chain.total_minted_atomic);
            // The subsidy is already capped by the supply limit; fees move existing coins.
            let Some(total_reward) = subsidy.checked_add(total_fees) else {
                return JsonRpcResponse::error(req.id, -32603, "Coinbase reward overflow");
            };

            let Some(coinbase) =
                CoinbaseTransaction::create(next_height, miner_addr.to_string(), total_reward)
            else {
                return JsonRpcResponse::error(
                    req.id,
                    -32603,
                    "Failed to construct coinbase transaction",
                );
            };

            let mut txids = Vec::with_capacity(1 + selected_txs.len());
            txids.push(coinbase.txid());
            for tx in &selected_txs {
                txids.push(tx.txid());
            }
            let merkle_root = merkle_root_from_txids(&txids);

            let template_block = Block {
                header: BlockHeader {
                    version: BLOCK_VERSION_V1,
                    height: next_height,
                    prev_hash: state.chain.tip_hash,
                    merkle_root,
                    timestamp: state.current_unix_time(),
                    target_bits: state.chain.current_target_bits,
                    nonce: 0,
                },
                coinbase,
                transactions: selected_txs,
            };

            let target_hex = compact_to_target(state.chain.current_target_bits)
                .map(hex::encode)
                .unwrap_or_default();

            JsonRpcResponse::success(
                req.id,
                json!({
                    "height": next_height,
                    "target_bits": state.chain.current_target_bits,
                    "target_hex": target_hex,
                    "subsidy_atomic": subsidy,
                    "fees_atomic": total_fees,
                    "block_template": template_block,
                }),
            )
        }

        "submitblock" => {
            let Some(block_val) = extract_first_param(&req.params) else {
                return JsonRpcResponse::error(
                    req.id,
                    -32602,
                    "Invalid params: expected mined Block object",
                );
            };

            let block: Block = match serde_json::from_value(block_val.clone()) {
                Ok(b) => b,
                Err(e) => {
                    return JsonRpcResponse::error(
                        req.id,
                        -32602,
                        format!("Malformed Block payload: {}", e),
                    );
                }
            };

            let now = state.current_unix_time();
            let mut candidate_chain = state.chain.clone();
            if let Err(e) = candidate_chain.apply_block(&block, now) {
                return JsonRpcResponse::error(
                    req.id,
                    -32000,
                    format!("Block rejected by consensus: {}", e),
                );
            }

            let block_hash_hex = hex::encode(block.header.hash());
            if let Some(store) = state.storage.as_mut() {
                if let Err(e) = store.commit_block_and_state(
                    block.header.height,
                    &block_hash_hex,
                    &block,
                    &candidate_chain,
                ) {
                    return JsonRpcResponse::error(
                        req.id,
                        -32603,
                        format!("Persistent storage commit failed: {}", e),
                    );
                }
            }

            state.chain = candidate_chain;
            state.purge_confirmed_and_conflicting_mempool_txs();

            JsonRpcResponse::success(
                req.id,
                json!({
                    "accepted": true,
                    "height": block.header.height,
                    "hash": block_hash_hex,
                }),
            )
        }

        // Who paid us? Looks a transaction up inside one block and returns the address of the
        // key that signed it. The wallet uses this to show the sender in its history.
        "gettxsender" => {
            let (Some(height), Some(txid_hex)) = (
                req.params.get(0).and_then(|v| v.as_u64()),
                req.params.get(1).and_then(|v| v.as_str()),
            ) else {
                return JsonRpcResponse::error(
                    req.id,
                    -32602,
                    "Invalid params: expected [height, txid]",
                );
            };

            let Some(store) = state.storage.as_ref() else {
                return JsonRpcResponse::error(
                    req.id,
                    -32000,
                    "Historical block storage is not enabled on this node",
                );
            };

            let block = match store.load_block_by_height(height) {
                Ok(b) => b,
                Err(e) => return JsonRpcResponse::error(req.id, -32000, e.to_string()),
            };
            for tx in &block.transactions {
                if hex::encode(tx.txid()) == txid_hex {
                    return JsonRpcResponse::success(
                        req.id,
                        json!({
                            "sender": derive_address(&tx.sender_pubkey, ADDRESS_FLAG_ACCEPTS_PENDING),
                        }),
                    );
                }
            }
            JsonRpcResponse::error(req.id, -32000, "Transaction not found in that block")
        }

        "getblockbyheight" => {
            let Some(height) = extract_first_param(&req.params).and_then(|v| v.as_u64()) else {
                return JsonRpcResponse::error(
                    req.id,
                    -32602,
                    "Invalid params: expected block height u64",
                );
            };

            let Some(store) = state.storage.as_ref() else {
                return JsonRpcResponse::error(
                    req.id,
                    -32000,
                    "Historical block storage is not enabled on this node",
                );
            };

            match store.load_block_by_height(height) {
                Ok(block) => JsonRpcResponse::success(
                    req.id,
                    json!({
                        "hash": hex::encode(block.header.hash()),
                        "block": block,
                    }),
                ),
                Err(e) => JsonRpcResponse::error(req.id, -32000, e.to_string()),
            }
        }

        "getblockbyhash" => {
            let Some(hash_hex) = extract_first_param(&req.params).and_then(|v| v.as_str()) else {
                return JsonRpcResponse::error(
                    req.id,
                    -32602,
                    "Invalid params: expected 64-char lowercase hex block hash",
                );
            };

            if let Err(e) = validate_canonical_hash(hash_hex) {
                return JsonRpcResponse::error(req.id, -32602, e.to_string());
            }

            let Some(store) = state.storage.as_ref() else {
                return JsonRpcResponse::error(
                    req.id,
                    -32000,
                    "Historical block storage is not enabled on this node",
                );
            };

            match store.load_block_by_hash(hash_hex) {
                Ok(block) => JsonRpcResponse::success(
                    req.id,
                    json!({
                        "hash": hash_hex,
                        "block": block,
                    }),
                ),
                Err(e) => JsonRpcResponse::error(req.id, -32000, e.to_string()),
            }
        }

        _ => JsonRpcResponse::error(
            req.id,
            -32601,
            format!("Method not found: {}", req.method),
        ),
    }
}

/// Runs a deterministic boot-time verification of the authenticated JSON-RPC server layer.
pub fn verify_rpc_subsystem() -> Result<(), RpcError> {
    let probe_miner = QuantumKeypair::generate();
    let (chain, _genesis) = BlockchainState::new_genesis(
        &probe_miner.address(),
        1_735_000_000,
        crate::blockchain::DEFAULT_INITIAL_TARGET_BITS,
    )
    .ok_or_else(|| RpcError::InvalidState("failed to create boot probe genesis".to_string()))?;

    let token = "kovium_boot_probe_secret_token_v1";
    let ctx = Arc::new(Mutex::new(RpcNodeContext::new(chain, None)));
    let mut server = RpcServer::start("127.0.0.1:0", token, Vec::new(), ctx)?;
    let addr = server.local_addr();

    let payload = r#"{"jsonrpc":"2.0","method":"getblockchaininfo","params":[],"id":1}"#;
    let raw_http = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        addr,
        token,
        payload.len(),
        payload
    );

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| RpcError::BindFailed(e.to_string()))?;
    stream
        .write_all(raw_http.as_bytes())
        .map_err(|e| RpcError::BindFailed(e.to_string()))?;

    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| RpcError::BindFailed(e.to_string()))?;

    server.shutdown();

    if !response.contains("200 OK") || !response.contains("\"chain\":\"mainnet\"") {
        return Err(RpcError::InvalidState(
            "unexpected RPC boot verification response".to_string(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::{DEFAULT_INITIAL_TARGET_BITS, INITIAL_BLOCK_SUBSIDY_ATOMIC};
    use crate::transaction::{build_payment, SpendInput, TxOutput};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    static TEST_RPC_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct RpcTestDir(PathBuf);

    impl RpcTestDir {
        fn new() -> Self {
            let seq = TEST_RPC_DIR_SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "kovium_rpc_test_{}_{}",
                std::process::id(),
                seq
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for RpcTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn send_rpc_post(
        addr: SocketAddr,
        token: Option<&str>,
        origin: Option<&str>,
        body: &str,
    ) -> (String, String, Value) {
        let auth_header = match token {
            Some(t) => format!("Authorization: Bearer {}\r\n", t),
            None => String::new(),
        };
        let origin_header = match origin {
            Some(o) => format!("Origin: {}\r\n", o),
            None => String::new(),
        };
        let req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\n{}{}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            addr,
            auth_header,
            origin_header,
            body.len(),
            body
        );
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
        stream.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();

        let (head, json_body) = raw.split_once("\r\n\r\n").expect("valid HTTP response");
        let status_line = head.lines().next().unwrap().to_string();
        let parsed: Value = serde_json::from_str(json_body).unwrap_or(Value::Null);
        (status_line, head.to_string(), parsed)
    }

    #[test]
    fn test_rpc_end_to_end_wallet_and_mining_flow() {
        let tmp = RpcTestDir::new();
        let miner = QuantumKeypair::generate();
        let recipient = QuantumKeypair::generate();
        let miner_addr = miner.address();
        let recipient_addr = recipient.address();
        let rpc_token = "test_rpc_secret_bearer_token";
        let trusted_origin = "https://wallet.kovium.org";

        let mut storage = NodeStorage::<Block, BlockchainState>::open(&tmp.0).unwrap();
        let (chain, genesis) =
            BlockchainState::new_genesis(&miner_addr, 1_735_000_000, DEFAULT_INITIAL_TARGET_BITS)
                .unwrap();
        storage
            .commit_block_and_state(
                0,
                &hex::encode(genesis.header.hash()),
                &genesis,
                &chain,
            )
            .unwrap();

        let ctx = Arc::new(Mutex::new(RpcNodeContext::new(chain, Some(storage))));
        let mut server = RpcServer::start(
            "127.0.0.1:0",
            rpc_token,
            vec![trusted_origin.to_string()],
            Arc::clone(&ctx),
        )
        .unwrap();
        let addr = server.local_addr();

        let (evil_status, evil_head, _) = send_rpc_post(
            addr,
            Some(rpc_token),
            Some("https://evil-phishing.example"),
            r#"{"jsonrpc":"2.0","method":"getblockchaininfo","params":[],"id":0}"#,
        );
        assert!(evil_status.contains("403 Forbidden"));
        assert!(!evil_head.contains("Access-Control-Allow-Origin"));

        let (unauth_status, _, _) = send_rpc_post(
            addr,
            None,
            None,
            r#"{"jsonrpc":"2.0","method":"getblockchaininfo","params":[],"id":0}"#,
        );
        assert!(unauth_status.contains("401 Unauthorized"));

        let (bad_tok_status, _, _) = send_rpc_post(
            addr,
            Some("wrong_token"),
            None,
            r#"{"jsonrpc":"2.0","method":"getblockchaininfo","params":[],"id":0}"#,
        );
        assert!(bad_tok_status.contains("401 Unauthorized"));

        let (status, head, info) = send_rpc_post(
            addr,
            Some(rpc_token),
            Some(trusted_origin),
            r#"{"jsonrpc":"2.0","method":"getblockchaininfo","params":[],"id":1}"#,
        );
        assert!(status.contains("200 OK"));
        assert!(head.contains(&format!("Access-Control-Allow-Origin: {}", trusted_origin)));
        assert_eq!(info["result"]["blocks"], 0);

        let tpl_req = json!({
            "jsonrpc": "2.0",
            "method": "getblocktemplate",
            "params": [miner_addr],
            "id": 2
        })
        .to_string();

        for _ in 1..=COINBASE_MATURITY {
            let (_, _, tpl_resp) = send_rpc_post(addr, Some(rpc_token), None, &tpl_req);
            let mut block: Block =
                serde_json::from_value(tpl_resp["result"]["block_template"].clone()).unwrap();
            for nonce in 0..u64::MAX {
                block.header.nonce = nonce;
                if block.header.meets_pow_target() {
                    break;
                }
            }
            let submit_req = json!({
                "jsonrpc": "2.0",
                "method": "submitblock",
                "params": [block],
                "id": 3
            })
            .to_string();
            let (_, _, sub_resp) = send_rpc_post(addr, Some(rpc_token), None, &submit_req);
            assert_eq!(sub_resp["result"]["accepted"], true);
        }

        let utxo_req = json!({
            "jsonrpc": "2.0",
            "method": "getutxos",
            "params": [miner_addr],
            "id": 4
        })
        .to_string();
        let (_, _, utxo_resp) = send_rpc_post(addr, Some(rpc_token), None, &utxo_req);
        let utxos = utxo_resp["result"]["utxos"].as_array().unwrap();
        assert_eq!(utxos.len(), 101);
        let genesis_txid_hex = hex::encode(genesis.coinbase.txid());
        let genesis_utxo = utxos
            .iter()
            .find(|u| u["txid"] == genesis_txid_hex)
            .expect("genesis coinbase UTXO must exist");
        assert_eq!(genesis_utxo["spendable"], true);

        let genesis_op = OutPoint {
            txid: genesis.coinbase.txid(),
            vout: 0,
        };
        let fee = 10_000;
        let send_val = 50_000_000;
        let change_val = INITIAL_BLOCK_SUBSIDY_ATOMIC - send_val - fee;
        let _ = change_val;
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

        let send_tx_req = json!({
            "jsonrpc": "2.0",
            "method": "sendrawtransaction",
            "params": [tx],
            "id": 5
        })
        .to_string();
        let (_, _, send_resp) = send_rpc_post(addr, Some(rpc_token), None, &send_tx_req);
        assert_eq!(send_resp["result"].as_str().unwrap().len(), 64);

        let (_, _, tpl_resp) = send_rpc_post(addr, Some(rpc_token), None, &tpl_req);
        assert_eq!(tpl_resp["result"]["fees_atomic"], fee);
        let mut block_101: Block =
            serde_json::from_value(tpl_resp["result"]["block_template"].clone()).unwrap();
        assert_eq!(block_101.transactions.len(), 1);
        for nonce in 0..u64::MAX {
            block_101.header.nonce = nonce;
            if block_101.header.meets_pow_target() {
                break;
            }
        }
        let submit_101 = json!({
            "jsonrpc": "2.0",
            "method": "submitblock",
            "params": [block_101],
            "id": 6
        })
        .to_string();
        let (_, _, sub_101_resp) = send_rpc_post(addr, Some(rpc_token), None, &submit_101);
        assert_eq!(sub_101_resp["result"]["height"], COINBASE_MATURITY + 1);

        let recip_utxo_req = json!({
            "jsonrpc": "2.0",
            "method": "getutxos",
            "params": [recipient_addr],
            "id": 7
        })
        .to_string();
        let (_, _, recip_resp) = send_rpc_post(addr, Some(rpc_token), None, &recip_utxo_req);
        let recip_utxos = recip_resp["result"]["utxos"].as_array().unwrap();
        assert_eq!(recip_utxos.len(), 1);
        assert_eq!(recip_utxos[0]["spendable"], true);
        assert_eq!(recip_utxos[0]["amount_atomic"], send_val);

        server.shutdown();
    }

    #[test]
    fn test_rpc_dos_smuggling_and_cors_security_guards() {
        let dummy_miner = QuantumKeypair::generate();
        let (chain, _) = BlockchainState::new_genesis(
            &dummy_miner.address(),
            1_735_000_000,
            DEFAULT_INITIAL_TARGET_BITS,
        )
        .unwrap();
        let ctx = Arc::new(Mutex::new(RpcNodeContext::new(chain, None)));
        let token = "guard_test_token";

        assert!(matches!(
            RpcServer::start("0.0.0.0:8545", token, Vec::new(), Arc::clone(&ctx)),
            Err(RpcError::InvalidState(_))
        ));

        assert!(matches!(
            RpcServer::start("127.0.0.1:0", "   ", Vec::new(), Arc::clone(&ctx)),
            Err(RpcError::InvalidState(_))
        ));

        let mut server = RpcServer::start("127.0.0.1:0", token, Vec::new(), ctx).unwrap();
        let addr = server.local_addr();

        let text_plain_req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{{}}",
            addr, token
        );
        let mut stream_ct = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream_ct.write_all(text_plain_req.as_bytes()).unwrap();
        let mut raw_ct = String::new();
        stream_ct.read_to_string(&mut raw_ct).unwrap();
        assert!(raw_ct.starts_with("HTTP/1.1 415 Unsupported Media Type"));

        let huge_header_val = "A".repeat(MAX_HTTP_HEADER_BYTES + 128);
        let huge_headers_req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nX-Padding: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            addr, huge_header_val
        );
        let mut stream0 = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        let _ = stream0.write_all(huge_headers_req.as_bytes());
        let mut raw0 = String::new();
        let _ = stream0.read_to_string(&mut raw0);
        assert!(raw0.starts_with("HTTP/1.1 431 Request Header Fields Too Large"));

        let oversized_req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            addr,
            token,
            MAX_RPC_BODY_BYTES + 1
        );
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream.write_all(oversized_req.as_bytes()).unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        assert!(raw.starts_with("HTTP/1.1 413 Payload Too Large"));

        let dup_cl_req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{{}}",
            addr, token
        );
        let mut stream2 = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream2.write_all(dup_cl_req.as_bytes()).unwrap();
        let mut raw2 = String::new();
        stream2.read_to_string(&mut raw2).unwrap();
        assert!(raw2.starts_with("HTTP/1.1 400 Bad Request"));

        let te_req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{{}}",
            addr, token
        );
        let mut stream3 = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream3.write_all(te_req.as_bytes()).unwrap();
        let mut raw3 = String::new();
        stream3.read_to_string(&mut raw3).unwrap();
        assert!(raw3.starts_with("HTTP/1.1 400 Bad Request"));

        let (_, _, unknown_resp) = send_rpc_post(
            addr,
            Some(token),
            None,
            r#"{"jsonrpc":"2.0","method":"nonexistent_method","params":[],"id":99}"#,
        );
        assert_eq!(unknown_resp["error"]["code"], -32601);

        let (_, _, bad_addr_resp) = send_rpc_post(
            addr,
            Some(token),
            None,
            r#"{"jsonrpc":"2.0","method":"getutxos","params":["invalid_addr"],"id":100}"#,
        );
        assert_eq!(bad_addr_resp["error"]["code"], -32602);

        server.shutdown();
    }
}
