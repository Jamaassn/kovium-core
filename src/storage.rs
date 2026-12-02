use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
#[cfg(any(windows, all(unix, not(target_os = "linux"))))]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const STORAGE_MAGIC: [u8; 8] = *b"KOVDB_V1";
const DOMAIN_STORAGE_BLOCK_V1: &[u8] = b"KOVIUM_STORAGE_BLOCK_V1";
const DOMAIN_STORAGE_STATE_V1: &[u8] = b"KOVIUM_STORAGE_STATE_V1";
const DOMAIN_STORAGE_INDEX_V1: &[u8] = b"KOVIUM_STORAGE_INDEX_V1";

/// A full copy of the chain state is written only every this many blocks. The small tip marker
/// (height + hash) is written after every block. The node rebuilds its state by replaying the
/// blocks at start-up, so the snapshot is only a convenience.
pub const STATE_SNAPSHOT_INTERVAL: u64 = 500;

/// One record of the append-only hash index: 32 bytes hash + 8 bytes height + 8 bytes check.
const INDEX_RECORD_LEN: usize = 48;

/// Maximum allowed size for a single serialized storage record (16 MiB) to prevent memory DoS.
pub const MAX_STORAGE_RECORD_BYTES: u64 = 16 * 1024 * 1024;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);
static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);
static LOCK_TOKEN_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    IoError(String),
    SerializationError(String),
    DatabaseLocked,
    CorruptedMagicBytes,
    ChecksumMismatch,
    ChainContinuityBroken { height: u64, reason: String },
    InvalidBlockHash(String),
    InvalidHeightSequence { expected: u64, got: u64 },
    RecordTooLarge { size: u64, max: u64 },
    BlockNotFound,
    StateNotFound,
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageError::IoError(msg) => write!(f, "storage I/O error: {}", msg),
            StorageError::SerializationError(msg) => {
                write!(f, "storage serialization error: {}", msg)
            }
            StorageError::DatabaseLocked => {
                write!(
                    f,
                    "storage directory is already locked by an active node instance"
                )
            }
            StorageError::CorruptedMagicBytes => write!(f, "invalid storage envelope magic bytes"),
            StorageError::ChecksumMismatch => {
                write!(f, "storage Sha3-256 integrity checksum mismatch")
            }
            StorageError::ChainContinuityBroken { height, reason } => write!(
                f,
                "chain continuity broken at height {}: {}",
                height, reason
            ),
            StorageError::InvalidBlockHash(msg) => write!(f, "invalid block hash: {}", msg),
            StorageError::InvalidHeightSequence { expected, got } => write!(
                f,
                "non-sequential block height: expected {}, got {}",
                expected, got
            ),
            StorageError::RecordTooLarge { size, max } => write!(
                f,
                "storage record size {} bytes exceeds maximum {} bytes",
                size, max
            ),
            StorageError::BlockNotFound => write!(f, "requested block not found in storage"),
            StorageError::StateNotFound => write!(f, "chain state snapshot not found in storage"),
        }
    }
}

impl std::error::Error for StorageError {}

// On-disk record layout (raw bytes, NOT JSON-escaped):
//   [8 bytes magic][4 bytes header length, big-endian][small JSON header][raw payload]
// The payload (block / state / index JSON) is stored as-is. Earlier versions wrapped it in a
// JSON array of numbers, which made every byte cost about 3.5 bytes on disk.

#[derive(Serialize, Deserialize)]
struct BlockEnvelope {
    height: u64,
    block_hash: String,
    checksum: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct StateEnvelope {
    tip_height: u64,
    tip_hash: String,
    checksum: [u8; 32],
}

fn encode_frame(header: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(STORAGE_MAGIC.len() + 4 + header.len() + payload.len());
    out.extend_from_slice(&STORAGE_MAGIC);
    out.extend_from_slice(&(header.len() as u32).to_be_bytes());
    out.extend_from_slice(header);
    out.extend_from_slice(payload);
    out
}

/// Splits a record into (header bytes, payload bytes), checking the magic and the lengths.
fn decode_frame(raw: &[u8]) -> Result<(&[u8], &[u8]), StorageError> {
    let magic_len = STORAGE_MAGIC.len();
    if raw.len() < magic_len + 4 || raw[..magic_len] != STORAGE_MAGIC {
        return Err(StorageError::CorruptedMagicBytes);
    }
    let header_len = u32::from_be_bytes([
        raw[magic_len],
        raw[magic_len + 1],
        raw[magic_len + 2],
        raw[magic_len + 3],
    ]) as usize;
    let header_start = magic_len + 4;
    let header_end = header_start
        .checked_add(header_len)
        .ok_or(StorageError::ChecksumMismatch)?;
    if header_end > raw.len() {
        return Err(StorageError::ChecksumMismatch);
    }
    Ok((&raw[header_start..header_end], &raw[header_end..]))
}

/// Validates that a block hash is strictly 64 lowercase hexadecimal characters,
/// preventing hash-case aliasing and filesystem path traversal.
pub fn validate_canonical_hash(hash_hex: &str) -> Result<(), StorageError> {
    if hash_hex.len() != 64 {
        return Err(StorageError::InvalidBlockHash(format!(
            "expected 64 hex characters, got {}",
            hash_hex.len()
        )));
    }
    if !hash_hex
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(StorageError::InvalidBlockHash(
            "block hash must contain only lowercase hexadecimal digits".to_string(),
        ));
    }
    Ok(())
}

fn compute_block_checksum(height: u64, block_hash: &str, payload_json: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_STORAGE_BLOCK_V1);
    hasher.update(height.to_be_bytes());
    hasher.update((block_hash.len() as u64).to_be_bytes());
    hasher.update(block_hash.as_bytes());
    hasher.update((payload_json.len() as u64).to_be_bytes());
    hasher.update(payload_json);
    hasher.finalize().into()
}

fn compute_state_checksum(tip_height: u64, tip_hash: &str, state_json: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_STORAGE_STATE_V1);
    hasher.update(tip_height.to_be_bytes());
    hasher.update((tip_hash.len() as u64).to_be_bytes());
    hasher.update(tip_hash.as_bytes());
    hasher.update((state_json.len() as u64).to_be_bytes());
    hasher.update(state_json);
    hasher.finalize().into()
}

fn compute_index_record_check(hash: &[u8], height: u64) -> [u8; 8] {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_STORAGE_INDEX_V1);
    hasher.update(hash);
    hasher.update(height.to_be_bytes());
    let full: [u8; 32] = hasher.finalize().into();
    let mut out = [0u8; 8];
    out.copy_from_slice(&full[..8]);
    out
}

fn encode_index_record(
    block_hash: &str,
    height: u64,
) -> Result<[u8; INDEX_RECORD_LEN], StorageError> {
    validate_canonical_hash(block_hash)?;
    let raw = hex::decode(block_hash)
        .map_err(|_| StorageError::InvalidBlockHash("not valid hex".to_string()))?;
    if raw.len() != 32 {
        return Err(StorageError::InvalidBlockHash("wrong length".to_string()));
    }
    let mut rec = [0u8; INDEX_RECORD_LEN];
    rec[..32].copy_from_slice(&raw);
    rec[32..40].copy_from_slice(&height.to_be_bytes());
    rec[40..48].copy_from_slice(&compute_index_record_check(&raw, height));
    Ok(rec)
}

/// Flushes directory metadata entries to stable storage on Unix/POSIX systems.
/// On Windows, `File::sync_all` (`FlushFileBuffers`) flushes file contents and metadata;
/// directory handles cannot be flushed via `FlushFileBuffers` without backup privileges.
fn sync_directory(dir: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        let d = File::open(dir).map_err(|e| StorageError::IoError(e.to_string()))?;
        d.sync_all()
            .map_err(|e| StorageError::IoError(e.to_string()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Atomically replaces `target_path` with `tmp_path` via `std::fs::rename`
/// (POSIX `rename(2)` on Unix; `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING` on Windows).
fn atomic_replace_file(tmp_path: &Path, target_path: &Path) -> Result<(), StorageError> {
    #[cfg(not(windows))]
    {
        fs::rename(tmp_path, target_path).map_err(|e| StorageError::IoError(e.to_string()))
    }

    #[cfg(windows)]
    {
        let mut last_err = None;
        for attempt in 0..4 {
            match fs::rename(tmp_path, target_path) {
                Ok(()) => return Ok(()),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                    ) =>
                {
                    if let Ok(meta) = fs::metadata(target_path) {
                        let mut perms = meta.permissions();
                        if perms.readonly() {
                            perms.set_readonly(false);
                            let _ = fs::set_permissions(target_path, perms);
                        }
                    }
                    last_err = Some(e);
                    if attempt < 3 {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                }
                Err(e) => return Err(StorageError::IoError(e.to_string())),
            }
        }
        Err(StorageError::IoError(
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "windows atomic file replacement failed".to_string()),
        ))
    }
}

/// Atomically writes `data` to `target_path` via a unique fsync'd temporary file followed by
/// cross-platform atomic file replacement and Unix directory `fsync`.
fn atomic_write_bytes(target_path: &Path, data: &[u8]) -> Result<(), StorageError> {
    if (data.len() as u64) > MAX_STORAGE_RECORD_BYTES {
        return Err(StorageError::RecordTooLarge {
            size: data.len() as u64,
            max: MAX_STORAGE_RECORD_BYTES,
        });
    }

    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent).map_err(|e| StorageError::IoError(e.to_string()))?;
    }

    let pid = std::process::id();
    let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::SeqCst);
    let mut tmp_os = target_path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}.{}", pid, seq));
    let tmp_path = PathBuf::from(tmp_os);

    {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| StorageError::IoError(e.to_string()))?;

        file.write_all(data)
            .map_err(|e| StorageError::IoError(e.to_string()))?;
        file.sync_all()
            .map_err(|e| StorageError::IoError(e.to_string()))?;
    }

    if let Err(e) = atomic_replace_file(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Some(parent) = target_path.parent() {
        sync_directory(parent)?;
    }

    Ok(())
}

/// Reads a file using a hard kernel-level `Read::take(MAX_STORAGE_RECORD_BYTES + 1)` cap
/// so memory usage remains strictly bounded even if the file grows while being read.
fn read_bounded_file(path: &Path) -> Result<Vec<u8>, StorageError> {
    let meta = fs::metadata(path).map_err(|e| StorageError::IoError(e.to_string()))?;
    if meta.len() > MAX_STORAGE_RECORD_BYTES {
        return Err(StorageError::RecordTooLarge {
            size: meta.len(),
            max: MAX_STORAGE_RECORD_BYTES,
        });
    }

    let file = File::open(path).map_err(|e| StorageError::IoError(e.to_string()))?;
    let initial_cap = meta.len().min(MAX_STORAGE_RECORD_BYTES) as usize;
    let mut buf = Vec::with_capacity(initial_cap);

    file.take(MAX_STORAGE_RECORD_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| StorageError::IoError(e.to_string()))?;

    if (buf.len() as u64) > MAX_STORAGE_RECORD_BYTES {
        return Err(StorageError::RecordTooLarge {
            size: buf.len() as u64,
            max: MAX_STORAGE_RECORD_BYTES,
        });
    }

    Ok(buf)
}

fn cleanup_stale_temp_files(dir: &Path) -> Result<(), StorageError> {
    if !dir.exists() {
        return Ok(());
    }
    let mut removed_any = false;
    let entries = fs::read_dir(dir).map_err(|e| StorageError::IoError(e.to_string()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| StorageError::IoError(e.to_string()))?;
        let path = entry.path();
        if path.is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name.ends_with(".tmp") || name.contains(".tmp.") {
                    fs::remove_file(&path).map_err(|e| StorageError::IoError(e.to_string()))?;
                    removed_any = true;
                }
            }
        }
    }
    if removed_any {
        sync_directory(dir)?;
    }
    Ok(())
}

fn parse_artifact_dir_pid(dir_name: &str) -> Option<u32> {
    let rest = dir_name
        .strip_prefix("LOCK.stage.")
        .or_else(|| dir_name.strip_prefix("LOCK.grave."))
        .or_else(|| dir_name.strip_prefix("LOCK.release."))?;
    let pid_str = rest.split('.').next()?;
    pid_str.parse::<u32>().ok()
}

/// Cleans up orphaned lock staging/grave directories ONLY when the owning PID encoded in the
/// directory name is verified dead, never interfering with an active concurrent process.
fn cleanup_orphaned_lock_artifacts(root: &Path) -> Result<(), StorageError> {
    if !root.exists() {
        return Ok(());
    }
    let mut removed_any = false;
    let entries = fs::read_dir(root).map_err(|e| StorageError::IoError(e.to_string()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| StorageError::IoError(e.to_string()))?;
        let path = entry.path();
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if let Some(dir_pid) = parse_artifact_dir_pid(name) {
                    if is_pid_alive(dir_pid) {
                        continue;
                    }
                    let token_alive = read_lock_dir_token(&path)
                        .and_then(|t| parse_token_pid(&t))
                        .map(is_pid_alive)
                        .unwrap_or(false);
                    if !token_alive {
                        let _ = fs::remove_file(path.join("owner"));
                        if fs::remove_dir(&path).is_ok() {
                            removed_any = true;
                        }
                    }
                }
            }
        }
    }
    if removed_any {
        sync_directory(root)?;
    }
    Ok(())
}

fn cleanup_uncommitted_blocks(
    blocks_dir: &Path,
    committed_tip: Option<u64>,
) -> Result<(), StorageError> {
    if !blocks_dir.exists() {
        return Ok(());
    }
    let mut removed_any = false;
    let entries = fs::read_dir(blocks_dir).map_err(|e| StorageError::IoError(e.to_string()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| StorageError::IoError(e.to_string()))?;
        let path = entry.path();
        if path.is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if let Some(rest) = name
                    .strip_prefix("height_")
                    .and_then(|s| s.strip_suffix(".dat"))
                {
                    if let Ok(h) = rest.parse::<u64>() {
                        let is_uncommitted = match committed_tip {
                            None => true,
                            Some(max_h) => h > max_h,
                        };
                        if is_uncommitted {
                            fs::remove_file(&path)
                                .map_err(|e| StorageError::IoError(e.to_string()))?;
                            removed_any = true;
                        }
                    }
                }
            }
        }
    }
    if removed_any {
        sync_directory(blocks_dir)?;
    }
    Ok(())
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }

    #[cfg(target_os = "linux")]
    {
        let stat_path = Path::new("/proc").join(pid.to_string()).join("stat");
        let Ok(stat) = fs::read_to_string(stat_path) else {
            return false;
        };
        if let Some(after_comm) = stat.rsplit_once(')') {
            let state = after_comm.1.trim_start().chars().next();
            return !matches!(state, Some('Z') | Some('X'));
        }
        return false;
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        return Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .map(|s| s.success())
            .unwrap_or(true);
    }

    #[cfg(windows)]
    {
        return Command::new("tasklist")
            .args(["/FI", &format!("PID eq {}", pid), "/NH"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(&pid.to_string()))
            .unwrap_or(true);
    }

    #[cfg(not(any(unix, windows)))]
    {
        true
    }
}

fn generate_lock_token() -> String {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = LOCK_TOKEN_COUNTER.fetch_add(1, Ordering::SeqCst);
    format!("{}:{}:{}", pid, nanos, seq)
}

fn parse_token_pid(token: &str) -> Option<u32> {
    let pid_str = token.split(':').next()?;
    pid_str.trim().parse::<u32>().ok()
}

fn read_lock_dir_token(lock_dir: &Path) -> Option<String> {
    let contents = fs::read_to_string(lock_dir.join("owner")).ok()?;
    let trimmed = contents.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn is_lock_dir_stale(lock_dir: &Path) -> bool {
    let Some(token) = read_lock_dir_token(lock_dir) else {
        return false;
    };
    let Some(owner_pid) = parse_token_pid(&token) else {
        return false;
    };
    !is_pid_alive(owner_pid)
}

/// Atomically claims `target_dir` by renaming it to a private PID-unique grave directory
/// (`LOCK.grave.<pid>.<seq>`) before deleting its contents.
fn atomic_reclaim_or_release_dir(
    root: &Path,
    target_dir: &Path,
    expected_token: &str,
    prefix: &str,
) -> Result<bool, StorageError> {
    if read_lock_dir_token(target_dir).as_deref() != Some(expected_token) {
        return Ok(false);
    }

    let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
    let grave_dir = root.join(format!("{}.{}.{}", prefix, std::process::id(), seq));

    match fs::rename(target_dir, &grave_dir) {
        Ok(()) => {
            if read_lock_dir_token(&grave_dir).as_deref() == Some(expected_token) {
                let _ = fs::remove_file(grave_dir.join("owner"));
                let _ = fs::remove_dir(&grave_dir);
                sync_directory(root)?;
                Ok(true)
            } else {
                let _ = fs::rename(&grave_dir, target_dir);
                Ok(false)
            }
        }
        Err(_) => Ok(false),
    }
}

/// Atomically installs a non-empty lock directory containing `owner = <token>`.
fn try_install_lock_dir(root: &Path, target_dir: &Path, token: &str) -> Result<bool, StorageError> {
    let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
    let staging_dir = root.join(format!("LOCK.stage.{}.{}", std::process::id(), seq));

    fs::create_dir(&staging_dir).map_err(|e| StorageError::IoError(e.to_string()))?;

    let write_res = (|| -> Result<(), StorageError> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(staging_dir.join("owner"))
            .map_err(|e| StorageError::IoError(e.to_string()))?;
        f.write_all(format!("{}\n", token).as_bytes())
            .map_err(|e| StorageError::IoError(e.to_string()))?;
        f.sync_all()
            .map_err(|e| StorageError::IoError(e.to_string()))?;
        sync_directory(&staging_dir)?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(staging_dir.join("owner"));
        let _ = fs::remove_dir(&staging_dir);
        return Err(e);
    }

    match fs::rename(&staging_dir, target_dir) {
        Ok(()) => {
            sync_directory(root)?;
            Ok(read_lock_dir_token(target_dir).as_deref() == Some(token))
        }
        Err(_) => {
            let _ = fs::remove_file(staging_dir.join("owner"));
            let _ = fs::remove_dir(&staging_dir);
            Ok(false)
        }
    }
}

/// Acquires an exclusive directory lock (`LOCK.d`) with race-free stale-lock recovery
/// serialized by `LOCK.reclaim.d` and atomic grave-rename deletion.
fn acquire_db_lock(root: &Path) -> Result<(PathBuf, String), StorageError> {
    let lock_dir = root.join("LOCK.d");
    let my_token = generate_lock_token();

    if try_install_lock_dir(root, &lock_dir, &my_token)? {
        return Ok((lock_dir, my_token));
    }

    if !is_lock_dir_stale(&lock_dir) {
        return Err(StorageError::DatabaseLocked);
    }

    let reclaim_dir = root.join("LOCK.reclaim.d");
    let reclaim_token = generate_lock_token();

    if !try_install_lock_dir(root, &reclaim_dir, &reclaim_token)? {
        if is_lock_dir_stale(&reclaim_dir) {
            if let Some(stale_reclaim_token) = read_lock_dir_token(&reclaim_dir) {
                let _ = atomic_reclaim_or_release_dir(
                    root,
                    &reclaim_dir,
                    &stale_reclaim_token,
                    "LOCK.grave",
                )?;
            }
        }
        if !try_install_lock_dir(root, &reclaim_dir, &reclaim_token)? {
            return Err(StorageError::DatabaseLocked);
        }
    }

    let recovery_result = (|| -> Result<bool, StorageError> {
        if read_lock_dir_token(&reclaim_dir).as_deref() != Some(reclaim_token.as_str()) {
            return Ok(false);
        }

        if lock_dir.exists() {
            let Some(stale_token) = read_lock_dir_token(&lock_dir) else {
                return Ok(false);
            };
            let Some(stale_pid) = parse_token_pid(&stale_token) else {
                return Ok(false);
            };
            if is_pid_alive(stale_pid) {
                return Ok(false);
            }
            if !atomic_reclaim_or_release_dir(root, &lock_dir, &stale_token, "LOCK.grave")? {
                return Ok(false);
            }
        }

        try_install_lock_dir(root, &lock_dir, &my_token)
    })();

    let _ = atomic_reclaim_or_release_dir(root, &reclaim_dir, &reclaim_token, "LOCK.release");

    match recovery_result {
        Ok(true) => Ok((lock_dir, my_token)),
        Ok(false) => Err(StorageError::DatabaseLocked),
        Err(e) => Err(e),
    }
}

/// Crash-safe, exclusively-locked, integrity-verified persistent storage for blocks and chain state.
pub struct NodeStorage<B, S> {
    root_dir: PathBuf,
    lock_dir: PathBuf,
    lock_token: String,
    blocks_dir: PathBuf,
    index_file: PathBuf,
    state_file: PathBuf,
    tip_file: PathBuf,
    hash_to_height: BTreeMap<String, u64>,
    tip_height: Option<u64>,
    tip_hash: Option<String>,
    _marker: PhantomData<(B, S)>,
}

impl<B, S> Drop for NodeStorage<B, S> {
    fn drop(&mut self) {
        let _ = atomic_reclaim_or_release_dir(
            &self.root_dir,
            &self.lock_dir,
            &self.lock_token,
            "LOCK.release",
        );
    }
}

impl<B, S> NodeStorage<B, S>
where
    B: Serialize + DeserializeOwned,
    S: Serialize + DeserializeOwned,
{
    /// Opens or initializes a persistent storage directory, acquires an exclusive ownership-verified
    /// lock, rolls back any interrupted writes, and verifies full block continuity from 0 to tip.
    pub fn open<P: AsRef<Path>>(root_dir: P) -> Result<Self, StorageError> {
        let root = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(&root).map_err(|e| StorageError::IoError(e.to_string()))?;

        let (lock_dir, lock_token) = acquire_db_lock(&root)?;
        let result = Self::open_locked(root.clone(), lock_dir.clone(), lock_token.clone());
        if result.is_err() {
            let _ = atomic_reclaim_or_release_dir(&root, &lock_dir, &lock_token, "LOCK.release");
        }
        result
    }

    fn open_locked(
        root: PathBuf,
        lock_dir: PathBuf,
        lock_token: String,
    ) -> Result<Self, StorageError> {
        cleanup_orphaned_lock_artifacts(&root)?;

        let blocks_dir = root.join("blocks");
        let index_dir = root.join("index");
        let state_dir = root.join("state");

        fs::create_dir_all(&blocks_dir).map_err(|e| StorageError::IoError(e.to_string()))?;
        fs::create_dir_all(&index_dir).map_err(|e| StorageError::IoError(e.to_string()))?;
        fs::create_dir_all(&state_dir).map_err(|e| StorageError::IoError(e.to_string()))?;

        cleanup_stale_temp_files(&blocks_dir)?;
        cleanup_stale_temp_files(&index_dir)?;
        cleanup_stale_temp_files(&state_dir)?;

        let index_file = index_dir.join("hash_index.log");
        let state_file = state_dir.join("chain_state.dat");
        let tip_file = state_dir.join("tip.dat");

        let mut index_entries: Vec<(String, u64)> = Vec::new();
        let mut index_dirty = false;
        if index_file.exists() {
            let (entries, had_partial_tail) = Self::read_index_log(&index_file)?;
            index_entries = entries;
            index_dirty = had_partial_tail;
        }

        let (tip_height, tip_hash) = if tip_file.exists() {
            let (env, _payload) = Self::read_state_envelope(&tip_file)?;
            (Some(env.tip_height), Some(env.tip_hash))
        } else {
            (None, None)
        };

        cleanup_uncommitted_blocks(&blocks_dir, tip_height)?;

        match tip_height {
            None => {
                if !index_entries.is_empty() {
                    index_entries.clear();
                    index_dirty = true;
                }
            }
            Some(max_h) => {
                let before_len = index_entries.len();
                index_entries.retain(|(_, h)| *h <= max_h);
                if index_entries.len() != before_len {
                    index_dirty = true;
                }
            }
        }
        if index_dirty && index_file.exists() {
            Self::truncate_index_log(&index_file, index_entries.len())?;
        }
        let mut hash_to_height: BTreeMap<String, u64> = BTreeMap::new();
        for (hash, h) in index_entries {
            hash_to_height.insert(hash, h);
        }

        match (tip_height, tip_hash.as_deref()) {
            (None, _) => {}
            (Some(max_h), Some(expected_tip_hash)) => {
                let expected_count =
                    max_h.checked_add(1).ok_or(StorageError::ChecksumMismatch)? as usize;
                if hash_to_height.len() != expected_count {
                    return Err(StorageError::ChainContinuityBroken {
                        height: max_h,
                        reason: format!(
                            "index count {} does not match expected chain length {}",
                            hash_to_height.len(),
                            expected_count
                        ),
                    });
                }

                match hash_to_height.get(expected_tip_hash) {
                    Some(&indexed_h) if indexed_h == max_h => {}
                    _ => return Err(StorageError::ChecksumMismatch),
                }

                for h in 0..=max_h {
                    let path = blocks_dir.join(format!("height_{:012}.dat", h));
                    if !path.exists() {
                        return Err(StorageError::ChainContinuityBroken {
                            height: h,
                            reason: "missing block file on disk".to_string(),
                        });
                    }
                    let (env, _payload) = Self::read_block_envelope(&path, h)?;
                    match hash_to_height.get(&env.block_hash) {
                        Some(&indexed_h) if indexed_h == h => {}
                        _ => {
                            return Err(StorageError::ChainContinuityBroken {
                                height: h,
                                reason: "block hash mismatch with hash index".to_string(),
                            });
                        }
                    }
                }
            }
            (Some(_), None) => return Err(StorageError::ChecksumMismatch),
        }

        Ok(Self {
            root_dir: root,
            lock_dir,
            lock_token,
            blocks_dir,
            index_file,
            state_file,
            tip_file,
            hash_to_height,
            tip_height,
            tip_hash,
            _marker: PhantomData,
        })
    }

    pub fn tip_height(&self) -> Option<u64> {
        self.tip_height
    }

    pub fn tip_hash(&self) -> Option<&str> {
        self.tip_hash.as_deref()
    }

    pub fn block_count(&self) -> usize {
        self.hash_to_height.len()
    }

    /// Atomically persists a validated block, updates the hash-to-height index,
    /// and commits the updated chain/UTXO state snapshot.
    pub fn commit_block_and_state(
        &mut self,
        height: u64,
        block_hash: &str,
        block: &B,
        state: &S,
    ) -> Result<(), StorageError> {
        validate_canonical_hash(block_hash)?;

        let expected_height = match self.tip_height {
            None => 0,
            Some(prev) => prev
                .checked_add(1)
                .ok_or(StorageError::InvalidHeightSequence {
                    expected: u64::MAX,
                    got: height,
                })?,
        };

        if height != expected_height {
            return Err(StorageError::InvalidHeightSequence {
                expected: expected_height,
                got: height,
            });
        }

        if self.hash_to_height.contains_key(block_hash) {
            return Err(StorageError::InvalidBlockHash(
                "duplicate block hash already committed".to_string(),
            ));
        }

        let payload_json = serde_json::to_vec(block)
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;
        let block_checksum = compute_block_checksum(height, block_hash, &payload_json);
        let block_env = BlockEnvelope {
            height,
            block_hash: block_hash.to_string(),
            checksum: block_checksum,
        };
        let block_header = serde_json::to_vec(&block_env)
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;
        let encoded_block = encode_frame(&block_header, &payload_json);
        atomic_write_bytes(&self.block_file_path(height), &encoded_block)?;

        // 1) the new block, 2) one small record appended to the hash index,
        // 3) a full state snapshot only now and then, 4) the tip marker (the commit point).
        Self::append_index_record(&self.index_file, block_hash, height)?;

        if height % STATE_SNAPSHOT_INTERVAL == 0 {
            let state_json = serde_json::to_vec(state)
                .map_err(|e| StorageError::SerializationError(e.to_string()))?;
            let state_checksum = compute_state_checksum(height, block_hash, &state_json);
            let state_env = StateEnvelope {
                tip_height: height,
                tip_hash: block_hash.to_string(),
                checksum: state_checksum,
            };
            let state_header = serde_json::to_vec(&state_env)
                .map_err(|e| StorageError::SerializationError(e.to_string()))?;
            let encoded_state = encode_frame(&state_header, &state_json);
            atomic_write_bytes(&self.state_file, &encoded_state)?;
        }

        let tip_env = StateEnvelope {
            tip_height: height,
            tip_hash: block_hash.to_string(),
            checksum: compute_state_checksum(height, block_hash, &[]),
        };
        let tip_header = serde_json::to_vec(&tip_env)
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;
        atomic_write_bytes(&self.tip_file, &encode_frame(&tip_header, &[]))?;

        self.hash_to_height.insert(block_hash.to_string(), height);
        self.tip_height = Some(height);
        self.tip_hash = Some(block_hash.to_string());
        Ok(())
    }

    pub fn load_block_by_height(&self, height: u64) -> Result<B, StorageError> {
        let path = self.block_file_path(height);
        if !path.exists() {
            return Err(StorageError::BlockNotFound);
        }
        let (_env, payload) = Self::read_block_envelope(&path, height)?;
        serde_json::from_slice(&payload)
            .map_err(|e| StorageError::SerializationError(e.to_string()))
    }

    pub fn load_block_by_hash(&self, block_hash: &str) -> Result<B, StorageError> {
        validate_canonical_hash(block_hash)?;
        let &height = self
            .hash_to_height
            .get(block_hash)
            .ok_or(StorageError::BlockNotFound)?;
        self.load_block_by_height(height)
    }

    pub fn load_latest_state(&self) -> Result<(u64, String, S), StorageError> {
        if !self.state_file.exists() {
            return Err(StorageError::StateNotFound);
        }
        let (env, payload) = Self::read_state_envelope(&self.state_file)?;
        let state: S = serde_json::from_slice(&payload)
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;
        Ok((env.tip_height, env.tip_hash, state))
    }

    fn block_file_path(&self, height: u64) -> PathBuf {
        self.blocks_dir.join(format!("height_{:012}.dat", height))
    }

    fn read_block_envelope(
        path: &Path,
        expected_height: u64,
    ) -> Result<(BlockEnvelope, Vec<u8>), StorageError> {
        let raw = read_bounded_file(path)?;
        let (header, payload) = decode_frame(&raw)?;
        let env: BlockEnvelope = serde_json::from_slice(header)
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;

        if env.height != expected_height {
            return Err(StorageError::ChecksumMismatch);
        }
        validate_canonical_hash(&env.block_hash)?;

        let expected_checksum = compute_block_checksum(env.height, &env.block_hash, payload);
        if env.checksum != expected_checksum {
            return Err(StorageError::ChecksumMismatch);
        }
        Ok((env, payload.to_vec()))
    }

    /// Reads the append-only hash index. Returns the records and whether the file ended with a
    /// half-written record (a crash while appending); that tail is dropped by the caller.
    fn read_index_log(index_file: &Path) -> Result<(Vec<(String, u64)>, bool), StorageError> {
        let raw = fs::read(index_file).map_err(|e| StorageError::IoError(e.to_string()))?;
        let had_partial_tail = raw.len() % INDEX_RECORD_LEN != 0;
        let mut out = Vec::with_capacity(raw.len() / INDEX_RECORD_LEN);
        for rec in raw.chunks_exact(INDEX_RECORD_LEN) {
            let hash = &rec[..32];
            let mut h_bytes = [0u8; 8];
            h_bytes.copy_from_slice(&rec[32..40]);
            let height = u64::from_be_bytes(h_bytes);
            if rec[40..48] != compute_index_record_check(hash, height) {
                return Err(StorageError::ChecksumMismatch);
            }
            out.push((hex::encode(hash), height));
        }
        Ok((out, had_partial_tail))
    }

    /// Cuts the index file down to its first `keep` records (drops a half-written tail and any
    /// record of a block that was never committed). It never rewrites the whole file.
    fn truncate_index_log(index_file: &Path, keep: usize) -> Result<(), StorageError> {
        let f = OpenOptions::new()
            .write(true)
            .open(index_file)
            .map_err(|e| StorageError::IoError(e.to_string()))?;
        f.set_len((keep as u64) * (INDEX_RECORD_LEN as u64))
            .map_err(|e| StorageError::IoError(e.to_string()))?;
        f.sync_all()
            .map_err(|e| StorageError::IoError(e.to_string()))
    }

    fn append_index_record(
        index_file: &Path,
        block_hash: &str,
        height: u64,
    ) -> Result<(), StorageError> {
        let rec = encode_index_record(block_hash, height)?;
        let existed = index_file.exists();
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(index_file)
            .map_err(|e| StorageError::IoError(e.to_string()))?;
        f.write_all(&rec)
            .map_err(|e| StorageError::IoError(e.to_string()))?;
        f.sync_all()
            .map_err(|e| StorageError::IoError(e.to_string()))?;
        if !existed {
            if let Some(parent) = index_file.parent() {
                sync_directory(parent)?;
            }
        }
        Ok(())
    }

    fn read_state_envelope(state_file: &Path) -> Result<(StateEnvelope, Vec<u8>), StorageError> {
        let raw = read_bounded_file(state_file)?;
        let (header, payload) = decode_frame(&raw)?;
        let env: StateEnvelope = serde_json::from_slice(header)
            .map_err(|e| StorageError::SerializationError(e.to_string()))?;

        validate_canonical_hash(&env.tip_hash)?;

        let expected_checksum = compute_state_checksum(env.tip_height, &env.tip_hash, payload);
        if env.checksum != expected_checksum {
            return Err(StorageError::ChecksumMismatch);
        }
        Ok((env, payload.to_vec()))
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, StorageError> {
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("{}_{}_{}_{}", prefix, pid, nanos, seq));
        fs::create_dir_all(&path).map_err(|e| StorageError::IoError(e.to_string()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StorageProbeRecord {
    height: u64,
    supply_atomic: u64,
}

/// Runs a deterministic boot-time verification of exclusive locking, atomic persistence,
/// full chain continuity validation, and restart recovery in an isolated temporary directory.
pub fn verify_storage_subsystem() -> Result<(), StorageError> {
    let guard = TempDirGuard::new("kovium_storage_boot")?;
    let genesis_hash = "0000000000000000000000000000000000000000000000000000000000000001";
    let genesis = StorageProbeRecord {
        height: 0,
        supply_atomic: 1_200_000_000,
    };

    {
        let mut store = NodeStorage::<StorageProbeRecord, StorageProbeRecord>::open(guard.path())?;
        store.commit_block_and_state(0, genesis_hash, &genesis, &genesis)?;
    }

    let reopened = NodeStorage::<StorageProbeRecord, StorageProbeRecord>::open(guard.path())?;
    if reopened.tip_height() != Some(0)
        || reopened.tip_hash() != Some(genesis_hash)
        || reopened.block_count() != 1
    {
        return Err(StorageError::ChecksumMismatch);
    }

    let by_height = reopened.load_block_by_height(0)?;
    let by_hash = reopened.load_block_by_hash(genesis_hash)?;
    let (state_h, state_hash, state_val) = reopened.load_latest_state()?;

    if by_height != genesis
        || by_hash != genesis
        || state_h != 0
        || state_hash != genesis_hash
        || state_val != genesis
    {
        return Err(StorageError::ChecksumMismatch);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::{Arc, Barrier};
    use std::thread;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct MockBlock {
        height: u64,
        nonce: u64,
        tx_count: u32,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct MockChainState {
        total_minted: u64,
        utxo_count: usize,
    }

    fn sample_hash(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    fn spawn_and_reap_dead_pid() -> u32 {
        #[cfg(unix)]
        let mut child = Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("spawn failed");
        #[cfg(windows)]
        let mut child = Command::new("cmd")
            .args(["/C", "exit 0"])
            .spawn()
            .expect("spawn failed");

        let dead_pid = child.id();
        let _ = child.wait().expect("wait failed");
        dead_pid
    }

    #[test]
    fn test_atomic_persistence_and_restart_recovery() {
        let guard = TempDirGuard::new("kovium_test_persist").expect("temp dir creation failed");
        let h0 = sample_hash(0x11);
        let h1 = sample_hash(0x22);

        let b0 = MockBlock {
            height: 0,
            nonce: 42,
            tx_count: 1,
        };
        let s0 = MockChainState {
            total_minted: 1_200_000_000,
            utxo_count: 1,
        };

        let b1 = MockBlock {
            height: 1,
            nonce: 999,
            tx_count: 3,
        };
        let s1 = MockChainState {
            total_minted: 2_400_000_000,
            utxo_count: 3,
        };

        {
            let mut db = NodeStorage::<MockBlock, MockChainState>::open(guard.path())
                .expect("failed to open db");
            assert_eq!(db.tip_height(), None);
            assert_eq!(db.tip_hash(), None);

            db.commit_block_and_state(0, &h0, &b0, &s0)
                .expect("failed to commit block 0");
            db.commit_block_and_state(1, &h1, &b1, &s1)
                .expect("failed to commit block 1");
        }

        let db_restarted = NodeStorage::<MockBlock, MockChainState>::open(guard.path())
            .expect("failed to reopen db");
        assert_eq!(db_restarted.tip_height(), Some(1));
        assert_eq!(db_restarted.tip_hash(), Some(h1.as_str()));
        assert_eq!(db_restarted.block_count(), 2);

        assert_eq!(db_restarted.load_block_by_height(0).unwrap(), b0);
        assert_eq!(db_restarted.load_block_by_hash(&h1).unwrap(), b1);

        // A full snapshot is written only every STATE_SNAPSHOT_INTERVAL blocks, so after
        // blocks 0 and 1 the latest snapshot is still the one of block 0.
        let (tip_h, tip_hash, loaded_state) = db_restarted.load_latest_state().unwrap();
        assert_eq!(tip_h, 0);
        assert_eq!(tip_hash, h0);
        assert_eq!(loaded_state, s0);
    }

    #[test]
    fn test_cleanup_preserves_live_staging_dir_and_cleans_dead_artifacts() {
        let guard = TempDirGuard::new("kovium_test_stage_guard").expect("temp dir creation failed");
        let live_pid = std::process::id();
        let dead_pid = spawn_and_reap_dead_pid();

        // Simulate a live process that created LOCK.stage.<pid>.<seq> before writing `owner`
        let live_stage = guard.path().join(format!("LOCK.stage.{}.9999", live_pid));
        let dead_stage = guard.path().join(format!("LOCK.stage.{}.9998", dead_pid));
        fs::create_dir(&live_stage).unwrap();
        fs::create_dir(&dead_stage).unwrap();

        let db = NodeStorage::<MockBlock, MockChainState>::open(guard.path())
            .expect("open should succeed");
        assert!(
            live_stage.exists(),
            "live process staging directory must never be deleted"
        );
        assert!(
            !dead_stage.exists(),
            "orphaned dead process staging directory must be cleaned up"
        );
        drop(db);
        let _ = fs::remove_dir(&live_stage);
    }

    #[test]
    fn test_concurrent_stale_lock_recovery_race_and_atomic_ownership_drop() {
        let guard = TempDirGuard::new("kovium_test_lock_race").expect("temp dir creation failed");
        let dead_pid = spawn_and_reap_dead_pid();

        let lock_dir = guard.path().join("LOCK.d");
        let reclaim_dir = guard.path().join("LOCK.reclaim.d");
        fs::create_dir(&lock_dir).unwrap();
        fs::write(lock_dir.join("owner"), format!("{}:1:1\n", dead_pid)).unwrap();
        fs::create_dir(&reclaim_dir).unwrap();
        fs::write(reclaim_dir.join("owner"), format!("{}:1:2\n", dead_pid)).unwrap();

        let thread_count = 8;
        let barrier = Arc::new(Barrier::new(thread_count));
        let root_path = guard.path().to_path_buf();

        let mut handles = Vec::with_capacity(thread_count);
        for _ in 0..thread_count {
            let b = Arc::clone(&barrier);
            let p = root_path.clone();
            handles.push(thread::spawn(move || {
                b.wait();
                NodeStorage::<MockBlock, MockChainState>::open(&p)
            }));
        }

        let mut winners = Vec::new();
        let mut locked_rejections = 0usize;
        for handle in handles {
            match handle.join().expect("thread panicked") {
                Ok(db) => winners.push(db),
                Err(StorageError::DatabaseLocked) => locked_rejections += 1,
                Err(other) => panic!("unexpected storage error during lock race: {:?}", other),
            }
        }

        assert_eq!(
            winners.len(),
            1,
            "exactly one contender must acquire the lock"
        );
        assert_eq!(locked_rejections, thread_count - 1);

        let foreign_token = "999999999:999:999";
        fs::write(lock_dir.join("owner"), format!("{}\n", foreign_token)).unwrap();
        drop(winners);
        assert!(
            lock_dir.exists(),
            "Drop must not remove a lock directory owned by a different token"
        );

        assert!(atomic_reclaim_or_release_dir(
            guard.path(),
            &lock_dir,
            foreign_token,
            "LOCK.release"
        )
        .unwrap());
        assert!(NodeStorage::<MockBlock, MockChainState>::open(guard.path()).is_ok());
    }

    #[test]
    fn test_two_stage_mid_commit_crash_recovery() {
        let guard = TempDirGuard::new("kovium_test_mid_commit").expect("temp dir creation failed");
        let h0 = sample_hash(0x55);
        let h1 = sample_hash(0x66);
        let b0 = MockBlock {
            height: 0,
            nonce: 11,
            tx_count: 1,
        };
        let b1 = MockBlock {
            height: 1,
            nonce: 22,
            tx_count: 2,
        };
        let s0 = MockChainState {
            total_minted: 1_200_000_000,
            utxo_count: 1,
        };
        let s1 = MockChainState {
            total_minted: 2_400_000_000,
            utxo_count: 2,
        };

        let (saved_index0, saved_state0) = {
            let mut db = NodeStorage::<MockBlock, MockChainState>::open(guard.path()).unwrap();
            db.commit_block_and_state(0, &h0, &b0, &s0).unwrap();
            let idx0 = fs::read(guard.path().join("index").join("hash_index.log")).unwrap();
            let st0 = fs::read(guard.path().join("state").join("tip.dat")).unwrap();
            db.commit_block_and_state(1, &h1, &b1, &s1).unwrap();
            (idx0, st0)
        };

        fs::write(
            guard.path().join("index").join("hash_index.log"),
            &saved_index0,
        )
        .unwrap();
        fs::write(guard.path().join("state").join("tip.dat"), &saved_state0).unwrap();

        {
            let db_stage1 = NodeStorage::<MockBlock, MockChainState>::open(guard.path()).unwrap();
            assert_eq!(db_stage1.tip_height(), Some(0));
            assert_eq!(db_stage1.block_count(), 1);
            assert!(!guard
                .path()
                .join("blocks")
                .join("height_000000000001.dat")
                .exists());
        }

        {
            let mut db = NodeStorage::<MockBlock, MockChainState>::open(guard.path()).unwrap();
            db.commit_block_and_state(1, &h1, &b1, &s1).unwrap();
        }
        fs::write(guard.path().join("state").join("tip.dat"), &saved_state0).unwrap();

        let mut db_stage2 = NodeStorage::<MockBlock, MockChainState>::open(guard.path()).unwrap();
        assert_eq!(db_stage2.tip_height(), Some(0));
        assert_eq!(db_stage2.tip_hash(), Some(h0.as_str()));
        assert_eq!(db_stage2.block_count(), 1);

        db_stage2.commit_block_and_state(1, &h1, &b1, &s1).unwrap();
        assert_eq!(db_stage2.tip_height(), Some(1));
    }

    #[test]
    fn test_tamper_detection_and_chain_continuity_on_open() {
        let guard = TempDirGuard::new("kovium_test_continuity").expect("temp dir creation failed");
        let h0 = sample_hash(0xaa);
        let h1 = sample_hash(0xbb);
        let b0 = MockBlock {
            height: 0,
            nonce: 7,
            tx_count: 1,
        };
        let b1 = MockBlock {
            height: 1,
            nonce: 8,
            tx_count: 2,
        };
        let s0 = MockChainState {
            total_minted: 1_200_000_000,
            utxo_count: 1,
        };
        let s1 = MockChainState {
            total_minted: 2_400_000_000,
            utxo_count: 2,
        };

        {
            let mut db =
                NodeStorage::<MockBlock, MockChainState>::open(guard.path()).expect("open failed");
            db.commit_block_and_state(0, &h0, &b0, &s0).unwrap();
            db.commit_block_and_state(1, &h1, &b1, &s1).unwrap();
        }

        let block0_file = guard.path().join("blocks").join("height_000000000000.dat");
        let original_bytes = fs::read(&block0_file).unwrap();
        let mut tampered_bytes = original_bytes.clone();
        let mid = tampered_bytes.len() / 2;
        tampered_bytes[mid] ^= 0xff;
        fs::write(&block0_file, &tampered_bytes).unwrap();

        let err = NodeStorage::<MockBlock, MockChainState>::open(guard.path())
            .err()
            .unwrap();
        assert!(matches!(
            err,
            StorageError::ChecksumMismatch
                | StorageError::SerializationError(_)
                | StorageError::CorruptedMagicBytes
        ));

        fs::remove_file(&block0_file).unwrap();
        let err_missing = NodeStorage::<MockBlock, MockChainState>::open(guard.path())
            .err()
            .unwrap();
        assert!(matches!(
            err_missing,
            StorageError::ChainContinuityBroken { height: 0, .. }
        ));
    }

    #[test]
    fn test_crash_recovery_from_stale_temp_files() {
        let guard = TempDirGuard::new("kovium_test_crash").expect("temp dir creation failed");
        let h0 = sample_hash(0x33);
        let b0 = MockBlock {
            height: 0,
            nonce: 10,
            tx_count: 1,
        };
        let s0 = MockChainState {
            total_minted: 1_200_000_000,
            utxo_count: 1,
        };

        {
            let mut db = NodeStorage::<MockBlock, MockChainState>::open(guard.path()).unwrap();
            db.commit_block_and_state(0, &h0, &b0, &s0).unwrap();
        }

        fs::write(
            guard
                .path()
                .join("blocks")
                .join("height_000000000001.dat.tmp.999999.0"),
            b"partial_crash_data",
        )
        .unwrap();
        fs::write(
            guard.path().join("state").join("tip.dat.tmp"),
            b"partial_state_crash",
        )
        .unwrap();

        let db_recovered = NodeStorage::<MockBlock, MockChainState>::open(guard.path()).unwrap();
        assert_eq!(db_recovered.tip_height(), Some(0));
        assert_eq!(db_recovered.load_block_by_height(0).unwrap(), b0);
        assert!(!guard
            .path()
            .join("blocks")
            .join("height_000000000001.dat.tmp.999999.0")
            .exists());
    }

    #[test]
    fn test_block_file_is_stored_without_size_blowup() {
        let guard = TempDirGuard::new("kovium_test_size").expect("temp dir creation failed");
        let mut db = NodeStorage::<MockBlock, MockChainState>::open(guard.path()).unwrap();
        let b0 = MockBlock {
            height: 0,
            nonce: 123_456_789,
            tx_count: 77,
        };
        let s0 = MockChainState {
            total_minted: 1_200_000_000,
            utxo_count: 1,
        };
        let h0 = sample_hash(0x21);
        db.commit_block_and_state(0, &h0, &b0, &s0).unwrap();

        let payload_len = serde_json::to_vec(&b0).unwrap().len();
        let file = guard.path().join("blocks").join("height_000000000000.dat");
        let on_disk = fs::metadata(&file).unwrap().len() as usize;
        // payload + magic + length + small header, far below the old 3.5x blow-up
        assert!(
            on_disk < payload_len + 250,
            "on disk {} payload {}",
            on_disk,
            payload_len
        );
        assert_eq!(db.load_block_by_height(0).unwrap(), b0);
    }

    #[test]
    fn test_adversarial_inputs_and_height_enforcement() {
        let guard = TempDirGuard::new("kovium_test_adv").expect("temp dir creation failed");
        let mut db = NodeStorage::<MockBlock, MockChainState>::open(guard.path()).unwrap();

        let b0 = MockBlock {
            height: 0,
            nonce: 1,
            tx_count: 1,
        };
        let s0 = MockChainState {
            total_minted: 1_200_000_000,
            utxo_count: 1,
        };

        assert!(matches!(
            db.commit_block_and_state(0, "../../etc/passwd", &b0, &s0),
            Err(StorageError::InvalidBlockHash(_))
        ));

        let upper_hash = "AA".repeat(32);
        assert!(matches!(
            db.commit_block_and_state(0, &upper_hash, &b0, &s0),
            Err(StorageError::InvalidBlockHash(_))
        ));

        let h0 = sample_hash(0x44);
        assert!(matches!(
            db.commit_block_and_state(1, &h0, &b0, &s0),
            Err(StorageError::InvalidHeightSequence {
                expected: 0,
                got: 1
            })
        ));

        db.commit_block_and_state(0, &h0, &b0, &s0).unwrap();

        assert!(matches!(
            db.commit_block_and_state(0, &h0, &b0, &s0),
            Err(StorageError::InvalidHeightSequence {
                expected: 1,
                got: 0
            })
        ));
    }

    #[test]
    fn test_hash_index_is_append_only_and_survives_restart() {
        let guard = TempDirGuard::new("kovium_test_index_log").expect("temp dir creation failed");
        let st = MockChainState {
            total_minted: 1,
            utxo_count: 1,
        };
        {
            let mut db = NodeStorage::<MockBlock, MockChainState>::open(guard.path()).unwrap();
            for i in 0..6u8 {
                let blk = MockBlock {
                    height: i as u64,
                    nonce: i as u64,
                    tx_count: 1,
                };
                db.commit_block_and_state(i as u64, &sample_hash(0x40 + i), &blk, &st)
                    .unwrap();
            }
        }
        let log_len = fs::metadata(guard.path().join("index").join("hash_index.log"))
            .unwrap()
            .len();
        assert_eq!(log_len, 6 * 48);

        let db = NodeStorage::<MockBlock, MockChainState>::open(guard.path()).unwrap();
        assert_eq!(db.block_count(), 6);
        assert_eq!(db.tip_height(), Some(5));
        assert_eq!(db.load_block_by_hash(&sample_hash(0x43)).unwrap().height, 3);
    }

    #[test]
    fn test_half_written_index_record_after_crash_is_dropped() {
        let guard = TempDirGuard::new("kovium_test_index_tail").expect("temp dir creation failed");
        let st = MockChainState {
            total_minted: 1,
            utxo_count: 1,
        };
        {
            let mut db = NodeStorage::<MockBlock, MockChainState>::open(guard.path()).unwrap();
            let b0 = MockBlock {
                height: 0,
                nonce: 1,
                tx_count: 1,
            };
            db.commit_block_and_state(0, &sample_hash(0x51), &b0, &st)
                .unwrap();
        }
        let log = guard.path().join("index").join("hash_index.log");
        let mut f = OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(&[7u8; 20]).unwrap();
        drop(f);

        let db = NodeStorage::<MockBlock, MockChainState>::open(guard.path()).unwrap();
        assert_eq!(db.block_count(), 1);
        assert_eq!(fs::metadata(&log).unwrap().len(), 48);
    }

    #[test]
    fn test_tampered_index_record_is_detected() {
        let guard = TempDirGuard::new("kovium_test_index_bad").expect("temp dir creation failed");
        let st = MockChainState {
            total_minted: 1,
            utxo_count: 1,
        };
        {
            let mut db = NodeStorage::<MockBlock, MockChainState>::open(guard.path()).unwrap();
            let b0 = MockBlock {
                height: 0,
                nonce: 1,
                tx_count: 1,
            };
            db.commit_block_and_state(0, &sample_hash(0x61), &b0, &st)
                .unwrap();
        }
        let log = guard.path().join("index").join("hash_index.log");
        let mut bytes = fs::read(&log).unwrap();
        bytes[5] ^= 0xff;
        fs::write(&log, &bytes).unwrap();
        let err = NodeStorage::<MockBlock, MockChainState>::open(guard.path())
            .err()
            .unwrap();
        assert!(matches!(err, StorageError::ChecksumMismatch));
    }
}
