use crate::blockchain::{
    merkle_root_from_txids, scheduled_block_subsidy, Block, BlockBudget, BlockHeader,
    BlockchainState, BLOCK_VERSION_V1,
};
use crate::crypto::validate_address;
use crate::p2p::P2pServer;
use crate::rpc::RpcNodeContext;
use crate::transaction::{CoinbaseTransaction, OutPoint, Transaction};
use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Number of nonces hashed per inner loop batch before checking stop/stale-tip signals.
const NONCE_BATCH_SIZE: u64 = 4_096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MinerError {
    InvalidMinerAddress(String),
    InvalidState(String),
    TemplateBuildFailed(String),
    BlockCommitFailed(String),
}

impl fmt::Display for MinerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMinerAddress(msg) => write!(f, "invalid miner address: {}", msg),
            Self::InvalidState(msg) => write!(f, "miner node state error: {}", msg),
            Self::TemplateBuildFailed(msg) => write!(f, "block template error: {}", msg),
            Self::BlockCommitFailed(msg) => write!(f, "block commit error: {}", msg),
        }
    }
}

impl std::error::Error for MinerError {}

/// Candidate block assembled from current chain tip and valid mempool transactions.
#[derive(Debug, Clone)]
pub struct BlockTemplate {
    pub block: Block,
    pub included_txids: Vec<[u8; 32]>,
    pub total_fees_atomic: u64,
    pub subsidy_atomic: u64,
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Assembles a deterministic, consensus-valid candidate block on top of the current chain tip.
pub fn build_block_template(
    context: &Arc<Mutex<RpcNodeContext>>,
    miner_address: &str,
) -> Result<BlockTemplate, MinerError> {
    if !validate_address(miner_address) {
        return Err(MinerError::InvalidMinerAddress(
            "miner reward address failed Kovium checksum/prefix validation".to_string(),
        ));
    }

    let state = context
        .lock()
        .map_err(|_| MinerError::InvalidState("node context lock poisoned".to_string()))?;

    let next_height = state
        .chain
        .height
        .checked_add(1)
        .ok_or_else(|| MinerError::TemplateBuildFailed("chain height overflow".to_string()))?;

    let subsidy_atomic = scheduled_block_subsidy(next_height, state.chain.total_minted_atomic);

    // Highest fee per input first (an input carries the large ML-DSA key and signature, so it is
    // what takes space in the block). Ties are broken by txid so the choice is deterministic.
    let mut candidates: Vec<([u8; 32], u64)> = state
        .mempool
        .iter()
        .map(|(id, tx)| (*id, tx.fee_atomic / (tx.inputs.len().max(1) as u64)))
        .collect();
    candidates.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

    let mut selected_txs: Vec<Transaction> = Vec::new();
    let mut included_txids: Vec<[u8; 32]> = Vec::new();
    let mut spent_in_block: HashSet<OutPoint> = HashSet::new();
    let mut total_fees_atomic: u64 = 0;
    let mut budget = BlockBudget::default();

    for (txid, _fee_rate) in candidates {
        let Some(tx) = state.mempool.get(&txid) else {
            continue;
        };

        // Block limits (size, pending transfers per block and per recipient). Checked on a
        // copy first: the real budget changes only if the transaction is really included.
        let mut trial_budget = budget.clone();
        if state
            .chain
            .try_reserve_block_budget(&mut trial_budget, tx)
            .is_err()
        {
            continue;
        }

        let mut conflicts = false;
        for inp in &tx.inputs {
            if spent_in_block.contains(&inp.previous_outpoint) {
                conflicts = true;
                break;
            }
        }
        if conflicts {
            continue;
        }

        if tx
            .validate_against_utxos(next_height, |op| state.chain.utxo_set.get(op).cloned())
            .is_err()
        {
            continue;
        }

        let Some(updated_fees) = total_fees_atomic.checked_add(tx.fee_atomic) else {
            continue;
        };

        for inp in &tx.inputs {
            spent_in_block.insert(inp.previous_outpoint);
        }
        budget = trial_budget;
        total_fees_atomic = updated_fees;
        included_txids.push(txid);
        selected_txs.push(tx.clone());
    }

    let total_reward = subsidy_atomic
        .checked_add(total_fees_atomic)
        .ok_or_else(|| MinerError::TemplateBuildFailed("coinbase reward overflow".to_string()))?;

    let coinbase =
        CoinbaseTransaction::create(next_height, miner_address.to_string(), total_reward)
            .ok_or_else(|| {
                MinerError::TemplateBuildFailed("failed to construct coinbase transaction".to_string())
            })?;

    let mut all_txids = Vec::with_capacity(1 + included_txids.len());
    all_txids.push(coinbase.txid());
    all_txids.extend_from_slice(&included_txids);
    let merkle_root = merkle_root_from_txids(&all_txids);

    let min_allowed_ts = state.chain.median_time_past().saturating_add(1);
    let timestamp = current_unix_secs().max(min_allowed_ts);

    let block = Block {
        header: BlockHeader {
            version: BLOCK_VERSION_V1,
            height: next_height,
            prev_hash: state.chain.tip_hash,
            merkle_root,
            timestamp,
            target_bits: state.chain.current_target_bits,
            nonce: 0,
        },
        coinbase,
        transactions: selected_txs,
    };

    Ok(BlockTemplate {
        block,
        included_txids,
        total_fees_atomic,
        subsidy_atomic,
    })
}

/// Atomically validates, persists to disk, updates in-memory chain state, and purges mined mempool txs.
fn commit_mined_block(
    context: &Arc<Mutex<RpcNodeContext>>,
    template: &BlockTemplate,
) -> Result<bool, MinerError> {
    let mut state_guard = context
        .lock()
        .map_err(|_| MinerError::InvalidState("node context lock poisoned".to_string()))?;
    let state = &mut *state_guard;

    if state.chain.tip_hash != template.block.header.prev_hash
        || state.chain.height.saturating_add(1) != template.block.header.height
    {
        return Ok(false);
    }

    let commit_time = current_unix_secs().max(template.block.header.timestamp);
    let mut candidate_chain = state.chain.clone();
    candidate_chain
        .apply_block(&template.block, commit_time)
        .map_err(|e| MinerError::BlockCommitFailed(e.to_string()))?;

    let block_hash_hex = hex::encode(template.block.header.hash());
    if let Some(store) = state.storage.as_mut() {
        store
            .commit_block_and_state(
                template.block.header.height,
                &block_hash_hex,
                &template.block,
                &candidate_chain,
            )
            .map_err(|e| MinerError::BlockCommitFailed(e.to_string()))?;
    }

    state.chain = candidate_chain;

    for txid in &template.included_txids {
        state.mempool.remove(txid);
    }
    let next_height = state.chain.height.saturating_add(1);
    let utxo_snapshot = &state.chain.utxo_set;
    state.mempool.retain(|_, tx| {
        tx.validate_against_utxos(next_height, |op| utxo_snapshot.get(op).cloned())
            .is_ok()
    });

    Ok(true)
}

/// Continuous background SHA3-256 Proof-of-Work miner with stale-tip preemption and P2P gossip.
pub struct MinerEngine {
    stop_flag: Arc<AtomicBool>,
    blocks_mined: Arc<AtomicU64>,
    hashes_computed: Arc<AtomicU64>,
    worker_thread: Option<JoinHandle<()>>,
}

impl MinerEngine {
    /// Starts continuous PoW mining on a dedicated background thread.
    pub fn start(
        miner_address: String,
        context: Arc<Mutex<RpcNodeContext>>,
        p2p: Option<Arc<Mutex<P2pServer>>>,
    ) -> Result<Self, MinerError> {
        if !validate_address(&miner_address) {
            return Err(MinerError::InvalidMinerAddress(
                "invalid Kovium miner address".to_string(),
            ));
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let blocks_mined = Arc::new(AtomicU64::new(0));
        let hashes_computed = Arc::new(AtomicU64::new(0));

        let thread_stop = Arc::clone(&stop_flag);
        let thread_blocks = Arc::clone(&blocks_mined);
        let thread_hashes = Arc::clone(&hashes_computed);

        let worker_thread = thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                let mut template = match build_block_template(&context, &miner_address) {
                    Ok(tpl) => tpl,
                    Err(_) => {
                        thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                };

                let template_prev_hash = template.block.header.prev_hash;
                let template_height = template.block.header.height;
                let mut nonce: u64 = 0;
                let mut found_solution = false;

                while !thread_stop.load(Ordering::SeqCst) {
                    let batch_end = nonce.saturating_add(NONCE_BATCH_SIZE);
                    let mut batch_count: u64 = 0;

                    for candidate_nonce in nonce..batch_end {
                        template.block.header.nonce = candidate_nonce;
                        batch_count = batch_count.saturating_add(1);
                        if template.block.header.meets_pow_target() {
                            found_solution = true;
                            break;
                        }
                    }

                    thread_hashes.fetch_add(batch_count, Ordering::Relaxed);

                    if found_solution {
                        break;
                    }

                    if batch_end == u64::MAX {
                        break;
                    }
                    nonce = batch_end;

                    let tip_changed = context
                        .lock()
                        .map(|st| {
                            st.chain.tip_hash != template_prev_hash
                                || st.chain.height >= template_height
                        })
                        .unwrap_or(false);
                    if tip_changed {
                        break;
                    }
                }

                if thread_stop.load(Ordering::SeqCst) {
                    break;
                }

                if found_solution {
                    if let Ok(true) = commit_mined_block(&context, &template) {
                        thread_blocks.fetch_add(1, Ordering::SeqCst);
                        if let Some(ref p2p_arc) = p2p {
                            if let Ok(p2p_guard) = p2p_arc.lock() {
                                p2p_guard.broadcast_block(&template.block);
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            stop_flag,
            blocks_mined,
            hashes_computed,
            worker_thread: Some(worker_thread),
        })
    }

    pub fn blocks_mined(&self) -> u64 {
        self.blocks_mined.load(Ordering::SeqCst)
    }

    pub fn hashes_computed(&self) -> u64 {
        self.hashes_computed.load(Ordering::Relaxed)
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MinerEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Runs a deterministic boot-time verification of continuous PoW mining and atomic disk commits.
pub fn verify_miner_subsystem() -> Result<(), MinerError> {
    let seq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp_dir = std::env::temp_dir().join(format!(
        "kovium_miner_boot_{}_{}",
        std::process::id(),
        seq
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir)
        .map_err(|e| MinerError::InvalidState(format!("temp dir creation failed: {}", e)))?;

    let result = (|| -> Result<(), MinerError> {
        let miner_kp = crate::crypto::QuantumKeypair::generate();
        let miner_addr = miner_kp.address();

        let mut store =
            crate::storage::NodeStorage::<Block, BlockchainState>::open(&temp_dir)
                .map_err(|e| MinerError::InvalidState(e.to_string()))?;

        let (chain, genesis) = BlockchainState::new_genesis(
            &miner_addr,
            1_735_000_000,
            crate::blockchain::DEFAULT_INITIAL_TARGET_BITS,
        )
        .ok_or_else(|| MinerError::InvalidState("failed to create boot genesis".to_string()))?;

        let gen_hash_hex = hex::encode(genesis.header.hash());
        store
            .commit_block_and_state(0, &gen_hash_hex, &genesis, &chain)
            .map_err(|e| MinerError::BlockCommitFailed(e.to_string()))?;

        let ctx = Arc::new(Mutex::new(RpcNodeContext::new(chain, Some(store))));
        let mut engine = MinerEngine::start(miner_addr, Arc::clone(&ctx), None)?;

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if engine.blocks_mined() >= 2 {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        engine.stop();

        let state = ctx
            .lock()
            .map_err(|_| MinerError::InvalidState("node context lock poisoned".to_string()))?;

        if state.chain.height < 2 {
            return Err(MinerError::BlockCommitFailed(
                "miner failed to mine 2 blocks within boot verification window".to_string(),
            ));
        }

        let store_ref = state
            .storage
            .as_ref()
            .ok_or_else(|| MinerError::InvalidState("missing storage handle".to_string()))?;
        store_ref
            .load_block_by_height(2)
            .map_err(|e| MinerError::BlockCommitFailed(e.to_string()))?;

        Ok(())
    })();

    let _ = std::fs::remove_dir_all(&temp_dir);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockchain::DEFAULT_INITIAL_TARGET_BITS;
    use crate::crypto::QuantumKeypair;
    use crate::storage::NodeStorage;
    use crate::transaction::{build_payment, SpendInput, TxOutput, COINBASE_MATURITY};
    use std::fs;
    use std::path::PathBuf;

    static TEST_MINER_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct MinerTestDir(PathBuf);

    impl MinerTestDir {
        fn new() -> Self {
            let seq = TEST_MINER_DIR_SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "kovium_miner_test_{}_{}",
                std::process::id(),
                seq
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for MinerTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_miner_collects_mempool_txs_and_fees() {
        let dir = MinerTestDir::new();
        let miner = QuantumKeypair::generate();
        let recipient = QuantumKeypair::generate();
        let miner_addr = miner.address();
        let recipient_addr = recipient.address();

        let mut store = NodeStorage::<Block, BlockchainState>::open(&dir.0).unwrap();
        let (chain, genesis) =
            BlockchainState::new_genesis(&miner_addr, 1_735_000_000, DEFAULT_INITIAL_TARGET_BITS)
                .unwrap();
        store
            .commit_block_and_state(0, &hex::encode(genesis.header.hash()), &genesis, &chain)
            .unwrap();

        let ctx = Arc::new(Mutex::new(RpcNodeContext::new(chain, Some(store))));

        for _ in 1..=COINBASE_MATURITY {
            let mut tpl = build_block_template(&ctx, &miner_addr).unwrap();
            for nonce in 0..u64::MAX {
                tpl.block.header.nonce = nonce;
                if tpl.block.header.meets_pow_target() {
                    break;
                }
            }
            assert!(commit_mined_block(&ctx, &tpl).unwrap());
        }

        let genesis_op = OutPoint {
            txid: genesis.coinbase.txid(),
            vout: 0,
        };
        let fee_atomic: u64 = 25_000;
        let send_val: u64 = 100_000_000;
        let tx = build_payment(
            &miner,
            &[SpendInput {
                outpoint: genesis_op,
                amount_atomic: genesis.coinbase.reward_atomic,
            }],
            vec![TxOutput::normal(&recipient_addr, send_val)],
            fee_atomic,
            &miner_addr,
        )
        .unwrap();

        let txid = tx.txid();
        ctx.lock().unwrap().mempool.insert(txid, tx);

        let mut engine = MinerEngine::start(miner_addr, Arc::clone(&ctx), None).unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if ctx.lock().unwrap().chain.height >= COINBASE_MATURITY + 1 {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        engine.stop();

        let st = ctx.lock().unwrap();
        assert!(st.chain.height >= COINBASE_MATURITY + 1);
        assert!(!st.mempool.contains_key(&txid));
        assert!(!st.chain.utxo_set.contains_key(&genesis_op));

        let mined_blk = st
            .storage
            .as_ref()
            .unwrap()
            .load_block_by_height(COINBASE_MATURITY + 1)
            .unwrap();
        assert_eq!(mined_blk.transactions.len(), 1);
        assert_eq!(mined_blk.transactions[0].txid(), txid);
        assert_eq!(
            mined_blk.coinbase.reward_atomic,
            scheduled_block_subsidy(COINBASE_MATURITY + 1, 0) + fee_atomic
        );
    }

    #[test]
    fn test_miner_rejects_invalid_address() {
        let miner = QuantumKeypair::generate();
        let (chain, _) = BlockchainState::new_genesis(
            &miner.address(),
            1_735_000_000,
            DEFAULT_INITIAL_TARGET_BITS,
        )
        .unwrap();
        let ctx = Arc::new(Mutex::new(RpcNodeContext::new(chain, None)));

        let res = MinerEngine::start("invalid_addr_123".to_string(), ctx, None);
        assert!(matches!(res, Err(MinerError::InvalidMinerAddress(_))));
    }
}
