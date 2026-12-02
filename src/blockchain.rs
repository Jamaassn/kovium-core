use crate::config::MAX_SUPPLY_ATOMIC;
pub use crate::config::{
    HALVING_INTERVAL_BLOCKS, INITIAL_BLOCK_SUBSIDY_ATOMIC, TARGET_BLOCK_TIME_SECS,
};
use crate::crypto::{validate_address, MAX_SUPPLY_U64};
use crate::transaction::{
    CoinbaseTransaction, OutPoint, Transaction, TxValidationError, UtxoEntry, EXPECTED_ADDRESS_LEN,
    PENDING_LOCK_BLOCKS, PENDING_WINDOW_BLOCKS,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;

pub const BLOCK_VERSION_V1: u32 = 1;

/// Maximum transactions in one block.
pub const MAX_BLOCK_TRANSACTIONS: usize = 150;
/// Maximum total inputs in one block. Every input carries a 1952-byte public key and a
/// 3309-byte ML-DSA-65 signature, so this number (together with the 4 MiB network frame
/// limit) is what bounds the size of a block.
pub const MAX_BLOCK_INPUTS: usize = 150;
/// Maximum number of pending (reversible) outputs created in one block.
pub const PENDING_MAX_PER_BLOCK: usize = 50;
/// Maximum number of pending outputs one recipient address may receive per 24 hours
/// (counted over the claim window plus the lock period).
pub const PENDING_MAX_PER_RECIPIENT: u32 = 5;

pub const ASERT_HALF_LIFE_SECS: i128 = 3_600;
pub const MAX_FUTURE_BLOCK_TIME_SECS: u64 = 120;
pub const MEDIAN_TIME_PAST_WINDOW: usize = 11;

/// The pending window in blocks must be exactly 24 hours at the configured block time.
const _: () = assert!(PENDING_WINDOW_BLOCKS * TARGET_BLOCK_TIME_SECS == 24 * 60 * 60);

/// Easy initial compact target (0x1f00ffff) for fast block discovery.
pub const DEFAULT_INITIAL_TARGET_BITS: u32 = 0x1f00_ffff;
/// Maximum allowed target (easiest difficulty floor).
pub const MAX_POW_TARGET_BITS: u32 = 0x1f00_ffff;
/// Initial difficulty of the real network: about 2^28 (268 million) hash attempts per block.
/// One ordinary computer then finds a block in roughly the target time, and a large crowd of
/// miners cannot flood the first hours with blocks. (`DEFAULT_INITIAL_TARGET_BITS` stays easy,
/// only so that the automatic tests, which mine thousands of blocks, run fast.)
/// Reason it matters: the difficulty can rise at most 2^16 times above its starting value, so
/// the starting value sets the highest hash power the network can hold at 30 s per block.
pub const LAUNCH_INITIAL_TARGET_BITS: u32 = 0x1d10_0000;

const DOMAIN_BLOCK_HEADER_V1: &[u8] = b"KOVIUM_MAINNET_BLOCK_HEADER_V1";
const DOMAIN_MERKLE_LEAF_V1: &[u8] = b"KOVIUM_MAINNET_MERKLE_LEAF_V1";
const DOMAIN_MERKLE_NODE_V1: &[u8] = b"KOVIUM_MAINNET_MERKLE_NODE_V1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockValidationError {
    UnsupportedBlockVersion(u32),
    TooManyTransactions(usize),
    TooManyInputs(usize),
    TooManyPendingInBlock(usize),
    TooManyPendingForRecipient(String),
    InvalidBlockHeight { expected: u64, actual: u64 },
    PreviousHashMismatch,
    TimestampBelowMedianPast { timestamp: u64, median_past: u64 },
    TimestampTooFarInFuture { timestamp: u64, max_allowed: u64 },
    InvalidDifficultyTarget { expected: u32, actual: u32 },
    InsufficientProofOfWork,
    MerkleRootMismatch,
    TransactionError { tx_index: usize, source: TxValidationError },
    FeeOverflow,
    CoinbaseError(TxValidationError),
}

impl fmt::Display for BlockValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedBlockVersion(v) => write!(f, "unsupported block version: {}", v),
            Self::TooManyTransactions(n) => {
                write!(f, "block tx count {} exceeds limit {}", n, MAX_BLOCK_TRANSACTIONS)
            }
            Self::TooManyInputs(n) => {
                write!(f, "block input count {} exceeds limit {}", n, MAX_BLOCK_INPUTS)
            }
            Self::TooManyPendingInBlock(n) => write!(
                f,
                "block creates {} pending transfers, the limit is {}",
                n, PENDING_MAX_PER_BLOCK
            ),
            Self::TooManyPendingForRecipient(addr) => write!(
                f,
                "recipient {} would receive more than {} pending transfers in 24 hours",
                addr, PENDING_MAX_PER_RECIPIENT
            ),
            Self::InvalidBlockHeight { expected, actual } => {
                write!(f, "block height {} != expected {}", actual, expected)
            }
            Self::PreviousHashMismatch => write!(f, "prev_hash does not match chain tip"),
            Self::TimestampBelowMedianPast { timestamp, median_past } => {
                write!(f, "timestamp {} <= median time past {}", timestamp, median_past)
            }
            Self::TimestampTooFarInFuture { timestamp, max_allowed } => {
                write!(f, "timestamp {} > max future allowed {}", timestamp, max_allowed)
            }
            Self::InvalidDifficultyTarget { expected, actual } => {
                write!(f, "target_bits {:#x} != expected {:#x}", actual, expected)
            }
            Self::InsufficientProofOfWork => write!(f, "block hash exceeds PoW target"),
            Self::MerkleRootMismatch => write!(f, "merkle_root does not match transactions"),
            Self::TransactionError { tx_index, source } => {
                write!(f, "tx {} failed validation: {}", tx_index, source)
            }
            Self::FeeOverflow => write!(f, "total block fees overflowed u64"),
            Self::CoinbaseError(e) => write!(f, "coinbase validation failed: {}", e),
        }
    }
}

impl std::error::Error for BlockValidationError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub version: u32,
    pub height: u64,
    pub prev_hash: [u8; 32],
    pub merkle_root: [u8; 32],
    pub timestamp: u64,
    pub target_bits: u32,
    pub nonce: u64,
}

impl BlockHeader {
    pub fn hash(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(DOMAIN_BLOCK_HEADER_V1);
        hasher.update(self.version.to_le_bytes());
        hasher.update(self.height.to_le_bytes());
        hasher.update(self.prev_hash);
        hasher.update(self.merkle_root);
        hasher.update(self.timestamp.to_le_bytes());
        hasher.update(self.target_bits.to_le_bytes());
        hasher.update(self.nonce.to_le_bytes());
        hasher.finalize().into()
    }

    pub fn meets_pow_target(&self) -> bool {
        let Some(target) = compact_to_target(self.target_bits) else {
            return false;
        };
        self.hash() <= target
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub coinbase: CoinbaseTransaction,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn compute_merkle_root(&self) -> [u8; 32] {
        let mut txids = Vec::with_capacity(1 + self.transactions.len());
        txids.push(self.coinbase.txid());
        for tx in &self.transactions {
            txids.push(tx.txid());
        }
        merkle_root_from_txids(&txids)
    }
}

mod utxo_set_serde {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(
        map: &BTreeMap<OutPoint, UtxoEntry>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let entries: Vec<&UtxoEntry> = map.values().collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<OutPoint, UtxoEntry>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let entries = Vec::<UtxoEntry>::deserialize(deserializer)?;
        let mut map = BTreeMap::new();
        for entry in entries {
            if map.insert(entry.outpoint, entry).is_some() {
                return Err(serde::de::Error::custom(
                    "duplicate OutPoint in serialized UTXO set",
                ));
            }
        }
        Ok(map)
    }
}

/// Running totals of what a block under construction already contains. The miner, the RPC
/// block template and `apply_block` all use it, so they always agree on the block limits.
#[derive(Clone, Debug, Default)]
pub struct BlockBudget {
    pub transactions: usize,
    pub inputs: usize,
    pub pending_total: usize,
    pub pending_by_recipient: BTreeMap<String, u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockchainState {
    pub height: u64,
    pub tip_hash: [u8; 32],
    pub total_minted_atomic: u128,
    #[serde(with = "utxo_set_serde")]
    pub utxo_set: BTreeMap<OutPoint, UtxoEntry>,
    pub recent_timestamps: VecDeque<u64>,
    pub anchor_height: u64,
    pub anchor_timestamp: u64,
    pub anchor_target_bits: u32,
    pub current_target_bits: u32,
    /// Hash of the network's genesis block (checked against peers during the P2P handshake).
    #[serde(default)]
    pub genesis_hash: [u8; 32],
    /// Recipients of the pending outputs created in each of the last
    /// (claim window + lock period) blocks. Used to limit how many pending transfers one
    /// address can receive per 24 hours.
    #[serde(default)]
    pub pending_window: VecDeque<(u64, Vec<String>)>,
    /// Number of pending outputs per recipient inside `pending_window`.
    #[serde(default)]
    pub pending_counts: BTreeMap<String, u32>,
    /// Pending outputs grouped by the height of the block in which the network will return
    /// them to the sender automatically if nobody accepted them (see `apply_block`).
    #[serde(default)]
    pub pending_expiry: BTreeMap<u64, Vec<OutPoint>>,
}

/// Outpoint of the ordinary output that replaces an expired pending output. It is derived
/// from the expired outpoint, so every node computes the same value.
pub fn sweep_outpoint(expired: &OutPoint) -> OutPoint {
    let mut h = Sha3_256::new();
    h.update(b"KOVIUM_PENDING_SWEEP_V1");
    h.update(expired.txid);
    h.update(expired.vout.to_le_bytes());
    OutPoint {
        txid: h.finalize().into(),
        vout: 0,
    }
}

impl BlockchainState {
    pub fn new_genesis(
        genesis_miner_address: &str,
        genesis_timestamp: u64,
        initial_target_bits: u32,
    ) -> Option<(Self, Block)> {
        Self::new_genesis_with_memo(
            genesis_miner_address,
            genesis_timestamp,
            initial_target_bits,
            "",
        )
    }

    /// Like `new_genesis`, with a headline written into the genesis coinbase.
    pub fn new_genesis_with_memo(
        genesis_miner_address: &str,
        genesis_timestamp: u64,
        initial_target_bits: u32,
        headline: &str,
    ) -> Option<(Self, Block)> {
        if genesis_miner_address.len() != EXPECTED_ADDRESS_LEN
            || !validate_address(genesis_miner_address)
            || compact_to_target(initial_target_bits).is_none()
        {
            return None;
        }

        let genesis_subsidy = scheduled_block_subsidy(0, 0);
        let coinbase = CoinbaseTransaction::create_with_memo(
            0,
            genesis_miner_address.to_string(),
            genesis_subsidy,
            headline,
        )?;
        let cb_txid = coinbase.txid();
        let merkle_root = merkle_root_from_txids(&[cb_txid]);

        let header = BlockHeader {
            version: BLOCK_VERSION_V1,
            height: 0,
            prev_hash: [0u8; 32],
            merkle_root,
            timestamp: genesis_timestamp,
            target_bits: initial_target_bits,
            nonce: 0,
        };
        let tip_hash = header.hash();

        let genesis_block = Block {
            header,
            coinbase,
            transactions: Vec::new(),
        };
        let state = Self::from_genesis_block(&genesis_block)?;
        debug_assert_eq!(state.tip_hash, tip_hash);

        Some((state, genesis_block))
    }

    /// Rebuilds the genesis state from an already stored genesis block.
    /// Used when the node restarts: the stored block is reused exactly as it was created.
    pub fn from_genesis_block(genesis: &Block) -> Option<Self> {
        let miner_address = &genesis.coinbase.miner_address;
        if genesis.header.version != BLOCK_VERSION_V1
            || genesis.header.height != 0
            || genesis.header.prev_hash != [0u8; 32]
            || !genesis.transactions.is_empty()
            || genesis.coinbase.block_height != 0
            || miner_address.len() != EXPECTED_ADDRESS_LEN
            || !validate_address(miner_address)
            || compact_to_target(genesis.header.target_bits).is_none()
            || genesis.coinbase.reward_atomic != scheduled_block_subsidy(0, 0)
            || !genesis.coinbase.memo_is_valid()
            || genesis.compute_merkle_root() != genesis.header.merkle_root
        {
            return None;
        }

        let cb_outpoint = OutPoint {
            txid: genesis.coinbase.txid(),
            vout: 0,
        };
        let mut utxo_set = BTreeMap::new();
        utxo_set.insert(
            cb_outpoint,
            coinbase_utxo(&genesis.coinbase, cb_outpoint, 0),
        );

        let mut recent_timestamps = VecDeque::with_capacity(MEDIAN_TIME_PAST_WINDOW);
        recent_timestamps.push_back(genesis.header.timestamp);

        Some(Self {
            height: 0,
            tip_hash: genesis.header.hash(),
            total_minted_atomic: u128::from(genesis.coinbase.reward_atomic),
            utxo_set,
            recent_timestamps,
            anchor_height: 0,
            anchor_timestamp: genesis.header.timestamp,
            anchor_target_bits: genesis.header.target_bits,
            current_target_bits: genesis.header.target_bits,
            genesis_hash: genesis.header.hash(),
            pending_window: VecDeque::new(),
            pending_counts: BTreeMap::new(),
            pending_expiry: BTreeMap::new(),
        })
    }

    pub fn median_time_past(&self) -> u64 {
        let mut sorted: Vec<u64> = self.recent_timestamps.iter().copied().collect();
        sorted.sort_unstable();
        sorted[sorted.len() / 2]
    }

    /// Total value of all unspent outputs. It never exceeds `total_minted_atomic` and equals it
    /// unless a miner claimed less than the block fees.
    pub fn total_utxo_value(&self) -> u128 {
        self.utxo_set
            .values()
            .map(|u| u128::from(u.amount_atomic))
            .sum()
    }

    /// Checks whether `tx` still fits into the block described by `budget` (transaction count,
    /// input count, pending outputs per block and pending outputs per recipient per 24 hours)
    /// and, if it fits, adds it to `budget`. On error `budget` is left unchanged.
    pub fn try_reserve_block_budget(
        &self,
        budget: &mut BlockBudget,
        tx: &Transaction,
    ) -> Result<(), BlockValidationError> {
        let new_transactions = budget.transactions.saturating_add(1);
        if new_transactions > MAX_BLOCK_TRANSACTIONS {
            return Err(BlockValidationError::TooManyTransactions(new_transactions));
        }
        let new_inputs = budget.inputs.saturating_add(tx.inputs.len());
        if new_inputs > MAX_BLOCK_INPUTS {
            return Err(BlockValidationError::TooManyInputs(new_inputs));
        }

        let mut added: BTreeMap<String, u32> = BTreeMap::new();
        let mut added_total: usize = 0;
        for out in &tx.outputs {
            if out.is_pending() {
                added_total += 1;
                *added.entry(out.recipient_address.clone()).or_insert(0) += 1;
            }
        }
        let new_pending_total = budget.pending_total.saturating_add(added_total);
        if new_pending_total > PENDING_MAX_PER_BLOCK {
            return Err(BlockValidationError::TooManyPendingInBlock(new_pending_total));
        }
        for (addr, n) in &added {
            let existing = self.pending_counts.get(addr).copied().unwrap_or(0);
            let in_block = budget.pending_by_recipient.get(addr).copied().unwrap_or(0);
            if existing.saturating_add(in_block).saturating_add(*n) > PENDING_MAX_PER_RECIPIENT {
                return Err(BlockValidationError::TooManyPendingForRecipient(addr.clone()));
            }
        }

        budget.transactions = new_transactions;
        budget.inputs = new_inputs;
        budget.pending_total = new_pending_total;
        for (addr, n) in added {
            *budget.pending_by_recipient.entry(addr).or_insert(0) += n;
        }
        Ok(())
    }

    /// Early check used when a transaction is submitted to the mempool: refuses it if it
    /// would give some recipient more than `PENDING_MAX_PER_RECIPIENT` pending transfers per
    /// 24 hours, counting the ones already in blocks and the ones already waiting in the
    /// mempool. Without this check the transaction would be accepted, lock the sender's coins
    /// and then never be mined.
    pub fn check_pending_recipient_limit<'a, I>(
        &self,
        tx: &Transaction,
        mempool_txs: I,
    ) -> Result<(), BlockValidationError>
    where
        I: IntoIterator<Item = &'a Transaction>,
    {
        let mut added: BTreeMap<String, u32> = BTreeMap::new();
        for out in &tx.outputs {
            if out.is_pending() {
                *added.entry(out.recipient_address.clone()).or_insert(0) += 1;
            }
        }
        if added.is_empty() {
            return Ok(());
        }
        let mut waiting: BTreeMap<String, u32> = BTreeMap::new();
        for other in mempool_txs {
            for out in &other.outputs {
                if out.is_pending() {
                    *waiting.entry(out.recipient_address.clone()).or_insert(0) += 1;
                }
            }
        }
        for (addr, n) in &added {
            let existing = self.pending_counts.get(addr).copied().unwrap_or(0);
            let queued = waiting.get(addr).copied().unwrap_or(0);
            if existing.saturating_add(queued).saturating_add(*n) > PENDING_MAX_PER_RECIPIENT {
                return Err(BlockValidationError::TooManyPendingForRecipient(addr.clone()));
            }
        }
        Ok(())
    }

    /// Records the recipients of the pending outputs created at `height` and forgets the ones
    /// that are older than the claim window plus the lock period.
    fn record_pending_outputs(&mut self, height: u64, recipients: Vec<String>) {
        if !recipients.is_empty() {
            for addr in &recipients {
                *self.pending_counts.entry(addr.clone()).or_insert(0) += 1;
            }
            self.pending_window.push_back((height, recipients));
        }

        let horizon = PENDING_WINDOW_BLOCKS + PENDING_LOCK_BLOCKS;
        loop {
            let oldest = self.pending_window.front().map(|(h, _)| *h);
            match oldest {
                Some(h) if height.saturating_sub(h) > horizon => {
                    if let Some((_, addrs)) = self.pending_window.pop_front() {
                        for addr in addrs {
                            let remove = match self.pending_counts.get_mut(&addr) {
                                Some(count) => {
                                    *count = count.saturating_sub(1);
                                    *count == 0
                                }
                                None => false,
                            };
                            if remove {
                                self.pending_counts.remove(&addr);
                            }
                        }
                    }
                }
                _ => break,
            }
        }
    }

    /// Atomically validates and applies a candidate block. If any consensus check fails,
    /// the state remains completely unmodified.
    pub fn apply_block(
        &mut self,
        block: &Block,
        current_unix_time: u64,
    ) -> Result<(), BlockValidationError> {
        if block.header.version != BLOCK_VERSION_V1 {
            return Err(BlockValidationError::UnsupportedBlockVersion(
                block.header.version,
            ));
        }
        if block.transactions.len() > MAX_BLOCK_TRANSACTIONS {
            return Err(BlockValidationError::TooManyTransactions(
                block.transactions.len(),
            ));
        }
        let expected_height = self
            .height
            .checked_add(1)
            .ok_or(BlockValidationError::InvalidBlockHeight {
                expected: u64::MAX,
                actual: block.header.height,
            })?;
        if block.header.height != expected_height {
            return Err(BlockValidationError::InvalidBlockHeight {
                expected: expected_height,
                actual: block.header.height,
            });
        }
        if block.header.prev_hash != self.tip_hash {
            return Err(BlockValidationError::PreviousHashMismatch);
        }

        let median_past = self.median_time_past();
        if block.header.timestamp <= median_past {
            return Err(BlockValidationError::TimestampBelowMedianPast {
                timestamp: block.header.timestamp,
                median_past,
            });
        }
        let max_future = current_unix_time.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS);
        if block.header.timestamp > max_future {
            return Err(BlockValidationError::TimestampTooFarInFuture {
                timestamp: block.header.timestamp,
                max_allowed: max_future,
            });
        }
        if block.header.target_bits != self.current_target_bits {
            return Err(BlockValidationError::InvalidDifficultyTarget {
                expected: self.current_target_bits,
                actual: block.header.target_bits,
            });
        }
        if !block.header.meets_pow_target() {
            return Err(BlockValidationError::InsufficientProofOfWork);
        }

        if block.compute_merkle_root() != block.header.merkle_root {
            return Err(BlockValidationError::MerkleRootMismatch);
        }

        let mut spent_existing_utxos: HashSet<OutPoint> = HashSet::new();
        let mut staged_new_utxos: BTreeMap<OutPoint, UtxoEntry> = BTreeMap::new();
        let mut total_fees_atomic: u64 = 0;
        let mut budget = BlockBudget::default();
        let mut block_pending_recipients: Vec<String> = Vec::new();
        let mut block_pending_outpoints: Vec<OutPoint> = Vec::new();

        // Automatic clean-up: pending transfers whose claim window and lock period are over
        // and that were never accepted go back to the sender, by network rule, in this block.
        // The expired output disappears and an ordinary output of the same amount, owned by the
        // sender, takes its place. This happens before any transaction of the block, so the
        // transactions already see the returned coins.
        if let Some(expiring) = self.pending_expiry.get(&expected_height) {
            for op in expiring {
                if let Some(entry) = self.utxo_set.get(op) {
                    if let Some(sender) = &entry.refund_address {
                        let returned = sweep_outpoint(op);
                        staged_new_utxos.insert(
                            returned,
                            UtxoEntry {
                                outpoint: returned,
                                owner_address: sender.clone(),
                                amount_atomic: entry.amount_atomic,
                                is_coinbase: false,
                                created_height: expected_height,
                                refund_address: None,
                            },
                        );
                        spent_existing_utxos.insert(*op);
                    }
                }
            }
        }

        for (tx_idx, tx) in block.transactions.iter().enumerate() {
            // Cheap block-limit checks first (size, pending limits), then full validation.
            self.try_reserve_block_budget(&mut budget, tx)?;

            tx.validate_against_utxos(expected_height, |op| {
                if spent_existing_utxos.contains(op) {
                    return None;
                }
                if let Some(staged) = staged_new_utxos.get(op) {
                    return Some(staged.clone());
                }
                self.utxo_set.get(op).cloned()
            })
            .map_err(|source| BlockValidationError::TransactionError { tx_index: tx_idx, source })?;

            total_fees_atomic = total_fees_atomic
                .checked_add(tx.fee_atomic)
                .ok_or(BlockValidationError::FeeOverflow)?;

            for inp in &tx.inputs {
                if staged_new_utxos.remove(&inp.previous_outpoint).is_none() {
                    spent_existing_utxos.insert(inp.previous_outpoint);
                }
            }

            let txid = tx.txid();
            for (vout_idx, out) in tx.outputs.iter().enumerate() {
                let op = OutPoint {
                    txid,
                    vout: vout_idx as u32,
                };
                if out.is_pending() {
                    block_pending_recipients.push(out.recipient_address.clone());
                    block_pending_outpoints.push(op);
                }
                staged_new_utxos.insert(op, out.to_utxo(op, expected_height));
            }
        }

        let scheduled_subsidy =
            scheduled_block_subsidy(expected_height, self.total_minted_atomic);
        block
            .coinbase
            .validate(
                expected_height,
                scheduled_subsidy,
                total_fees_atomic,
                self.total_minted_atomic,
            )
            .map_err(BlockValidationError::CoinbaseError)?;

        let cb_outpoint = OutPoint {
            txid: block.coinbase.txid(),
            vout: 0,
        };
        staged_new_utxos.insert(
            cb_outpoint,
            coinbase_utxo(&block.coinbase, cb_outpoint, expected_height),
        );

        // ---- every check passed: from here on the state is modified ----
        for spent_op in spent_existing_utxos {
            self.utxo_set.remove(&spent_op);
        }
        self.utxo_set.extend(staged_new_utxos);

        self.height = expected_height;
        self.tip_hash = block.header.hash();
        // Only NEW money counts as minted. The fees paid by users were already in circulation.
        self.total_minted_atomic = self.total_minted_atomic.saturating_add(u128::from(
            block.coinbase.new_issuance(total_fees_atomic),
        ));

        self.record_pending_outputs(expected_height, block_pending_recipients);

        // Forget what was just cleaned up, and schedule the clean-up of the new pending outputs.
        self.pending_expiry.remove(&expected_height);
        if !block_pending_outpoints.is_empty() {
            let sweep_height = expected_height
                .saturating_add(PENDING_WINDOW_BLOCKS)
                .saturating_add(PENDING_LOCK_BLOCKS)
                .saturating_add(1);
            self.pending_expiry
                .entry(sweep_height)
                .or_default()
                .extend(block_pending_outpoints);
        }

        if self.recent_timestamps.len() == MEDIAN_TIME_PAST_WINDOW {
            self.recent_timestamps.pop_front();
        }
        self.recent_timestamps.push_back(block.header.timestamp);

        self.current_target_bits = compute_next_asert_target_bits(
            self.anchor_target_bits,
            self.anchor_height,
            self.anchor_timestamp,
            self.height,
            block.header.timestamp,
        );

        Ok(())
    }
}

/// The UTXO created by a coinbase transaction.
fn coinbase_utxo(cb: &CoinbaseTransaction, outpoint: OutPoint, created_height: u64) -> UtxoEntry {
    UtxoEntry {
        outpoint,
        owner_address: cb.miner_address.clone(),
        amount_atomic: cb.reward_atomic,
        is_coinbase: true,
        created_height,
        refund_address: None,
    }
}

/// Computes deterministic block subsidy with 6-year halving and hard 24M KOV supply cap.
pub fn scheduled_block_subsidy(height: u64, already_minted_atomic: u128) -> u64 {
    if already_minted_atomic >= MAX_SUPPLY_ATOMIC {
        return 0;
    }
    let halvings = height / HALVING_INTERVAL_BLOCKS;
    if halvings >= 64 {
        return 0;
    }
    let base_subsidy = INITIAL_BLOCK_SUBSIDY_ATOMIC >> halvings;
    let remaining_supply = MAX_SUPPLY_ATOMIC - already_minted_atomic;
    let max_u64_remaining = u64::try_from(remaining_supply).unwrap_or(MAX_SUPPLY_U64);
    base_subsidy.min(max_u64_remaining)
}

/// Computes a domain-separated binary Merkle root over transaction IDs.
pub fn merkle_root_from_txids(txids: &[[u8; 32]]) -> [u8; 32] {
    if txids.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = txids
        .iter()
        .map(|txid| {
            let mut h = Sha3_256::new();
            h.update(DOMAIN_MERKLE_LEAF_V1);
            h.update(txid);
            h.finalize().into()
        })
        .collect();

    while level.len() > 1 {
        let mut next_level = Vec::with_capacity((level.len() + 1) / 2);
        for chunk in level.chunks(2) {
            let left = chunk[0];
            let right = if chunk.len() == 2 { chunk[1] } else { chunk[0] };
            let mut h = Sha3_256::new();
            h.update(DOMAIN_MERKLE_NODE_V1);
            h.update(left);
            h.update(right);
            next_level.push(h.finalize().into());
        }
        level = next_level;
    }
    level[0]
}

/// Converts 32-bit compact difficulty bits into a 256-bit big-endian target threshold.
pub fn compact_to_target(bits: u32) -> Option<[u8; 32]> {
    let exponent = (bits >> 24) as usize;
    let mantissa = bits & 0x00ff_ffff;
    if mantissa == 0 || (mantissa & 0x0080_0000) != 0 || exponent > 32 {
        return None;
    }
    let mut target = [0u8; 32];
    if exponent >= 3 {
        let start = 32 - exponent;
        target[start] = ((mantissa >> 16) & 0xff) as u8;
        target[start + 1] = ((mantissa >> 8) & 0xff) as u8;
        target[start + 2] = (mantissa & 0xff) as u8;
    } else {
        let shifted = mantissa >> (8 * (3 - exponent));
        target[31] = (shifted & 0xff) as u8;
        if exponent == 2 {
            target[30] = ((shifted >> 8) & 0xff) as u8;
        }
    }
    if target == [0u8; 32] {
        return None;
    }
    Some(target)
}

/// Converts a 256-bit big-endian target threshold back into 32-bit compact bits.
pub fn target_to_compact(target: &[u8; 32]) -> u32 {
    let first_non_zero = target.iter().position(|&b| b != 0);
    let Some(idx) = first_non_zero else {
        return 0;
    };
    let mut exponent = (32 - idx) as u32;
    let mut mantissa: u32 = (u32::from(target[idx]) << 16)
        | (u32::from(*target.get(idx + 1).unwrap_or(&0)) << 8)
        | u32::from(*target.get(idx + 2).unwrap_or(&0));

    if (mantissa & 0x0080_0000) != 0 {
        mantissa >>= 8;
        exponent += 1;
    }
    (exponent << 24) | (mantissa & 0x007f_ffff)
}

/// Deterministic, integer-only Q48 fixed-point ASERT exponential difficulty adjustment:
/// next_target = anchor_target * 2^((time_delta - ideal_time) / half_life)
pub fn compute_next_asert_target_bits(
    anchor_target_bits: u32,
    anchor_height: u64,
    anchor_timestamp: u64,
    current_height: u64,
    current_timestamp: u64,
) -> u32 {
    let Some(anchor_target) = compact_to_target(anchor_target_bits) else {
        return MAX_POW_TARGET_BITS;
    };
    let max_target = compact_to_target(MAX_POW_TARGET_BITS).unwrap_or([0xffu8; 32]);

    let height_delta = i128::from(current_height) - i128::from(anchor_height);
    let time_delta = i128::from(current_timestamp) - i128::from(anchor_timestamp);
    let ideal_time = height_delta * i128::from(TARGET_BLOCK_TIME_SECS);

    let exponent_q16 = ((time_delta - ideal_time) * 65_536) / ASERT_HALF_LIFE_SECS;
    let clamped_exp = exponent_q16.clamp(-16 * 65_536, 16 * 65_536);

    let shifts = (clamped_exp >> 16) as i32;
    let frac = (clamped_exp & 0xffff) as u128;

    let factor_q48: u128 = if frac == 0 {
        1u128 << 48
    } else {
        let poly = 195_766_423_245_049u128 * frac
            + 971_821_376u128 * frac * frac
            + 5_127u128 * frac * frac * frac
            + (1u128 << 47);
        (1u128 << 48) + (poly >> 16)
    };

    let mut acc = [0u8; 32];
    let mut carry: u128 = 0;
    for i in (0..32).rev() {
        let prod = u128::from(anchor_target[i]) * factor_q48 + carry;
        acc[i] = (prod & 0xff) as u8;
        carry = prod >> 8;
    }

    let mut wide = [0u8; 40];
    wide[0..8].copy_from_slice(&(carry as u64).to_be_bytes());
    wide[8..40].copy_from_slice(&acc);

    let rshift = (48 - shifts) as u32;
    let shifted_wide = right_shift_320(&wide, rshift);

    if shifted_wide[0..8].iter().any(|&b| b != 0) {
        return MAX_POW_TARGET_BITS;
    }

    let mut next_target = [0u8; 32];
    next_target.copy_from_slice(&shifted_wide[8..40]);

    if next_target > max_target {
        return MAX_POW_TARGET_BITS;
    }
    let compact = target_to_compact(&next_target);
    if compact == 0 {
        0x0300_0001
    } else {
        compact
    }
}

fn right_shift_320(bytes: &[u8; 40], bits: u32) -> [u8; 40] {
    let mut out = [0u8; 40];
    let byte_shift = (bits / 8) as usize;
    let bit_shift = bits % 8;
    if byte_shift >= 40 {
        return out;
    }

    for i in byte_shift..40 {
        let src_idx = i - byte_shift;
        let mut val = bytes[src_idx] >> bit_shift;
        if bit_shift > 0 && src_idx > 0 {
            val |= bytes[src_idx - 1] << (8 - bit_shift);
        }
        out[i] = val;
    }
    out
}

/// Loads the network's fixed genesis block that is embedded in this binary (`src/genesis.json`).
/// Every honest node uses exactly these bytes, so all nodes share one genesis fingerprint.
pub fn embedded_genesis_block() -> Result<Block, String> {
    let text = crate::config::GENESIS_BLOCK_JSON.trim();
    if text.is_empty() || text == "{}" {
        return Err(
            "this build has no embedded genesis block yet. Run: cargo run --release -- --make-genesis \
             then commit the printed file src/genesis.json"
                .to_string(),
        );
    }
    let block: Block =
        serde_json::from_str(text).map_err(|e| format!("embedded genesis block is not valid: {}", e))?;
    if BlockchainState::from_genesis_block(&block).is_none() {
        return Err("embedded genesis block failed consensus checks".to_string());
    }
    Ok(block)
}

/// Creates a brand new genesis block for a new network. Used only once, by `--make-genesis`.
pub fn generate_genesis_block(miner_address: &str, timestamp: u64, headline: &str) -> Option<Block> {
    BlockchainState::new_genesis_with_memo(
        miner_address,
        timestamp,
        LAUNCH_INITIAL_TARGET_BITS,
        headline,
    )
    .map(|(_, b)| b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SECONDS_PER_YEAR;
    use crate::crypto::QuantumKeypair;
    use crate::transaction::{
        build_payment, SpendInput, TxInput, TxOutput, COINBASE_MATURITY, MIN_TX_FEE_ATOMIC,
        PENDING_FEE_ATOMIC, TX_VERSION_V2,
    };

    const KOV: u64 = 100_000_000;
    const START_TS: u64 = 1_735_000_000;

    fn mine_block_nonce(block: &mut Block) {
        for nonce in 0..u64::MAX {
            block.header.nonce = nonce;
            if block.header.meets_pow_target() {
                return;
            }
        }
    }

    /// Builds and mines a block on top of `chain`. `extra_reward` lets a test create a greedy coinbase.
    fn make_block(
        chain: &BlockchainState,
        miner_addr: &str,
        ts: u64,
        txs: Vec<Transaction>,
        extra_reward: u64,
    ) -> Block {
        let height = chain.height + 1;
        let subsidy = scheduled_block_subsidy(height, chain.total_minted_atomic);
        let fees: u64 = txs.iter().map(|t| t.fee_atomic).sum();
        let cb = CoinbaseTransaction::create(
            height,
            miner_addr.to_string(),
            subsidy + fees + extra_reward,
        )
        .unwrap();
        let mut ids = vec![cb.txid()];
        ids.extend(txs.iter().map(|t| t.txid()));
        let mut blk = Block {
            header: BlockHeader {
                version: BLOCK_VERSION_V1,
                height,
                prev_hash: chain.tip_hash,
                merkle_root: merkle_root_from_txids(&ids),
                timestamp: ts,
                target_bits: chain.current_target_bits,
                nonce: 0,
            },
            coinbase: cb,
            transactions: txs,
        };
        mine_block_nonce(&mut blk);
        blk
    }

    /// Mines `blocks` empty blocks. Returns the chain, the current timestamp and the coinbase
    /// outputs (genesis first) so tests can spend them.
    fn mined_chain(miner: &QuantumKeypair, blocks: u64) -> (BlockchainState, u64, Vec<SpendInput>) {
        let mut ts = START_TS;
        let (mut chain, genesis) =
            BlockchainState::new_genesis(&miner.address(), ts, DEFAULT_INITIAL_TARGET_BITS)
                .expect("genesis creation");
        let mut coinbases = vec![SpendInput {
            outpoint: OutPoint {
                txid: genesis.coinbase.txid(),
                vout: 0,
            },
            amount_atomic: genesis.coinbase.reward_atomic,
        }];
        for _ in 1..=blocks {
            ts += TARGET_BLOCK_TIME_SECS;
            let blk = make_block(&chain, &miner.address(), ts, Vec::new(), 0);
            coinbases.push(SpendInput {
                outpoint: OutPoint {
                    txid: blk.coinbase.txid(),
                    vout: 0,
                },
                amount_atomic: blk.coinbase.reward_atomic,
            });
            chain.apply_block(&blk, ts).expect("empty block must apply");
        }
        (chain, ts, coinbases)
    }

    fn dummy_tx(inputs: usize, outputs: Vec<TxOutput>) -> Transaction {
        Transaction {
            version: TX_VERSION_V2,
            inputs: (0..inputs)
                .map(|_| TxInput {
                    previous_outpoint: OutPoint {
                        txid: [0u8; 32],
                        vout: 0,
                    },
                })
                .collect(),
            outputs,
            fee_atomic: 0,
            sender_pubkey: Vec::new(),
            signature: Vec::new(),
        }
    }

    #[test]
    fn test_mempool_check_counts_waiting_pending_transfers() {
        let kp = QuantumKeypair::generate();
        let (chain, _genesis) =
            BlockchainState::new_genesis(&kp.address(), START_TS, DEFAULT_INITIAL_TARGET_BITS)
                .unwrap();
        let victim = QuantumKeypair::generate();
        let sender = kp.address();
        let make = |n: usize| {
            dummy_tx(
                1,
                (0..n)
                    .map(|_| TxOutput::pending(&victim.address(), KOV, &sender))
                    .collect(),
            )
        };
        let waiting = vec![make(3)];
        assert!(chain.check_pending_recipient_limit(&make(2), waiting.iter()).is_ok());
        assert!(matches!(
            chain.check_pending_recipient_limit(&make(3), waiting.iter()),
            Err(BlockValidationError::TooManyPendingForRecipient(_))
        ));
        let normal = dummy_tx(1, vec![TxOutput::normal(&victim.address(), KOV)]);
        assert!(chain.check_pending_recipient_limit(&normal, waiting.iter()).is_ok());
    }

    #[test]
    fn test_restore_state_from_stored_genesis_block() {
        let kp = QuantumKeypair::generate();
        let addr = kp.address();
        let (original, genesis) =
            BlockchainState::new_genesis(&addr, START_TS, DEFAULT_INITIAL_TARGET_BITS).unwrap();
        let restored = BlockchainState::from_genesis_block(&genesis).unwrap();
        assert_eq!(restored.tip_hash, original.tip_hash);
        assert_eq!(restored.height, original.height);
        assert_eq!(restored.total_minted_atomic, original.total_minted_atomic);
        assert_eq!(restored.utxo_set.len(), original.utxo_set.len());
        assert_eq!(restored.total_utxo_value(), restored.total_minted_atomic);

        // A genesis block with a tampered merkle root must be rejected
        let mut bad = genesis.clone();
        bad.header.merkle_root[0] ^= 0x01;
        assert!(BlockchainState::from_genesis_block(&bad).is_none());

        // A genesis block with a tampered reward must be rejected
        let mut greedy = genesis.clone();
        greedy.coinbase.reward_atomic += 1;
        assert!(BlockchainState::from_genesis_block(&greedy).is_none());
    }

    #[test]
    fn test_mining_transfers_intra_block_chain_and_supply_invariant() {
        let miner = QuantumKeypair::generate();
        let alice = QuantumKeypair::generate();
        let bob = QuantumKeypair::generate();

        let (mut chain, mut ts, coinbases) = mined_chain(&miner, COINBASE_MATURITY);
        assert_eq!(chain.total_utxo_value(), chain.total_minted_atomic);
        let genesis_cb = coinbases[0];
        let spend_height = COINBASE_MATURITY + 1;
        ts += TARGET_BLOCK_TIME_SECS;

        let fee1 = MIN_TX_FEE_ATOMIC;
        let alice_val = KOV;
        let tx1 = build_payment(
            &miner,
            &[genesis_cb],
            vec![TxOutput::normal(&alice.address(), alice_val)],
            fee1,
            &miner.address(),
        )
        .unwrap();
        let tx1_alice_outpoint = OutPoint {
            txid: tx1.txid(),
            vout: 0,
        };
        let fee2 = MIN_TX_FEE_ATOMIC;
        let tx2 = build_payment(
            &alice,
            &[SpendInput {
                outpoint: tx1_alice_outpoint,
                amount_atomic: alice_val,
            }],
            vec![TxOutput::normal(&bob.address(), alice_val - fee2)],
            fee2,
            &alice.address(),
        )
        .unwrap();
        let tx2_bob_outpoint = OutPoint {
            txid: tx2.txid(),
            vout: 0,
        };

        // A greedy coinbase (one atomic unit too much) must be rejected.
        let tip_before = chain.tip_hash;
        let greedy = make_block(&chain, &miner.address(), ts, vec![tx1.clone(), tx2.clone()], 1);
        assert!(matches!(
            chain.apply_block(&greedy, ts),
            Err(BlockValidationError::CoinbaseError(
                TxValidationError::CoinbaseExceedsSupplyCap
            ))
        ));
        assert_eq!(chain.tip_hash, tip_before);

        // The same transaction twice in one block is rejected, and the state stays untouched.
        let bad_block = make_block(
            &chain,
            &miner.address(),
            ts,
            vec![tx1.clone(), tx2.clone(), tx2.clone()],
            0,
        );
        assert!(matches!(
            chain.apply_block(&bad_block, ts),
            Err(BlockValidationError::TransactionError { tx_index: 2, .. })
        ));
        assert_eq!(chain.tip_hash, tip_before);
        assert!(chain.utxo_set.contains_key(&genesis_cb.outpoint));

        // The valid block with a chained spend inside it is accepted.
        let valid_block = make_block(&chain, &miner.address(), ts, vec![tx1, tx2], 0);
        chain
            .apply_block(&valid_block, ts)
            .expect("valid block with intra-block chained spend must succeed");

        assert_eq!(chain.height, spend_height);
        assert!(!chain.utxo_set.contains_key(&genesis_cb.outpoint));
        assert!(!chain.utxo_set.contains_key(&tx1_alice_outpoint));
        assert!(chain.utxo_set.contains_key(&tx2_bob_outpoint));
        assert_eq!(
            chain.utxo_set[&tx2_bob_outpoint].amount_atomic,
            alice_val - fee2
        );

        // No coin appears from nowhere and none is lost: value in UTXOs == minted.
        assert_eq!(chain.total_utxo_value(), chain.total_minted_atomic);

        // Replaying the same block is rejected (height no longer matches).
        assert!(matches!(
            chain.apply_block(&valid_block, ts),
            Err(BlockValidationError::InvalidBlockHeight { .. })
        ));
    }

    #[test]
    fn test_pending_transfer_flow_in_a_real_chain() {
        let miner = QuantumKeypair::generate();
        let alice = QuantumKeypair::generate();

        let (mut chain, mut ts, coinbases) = mined_chain(&miner, COINBASE_MATURITY);
        let funding = coinbases[0];

        // The miner sends 1.5 KOV to Alice as a PENDING (reversible) transfer.
        let pending_amount = 15 * KOV / 10;
        ts += TARGET_BLOCK_TIME_SECS;
        let create = build_payment(
            &miner,
            &[funding],
            vec![TxOutput::pending(&alice.address(), pending_amount, &miner.address())],
            PENDING_FEE_ATOMIC,
            &miner.address(),
        )
        .unwrap();
        let pending_op = OutPoint {
            txid: create.txid(),
            vout: 0,
        };
        let blk = make_block(&chain, &miner.address(), ts, vec![create], 0);
        chain.apply_block(&blk, ts).expect("pending creation must apply");

        let entry = chain.utxo_set[&pending_op].clone();
        assert_eq!(entry.owner_address, alice.address());
        assert_eq!(entry.refund_address, Some(miner.address()));
        assert_eq!(entry.amount_atomic, pending_amount);
        assert_eq!(chain.pending_counts.get(&alice.address()), Some(&1));
        assert_eq!(chain.total_utxo_value(), chain.total_minted_atomic);

        // The sender can NOT take the money back during the claim window.
        ts += TARGET_BLOCK_TIME_SECS;
        let sender_grab = build_payment(
            &miner,
            &[SpendInput {
                outpoint: pending_op,
                amount_atomic: pending_amount,
            }],
            vec![],
            MIN_TX_FEE_ATOMIC,
            &miner.address(),
        )
        .unwrap();
        let tip_before = chain.tip_hash;
        let grab_block = make_block(&chain, &miner.address(), ts, vec![sender_grab], 0);
        assert!(matches!(
            chain.apply_block(&grab_block, ts),
            Err(BlockValidationError::TransactionError {
                source: TxValidationError::InputOwnerMismatch(0),
                ..
            })
        ));
        assert_eq!(chain.tip_hash, tip_before);

        // The recipient accepts it: the money becomes hers and final.
        let accept = build_payment(
            &alice,
            &[SpendInput {
                outpoint: pending_op,
                amount_atomic: pending_amount,
            }],
            vec![],
            MIN_TX_FEE_ATOMIC,
            &alice.address(),
        )
        .unwrap();
        let accepted_op = OutPoint {
            txid: accept.txid(),
            vout: 0,
        };
        let accept_block = make_block(&chain, &miner.address(), ts, vec![accept], 0);
        chain.apply_block(&accept_block, ts).expect("acceptance must apply");

        assert!(!chain.utxo_set.contains_key(&pending_op));
        let final_entry = &chain.utxo_set[&accepted_op];
        assert_eq!(final_entry.owner_address, alice.address());
        assert_eq!(final_entry.refund_address, None);
        assert_eq!(final_entry.amount_atomic, pending_amount - MIN_TX_FEE_ATOMIC);
        assert_eq!(chain.total_utxo_value(), chain.total_minted_atomic);
    }

    #[test]
    fn test_expired_pending_transfers_return_to_the_sender_automatically() {
        let miner = QuantumKeypair::generate();
        let alice = QuantumKeypair::generate();

        let (mut chain, mut ts, coinbases) = mined_chain(&miner, COINBASE_MATURITY + 2);
        let amount = KOV;

        // Two pending transfers from the miner to Alice, in the same block.
        let make_pending = |funding: SpendInput| {
            build_payment(
                &miner,
                &[funding],
                vec![TxOutput::pending(&alice.address(), amount, &miner.address())],
                PENDING_FEE_ATOMIC,
                &miner.address(),
            )
            .unwrap()
        };
        let tx_a = make_pending(coinbases[0]); // will expire
        let tx_b = make_pending(coinbases[1]); // Alice will accept this one
        let op_a = OutPoint { txid: tx_a.txid(), vout: 0 };
        let op_b = OutPoint { txid: tx_b.txid(), vout: 0 };
        // The first transaction pays the change to the miner as well; remember the miner's
        // balance so we can check that only `amount` comes back.
        ts += TARGET_BLOCK_TIME_SECS;
        let blk = make_block(&chain, &miner.address(), ts, vec![tx_a, tx_b], 0);
        chain.apply_block(&blk, ts).expect("pending creation must apply");
        let created_at = chain.height;
        assert!(chain.utxo_set.contains_key(&op_a) && chain.utxo_set.contains_key(&op_b));
        assert_eq!(chain.total_utxo_value(), chain.total_minted_atomic);

        // Alice accepts transfer B inside the claim window.
        ts += TARGET_BLOCK_TIME_SECS;
        let accept = build_payment(
            &alice,
            &[SpendInput { outpoint: op_b, amount_atomic: amount }],
            vec![],
            MIN_TX_FEE_ATOMIC,
            &alice.address(),
        )
        .unwrap();
        let accept_block = make_block(&chain, &miner.address(), ts, vec![accept], 0);
        chain.apply_block(&accept_block, ts).expect("acceptance must apply");
        assert!(!chain.utxo_set.contains_key(&op_b));

        // Mine empty blocks up to the last block of the lock period: nothing is returned yet.
        let last_lock = created_at + PENDING_WINDOW_BLOCKS + PENDING_LOCK_BLOCKS;
        while chain.height < last_lock {
            ts += TARGET_BLOCK_TIME_SECS;
            let b = make_block(&chain, &miner.address(), ts, vec![], 0);
            chain.apply_block(&b, ts).expect("empty block must apply");
        }
        let returned = sweep_outpoint(&op_a);
        assert!(chain.utxo_set.contains_key(&op_a), "still pending during the lock period");
        assert!(!chain.utxo_set.contains_key(&returned));

        // A state saved to disk and loaded again (what a snapshot does) must be identical, and
        // the rest of this test then runs on the loaded copy.
        let saved = serde_json::to_vec(&chain).unwrap();
        let mut chain: BlockchainState = serde_json::from_slice(&saved).unwrap();
        assert_eq!(
            serde_json::to_vec(&chain).unwrap(),
            saved,
            "a snapshot must round-trip exactly"
        );

        // Nobody can take it by transaction in the refund phase, not even the sender.
        let lookup = |o: &OutPoint| chain.utxo_set.get(o).cloned();
        let grab = build_payment(
            &miner,
            &[SpendInput { outpoint: op_a, amount_atomic: amount }],
            vec![],
            MIN_TX_FEE_ATOMIC,
            &miner.address(),
        )
        .unwrap();
        assert!(matches!(
            grab.validate_against_utxos(last_lock + 1, lookup),
            Err(TxValidationError::PendingLocked(_))
        ));

        // The next block returns the coins to the miner by itself.
        ts += TARGET_BLOCK_TIME_SECS;
        let sweep_block = make_block(&chain, &miner.address(), ts, vec![], 0);
        chain.apply_block(&sweep_block, ts).expect("sweep block must apply");
        assert!(!chain.utxo_set.contains_key(&op_a), "expired output must be gone");
        let back = chain.utxo_set[&returned].clone();
        assert_eq!(back.owner_address, miner.address());
        assert_eq!(back.amount_atomic, amount);
        assert_eq!(back.refund_address, None);
        assert!(!back.is_coinbase);
        assert_eq!(back.created_height, chain.height);
        assert!(chain.pending_expiry.is_empty(), "nothing left to clean up");
        assert_eq!(chain.total_utxo_value(), chain.total_minted_atomic, "no money created or lost");

        // The returned coins are ordinary money: the miner can spend them in the next block.
        ts += TARGET_BLOCK_TIME_SECS;
        let spend_back = build_payment(
            &miner,
            &[SpendInput { outpoint: returned, amount_atomic: amount }],
            vec![TxOutput::normal(&alice.address(), amount - MIN_TX_FEE_ATOMIC)],
            MIN_TX_FEE_ATOMIC,
            &miner.address(),
        )
        .unwrap();
        let next = make_block(&chain, &miner.address(), ts, vec![spend_back], 0);
        chain.apply_block(&next, ts).expect("returned coins must be spendable");
    }

    #[test]
    fn test_block_budget_limits() {
        let miner = QuantumKeypair::generate();
        let (chain, _genesis_unused) = BlockchainState::new_genesis(
            &miner.address(),
            START_TS,
            DEFAULT_INITIAL_TARGET_BITS,
        )
        .unwrap();
        let sender = miner.address();

        // ---- at most 50 pending outputs per block ----
        let recipients: Vec<QuantumKeypair> = (0..11).map(|_| QuantumKeypair::generate()).collect();
        let mut budget = BlockBudget::default();
        for r in recipients.iter().take(10) {
            let outs: Vec<TxOutput> = (0..5)
                .map(|_| TxOutput::pending(&r.address(), KOV, &sender))
                .collect();
            chain
                .try_reserve_block_budget(&mut budget, &dummy_tx(1, outs))
                .expect("5 pending to one recipient is allowed");
        }
        assert_eq!(budget.pending_total, PENDING_MAX_PER_BLOCK);
        let one_more = dummy_tx(1, vec![TxOutput::pending(&recipients[10].address(), KOV, &sender)]);
        assert_eq!(
            chain.try_reserve_block_budget(&mut budget, &one_more),
            Err(BlockValidationError::TooManyPendingInBlock(PENDING_MAX_PER_BLOCK + 1))
        );
        assert_eq!(budget.pending_total, PENDING_MAX_PER_BLOCK, "a refused tx must not change the budget");
        assert_eq!(budget.transactions, 10);

        // ---- at most 5 pending per recipient per 24 hours ----
        let victim = &recipients[0];
        let mut budget = BlockBudget::default();
        let five: Vec<TxOutput> = (0..5)
            .map(|_| TxOutput::pending(&victim.address(), KOV, &sender))
            .collect();
        chain.try_reserve_block_budget(&mut budget, &dummy_tx(1, five)).unwrap();
        let sixth = dummy_tx(1, vec![TxOutput::pending(&victim.address(), KOV, &sender)]);
        assert_eq!(
            chain.try_reserve_block_budget(&mut budget, &sixth),
            Err(BlockValidationError::TooManyPendingForRecipient(victim.address()))
        );
        // Another recipient is not affected.
        let other = dummy_tx(1, vec![TxOutput::pending(&recipients[1].address(), KOV, &sender)]);
        assert!(chain.try_reserve_block_budget(&mut budget, &other).is_ok());

        // ---- the limit also counts pending outputs from earlier blocks ----
        let mut chain_with_history = chain.clone();
        chain_with_history
            .pending_counts
            .insert(recipients[2].address(), PENDING_MAX_PER_RECIPIENT);
        let mut budget = BlockBudget::default();
        let late = dummy_tx(1, vec![TxOutput::pending(&recipients[2].address(), KOV, &sender)]);
        assert!(matches!(
            chain_with_history.try_reserve_block_budget(&mut budget, &late),
            Err(BlockValidationError::TooManyPendingForRecipient(_))
        ));
        // Normal outputs are never limited by the pending rules.
        let normal = dummy_tx(1, vec![TxOutput::normal(&recipients[2].address(), KOV)]);
        assert!(chain_with_history.try_reserve_block_budget(&mut budget, &normal).is_ok());

        // ---- input and transaction count limits ----
        let mut budget = BlockBudget::default();
        assert!(chain.try_reserve_block_budget(&mut budget, &dummy_tx(64, vec![])).is_ok());
        assert!(chain.try_reserve_block_budget(&mut budget, &dummy_tx(64, vec![])).is_ok());
        assert_eq!(
            chain.try_reserve_block_budget(&mut budget, &dummy_tx(64, vec![])),
            Err(BlockValidationError::TooManyInputs(192))
        );

        let mut budget = BlockBudget::default();
        for _ in 0..MAX_BLOCK_TRANSACTIONS {
            assert!(chain.try_reserve_block_budget(&mut budget, &dummy_tx(1, vec![])).is_ok());
        }
        assert_eq!(
            chain.try_reserve_block_budget(&mut budget, &dummy_tx(1, vec![])),
            Err(BlockValidationError::TooManyTransactions(MAX_BLOCK_TRANSACTIONS + 1))
        );
    }

    #[test]
    fn test_pending_window_forgets_old_transfers() {
        let kp = QuantumKeypair::generate();
        let (mut chain, _g) =
            BlockchainState::new_genesis(&kp.address(), START_TS, DEFAULT_INITIAL_TARGET_BITS)
                .unwrap();
        let r = kp.address();
        let horizon = PENDING_WINDOW_BLOCKS + PENDING_LOCK_BLOCKS;

        chain.record_pending_outputs(10, vec![r.clone(), r.clone(), r.clone()]);
        assert_eq!(chain.pending_counts[&r], 3);

        // Still counted at the very edge of the window ...
        chain.record_pending_outputs(10 + horizon, vec![]);
        assert_eq!(chain.pending_counts[&r], 3);
        // ... and forgotten one block later, so a victim can receive pending transfers again.
        chain.record_pending_outputs(10 + horizon + 1, vec![]);
        assert!(chain.pending_counts.is_empty());
        assert!(chain.pending_window.is_empty());
    }

    #[test]
    fn test_block_header_checks_reject_wrong_chain_position() {
        let miner = QuantumKeypair::generate();
        let (mut chain, _g) = BlockchainState::new_genesis(
            &miner.address(),
            START_TS,
            DEFAULT_INITIAL_TARGET_BITS,
        )
        .unwrap();
        let ts = START_TS + TARGET_BLOCK_TIME_SECS;

        let mut wrong_prev = make_block(&chain, &miner.address(), ts, Vec::new(), 0);
        wrong_prev.header.prev_hash[0] ^= 0x01;
        assert_eq!(
            chain.apply_block(&wrong_prev, ts),
            Err(BlockValidationError::PreviousHashMismatch)
        );

        let mut wrong_height = make_block(&chain, &miner.address(), ts, Vec::new(), 0);
        wrong_height.header.height += 1;
        assert!(matches!(
            chain.apply_block(&wrong_height, ts),
            Err(BlockValidationError::InvalidBlockHeight { .. })
        ));

        // A timestamp not after the median time past is rejected.
        let old = make_block(&chain, &miner.address(), START_TS, Vec::new(), 0);
        assert!(matches!(
            chain.apply_block(&old, ts),
            Err(BlockValidationError::TimestampBelowMedianPast { .. })
        ));
    }

    #[test]
    fn test_asert_exact_mathematical_precision_and_halving() {
        assert_eq!(scheduled_block_subsidy(0, 0), INITIAL_BLOCK_SUBSIDY_ATOMIC);
        assert_eq!(
            scheduled_block_subsidy(HALVING_INTERVAL_BLOCKS, 0),
            INITIAL_BLOCK_SUBSIDY_ATOMIC / 2
        );
        assert_eq!(scheduled_block_subsidy(0, MAX_SUPPLY_ATOMIC), 0);

        // The ASERT half-life must be a whole number of blocks for these checks.
        let half_life = ASERT_HALF_LIFE_SECS as u64;
        assert_eq!(half_life % TARGET_BLOCK_TIME_SECS, 0);
        let ideal_blocks = half_life / TARGET_BLOCK_TIME_SECS;

        let anchor_bits = 0x1d00_ffff;
        let anchor_ts = 1_000_000u64;

        let unchanged = compute_next_asert_target_bits(
            anchor_bits,
            0,
            anchor_ts,
            ideal_blocks,
            anchor_ts + half_life,
        );
        assert_eq!(unchanged, anchor_bits);

        let fast_bits =
            compute_next_asert_target_bits(anchor_bits, 0, anchor_ts, ideal_blocks, anchor_ts);
        let anchor_target = compact_to_target(anchor_bits).unwrap();
        let fast_target = compact_to_target(fast_bits).unwrap();
        assert_eq!(fast_target[4], anchor_target[4] >> 1);

        let half_step_bits = compute_next_asert_target_bits(
            anchor_bits,
            0,
            anchor_ts,
            ideal_blocks,
            anchor_ts + half_life / 2,
        );
        let half_step_target = compact_to_target(half_step_bits).unwrap();
        assert_eq!(half_step_target[4], 0xb5);

        let slow_bits = compute_next_asert_target_bits(
            anchor_bits,
            0,
            anchor_ts,
            ideal_blocks,
            anchor_ts + 2 * half_life,
        );
        let slow_target = compact_to_target(slow_bits).unwrap();
        assert_eq!(slow_target[3], 0x01);
        assert_eq!(slow_target[4], 0xff);
        assert_eq!(slow_target[5], 0xfe);
    }

    #[test]
    fn test_emission_schedule_never_exceeds_the_cap() {
        // Halving every 6 years at the configured block time.
        assert_eq!(HALVING_INTERVAL_BLOCKS * TARGET_BLOCK_TIME_SECS, 6 * SECONDS_PER_YEAR);

        // Add up every halving epoch: the total can never pass 24,000,000 KOV,
        // and it comes within one KOV of it.
        let mut total: u128 = 0;
        let mut subsidy = INITIAL_BLOCK_SUBSIDY_ATOMIC;
        while subsidy > 0 {
            total += u128::from(subsidy) * u128::from(HALVING_INTERVAL_BLOCKS);
            subsidy >>= 1;
        }
        assert!(total <= MAX_SUPPLY_ATOMIC);
        assert!(total > MAX_SUPPLY_ATOMIC - u128::from(KOV));

        // About 2 million KOV are issued per year, so the cap cannot be reached early.
        let per_year = u128::from(INITIAL_BLOCK_SUBSIDY_ATOMIC)
            * u128::from(SECONDS_PER_YEAR / TARGET_BLOCK_TIME_SECS);
        assert!(per_year < 2_100_000 * u128::from(KOV));
        assert!(per_year > 1_900_000 * u128::from(KOV));
    }

    #[test]
    fn test_genesis_json_roundtrip_gives_identical_fingerprint() {
        let kp = QuantumKeypair::generate();
        let block = generate_genesis_block(&kp.address(), 1_800_000_000, "Test headline").unwrap();

        let json = serde_json::to_string(&block).unwrap();
        let parsed: Block = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.header.hash(), block.header.hash());

        let s1 = BlockchainState::from_genesis_block(&block).unwrap();
        let s2 = BlockchainState::from_genesis_block(&parsed).unwrap();
        assert_eq!(s1.tip_hash, s2.tip_hash);
        assert_eq!(s1.genesis_hash, s2.genesis_hash);
        assert_eq!(s1.genesis_hash, block.header.hash());

        // A tampered genesis block is rejected.
        let mut bad = parsed.clone();
        bad.header.merkle_root[0] ^= 0x01;
        assert!(BlockchainState::from_genesis_block(&bad).is_none());

        // The chain state itself survives a JSON round trip (this is what the node stores).
        let state_json = serde_json::to_string(&s1).unwrap();
        let state_back: BlockchainState = serde_json::from_str(&state_json).unwrap();
        assert_eq!(state_back.tip_hash, s1.tip_hash);
        assert_eq!(state_back.utxo_set.len(), s1.utxo_set.len());
    }

    // ------------------------------------------------------------------------------------
    // Security tests: attacks that must be rejected, with the chain state left untouched.
    // ------------------------------------------------------------------------------------

    #[test]
    fn test_security_double_spend_and_replay() {
        let miner = QuantumKeypair::generate();
        let alice = QuantumKeypair::generate();
        let bob = QuantumKeypair::generate();
        let (mut chain, mut ts, coinbases) = mined_chain(&miner, COINBASE_MATURITY);
        let funding = coinbases[0];
        ts += TARGET_BLOCK_TIME_SECS;

        // Two DIFFERENT payments that spend the SAME coin.
        let to_alice = build_payment(
            &miner,
            &[funding],
            vec![TxOutput::normal(&alice.address(), KOV)],
            MIN_TX_FEE_ATOMIC,
            &miner.address(),
        )
        .unwrap();
        let to_bob = build_payment(
            &miner,
            &[funding],
            vec![TxOutput::normal(&bob.address(), KOV)],
            MIN_TX_FEE_ATOMIC,
            &miner.address(),
        )
        .unwrap();

        // Both in one block: the second one is rejected and nothing changes.
        let tip_before = chain.tip_hash;
        let utxo_count_before = chain.utxo_set.len();
        let both = make_block(&chain, &miner.address(), ts, vec![to_alice.clone(), to_bob.clone()], 0);
        assert!(matches!(
            chain.apply_block(&both, ts),
            Err(BlockValidationError::TransactionError {
                tx_index: 1,
                source: TxValidationError::UnknownOrSpentUtxo(_)
            })
        ));
        assert_eq!(chain.tip_hash, tip_before);
        assert_eq!(chain.utxo_set.len(), utxo_count_before);

        // The first one alone is fine.
        let ok_block = make_block(&chain, &miner.address(), ts, vec![to_alice.clone()], 0);
        chain.apply_block(&ok_block, ts).expect("first payment must apply");
        assert_eq!(chain.total_utxo_value(), chain.total_minted_atomic);

        // Later: the competing payment and a replay of the first one are both rejected.
        ts += TARGET_BLOCK_TIME_SECS;
        for tx in [to_bob, to_alice] {
            let tip = chain.tip_hash;
            let blk = make_block(&chain, &miner.address(), ts, vec![tx], 0);
            assert!(matches!(
                chain.apply_block(&blk, ts),
                Err(BlockValidationError::TransactionError {
                    source: TxValidationError::UnknownOrSpentUtxo(_),
                    ..
                })
            ));
            assert_eq!(chain.tip_hash, tip);
        }
        assert_eq!(chain.total_utxo_value(), chain.total_minted_atomic);
    }

    #[test]
    fn test_security_theft_tampering_and_low_fee() {
        let miner = QuantumKeypair::generate();
        let thief = QuantumKeypair::generate();
        let (mut chain, mut ts, coinbases) = mined_chain(&miner, COINBASE_MATURITY);
        let funding = coinbases[0];
        ts += TARGET_BLOCK_TIME_SECS;
        let tip = chain.tip_hash;

        // A thief signs a spend of the miner's coin with the thief's own key.
        let stolen = build_payment(
            &thief,
            &[funding],
            vec![TxOutput::normal(&thief.address(), KOV)],
            MIN_TX_FEE_ATOMIC,
            &thief.address(),
        )
        .unwrap();
        let blk = make_block(&chain, &miner.address(), ts, vec![stolen], 0);
        assert!(matches!(
            chain.apply_block(&blk, ts),
            Err(BlockValidationError::TransactionError {
                source: TxValidationError::InputOwnerMismatch(0),
                ..
            })
        ));

        // A valid payment whose recipient is swapped to the thief after signing.
        let honest = build_payment(
            &miner,
            &[funding],
            vec![TxOutput::normal(&miner.address(), KOV)],
            MIN_TX_FEE_ATOMIC,
            &miner.address(),
        )
        .unwrap();
        let mut tampered = honest.clone();
        tampered.outputs[0].recipient_address = thief.address();
        let blk = make_block(&chain, &miner.address(), ts, vec![tampered], 0);
        assert!(matches!(
            chain.apply_block(&blk, ts),
            Err(BlockValidationError::TransactionError {
                source: TxValidationError::InvalidInputSignature(0),
                ..
            })
        ));

        // A fee below the minimum.
        let mut cheap = honest.clone();
        cheap.fee_atomic = MIN_TX_FEE_ATOMIC - 1;
        let blk = make_block(&chain, &miner.address(), ts, vec![cheap], 0);
        assert!(matches!(
            chain.apply_block(&blk, ts),
            Err(BlockValidationError::TransactionError {
                source: TxValidationError::FeeBelowMinimum { .. },
                ..
            })
        ));

        assert_eq!(chain.tip_hash, tip);
        assert_eq!(chain.total_utxo_value(), chain.total_minted_atomic);
    }

    #[test]
    fn test_security_immature_coinbase_and_amount_overflow() {
        let miner = QuantumKeypair::generate();
        let (mut chain, mut ts, coinbases) = mined_chain(&miner, 5);
        ts += TARGET_BLOCK_TIME_SECS;

        // Spending a coinbase before 100 blocks have passed.
        let early = build_payment(
            &miner,
            &[coinbases[0]],
            vec![TxOutput::normal(&miner.address(), KOV)],
            MIN_TX_FEE_ATOMIC,
            &miner.address(),
        )
        .unwrap();
        let blk = make_block(&chain, &miner.address(), ts, vec![early], 0);
        assert!(matches!(
            chain.apply_block(&blk, ts),
            Err(BlockValidationError::TransactionError {
                source: TxValidationError::ImmatureCoinbase { .. },
                ..
            })
        ));

        // Outputs whose sum overflows 64 bits must be rejected without a panic.
        let huge = dummy_tx(
            1,
            vec![
                TxOutput::normal(&miner.address(), u64::MAX),
                TxOutput::normal(&miner.address(), u64::MAX),
            ],
        );
        assert!(huge.validate_structural_bounds().is_err());
        assert!(huge
            .validate_against_utxos(10, |_| None)
            .is_err());
    }

    #[test]
    fn test_security_pending_rules_in_blocks() {
        let miner = QuantumKeypair::generate();
        let alice = QuantumKeypair::generate();
        let mallory = QuantumKeypair::generate();
        let (mut chain, mut ts, coinbases) = mined_chain(&miner, COINBASE_MATURITY);
        let funding = coinbases[0];
        ts += TARGET_BLOCK_TIME_SECS;
        let tip = chain.tip_hash;

        // A pending transfer to an address that refuses pending transfers.
        let valid_pending = build_payment(
            &miner,
            &[funding],
            vec![TxOutput::pending(&alice.address(), KOV, &miner.address())],
            PENDING_FEE_ATOMIC,
            &miner.address(),
        )
        .unwrap();
        // (The builder refuses invalid transactions, so we alter a valid one after building.)
        let mut refused = valid_pending.clone();
        refused.outputs[0].recipient_address = alice.address_direct_only();
        let blk = make_block(&chain, &miner.address(), ts, vec![refused], 0);
        assert!(matches!(
            chain.apply_block(&blk, ts),
            Err(BlockValidationError::TransactionError {
                source: TxValidationError::RecipientRefusesPending(0),
                ..
            })
        ));

        // A pending transfer below the 1 KOV minimum (anti-spam).
        let mut tiny = valid_pending.clone();
        tiny.outputs[0].amount_atomic = KOV / 2;
        let blk = make_block(&chain, &miner.address(), ts, vec![tiny], 0);
        assert!(matches!(
            chain.apply_block(&blk, ts),
            Err(BlockValidationError::TransactionError {
                source: TxValidationError::PendingBelowMinimum(0),
                ..
            })
        ));

        // A pending transfer with the ordinary (too low) fee.
        let mut cheap = valid_pending.clone();
        cheap.fee_atomic = MIN_TX_FEE_ATOMIC;
        let blk = make_block(&chain, &miner.address(), ts, vec![cheap], 0);
        assert!(matches!(
            chain.apply_block(&blk, ts),
            Err(BlockValidationError::TransactionError {
                source: TxValidationError::FeeBelowMinimum { .. },
                ..
            })
        ));
        assert_eq!(chain.tip_hash, tip);

        // A valid pending transfer, then a stranger tries to accept it.
        let create = build_payment(
            &miner,
            &[funding],
            vec![TxOutput::pending(&alice.address(), KOV, &miner.address())],
            PENDING_FEE_ATOMIC,
            &miner.address(),
        )
        .unwrap();
        let pending_op = OutPoint {
            txid: create.txid(),
            vout: 0,
        };
        let blk = make_block(&chain, &miner.address(), ts, vec![create], 0);
        chain.apply_block(&blk, ts).expect("valid pending transfer");

        ts += TARGET_BLOCK_TIME_SECS;
        let stranger = build_payment(
            &mallory,
            &[SpendInput {
                outpoint: pending_op,
                amount_atomic: KOV,
            }],
            vec![],
            MIN_TX_FEE_ATOMIC,
            &mallory.address(),
        )
        .unwrap();
        let tip = chain.tip_hash;
        let blk = make_block(&chain, &miner.address(), ts, vec![stranger], 0);
        assert!(matches!(
            chain.apply_block(&blk, ts),
            Err(BlockValidationError::TransactionError {
                source: TxValidationError::InputOwnerMismatch(0),
                ..
            })
        ));
        assert_eq!(chain.tip_hash, tip);
        assert_eq!(chain.total_utxo_value(), chain.total_minted_atomic);
    }

    #[test]
    fn test_embedded_genesis_reports_a_clear_error_when_missing() {
        // While src/genesis.json is the placeholder, loading must fail with a helpful message.
        // Once a real genesis block is committed, it must load and pass consensus checks.
        match embedded_genesis_block() {
            Ok(block) => assert_eq!(block.header.height, 0),
            Err(msg) => assert!(msg.contains("--make-genesis") || msg.contains("genesis")),
        }
    }

    #[test]
    fn test_launch_difficulty_is_valid_and_harder_than_the_test_difficulty() {
        let launch = compact_to_target(LAUNCH_INITIAL_TARGET_BITS).expect("launch bits are valid");
        let easy = compact_to_target(DEFAULT_INITIAL_TARGET_BITS).unwrap();
        let floor = compact_to_target(MAX_POW_TARGET_BITS).unwrap();
        assert!(launch < easy, "launch difficulty must be harder than the test difficulty");
        assert!(launch <= floor);

        // Exactly on schedule, the difficulty must stay where it is.
        let ts = 1_000_000u64;
        let same = compute_next_asert_target_bits(
            LAUNCH_INITIAL_TARGET_BITS,
            0,
            ts,
            1,
            ts + TARGET_BLOCK_TIME_SECS,
        );
        assert_eq!(same, LAUNCH_INITIAL_TARGET_BITS);

        // Blocks that come far too fast make it harder, never easier.
        let harder = compute_next_asert_target_bits(LAUNCH_INITIAL_TARGET_BITS, 0, ts, 500, ts + 10);
        assert!(compact_to_target(harder).unwrap() < launch);
    }

    #[test]
    fn test_genesis_block_can_carry_a_headline() {
        let kp = QuantumKeypair::generate();
        let addr = kp.address();
        let headline = "Example Times 01/Jan/2027 headline goes here";

        let (plain_state, plain) =
            BlockchainState::new_genesis(&addr, START_TS, DEFAULT_INITIAL_TARGET_BITS).unwrap();
        let (state, with_headline) = BlockchainState::new_genesis_with_memo(
            &addr,
            START_TS,
            DEFAULT_INITIAL_TARGET_BITS,
            headline,
        )
        .unwrap();

        // The headline is written in the block and is part of its fingerprint.
        assert!(serde_json::to_string(&with_headline).unwrap().contains(headline));
        assert!(!serde_json::to_string(&plain).unwrap().contains("memo"));
        assert_ne!(state.tip_hash, plain_state.tip_hash);

        // Both load back exactly as stored.
        let restored = BlockchainState::from_genesis_block(&with_headline).unwrap();
        assert_eq!(restored.tip_hash, state.tip_hash);
        let json = serde_json::to_string(&with_headline).unwrap();
        let reread: Block = serde_json::from_str(&json).unwrap();
        assert_eq!(
            BlockchainState::from_genesis_block(&reread).unwrap().tip_hash,
            state.tip_hash
        );

        // Too long a headline is refused.
        let long = "x".repeat(crate::transaction::MAX_COINBASE_MEMO_BYTES + 1);
        assert!(BlockchainState::new_genesis_with_memo(
            &addr,
            START_TS,
            DEFAULT_INITIAL_TARGET_BITS,
            &long
        )
        .is_none());
    }
}
