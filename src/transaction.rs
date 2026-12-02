//! Transparent transactions of the Kovium network (TX_VERSION_V2).
//!
//! * Amounts and addresses are public, like Bitcoin (UTXO model).
//! * Every input is authorized by an ML-DSA-65 (post-quantum) signature.
//! * Inputs must equal outputs plus fee EXACTLY (no inflation is possible).
//! * An output is either `Normal` (final at once) or `Pending` (a reversible transfer):
//!     - claim phase  (first `PENDING_WINDOW_BLOCKS` blocks): only the RECIPIENT can spend it;
//!     - lock phase   (next `PENDING_LOCK_BLOCKS` blocks): NOBODY can spend it;
//!     - refund phase (after that): no transaction can spend it any more. The very first block
//!       of this phase automatically returns the coins to the sender (see `apply_block`).
//!   The phases follow block heights only, so no two parties can ever race at the boundary.

use crate::config::MAX_SUPPLY_ATOMIC;
use crate::crypto::{
    address_accepts_pending, public_key_bytes, signature_bytes, validate_address,
    verify_pubkey_matches_address, verify_transaction_signature, QuantumKeypair, ADDRESS_HEX_LEN,
    ADDRESS_PREFIX, MAX_SUPPLY_U64,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::HashSet;
use std::fmt;

/// Current canonical transaction format version (transparent model).
pub const TX_VERSION_V2: u8 = 2;

/// Maximum inputs allowed per transaction to prevent CPU/memory DoS attacks.
pub const MAX_TX_INPUTS: usize = 64;

/// Maximum outputs allowed per transaction.
pub const MAX_TX_OUTPUTS: usize = 16;

/// Minimum anti-spam network fee for an ordinary transaction (0.00001 KOV).
pub const MIN_TX_FEE_ATOMIC: u64 = 1_000;

/// Minimum fee PER pending output (0.0001 KOV, ten times the ordinary minimum).
/// The fee is paid to the miner and is never refunded, whether the transfer is accepted or not.
pub const PENDING_FEE_ATOMIC: u64 = 10_000;

/// Minimum amount of a pending transfer: 1 KOV. Smaller amounts must be sent directly.
pub const PENDING_MIN_AMOUNT_ATOMIC: u64 = 100_000_000;

/// Claim window of a pending transfer in blocks: 24 hours at 30 seconds per block.
pub const PENDING_WINDOW_BLOCKS: u64 = 2_880;

/// Lock period after the claim window in blocks (about 5 minutes) during which nobody can
/// spend the output. It protects against chain reorganizations around the boundary.
pub const PENDING_LOCK_BLOCKS: u64 = 10;

/// Number of confirmations required before a coinbase reward output can be spent.
pub const COINBASE_MATURITY: u64 = 100;

/// Exact expected byte length of a `kov1` address.
pub const EXPECTED_ADDRESS_LEN: usize = ADDRESS_PREFIX.len() + ADDRESS_HEX_LEN;

/// Domain separation tags for canonical transaction hashing.
const DOMAIN_TX_DIGEST_V2: &[u8] = b"KOVIUM_MAINNET_TX_CANONICAL_DIGEST_V2";
const DOMAIN_TXID_V2: &[u8] = b"KOVIUM_MAINNET_TXID_V2";
const DOMAIN_COINBASE_V2: &[u8] = b"KOVIUM_MAINNET_COINBASE_V2";
const DOMAIN_COINBASE_MEMO_V1: &[u8] = b"KOVIUM_MAINNET_COINBASE_MEMO_V1";

/// Longest free text (in bytes) a miner may put in a coinbase transaction. In the genesis block
/// it carries the launch headline.
pub const MAX_COINBASE_MEMO_BYTES: usize = 100;

/// Serializes byte vectors as hex text, which is about half the size of a JSON number list.
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        hex::decode(text).map_err(serde::de::Error::custom)
    }
}

// compile-time sanity: the amounts must fit in a u64 and the window must be set.
const _: () = assert!(MAX_SUPPLY_ATOMIC <= u64::MAX as u128);
const _: () = assert!(PENDING_WINDOW_BLOCKS > 0);

/// Comprehensive consensus error variants for transaction validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxValidationError {
    UnsupportedVersion(u8),
    EmptyInputs,
    TooManyInputs(usize),
    EmptyOutputs,
    TooManyOutputs(usize),
    FeeBelowMinimum { fee: u64, required: u64 },
    FeeExceedsMaxSupply(u64),
    MalformedPublicKeyLength { input_idx: usize, actual: usize },
    MalformedSignatureLength { input_idx: usize, actual: usize },
    DuplicateInput(OutPoint),
    InvalidRecipientAddress(usize),
    InvalidRefundAddress(usize),
    ZeroAmountOutput(usize),
    OutputAmountTooLarge(usize),
    PendingBelowMinimum(usize),
    RecipientRefusesPending(usize),
    UnknownOrSpentUtxo(OutPoint),
    ImmatureCoinbase {
        outpoint: OutPoint,
        created_height: u64,
        current_height: u64,
    },
    InputOwnerMismatch(usize),
    PendingLocked(OutPoint),
    InvalidInputSignature(usize),
    AmountMismatch { inputs: u128, outputs_plus_fee: u128 },
    CoinbaseHeightMismatch { expected: u64, actual: u64 },
    CoinbaseInvalidRecipient,
    CoinbaseExceedsSupplyCap,
    CoinbaseMemoInvalid,
}

impl fmt::Display for TxValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "unsupported transaction version: {}", v),
            Self::EmptyInputs => write!(f, "transaction must contain at least one input"),
            Self::TooManyInputs(n) => {
                write!(f, "transaction input count {} exceeds limit {}", n, MAX_TX_INPUTS)
            }
            Self::EmptyOutputs => write!(f, "transaction must contain at least one output"),
            Self::TooManyOutputs(n) => write!(
                f,
                "transaction output count {} exceeds limit {}",
                n, MAX_TX_OUTPUTS
            ),
            Self::FeeBelowMinimum { fee, required } => {
                write!(f, "transaction fee {} is below the required minimum {}", fee, required)
            }
            Self::FeeExceedsMaxSupply(fee) => write!(f, "transaction fee {} exceeds max supply", fee),
            Self::MalformedPublicKeyLength { input_idx, actual } => write!(
                f,
                "invalid ML-DSA-65 public key length {} at input {} (expected {})",
                actual,
                input_idx,
                public_key_bytes()
            ),
            Self::MalformedSignatureLength { input_idx, actual } => write!(
                f,
                "invalid ML-DSA-65 signature length {} at input {} (expected {})",
                actual,
                input_idx,
                signature_bytes()
            ),
            Self::DuplicateInput(op) => {
                write!(f, "duplicate input outpoint in transaction: {:?}", op)
            }
            Self::InvalidRecipientAddress(idx) => {
                write!(f, "invalid recipient kov1 address at output {}", idx)
            }
            Self::InvalidRefundAddress(idx) => {
                write!(f, "invalid refund kov1 address at output {}", idx)
            }
            Self::ZeroAmountOutput(idx) => write!(f, "output {} has a zero amount", idx),
            Self::OutputAmountTooLarge(idx) => {
                write!(f, "output {} amount exceeds the maximum supply", idx)
            }
            Self::PendingBelowMinimum(idx) => write!(
                f,
                "pending output {} is below the minimum pending amount {}",
                idx, PENDING_MIN_AMOUNT_ATOMIC
            ),
            Self::RecipientRefusesPending(idx) => write!(
                f,
                "recipient of output {} accepts direct transfers only (pending refused)",
                idx
            ),
            Self::UnknownOrSpentUtxo(op) => {
                write!(f, "referenced UTXO does not exist or is already spent: {:?}", op)
            }
            Self::ImmatureCoinbase {
                outpoint,
                created_height,
                current_height,
            } => write!(
                f,
                "coinbase UTXO {:?} created at height {} is immature at height {}",
                outpoint, created_height, current_height
            ),
            Self::InputOwnerMismatch(idx) => write!(
                f,
                "the signing key is not allowed to spend the UTXO at input {} in its current phase",
                idx
            ),
            Self::PendingLocked(op) => write!(
                f,
                "pending output {:?} is in its lock period and cannot be spent by anyone yet",
                op
            ),
            Self::InvalidInputSignature(idx) => {
                write!(f, "invalid post-quantum signature at input {}", idx)
            }
            Self::AmountMismatch { inputs, outputs_plus_fee } => write!(
                f,
                "inputs ({}) must equal outputs plus fee ({})",
                inputs, outputs_plus_fee
            ),
            Self::CoinbaseHeightMismatch { expected, actual } => write!(
                f,
                "coinbase block height {} does not match expected chain height {}",
                actual, expected
            ),
            Self::CoinbaseInvalidRecipient => {
                write!(f, "invalid miner kov1 address in coinbase transaction")
            }
            Self::CoinbaseExceedsSupplyCap => {
                write!(f, "coinbase reward exceeds scheduled subsidy + fees or the 24M supply cap")
            }
            Self::CoinbaseMemoInvalid => {
                write!(
                    f,
                    "coinbase memo is longer than {} bytes or contains control characters",
                    MAX_COINBASE_MEMO_BYTES
                )
            }
        }
    }
}

impl std::error::Error for TxValidationError {}

/// Unique reference to an unspent transaction output (UTXO).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OutPoint {
    pub txid: [u8; 32],
    pub vout: u32,
}

/// Phase of a pending output, decided only by block heights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingPhase {
    /// Only the recipient can spend ("accept") the output.
    Claim,
    /// Nobody can spend the output.
    Lock,
    /// Expired: no transaction can spend it; the network returns the coins to the sender
    /// automatically in the first block of this phase.
    Refund,
}

/// Phase of a pending output created at `created_height` when seen from `current_height`
/// (the height of the block that would contain the spending transaction).
pub fn pending_phase(created_height: u64, current_height: u64) -> PendingPhase {
    let age = current_height.saturating_sub(created_height);
    if age <= PENDING_WINDOW_BLOCKS {
        PendingPhase::Claim
    } else if age <= PENDING_WINDOW_BLOCKS + PENDING_LOCK_BLOCKS {
        PendingPhase::Lock
    } else {
        PendingPhase::Refund
    }
}

/// Consensus-verified UTXO record stored in the node state database.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoEntry {
    pub outpoint: OutPoint,
    /// Owner of the coins. For a pending output this is the RECIPIENT (who can accept it).
    pub owner_address: String,
    pub amount_atomic: u64,
    pub is_coinbase: bool,
    pub created_height: u64,
    /// `Some(address)` marks a pending (reversible) output: the address that gets the coins
    /// back if the recipient does not accept in time. `None` for ordinary outputs.
    #[serde(default)]
    pub refund_address: Option<String>,
}

impl UtxoEntry {
    pub fn is_pending(&self) -> bool {
        self.refund_address.is_some()
    }

    /// Phase of this output at `height`, or `None` if it is not a pending output.
    pub fn pending_phase_at(&self, height: u64) -> Option<PendingPhase> {
        self.refund_address
            .as_ref()
            .map(|_| pending_phase(self.created_height, height))
    }
}

/// Transaction input: a reference to the unspent output being spent. The public key and the
/// post-quantum signature that authorise it are stored once per transaction, not per input,
/// because they are large (about 5 KB) and identical for every input.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TxInput {
    pub previous_outpoint: OutPoint,
}

/// Kind of a transaction output.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutputKind {
    /// Final at once, owned by the recipient.
    #[default]
    Normal,
    /// Reversible transfer: the recipient must accept it within 24 hours or the coins
    /// return to `refund_address`.
    Pending { refund_address: String },
}

/// Transparent transaction output: a public amount paid to a public address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOutput {
    pub recipient_address: String,
    pub amount_atomic: u64,
    #[serde(default)]
    pub kind: OutputKind,
}

impl TxOutput {
    pub fn normal(recipient_address: &str, amount_atomic: u64) -> Self {
        Self {
            recipient_address: recipient_address.to_string(),
            amount_atomic,
            kind: OutputKind::Normal,
        }
    }

    pub fn pending(recipient_address: &str, amount_atomic: u64, refund_address: &str) -> Self {
        Self {
            recipient_address: recipient_address.to_string(),
            amount_atomic,
            kind: OutputKind::Pending {
                refund_address: refund_address.to_string(),
            },
        }
    }

    pub fn is_pending(&self) -> bool {
        matches!(self.kind, OutputKind::Pending { .. })
    }

    /// The UTXO record this output becomes once it is included in a block at `created_height`.
    pub fn to_utxo(&self, outpoint: OutPoint, created_height: u64) -> UtxoEntry {
        let refund_address = match &self.kind {
            OutputKind::Normal => None,
            OutputKind::Pending { refund_address } => Some(refund_address.clone()),
        };
        UtxoEntry {
            outpoint,
            owner_address: self.recipient_address.clone(),
            amount_atomic: self.amount_atomic,
            is_coinbase: false,
            created_height,
            refund_address,
        }
    }
}

/// Full transparent mainnet transaction.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Transaction {
    pub version: u8,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub fee_atomic: u64,
    /// ML-DSA-65 public key of the spender. Every input must belong to this key.
    #[serde(with = "hex_bytes")]
    pub sender_pubkey: Vec<u8>,
    /// One ML-DSA-65 signature over the signing digest, covering all inputs and outputs.
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
}

impl Transaction {
    /// Number of pending (reversible) outputs in this transaction.
    pub fn pending_output_count(&self) -> usize {
        self.outputs.iter().filter(|o| o.is_pending()).count()
    }

    /// Minimum fee this transaction must pay: the ordinary minimum, or ten times that
    /// for each pending output it creates.
    pub fn required_fee(&self) -> u64 {
        let pending = self.pending_output_count() as u64;
        if pending == 0 {
            MIN_TX_FEE_ATOMIC
        } else {
            PENDING_FEE_ATOMIC.saturating_mul(pending)
        }
    }

    /// Enforces O(1) structural and byte-size bounds across all fields before any hashing
    /// or cryptographic verification occurs, preventing CPU/memory DoS attacks.
    pub fn validate_structural_bounds(&self) -> Result<(), TxValidationError> {
        if self.version != TX_VERSION_V2 {
            return Err(TxValidationError::UnsupportedVersion(self.version));
        }
        if self.inputs.is_empty() {
            return Err(TxValidationError::EmptyInputs);
        }
        if self.inputs.len() > MAX_TX_INPUTS {
            return Err(TxValidationError::TooManyInputs(self.inputs.len()));
        }
        if self.outputs.is_empty() {
            return Err(TxValidationError::EmptyOutputs);
        }
        if self.outputs.len() > MAX_TX_OUTPUTS {
            return Err(TxValidationError::TooManyOutputs(self.outputs.len()));
        }
        let required = self.required_fee();
        if self.fee_atomic < required {
            return Err(TxValidationError::FeeBelowMinimum {
                fee: self.fee_atomic,
                required,
            });
        }
        if self.fee_atomic > MAX_SUPPLY_U64 {
            return Err(TxValidationError::FeeExceedsMaxSupply(self.fee_atomic));
        }

        let expected_pk_len = public_key_bytes();
        let expected_sig_len = signature_bytes();

        if self.sender_pubkey.len() != expected_pk_len {
            return Err(TxValidationError::MalformedPublicKeyLength {
                input_idx: 0,
                actual: self.sender_pubkey.len(),
            });
        }
        if self.signature.len() != expected_sig_len {
            return Err(TxValidationError::MalformedSignatureLength {
                input_idx: 0,
                actual: self.signature.len(),
            });
        }

        for (idx, out) in self.outputs.iter().enumerate() {
            if out.recipient_address.len() != EXPECTED_ADDRESS_LEN
                || !validate_address(&out.recipient_address)
            {
                return Err(TxValidationError::InvalidRecipientAddress(idx));
            }
            if out.amount_atomic == 0 {
                return Err(TxValidationError::ZeroAmountOutput(idx));
            }
            if out.amount_atomic > MAX_SUPPLY_U64 {
                return Err(TxValidationError::OutputAmountTooLarge(idx));
            }
            if let OutputKind::Pending { refund_address } = &out.kind {
                if refund_address.len() != EXPECTED_ADDRESS_LEN || !validate_address(refund_address)
                {
                    return Err(TxValidationError::InvalidRefundAddress(idx));
                }
                if out.amount_atomic < PENDING_MIN_AMOUNT_ATOMIC {
                    return Err(TxValidationError::PendingBelowMinimum(idx));
                }
                if !address_accepts_pending(&out.recipient_address) {
                    return Err(TxValidationError::RecipientRefusesPending(idx));
                }
            }
        }

        Ok(())
    }

    /// Computes the canonical signing digest after enforcing strict structural size bounds.
    pub fn checked_signing_digest(&self) -> Result<[u8; 32], TxValidationError> {
        self.validate_structural_bounds()?;
        Ok(self.raw_signing_digest())
    }

    /// Computes the canonical signing digest covering the version, every input outpoint and
    /// public key, every output (address, amount and kind) and the fee.
    pub fn raw_signing_digest(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(DOMAIN_TX_DIGEST_V2);
        hasher.update([self.version]);

        hasher.update((self.sender_pubkey.len() as u64).to_le_bytes());
        hasher.update(&self.sender_pubkey);

        hasher.update((self.inputs.len() as u64).to_le_bytes());
        for inp in &self.inputs {
            hasher.update(inp.previous_outpoint.txid);
            hasher.update(inp.previous_outpoint.vout.to_le_bytes());
        }

        hasher.update((self.outputs.len() as u64).to_le_bytes());
        for out in &self.outputs {
            hasher.update((out.recipient_address.len() as u64).to_le_bytes());
            hasher.update(out.recipient_address.as_bytes());
            hasher.update(out.amount_atomic.to_le_bytes());
            match &out.kind {
                OutputKind::Normal => hasher.update([0u8]),
                OutputKind::Pending { refund_address } => {
                    hasher.update([1u8]);
                    hasher.update((refund_address.len() as u64).to_le_bytes());
                    hasher.update(refund_address.as_bytes());
                }
            }
        }

        hasher.update(self.fee_atomic.to_le_bytes());
        hasher.finalize().into()
    }

    /// Computes the 32-byte transaction ID binding the canonical digest and all signatures.
    pub fn txid(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(DOMAIN_TXID_V2);
        hasher.update(self.raw_signing_digest());
        hasher.update((self.signature.len() as u64).to_le_bytes());
        hasher.update(&self.signature);
        hasher.finalize().into()
    }

    /// Executes full consensus validation in strict DoS-resistant order:
    /// 1. O(1) structural and byte-size bounds check.
    /// 2. Duplicate-input, UTXO existence, coinbase maturity, pending phase and ownership checks.
    /// 3. Exact conservation: sum of inputs == sum of outputs + fee.
    /// 4. One post-quantum ML-DSA-65 signature verification for the whole transaction.
    ///
    /// `current_height` is the height of the block that would contain this transaction.
    pub fn validate_against_utxos<F>(
        &self,
        current_height: u64,
        utxo_lookup: F,
    ) -> Result<Vec<UtxoEntry>, TxValidationError>
    where
        F: Fn(&OutPoint) -> Option<UtxoEntry>,
    {
        // Stage 1: strict structural bounds before any hashing or crypto
        let digest = self.checked_signing_digest()?;

        // Stage 2: UTXO lookup, duplicate prevention, maturity, phase and ownership
        let mut seen_outpoints = HashSet::with_capacity(self.inputs.len());
        let mut resolved_utxos = Vec::with_capacity(self.inputs.len());
        let mut total_in: u128 = 0;

        for (idx, inp) in self.inputs.iter().enumerate() {
            if !seen_outpoints.insert(inp.previous_outpoint) {
                return Err(TxValidationError::DuplicateInput(inp.previous_outpoint));
            }

            let utxo = utxo_lookup(&inp.previous_outpoint)
                .ok_or(TxValidationError::UnknownOrSpentUtxo(inp.previous_outpoint))?;

            if utxo.is_coinbase {
                let maturity_height = utxo.created_height.saturating_add(COINBASE_MATURITY);
                if current_height < maturity_height {
                    return Err(TxValidationError::ImmatureCoinbase {
                        outpoint: inp.previous_outpoint,
                        created_height: utxo.created_height,
                        current_height,
                    });
                }
            }

            // Who may spend this output right now?
            let authorized_address: &String = match &utxo.refund_address {
                None => &utxo.owner_address,
                Some(_) => match pending_phase(utxo.created_height, current_height) {
                    PendingPhase::Claim => &utxo.owner_address,
                    // Lock: nobody. Refund: the network itself returns the coins to the
                    // sender at the start of this block, so no transaction may touch them.
                    PendingPhase::Lock | PendingPhase::Refund => {
                        return Err(TxValidationError::PendingLocked(inp.previous_outpoint));
                    }
                },
            };
            if !verify_pubkey_matches_address(&self.sender_pubkey, authorized_address) {
                return Err(TxValidationError::InputOwnerMismatch(idx));
            }

            total_in += u128::from(utxo.amount_atomic);
            resolved_utxos.push(utxo);
        }

        // Stage 3: exact conservation of value
        let mut total_out: u128 = u128::from(self.fee_atomic);
        for out in &self.outputs {
            total_out += u128::from(out.amount_atomic);
        }
        if total_in != total_out {
            return Err(TxValidationError::AmountMismatch {
                inputs: total_in,
                outputs_plus_fee: total_out,
            });
        }

        // Stage 4: verify the single post-quantum signature that covers every input
        if !verify_transaction_signature(&self.sender_pubkey, &digest, &self.signature) {
            return Err(TxValidationError::InvalidInputSignature(0));
        }

        Ok(resolved_utxos)
    }
}

/// Block reward issuance transaction (transparent: the reward amount is public).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoinbaseTransaction {
    pub block_height: u64,
    pub miner_address: String,
    pub reward_atomic: u64,
    /// Free text chosen by the miner (a tag, or the headline in the genesis block).
    /// Empty by default. Old data without this field still loads.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub memo: String,
}

impl CoinbaseTransaction {
    /// Creates a coinbase transaction, or `None` if the address or amount is invalid.
    pub fn create(block_height: u64, miner_address: String, reward_atomic: u64) -> Option<Self> {
        if miner_address.len() != EXPECTED_ADDRESS_LEN
            || !validate_address(&miner_address)
            || reward_atomic > MAX_SUPPLY_U64
        {
            return None;
        }
        Some(Self {
            block_height,
            miner_address,
            reward_atomic,
            memo: String::new(),
        })
    }

    /// Like `create`, with a free text memo (at most `MAX_COINBASE_MEMO_BYTES` bytes, no control
    /// characters). Returns `None` if anything is invalid.
    pub fn create_with_memo(
        block_height: u64,
        miner_address: String,
        reward_atomic: u64,
        memo: &str,
    ) -> Option<Self> {
        let mut cb = Self::create(block_height, miner_address, reward_atomic)?;
        cb.memo = memo.to_string();
        if !cb.memo_is_valid() {
            return None;
        }
        Some(cb)
    }

    /// True if the memo is short enough and holds only printable characters.
    pub fn memo_is_valid(&self) -> bool {
        self.memo.len() <= MAX_COINBASE_MEMO_BYTES && !self.memo.chars().any(|c| c.is_control())
    }

    /// Computes the 32-byte coinbase transaction ID binding height, miner and reward.
    pub fn txid(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(DOMAIN_COINBASE_V2);
        hasher.update(self.block_height.to_le_bytes());
        hasher.update((self.miner_address.len() as u64).to_le_bytes());
        hasher.update(self.miner_address.as_bytes());
        hasher.update(self.reward_atomic.to_le_bytes());
        // An empty memo adds nothing, so every coinbase created before the memo existed keeps
        // exactly the same id.
        if !self.memo.is_empty() {
            hasher.update(DOMAIN_COINBASE_MEMO_V1);
            hasher.update((self.memo.len() as u64).to_le_bytes());
            hasher.update(self.memo.as_bytes());
        }
        hasher.finalize().into()
    }

    /// The part of the reward that is NEW money (the rest are fees recycled from users).
    pub fn new_issuance(&self, total_block_fees_atomic: u64) -> u64 {
        self.reward_atomic.saturating_sub(total_block_fees_atomic)
    }

    /// Validates that the coinbase matches the exact current block height, does not exceed
    /// the scheduled block subsidy plus block fees, and never breaches the 24M KOV supply cap.
    pub fn validate(
        &self,
        expected_height: u64,
        scheduled_subsidy_atomic: u64,
        total_block_fees_atomic: u64,
        already_minted_atomic: u128,
    ) -> Result<(), TxValidationError> {
        if self.block_height != expected_height {
            return Err(TxValidationError::CoinbaseHeightMismatch {
                expected: expected_height,
                actual: self.block_height,
            });
        }
        if self.miner_address.len() != EXPECTED_ADDRESS_LEN
            || !validate_address(&self.miner_address)
        {
            return Err(TxValidationError::CoinbaseInvalidRecipient);
        }
        if !self.memo_is_valid() {
            return Err(TxValidationError::CoinbaseMemoInvalid);
        }

        let max_allowed_reward = scheduled_subsidy_atomic
            .checked_add(total_block_fees_atomic)
            .ok_or(TxValidationError::CoinbaseExceedsSupplyCap)?;

        if self.reward_atomic > max_allowed_reward || self.reward_atomic > MAX_SUPPLY_U64 {
            return Err(TxValidationError::CoinbaseExceedsSupplyCap);
        }

        let new_total_minted = already_minted_atomic
            .checked_add(u128::from(self.new_issuance(total_block_fees_atomic)))
            .ok_or(TxValidationError::CoinbaseExceedsSupplyCap)?;

        if new_total_minted > MAX_SUPPLY_ATOMIC {
            return Err(TxValidationError::CoinbaseExceedsSupplyCap);
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Transaction building (shared by the command-line wallet, the WASM wallet and the tests)
// ---------------------------------------------------------------------------------------------

/// An unspent output the wallet wants to spend.
#[derive(Clone, Copy, Debug)]
pub struct SpendInput {
    pub outpoint: OutPoint,
    pub amount_atomic: u64,
}

/// Builds and signs a transaction spending `inputs` and paying `outputs`.
/// Whatever remains after the outputs and the fee returns to `change_address` as a normal output.
/// Every input is signed by `keypair`, so every input must be spendable by that key.
pub fn build_payment(
    keypair: &QuantumKeypair,
    inputs: &[SpendInput],
    outputs: Vec<TxOutput>,
    fee_atomic: u64,
    change_address: &str,
) -> Result<Transaction, String> {
    if inputs.is_empty() {
        return Err("no inputs to spend".to_string());
    }
    if !validate_address(change_address) {
        return Err("change address is not valid".to_string());
    }
    let mut total_in: u64 = 0;
    for i in inputs {
        total_in = total_in
            .checked_add(i.amount_atomic)
            .ok_or_else(|| "input total overflow".to_string())?;
    }
    let mut total_out: u64 = fee_atomic;
    for o in &outputs {
        total_out = total_out
            .checked_add(o.amount_atomic)
            .ok_or_else(|| "output total overflow".to_string())?;
    }
    if total_in < total_out {
        return Err(format!(
            "not enough funds: inputs hold {} atomic units but {} are needed",
            total_in, total_out
        ));
    }

    let mut all_outputs = outputs;
    let change = total_in - total_out;
    if change > 0 {
        all_outputs.push(TxOutput::normal(change_address, change));
    }

    let pk = keypair.public_key_bytes();
    let tx_inputs: Vec<TxInput> = inputs
        .iter()
        .map(|i| TxInput {
            previous_outpoint: i.outpoint,
        })
        .collect();

    let mut tx = Transaction {
        version: TX_VERSION_V2,
        inputs: tx_inputs,
        outputs: all_outputs,
        fee_atomic,
        sender_pubkey: pk,
        signature: vec![0u8; signature_bytes()],
    };

    let digest = tx
        .checked_signing_digest()
        .map_err(|e| format!("transaction is malformed: {}", e))?;
    let signature = keypair
        .sign_transaction(&digest)
        .ok_or_else(|| "signing failed".to_string())?;
    tx.signature = signature;
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const KOV: u64 = 100_000_000;

    fn op(n: u8) -> OutPoint {
        OutPoint {
            txid: [n; 32],
            vout: 0,
        }
    }

    fn normal_utxo(outpoint: OutPoint, owner: &str, amount: u64) -> UtxoEntry {
        UtxoEntry {
            outpoint,
            owner_address: owner.to_string(),
            amount_atomic: amount,
            is_coinbase: false,
            created_height: 1,
            refund_address: None,
        }
    }

    fn pending_utxo(
        outpoint: OutPoint,
        recipient: &str,
        refund: &str,
        amount: u64,
        created_height: u64,
    ) -> UtxoEntry {
        UtxoEntry {
            outpoint,
            owner_address: recipient.to_string(),
            amount_atomic: amount,
            is_coinbase: false,
            created_height,
            refund_address: Some(refund.to_string()),
        }
    }

    fn spend(
        kp: &QuantumKeypair,
        outpoint: OutPoint,
        amount: u64,
        outputs: Vec<TxOutput>,
        fee: u64,
        change: &str,
    ) -> Transaction {
        build_payment(kp, &[SpendInput { outpoint, amount_atomic: amount }], outputs, fee, change)
            .expect("transaction must build")
    }

    #[test]
    fn test_valid_transfer_and_adversarial_rejections() {
        let sender = QuantumKeypair::generate();
        let recipient = QuantumKeypair::generate();
        let attacker = QuantumKeypair::generate();

        let outpoint = op(0x11);
        let mut utxo_set = HashMap::new();
        utxo_set.insert(outpoint, normal_utxo(outpoint, &sender.address(), 10 * KOV));

        let tx = spend(
            &sender,
            outpoint,
            10 * KOV,
            vec![TxOutput::normal(&recipient.address(), 6 * KOV)],
            MIN_TX_FEE_ATOMIC,
            &sender.address(),
        );
        // change = 10 KOV - 6 KOV - fee goes back to the sender
        assert_eq!(tx.outputs.len(), 2);
        assert_eq!(tx.outputs[1].amount_atomic, 4 * KOV - MIN_TX_FEE_ATOMIC);

        let digest = tx.checked_signing_digest().unwrap();
        let lookup = |o: &OutPoint| utxo_set.get(o).cloned();

        // 1. A valid transaction passes.
        let spent = tx.validate_against_utxos(10, lookup).expect("valid tx must pass");
        assert_eq!(spent.len(), 1);
        let original_txid = tx.txid();

        // 2. Inflation: outputs larger than inputs are rejected (exact conservation).
        let mut inflated = tx.clone();
        inflated.outputs[0].amount_atomic += 1;
        assert!(matches!(
            inflated.validate_against_utxos(10, lookup),
            Err(TxValidationError::AmountMismatch { .. })
        ));

        // 3. Burning by under-spending is also rejected (everything must be accounted for).
        let mut shrunk = tx.clone();
        shrunk.outputs[0].amount_atomic -= 1;
        assert!(matches!(
            shrunk.validate_against_utxos(10, lookup),
            Err(TxValidationError::AmountMismatch { .. })
        ));

        // 4. Changing an amount changes the digest and the txid.
        assert_ne!(inflated.raw_signing_digest(), digest);
        assert_ne!(inflated.txid(), original_txid);

        // 5. DoS bounds: oversized key or signature fail before any hashing.
        let mut bad_pk = tx.clone();
        bad_pk.sender_pubkey.push(0xFF);
        assert!(matches!(
            bad_pk.checked_signing_digest(),
            Err(TxValidationError::MalformedPublicKeyLength { .. })
        ));
        let mut bad_sig = tx.clone();
        bad_sig.signature.pop();
        assert!(matches!(
            bad_sig.checked_signing_digest(),
            Err(TxValidationError::MalformedSignatureLength { .. })
        ));

        // 6. Duplicate input (intra-transaction double spend).
        let mut double = tx.clone();
        double.inputs.push(tx.inputs[0].clone());
        assert!(matches!(
            double.validate_against_utxos(10, lookup),
            Err(TxValidationError::DuplicateInput(_))
        ));

        // 7. A signature from another key is rejected.
        let mut forged = tx.clone();
        forged.signature = attacker.sign_transaction(&digest).unwrap();
        assert_eq!(
            forged.validate_against_utxos(10, lookup),
            Err(TxValidationError::InvalidInputSignature(0))
        );

        // 8. An attacker cannot spend the sender's coins with his own key.
        let mut stolen = tx.clone();
        stolen.sender_pubkey = attacker.public_key_bytes();
        assert_eq!(
            stolen.validate_against_utxos(10, lookup),
            Err(TxValidationError::InputOwnerMismatch(0))
        );

        // 9. Unknown input.
        let mut unknown = tx.clone();
        unknown.inputs[0].previous_outpoint = op(0x99);
        assert!(matches!(
            unknown.validate_against_utxos(10, lookup),
            Err(TxValidationError::UnknownOrSpentUtxo(_))
        ));

        // 10. Fee below the minimum and wrong version.
        let mut cheap = tx.clone();
        cheap.fee_atomic = MIN_TX_FEE_ATOMIC - 1;
        assert!(matches!(
            cheap.checked_signing_digest(),
            Err(TxValidationError::FeeBelowMinimum { .. })
        ));
        let mut old_version = tx.clone();
        old_version.version = 1;
        assert_eq!(
            old_version.checked_signing_digest(),
            Err(TxValidationError::UnsupportedVersion(1))
        );
    }

    #[test]
    fn test_zero_amount_and_invalid_addresses_rejected() {
        let kp = QuantumKeypair::generate();
        let other = QuantumKeypair::generate();
        let outpoint = op(1);

        let mut tx = spend(
            &kp,
            outpoint,
            5 * KOV,
            vec![TxOutput::normal(&other.address(), KOV)],
            MIN_TX_FEE_ATOMIC,
            &kp.address(),
        );
        tx.outputs[0].amount_atomic = 0;
        assert_eq!(
            tx.checked_signing_digest(),
            Err(TxValidationError::ZeroAmountOutput(0))
        );

        let mut tx2 = spend(
            &kp,
            outpoint,
            5 * KOV,
            vec![TxOutput::normal(&other.address(), KOV)],
            MIN_TX_FEE_ATOMIC,
            &kp.address(),
        );
        tx2.outputs[0].recipient_address = "kov1nonsense".to_string();
        assert_eq!(
            tx2.checked_signing_digest(),
            Err(TxValidationError::InvalidRecipientAddress(0))
        );
    }

    #[test]
    fn test_coinbase_maturity() {
        let miner = QuantumKeypair::generate();
        let other = QuantumKeypair::generate();
        let outpoint = op(0x22);
        let mut cb = normal_utxo(outpoint, &miner.address(), 5 * KOV);
        cb.is_coinbase = true;
        cb.created_height = 50;
        let mut utxo_set = HashMap::new();
        utxo_set.insert(outpoint, cb);

        let tx = spend(
            &miner,
            outpoint,
            5 * KOV,
            vec![TxOutput::normal(&other.address(), KOV)],
            MIN_TX_FEE_ATOMIC,
            &miner.address(),
        );
        let lookup = |o: &OutPoint| utxo_set.get(o).cloned();
        assert!(matches!(
            tx.validate_against_utxos(100, lookup),
            Err(TxValidationError::ImmatureCoinbase { .. })
        ));
        assert!(tx.validate_against_utxos(50 + COINBASE_MATURITY, lookup).is_ok());
    }

    #[test]
    fn test_pending_creation_rules() {
        let sender = QuantumKeypair::generate();
        let recipient = QuantumKeypair::generate();
        let shop = QuantumKeypair::generate();
        let outpoint = op(0x33);
        let mut utxo_set = HashMap::new();
        utxo_set.insert(outpoint, normal_utxo(outpoint, &sender.address(), 20 * KOV));
        let lookup = |o: &OutPoint| utxo_set.get(o).cloned();

        // A valid pending transfer of 5 KOV with the pending fee.
        let tx = spend(
            &sender,
            outpoint,
            20 * KOV,
            vec![TxOutput::pending(&recipient.address(), 5 * KOV, &sender.address())],
            PENDING_FEE_ATOMIC,
            &sender.address(),
        );
        assert_eq!(tx.pending_output_count(), 1);
        assert!(tx.validate_against_utxos(10, lookup).is_ok());

        // The ordinary minimum fee is NOT enough for a pending transfer.
        let mut cheap = tx.clone();
        cheap.fee_atomic = MIN_TX_FEE_ATOMIC;
        assert!(matches!(
            cheap.checked_signing_digest(),
            Err(TxValidationError::FeeBelowMinimum { .. })
        ));
        // The builder refuses it as well.
        assert!(build_payment(
            &sender,
            &[SpendInput { outpoint, amount_atomic: 20 * KOV }],
            vec![TxOutput::pending(&recipient.address(), 5 * KOV, &sender.address())],
            MIN_TX_FEE_ATOMIC,
            &sender.address(),
        )
        .is_err());

        // Below the minimum pending amount (1 KOV).
        let mut small = tx.clone();
        small.outputs[0].amount_atomic = PENDING_MIN_AMOUNT_ATOMIC - 1;
        assert_eq!(
            small.checked_signing_digest(),
            Err(TxValidationError::PendingBelowMinimum(0))
        );

        // A "direct only" address refuses pending transfers.
        let mut refused = tx.clone();
        refused.outputs[0].recipient_address = shop.address_direct_only();
        assert_eq!(
            refused.checked_signing_digest(),
            Err(TxValidationError::RecipientRefusesPending(0))
        );
        assert!(build_payment(
            &sender,
            &[SpendInput { outpoint, amount_atomic: 20 * KOV }],
            vec![TxOutput::pending(&shop.address_direct_only(), 5 * KOV, &sender.address())],
            PENDING_FEE_ATOMIC,
            &sender.address(),
        )
        .is_err());

        // ... but the same address receives a normal transfer without any problem.
        let direct = spend(
            &sender,
            outpoint,
            20 * KOV,
            vec![TxOutput::normal(&shop.address_direct_only(), 5 * KOV)],
            MIN_TX_FEE_ATOMIC,
            &sender.address(),
        );
        assert!(direct.validate_against_utxos(10, lookup).is_ok());

        // Invalid refund address.
        let mut bad_refund = tx.clone();
        bad_refund.outputs[0].kind = OutputKind::Pending {
            refund_address: "kov1bad".to_string(),
        };
        assert_eq!(
            bad_refund.checked_signing_digest(),
            Err(TxValidationError::InvalidRefundAddress(0))
        );
    }

    #[test]
    fn test_pending_phases_claim_lock_refund() {
        let sender = QuantumKeypair::generate();
        let recipient = QuantumKeypair::generate();
        let stranger = QuantumKeypair::generate();

        let created = 100u64;
        let outpoint = op(0x44);
        let mut utxo_set = HashMap::new();
        utxo_set.insert(
            outpoint,
            pending_utxo(outpoint, &recipient.address(), &sender.address(), 5 * KOV, created),
        );
        let lookup = |o: &OutPoint| utxo_set.get(o).cloned();

        let claim = |kp: &QuantumKeypair, to: &QuantumKeypair| {
            spend(kp, outpoint, 5 * KOV, vec![], MIN_TX_FEE_ATOMIC, &to.address())
        };
        let by_recipient = claim(&recipient, &recipient);
        let by_sender = claim(&sender, &sender);
        let by_stranger = claim(&stranger, &stranger);

        let last_claim = created + PENDING_WINDOW_BLOCKS;
        let first_lock = last_claim + 1;
        let last_lock = last_claim + PENDING_LOCK_BLOCKS;
        let first_refund = last_lock + 1;

        // Claim phase: only the recipient.
        for h in [created, created + 1, last_claim] {
            assert!(by_recipient.validate_against_utxos(h, lookup).is_ok(), "recipient at {}", h);
            assert_eq!(
                by_sender.validate_against_utxos(h, lookup),
                Err(TxValidationError::InputOwnerMismatch(0)),
                "sender must NOT spend in the claim phase (height {})",
                h
            );
            assert_eq!(
                by_stranger.validate_against_utxos(h, lookup),
                Err(TxValidationError::InputOwnerMismatch(0))
            );
        }

        // Lock phase: nobody, including the recipient and the sender.
        for h in [first_lock, first_lock + 1, last_lock] {
            for tx in [&by_recipient, &by_sender, &by_stranger] {
                assert!(
                    matches!(
                        tx.validate_against_utxos(h, lookup),
                        Err(TxValidationError::PendingLocked(_))
                    ),
                    "nobody may spend in the lock phase (height {})",
                    h
                );
            }
        }

        // Refund phase: the network returns the coins by itself, so NO transaction may spend
        // them any more (not the recipient, not the sender, not a stranger).
        for h in [first_refund, first_refund + 1, first_refund + 1_000_000] {
            for tx in [&by_recipient, &by_sender, &by_stranger] {
                assert!(
                    matches!(
                        tx.validate_against_utxos(h, lookup),
                        Err(TxValidationError::PendingLocked(_))
                    ),
                    "nobody may spend in the refund phase (height {})",
                    h
                );
            }
        }
    }

    #[test]
    fn test_pending_phase_function_boundaries() {
        assert_eq!(pending_phase(10, 10), PendingPhase::Claim);
        assert_eq!(pending_phase(10, 10 + PENDING_WINDOW_BLOCKS), PendingPhase::Claim);
        assert_eq!(pending_phase(10, 10 + PENDING_WINDOW_BLOCKS + 1), PendingPhase::Lock);
        assert_eq!(
            pending_phase(10, 10 + PENDING_WINDOW_BLOCKS + PENDING_LOCK_BLOCKS),
            PendingPhase::Lock
        );
        assert_eq!(
            pending_phase(10, 10 + PENDING_WINDOW_BLOCKS + PENDING_LOCK_BLOCKS + 1),
            PendingPhase::Refund
        );
        // Heights below the creation height can never happen, but must not panic.
        assert_eq!(pending_phase(10, 5), PendingPhase::Claim);
    }

    #[test]
    fn test_transaction_json_roundtrip_keeps_digest() {
        let kp = QuantumKeypair::generate();
        let other = QuantumKeypair::generate();
        let tx = spend(
            &kp,
            op(5),
            10 * KOV,
            vec![
                TxOutput::normal(&other.address(), KOV),
                TxOutput::pending(&other.address(), 2 * KOV, &kp.address()),
            ],
            PENDING_FEE_ATOMIC,
            &kp.address(),
        );
        let json = serde_json::to_string(&tx).unwrap();
        let back: Transaction = serde_json::from_str(&json).unwrap();
        assert_eq!(back.txid(), tx.txid());
        assert_eq!(back.outputs, tx.outputs);

        // An output JSON without "kind" is a normal output.
        let plain: TxOutput = serde_json::from_str(&format!(
            "{{\"recipient_address\":\"{}\",\"amount_atomic\":5}}",
            other.address()
        ))
        .unwrap();
        assert_eq!(plain.kind, OutputKind::Normal);
    }

    #[test]
    fn test_one_signature_covers_many_inputs_and_saves_space() {
        let kp = QuantumKeypair::generate();
        let other = QuantumKeypair::generate();
        let n = 10usize;
        let mut utxo_set = HashMap::new();
        let mut spends = Vec::new();
        for i in 0..n {
            let o = op(0x40 + i as u8);
            utxo_set.insert(o, normal_utxo(o, &kp.address(), KOV));
            spends.push(SpendInput {
                outpoint: o,
                amount_atomic: KOV,
            });
        }
        let tx = build_payment(
            &kp,
            &spends,
            vec![TxOutput::normal(&other.address(), 5 * KOV)],
            MIN_TX_FEE_ATOMIC,
            &kp.address(),
        )
        .unwrap();
        assert_eq!(tx.inputs.len(), n);
        let lookup = |o: &OutPoint| utxo_set.get(o).cloned();
        tx.validate_against_utxos(10, lookup).expect("valid multi-input tx");

        // One public key plus one signature, not ten of each: roughly 5.3 KB, not 53 KB
        // (JSON hex is twice that, so the whole transaction stays under 15 KB).
        let json = serde_json::to_vec(&tx).unwrap();
        assert!(json.len() < 15_000, "tx json too large: {}", json.len());

        // Tampering with any input after signing breaks the signature.
        let mut swapped = tx.clone();
        swapped.inputs[0].previous_outpoint = op(0x99);
        utxo_set.insert(op(0x99), normal_utxo(op(0x99), &kp.address(), KOV));
        let lookup2 = |o: &OutPoint| utxo_set.get(o).cloned();
        assert_eq!(
            swapped.validate_against_utxos(10, lookup2),
            Err(TxValidationError::InvalidInputSignature(0))
        );
    }

    #[test]
    fn test_inputs_of_two_different_owners_are_rejected() {
        let a = QuantumKeypair::generate();
        let b = QuantumKeypair::generate();
        let oa = op(0x61);
        let ob = op(0x62);
        let mut utxo_set = HashMap::new();
        utxo_set.insert(oa, normal_utxo(oa, &a.address(), KOV));
        utxo_set.insert(ob, normal_utxo(ob, &b.address(), KOV));
        // `a` signs a transaction that also spends b's coin: ownership check must fail.
        let tx = build_payment(
            &a,
            &[
                SpendInput {
                    outpoint: oa,
                    amount_atomic: KOV,
                },
                SpendInput {
                    outpoint: ob,
                    amount_atomic: KOV,
                },
            ],
            vec![TxOutput::normal(&a.address(), KOV)],
            MIN_TX_FEE_ATOMIC,
            &a.address(),
        )
        .unwrap();
        let lookup = |o: &OutPoint| utxo_set.get(o).cloned();
        assert_eq!(
            tx.validate_against_utxos(10, lookup),
            Err(TxValidationError::InputOwnerMismatch(1))
        );
    }

    #[test]
    fn test_coinbase_schedule_and_supply_cap_enforcement() {
        let miner = QuantumKeypair::generate();
        let subsidy = 2_500_000_000u64;
        let block_fees = 10_000_000u64;
        let total_reward = subsidy + block_fees;

        let cb = CoinbaseTransaction::create(1, miner.address(), total_reward)
            .expect("valid coinbase creation");
        assert!(cb.validate(1, subsidy, block_fees, 0).is_ok());
        assert_eq!(cb.new_issuance(block_fees), subsidy);

        assert_eq!(
            cb.validate(2, subsidy, block_fees, 0),
            Err(TxValidationError::CoinbaseHeightMismatch {
                expected: 2,
                actual: 1,
            })
        );

        assert_eq!(
            cb.validate(1, subsidy, block_fees - 1, 0),
            Err(TxValidationError::CoinbaseExceedsSupplyCap)
        );

        // New issuance (the subsidy part) may not push the total above 24M KOV.
        assert_eq!(
            cb.validate(1, subsidy, block_fees, MAX_SUPPLY_ATOMIC - u128::from(subsidy) + 1),
            Err(TxValidationError::CoinbaseExceedsSupplyCap)
        );
        // Exactly reaching the cap is allowed.
        assert!(cb
            .validate(1, subsidy, block_fees, MAX_SUPPLY_ATOMIC - u128::from(subsidy))
            .is_ok());

        assert!(CoinbaseTransaction::create(1, "kov1bad".to_string(), 1).is_none());
        assert!(CoinbaseTransaction::create(1, miner.address(), MAX_SUPPLY_U64 + 1).is_none());
    }

    #[test]
    fn test_coinbase_memo_rules_and_backward_compatibility() {
        let miner = QuantumKeypair::generate();
        let addr = miner.address();

        // No memo: same id as before the memo field existed, and the field is not even written.
        let plain = CoinbaseTransaction::create(7, addr.clone(), 5).unwrap();
        let empty = CoinbaseTransaction::create_with_memo(7, addr.clone(), 5, "").unwrap();
        assert_eq!(plain.txid(), empty.txid());
        let json = serde_json::to_string(&plain).unwrap();
        assert!(!json.contains("memo"));
        let old_style: CoinbaseTransaction = serde_json::from_str(&json).unwrap();
        assert_eq!(old_style, plain);

        // A memo changes the id and survives a round trip.
        let tagged =
            CoinbaseTransaction::create_with_memo(7, addr.clone(), 5, "headline of the day").unwrap();
        assert_ne!(tagged.txid(), plain.txid());
        let back: CoinbaseTransaction =
            serde_json::from_str(&serde_json::to_string(&tagged).unwrap()).unwrap();
        assert_eq!(back, tagged);
        assert_eq!(back.txid(), tagged.txid());

        // Text in any language is fine, up to the byte limit.
        assert!(CoinbaseTransaction::create_with_memo(7, addr.clone(), 5, "كوفيوم").is_some());
        let longest = "a".repeat(MAX_COINBASE_MEMO_BYTES);
        assert!(CoinbaseTransaction::create_with_memo(7, addr.clone(), 5, &longest).is_some());
        let too_long = "a".repeat(MAX_COINBASE_MEMO_BYTES + 1);
        assert!(CoinbaseTransaction::create_with_memo(7, addr.clone(), 5, &too_long).is_none());
        assert!(CoinbaseTransaction::create_with_memo(7, addr.clone(), 5, "bad\nline").is_none());

        // A block that arrives with a bad memo is rejected by the consensus check.
        let mut bad = tagged.clone();
        bad.memo = too_long;
        assert!(matches!(
            bad.validate(7, 5, 0, 0),
            Err(TxValidationError::CoinbaseMemoInvalid)
        ));
        assert!(tagged.validate(7, 5, 0, 0).is_ok());
    }
}
