//! Cryptography of the Kovium network (transparent model).
//!
//! The network is transparent like Bitcoin: amounts and addresses are public.
//! The only cryptography left is:
//!   * ML-DSA-65 (NIST FIPS 204) post-quantum signatures, and
//!   * SHA3-256 hashing for addresses.
//! There are no commitments, no range proofs and no encrypted notes.

use crate::config::MAX_SUPPLY_ATOMIC;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use rand::{rngs::OsRng, RngCore};
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Official network address prefix for Kovium mainnet.
pub const ADDRESS_PREFIX: &str = "kov1";

/// Maximum supply in atomic units as u64.
pub const MAX_SUPPLY_U64: u64 = MAX_SUPPLY_ATOMIC as u64;

/// Domain separation tags to prevent cross-protocol replay attacks.
const DOMAIN_ADDRESS: &[u8] = b"KOVIUM_MAINNET_ADDRESS_V2";
const DOMAIN_TX_SIGN: &[u8] = b"KOVIUM_MAINNET_TX_SIGN_V2";

/// ML-DSA-65 (FIPS 204) public key length in bytes.
pub const fn public_key_bytes() -> usize {
    ml_dsa_65::PK_LEN
}

/// ML-DSA-65 (FIPS 204) signature length in bytes.
pub const fn signature_bytes() -> usize {
    ml_dsa_65::SIG_LEN
}

/// Address payload layout (bytes): 1 flags byte | 32-byte public-key hash | 4-byte checksum.
const ADDRESS_FLAGS_LEN: usize = 1;
const ADDRESS_HASH_LEN: usize = 32;
const ADDRESS_CHECKSUM_LEN: usize = 4;
/// Number of lowercase hex characters after the `kov1` prefix (74).
pub const ADDRESS_HEX_LEN: usize =
    (ADDRESS_FLAGS_LEN + ADDRESS_HASH_LEN + ADDRESS_CHECKSUM_LEN) * 2;

/// Flags byte of an address: the owner accepts both normal and pending (reversible) transfers.
pub const ADDRESS_FLAG_ACCEPTS_PENDING: u8 = 0x00;
/// Flags byte of an address: the owner accepts DIRECT transfers only. The network refuses
/// any pending transfer addressed to it (meant for exchanges, shops and bots).
pub const ADDRESS_FLAG_DIRECT_ONLY: u8 = 0x01;

/// Post-quantum wallet keypair (ML-DSA-65, NIST FIPS 204, security category 3).
/// Secret key bytes are held in a zeroized buffer that is wiped on drop.
pub struct QuantumKeypair {
    public_key_bytes: Vec<u8>,
    secret_key_bytes: Zeroizing<Vec<u8>>,
}

impl QuantumKeypair {
    /// Generates a fresh keypair using OS entropy.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let kp = Self::from_seed(&seed);
        seed.zeroize();
        kp
    }

    /// Deterministically derives the wallet key from a single 32-byte seed, so a wallet
    /// can be restored from its recovery words.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Self {
            public_key_bytes: pk.into_bytes().to_vec(),
            secret_key_bytes: Zeroizing::new(sk.into_bytes().to_vec()),
        }
    }

    /// The default `kov1` address of this key: it accepts normal AND pending transfers.
    pub fn address(&self) -> String {
        derive_address(&self.public_key_bytes, ADDRESS_FLAG_ACCEPTS_PENDING)
    }

    /// The "direct only" `kov1` address of this key: pending transfers to it are refused.
    /// It belongs to the same key, so the same wallet controls it.
    pub fn address_direct_only(&self) -> String {
        derive_address(&self.public_key_bytes, ADDRESS_FLAG_DIRECT_ONLY)
    }

    /// Signs a 32-byte transaction digest with strict domain separation.
    pub fn sign_transaction(&self, tx_digest: &[u8; 32]) -> Option<Vec<u8>> {
        let sk_arr: [u8; ml_dsa_65::SK_LEN] = self.secret_key_bytes.as_slice().try_into().ok()?;
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).ok()?;
        let message = build_signing_message(tx_digest);
        let mut rnd = [0u8; 32];
        OsRng.fill_bytes(&mut rnd);
        let sig = sk.try_sign_with_seed(&rnd, &message, &[]).ok()?;
        rnd.zeroize();
        Some(sig.to_vec())
    }

    /// Exports raw public key bytes for network verification.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key_bytes.clone()
    }
}

/// Hash (fingerprint) of an ML-DSA public key: full 32-byte domain-separated SHA3-256.
fn pubkey_hash32(pubkey_bytes: &[u8]) -> [u8; ADDRESS_HASH_LEN] {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_ADDRESS);
    hasher.update(pubkey_bytes);
    hasher.finalize().into()
}

/// Builds a checksummed `kov1` address from a public key and a flags byte.
pub fn derive_address(pubkey_bytes: &[u8], flags: u8) -> String {
    let mut payload = Vec::with_capacity(ADDRESS_FLAGS_LEN + ADDRESS_HASH_LEN + ADDRESS_CHECKSUM_LEN);
    payload.push(flags);
    payload.extend_from_slice(&pubkey_hash32(pubkey_bytes));
    let checksum = compute_checksum(&payload);
    payload.extend_from_slice(&checksum);
    format!("{}{}", ADDRESS_PREFIX, hex::encode(payload))
}

/// Decodes a valid address into `(flags, key hash)`, or `None` if it is malformed.
/// Only lowercase hex is accepted, so every address has exactly one text form.
fn decode_address(address: &str) -> Option<(u8, [u8; ADDRESS_HASH_LEN])> {
    let hex_part = address.strip_prefix(ADDRESS_PREFIX)?;
    if hex_part.len() != ADDRESS_HEX_LEN {
        return None;
    }
    if hex_part.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let decoded = hex::decode(hex_part).ok()?;
    if decoded.len() != ADDRESS_FLAGS_LEN + ADDRESS_HASH_LEN + ADDRESS_CHECKSUM_LEN {
        return None;
    }
    let (payload, checksum) = decoded.split_at(ADDRESS_FLAGS_LEN + ADDRESS_HASH_LEN);
    let expected = compute_checksum(payload);
    let checksum_ok: bool = expected.ct_eq(checksum).into();
    if !checksum_ok {
        return None;
    }
    let flags = payload[0];
    if flags != ADDRESS_FLAG_ACCEPTS_PENDING && flags != ADDRESS_FLAG_DIRECT_ONLY {
        return None;
    }
    let mut hash = [0u8; ADDRESS_HASH_LEN];
    hash.copy_from_slice(&payload[ADDRESS_FLAGS_LEN..]);
    Some((flags, hash))
}

/// Validates address format: `kov1` prefix, length, lowercase hex, known flags and checksum.
pub fn validate_address(address: &str) -> bool {
    decode_address(address).is_some()
}

/// True if the address is valid AND accepts pending (reversible) transfers.
pub fn address_accepts_pending(address: &str) -> bool {
    matches!(decode_address(address), Some((flags, _)) if flags == ADDRESS_FLAG_ACCEPTS_PENDING)
}

/// Strictly verifies that an ML-DSA-65 public key owns the target `kov1` address
/// (its hash must equal the key hash embedded in the address; the flags byte is ignored,
/// so both address forms of one key are controlled by that key).
pub fn verify_pubkey_matches_address(pubkey_bytes: &[u8], address: &str) -> bool {
    let pk_ok = <[u8; ml_dsa_65::PK_LEN]>::try_from(pubkey_bytes)
        .ok()
        .and_then(|a| ml_dsa_65::PublicKey::try_from_bytes(a).ok())
        .is_some();
    if !pk_ok {
        return false;
    }
    match decode_address(address) {
        Some((_, hash)) => {
            let expected = pubkey_hash32(pubkey_bytes);
            expected.ct_eq(&hash).into()
        }
        None => false,
    }
}

/// Verifies a post-quantum detached signature against a transaction digest and public key.
pub fn verify_transaction_signature(
    pubkey_bytes: &[u8],
    tx_digest: &[u8; 32],
    signature_bytes: &[u8],
) -> bool {
    let pk_arr: [u8; ml_dsa_65::PK_LEN] = match pubkey_bytes.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let pk = match ml_dsa_65::PublicKey::try_from_bytes(pk_arr) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let sig_arr: [u8; ml_dsa_65::SIG_LEN] = match signature_bytes.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let message = build_signing_message(tx_digest);
    pk.verify(&message, &sig_arr, &[])
}

fn compute_checksum(payload: &[u8]) -> [u8; ADDRESS_CHECKSUM_LEN] {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_ADDRESS);
    hasher.update(payload);
    let hash = hasher.finalize();
    let mut checksum = [0u8; ADDRESS_CHECKSUM_LEN];
    checksum.copy_from_slice(&hash[..ADDRESS_CHECKSUM_LEN]);
    checksum
}

fn build_signing_message(tx_digest: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DOMAIN_TX_SIGN.len() + 32);
    msg.extend_from_slice(DOMAIN_TX_SIGN);
    msg.extend_from_slice(tx_digest);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quantum_keypair_and_address_ownership() {
        let kp1 = QuantumKeypair::generate();
        let kp2 = QuantumKeypair::generate();
        let addr1 = kp1.address();

        assert!(addr1.starts_with("kov1"));
        assert_eq!(addr1.len(), ADDRESS_PREFIX.len() + ADDRESS_HEX_LEN);
        assert!(validate_address(&addr1));
        assert!(verify_pubkey_matches_address(&kp1.public_key_bytes(), &addr1));

        assert!(!verify_pubkey_matches_address(&kp2.public_key_bytes(), &addr1));
        assert!(!verify_pubkey_matches_address(&[0u8; 10], &addr1));
    }

    #[test]
    fn test_same_seed_gives_same_key_and_address() {
        let seed = [7u8; 32];
        let a = QuantumKeypair::from_seed(&seed);
        let b = QuantumKeypair::from_seed(&seed);
        assert_eq!(a.public_key_bytes(), b.public_key_bytes());
        assert_eq!(a.address(), b.address());
        let other = QuantumKeypair::from_seed(&[8u8; 32]);
        assert_ne!(a.address(), other.address());
    }

    #[test]
    fn test_signature_verification_and_malformed_inputs() {
        let kp = QuantumKeypair::generate();
        let tx_digest = [0xABu8; 32];
        let sig = kp.sign_transaction(&tx_digest).unwrap();
        assert_eq!(sig.len(), signature_bytes());

        assert!(verify_transaction_signature(&kp.public_key_bytes(), &tx_digest, &sig));
        assert!(!verify_transaction_signature(&kp.public_key_bytes(), &[0xACu8; 32], &sig));
        assert!(!verify_transaction_signature(&kp.public_key_bytes(), &tx_digest, &sig[..10]));
        assert!(!verify_transaction_signature(&[0xFFu8; 32], &tx_digest, &sig));

        // A signature from another key must not verify.
        let other = QuantumKeypair::generate();
        let other_sig = other.sign_transaction(&tx_digest).unwrap();
        assert!(!verify_transaction_signature(&kp.public_key_bytes(), &tx_digest, &other_sig));
    }

    #[test]
    fn test_address_flags_and_ownership_of_both_forms() {
        let kp = QuantumKeypair::generate();
        let normal = kp.address();
        let direct = kp.address_direct_only();
        assert_ne!(normal, direct);
        assert!(validate_address(&normal));
        assert!(validate_address(&direct));
        assert!(address_accepts_pending(&normal));
        assert!(!address_accepts_pending(&direct));
        // Both forms belong to the same key.
        assert!(verify_pubkey_matches_address(&kp.public_key_bytes(), &normal));
        assert!(verify_pubkey_matches_address(&kp.public_key_bytes(), &direct));
        // A garbage address accepts nothing.
        assert!(!address_accepts_pending("kov1abc"));
    }

    #[test]
    fn test_address_rejects_tampering_uppercase_and_unknown_flags() {
        let kp = QuantumKeypair::generate();
        let addr = kp.address();

        // Changing one character breaks the checksum.
        let mut chars: Vec<char> = addr.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == '0' { '1' } else { '0' };
        let tampered: String = chars.into_iter().collect();
        assert!(!validate_address(&tampered));

        // Wrong prefix, wrong length.
        assert!(!validate_address(&addr.replacen("kov1", "kov2", 1)));
        assert!(!validate_address(&format!("{}00", addr)));
        assert!(!validate_address(&addr[..addr.len() - 2]));
        assert!(!validate_address(""));

        // Uppercase hex is refused (one text form per address).
        let upper = format!("kov1{}", addr[4..].to_ascii_uppercase());
        if upper != addr {
            assert!(!validate_address(&upper));
        }

        // Unknown flags byte is refused even with a correct checksum.
        let mut payload = vec![0x02u8];
        payload.extend_from_slice(&pubkey_hash32(&kp.public_key_bytes()));
        let checksum = compute_checksum(&payload);
        payload.extend_from_slice(&checksum);
        let bad_flags = format!("{}{}", ADDRESS_PREFIX, hex::encode(payload));
        assert!(!validate_address(&bad_flags));
    }

    #[test]
    fn test_supply_cap_fits_u64() {
        assert_eq!(MAX_SUPPLY_U64 as u128, MAX_SUPPLY_ATOMIC);
    }
}
