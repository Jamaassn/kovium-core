//! Command-line wallet for the Kovium node (transparent model).
//!
//! The wallet keeps one 32-byte seed in a local file. The ML-DSA-65 signing key is derived from
//! it. The wallet talks to the node through JSON-RPC on the same machine. Amounts and addresses
//! are public, so the balance is simply the sum of the outputs that belong to the wallet.
//!
//! Commands (run with the same binary as the node):
//!   --wallet-new                          create the wallet file (or show the existing address)
//!   --wallet-address                      print the wallet address (accepts pending transfers)
//!   --wallet-address-direct               print the "direct only" address (refuses pending transfers)
//!   --balance                             show balances, including pending transfers
//!   --send <kov1 address> <amount>        send coins directly (amount in KOV, example 2.5)
//!   --send-pending <kov1 address> <amount>  send a reversible transfer (24 h to accept)
//!   --accept                              accept all pending transfers waiting for you
//!   --reclaim                             (not needed) unaccepted pending transfers return automatically

use crate::crypto::{address_accepts_pending, validate_address, QuantumKeypair};
use crate::transaction::{
    build_payment, OutPoint, SpendInput, TxOutput, MAX_TX_INPUTS, MIN_TX_FEE_ATOMIC,
    PENDING_FEE_ATOMIC, PENDING_MIN_AMOUNT_ATOMIC, PENDING_WINDOW_BLOCKS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::env;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

const ATOMIC_PER_KOV: u64 = 100_000_000;
const DEFAULT_WALLET_FILE: &str = "kovium_wallet.json";
const DEFAULT_RPC_URL: &str = "http://127.0.0.1:8545";
/// Upper bound of inputs used by the wallet in a single transaction.
const WALLET_MAX_INPUTS: usize = 32;

// ---------------------------------------------------------------------------------------------
// Wallet file
// ---------------------------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct WalletFile {
    address: String,
    /// 32-byte seed (hex). It controls the coins: keep it secret.
    seed_hex: String,
}

pub fn wallet_path() -> PathBuf {
    PathBuf::from(env::var("KOVIUM_WALLET_FILE").unwrap_or_else(|_| DEFAULT_WALLET_FILE.to_string()))
}

/// Loads the wallet file. Fails if it is missing or damaged.
pub fn load_wallet() -> Result<QuantumKeypair, String> {
    let path = wallet_path();
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read wallet file {:?}: {} (create it with --wallet-new)", path, e))?;
    let file: WalletFile = serde_json::from_str(&text).map_err(|e| {
        format!(
            "wallet file is damaged or made by an older version: {} (create a new wallet with --wallet-new)",
            e
        )
    })?;
    let seed_bytes = hex::decode(&file.seed_hex).map_err(|_| "wallet seed is not valid hex".to_string())?;
    let seed: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| "wallet seed has a wrong length".to_string())?;
    let kp = QuantumKeypair::from_seed(&seed);
    if kp.address() != file.address {
        return Err("wallet address does not match its seed".to_string());
    }
    Ok(kp)
}

/// Loads the wallet file, or creates a new wallet and saves it if no file exists yet.
pub fn load_or_create_wallet() -> Result<QuantumKeypair, String> {
    if wallet_path().exists() {
        return load_wallet();
    }
    let mut seed = [0u8; 32];
    {
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut seed);
    }
    let kp = QuantumKeypair::from_seed(&seed);
    let file = WalletFile {
        address: kp.address(),
        seed_hex: hex::encode(seed),
    };
    let text = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?;
    let path = wallet_path();
    std::fs::write(&path, text).map_err(|e| format!("cannot write wallet file {:?}: {}", path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(kp)
}

// ---------------------------------------------------------------------------------------------
// Amount helpers
// ---------------------------------------------------------------------------------------------

pub fn format_kov(atomic: u64) -> String {
    format!("{}.{:08}", atomic / ATOMIC_PER_KOV, atomic % ATOMIC_PER_KOV)
}

/// Parses a decimal KOV amount such as "2", "2.5" or "0.00000001" into atomic units.
pub fn parse_kov(text: &str) -> Result<u64, String> {
    let t = text.trim();
    if t.is_empty() {
        return Err("amount is empty".to_string());
    }
    let (whole, frac) = match t.split_once('.') {
        Some((w, f)) => (w, f),
        None => (t, ""),
    };
    if whole.is_empty() && frac.is_empty() {
        return Err("amount is not a number".to_string());
    }
    if !whole.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) {
        return Err("amount must contain only digits and one dot".to_string());
    }
    if frac.len() > 8 {
        return Err("amount has more than 8 decimal places".to_string());
    }
    let whole_val: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| "amount is too large".to_string())?
    };
    let mut frac_padded = frac.to_string();
    while frac_padded.len() < 8 {
        frac_padded.push('0');
    }
    let frac_val: u64 = frac_padded.parse().map_err(|_| "amount is not a number".to_string())?;
    whole_val
        .checked_mul(ATOMIC_PER_KOV)
        .and_then(|v| v.checked_add(frac_val))
        .ok_or_else(|| "amount is too large".to_string())
}

// ---------------------------------------------------------------------------------------------
// Node RPC client (plain HTTP on the same machine)
// ---------------------------------------------------------------------------------------------

fn rpc_call(method: &str, params: Value) -> Result<Value, String> {
    let url = env::var("KOVIUM_RPC_URL").unwrap_or_else(|_| DEFAULT_RPC_URL.to_string());
    let hostport = url
        .strip_prefix("http://")
        .ok_or_else(|| "KOVIUM_RPC_URL must start with http:// (run the wallet on the node machine)".to_string())?
        .trim_end_matches('/')
        .to_string();
    let token = env::var("KOVIUM_RPC_TOKEN")
        .map_err(|_| "KOVIUM_RPC_TOKEN is not set (use the same token as the node)".to_string())?;

    let body = json!({"jsonrpc": "2.0", "method": method, "params": params, "id": 1}).to_string();
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        hostport,
        token.trim(),
        body.len(),
        body
    );

    let mut stream = TcpStream::connect(&hostport)
        .map_err(|e| format!("cannot reach the node at {}: {} (is the node running?)", hostport, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("cannot send request to node: {}", e))?;

    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                if buf.is_empty() {
                    return Err("node did not answer in time".to_string());
                }
                break;
            }
            Err(e) => return Err(format!("cannot read node answer: {}", e)),
        }
    }

    let sep = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "node answer is not valid HTTP".to_string())?;
    let body_bytes = &buf[sep + 4..];
    let value: Value = serde_json::from_slice(body_bytes)
        .map_err(|e| format!("node answer is not valid JSON: {}", e))?;

    if let Some(err) = value.get("error") {
        if !err.is_null() {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| err.to_string());
            return Err(format!("node error: {}", msg));
        }
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| "node answer has no result".to_string())
}

// ---------------------------------------------------------------------------------------------
// UTXO discovery
// ---------------------------------------------------------------------------------------------

/// What an output is, from the point of view of the queried address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Ordinary output owned by the wallet.
    Normal,
    /// Pending output where the wallet is the recipient.
    PendingIn,
    /// Pending output where the wallet is the sender (refund address).
    PendingOut,
}

#[derive(Clone, Debug)]
struct WalletUtxo {
    outpoint: OutPoint,
    amount_atomic: u64,
    created_height: u64,
    kind: Kind,
    /// The wallet can spend this output in the next block.
    spendable: bool,
    /// Pending only: blocks left until the output can be spent by the other side (or `0`).
    blocks_left_in_phase: u64,
    /// Pending only: "claim", "lock" or "refund".
    phase: String,
}

fn parse_utxo_list(result: &Value) -> Result<(u64, Vec<WalletUtxo>), String> {
    let height = result.get("chain_height").and_then(|v| v.as_u64()).unwrap_or(0);
    let list = result
        .get("utxos")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "node answer has no utxos list".to_string())?;

    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let txid_hex = item.get("txid").and_then(|v| v.as_str()).unwrap_or("");
        let txid_bytes = hex::decode(txid_hex).map_err(|_| "bad txid from node".to_string())?;
        let txid: [u8; 32] = txid_bytes.try_into().map_err(|_| "bad txid length from node".to_string())?;
        let role = item.get("role").and_then(|v| v.as_str()).unwrap_or("owner");
        let is_pending = item.get("refund_address").map(|v| !v.is_null()).unwrap_or(false);
        let kind = match (is_pending, role) {
            (false, _) => Kind::Normal,
            (true, "refund") => Kind::PendingOut,
            (true, _) => Kind::PendingIn,
        };
        out.push(WalletUtxo {
            outpoint: OutPoint {
                txid,
                vout: item.get("vout").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            },
            amount_atomic: item.get("amount_atomic").and_then(|v| v.as_u64()).unwrap_or(0),
            created_height: item.get("created_height").and_then(|v| v.as_u64()).unwrap_or(0),
            kind,
            spendable: item.get("spendable").and_then(|v| v.as_bool()).unwrap_or(false),
            blocks_left_in_phase: item
                .get("blocks_left_in_phase")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            phase: item
                .get("pending_phase")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        });
    }
    Ok((height, out))
}

/// Fetches every output that concerns this wallet. The wallet has two addresses (accepts
/// pending / direct only) for the same key, so both are asked and the answers are merged.
fn fetch_utxos(kp: &QuantumKeypair) -> Result<(u64, Vec<WalletUtxo>), String> {
    let mut height = 0u64;
    let mut all: Vec<WalletUtxo> = Vec::new();
    for addr in [kp.address(), kp.address_direct_only()] {
        let result = rpc_call("getutxos", json!([addr]))?;
        let (h, list) = parse_utxo_list(&result)?;
        height = height.max(h);
        for u in list {
            if !all.iter().any(|x| x.outpoint == u.outpoint && x.kind == u.kind) {
                all.push(u);
            }
        }
    }
    Ok((height, all))
}

// ---------------------------------------------------------------------------------------------
// Input selection
// ---------------------------------------------------------------------------------------------

fn to_spend_input(u: &WalletUtxo) -> SpendInput {
    SpendInput {
        outpoint: u.outpoint,
        amount_atomic: u.amount_atomic,
    }
}

/// Picks spendable ordinary outputs (oldest first) until `need` atomic units are covered.
fn select_normal_inputs(utxos: &[WalletUtxo], need: u64) -> Result<Vec<SpendInput>, String> {
    let mut candidates: Vec<&WalletUtxo> = utxos
        .iter()
        .filter(|u| u.kind == Kind::Normal && u.spendable)
        .collect();
    candidates.sort_by_key(|u| u.created_height);

    let mut chosen = Vec::new();
    let mut total: u64 = 0;
    for u in candidates {
        if chosen.len() >= WALLET_MAX_INPUTS.min(MAX_TX_INPUTS) {
            break;
        }
        total = total.saturating_add(u.amount_atomic);
        chosen.push(to_spend_input(u));
        if total >= need {
            return Ok(chosen);
        }
    }
    Err(format!(
        "not enough spendable funds: found {} KOV, need {} KOV (mined coins become spendable after 100 blocks; pending transfers are not counted)",
        format_kov(total),
        format_kov(need)
    ))
}

// ---------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------

fn submit(tx: &crate::transaction::Transaction) -> Result<String, String> {
    let txid_hex = hex::encode(tx.txid());
    let tx_value = serde_json::to_value(tx).map_err(|e| e.to_string())?;
    rpc_call("sendrawtransaction", json!([tx_value]))?;
    Ok(txid_hex)
}

fn cmd_wallet_new() -> Result<(), String> {
    let existed = wallet_path().exists();
    let kp = load_or_create_wallet()?;
    if existed {
        println!("Wallet file already exists: {:?}", wallet_path());
    } else {
        println!("New wallet created: {:?}", wallet_path());
        println!("KEEP THIS FILE SAFE. Whoever has it controls the coins. Never upload it to GitHub.");
    }
    println!("Wallet Address : {}", kp.address());
    Ok(())
}

fn cmd_wallet_address() -> Result<(), String> {
    let kp = load_wallet()?;
    println!("{}", kp.address());
    Ok(())
}

fn cmd_wallet_address_direct() -> Result<(), String> {
    let kp = load_wallet()?;
    println!("{}", kp.address_direct_only());
    Ok(())
}

fn cmd_balance() -> Result<(), String> {
    let kp = load_wallet()?;
    let (height, utxos) = fetch_utxos(&kp)?;

    let mut spendable: u64 = 0;
    let mut locked: u64 = 0;
    let mut incoming: u64 = 0;
    let mut outgoing: u64 = 0;
    for u in &utxos {
        match u.kind {
            Kind::Normal => {
                if u.spendable {
                    spendable = spendable.saturating_add(u.amount_atomic);
                } else {
                    locked = locked.saturating_add(u.amount_atomic);
                }
            }
            Kind::PendingIn => incoming = incoming.saturating_add(u.amount_atomic),
            Kind::PendingOut => outgoing = outgoing.saturating_add(u.amount_atomic),
        }
    }

    println!("Wallet Address : {}", kp.address());
    println!("Chain Height   : {}", height);
    println!("Spendable      : {} KOV", format_kov(spendable));
    println!("Locked (young) : {} KOV", format_kov(locked));
    println!("Pending incoming (waiting for you to --accept) : {} KOV", format_kov(incoming));
    println!("Pending outgoing (sent by you, not yet accepted): {} KOV", format_kov(outgoing));

    for u in utxos.iter().filter(|u| u.kind != Kind::Normal) {
        let who = if u.kind == Kind::PendingIn { "incoming" } else { "outgoing" };
        println!(
            "  [{}] {} KOV  phase={}  blocks left in this phase: {}  (tx {}:{})",
            who,
            format_kov(u.amount_atomic),
            u.phase,
            u.blocks_left_in_phase,
            hex::encode(u.outpoint.txid),
            u.outpoint.vout
        );
    }
    Ok(())
}

fn cmd_send(to: &str, amount_text: &str, pending: bool) -> Result<(), String> {
    let kp = load_wallet()?;
    let my_address = kp.address();
    if !validate_address(to) {
        return Err("recipient address is not a valid kov1 address".to_string());
    }
    let amount = parse_kov(amount_text)?;
    if amount == 0 {
        return Err("amount must be greater than zero".to_string());
    }
    let (fee, output) = if pending {
        if !address_accepts_pending(to) {
            return Err("this address refuses pending transfers; use --send for a direct payment".to_string());
        }
        if amount < PENDING_MIN_AMOUNT_ATOMIC {
            return Err(format!(
                "a pending transfer must be at least {} KOV",
                format_kov(PENDING_MIN_AMOUNT_ATOMIC)
            ));
        }
        (PENDING_FEE_ATOMIC, TxOutput::pending(to, amount, &my_address))
    } else {
        (MIN_TX_FEE_ATOMIC, TxOutput::normal(to, amount))
    };
    let need = amount.checked_add(fee).ok_or_else(|| "amount is too large".to_string())?;

    let (_height, utxos) = fetch_utxos(&kp)?;
    let chosen = select_normal_inputs(&utxos, need)?;
    let tx = build_payment(&kp, &chosen, vec![output], fee, &my_address)?;
    let txid_hex = submit(&tx)?;

    println!("Transaction sent. It will be confirmed when the next block is mined.");
    println!("Transaction ID : {}", txid_hex);
    println!("Amount         : {} KOV  (fee {} KOV)", format_kov(amount), format_kov(fee));
    if pending {
        println!(
            "Pending: the receiver has about {} blocks (24 hours) to accept. If not accepted, the coins return to you automatically.",
            PENDING_WINDOW_BLOCKS
        );
    }
    Ok(())
}

/// Accept (claim) or reclaim (refund): spends the matching pending outputs back to this wallet.
fn cmd_settle(incoming: bool) -> Result<(), String> {
    let kp = load_wallet()?;
    let my_address = kp.address();
    let wanted = if incoming { Kind::PendingIn } else { Kind::PendingOut };
    let (_height, utxos) = fetch_utxos(&kp)?;

    let chosen: Vec<SpendInput> = utxos
        .iter()
        .filter(|u| u.kind == wanted && u.spendable)
        .take(WALLET_MAX_INPUTS.min(MAX_TX_INPUTS))
        .map(to_spend_input)
        .collect();
    if chosen.is_empty() {
        return Err(if incoming {
            "no pending transfer is waiting for you right now".to_string()
        } else {
            "none of your pending transfers can be taken back right now (they become refundable only after the 24 h window and a short lock)".to_string()
        });
    }
    let total: u64 = chosen.iter().map(|i| i.amount_atomic).sum();
    let tx = build_payment(&kp, &chosen, Vec::new(), MIN_TX_FEE_ATOMIC, &my_address)?;
    let txid_hex = submit(&tx)?;

    println!("Transaction sent. It will be confirmed when the next block is mined.");
    println!("Transaction ID : {}", txid_hex);
    println!(
        "{} {} output(s), total {} KOV (fee {} KOV)",
        if incoming { "Accepting" } else { "Reclaiming" },
        chosen.len(),
        format_kov(total),
        format_kov(MIN_TX_FEE_ATOMIC)
    );
    Ok(())
}

/// Runs a wallet command if one is present in `args`. Returns the exit code, or `None` if the
/// arguments contain no wallet command.
pub fn run_cli(args: &[String]) -> Option<i32> {
    let find = |flag: &str| args.iter().position(|a| a == flag);

    let result = if find("--wallet-new").is_some() {
        cmd_wallet_new()
    } else if find("--wallet-address-direct").is_some() {
        cmd_wallet_address_direct()
    } else if find("--wallet-address").is_some() {
        cmd_wallet_address()
    } else if find("--balance").is_some() {
        cmd_balance()
    } else if find("--accept").is_some() {
        cmd_settle(true)
    } else if find("--reclaim").is_some() {
        Err("nothing to reclaim by hand: pending transfers that are not accepted return to you automatically".to_string())
    } else if let Some(i) = find("--send-pending") {
        match (args.get(i + 1), args.get(i + 2)) {
            (Some(to), Some(amount)) => cmd_send(to, amount, true),
            _ => Err("usage: --send-pending <kov1 address> <amount in KOV>".to_string()),
        }
    } else if let Some(i) = find("--send") {
        match (args.get(i + 1), args.get(i + 2)) {
            (Some(to), Some(amount)) => cmd_send(to, amount, false),
            _ => Err("usage: --send <kov1 address> <amount in KOV>".to_string()),
        }
    } else {
        return None;
    };

    match result {
        Ok(()) => Some(0),
        Err(e) => {
            eprintln!("ERROR: {}", e);
            Some(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::UtxoEntry;

    fn utxo_entry(owner: &QuantumKeypair, amount: u64, tag: u8) -> (SpendInput, UtxoEntry) {
        let outpoint = OutPoint { txid: [tag; 32], vout: 0 };
        let entry = UtxoEntry {
            outpoint,
            owner_address: owner.address(),
            amount_atomic: amount,
            is_coinbase: false,
            created_height: 0,
            refund_address: None,
        };
        (SpendInput { outpoint, amount_atomic: amount }, entry)
    }

    #[test]
    fn test_parse_and_format_kov() {
        assert_eq!(parse_kov("1").unwrap(), 100_000_000);
        assert_eq!(parse_kov("2.5").unwrap(), 250_000_000);
        assert_eq!(parse_kov("0.00000001").unwrap(), 1);
        assert_eq!(parse_kov(".5").unwrap(), 50_000_000);
        assert!(parse_kov("").is_err());
        assert!(parse_kov("1.123456789").is_err());
        assert!(parse_kov("abc").is_err());
        assert!(parse_kov("-1").is_err());
        assert_eq!(format_kov(250_000_000), "2.50000000");
        assert_eq!(format_kov(1), "0.00000001");
    }

    #[test]
    fn test_wallet_payment_is_accepted_by_node_rules() {
        let sender = QuantumKeypair::generate();
        let receiver = QuantumKeypair::generate();
        let (spend, entry) = utxo_entry(&sender, 1_000_000_000, 9);
        let outpoint = spend.outpoint;

        let tx = build_payment(
            &sender,
            &[spend],
            vec![TxOutput::normal(&receiver.address(), 300_000_000)],
            MIN_TX_FEE_ATOMIC,
            &sender.address(),
        )
        .unwrap();
        let lookup = |op: &OutPoint| if *op == outpoint { Some(entry.clone()) } else { None };
        tx.validate_against_utxos(1_000, lookup).expect("node must accept wallet transaction");
        assert_eq!(tx.outputs[0].amount_atomic, 300_000_000);
        assert_eq!(tx.outputs[1].amount_atomic, 1_000_000_000 - 300_000_000 - MIN_TX_FEE_ATOMIC);
    }

    #[test]
    fn test_pending_send_accept_and_reclaim_with_wallet_builder() {
        let sender = QuantumKeypair::generate();
        let receiver = QuantumKeypair::generate();
        let (spend, entry) = utxo_entry(&sender, 1_000_000_000, 3);
        let outpoint = spend.outpoint;

        // Pending send.
        let tx = build_payment(
            &sender,
            &[spend],
            vec![TxOutput::pending(&receiver.address(), 200_000_000, &sender.address())],
            PENDING_FEE_ATOMIC,
            &sender.address(),
        )
        .unwrap();
        let lookup = |op: &OutPoint| if *op == outpoint { Some(entry.clone()) } else { None };
        tx.validate_against_utxos(100, lookup).expect("pending send must validate");

        let pending_entry = tx.outputs[0].to_utxo(OutPoint { txid: tx.txid(), vout: 0 }, 100);
        let pending_op = pending_entry.outpoint;
        let lookup_p = |op: &OutPoint| if *op == pending_op { Some(pending_entry.clone()) } else { None };

        // The receiver accepts inside the window.
        let accept = build_payment(
            &receiver,
            &[SpendInput { outpoint: pending_op, amount_atomic: 200_000_000 }],
            Vec::new(),
            MIN_TX_FEE_ATOMIC,
            &receiver.address(),
        )
        .unwrap();
        accept.validate_against_utxos(200, &lookup_p).expect("accept must validate");

        // The sender can NOT take it back inside the window.
        let early_refund = build_payment(
            &sender,
            &[SpendInput { outpoint: pending_op, amount_atomic: 200_000_000 }],
            Vec::new(),
            MIN_TX_FEE_ATOMIC,
            &sender.address(),
        )
        .unwrap();
        assert!(early_refund.validate_against_utxos(200, &lookup_p).is_err());

        // After window + lock nobody can spend it by transaction: the network itself returns
        // the coins to the sender (tested in blockchain.rs).
        let late = 100 + PENDING_WINDOW_BLOCKS + crate::transaction::PENDING_LOCK_BLOCKS + 1;
        assert!(early_refund.validate_against_utxos(late, &lookup_p).is_err());
        assert!(accept.validate_against_utxos(late, &lookup_p).is_err());
    }

    #[test]
    fn test_build_rejects_insufficient_funds() {
        let sender = QuantumKeypair::generate();
        let (spend, _entry) = utxo_entry(&sender, 10_000, 1);
        let err = build_payment(
            &sender,
            &[spend],
            vec![TxOutput::normal(&sender.address(), 50_000)],
            MIN_TX_FEE_ATOMIC,
            &sender.address(),
        );
        assert!(err.is_err());
    }
}
