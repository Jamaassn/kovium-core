#![allow(dead_code, unused_imports)]
//! WebAssembly wallet core for the Kovium web wallet (transparent model).
//! The same consensus code (`crypto.rs`, `transaction.rs`) is compiled here, so the web wallet
//! builds exactly the transactions the node accepts. Amounts travel as decimal strings to stay
//! exact in JavaScript.
#[path = "../../src/crypto.rs"]
mod crypto;
#[path = "../../src/transaction.rs"]
mod transaction;
mod config {
    pub const MAX_SUPPLY_ATOMIC: u128 = 24_000_000u128 * 100_000_000u128;
}

use crypto::{address_accepts_pending, validate_address, QuantumKeypair};
use serde_json::{json, Value};
use transaction::{
    build_payment, OutPoint, SpendInput, TxOutput, MIN_TX_FEE_ATOMIC, PENDING_FEE_ATOMIC,
    PENDING_MIN_AMOUNT_ATOMIC,
};
use wasm_bindgen::prelude::*;

fn seed_from_hex(h: &str) -> Result<[u8; 32], String> {
    let b = hex::decode(h.trim()).map_err(|_| "bad seed".to_string())?;
    b.try_into().map_err(|_| "seed must be 32 bytes".to_string())
}

fn parse_inputs(inputs_json: &str) -> Result<Vec<SpendInput>, String> {
    let v: Value = serde_json::from_str(inputs_json).map_err(|e| e.to_string())?;
    let arr = v.as_array().ok_or_else(|| "inputs must be a list".to_string())?;
    let mut inputs = Vec::with_capacity(arr.len());
    for it in arr {
        let txid_bytes = hex::decode(it["txid"].as_str().unwrap_or("")).map_err(|_| "bad txid".to_string())?;
        let txid: [u8; 32] = txid_bytes.try_into().map_err(|_| "bad txid length".to_string())?;
        let amount: u64 = it["amount"]
            .as_str()
            .unwrap_or("")
            .parse()
            .map_err(|_| "bad input amount".to_string())?;
        inputs.push(SpendInput {
            outpoint: OutPoint {
                txid,
                vout: it["vout"].as_u64().unwrap_or(0) as u32,
            },
            amount_atomic: amount,
        });
    }
    Ok(inputs)
}

fn finish(tx: &transaction::Transaction) -> Result<String, String> {
    let txid_hex = hex::encode(tx.txid());
    let tx_value = serde_json::to_value(tx).map_err(|e| e.to_string())?;
    Ok(json!({ "txid": txid_hex, "tx": tx_value }).to_string())
}

/// Returns both addresses of the wallet: `address` accepts pending transfers,
/// `address_direct_only` refuses them. Both belong to the same key.
#[wasm_bindgen]
pub fn wallet_info(seed_hex: &str) -> String {
    match seed_from_hex(seed_hex) {
        Ok(s) => {
            let kp = QuantumKeypair::from_seed(&s);
            json!({
                "address": kp.address(),
                "address_direct_only": kp.address_direct_only()
            })
            .to_string()
        }
        Err(e) => format!("ERROR: {}", e),
    }
}

/// Builds a signed payment. `pending` = true makes a reversible transfer (refund goes to the
/// wallet's own address). The fee is chosen here: the minimum, or the pending fee.
#[wasm_bindgen]
pub fn build_send(
    seed_hex: &str,
    inputs_json: &str,
    to: &str,
    amount_atomic: &str,
    pending: bool,
) -> String {
    let run = || -> Result<String, String> {
        let s = seed_from_hex(seed_hex)?;
        let kp = QuantumKeypair::from_seed(&s);
        let inputs = parse_inputs(inputs_json)?;
        if !validate_address(to) {
            return Err("recipient address is not valid".to_string());
        }
        let amount: u64 = amount_atomic.parse().map_err(|_| "bad amount".to_string())?;
        if amount == 0 {
            return Err("amount must be greater than zero".to_string());
        }
        let my = kp.address();
        let (fee, output) = if pending {
            if !address_accepts_pending(to) {
                return Err("this address refuses pending transfers".to_string());
            }
            if amount < PENDING_MIN_AMOUNT_ATOMIC {
                return Err("pending transfers must be at least 1 KOV".to_string());
            }
            (PENDING_FEE_ATOMIC, TxOutput::pending(to, amount, &my))
        } else {
            (MIN_TX_FEE_ATOMIC, TxOutput::normal(to, amount))
        };
        let tx = build_payment(&kp, &inputs, vec![output], fee, &my)?;
        finish(&tx)
    };
    run().unwrap_or_else(|e| format!("ERROR: {}", e))
}

/// Builds the transaction that accepts pending transfers waiting for this wallet, or takes back
/// its own unaccepted ones (refund). The inputs are the pending outputs; everything (minus the
/// minimum fee) goes to the wallet's own address.
#[wasm_bindgen]
pub fn build_settle(seed_hex: &str, inputs_json: &str) -> String {
    let run = || -> Result<String, String> {
        let s = seed_from_hex(seed_hex)?;
        let kp = QuantumKeypair::from_seed(&s);
        let inputs = parse_inputs(inputs_json)?;
        let my = kp.address();
        let tx = build_payment(&kp, &inputs, Vec::new(), MIN_TX_FEE_ATOMIC, &my)?;
        finish(&tx)
    };
    run().unwrap_or_else(|e| format!("ERROR: {}", e))
}
