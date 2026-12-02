pub mod blockchain;
pub mod config;
pub mod crypto;
pub mod miner;
pub mod p2p;
pub mod rpc;
pub mod storage;
pub mod transaction;
pub mod wallet;

use crate::blockchain::{
    merkle_root_from_txids, scheduled_block_subsidy, Block, BlockHeader, BlockchainState,
    BLOCK_VERSION_V1, DEFAULT_INITIAL_TARGET_BITS, TARGET_BLOCK_TIME_SECS,
};
use crate::config::MAX_SUPPLY_ATOMIC;
use crate::crypto::{validate_address, QuantumKeypair, ADDRESS_PREFIX, MAX_SUPPLY_U64};
use crate::miner::{verify_miner_subsystem, MinerEngine};
use crate::p2p::{verify_p2p_subsystem, P2pServer};
use crate::rpc::{verify_rpc_subsystem, RpcNodeContext, RpcServer};
use crate::storage::{verify_storage_subsystem, NodeStorage};
use crate::transaction::{
    build_payment, CoinbaseTransaction, OutPoint, SpendInput, TxOutput, COINBASE_MATURITY,
};
use std::env;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_DATA_DIR: &str = "./kovium_mainnet_data";
const DEFAULT_P2P_BIND: &str = "0.0.0.0:9000";
const DEFAULT_RPC_BIND: &str = "127.0.0.1:8545";

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = env::var("KOVIUM_MODE").unwrap_or_default();

    // Wallet commands: --wallet-new, --wallet-address, --balance, --send, --send-pending, --accept, --reclaim
    if let Some(code) = crate::wallet::run_cli(&args) {
        std::process::exit(code);
    }

    if args.iter().any(|a| a == "--make-genesis") {
        std::process::exit(run_make_genesis());
    }

    if args.iter().any(|a| a == "--gen-wallet") || mode.eq_ignore_ascii_case("wallet") {
        run_wallet_generator();
        return;
    }

    if args.iter().any(|a| a == "--live") || mode.eq_ignore_ascii_case("live") {
        run_live_mainnet_node();
        return;
    }

    run_ci_verification_suite();
}

fn run_wallet_generator() {
    let keypair = QuantumKeypair::generate();
    let address = keypair.address();
    let pubkey_hex = hex::encode(keypair.public_key_bytes());

    println!("====================================================");
    println!("  Kovium Post-Quantum Wallet Generator (ML-DSA-65)  ");
    println!("====================================================");
    println!("Wallet Address : {}", address);
    println!("Public Key Hex : {}", pubkey_hex);
    println!("----------------------------------------------------");
    println!("Save your address to mine directly to this wallet:");
    println!("  export KOVIUM_MINER_ADDRESS=\"{}\"", address);
    println!("====================================================");
}

fn run_live_mainnet_node() {
    println!("====================================================");
    println!("      Kovium Mainnet Node (Pr_k) - LIVE MODE        ");
    println!("====================================================");
    println!("Address Prefix   : {}", ADDRESS_PREFIX);
    println!(
        "Max Supply Atomic: {} ({} KOV)",
        MAX_SUPPLY_ATOMIC, MAX_SUPPLY_U64
    );

    let miner_address = match env::var("KOVIUM_MINER_ADDRESS") {
        Ok(addr) if !addr.trim().is_empty() => {
            let trimmed = addr.trim().to_string();
            if !validate_address(&trimmed) {
                eprintln!("CRITICAL: Invalid KOVIUM_MINER_ADDRESS format. Halting.");
                std::process::exit(1);
            }
            println!("Loaded Miner Addr: {}", trimmed);
            trimmed
        }
        _ => {
            // Mine to the node's own wallet file, so the mined coins can be spent later.
            match crate::wallet::load_or_create_wallet() {
                Ok(kp) => {
                    let addr = kp.address();
                    println!("Miner Wallet     : {}", addr);
                    println!("Wallet File      : {:?} (keep it safe, never upload it)", crate::wallet::wallet_path());
                    addr
                }
                Err(e) => {
                    eprintln!("CRITICAL: cannot load or create the miner wallet: {}", e);
                    std::process::exit(1);
                }
            }
        }
    };

    let data_dir = PathBuf::from(
        env::var("KOVIUM_DATA_DIR").unwrap_or_else(|_| DEFAULT_DATA_DIR.to_string()),
    );
    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        eprintln!("CRITICAL: Failed to create data directory {:?}: {}", data_dir, e);
        std::process::exit(1);
    }

    let mut store = match NodeStorage::<Block, BlockchainState>::open(&data_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("CRITICAL: Failed to open persistent storage: {}", e);
            std::process::exit(1);
        }
    };

    // The network's fixed genesis block, embedded in this binary (src/genesis.json).
    let allow_local_genesis = env::var("KOVIUM_ALLOW_LOCAL_GENESIS")
        .map(|v| v == "1")
        .unwrap_or(false);
    let network_genesis: Option<Block> = match crate::blockchain::embedded_genesis_block() {
        Ok(b) => {
            println!("Network Genesis  : {}", hex::encode(b.header.hash()));
            Some(b)
        }
        Err(e) => {
            if allow_local_genesis {
                eprintln!(
                    "WARNING: {} -- using a LOCAL test genesis (KOVIUM_ALLOW_LOCAL_GENESIS=1). This node can not join the real network.",
                    e
                );
                None
            } else {
                eprintln!("CRITICAL: {}", e);
                std::process::exit(1);
            }
        }
    };

    let chain = match store.load_block_by_height(0) {
        Ok(genesis_block) => {
            if let Some(net) = &network_genesis {
                if net.header.hash() != genesis_block.header.hash() {
                    eprintln!(
                        "CRITICAL: the data folder belongs to a different network (different genesis block). Delete the data folder or set another KOVIUM_DATA_DIR."
                    );
                    std::process::exit(1);
                }
            }
            let mut recovered = match BlockchainState::from_genesis_block(&genesis_block) {
                Some(c) => c,
                None => {
                    eprintln!("CRITICAL: Corrupted genesis block in storage.");
                    std::process::exit(1);
                }
            };

            let mut h: u64 = 1;

            // Fast start: use the latest saved snapshot of the state, then replay only the blocks
            // after it. The snapshot is used only if it matches the stored chain exactly; in any
            // doubt the node replays everything from the genesis block, as before.
            // KOVIUM_FULL_REPLAY=1 forces the full replay.
            let force_full = env::var("KOVIUM_FULL_REPLAY").map(|v| v == "1").unwrap_or(false);
            if !force_full {
                if let Ok((snap_h, snap_hash, snap_state)) = store.load_latest_state() {
                    let within_chain = store.tip_height().map_or(false, |t| snap_h <= t);
                    let block_matches = match store.load_block_by_height(snap_h) {
                        Ok(b) => hex::encode(b.header.hash()) == snap_hash,
                        Err(_) => false,
                    };
                    let state_matches = snap_state.height == snap_h
                        && hex::encode(snap_state.tip_hash) == snap_hash
                        && snap_state.genesis_hash == recovered.genesis_hash;
                    if snap_h >= 1 && within_chain && block_matches && state_matches {
                        println!("Fast start       : state restored from snapshot at #{}", snap_h);
                        recovered = snap_state;
                        h = snap_h.saturating_add(1);
                    }
                }
            }

            while let Ok(blk) = store.load_block_by_height(h) {
                if let Err(e) = recovered.apply_block(&blk, blk.header.timestamp) {
                    eprintln!("CRITICAL: Failed to replay stored block #{}: {}", h, e);
                    std::process::exit(1);
                }
                h = h.saturating_add(1);
            }
            println!(
                "Recovered Chain  : Height #{} | Tip {}",
                recovered.height,
                hex::encode(recovered.tip_hash)
            );
            recovered
        }
        Err(_) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(1_735_000_000);
            let (fresh_chain, genesis) = match &network_genesis {
                Some(net) => match BlockchainState::from_genesis_block(net) {
                    Some(c) => (c, net.clone()),
                    None => {
                        eprintln!("CRITICAL: the embedded genesis block is invalid.");
                        std::process::exit(1);
                    }
                },
                None => match BlockchainState::new_genesis(
                    &miner_address,
                    now,
                    DEFAULT_INITIAL_TARGET_BITS,
                ) {
                    Some(pair) => pair,
                    None => {
                        eprintln!("CRITICAL: Failed to initialize Mainnet Genesis block.");
                        std::process::exit(1);
                    }
                },
            };
            let gen_hash_hex = hex::encode(genesis.header.hash());
            if let Err(e) = store.commit_block_and_state(0, &gen_hash_hex, &genesis, &fresh_chain)
            {
                eprintln!("CRITICAL: Failed to persist Genesis block: {}", e);
                std::process::exit(1);
            }
            println!("Created Genesis  : Height #0 | Hash {}", gen_hash_hex);
            fresh_chain
        }
    };

    let context = Arc::new(Mutex::new(RpcNodeContext::new(chain, Some(store))));

    // JSON-RPC server (used by the wallet). Needs a secret token and the wallet website address.
    //   KOVIUM_RPC_TOKEN   = secret token (required)
    //   KOVIUM_RPC_BIND    = default 127.0.0.1:8545 (must stay on loopback)
    //   KOVIUM_RPC_ORIGINS = allowed wallet website addresses, comma separated
    let rpc_token = env::var("KOVIUM_RPC_TOKEN").unwrap_or_default();
    if rpc_token.trim().is_empty() {
        eprintln!("CRITICAL: KOVIUM_RPC_TOKEN is not set. Set a long secret token. Halting.");
        std::process::exit(1);
    }
    let rpc_bind = env::var("KOVIUM_RPC_BIND").unwrap_or_else(|_| DEFAULT_RPC_BIND.to_string());
    let rpc_origins: Vec<String> = env::var("KOVIUM_RPC_ORIGINS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    // Must stay alive for the whole run: the server stops when this variable is dropped.
    let rpc_server = match RpcServer::start(&rpc_bind, rpc_token.trim(), rpc_origins, Arc::clone(&context)) {
        Ok(srv) => {
            println!("RPC Listening    : {}", srv.local_addr());
            srv
        }
        Err(e) => {
            eprintln!("CRITICAL: Failed to start RPC server: {}", e);
            std::process::exit(1);
        }
    };

    let p2p_bind = env::var("KOVIUM_P2P_BIND").unwrap_or_else(|_| DEFAULT_P2P_BIND.to_string());
    let seed_peers: Vec<String> = env::var("KOVIUM_SEED_PEERS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let p2p_server = match P2pServer::start(&p2p_bind, seed_peers, Arc::clone(&context)) {
        Ok(srv) => {
            println!("P2P Listening    : {}", srv.local_addr());
            Arc::new(Mutex::new(srv))
        }
        Err(e) => {
            eprintln!("CRITICAL: Failed to start P2P network layer: {}", e);
            std::process::exit(1);
        }
    };

    let miner_engine = match MinerEngine::start(
        miner_address,
        Arc::clone(&context),
        Some(Arc::clone(&p2p_server)),
    ) {
        Ok(eng) => {
            println!("PoW Miner Engine : ACTIVE (SHA3-256 Continuous)");
            eng
        }
        Err(e) => {
            eprintln!("CRITICAL: Failed to start PoW miner engine: {}", e);
            std::process::exit(1);
        }
    };

    println!("====================================================");
    println!("Node is LIVE. Mining & syncing blocks continuously...");

    loop {
        thread::sleep(Duration::from_secs(10));
        let (height, tip_hex, minted_atomic, mempool_len) = match context.lock() {
            Ok(st) => (
                st.chain.height,
                hex::encode(st.chain.tip_hash),
                st.chain.total_minted_atomic,
                st.mempool.len(),
            ),
            Err(_) => continue,
        };
        let peers = p2p_server.lock().map(|p| p.peer_count()).unwrap_or(0);
        let mined_session = miner_engine.blocks_mined();
        let total_hashes = miner_engine.hashes_computed();
        let short_tip = if tip_hex.len() >= 16 {
            &tip_hex[..16]
        } else {
            &tip_hex
        };

        println!(
            "[LIVE] Height: #{} | Tip: {}.. | Session Mined: {} | Hashes: {} | Peers: {} | Mempool: {} | Minted Atomic: {}",
            height, short_tip, mined_session, total_hashes, peers, mempool_len, minted_atomic
        );
        let _keep_rpc_alive = &rpc_server;
    }
}

/// Creates the fixed genesis block of a NEW network and writes it to `src/genesis.json`.
/// Run once, then commit the file. Environment overrides: KOVIUM_GENESIS_ADDRESS,
/// KOVIUM_GENESIS_TIMESTAMP, KOVIUM_GENESIS_OUT.
fn run_make_genesis() -> i32 {
    if crate::blockchain::embedded_genesis_block().is_ok() && env::var("KOVIUM_FORCE_GENESIS").is_err() {
        eprintln!("ERROR: this build already embeds a genesis block. Set KOVIUM_FORCE_GENESIS=1 to replace it (this starts a NEW network).");
        return 1;
    }
    let address = match env::var("KOVIUM_GENESIS_ADDRESS") {
        Ok(a) if !a.trim().is_empty() => a.trim().to_string(),
        _ => match crate::wallet::load_or_create_wallet() {
            Ok(kp) => kp.address(),
            Err(e) => {
                eprintln!("ERROR: {}", e);
                return 1;
            }
        },
    };
    let timestamp = env::var("KOVIUM_GENESIS_TIMESTAMP")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
    // Optional headline written inside the genesis block (like the newspaper line in Bitcoin's).
    //   KOVIUM_GENESIS_HEADLINE="text"   (at most 100 bytes, no control characters)
    let headline = env::var("KOVIUM_GENESIS_HEADLINE").unwrap_or_default();
    let Some(block) = crate::blockchain::generate_genesis_block(&address, timestamp, &headline)
    else {
        eprintln!("ERROR: cannot create the genesis block (is the address valid? is the headline longer than 100 bytes?)");
        return 1;
    };
    let json = match serde_json::to_string(&block) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("ERROR: cannot encode the genesis block: {}", e);
            return 1;
        }
    };
    let out = env::var("KOVIUM_GENESIS_OUT").unwrap_or_else(|_| "src/genesis.json".to_string());
    if let Err(e) = std::fs::write(&out, format!("{}\n", json)) {
        eprintln!("ERROR: cannot write {}: {}", out, e);
        return 1;
    }
    println!("Genesis block written to : {}", out);
    println!("Genesis hash             : {}", hex::encode(block.header.hash()));
    println!("Genesis timestamp        : {}", timestamp);
    println!("Genesis address          : {}", address);
    println!("NEXT: commit {} to GitHub, then rebuild. Every node must use this same file.", out);
    0
}

fn run_ci_verification_suite() {
    println!("==========================================");
    println!(" Kovium Mainnet Node (Pr_k) - Core Init  ");
    println!("==========================================");
    println!("Address Prefix   : {}", ADDRESS_PREFIX);
    println!(
        "Max Supply Atomic: {} ({} u64)",
        MAX_SUPPLY_ATOMIC, MAX_SUPPLY_U64
    );

    if run_startup_node_selftest().is_none() {
        eprintln!("CRITICAL: Node startup consensus self-test failed. Halting.");
        std::process::exit(1);
    }

    println!("Consensus, Crypto & Blockchain Self-Test: PASSED");

    if let Err(e) = verify_storage_subsystem() {
        eprintln!("CRITICAL: Node persistent storage self-test failed: {}", e);
        std::process::exit(1);
    }

    println!("Persistent Storage Subsystem Self-Test: PASSED");

    if let Err(e) = verify_rpc_subsystem() {
        eprintln!("CRITICAL: Node JSON-RPC subsystem self-test failed: {}", e);
        std::process::exit(1);
    }

    println!("Authenticated JSON-RPC 2.0 Server Self-Test: PASSED");

    if let Err(e) = verify_p2p_subsystem() {
        eprintln!("CRITICAL: Node P2P subsystem self-test failed: {}", e);
        std::process::exit(1);
    }

    println!("Decentralized P2P Gossip & Sync Subsystem Self-Test: PASSED");

    if let Err(e) = verify_miner_subsystem() {
        eprintln!("CRITICAL: Node PoW miner subsystem self-test failed: {}", e);
        std::process::exit(1);
    }

    println!("Continuous SHA3-256 PoW Miner Subsystem Self-Test: PASSED");
}

fn run_startup_node_selftest() -> Option<()> {
    let miner = QuantumKeypair::generate();
    let recipient = QuantumKeypair::generate();

    let miner_addr = miner.address();
    let recipient_addr = recipient.address();
    if !validate_address(&miner_addr) || !validate_address(&recipient_addr) {
        return None;
    }

    let mut ts = 1_735_000_000u64;
    let (mut chain, genesis) =
        BlockchainState::new_genesis(&miner_addr, ts, DEFAULT_INITIAL_TARGET_BITS)?;
    let genesis_outpoint = OutPoint {
        txid: genesis.coinbase.txid(),
        vout: 0,
    };

    for h in 1..=COINBASE_MATURITY {
        ts += TARGET_BLOCK_TIME_SECS;
        let subsidy = scheduled_block_subsidy(h, chain.total_minted_atomic);
        let cb = CoinbaseTransaction::create(h, miner_addr.clone(), subsidy)?;
        let merkle_root = merkle_root_from_txids(&[cb.txid()]);
        let mut blk = Block {
            header: BlockHeader {
                version: BLOCK_VERSION_V1,
                height: h,
                prev_hash: chain.tip_hash,
                merkle_root,
                timestamp: ts,
                target_bits: chain.current_target_bits,
                nonce: 0,
            },
            coinbase: cb,
            transactions: Vec::new(),
        };
        mine_nonce(&mut blk)?;
        chain.apply_block(&blk, ts).ok()?;
    }

    let spend_height = COINBASE_MATURITY + 1;
    ts += TARGET_BLOCK_TIME_SECS;
    let fee_atomic: u64 = 10_000;
    let send_val: u64 = 100_000_000;
    let tx = build_payment(
        &miner,
        &[SpendInput {
            outpoint: genesis_outpoint,
            amount_atomic: genesis.coinbase.reward_atomic,
        }],
        vec![TxOutput::normal(&recipient_addr, send_val)],
        fee_atomic,
        &miner_addr,
    )
    .ok()?;

    let subsidy = scheduled_block_subsidy(spend_height, chain.total_minted_atomic);
    let valid_cb = CoinbaseTransaction::create(spend_height, miner_addr, subsidy + fee_atomic)?;
    let merkle_root = merkle_root_from_txids(&[valid_cb.txid(), tx.txid()]);
    let mut spend_block = Block {
        header: BlockHeader {
            version: BLOCK_VERSION_V1,
            height: spend_height,
            prev_hash: chain.tip_hash,
            merkle_root,
            timestamp: ts,
            target_bits: chain.current_target_bits,
            nonce: 0,
        },
        coinbase: valid_cb,
        transactions: vec![tx],
    };
    mine_nonce(&mut spend_block)?;
    chain.apply_block(&spend_block, ts).ok()?;

    if chain.height != spend_height || chain.utxo_set.contains_key(&genesis_outpoint) {
        return None;
    }

    Some(())
}

fn mine_nonce(block: &mut Block) -> Option<()> {
    for nonce in 0..u64::MAX {
        block.header.nonce = nonce;
        if block.header.meets_pow_target() {
            return Some(());
        }
    }
    None
}
