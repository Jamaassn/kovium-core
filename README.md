# Kovium Core (KOV)

Independent proof-of-work cryptocurrency written in Rust.

- **Transparent UTXO model** (like Bitcoin): amounts and addresses are public.
- **ML-DSA-65 signatures** (NIST FIPS 204, post-quantum): one public key and one signature per transaction (all inputs must belong to the same key), which keeps transactions small. Note: this protects the
  *signatures* against quantum attacks. It does not make the whole system "quantum-proof"
  (the SHA3-256 proof-of-work and every other part are still ordinary cryptography).
- **Built-in reversible ("pending") transfer**: the sender may mark a transfer as pending.
  The receiver has 24 hours (2,880 blocks) to accept it; otherwise, after a short lock gap
  (10 blocks) the network itself returns the coins to the sender, in the next block, with no
  action and no fee (so nothing stays pending forever). Addresses can refuse pending transfers
  (use the "direct only" address, useful for exchanges and bots).
- 30 second blocks, halving every 6 years, hard cap 24,000,000 KOV, 8 decimals.

## Status
Experimental. Not audited. No funds should depend on it until an independent security review.

## Build and test
```
cargo test --release
```

## First run (creating the genesis block, once)
```
cargo run --release -- --make-genesis
```
Commit the generated `src/genesis.json`. Every node must use the same file.

## Wallet commands
```
--wallet-new  --wallet-address  --wallet-address-direct  --balance
--send <addr> <amount>   --send-pending <addr> <amount>   --accept
```
Set `KOVIUM_RPC_TOKEN` to a long random secret (the node and wallet must use the same value).
Never upload `kovium_wallet.json`.

## Network rules (summary)
| Rule | Value |
|---|---|
| Block time | 30 s |
| Pending window / lock | 2,880 / 10 blocks |
| Min fee / pending fee (per pending output) | 0.00001000 / 0.00010000 KOV |
| Minimum pending amount | 1 KOV |
| Pending per block / per recipient per 24 h | 50 / 5 |
| Coinbase maturity | 100 blocks |
| Limits per block | 150 transactions, 150 inputs |
