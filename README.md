# Kovium Core (KOV)

Independent proof-of-work cryptocurrency written in Rust.

## Official links
These are the only official Kovium channels. Any other channel using the Kovium name is not official.

- X: https://x.com/kovium_official
- Telegram: https://t.me/kovium_official
- Block explorer: https://jamaassn.github.io/kovium-explorer/
- Web wallet: https://jamaassn.github.io/kovium-wallet-v2/
- Seed node: `167.104.171.197:9000`
  
## Features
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

## About
Kovium is a real, independent cryptocurrency, built with serious personal effort out of
passion for the field and a wish to help people use money without a central authority. It is
open source: anyone can run it, study it, and improve it. There is no company and no coin sale
behind it.

## Status
Active development. The code has **not yet had an independent security audit**, and like any
unaudited software it may contain mistakes. Until an audit has been done, be careful with the
amounts you place on it.

Design limits, stated plainly:
- Only the **signatures** are post-quantum (ML-DSA-65). Hashing, proof-of-work and the rest are
  ordinary cryptography, so the system as a whole is **not** "quantum-proof".
- Amounts and addresses are public (transparent UTXO), as in Bitcoin.
- Proof-of-work is SHA3-256 with ASERT difficulty; GPUs or ASICs may mine it faster than CPUs.

See `docs/WHITEPAPER.md` (design and parameters) and `docs/PLATFORM_INTEGRATION.md` (rules for exchanges and wallets).

## Open source and contributing
Anyone may read, test, copy, change and improve this code (see `LICENSE`). Bug reports, reviews,
tests and pull requests are welcome. Security problems: see `SECURITY.md`.

## Build and test
```
cargo test --release
```

## First run (creating the genesis block, once)
```
cargo run --release -- --make-genesis
```
Commit the generated `src/genesis.json`. Every node must use the same file.

To write a headline (for example a newspaper line of the launch day) inside the genesis block,
like Bitcoin did, set it before the command (at most 100 bytes, no line breaks):
`KOVIUM_GENESIS_HEADLINE="your text" cargo run --release -- --make-genesis`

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
