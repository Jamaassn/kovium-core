# Kovium (KOV) White Paper

## Abstract

Kovium (KOV) is an independent, Bitcoin-style proof-of-work cryptocurrency with a fixed supply of 24,000,000 coins, 30-second blocks and no premine. It differs from Bitcoin in two ways: transactions are signed with the post-quantum signature scheme ML-DSA-65, and every transfer can optionally be sent as a *pending* transfer that the recipient has 24 hours to claim, after which the network automatically returns it to the sender. Amounts and addresses are public. Only signatures are post-quantum; the rest of the system (hashing, proof-of-work) uses well-understood primitives and the paper states the remaining limits openly in Section 9. The software is open source (MIT) and has not yet been independently audited.

## 1. Motivation and goals

Kovium aims to be a simple, scarce, publicly verifiable digital currency that fixes two practical problems of earlier coins: signatures that a future quantum computer could forge, and irreversible mistakes when coins are sent to a wrong or unreachable address.

- **Simplicity.** One signature per transaction, a transparent UTXO ledger, and a small, readable code base.
- **Signature durability.** Spending authorisation uses ML-DSA-65, a NIST-standardised lattice signature, instead of elliptic curves.
- **Safer transfers.** A sender may choose a pending transfer, so a typo or an unresponsive recipient does not mean permanent loss.
- **Fair launch.** No premine, no pre-allocation, no reserved coins; the first block is mined like any other.
- **Independence.** Kovium is its own chain with its own genesis block. It is not a fork of any existing network.

## 2. Design overview

Kovium keeps Bitcoin's proven core and changes only what the goals above require.

| Topic | Same as Bitcoin | Different in Kovium |
| --- | --- | --- |
| Ledger | UTXO model, public amounts and addresses | Coinbase may carry a short text memo (up to 100 bytes) |
| Consensus | Proof-of-work, longest-work chain | SHA3-256 hashing; ASERT difficulty; 30 s blocks |
| Supply | Fixed cap, halving | 24,000,000 KOV; halving every 6 years |
| Signatures | One signature authorises spending | ML-DSA-65 (post-quantum) instead of ECDSA |
| Transfers | Final once confirmed | Optional pending transfer with automatic return |
| Units | 8 decimal places | Same: 1 KOV = 100,000,000 atomic units |

## 3. Keys, signatures and addresses

Every account is an ML-DSA-65 key pair. A public key is 1,952 bytes and a signature is 3,309 bytes, far larger than elliptic-curve equivalents; this is the main cost of the post-quantum choice and is why each transaction carries exactly one public key and one signature.

An address is the text `kov1` followed by hex of three parts: a one-byte flag, a hash of the public key, and a checksum. The checksum catches most typing errors before any coins move.

The flag selects what the address accepts:

- `00` — accepts normal and pending transfers.
- `01` — direct-only: it accepts normal outputs only. Exchanges and platforms should use this flag for deposit addresses so that a deposit can never be reversed after it is credited.

Keys and addresses are created locally; no network connection or registration is needed.

## 4. Transactions and the UTXO model

Coins exist as unspent transaction outputs (UTXOs). A transaction consumes existing outputs and creates new ones; the difference is the fee paid to the miner. Each transaction is signed once, with one public key, so every input must belong to the same owner.

| Rule | Value |
| --- | --- |
| Maximum inputs per transaction | 64 |
| Maximum outputs per transaction | 16 |
| Minimum fee | 1,000 atomic units (0.00001 KOV) |
| Maximum transactions per block | 150 |
| Maximum inputs per block | 150 |
| Coinbase maturity | 100 blocks before mined coins can be spent |
| Coinbase memo | optional, up to 100 bytes of UTF-8 text, no control characters |

Block size is bounded by these counts rather than by a byte limit, because a signature and key already take about 5.2 KB per transaction. Mempool and block limits are enforced at the RPC, peer-to-peer and block-validation layers alike, so a transaction rejected in one place is rejected everywhere.

## 5. Reversible (pending) transfers

A sender can mark an output as pending. The recipient then has 2,880 blocks (24 hours at 30 s per block) to claim it; if nobody claims it, the network itself returns the coins to the sender at height created + 2,891, with no action from anyone.

1. The sender creates a pending output (minimum 1 KOV, fee 0.0001 KOV kept by miners).
2. For the next 2,880 blocks only the recipient can spend it (claim window).
3. After the window, a 10-block lock (about 5 minutes) follows in which nobody can spend it; this protects against chain reorganisations at the boundary.
4. If it is still unclaimed after the window, a deterministic sweep returns it to the sender.

Abuse limits: at most 5 pending transfers per recipient per 24 hours and 50 pending transfers per block, enforced in the mempool, RPC, peer-to-peer layer and block validation. This stops an attacker from locking a victim's attention or flooding blocks with pending outputs.

**What it is not.** It is not a refund system after a claim: once the recipient claims, the transfer is final. Platforms that cannot accept reversibility must give users direct-only addresses (Section 3); the Platform Integration Rules describe this in detail.

## 6. Blocks, proof-of-work and difficulty

Blocks are found by hashing the block header with SHA3-256 until the result is below a target. The target block time is 30 seconds.

**Difficulty adjustment.** Kovium uses ASERT, which compares each block's timestamp with an ideal schedule starting at the genesis block and moves difficulty smoothly, block by block, with a half-life of 3,600 seconds. Unlike a periodic retarget, it reacts immediately to sudden changes in hash power. The adjustment is clamped to a factor of 2^16 in either direction from the starting value, and difficulty can never be easier than a fixed floor (2^16 hashes per block).

**Launch difficulty.** The real genesis block starts at about 2^28 (roughly 268 million) hashes per block. This is a stated choice, not a guarantee: if far more hash power than expected arrives, blocks come faster at first until ASERT catches up.

**Timestamp rules.** A block's time must be later than the median of the previous 11 blocks and no more than 120 seconds in the future.

**Why SHA3-256.** It is a standardised, widely reviewed hash, simple to implement and verify. Its honest drawback is that GPUs and specialised hardware can mine it far faster than ordinary CPUs; Kovium does not claim CPU-only fairness.

## 7. Monetary policy

The total supply can never exceed 24,000,000 KOV. The first block subsidy is 190,128,526 atomic units (about 1.9013 KOV) and halves every 6,311,520 blocks (six years at 30 s per block). Each six-year period therefore creates about 12,000,000 KOV at the start, then half of that, and so on; the sum approaches but never passes the cap.

| Period | Block subsidy (KOV) | Coins created in period (approx.) |
| --- | --- | --- |
| Years 0-6 | 1.9013 | 12,000,000 |
| Years 6-12 | 0.9506 | 6,000,000 |
| Years 12-18 | 0.4753 | 3,000,000 |
| Years 18-24 | 0.2377 | 1,500,000 |

The subsidy is derived in code from the cap and the halving interval so that the total cannot exceed 24,000,000 even by rounding. Transaction fees go to the miner and are not part of the cap.

**No premine.** The genesis block holds only the ordinary block reward and a short headline text. No coins are reserved for founders, investors or a foundation.

## 8. Network and node software

The reference node is written in Rust. Nodes talk over a peer-to-peer protocol (version 3, port 9000) and expose a local JSON-RPC interface protected by a token.

**Peer-to-peer.** Messages start with the 4-byte magic `KOV1` and are capped at 4 MiB. A node accepts up to 64 inbound peers (4 per IP address) and opens up to 16 outbound ones, bans misbehaving addresses, and syncs blocks in batches of 32.

**RPC.** The interface listens on 127.0.0.1:8545 by default and requires a token. Main methods: `getblockchaininfo`, `getblockcount`, `getbestblockhash`, `getblockbyheight`, `getblockbyhash`, `getmempoolinfo`, `getutxos`, `sendrawtransaction`, `getblocktemplate`, `submitblock`, `gettxsender`. Requests are limited to 2 MiB and 32 concurrent connections; the mempool holds at most 5,000 transactions. Public wallets must not hold the node token; a proxy layer is planned (Section 10).

**Storage.** One file per block, an append-only hash index with per-record checksums, a tiny tip marker written last as the commit point, and a full state snapshot every 500 blocks. After a crash the node drops any half-written record and resumes from the last committed block. On start it restores from the snapshot only if it matches the stored chain; otherwise it replays all blocks.

## 9. Security analysis and honest limitations

Kovium has not been independently audited. Until it has, treat the design as unverified by outsiders.

- **Post-quantum scope.** Only signatures are post-quantum. Kovium is not "fully quantum-proof"; the hash functions and proof-of-work are the standard ones, and a future quantum computer could affect mining speed.
- **Privacy.** Amounts and addresses are public, as in Bitcoin. Kovium offers no hidden transactions.
- **Small-network risk.** A new network with little hash power can be out-mined by one strong participant, who could reorder recent blocks. Merchants and exchanges should wait many confirmations early on.
- **Hardware centralisation.** GPUs and ASICs may dominate SHA3-256 mining. Changing the algorithm after launch would be a hard fork and very difficult.
- **Key loss.** Keys cannot be recovered by anyone. Pending transfers protect against sending to the wrong place, not against losing your own key.
- **Pending transfers and platforms.** Reversibility is only safe where the receiver agrees to it; direct-only addresses exist for that reason.
- **Large keys.** 1,952-byte keys and 3,309-byte signatures make each transaction about 5.2 KB, so the chain grows faster per transaction than Bitcoin's. Pruning is planned but not yet built.
- **Early-phase changes.** If a reviewer finds a flaw in the consensus rules in the first weeks, the network may have to be restarted with a corrected release. This will be announced publicly.
- **Software risk.** New code may contain bugs. Run the test suite, read the source, and report problems publicly through the project's issue tracker.

## 10. Roadmap and open-source statement

Planned work, in order of need:

1. Protect the node token from public wallet users (proxy).
2. Permanent public nodes on servers with strong tokens.
3. Review by outside developers and security researchers; fixes released as needed.
4. Independent security audit and legal review.

Later work, only if measured to be needed: compact block packing with pruning, and an address index for faster balance queries.

**Open source.** The code is released under the MIT licence. It is provided as is, without warranty, and its contributors accept no liability for its use. Kovium is not an investment product; no one promises price, listing or profit.

## Appendix A: Parameters

| Parameter | Value |
| --- | --- |
| Ticker / decimals | KOV / 8 |
| Maximum supply | 24,000,000 KOV (2.4 x 10^15 atomic units) |
| Block time | 30 seconds |
| Halving interval | 6,311,520 blocks (6 years) |
| Initial block subsidy | 190,128,526 atomic units (about 1.9013 KOV) |
| Proof-of-work | SHA3-256 |
| Difficulty | ASERT, half-life 3,600 s |
| Signatures | ML-DSA-65 (key 1,952 B, signature 3,309 B) |
| Address format | `kov1` + hex(flag, key hash, checksum) |
| Minimum fee | 1,000 atomic units |
| Coinbase maturity | 100 blocks |
| Pending: window / lock | 2,880 blocks / 10 blocks |
| Pending: minimum / fee | 1 KOV / 0.0001 KOV |
| Pending limits | 5 per recipient per 24 h; 50 per block |
| Block limits | 150 transactions, 150 inputs |
| Timestamp rules | above median of last 11; at most 120 s ahead |
| P2P | protocol v3, port 9000, magic `KOV1` |
| RPC | 127.0.0.1:8545, token required |
