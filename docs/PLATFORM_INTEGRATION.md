# Kovium Platform Integration Rules

## 1. Who this is for and the rules in one page

This document is for exchanges, payment processors and wallet developers who want to accept or send KOV safely. Following these six rules avoids every known integration risk.

1. Give each customer a **direct-only** deposit address (flag `01`).
2. Credit **normal outputs only**, sent to the exact deposit address string.
3. Never credit a **pending** output; the sender can get it back.
4. Wait for enough confirmations, and 100 blocks for mined (coinbase) coins.
5. Run your own node; keep its RPC token private and never expose the port.
6. Pay withdrawals as normal transfers and keep a fee above the minimum.

Kovium is open source and not yet independently audited; test with small amounts before handling customer funds. Values marked *recommended* are advice, not network rules.

## 2. Addresses and the direct-only flag

A Kovium address is `kov1` followed by hex that encodes a flag byte, a hash of the public key and a checksum. The flag decides whether the address can receive pending transfers.

| Flag | Meaning | Use it for |
| --- | --- | --- |
| `00` | Accepts normal and pending transfers | Personal wallets |
| `01` | Direct-only: pending transfers to it are refused | Exchange and merchant deposit addresses |

Always validate an address before showing or storing it: it must start with `kov1`, have the exact expected length, and pass its checksum. Compare addresses as exact strings; do not alter case or whitespace. A deposit sent to any string other than the exact address you issued must not be credited automatically.

## 3. Normal vs pending outputs

An output is either normal or pending. Only a normal output is final once confirmed; a pending output can be returned to its sender, so a platform must never credit it.

| | Normal output | Pending output |
| --- | --- | --- |
| Can be returned to sender | No | Yes, automatically after the claim window (about 24 h) if unclaimed |
| Credit to customer | Yes, after confirmations | Never |
| Seen in `getutxos` | no refund address | has a refund address and a phase |

The `getutxos` call returns outputs where the address is either the owner or the refund address, with a pending phase and a can-spend flag. A platform that follows rule 1 (direct-only addresses) will not normally receive pending outputs at all; if one appears anyway, ignore it for crediting.

## 4. Confirmations, maturity and reorganisations

A transaction with one confirmation can still be undone if a competing chain overtakes it (a reorganisation). The risk is higher on a young network with little hash power.

| Case | Network rule | Recommended for platforms |
| --- | --- | --- |
| Normal deposit | Final once buried deeply | Start at 120 confirmations (about 1 hour); lower only after the network has proven stable |
| Mined (coinbase) coins | Cannot be spent for 100 blocks | Never accept coins that are less than 100 blocks old as payment |
| Large deposit | none | Wait longer in proportion to the value |

If your node reports a lower block height than before, or the block at a confirmation depth changes hash, pause crediting and withdrawals until it is resolved, and re-check every deposit that was credited from the replaced blocks.

## 5. Fees and limits

| Limit | Value |
| --- | --- |
| Minimum fee per transaction | 1,000 atomic units (0.00001 KOV) |
| Inputs per transaction | at most 64 |
| Outputs per transaction | at most 16 |
| Transactions per block | at most 150 |
| Transaction size | about 5.2 KB each (1,952 B key + 3,309 B signature) |
| Mempool | 5,000 transactions per node |

A withdrawal that gathers many small outputs may hit the 64-input limit; consolidate small outputs in separate transactions beforehand. Because a transaction has one signature and one key, all inputs of one transaction must belong to the same key. Keep fees comfortably above the minimum during busy periods so the transaction is not left waiting.

## 6. Node RPC reference for integrators

The node speaks JSON-RPC 2.0 over HTTP POST on 127.0.0.1:8545. Every request needs the header `Authorization: Bearer <token>`. The node refuses to start without a token and listens on the local machine only; keep it that way, and put your own service in front of it.

| Method | Parameters | Returns |
| --- | --- | --- |
| `getblockchaininfo` | none | height, best block hash, difficulty, total minted, UTXO count, mempool size, median time |
| `getblockcount` | none | current height |
| `getbestblockhash` | none | hash of the tip |
| `getblockbyheight` | height | block with its transactions |
| `getblockbyhash` | hash | block with its transactions |
| `getmempoolinfo` | none | size, maximum size, list of transaction ids |
| `getutxos` | `kov1` address | outputs owned by or refundable to the address, with maturity, pending phase and can-spend flag |
| `sendrawtransaction` | signed transaction object | transaction id, or an error naming the rejected rule |
| `gettxsender` | height, transaction id | sender address of that transaction |
| `getblocktemplate`, `submitblock` | for miners | block template; submit a found block |

Requests are limited to 2 MiB and 32 concurrent connections. `getutxos` scans the whole UTXO set, so poll it sparingly and cache results.

## 7. Detecting deposits step by step

1. Issue each customer a direct-only address and store it with the customer.
2. For every new block, read it with `getblockbyheight` and look at each transaction's outputs.
3. Keep an output only if it is a **normal** output to one of your exact deposit address strings.
4. Record the transaction id, output position, amount and block height as *seen*.
5. When the tip is at least your confirmation count above that height, and the block hash at that height is unchanged, mark the deposit *credited* and add it to the customer's balance.
6. Store each credited output once, keyed by transaction id and output position, so a re-scan cannot credit it twice.
7. On any height decrease or changed hash, stop crediting and re-verify (Section 4).

## 8. Sending withdrawals step by step

1. Validate the customer's destination address (prefix, length, checksum). Send as a **normal** transfer whatever its flag.
2. Check the customer's balance and deduct it in your database first.
3. Pick your own mature outputs with `getutxos` (spendable, not already used by the mempool), at most 64 per transaction.
4. Build the transaction with the destination, a change output back to your own address, and a fee at or above 1,000 atomic units.
5. Sign it once with your key (ML-DSA-65) and submit with `sendrawtransaction`.
6. Store the returned transaction id with the withdrawal.
7. Watch for it in a block and wait for your confirmation count before showing it as complete. If it never appears, do not resend blindly: check `getmempoolinfo` and your outputs first, because the same outputs cannot be spent twice.

## 9. Operational checklist

- [ ] Tested every step above with small amounts first.
- [ ] Own node running, synced, and monitored for height and peer count.
- [ ] RPC token long, random, stored as a secret; RPC port not reachable from outside.
- [ ] Deposit addresses are direct-only (`01`); pending outputs are never credited.
- [ ] Confirmation count and large-deposit rules written down and applied.
- [ ] Credited outputs stored once by transaction id and output position.
- [ ] Hot wallet key backed up offline; most funds held in cold storage.
- [ ] Procedure for pausing deposits and withdrawals during a reorganisation.
- [ ] A way to watch for Kovium announcements.
