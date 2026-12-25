# jito-pq-bundle-bench

![Jito Post-Quantum Bundle Breakage Card](assets/jito-pq-bundle-card.png)

This benchmark compares the size gates in [Jito at `4e860363`](https://github.com/jito-foundation/jito-solana/tree/4e8603638f03cc80ffb2ffbc56d44a75e9149d8e) with the [SIMD-0759 typed signer proposal](https://github.com/solana-foundation/solana-improvement-documents/blob/a435124815635364ed9ee91cafc79663afa9c9d1/proposals/0759-typed-transaction-signers.md). The 8 KiB and 12 KiB limits are scenarios. The benchmark makes no assumption about activation dates.

The Rust code constructs signed fixtures, measures verification locally and models the ingest decisions. It does not run a Jito validator. The alternative size check applies the selected limit to v1 and v2 only. Other prefixes retain the 1,232-byte cap. A size check alone cannot establish that the transaction will parse or verify.

## Key Verified Findings

### 1. Packet size and signature support
- **BAM rejects every v2 transaction with an ML-DSA-44 signer at the size check.** [The gate](https://github.com/jito-foundation/jito-solana/blob/4e8603638f03cc80ffb2ffbc56d44a75e9149d8e/core/src/banking_stage/transaction_scheduler/bam_receive_and_buffer.rs#L669-L683) gives only v1 the larger allowance. One typed ML-DSA-44 signature and the fixed header already use 3,776 bytes. A small Ed25519-only v2 transfer can pass the size check and still lack v2 support.
- **Block Engine silently drops realistic 1-signer ML-DSA-44 arb swaps:** `core/src/lib.rs:70-79` (`proto_packet_to_packet`) discards any packet larger than `solana_message::v1::MAX_TRANSACTION_SIZE = 4096`. After the 42 B v2 header and one 3,734 B ML-DSA-44 typed signature, only **320 bytes** remain for the body, so any 1-signer swap touching 11 or more accounts is discarded.
- **Larger limits still constrain multi-signer bundles.** Under 8,192 bytes, two ML-DSA-44 signers leave 682 bytes before addresses. Four signatures and the header alone take 14,978 bytes, above the 12,288-byte scenario.
- **Both Jito sigverify stages are Ed25519-only:** `core/src/bundle_sigverify_stage.rs:58` calls `ed25519_verify` directly, and `bam_receive_and_buffer.rs:678-683` calls `SanitizedTransactionView::try_new_sanitized` + `verify_transaction_view_signatures` with zero SIMD-0759 / ML-DSA-44 support.

### 2. Measured CPU vs 200 ms Slot Entry-Bytes Wall
- **Directly measured sigverify CPU (8-core Intel Xeon, `fips204 0.5.2` + `ed25519-dalek 2.2.0`):** For a 5-tx atomic arb + tip bundle (1 signer/tx), ML-DSA-44 is **2.25x** slower than Ed25519 single-threaded (`526.49 us` vs `233.66 us`) and **2.89x** slower on 8 threads (`175.88 us` vs `60.77 us`).
- **The real bottleneck is slot entry bytes (`SLOT_PARAMS_200MS` = 10 MiB / 10,485,760 B per 200 ms slot):** Max 5-tx arb bundles per 200 ms slot collapse **5.01x**, from **2,291** (Ed25519 v1) down to **457** (1-signer ML-DSA-44 v2), **252** (2-signer ML-DSA-44 v2), and **173** (3-signer ML-DSA-44 v2).
- **gRPC truth check (`mev-protos` + tonic 4 MiB default cap):** A single 5-tx `SendBundleRequest` (`23.1 KB` for 1-signer to `60.5 KB` for 3-signer) does **not** trip tonic's 4,194,304 B default decoding limit. However, `SubscribeBundlesResponse` overflows 4 MiB at **>=69** max-packed 12 KB bundles per frame (vs **872** Ed25519 v1 bundles).

## Scenario Summary (Directly Measured)

| Scenario (5-tx Arb + Tip Bundle) | Raw Bundle | Protobuf `SendBundle` | Max / 4 MiB Frame | Max / 200 ms Slot (10 MiB) | 1T Verify Median | 8T Verify Median | Fits 4 KB / 8 KB / 12 KB |
|---|---:|---:|---:|---:|---:|---:|:---:|
| Ed25519 v1 (1 signer/tx, baseline) | 4,576 B | 4,764 B | 872 | 2,291 | 233.66 us | 60.77 us | Y / Y / Y |
| Ed25519 v1 (2 signers/tx) | 4,896 B | 5,084 B | 817 | 2,141 | 467.41 us | 110.44 us | Y / Y / Y |
| ML-DSA-44 v2 (1 signer/tx) | 22,926 B | 23,115 B | 181 | 457 | 526.49 us | 175.88 us | N / Y / Y |
| Hybrid v2 (1 ML-DSA-44 + 1 Ed25519) | 23,186 B | 23,375 B | 179 | 452 | 755.52 us | 243.83 us | N / Y / Y |
| ML-DSA-44 v2 (2 signers/tx) | 41,596 B | 41,785 B | 100 | 252 | 1,053.93 us | 228.30 us | N / N / Y |
| ML-DSA-44 v2 (3 signers/tx) | 60,266 B | 60,455 B | 69 | 173 | 1,587.19 us | 536.48 us | N / N / Y |
| ML-DSA-44 v2 (4 signers/tx) | 78,936 B | 79,125 B | 52 | 132* | 2,124.12 us | 614.45 us | N / N / N |

*Note: 4-signer ML-DSA-44 transactions (15,952 B / 15,128 B) exceed the 12,288 B transaction limit targeted for February 2027, so they couldn't land whatever the slot byte budget. No accepted proposal covers 12,288 B transactions yet.*

## 500-Bundle Burst Load (Measured CPU + Explicitly Modeled Auction Overhead)

`modeled_auction_total_ms` adds an explicit **modeled** 115 ms fixed non-sigverify overhead (30 ms WAN ingress + 20 ms simulation + 40 ms `MAX_BUNDLE_RETRY_DURATION` + 25 ms leader fanout) to the directly measured 8-thread sigverify time:

| Bundle Type (500 Concurrent Bundles = 2,500 Txs) | Total Wire Bytes | % of 200 ms Slot Entry Budget | Measured 8T Sigverify | Modeled Auction Total (115 ms + 8T CPU) |
|---|---:|---:|---:|---:|
| Ed25519 v1 (1 signer/tx) | 2,288,000 B | 21.82% | 17.10 ms | 132.10 ms (modeled) |
| ML-DSA-44 v2 (1 signer/tx) | 11,463,000 B | **109.32%** | 38.56 ms | 153.56 ms (modeled) |
| ML-DSA-44 v2 (2 signers/tx) | 20,798,000 B | **198.35%** | 76.15 ms | 191.15 ms (modeled) |

## Formal Verification (Lean 4.36.0)

`lean/JitoPQBounds.lean` formally proves 11 theorems covering SIMD-0759 typed signature sizing, that every ML-DSA-44 v2 transaction is larger than the 1,232 B limit, Block Engine 4,096 B / SIMD-0742 8,192 B / Feb 2027 12,288 B signer and account ceilings, `SubscribeBundlesResponse` 4 MiB overflow at 69 max 12 KB bundles, and 200 ms slot entry-bytes ceilings. The theorems are arithmetic over sizes entered by hand. That BAM applies its limit to v2 comes from reading its code, not from a proof. All proofs compile with **0 `sorry`** and **0 custom axioms**.

## Pinned Upstream Commits

- `jito-foundation/jito-solana`: `4e8603638f03cc80ffb2ffbc56d44a75e9149d8e`
- `jito-labs/mev-protos`: `46ead86a13a55a0ef2c139db96a8ee93bf7505e3`
- `jito-foundation/jito-relayer`: `318cc95f22466d129150797a0de26398dd588ac4`
- `jito-foundation/bam-dbi`: `91718141dda74676f2f6a99cfd8481ea0b4131e9`

## Reproduce Locally

```bash
# 1. Run unit tests (6 tests covering size gates, wire constants, protobuf and signed fixtures)
cargo test --release

# 2. Re-run full benchmark and regenerate results.json
cargo run --release

# 3. Verify Lean 4 formal proofs (requires Lean 4 / elan)
cd lean && lake build
```

## License

MIT. See [LICENSE](LICENSE).
