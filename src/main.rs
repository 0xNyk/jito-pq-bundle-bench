use jito_pq_bundle_bench::*;
use rayon::prelude::*;
use serde::Serialize;
use std::fs::File;
use std::io::Write;
use std::time::Instant;

#[derive(Serialize)]
struct ScenarioResult {
    name: String,
    scheme_label: String,
    tx_count: usize,
    signers_per_tx: usize,
    tx_sizes_bytes: Vec<usize>,
    raw_bundle_bytes: usize,
    mev_protos_send_bundle_bytes: usize,
    protobuf_overhead_bytes: usize,
    max_bundles_per_4mib_subscribe_frame: usize,
    max_bundles_per_200ms_slot_entry_budget: usize,
    current_jito_bam_all_accepted: bool,
    current_jito_bam_first_failure: Option<IngestOutcome>,
    current_jito_block_engine_all_accepted: bool,
    current_jito_block_engine_first_failure: Option<IngestOutcome>,
    fits_4096_v1_limit: bool,
    fits_8192_simd0742_limit: bool,
    fits_12288_feb2027_limit: bool,
    measured_verify_1t_median_us: f64,
    measured_verify_1t_p99_us: f64,
    measured_verify_8t_median_us: f64,
    measured_verify_8t_p99_us: f64,
    measured_proto_encode_median_us: f64,
}

#[derive(Serialize)]
struct BurstLoadResult {
    bundle_type: String,
    concurrent_bundles: usize,
    total_txs: usize,
    total_signatures: usize,
    total_wire_bytes: usize,
    pct_of_200ms_slot_entry_budget: f64,
    measured_sigverify_8t_ms: f64,
    pct_of_200ms_slot_cpu_8t: f64,
    modeled_auction_total_ms: f64,
    modeled_exceeds_200ms_slot: bool,
}

#[derive(Serialize)]
struct BenchmarkReport {
    cpu_model: String,
    cpu_threads: usize,
    note_measured_vs_modeled: String,
    verified_constants: serde_json::Value,
    scenarios: Vec<ScenarioResult>,
    burst_load_200ms_slot: Vec<BurstLoadResult>,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn bench_bundle(
    name: &str,
    scheme_label: &str,
    signers_per_tx: usize,
    txs: &[Vec<u8>],
    iters: usize,
) -> ScenarioResult {
    for tx in txs {
        assert!(verify_tx_full(tx), "tx in {} failed verify", name);
    }

    let tx_sizes_bytes: Vec<usize> = txs.iter().map(|t| t.len()).collect();
    let raw_bundle_bytes: usize = tx_sizes_bytes.iter().sum();
    let proto_wire = encode_mev_protos_send_bundle_request(txs);
    let mev_protos_send_bundle_bytes = proto_wire.len();
    let protobuf_overhead_bytes = mev_protos_send_bundle_bytes - raw_bundle_bytes;

    let per_bundle_sub_bytes = mev_protos_send_bundle_bytes + 44;
    let max_bundles_per_4mib_subscribe_frame =
        TONIC_DEFAULT_MAX_DECODING_BYTES / per_bundle_sub_bytes;
    let max_bundles_per_200ms_slot_entry_budget =
        MAX_ENTRY_BYTES_PER_SLOT_200MS / raw_bundle_bytes;

    let bam_outcomes: Vec<IngestOutcome> = txs.iter().map(|t| jito_current_bam_ingest(t)).collect();
    let bam_first_fail = bam_outcomes
        .iter()
        .copied()
        .find(|&o| o != IngestOutcome::Accepted);

    let be_outcomes: Vec<IngestOutcome> = txs
        .iter()
        .map(|t| jito_current_block_engine_ingest(t))
        .collect();
    let be_first_fail = be_outcomes
        .iter()
        .copied()
        .find(|&o| o != IngestOutcome::Accepted);

    let fits_4096 = txs.iter().all(|t| jito_patched_size_check(t, TX_V1_MAX_SIZE));
    let fits_8192 = txs
        .iter()
        .all(|t| jito_patched_size_check(t, TX_V1_SIMD0742_MAX_SIZE));
    let fits_12288 = txs
        .iter()
        .all(|t| jito_patched_size_check(t, TX_V2_FEB2027_MAX_SIZE));

    for _ in 0..10 {
        for tx in txs {
            assert!(verify_tx_full(tx));
        }
    }

    let mut times_1t = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        let ok = txs.iter().all(|tx| verify_tx_full(tx));
        assert!(ok);
        times_1t.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }
    times_1t.sort_by(|a, b| a.partial_cmp(b).unwrap());

    let mut times_8t = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        let ok = txs.par_iter().all(|tx| verify_tx_full(tx));
        assert!(ok);
        times_8t.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }
    times_8t.sort_by(|a, b| a.partial_cmp(b).unwrap());

    let mut proto_times = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        let w = encode_mev_protos_send_bundle_request(txs);
        std::hint::black_box(w);
        proto_times.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }
    proto_times.sort_by(|a, b| a.partial_cmp(b).unwrap());

    ScenarioResult {
        name: name.to_string(),
        scheme_label: scheme_label.to_string(),
        tx_count: txs.len(),
        signers_per_tx,
        tx_sizes_bytes,
        raw_bundle_bytes,
        mev_protos_send_bundle_bytes,
        protobuf_overhead_bytes,
        max_bundles_per_4mib_subscribe_frame,
        max_bundles_per_200ms_slot_entry_budget,
        current_jito_bam_all_accepted: bam_first_fail.is_none(),
        current_jito_bam_first_failure: bam_first_fail,
        current_jito_block_engine_all_accepted: be_first_fail.is_none(),
        current_jito_block_engine_first_failure: be_first_fail,
        fits_4096_v1_limit: fits_4096,
        fits_8192_simd0742_limit: fits_8192,
        fits_12288_feb2027_limit: fits_12288,
        measured_verify_1t_median_us: percentile(&times_1t, 0.50),
        measured_verify_1t_p99_us: percentile(&times_1t, 0.99),
        measured_verify_8t_median_us: percentile(&times_8t, 0.50),
        measured_verify_8t_p99_us: percentile(&times_8t, 0.99),
        measured_proto_encode_median_us: percentile(&proto_times, 0.50),
    }
}

fn bench_burst(
    label: &str,
    template_bundle: &[Vec<u8>],
    signers_per_tx: usize,
    concurrent_bundles: usize,
) -> BurstLoadResult {
    let all_txs: Vec<&Vec<u8>> = (0..concurrent_bundles)
        .flat_map(|_| template_bundle.iter())
        .collect();
    let total_txs = all_txs.len();
    let total_signatures = total_txs * signers_per_tx;
    let total_wire_bytes: usize = all_txs.iter().map(|t| t.len()).sum();
    let pct_slot_bytes = (total_wire_bytes as f64 / MAX_ENTRY_BYTES_PER_SLOT_200MS as f64) * 100.0;

    let mut runs_ms = Vec::with_capacity(5);
    for _ in 0..5 {
        let start = Instant::now();
        let ok = all_txs.par_iter().all(|tx| verify_tx_full(tx));
        assert!(ok);
        runs_ms.push(start.elapsed().as_secs_f64() * 1_000.0);
    }
    runs_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let measured_ms = runs_ms[2];

    // Explicitly modeled non-sigverify auction overhead inside a 200 ms slot:
    // 30 ms searcher-to-BE WAN ingress + 20 ms bundle simulation +
    // 40 ms MAX_BUNDLE_RETRY_DURATION (bundle_stage.rs:55) + 25 ms BE-to-leader + shred fanout = 115 ms
    let modeled_fixed_overhead_ms = 115.0;
    let modeled_total_ms = modeled_fixed_overhead_ms + measured_ms;

    BurstLoadResult {
        bundle_type: label.to_string(),
        concurrent_bundles,
        total_txs,
        total_signatures,
        total_wire_bytes,
        pct_of_200ms_slot_entry_budget: pct_slot_bytes,
        measured_sigverify_8t_ms: measured_ms,
        pct_of_200ms_slot_cpu_8t: (measured_ms / SLOT_DURATION_MS as f64) * 100.0,
        modeled_auction_total_ms: modeled_total_ms,
        modeled_exceeds_200ms_slot: modeled_total_ms > SLOT_DURATION_MS as f64,
    }
}

fn read_cpu_model() -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("model name"))
                .and_then(|l| l.split(':').nth(1))
                .map(|v| v.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".to_string())
}

fn main() {
    let ed1 = Ed25519Keypair::generate([1u8; 32]);
    let ed2 = Ed25519Keypair::generate([2u8; 32]);
    let pq1 = MlDsa44Keypair::generate_from_seed(&[11u8; 32]);
    let pq2 = MlDsa44Keypair::generate_from_seed(&[12u8; 32]);
    let pq3 = MlDsa44Keypair::generate_from_seed(&[13u8; 32]);
    let pq4 = MlDsa44Keypair::generate_from_seed(&[14u8; 32]);

    let swap = TxPayloadSpec::realistic_multihop_arb_swap();
    let simple = TxPayloadSpec::simple_single_hop_swap();
    let tip = TxPayloadSpec::jito_tip_transfer();
    let bh = [0x55u8; 32];

    let mut scenarios = Vec::new();
    let iters = 150;

    let ed_5tx_1s: Vec<Vec<u8>> = (0..4)
        .map(|_| build_v1_ed25519_tx(&[&ed1], &swap, bh))
        .chain(std::iter::once(build_v1_ed25519_tx(&[&ed1], &tip, bh)))
        .collect();
    scenarios.push(bench_bundle(
        "arb_5tx_1signer_ed25519_v1",
        "Ed25519 v1 (baseline)",
        1,
        &ed_5tx_1s,
        iters,
    ));

    let ed_5tx_2s: Vec<Vec<u8>> = (0..4)
        .map(|_| build_v1_ed25519_tx(&[&ed1, &ed2], &swap, bh))
        .chain(std::iter::once(build_v1_ed25519_tx(&[&ed1, &ed2], &tip, bh)))
        .collect();
    scenarios.push(bench_bundle(
        "arb_5tx_2signers_ed25519_v1",
        "Ed25519 v1 (2 signers/tx)",
        2,
        &ed_5tx_2s,
        iters,
    ));

    let pq_2tx_1s = vec![
        build_v2_typed_tx(&[TypedSignerRef::MlDsa44(&pq1)], &simple, bh),
        build_v2_typed_tx(&[TypedSignerRef::MlDsa44(&pq1)], &tip, bh),
    ];
    scenarios.push(bench_bundle(
        "simple_2tx_1signer_mldsa44_v2",
        "ML-DSA-44 v2 (1 signer/tx)",
        1,
        &pq_2tx_1s,
        iters,
    ));

    let pq_5tx_1s: Vec<Vec<u8>> = (0..4)
        .map(|_| build_v2_typed_tx(&[TypedSignerRef::MlDsa44(&pq1)], &swap, bh))
        .chain(std::iter::once(build_v2_typed_tx(
            &[TypedSignerRef::MlDsa44(&pq1)],
            &tip,
            bh,
        )))
        .collect();
    scenarios.push(bench_bundle(
        "arb_5tx_1signer_mldsa44_v2",
        "ML-DSA-44 v2 (1 signer/tx)",
        1,
        &pq_5tx_1s,
        iters,
    ));

    let hybrid_5tx: Vec<Vec<u8>> = (0..4)
        .map(|_| {
            build_v2_typed_tx(
                &[TypedSignerRef::MlDsa44(&pq1), TypedSignerRef::Ed25519(&ed2)],
                &swap,
                bh,
            )
        })
        .chain(std::iter::once(build_v2_typed_tx(
            &[TypedSignerRef::MlDsa44(&pq1)],
            &tip,
            bh,
        )))
        .collect();
    scenarios.push(bench_bundle(
        "arb_5tx_hybrid_1mldsa44_1ed25519_v2",
        "Hybrid v2 (1 ML-DSA-44 + 1 Ed25519)",
        2,
        &hybrid_5tx,
        iters,
    ));

    let pq_5tx_2s: Vec<Vec<u8>> = (0..4)
        .map(|_| {
            build_v2_typed_tx(
                &[
                    TypedSignerRef::MlDsa44(&pq1),
                    TypedSignerRef::MlDsa44(&pq2),
                ],
                &swap,
                bh,
            )
        })
        .chain(std::iter::once(build_v2_typed_tx(
            &[
                TypedSignerRef::MlDsa44(&pq1),
                TypedSignerRef::MlDsa44(&pq2),
            ],
            &tip,
            bh,
        )))
        .collect();
    scenarios.push(bench_bundle(
        "arb_5tx_2signers_mldsa44_v2",
        "ML-DSA-44 v2 (2 signers/tx)",
        2,
        &pq_5tx_2s,
        iters,
    ));

    let pq_5tx_3s: Vec<Vec<u8>> = (0..4)
        .map(|_| {
            build_v2_typed_tx(
                &[
                    TypedSignerRef::MlDsa44(&pq1),
                    TypedSignerRef::MlDsa44(&pq2),
                    TypedSignerRef::MlDsa44(&pq3),
                ],
                &swap,
                bh,
            )
        })
        .chain(std::iter::once(build_v2_typed_tx(
            &[
                TypedSignerRef::MlDsa44(&pq1),
                TypedSignerRef::MlDsa44(&pq2),
                TypedSignerRef::MlDsa44(&pq3),
            ],
            &tip,
            bh,
        )))
        .collect();
    scenarios.push(bench_bundle(
        "arb_5tx_3signers_mldsa44_v2",
        "ML-DSA-44 v2 (3 signers/tx)",
        3,
        &pq_5tx_3s,
        iters,
    ));

    let pq_5tx_4s: Vec<Vec<u8>> = (0..4)
        .map(|_| {
            build_v2_typed_tx(
                &[
                    TypedSignerRef::MlDsa44(&pq1),
                    TypedSignerRef::MlDsa44(&pq2),
                    TypedSignerRef::MlDsa44(&pq3),
                    TypedSignerRef::MlDsa44(&pq4),
                ],
                &swap,
                bh,
            )
        })
        .chain(std::iter::once(build_v2_typed_tx(
            &[
                TypedSignerRef::MlDsa44(&pq1),
                TypedSignerRef::MlDsa44(&pq2),
                TypedSignerRef::MlDsa44(&pq3),
                TypedSignerRef::MlDsa44(&pq4),
            ],
            &tip,
            bh,
        )))
        .collect();
    scenarios.push(bench_bundle(
        "arb_5tx_4signers_mldsa44_v2",
        "ML-DSA-44 v2 (4 signers/tx)",
        4,
        &pq_5tx_4s,
        iters,
    ));

    let mut burst = Vec::new();
    for &n in &[50usize, 200, 500] {
        burst.push(bench_burst("arb_5tx_1signer_ed25519_v1", &ed_5tx_1s, 1, n));
        burst.push(bench_burst("arb_5tx_1signer_mldsa44_v2", &pq_5tx_1s, 1, n));
        burst.push(bench_burst("arb_5tx_2signers_mldsa44_v2", &pq_5tx_2s, 2, n));
    }

    let report = BenchmarkReport {
        cpu_model: read_cpu_model(),
        cpu_threads: rayon::current_num_threads(),
        note_measured_vs_modeled: "All wire sizes, protobuf sizes, Jito ingest outcomes, and 1T/8T sigverify latencies are directly measured on this box CPU. modeled_auction_total_ms adds an explicit 115 ms modeled fixed overhead (30 ms WAN ingress + 20 ms simulation + 40 ms MAX_BUNDLE_RETRY_DURATION + 25 ms leader fanout) to measured_sigverify_8t_ms.".to_string(),
        verified_constants: serde_json::json!({
            "jito_solana_commit": "4e8603638f03cc80ffb2ffbc56d44a75e9149d8e",
            "mev_protos_commit": "46ead86a13a55a0ef2c139db96a8ee93bf7505e3",
            "jito_relayer_commit": "318cc95f22466d129150797a0de26398dd588ac4",
            "bam_dbi_commit": "91718141dda74676f2f6a99cfd8481ea0b4131e9",
            "PACKET_DATA_SIZE": PACKET_DATA_SIZE,
            "TX_V1_MAX_SIZE": TX_V1_MAX_SIZE,
            "TX_V1_SIMD0742_MAX_SIZE": TX_V1_SIMD0742_MAX_SIZE,
            "TX_V2_FEB2027_MAX_SIZE": TX_V2_FEB2027_MAX_SIZE,
            "ML_DSA_44_TYPED_SIG_BYTES": ML_DSA_44_TYPED_SIG_BYTES,
            "ED25519_TYPED_SIG_BYTES": ED25519_TYPED_SIG_BYTES,
            "V1_V2_FIXED_HEADER_BYTES": V1_V2_FIXED_HEADER_BYTES,
            "MAX_PACKETS_PER_BUNDLE": MAX_PACKETS_PER_BUNDLE,
            "SLOT_DURATION_MS": SLOT_DURATION_MS,
            "MAX_ENTRY_BYTES_PER_SLOT_200MS": MAX_ENTRY_BYTES_PER_SLOT_200MS,
            "MAX_BUNDLE_RETRY_DURATION_MS": MAX_BUNDLE_RETRY_DURATION_MS,
            "TONIC_DEFAULT_MAX_DECODING_BYTES": TONIC_DEFAULT_MAX_DECODING_BYTES
        }),
        scenarios,
        burst_load_200ms_slot: burst,
    };

    let json = serde_json::to_string_pretty(&report).unwrap();
    // Write results.json to the repository root by default; override with JITO_PQ_RESULTS_OUT.
    let out_path = std::env::var("JITO_PQ_RESULTS_OUT").unwrap_or_else(|_| {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("results.json")
            .to_string_lossy()
            .into_owned()
    });
    let mut f = File::create(&out_path).unwrap();
    f.write_all(json.as_bytes()).unwrap();

    println!("=== JITO PQ BUNDLE BENCHMARK SUMMARY ===");
    println!("CPU: {} ({} rayon threads)", report.cpu_model, report.cpu_threads);
    println!(
        "{:<36} | {:>7} | {:>7} | {:>5} | {:>5} | {:>5} | {:>9} | {:>9}",
        "Scenario", "Raw B", "Proto B", "4KB", "8KB", "12KB", "1T med us", "8T med us"
    );
    for s in &report.scenarios {
        println!(
            "{:<36} | {:>7} | {:>7} | {:>5} | {:>5} | {:>5} | {:>9.1} | {:>9.1}",
            s.name,
            s.raw_bundle_bytes,
            s.mev_protos_send_bundle_bytes,
            s.fits_4096_v1_limit,
            s.fits_8192_simd0742_limit,
            s.fits_12288_feb2027_limit,
            s.measured_verify_1t_median_us,
            s.measured_verify_8t_median_us
        );
    }
    println!("
=== 200 MS SLOT BURST LOAD (8 THREADS MEASURED + 115 MS MODELED OVERHEAD) ===");
    for b in &report.burst_load_200ms_slot {
        println!(
            "{:<30} x{:>3} | {:>7.2} MiB ({:>5.1}% slot) | sigverify 8T: {:>6.2} ms | modeled total: {:>6.2} ms (exceeds 200ms: {})",
            b.bundle_type,
            b.concurrent_bundles,
            b.total_wire_bytes as f64 / (1024.0 * 1024.0),
            b.pct_of_200ms_slot_entry_budget,
            b.measured_sigverify_8t_ms,
            b.modeled_auction_total_ms,
            b.modeled_exceeds_200ms_slot
        );
    }
    println!("Wrote receipts to {}", out_path);
}
