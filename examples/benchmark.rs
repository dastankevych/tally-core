use std::fs;
use std::path::Path;
use std::time::Instant;
use tally_core::{
    notes_contract_v1, Capability, DiskStorage, DiskStorageConfig, FieldMutation, KeyPair,
    MemStorage, MutationPayload, StorageBackend, StreamId, TallyDb, UcanToken, Value,
};
use tempfile::TempDir;

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                total += dir_size_bytes(&p);
            } else if let Ok(meta) = entry.metadata() {
                total += meta.len();
            }
        }
    }
    total
}

fn run_bench_scale<S: StorageBackend>(
    label: &str,
    storage: S,
    n_ops: usize,
    db_dir: Option<&Path>,
) {
    println!("\n=== Benchmark: {} ({} ops) ===", label, n_ops);
    let kp = KeyPair::from_seed([7u8; 32]);
    let stream = StreamId::new("bench_stream");
    let mut db = TallyDb::new(storage, kp.clone());
    db.set_time_ms(1_700_000_000_000);
    db.install_contract(&stream, notes_contract_v1(), None)
        .unwrap();

    // 1. Measure db.append throughput & latency
    let mut latencies_ns = Vec::with_capacity(n_ops);
    let t_append_start = Instant::now();
    for i in 0..n_ops {
        db.set_time_ms(1_700_000_000_000 + i as u64);
        let t0 = Instant::now();
        db.append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", format!("note_{}", i % 500))
                .with_op("title", FieldMutation::Set(Value::Text(format!("Title {}", i))))
                .with_op(
                    "body",
                    FieldMutation::Set(Value::Text(format!("Benchmark note content {}", i))),
                )
                .with_op("view_count", FieldMutation::CounterAdd(1)),
            None,
        )
        .unwrap();
        latencies_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let append_elapsed = t_append_start.elapsed();
    latencies_ns.sort_unstable();
    let p50_us = latencies_ns[latencies_ns.len() / 2] as f64 / 1000.0;
    let p99_us = latencies_ns[(latencies_ns.len() * 99) / 100] as f64 / 1000.0;
    println!(
        "append: {:.0} ops/sec | total: {:.2?} | p50: {:.1} µs | p99: {:.1} µs",
        n_ops as f64 / append_elapsed.as_secs_f64(),
        append_elapsed,
        p50_us,
        p99_us
    );

    if let Some(p) = db_dir {
        let size_before = dir_size_bytes(p);
        println!(
            "disk size before compaction: {:.2} MB ({} bytes)",
            size_before as f64 / (1024.0 * 1024.0),
            size_before
        );
    }

    // 2. Measure cold projection + FTS rebuild
    let t_rebuild = Instant::now();
    db.rebuild_projections(&stream).unwrap();
    println!("cold rebuild (projection + FTS): {:.2?}", t_rebuild.elapsed());

    // 3. Measure ingest throughput into a fresh replica
    let ops = db.missing(&stream, &Default::default()).unwrap();
    let wire_bytes = bincode::serialize(&ops).map(|b| b.len()).unwrap_or(0);
    let mut replica = TallyDb::new(MemStorage::new(), kp);
    replica.set_time_ms(1_800_000_000_000);
    let t_ingest = Instant::now();
    replica.ingest(ops).unwrap();
    let ingest_elapsed = t_ingest.elapsed();
    println!(
        "ingest into fresh MemStorage: {:.0} ops/sec | total: {:.2?} | wire payload: {:.2} MB",
        n_ops as f64 / ingest_elapsed.as_secs_f64(),
        ingest_elapsed,
        wire_bytes as f64 / (1024.0 * 1024.0)
    );

    // 4. Measure compaction & space reclamation
    let t_compact = Instant::now();
    let meta = db.compact(&stream).unwrap();
    println!(
        "compact: {:.2?} | ops_covered={} | segments_unlinked={}",
        t_compact.elapsed(),
        meta.ops_covered,
        meta.segments_unlinked
    );
    if let Some(p) = db_dir {
        let size_after = dir_size_bytes(p);
        println!(
            "disk size after compaction:  {:.2} MB ({} bytes)",
            size_after as f64 / (1024.0 * 1024.0),
            size_after
        );
    }
}

fn measure_offline_divergence_sync(shared_ops: usize, offline_ops_per_peer: usize) {
    println!(
        "\n=== Benchmark: 1-Week Offline Divergence ({} shared + {}x2 offline ops) ===",
        shared_ops, offline_ops_per_peer
    );
    let kp_a = KeyPair::from_seed([10u8; 32]);
    let kp_b = KeyPair::from_seed([11u8; 32]);
    let stream = StreamId::new("week_offline_stream");

    let mut peer_a = TallyDb::new(MemStorage::new(), kp_a.clone());
    let mut peer_b = TallyDb::new(MemStorage::new(), kp_b.clone());
    let t0 = 1_700_000_000_000u64;
    peer_a.set_time_ms(t0);
    peer_a
        .install_contract(&stream, notes_contract_v1(), None)
        .unwrap();
    let ucan_b = UcanToken::issue(
        &kp_a,
        kp_b.did().clone(),
        stream.clone(),
        vec![Capability::append_any()],
        u64::MAX,
        None,
    );
    peer_a.delegate(ucan_b.clone(), None).unwrap();

    for i in 0..shared_ops {
        peer_a.set_time_ms(t0 + 1 + i as u64);
        peer_a
            .append(
                &stream,
                "upsert_note",
                MutationPayload::new("notes", format!("n_{}", i % 500))
                    .with_op("title", FieldMutation::Set(Value::Text(format!("Shared {}", i))))
                    .with_op("view_count", FieldMutation::CounterAdd(1)),
                None,
            )
            .unwrap();
    }
    peer_b
        .ingest(peer_a.missing(&stream, &Default::default()).unwrap())
        .unwrap();

    // Simulate 7 days (168 hours) offline divergence on both peers
    let week_ms = 7 * 24 * 3600 * 1000u64;
    for i in 0..offline_ops_per_peer {
        let ts = t0 + 100_000 + ((i as u64) * week_ms / offline_ops_per_peer.max(1) as u64);
        peer_a.set_time_ms(ts);
        peer_a
            .append(
                &stream,
                "upsert_note",
                MutationPayload::new("notes", format!("n_{}", i % 500))
                    .with_op("title", FieldMutation::Set(Value::Text(format!("PeerA Week {}", i))))
                    .with_op("view_count", FieldMutation::CounterAdd(1)),
                None,
            )
            .unwrap();

        peer_b.set_time_ms(ts + 50);
        peer_b
            .append(
                &stream,
                "upsert_note",
                MutationPayload::new("notes", format!("n_{}", (i + 250) % 500))
                    .with_op("body", FieldMutation::Set(Value::Text(format!("PeerB Week {}", i))))
                    .with_op("view_count", FieldMutation::CounterAdd(1)),
                Some(ucan_b.cid),
            )
            .unwrap();
    }

    let loc_a = peer_a.sync_locator(&stream).unwrap();
    let loc_b = peer_b.sync_locator(&stream).unwrap();
    let heads_wire_bytes = bincode::serialize(&loc_a).unwrap().len()
        + bincode::serialize(&loc_b).unwrap().len();

    let delta_a_to_b = peer_a.missing(&stream, &loc_b).unwrap();
    let delta_b_to_a = peer_b.missing(&stream, &loc_a).unwrap();
    let delta_wire_bytes = bincode::serialize(&delta_a_to_b).unwrap().len()
        + bincode::serialize(&delta_b_to_a).unwrap().len();

    let full_dump_bytes = bincode::serialize(&peer_a.missing(&stream, &Default::default()).unwrap())
        .unwrap()
        .len()
        + bincode::serialize(&peer_b.missing(&stream, &Default::default()).unwrap())
            .unwrap()
            .len();

    let t_sync = Instant::now();
    peer_b.ingest(delta_a_to_b).unwrap();
    peer_a.ingest(delta_b_to_a).unwrap();
    let sync_elapsed = t_sync.elapsed();

    assert_eq!(
        peer_a.dump_projection_bytes(&stream).unwrap(),
        peer_b.dump_projection_bytes(&stream).unwrap()
    );
    println!(
        "delta transfer: {:.2} KB (heads: {} B, ops delta: {:.2} KB) vs full-log {:.2} KB ({:.1}% saved) | converge in {:.2?}",
        (heads_wire_bytes + delta_wire_bytes) as f64 / 1024.0,
        heads_wire_bytes,
        delta_wire_bytes as f64 / 1024.0,
        full_dump_bytes as f64 / 1024.0,
        100.0 * (1.0 - (heads_wire_bytes + delta_wire_bytes) as f64 / full_dump_bytes.max(1) as f64),
        sync_elapsed
    );
}

fn main() {
    let n_ops: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(10_000);

    run_bench_scale("MemStorage", MemStorage::new(), n_ops, None);

    let dir = TempDir::new().unwrap();
    let cfg = DiskStorageConfig {
        max_segment_bytes: 4 * 1024 * 1024,
        fsync_on_commit: false, // buffered benchmark; toggle true for strict durable fsync measurement
        page_cache_capacity: 2048,
    };
    let disk = DiskStorage::open_with_config(dir.path(), cfg).unwrap();
    run_bench_scale("DiskStorage (buffered)", disk, n_ops, Some(dir.path()));

    let shared = n_ops.min(5_000);
    let offline = (n_ops / 10).clamp(50, 1_000);
    measure_offline_divergence_sync(shared, offline);
}
