use std::fs;
use std::path::Path;
use std::time::Instant;
use tally_core::{
    notes_contract_v1, DiskStorage, DiskStorageConfig, FieldMutation, KeyPair, MemStorage,
    MutationPayload, StorageBackend, StreamId, TallyDb, Value,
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
}
