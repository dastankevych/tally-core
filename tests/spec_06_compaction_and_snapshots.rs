use std::fs;
use tally_core::{
    notes_contract_v1, DiskStorage, DiskStorageConfig, FieldMutation, KeyPair, MutationPayload,
    QueryParams, StreamId, TallyDb, Value,
};
use tempfile::TempDir;

// Guarantee #8: Compaction unlinks obsolete log segments and a fresh replica catches up via snapshot + tail
#[test]
fn test_compaction_unlinks_old_segments_and_fresh_replica_catches_up() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let kp = KeyPair::from_seed([99u8; 32]);
    let stream = StreamId::new("compact_stream");

    let config = DiskStorageConfig {
        max_segment_bytes: 1024, // small segment size to force multiple segments
        fsync_on_commit: true,
        page_cache_capacity: 128,
    };

    let mut db_a = TallyDb::new(DiskStorage::open_with_config(dir_a.path(), config.clone()).unwrap(), kp.clone());
    db_a.set_time_ms(1000);
    db_a.install_contract(&stream, notes_contract_v1(), None).unwrap();

    // Write 40 operations across multiple segments
    for i in 1..=40u64 {
        db_a.set_time_ms(1000 + i * 100);
        db_a.append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", format!("note_{}", i % 5))
                .with_op("title", FieldMutation::Set(Value::Text(format!("Title {}", i))))
                .with_op(
                    "body",
                    FieldMutation::Set(Value::Text(format!("Body content iteration {}", i))),
                )
                .with_op("view_count", FieldMutation::CounterAdd(1)),
            None,
        )
        .unwrap();
    }

    let count_log_segments = |path: &std::path::Path| -> usize {
        fs::read_dir(path.join("oplog"))
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".log")
            })
            .count()
    };

    let segments_before = count_log_segments(dir_a.path());
    assert!(
        segments_before >= 4,
        "expected >= 4 segments before compaction, got {}",
        segments_before
    );
    let bytes_at_compact = db_a.dump_projection_bytes(&stream).unwrap();

    // Compact the stream up to current heads
    let meta = db_a.compact(&stream).unwrap();
    assert!(meta.segments_unlinked >= 1, "compaction must unlink sealed segments");
    assert_eq!(meta.ops_covered, 41); // 1 contract + 40 data ops

    let segments_after = count_log_segments(dir_a.path());
    assert!(
        segments_after < segments_before,
        "segment count must decrease after compaction ({} -> {})",
        segments_before,
        segments_after
    );

    // Snapshot file must exist on disk
    let snap_files: Vec<_> = fs::read_dir(dir_a.path().join("snapshots"))
        .unwrap()
        .collect();
    assert!(!snap_files.is_empty(), "snapshot .ek file must exist on disk");

    // Verify db_a still has identical projection after compaction
    assert_eq!(db_a.dump_projection_bytes(&stream).unwrap(), bytes_at_compact);

    // Append 5 MORE post-compaction operations on Replica A
    for i in 41..=45u64 {
        db_a.set_time_ms(1000 + i * 100);
        db_a.append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", format!("note_{}", i % 5))
                .with_op("title", FieldMutation::Set(Value::Text(format!("PostCompact {}", i))))
                .with_op("view_count", FieldMutation::CounterAdd(1)),
            None,
        )
        .unwrap();
    }
    let final_bytes = db_a.dump_projection_bytes(&stream).unwrap();

    // Fresh Replica B bootstraps from SnapshotBundle + post-snapshot tail operations
    let mut db_b = TallyDb::new(DiskStorage::open_with_config(dir_b.path(), config).unwrap(), kp);
    let bundle = db_a
        .export_snapshot(&stream)
        .unwrap()
        .expect("snapshot bundle must be available");
    db_b.install_snapshot(bundle).unwrap();

    let tail_ops = db_a.missing(&stream, &db_b.heads(&stream).unwrap()).unwrap();
    assert_eq!(
        tail_ops.len(),
        5,
        "fresh replica after snapshot must only need the 5 post-compaction operations"
    );
    db_b.ingest(tail_ops).unwrap();

    assert_eq!(
        db_b.dump_projection_bytes(&stream).unwrap(),
        final_bytes,
        "fresh replica bootstrapped from snapshot + tail must converge byte-for-byte"
    );

    let (rows_b, _) = db_b
        .query(&stream, "note_by_id", QueryParams::Pk("note_0".into()))
        .unwrap();
    assert_eq!(rows_b[0].fields.get("view_count"), Some(&Value::Int(9))); // iterations 5,10,15,20,25,30,35,40,45
}
