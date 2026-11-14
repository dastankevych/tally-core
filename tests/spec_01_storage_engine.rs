use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use tally_core::storage::disk::btree::DiskBTree;
use tally_core::{
    notes_contract_v1, ContractRef, DiskStorage, DiskStorageConfig, FieldMutation, HlcTimestamp,
    KeyPair, MemStorage, MutationPayload, OpHeader, OpId, OpKind, QueryParams, RawOp,
    StorageBackend, StorageWriteBatch, StreamId, TallyDb, TallyError, Value,
};
use tempfile::TempDir;

#[test]
fn test_disk_directory_layout_and_flock() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("tally_db");

    {
        let _storage = DiskStorage::open(&db_path).expect("initial open must succeed");

        // Verify physical on-disk layout per docs/architecture/storage-engine-spec.md
        assert!(db_path.join("LOCK").exists(), "LOCK file must exist");
        assert!(db_path.join("MANIFEST").exists(), "MANIFEST file must exist");
        assert!(db_path.join("wal").is_dir(), "wal/ directory must exist");
        assert!(db_path.join("oplog").is_dir(), "oplog/ directory must exist");
        assert!(db_path.join("state").is_dir(), "state/ directory must exist");
        assert!(db_path.join("fts").is_dir(), "fts/ directory must exist");
        assert!(
            db_path.join("snapshots").is_dir(),
            "snapshots/ directory must exist"
        );

        // Second concurrent open on the same directory must fail with TallyError::Locked
        let second = DiskStorage::open(&db_path);
        assert!(
            matches!(second, Err(TallyError::Locked)),
            "concurrent open must fail with Locked"
        );
    }

    // Once the first handle is dropped, lock is released and reopening succeeds
    let _reopened = DiskStorage::open(&db_path).expect("reopen after drop must succeed");
}

#[test]
fn test_segmented_oplog_rotation_and_crc() {
    let dir = TempDir::new().unwrap();
    let config = DiskStorageConfig {
        max_segment_bytes: 512, // force rapid rotation
        fsync_on_commit: true,
        page_cache_capacity: 64,
    };
    let mut storage = DiskStorage::open_with_config(dir.path(), config).unwrap();
    let kp = KeyPair::from_seed([7u8; 32]);
    let stream = StreamId::new("stream_rot");

    let mut op_ids = Vec::new();
    let mut prev: Vec<OpId> = vec![];
    for seq in 1..=25u64 {
        let payload = vec![0xABu8; 128];
        let payload_hash = *blake3::hash(&payload).as_bytes();
        let hlc = HlcTimestamp::new(1000 + seq, 0, 1);
        let contract = ContractRef::new("notes", 1);
        let kind = OpKind::Data("upsert_note".into());
        let sign_bytes = OpHeader::canonical_signing_bytes(
            &stream,
            kp.did(),
            seq,
            &prev,
            &hlc,
            &contract,
            &kind,
            &payload_hash,
            &None,
            &None,
        );
        let id = OpId(*blake3::hash(&sign_bytes).as_bytes());
        let sig = kp.sign(&sign_bytes);
        let op = RawOp {
            header: OpHeader {
                id,
                stream: stream.clone(),
                author: kp.did().clone(),
                seq,
                deps: prev.clone(),
                hlc,
                contract,
                kind,
                payload_hash,
                proof: None,
                subject: None,
                sig,
            },
            payload,
            scrubbed: false,
        };
        let mut batch = StorageWriteBatch::default();
        batch.ops_to_append.push(op);
        let mut heads = std::collections::BTreeSet::new();
        heads.insert(id);
        batch.new_heads.insert(stream.clone(), heads);
        storage.apply_batch(batch).unwrap();
        op_ids.push(id);
        prev = vec![id];
    }

    // Verify multiple .log and .idx segment files were created
    let oplog_entries: Vec<_> = fs::read_dir(dir.path().join("oplog"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    let log_files: Vec<_> = oplog_entries.iter().filter(|n| n.ends_with(".log")).collect();
    let idx_files: Vec<_> = oplog_entries.iter().filter(|n| n.ends_with(".idx")).collect();
    assert!(
        log_files.len() >= 3,
        "expected >= 3 rotated .log segments, got {:?}",
        log_files
    );
    assert_eq!(
        log_files.len(),
        idx_files.len(),
        "each .log segment must have a companion .idx"
    );

    // Random lookups by OpId and header-only lookups across segments must work
    for id in &op_ids {
        assert!(storage.has_op(id).unwrap());
        let op = storage.get_op(id).unwrap().unwrap();
        assert_eq!(op.header.id, *id);
        let hdr = storage.get_op_header(id).unwrap().unwrap();
        assert_eq!(hdr.id, *id);
    }
    let scanned = storage.scan_stream_ops(&stream, 0).unwrap();
    assert_eq!(scanned.len(), 25);

    drop(storage);

    // Corrupt a byte inside the first .log segment -> CRC32 check must detect Corruption
    let first_log = oplog_entries
        .iter()
        .filter(|n| n.ends_with(".log"))
        .min()
        .unwrap()
        .clone();
    let log_path = dir.path().join("oplog").join(first_log);
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&log_path).unwrap();
        let mut buf = [0u8; 32];
        f.read_exact(&mut buf).unwrap();
        buf[20] ^= 0xFF;
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&buf).unwrap();
        f.sync_all().unwrap();
    }

    let reopened = DiskStorage::open_with_config(
        dir.path(),
        DiskStorageConfig {
            max_segment_bytes: 512,
            ..Default::default()
        },
    );
    match reopened {
        Err(TallyError::Corruption(_)) => {}
        Ok(s) => {
            // If lazy verification is used on read, reading the corrupted op must fail with Corruption
            let res = s.get_op(&op_ids[0]);
            assert!(
                matches!(res, Err(TallyError::Corruption(_))),
                "expected Corruption on corrupted CRC, got {:?}",
                res
            );
        }
        Err(other) => panic!("unexpected error on corruption: {:?}", other),
    }
}

#[test]
fn test_disk_btree_persistence_and_scan() {
    let dir = TempDir::new().unwrap();
    let bt_path = dir.path().join("test_tree.bt");

    {
        let mut bt = DiskBTree::open(&bt_path, 64).unwrap();
        // Insert 250 keys to force multiple page splits (> 4KB)
        for i in 0..250u32 {
            let key = format!("notes:pk_{:04}", i);
            let val = format!("value_payload_{:04}_{}", i, "x".repeat(40));
            bt.put(key.as_bytes(), val.as_bytes()).unwrap();
        }
        // Overwrite and delete a subset
        bt.put(b"notes:pk_0010", b"updated_10").unwrap();
        assert!(bt.delete(b"notes:pk_0050").unwrap());
        assert!(!bt.delete(b"notes:pk_9999").unwrap());
    }

    // Reopen from disk and verify persistence, sorted scan, overwrite, and delete
    let bt = DiskBTree::open(&bt_path, 64).unwrap();
    assert_eq!(bt.get(b"notes:pk_0010").unwrap(), Some(b"updated_10".to_vec()));
    assert_eq!(bt.get(b"notes:pk_0050").unwrap(), None);

    let all = bt.scan_prefix(b"notes:pk_").unwrap();
    assert_eq!(all.len(), 249);
    // Keys must be strictly sorted lexicographically
    for w in all.windows(2) {
        assert!(w[0].0 < w[1].0, "BTree scan must be strictly ordered");
    }
}

#[test]
fn test_wal_atomic_batch_and_truncated_tail_recovery() {
    let dir = TempDir::new().unwrap();
    let stream = StreamId::new("wal_stream");
    let kp = KeyPair::from_seed([3u8; 32]);

    {
        let storage = DiskStorage::open(dir.path()).unwrap();
        let mut db = TallyDb::new(storage, kp.clone());
        db.set_time_ms(1_700_000_000_000);
        db.install_contract(&stream, notes_contract_v1(), None)
            .unwrap();
        db.append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", "n1")
                .with_op("title", FieldMutation::Set(Value::Text("Committed Note".into()))),
            None,
        )
        .unwrap();
    }

    // Simulate a torn write in current.wal (garbage tail bytes from a mid-write power loss)
    let wal_path = dir.path().join("wal").join("current.wal");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&wal_path)
            .unwrap();
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]).unwrap();
        f.sync_all().unwrap();
    }

    // Reopening must safely discard torn WAL tail and preserve committed data
    let storage = DiskStorage::open(dir.path()).unwrap();
    let db = TallyDb::new(storage, kp);
    let (rows, _) = db
        .query(&stream, "note_by_id", QueryParams::Pk("n1".into()))
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].fields.get("title"),
        Some(&Value::Text("Committed Note".into()))
    );
}

#[test]
fn test_local_fts_engine_and_queries() {
    let dir = TempDir::new().unwrap();
    let storage = DiskStorage::open(dir.path()).unwrap();
    let kp = KeyPair::from_seed([5u8; 32]);
    let mut db = TallyDb::new(storage, kp);
    db.set_time_ms(1_700_000_000_000);
    let stream = StreamId::new("fts_stream");

    db.install_contract(&stream, notes_contract_v1(), None)
        .unwrap();

    db.append(
        &stream,
        "upsert_note",
        MutationPayload::new("notes", "n1")
            .with_op("title", FieldMutation::Set(Value::Text("Grocery Shopping".into())))
            .with_op(
                "body",
                FieldMutation::Set(Value::Text("Buy fresh milk and bread today".into())),
            ),
        None,
    )
    .unwrap();

    db.append(
        &stream,
        "upsert_note",
        MutationPayload::new("notes", "n2")
            .with_op("title", FieldMutation::Set(Value::Text("Rust Storage Engine".into())))
            .with_op(
                "body",
                FieldMutation::Set(Value::Text("Implement segmented oplog and btree".into())),
            ),
        None,
    )
    .unwrap();

    // Search for "Milk" (case-insensitive)
    let (rows, frontier) = db
        .query(
            &stream,
            "search_notes",
            QueryParams::Fts {
                text: "MILK".into(),
                limit: Some(10),
            },
        )
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].pk, "n1");
    assert!(!frontier.is_empty());

    // Update n1 body so "milk" is replaced by "coffee"; incremental FTS must un-index "milk"
    db.set_time_ms(1_700_000_001_000);
    db.append(
        &stream,
        "upsert_note",
        MutationPayload::new("notes", "n1")
            .with_op(
                "body",
                FieldMutation::Set(Value::Text("Buy espresso coffee beans".into())),
            ),
        None,
    )
    .unwrap();

    let (milk_rows, _) = db
        .query(
            &stream,
            "search_notes",
            QueryParams::Fts {
                text: "milk".into(),
                limit: Some(10),
            },
        )
        .unwrap();
    assert_eq!(milk_rows.len(), 0, "old FTS token must be removed on update");

    let (coffee_rows, _) = db
        .query(
            &stream,
            "search_notes",
            QueryParams::Fts {
                text: "coffee".into(),
                limit: Some(10),
            },
        )
        .unwrap();
    assert_eq!(coffee_rows.len(), 1);
    assert_eq!(coffee_rows[0].pk, "n1");
}

#[test]
fn test_disk_vs_mem_storage_equivalence() {
    let dir = TempDir::new().unwrap();
    let kp = KeyPair::from_seed([9u8; 32]);
    let stream = StreamId::new("equiv_stream");

    let mut mem_db = TallyDb::new(MemStorage::new(), kp.clone());
    let mut disk_db = TallyDb::new(DiskStorage::open(dir.path()).unwrap(), kp);
    mem_db.set_time_ms(1_700_000_000_000);
    disk_db.set_time_ms(1_700_000_000_000);

    let contract = notes_contract_v1();
    mem_db.install_contract(&stream, contract.clone(), None).unwrap();
    disk_db.install_contract(&stream, contract, None).unwrap();

    let ops_to_run = vec![
        (
            1_700_000_001_000u64,
            "upsert_note",
            MutationPayload::new("notes", "note-a")
                .with_op("title", FieldMutation::Set(Value::Text("Alpha".into())))
                .with_op("tags", FieldMutation::SetAdd(vec![Value::Text("rust".into())]))
                .with_op("view_count", FieldMutation::CounterAdd(3)),
        ),
        (
            1_700_000_002_000u64,
            "upsert_note",
            MutationPayload::new("notes", "note-a")
                .with_op("tags", FieldMutation::SetAdd(vec![Value::Text("db".into())]))
                .with_op("view_count", FieldMutation::CounterAdd(2)),
        ),
    ];

    for (ts, kind, payload) in ops_to_run {
        mem_db.set_time_ms(ts);
        disk_db.set_time_ms(ts);
        let id_m = mem_db.append(&stream, kind, payload.clone(), None).unwrap();
        let id_d = disk_db.append(&stream, kind, payload, None).unwrap();
        assert_eq!(id_m, id_d, "deterministic OpIds must match between Mem and Disk");
    }

    assert_eq!(mem_db.heads(&stream).unwrap(), disk_db.heads(&stream).unwrap());
    assert_eq!(
        mem_db.dump_projection_bytes(&stream).unwrap(),
        disk_db.dump_projection_bytes(&stream).unwrap(),
        "MemStorage and DiskStorage must produce identical canonical projection bytes"
    );
}
