use proptest::prelude::*;
use std::fs;
use tally_core::contract::{
    ConsistencyLevel, ContractDef, FieldDef, NamedQueryDef, TableSchema,
};
use tally_core::crdt::{FieldMutation, MergeRule};
use tally_core::{
    notes_contract_v1, DiskStorage, KeyPair, MemStorage, MutationPayload,
    QueryParams, StreamId, TallyDb, Value,
};
use tempfile::TempDir;

#[test]
fn test_crdt_lww_counter_set_mv_semantics() {
    let kp_root = KeyPair::from_seed([1u8; 32]);
    let kp_peer = KeyPair::from_seed([2u8; 32]);
    let stream = StreamId::new("crdt_stream");

    let contract = ContractDef::new("docs", 1, ConsistencyLevel::Eventual)
        .with_kind("edit")
        .with_table(
            TableSchema::new("items", "id")
                .with_field(FieldDef::new("title", MergeRule::Lww))
                .with_field(FieldDef::new("views", MergeRule::Counter))
                .with_field(FieldDef::new("tags", MergeRule::Set))
                .with_field(FieldDef::new("owners", MergeRule::Mv)),
        )
        .with_query("by_pk", NamedQueryDef::ByPk { table: "items".into() });

    let mut db_a = TallyDb::new(MemStorage::new(), kp_root.clone());
    let mut db_b = TallyDb::new(MemStorage::new(), kp_peer.clone());

    // Grant kp_peer append access via UCAN
    let ucan = tally_core::UcanToken::issue(
        &kp_root,
        kp_peer.did().clone(),
        stream.clone(),
        vec![tally_core::Capability::append_any()],
        u64::MAX,
        None,
    );

    db_a.set_time_ms(1000);
    db_a.install_contract(&stream, contract.clone(), None).unwrap();
    db_a.delegate(ucan.clone(), None).unwrap();

    // Base op: initial creation
    db_a.set_time_ms(2000);
    db_a.append(
        &stream,
        "edit",
        MutationPayload::new("items", "k1")
            .with_op("title", FieldMutation::Set(Value::Text("Base".into())))
            .with_op("views", FieldMutation::CounterAdd(1))
            .with_op(
                "tags",
                FieldMutation::SetAdd(vec![Value::Text("a".into()), Value::Text("b".into())]),
            )
            .with_op("owners", FieldMutation::Set(Value::Text("Root".into()))),
        None,
    )
    .unwrap();

    // Sync base state to db_b
    let base_ops = db_a.missing(&stream, &db_b.heads(&stream).unwrap()).unwrap();
    db_b.ingest(base_ops).unwrap();

    // Concurrent edits while offline:
    // A: sets title at t=3000, removes tag "a", adds views +5, sets MV owner="Alice"
    db_a.set_time_ms(3000);
    db_a.append(
        &stream,
        "edit",
        MutationPayload::new("items", "k1")
            .with_op("title", FieldMutation::Set(Value::Text("TitleFromA".into())))
            .with_op("views", FieldMutation::CounterAdd(5))
            .with_op("tags", FieldMutation::SetRemove(vec![Value::Text("a".into())]))
            .with_op("owners", FieldMutation::Set(Value::Text("Alice".into()))),
        None,
    )
    .unwrap();

    // B: sets title at t=4000 (later HLC -> wins LWW), adds tag "c", adds views +10, sets MV owner="Bob"
    db_b.set_time_ms(4000);
    db_b.append(
        &stream,
        "edit",
        MutationPayload::new("items", "k1")
            .with_op("title", FieldMutation::Set(Value::Text("TitleFromB".into())))
            .with_op("views", FieldMutation::CounterAdd(10))
            .with_op("tags", FieldMutation::SetAdd(vec![Value::Text("c".into())]))
            .with_op("owners", FieldMutation::Set(Value::Text("Bob".into()))),
        Some(ucan.cid),
    )
    .unwrap();

    // Bidirectional sync
    let a_to_b = db_a.missing(&stream, &db_b.heads(&stream).unwrap()).unwrap();
    let b_to_a = db_b.missing(&stream, &db_a.heads(&stream).unwrap()).unwrap();
    db_b.ingest(a_to_b).unwrap();
    db_a.ingest(b_to_a).unwrap();

    assert_eq!(
        db_a.dump_projection_bytes(&stream).unwrap(),
        db_b.dump_projection_bytes(&stream).unwrap()
    );

    let (rows, _) = db_a
        .query(&stream, "by_pk", QueryParams::Pk("k1".into()))
        .unwrap();
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    // LWW: t=4000 wins
    assert_eq!(r.fields.get("title"), Some(&Value::Text("TitleFromB".into())));
    // Counter: 1 + 5 + 10 = 16
    assert_eq!(r.fields.get("views"), Some(&Value::Int(16)));
    // Set: "a" removed, "b" and "c" present
    assert_eq!(
        r.fields.get("tags"),
        Some(&Value::List(vec![
            Value::Text("b".into()),
            Value::Text("c".into())
        ]))
    );
    // MV: concurrent "Alice" and "Bob" both preserved, while "Root" was causally superseded!
    match r.fields.get("owners") {
        Some(Value::List(vals)) => {
            assert_eq!(vals.len(), 2);
            assert!(vals.contains(&Value::Text("Alice".into())));
            assert!(vals.contains(&Value::Text("Bob".into())));
        }
        other => panic!("expected MV list with 2 concurrent values, got {:?}", other),
    }

    // Now A resolves the MV conflict causally by writing "ResolvedOwner" (deps include both branches)
    db_a.set_time_ms(5000);
    db_a.append(
        &stream,
        "edit",
        MutationPayload::new("items", "k1")
            .with_op("owners", FieldMutation::Set(Value::Text("Resolved".into()))),
        None,
    )
    .unwrap();

    let res_ops = db_a.missing(&stream, &db_b.heads(&stream).unwrap()).unwrap();
    db_b.ingest(res_ops).unwrap();

    let (rows_after, _) = db_b
        .query(&stream, "by_pk", QueryParams::Pk("k1".into()))
        .unwrap();
    assert_eq!(
        rows_after[0].fields.get("owners"),
        Some(&Value::List(vec![Value::Text("Resolved".into())]))
    );
}

#[test]
fn test_out_of_order_orphan_buffer_and_past_ops() {
    let kp = KeyPair::from_seed([11u8; 32]);
    let stream = StreamId::new("orphan_stream");

    let mut source = TallyDb::new(MemStorage::new(), kp.clone());
    source.set_time_ms(1000);
    source.install_contract(&stream, notes_contract_v1(), None).unwrap();
    source.set_time_ms(2000);
    source
        .append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", "n1")
                .with_op("title", FieldMutation::Set(Value::Text("First".into())))
                .with_op("view_count", FieldMutation::CounterAdd(1)),
            None,
        )
        .unwrap();
    source.set_time_ms(3000);
    source
        .append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", "n1")
                .with_op("title", FieldMutation::Set(Value::Text("Second".into())))
                .with_op("view_count", FieldMutation::CounterAdd(2)),
            None,
        )
        .unwrap();

    let all_ops = source.missing(&stream, &Default::default()).unwrap();
    assert_eq!(all_ops.len(), 3); // install_contract + op1 + op2

    // Deliver in REVERSE order: [op2, op1, install_contract]
    let mut target = TallyDb::new(MemStorage::new(), kp);
    let r1 = target.ingest(vec![all_ops[2].clone()]).unwrap();
    assert_eq!(r1.buffered_orphans, 1, "op2 must wait in orphan buffer");
    assert_eq!(r1.applied, 0);

    let r2 = target.ingest(vec![all_ops[1].clone()]).unwrap();
    assert_eq!(r2.buffered_orphans, 1, "op1 also waits for install_contract");

    // Once install_contract arrives, the entire orphan chain drains and applies!
    let r3 = target.ingest(vec![all_ops[0].clone()]).unwrap();
    assert_eq!(r3.applied, 3, "contract + buffered orphans must all apply");

    assert_eq!(
        source.dump_projection_bytes(&stream).unwrap(),
        target.dump_projection_bytes(&stream).unwrap()
    );
}

// Property-Based Test (Guarantee #1: Convergence under arbitrary permutations & duplicates)
proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]
    #[test]
    fn proptest_convergence_permutations_and_duplicates(
        ops_spec in prop::collection::vec((0u8..3u8, 0u64..20u64, 1i64..10i64, "[a-z]{3,8}", "[a-z]{2,5}"), 3..20),
        perm_seed1 in any::<u64>(),
        perm_seed2 in any::<u64>(),
    ) {
        use rand::SeedableRng;
        use rand::seq::SliceRandom;

        let kp = KeyPair::from_seed([42u8; 32]);
        let stream = StreamId::new("prop_stream");

        // Build 3 independent author DBs that occasionally sync or generate concurrent branches
        let mut gen_db = TallyDb::new(MemStorage::new(), kp.clone());
        gen_db.set_time_ms(10_000);
        gen_db.install_contract(&stream, notes_contract_v1(), None).unwrap();

        let mut ts = 20_000u64;
        for (pk_idx, ts_delta, delta_views, title, tag) in ops_spec {
            ts += ts_delta + 1;
            gen_db.set_time_ms(ts);
            let pk = format!("note_{}", pk_idx);
            let mut payload = MutationPayload::new("notes", pk)
                .with_op("title", FieldMutation::Set(Value::Text(title)))
                .with_op("view_count", FieldMutation::CounterAdd(delta_views));
            if ts % 2 == 0 {
                payload = payload.with_op("tags", FieldMutation::SetAdd(vec![Value::Text(tag)]));
            } else {
                payload = payload.with_op("tags", FieldMutation::SetRemove(vec![Value::Text(tag)]));
            }
            gen_db.append(&stream, "upsert_note", payload, None).unwrap();
        }

        let all_ops = gen_db.missing(&stream, &Default::default()).unwrap();

        // Replica 1 (DiskStorage) gets shuffled ops + duplicates
        let mut ops1 = all_ops.clone();
        ops1.extend(all_ops.iter().take(all_ops.len() / 2).cloned());
        let mut rng1 = rand::rngs::StdRng::seed_from_u64(perm_seed1);
        ops1.shuffle(&mut rng1);

        // Replica 2 (MemStorage) gets differently shuffled ops + duplicates
        let mut ops2 = all_ops.clone();
        ops2.extend(all_ops.iter().rev().take(all_ops.len() / 2).cloned());
        let mut rng2 = rand::rngs::StdRng::seed_from_u64(perm_seed2);
        ops2.shuffle(&mut rng2);

        let dir = TempDir::new().unwrap();
        let mut rep1 = TallyDb::new(DiskStorage::open(dir.path()).unwrap(), kp.clone());
        let mut rep2 = TallyDb::new(MemStorage::new(), kp);

        // Feed in small random batches to exercise orphan buffering and deduplication
        for chunk in ops1.chunks(3) {
            rep1.ingest(chunk.to_vec()).unwrap();
        }
        for chunk in ops2.chunks(2) {
            rep2.ingest(chunk.to_vec()).unwrap();
        }

        prop_assert_eq!(rep1.heads(&stream).unwrap(), gen_db.heads(&stream).unwrap());
        prop_assert_eq!(rep2.heads(&stream).unwrap(), gen_db.heads(&stream).unwrap());
        prop_assert_eq!(
            rep1.dump_projection_bytes(&stream).unwrap(),
            gen_db.dump_projection_bytes(&stream).unwrap()
        );
        prop_assert_eq!(
            rep2.dump_projection_bytes(&stream).unwrap(),
            gen_db.dump_projection_bytes(&stream).unwrap()
        );
    }
}

// Guarantee #2: Determinism (Projection = Fold of Log)
#[test]
fn test_determinism_delete_projection_and_rebuild() {
    let dir = TempDir::new().unwrap();
    let kp = KeyPair::from_seed([77u8; 32]);
    let stream = StreamId::new("det_stream");

    let (before_bytes, before_fts_ids) = {
        let storage = DiskStorage::open(dir.path()).unwrap();
        let mut db = TallyDb::new(storage, kp.clone());
        db.set_time_ms(1000);
        db.install_contract(&stream, notes_contract_v1(), None)
            .unwrap();

        for i in 0..15u64 {
            db.set_time_ms(2000 + i * 100);
            db.append(
                &stream,
                "upsert_note",
                MutationPayload::new("notes", format!("n{}", i % 5))
                    .with_op("title", FieldMutation::Set(Value::Text(format!("Doc {}", i))))
                    .with_op(
                        "body",
                        FieldMutation::Set(Value::Text(if i % 2 == 0 {
                            "distributed causal log".into()
                        } else {
                            "deterministic projection fold".into()
                        })),
                    )
                    .with_op("tags", FieldMutation::SetAdd(vec![Value::Text(format!("t{}", i % 3))]))
                    .with_op("view_count", FieldMutation::CounterAdd(1)),
                None,
            )
            .unwrap();
        }

        let bytes = db.dump_projection_bytes(&stream).unwrap();
        let (fts_rows, _) = db
            .query(
                &stream,
                "search_notes",
                QueryParams::Fts {
                    text: "deterministic".into(),
                    limit: Some(10),
                },
            )
            .unwrap();
        let ids: Vec<String> = fts_rows.into_iter().map(|r| r.pk).collect();
        (bytes, ids)
    };

    // Physically delete projection BTree and FTS index files from disk!
    for sub in ["state", "fts"] {
        for entry in fs::read_dir(dir.path().join(sub)).unwrap() {
            let p = entry.unwrap().path();
            if p.file_name()
                .and_then(|n| n.to_str())
                .map_or(false, |n| n.starts_with("proj_") || n.starts_with("fts_"))
            {
                fs::remove_file(p).unwrap();
            }
        }
    }

    // Reopen, rebuild projections from raw OpLog, and compare bytes + FTS results
    let storage = DiskStorage::open(dir.path()).unwrap();
    let mut db = TallyDb::new(storage, kp);
    db.rebuild_projections(&stream).unwrap();

    let after_bytes = db.dump_projection_bytes(&stream).unwrap();
    assert_eq!(
        before_bytes, after_bytes,
        "rebuilt projection must match pre-deletion projection byte-for-byte"
    );

    let (fts_rows_after, _) = db
        .query(
            &stream,
            "search_notes",
            QueryParams::Fts {
                text: "deterministic".into(),
                limit: Some(10),
            },
        )
        .unwrap();
    let after_fts_ids: Vec<String> = fts_rows_after.into_iter().map(|r| r.pk).collect();
    assert_eq!(before_fts_ids, after_fts_ids);
}
