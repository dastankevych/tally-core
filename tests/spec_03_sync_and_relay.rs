use tally_core::{
    notes_contract_v1, BlindHttpRelay, Capability, DiskStorage, FieldMutation, KeyPair, MemStorage,
    MutationPayload, QueryParams, StreamId, TallyDb, UcanToken, Value,
};
use tempfile::TempDir;

#[test]
fn test_heads_missing_ingest_two_replicas() {
    let kp_laptop = KeyPair::from_seed([10u8; 32]);
    let kp_phone = KeyPair::from_seed([20u8; 32]);
    let stream = StreamId::new("personal_notes");

    let mut laptop = TallyDb::new(MemStorage::new(), kp_laptop.clone());
    let mut phone = TallyDb::new(MemStorage::new(), kp_phone.clone());

    laptop.set_time_ms(1000);
    laptop.install_contract(&stream, notes_contract_v1(), None).unwrap();

    // Grant phone permission to append
    let phone_ucan = UcanToken::issue(
        &kp_laptop,
        kp_phone.did().clone(),
        stream.clone(),
        vec![Capability::append_any()],
        u64::MAX,
        None,
    );
    laptop.delegate(phone_ucan.clone(), None).unwrap();

    // Initial note created on laptop
    laptop.set_time_ms(2000);
    laptop
        .append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", "note1")
                .with_op("title", FieldMutation::Set(Value::Text("Draft".into())))
                .with_op("view_count", FieldMutation::CounterAdd(1)),
            None,
        )
        .unwrap();

    // Sync initial state to phone
    let init_ops = laptop.missing(&stream, &phone.heads(&stream).unwrap()).unwrap();
    phone.ingest(init_ops).unwrap();

    // Both devices go offline (airplane mode):
    // Phone adds #home tag and +2 views
    phone.set_time_ms(3000);
    phone
        .append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", "note1")
                .with_op("tags", FieldMutation::SetAdd(vec![Value::Text("#home".into())]))
                .with_op("view_count", FieldMutation::CounterAdd(2)),
            Some(phone_ucan.cid),
        )
        .unwrap();

    // Laptop renames to "Groceries" and adds #urgent tag
    laptop.set_time_ms(4000);
    laptop
        .append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", "note1")
                .with_op("title", FieldMutation::Set(Value::Text("Groceries".into())))
                .with_op(
                    "tags",
                    FieldMutation::SetAdd(vec![Value::Text("#urgent".into())]),
                ),
            None,
        )
        .unwrap();

    // Reconnect and sync mutually
    let to_phone = laptop.missing(&stream, &phone.heads(&stream).unwrap()).unwrap();
    let to_laptop = phone.missing(&stream, &laptop.heads(&stream).unwrap()).unwrap();
    phone.ingest(to_phone).unwrap();
    laptop.ingest(to_laptop).unwrap();

    assert_eq!(
        laptop.dump_projection_bytes(&stream).unwrap(),
        phone.dump_projection_bytes(&stream).unwrap()
    );

    let (rows, _) = phone
        .query(&stream, "note_by_id", QueryParams::Pk("note1".into()))
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].fields.get("title"), Some(&Value::Text("Groceries".into())));
    assert_eq!(rows[0].fields.get("view_count"), Some(&Value::Int(3)));
    assert_eq!(
        rows[0].fields.get("tags"),
        Some(&Value::List(vec![
            Value::Text("#home".into()),
            Value::Text("#urgent".into())
        ]))
    );
}

// Guarantee #3: Sync Resilience against interruptions at every point of missing/ingest
#[test]
fn test_sync_resilience_interruptions_at_every_point() {
    let kp = KeyPair::from_seed([33u8; 32]);
    let stream = StreamId::new("resilience_stream");

    let mut source = TallyDb::new(MemStorage::new(), kp.clone());
    source.set_time_ms(1000);
    source.install_contract(&stream, notes_contract_v1(), None).unwrap();
    for i in 1..=10u64 {
        source.set_time_ms(1000 + i * 100);
        source
            .append(
                &stream,
                "upsert_note",
                MutationPayload::new("notes", format!("n{}", i % 3))
                    .with_op("title", FieldMutation::Set(Value::Text(format!("V{}", i))))
                    .with_op("view_count", FieldMutation::CounterAdd(1)),
                None,
            )
            .unwrap();
    }
    let expected_bytes = source.dump_projection_bytes(&stream).unwrap();
    let expected_heads = source.heads(&stream).unwrap();

    // Simulate network drop after 1, 2, 3, ..., k ops for every cut point
    let full_stream_ops = source.missing(&stream, &Default::default()).unwrap();
    assert_eq!(full_stream_ops.len(), 11);

    for cut in 1..full_stream_ops.len() {
        let dir = TempDir::new().unwrap();
        let mut replica = TallyDb::new(DiskStorage::open(dir.path()).unwrap(), kp.clone());

        // Step 1: Partial delivery up to `cut`, simulating mid-transfer network drop
        let partial = full_stream_ops[..cut].to_vec();
        replica.ingest(partial).unwrap();

        // Step 2: Reconnect, ask `missing` based on current heads, possibly overlapping with already sent ops
        let remaining = source.missing(&stream, &replica.heads(&stream).unwrap()).unwrap();
        // Inject overlap / duplicate ops deliberately to test idempotency after reconnect
        let mut retry_batch = full_stream_ops[..(cut / 2).max(1)].to_vec();
        retry_batch.extend(remaining);

        let report = replica.ingest(retry_batch).unwrap();
        assert_eq!(report.rejected, 0);
        assert_eq!(replica.heads(&stream).unwrap(), expected_heads);
        assert_eq!(
            replica.dump_projection_bytes(&stream).unwrap(),
            expected_bytes,
            "sync interrupted at cut={} must converge identically without duplicates",
            cut
        );
    }
}

#[test]
fn test_blind_http_relay_end_to_end() {
    let relay = BlindHttpRelay::start().expect("HTTP relay must bind and start");
    let url = relay.base_url();

    let kp_a = KeyPair::from_seed([51u8; 32]);
    let kp_b = KeyPair::from_seed([52u8; 32]);
    let stream = StreamId::new("relay_stream");

    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let mut db_a = TallyDb::new(DiskStorage::open(dir_a.path()).unwrap(), kp_a.clone());
    let mut db_b = TallyDb::new(DiskStorage::open(dir_b.path()).unwrap(), kp_b.clone());

    db_a.set_time_ms(1000);
    db_a.install_contract(&stream, notes_contract_v1(), None).unwrap();
    let ucan_b = UcanToken::issue(
        &kp_a,
        kp_b.did().clone(),
        stream.clone(),
        vec![Capability::append_any()],
        u64::MAX,
        None,
    );
    db_a.delegate(ucan_b.clone(), None).unwrap();
    db_a.set_time_ms(2000);
    db_a.append(
        &stream,
        "upsert_note",
        MutationPayload::new("notes", "r1")
            .with_op("title", FieldMutation::Set(Value::Text("Via Relay".into()))),
        None,
    )
    .unwrap();

    // A pushes to blind relay while B is offline
    let ops_from_a = db_a.missing(&stream, &Default::default()).unwrap();
    let stored = BlindHttpRelay::push_ops(&url, &stream, &ops_from_a).unwrap();
    assert_eq!(stored, ops_from_a.len());

    // B comes online later, pulls missing from relay, and ingests
    let pulled = BlindHttpRelay::pull_missing(&url, &stream, &db_b.heads(&stream).unwrap()).unwrap();
    assert_eq!(pulled.len(), ops_from_a.len());
    db_b.ingest(pulled).unwrap();

    assert_eq!(
        db_a.dump_projection_bytes(&stream).unwrap(),
        db_b.dump_projection_bytes(&stream).unwrap()
    );
}

#[test]
fn test_divergent_replicas_sync_locator_avoids_resending_shared_history() {
    let kp_a = KeyPair::from_seed([61u8; 32]);
    let kp_b = KeyPair::from_seed([62u8; 32]);
    let stream = StreamId::new("divergent_stream");

    let mut a = TallyDb::new(MemStorage::new(), kp_a.clone());
    let mut b = TallyDb::new(MemStorage::new(), kp_b.clone());
    a.set_time_ms(1_000);
    a.install_contract(&stream, notes_contract_v1(), None).unwrap();
    let ucan_b = UcanToken::issue(
        &kp_a,
        kp_b.did().clone(),
        stream.clone(),
        vec![Capability::append_any()],
        u64::MAX,
        None,
    );
    a.delegate(ucan_b.clone(), None).unwrap();

    // 200 shared baseline ops
    for i in 0..200u64 {
        a.set_time_ms(2_000 + i);
        a.append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", format!("shared_{}", i % 20))
                .with_op("title", FieldMutation::Set(Value::Text(format!("Shared {}", i))))
                .with_op("view_count", FieldMutation::CounterAdd(1)),
            None,
        )
        .unwrap();
    }
    b.set_time_ms(3_000);
    b.ingest(a.missing(&stream, &Default::default()).unwrap()).unwrap();

    // Both peers diverge offline with 40 local ops each
    for i in 0..40u64 {
        a.set_time_ms(10_000 + i);
        a.append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", format!("a_note_{}", i))
                .with_op("title", FieldMutation::Set(Value::Text(format!("A {}", i)))),
            None,
        )
        .unwrap();

        b.set_time_ms(10_050 + i);
        b.append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", format!("b_note_{}", i))
                .with_op("title", FieldMutation::Set(Value::Text(format!("B {}", i)))),
            Some(ucan_b.cid),
        )
        .unwrap();
    }

    let loc_a = a.sync_locator(&stream).unwrap();
    let loc_b = b.sync_locator(&stream).unwrap();
    assert!(loc_a.len() < 32 && loc_b.len() < 32);

    let delta_a_to_b = a.missing(&stream, &loc_b).unwrap();
    let delta_b_to_a = b.missing(&stream, &loc_a).unwrap();

    // Using sync_locator must transfer only divergent ops + tiny boundary, NOT all 200+ shared ops
    assert!(
        delta_a_to_b.len() < 80,
        "expected < 80 ops transferred from A->B, got {}",
        delta_a_to_b.len()
    );
    assert!(
        delta_b_to_a.len() < 80,
        "expected < 80 ops transferred from B->A, got {}",
        delta_b_to_a.len()
    );

    b.ingest(delta_a_to_b).unwrap();
    a.ingest(delta_b_to_a).unwrap();
    assert_eq!(
        a.dump_projection_bytes(&stream).unwrap(),
        b.dump_projection_bytes(&stream).unwrap()
    );
}
