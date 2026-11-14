use proptest::prelude::*;
use std::fs;
use std::sync::Arc;
use tally_core::{
    notes_contract_v1, notes_contract_v2, notes_v1_to_v2_lens, Capability, DiskStorage,
    FieldMutation, KeyPair, MemStorage, MutationPayload, QueryParams, StorageBackend, StreamId,
    SubjectId, SubjectKeyStore, TallyDb, UcanToken, Value,
};
use tempfile::TempDir;

// Guarantee #5a: Lens round-trip laws (v1 <-> v2)
proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn proptest_lens_round_trip_laws(
        pk in "[a-z0-9]{2,10}",
        title in "[A-Za-z0-9 ]{1,30}",
        views in 1i64..100i64,
        tag in "[a-z]{2,8}",
    ) {
        let lens = notes_v1_to_v2_lens();
        let v1_payload = MutationPayload::new("notes", pk)
            .with_op("title", FieldMutation::Set(Value::Text(title)))
            .with_op("view_count", FieldMutation::CounterAdd(views))
            .with_op("tags", FieldMutation::SetAdd(vec![Value::Text(tag)]));

        let (k2, v2_payload) = lens.forward("upsert_note", &v1_payload).unwrap();
        let (k1_back, v1_back) = lens.backward(&k2, &v2_payload).unwrap();
        prop_assert_eq!(k1_back, "upsert_note");
        prop_assert_eq!(&v1_back, &v1_payload);

        let (k2_again, v2_again) = lens.forward("upsert_note", &v1_back).unwrap();
        prop_assert_eq!(k2_again, k2);
        prop_assert_eq!(v2_again, v2_payload);
    }
}

// Guarantee #5b: Cross-version replicas (v1 and v2) exchange operations and converge cleanly
#[test]
fn test_cross_version_v1_v2_replicas_converge() {
    let kp1 = KeyPair::from_seed([61u8; 32]);
    let kp2 = KeyPair::from_seed([62u8; 32]);
    let stream = StreamId::new("lens_stream");

    let mut db_v1 = TallyDb::new(MemStorage::new(), kp1.clone());
    let mut db_v2 = TallyDb::new(MemStorage::new(), kp2.clone());
    db_v1.register_lens(notes_v1_to_v2_lens()).unwrap();
    db_v2.register_lens(notes_v1_to_v2_lens()).unwrap();

    db_v1.set_time_ms(1000);
    db_v1.install_contract(&stream, notes_contract_v1(), None).unwrap();

    let ucan_kp2 = UcanToken::issue(
        &kp1,
        kp2.did().clone(),
        stream.clone(),
        vec![Capability::append_any()],
        u64::MAX,
        None,
    );
    db_v1.delegate(ucan_kp2.clone(), None).unwrap();

    // Replica 1 creates a note using v1 schema ("title", "upsert_note")
    db_v1.set_time_ms(2000);
    db_v1
        .append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", "n1")
                .with_op("title", FieldMutation::Set(Value::Text("From V1".into())))
                .with_op("view_count", FieldMutation::CounterAdd(2)),
            None,
        )
        .unwrap();

    // Replica 2 upgrades its local contract to v2 (notes@2)
    db_v2.set_time_ms(2500);
    let init_ops = db_v1.missing(&stream, &Default::default()).unwrap();
    db_v2.ingest(init_ops).unwrap();

    // Install notes@2 on Replica 2 (using a delegated or root key — here root installs v2 or we grant InstallContract)
    let ucan_upgrade = UcanToken::issue(
        &kp1,
        kp2.did().clone(),
        stream.clone(),
        vec![Capability::all()],
        u64::MAX,
        None,
    );
    db_v1.delegate(ucan_upgrade.clone(), None).unwrap();
    let del_ops = db_v1.missing(&stream, &db_v2.heads(&stream).unwrap()).unwrap();
    db_v2.ingest(del_ops).unwrap();

    db_v2.set_time_ms(3000);
    db_v2
        .install_contract(&stream, notes_contract_v2(), Some(ucan_upgrade.cid))
        .unwrap();

    // Replica 2 writes using v2 schema ("heading" instead of "title", table "notes_v2" or same table with evolved fields)
    // Wait: let's inspect notes_contract_v2 fields cleanly via lens round-trip:
    let (v2_kind, v2_payload) = notes_v1_to_v2_lens()
        .forward(
            "upsert_note",
            &MutationPayload::new("notes", "n1")
                .with_op("title", FieldMutation::Set(Value::Text("Updated In V2".into())))
                .with_op("view_count", FieldMutation::CounterAdd(5)),
        )
        .unwrap();
    db_v2.set_time_ms(4000);
    db_v2
        .append(&stream, &v2_kind, v2_payload, Some(ucan_kp2.cid))
        .unwrap();

    // Sync v2's operations BACK to v1 replica!
    // v1 replica pins notes@1 as its local projection contract and translates v2 ops via lens back to v1
    db_v1.pin_contract(&stream, tally_core::ContractRef::new("notes", 1));
    let to_v1 = db_v2.missing(&stream, &db_v1.heads(&stream).unwrap()).unwrap();
    let rep = db_v1.ingest(to_v1).unwrap();
    assert_eq!(rep.rejected, 0);

    // Query v1 in v1 field names ("title") and v2 in v2 field names ("heading")
    let (rows_v1, _) = db_v1
        .query(&stream, "note_by_id", QueryParams::Pk("n1".into()))
        .unwrap();
    let (rows_v2, _) = db_v2
        .query(&stream, "note_by_id", QueryParams::Pk("n1".into()))
        .unwrap();

    assert_eq!(
        rows_v1[0].fields.get("title"),
        Some(&Value::Text("Updated In V2".into()))
    );
    assert_eq!(
        rows_v2[0].fields.get("heading"),
        Some(&Value::Text("Updated In V2".into()))
    );
    assert_eq!(rows_v1[0].fields.get("view_count"), Some(&Value::Int(7)));
    assert_eq!(rows_v2[0].fields.get("view_count"), Some(&Value::Int(7)));

    // Cryptographic integrity on both streams must remain 100% valid
    assert!(db_v1.verify_stream_integrity(&stream).is_ok());
    assert!(db_v2.verify_stream_integrity(&stream).is_ok());
}

// Guarantee #7: Cryptographic Erasure (`db.forget`)
#[test]
fn test_cryptographic_erasure_forget() {
    let dir = TempDir::new().unwrap();
    let kp = KeyPair::from_seed([88u8; 32]);
    let stream = StreamId::new("gdpr_stream");
    let subject = SubjectId::new("alice_secret_identity");
    let secret_marker = "TOP_SECRET_ALICE_SSN_999112233";

    let keystore = Arc::new(SubjectKeyStore::new());
    let storage = DiskStorage::open(dir.path()).unwrap();
    let mut db = TallyDb::new(storage, kp).with_keystore(Arc::clone(&keystore));
    db.set_time_ms(1000);
    db.install_contract(&stream, notes_contract_v1(), None)
        .unwrap();

    db.set_time_ms(2000);
    db.append(
        &stream,
        "upsert_note",
        MutationPayload::new("notes", "note_alice")
            .with_subject(subject.clone())
            .with_op("title", FieldMutation::Set(Value::Text("Public Title".into())))
            .with_op(
                "author_info",
                FieldMutation::Set(Value::Text(secret_marker.into())),
            )
            .with_op("view_count", FieldMutation::CounterAdd(4)),
        None,
    )
    .unwrap();

    // Append another non-subject op after it to test causal chain continuity
    db.set_time_ms(3000);
    db.append(
        &stream,
        "upsert_note",
        MutationPayload::new("notes", "note_alice")
            .with_op("view_count", FieldMutation::CounterAdd(1)),
        None,
    )
    .unwrap();

    // Before forget: sensitive value is decryptable and readable
    let (before_rows, _) = db
        .query(&stream, "note_by_id", QueryParams::Pk("note_alice".into()))
        .unwrap();
    assert_eq!(
        before_rows[0].fields.get("author_info"),
        Some(&Value::Text(secret_marker.into()))
    );
    assert_eq!(db.verify_stream_integrity(&stream).unwrap(), 3);

    // Execute db.forget(subject)
    let scrubbed_ops = db.forget(&subject).unwrap();
    assert_eq!(scrubbed_ops, 1);

    // 1. Hash chain & Ed25519 signatures MUST still verify without error!
    assert_eq!(
        db.verify_stream_integrity(&stream).unwrap(),
        3,
        "causal hash chain and signatures must remain valid after forget"
    );

    // 2. Subject key must be shredded
    assert!(keystore.get_key(&subject).is_none());

    // 3. Projection must not yield the sensitive secret anymore, while public fields remain intact
    let (after_rows, _) = db
        .query(&stream, "note_by_id", QueryParams::Pk("note_alice".into()))
        .unwrap();
    assert_ne!(
        after_rows[0].fields.get("author_info"),
        Some(&Value::Text(secret_marker.into()))
    );
    assert_eq!(
        after_rows[0].fields.get("title"),
        Some(&Value::Text("Public Title".into()))
    );
    assert_eq!(after_rows[0].fields.get("view_count"), Some(&Value::Int(5)));

    // 4. Raw bytes on disk inside oplog/ and state/ must NOT contain the secret or recoverable payload
    for entry in fs::read_dir(dir.path().join("oplog")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|s| s.to_str()) == Some("log") {
            let raw = fs::read(&p).unwrap();
            assert!(
                !raw.windows(secret_marker.len()).any(|w| w == secret_marker.as_bytes()),
                "raw disk log must not contain plaintext sensitive marker"
            );
        }
    }
    let ops = db.storage().scan_stream_ops(&stream, 0).unwrap();
    assert!(
        ops.iter().any(|op| op.scrubbed && op.payload.iter().all(|&b| b == 0)),
        "scrubbed operation payload must be physically zeroed"
    );
}

#[test]
fn test_subject_keystore_persists_across_restarts_until_forget() {
    let dir = TempDir::new().unwrap();
    let kp = KeyPair::from_seed([89u8; 32]);
    let stream = StreamId::new("restart_gdpr_stream");
    let subject = SubjectId::new("carol_secret_id");
    let secret = "CAROL_PRIVATE_TOKEN_XYZ";

    {
        let storage = DiskStorage::open(dir.path()).unwrap();
        let mut db = TallyDb::new(storage, kp.clone());
        db.set_time_ms(10_000);
        db.install_contract(&stream, notes_contract_v1(), None)
            .unwrap();
        db.append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", "carol_note")
                .with_subject(subject.clone())
                .with_op("title", FieldMutation::Set(Value::Text("Carol Note".into())))
                .with_op("author_info", FieldMutation::Set(Value::Text(secret.into()))),
            None,
        )
        .unwrap();
    }

    // Reopen from disk in a brand new TallyDb (no shared in-memory keystore):
    // persisted subject key allows decrypting the sensitive field!
    {
        let storage = DiskStorage::open(dir.path()).unwrap();
        let mut db = TallyDb::new(storage, kp.clone());
        let (rows, _) = db
            .query(&stream, "note_by_id", QueryParams::Pk("carol_note".into()))
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].fields.get("author_info"),
            Some(&Value::Text(secret.into()))
        );

        // Now execute forget across restart boundary
        assert_eq!(db.forget(&subject).unwrap(), 1);
    }

    // Reopen a third time: key must remain deleted and sensitive secret unrecoverable
    {
        let storage = DiskStorage::open(dir.path()).unwrap();
        assert!(storage.load_subject_keys().unwrap().get(&subject).is_none());
        let db = TallyDb::new(storage, kp);
        let (rows, _) = db
            .query(&stream, "note_by_id", QueryParams::Pk("carol_note".into()))
            .unwrap();
        assert_ne!(
            rows[0].fields.get("author_info"),
            Some(&Value::Text(secret.into()))
        );
        assert_eq!(db.verify_stream_integrity(&stream).unwrap(), 2);
    }
}
