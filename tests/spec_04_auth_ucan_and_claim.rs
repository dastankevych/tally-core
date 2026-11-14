use std::sync::Arc;
use std::thread;
use tally_core::{
    notes_contract_v1, Action, Capability, ClaimAuthority, ClaimStatus, ConsistencyLevel,
    ContractDef, FieldDef, FieldMutation, KeyPair, MemStorage, MergeRule, MutationPayload,
    NamedQueryDef, QueryParams, StorageBackend, StreamId, TableSchema, TallyDb, TallyError,
    UcanToken, Value,
};

// Guarantee #4a: Offline UCAN verification (valid, expired, escalated/widened, tampered, revoked)
#[test]
fn test_ucan_offline_validation_chains() {
    let kp_root = KeyPair::from_seed([100u8; 32]);
    let kp_alice = KeyPair::from_seed([101u8; 32]);
    let kp_bob = KeyPair::from_seed([102u8; 32]);
    let kp_eve = KeyPair::from_seed([103u8; 32]);
    let stream = StreamId::new("ucan_stream");

    let mut root_db = TallyDb::new(MemStorage::new(), kp_root.clone());
    root_db.set_time_ms(10_000);
    root_db.install_contract(&stream, notes_contract_v1(), None).unwrap();

    // 1. Valid delegation chain: Root -> Alice (Append + Delegate) -> Bob (Append "upsert_note" only)
    let ucan_alice = UcanToken::issue(
        &kp_root,
        kp_alice.did().clone(),
        stream.clone(),
        vec![Capability::append_any(), Capability::delegate()],
        100_000,
        None,
    );
    root_db.delegate(ucan_alice.clone(), None).unwrap();

    let ucan_bob = UcanToken::issue(
        &kp_alice,
        kp_bob.did().clone(),
        stream.clone(),
        vec![Capability::append_kinds(["upsert_note".to_string()])],
        50_000,
        Some(ucan_alice.cid),
    );
    root_db.delegate(ucan_bob.clone(), None).unwrap();

    // Sync delegations to Bob & verifier replica
    let mut bob_db = TallyDb::new(MemStorage::new(), kp_bob.clone());
    bob_db.set_time_ms(20_000);
    let mut verifier_db = TallyDb::new(MemStorage::new(), kp_eve.clone());
    verifier_db.set_time_ms(20_000);

    let init_ops = root_db.missing(&stream, &Default::default()).unwrap();
    bob_db.ingest(init_ops.clone()).unwrap();
    verifier_db.ingest(init_ops).unwrap();

    // Valid append by Bob at t=20_000 (< 50_000) -> accepted offline by verifier_db
    let bob_op_id = bob_db
        .append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", "n1")
                .with_op("title", FieldMutation::Set(Value::Text("Bob Valid".into()))),
            Some(ucan_bob.cid),
        )
        .unwrap();
    let bob_ops = bob_db.missing(&stream, &verifier_db.heads(&stream).unwrap()).unwrap();
    let rep = verifier_db.ingest(bob_ops).unwrap();
    assert_eq!(rep.applied, 1);
    assert!(verifier_db.storage().has_op(&bob_op_id).unwrap());

    // 2. Expired UCAN -> rejected
    let ucan_expired = UcanToken::issue(
        &kp_root,
        kp_eve.did().clone(),
        stream.clone(),
        vec![Capability::append_any()],
        15_000, // already expired at t=20_000
        None,
    );
    root_db.delegate(ucan_expired.clone(), None).unwrap();
    let mut eve_db = TallyDb::new(MemStorage::new(), kp_eve.clone());
    eve_db.set_time_ms(20_000);
    eve_db.ingest(root_db.missing(&stream, &Default::default()).unwrap()).unwrap();
    let exp_err = eve_db.append(
        &stream,
        "upsert_note",
        MutationPayload::new("notes", "n2")
            .with_op("title", FieldMutation::Set(Value::Text("Expired".into()))),
        Some(ucan_expired.cid),
    );
    assert!(matches!(exp_err, Err(TallyError::ExpiredCapability)));

    // 3. Unauthorized privilege widening (Alice delegates Action::All or Action::Revoke when she lacks it) -> rejected
    let ucan_alice_append_only = UcanToken::issue(
        &kp_root,
        kp_alice.did().clone(),
        stream.clone(),
        vec![Capability::append_kinds(["upsert_note".to_string()])],
        100_000,
        None,
    );
    root_db.delegate(ucan_alice_append_only.clone(), None).unwrap();
    let ucan_widened = UcanToken::issue(
        &kp_alice,
        kp_eve.did().clone(),
        stream.clone(),
        vec![Capability {
            action: Action::All,
            allowed_kinds: None,
        }],
        90_000,
        Some(ucan_alice_append_only.cid),
    );
    // Attempting to delegate widened capability or use it must fail!
    let mut alice_db = TallyDb::new(MemStorage::new(), kp_alice.clone());
    alice_db.set_time_ms(20_000);
    alice_db.ingest(root_db.missing(&stream, &Default::default()).unwrap()).unwrap();
    let widen_res = alice_db.delegate(ucan_widened.clone(), Some(ucan_alice_append_only.cid));
    assert!(matches!(widen_res, Err(TallyError::Unauthorized(_))));

    // 4. Revoked capability (and child of revoked ancestor) -> rejected
    root_db.set_time_ms(25_000);
    root_db.revoke(&stream, ucan_alice.cid, None).unwrap();
    let rev_ops = root_db.missing(&stream, &verifier_db.heads(&stream).unwrap()).unwrap();
    verifier_db.set_time_ms(25_000);
    verifier_db.ingest(rev_ops).unwrap();

    // Now Bob signs a new op using ucan_bob (whose parent ucan_alice is revoked!)
    bob_db.set_time_ms(26_000);
    let revoked_bob_op_id = bob_db
        .append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", "n_rev")
                .with_op("title", FieldMutation::Set(Value::Text("Should Fail".into()))),
            Some(ucan_bob.cid),
        )
        .unwrap();
    let bad_ops = bob_db.missing(&stream, &verifier_db.heads(&stream).unwrap()).unwrap();
    verifier_db.set_time_ms(26_000);
    let rej_report = verifier_db.ingest(bad_ops).unwrap();
    assert!(
        rej_report.rejected >= 1,
        "op backed by revoked ancestor UCAN must be rejected"
    );
    assert!(!verifier_db.storage().has_op(&revoked_bob_op_id).unwrap());
}

// Guarantee #4b: Concurrent grant/use & revocation converge identically; revocation strictly prevails
#[test]
fn test_concurrent_grant_and_revocation_convergence() {
    let kp_root = KeyPair::from_seed([110u8; 32]);
    let kp_bob = KeyPair::from_seed([111u8; 32]);
    let kp_rep1 = KeyPair::from_seed([112u8; 32]);
    let kp_rep2 = KeyPair::from_seed([113u8; 32]);
    let stream = StreamId::new("concurrent_revoke");

    let mut root_db = TallyDb::new(MemStorage::new(), kp_root.clone());
    root_db.set_time_ms(1000);
    root_db.install_contract(&stream, notes_contract_v1(), None).unwrap();

    let ucan_bob = UcanToken::issue(
        &kp_root,
        kp_bob.did().clone(),
        stream.clone(),
        vec![Capability::append_any()],
        1_000_000,
        None,
    );
    root_db.delegate(ucan_bob.clone(), None).unwrap();

    // Base op by root
    root_db.set_time_ms(2000);
    root_db
        .append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", "n1")
                .with_op("title", FieldMutation::Set(Value::Text("Root Initial".into()))),
            None,
        )
        .unwrap();

    // Both Bob and Replica1 & Replica2 start with initial state
    let init_ops = root_db.missing(&stream, &Default::default()).unwrap();
    let mut bob_db = TallyDb::new(MemStorage::new(), kp_bob);
    bob_db.set_time_ms(3000);
    bob_db.ingest(init_ops.clone()).unwrap();

    let mut rep1 = TallyDb::new(MemStorage::new(), kp_rep1);
    rep1.set_time_ms(3000);
    rep1.ingest(init_ops.clone()).unwrap();

    let mut rep2 = TallyDb::new(MemStorage::new(), kp_rep2);
    rep2.set_time_ms(3000);
    rep2.ingest(init_ops).unwrap();

    // Concurrently offline:
    // - Root revokes Bob's UCAN
    root_db.set_time_ms(4000);
    root_db.revoke(&stream, ucan_bob.cid, None).unwrap();
    let revoke_ops = root_db.missing(&stream, &rep1.heads(&stream).unwrap()).unwrap();

    // - Bob (unaware of revocation) writes a note mutation
    bob_db.set_time_ms(4500);
    bob_db
        .append(
            &stream,
            "upsert_note",
            MutationPayload::new("notes", "n1")
                .with_op("title", FieldMutation::Set(Value::Text("Bob Rogue Edit".into())))
                .with_op("view_count", FieldMutation::CounterAdd(99)),
            Some(ucan_bob.cid),
        )
        .unwrap();
    let bob_ops = bob_db.missing(&stream, &rep2.heads(&stream).unwrap()).unwrap();

    // Replica 1 receives REVOKE first, then BOB's op
    rep1.set_time_ms(5000);
    rep1.ingest(revoke_ops.clone()).unwrap();
    rep1.ingest(bob_ops.clone()).unwrap();

    // Replica 2 receives BOB's op first (applies it!), then REVOKE arrives
    rep2.set_time_ms(5000);
    rep2.ingest(bob_ops).unwrap();
    rep2.ingest(revoke_ops).unwrap();

    // Both replicas must converge identically, and revocation strictly prevails!
    assert_eq!(
        rep1.dump_projection_bytes(&stream).unwrap(),
        rep2.dump_projection_bytes(&stream).unwrap(),
        "concurrent grant/use and revocation must converge identically regardless of arrival order"
    );

    let (rows1, _) = rep1
        .query(&stream, "note_by_id", QueryParams::Pk("n1".into()))
        .unwrap();
    assert_eq!(
        rows1[0].fields.get("title"),
        Some(&Value::Text("Root Initial".into())),
        "revoked op's edit must NOT persist in the converged projection"
    );
    assert_ne!(rows1[0].fields.get("view_count"), Some(&Value::Int(99)));
}

// Guarantee #6: Linearizable `claimed` key acquisition across N concurrent contenders
#[test]
fn test_linearizable_claimed_concurrent_contention() {
    let authority = Arc::new(ClaimAuthority::new());
    let stream = StreamId::new("registry_stream");
    let n = 16usize;

    let mut handles = Vec::with_capacity(n);
    for i in 0..n {
        let auth = Arc::clone(&authority);
        let st = stream.clone();
        handles.push(thread::spawn(move || {
            let kp = KeyPair::from_seed([200 + i as u8; 32]);
            let db = TallyDb::new(MemStorage::new(), kp.clone()).with_claim_authority(auth);
            let status = db.claim(&st, "alice_handle").unwrap();
            (kp.did().clone(), status)
        }));
    }

    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let winners: Vec<_> = results
        .iter()
        .filter(|(_, s)| matches!(s, ClaimStatus::Granted))
        .collect();
    let losers: Vec<_> = results
        .iter()
        .filter(|(_, s)| matches!(s, ClaimStatus::Taken { .. }))
        .collect();

    assert_eq!(winners.len(), 1, "exactly one contender may win the claim");
    assert_eq!(losers.len(), n - 1, "all remaining contenders must get Taken");

    let winner_did = &winners[0].0;
    for (_, status) in losers {
        match status {
            ClaimStatus::Taken { holder } => assert_eq!(holder, winner_did),
            _ => unreachable!(),
        }
    }
}

fn claimed_handles_contract() -> ContractDef {
    ContractDef::new("handles", 1, ConsistencyLevel::Claimed)
        .with_table(
            TableSchema::new("handles", "handle")
                .with_field(FieldDef::new("display_name", MergeRule::Lww)),
        )
        .with_kind("register_handle")
        .with_query(
            "by_handle",
            NamedQueryDef::ByPk {
                table: "handles".into(),
            },
        )
}

fn local_prefs_contract() -> ContractDef {
    ContractDef::new("prefs", 1, ConsistencyLevel::Local)
        .with_table(
            TableSchema::new("prefs", "key").with_field(FieldDef::new("val", MergeRule::Lww)),
        )
        .with_kind("set_pref")
        .with_query(
            "by_key",
            NamedQueryDef::ByPk {
                table: "prefs".into(),
            },
        )
}

#[test]
fn test_claimed_consistency_enforces_claim_holder() {
    let authority = Arc::new(ClaimAuthority::new());
    let kp_alice = KeyPair::from_seed([221u8; 32]);
    let kp_bob = KeyPair::from_seed([222u8; 32]);
    let kp_offline = KeyPair::from_seed([223u8; 32]);
    let stream = StreamId::new("claimed_handles");

    let mut alice = TallyDb::new(MemStorage::new(), kp_alice.clone())
        .with_claim_authority(Arc::clone(&authority));
    alice.set_time_ms(10_000);
    alice
        .install_contract(&stream, claimed_handles_contract(), None)
        .unwrap();

    // Grant Bob append permission so only the claim guard differentiates Alice vs Bob
    let ucan_bob = UcanToken::issue(
        &kp_alice,
        kp_bob.did().clone(),
        stream.clone(),
        vec![Capability::append_any()],
        1_000_000,
        None,
    );
    alice.delegate(ucan_bob.clone(), None).unwrap();

    // Writing without claiming first must be rejected
    let unclaimed_err = alice.append(
        &stream,
        "register_handle",
        MutationPayload::new("handles", "@alice")
            .with_op("display_name", FieldMutation::Set(Value::Text("Alice".into()))),
        None,
    );
    assert!(matches!(unclaimed_err, Err(TallyError::ClaimError(_))));

    // Node without ClaimAuthority cannot append to a Claimed contract
    let mut offline = TallyDb::new(MemStorage::new(), kp_offline.clone());
    offline.set_time_ms(10_500);
    offline
        .install_contract(&stream, claimed_handles_contract(), None)
        .unwrap();
    let offline_err = offline.append(
        &stream,
        "register_handle",
        MutationPayload::new("handles", "@off")
            .with_op("display_name", FieldMutation::Set(Value::Text("Off".into()))),
        None,
    );
    assert!(matches!(offline_err, Err(TallyError::ClaimError(_))));

    // Alice claims `@alice`, Bob loses claim and cannot write under `@alice`
    assert_eq!(alice.claim(&stream, "@alice").unwrap(), ClaimStatus::Granted);
    alice
        .append(
            &stream,
            "register_handle",
            MutationPayload::new("handles", "@alice")
                .with_op("display_name", FieldMutation::Set(Value::Text("Alice".into()))),
            None,
        )
        .unwrap();

    let mut bob = TallyDb::new(MemStorage::new(), kp_bob.clone())
        .with_claim_authority(Arc::clone(&authority));
    bob.set_time_ms(11_000);
    bob.ingest(alice.missing(&stream, &Default::default()).unwrap())
        .unwrap();

    assert!(matches!(
        bob.claim(&stream, "@alice").unwrap(),
        ClaimStatus::Taken { .. }
    ));
    let bob_write_err = bob.append(
        &stream,
        "register_handle",
        MutationPayload::new("handles", "@alice")
            .with_op("display_name", FieldMutation::Set(Value::Text("Hijack".into()))),
        Some(ucan_bob.cid),
    );
    assert!(matches!(bob_write_err, Err(TallyError::ClaimError(_))));
}

#[test]
fn test_local_consistency_never_replicates() {
    let kp_device1 = KeyPair::from_seed([231u8; 32]);
    let kp_device2 = KeyPair::from_seed([232u8; 32]);
    let stream = StreamId::new("local_device_prefs");

    let mut dev1 = TallyDb::new(MemStorage::new(), kp_device1.clone());
    dev1.set_time_ms(5_000);
    dev1.install_contract(&stream, local_prefs_contract(), None)
        .unwrap();
    dev1.append(
        &stream,
        "set_pref",
        MutationPayload::new("prefs", "theme")
            .with_op("val", FieldMutation::Set(Value::Text("dark".into()))),
        None,
    )
    .unwrap();

    // Local queries work normally on dev1
    let (rows, _) = dev1
        .query(&stream, "by_key", QueryParams::Pk("theme".into()))
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].fields.get("val"), Some(&Value::Text("dark".into())));

    // Local stream refuses to export ops in missing()
    assert!(dev1
        .missing(&stream, &Default::default())
        .unwrap()
        .is_empty());

    // Even if ops were manually serialized/extracted from dev1 storage, another peer refuses ingest of remote Local data ops
    let mut dev2 = TallyDb::new(MemStorage::new(), kp_device2);
    dev2.set_time_ms(6_000);
    let raw_ops = dev1.storage().scan_stream_ops(&stream, 0).unwrap();
    assert_eq!(raw_ops.len(), 2);
    let report = dev2.ingest(raw_ops).unwrap();
    assert_eq!(report.applied, 1); // contract op itself
    assert_eq!(report.rejected, 1); // remote Local data op must be rejected
}
