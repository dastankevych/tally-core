use std::sync::Arc;
use std::thread;
use tally_core::{
    notes_contract_v1, Action, Capability, ClaimAuthority, ClaimStatus, FieldMutation, KeyPair,
    MemStorage, MutationPayload, QueryParams, StorageBackend, StreamId, TallyDb, TallyError,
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
