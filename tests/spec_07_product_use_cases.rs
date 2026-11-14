use tally_core::{
    BlindHttpRelay, Capability, ConsistencyLevel, ContractDef, DiskStorage, FieldDef,
    FieldMutation, KeyPair, MergeRule, MutationPayload, NamedQueryDef, QueryParams, StreamId,
    TableSchema, TallyDb, TallyError, UcanToken, Value,
};
use tempfile::TempDir;

fn workspace_contract() -> ContractDef {
    ContractDef::new("workspace", 1, ConsistencyLevel::Eventual)
        .with_table(
            TableSchema::new("notes", "id")
                .with_field(FieldDef::new("title", MergeRule::Lww).fts())
                .with_field(FieldDef::new("body", MergeRule::Lww).fts())
                .with_field(FieldDef::new("tags", MergeRule::Set))
                .with_field(FieldDef::new("view_count", MergeRule::Counter))
                .with_field(FieldDef::new("status", MergeRule::Mv)),
        )
        .with_kind("upsert_draft")
        .with_kind("publish_note")
        .with_query(
            "all_notes",
            NamedQueryDef::ScanAll {
                table: "notes".into(),
            },
        )
        .with_query(
            "note_by_id",
            NamedQueryDef::ByPk {
                table: "notes".into(),
            },
        )
        .with_query(
            "search",
            NamedQueryDef::FtsSearch {
                table: "notes".into(),
                default_limit: 10,
            },
        )
}

// Product Use Case #1: Offline-first multi-device personal sync (Phone + Laptop) over a Blind Relay
#[test]
fn test_use_case_personal_multi_device_flight_sync() {
    let dir_laptop = TempDir::new().unwrap();
    let dir_phone = TempDir::new().unwrap();
    let kp_laptop = KeyPair::from_seed([11u8; 32]);
    let kp_phone = KeyPair::from_seed([12u8; 32]);
    let stream = StreamId::new("personal_kb");

    let relay = BlindHttpRelay::start().unwrap();
    let url = relay.base_url();

    let mut laptop = TallyDb::new(DiskStorage::open(dir_laptop.path()).unwrap(), kp_laptop.clone());
    laptop.set_time_ms(1_700_000_000_000);
    laptop
        .install_contract(&stream, workspace_contract(), None)
        .unwrap();

    // Grant Phone full append capability on the shared personal stream before takeoff
    let ucan_phone = UcanToken::issue(
        &kp_laptop,
        kp_phone.did().clone(),
        stream.clone(),
        vec![Capability::append_any()],
        u64::MAX,
        None,
    );
    laptop.delegate(ucan_phone.clone(), None).unwrap();

    // Initial note synced before boarding
    laptop
        .append(
            &stream,
            "publish_note",
            MutationPayload::new("notes", "trip_plan")
                .with_op("title", FieldMutation::Set(Value::Text("Tokyo Itinerary".into())))
                .with_op("body", FieldMutation::Set(Value::Text("Pack passport".into())))
                .with_op(
                    "tags",
                    FieldMutation::SetAdd(vec![Value::Text("travel".into())]),
                )
                .with_op("view_count", FieldMutation::CounterAdd(1))
                .with_op("status", FieldMutation::Set(Value::Text("planned".into()))),
            None,
        )
        .unwrap();

    // Push baseline through BlindHttpRelay to Phone
    let pushed = BlindHttpRelay::push_ops(
        &url,
        &stream,
        &laptop.missing(&stream, &Default::default()).unwrap(),
    )
    .unwrap();
    assert_eq!(pushed, 3);

    let mut phone = TallyDb::new(DiskStorage::open(dir_phone.path()).unwrap(), kp_phone.clone());
    phone.set_time_ms(1_700_000_000_100);
    let baseline =
        BlindHttpRelay::pull_missing(&url, &stream, &phone.heads(&stream).unwrap()).unwrap();
    let pulled = phone.ingest(baseline).unwrap();
    assert_eq!(pulled.applied, 3);

    // --- OFFLINE FLIGHT: Both devices diverge offline without network ---
    laptop.set_time_ms(1_700_000_500_000);
    laptop
        .append(
            &stream,
            "publish_note",
            MutationPayload::new("notes", "trip_plan")
                .with_op(
                    "body",
                    FieldMutation::Set(Value::Text("Book Shinkansen rail pass".into())),
                )
                .with_op(
                    "tags",
                    FieldMutation::SetAdd(vec![Value::Text("rail".into())]),
                )
                .with_op("view_count", FieldMutation::CounterAdd(3))
                .with_op("status", FieldMutation::Set(Value::Text("ready".into()))),
            None,
        )
        .unwrap();

    phone.set_time_ms(1_700_000_600_000);
    phone
        .append(
            &stream,
            "upsert_draft",
            MutationPayload::new("notes", "trip_plan")
                .with_op(
                    "title",
                    FieldMutation::Set(Value::Text("Tokyo & Kyoto Trip".into())),
                )
                .with_op(
                    "tags",
                    FieldMutation::SetAdd(vec![Value::Text("mobile_edit".into())]),
                )
                .with_op("view_count", FieldMutation::CounterAdd(2))
                .with_op("status", FieldMutation::Set(Value::Text("reviewing".into()))),
            Some(ucan_phone.cid),
        )
        .unwrap();

    // Local FTS immediately reflects each device's own edits even while offline
    let (phone_hits, _) = phone
        .query(
            &stream,
            "search",
            QueryParams::Fts {
                text: "Kyoto".into(),
                limit: Some(5),
            },
        )
        .unwrap();
    assert_eq!(phone_hits.len(), 1);

    // --- BACK ONLINE: Asynchronous exchange via BlindHttpRelay ---
    let laptop_heads_before = laptop.heads(&stream).unwrap();
    BlindHttpRelay::push_ops(
        &url,
        &stream,
        &phone.missing(&stream, &laptop_heads_before).unwrap(),
    )
    .unwrap();
    let phone_heads_before = phone.heads(&stream).unwrap();
    BlindHttpRelay::push_ops(
        &url,
        &stream,
        &laptop.missing(&stream, &phone_heads_before).unwrap(),
    )
    .unwrap();

    let to_laptop =
        BlindHttpRelay::pull_missing(&url, &stream, &laptop.heads(&stream).unwrap()).unwrap();
    laptop.ingest(to_laptop).unwrap();
    let to_phone =
        BlindHttpRelay::pull_missing(&url, &stream, &phone.heads(&stream).unwrap()).unwrap();
    phone.ingest(to_phone).unwrap();

    // Both DiskStorage devices converge byte-for-byte!
    assert_eq!(
        laptop.dump_projection_bytes(&stream).unwrap(),
        phone.dump_projection_bytes(&stream).unwrap()
    );

    let (final_rows, frontier) = laptop
        .query(&stream, "note_by_id", QueryParams::Pk("trip_plan".into()))
        .unwrap();
    assert_eq!(
        frontier.len(),
        2,
        "two concurrent branches form a 2-head frontier until merged"
    );
    let row = &final_rows[0];
    assert_eq!(
        row.fields.get("title"),
        Some(&Value::Text("Tokyo & Kyoto Trip".into()))
    );
    assert_eq!(
        row.fields.get("body"),
        Some(&Value::Text("Book Shinkansen rail pass".into()))
    );
    assert_eq!(row.fields.get("view_count"), Some(&Value::Int(6)));
    match row.fields.get("status") {
        Some(Value::List(vals)) => {
            assert_eq!(vals.len(), 2, "concurrent statuses preserved in MV register");
        }
        other => panic!("expected Value::List for MV register, got {:?}", other),
    }

    // FTS works locally on both nodes across both merged fields ("Shinkansen" from laptop + "Kyoto" from phone)
    let (fts_phone, _) = phone
        .query(
            &stream,
            "search",
            QueryParams::Fts {
                text: "Shinkansen Kyoto".into(),
                limit: Some(5),
            },
        )
        .unwrap();
    assert_eq!(fts_phone.len(), 1);
    assert_eq!(fts_phone[0].pk, "trip_plan");
}

// Product Use Case #3: AI Agent granted granular (kind-restricted), time-bound, revocable UCAN capability
#[test]
fn test_use_case_ai_agent_scoped_timebound_revocable_access() {
    let dir_owner = TempDir::new().unwrap();
    let dir_agent = TempDir::new().unwrap();
    let kp_owner = KeyPair::from_seed([21u8; 32]);
    let kp_agent = KeyPair::from_seed([22u8; 32]);
    let agent_stream = StreamId::new("agent_workspace");
    let diary_stream = StreamId::new("private_diary");

    let t0 = 1_700_000_000_000u64;
    let one_hour_ttl = t0 + 3_600_000;

    let mut owner = TallyDb::new(DiskStorage::open(dir_owner.path()).unwrap(), kp_owner.clone());
    owner.set_time_ms(t0);
    owner
        .install_contract(&agent_stream, workspace_contract(), None)
        .unwrap();
    owner
        .install_contract(&diary_stream, workspace_contract(), None)
        .unwrap();

    // Grant agent ONLY `upsert_draft` on `agent_workspace` for 1 hour
    let agent_ucan = UcanToken::issue(
        &kp_owner,
        kp_agent.did().clone(),
        agent_stream.clone(),
        vec![Capability::append_kinds(["upsert_draft".to_string()])],
        one_hour_ttl,
        None,
    );
    owner.delegate(agent_ucan.clone(), None).unwrap();

    let mut agent = TallyDb::new(DiskStorage::open(dir_agent.path()).unwrap(), kp_agent.clone());
    agent.set_time_ms(t0 + 10_000);
    agent
        .ingest(owner.missing(&agent_stream, &Default::default()).unwrap())
        .unwrap();
    agent
        .ingest(owner.missing(&diary_stream, &Default::default()).unwrap())
        .unwrap();

    // 1. Agent CAN append allowed `upsert_draft` within TTL
    let draft_id = agent
        .append(
            &agent_stream,
            "upsert_draft",
            MutationPayload::new("notes", "ai_summary_1")
                .with_op("title", FieldMutation::Set(Value::Text("AI Draft Summary".into())))
                .with_op(
                    "tags",
                    FieldMutation::SetAdd(vec![Value::Text("ai-generated".into())]),
                ),
            Some(agent_ucan.cid),
        )
        .unwrap();

    // 2. Agent CANNOT append `publish_note` (out of kind scope)
    let wrong_kind = agent.append(
        &agent_stream,
        "publish_note",
        MutationPayload::new("notes", "ai_summary_1")
            .with_op("title", FieldMutation::Set(Value::Text("Force Published".into()))),
        Some(agent_ucan.cid),
    );
    assert!(matches!(wrong_kind, Err(TallyError::Unauthorized(_))));

    // 3. Agent CANNOT use `agent_ucan` on `private_diary` stream
    let wrong_stream = agent.append(
        &diary_stream,
        "upsert_draft",
        MutationPayload::new("notes", "secret")
            .with_op("title", FieldMutation::Set(Value::Text("Exfiltrate".into()))),
        Some(agent_ucan.cid),
    );
    assert!(matches!(wrong_stream, Err(TallyError::Unauthorized(_))));

    // Owner accepts Agent's valid draft and observes it in query frontier
    let owner_report = owner
        .ingest(
            agent
                .missing(&agent_stream, &owner.heads(&agent_stream).unwrap())
                .unwrap(),
        )
        .unwrap();
    assert_eq!(owner_report.applied, 1);
    let (draft_rows, frontier) = owner
        .query(
            &agent_stream,
            "note_by_id",
            QueryParams::Pk("ai_summary_1".into()),
        )
        .unwrap();
    assert_eq!(draft_rows.len(), 1);
    assert!(frontier.contains(&draft_id));

    // 4. After 1-hour expiry, Agent is denied even without explicit revocation
    agent.set_time_ms(one_hour_ttl + 1);
    let expired_err = agent.append(
        &agent_stream,
        "upsert_draft",
        MutationPayload::new("notes", "ai_summary_2")
            .with_op("title", FieldMutation::Set(Value::Text("Late Draft".into()))),
        Some(agent_ucan.cid),
    );
    assert!(matches!(expired_err, Err(TallyError::ExpiredCapability)));

    // 5. Explicit revocation while within TTL also blocks subsequent agent ops
    let mut owner_time = t0 + 60_000;
    owner.set_time_ms(owner_time);
    let fresh_ucan = UcanToken::issue(
        &kp_owner,
        kp_agent.did().clone(),
        agent_stream.clone(),
        vec![Capability::append_kinds(["upsert_draft".to_string()])],
        one_hour_ttl,
        None,
    );
    owner.delegate(fresh_ucan.clone(), None).unwrap();
    owner_time += 5_000;
    owner.set_time_ms(owner_time);
    owner.revoke(&agent_stream, fresh_ucan.cid, None).unwrap();

    agent.set_time_ms(owner_time + 1_000);
    agent
        .ingest(
            owner
                .missing(&agent_stream, &agent.heads(&agent_stream).unwrap())
                .unwrap(),
        )
        .unwrap();
    let revoked_err = agent.append(
        &agent_stream,
        "upsert_draft",
        MutationPayload::new("notes", "ai_summary_3")
            .with_op("title", FieldMutation::Set(Value::Text("Revoked Draft".into()))),
        Some(fresh_ucan.cid),
    );
    assert!(matches!(revoked_err, Err(TallyError::RevokedCapability(_))));
}
