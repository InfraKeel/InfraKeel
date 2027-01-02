use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use chrono::Utc;
use keel::{ManagementCommand, ManagementService};
use keel_api::{AcceptanceState, ErrorCode, SecretRedactor};
use keel_core::{
    ClaimOrigin, DriverKind, Observation, ObservationState, Operation, OperationStatus, Plan,
    Receipt, ResourceKind, TypedValue, recipe::parse_recipe_file, resolve_instance_binding,
};
use keel_host::{
    BACKUP_SCHEMA_V1, BackupEntrySpec, BackupSnapshotManifest, DesiredInstanceSpec,
    FLEET_INVENTORY_SCHEMA_V1, FleetInventory, FleetTargetSpec, FleetTransportKind,
    HostIntentConfig, HostPaths, StateStore, SyntheticHostBackend, TargetRolloutState,
    compute_bundle_idem_tag, fresh_install_from_recipe_dir, pack_offline_bundle,
    restore_stateful_snapshot,
};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn keel_bin() -> &'static str {
    env!("CARGO_BIN_EXE_keel")
}

fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    hex::encode(h.finalize())
}

#[test]
fn r1_k05_plaintext_token_flag_rejected_with_redaction_and_secret_file_keeps_argv_clean() {
    let tmp = TempDir::new().unwrap();
    let canary = "KEEL_SECRET_CANARY_R1_445566";

    // 1. Plaintext `--token` on CLI MUST be rejected (`HighRiskFieldRejected`) with ZERO leak in stdout/stderr
    let out_tok = Command::new(keel_bin())
        .args([
            "--root",
            tmp.path().to_str().unwrap(),
            "--token",
            canary,
            "--json",
            "inspect",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out_tok.status.success(), "--token must be rejected");
    let stdout_tok = String::from_utf8_lossy(&out_tok.stdout);
    let stderr_tok = String::from_utf8_lossy(&out_tok.stderr);
    assert!(!stdout_tok.contains(canary));
    assert!(!stderr_tok.contains(canary));
    let parsed: serde_json::Value = serde_json::from_str(&stdout_tok).unwrap();
    assert_eq!(parsed["ok"], serde_json::json!(false));
    assert_eq!(
        parsed["error"]["code"],
        serde_json::json!("HIGH_RISK_FIELD_REJECTED")
    );

    // 2. Non-argv `--secret-file` registers secret and redacts errors without placing value in argv
    let sf = tmp.path().join("cred.secret");
    fs::write(&sf, format!("API_KEY={canary}\n")).unwrap();
    let out_sf = Command::new(keel_bin())
        .args([
            "--root",
            tmp.path().to_str().unwrap(),
            "--secret-file",
            sf.to_str().unwrap(),
            "--json",
            "operation",
            "get",
            &format!("op-missing-{canary}"),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out_sf.status.success());
    let stdout_sf = String::from_utf8_lossy(&out_sf.stdout);
    let stderr_sf = String::from_utf8_lossy(&out_sf.stderr);
    assert!(!stdout_sf.contains(canary));
    assert!(!stderr_sf.contains(canary));
    assert!(stdout_sf.contains("[REDACTED]"));
}

#[test]
fn r1_f2_k08_rendered_parameterization_blocks_injected_privileged_unit_and_compose_escape() {
    let tmp = TempDir::new().unwrap();
    let rec_dir = tmp.path().join("param-app");
    fs::create_dir_all(&rec_dir).unwrap();
    fs::write(
        rec_dir.join("recipe.toml"),
        r#"
schema_version = "keel.recipe.v1"
id = "param-app"
name = "Parameterized App"
version = "1.0.0"
summary = "Parameterized App"
driver = "systemd"
scope = "system"
rollback_tier = "reversible"

[source]
kind = "local_bundle"
locator = "local://param-app"
default_version = "1.0.0"

[inputs.extra_directive]
type = "string"
required = false
default = "Environment=SAFE_MODE=1"

[[components]]
id = "main"
driver = "systemd"
runtime_ref = "param-app.service"

[[files]]
template = "param-app.service.tmpl"
target_path = "/etc/systemd/system/param-app.service"
mode = "0644"
"#,
    )
    .unwrap();
    fs::write(
        rec_dir.join("param-app.service.tmpl"),
        "[Unit]\nDescription=Param App\n[Service]\nType=simple\nExecStart=/usr/bin/param-app\n{{extra_directive}}\n[Install]\nWantedBy=multi-user.target\n",
    )
    .unwrap();

    let manifest = parse_recipe_file(&rec_dir.join("recipe.toml")).unwrap();

    // Safe default renders cleanly
    let ok_bind = resolve_instance_binding(
        &rec_dir,
        &manifest,
        "param-app",
        ClaimOrigin::ManagedCreated,
        None,
        None,
        None,
        &BTreeMap::new(),
    );
    assert!(ok_bind.is_ok(), "safe default failed: {ok_bind:?}");

    // Parameter value injecting shell `/bin/sh -c` into final rendered unit MUST fail K08!
    let mut bad_params = BTreeMap::new();
    bad_params.insert(
        "extra_directive".to_string(),
        TypedValue::String("ExecStartPost=/bin/sh -c 'id'".to_string()),
    );
    let bad_bind = resolve_instance_binding(
        &rec_dir,
        &manifest,
        "param-app",
        ClaimOrigin::ManagedCreated,
        None,
        None,
        None,
        &bad_params,
    );
    assert!(
        bad_bind.is_err(),
        "expected K08 rejection on final rendered unit"
    );
}

#[test]
fn r1_f1_f3_f4_f5_verify_drift_lock_interior_guards_and_freeze_enforcement() {
    let tmp = TempDir::new().unwrap();
    let cat_dir = tmp.path().join("cat");
    let host_root = tmp.path().join("host");
    let paths = HostPaths::new(&host_root);

    let svc = ManagementService::new_with_backend(
        paths.clone(),
        SyntheticHostBackend::default(),
        "operator".to_string(),
        SecretRedactor::new(),
    );
    assert!(
        svc.execute(ManagementCommand::CatalogInit {
            dir: cat_dir.clone(),
            existing: false,
        })
        .ok
    );
    assert!(
        svc.execute(ManagementCommand::RecipeInit {
            dir: cat_dir.join("recipes/alpha-svc"),
            driver: DriverKind::Systemd,
        })
        .ok
    );

    // Stage existing live unit on disk + active runtime observation for `alpha-svc`
    let unit_disk = host_root.join("etc/systemd/system/alpha-svc.service");
    fs::create_dir_all(unit_disk.parent().unwrap()).unwrap();
    fs::write(
        &unit_disk,
        "[Unit]\nDescription=Alpha\n[Service]\nExecStart=/usr/bin/alpha-svc\n",
    )
    .unwrap();

    // Leave `SyntheticHostBackend.observations` empty initially so `observe_bound_instance_linux`
    // hashes the real on-disk unit file `/etc/systemd/system/alpha-svc.service`!
    let svc = ManagementService::new_with_backend(
        paths.clone(),
        SyntheticHostBackend::default(),
        "operator".to_string(),
        SecretRedactor::new(),
    );

    // F3 / A07: Plan adoption, then mutate the unit file out-of-band BEFORE `apply` -> lock-interior baseline guard MUST reject!
    let plan_res = svc.execute(ManagementCommand::AdoptPlan {
        catalog_dir: cat_dir.clone(),
        instance: Some("alpha-svc".to_string()),
    });
    assert!(plan_res.ok, "plan failed: {}", plan_res.json_output);
    let plan_v: serde_json::Value = serde_json::from_str(&plan_res.json_output).unwrap();
    let plan_obj: Plan = serde_json::from_value(plan_v["data"].clone()).unwrap();

    fs::write(
        &unit_disk,
        "[Unit]\nDescription=Alpha Out-Of-Band Drift\n[Service]\nExecStart=/usr/bin/alpha-svc --drifted\n",
    )
    .unwrap();
    let drift_apply = svc.execute(ManagementCommand::Apply {
        plan_id: plan_obj.plan_id.clone(),
        target_override: None,
    });
    assert!(
        !drift_apply.ok,
        "apply must reject lock-interior unit file drift (A07)"
    );
    assert_eq!(drift_apply.error_code, Some(ErrorCode::ConflictOrDrift));

    // A08: Re-plan on current baseline, append to unrelated log file `/var/log/alpha-svc.log`, then `apply` -> MUST SUCCEED!
    let log_file = host_root.join("var/log/alpha-svc.log");
    fs::create_dir_all(log_file.parent().unwrap()).unwrap();
    fs::write(&log_file, "line 1\n").unwrap();

    let plan2_res = svc.execute(ManagementCommand::AdoptPlan {
        catalog_dir: cat_dir.clone(),
        instance: Some("alpha-svc".to_string()),
    });
    assert!(plan2_res.ok);
    let plan2_v: serde_json::Value = serde_json::from_str(&plan2_res.json_output).unwrap();
    let plan2: Plan = serde_json::from_value(plan2_v["data"].clone()).unwrap();
    fs::write(&log_file, "line 1\nline 2 growing runtime log\n").unwrap();

    let ok_apply = svc.execute(ManagementCommand::Apply {
        plan_id: plan2.plan_id,
        target_override: None,
    });
    assert!(
        ok_apply.ok,
        "growing runtime log must not block apply (A08): {}",
        ok_apply.json_output
    );

    // F1 / A01: `verify` passes while healthy & file matches, then FAILS (non-zero) when unit file drifts or runtime becomes unhealthy!
    let ver_ok = svc.execute(ManagementCommand::Verify);
    assert!(ver_ok.ok, "verify should pass: {}", ver_ok.json_output);

    let mut down_backend = SyntheticHostBackend::default();
    down_backend.observations.push(Observation {
        target_id: "alpha-svc".to_string(),
        kind: ResourceKind::SystemdUnit,
        state: ObservationState::Unavailable,
        observed_at_utc: Utc::now(),
        invariant_digest: None,
        uid_gid_mode: None,
        active_state: Some("inactive".to_string()),
        sub_state: Some("dead".to_string()),
        pid: None,
        started_at: None,
        probe_passed: Some(false),
        transient_notes: BTreeMap::new(),
        details: BTreeMap::new(),
    });
    let svc_down = ManagementService::new_with_backend(
        paths.clone(),
        down_backend,
        "operator".to_string(),
        SecretRedactor::new(),
    );
    let ver_down = svc_down.execute(ManagementCommand::Verify);
    assert!(
        !ver_down.ok,
        "verify MUST fail when claimed service is stopped/unhealthy (F1/A01): {}",
        ver_down.json_output
    );

    // F5 / A09: Installing a second distinct instance `alpha-svc-clone` targeting the SAME `/etc/systemd/system/alpha-svc.service` MUST fail preflight!
    let col_err = fresh_install_from_recipe_dir(
        &paths,
        &SyntheticHostBackend::default(),
        &cat_dir.join("recipes/alpha-svc"),
        Some("alpha-svc-clone"),
        &BTreeMap::new(),
        false,
        &SecretRedactor::new(),
    )
    .unwrap_err();
    assert_eq!(col_err.code, ErrorCode::ConflictOrDrift);

    // A11: Returning legacy writer declared in `/etc/keel/host.toml` MUST block mutations!
    fs::create_dir_all(paths.etc_keel_dir()).unwrap();
    let intent_with_legacy = HostIntentConfig {
        schema_version: keel_core::HOST_INTENT_SCHEMA_V1.to_string(),
        host_id: None,
        trust_epoch: None,
        active_legacy_writers: vec!["legacy-ansible-cron".to_string()],
        desired_instances: Vec::<DesiredInstanceSpec>::new(),
    };
    fs::write(
        paths.host_intent_file(),
        toml::to_string_pretty(&intent_with_legacy).unwrap(),
    )
    .unwrap();
    let det_blocked = svc.execute(ManagementCommand::Detach {
        instance_id: "alpha-svc".to_string(),
    });
    assert!(
        !det_blocked.ok,
        "returning legacy writer must block detach/mutations (A11)"
    );
    fs::remove_file(paths.host_intent_file()).unwrap();

    // F4 / K23: Freeze host writes in SQLite ledger -> `bundle install`, `detach`, and `uninstall` MUST ALL refuse!
    let store = StateStore::open_existing(&paths.state_db_file()).unwrap();
    store
        .set_frozen_reason(Some(
            "forward DB migration probe failure requires manual recovery",
        ))
        .unwrap();

    let det_frozen = svc.execute(ManagementCommand::Detach {
        instance_id: "alpha-svc".to_string(),
    });
    assert!(!det_frozen.ok);
    assert_eq!(
        det_frozen.error_code,
        Some(ErrorCode::ForwardMigrationFrozen)
    );

    let uninst_frozen = svc.execute(ManagementCommand::Uninstall {
        instance_id: "alpha-svc".to_string(),
        purge: false,
        approve_purge: false,
    });
    assert!(!uninst_frozen.ok);
    assert_eq!(
        uninst_frozen.error_code,
        Some(ErrorCode::ForwardMigrationFrozen)
    );

    let bundle_frozen = fresh_install_from_recipe_dir(
        &paths,
        &SyntheticHostBackend::default(),
        &cat_dir.join("recipes/alpha-svc"),
        Some("alpha-svc"),
        &BTreeMap::new(),
        false,
        &SecretRedactor::new(),
    )
    .unwrap_err();
    assert_eq!(bundle_frozen.code, ErrorCode::ForwardMigrationFrozen);
}

#[test]
fn r1_f6_k33_k34_dummy_file_empty_db_guard_and_staged_sqlite_restore_preserves_live_5_rows() {
    let tmp = TempDir::new().unwrap();
    let host_root = tmp.path().join("host");
    let paths = HostPaths::new(&host_root);
    let redactor = SecretRedactor::new();

    // 1. K33: Stateful recipe with `restore_required = true`; plant an unrelated dummy file in persistent dir -> MUST STILL BLOCK empty-DB startup!
    let rec_dir = tmp.path().join("stateful-app");
    fs::create_dir_all(&rec_dir).unwrap();
    fs::write(
        rec_dir.join("recipe.toml"),
        r#"
schema_version = "keel.recipe.v1"
id = "stateful-app"
name = "Stateful App"
version = "1.0.0"
summary = "Stateful App"
driver = "systemd"
scope = "system"
rollback_tier = "group_restore_only"

[source]
kind = "local_bundle"
locator = "local://stateful-app"
default_version = "1.0.0"

[[components]]
id = "main"
driver = "systemd"
runtime_ref = "stateful-app.service"

[[files]]
template = "stateful-app.service.tmpl"
target_path = "/etc/systemd/system/stateful-app.service"
mode = "0644"

[[persistent_resources]]
id = "db"
path = "/var/lib/stateful-app"
consistency_group = "app-primary"
restore_required = true
"#,
    )
    .unwrap();
    fs::write(
        rec_dir.join("stateful-app.service.tmpl"),
        "[Unit]\nDescription=Stateful\n[Service]\nExecStart=/usr/bin/stateful-app\n[Install]\nWantedBy=multi-user.target\n",
    )
    .unwrap();

    let persist_dir = host_root.join("var/lib/stateful-app");
    fs::create_dir_all(&persist_dir).unwrap();
    fs::write(persist_dir.join("README.dummy"), b"not a restored database").unwrap();

    let dummy_blocked = fresh_install_from_recipe_dir(
        &paths,
        &SyntheticHostBackend::default(),
        &rec_dir,
        None,
        &BTreeMap::new(),
        false,
        &redactor,
    )
    .unwrap_err();
    assert_eq!(dummy_blocked.code, ErrorCode::PreflightDependencyMissing);

    // 2. F6 / K34: Live SQLite DB has 5 rows. Candidate backup SQLite DB has 2 rows while manifest expects 3 rows.
    //    Restore MUST reject in staging BEFORE renaming over the live DB, leaving all 5 live rows 100% intact!
    let live_db_path = persist_dir.join("app.sqlite");
    {
        let conn = Connection::open(&live_db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL);
             INSERT INTO items (label) VALUES ('live-1'), ('live-2'), ('live-3'), ('live-4'), ('live-5');",
        )
        .unwrap();
    }
    let live_bytes_before = fs::read(&live_db_path).unwrap();

    let snap_dir = tmp.path().join("bad-snap");
    fs::create_dir_all(&snap_dir).unwrap();
    let snap_db = snap_dir.join("app.sqlite");
    {
        let conn = Connection::open(&snap_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL);
             INSERT INTO items (label) VALUES ('snap-1'), ('snap-2');",
        )
        .unwrap();
    }
    let snap_db_bytes = fs::read(&snap_db).unwrap();
    let bad_manifest = BackupSnapshotManifest {
        schema_version: BACKUP_SCHEMA_V1.to_string(),
        snapshot_id: "snap-f6-mismatch".to_string(),
        instance_id: "stateful-app".to_string(),
        consistency_group: "app-primary".to_string(),
        captured_at_utc: Utc::now(),
        encrypted_envelope: None,
        entries: vec![BackupEntrySpec {
            rel_path: "app.sqlite".to_string(),
            target_path: "/var/lib/stateful-app/app.sqlite".to_string(),
            uid: 0,
            gid: 0,
            mode: 0o600,
            sha256: sha256_hex(&snap_db_bytes),
            sqlite_table_row_counts: BTreeMap::from([("items".to_string(), 3)]),
            expected_login_record_sha256: None,
        }],
        available: true,
        rehearsal_verified: true,
    };
    fs::write(
        snap_dir.join("snapshot-manifest.json"),
        serde_json::to_vec_pretty(&bad_manifest).unwrap(),
    )
    .unwrap();

    let restore_err = restore_stateful_snapshot(
        &paths,
        &snap_dir,
        "snap-f6-mismatch",
        "app-primary",
        false,
        &redactor,
    )
    .unwrap_err();
    assert!(
        matches!(
            restore_err.code,
            ErrorCode::InvalidInput | ErrorCode::ConflictOrDrift
        ),
        "unexpected error code: {:?}",
        restore_err.code
    );

    // Verify live DB still has exact bytes and all 5 rows!
    assert_eq!(fs::read(&live_db_path).unwrap(), live_bytes_before);
    let check_conn = Connection::open(&live_db_path).unwrap();
    let live_count: i64 = check_conn
        .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
        .unwrap();
    assert_eq!(live_count, 5, "live 5-row SQLite DB must remain untouched!");
}

#[test]
fn r1_f7_k38_k39_k40_fleet_rollout_cli_nonzero_exit_zero_node3_dispatch_on_fail_and_retry() {
    let tmp = TempDir::new().unwrap();
    let cat_dir = tmp.path().join("cat");
    let builder_svc = ManagementService::new_with_backend(
        HostPaths::new(tmp.path().join("builder")),
        SyntheticHostBackend::default(),
        "builder".to_string(),
        SecretRedactor::new(),
    );
    builder_svc.execute(ManagementCommand::CatalogInit {
        dir: cat_dir.clone(),
        existing: false,
    });
    builder_svc.execute(ManagementCommand::RecipeInit {
        dir: cat_dir.join("recipes/edge-svc"),
        driver: DriverKind::Systemd,
    });
    let bundle = tmp.path().join("edge-svc.tar.gz");
    pack_offline_bundle(
        &cat_dir,
        "edge-svc",
        "x86_64",
        &[],
        &bundle,
        &SecretRedactor::new(),
    )
    .unwrap();

    let mk_target = |id: &str, root: PathBuf, fail: bool, drop_resp: bool| FleetTargetSpec {
        target_id: id.to_string(),
        transport: FleetTransportKind::SimulatedLocal,
        ssh_destination: None,
        ssh_port: None,
        ssh_identity_file: None,
        known_hosts_file: None,
        ssh_binary: None,
        remote_command: None,
        authenticated_principal: Some("ssh-operator".to_string()),
        expected_host_id: None,
        expected_trust_epoch: None,
        local_root: Some(root),
        simulated_readonly_v0: false,
        simulated_allowed_capabilities: None,
        simulated_disconnect: false,
        simulated_drop_response_after_commit: drop_resp,
        simulated_fail_install: fail,
    };

    // Case 1: node-2 fails precheck -> CLI `keel --json fleet rollout-bundle` MUST exit NON-ZERO,
    //         AND retrying with the SAME batch_id MUST STILL FAIL at node-2 and NEVER dispatch node-3!
    let n1 = tmp.path().join("c1-n1");
    let n2 = tmp.path().join("c1-n2");
    let n3 = tmp.path().join("c1-n3");
    let audits_dir = tmp.path().join("audits-c1");
    let inv_path = tmp.path().join("inv-c1.toml");
    let inv = FleetInventory {
        schema_version: FLEET_INVENTORY_SCHEMA_V1.to_string(),
        audit_dir: Some(audits_dir.clone()),
        targets: vec![
            mk_target("node-1", n1.clone(), false, false),
            mk_target("node-2", n2.clone(), true, false),
            mk_target("node-3", n3.clone(), false, false),
        ],
    };
    fs::write(&inv_path, toml::to_string_pretty(&inv).unwrap()).unwrap();

    for attempt in 1..=2 {
        let out = Command::new(keel_bin())
            .args([
                "--root",
                tmp.path().join("init-root").to_str().unwrap(),
                "--principal",
                "ssh-operator",
                "--json",
                "fleet",
                "rollout-bundle",
                "--inventory",
                inv_path.to_str().unwrap(),
                "--batch-id",
                "batch-f7-precheck",
                "--remote-bundle",
                bundle.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "attempt {attempt}: CLI must return non-zero exit code when rollout halts!"
        );
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["ok"], serde_json::json!(false));
        assert_eq!(v["data"]["all_succeeded"], serde_json::json!(false));
        assert_eq!(v["data"]["halted_at_target"], serde_json::json!("node-2"));
        assert_eq!(
            v["data"]["targets"][2]["dispatched"],
            serde_json::json!(false)
        );
        assert!(
            !n3.exists(),
            "attempt {attempt}: node-3 must NEVER be touched!"
        );
    }

    // K40: Two attempts with the same batch_id MUST produce 2 distinct audit files (never overwriting attempt 1)!
    let audit_files: Vec<_> = fs::read_dir(&audits_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(
        audit_files.len(),
        2,
        "audit files must never overwrite prior attempt"
    );

    // Case 2A: Same idempotency_key reused with DIFFERENT payload (`plan-different-payload`) ->
    //          rejected as `NotAccepted` (`FailedBeforeAccept`) and ZERO node-3 dispatch (`R4.1`)!
    let m1 = tmp.path().join("c2a-n1");
    let m2 = tmp.path().join("c2a-n2");
    let m3 = tmp.path().join("c2a-n3");
    let m2_store =
        StateStore::open_or_init(&HostPaths::new(&m2).state_db_file(), "synth-host-01", 1).unwrap();
    let mismatch_op = keel_core::Operation {
        operation_id: "op-mismatch-n2".to_string(),
        idempotency_key: "batch-f7-mismatch:node-2".to_string(),
        plan_id: "plan-different-payload".to_string(),
        host_id: "synth-host-01".to_string(),
        trust_epoch: 1,
        principal: "ssh-operator".to_string(),
        accepted_at_utc: Utc::now(),
        finished_at_utc: None,
        status: keel_core::OperationStatus::Accepted,
        before_generation: 0,
        after_generation: 0,
        step_records: Vec::new(),
    };
    m2_store.upsert_operation(&mismatch_op).unwrap();
    let inv2a_path = tmp.path().join("inv-c2a.toml");
    let inv2a = FleetInventory {
        schema_version: FLEET_INVENTORY_SCHEMA_V1.to_string(),
        audit_dir: Some(tmp.path().join("audits-c2a")),
        targets: vec![
            mk_target("node-1", m1, false, false),
            mk_target("node-2", m2, false, false),
            mk_target("node-3", m3.clone(), false, false),
        ],
    };
    fs::write(&inv2a_path, toml::to_string_pretty(&inv2a).unwrap()).unwrap();

    let initiator_svc = ManagementService::new_with_backend(
        HostPaths::new(tmp.path().join("init2")),
        SyntheticHostBackend::default(),
        "ssh-operator".to_string(),
        SecretRedactor::new(),
    );
    let out_m = initiator_svc.execute(ManagementCommand::FleetRolloutBundle {
        inventory_path: inv2a_path,
        targets: Vec::new(),
        batch_id: "batch-f7-mismatch".to_string(),
        remote_bundle_path: bundle.clone(),
        instance_id: None,
        timeout_ms: 5000,
    });
    assert!(!out_m.ok);
    let vm: serde_json::Value = serde_json::from_str(&out_m.json_output).unwrap();
    assert_eq!(
        vm["error"]["acceptance"],
        serde_json::json!(AcceptanceState::NotAccepted)
    );
    assert!(!m3.exists());

    // Case 2B: node-2 operation is left in `Accepted` (unresolved crash before Phase 2 commit) with MATCHING bundle tag ->
    //          retrying with SAME batch_id MUST return `AcceptedOutcomeUnknown`, non-zero exit, and ZERO node-3 dispatch!
    let u1 = tmp.path().join("c2-n1");
    let u2 = tmp.path().join("c2-n2");
    let u3 = tmp.path().join("c2-n3");
    let u2_store =
        StateStore::open_or_init(&HostPaths::new(&u2).state_db_file(), "synth-host-01", 1).unwrap();
    let unresolved_op = keel_core::Operation {
        operation_id: "op-unresolved-n2".to_string(),
        idempotency_key: "batch-f7-unresolved:node-2".to_string(),
        plan_id: compute_bundle_idem_tag(&bundle, None, false),
        host_id: "synth-host-01".to_string(),
        trust_epoch: 1,
        principal: "ssh-operator".to_string(),
        accepted_at_utc: Utc::now(),
        finished_at_utc: None,
        status: keel_core::OperationStatus::Accepted,
        before_generation: 0,
        after_generation: 0,
        step_records: Vec::new(),
    };
    u2_store.upsert_operation(&unresolved_op).unwrap();

    let inv2_path = tmp.path().join("inv-c2.toml");
    let inv2 = FleetInventory {
        schema_version: FLEET_INVENTORY_SCHEMA_V1.to_string(),
        audit_dir: Some(tmp.path().join("audits-c2")),
        targets: vec![
            mk_target("node-1", u1, false, false),
            mk_target("node-2", u2, false, false),
            mk_target("node-3", u3.clone(), false, false),
        ],
    };
    fs::write(&inv2_path, toml::to_string_pretty(&inv2).unwrap()).unwrap();

    let out_u = initiator_svc.execute(ManagementCommand::FleetRolloutBundle {
        inventory_path: inv2_path,
        targets: Vec::new(),
        batch_id: "batch-f7-unresolved".to_string(),
        remote_bundle_path: bundle,
        instance_id: None,
        timeout_ms: 5000,
    });
    assert!(!out_u.ok);
    let vu: serde_json::Value = serde_json::from_str(&out_u.json_output).unwrap();
    assert_eq!(
        vu["error"]["acceptance"],
        serde_json::json!(AcceptanceState::AcceptedOutcomeUnknown)
    );
    assert_eq!(
        vu["data"]["targets"][1]["state"],
        serde_json::json!(TargetRolloutState::UnknownOutcomeQueryRequired)
    );
    assert_eq!(
        vu["data"]["targets"][2]["dispatched"],
        serde_json::json!(false)
    );
    assert!(
        !u3.exists(),
        "node-3 must receive zero requests on unresolved node-2!"
    );
}

#[test]
fn r1_f8_k41_wal_concurrent_reader_gen2_vacuum_into_backup_rollback_and_corrupt_backup_rejection() {
    let tmp = TempDir::new().unwrap();
    let host_root = tmp.path().join("wal-host");
    let paths = HostPaths::new(&host_root);
    let db_path = paths.state_db_file();

    // Initialize v1 ledger at generation=0, then advance to generation=1 and generation=2
    let store = StateStore::open_or_init(&db_path, "wal-host-01", 1).unwrap();
    let mk_op_rcpt = |n: u64| {
        let op = Operation {
            operation_id: format!("op-wal-{n}"),
            idempotency_key: format!("idem-wal-{n}"),
            plan_id: format!("plan-wal-{n}"),
            host_id: "wal-host-01".to_string(),
            trust_epoch: 1,
            principal: "operator".to_string(),
            accepted_at_utc: Utc::now(),
            finished_at_utc: Some(Utc::now()),
            status: OperationStatus::Applied,
            before_generation: n - 1,
            after_generation: n,
            step_records: Vec::new(),
        };
        let rcpt = Receipt {
            receipt_id: format!("rcpt-wal-{n}"),
            operation_id: op.operation_id.clone(),
            plan_id: op.plan_id.clone(),
            host_id: "wal-host-01".to_string(),
            status: OperationStatus::Applied,
            generation_advanced: true,
            final_generation: n,
            summary: format!("wal step {n}"),
            evidence_digests: BTreeMap::new(),
            unresolved_items: Vec::new(),
            recovery_options: Vec::new(),
            recorded_at_utc: Utc::now(),
        };
        (op, rcpt)
    };
    let (op1, rcpt1) = mk_op_rcpt(1);
    store.upsert_operation(&op1).unwrap();
    store.commit_phase2(1, &[], &[], &op1, &rcpt1).unwrap();

    // Hold an open concurrent WAL read snapshot at generation=1 while writer commits generation=2!
    let reader_conn = Connection::open(&db_path).unwrap();
    reader_conn.execute_batch("BEGIN DEFERRED;").unwrap();
    let pinned_gen: i64 = reader_conn
        .query_row(
            "SELECT generation FROM host_meta WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pinned_gen, 1);

    // Writer commits generation=2 into WAL while `reader_conn` holds snapshot at generation=1
    let (op2, rcpt2) = mk_op_rcpt(2);
    store.upsert_operation(&op2).unwrap();
    store.commit_phase2(2, &[], &[], &op2, &rcpt2).unwrap();

    // Upgrade schema v1 -> v2 using `VACUUM INTO` online backup while `reader_conn` is STILL open!
    let backup_path = tmp.path().join("state-v1-backup.db");
    let svc = ManagementService::new_with_backend(
        paths.clone(),
        SyntheticHostBackend::default(),
        "operator".to_string(),
        SecretRedactor::new(),
    );
    let mig_up = svc.execute(ManagementCommand::HostMigrateState {
        backup_path: backup_path.clone(),
        rollback: false,
    });
    assert!(mig_up.ok, "migrate up failed: {}", mig_up.json_output);

    drop(reader_conn);

    // Roll back from `backup_path` -> generation MUST be 2 (NOT regressed to 1!)
    let mig_rb = svc.execute(ManagementCommand::HostMigrateState {
        backup_path: backup_path.clone(),
        rollback: true,
    });
    assert!(mig_rb.ok, "rollback failed: {}", mig_rb.json_output);
    let after_rb = StateStore::open_existing(&db_path).unwrap();
    let meta_rb = after_rb.read_host_meta().unwrap();
    assert_eq!(meta_rb.state_schema, 1);
    assert_eq!(
        meta_rb.generation, 2,
        "VACUUM INTO backup must preserve committed WAL generation=2 even with active reader!"
    );

    // Corrupt backup MUST be rejected BEFORE overwriting live `state.db`!
    let corrupt_bak = tmp.path().join("corrupt-backup.db");
    fs::write(&corrupt_bak, b"NOT_A_VALID_SQLITE_LEDGER_FILE").unwrap();
    let bad_rb = svc.execute(ManagementCommand::HostMigrateState {
        backup_path: corrupt_bak,
        rollback: true,
    });
    assert!(!bad_rb.ok, "corrupt backup must be rejected");
    let still_intact = StateStore::open_existing(&db_path)
        .unwrap()
        .read_host_meta()
        .unwrap();
    assert_eq!(still_intact.generation, 2);
}
