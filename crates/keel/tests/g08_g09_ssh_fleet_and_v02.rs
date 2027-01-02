use std::fs;
use std::path::PathBuf;

use keel::{ManagementCommand, ManagementService};
use keel_api::{
    API_READONLY_LEGACY_V0, API_SCHEMA_V2, AcceptanceState, ApiRequest, ApiResponse, ErrorCode,
    SecretRedactor,
};
use keel_core::{Capability, DriverKind};
use keel_host::{
    FLEET_INVENTORY_SCHEMA_V1, FleetInventory, FleetTargetSpec, FleetTargetStatus,
    FleetTransportKind, HostPaths, RpcEndpoint, RpcMethodPayload, RpcServerConfig, RpcWriteOutcome,
    StateStore, SyntheticHostBackend, TargetRolloutState, fleet_query_operation,
    fleet_rollout_bundle, fleet_status, pack_offline_bundle,
};
use tempfile::TempDir;

fn build_test_bundle(tmp: &TempDir) -> PathBuf {
    let cat_dir = tmp.path().join("fleet-cat");
    let svc = ManagementService::new_with_backend(
        HostPaths::new(tmp.path().join("builder-host")),
        SyntheticHostBackend::default(),
        "builder".to_string(),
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
            dir: cat_dir.join("recipes/fleet-daemon"),
            driver: DriverKind::Systemd,
        })
        .ok
    );
    let bundle_path = tmp.path().join("fleet-daemon.bundle.tar.gz");
    pack_offline_bundle(
        &cat_dir,
        "fleet-daemon",
        "x86_64",
        &[],
        &bundle_path,
        &SecretRedactor::new(),
    )
    .unwrap();
    bundle_path
}

#[test]
fn k36_rpc_target_auth_capability_trimming_forged_principal_arbitrary_cmd_and_unregistered_host_rejection()
 {
    let tmp = TempDir::new().unwrap();
    let bundle = build_test_bundle(&tmp);
    let target_root = tmp.path().join("readonly-ssh-target");

    let cfg = RpcServerConfig {
        authenticated_principal: "ssh-readonly-auditor".to_string(),
        allowed_capabilities: vec![Capability::Inspect],
        readonly_v0: false,
        max_session_secs: 60,
        max_concurrent: 2,
        per_request_hold_ms: 0,
        drop_response_after_commit: false,
    };
    let ep = RpcEndpoint::new_with_backend(
        HostPaths::new(&target_root),
        SyntheticHostBackend::default(),
        cfg,
        SecretRedactor::new(),
    );

    // 1. Handshake trims client-requested write/purge capabilities down to `[Inspect]`
    let hs_req = ApiRequest {
        schema_version: API_SCHEMA_V2.to_string(),
        request_id: "req-hs-1".to_string(),
        idempotency_key: None,
        target_identity: "*".to_string(),
        target_epoch: 0,
        principal: "ssh-readonly-auditor".to_string(),
        capabilities: vec![
            Capability::Inspect,
            Capability::ApplyInstall,
            Capability::PurgeData,
        ],
        expected_generation: None,
        payload: RpcMethodPayload::Handshake {
            client_version: "0.2.0".to_string(),
            requested_capabilities: vec![
                Capability::Inspect,
                Capability::ApplyInstall,
                Capability::PurgeData,
            ],
        },
    };
    let (hs_resp, _) = ep.dispatch_request(hs_req);
    assert!(hs_resp.ok);
    let hs_data = hs_resp.data.unwrap();
    assert_eq!(
        hs_data["effective_capabilities"],
        serde_json::json!(["inspect"])
    );

    // 2. Client self-asserting forged principal is rejected (`K36` / `A19`)
    let forged_req = ApiRequest {
        schema_version: API_SCHEMA_V2.to_string(),
        request_id: "req-forged".to_string(),
        idempotency_key: None,
        target_identity: "*".to_string(),
        target_epoch: 0,
        principal: "forged-root-admin".to_string(),
        capabilities: vec![Capability::Inspect],
        expected_generation: None,
        payload: RpcMethodPayload::Inspect,
    };
    let (forged_resp, _) = ep.dispatch_request(forged_req);
    assert!(!forged_resp.ok);
    assert_eq!(
        forged_resp.error.as_ref().unwrap().code,
        ErrorCode::UnauthorizedCapability
    );
    assert_eq!(
        forged_resp.error.as_ref().unwrap().acceptance,
        AcceptanceState::NotAccepted
    );

    // 3. Unauthorized write attempt on read-only account is rejected (`K36` / `A19`)
    let write_req = ApiRequest {
        schema_version: API_SCHEMA_V2.to_string(),
        request_id: "req-unauth-write".to_string(),
        idempotency_key: Some("idem-unauth-1".to_string()),
        target_identity: "*".to_string(),
        target_epoch: 0,
        principal: "ssh-readonly-auditor".to_string(),
        capabilities: vec![Capability::Inspect, Capability::ApplyInstall],
        expected_generation: None,
        payload: RpcMethodPayload::InstallBundle {
            bundle_path: bundle,
            instance_id: None,
            data_verified_ready: false,
        },
    };
    let (write_resp, _) = ep.dispatch_request(write_req);
    assert!(!write_resp.ok);
    assert_eq!(
        write_resp.error.as_ref().unwrap().code,
        ErrorCode::UnauthorizedCapability
    );

    // 4. Arbitrary command / shell / port-forward smuggling in JSON is hard-rejected (`K36`)
    let smuggled_shell = r#"{"schema_version":"keel.api.v2","request_id":"req-shell","target_identity":"*","target_epoch":0,"principal":"ssh-readonly-auditor","capabilities":["inspect"],"payload":{"method":"inspect","shell":"uname -a"}}"#;
    let (raw_resp, _) = ep.handle_raw_json_line(smuggled_shell);
    let parsed: ApiResponse<serde_json::Value> = serde_json::from_str(&raw_resp).unwrap();
    assert!(!parsed.ok);
    assert_eq!(parsed.error.unwrap().code, ErrorCode::HighRiskFieldRejected);

    // 5. Unregistered fleet target is rejected before any connection (`K36`)
    let inv_path = tmp.path().join("fleet.toml");
    let inv = FleetInventory {
        schema_version: FLEET_INVENTORY_SCHEMA_V1.to_string(),
        audit_dir: Some(tmp.path().join("audits")),
        targets: vec![FleetTargetSpec {
            target_id: "registered-node-01".to_string(),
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
            local_root: Some(target_root),
            simulated_readonly_v0: false,
            simulated_allowed_capabilities: None,
            simulated_disconnect: false,
            simulated_drop_response_after_commit: false,
            simulated_fail_install: false,
        }],
    };
    fs::write(&inv_path, toml::to_string_pretty(&inv).unwrap()).unwrap();

    let unreg_err = fleet_status(
        &inv_path,
        &["shadow-unregistered-host".to_string()],
        Some("ssh-operator"),
        5000,
        &SecretRedactor::new(),
    )
    .unwrap_err();
    assert_eq!(unreg_err.code, ErrorCode::UnauthorizedCapability);
}

#[test]
fn k37_legacy_readonly_v0_explicit_write_rejection_hostkey_trust_change_and_disconnect_unknown_timestamp()
 {
    let tmp = TempDir::new().unwrap();
    let bundle = build_test_bundle(&tmp);

    let legacy_root = tmp.path().join("node-legacy-v0");
    let rotated_root = tmp.path().join("node-rotated");
    let offline_root = tmp.path().join("node-offline");

    // Rotate `node-rotated` to epoch 2 while inventory still expects epoch 1 (`A18` / `K37`)
    let store = StateStore::open_or_init(
        &HostPaths::new(&rotated_root).state_db_file(),
        "host-rot",
        1,
    )
    .unwrap();
    let rotated_meta = store
        .rotate_host_epoch(Some("host-reinstalled-new"))
        .unwrap();
    assert_eq!(rotated_meta.trust_epoch, 2);

    let inv_path = tmp.path().join("fleet-k37.toml");
    let inv = FleetInventory {
        schema_version: FLEET_INVENTORY_SCHEMA_V1.to_string(),
        audit_dir: Some(tmp.path().join("audits-k37")),
        targets: vec![
            FleetTargetSpec {
                target_id: "legacy-v0-node".to_string(),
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
                local_root: Some(legacy_root),
                simulated_readonly_v0: true,
                simulated_allowed_capabilities: None,
                simulated_disconnect: false,
                simulated_drop_response_after_commit: false,
                simulated_fail_install: false,
            },
            FleetTargetSpec {
                target_id: "reinstalled-fingerprint-node".to_string(),
                transport: FleetTransportKind::SimulatedLocal,
                ssh_destination: None,
                ssh_port: None,
                ssh_identity_file: None,
                known_hosts_file: None,
                ssh_binary: None,
                remote_command: None,
                authenticated_principal: Some("ssh-operator".to_string()),
                expected_host_id: Some("host-rot".to_string()),
                expected_trust_epoch: Some(1),
                local_root: Some(rotated_root),
                simulated_readonly_v0: false,
                simulated_allowed_capabilities: None,
                simulated_disconnect: false,
                simulated_drop_response_after_commit: false,
                simulated_fail_install: false,
            },
            FleetTargetSpec {
                target_id: "disconnected-node".to_string(),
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
                local_root: Some(offline_root),
                simulated_readonly_v0: false,
                simulated_allowed_capabilities: None,
                simulated_disconnect: true,
                simulated_drop_response_after_commit: false,
                simulated_fail_install: false,
            },
        ],
    };
    fs::write(&inv_path, toml::to_string_pretty(&inv).unwrap()).unwrap();

    let st = fleet_status(
        &inv_path,
        &[],
        Some("ssh-operator"),
        5000,
        &SecretRedactor::new(),
    )
    .unwrap();
    assert_eq!(st.targets.len(), 3);
    assert_eq!(st.targets[0].status, FleetTargetStatus::Online);
    assert_eq!(
        st.targets[0].protocol_version.as_deref(),
        Some(API_READONLY_LEGACY_V0)
    );
    assert_eq!(st.targets[0].readonly_mode, Some(true));
    assert_eq!(
        st.targets[1].status,
        FleetTargetStatus::TrustVerificationRequired
    );
    assert_eq!(st.targets[2].status, FleetTargetStatus::Unknown);
    assert!(st.targets[2].sampled_at_utc <= st.sampled_at_utc);

    // Attempting a write rollout against `legacy-v0-node` fails cleanly without shell fallback (`A23`)
    let roll = fleet_rollout_bundle(
        &inv_path,
        &["legacy-v0-node".to_string()],
        "batch-legacy-01",
        &bundle,
        None,
        Some("ssh-operator"),
        5000,
        &SecretRedactor::new(),
    )
    .unwrap();
    assert!(!roll.all_succeeded);
    assert_eq!(
        roll.targets[0].state,
        TargetRolloutState::FailedBeforeAccept
    );
    assert!(roll.targets[0].detail.contains("zero shell fallback"));
}

#[test]
fn k38_and_k39_three_target_serial_halt_zero_third_dispatch_and_dropped_response_idempotent_recovery()
 {
    let tmp = TempDir::new().unwrap();
    let bundle = build_test_bundle(&tmp);

    // Scenario A (`K38` / `A20`): node-2 fails preflight -> node-1 preserved, node-3 ZERO dispatch!
    let n1 = tmp.path().join("serial-n1");
    let n2 = tmp.path().join("serial-n2");
    let n3 = tmp.path().join("serial-n3");
    let inv_a_path = tmp.path().join("fleet-serial-fail.toml");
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
    let inv_a = FleetInventory {
        schema_version: FLEET_INVENTORY_SCHEMA_V1.to_string(),
        audit_dir: Some(tmp.path().join("audits-a")),
        targets: vec![
            mk_target("node-1", n1.clone(), false, false),
            mk_target("node-2", n2.clone(), true, false),
            mk_target("node-3", n3.clone(), false, false),
        ],
    };
    fs::write(&inv_a_path, toml::to_string_pretty(&inv_a).unwrap()).unwrap();

    let rep_a = fleet_rollout_bundle(
        &inv_a_path,
        &[],
        "batch-k38-fail",
        &bundle,
        None,
        Some("ssh-operator"),
        5000,
        &SecretRedactor::new(),
    )
    .unwrap();
    assert!(!rep_a.all_succeeded);
    assert_eq!(rep_a.halted_at_target.as_deref(), Some("node-2"));
    assert_eq!(rep_a.targets[0].state, TargetRolloutState::Succeeded);
    assert_eq!(
        rep_a.targets[1].state,
        TargetRolloutState::FailedBeforeAccept
    );
    assert!(!rep_a.targets[2].dispatched);
    assert_eq!(
        rep_a.targets[2].state,
        TargetRolloutState::NotDispatchedDueToHalt
    );
    // node-1 preserved its installed service; node-3 was never touched!
    assert!(n1.join("etc/systemd/system/fleet-daemon.service").exists());
    assert!(!n3.exists());

    // Scenario B (`K38` + `K39` / `A17` / `A21` / `B13`):
    // node-b durably commits write, then response is lost / initiator session drops!
    let na = tmp.path().join("drop-na");
    let nb = tmp.path().join("drop-nb");
    let nc = tmp.path().join("drop-nc");
    let inv_b_path = tmp.path().join("fleet-serial-drop.toml");
    let inv_b = FleetInventory {
        schema_version: FLEET_INVENTORY_SCHEMA_V1.to_string(),
        audit_dir: Some(tmp.path().join("audits-b")),
        targets: vec![
            mk_target("node-a", na.clone(), false, false),
            mk_target("node-b", nb.clone(), false, true),
            mk_target("node-c", nc.clone(), false, false),
        ],
    };
    fs::write(&inv_b_path, toml::to_string_pretty(&inv_b).unwrap()).unwrap();

    let rep_b = fleet_rollout_bundle(
        &inv_b_path,
        &[],
        "batch-k39-drop",
        &bundle,
        None,
        Some("ssh-operator"),
        5000,
        &SecretRedactor::new(),
    )
    .unwrap();
    assert!(!rep_b.all_succeeded);
    assert_eq!(rep_b.halted_at_target.as_deref(), Some("node-b"));
    assert_eq!(
        rep_b.targets[1].state,
        TargetRolloutState::UnknownOutcomeQueryRequired
    );
    assert!(!rep_b.targets[2].dispatched);
    assert!(!nc.exists());

    // Reconnect to `node-b` (with response drop cleared) and query by original idempotency key (`batch-k39-drop:node-b`)!
    let inv_b_reconnected_path = tmp.path().join("fleet-serial-reconnected.toml");
    let inv_b_reconnected = FleetInventory {
        schema_version: FLEET_INVENTORY_SCHEMA_V1.to_string(),
        audit_dir: Some(tmp.path().join("audits-b")),
        targets: vec![mk_target("node-b", nb.clone(), false, false)],
    };
    fs::write(
        &inv_b_reconnected_path,
        toml::to_string_pretty(&inv_b_reconnected).unwrap(),
    )
    .unwrap();

    let lookup = fleet_query_operation(
        &inv_b_reconnected_path,
        "node-b",
        "batch-k39-drop:node-b",
        Some("ssh-operator"),
        5000,
        &SecretRedactor::new(),
    )
    .unwrap();
    assert!(lookup.found);
    let orig_op = lookup.operation.unwrap();
    assert_eq!(orig_op.idempotency_key, "batch-k39-drop:node-b");
    assert!(lookup.receipt.is_some());

    // Duplicate RPC request with the SAME `idempotency_key` returns `idempotent_replay = true` and ZERO second host mutation (`K39`)!
    let ep_nb = RpcEndpoint::new_with_backend(
        HostPaths::new(&nb),
        SyntheticHostBackend::default(),
        RpcServerConfig::default(),
        SecretRedactor::new(),
    );
    let dup_req = ApiRequest {
        schema_version: API_SCHEMA_V2.to_string(),
        request_id: "req-dup-replay".to_string(),
        idempotency_key: Some("batch-k39-drop:node-b".to_string()),
        target_identity: "*".to_string(),
        target_epoch: 0,
        principal: "ssh-operator".to_string(),
        capabilities: vec![Capability::Inspect, Capability::ApplyInstall],
        expected_generation: None,
        payload: RpcMethodPayload::InstallBundle {
            bundle_path: bundle,
            instance_id: None,
            data_verified_ready: false,
        },
    };
    let (dup_resp, _) = ep_nb.dispatch_request(dup_req);
    assert!(dup_resp.ok);
    let dup_out: RpcWriteOutcome = serde_json::from_value(dup_resp.data.unwrap()).unwrap();
    assert!(dup_out.idempotent_replay);
    assert_eq!(dup_out.operation.operation_id, orig_op.operation_id);

    let store_nb = StateStore::open_existing(&HostPaths::new(&nb).state_db_file()).unwrap();
    assert_eq!(store_nb.read_host_meta().unwrap().generation, 1);
    // Independent batch audit file AND per-host SQLite audit log both exist (`K40`)!
    assert!(PathBuf::from(&rep_b.audit_file_path).is_file());
    assert_eq!(store_nb.list_fleet_audits().unwrap().len(), 1);
}

#[test]
fn k41_and_k42_v01_to_v02_state_upgrade_rollback_legacy_client_guard_and_public_contract_hygiene() {
    let tmp = TempDir::new().unwrap();
    let host_root = tmp.path().join("v01-host");
    let cat_dir = tmp.path().join("v01-cat");

    // 1. Initialize a v0.1 (`state_schema = 1`) host with an adopted claim
    let backend = SyntheticHostBackend::default();
    let unit_path = host_root.join("etc/systemd/system/legacy-svc.service");
    fs::create_dir_all(unit_path.parent().unwrap()).unwrap();
    fs::write(
        &unit_path,
        "[Unit]\nDescription=Legacy v0.1 Service\n[Service]\nExecStart=/usr/bin/env true\n",
    )
    .unwrap();

    let svc = ManagementService::new_with_backend(
        HostPaths::new(&host_root),
        backend.clone(),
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
            dir: cat_dir.join("recipes/legacy-svc"),
            driver: DriverKind::Systemd,
        })
        .ok
    );
    let plan_out = svc.execute(ManagementCommand::AdoptPlan {
        catalog_dir: cat_dir,
        instance: Some("legacy-svc".to_string()),
    });
    assert!(plan_out.ok);
    let plan_json: serde_json::Value = serde_json::from_str(&plan_out.json_output).unwrap();
    let plan_id = plan_json["data"]["plan_id"].as_str().unwrap().to_string();
    assert!(
        svc.execute(ManagementCommand::Apply {
            plan_id,
            target_override: None,
        })
        .ok
    );

    let db_path = HostPaths::new(&host_root).state_db_file();
    let meta_v1 = StateStore::open_existing(&db_path)
        .unwrap()
        .read_host_meta()
        .unwrap();
    assert_eq!(meta_v1.state_schema, 1);
    assert_eq!(meta_v1.generation, 1);

    // 2. Upgrade state ledger `v0.1` (`state_schema = 1`) -> `v0.2` (`state_schema = 2`) with backup (`K41`)
    let backup_path = tmp.path().join("state-v01-backup.sqlite");
    let up_out = svc.execute(ManagementCommand::HostMigrateState {
        backup_path: backup_path.clone(),
        rollback: false,
    });
    assert!(up_out.ok, "migrate-state failed: {}", up_out.json_output);
    assert!(backup_path.is_file());

    let store_v2 = StateStore::open_existing(&db_path).unwrap();
    let meta_v2 = store_v2.read_host_meta().unwrap();
    assert_eq!(meta_v2.state_schema, 2);
    assert_eq!(meta_v2.generation, 1);
    assert_eq!(store_v2.list_instance_ids().unwrap(), vec!["legacy-svc"]);

    // 3. Old `keel.api.readonly.v0` client can STILL read on upgraded `v0.2` server, but CANNOT escalate to write (`K41`)!
    let ep_v2 = RpcEndpoint::new_with_backend(
        HostPaths::new(&host_root),
        backend,
        RpcServerConfig::default(),
        SecretRedactor::new(),
    );
    let legacy_read_req = ApiRequest {
        schema_version: API_READONLY_LEGACY_V0.to_string(),
        request_id: "req-v0-read".to_string(),
        idempotency_key: None,
        target_identity: "*".to_string(),
        target_epoch: 0,
        principal: "ssh-operator".to_string(),
        capabilities: vec![Capability::Inspect],
        expected_generation: None,
        payload: RpcMethodPayload::Inspect,
    };
    let (v0_read_resp, _) = ep_v2.dispatch_request(legacy_read_req);
    assert!(v0_read_resp.ok);

    let legacy_write_req = ApiRequest {
        schema_version: API_READONLY_LEGACY_V0.to_string(),
        request_id: "req-v0-escalate".to_string(),
        idempotency_key: Some("idem-v0-escalate".to_string()),
        target_identity: "*".to_string(),
        target_epoch: 0,
        principal: "ssh-operator".to_string(),
        capabilities: vec![Capability::Detach],
        expected_generation: None,
        payload: RpcMethodPayload::Detach {
            instance_id: "legacy-svc".to_string(),
        },
    };
    let (v0_write_resp, _) = ep_v2.dispatch_request(legacy_write_req);
    assert!(!v0_write_resp.ok);
    assert_eq!(
        v0_write_resp.error.unwrap().code,
        ErrorCode::UnsupportedVersion
    );

    // 4. Rollback rehearsal from backup restores `state_schema = 1` with all prior claims intact (`K41`)!
    drop(store_v2);
    let rb_out = svc.execute(ManagementCommand::HostMigrateState {
        backup_path,
        rollback: true,
    });
    assert!(rb_out.ok, "rollback failed: {}", rb_out.json_output);
    let store_rb = StateStore::open_existing(&db_path).unwrap();
    assert_eq!(store_rb.read_host_meta().unwrap().state_schema, 1);
    assert_eq!(store_rb.list_instance_ids().unwrap(), vec!["legacy-svc"]);

    // 5. K42: Verify v0.2.0 version and zero-CI catalog init hygiene
    assert_eq!(env!("CARGO_PKG_VERSION"), "0.2.0");
    let fresh_user_cat = tmp.path().join("user-zero-ci-cat");
    assert!(
        svc.execute(ManagementCommand::CatalogInit {
            dir: fresh_user_cat.clone(),
            existing: false,
        })
        .ok
    );
    assert!(!fresh_user_cat.join(".github").exists());
}

#[test]
fn k40_concurrency_quota_and_simulated_vs_openssh_transport_labeling() {
    let tmp = TempDir::new().unwrap();
    let quota_root = tmp.path().join("quota-host");

    // `max_concurrent = 0` deterministically exercises the target-side concurrency quota denial (`HostLockBusy` exit=19)
    let ep_zero = RpcEndpoint::new_with_backend(
        HostPaths::new(&quota_root),
        SyntheticHostBackend::default(),
        RpcServerConfig {
            max_concurrent: 0,
            ..RpcServerConfig::default()
        },
        SecretRedactor::new(),
    );
    assert_eq!(ep_zero.serve_stdio(), ErrorCode::HostLockBusy.exit_code());

    // Verify `FleetTransportKind` explicitly distinguishes `SimulatedLocal` from `OpenSsh` in status & rollout records
    let sim_root = tmp.path().join("sim-host");
    let inv_path = tmp.path().join("fleet-k40.toml");
    let inv = FleetInventory {
        schema_version: FLEET_INVENTORY_SCHEMA_V1.to_string(),
        audit_dir: Some(tmp.path().join("audits-k40")),
        targets: vec![
            FleetTargetSpec {
                target_id: "sim-ep-1".to_string(),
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
                local_root: Some(sim_root),
                simulated_readonly_v0: false,
                simulated_allowed_capabilities: None,
                simulated_disconnect: false,
                simulated_drop_response_after_commit: false,
                simulated_fail_install: false,
            },
            FleetTargetSpec {
                target_id: "openssh-ep-unreachable".to_string(),
                transport: FleetTransportKind::OpenSsh,
                ssh_destination: Some("keelrpc@127.0.0.1".to_string()),
                ssh_port: Some(65530),
                ssh_identity_file: None,
                known_hosts_file: None,
                ssh_binary: Some(PathBuf::from("/nonexistent-ssh-binary-for-unit-test")),
                remote_command: None,
                authenticated_principal: Some("ssh-operator".to_string()),
                expected_host_id: None,
                expected_trust_epoch: None,
                local_root: None,
                simulated_readonly_v0: false,
                simulated_allowed_capabilities: None,
                simulated_disconnect: false,
                simulated_drop_response_after_commit: false,
                simulated_fail_install: false,
            },
        ],
    };
    fs::write(&inv_path, toml::to_string_pretty(&inv).unwrap()).unwrap();

    let rep = fleet_status(
        &inv_path,
        &[],
        Some("ssh-operator"),
        1000,
        &SecretRedactor::new(),
    )
    .unwrap();
    assert_eq!(rep.targets[0].transport, FleetTransportKind::SimulatedLocal);
    assert_eq!(rep.targets[0].status, FleetTargetStatus::Online);
    assert_eq!(rep.targets[1].transport, FleetTransportKind::OpenSsh);
    assert_eq!(rep.targets[1].status, FleetTargetStatus::Unknown);
}
