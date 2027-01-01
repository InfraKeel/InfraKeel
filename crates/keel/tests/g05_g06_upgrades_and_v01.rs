use std::collections::BTreeMap;
use std::fs;
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicUsize, Ordering},
};
use std::thread;

use chrono::Utc;
use keel::{ManagementCommand, ManagementService};
use keel_api::{ErrorCode, SecretRedactor};
use keel_core::{
    Capability, ChangeAxis, Claim, ClaimOrigin, DestroyAuthority, DriverKind, Observation,
    ObservationState, Operation, OperationStatus, ResourceKind, RollbackTier, TypedValue,
    compute_three_axis_diff,
};
use keel_host::{
    ExternalEffectStep, FaultPoint, HostPaths, StateStore, SyntheticHostBackend,
    UninstallRequestSpec, UpgradeSwitchSpec, execute_tracked_effect, execute_uninstall,
    execute_upgrade_with_compensation, verify_lock_interior_baseline,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

#[test]
fn k20_same_generation_concurrency_at_most_once_and_transient_tolerance_vs_true_drift() {
    let tmp = TempDir::new().unwrap();
    let host_root = tmp.path().join("host");
    let cat_dir = tmp.path().join("cat");
    fs::create_dir_all(host_root.join("etc/systemd/system")).unwrap();
    fs::write(
        host_root.join("etc/systemd/system/conc.service"),
        "[Service]\nExecStart=/usr/bin/true\n",
    )
    .unwrap();

    let svc = ManagementService::new_with_backend(
        HostPaths::new(&host_root),
        SyntheticHostBackend::default(),
        "operator".to_string(),
        SecretRedactor::new(),
    );
    svc.execute(ManagementCommand::CatalogInit {
        dir: cat_dir.clone(),
        existing: false,
    });
    svc.execute(ManagementCommand::RecipeInit {
        dir: cat_dir.join("recipes/conc"),
        driver: DriverKind::Systemd,
    });

    let plan_out = svc.execute(ManagementCommand::AdoptPlan {
        catalog_dir: cat_dir,
        instance: None,
    });
    let plan_json: serde_json::Value = serde_json::from_str(&plan_out.json_output).unwrap();
    let plan_id = plan_json["data"]["plan_id"].as_str().unwrap().to_string();

    // Two concurrent threads race to apply the exact same generation-0 plan with distinct idempotency keys (A16 / K20)
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for idx in 0..2 {
        let b = Arc::clone(&barrier);
        let root_c = host_root.clone();
        let pid_c = plan_id.clone();
        handles.push(thread::spawn(move || {
            let mut s = ManagementService::new_with_backend(
                HostPaths::new(root_c),
                SyntheticHostBackend::default(),
                "operator".to_string(),
                SecretRedactor::new(),
            );
            s.idempotency_key = Some(format!("race-key-{idx}"));
            b.wait();
            s.execute(ManagementCommand::Apply {
                plan_id: pid_c,
                target_override: None,
            })
        }));
    }

    let r1 = handles.remove(0).join().unwrap();
    let r2 = handles.remove(0).join().unwrap();
    let successes = [r1.ok, r2.ok].into_iter().filter(|ok| *ok).count();
    assert_eq!(
        successes, 1,
        "at most one concurrent writer may commit same generation"
    );

    let insp = svc.execute(ManagementCommand::Inspect);
    let insp_val: serde_json::Value = serde_json::from_str(&insp.json_output).unwrap();
    assert_eq!(insp_val["data"]["host"]["generation"], 1);

    // Transient log growth / timestamp change must NOT invalidate baseline fingerprint (A08 / K20)
    let mut obs_base = Observation {
        target_id: "conc.service".to_string(),
        kind: ResourceKind::SystemdUnit,
        state: ObservationState::Present,
        observed_at_utc: Utc::now(),
        invariant_digest: Some("sha256-fixed".to_string()),
        uid_gid_mode: Some((0, 0, 0o644)),
        active_state: Some("active".to_string()),
        sub_state: Some("running".to_string()),
        pid: Some(1001),
        started_at: Some("2027-01-01T18:00:00Z".to_string()),
        probe_passed: Some(true),
        transient_notes: BTreeMap::from([("log_bytes".to_string(), "1024".to_string())]),
        details: BTreeMap::new(),
    };
    let fp = obs_base.stability_fingerprint();

    obs_base.observed_at_utc = Utc::now() + chrono::Duration::seconds(120);
    obs_base
        .transient_notes
        .insert("log_bytes".to_string(), "9999999".to_string());
    assert!(verify_lock_interior_baseline(&fp, &obs_base, &SecretRedactor::new()).is_ok());

    // True config/image digest drift MUST fail with ConflictOrDrift (A07 / K20)
    obs_base.invariant_digest = Some("sha256-drifted".to_string());
    let drift_err =
        verify_lock_interior_baseline(&fp, &obs_base, &SecretRedactor::new()).unwrap_err();
    assert_eq!(drift_err.code, ErrorCode::ConflictOrDrift);
}

#[test]
fn k21_kill_before_and_after_external_effect_recovers_by_observing_without_duplicate_irreversible_exec()
 {
    let tmp = TempDir::new().unwrap();
    let redactor = SecretRedactor::new();

    // Case A: Killed BEFORE external effect -> live state still `v1`; recovery executes irreversible action once
    let store_a = StateStore::open_or_init(&tmp.path().join("a.db"), "host-a", 1).unwrap();
    let live_state_a = Arc::new(std::sync::Mutex::new("digest-v1".to_string()));
    let exec_count_a = Arc::new(AtomicUsize::new(0));
    let step = ExternalEffectStep {
        step_index: 0,
        target_resource: "db-migration".to_string(),
        irreversible: true,
        pre_digest: "digest-v1".to_string(),
        expected_post_digest: "digest-v2".to_string(),
    };
    let mut op_a = Operation {
        operation_id: "op-k21-a".to_string(),
        idempotency_key: "idem-k21-a".to_string(),
        plan_id: "plan-a".to_string(),
        host_id: "host-a".to_string(),
        trust_epoch: 1,
        principal: "operator".to_string(),
        accepted_at_utc: Utc::now(),
        finished_at_utc: None,
        status: OperationStatus::Accepted,
        before_generation: 0,
        after_generation: 0,
        step_records: Vec::new(),
    };
    store_a.upsert_operation(&op_a).unwrap();

    let st_c = Arc::clone(&live_state_a);
    let cnt_c = Arc::clone(&exec_count_a);
    let killed_pre = execute_tracked_effect(
        &store_a,
        &mut op_a,
        &step,
        Some(FaultPoint::BeforeExternalEffect(0)),
        || {
            cnt_c.fetch_add(1, Ordering::SeqCst);
            *st_c.lock().unwrap() = "digest-v2".to_string();
            Ok(())
        },
        || live_state_a.lock().unwrap().clone(),
        &redactor,
    );
    assert!(killed_pre.is_err());
    assert_eq!(exec_count_a.load(Ordering::SeqCst), 0);

    // Recovery runs without fault -> observes `digest-v1` and executes once
    let st_c2 = Arc::clone(&live_state_a);
    let cnt_c2 = Arc::clone(&exec_count_a);
    let rec_a = execute_tracked_effect(
        &store_a,
        &mut op_a,
        &step,
        None,
        || {
            cnt_c2.fetch_add(1, Ordering::SeqCst);
            *st_c2.lock().unwrap() = "digest-v2".to_string();
            Ok(())
        },
        || live_state_a.lock().unwrap().clone(),
        &redactor,
    )
    .unwrap();
    assert!(rec_a.executed);
    assert_eq!(exec_count_a.load(Ordering::SeqCst), 1);

    // Case B: Killed AFTER external effect already mutated host -> recovery observes `digest-v2` and NEVER re-executes!
    let store_b = StateStore::open_or_init(&tmp.path().join("b.db"), "host-b", 1).unwrap();
    let live_state_b = Arc::new(std::sync::Mutex::new("digest-v1".to_string()));
    let exec_count_b = Arc::new(AtomicUsize::new(0));
    let mut op_b = Operation {
        operation_id: "op-k21-b".to_string(),
        idempotency_key: "idem-k21-b".to_string(),
        plan_id: "plan-b".to_string(),
        host_id: "host-b".to_string(),
        trust_epoch: 1,
        principal: "operator".to_string(),
        accepted_at_utc: Utc::now(),
        finished_at_utc: None,
        status: OperationStatus::Accepted,
        before_generation: 0,
        after_generation: 0,
        step_records: Vec::new(),
    };
    store_b.upsert_operation(&op_b).unwrap();

    let st_b1 = Arc::clone(&live_state_b);
    let cnt_b1 = Arc::clone(&exec_count_b);
    let killed_post = execute_tracked_effect(
        &store_b,
        &mut op_b,
        &step,
        Some(FaultPoint::AfterExternalEffect(0)),
        || {
            cnt_b1.fetch_add(1, Ordering::SeqCst);
            *st_b1.lock().unwrap() = "digest-v2".to_string();
            Ok(())
        },
        || live_state_b.lock().unwrap().clone(),
        &redactor,
    );
    assert!(killed_post.is_err());
    assert_eq!(exec_count_b.load(Ordering::SeqCst), 1);

    // Recovery after kill -> observes `digest-v2` already live, finalizes ONLY, exec_count_b stays 1!
    let cnt_b2 = Arc::clone(&exec_count_b);
    let rec_b = execute_tracked_effect(
        &store_b,
        &mut op_b,
        &step,
        None,
        || {
            cnt_b2.fetch_add(1, Ordering::SeqCst);
            panic!("MUST NEVER RE-EXECUTE IRREVERSIBLE ACTION!");
        },
        || live_state_b.lock().unwrap().clone(),
        &redactor,
    )
    .unwrap();
    assert!(!rec_b.executed);
    assert_eq!(rec_b.outcome, "recovered_already_applied");
    assert_eq!(exec_count_b.load(Ordering::SeqCst), 1);
}

#[test]
fn k22_and_k23_post_switch_probe_failure_compensation_unresolved_and_forward_db_freeze() {
    let tmp = TempDir::new().unwrap();
    let redactor = SecretRedactor::new();

    // 1. K22 Reversible compensation succeeds and re-verifies old business probe
    let db1 = tmp.path().join("k22-ok.db");
    let lk1 = tmp.path().join("k22-ok.lock");
    let spec_rev = UpgradeSwitchSpec {
        instance_id: "web-app".to_string(),
        old_version: "1.0.0".to_string(),
        new_version: "1.2.0-bad".to_string(),
        rollback_tier: RollbackTier::Reversible,
        requires_db_forward_migration: false,
    };
    let res_comp = execute_upgrade_with_compensation(
        &db1,
        &lk1,
        &spec_rev,
        |_new_v| Ok(()),      // process starts fine ("running")
        |ver| ver == "1.0.0", // new version fails business probe; old version passes business probe!
        |_old_v| Ok(()),
        &redactor,
    )
    .unwrap();
    assert_eq!(res_comp.receipt.status, OperationStatus::Compensated);
    assert_eq!(res_comp.active_version_after, "1.0.0");
    assert!(!res_comp.host_frozen);

    // 2. K22 Reversible compensation fails -> recorded as `Unresolved` and host writes frozen
    let db2 = tmp.path().join("k22-unres.db");
    let lk2 = tmp.path().join("k22-unres.lock");
    let res_unres = execute_upgrade_with_compensation(
        &db2,
        &lk2,
        &spec_rev,
        |_new_v| Ok(()),
        |_ver| false,
        |_old_v| Err("rollback container failed".to_string()),
        &redactor,
    )
    .unwrap();
    assert_eq!(res_unres.receipt.status, OperationStatus::Unresolved);
    assert!(res_unres.host_frozen);

    // 3. K23 / A13 Forward DB migration failure -> NEVER restarts old image, freezes writes, reports recovery options!
    let db3 = tmp.path().join("k23-db.db");
    let lk3 = tmp.path().join("k23-db.lock");
    let spec_db = UpgradeSwitchSpec {
        instance_id: "casdoor-db-app".to_string(),
        old_version: "1.0.0".to_string(),
        new_version: "2.0.0".to_string(),
        rollback_tier: RollbackTier::GroupRestoreOnly,
        requires_db_forward_migration: true,
    };
    let old_image_invocations = AtomicUsize::new(0);
    let res_db = execute_upgrade_with_compensation(
        &db3,
        &lk3,
        &spec_db,
        |_new_v| Ok(()),
        |_ver| false, // post-migration business probe fails
        |_old_v| {
            old_image_invocations.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
        &redactor,
    )
    .unwrap();
    assert_eq!(old_image_invocations.load(Ordering::SeqCst), 0);
    assert!(!res_db.old_image_restarted_after_db_migration);
    assert_eq!(res_db.receipt.status, OperationStatus::Unresolved);
    assert!(res_db.host_frozen);
    assert!(!res_db.receipt.recovery_options.is_empty());

    // Subsequent write attempt while frozen must be rejected with ForwardMigrationFrozen
    let blocked_next = execute_upgrade_with_compensation(
        &db3,
        &lk3,
        &spec_db,
        |_| Ok(()),
        |_| true,
        |_| Ok(()),
        &redactor,
    )
    .unwrap_err();
    assert_eq!(blocked_next.code, ErrorCode::ForwardMigrationFrozen);
}

#[test]
fn k24_isolated_three_axis_diffs_and_derived_lock_rebuild_after_export_failure() {
    let p_base = BTreeMap::from([("port".to_string(), TypedValue::Int(8080))]);
    let p_mod = BTreeMap::from([("port".to_string(), TypedValue::Int(9090))]);

    let d_app = compute_three_axis_diff(
        "svc",
        "1.0.0",
        "1.1.0",
        "rec-sha-1",
        "rec-sha-1",
        &p_base,
        &p_base,
        RollbackTier::Reversible,
    );
    assert_eq!(d_app.changed_axes, vec![ChangeAxis::AppVersion]);

    let d_rec = compute_three_axis_diff(
        "svc",
        "1.0.0",
        "1.0.0",
        "rec-sha-1",
        "rec-sha-2",
        &p_base,
        &p_base,
        RollbackTier::Reversible,
    );
    assert_eq!(d_rec.changed_axes, vec![ChangeAxis::RecipeSpec]);

    let d_param = compute_three_axis_diff(
        "svc",
        "1.0.0",
        "1.0.0",
        "rec-sha-1",
        "rec-sha-1",
        &p_base,
        &p_mod,
        RollbackTier::Reversible,
    );
    assert_eq!(d_param.changed_axes, vec![ChangeAxis::InstanceParams]);

    // Export failure (`DiskFullOnExport` / A14) leaves SQLite committed and `HostRebuildLock` regenerates `host.lock`
    let tmp = TempDir::new().unwrap();
    let host_root = tmp.path().join("host");
    let cat_dir = tmp.path().join("cat");
    fs::create_dir_all(host_root.join("etc/systemd/system")).unwrap();
    fs::write(
        host_root.join("etc/systemd/system/lock-svc.service"),
        "[Service]\nExecStart=/usr/bin/true\n",
    )
    .unwrap();

    let mut backend = SyntheticHostBackend::default();
    backend.injected_faults.insert(FaultPoint::DiskFullOnExport);
    let svc = ManagementService::new_with_backend(
        HostPaths::new(&host_root),
        backend,
        "operator".to_string(),
        SecretRedactor::new(),
    );
    svc.execute(ManagementCommand::CatalogInit {
        dir: cat_dir.clone(),
        existing: false,
    });
    svc.execute(ManagementCommand::RecipeInit {
        dir: cat_dir.join("recipes/lock-svc"),
        driver: DriverKind::Systemd,
    });
    let plan_out = svc.execute(ManagementCommand::AdoptPlan {
        catalog_dir: cat_dir,
        instance: None,
    });
    let plan_id = serde_json::from_str::<serde_json::Value>(&plan_out.json_output).unwrap()["data"]
        ["plan_id"]
        .as_str()
        .unwrap()
        .to_string();

    let apply_out = svc.execute(ManagementCommand::Apply {
        plan_id,
        target_override: None,
    });
    assert!(apply_out.ok);
    assert!(!host_root.join("var/lib/keel/host.lock").exists());

    let ver_before = svc.execute(ManagementCommand::Verify);
    let vb_json: serde_json::Value = serde_json::from_str(&ver_before.json_output).unwrap();
    assert_eq!(vb_json["data"]["derived_lock_valid"], false);

    let rebuild = svc.execute(ManagementCommand::HostRebuildLock);
    assert!(rebuild.ok);
    assert!(host_root.join("var/lib/keel/host.lock").is_file());

    let ver_after = svc.execute(ManagementCommand::Verify);
    let va_json: serde_json::Value = serde_json::from_str(&ver_after.json_output).unwrap();
    assert_eq!(va_json["data"]["derived_lock_valid"], true);
    assert_eq!(va_json["data"]["healthy"], true);
}

#[test]
fn k25_five_uninstall_classes_and_explicit_purge_scope_audit() {
    let tmp = TempDir::new().unwrap();
    let redactor = SecretRedactor::new();

    let make_managed_file = |name: &str, body: &[u8]| {
        let p = tmp.path().join(name);
        fs::write(&p, body).unwrap();
        let mut h = Sha256::new();
        h.update(body);
        (p, hex::encode(h.finalize()))
    };

    // 1. Inherited claim -> DestroyDenied
    let (f_inh, d_inh) = make_managed_file("inh.service", b"[Service]\n");
    let inh_spec = UninstallRequestSpec {
        instance_id: "inh-app".to_string(),
        claim: Claim::new_inherited("cl-inh", "inh-app", "inh.service", 1),
        destroy_authority: DestroyAuthority::Denied,
        granted_capabilities: vec![Capability::Uninstall],
        shared_ref_count: 1,
        managed_files: vec![(f_inh.clone(), d_inh)],
        persistent_data_paths: Vec::new(),
        purge_requested: false,
    };
    assert_eq!(
        execute_uninstall(&inh_spec, &redactor).unwrap_err().code,
        ErrorCode::DestroyDenied
    );
    assert!(f_inh.exists());

    // 2. Shared resource (`shared_ref_count = 2`) -> DestroyDenied
    let managed_claim = Claim {
        claim_id: "cl-mgd".to_string(),
        instance_id: "mgd-app".to_string(),
        resource_id: "mgd.service".to_string(),
        origin: ClaimOrigin::ManagedCreated,
        creation_proof: Some("proof-op-001".to_string()),
        destroy_permitted: true,
        claimed_at_utc: Utc::now(),
        generation: 1,
    };
    let (f_shr, d_shr) = make_managed_file("shared.conf", b"include auth;");
    let shr_spec = UninstallRequestSpec {
        instance_id: "mgd-app".to_string(),
        claim: managed_claim.clone(),
        destroy_authority: DestroyAuthority::CreationVerifiedOnly,
        granted_capabilities: vec![Capability::Uninstall],
        shared_ref_count: 2,
        managed_files: vec![(f_shr.clone(), d_shr)],
        persistent_data_paths: Vec::new(),
        purge_requested: false,
    };
    assert_eq!(
        execute_uninstall(&shr_spec, &redactor).unwrap_err().code,
        ErrorCode::DestroyDenied
    );
    assert!(f_shr.exists());

    // 3. Modified after creation (drifted) -> ConflictOrDrift, file untouched
    let (f_drf, d_drf) = make_managed_file("drifted.service", b"original");
    fs::write(&f_drf, b"operator-edited").unwrap();
    let drf_spec = UninstallRequestSpec {
        instance_id: "mgd-app".to_string(),
        claim: managed_claim.clone(),
        destroy_authority: DestroyAuthority::CreationVerifiedOnly,
        granted_capabilities: vec![Capability::Uninstall],
        shared_ref_count: 1,
        managed_files: vec![(f_drf.clone(), d_drf)],
        persistent_data_paths: Vec::new(),
        purge_requested: false,
    };
    assert_eq!(
        execute_uninstall(&drf_spec, &redactor).unwrap_err().code,
        ErrorCode::ConflictOrDrift
    );
    assert!(f_drf.exists());

    // 4. Managed uninstall without `--purge` removes unit file and PRESERVES persistent data
    let (f_clean, d_clean) = make_managed_file("clean.service", b"managed-unit");
    let data_dir = tmp.path().join("persistent-data");
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(data_dir.join("db.sqlite"), b"1234567890").unwrap();

    let clean_spec = UninstallRequestSpec {
        instance_id: "mgd-app".to_string(),
        claim: managed_claim.clone(),
        destroy_authority: DestroyAuthority::CreationVerifiedOnly,
        granted_capabilities: vec![Capability::Uninstall],
        shared_ref_count: 1,
        managed_files: vec![(f_clean.clone(), d_clean)],
        persistent_data_paths: vec![data_dir.clone()],
        purge_requested: false,
    };
    let rep_no_purge = execute_uninstall(&clean_spec, &redactor).unwrap();
    assert!(!f_clean.exists());
    assert!(data_dir.join("db.sqlite").is_file());
    assert_eq!(rep_no_purge.preserved_persistent_paths.len(), 1);

    // 5. `--purge` denied without `PurgeData` capability & `ExplicitPurgeApproved`, then succeeds when explicitly authorized
    let (f_p1, d_p1) = make_managed_file("purge1.service", b"unit");
    let unauthorized_purge = UninstallRequestSpec {
        instance_id: "mgd-app".to_string(),
        claim: managed_claim.clone(),
        destroy_authority: DestroyAuthority::CreationVerifiedOnly,
        granted_capabilities: vec![Capability::Uninstall],
        shared_ref_count: 1,
        managed_files: vec![(f_p1.clone(), d_p1.clone())],
        persistent_data_paths: vec![data_dir.clone()],
        purge_requested: true,
    };
    assert_eq!(
        execute_uninstall(&unauthorized_purge, &redactor)
            .unwrap_err()
            .code,
        ErrorCode::DestroyDenied
    );
    assert!(f_p1.exists());
    assert!(data_dir.exists());

    let authorized_purge = UninstallRequestSpec {
        instance_id: "mgd-app".to_string(),
        claim: managed_claim,
        destroy_authority: DestroyAuthority::ExplicitPurgeApproved,
        granted_capabilities: vec![Capability::Uninstall, Capability::PurgeData],
        shared_ref_count: 1,
        managed_files: vec![(f_p1.clone(), d_p1)],
        persistent_data_paths: vec![data_dir.clone()],
        purge_requested: true,
    };
    let rep_purged = execute_uninstall(&authorized_purge, &redactor).unwrap();
    assert!(!f_p1.exists());
    assert!(!data_dir.exists());
    assert_eq!(rep_purged.purged_persistent_items[0].bytes, 10);
}

#[test]
fn k27_and_k28_offline_local_state_operations_and_optional_binary_graceful_degradation() {
    let tmp = TempDir::new().unwrap();
    let host_root = tmp.path().join("airgapped-host");
    fs::create_dir_all(&host_root).unwrap();

    // Simulate clean minimal Ubuntu host where optional `docker` and `nginx` binaries are absent (`K28`)
    let mut backend = SyntheticHostBackend::default();
    backend
        .optional_binaries
        .insert("docker".to_string(), false);
    backend.optional_binaries.insert("nginx".to_string(), false);

    let svc = ManagementService::new_with_backend(
        HostPaths::new(&host_root),
        backend,
        "local-admin".to_string(),
        SecretRedactor::new(),
    );

    // Works completely offline without upstream repo or dev directory (`K27`) and reports optional binary availability (`K28`)
    let insp = svc.execute(ManagementCommand::Inspect);
    assert!(insp.ok);
    let val: serde_json::Value = serde_json::from_str(&insp.json_output).unwrap();
    assert_eq!(
        val["data"]["optional_capabilities_available"]["docker"],
        false
    );
    assert_eq!(
        val["data"]["optional_capabilities_available"]["nginx"],
        false
    );
    assert_eq!(
        val["data"]["optional_capabilities_available"]["systemctl"],
        true
    );

    let ver = svc.execute(ManagementCommand::Verify);
    assert!(ver.ok);
    let hist = svc.execute(ManagementCommand::History);
    assert!(hist.ok);
}
