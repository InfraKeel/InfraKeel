use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;

use keel::{ManagementCommand, ManagementService};
use keel_api::{AcceptanceState, ErrorCode, SecretRedactor};
use keel_core::{
    Claim, DriverKind, ExecutionScope, HealthProbeKind, HealthProbeSpec, ObservationState,
    Resource, ResourceKind, ResourceWriteMode, RollbackTier, TypedValue, compute_three_axis_diff,
    model::verify_resource_exclusivity,
};
use keel_host::{
    AptDriver, BoundedCommandSpec, ComposeDriver, ComposeProjectSpec, FaultPoint, HostPaths,
    NginxDriver, ProbeRunner, SyntheticHostBackend, SystemdDriver, run_bounded_command,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

#[test]
fn k10_five_observation_states_distinct_and_non_healthy() {
    let tmp = TempDir::new().unwrap();
    let paths = HostPaths::new(tmp.path());
    let redactor = SecretRedactor::new();

    // 1. Missing compose file -> Missing ("missing_file")
    let spec_missing_file = ComposeProjectSpec {
        project_name: "proj-a".to_string(),
        working_dir: tmp.path().to_path_buf(),
        compose_files: vec![tmp.path().join("nonexistent-compose.yaml")],
        profiles: Vec::new(),
        env_file_ref: None,
        component_digests: BTreeMap::new(),
    };
    let obs1 =
        ComposeDriver::observe_project(&spec_missing_file, false, &BTreeMap::new(), &redactor);
    assert_eq!(obs1.state, ObservationState::Missing);
    assert_eq!(
        obs1.details.get("reason").map(String::as_str),
        Some("missing_file")
    );
    assert!(!obs1.is_healthy());

    // 2. No unit instance -> Missing ("no_instance")
    let insp2 = SystemdDriver::observe_unit(
        &paths,
        "absent.service",
        Some(ExecutionScope::System),
        None,
        false,
        &redactor,
    );
    assert_eq!(insp2.observation.state, ObservationState::Missing);
    assert_eq!(
        insp2.observation.details.get("reason").map(String::as_str),
        Some("no_instance")
    );
    assert!(!insp2.observation.is_healthy());

    // 3. Docker query failure (unreachable/missing docker binary in isolated temp dir) -> Unavailable
    let compose_file = tmp.path().join("compose.yaml");
    fs::write(&compose_file, "services:\n  app:\n    image: scratch\n").unwrap();
    let spec_live_fail = ComposeProjectSpec {
        project_name: "proj-unavail-unique-999".to_string(),
        working_dir: tmp.path().to_path_buf(),
        compose_files: vec![compose_file.clone()],
        profiles: Vec::new(),
        env_file_ref: None,
        component_digests: BTreeMap::new(),
    };
    let obs3 = ComposeDriver::observe_project(&spec_live_fail, true, &BTreeMap::new(), &redactor);
    // Either Docker daemon isn't running/accessible (`Unavailable` / `Unauthorized`) OR 0 containers exist (`Missing` / `no_instance`) — never healthy!
    assert!(
        matches!(
            obs3.state,
            ObservationState::Unavailable
                | ObservationState::Unauthorized
                | ObservationState::Missing
        ),
        "unexpected state: {:?}",
        obs3.state
    );
    assert!(!obs3.is_healthy());

    // 4. Duplicate project identity -> Ambiguous ("duplicate_identity")
    let mut dup_map: BTreeMap<String, BTreeSet<PathBuf>> = BTreeMap::new();
    dup_map.insert(
        "dup-proj".to_string(),
        [tmp.path().join("dir1"), tmp.path().join("dir2")]
            .into_iter()
            .collect(),
    );
    let spec_dup = ComposeProjectSpec {
        project_name: "dup-proj".to_string(),
        working_dir: tmp.path().join("dir1"),
        compose_files: vec![compose_file],
        profiles: Vec::new(),
        env_file_ref: None,
        component_digests: BTreeMap::new(),
    };
    let obs4 = ComposeDriver::observe_project(&spec_dup, false, &dup_map, &redactor);
    assert_eq!(obs4.state, ObservationState::Ambiguous);
    assert_eq!(
        obs4.details.get("reason").map(String::as_str),
        Some("duplicate_identity")
    );
    assert!(!obs4.is_healthy());

    // 5. Permission denied (tested via chmod 0000 when running as non-root Unix user)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sys_dir = tmp.path().join("etc/systemd/system");
        fs::create_dir_all(&sys_dir).unwrap();
        let locked_unit = sys_dir.join("locked.service");
        fs::write(&locked_unit, "[Service]\nExecStart=/bin/true\n").unwrap();
        fs::set_permissions(&locked_unit, fs::Permissions::from_mode(0o000)).unwrap();

        if fs::read(&locked_unit).is_err() {
            let insp_perm = SystemdDriver::observe_unit(
                &paths,
                "locked.service",
                Some(ExecutionScope::System),
                None,
                false,
                &redactor,
            );
            assert_eq!(insp_perm.observation.state, ObservationState::Unauthorized);
            assert_eq!(
                insp_perm
                    .observation
                    .details
                    .get("reason")
                    .map(String::as_str),
                Some("permission_denied")
            );
            assert!(!insp_perm.observation.is_healthy());
        }
        fs::set_permissions(&locked_unit, fs::Permissions::from_mode(0o644)).unwrap();
    }
}

#[test]
fn k11_and_k14_zero_mutation_adoption_and_zero_mutation_inherited_detach() {
    let tmp = TempDir::new().unwrap();
    let host_root = tmp.path().join("host");
    let cat_dir = tmp.path().join("cat");

    fs::create_dir_all(host_root.join("etc/systemd/system")).unwrap();
    fs::create_dir_all(host_root.join("srv/web-compose")).unwrap();

    let unit_path = host_root.join("etc/systemd/system/native-svc.service");
    let compose_path = host_root.join("srv/web-compose/compose.yaml");
    fs::write(
        &unit_path,
        "[Unit]\nDescription=Original Unmodified Native Unit\n[Service]\nExecStart=/usr/bin/python3 -m http.server 18080\n",
    )
    .unwrap();
    fs::write(
        &compose_path,
        "name: web-compose\nservices:\n  app:\n    image: registry.example.invalid/web@sha256:1111111111111111111111111111111111111111111111111111111111111111\n",
    )
    .unwrap();

    let digest_of = |p: &PathBuf| {
        let mut h = Sha256::new();
        h.update(fs::read(p).unwrap());
        hex::encode(h.finalize())
    };
    let unit_before = digest_of(&unit_path);
    let compose_before = digest_of(&compose_path);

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
        dir: cat_dir.join("recipes/native-svc"),
        driver: DriverKind::Systemd,
    });
    svc.execute(ManagementCommand::RecipeInit {
        dir: cat_dir.join("recipes/web-compose"),
        driver: DriverKind::Compose,
    });

    // Adopt both native & compose workloads
    let plan_out = svc.execute(ManagementCommand::AdoptPlan {
        catalog_dir: cat_dir,
        instance: None,
    });
    assert!(plan_out.ok, "adopt plan failed: {}", plan_out.json_output);
    let plan_json: serde_json::Value = serde_json::from_str(&plan_out.json_output).unwrap();
    let plan_id = plan_json["data"]["plan_id"].as_str().unwrap().to_string();

    let apply_out = svc.execute(ManagementCommand::Apply {
        plan_id,
        target_override: None,
    });
    assert!(apply_out.ok, "apply failed: {}", apply_out.json_output);

    // K11: Business file bytes MUST be 100% unchanged after adoption
    assert_eq!(digest_of(&unit_path), unit_before);
    assert_eq!(digest_of(&compose_path), compose_before);

    // K14: Inherited claim has destroy_permitted == false and fails verify_destroy_allowed
    let claim = Claim::new_inherited("cl-1", "native-svc", "workload:native-svc", 1);
    assert!(claim.verify_destroy_allowed(1).is_err());

    // Detaching inherited workloads deletes ZERO business files
    let det = svc.execute(ManagementCommand::Detach {
        instance_id: "native-svc".to_string(),
    });
    assert!(det.ok, "detach failed: {}", det.json_output);
    assert!(unit_path.is_file());
    assert_eq!(digest_of(&unit_path), unit_before);
}

#[test]
fn k12_crash_before_phase2_commit_preserves_prior_generation_and_never_reports_adopted() {
    let tmp = TempDir::new().unwrap();
    let host_root = tmp.path().join("host");
    let cat_dir = tmp.path().join("cat");

    fs::create_dir_all(host_root.join("etc/systemd/system")).unwrap();
    fs::write(
        host_root.join("etc/systemd/system/svc-a.service"),
        "[Service]\nExecStart=/usr/bin/true\n",
    )
    .unwrap();

    let mut backend = SyntheticHostBackend::default();
    backend
        .injected_faults
        .insert(FaultPoint::BeforePhase2Commit);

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
        dir: cat_dir.join("recipes/svc-a"),
        driver: DriverKind::Systemd,
    });

    let plan_out = svc.execute(ManagementCommand::AdoptPlan {
        catalog_dir: cat_dir,
        instance: None,
    });
    let plan_json: serde_json::Value = serde_json::from_str(&plan_out.json_output).unwrap();
    let plan_id = plan_json["data"]["plan_id"].as_str().unwrap().to_string();

    let interrupted = svc.execute(ManagementCommand::Apply {
        plan_id,
        target_override: None,
    });
    assert!(!interrupted.ok);
    assert_eq!(
        interrupted.error_code,
        Some(ErrorCode::AcceptedOutcomeUnresolved)
    );
    let err_val: serde_json::Value = serde_json::from_str(&interrupted.json_output).unwrap();
    assert_eq!(
        err_val["error"]["acceptance"],
        serde_json::to_value(AcceptanceState::AcceptedOutcomeUnknown).unwrap()
    );

    // Restart clean service without fault -> prior generation (0) is intact and `svc-a` is NOT reported as claimed!
    let recovered_svc = ManagementService::new_with_backend(
        HostPaths::new(&host_root),
        SyntheticHostBackend::default(),
        "operator".to_string(),
        SecretRedactor::new(),
    );
    let insp = recovered_svc.execute(ManagementCommand::Inspect);
    assert!(insp.ok);
    let insp_val: serde_json::Value = serde_json::from_str(&insp.json_output).unwrap();
    assert_eq!(insp_val["data"]["host"]["generation"], 0);
    assert_eq!(
        insp_val["data"]["claimed_instances"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn k13_rejects_physical_aliases_dual_enforce_and_active_legacy_writers() {
    // 1. Active external legacy writer blocks commit
    let r_ok = Resource {
        resource_id: "r1".to_string(),
        kind: ResourceKind::PhysicalFile,
        canonical_path: Some("/etc/nginx/sites-available/site.conf".to_string()),
        alias_paths: Vec::new(),
        owner_instance: Some("native-nginx".to_string()),
        mode: ResourceWriteMode::Enforce,
        shared: false,
    };
    assert!(
        verify_resource_exclusivity(
            std::slice::from_ref(&r_ok),
            &["legacy-jit.timer".to_string()]
        )
        .is_err()
    );

    // 2. Dual Enforce writers on same physical file blocked
    let r_dup = Resource {
        resource_id: "r2".to_string(),
        kind: ResourceKind::PhysicalFile,
        canonical_path: Some("/etc/nginx/sites-available/site.conf".to_string()),
        alias_paths: Vec::new(),
        owner_instance: Some("glance".to_string()),
        mode: ResourceWriteMode::Enforce,
        shared: true,
    };
    assert!(verify_resource_exclusivity(&[r_ok.clone(), r_dup], &[]).is_err());

    // 3. Single Enforce writer (`native-nginx`) + ConsumerRef (`glance`) succeeds cleanly!
    let r_consumer = Resource {
        resource_id: "r2-ref".to_string(),
        kind: ResourceKind::PhysicalFile,
        canonical_path: Some("/etc/nginx/sites-available/site.conf".to_string()),
        alias_paths: Vec::new(),
        owner_instance: Some("glance".to_string()),
        mode: ResourceWriteMode::ConsumerRef,
        shared: true,
    };
    assert!(verify_resource_exclusivity(&[r_ok, r_consumer], &[]).is_ok());

    // 4. Multiple alias paths mapped to same physical file under Enforce rejected
    let r_alias = Resource {
        resource_id: "r3".to_string(),
        kind: ResourceKind::PhysicalFile,
        canonical_path: Some("/etc/nginx/sites-available/site.conf".to_string()),
        alias_paths: vec![
            "/etc/nginx/sites-available/site.conf".to_string(),
            "/etc/nginx/sites-enabled/site.conf".to_string(),
        ],
        owner_instance: Some("native-nginx".to_string()),
        mode: ResourceWriteMode::Enforce,
        shared: false,
    };
    assert!(verify_resource_exclusivity(&[r_alias], &[]).is_err());
}

#[test]
fn k15_systemd_scope_disambiguation_socket_activation_disabled_and_timers() {
    let tmp = TempDir::new().unwrap();
    let paths = HostPaths::new(tmp.path());
    let redactor = SecretRedactor::new();

    // Create same-named `agent.service` in both system and user `alice` scopes
    fs::create_dir_all(tmp.path().join("etc/systemd/system")).unwrap();
    fs::create_dir_all(tmp.path().join("home/alice/.config/systemd/user")).unwrap();
    fs::write(
        tmp.path().join("etc/systemd/system/agent.service"),
        "[Service]\nExecStart=/usr/bin/true\n",
    )
    .unwrap();
    fs::write(
        tmp.path()
            .join("home/alice/.config/systemd/user/agent.service"),
        "[Service]\nExecStart=/usr/bin/false\n",
    )
    .unwrap();

    // Unscoped query detects ambiguity (B02 / K15)
    let ambig = SystemdDriver::observe_unit(&paths, "agent.service", None, None, false, &redactor);
    assert_eq!(ambig.observation.state, ObservationState::Ambiguous);

    // Explicit System vs User scope resolves each distinctly
    let sys_u = SystemdDriver::observe_unit(
        &paths,
        "agent.service",
        Some(ExecutionScope::System),
        None,
        false,
        &redactor,
    );
    let usr_u = SystemdDriver::observe_unit(
        &paths,
        "agent.service",
        Some(ExecutionScope::User),
        Some("alice"),
        false,
        &redactor,
    );
    assert_eq!(sys_u.observation.state, ObservationState::Present);
    assert_eq!(usr_u.observation.state, ObservationState::Present);
    assert_ne!(
        sys_u.observation.invariant_digest,
        usr_u.observation.invariant_digest
    );

    // Socket activation: `cockpit.socket` active while `cockpit.service` inactive -> `socket-waiting` & healthy!
    fs::write(
        tmp.path().join("etc/systemd/system/cockpit.socket"),
        "[Socket]\nListenStream=127.0.0.1:9090\n",
    )
    .unwrap();
    fs::write(
        tmp.path().join("etc/systemd/system/cockpit.service"),
        "[Service]\nExecStart=/usr/sbin/cockpit-ws\n",
    )
    .unwrap();
    fs::create_dir_all(tmp.path().join("run/keel-sim/systemd")).unwrap();
    fs::write(
        tmp.path().join("run/keel-sim/systemd/cockpit.socket.state"),
        "ActiveState=active\nSubState=listening\n",
    )
    .unwrap();
    fs::write(
        tmp.path()
            .join("run/keel-sim/systemd/cockpit.service.state"),
        "ActiveState=inactive\nSubState=dead\n",
    )
    .unwrap();

    let sock_svc = SystemdDriver::observe_unit(
        &paths,
        "cockpit.service",
        Some(ExecutionScope::System),
        None,
        false,
        &redactor,
    );
    assert_eq!(
        sock_svc.observation.active_state.as_deref(),
        Some("socket-waiting")
    );
    assert!(sock_svc.observation.is_healthy());

    // Disabled unit without socket -> Present, not healthy, distinct from Missing
    fs::write(
        tmp.path().join("etc/systemd/system/disabled-app.service"),
        "[Service]\nExecStart=/usr/bin/true\n",
    )
    .unwrap();
    fs::write(
        tmp.path()
            .join("run/keel-sim/systemd/disabled-app.service.state"),
        "ActiveState=inactive\nSubState=dead\nUnitFileState=disabled\n",
    )
    .unwrap();
    let dis = SystemdDriver::observe_unit(
        &paths,
        "disabled-app.service",
        Some(ExecutionScope::System),
        None,
        false,
        &redactor,
    );
    assert_eq!(dis.observation.state, ObservationState::Present);
    assert!(!dis.observation.is_healthy());

    // Timer triggers resolution
    fs::write(
        tmp.path().join("etc/systemd/system/collect.timer"),
        "[Timer]\nOnCalendar=hourly\nUnit=collect-worker.service\n",
    )
    .unwrap();
    let tmr = SystemdDriver::observe_unit(
        &paths,
        "collect.timer",
        Some(ExecutionScope::System),
        None,
        false,
        &redactor,
    );
    assert_eq!(tmr.triggers_unit.as_deref(), Some("collect-worker.service"));
}

#[test]
fn k16_and_k17_compose_ordering_and_apt_preflight_rollback_guard() {
    let spec = ComposeProjectSpec {
        project_name: "pinned-proj".to_string(),
        working_dir: PathBuf::from("/opt/apps/multi"),
        compose_files: vec![
            PathBuf::from("/opt/apps/multi/compose.yaml"),
            PathBuf::from("/opt/apps/multi/compose.reader.yaml"),
        ],
        profiles: vec!["collector".to_string()],
        env_file_ref: Some(PathBuf::from("/etc/keel/secrets/app.env")),
        component_digests: BTreeMap::new(),
    };
    let single_args = spec.single_component_update_args("reader");
    assert_eq!(
        single_args,
        vec![
            "compose",
            "--project-name",
            "pinned-proj",
            "--project-directory",
            "/opt/apps/multi",
            "-f",
            "/opt/apps/multi/compose.yaml",
            "-f",
            "/opt/apps/multi/compose.reader.yaml",
            "--profile",
            "collector",
            "--env-file",
            "/etc/keel/secrets/app.env",
            "up",
            "-d",
            "--no-deps",
            "reader"
        ]
    );

    // K17 case A: Both 1.1.0 and old 1.0.0 available in repo, zero unplanned removals -> rollback promised
    let policy_both = r#"synthetic-agent:
  Installed: 1.0.0
  Candidate: 1.1.0
  Version table:
     1.1.0 500
        500 file:/var/local/keel-apt-repo ./ Packages
 *** 1.0.0 500
        500 file:/var/local/keel-apt-repo ./ Packages
        100 /var/lib/dpkg/status
"#;
    let sim_clean = "Inst synthetic-agent [1.0.0] (1.1.0 local [amd64])\nConf synthetic-agent (1.1.0 local [amd64])\n";
    let rep_ok = AptDriver::analyze_policy_and_simulation(
        "synthetic-agent",
        "amd64",
        "1.1.0",
        policy_both,
        sim_clean,
        &[],
    )
    .unwrap();
    assert!(rep_ok.automatic_rollback_promised);
    assert!(AptDriver::verify_rollback_promise(&rep_ok).is_ok());

    // K17 case B: Unplanned package removal detected -> refuses automatic rollback promise
    let sim_remv =
        "Remv essential-neighbor [2.0]\nInst synthetic-agent [1.0.0] (1.1.0 local [amd64])\n";
    let rep_remv = AptDriver::analyze_policy_and_simulation(
        "synthetic-agent",
        "amd64",
        "1.1.0",
        policy_both,
        sim_remv,
        &[],
    )
    .unwrap();
    assert!(!rep_remv.automatic_rollback_promised);
    assert!(AptDriver::verify_rollback_promise(&rep_remv).is_err());

    // K17 case C: Old installed version 1.0.0 only in `/var/lib/dpkg/status` (gone from repo) -> refuses automatic rollback
    let policy_no_old = r#"synthetic-agent:
  Installed: 1.0.0
  Candidate: 1.1.0
  Version table:
     1.1.0 500
        500 file:/var/local/keel-apt-repo ./ Packages
 *** 1.0.0 100
        100 /var/lib/dpkg/status
"#;
    let rep_no_old = AptDriver::analyze_policy_and_simulation(
        "synthetic-agent",
        "amd64",
        "1.1.0",
        policy_no_old,
        sim_clean,
        &[],
    )
    .unwrap();
    assert!(!rep_no_old.rollback_package_available);
    assert!(AptDriver::verify_rollback_promise(&rep_no_old).is_err());
}

#[test]
fn k18_nginx_shared_include_and_cert_fingerprint_without_touching_private_keys() {
    let tmp = TempDir::new().unwrap();
    let paths = HostPaths::new(tmp.path());

    let nginx_dir = tmp.path().join("etc/nginx");
    fs::create_dir_all(nginx_dir.join("sites-available")).unwrap();
    fs::create_dir_all(nginx_dir.join("sites-enabled")).unwrap();
    fs::create_dir_all(nginx_dir.join("snippets")).unwrap();
    fs::create_dir_all(tmp.path().join("etc/letsencrypt/live/synth")).unwrap();

    fs::write(
        nginx_dir.join("nginx.conf"),
        "events {}\nhttp {\n    include /etc/nginx/sites-enabled/*;\n}\n",
    )
    .unwrap();
    fs::write(
        nginx_dir.join("snippets/shared-auth.conf"),
        "auth_request /oauth2/auth;\n",
    )
    .unwrap();

    let cert_file = tmp.path().join("etc/letsencrypt/live/synth/fullchain.pem");
    let key_file = tmp.path().join("etc/letsencrypt/live/synth/privkey.pem");
    fs::write(&cert_file, "PUBLIC_SYNTH_CERT_DATA").unwrap();
    fs::write(&key_file, "KEEL_SECRET_CANARY_PRIVKEY_NEVER_READ").unwrap();

    let site_a = nginx_dir.join("sites-available/alpha.conf");
    let site_b = nginx_dir.join("sites-available/beta.conf");
    let body_a = "server {\n    server_name alpha.example.invalid;\n    include /etc/nginx/snippets/shared-auth.conf;\n    ssl_certificate /etc/letsencrypt/live/synth/fullchain.pem;\n    ssl_certificate_key /etc/letsencrypt/live/synth/privkey.pem;\n    proxy_pass http://127.0.0.1:18080;\n}\n";
    let body_b = "server {\n    server_name beta.example.invalid;\n    include /etc/nginx/snippets/shared-auth.conf;\n    ssl_certificate /etc/letsencrypt/live/synth/fullchain.pem;\n    ssl_certificate_key /etc/letsencrypt/live/synth/privkey.pem;\n    proxy_pass http://127.0.0.1:18081;\n}\n";
    fs::write(&site_a, body_a).unwrap();
    fs::write(&site_b, body_b).unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&site_a, nginx_dir.join("sites-enabled/alpha.conf")).unwrap();
        std::os::unix::fs::symlink(&site_b, nginx_dir.join("sites-enabled/beta.conf")).unwrap();
    }
    #[cfg(not(unix))]
    {
        fs::copy(&site_a, nginx_dir.join("sites-enabled/alpha.conf")).unwrap();
        fs::copy(&site_b, nginx_dir.join("sites-enabled/beta.conf")).unwrap();
    }

    let topo = NginxDriver::inspect_topology(&paths).unwrap();
    assert_eq!(topo.sites.len(), 2);
    let consumers = topo
        .shared_include_consumers
        .get("/etc/nginx/snippets/shared-auth.conf")
        .unwrap();
    assert_eq!(consumers.len(), 2);

    let serialized = serde_json::to_string(&topo).unwrap();
    assert!(!serialized.contains("KEEL_SECRET_CANARY_PRIVKEY_NEVER_READ"));
    assert!(!serialized.contains("privkey.pem"));
    assert!(!topo.sites[0].certificate_sha256.is_empty());
}

#[test]
fn k19_and_k24_probes_redacted_bounded_exec_and_three_axis_diff() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 256];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                );
            }
        }
    });

    let tmp = TempDir::new().unwrap();
    let paths = HostPaths::new(tmp.path());
    let redactor = SecretRedactor::new();

    let tcp_probe = HealthProbeSpec {
        id: "tcp-check".to_string(),
        kind: HealthProbeKind::Tcp,
        target: addr.to_string(),
        timeout_secs: 3,
        expected_status: None,
    };
    assert!(ProbeRunner::evaluate_probe(&paths, &tcp_probe, false, &redactor).passed);

    let http_probe = HealthProbeSpec {
        id: "http-check".to_string(),
        kind: HealthProbeKind::Http,
        target: format!("http://{addr}/healthz"),
        timeout_secs: 3,
        expected_status: Some(200),
    };
    assert!(ProbeRunner::evaluate_probe(&paths, &http_probe, false, &redactor).passed);
    let _ = server.join();

    // K24 three-axis diff isolation
    let mut p1 = BTreeMap::new();
    p1.insert("port".to_string(), TypedValue::Int(8080));
    let mut p2 = BTreeMap::new();
    p2.insert("port".to_string(), TypedValue::Int(8081));

    let no_drift = compute_three_axis_diff(
        "app",
        "1.0.0",
        "1.0.0",
        "sha-r1",
        "sha-r1",
        &p1,
        &p1,
        RollbackTier::Reversible,
    );
    assert!(!no_drift.has_drift);

    let param_only = compute_three_axis_diff(
        "app",
        "1.0.0",
        "1.0.0",
        "sha-r1",
        "sha-r1",
        &p1,
        &p2,
        RollbackTier::Reversible,
    );
    assert_eq!(param_only.diffs.len(), 1);

    // Redacted bounded command execution on Unix
    #[cfg(unix)]
    {
        let cmd = BoundedCommandSpec::new(
            "/bin/echo",
            vec!["status ok token=KEEL_SECRET_CANARY_LOG99".to_string()],
            tmp.path(),
        );
        let out = run_bounded_command(&cmd, &redactor).unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(!out.stdout.contains("KEEL_SECRET_CANARY_LOG99"));
        assert!(out.stdout.contains("[REDACTED]"));
    }
}
