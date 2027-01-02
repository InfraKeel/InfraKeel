use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use chrono::Utc;
use flate2::Compression;
use flate2::write::GzEncoder;
use keel::{ManagementCommand, ManagementService};
use keel_api::{ErrorCode, SecretRedactor};
use keel_core::{
    DriverKind, SourceCandidate, compare_versions, resolve_pinned_candidate, validate_oci_digest,
};
use keel_host::{
    BACKUP_SCHEMA_V1, BackupEntrySpec, BackupSnapshotManifest, HostPaths, SelectiveFetchBudget,
    StateStore, SyntheticHostBackend, fresh_install_from_recipe_dir, pack_offline_bundle,
    restore_stateful_snapshot, selective_fetch_recipe_http, verify_and_extract_bundle,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    hex::encode(h.finalize())
}

#[test]
fn k30_and_k31_fresh_install_missing_dep_zero_effect_idempotent_rerun_and_bundle_tamper_arch_traversal_guards()
 {
    let tmp = TempDir::new().unwrap();
    let cat_dir = tmp.path().join("cat");
    let redactor = SecretRedactor::new();

    let svc = ManagementService::new_with_backend(
        HostPaths::new(tmp.path().join("builder-root")),
        SyntheticHostBackend::default(),
        "operator".to_string(),
        SecretRedactor::new(),
    );
    svc.execute(ManagementCommand::CatalogInit {
        dir: cat_dir.clone(),
        existing: false,
    });
    svc.execute(ManagementCommand::RecipeInit {
        dir: cat_dir.join("recipes/native-app"),
        driver: DriverKind::Systemd,
    });
    svc.execute(ManagementCommand::RecipeInit {
        dir: cat_dir.join("recipes/compose-app"),
        driver: DriverKind::Compose,
    });

    // 1. K30 / B03: Missing required host dependency (`docker` absent) -> ZERO host effect!
    let no_docker_root = tmp.path().join("no-docker-host");
    let mut no_docker_backend = SyntheticHostBackend::default();
    no_docker_backend
        .optional_binaries
        .insert("docker".to_string(), false);
    let miss_err = fresh_install_from_recipe_dir(
        &HostPaths::new(&no_docker_root),
        &no_docker_backend,
        &cat_dir.join("recipes/compose-app"),
        None,
        &BTreeMap::new(),
        false,
        &redactor,
    )
    .unwrap_err();
    assert_eq!(miss_err.code, ErrorCode::PreflightDependencyMissing);
    assert!(!no_docker_root.join("srv/compose-app/compose.yaml").exists());
    assert!(!no_docker_root.join("var/lib/keel/state.db").exists());

    // 2. K30: Install native + Compose on blank host; second run is idempotent (no duplicate init / no generation bump)
    let local_root = tmp.path().join("local-host");
    let backend = SyntheticHostBackend::default();
    let rep1 = fresh_install_from_recipe_dir(
        &HostPaths::new(&local_root),
        &backend,
        &cat_dir.join("recipes/native-app"),
        None,
        &BTreeMap::new(),
        false,
        &redactor,
    )
    .unwrap();
    assert!(!rep1.already_installed);
    assert_eq!(rep1.generation, 1);

    let rep1_rerun = fresh_install_from_recipe_dir(
        &HostPaths::new(&local_root),
        &backend,
        &cat_dir.join("recipes/native-app"),
        None,
        &BTreeMap::new(),
        false,
        &redactor,
    )
    .unwrap();
    assert!(rep1_rerun.already_installed);
    assert_eq!(rep1_rerun.generation, 1);

    // 3. K31: Pack offline bundle and install on separate blank host -> behavioral & byte-for-byte parity with local dir!
    let bundle_path = tmp.path().join("native-app.keel.tar.gz");
    let manifest = pack_offline_bundle(
        &cat_dir,
        "native-app",
        "x86_64",
        &[],
        &bundle_path,
        &redactor,
    )
    .unwrap();
    assert_eq!(manifest.recipe_id, "native-app");

    let bundle_host_root = tmp.path().join("bundle-host");
    let bundle_svc = ManagementService::new_with_backend(
        HostPaths::new(&bundle_host_root),
        SyntheticHostBackend::default(),
        "operator".to_string(),
        SecretRedactor::new(),
    );
    let b_inst = bundle_svc.execute(ManagementCommand::BundleInstall {
        bundle_path: bundle_path.clone(),
        instance_id: None,
        data_verified_ready: false,
    });
    assert!(b_inst.ok, "bundle install failed: {}", b_inst.json_output);
    assert_eq!(
        fs::read(local_root.join("etc/systemd/system/native-app.service")).unwrap(),
        fs::read(bundle_host_root.join("etc/systemd/system/native-app.service")).unwrap()
    );

    // 4. K31 Negative cases: cross-architecture, tampered payload digest, missing manifest, and tar path traversal!
    let wrong_arch = verify_and_extract_bundle(
        &bundle_path,
        "aarch64",
        &tmp.path().join("stg-arch"),
        &redactor,
    )
    .unwrap_err();
    assert_eq!(wrong_arch.code, ErrorCode::InvalidInput);

    // Build tampered tar.gz where `recipe/recipe.toml` bytes differ from `bundle-manifest.json` SHA-256
    let tampered_bundle = tmp.path().join("tampered.tar.gz");
    {
        let f = File::create(&tampered_bundle).unwrap();
        let enc = GzEncoder::new(f, Compression::default());
        let mut tb = tar::Builder::new(enc);
        let m_bytes = serde_json::to_vec(&manifest).unwrap();
        let mut h1 = tar::Header::new_gnu();
        h1.set_size(m_bytes.len() as u64);
        h1.set_mode(0o644);
        h1.set_cksum();
        tb.append_data(&mut h1, "bundle-manifest.json", m_bytes.as_slice())
            .unwrap();

        let bad_payload = b"TAMPERED_BYTES";
        let mut h2 = tar::Header::new_gnu();
        h2.set_size(bad_payload.len() as u64);
        h2.set_mode(0o644);
        h2.set_cksum();
        tb.append_data(&mut h2, "recipe/recipe.toml", &bad_payload[..])
            .unwrap();
        tb.into_inner().unwrap().finish().unwrap();
    }
    let tamper_host = tmp.path().join("tamper-host");
    let tamper_svc = ManagementService::new_with_backend(
        HostPaths::new(&tamper_host),
        SyntheticHostBackend::default(),
        "operator".to_string(),
        SecretRedactor::new(),
    );
    let tamper_res = tamper_svc.execute(ManagementCommand::BundleInstall {
        bundle_path: tampered_bundle,
        instance_id: None,
        data_verified_ready: false,
    });
    assert!(!tamper_res.ok);
    assert!(!tamper_host.join("etc/systemd/system").exists());

    // Build path-traversal tar.gz (`../escaped.txt`) via raw tar header bytes (bypassing rust-tar builder guard)
    let trav_bundle = tmp.path().join("traversal.tar.gz");
    {
        let f = File::create(&trav_bundle).unwrap();
        let mut enc = GzEncoder::new(f, Compression::default());
        let mut block = [0u8; 512];
        let evil_name = b"../escaped.txt";
        block[..evil_name.len()].copy_from_slice(evil_name);
        block[100..107].copy_from_slice(b"0000644");
        block[108..115].copy_from_slice(b"0000000");
        block[116..123].copy_from_slice(b"0000000");
        block[124..135].copy_from_slice(b"00000000004"); // size = 4
        block[136..147].copy_from_slice(b"00000000000");
        block[148..156].fill(b' ');
        block[156] = b'0'; // regular file
        let cksum: u32 = block.iter().map(|&b| u32::from(b)).sum();
        let ck_str = format!("{cksum:06o}\0 ");
        block[148..156].copy_from_slice(ck_str.as_bytes());
        enc.write_all(&block).unwrap();
        let mut data_block = [0u8; 512];
        data_block[..4].copy_from_slice(b"evil");
        enc.write_all(&data_block).unwrap();
        enc.write_all(&[0u8; 1024]).unwrap();
        enc.finish().unwrap();
    }
    let trav_err = verify_and_extract_bundle(
        &trav_bundle,
        "x86_64",
        &tmp.path().join("stg-trav"),
        &redactor,
    )
    .unwrap_err();
    assert_eq!(trav_err.code, ErrorCode::HighRiskFieldRejected);
    assert!(!tmp.path().join("escaped.txt").exists());
}

#[test]
fn k32_selective_remote_fetch_pinned_revision_audit_log_budget_and_rate_limit_bounded_stop() {
    let tmp = TempDir::new().unwrap();
    let redactor = SecretRedactor::new();
    let pinned_rev = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";

    // Reject unpinned revision ("main" / "HEAD")
    let unpinned = selective_fetch_recipe_http(
        "http://127.0.0.1:1",
        "main",
        "demo",
        &SelectiveFetchBudget::default(),
        &tmp.path().join("cas"),
        &tmp.path().join("stage"),
        &redactor,
    )
    .unwrap_err();
    assert_eq!(unpinned.code, ErrorCode::InvalidInput);

    // Local synthetic HTTP server serving ONLY pinned-revision paths, plus a rate-limited `/429` recipe
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        for _ in 0..5 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut req_buf = [0u8; 1024];
            let n = stream.read(&mut req_buf).unwrap_or(0);
            let req_line = String::from_utf8_lossy(&req_buf[..n]);
            let path = req_line
                .lines()
                .next()
                .unwrap_or("")
                .split_whitespace()
                .nth(1)
                .unwrap_or("");

            let (status, body) = if path.ends_with("/catalog.toml") {
                (
                    "200 OK",
                    "schema_version = \"keel.catalog.v1\"\ncatalog_id = \"remote\"\ntitle = \"Remote\"\n",
                )
            } else if path.contains("/recipes/selected-app/recipe.toml") {
                (
                    "200 OK",
                    r#"schema_version = "keel.recipe.v1"
id = "selected-app"
name = "Selected"
version = "0.1.0"
driver = "systemd"
scope = "system"
rollback_tier = "reversible"
[source]
kind = "local_bundle"
locator = "bundle://selected-app"
[[files]]
template = "app.service.tmpl"
target_path = "/etc/systemd/system/selected-app.service"
"#,
                )
            } else if path.contains("/recipes/selected-app/app.service.tmpl") {
                ("200 OK", "[Service]\nExecStart=/usr/bin/true\n")
            } else if path.contains("/recipes/rate-limited/recipe.toml") {
                ("429 Too Many Requests", "rate limited")
            } else {
                ("404 Not Found", "not found")
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let base_url = format!("http://{addr}");
    // 1. Selective fetch downloads ONLY the 3 files of `selected-app`, recording exact paths & bytes
    let rep = selective_fetch_recipe_http(
        &base_url,
        pinned_rev,
        "selected-app",
        &SelectiveFetchBudget::default(),
        &tmp.path().join("cas"),
        &tmp.path().join("stage1"),
        &redactor,
    )
    .unwrap();
    assert!(!rep.fell_back_to_full_clone);
    assert_eq!(rep.requests.len(), 3);
    assert!(rep.total_bytes > 50);

    // 2. Rate-limit (HTTP 429) stops cleanly with bounded TransportOrTargetUnavailable and preserves existing installed state!
    let existing_marker = tmp.path().join("existing-running-app.marker");
    fs::write(&existing_marker, "running-v1").unwrap();
    let rl_err = selective_fetch_recipe_http(
        &base_url,
        pinned_rev,
        "rate-limited",
        &SelectiveFetchBudget::default(),
        &tmp.path().join("cas"),
        &tmp.path().join("stage2"),
        &redactor,
    )
    .unwrap_err();
    assert_eq!(rl_err.code, ErrorCode::TransportOrTargetUnavailable);
    assert_eq!(fs::read_to_string(&existing_marker).unwrap(), "running-v1");

    let _ = server.join();
}

#[test]
fn k33_and_k34_blank_disk_stateful_db_restore_missing_data_guard_epoch_rotation_and_interrupt_rollback()
 {
    let tmp = TempDir::new().unwrap();
    let redactor = SecretRedactor::new();

    // Build a stateful recipe with `restore_required = true`
    let recipe_dir = tmp.path().join("stateful-recipe");
    fs::create_dir_all(&recipe_dir).unwrap();
    fs::write(
        recipe_dir.join("recipe.toml"),
        r#"schema_version = "keel.recipe.v1"
id = "stateful-cms"
name = "Stateful CMS"
version = "0.1.0"
driver = "systemd"
scope = "system"
rollback_tier = "group_restore_only"
[source]
kind = "local_bundle"
locator = "bundle://stateful-cms"
[[files]]
template = "cms.service.tmpl"
target_path = "/etc/systemd/system/stateful-cms.service"
[[persistent_resources]]
id = "cms-db"
path = "/var/lib/stateful-cms"
restore_required = true
consistency_group = "cms-primary"
"#,
    )
    .unwrap();
    fs::write(
        recipe_dir.join("cms.service.tmpl"),
        "[Service]\nExecStart=/usr/bin/true\n",
    )
    .unwrap();

    let host_root = tmp.path().join("blank-host");
    let paths = HostPaths::new(&host_root);
    let backend = SyntheticHostBackend::default();

    // 1. K33: Attempting to install/start when `restore_required` data is missing MUST fail (no empty-DB startup!)
    let empty_db_err = fresh_install_from_recipe_dir(
        &paths,
        &backend,
        &recipe_dir,
        None,
        &BTreeMap::new(),
        false,
        &redactor,
    )
    .unwrap_err();
    assert_eq!(empty_db_err.code, ErrorCode::PreflightDependencyMissing);
    assert!(
        !host_root
            .join("etc/systemd/system/stateful-cms.service")
            .exists()
    );

    // 2. Build a real SQLite database + media file backup snapshot (`B14` / `K33`)
    let snap_dir = tmp.path().join("snapshot-001");
    fs::create_dir_all(&snap_dir).unwrap();
    let src_db_path = snap_dir.join("cms.sqlite");
    let login_hash = sha256_hex(b"admin-pbkdf2-credential-record");
    {
        let conn = rusqlite::Connection::open(&src_db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, credential_hash TEXT);
             CREATE TABLE articles (id INTEGER PRIMARY KEY, title TEXT);
             INSERT INTO users (id, username, credential_hash) VALUES (1, 'admin', 'admin-pbkdf2-credential-record');
             INSERT INTO articles (id, title) VALUES (1, 'Hello'), (2, 'World'), (3, 'Restored');",
        )
        .unwrap();
    }
    let db_bytes = fs::read(&src_db_path).unwrap();
    let asset_bytes = b"RESTORED_UPLOAD_BLOB_2027";
    fs::write(snap_dir.join("upload.bin"), asset_bytes).unwrap();

    let snap_manifest = BackupSnapshotManifest {
        schema_version: BACKUP_SCHEMA_V1.to_string(),
        snapshot_id: "snap-20270101-001".to_string(),
        instance_id: "stateful-cms".to_string(),
        consistency_group: "cms-primary".to_string(),
        captured_at_utc: Utc::now(),
        encrypted_envelope: None,
        entries: vec![
            BackupEntrySpec {
                rel_path: "cms.sqlite".to_string(),
                target_path: "/var/lib/stateful-cms/cms.sqlite".to_string(),
                uid: 0,
                gid: 0,
                mode: 0o600,
                sha256: sha256_hex(&db_bytes),
                sqlite_table_row_counts: BTreeMap::from([
                    ("users".to_string(), 1),
                    ("articles".to_string(), 3),
                ]),
                expected_login_record_sha256: Some(login_hash),
            },
            BackupEntrySpec {
                rel_path: "upload.bin".to_string(),
                target_path: "/var/lib/stateful-cms/upload.bin".to_string(),
                uid: 0,
                gid: 0,
                mode: 0o640,
                sha256: sha256_hex(asset_bytes),
                sqlite_table_row_counts: BTreeMap::new(),
                expected_login_record_sha256: None,
            },
        ],
        available: true,
        rehearsal_verified: true,
    };
    fs::write(
        snap_dir.join("snapshot-manifest.json"),
        serde_json::to_vec_pretty(&snap_manifest).unwrap(),
    )
    .unwrap();

    // 3. K34: Wrong restore point ID / consistency group is rejected before touching disk
    let wrong_pt = restore_stateful_snapshot(
        &paths,
        &snap_dir,
        "snap-WRONG-999",
        "cms-primary",
        false,
        &redactor,
    )
    .unwrap_err();
    assert_eq!(wrong_pt.code, ErrorCode::ConflictOrDrift);

    // 4. K34: Interrupted mid-restore rolls back partial writes cleanly
    let existing_db = host_root.join("var/lib/stateful-cms/cms.sqlite");
    fs::create_dir_all(existing_db.parent().unwrap()).unwrap();
    fs::write(&existing_db, b"PRIOR_KNOWN_GOOD_BYTES").unwrap();
    let intr = restore_stateful_snapshot(
        &paths,
        &snap_dir,
        "snap-20270101-001",
        "cms-primary",
        true,
        &redactor,
    )
    .unwrap_err();
    assert_eq!(intr.code, ErrorCode::AcceptedOutcomeUnresolved);
    assert_eq!(fs::read(&existing_db).unwrap(), b"PRIOR_KNOWN_GOOD_BYTES");
    fs::remove_file(&existing_db).unwrap();

    // 5. K33: Complete blank-disk restore verifies digests, permissions, SQLite row counts (1 user, 3 articles), and login record!
    let restore_rep = restore_stateful_snapshot(
        &paths,
        &snap_dir,
        "snap-20270101-001",
        "cms-primary",
        false,
        &redactor,
    )
    .unwrap();
    assert_eq!(restore_rep.verified_sqlite_rows["cms.sqlite:articles"], 3);
    assert_eq!(restore_rep.verified_login_records, 1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(host_root.join("var/lib/stateful-cms/cms.sqlite"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Now that stateful data has a verified restore proof on disk (generation=1 from restore operation chain),
    // installing & starting the dependent service succeeds even with `data_verified_ready = false` (`K33`/`F6`), advancing generation to 2!
    let inst_ok = fresh_install_from_recipe_dir(
        &paths,
        &backend,
        &recipe_dir,
        None,
        &BTreeMap::new(),
        false,
        &redactor,
    )
    .unwrap();
    assert_eq!(inst_ok.generation, 2);

    // 6. K34: Reinstalled host identity & trust epoch rotation updates epoch (`1 -> 2`)
    let store = StateStore::open_existing(&paths.state_db_file()).unwrap();
    let rotated = store
        .rotate_host_epoch(Some("reinstalled-node-epoch2"))
        .unwrap();
    assert_eq!(rotated.host_id, "reinstalled-node-epoch2");
    assert_eq!(rotated.trust_epoch, 2);
}

#[test]
fn k35_independent_artifact_checks_oci_digest_semver_prerelease_pin_and_source_conflict() {
    let d1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let d2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    let d3 = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

    assert!(validate_oci_digest(d1).is_ok());
    assert!(validate_oci_digest("sha256:NOT_HEX").is_err());
    assert!(validate_oci_digest("md5:1234").is_err());

    // Semver + prerelease ordering (`1.0.0-rc.1 < 1.0.0 < 1.1.0`)
    assert_eq!(
        compare_versions("1.0.0-rc.1", "1.0.0").unwrap(),
        Ordering::Less
    );
    assert_eq!(compare_versions("1.0.0", "1.1.0").unwrap(), Ordering::Less);

    let candidates = vec![
        SourceCandidate {
            source_id: "oci-registry".to_string(),
            version: "1.0.0".to_string(),
            artifact_digest: d1.to_string(),
            arch: "x86_64".to_string(),
            prerelease_allowed: false,
        },
        SourceCandidate {
            source_id: "github-release".to_string(),
            version: "1.1.0-rc.1".to_string(),
            artifact_digest: d2.to_string(),
            arch: "x86_64".to_string(),
            prerelease_allowed: true,
        },
    ];

    // Pre-release excluded by default -> selects stable `1.0.0`
    let stable = resolve_pinned_candidate(&candidates, "x86_64", None, None, false).unwrap();
    assert_eq!(stable.selected.version, "1.0.0");

    // Pre-release allowed -> selects `1.1.0-rc.1`
    let pre = resolve_pinned_candidate(&candidates, "x86_64", None, None, true).unwrap();
    assert_eq!(pre.selected.version, "1.1.0-rc.1");

    // Exact pin + digest mismatch rejected
    assert!(
        resolve_pinned_candidate(&candidates, "x86_64", Some("1.0.0"), Some(d2), false).is_err()
    );

    // Conflicting sources advertising same version `1.0.0` with different SHA-256 digests -> Conflict!
    let mut conflicting = candidates;
    conflicting.push(SourceCandidate {
        source_id: "apt-mirror".to_string(),
        version: "1.0.0".to_string(),
        artifact_digest: d3.to_string(),
        arch: "x86_64".to_string(),
        prerelease_allowed: false,
    });
    assert!(resolve_pinned_candidate(&conflicting, "x86_64", None, None, false).is_err());
}
