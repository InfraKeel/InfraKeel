use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component as PathComponent, Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use keel_api::{ApiError, ErrorCode, RetrySemantics, SecretRedactor};
use keel_core::{
    Claim, ClaimAuthority, ClaimOrigin, DestroyAuthority, DriverKind, ExecutionScope, Instance,
    Operation, OperationStatus, Receipt, RecipeManifest, lint_recipe_dir, load_catalog,
    recipe::{parse_recipe_file, render_template_with_inputs},
};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::{Archive, Builder, EntryType};
use uuid::Uuid;

use crate::{FaultPoint, HostBackend, HostPaths, HostWriteLock, StateStore};

pub const BUNDLE_SCHEMA_V1: &str = "keel.bundle.v1";
pub const BACKUP_SCHEMA_V1: &str = "keel.backup.v1";
pub const MAX_BUNDLE_FILES: usize = 256;
pub const MAX_SINGLE_FILE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_TOTAL_BUNDLE_BYTES: u64 = 512 * 1024 * 1024;

// ============================================================================
// K31: Verified Offline Bundles (`pack`, `verify`, `install`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleFileEntry {
    pub rel_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineBundleManifest {
    pub schema_version: String,
    pub bundle_id: String,
    pub recipe_id: String,
    pub recipe_version: String,
    pub target_arch: String,
    pub created_at_utc: DateTime<Utc>,
    pub files: Vec<BundleFileEntry>,
}

pub fn pack_offline_bundle(
    catalog_dir: &Path,
    recipe_id: &str,
    target_arch: &str,
    extra_artifacts: &[(String, PathBuf)],
    out_bundle_path: &Path,
    redactor: &SecretRedactor,
) -> Result<OfflineBundleManifest, ApiError> {
    let catalog = load_catalog(catalog_dir).map_err(|e| ApiError::from_core(&e, redactor))?;
    let Some((recipe_dir, recipe_manifest)) = catalog.installable_recipes.get(recipe_id) else {
        return Err(ApiError::unaccepted(
            ErrorCode::InvalidInput,
            RetrySemantics::DoNotRetryFixInput,
            format!("installable recipe `{recipe_id}` not found in catalog"),
            redactor,
        ));
    };

    let lint = lint_recipe_dir(recipe_dir).map_err(|e| ApiError::from_core(&e, redactor))?;
    if !lint.passed {
        return Err(ApiError::unaccepted(
            ErrorCode::HighRiskFieldRejected,
            RetrySemantics::DoNotRetryFixInput,
            format!("recipe `{recipe_id}` failed security lint before bundle packing"),
            redactor,
        ));
    }

    let mut collected: Vec<(String, PathBuf)> = Vec::new();
    collect_regular_files(recipe_dir, recipe_dir, "recipe", &mut collected, redactor)?;
    for (name, src_path) in extra_artifacts {
        validate_safe_rel_path(name, redactor)?;
        collected.push((format!("artifacts/{name}"), src_path.clone()));
    }
    collected.sort_by(|a, b| a.0.cmp(&b.0));

    if collected.len() > MAX_BUNDLE_FILES {
        return Err(ApiError::unaccepted(
            ErrorCode::InvalidInput,
            RetrySemantics::DoNotRetryFixInput,
            format!("bundle exceeds MAX_BUNDLE_FILES ({MAX_BUNDLE_FILES})"),
            redactor,
        ));
    }

    let mut file_entries = Vec::with_capacity(collected.len());
    let mut total_bytes = 0u64;
    for (rel_path, disk_path) in &collected {
        let bytes = fs::read(disk_path).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!("failed reading `{}`: {e}", disk_path.display()),
                redactor,
            )
        })?;
        let sz = bytes.len() as u64;
        if sz > MAX_SINGLE_FILE_BYTES || total_bytes + sz > MAX_TOTAL_BUNDLE_BYTES {
            return Err(ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                "bundle exceeds size budget",
                redactor,
            ));
        }
        total_bytes += sz;
        file_entries.push(BundleFileEntry {
            rel_path: rel_path.clone(),
            size_bytes: sz,
            sha256: sha256_hex(&bytes),
        });
    }

    let manifest = OfflineBundleManifest {
        schema_version: BUNDLE_SCHEMA_V1.to_string(),
        bundle_id: format!("bundle-{}", Uuid::new_v4()),
        recipe_id: recipe_manifest.id.clone(),
        recipe_version: recipe_manifest.version.clone(),
        target_arch: target_arch.to_string(),
        created_at_utc: Utc::now(),
        files: file_entries,
    };

    if let Some(parent) = out_bundle_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InternalHostError,
                RetrySemantics::DoNotRetryFixInput,
                format!("failed creating bundle output dir: {e}"),
                redactor,
            )
        })?;
    }

    let out_file = File::create(out_bundle_path).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            format!("failed creating bundle file: {e}"),
            redactor,
        )
    })?;
    let enc = GzEncoder::new(out_file, Compression::default());
    let mut tar_builder = Builder::new(enc);

    let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap_or_default();
    let mut header = tar::Header::new_gnu();
    header.set_size(manifest_bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar_builder
        .append_data(
            &mut header,
            "bundle-manifest.json",
            manifest_bytes.as_slice(),
        )
        .map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InternalHostError,
                RetrySemantics::DoNotRetryFixInput,
                format!("tar append manifest failed: {e}"),
                redactor,
            )
        })?;

    for (rel_path, disk_path) in &collected {
        tar_builder
            .append_path_with_name(disk_path, rel_path)
            .map_err(|e| {
                ApiError::unaccepted(
                    ErrorCode::InternalHostError,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("tar append `{rel_path}` failed: {e}"),
                    redactor,
                )
            })?;
    }

    let enc = tar_builder.into_inner().map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            format!("tar finish failed: {e}"),
            redactor,
        )
    })?;
    enc.finish().map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            format!("gzip finish failed: {e}"),
            redactor,
        )
    })?;

    Ok(manifest)
}

/// Verifies and extracts an offline bundle into `staging_dir` BEFORE any target host write occurs (`K31`).
/// Rejects tampered archives, missing files, wrong architecture, path traversal (`..` / absolute / symlinks),
/// or SHA-256 digest mismatches.
pub fn verify_and_extract_bundle(
    bundle_path: &Path,
    expected_host_arch: &str,
    staging_dir: &Path,
    redactor: &SecretRedactor,
) -> Result<(OfflineBundleManifest, PathBuf), ApiError> {
    let file = File::open(bundle_path).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InvalidInput,
            RetrySemantics::DoNotRetryFixInput,
            format!("failed opening bundle `{}`: {e}", bundle_path.display()),
            redactor,
        )
    })?;
    let dec = GzDecoder::new(file);
    let mut archive = Archive::new(dec);

    fs::create_dir_all(staging_dir).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            format!("failed creating staging dir: {e}"),
            redactor,
        )
    })?;

    let entries = archive.entries().map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InvalidInput,
            RetrySemantics::DoNotRetryFixInput,
            format!("corrupt bundle archive: {e}"),
            redactor,
        )
    })?;

    let mut extracted_files: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut total_bytes = 0u64;
    let mut file_count = 0usize;
    let mut manifest_opt: Option<OfflineBundleManifest> = None;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!("corrupt tar entry: {e}"),
                redactor,
            )
        })?;

        let entry_type = entry.header().entry_type();
        if entry_type == EntryType::Directory {
            continue;
        }
        if entry_type != EntryType::Regular && entry_type != EntryType::Continuous {
            return Err(ApiError::unaccepted(
                ErrorCode::HighRiskFieldRejected,
                RetrySemantics::DoNotRetryFixInput,
                format!(
                    "prohibited non-regular tar entry type `{entry_type:?}` (symlinks/devices rejected)"
                ),
                redactor,
            ));
        }

        let raw_path = entry
            .path()
            .map_err(|e| {
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("invalid tar entry path: {e}"),
                    redactor,
                )
            })?
            .to_string_lossy()
            .to_string();

        validate_safe_rel_path(&raw_path, redactor)?;

        file_count += 1;
        if file_count > MAX_BUNDLE_FILES + 1 {
            return Err(ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                "bundle exceeds maximum allowed file count",
                redactor,
            ));
        }

        let declared_size = entry.header().size().unwrap_or(0);
        if declared_size > MAX_SINGLE_FILE_BYTES
            || total_bytes + declared_size > MAX_TOTAL_BUNDLE_BYTES
        {
            return Err(ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                "bundle exceeds maximum allowed byte budget",
                redactor,
            ));
        }

        let mut buf = Vec::new();
        (&mut entry)
            .take(MAX_SINGLE_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| {
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("failed reading entry `{raw_path}`: {e}"),
                    redactor,
                )
            })?;
        if buf.len() as u64 > MAX_SINGLE_FILE_BYTES {
            return Err(ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!("entry `{raw_path}` exceeds single-file byte limit"),
                redactor,
            ));
        }
        total_bytes += buf.len() as u64;

        if raw_path == "bundle-manifest.json" {
            let parsed: OfflineBundleManifest = serde_json::from_slice(&buf).map_err(|e| {
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("invalid bundle-manifest.json: {e}"),
                    redactor,
                )
            })?;
            manifest_opt = Some(parsed);
            continue;
        }

        let digest = sha256_hex(&buf);
        let dest = staging_dir.join(&raw_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                ApiError::unaccepted(
                    ErrorCode::InternalHostError,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("failed creating staging subdir: {e}"),
                    redactor,
                )
            })?;
        }
        fs::write(&dest, &buf).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InternalHostError,
                RetrySemantics::DoNotRetryFixInput,
                format!("failed writing staged file: {e}"),
                redactor,
            )
        })?;
        extracted_files.insert(raw_path, (buf.len() as u64, digest));
    }

    let Some(manifest) = manifest_opt else {
        return Err(ApiError::unaccepted(
            ErrorCode::InvalidInput,
            RetrySemantics::DoNotRetryFixInput,
            "bundle is missing `bundle-manifest.json`",
            redactor,
        ));
    };

    if manifest.schema_version != BUNDLE_SCHEMA_V1 {
        return Err(ApiError::unaccepted(
            ErrorCode::UnsupportedVersion,
            RetrySemantics::DoNotRetryFixInput,
            format!("unsupported bundle schema `{}`", manifest.schema_version),
            redactor,
        ));
    }

    if manifest.target_arch != expected_host_arch {
        return Err(ApiError::unaccepted(
            ErrorCode::InvalidInput,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "cross-architecture bundle rejected: bundle targets `{}`, host is `{expected_host_arch}`",
                manifest.target_arch
            ),
            redactor,
        ));
    }

    if extracted_files.len() != manifest.files.len() {
        return Err(ApiError::unaccepted(
            ErrorCode::InvalidInput,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "bundle file count mismatch: manifest declares {}, archive contains {}",
                manifest.files.len(),
                extracted_files.len()
            ),
            redactor,
        ));
    }

    for f in &manifest.files {
        let Some((actual_sz, actual_sha)) = extracted_files.get(&f.rel_path) else {
            return Err(ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!("bundle missing declared file `{}`", f.rel_path),
                redactor,
            ));
        };
        if *actual_sz != f.size_bytes || actual_sha != &f.sha256 {
            return Err(ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!(
                    "bundle integrity mismatch on `{}`: expected ({} B, {}), got ({actual_sz} B, {actual_sha})",
                    f.rel_path, f.size_bytes, f.sha256
                ),
                redactor,
            ));
        }
    }

    let staged_recipe_dir = staging_dir.join("recipe");
    if !staged_recipe_dir.join("recipe.toml").is_file() {
        return Err(ApiError::unaccepted(
            ErrorCode::InvalidInput,
            RetrySemantics::DoNotRetryFixInput,
            "verified bundle does not contain `recipe/recipe.toml`",
            redactor,
        ));
    }

    Ok((manifest, staged_recipe_dir))
}

// ============================================================================
// K30 & K31: Fresh Install From Local Recipe Dir OR Verified Offline Bundle
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshInstallReport {
    pub instance_id: String,
    pub recipe_id: String,
    pub recipe_version: String,
    pub already_installed: bool,
    pub written_files: Vec<String>,
    pub file_digests: BTreeMap<String, String>,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
}

/// Installs an application on a blank/fresh host from a local recipe directory (or verified bundle staging dir) (`K30`, `K31`).
/// - Missing required host dependency, missing required app binary/image, OR missing verified restore proof -> **zero host effect** (`PreflightDependencyMissing`)!
/// - Re-running on an already-installed identical recipe/inputs -> **idempotent no-op** (`already_installed = true`)!
pub fn fresh_install_from_recipe_dir<B: HostBackend>(
    paths: &HostPaths,
    backend: &B,
    recipe_dir: &Path,
    instance_id: Option<&str>,
    input_overrides: &BTreeMap<String, String>,
    data_verified_ready: bool,
    redactor: &SecretRedactor,
) -> Result<FreshInstallReport, ApiError> {
    fresh_install_from_recipe_dir_with_context(
        paths,
        backend,
        recipe_dir,
        instance_id,
        input_overrides,
        data_verified_ready,
        None,
        None,
        None,
        redactor,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn fresh_install_from_recipe_dir_with_context<B: HostBackend>(
    paths: &HostPaths,
    backend: &B,
    recipe_dir: &Path,
    instance_id: Option<&str>,
    input_overrides: &BTreeMap<String, String>,
    data_verified_ready: bool,
    explicit_idempotency_key: Option<&str>,
    explicit_principal: Option<&str>,
    explicit_plan_tag: Option<&str>,
    redactor: &SecretRedactor,
) -> Result<FreshInstallReport, ApiError> {
    let lint = lint_recipe_dir(recipe_dir).map_err(|e| ApiError::from_core(&e, redactor))?;
    if !lint.passed {
        return Err(ApiError::unaccepted(
            ErrorCode::HighRiskFieldRejected,
            RetrySemantics::DoNotRetryFixInput,
            "recipe failed security lint during fresh-install preflight",
            redactor,
        ));
    }

    let manifest: RecipeManifest = parse_recipe_file(&recipe_dir.join("recipe.toml"))
        .map_err(|e| ApiError::from_core(&e, redactor))?;
    let inst_id = instance_id.unwrap_or(&manifest.id).to_string();

    // Build typed overrides for `resolve_instance_binding` matching declared slot types
    let mut typed_overrides = BTreeMap::new();
    for (k, v) in input_overrides {
        let tv = match manifest.inputs.get(k).map(|s| s.r#type) {
            Some(keel_core::InputType::Int) | Some(keel_core::InputType::Port) => v
                .parse::<i64>()
                .map(keel_core::TypedValue::Int)
                .unwrap_or_else(|_| keel_core::TypedValue::String(v.clone())),
            Some(keel_core::InputType::Bool) => v
                .parse::<bool>()
                .map(keel_core::TypedValue::Bool)
                .unwrap_or_else(|_| keel_core::TypedValue::String(v.clone())),
            _ => keel_core::TypedValue::String(v.clone()),
        };
        typed_overrides.insert(k.clone(), tv);
    }
    let binding = keel_core::resolve_instance_binding(
        recipe_dir,
        &manifest,
        &inst_id,
        ClaimOrigin::ManagedCreated,
        None,
        None,
        input_overrides.get("service_user").map(String::as_str),
        &typed_overrides,
    )
    .map_err(|e| ApiError::from_core(&e, redactor))?;

    // 1. Preflight host runtime dependency check BEFORE writing any file (`K30` / `B03`)!
    let opt_bins = backend.probe_optional_binaries();
    let required_bin = match manifest.driver {
        DriverKind::Systemd => "systemctl",
        DriverKind::Compose => "docker",
        DriverKind::Apt => "apt-get",
        DriverKind::Nginx => "nginx",
    };
    if opt_bins.get(required_bin) != Some(&true) {
        return Err(ApiError::unaccepted(
            ErrorCode::PreflightDependencyMissing,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "preflight stopped with zero host effect: required driver binary `{required_bin}` is missing"
            ),
            redactor,
        ));
    }

    // 2. Preflight data readiness proof check (`K33` / `F6` / `R3A.2`):
    //    An unrelated dummy file in the directory MUST NOT bypass the empty-database guard!
    for pr in &manifest.persistent_resources {
        if pr.restore_required && !data_verified_ready {
            let rendered_pr_path = binding
                .rendered_persistent_paths
                .iter()
                .find(|p| p.contains(&pr.id) || **p == pr.path)
                .cloned()
                .unwrap_or_else(|| pr.path.clone());
            let full_pr = paths.root.join(rendered_pr_path.trim_start_matches('/'));
            let group_name = pr.consistency_group.as_deref().unwrap_or(&pr.id);
            let proof_file = paths
                .var_lib_keel_dir()
                .join("restore-proofs")
                .join(format!("{group_name}.json"));
            let has_verified_proof =
                proof_file.is_file() || has_verified_sqlite_or_marker(&full_pr);
            if !has_verified_proof {
                return Err(ApiError::unaccepted(
                    ErrorCode::PreflightDependencyMissing,
                    RetrySemantics::DoNotRetryFixInput,
                    format!(
                        "data readiness guard blocked empty-database startup: persistent resource `{}` (`{}`) lacks verified restore proof for consistency group `{group_name}`",
                        pr.id, rendered_pr_path
                    ),
                    redactor,
                ));
            }
        }
    }

    // 3. Render all files in memory BEFORE acquiring write lock or touching target filesystem
    let mut merged_inputs = BTreeMap::new();
    for (k, v) in &binding.params {
        merged_inputs.insert(k.clone(), v.as_display_string());
    }

    let mut rendered_targets: Vec<(String, PathBuf, Vec<u8>, String)> = Vec::new();
    for f in &manifest.files {
        let target_rel_str = render_template_with_inputs(&f.target_path, &merged_inputs)
            .map_err(|e| ApiError::from_core(&e, redactor))?;
        let raw_tmpl = fs::read_to_string(recipe_dir.join(&f.template)).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!("failed reading template `{}`: {e}", f.template),
                redactor,
            )
        })?;
        let rendered_body = render_template_with_inputs(&raw_tmpl, &merged_inputs)
            .map_err(|e| ApiError::from_core(&e, redactor))?;
        let bytes = rendered_body.into_bytes();
        let digest = sha256_hex(&bytes);
        let disk_dest = paths.root.join(target_rel_str.trim_start_matches('/'));
        rendered_targets.push((target_rel_str, disk_dest, bytes, digest));
    }

    // 3b. Preflight required application binary / OCI image check (`K30` / `K31` / `B03` / `F5`)
    //     When OS driver (`systemctl`/`docker`) exists, verify required application artifacts also exist BEFORE writing any files!
    let live_host = crate::backend::is_live_host_root(paths)
        || std::env::var("KEEL_CHECK_APP_ARTIFACTS").ok().as_deref() == Some("1");
    if live_host {
        for (logical_target, _, bytes, _) in &rendered_targets {
            if logical_target.ends_with(".service") {
                let text = String::from_utf8_lossy(bytes);
                for line in text.lines() {
                    if let Some(exec_raw) = line.trim().strip_prefix("ExecStart=") {
                        let exe = exec_raw
                            .trim()
                            .trim_start_matches('-')
                            .split_whitespace()
                            .next()
                            .unwrap_or("");
                        if !exe.is_empty() {
                            let host_exe = paths.root.join(exe.trim_start_matches('/'));
                            let bundled_exe = recipe_dir
                                .join("artifacts")
                                .join(Path::new(exe).file_name().unwrap_or_default());
                            if !host_exe.is_file() && !bundled_exe.is_file() {
                                return Err(ApiError::unaccepted(
                                    ErrorCode::PreflightDependencyMissing,
                                    RetrySemantics::DoNotRetryFixInput,
                                    format!(
                                        "preflight stopped with zero host effect: required application executable `{exe}` is missing"
                                    ),
                                    redactor,
                                ));
                            }
                        }
                    }
                }
            } else if (logical_target.ends_with("compose.yaml")
                || logical_target.ends_with("compose.yml")
                || logical_target.ends_with("docker-compose.yml"))
                && crate::backend::is_live_host_root(paths)
            {
                let text = String::from_utf8_lossy(bytes);
                for line in text.lines() {
                    if let Some(img_raw) = line.trim().strip_prefix("image:") {
                        let img = img_raw.trim().trim_matches('"').trim_matches('\'');
                        if !img.is_empty() {
                            let spec = crate::drivers::BoundedCommandSpec::new(
                                "/usr/bin/docker",
                                vec!["image".to_string(), "inspect".to_string(), img.to_string()],
                                "/",
                            );
                            match crate::drivers::run_bounded_command(&spec, redactor) {
                                Ok(out) if out.exit_code == Some(0) => {}
                                _ => {
                                    return Err(ApiError::unaccepted(
                                        ErrorCode::PreflightDependencyMissing,
                                        RetrySemantics::DoNotRetryFixInput,
                                        format!(
                                            "preflight stopped with zero host effect: required container image `{img}` is not present locally"
                                        ),
                                        redactor,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let _lock = HostWriteLock::acquire(&paths.writer_lock_file()).map_err(|msg| {
        ApiError::unaccepted(
            ErrorCode::HostLockBusy,
            RetrySemantics::SafeReadRetry,
            msg,
            redactor,
        )
    })?;

    let host_info = backend.detect_host(paths);
    let store = StateStore::open_or_init(&paths.state_db_file(), &host_info.default_host_id, 1)
        .map_err(|msg| {
            ApiError::unaccepted(
                ErrorCode::InternalHostError,
                RetrySemantics::DoNotRetryFixInput,
                msg,
                redactor,
            )
        })?;
    let meta = store.read_host_meta().map_err(|msg| {
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            msg,
            redactor,
        )
    })?;

    // Global freeze & external writer guard (`R0.2` / `R2.1` / `F4` / `K23`)!
    if let Some(reason) = &meta.frozen_reason {
        return Err(ApiError::unaccepted(
            ErrorCode::ForwardMigrationFrozen,
            RetrySemantics::DoNotRetryFixInput,
            format!("host writes are frozen pending manual resolution: {reason}"),
            redactor,
        ));
    }
    let ext_writers = backend.detect_external_writers(paths);
    if !ext_writers.is_empty() {
        return Err(ApiError::unaccepted(
            ErrorCode::ConflictOrDrift,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "cannot install while external/legacy writers are active: {}",
                ext_writers.join(", ")
            ),
            redactor,
        ));
    }

    // 4. Idempotent re-run check (`K30`) AND cross-instance / untracked file collision guard (`F5` / `A09`)!
    let existing_ids = store.list_instance_ids().unwrap_or_default();
    let existing_claims = store.list_claims().unwrap_or_default();
    if existing_ids.contains(&inst_id) {
        let all_files_match = rendered_targets.iter().all(|(_, dest, _, exp_sha)| {
            fs::read(dest)
                .map(|b| &sha256_hex(&b) == exp_sha)
                .unwrap_or(false)
        });
        if all_files_match {
            let file_digests = rendered_targets
                .into_iter()
                .map(|(rel, _, _, sha)| (rel, sha))
                .collect();
            return Ok(FreshInstallReport {
                instance_id: inst_id,
                recipe_id: manifest.id,
                recipe_version: manifest.version,
                already_installed: true,
                written_files: Vec::new(),
                file_digests,
                generation: meta.generation,
                operation_id: None,
                receipt_id: None,
            });
        }
        return Err(ApiError::unaccepted(
            ErrorCode::ConflictOrDrift,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "instance `{inst_id}` is already claimed with different file contents; use `keel config plan` or `keel upgrade plan`"
            ),
            redactor,
        ));
    }

    for (logical_target, dest_path, _, _) in &rendered_targets {
        // Reject collision with any claim owned by another instance (`A09` / `F5`)
        if let Some(other_claim) = existing_claims.iter().find(|c| {
            c.instance_id != inst_id
                && (c.resource_id == *logical_target
                    || c.resource_id == format!("file:{logical_target}"))
        }) {
            return Err(ApiError::unaccepted(
                ErrorCode::ConflictOrDrift,
                RetrySemantics::DoNotRetryFixInput,
                format!(
                    "target path `{logical_target}` is already claimed by instance `{}`",
                    other_claim.instance_id
                ),
                redactor,
            ));
        }
        // Reject overwriting any pre-existing untracked host file (`F5` / `K25`)!
        if fs::symlink_metadata(dest_path).is_ok() {
            return Err(ApiError::unaccepted(
                ErrorCode::ConflictOrDrift,
                RetrySemantics::DoNotRetryFixInput,
                format!(
                    "refusing to overwrite pre-existing untracked file `{}` during fresh install (use `keel adopt plan` to adopt existing workloads)",
                    dest_path.display()
                ),
                redactor,
            ));
        }
    }

    // 5. Phase 1: Durably persist `OperationStatus::Accepted` BEFORE writing files or activating services (`R2.1` / `F5`)!
    let op_id = format!("op-install-{}", Uuid::new_v4());
    let idem_key = explicit_idempotency_key
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("idem-{op_id}"));
    let principal = explicit_principal.unwrap_or("installer").to_string();
    let plan_tag = explicit_plan_tag
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("fresh-install-{inst_id}"));

    let mut op = Operation {
        operation_id: op_id.clone(),
        idempotency_key: idem_key,
        plan_id: plan_tag.clone(),
        host_id: meta.host_id.clone(),
        trust_epoch: meta.trust_epoch,
        principal,
        accepted_at_utc: Utc::now(),
        finished_at_utc: None,
        status: OperationStatus::Accepted,
        before_generation: meta.generation,
        after_generation: meta.generation,
        step_records: Vec::new(),
    };
    store.upsert_operation(&op).map_err(|msg| {
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            msg,
            redactor,
        )
    })?;

    // Stage any bundled `artifacts/*` binaries when running on live host
    let bundled_artifacts_dir = recipe_dir.join("artifacts");
    let mut created_disk_paths: Vec<PathBuf> = Vec::new();
    if crate::backend::is_live_host_root(paths)
        && bundled_artifacts_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&bundled_artifacts_dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                let dst = paths.root.join("usr/local/bin").join(entry.file_name());
                if !dst.exists() {
                    if let Some(parent) = dst.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if fs::copy(&p, &dst).is_ok() {
                        apply_unix_ownership_and_mode(&dst, 0, 0, 0o755);
                        created_disk_paths.push(dst);
                    }
                }
            }
        }
    }

    // 6. Write files atomically (preserving target service_user ownership for user-scope units!)
    let (target_uid, target_gid) = if binding.scope == ExecutionScope::User
        && let Some(u) = &binding.service_user
        && let Some((uid, gid)) = lookup_uid_gid_for_user(u)
    {
        (uid, gid)
    } else {
        (0, 0)
    };
    let mut written_files = Vec::new();
    let mut file_digests = BTreeMap::new();
    let mut step_records = Vec::new();
    for (idx, (logical_target, dest_path, bytes, sha)) in rendered_targets.iter().enumerate() {
        if let Some(parent) = dest_path.parent() {
            let mut missing_ancestors = Vec::new();
            let mut cur = Some(parent);
            while let Some(d) = cur {
                if d.exists() || d == paths.root {
                    break;
                }
                missing_ancestors.push(d.to_path_buf());
                cur = d.parent();
            }
            if let Err(e) = fs::create_dir_all(parent) {
                rollback_created_files(&created_disk_paths);
                op.status = OperationStatus::FailedPrecheck;
                op.finished_at_utc = Some(Utc::now());
                let _ = store.upsert_operation(&op);
                return Err(ApiError::unaccepted(
                    ErrorCode::InternalHostError,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("failed creating target dir `{}`: {e}", parent.display()),
                    redactor,
                ));
            }
            if target_uid != 0 || target_gid != 0 {
                for anc in missing_ancestors.into_iter().rev() {
                    apply_unix_ownership_and_mode(&anc, target_uid, target_gid, 0o700);
                }
            }
        }
        let tmp_dest = dest_path.with_extension("keel-install.tmp");
        if let Err(e) = fs::write(&tmp_dest, bytes).and_then(|_| {
            let mode_num = manifest
                .files
                .get(idx)
                .and_then(|f| u32::from_str_radix(&f.mode, 8).ok())
                .unwrap_or(0o644);
            apply_unix_ownership_and_mode(&tmp_dest, target_uid, target_gid, mode_num);
            fs::rename(&tmp_dest, dest_path)
        }) {
            let _ = fs::remove_file(&tmp_dest);
            rollback_created_files(&created_disk_paths);
            op.status = OperationStatus::Unresolved;
            op.finished_at_utc = Some(Utc::now());
            let _ = store.upsert_operation(&op);
            return Err(ApiError::accepted_unknown(
                ErrorCode::AcceptedOutcomeUnresolved,
                op_id,
                format!("failed writing `{}`: {e}", dest_path.display()),
                redactor,
            ));
        }
        created_disk_paths.push(dest_path.clone());
        written_files.push(logical_target.clone());
        file_digests.insert(logical_target.clone(), sha.clone());
        step_records.push(keel_core::StepExecutionRecord {
            step_index: idx,
            target_resource: logical_target.clone(),
            pre_digest: None,
            post_digest: Some(sha.clone()),
            executed: true,
            outcome: "written".to_string(),
        });
    }

    // Create any non-restore-required persistent directories cleanly
    for rp in &binding.rendered_persistent_paths {
        let full_pr = paths.root.join(rp.trim_start_matches('/'));
        let existed = full_pr.exists();
        let _ = fs::create_dir_all(&full_pr);
        if !existed && (target_uid != 0 || target_gid != 0) {
            apply_unix_ownership_and_mode(&full_pr, target_uid, target_gid, 0o700);
        }
    }

    // 7. On live Linux host (`paths.root == "/"`), formally activate & start the workload and verify business probes (`K30` / `B04` / `F5`)!
    if crate::backend::is_live_host_root(paths)
        && let Err(act_err) = activate_and_verify_installed_instance(paths, &binding, redactor)
    {
        deactivate_and_cleanup_failed_install(paths, &binding, &created_disk_paths, redactor);
        op.status = OperationStatus::Compensated;
        op.finished_at_utc = Some(Utc::now());
        let _ = store.upsert_operation(&op);
        return Err(ApiError::unaccepted(
            ErrorCode::VerificationFailedCompensated,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "fresh install activation/probe failed for `{inst_id}` and was compensated cleanly: {act_err}"
            ),
            redactor,
        ));
    }

    let next_gen = meta.generation + 1;
    let mut claims = Vec::new();
    claims.push(Claim {
        claim_id: format!("claim-{inst_id}-{next_gen}"),
        instance_id: inst_id.clone(),
        resource_id: format!("managed:{inst_id}"),
        origin: ClaimOrigin::ManagedCreated,
        creation_proof: Some(op_id.clone()),
        destroy_permitted: true,
        claimed_at_utc: Utc::now(),
        generation: next_gen,
    });
    for (fidx, (logical_target, _, _, _)) in rendered_targets.iter().enumerate() {
        claims.push(Claim {
            claim_id: format!("claim-{inst_id}-file-{fidx}-{next_gen}"),
            instance_id: inst_id.clone(),
            resource_id: format!("file:{logical_target}"),
            origin: ClaimOrigin::ManagedCreated,
            creation_proof: Some(op_id.clone()),
            destroy_permitted: true,
            claimed_at_utc: Utc::now(),
            generation: next_gen,
        });
    }

    let instance = Instance {
        instance_id: inst_id.clone(),
        recipe_id: manifest.id.clone(),
        recipe_version: manifest.version.clone(),
        app_version: binding.app_version.clone(),
        authority: ClaimAuthority::Managed,
        destroy_authority: DestroyAuthority::CreationVerifiedOnly,
        upgrade_authority: binding.upgrade_authority,
        scope: binding.scope,
        service_user: binding.service_user.clone(),
        params: binding.params.clone(),
        secret_refs: BTreeMap::new(),
        components: binding.rendered_components.clone(),
        origin: Some(ClaimOrigin::ManagedCreated),
        action_executors: binding.action_executors.clone(),
    };

    op.status = OperationStatus::Applied;
    op.after_generation = next_gen;
    op.finished_at_utc = Some(Utc::now());
    op.step_records = step_records;

    let rcpt_id = format!("rcpt-{}", Uuid::new_v4());
    let rcpt = Receipt {
        receipt_id: rcpt_id.clone(),
        operation_id: op_id.clone(),
        plan_id: plan_tag,
        host_id: meta.host_id,
        status: OperationStatus::Applied,
        generation_advanced: true,
        final_generation: next_gen,
        summary: format!("fresh installed `{inst_id}` at generation {next_gen}"),
        evidence_digests: file_digests.clone(),
        unresolved_items: Vec::new(),
        recovery_options: Vec::new(),
        recorded_at_utc: Utc::now(),
    };
    store
        .commit_phase2(next_gen, &[instance], &claims, &op, &rcpt)
        .map_err(|msg| {
            ApiError::accepted_unknown(
                ErrorCode::AcceptedOutcomeUnresolved,
                op_id.clone(),
                msg,
                redactor,
            )
        })?;
    let _ = store.export_derived_host_lock(&paths.derived_host_lock_file());

    Ok(FreshInstallReport {
        instance_id: inst_id,
        recipe_id: manifest.id,
        recipe_version: manifest.version,
        already_installed: false,
        written_files,
        file_digests,
        generation: next_gen,
        operation_id: Some(op_id),
        receipt_id: Some(rcpt_id),
    })
}

fn has_verified_sqlite_or_marker(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    if dir.join(".keel-data-verified").is_file() {
        return true;
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_file()
                && let Ok(bytes) = fs::read(&p)
                && bytes.len() >= 100
                && &bytes[..16] == b"SQLite format 3\0"
            {
                return true;
            }
        }
    }
    false
}

fn rollback_created_files(paths: &[PathBuf]) {
    for p in paths.iter().rev() {
        let _ = fs::remove_file(p);
    }
}

fn activate_and_verify_installed_instance(
    paths: &HostPaths,
    binding: &keel_core::InstanceBinding,
    redactor: &SecretRedactor,
) -> Result<(), String> {
    match binding.driver {
        DriverKind::Systemd => {
            let is_user = binding.scope == ExecutionScope::User;
            let reload_spec = build_systemctl_spec_for_binding(
                binding,
                if is_user {
                    vec!["--user".to_string(), "daemon-reload".to_string()]
                } else {
                    vec!["daemon-reload".to_string()]
                },
            );
            let r_out = crate::drivers::run_bounded_command(&reload_spec, redactor)?;
            if r_out.exit_code != Some(0) {
                return Err(format!("systemctl daemon-reload failed: {}", r_out.stderr));
            }
            for comp in &binding.rendered_components {
                let unit = if comp.runtime_ref.contains('.') {
                    comp.runtime_ref.clone()
                } else {
                    format!("{}.service", comp.runtime_ref)
                };
                let mut start_args = Vec::new();
                if is_user {
                    start_args.push("--user".to_string());
                }
                start_args.extend(["enable".to_string(), "--now".to_string(), unit.clone()]);
                let start_spec = build_systemctl_spec_for_binding(binding, start_args);
                let s_out = crate::drivers::run_bounded_command(&start_spec, redactor)?;
                if s_out.exit_code != Some(0) {
                    return Err(format!(
                        "systemctl enable --now `{unit}` failed: {}",
                        s_out.stderr
                    ));
                }
            }
        }
        DriverKind::Compose => {
            for (proj, cfiles) in &binding.rendered_compose_projects {
                let full_cfiles: Vec<PathBuf> = cfiles
                    .iter()
                    .map(|cf| paths.root.join(cf.trim_start_matches('/')))
                    .collect();
                let work_dir = full_cfiles
                    .first()
                    .and_then(|p| p.parent().map(Path::to_path_buf))
                    .unwrap_or_else(|| PathBuf::from("/"));
                let spec = crate::drivers::ComposeProjectSpec {
                    project_name: proj.clone(),
                    working_dir: work_dir.clone(),
                    compose_files: full_cfiles,
                    profiles: Vec::new(),
                    env_file_ref: None,
                    component_digests: BTreeMap::new(),
                };
                let mut args = spec.base_compose_args();
                args.extend(["up".to_string(), "-d".to_string()]);
                let c_spec =
                    crate::drivers::BoundedCommandSpec::new("/usr/bin/docker", args, work_dir);
                let out = crate::drivers::run_bounded_command(&c_spec, redactor)?;
                if out.exit_code != Some(0) {
                    return Err(format!(
                        "docker compose up -d `{proj}` failed: {}",
                        out.stderr
                    ));
                }
            }
        }
        DriverKind::Apt | DriverKind::Nginx => {}
    }

    // Poll health probes up to 5 seconds so freshly started daemons bind their sockets before asserting!
    for probe in &binding.rendered_probes {
        let mut last_detail = String::new();
        let mut ok = false;
        for _ in 0..10 {
            let outcome = crate::drivers::ProbeRunner::evaluate_probe(paths, probe, true, redactor);
            if outcome.passed {
                ok = true;
                break;
            }
            last_detail = outcome.detail;
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        if !ok {
            return Err(format!(
                "post-install probe `{}` failed: {last_detail}",
                probe.id
            ));
        }
    }
    Ok(())
}

fn deactivate_and_cleanup_failed_install(
    paths: &HostPaths,
    binding: &keel_core::InstanceBinding,
    created_files: &[PathBuf],
    redactor: &SecretRedactor,
) {
    match binding.driver {
        DriverKind::Systemd => {
            let is_user = binding.scope == ExecutionScope::User;
            for comp in &binding.rendered_components {
                let unit = if comp.runtime_ref.contains('.') {
                    comp.runtime_ref.clone()
                } else {
                    format!("{}.service", comp.runtime_ref)
                };
                let mut args = Vec::new();
                if is_user {
                    args.push("--user".to_string());
                }
                args.extend(["disable".to_string(), "--now".to_string(), unit]);
                let spec = build_systemctl_spec_for_binding(binding, args);
                let _ = crate::drivers::run_bounded_command(&spec, redactor);
            }
            rollback_created_files(created_files);
            let mut rargs = Vec::new();
            if is_user {
                rargs.push("--user".to_string());
            }
            rargs.push("daemon-reload".to_string());
            let rspec = build_systemctl_spec_for_binding(binding, rargs);
            let _ = crate::drivers::run_bounded_command(&rspec, redactor);
        }
        DriverKind::Compose => {
            for (proj, cfiles) in &binding.rendered_compose_projects {
                let full_cfiles: Vec<PathBuf> = cfiles
                    .iter()
                    .map(|cf| paths.root.join(cf.trim_start_matches('/')))
                    .collect();
                let work_dir = full_cfiles
                    .first()
                    .and_then(|p| p.parent().map(Path::to_path_buf))
                    .unwrap_or_else(|| PathBuf::from("/"));
                let spec = crate::drivers::ComposeProjectSpec {
                    project_name: proj.clone(),
                    working_dir: work_dir.clone(),
                    compose_files: full_cfiles,
                    profiles: Vec::new(),
                    env_file_ref: None,
                    component_digests: BTreeMap::new(),
                };
                let mut args = spec.base_compose_args();
                args.push("down".to_string());
                let c_spec =
                    crate::drivers::BoundedCommandSpec::new("/usr/bin/docker", args, work_dir);
                let _ = crate::drivers::run_bounded_command(&c_spec, redactor);
            }
            rollback_created_files(created_files);
        }
        _ => rollback_created_files(created_files),
    }
}

pub(crate) fn build_systemctl_spec_for_binding(
    binding: &keel_core::InstanceBinding,
    systemctl_args: Vec<String>,
) -> crate::drivers::BoundedCommandSpec {
    if binding.scope == ExecutionScope::User
        && let Some(u) = &binding.service_user
        && let Some((uid, _gid)) = lookup_uid_gid_for_user(u)
    {
        let mut extra_env = BTreeMap::new();
        extra_env.insert("XDG_RUNTIME_DIR".to_string(), format!("/run/user/{uid}"));
        extra_env.insert(
            "DBUS_SESSION_BUS_ADDRESS".to_string(),
            format!("unix:path=/run/user/{uid}/bus"),
        );
        if is_process_euid_root() && uid != 0 && Path::new("/usr/sbin/runuser").is_file() {
            let mut ru_args = vec![
                "-u".to_string(),
                u.to_string(),
                "--".to_string(),
                "/usr/bin/systemctl".to_string(),
            ];
            ru_args.extend(systemctl_args);
            let mut spec =
                crate::drivers::BoundedCommandSpec::new("/usr/sbin/runuser", ru_args, "/");
            spec.extra_env = extra_env;
            return spec;
        }
        let mut spec =
            crate::drivers::BoundedCommandSpec::new("/usr/bin/systemctl", systemctl_args, "/");
        spec.extra_env = extra_env;
        return spec;
    }
    crate::drivers::BoundedCommandSpec::new("/usr/bin/systemctl", systemctl_args, "/")
}

pub(crate) fn is_process_euid_root() -> bool {
    #[cfg(unix)]
    {
        // Safe libc geteuid check via /proc/self/status fallback-free syscall
        fs::read_to_string("/proc/self/status").ok().and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .and_then(|euid| euid.parse::<u32>().ok())
        }) == Some(0)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub(crate) fn lookup_uid_gid_for_user(username: &str) -> Option<(u32, u32)> {
    let raw = fs::read_to_string("/etc/passwd").ok()?;
    for ln in raw.lines() {
        let mut parts = ln.split(':');
        let name = parts.next()?;
        let _pw = parts.next()?;
        let uid_s = parts.next()?;
        let gid_s = parts.next()?;
        if name == username {
            return Some((uid_s.parse().ok()?, gid_s.parse().ok()?));
        }
    }
    None
}

// ============================================================================
// K32: Pinned-Revision Selective Remote Fetch With Byte Budget & Zero Full-Clone Fallback
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectiveFetchBudget {
    pub max_files: usize,
    pub max_single_file_bytes: usize,
    pub max_total_bytes: usize,
    pub timeout_secs: u64,
}

impl Default for SelectiveFetchBudget {
    fn default() -> Self {
        Self {
            max_files: 32,
            max_single_file_bytes: 512 * 1024,
            max_total_bytes: 2 * 1024 * 1024,
            timeout_secs: 10,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchRequestRecord {
    pub requested_path: String,
    pub http_status: u16,
    pub bytes_received: usize,
    pub content_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectiveFetchReport {
    pub pinned_revision: String,
    pub selected_recipe_id: String,
    pub total_bytes: usize,
    pub requests: Vec<FetchRequestRecord>,
    pub staged_catalog_dir: String,
    pub fell_back_to_full_clone: bool,
}

/// Fetches ONLY `catalog.toml` and the files of `selected_recipe_id` at an exact 40-char commit revision (`K32`).
/// Logs every requested path and byte count, caches blobs by content address, stops cleanly on rate-limit (`429`/`403`),
/// disconnect, or byte budget overflow, and NEVER falls back to a full repository clone or rolls back existing apps!
pub fn selective_fetch_recipe_http(
    base_raw_url: &str,
    pinned_revision: &str,
    selected_recipe_id: &str,
    budget: &SelectiveFetchBudget,
    cas_cache_dir: &Path,
    staging_out_dir: &Path,
    redactor: &SecretRedactor,
) -> Result<SelectiveFetchReport, ApiError> {
    if pinned_revision.len() != 40
        || !pinned_revision
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ApiError::unaccepted(
            ErrorCode::InvalidInput,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "selective remote fetch requires a pinned 40-hex commit revision; got `{pinned_revision}`"
            ),
            redactor,
        ));
    }
    validate_safe_rel_path(selected_recipe_id, redactor)?;

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(budget.timeout_secs.max(1)))
        .build()
        .map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::TransportOrTargetUnavailable,
                RetrySemantics::SafeReadRetry,
                format!("HTTP client error: {e}"),
                redactor,
            )
        })?;

    fs::create_dir_all(cas_cache_dir).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            e.to_string(),
            redactor,
        )
    })?;
    let tmp_stage = staging_out_dir.join(format!("fetch-{pinned_revision}-{selected_recipe_id}"));
    fs::create_dir_all(tmp_stage.join("recipes").join(selected_recipe_id)).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            e.to_string(),
            redactor,
        )
    })?;

    let mut requests = Vec::new();
    let mut total_bytes = 0usize;

    let mut fetch_one = |rel_path: &str| -> Result<Vec<u8>, ApiError> {
        if requests.len() >= budget.max_files {
            return Err(ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!(
                    "selective fetch stopped: exceeded max_files budget ({}); full clone fallback disabled",
                    budget.max_files
                ),
                redactor,
            ));
        }
        let url = format!(
            "{}/{}/{}",
            base_raw_url.trim_end_matches('/'),
            pinned_revision,
            rel_path
        );
        let resp = client.get(&url).send().map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::TransportOrTargetUnavailable,
                RetrySemantics::SafeReadRetry,
                format!("bounded network disconnect fetching `{rel_path}`: {e}"),
                redactor,
            )
        })?;
        let status = resp.status().as_u16();
        if status == 429 || status == 403 {
            return Err(ApiError::unaccepted(
                ErrorCode::TransportOrTargetUnavailable,
                RetrySemantics::SafeReadRetry,
                format!(
                    "bounded stop on remote rate-limit/forbidden HTTP {status} for `{rel_path}`"
                ),
                redactor,
            ));
        }
        if status != 200 {
            return Err(ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!("remote path `{rel_path}` returned HTTP {status}"),
                redactor,
            ));
        }

        let mut buf = Vec::new();
        resp.take((budget.max_single_file_bytes + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| {
                ApiError::unaccepted(
                    ErrorCode::TransportOrTargetUnavailable,
                    RetrySemantics::SafeReadRetry,
                    format!("stream read error on `{rel_path}`: {e}"),
                    redactor,
                )
            })?;

        if buf.len() > budget.max_single_file_bytes
            || total_bytes + buf.len() > budget.max_total_bytes
        {
            return Err(ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!(
                    "selective fetch stopped: exceeded byte budget ({} B); full clone fallback disabled",
                    budget.max_total_bytes
                ),
                redactor,
            ));
        }

        total_bytes += buf.len();
        let sha = sha256_hex(&buf);
        let _ = fs::write(cas_cache_dir.join(&sha), &buf);
        requests.push(FetchRequestRecord {
            requested_path: format!("{pinned_revision}/{rel_path}"),
            http_status: status,
            bytes_received: buf.len(),
            content_sha256: sha,
        });
        Ok(buf)
    };

    // 1. Fetch `catalog.toml`
    let cat_bytes = fetch_one("catalog.toml")?;
    fs::write(tmp_stage.join("catalog.toml"), &cat_bytes).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            e.to_string(),
            redactor,
        )
    })?;

    // 2. Fetch `recipes/<selected_recipe_id>/recipe.toml`
    let recipe_rel = format!("recipes/{selected_recipe_id}/recipe.toml");
    let rec_bytes = fetch_one(&recipe_rel)?;
    let rec_str = String::from_utf8_lossy(&rec_bytes);
    let manifest = keel_core::recipe::parse_recipe_str(&rec_str)
        .map_err(|e| ApiError::from_core(&e, redactor))?;
    fs::write(tmp_stage.join(&recipe_rel), &rec_bytes).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            e.to_string(),
            redactor,
        )
    })?;

    // 3. Fetch ONLY templates declared by `manifest.files` for this single recipe!
    for f in &manifest.files {
        validate_safe_rel_path(&f.template, redactor)?;
        let tmpl_rel = format!("recipes/{selected_recipe_id}/{}", f.template);
        let tmpl_bytes = fetch_one(&tmpl_rel)?;
        let dest = tmp_stage.join(&tmpl_rel);
        if let Some(p) = dest.parent() {
            let _ = fs::create_dir_all(p);
        }
        fs::write(&dest, &tmpl_bytes).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InternalHostError,
                RetrySemantics::DoNotRetryFixInput,
                e.to_string(),
                redactor,
            )
        })?;
    }

    Ok(SelectiveFetchReport {
        pinned_revision: pinned_revision.to_string(),
        selected_recipe_id: selected_recipe_id.to_string(),
        total_bytes,
        requests,
        staged_catalog_dir: tmp_stage.display().to_string(),
        fell_back_to_full_clone: false,
    })
}

// ============================================================================
// K33 & K34: Blank-Disk Stateful DB + Files Restore, Verification, & Rollback Copy
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalEncryptionMeta {
    pub tool: String, // e.g. "age-v1" or "openssl-aes256gcm"
    pub key_ref_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupEntrySpec {
    pub rel_path: String,
    pub target_path: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub sha256: String,
    #[serde(default)]
    pub sqlite_table_row_counts: BTreeMap<String, u64>,
    #[serde(default)]
    pub expected_login_record_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupSnapshotManifest {
    pub schema_version: String,
    pub snapshot_id: String,
    pub instance_id: String,
    pub consistency_group: String,
    pub captured_at_utc: DateTime<Utc>,
    #[serde(default)]
    pub encrypted_envelope: Option<ExternalEncryptionMeta>,
    pub entries: Vec<BackupEntrySpec>,
    pub available: bool,
    pub rehearsal_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatefulRestoreReport {
    pub snapshot_id: String,
    pub consistency_group: String,
    pub restored_paths: Vec<String>,
    pub verified_sqlite_rows: BTreeMap<String, u64>,
    pub verified_login_records: usize,
    pub rollback_copy_dir: Option<String>,
}

/// Restores a stateful application's database and files from a verified off-host backup snapshot (`K33`, `K34`, `B14`):
/// - Rejects wrong `snapshot_id` or `consistency_group` (`K34` wrong restore point guard).
/// - Saves a pre-restore rollback copy of any existing target files so an interrupted restore can roll back cleanly (`K34`).
/// - Verifies SHA-256 digests, sets Unix permissions (`mode`) & `chown(uid, gid)` (when root), queries restored SQLite tables
///   to verify exact row counts and login record digests BEFORE allowing dependent services to start (`K33`).
#[allow(clippy::too_many_arguments)]
pub fn restore_stateful_snapshot(
    paths: &HostPaths,
    snapshot_dir: &Path,
    expected_snapshot_id: &str,
    expected_consistency_group: &str,
    inject_interrupt_mid_restore: bool,
    redactor: &SecretRedactor,
) -> Result<StatefulRestoreReport, ApiError> {
    let manifest_path = snapshot_dir.join("snapshot-manifest.json");
    let raw = fs::read_to_string(&manifest_path).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::PreflightDependencyMissing,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "missing backup snapshot manifest `{}`: {e}",
                manifest_path.display()
            ),
            redactor,
        )
    })?;
    let manifest: BackupSnapshotManifest = serde_json::from_str(&raw).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InvalidInput,
            RetrySemantics::DoNotRetryFixInput,
            format!("invalid snapshot-manifest.json: {e}"),
            redactor,
        )
    })?;

    if manifest.schema_version != BACKUP_SCHEMA_V1 {
        return Err(ApiError::unaccepted(
            ErrorCode::UnsupportedVersion,
            RetrySemantics::DoNotRetryFixInput,
            format!("unsupported backup schema `{}`", manifest.schema_version),
            redactor,
        ));
    }
    if !manifest.available {
        return Err(ApiError::unaccepted(
            ErrorCode::PreflightDependencyMissing,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "backup snapshot `{}` is marked unavailable",
                manifest.snapshot_id
            ),
            redactor,
        ));
    }
    if manifest.snapshot_id != expected_snapshot_id
        || manifest.consistency_group != expected_consistency_group
    {
        return Err(ApiError::unaccepted(
            ErrorCode::ConflictOrDrift,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "restore point mismatch: expected ({expected_snapshot_id}, {expected_consistency_group}), got ({}, {})",
                manifest.snapshot_id, manifest.consistency_group
            ),
            redactor,
        ));
    }

    let _lock = HostWriteLock::acquire(&paths.writer_lock_file()).map_err(|msg| {
        ApiError::unaccepted(
            ErrorCode::HostLockBusy,
            RetrySemantics::SafeReadRetry,
            msg,
            redactor,
        )
    })?;

    let store =
        StateStore::open_or_init(&paths.state_db_file(), "local-host", 1).map_err(|msg| {
            ApiError::unaccepted(
                ErrorCode::InternalHostError,
                RetrySemantics::DoNotRetryFixInput,
                msg,
                redactor,
            )
        })?;
    let meta = store.read_host_meta().map_err(|msg| {
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            msg,
            redactor,
        )
    })?;

    let authorized_frozen_recovery = std::env::var("KEEL_AUTHORIZED_FROZEN_RECOVERY")
        .ok()
        .as_deref()
        == Some("1");
    if let Some(reason) = &meta.frozen_reason
        && !authorized_frozen_recovery
    {
        return Err(ApiError::unaccepted(
            ErrorCode::ForwardMigrationFrozen,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "host writes are frozen (`{reason}`); pass explicit operator frozen-recovery authorization to restore"
            ),
            redactor,
        ));
    }

    // 1. Pre-verify ALL payload files in snapshot AND validate SQLite row counts/login digests
    //    inside an isolated STAGING directory BEFORE touching ANY live target path (`R3A.2` / `F6` / `K33` / `K34`)!
    let staging_dir = paths
        .var_lib_keel_dir()
        .join("restore-staging")
        .join(format!("{}-{}", manifest.snapshot_id, Uuid::new_v4()));
    fs::create_dir_all(&staging_dir).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            e.to_string(),
            redactor,
        )
    })?;

    let mut staged_items: Vec<(&BackupEntrySpec, PathBuf)> =
        Vec::with_capacity(manifest.entries.len());
    let mut verified_sqlite_rows = BTreeMap::new();
    let mut verified_login_records = 0usize;

    let staging_validation: Result<(), ApiError> = (|| {
        for (idx, entry) in manifest.entries.iter().enumerate() {
            validate_safe_rel_path(&entry.rel_path, redactor)?;
            let src = snapshot_dir.join(&entry.rel_path);
            let bytes = fs::read(&src).map_err(|e| {
                ApiError::unaccepted(
                    ErrorCode::PreflightDependencyMissing,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("snapshot missing payload `{}`: {e}", entry.rel_path),
                    redactor,
                )
            })?;
            let actual_sha = sha256_hex(&bytes);
            if actual_sha != entry.sha256 {
                return Err(ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!(
                        "snapshot payload `{}` SHA-256 mismatch: expected {}, got {actual_sha}",
                        entry.rel_path, entry.sha256
                    ),
                    redactor,
                ));
            }

            let staged_file = staging_dir.join(format!("staged-{idx}.payload"));
            fs::write(&staged_file, &bytes).map_err(|e| {
                ApiError::unaccepted(
                    ErrorCode::InternalHostError,
                    RetrySemantics::DoNotRetryFixInput,
                    e.to_string(),
                    redactor,
                )
            })?;
            apply_unix_ownership_and_mode(&staged_file, entry.uid, entry.gid, entry.mode);

            // Validate SQLite integrity, table row counts, AND login credential digest on `staged_file`
            // BEFORE any live file on disk is overwritten (`F6`)!
            if !entry.sqlite_table_row_counts.is_empty()
                || entry.expected_login_record_sha256.is_some()
            {
                let conn = Connection::open_with_flags(
                    &staged_file,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .map_err(|e| {
                    ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        format!("failed opening staged SQLite DB `{}`: {e}", entry.rel_path),
                        redactor,
                    )
                })?;

                let ic: String = conn
                    .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                    .map_err(|e| {
                        ApiError::unaccepted(
                            ErrorCode::InvalidInput,
                            RetrySemantics::DoNotRetryFixInput,
                            format!("staged SQLite integrity_check failed: {e}"),
                            redactor,
                        )
                    })?;
                if !ic.trim().eq_ignore_ascii_case("ok") {
                    return Err(ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        format!("staged SQLite DB `{}` corrupt: {ic}", entry.rel_path),
                        redactor,
                    ));
                }

                for (table, expected_rows) in &entry.sqlite_table_row_counts {
                    if !table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        return Err(ApiError::unaccepted(
                            ErrorCode::InvalidInput,
                            RetrySemantics::DoNotRetryFixInput,
                            format!("invalid SQLite table identifier `{table}`"),
                            redactor,
                        ));
                    }
                    let actual_rows: i64 = conn
                        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                        .map_err(|e| {
                            ApiError::unaccepted(
                                ErrorCode::InvalidInput,
                                RetrySemantics::DoNotRetryFixInput,
                                format!("failed counting table `{table}` in staged DB: {e}"),
                                redactor,
                            )
                        })?;
                    if actual_rows as u64 != *expected_rows {
                        return Err(ApiError::unaccepted(
                            ErrorCode::InvalidInput,
                            RetrySemantics::DoNotRetryFixInput,
                            format!(
                                "staged SQLite row count mismatch in `{table}`: expected {expected_rows}, got {actual_rows} (live target untouched)"
                            ),
                            redactor,
                        ));
                    }
                    verified_sqlite_rows
                        .insert(format!("{}:{table}", entry.rel_path), actual_rows as u64);
                }

                if let Some(exp_login_sha) = &entry.expected_login_record_sha256 {
                    let token_hash: String = conn
                        .query_row(
                            "SELECT credential_hash FROM users ORDER BY id ASC LIMIT 1",
                            [],
                            |r| r.get(0),
                        )
                        .map_err(|e| {
                            ApiError::unaccepted(
                                ErrorCode::InvalidInput,
                                RetrySemantics::DoNotRetryFixInput,
                                format!("failed verifying login table in staged DB: {e}"),
                                redactor,
                            )
                        })?;
                    if &sha256_hex(token_hash.as_bytes()) != exp_login_sha
                        && &token_hash != exp_login_sha
                    {
                        return Err(ApiError::unaccepted(
                            ErrorCode::InvalidInput,
                            RetrySemantics::DoNotRetryFixInput,
                            "staged user login credential digest mismatch (live target untouched)",
                            redactor,
                        ));
                    }
                    verified_login_records += 1;
                }
            }
            staged_items.push((entry, staged_file));
        }
        Ok(())
    })();

    let op_id = format!("op-restore-{}", Uuid::new_v4());
    let plan_tag = format!(
        "restore:{}:{}",
        manifest.consistency_group, manifest.snapshot_id
    );

    if let Err(validation_err) = staging_validation {
        let _ = fs::remove_dir_all(&staging_dir);
        let failed_op = Operation {
            operation_id: op_id,
            idempotency_key: format!("idem-restore-failed-{}", Uuid::new_v4()),
            plan_id: plan_tag,
            host_id: meta.host_id,
            trust_epoch: meta.trust_epoch,
            principal: "operator".to_string(),
            accepted_at_utc: Utc::now(),
            finished_at_utc: Some(Utc::now()),
            status: OperationStatus::FailedPrecheck,
            before_generation: meta.generation,
            after_generation: meta.generation,
            step_records: Vec::new(),
        };
        let _ = store.upsert_operation(&failed_op);
        return Err(validation_err);
    }

    // 2. Persist `OperationStatus::Accepted` BEFORE mutating live target paths (`R2.1` / `F6`)!
    let mut op = Operation {
        operation_id: op_id.clone(),
        idempotency_key: format!("idem-{op_id}"),
        plan_id: plan_tag.clone(),
        host_id: meta.host_id.clone(),
        trust_epoch: meta.trust_epoch,
        principal: "operator".to_string(),
        accepted_at_utc: Utc::now(),
        finished_at_utc: None,
        status: OperationStatus::Accepted,
        before_generation: meta.generation,
        after_generation: meta.generation,
        step_records: Vec::new(),
    };
    let _ = store.upsert_operation(&op);

    // 3. Save rollback copy of any existing live files (`K34` rollback copy rehearsal)
    let rollback_dir = paths
        .var_lib_keel_dir()
        .join("restore-rollback")
        .join(&manifest.snapshot_id);
    fs::create_dir_all(&rollback_dir).map_err(|e| {
        let _ = fs::remove_dir_all(&staging_dir);
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            e.to_string(),
            redactor,
        )
    })?;
    let mut prior_backups: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    for (idx, (entry, _)) in staged_items.iter().enumerate() {
        let dest = paths.root.join(entry.target_path.trim_start_matches('/'));
        if dest.is_file() {
            let old_bytes = fs::read(&dest).ok();
            if let Some(b) = &old_bytes {
                let _ = fs::write(rollback_dir.join(format!("entry-{idx}.bak")), b);
            }
            prior_backups.push((dest, old_bytes));
        } else {
            prior_backups.push((dest, None));
        }
    }

    // 4. Switch pre-validated staged files into live destination atomically; roll back all on interruption!
    let mut restored_paths = Vec::new();
    let mut step_records = Vec::new();
    let env_interrupt =
        std::env::var("KEEL_FAULT_INJECT").ok().as_deref() == Some("mid_restore_interrupt");

    for (idx, (entry, staged_file)) in staged_items.iter().enumerate() {
        if (inject_interrupt_mid_restore || env_interrupt) && idx > 0 {
            for (dest, prior_opt) in &prior_backups {
                match prior_opt {
                    Some(old) => {
                        let _ = fs::write(dest, old);
                    }
                    None => {
                        let _ = fs::remove_file(dest);
                    }
                }
            }
            let _ = fs::remove_dir_all(&staging_dir);
            op.status = OperationStatus::Compensated;
            op.finished_at_utc = Some(Utc::now());
            let _ = store.upsert_operation(&op);
            return Err(ApiError::accepted_unknown(
                ErrorCode::AcceptedOutcomeUnresolved,
                op_id,
                "restore interrupted mid-flight; rolled back partial files to pre-restore state",
                redactor,
            ));
        }

        let dest = &prior_backups[idx].0;
        let switch_res: Result<(), std::io::Error> = (|| {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let tmp_dest = dest.with_extension("restore.tmp");
            fs::copy(staged_file, &tmp_dest)?;
            apply_unix_ownership_and_mode(&tmp_dest, entry.uid, entry.gid, entry.mode);
            fs::rename(&tmp_dest, dest)?;
            Ok(())
        })();

        if let Err(e) = switch_res {
            for (rb_dest, prior_opt) in &prior_backups {
                match prior_opt {
                    Some(old) => {
                        let _ = fs::write(rb_dest, old);
                    }
                    None => {
                        let _ = fs::remove_file(rb_dest);
                    }
                }
            }
            let _ = fs::remove_dir_all(&staging_dir);
            op.status = OperationStatus::Unresolved;
            op.finished_at_utc = Some(Utc::now());
            let _ = store.upsert_operation(&op);
            return Err(ApiError::accepted_unknown(
                ErrorCode::AcceptedOutcomeUnresolved,
                op_id,
                format!("restore filesystem switch failed and rolled back: {e}"),
                redactor,
            ));
        }

        step_records.push(keel_core::StepExecutionRecord {
            step_index: idx,
            target_resource: entry.target_path.clone(),
            pre_digest: prior_backups[idx].1.as_ref().map(|b| sha256_hex(b)),
            post_digest: Some(entry.sha256.clone()),
            executed: true,
            outcome: "restored_verified".to_string(),
        });
        restored_paths.push(entry.target_path.clone());
    }
    let _ = fs::remove_dir_all(&staging_dir);

    // 5. Write verified readiness proof for consistency group & commit Operation + Receipt (`R3A.2`)!
    let proofs_dir = paths.var_lib_keel_dir().join("restore-proofs");
    let _ = fs::create_dir_all(&proofs_dir);
    let proof_json = serde_json::json!({
        "schema": "keel.restore-readiness-proof.v1",
        "snapshot_id": manifest.snapshot_id,
        "consistency_group": manifest.consistency_group,
        "operation_id": op_id,
        "restored_paths": restored_paths,
        "verified_sqlite_rows": verified_sqlite_rows,
        "verified_login_records": verified_login_records,
        "verified_at_utc": Utc::now(),
    });
    let _ = fs::write(
        proofs_dir.join(format!("{}.json", manifest.consistency_group)),
        serde_json::to_vec_pretty(&proof_json).unwrap_or_default(),
    );

    let next_gen = meta.generation + 1;
    op.status = OperationStatus::Applied;
    op.after_generation = next_gen;
    op.finished_at_utc = Some(Utc::now());
    op.step_records = step_records;
    let rcpt = Receipt {
        receipt_id: format!("rcpt-restore-{}", Uuid::new_v4()),
        operation_id: op_id,
        plan_id: plan_tag,
        host_id: meta.host_id,
        status: OperationStatus::Applied,
        generation_advanced: true,
        final_generation: next_gen,
        summary: format!(
            "restored verified snapshot `{}` (group `{}`)",
            manifest.snapshot_id, manifest.consistency_group
        ),
        evidence_digests: BTreeMap::new(),
        unresolved_items: Vec::new(),
        recovery_options: Vec::new(),
        recorded_at_utc: Utc::now(),
    };
    let _ = store.commit_phase2(next_gen, &[], &[], &op, &rcpt);
    if authorized_frozen_recovery {
        let _ = store.set_frozen_reason(None);
    }
    let _ = store.export_derived_host_lock(&paths.derived_host_lock_file());

    Ok(StatefulRestoreReport {
        snapshot_id: manifest.snapshot_id,
        consistency_group: manifest.consistency_group,
        restored_paths,
        verified_sqlite_rows,
        verified_login_records,
        rollback_copy_dir: Some(rollback_dir.display().to_string()),
    })
}

fn collect_regular_files(
    root: &Path,
    current: &Path,
    prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
    redactor: &SecretRedactor,
) -> Result<(), ApiError> {
    let entries = fs::read_dir(current).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InvalidInput,
            RetrySemantics::DoNotRetryFixInput,
            e.to_string(),
            redactor,
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                e.to_string(),
                redactor,
            )
        })?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                e.to_string(),
                redactor,
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(ApiError::unaccepted(
                ErrorCode::HighRiskFieldRejected,
                RetrySemantics::DoNotRetryFixInput,
                format!("symlink `{}` prohibited in bundle input", p.display()),
                redactor,
            ));
        }
        if meta.is_dir() {
            collect_regular_files(root, &p, prefix, out, redactor)?;
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((format!("{prefix}/{rel}"), p));
        }
    }
    Ok(())
}

fn validate_safe_rel_path(rel: &str, redactor: &SecretRedactor) -> Result<(), ApiError> {
    if rel.is_empty() || rel.starts_with('/') || rel.starts_with('\\') || rel.contains(':') {
        return Err(ApiError::unaccepted(
            ErrorCode::HighRiskFieldRejected,
            RetrySemantics::DoNotRetryFixInput,
            format!("unsafe or absolute bundle path `{rel}` rejected"),
            redactor,
        ));
    }
    let p = Path::new(rel);
    if p.components().any(|c| {
        matches!(
            c,
            PathComponent::ParentDir | PathComponent::RootDir | PathComponent::Prefix(_)
        )
    }) {
        return Err(ApiError::unaccepted(
            ErrorCode::HighRiskFieldRejected,
            RetrySemantics::DoNotRetryFixInput,
            format!("path traversal in `{rel}` rejected"),
            redactor,
        ));
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

#[cfg(unix)]
fn apply_unix_ownership_and_mode(path: &Path, uid: u32, gid: u32, mode: u32) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o7777));
    if unsafe { libc::geteuid() } == 0
        && let Ok(c_path) = CString::new(path.as_os_str().as_bytes())
    {
        unsafe {
            let _ = libc::chown(c_path.as_ptr(), uid, gid);
        }
    }
}

#[cfg(not(unix))]
fn apply_unix_ownership_and_mode(_path: &Path, _uid: u32, _gid: u32, _mode: u32) {}

#[allow(dead_code)]
fn _unused_fault(_f: FaultPoint) {}
