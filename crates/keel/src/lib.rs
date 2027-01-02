use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use keel_api::{
    API_SCHEMA_V1, ApiError, ApiRequest, ApiResponse, ErrorCode, RetrySemantics, SecretRedactor,
};
use keel_core::{
    CatalogDoctorReport, CatalogInitMode, CatalogInitReport, DiffReport, DriverKind,
    ExecutionScope, LintReport, MigrationReport, ObservationState, Plan, PlanAction, Receipt,
    RecipeTestReport, TypedValue, doctor_catalog, export_all_schemas, init_catalog,
    init_recipe_scaffold, lint_catalog, lint_recipe_dir, migrate_catalog, restore_catalog_backup,
    test_catalog_recipes,
};
use keel_host::{
    DerivedHostLock, DetectedHostInfo, FleetBatchRolloutReport, FleetStatusReport,
    FreshInstallReport, HistoryReport, HostBackend, HostEngine, HostMetaRecord, HostPaths,
    InspectReport, InstanceLogsReport, InstanceProbeReport, InstanceStatusReport, LinuxHostBackend,
    NginxDriver, NginxTopologyReport, OfflineBundleManifest, RpcOperationLookup,
    SelectiveFetchBudget, SelectiveFetchReport, ServiceLifecycleAction, StateStore,
    StatefulRestoreReport, SystemdDriver, SystemdUnitInspection, TargetRolloutState,
    UninstallReport, VerifyReport, fleet_query_operation, fleet_rollout_bundle, fleet_status,
    fresh_install_from_recipe_dir_with_context, pack_offline_bundle, restore_stateful_snapshot,
    selective_fetch_recipe_http, verify_and_extract_bundle,
};
use serde::Serialize;
use uuid::Uuid;

pub fn parse_inputs_file(
    path: &Path,
    section: Option<&str>,
    redactor: &SecretRedactor,
) -> Result<BTreeMap<String, TypedValue>, ApiError> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InvalidInput,
            RetrySemantics::DoNotRetryFixInput,
            format!("failed reading inputs file `{}`: {e}", path.display()),
            redactor,
        )
    })?;

    let is_json = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|e| e.eq_ignore_ascii_case("json"))
        .unwrap_or(false)
        || raw.trim_start().starts_with('{');

    if is_json {
        let root: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!("invalid JSON in inputs file `{}`: {e}", path.display()),
                redactor,
            )
        })?;
        let mut cur = &root;
        if let Some(sec) = section {
            for seg in sec.split('.').filter(|s| !s.is_empty()) {
                cur = cur.get(seg).ok_or_else(|| {
                    ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        format!("inputs section `{sec}` not found in `{}`", path.display()),
                        redactor,
                    )
                })?;
            }
        } else if let Some(obj) = cur.as_object()
            && obj.len() == 1
            && let Some(inner) = obj.get("inputs").or_else(|| obj.get("params"))
            && inner.is_object()
        {
            cur = inner;
        }
        let Some(map) = cur.as_object() else {
            return Err(ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!(
                    "inputs target in `{}` must be a key-value map",
                    path.display()
                ),
                redactor,
            ));
        };
        let mut out = BTreeMap::new();
        for (k, v) in map {
            let tv = match v {
                serde_json::Value::Bool(b) => TypedValue::Bool(*b),
                serde_json::Value::Number(n) => {
                    let Some(i) = n.as_i64() else {
                        return Err(ApiError::unaccepted(
                            ErrorCode::InvalidInput,
                            RetrySemantics::DoNotRetryFixInput,
                            format!("input `{k}` must be an integer, bool, string, or string_list"),
                            redactor,
                        ));
                    };
                    TypedValue::Int(i)
                }
                serde_json::Value::String(s) => TypedValue::String(s.clone()),
                serde_json::Value::Array(arr) => {
                    let mut items = Vec::with_capacity(arr.len());
                    for item in arr {
                        let Some(s) = item.as_str() else {
                            return Err(ApiError::unaccepted(
                                ErrorCode::InvalidInput,
                                RetrySemantics::DoNotRetryFixInput,
                                format!("array input `{k}` must contain only strings"),
                                redactor,
                            ));
                        };
                        items.push(s.to_string());
                    }
                    TypedValue::List(items)
                }
                _ => {
                    return Err(ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        format!("unsupported JSON value type for input `{k}`"),
                        redactor,
                    ));
                }
            };
            out.insert(k.clone(), tv);
        }
        Ok(out)
    } else {
        let root: toml::Value = toml::from_str(&raw).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!("invalid TOML in inputs file `{}`: {e}", path.display()),
                redactor,
            )
        })?;
        let mut cur = &root;
        if let Some(sec) = section {
            for seg in sec.split('.').filter(|s| !s.is_empty()) {
                cur = cur.get(seg).ok_or_else(|| {
                    ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        format!("inputs section `{sec}` not found in `{}`", path.display()),
                        redactor,
                    )
                })?;
            }
        } else if let Some(tbl) = cur.as_table()
            && tbl.len() == 1
            && let Some(inner) = tbl.get("inputs").or_else(|| tbl.get("params"))
            && inner.is_table()
        {
            cur = inner;
        }
        let Some(tbl) = cur.as_table() else {
            return Err(ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!("inputs target in `{}` must be a TOML table", path.display()),
                redactor,
            ));
        };
        let mut out = BTreeMap::new();
        for (k, v) in tbl {
            let tv = match v {
                toml::Value::Boolean(b) => TypedValue::Bool(*b),
                toml::Value::Integer(i) => TypedValue::Int(*i),
                toml::Value::String(s) => TypedValue::String(s.clone()),
                toml::Value::Array(arr) => {
                    let mut items = Vec::with_capacity(arr.len());
                    for item in arr {
                        let Some(s) = item.as_str() else {
                            return Err(ApiError::unaccepted(
                                ErrorCode::InvalidInput,
                                RetrySemantics::DoNotRetryFixInput,
                                format!("array input `{k}` must contain only strings"),
                                redactor,
                            ));
                        };
                        items.push(s.to_string());
                    }
                    TypedValue::List(items)
                }
                _ => {
                    return Err(ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        format!(
                            "unsupported TOML value type for input `{k}` (use `--inputs-section` for nested tables)"
                        ),
                        redactor,
                    ));
                }
            };
            out.insert(k.clone(), tv);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone)]
pub enum ManagementCommand {
    Inspect,
    AdoptPlan {
        catalog_dir: PathBuf,
        instance: Option<String>,
    },
    AdoptPlanWithParams {
        catalog_dir: PathBuf,
        instance: Option<String>,
        params: BTreeMap<String, TypedValue>,
    },
    ConfigPlan {
        instance_id: String,
        catalog_dir: PathBuf,
        params: BTreeMap<String, TypedValue>,
    },
    UpgradePlan {
        instance_id: String,
        catalog_dir: PathBuf,
        to_version: String,
        component: Option<String>,
        params: BTreeMap<String, TypedValue>,
    },
    Apply {
        plan_id: String,
        target_override: Option<String>,
    },
    Detach {
        instance_id: String,
    },
    DetachWithHandback {
        instance_id: String,
        handback_legacy: bool,
    },
    Uninstall {
        instance_id: String,
        purge: bool,
        approve_purge: bool,
    },
    Verify,
    History,
    OperationGet {
        operation_id: String,
    },
    CatalogInit {
        dir: PathBuf,
        existing: bool,
    },
    CatalogDoctor {
        dir: PathBuf,
    },
    CatalogMigrate {
        dir: PathBuf,
        dry_run: bool,
        restore_backup: bool,
    },
    CatalogFetch {
        base_url: String,
        revision: String,
        recipe_id: String,
        out_dir: PathBuf,
        cache_dir: Option<PathBuf>,
        max_bytes: usize,
        max_requests: usize,
        timeout_secs: u64,
    },
    RecipeInit {
        dir: PathBuf,
        driver: DriverKind,
    },
    RecipeLint {
        path: PathBuf,
        include_examples: bool,
    },
    RecipeTest {
        dir: PathBuf,
        include_examples: bool,
    },
    SchemaExport {
        out_dir: PathBuf,
    },
    ServiceUnitStatus {
        unit_name: String,
        scope: Option<ExecutionScope>,
        user: Option<String>,
        live: bool,
    },
    ServiceNginxTopology,
    ServiceStatus {
        instance_id: String,
    },
    ServiceLogs {
        instance_id: String,
        lines: usize,
    },
    ServiceProbe {
        instance_id: String,
    },
    ServiceDiff {
        instance_id: String,
        catalog_dir: Option<PathBuf>,
        to_version: Option<String>,
        params: BTreeMap<String, TypedValue>,
    },
    ServiceLifecycle {
        instance_id: String,
        action: ServiceLifecycleAction,
    },
    BundlePack {
        catalog_dir: PathBuf,
        recipe_id: String,
        target_arch: String,
        out_path: PathBuf,
    },
    BundleVerify {
        bundle_path: PathBuf,
        expected_arch: String,
    },
    BundleInstall {
        bundle_path: PathBuf,
        instance_id: Option<String>,
        data_verified_ready: bool,
    },
    BundleInstallWithParams {
        bundle_path: PathBuf,
        instance_id: Option<String>,
        params: BTreeMap<String, TypedValue>,
        data_verified_ready: bool,
    },
    BackupRestore {
        snapshot_dir: PathBuf,
        snapshot_id: String,
        consistency_group: String,
    },
    HostRotateEpoch {
        new_host_id: Option<String>,
    },
    HostMigrateState {
        backup_path: PathBuf,
        rollback: bool,
    },
    HostRebuildLock,
    FleetStatus {
        inventory_path: PathBuf,
        targets: Vec<String>,
        timeout_ms: u64,
    },
    FleetRolloutBundle {
        inventory_path: PathBuf,
        targets: Vec<String>,
        batch_id: String,
        remote_bundle_path: PathBuf,
        instance_id: Option<String>,
        timeout_ms: u64,
    },
    FleetQueryOperation {
        inventory_path: PathBuf,
        target_id: String,
        idempotency_key: String,
        timeout_ms: u64,
    },
    RequireInteractiveConfirmation,
}

#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    pub exit_code: i32,
    pub ok: bool,
    pub error_code: Option<ErrorCode>,
    pub json_output: String,
    pub text_output: String,
}

/// Unified single management use-case entry point shared 1:1 across CLI text, CLI `--json`, and Rust library callers (G01 / K03).
pub struct ManagementService<B: HostBackend> {
    pub engine: HostEngine<B>,
    pub principal: String,
    pub capabilities: Vec<keel_core::Capability>,
    pub idempotency_key: Option<String>,
    pub is_tty: bool,
}

impl ManagementService<LinuxHostBackend> {
    pub fn new_linux(root: PathBuf, principal: String, redactor: SecretRedactor) -> Self {
        Self {
            engine: HostEngine::new(HostPaths::new(root), LinuxHostBackend::new(), redactor),
            principal,
            capabilities: DetectedHostInfo::full_capabilities(),
            idempotency_key: None,
            is_tty: std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        }
    }
}

impl<B: HostBackend> ManagementService<B> {
    pub fn new_with_backend(
        paths: HostPaths,
        backend: B,
        principal: String,
        redactor: SecretRedactor,
    ) -> Self {
        Self {
            engine: HostEngine::new(paths, backend, redactor),
            principal,
            capabilities: DetectedHostInfo::full_capabilities(),
            idempotency_key: None,
            is_tty: false,
        }
    }

    fn make_req<T>(&self, payload: T, is_write: bool) -> Result<ApiRequest<T>, ApiError> {
        let (host, _, _) = self.engine.current_host_state()?;
        let idem = if is_write {
            Some(
                self.idempotency_key
                    .clone()
                    .unwrap_or_else(|| format!("idem-{}", Uuid::new_v4())),
            )
        } else {
            self.idempotency_key.clone()
        };
        Ok(ApiRequest {
            schema_version: API_SCHEMA_V1.to_string(),
            request_id: format!("req-{}", Uuid::new_v4()),
            idempotency_key: idem,
            target_identity: host.host_id,
            target_epoch: host.trust_epoch,
            principal: self.principal.clone(),
            capabilities: self.capabilities.clone(),
            expected_generation: Some(host.generation),
            payload,
        })
    }

    pub fn execute(&self, cmd: ManagementCommand) -> ExecutionOutcome {
        let req_id = format!("req-{}", Uuid::new_v4());
        match cmd {
            ManagementCommand::RequireInteractiveConfirmation => {
                if !self.is_tty {
                    let err = ApiError::unaccepted(
                        ErrorCode::NonInteractiveInputRequired,
                        RetrySemantics::DoNotRetryFixInput,
                        "interactive confirmation refused on non-TTY stream; pass an explicit sealed plan ID",
                        &self.engine.redactor,
                    );
                    return self.render_response::<serde_json::Value>(
                        ApiResponse::failure(req_id, err),
                        |_| String::new(),
                    );
                }
                self.render_response(
                    ApiResponse::success(req_id, serde_json::json!({"tty": true})),
                    |_| "TTY interactive mode available".to_string(),
                )
            }
            ManagementCommand::Inspect => match self.make_req((), false) {
                Ok(req) => {
                    let resp = self.engine.inspect(&req);
                    self.render_response(resp, format_inspect_text)
                }
                Err(e) => self
                    .render_response::<InspectReport>(ApiResponse::failure(req_id, e), |_| {
                        String::new()
                    }),
            },
            ManagementCommand::AdoptPlan {
                catalog_dir,
                instance,
            } => match self.make_req((catalog_dir, instance), false) {
                Ok(req) => {
                    let resp = self.engine.plan_adopt(&req);
                    self.render_response(resp, format_plan_text)
                }
                Err(e) => {
                    self.render_response::<Plan>(ApiResponse::failure(req_id, e), |_| String::new())
                }
            },
            ManagementCommand::AdoptPlanWithParams {
                catalog_dir,
                instance,
                params,
            } => match self.make_req((catalog_dir, instance, params), false) {
                Ok(req) => {
                    let resp = self.engine.plan_adopt_with_params(&req);
                    self.render_response(resp, format_plan_text)
                }
                Err(e) => {
                    self.render_response::<Plan>(ApiResponse::failure(req_id, e), |_| String::new())
                }
            },
            ManagementCommand::ConfigPlan {
                instance_id,
                catalog_dir,
                params,
            } => match self.make_req(
                (
                    instance_id,
                    catalog_dir,
                    PlanAction::Configure,
                    None,
                    None,
                    params,
                ),
                false,
            ) {
                Ok(req) => {
                    let resp = self.engine.plan_mutation(&req);
                    self.render_response(resp, format_plan_text)
                }
                Err(e) => {
                    self.render_response::<Plan>(ApiResponse::failure(req_id, e), |_| String::new())
                }
            },
            ManagementCommand::UpgradePlan {
                instance_id,
                catalog_dir,
                to_version,
                component,
                params,
            } => match self.make_req(
                (
                    instance_id,
                    catalog_dir,
                    PlanAction::Upgrade,
                    Some(to_version),
                    component,
                    params,
                ),
                false,
            ) {
                Ok(req) => {
                    let resp = self.engine.plan_mutation(&req);
                    self.render_response(resp, format_plan_text)
                }
                Err(e) => {
                    self.render_response::<Plan>(ApiResponse::failure(req_id, e), |_| String::new())
                }
            },
            ManagementCommand::Apply {
                plan_id,
                target_override,
            } => match self.make_req((plan_id, target_override), true) {
                Ok(req) => {
                    let resp = self.engine.apply_plan(&req);
                    self.render_response(resp, format_receipt_text)
                }
                Err(e) => self
                    .render_response::<Receipt>(ApiResponse::failure(req_id, e), |_| String::new()),
            },
            ManagementCommand::Detach { instance_id } => match self.make_req(instance_id, true) {
                Ok(req) => {
                    let resp = self.engine.detach_instance(&req);
                    self.render_response(resp, format_receipt_text)
                }
                Err(e) => self
                    .render_response::<Receipt>(ApiResponse::failure(req_id, e), |_| String::new()),
            },
            ManagementCommand::DetachWithHandback {
                instance_id,
                handback_legacy,
            } => match self.make_req((instance_id, handback_legacy), true) {
                Ok(req) => {
                    let resp = self.engine.detach_instance_with_handback(&req);
                    self.render_response(resp, format_receipt_text)
                }
                Err(e) => self
                    .render_response::<Receipt>(ApiResponse::failure(req_id, e), |_| String::new()),
            },
            ManagementCommand::Uninstall {
                instance_id,
                purge,
                approve_purge,
            } => match self.make_req((instance_id, purge, approve_purge), true) {
                Ok(req) => {
                    let resp = self.engine.uninstall(&req);
                    self.render_response(resp, |u: &UninstallReport| {
                        format!(
                            "uninstalled instance={} removed={} preserved={} purged={}",
                            u.instance_id,
                            u.removed_managed_files.len(),
                            u.preserved_persistent_paths.len(),
                            u.purged_persistent_items.len()
                        )
                    })
                }
                Err(e) => self
                    .render_response::<UninstallReport>(ApiResponse::failure(req_id, e), |_| {
                        String::new()
                    }),
            },
            ManagementCommand::Verify => match self.make_req((), false) {
                Ok(req) => {
                    let resp = self.engine.verify(&req);
                    self.render_response(resp, format_verify_text)
                }
                Err(e) => self
                    .render_response::<VerifyReport>(ApiResponse::failure(req_id, e), |_| {
                        String::new()
                    }),
            },
            ManagementCommand::History => match self.make_req((), false) {
                Ok(req) => {
                    let resp = self.engine.history(&req);
                    self.render_response(resp, format_history_text)
                }
                Err(e) => self
                    .render_response::<HistoryReport>(ApiResponse::failure(req_id, e), |_| {
                        String::new()
                    }),
            },
            ManagementCommand::OperationGet { operation_id } => {
                match self.make_req(operation_id, false) {
                    Ok(req) => {
                        let resp = self.engine.operation_get(&req);
                        self.render_response(resp, |op| {
                            format!(
                                "operation={} plan={} status={:?} generation={}->{}",
                                op.operation_id,
                                op.plan_id,
                                op.status,
                                op.before_generation,
                                op.after_generation
                            )
                        })
                    }
                    Err(e) => self.render_response::<keel_core::Operation>(
                        ApiResponse::failure(req_id, e),
                        |_| String::new(),
                    ),
                }
            }
            ManagementCommand::CatalogInit { dir, existing } => {
                let mode = if existing {
                    CatalogInitMode::Existing
                } else {
                    CatalogInitMode::Standard
                };
                match init_catalog(&dir, mode) {
                    Ok(rep) => self.render_response(
                        ApiResponse::success(req_id, rep),
                        format_catalog_init_text,
                    ),
                    Err(e) => self.render_response::<CatalogInitReport>(
                        ApiResponse::failure(
                            req_id,
                            ApiError::from_core(&e, &self.engine.redactor),
                        ),
                        |_| String::new(),
                    ),
                }
            }
            ManagementCommand::CatalogDoctor { dir } => match doctor_catalog(&dir) {
                Ok(rep) => {
                    if rep.healthy {
                        self.render_response(ApiResponse::success(req_id, rep), |r| {
                            format!(
                                "catalog={} schema={} healthy=true installable={} examples={}",
                                r.catalog_id,
                                r.schema_version,
                                r.installable_recipe_ids.len(),
                                r.example_recipe_ids.len()
                            )
                        })
                    } else {
                        let err = ApiError::unaccepted(
                            ErrorCode::InvalidInput,
                            RetrySemantics::DoNotRetryFixInput,
                            format!("catalog `{}` failed doctor check", rep.catalog_id),
                            &self.engine.redactor,
                        );
                        self.render_response::<CatalogDoctorReport>(
                            ApiResponse::failure(req_id, err),
                            |_| String::new(),
                        )
                    }
                }
                Err(e) => self.render_response::<CatalogDoctorReport>(
                    ApiResponse::failure(req_id, ApiError::from_core(&e, &self.engine.redactor)),
                    |_| String::new(),
                ),
            },
            ManagementCommand::CatalogMigrate {
                dir,
                dry_run,
                restore_backup,
            } => {
                if restore_backup {
                    match restore_catalog_backup(&dir) {
                        Ok(p) => self.render_response(
                            ApiResponse::success(
                                req_id,
                                serde_json::json!({ "restored_path": p.display().to_string() }),
                            ),
                            |v| format!("restored {}", v["restored_path"].as_str().unwrap_or("")),
                        ),
                        Err(e) => self.render_response::<serde_json::Value>(
                            ApiResponse::failure(
                                req_id,
                                ApiError::from_core(&e, &self.engine.redactor),
                            ),
                            |_| String::new(),
                        ),
                    }
                } else {
                    match migrate_catalog(&dir, dry_run) {
                        Ok(rep) => self.render_response(ApiResponse::success(req_id, rep), |r| {
                            format!(
                                "migrate dry_run={} migrated={} from={} to={}",
                                r.dry_run, r.migrated, r.from_version, r.to_version
                            )
                        }),
                        Err(e) => self.render_response::<MigrationReport>(
                            ApiResponse::failure(
                                req_id,
                                ApiError::from_core(&e, &self.engine.redactor),
                            ),
                            |_| String::new(),
                        ),
                    }
                }
            }
            ManagementCommand::CatalogFetch {
                base_url,
                revision,
                recipe_id,
                out_dir,
                cache_dir,
                max_bytes,
                max_requests,
                timeout_secs,
            } => {
                let cas_dir = cache_dir
                    .unwrap_or_else(|| self.engine.paths.var_lib_keel_dir().join("catalog-cas"));
                let budget = SelectiveFetchBudget {
                    max_files: max_requests,
                    max_single_file_bytes: max_bytes,
                    max_total_bytes: max_bytes,
                    timeout_secs,
                };
                match selective_fetch_recipe_http(
                    &base_url,
                    &revision,
                    &recipe_id,
                    &budget,
                    &cas_dir,
                    &out_dir,
                    &self.engine.redactor,
                ) {
                    Ok(rep) => self.render_response(ApiResponse::success(req_id, rep), |r| {
                        format!(
                            "fetched recipe={} revision={} bytes={} requests={} staged={}",
                            r.selected_recipe_id,
                            r.pinned_revision,
                            r.total_bytes,
                            r.requests.len(),
                            r.staged_catalog_dir
                        )
                    }),
                    Err(e) => self.render_response::<SelectiveFetchReport>(
                        ApiResponse::failure(req_id, e),
                        |_| String::new(),
                    ),
                }
            }
            ManagementCommand::RecipeInit { dir, driver } => {
                match init_recipe_scaffold(&dir, driver) {
                    Ok(p) => self.render_response(
                        ApiResponse::success(
                            req_id,
                            serde_json::json!({ "recipe_toml": p.display().to_string() }),
                        ),
                        |v| format!("initialized {}", v["recipe_toml"].as_str().unwrap_or("")),
                    ),
                    Err(e) => self.render_response::<serde_json::Value>(
                        ApiResponse::failure(
                            req_id,
                            ApiError::from_core(&e, &self.engine.redactor),
                        ),
                        |_| String::new(),
                    ),
                }
            }
            ManagementCommand::RecipeLint {
                path,
                include_examples,
            } => {
                let res = if path.join("catalog.toml").is_file() {
                    lint_catalog(&path, include_examples)
                } else {
                    lint_recipe_dir(&path)
                };
                match res {
                    Ok(rep) if rep.passed => {
                        self.render_response(ApiResponse::success(req_id, rep), |r| {
                            format!(
                                "lint passed=true checked_recipes={}",
                                r.checked_recipes.join(",")
                            )
                        })
                    }
                    Ok(rep) => {
                        let first_code = rep
                            .findings
                            .first()
                            .map(|f| f.code.as_str())
                            .unwrap_or("LINT_ERROR");
                        let err_code = if first_code.contains("REJECTED")
                            || first_code.contains("ESCAPE")
                            || first_code.contains("UNAPPROVED")
                            || first_code.contains("FORBIDDEN")
                            || first_code.contains("OVERPRIVILEGED")
                        {
                            ErrorCode::HighRiskFieldRejected
                        } else {
                            ErrorCode::InvalidInput
                        };
                        let summary = rep
                            .findings
                            .iter()
                            .map(|f| format!("{}: [{}] {}", f.recipe_id, f.code, f.message))
                            .collect::<Vec<_>>()
                            .join("; ");
                        let err = ApiError::unaccepted(
                            err_code,
                            RetrySemantics::DoNotRetryFixInput,
                            summary,
                            &self.engine.redactor,
                        );
                        self.render_response::<LintReport>(
                            ApiResponse::failure(req_id, err),
                            |_| String::new(),
                        )
                    }
                    Err(e) => self.render_response::<LintReport>(
                        ApiResponse::failure(
                            req_id,
                            ApiError::from_core(&e, &self.engine.redactor),
                        ),
                        |_| String::new(),
                    ),
                }
            }
            ManagementCommand::RecipeTest {
                dir,
                include_examples,
            } => match test_catalog_recipes(&dir, include_examples) {
                Ok(rep) if rep.passed => {
                    self.render_response(ApiResponse::success(req_id, rep), |r| {
                        format!(
                            "recipe test passed=true tested={}",
                            r.tested_recipes.join(",")
                        )
                    })
                }
                Ok(rep) => {
                    let err = ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        rep.failures.join("; "),
                        &self.engine.redactor,
                    );
                    self.render_response::<RecipeTestReport>(
                        ApiResponse::failure(req_id, err),
                        |_| String::new(),
                    )
                }
                Err(e) => self.render_response::<RecipeTestReport>(
                    ApiResponse::failure(req_id, ApiError::from_core(&e, &self.engine.redactor)),
                    |_| String::new(),
                ),
            },
            ManagementCommand::SchemaExport { out_dir } => match export_all_schemas(&out_dir) {
                Ok(paths) => {
                    let strs: Vec<String> =
                        paths.into_iter().map(|p| p.display().to_string()).collect();
                    self.render_response(
                        ApiResponse::success(
                            req_id,
                            serde_json::json!({ "exported_schemas": strs }),
                        ),
                        |v| {
                            format!(
                                "exported {} schemas",
                                v["exported_schemas"]
                                    .as_array()
                                    .map(|a| a.len())
                                    .unwrap_or(0)
                            )
                        },
                    )
                }
                Err(e) => self.render_response::<serde_json::Value>(
                    ApiResponse::failure(req_id, ApiError::from_core(&e, &self.engine.redactor)),
                    |_| String::new(),
                ),
            },
            ManagementCommand::ServiceUnitStatus {
                unit_name,
                scope,
                user,
                live,
            } => {
                let insp = SystemdDriver::observe_unit(
                    &self.engine.paths,
                    &unit_name,
                    scope,
                    user.as_deref(),
                    live,
                    &self.engine.redactor,
                );
                if insp.observation.state == ObservationState::Ambiguous {
                    let err = ApiError::unaccepted(
                        ErrorCode::ConflictOrDrift,
                        RetrySemantics::DoNotRetryFixInput,
                        insp.observation
                            .details
                            .get("message")
                            .cloned()
                            .unwrap_or_else(|| format!("ambiguous systemd unit `{unit_name}`")),
                        &self.engine.redactor,
                    );
                    self.render_response::<SystemdUnitInspection>(
                        ApiResponse::failure(req_id, err),
                        |_| String::new(),
                    )
                } else {
                    self.render_response(ApiResponse::success(req_id, insp), |i| {
                        format!(
                            "unit={} state={:?} active={:?} socket_activated={}",
                            i.unit_name,
                            i.observation.state,
                            i.observation.active_state,
                            i.socket_activated
                        )
                    })
                }
            }
            ManagementCommand::ServiceNginxTopology => {
                match NginxDriver::inspect_topology(&self.engine.paths) {
                    Ok(topo) => self.render_response(ApiResponse::success(req_id, topo), |t| {
                        format!(
                            "nginx_conf={} sites={} shared_includes={}",
                            t.main_config,
                            t.sites.len(),
                            t.shared_include_consumers.len()
                        )
                    }),
                    Err(e) => self.render_response::<NginxTopologyReport>(
                        ApiResponse::failure(
                            req_id,
                            ApiError::from_core(&e, &self.engine.redactor),
                        ),
                        |_| String::new(),
                    ),
                }
            }
            ManagementCommand::ServiceStatus { instance_id } => {
                match self.make_req(instance_id, false) {
                    Ok(req) => {
                        let resp = self.engine.service_status(&req);
                        self.render_response(resp, |s: &InstanceStatusReport| {
                            format!(
                                "instance={} observed={:?} active={:?} committed={} desired={}",
                                s.instance_id,
                                s.live_observed.state,
                                s.live_observed.active_state,
                                s.last_committed.is_some(),
                                s.desired.is_some()
                            )
                        })
                    }
                    Err(e) => self.render_response::<InstanceStatusReport>(
                        ApiResponse::failure(req_id, e),
                        |_| String::new(),
                    ),
                }
            }
            ManagementCommand::ServiceLogs { instance_id, lines } => {
                match self.make_req((instance_id, lines), false) {
                    Ok(req) => {
                        let resp = self.engine.service_logs(&req);
                        self.render_response(resp, |l: &InstanceLogsReport| {
                            format!(
                                "instance={} lines={} truncated={}\n{}",
                                l.instance_id,
                                l.lines_requested,
                                l.truncated,
                                l.redacted_log_output
                            )
                        })
                    }
                    Err(e) => self.render_response::<InstanceLogsReport>(
                        ApiResponse::failure(req_id, e),
                        |_| String::new(),
                    ),
                }
            }
            ManagementCommand::ServiceProbe { instance_id } => {
                match self.make_req(instance_id, false) {
                    Ok(req) => {
                        let resp = self.engine.service_probe(&req);
                        self.render_response(resp, |p: &InstanceProbeReport| {
                            format!(
                                "instance={} all_passed={} probes={}",
                                p.instance_id,
                                p.all_passed,
                                p.outcomes.len()
                            )
                        })
                    }
                    Err(e) => self.render_response::<InstanceProbeReport>(
                        ApiResponse::failure(req_id, e),
                        |_| String::new(),
                    ),
                }
            }
            ManagementCommand::ServiceDiff {
                instance_id,
                catalog_dir,
                to_version,
                params,
            } => match self.make_req((instance_id, catalog_dir, to_version, params), false) {
                Ok(req) => {
                    let resp = self.engine.service_diff(&req);
                    self.render_response(resp, |d: &DiffReport| {
                        format!(
                            "instance={} changed_axes={} diffs={}",
                            d.instance_id,
                            d.changed_axes.len(),
                            d.diffs.len()
                        )
                    })
                }
                Err(e) => self
                    .render_response::<DiffReport>(ApiResponse::failure(req_id, e), |_| {
                        String::new()
                    }),
            },
            ManagementCommand::ServiceLifecycle {
                instance_id,
                action,
            } => match self.make_req((instance_id, action), true) {
                Ok(req) => {
                    let resp = self.engine.service_lifecycle_action(&req);
                    self.render_response(resp, format_receipt_text)
                }
                Err(e) => self
                    .render_response::<Receipt>(ApiResponse::failure(req_id, e), |_| String::new()),
            },
            ManagementCommand::BundlePack {
                catalog_dir,
                recipe_id,
                target_arch,
                out_path,
            } => match pack_offline_bundle(
                &catalog_dir,
                &recipe_id,
                &target_arch,
                &[],
                &out_path,
                &self.engine.redactor,
            ) {
                Ok(m) => self.render_response(ApiResponse::success(req_id, m), |m| {
                    format!(
                        "packed bundle={} recipe={}@{} arch={} files={}",
                        m.bundle_id,
                        m.recipe_id,
                        m.recipe_version,
                        m.target_arch,
                        m.files.len()
                    )
                }),
                Err(e) => self.render_response::<OfflineBundleManifest>(
                    ApiResponse::failure(req_id, e),
                    |_| String::new(),
                ),
            },
            ManagementCommand::BundleVerify {
                bundle_path,
                expected_arch,
            } => {
                let stage = std::env::temp_dir().join(format!("keel-verify-{}", Uuid::new_v4()));
                let res = verify_and_extract_bundle(
                    &bundle_path,
                    &expected_arch,
                    &stage,
                    &self.engine.redactor,
                );
                let _ = std::fs::remove_dir_all(&stage);
                match res {
                    Ok((m, _)) => self.render_response(ApiResponse::success(req_id, m), |m| {
                        format!(
                            "verified bundle={} recipe={} arch={} files={}",
                            m.bundle_id,
                            m.recipe_id,
                            m.target_arch,
                            m.files.len()
                        )
                    }),
                    Err(e) => self.render_response::<OfflineBundleManifest>(
                        ApiResponse::failure(req_id, e),
                        |_| String::new(),
                    ),
                }
            }
            ManagementCommand::BundleInstall {
                bundle_path,
                instance_id,
                data_verified_ready,
            } => self.execute(ManagementCommand::BundleInstallWithParams {
                bundle_path,
                instance_id,
                params: BTreeMap::new(),
                data_verified_ready,
            }),
            ManagementCommand::BundleInstallWithParams {
                bundle_path,
                instance_id,
                params,
                data_verified_ready,
            } => {
                let host_info = self.engine.backend.detect_host(&self.engine.paths);
                let stage = std::env::temp_dir().join(format!("keel-install-{}", Uuid::new_v4()));
                let extracted = verify_and_extract_bundle(
                    &bundle_path,
                    &host_info.arch,
                    &stage,
                    &self.engine.redactor,
                );
                let str_overrides: BTreeMap<String, String> = params
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_display_string()))
                    .collect();
                let res = match extracted {
                    Ok((_m, staged_recipe_dir)) => fresh_install_from_recipe_dir_with_context(
                        &self.engine.paths,
                        &self.engine.backend,
                        &staged_recipe_dir,
                        instance_id.as_deref(),
                        &str_overrides,
                        data_verified_ready,
                        self.idempotency_key.as_deref(),
                        Some(self.principal.as_str()),
                        None,
                        &self.engine.redactor,
                    ),
                    Err(e) => Err(e),
                };
                let _ = std::fs::remove_dir_all(&stage);
                match res {
                    Ok(rep) => self.render_response(ApiResponse::success(req_id, rep), |r| {
                        format!(
                            "installed instance={} recipe={} already_installed={} generation={}",
                            r.instance_id, r.recipe_id, r.already_installed, r.generation
                        )
                    }),
                    Err(e) => self.render_response::<FreshInstallReport>(
                        ApiResponse::failure(req_id, e),
                        |_| String::new(),
                    ),
                }
            }
            ManagementCommand::BackupRestore {
                snapshot_dir,
                snapshot_id,
                consistency_group,
            } => match restore_stateful_snapshot(
                &self.engine.paths,
                &snapshot_dir,
                &snapshot_id,
                &consistency_group,
                false,
                &self.engine.redactor,
            ) {
                Ok(rep) => self.render_response(ApiResponse::success(req_id, rep), |r| {
                    format!(
                        "restored snapshot={} group={} files={} verified_rows={}",
                        r.snapshot_id,
                        r.consistency_group,
                        r.restored_paths.len(),
                        r.verified_sqlite_rows.len()
                    )
                }),
                Err(e) => self.render_response::<StatefulRestoreReport>(
                    ApiResponse::failure(req_id, e),
                    |_| String::new(),
                ),
            },
            ManagementCommand::HostRotateEpoch { new_host_id } => {
                let info = self.engine.backend.detect_host(&self.engine.paths);
                match StateStore::open_or_init(
                    &self.engine.paths.state_db_file(),
                    &info.default_host_id,
                    1,
                )
                .and_then(|s| s.rotate_host_epoch(new_host_id.as_deref()))
                {
                    Ok(meta) => self.render_response(ApiResponse::success(req_id, meta), |m| {
                        format!(
                            "rotated host={} trust_epoch={} generation={}",
                            m.host_id, m.trust_epoch, m.generation
                        )
                    }),
                    Err(msg) => self.render_response::<HostMetaRecord>(
                        ApiResponse::failure(
                            req_id,
                            ApiError::unaccepted(
                                ErrorCode::InternalHostError,
                                RetrySemantics::DoNotRetryFixInput,
                                msg,
                                &self.engine.redactor,
                            ),
                        ),
                        |_| String::new(),
                    ),
                }
            }
            ManagementCommand::HostMigrateState {
                backup_path,
                rollback,
            } => {
                let db_path = self.engine.paths.state_db_file();
                let res = if rollback {
                    StateStore::restore_schema_from_backup(&db_path, &backup_path)
                } else {
                    StateStore::open_existing(&db_path)
                        .and_then(|s| s.upgrade_schema_v1_to_v2(&db_path, &backup_path))
                };
                match res {
                    Ok(meta) => self.render_response(ApiResponse::success(req_id, meta), |m| {
                        format!(
                            "migrated(rollback={rollback}) state_schema={} host={} generation={}",
                            m.state_schema, m.host_id, m.generation
                        )
                    }),
                    Err(msg) => self.render_response::<HostMetaRecord>(
                        ApiResponse::failure(
                            req_id,
                            ApiError::unaccepted(
                                ErrorCode::InternalHostError,
                                RetrySemantics::DoNotRetryFixInput,
                                msg,
                                &self.engine.redactor,
                            ),
                        ),
                        |_| String::new(),
                    ),
                }
            }
            ManagementCommand::FleetStatus {
                inventory_path,
                targets,
                timeout_ms,
            } => match fleet_status(
                &inventory_path,
                &targets,
                Some(&self.principal),
                timeout_ms,
                &self.engine.redactor,
            ) {
                Ok(rep) => self.render_response(ApiResponse::success(req_id, rep), |r| {
                    format!("fleet_status targets={}", r.targets.len())
                }),
                Err(e) => self
                    .render_response::<FleetStatusReport>(ApiResponse::failure(req_id, e), |_| {
                        String::new()
                    }),
            },
            ManagementCommand::FleetRolloutBundle {
                inventory_path,
                targets,
                batch_id,
                remote_bundle_path,
                instance_id,
                timeout_ms,
            } => match fleet_rollout_bundle(
                &inventory_path,
                &targets,
                &batch_id,
                &remote_bundle_path,
                instance_id.as_deref(),
                Some(&self.principal),
                timeout_ms,
                &self.engine.redactor,
            ) {
                Ok(rep) => {
                    let fmt_rep = |r: &FleetBatchRolloutReport| {
                        let summary = r
                            .targets
                            .iter()
                            .map(|t| format!("{}:{:?}", t.target_id, t.state))
                            .collect::<Vec<_>>()
                            .join(",");
                        format!(
                            "fleet_rollout batch={} all_succeeded={} halted_at={:?} targets=[{}]",
                            r.batch_id, r.all_succeeded, r.halted_at_target, summary
                        )
                    };
                    if rep.all_succeeded {
                        self.render_response(ApiResponse::success(req_id, rep), fmt_rep)
                    } else {
                        let halted_rec = rep
                            .halted_at_target
                            .as_deref()
                            .and_then(|id| rep.targets.iter().find(|t| t.target_id == id))
                            .or_else(|| {
                                rep.targets
                                    .iter()
                                    .find(|t| t.state != TargetRolloutState::Succeeded)
                            });
                        let err = match halted_rec.map(|t| {
                            (
                                t.state,
                                t.target_id.as_str(),
                                t.detail.as_str(),
                                t.operation_id
                                    .clone()
                                    .unwrap_or_else(|| rep.batch_id.clone()),
                            )
                        }) {
                            Some((
                                TargetRolloutState::UnknownOutcomeQueryRequired,
                                tid,
                                detail,
                                op_id,
                            )) => ApiError::accepted_unknown(
                                ErrorCode::TransportOrTargetUnavailable,
                                op_id,
                                format!(
                                    "fleet rollout `{}` halted at `{tid}` with unresolved outcome: {detail}",
                                    rep.batch_id
                                ),
                                &self.engine.redactor,
                            ),
                            Some((
                                TargetRolloutState::TrustVerificationRequired,
                                tid,
                                detail,
                                _,
                            )) => ApiError::unaccepted(
                                ErrorCode::PlanBindingMismatch,
                                RetrySemantics::DoNotRetryFixInput,
                                format!(
                                    "fleet rollout `{}` halted at `{tid}` due to trust epoch/identity mismatch: {detail}",
                                    rep.batch_id
                                ),
                                &self.engine.redactor,
                            ),
                            Some((_, tid, detail, _)) => ApiError::unaccepted(
                                ErrorCode::ConflictOrDrift,
                                RetrySemantics::DoNotRetryFixInput,
                                format!(
                                    "fleet rollout `{}` halted at `{tid}`: {detail}",
                                    rep.batch_id
                                ),
                                &self.engine.redactor,
                            ),
                            None => ApiError::unaccepted(
                                ErrorCode::ConflictOrDrift,
                                RetrySemantics::DoNotRetryFixInput,
                                format!("fleet rollout `{}` did not succeed", rep.batch_id),
                                &self.engine.redactor,
                            ),
                        };
                        self.render_response(
                            ApiResponse::failure_with_data(req_id, rep, err),
                            fmt_rep,
                        )
                    }
                }
                Err(e) => self.render_response::<FleetBatchRolloutReport>(
                    ApiResponse::failure(req_id, e),
                    |_| String::new(),
                ),
            },
            ManagementCommand::FleetQueryOperation {
                inventory_path,
                target_id,
                idempotency_key,
                timeout_ms,
            } => match fleet_query_operation(
                &inventory_path,
                &target_id,
                &idempotency_key,
                Some(&self.principal),
                timeout_ms,
                &self.engine.redactor,
            ) {
                Ok(rep) => self.render_response(ApiResponse::success(req_id, rep), |r| {
                    format!("fleet_query key={} found={}", r.idempotency_key, r.found)
                }),
                Err(e) => self
                    .render_response::<RpcOperationLookup>(ApiResponse::failure(req_id, e), |_| {
                        String::new()
                    }),
            },
            ManagementCommand::HostRebuildLock => match self.make_req((), true) {
                Ok(req) => {
                    let resp = self.engine.rebuild_derived_lock(&req);
                    self.render_response(resp, |d: &DerivedHostLock| {
                        format!(
                            "rebuilt host.lock host={} generation={} claims={}",
                            d.host_id, d.generation, d.claim_count
                        )
                    })
                }
                Err(e) => self
                    .render_response::<DerivedHostLock>(ApiResponse::failure(req_id, e), |_| {
                        String::new()
                    }),
            },
        }
    }

    fn render_response<T: Serialize>(
        &self,
        resp: ApiResponse<T>,
        fmt_ok: impl FnOnce(&T) -> String,
    ) -> ExecutionOutcome {
        let json_output = resp.to_redacted_json(&self.engine.redactor);
        let error_code = resp.error.as_ref().map(|e| e.code);
        let text_output = match (&resp.data, &resp.error) {
            (Some(data), None) => self.engine.redactor.redact_str(&fmt_ok(data)),
            (Some(data), Some(err)) => self.engine.redactor.redact_str(&format!(
                "{}\nerror[{}] (acceptance={:?}, retry={:?}): {}",
                fmt_ok(data),
                serde_json::to_string(&err.code)
                    .unwrap_or_default()
                    .trim_matches('"'),
                err.acceptance,
                err.retry,
                err.message
            )),
            (None, Some(err)) => self.engine.redactor.redact_str(&format!(
                "error[{}] (acceptance={:?}, retry={:?}): {}",
                serde_json::to_string(&err.code)
                    .unwrap_or_default()
                    .trim_matches('"'),
                err.acceptance,
                err.retry,
                err.message
            )),
            (None, None) => String::new(),
        };

        ExecutionOutcome {
            exit_code: resp.exit_code,
            ok: resp.ok,
            error_code,
            json_output,
            text_output,
        }
    }
}

fn format_inspect_text(rep: &InspectReport) -> String {
    format!(
        "host={} os={}:{} arch={} epoch={} generation={} ledger_initialized={} observations={} claimed={}",
        rep.host.host_id,
        rep.host.os_id,
        rep.host.os_version,
        rep.host.arch,
        rep.host.trust_epoch,
        rep.host.generation,
        rep.initialized_ledger,
        rep.observations.len(),
        rep.claimed_instances.len()
    )
}

fn format_plan_text(plan: &Plan) -> String {
    format!(
        "plan_id={} action={:?} host={} expected_generation={} steps={}",
        plan.plan_id,
        plan.action,
        plan.binding.host_id,
        plan.binding.expected_generation,
        plan.steps.len()
    )
}

fn format_receipt_text(rcpt: &Receipt) -> String {
    format!(
        "receipt_id={} operation_id={} status={:?} generation={}",
        rcpt.receipt_id, rcpt.operation_id, rcpt.status, rcpt.final_generation
    )
}

fn format_verify_text(rep: &VerifyReport) -> String {
    format!(
        "host={} generation={} healthy={} derived_lock_valid={} issues={}",
        rep.host_id,
        rep.generation,
        rep.healthy,
        rep.derived_lock_valid,
        rep.issues.len()
    )
}

fn format_history_text(rep: &HistoryReport) -> String {
    format!(
        "host={} generation={} operations={} receipts={}",
        rep.host_id,
        rep.generation,
        rep.operations.len(),
        rep.receipts.len()
    )
}

fn format_catalog_init_text(rep: &CatalogInitReport) -> String {
    format!(
        "catalog_dir={} changed={} created={} preserved={}",
        rep.catalog_dir,
        rep.changed,
        rep.created_files.len(),
        rep.preserved_files.len()
    )
}
