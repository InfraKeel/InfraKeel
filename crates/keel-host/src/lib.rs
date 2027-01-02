pub mod backend;
pub mod bundle_restore;
pub mod drivers;
pub mod lifecycle;
pub mod lock;
pub mod rpc_fleet;
pub mod store;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use keel_api::{ApiError, ApiRequest, ApiResponse, ErrorCode, RetrySemantics, SecretRedactor};
use keel_core::{
    ActionExecutor, CORE_CONTRACT_VERSION, Capability, ChangeAxis, Claim, ClaimAuthority,
    ClaimOrigin, CompensationCeiling, DestroyAuthority, DiffReport, DriverKind, ExecutionScope,
    Host, Instance, InstanceBinding, Observation, ObservationState, Operation, OperationStatus,
    Plan, PlanAction, PlanBinding, PlanStep, Receipt, Resource, ResourceDiff, ResourceKind,
    ResourceWriteMode, RollbackTier, StepExecutionRecord, TypedValue, UpgradeAuthority,
    compute_three_axis_diff, load_catalog, resolve_instance_binding,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub use backend::{
    DetectedHostInfo, FaultPoint, HostBackend, LinuxHostBackend, SyntheticHostBackend,
};
pub use bundle_restore::{
    BACKUP_SCHEMA_V1, BUNDLE_SCHEMA_V1, BackupEntrySpec, BackupSnapshotManifest, BundleFileEntry,
    ExternalEncryptionMeta, FetchRequestRecord, FreshInstallReport, OfflineBundleManifest,
    SelectiveFetchBudget, SelectiveFetchReport, StatefulRestoreReport,
    fresh_install_from_recipe_dir, fresh_install_from_recipe_dir_with_context, pack_offline_bundle,
    restore_stateful_snapshot, selective_fetch_recipe_http, verify_and_extract_bundle,
};
pub use drivers::{
    AptDriver, AptSimulationReport, BoundedCommandOutput, BoundedCommandSpec, ComposeDriver,
    ComposeProjectSpec, NginxDriver, NginxSiteRelation, NginxTopologyReport, ProbeOutcome,
    ProbeRunner, SystemdDriver, SystemdUnitInspection, run_bounded_command,
};
pub use lifecycle::{
    ExternalEffectStep, PurgeScopeItem, RecoveryDecision, UninstallReport, UninstallRequestSpec,
    UpgradeExecutionResult, UpgradeSwitchSpec, decide_crash_recovery, execute_tracked_effect,
    execute_uninstall, execute_upgrade_with_compensation, verify_lock_interior_baseline,
};
pub use lock::HostWriteLock;
pub use rpc_fleet::{
    FLEET_INVENTORY_SCHEMA_V1, FleetBatchAuditRecord, FleetBatchRolloutReport, FleetInventory,
    FleetStatusReport, FleetTargetRolloutRecord, FleetTargetSpec, FleetTargetStatus,
    FleetTargetStatusRecord, FleetTransportKind, RpcEndpoint, RpcHandshakeReport, RpcMethodPayload,
    RpcOperationLookup, RpcServerConfig, RpcWriteOutcome, TargetRolloutState,
    compute_bundle_idem_tag, fleet_query_operation, fleet_rollout_bundle, fleet_status,
    load_fleet_inventory,
};
pub use store::{DerivedHostLock, FleetAuditRecord, HostMetaRecord, StateStore};

#[derive(Debug, Clone)]
pub struct HostPaths {
    pub root: PathBuf,
}

impl HostPaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn etc_keel_dir(&self) -> PathBuf {
        self.join_abs("etc/keel")
    }

    pub fn host_intent_file(&self) -> PathBuf {
        self.join_abs("etc/keel/host.toml")
    }

    pub fn host_policy_file(&self) -> PathBuf {
        self.join_abs("etc/keel/policy.toml")
    }

    pub fn var_lib_keel_dir(&self) -> PathBuf {
        self.join_abs("var/lib/keel")
    }

    pub fn state_db_file(&self) -> PathBuf {
        self.join_abs("var/lib/keel/state.db")
    }

    pub fn objects_dir(&self) -> PathBuf {
        self.join_abs("var/lib/keel/objects")
    }

    pub fn writer_lock_file(&self) -> PathBuf {
        self.join_abs("var/lib/keel/writer.lock")
    }

    pub fn derived_host_lock_file(&self) -> PathBuf {
        self.join_abs("var/lib/keel/host.lock")
    }

    fn join_abs(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIntentConfig {
    #[serde(default = "default_host_schema")]
    pub schema_version: String,
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub trust_epoch: Option<u64>,
    #[serde(default)]
    pub active_legacy_writers: Vec<String>,
    #[serde(default)]
    pub desired_instances: Vec<DesiredInstanceSpec>,
}

fn default_host_schema() -> String {
    keel_core::HOST_INTENT_SCHEMA_V1.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPolicyConfig {
    #[serde(default = "default_true_bool")]
    pub allow_fresh_install: bool,
    #[serde(default = "default_true_bool")]
    pub allow_restore: bool,
    #[serde(default = "default_true_bool")]
    pub allow_destroy: bool,
    #[serde(default = "default_true_bool")]
    pub allow_remote_writes: bool,
}

fn default_true_bool() -> bool {
    true
}

impl Default for HostPolicyConfig {
    fn default() -> Self {
        Self {
            allow_fresh_install: true,
            allow_restore: true,
            allow_destroy: true,
            allow_remote_writes: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredInstanceSpec {
    pub instance_id: String,
    pub recipe_id: String,
    #[serde(default)]
    pub app_version: Option<String>,
    #[serde(default)]
    pub scope: Option<ExecutionScope>,
    #[serde(default)]
    pub service_user: Option<String>,
    #[serde(default)]
    pub params: BTreeMap<String, TypedValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectReport {
    pub host: Host,
    pub initialized_ledger: bool,
    pub frozen_reason: Option<String>,
    pub optional_capabilities_available: BTreeMap<String, bool>,
    pub observations: Vec<Observation>,
    pub claimed_instances: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub host_id: String,
    pub generation: u64,
    pub healthy: bool,
    pub frozen_reason: Option<String>,
    pub derived_lock_valid: bool,
    pub observations: Vec<Observation>,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryReport {
    pub host_id: String,
    pub generation: u64,
    pub operations: Vec<Operation>,
    pub receipts: Vec<Receipt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceLifecycleAction {
    Start,
    Stop,
    Restart,
    Reload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceStatusReport {
    pub instance_id: String,
    pub sampled_at_utc: DateTime<Utc>,
    pub desired: Option<DesiredInstanceSpec>,
    pub last_committed: Option<Instance>,
    pub live_observed: Observation,
    pub uncertainty_reason: Option<String>,
    pub restricted_actions: BTreeMap<String, ActionExecutor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceLogsReport {
    pub instance_id: String,
    pub sampled_at_utc: DateTime<Utc>,
    pub lines_requested: usize,
    pub truncated: bool,
    pub redacted_log_output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceProbeReport {
    pub instance_id: String,
    pub sampled_at_utc: DateTime<Utc>,
    pub all_passed: bool,
    pub outcomes: Vec<ProbeOutcome>,
}

pub struct HostEngine<B: HostBackend> {
    pub paths: HostPaths,
    pub backend: B,
    pub redactor: SecretRedactor,
}

impl<B: HostBackend> HostEngine<B> {
    pub fn new(paths: HostPaths, backend: B, redactor: SecretRedactor) -> Self {
        Self {
            paths,
            backend,
            redactor,
        }
    }

    pub fn load_intent(&self) -> Result<HostIntentConfig, ApiError> {
        let intent_path = self.paths.host_intent_file();
        if !intent_path.exists() {
            return Ok(HostIntentConfig::default());
        }
        let raw = fs::read_to_string(&intent_path).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InternalHostError,
                RetrySemantics::DoNotRetryFixInput,
                format!("failed reading host.toml: {e}"),
                &self.redactor,
            )
        })?;
        toml::from_str::<HostIntentConfig>(&raw).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!("invalid host.toml: {e}"),
                &self.redactor,
            )
        })
    }

    pub fn load_policy(&self) -> Result<HostPolicyConfig, ApiError> {
        let policy_path = self.paths.host_policy_file();
        if !policy_path.exists() {
            return Ok(HostPolicyConfig::default());
        }
        let raw = fs::read_to_string(&policy_path).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InternalHostError,
                RetrySemantics::DoNotRetryFixInput,
                format!("failed reading policy.toml: {e}"),
                &self.redactor,
            )
        })?;
        toml::from_str::<HostPolicyConfig>(&raw).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                format!("invalid policy.toml: {e}"),
                &self.redactor,
            )
        })
    }

    fn collect_active_external_writers(&self, intent: &HostIntentConfig) -> Vec<String> {
        let mut out = intent.active_legacy_writers.clone();
        for w in self.backend.detect_external_writers(&self.paths) {
            if !out.contains(&w) {
                out.push(w);
            }
        }
        out
    }

    fn check_hard_kill_point(label: &str) {
        if std::env::var("KEEL_HARD_KILL_POINT").ok().as_deref() == Some(label) {
            std::process::exit(137);
        }
    }

    pub fn current_host_state(&self) -> Result<(Host, bool, Option<String>), ApiError> {
        let info = self.backend.detect_host(&self.paths);
        let intent = self.load_intent()?;
        let readonly_store = StateStore::open_readonly_if_exists(&self.paths.state_db_file())
            .map_err(|e| {
                ApiError::unaccepted(
                    ErrorCode::InternalHostError,
                    RetrySemantics::SafeReadRetry,
                    e,
                    &self.redactor,
                )
            })?;

        if let Some(store) = readonly_store {
            let meta = store.read_host_meta().map_err(|e| {
                ApiError::unaccepted(
                    ErrorCode::InternalHostError,
                    RetrySemantics::SafeReadRetry,
                    e,
                    &self.redactor,
                )
            })?;
            Ok((
                Host {
                    host_id: meta.host_id,
                    hostname: info.hostname,
                    trust_epoch: meta.trust_epoch,
                    os_id: info.os_id,
                    os_version: info.os_version,
                    arch: info.arch,
                    generation: meta.generation,
                    capabilities: info.supported_capabilities,
                },
                true,
                meta.frozen_reason,
            ))
        } else {
            Ok((
                Host {
                    host_id: intent.host_id.unwrap_or(info.default_host_id),
                    hostname: info.hostname,
                    trust_epoch: intent.trust_epoch.unwrap_or(1),
                    os_id: info.os_id,
                    os_version: info.os_version,
                    arch: info.arch,
                    generation: 0,
                    capabilities: info.supported_capabilities,
                },
                false,
                None,
            ))
        }
    }

    /// Read-only host inspection (`keel inspect`). Strictly zero implicit file/directory creation (G01 / K03).
    pub fn inspect(&self, req: &ApiRequest<()>) -> ApiResponse<InspectReport> {
        if let Err(e) = req.validate_envelope(false) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        if !req.capabilities.contains(&Capability::Inspect) {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::UnauthorizedCapability,
                    RetrySemantics::DoNotRetryFixInput,
                    "missing `inspect` capability",
                    &self.redactor,
                ),
            );
        }

        let (host, initialized, frozen_reason) = match self.current_host_state() {
            Ok(v) => v,
            Err(e) => return ApiResponse::failure(req.request_id.clone(), e),
        };

        let observations = self.backend.observe_all(&self.paths);
        let optional_caps = self.backend.probe_optional_binaries();

        let claimed_instances =
            match StateStore::open_readonly_if_exists(&self.paths.state_db_file()) {
                Ok(Some(store)) => store.list_instance_ids().unwrap_or_default(),
                _ => Vec::new(),
            };

        ApiResponse::success(
            req.request_id.clone(),
            InspectReport {
                host,
                initialized_ledger: initialized,
                frozen_reason,
                optional_capabilities_available: optional_caps,
                observations,
                claimed_instances,
            },
        )
    }

    /// Plans zero-mutation `inherited` adoption for existing workloads (`keel adopt plan`).
    pub fn plan_adopt(&self, req: &ApiRequest<(PathBuf, Option<String>)>) -> ApiResponse<Plan> {
        let sub_req = ApiRequest {
            schema_version: req.schema_version.clone(),
            request_id: req.request_id.clone(),
            idempotency_key: req.idempotency_key.clone(),
            target_identity: req.target_identity.clone(),
            target_epoch: req.target_epoch,
            principal: req.principal.clone(),
            capabilities: req.capabilities.clone(),
            expected_generation: req.expected_generation,
            payload: (
                req.payload.0.clone(),
                req.payload.1.clone(),
                BTreeMap::new(),
            ),
        };
        self.plan_adopt_with_params(&sub_req)
    }

    /// Plans zero-mutation `inherited` adoption with explicit parameter overrides and `host.toml` `desired_instances` resolution (`R1.1`–`R1.3`).
    pub fn plan_adopt_with_params(
        &self,
        req: &ApiRequest<(PathBuf, Option<String>, BTreeMap<String, TypedValue>)>,
    ) -> ApiResponse<Plan> {
        if let Err(e) = req.validate_envelope(false) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        if !req.capabilities.contains(&Capability::PlanAdopt) {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::UnauthorizedCapability,
                    RetrySemantics::DoNotRetryFixInput,
                    "missing `plan_adopt` capability",
                    &self.redactor,
                ),
            );
        }

        let (catalog_dir, instance_filter, cli_params) = &req.payload;
        let catalog = match load_catalog(catalog_dir) {
            Ok(c) => c,
            Err(e) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::from_core(&e, &self.redactor),
                );
            }
        };

        let intent = match self.load_intent() {
            Ok(i) => i,
            Err(e) => return ApiResponse::failure(req.request_id.clone(), e),
        };

        let _lock = match HostWriteLock::acquire(&self.paths.writer_lock_file()) {
            Ok(l) => l,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::HostLockBusy,
                        RetrySemantics::SafeReadRetry,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };

        let info = self.backend.detect_host(&self.paths);
        let store = match StateStore::open_or_init(
            &self.paths.state_db_file(),
            intent.host_id.as_deref().unwrap_or(&info.default_host_id),
            intent.trust_epoch.unwrap_or(1),
        ) {
            Ok(s) => s,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InternalHostError,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };

        let meta = match store.read_host_meta() {
            Ok(m) => m,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InternalHostError,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };

        if let Some(reason) = &meta.frozen_reason {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::ForwardMigrationFrozen,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("host writes are frozen: {reason}"),
                    &self.redactor,
                ),
            );
        }

        if req.target_identity != meta.host_id || req.target_epoch != meta.trust_epoch {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::PlanBindingMismatch,
                    RetrySemantics::RefreshPlanAndRetry,
                    format!(
                        "request target ({}/{}) does not match host ({}/{})",
                        req.target_identity, req.target_epoch, meta.host_id, meta.trust_epoch
                    ),
                    &self.redactor,
                ),
            );
        }

        let external_writers = self.collect_active_external_writers(&intent);
        if !external_writers.is_empty() {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::ConflictOrDrift,
                    RetrySemantics::DoNotRetryFixInput,
                    format!(
                        "cannot adopt while legacy/external writers remain active: {}",
                        external_writers.join(", ")
                    ),
                    &self.redactor,
                ),
            );
        }

        // Resolve desired instance bindings FIRST from `host.toml` (`desired_instances`), falling back to catalog recipes ONLY when `desired_instances` is empty (`R1.1` / `F2`)!
        let mut resolved_bindings: Vec<InstanceBinding> = Vec::new();
        if !intent.desired_instances.is_empty() {
            for dspec in &intent.desired_instances {
                if let Some(flt) = instance_filter
                    && flt != &dspec.instance_id
                    && flt != &dspec.recipe_id
                {
                    continue;
                }
                let Some((rdir, rmanifest)) = catalog.installable_recipes.get(&dspec.recipe_id)
                else {
                    return ApiResponse::failure(
                        req.request_id.clone(),
                        ApiError::unaccepted(
                            ErrorCode::InvalidInput,
                            RetrySemantics::DoNotRetryFixInput,
                            format!(
                                "desired instance `{}` references unknown recipe `{}`",
                                dspec.instance_id, dspec.recipe_id
                            ),
                            &self.redactor,
                        ),
                    );
                };
                let mut merged_params = dspec.params.clone();
                for (k, v) in cli_params {
                    merged_params.insert(k.clone(), v.clone());
                }
                match resolve_instance_binding(
                    rdir,
                    rmanifest,
                    &dspec.instance_id,
                    ClaimOrigin::Inherited,
                    dspec.app_version.as_deref(),
                    dspec.scope,
                    dspec.service_user.as_deref(),
                    &merged_params,
                ) {
                    Ok(b) => resolved_bindings.push(b),
                    Err(e) => {
                        return ApiResponse::failure(
                            req.request_id.clone(),
                            ApiError::from_core(&e, &self.redactor),
                        );
                    }
                }
            }
            if resolved_bindings.is_empty() {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        "no matching desired_instances found in host.toml (refusing to infer entire catalog)",
                        &self.redactor,
                    ),
                );
            }
        } else {
            let mut target_recipes: Vec<_> = catalog
                .installable_recipes
                .iter()
                .filter(|(rid, _)| {
                    if let Some(f) = instance_filter {
                        if !cli_params.is_empty() {
                            // Allow `--instance custom-id` when paired with `--inputs-file` if `recipe_id` matches or catalog has 1 matching recipe
                            *rid == f
                        } else {
                            *rid == f
                        }
                    } else {
                        true
                    }
                })
                .collect();
            target_recipes.sort_by_key(|(rid, _)| (*rid).clone());

            if target_recipes.is_empty() {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        "no matching installable recipes found in catalog (note: `examples/` are excluded by default)",
                        &self.redactor,
                    ),
                );
            }

            for (rid, (rdir, rmanifest)) in target_recipes {
                match resolve_instance_binding(
                    rdir,
                    rmanifest,
                    rid,
                    ClaimOrigin::Inherited,
                    None,
                    None,
                    None,
                    cli_params,
                ) {
                    Ok(b) => resolved_bindings.push(b),
                    Err(e) => {
                        return ApiResponse::failure(
                            req.request_id.clone(),
                            ApiError::from_core(&e, &self.redactor),
                        );
                    }
                }
            }
        }

        let observations = self.backend.observe_all(&self.paths);
        let existing_claims = store.list_claims().unwrap_or_default();
        let mut resources_to_check = Vec::new();
        let mut steps = Vec::new();
        let mut diffs = Vec::new();
        let mut baseline_hasher = Sha256::new();
        let mut seen_inodes: BTreeMap<(u64, u64), String> = BTreeMap::new();

        for (idx, binding) in resolved_bindings.into_iter().enumerate() {
            let obs = self.backend.observe_bound_instance(
                &self.paths,
                &binding,
                &observations,
                &self.redactor,
            );
            if obs.state != ObservationState::Present || !obs.is_healthy() {
                let reason = obs
                    .details
                    .get("reason")
                    .cloned()
                    .or_else(|| obs.active_state.clone())
                    .unwrap_or_else(|| format!("{:?}", obs.state));
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::ConflictOrDrift,
                        RetrySemantics::DoNotRetryFixInput,
                        format!(
                            "cannot adopt `{}` (recipe `{}`): live observation is not healthy (state={:?}, probe_passed={:?}, detail={reason})",
                            binding.instance_id, binding.recipe_id, obs.state, obs.probe_passed
                        ),
                        &self.redactor,
                    ),
                );
            }

            let fp = obs.stability_fingerprint();
            baseline_hasher.update(fp.as_bytes());

            for (target_path, (_rendered_sha, shared_consumer)) in &binding.rendered_files {
                let disk_p = self.paths.root.join(target_path.trim_start_matches('/'));
                let canon_str = fs::canonicalize(&disk_p)
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|_| target_path.clone());

                // Check symlink/hardlink `(dev, ino)` & existing cross-instance claims (`K13` / `A09`)
                if !shared_consumer {
                    if let Some((dev, ino)) = file_dev_ino(&disk_p)
                        && let Some(prev_inst) =
                            seen_inodes.insert((dev, ino), binding.instance_id.clone())
                        && prev_inst != binding.instance_id
                    {
                        return ApiResponse::failure(
                            req.request_id.clone(),
                            ApiError::unaccepted(
                                ErrorCode::ConflictOrDrift,
                                RetrySemantics::DoNotRetryFixInput,
                                format!(
                                    "physical file/hardlink/symlink collision between `{prev_inst}` and `{}` on `{target_path}`",
                                    binding.instance_id
                                ),
                                &self.redactor,
                            ),
                        );
                    }
                    if let Some(other) = existing_claims.iter().find(|c| {
                        c.instance_id != binding.instance_id
                            && (c.resource_id == format!("file:{target_path}")
                                || c.resource_id == format!("file:{canon_str}"))
                    }) {
                        return ApiResponse::failure(
                            req.request_id.clone(),
                            ApiError::unaccepted(
                                ErrorCode::ConflictOrDrift,
                                RetrySemantics::DoNotRetryFixInput,
                                format!(
                                    "resource `{target_path}` is already claimed across generation by `{}`",
                                    other.instance_id
                                ),
                                &self.redactor,
                            ),
                        );
                    }
                }

                let mode = if *shared_consumer {
                    ResourceWriteMode::ConsumerRef
                } else {
                    ResourceWriteMode::Enforce
                };
                resources_to_check.push(Resource {
                    resource_id: format!("{}:file:{target_path}", binding.instance_id),
                    kind: ResourceKind::PhysicalFile,
                    canonical_path: Some(canon_str),
                    alias_paths: Vec::new(),
                    owner_instance: Some(binding.instance_id.clone()),
                    mode,
                    shared: *shared_consumer,
                });
            }

            diffs.push(ResourceDiff {
                resource_id: format!("instance:{}", binding.instance_id),
                axis: ChangeAxis::MetadataOnly,
                before_summary: "unclaimed (live workload untouched)".to_string(),
                after_summary: format!(
                    "claimed (origin=inherited, upgrade_authority={:?}, scope={:?}, destroy_permitted=false)",
                    binding.upgrade_authority, binding.scope
                ),
                mutates_business_files: false,
                requires_restart: false,
            });

            steps.push(PlanStep {
                step_index: idx,
                description: format!(
                    "Record inherited ownership claim for `{}` (recipe `{}`) without modifying files or restarting processes",
                    binding.instance_id, binding.recipe_id
                ),
                target_resource: binding.instance_id.clone(),
                mutates_business_state: false,
                reversible: true,
                expected_pre_fingerprint: Some(fp),
                sealed_binding: Some(binding),
                target_version: None,
                target_component: None,
            });
        }

        if let Err(e) = keel_core::model::verify_resource_exclusivity(&resources_to_check, &[]) {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::from_core(&e, &self.redactor),
            );
        }

        let target_label = instance_filter
            .clone()
            .unwrap_or_else(|| format!("catalog:{}", catalog.manifest.catalog_id));
        let mut params_map = BTreeMap::new();
        params_map.insert(
            "target".to_string(),
            TypedValue::String(target_label.clone()),
        );
        let params_digest = keel_core::model::compute_params_digest(&params_map);
        let baseline_digest = hex::encode(baseline_hasher.finalize());

        let now = Utc::now();
        let plan = Plan {
            plan_id: format!("plan-{}", Uuid::new_v4()),
            schema_version: CORE_CONTRACT_VERSION.to_string(),
            created_at_utc: now,
            expires_at_utc: now + Duration::minutes(30),
            action: PlanAction::Adopt,
            binding: PlanBinding {
                host_id: meta.host_id,
                trust_epoch: meta.trust_epoch,
                principal: req.principal.clone(),
                required_capabilities: vec![Capability::ApplyAdopt],
                expected_generation: meta.generation,
                target_id: target_label,
                params_digest,
                baseline_digest,
            },
            diffs,
            compensation_ceiling: CompensationCeiling::MetadataRollbackOnly,
            steps,
        };

        if let Err(msg) = store.save_plan(&plan) {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InternalHostError,
                    RetrySemantics::DoNotRetryFixInput,
                    msg,
                    &self.redactor,
                ),
            );
        }

        let _ = fs::create_dir_all(self.paths.objects_dir());
        let _ = fs::write(
            self.paths
                .objects_dir()
                .join(format!("{}.json", plan.plan_id)),
            serde_json::to_vec_pretty(&plan).unwrap_or_default(),
        );

        ApiResponse::success(req.request_id.clone(), plan)
    }

    /// Plans an application configuration update (`keel config plan <instance>`) or version upgrade (`keel upgrade plan <instance>`) (`R2.2`–`R2.4`).
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn plan_mutation(
        &self,
        req: &ApiRequest<(
            String,
            PathBuf,
            PlanAction,
            Option<String>,
            Option<String>,
            BTreeMap<String, TypedValue>,
        )>,
    ) -> ApiResponse<Plan> {
        if let Err(e) = req.validate_envelope(false) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        if !req.capabilities.contains(&Capability::PlanMutate) {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::UnauthorizedCapability,
                    RetrySemantics::DoNotRetryFixInput,
                    "missing `plan_mutate` capability",
                    &self.redactor,
                ),
            );
        }

        let (instance_id, catalog_dir, action, target_version, target_component, param_overrides) =
            &req.payload;
        let catalog = match load_catalog(catalog_dir) {
            Ok(c) => c,
            Err(e) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::from_core(&e, &self.redactor),
                );
            }
        };
        let intent = match self.load_intent() {
            Ok(i) => i,
            Err(e) => return ApiResponse::failure(req.request_id.clone(), e),
        };

        let _lock = match HostWriteLock::acquire(&self.paths.writer_lock_file()) {
            Ok(l) => l,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::HostLockBusy,
                        RetrySemantics::SafeReadRetry,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };

        let store = match StateStore::open_existing(&self.paths.state_db_file()) {
            Ok(s) => s,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };
        let meta = match store.read_host_meta() {
            Ok(m) => m,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InternalHostError,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };
        if let Some(reason) = &meta.frozen_reason {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::ForwardMigrationFrozen,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("host writes are frozen: {reason}"),
                    &self.redactor,
                ),
            );
        }

        let Some(committed) = store.get_instance(instance_id).ok().flatten() else {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("instance `{instance_id}` is not claimed in state.db"),
                    &self.redactor,
                ),
            );
        };

        // Enforce upstream delegation boundary (`A05` / `R2.2`: never silently turn `upstream` into `keel`!)
        if *action == PlanAction::Upgrade && committed.upgrade_authority != UpgradeAuthority::Keel {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::UnauthorizedCapability,
                    RetrySemantics::DoNotRetryFixInput,
                    format!(
                        "upgrade responsibility for `{instance_id}` is delegated to `{:?}`; Keel refuses to overwrite upstream-managed versions",
                        committed.upgrade_authority
                    ),
                    &self.redactor,
                ),
            );
        }

        let Some((rdir, rmanifest)) = catalog.installable_recipes.get(&committed.recipe_id) else {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!(
                        "catalog does not contain recipe `{}` for `{instance_id}`",
                        committed.recipe_id
                    ),
                    &self.redactor,
                ),
            );
        };

        // APT preflight simulation check (`K17`) when upgrading an APT workload on live host
        if *action == PlanAction::Upgrade
            && rmanifest.driver == DriverKind::Apt
            && rmanifest.upgrade.preflight_apt_simulation
            && backend::is_live_host_root(&self.paths)
            && let Some(new_ver) = target_version
        {
            let pkg = rmanifest
                .source
                .locator
                .strip_prefix("apt://")
                .unwrap_or(&rmanifest.id);
            let pol_out = run_bounded_command(
                &BoundedCommandSpec::new(
                    "/usr/bin/apt-cache",
                    vec!["policy".to_string(), pkg.to_string()],
                    "/",
                ),
                &self.redactor,
            );
            let sim_out = run_bounded_command(
                &BoundedCommandSpec::new(
                    "/usr/bin/apt-get",
                    vec![
                        "-s".to_string(),
                        "install".to_string(),
                        format!("{pkg}={new_ver}"),
                    ],
                    "/",
                ),
                &self.redactor,
            );
            match (pol_out, sim_out) {
                (Ok(p), Ok(s)) => {
                    let rep = match AptDriver::analyze_policy_and_simulation(
                        pkg,
                        &meta.host_id,
                        new_ver,
                        &p.stdout,
                        &s.stdout,
                        &[],
                    ) {
                        Ok(r) => r,
                        Err(e) => {
                            return ApiResponse::failure(
                                req.request_id.clone(),
                                ApiError::from_core(&e, &self.redactor),
                            );
                        }
                    };
                    if rmanifest.rollback_tier == RollbackTier::Reversible
                        && let Err(e) = AptDriver::verify_rollback_promise(&rep)
                    {
                        return ApiResponse::failure(
                            req.request_id.clone(),
                            ApiError::from_core(&e, &self.redactor),
                        );
                    }
                }
                _ => {
                    return ApiResponse::failure(
                        req.request_id.clone(),
                        ApiError::unaccepted(
                            ErrorCode::PreflightDependencyMissing,
                            RetrySemantics::DoNotRetryFixInput,
                            "APT policy/simulation preflight failed",
                            &self.redactor,
                        ),
                    );
                }
            }
        }

        let prev_spec_from_cat = resolve_instance_binding(
            rdir,
            rmanifest,
            instance_id,
            committed.origin.unwrap_or(ClaimOrigin::Inherited),
            Some(&committed.app_version),
            Some(committed.scope),
            committed.service_user.as_deref(),
            &committed.params,
        )
        .ok()
        .map(|b| b.recipe_spec_digest)
        .unwrap_or_else(|| committed.recipe_version.clone());

        let prev_binding = match self.reconstruct_binding_from_instance(&committed, None) {
            Ok(mut b) => {
                b.recipe_spec_digest = prev_spec_from_cat;
                b
            }
            Err(e) => return ApiResponse::failure(req.request_id.clone(), e),
        };
        let observations = self.backend.observe_all(&self.paths);
        let live_obs = self.backend.observe_bound_instance(
            &self.paths,
            &prev_binding,
            &observations,
            &self.redactor,
        );
        if live_obs.state != ObservationState::Present {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::ConflictOrDrift,
                    RetrySemantics::DoNotRetryFixInput,
                    format!(
                        "cannot plan {:?} on `{instance_id}`: live state is {:?}",
                        action, live_obs.state
                    ),
                    &self.redactor,
                ),
            );
        }

        let mut merged_params = committed.params.clone();
        for (k, v) in param_overrides {
            merged_params.insert(k.clone(), v.clone());
        }
        let desired_ver = target_version.as_deref().unwrap_or(&committed.app_version);

        let next_binding = match resolve_instance_binding(
            rdir,
            rmanifest,
            instance_id,
            committed.origin.unwrap_or(ClaimOrigin::Inherited),
            Some(desired_ver),
            Some(committed.scope),
            committed.service_user.as_deref(),
            &merged_params,
        ) {
            Ok(b) => b,
            Err(e) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::from_core(&e, &self.redactor),
                );
            }
        };

        let effective_tier = if rmanifest.upgrade.requires_db_forward_migration {
            RollbackTier::ForwardFixOnly
        } else {
            rmanifest.rollback_tier
        };
        let diff_rep = compute_three_axis_diff(
            instance_id,
            &committed.app_version,
            desired_ver,
            &prev_binding.recipe_spec_digest,
            &next_binding.recipe_spec_digest,
            &committed.params,
            &merged_params,
            effective_tier,
        );

        let external_writers = self.collect_active_external_writers(&intent);
        if !external_writers.is_empty() {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::ConflictOrDrift,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("external writers active: {}", external_writers.join(", ")),
                    &self.redactor,
                ),
            );
        }

        let fp = live_obs.stability_fingerprint();
        let mut baseline_hasher = Sha256::new();
        baseline_hasher.update(fp.as_bytes());
        let baseline_digest = hex::encode(baseline_hasher.finalize());

        let mut check_params = BTreeMap::new();
        check_params.insert(
            "target".to_string(),
            TypedValue::String(instance_id.clone()),
        );
        let params_digest = keel_core::model::compute_params_digest(&check_params);

        let step = PlanStep {
            step_index: 0,
            description: format!(
                "{:?} `{instance_id}` (`{}` -> `{desired_ver}`)",
                action, committed.app_version
            ),
            target_resource: instance_id.clone(),
            mutates_business_state: true,
            reversible: rmanifest.rollback_tier == RollbackTier::Reversible
                && !rmanifest.upgrade.requires_db_forward_migration,
            expected_pre_fingerprint: Some(fp),
            sealed_binding: Some(next_binding),
            target_version: Some(desired_ver.to_string()),
            target_component: target_component.clone(),
        };

        let now = Utc::now();
        let plan = Plan {
            plan_id: format!("plan-{}", Uuid::new_v4()),
            schema_version: CORE_CONTRACT_VERSION.to_string(),
            created_at_utc: now,
            expires_at_utc: now + Duration::minutes(30),
            action: *action,
            binding: PlanBinding {
                host_id: meta.host_id,
                trust_epoch: meta.trust_epoch,
                principal: req.principal.clone(),
                required_capabilities: vec![action.required_capability()],
                expected_generation: meta.generation,
                target_id: instance_id.clone(),
                params_digest,
                baseline_digest,
            },
            diffs: diff_rep.diffs,
            compensation_ceiling: diff_rep.compensation_ceiling,
            steps: vec![step],
        };

        if let Err(msg) = store.save_plan(&plan) {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InternalHostError,
                    RetrySemantics::DoNotRetryFixInput,
                    msg,
                    &self.redactor,
                ),
            );
        }

        let _ = fs::create_dir_all(self.paths.objects_dir());
        let _ = fs::write(
            self.paths
                .objects_dir()
                .join(format!("{}.json", plan.plan_id)),
            serde_json::to_vec_pretty(&plan).unwrap_or_default(),
        );
        ApiResponse::success(req.request_id.clone(), plan)
    }

    /// Executes a sealed plan under single-writer lock with lock-interior baseline re-verification and tracked effects (`keel apply <plan-id>`).
    pub fn apply_plan(&self, req: &ApiRequest<(String, Option<String>)>) -> ApiResponse<Receipt> {
        if let Err(e) = req.validate_envelope(true) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        let idempotency_key = req.idempotency_key.clone().unwrap_or_default();
        let (plan_id, target_override) = &req.payload;

        let intent = match self.load_intent() {
            Ok(i) => i,
            Err(e) => return ApiResponse::failure(req.request_id.clone(), e),
        };

        let _lock = match HostWriteLock::acquire(&self.paths.writer_lock_file()) {
            Ok(l) => l,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::HostLockBusy,
                        RetrySemantics::SafeReadRetry,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };

        let store = match StateStore::open_readonly_if_exists(&self.paths.state_db_file()) {
            Ok(Some(_)) => match StateStore::open_existing(&self.paths.state_db_file()) {
                Ok(s) => s,
                Err(msg) => {
                    return ApiResponse::failure(
                        req.request_id.clone(),
                        ApiError::unaccepted(
                            ErrorCode::InternalHostError,
                            RetrySemantics::DoNotRetryFixInput,
                            msg,
                            &self.redactor,
                        ),
                    );
                }
            },
            _ => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::RefreshPlanAndRetry,
                        format!("unknown plan `{plan_id}` (state ledger not initialized)"),
                        &self.redactor,
                    ),
                );
            }
        };

        // Idempotent replay check (`K39` / `A17` / `B13` / `R4.1`): bind key to plan_id and respect true terminal state!
        if let Ok(Some(existing_op)) = store.find_operation_by_idempotency_key(&idempotency_key) {
            if existing_op.plan_id != *plan_id {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::ConflictOrDrift,
                        RetrySemantics::DoNotRetryFixInput,
                        format!(
                            "idempotency_key `{idempotency_key}` already bound to plan `{}`, cannot reuse for `{plan_id}`",
                            existing_op.plan_id
                        ),
                        &self.redactor,
                    ),
                );
            }
            if existing_op.status == OperationStatus::Applied
                && let Ok(Some(existing_receipt)) =
                    store.get_receipt_for_operation(&existing_op.operation_id)
            {
                return ApiResponse::success(req.request_id.clone(), existing_receipt);
            }
            if existing_op.status == OperationStatus::FailedPrecheck {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::ConflictOrDrift,
                        RetrySemantics::RefreshPlanAndRetry,
                        format!(
                            "operation `{}` previously failed precheck",
                            existing_op.operation_id
                        ),
                        &self.redactor,
                    ),
                );
            }
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::accepted_unknown(
                    ErrorCode::AcceptedOutcomeUnresolved,
                    existing_op.operation_id,
                    "operation was previously accepted and remains in non-terminal or unresolved state",
                    &self.redactor,
                ),
            );
        }

        let meta = match store.read_host_meta() {
            Ok(m) => m,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InternalHostError,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };

        if let Some(reason) = &meta.frozen_reason {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::ForwardMigrationFrozen,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("host writes are frozen pending manual resolution: {reason}"),
                    &self.redactor,
                ),
            );
        }

        // Re-check external/legacy writers INSIDE `HostWriteLock` at commit time (`F3` / `K13` / `A11`)!
        let external_writers = self.collect_active_external_writers(&intent);
        if !external_writers.is_empty() {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::ConflictOrDrift,
                    RetrySemantics::DoNotRetryFixInput,
                    format!(
                        "commit aborted inside write lock: legacy/external writer(s) returned after plan: {}",
                        external_writers.join(", ")
                    ),
                    &self.redactor,
                ),
            );
        }

        let plan = match store.get_plan(plan_id) {
            Ok(Some(p)) => p,
            Ok(None) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::RefreshPlanAndRetry,
                        format!("plan `{plan_id}` not found"),
                        &self.redactor,
                    ),
                );
            }
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InternalHostError,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };

        let effective_target = target_override
            .as_deref()
            .unwrap_or(&plan.binding.target_id);
        let mut check_params = BTreeMap::new();
        check_params.insert(
            "target".to_string(),
            TypedValue::String(effective_target.to_string()),
        );
        let params_digest = keel_core::model::compute_params_digest(&check_params);

        let effective_gen = req.expected_generation.unwrap_or(meta.generation);
        if effective_gen != meta.generation {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::PlanBindingMismatch,
                    RetrySemantics::RefreshPlanAndRetry,
                    format!(
                        "expected_generation {} does not match host generation {}",
                        effective_gen, meta.generation
                    ),
                    &self.redactor,
                ),
            );
        }

        if let Err(core_err) = plan.verify_binding(
            &req.target_identity,
            req.target_epoch,
            &req.principal,
            &req.capabilities,
            meta.generation,
            effective_target,
            &params_digest,
            Utc::now(),
        ) {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::from_core(&core_err, &self.redactor),
            );
        }

        if req.target_identity != meta.host_id || req.target_epoch != meta.trust_epoch {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::PlanBindingMismatch,
                    RetrySemantics::RefreshPlanAndRetry,
                    "host identity or trust epoch changed since plan creation",
                    &self.redactor,
                ),
            );
        }

        // Lock-interior baseline re-sampling with the EXACT same observation algorithm (`R1.3` / `F3` / `K20` / `A07` / `A08`)!
        let current_obs = self.backend.observe_all(&self.paths);
        let existing_claims = store.list_claims().unwrap_or_default();
        let mut live_baseline_hasher = Sha256::new();
        let mut verified_step_pre_digests: Vec<String> = Vec::with_capacity(plan.steps.len());

        for step in &plan.steps {
            let live_step_obs = if let Some(sb) = &step.sealed_binding {
                if plan.action == PlanAction::Adopt {
                    // Re-verify cross-claim exclusivity inside write lock (`A09`)
                    for (tp, (_, shared_consumer)) in &sb.rendered_files {
                        if !shared_consumer
                            && let Some(other) = existing_claims.iter().find(|c| {
                                c.instance_id != sb.instance_id
                                    && c.resource_id == format!("file:{tp}")
                            })
                        {
                            return ApiResponse::failure(
                                req.request_id.clone(),
                                ApiError::unaccepted(
                                    ErrorCode::ConflictOrDrift,
                                    RetrySemantics::RefreshPlanAndRetry,
                                    format!(
                                        "lock-interior claim collision on `{tp}` with `{}`",
                                        other.instance_id
                                    ),
                                    &self.redactor,
                                ),
                            );
                        }
                    }
                    self.backend.observe_bound_instance(
                        &self.paths,
                        sb,
                        &current_obs,
                        &self.redactor,
                    )
                } else {
                    // For Configure / Upgrade, observe the currently committed instance baseline!
                    if let Ok(Some(curr_inst)) = store.get_instance(&step.target_resource)
                        && let Ok(curr_b) = self.reconstruct_binding_from_instance(&curr_inst, None)
                    {
                        self.backend.observe_bound_instance(
                            &self.paths,
                            &curr_b,
                            &current_obs,
                            &self.redactor,
                        )
                    } else {
                        self.backend.observe_bound_instance(
                            &self.paths,
                            sb,
                            &current_obs,
                            &self.redactor,
                        )
                    }
                }
            } else {
                match current_obs
                    .iter()
                    .find(|o| o.target_id == step.target_resource)
                {
                    Some(o) => o.clone(),
                    None => {
                        return ApiResponse::failure(
                            req.request_id.clone(),
                            ApiError::unaccepted(
                                ErrorCode::ConflictOrDrift,
                                RetrySemantics::RefreshPlanAndRetry,
                                format!(
                                    "lock-interior drift: target `{}` disappeared after plan",
                                    step.target_resource
                                ),
                                &self.redactor,
                            ),
                        );
                    }
                }
            };

            if live_step_obs.state != ObservationState::Present || !live_step_obs.is_healthy() {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::ConflictOrDrift,
                        RetrySemantics::RefreshPlanAndRetry,
                        format!(
                            "lock-interior drift: `{}` is no longer healthy (`{:?}`, active={:?})",
                            step.target_resource, live_step_obs.state, live_step_obs.active_state
                        ),
                        &self.redactor,
                    ),
                );
            }

            if let Some(exp_fp) = &step.expected_pre_fingerprint
                && let Err(drift_err) =
                    verify_lock_interior_baseline(exp_fp, &live_step_obs, &self.redactor)
            {
                return ApiResponse::failure(req.request_id.clone(), drift_err);
            }

            let fp = live_step_obs.stability_fingerprint();
            live_baseline_hasher.update(fp.as_bytes());
            verified_step_pre_digests.push(fp);
        }

        let live_baseline_digest = hex::encode(live_baseline_hasher.finalize());
        if !plan.binding.baseline_digest.is_empty()
            && live_baseline_digest != plan.binding.baseline_digest
        {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::ConflictOrDrift,
                    RetrySemantics::RefreshPlanAndRetry,
                    format!(
                        "lock-interior baseline_digest mismatch (`{}` -> `{live_baseline_digest}`)",
                        plan.binding.baseline_digest
                    ),
                    &self.redactor,
                ),
            );
        }

        // Phase 1: Durably persist accepted Operation intent BEFORE applying or advancing generation (K12 / K21).
        let op_id = format!("op-{}", Uuid::new_v4());
        let mut operation = Operation {
            operation_id: op_id.clone(),
            idempotency_key,
            plan_id: plan.plan_id.clone(),
            host_id: meta.host_id.clone(),
            trust_epoch: meta.trust_epoch,
            principal: req.principal.clone(),
            accepted_at_utc: Utc::now(),
            finished_at_utc: None,
            status: OperationStatus::Accepted,
            before_generation: meta.generation,
            after_generation: meta.generation,
            step_records: Vec::new(),
        };

        if let Err(msg) = store.upsert_operation(&operation) {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InternalHostError,
                    RetrySemantics::DoNotRetryFixInput,
                    msg,
                    &self.redactor,
                ),
            );
        }

        // Hard OS process crash test hook (`A06` / `K12`) & synthetic fault hook before Phase 2 commit!
        Self::check_hard_kill_point("before_phase2_commit");
        if self
            .backend
            .should_inject_fault(FaultPoint::BeforePhase2Commit)
        {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::accepted_unknown(
                    ErrorCode::AcceptedOutcomeUnresolved,
                    op_id,
                    "interrupted before phase-2 commit; prior generation remains authoritative",
                    &self.redactor,
                ),
            );
        }

        let mut step_records = Vec::new();
        let mut new_claims = Vec::new();
        let mut new_instances = Vec::new();
        let next_gen = meta.generation + 1;

        for (idx, step) in plan.steps.iter().enumerate() {
            let pre_fp = verified_step_pre_digests.get(idx).cloned();

            match plan.action {
                PlanAction::Adopt => {
                    if let Some(sb) = &step.sealed_binding {
                        new_claims.push(Claim::new_inherited(
                            format!("claim-{}-{next_gen}", sb.instance_id),
                            sb.instance_id.clone(),
                            format!("workload:{}", sb.instance_id),
                            next_gen,
                        ));
                        for (fidx, tp) in sb.rendered_files.keys().enumerate() {
                            new_claims.push(Claim::new_inherited(
                                format!("claim-{}-file-{fidx}-{next_gen}", sb.instance_id),
                                sb.instance_id.clone(),
                                format!("file:{tp}"),
                                next_gen,
                            ));
                        }
                        let instance = Instance {
                            instance_id: sb.instance_id.clone(),
                            recipe_id: sb.recipe_id.clone(),
                            recipe_version: sb.recipe_version.clone(),
                            app_version: sb.app_version.clone(),
                            authority: ClaimAuthority::Inherited,
                            destroy_authority: DestroyAuthority::Denied,
                            upgrade_authority: sb.upgrade_authority,
                            scope: sb.scope,
                            service_user: sb.service_user.clone(),
                            params: sb.params.clone(),
                            secret_refs: BTreeMap::new(),
                            components: sb.rendered_components.clone(),
                            origin: Some(ClaimOrigin::Inherited),
                            action_executors: sb.action_executors.clone(),
                        };
                        new_instances.push(instance);
                    } else {
                        new_claims.push(Claim::new_inherited(
                            format!("claim-{}-{next_gen}", step.target_resource),
                            step.target_resource.clone(),
                            format!("workload:{}", step.target_resource),
                            next_gen,
                        ));
                        new_instances.push(Instance {
                            instance_id: step.target_resource.clone(),
                            recipe_id: step.target_resource.clone(),
                            recipe_version: "0.1.0".to_string(),
                            app_version: "inherited".to_string(),
                            authority: ClaimAuthority::Inherited,
                            destroy_authority: DestroyAuthority::Denied,
                            upgrade_authority: UpgradeAuthority::Keel,
                            scope: ExecutionScope::System,
                            service_user: None,
                            params: BTreeMap::new(),
                            secret_refs: BTreeMap::new(),
                            components: Vec::new(),
                            origin: Some(ClaimOrigin::Inherited),
                            action_executors: BTreeMap::new(),
                        });
                    }
                    step_records.push(StepExecutionRecord {
                        step_index: step.step_index,
                        target_resource: step.target_resource.clone(),
                        pre_digest: pre_fp.clone(),
                        post_digest: pre_fp,
                        executed: true,
                        outcome: "applied".to_string(),
                    });
                }
                PlanAction::Configure | PlanAction::Upgrade => {
                    if let Some(sb) = &step.sealed_binding {
                        match self.execute_live_mutation_step(
                            &store,
                            &mut operation,
                            step,
                            sb,
                            plan.action,
                            plan.compensation_ceiling,
                        ) {
                            Ok((rec, updated_inst)) => {
                                step_records.push(rec);
                                new_instances.push(updated_inst);
                            }
                            Err(e) => {
                                return ApiResponse::failure(req.request_id.clone(), e);
                            }
                        }
                    }
                }
                _ => {
                    step_records.push(StepExecutionRecord {
                        step_index: step.step_index,
                        target_resource: step.target_resource.clone(),
                        pre_digest: pre_fp.clone(),
                        post_digest: pre_fp,
                        executed: true,
                        outcome: "applied".to_string(),
                    });
                }
            }
        }

        operation.status = OperationStatus::Applied;
        operation.after_generation = next_gen;
        operation.finished_at_utc = Some(Utc::now());
        operation.step_records = step_records;

        let receipt = Receipt {
            receipt_id: format!("rcpt-{}", Uuid::new_v4()),
            operation_id: op_id.clone(),
            plan_id: plan.plan_id.clone(),
            host_id: meta.host_id.clone(),
            status: OperationStatus::Applied,
            generation_advanced: true,
            final_generation: next_gen,
            summary: self.redactor.redact_str(&format!(
                "completed {:?} plan `{}` at generation {}",
                plan.action, plan.plan_id, next_gen
            )),
            evidence_digests: BTreeMap::new(),
            unresolved_items: Vec::new(),
            recovery_options: Vec::new(),
            recorded_at_utc: Utc::now(),
        };

        if let Err(msg) =
            store.commit_phase2(next_gen, &new_instances, &new_claims, &operation, &receipt)
        {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::accepted_unknown(
                    ErrorCode::AcceptedOutcomeUnresolved,
                    op_id,
                    format!("phase-2 SQLite commit failed: {msg}"),
                    &self.redactor,
                ),
            );
        }

        if !self
            .backend
            .should_inject_fault(FaultPoint::DiskFullOnExport)
        {
            let _ = store.export_derived_host_lock(&self.paths.derived_host_lock_file());
        }

        ApiResponse::success(req.request_id.clone(), receipt)
    }

    fn execute_live_mutation_step(
        &self,
        store: &StateStore,
        op: &mut Operation,
        step: &PlanStep,
        next_binding: &InstanceBinding,
        action: PlanAction,
        ceiling: CompensationCeiling,
    ) -> Result<(StepExecutionRecord, Instance), ApiError> {
        let prev_inst = store
            .get_instance(&next_binding.instance_id)
            .ok()
            .flatten()
            .ok_or_else(|| {
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("missing instance `{}`", next_binding.instance_id),
                    &self.redactor,
                )
            })?;

        let live = backend::is_live_host_root(&self.paths);
        let pre_fp = step.expected_pre_fingerprint.clone().unwrap_or_default();

        // Save backup bytes of all target files before mutating for reversible compensation (`K22`)!
        let mut prior_file_bytes: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
        for tp in next_binding.rendered_files.keys() {
            let dp = self.paths.root.join(tp.trim_start_matches('/'));
            prior_file_bytes.push((dp.clone(), fs::read(&dp).ok()));
        }

        Self::check_hard_kill_point("before_effect_0");

        // Write sealed rendered unit/compose/config files (verified against sealed SHA-256) to target filesystem before restarting/reloading (`K04` / `K16` / `K22` / `K24`)!
        if matches!(action, PlanAction::Upgrade | PlanAction::Configure) {
            for (tp, (expected_sha, _)) in &next_binding.rendered_files {
                let Some(rendered_body) = next_binding.rendered_file_contents.get(tp) else {
                    continue;
                };
                let mut h = Sha256::new();
                h.update(rendered_body.as_bytes());
                let actual_sha = hex::encode(h.finalize());
                if &actual_sha != expected_sha {
                    return Err(ApiError::unaccepted(
                        ErrorCode::PlanBindingMismatch,
                        RetrySemantics::RefreshPlanAndRetry,
                        format!("sealed file digest mismatch for `{tp}`"),
                        &self.redactor,
                    ));
                }
                let dp = self.paths.root.join(tp.trim_start_matches('/'));
                if let Some(parent) = dp.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let tmp_dp = dp.with_extension("keel-mut.tmp");
                fs::write(&tmp_dp, rendered_body.as_bytes())
                    .and_then(|_| fs::rename(&tmp_dp, &dp))
                    .map_err(|e| {
                        let _ = fs::remove_file(&tmp_dp);
                        ApiError::accepted_unknown(
                            ErrorCode::AcceptedOutcomeUnresolved,
                            op.operation_id.clone(),
                            format!("failed writing updated file `{}`: {e}", dp.display()),
                            &self.redactor,
                        )
                    })?;
            }
        }

        // Apply Compose single-component, systemd, or Nginx update when on live host
        if live && matches!(action, PlanAction::Upgrade | PlanAction::Configure) {
            if next_binding.driver == DriverKind::Compose {
                for (proj, cfiles) in &next_binding.rendered_compose_projects {
                    let full_cfiles: Vec<PathBuf> = cfiles
                        .iter()
                        .map(|cf| self.paths.root.join(cf.trim_start_matches('/')))
                        .collect();
                    let work_dir = full_cfiles
                        .first()
                        .and_then(|p| p.parent().map(Path::to_path_buf))
                        .unwrap_or_else(|| PathBuf::from("/"));
                    let spec = ComposeProjectSpec {
                        project_name: proj.clone(),
                        working_dir: work_dir.clone(),
                        compose_files: full_cfiles,
                        profiles: Vec::new(),
                        env_file_ref: None,
                        component_digests: BTreeMap::new(),
                    };
                    let args = if let Some(comp_id) = &step.target_component {
                        let svc_ref = next_binding
                            .rendered_components
                            .iter()
                            .find(|c| &c.component_id == comp_id)
                            .map(|c| c.runtime_ref.as_str())
                            .unwrap_or(comp_id.as_str());
                        spec.single_component_update_args(svc_ref)
                    } else {
                        let mut a = spec.base_compose_args();
                        a.extend(["up".to_string(), "-d".to_string()]);
                        a
                    };
                    let out = run_bounded_command(
                        &BoundedCommandSpec::new("/usr/bin/docker", args, work_dir),
                        &self.redactor,
                    )
                    .map_err(|e| {
                        ApiError::accepted_unknown(
                            ErrorCode::AcceptedOutcomeUnresolved,
                            op.operation_id.clone(),
                            e,
                            &self.redactor,
                        )
                    })?;
                    if out.exit_code != Some(0) {
                        return Err(ApiError::accepted_unknown(
                            ErrorCode::AcceptedOutcomeUnresolved,
                            op.operation_id.clone(),
                            format!("compose update failed: {}", out.stderr),
                            &self.redactor,
                        ));
                    }
                }
            } else if next_binding.driver == DriverKind::Systemd {
                let _ = self.run_systemctl_for_binding(next_binding, "daemon-reload");
                for comp in &next_binding.rendered_components {
                    let _ = self.run_systemctl_unit_for_binding(
                        next_binding,
                        "restart",
                        &comp.runtime_ref,
                    );
                }
            } else if next_binding.driver == DriverKind::Nginx {
                let conf_path = self.paths.root.join("etc/nginx/nginx.conf");
                if let Err(e) = NginxDriver::validate_before_reload(&conf_path, &self.redactor) {
                    for (dp, old_opt) in &prior_file_bytes {
                        match old_opt {
                            Some(old_b) => {
                                let _ = fs::write(dp, old_b);
                            }
                            None => {
                                let _ = fs::remove_file(dp);
                            }
                        }
                    }
                    op.status = OperationStatus::Compensated;
                    op.finished_at_utc = Some(Utc::now());
                    let _ = store.upsert_operation(op);
                    return Err(ApiError::from_core(&e, &self.redactor));
                }
                let _ = run_bounded_command(
                    &BoundedCommandSpec::new(
                        "/usr/bin/systemctl",
                        vec!["reload".to_string(), "nginx.service".to_string()],
                        "/",
                    ),
                    &self.redactor,
                );
            }
        }

        Self::check_hard_kill_point("after_effect_0");

        // Post-switch probe check (`K22` / `K23` / `A13`)
        let inject_probe_fail = self
            .backend
            .should_inject_fault(FaultPoint::PostSwitchProbeFail);
        let mut probes_ok = !inject_probe_fail;
        if probes_ok && backend::should_run_live_probes(&self.paths) {
            for probe in &next_binding.rendered_probes {
                let mut p_ok = false;
                for _ in 0..6 {
                    let out = ProbeRunner::evaluate_probe(&self.paths, probe, live, &self.redactor);
                    if out.passed {
                        p_ok = true;
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                if !p_ok {
                    probes_ok = false;
                    break;
                }
            }
        }

        if !probes_ok {
            if ceiling == CompensationCeiling::ForwardFixOnlyFreezeWrites {
                let freeze_msg = format!(
                    "forward migration executed for `{}` -> `{}`, then business probe failed; host writes frozen",
                    next_binding.instance_id, next_binding.app_version
                );
                let _ = store.set_frozen_reason(Some(&freeze_msg));
                op.status = OperationStatus::Unresolved;
                op.finished_at_utc = Some(Utc::now());
                let _ = store.upsert_operation(op);
                return Err(ApiError::accepted_unknown(
                    ErrorCode::ForwardMigrationFrozen,
                    op.operation_id.clone(),
                    freeze_msg,
                    &self.redactor,
                ));
            }
            // Reversible compensation: restore prior files, restart prior workload, AND re-verify old business probes (`K22` / `R2.4`)!
            for (dp, old_opt) in &prior_file_bytes {
                match old_opt {
                    Some(old_b) => {
                        let _ = fs::write(dp, old_b);
                    }
                    None => {
                        let _ = fs::remove_file(dp);
                    }
                }
            }
            if live {
                if next_binding.driver == DriverKind::Systemd {
                    let _ = self.run_systemctl_for_binding(next_binding, "daemon-reload");
                    for comp in &prev_inst.components {
                        let _ = self.run_systemctl_unit_for_binding(
                            next_binding,
                            "restart",
                            &comp.runtime_ref,
                        );
                    }
                } else if next_binding.driver == DriverKind::Compose {
                    for (proj, cfiles) in &next_binding.rendered_compose_projects {
                        let full_cfiles: Vec<PathBuf> = cfiles
                            .iter()
                            .map(|cf| self.paths.root.join(cf.trim_start_matches('/')))
                            .collect();
                        let work_dir = full_cfiles
                            .first()
                            .and_then(|p| p.parent().map(Path::to_path_buf))
                            .unwrap_or_else(|| PathBuf::from("/"));
                        let spec = ComposeProjectSpec {
                            project_name: proj.clone(),
                            working_dir: work_dir.clone(),
                            compose_files: full_cfiles,
                            profiles: Vec::new(),
                            env_file_ref: None,
                            component_digests: BTreeMap::new(),
                        };
                        let mut args = spec.base_compose_args();
                        args.extend(["up".to_string(), "-d".to_string()]);
                        let _ = run_bounded_command(
                            &BoundedCommandSpec::new("/usr/bin/docker", args, work_dir),
                            &self.redactor,
                        );
                    }
                }
            }
            // Re-verify old business probes after compensation (`R2.4`: running is not enough; verify old business works!)
            let mut old_business_ok = true;
            if backend::should_run_live_probes(&self.paths) {
                for comp in &prev_inst.components {
                    for probe in &comp.health_probes {
                        let mut p_ok = false;
                        for _ in 0..6 {
                            if ProbeRunner::evaluate_probe(&self.paths, probe, live, &self.redactor)
                                .passed
                            {
                                p_ok = true;
                                break;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(250));
                        }
                        if !p_ok {
                            old_business_ok = false;
                            break;
                        }
                    }
                }
            }
            if !old_business_ok {
                op.status = OperationStatus::Unresolved;
                op.finished_at_utc = Some(Utc::now());
                let _ = store.upsert_operation(op);
                return Err(ApiError::accepted_unknown(
                    ErrorCode::AcceptedOutcomeUnresolved,
                    op.operation_id.clone(),
                    format!(
                        "post-switch probe failed for `{}` and compensated old version `{}` also failed health verification",
                        next_binding.instance_id, prev_inst.app_version
                    ),
                    &self.redactor,
                ));
            }
            op.status = OperationStatus::Compensated;
            op.finished_at_utc = Some(Utc::now());
            let _ = store.upsert_operation(op);
            return Err(ApiError::unaccepted(
                ErrorCode::VerificationFailedCompensated,
                RetrySemantics::DoNotRetryFixInput,
                format!(
                    "post-switch business probe failed for `{}`; compensated back to `{}`",
                    next_binding.instance_id, prev_inst.app_version
                ),
                &self.redactor,
            ));
        }

        let obs_after =
            self.backend
                .observe_bound_instance(&self.paths, next_binding, &[], &self.redactor);
        let post_fp = obs_after.stability_fingerprint();

        let updated_inst = Instance {
            instance_id: next_binding.instance_id.clone(),
            recipe_id: next_binding.recipe_id.clone(),
            recipe_version: next_binding.recipe_version.clone(),
            app_version: next_binding.app_version.clone(),
            authority: prev_inst.authority,
            destroy_authority: prev_inst.destroy_authority,
            upgrade_authority: next_binding.upgrade_authority,
            scope: next_binding.scope,
            service_user: next_binding.service_user.clone(),
            params: next_binding.params.clone(),
            secret_refs: prev_inst.secret_refs,
            components: next_binding.rendered_components.clone(),
            origin: prev_inst.origin,
            action_executors: next_binding.action_executors.clone(),
        };

        let rec = StepExecutionRecord {
            step_index: step.step_index,
            target_resource: step.target_resource.clone(),
            pre_digest: Some(pre_fp),
            post_digest: Some(post_fp),
            executed: true,
            outcome: "applied".to_string(),
        };
        Ok((rec, updated_inst))
    }

    /// Detaches an instance from Keel management (`keel detach <instance>`).
    /// Inherited resources experience ZERO file deletions and ZERO service restarts (K14 / A10).
    pub fn detach_instance(&self, req: &ApiRequest<String>) -> ApiResponse<Receipt> {
        let sub_req = ApiRequest {
            schema_version: req.schema_version.clone(),
            request_id: req.request_id.clone(),
            idempotency_key: req.idempotency_key.clone(),
            target_identity: req.target_identity.clone(),
            target_epoch: req.target_epoch,
            principal: req.principal.clone(),
            capabilities: req.capabilities.clone(),
            expected_generation: req.expected_generation,
            payload: (req.payload.clone(), false),
        };
        self.detach_instance_with_handback(&sub_req)
    }

    /// Detaches an instance; when `handback_legacy == true`, checks whether business mutations were already applied (`A12`):
    /// if business state was mutated after adoption, freezes both writers pending factual reconciliation!
    pub fn detach_instance_with_handback(
        &self,
        req: &ApiRequest<(String, bool)>,
    ) -> ApiResponse<Receipt> {
        if let Err(e) = req.validate_envelope(true) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        if !req.capabilities.contains(&Capability::Detach) {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::UnauthorizedCapability,
                    RetrySemantics::DoNotRetryFixInput,
                    "missing `detach` capability",
                    &self.redactor,
                ),
            );
        }

        let _lock = match HostWriteLock::acquire(&self.paths.writer_lock_file()) {
            Ok(l) => l,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::HostLockBusy,
                        RetrySemantics::SafeReadRetry,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };

        let store = match StateStore::open_existing(&self.paths.state_db_file()) {
            Ok(s) => s,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };

        let (instance_id, handback_legacy) = &req.payload;
        let meta = match store.read_host_meta() {
            Ok(m) => m,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InternalHostError,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };

        // Global freeze guard (`R0.2` / `F4` / `K23`)!
        if let Some(reason) = &meta.frozen_reason {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::ForwardMigrationFrozen,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("host writes are frozen pending manual resolution: {reason}"),
                    &self.redactor,
                ),
            );
        }

        // Lock-interior returning legacy writer guard (`A11` / `K13` / `F3`)!
        if !*handback_legacy && let Ok(intent) = self.load_intent() {
            let ext = self.collect_active_external_writers(&intent);
            if !ext.is_empty() {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::ConflictOrDrift,
                        RetrySemantics::DoNotRetryFixInput,
                        format!(
                            "returning or active legacy writer(s) detected inside write lock: {}",
                            ext.join(", ")
                        ),
                        &self.redactor,
                    ),
                );
            }
        }

        // A12: If legacy writer handback is requested AFTER Keel already mutated business state (fresh install, config, or upgrade),
        // freeze both writers and demand live reconciliation instead of silently handing back drifted state!
        if *handback_legacy {
            let inst_opt = store.get_instance(instance_id).ok().flatten();
            let had_business_mutation = inst_opt
                .as_ref()
                .map(|i| {
                    i.origin == Some(ClaimOrigin::ManagedCreated)
                        || i.authority == ClaimAuthority::Managed
                })
                .unwrap_or(false)
                || store
                    .list_operations()
                    .unwrap_or_default()
                    .iter()
                    .any(|op| {
                        op.status == OperationStatus::Applied
                            && op.step_records.iter().any(|sr| {
                                sr.target_resource == *instance_id
                                    && sr.pre_digest != sr.post_digest
                            })
                    });
            if had_business_mutation {
                let msg = format!(
                    "legacy handback refused for `{instance_id}`: external business mutations occurred after adoption; freezing writers pending reconciliation"
                );
                let _ = store.set_frozen_reason(Some(&msg));
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::ForwardMigrationFrozen,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        }

        let next_gen = meta.generation + 1;
        if let Err(msg) = store.remove_instance_claims_only(instance_id, next_gen) {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    msg,
                    &self.redactor,
                ),
            );
        }

        let op_id = format!("op-detach-{}", Uuid::new_v4());
        let idem = req
            .idempotency_key
            .clone()
            .unwrap_or_else(|| format!("idem-{op_id}"));
        let op = Operation {
            operation_id: op_id.clone(),
            idempotency_key: idem,
            plan_id: format!("detach:{instance_id}"),
            host_id: meta.host_id.clone(),
            trust_epoch: meta.trust_epoch,
            principal: req.principal.clone(),
            accepted_at_utc: Utc::now(),
            finished_at_utc: Some(Utc::now()),
            status: OperationStatus::Applied,
            before_generation: meta.generation,
            after_generation: next_gen,
            step_records: vec![StepExecutionRecord {
                step_index: 0,
                target_resource: instance_id.clone(),
                pre_digest: None,
                post_digest: None,
                executed: true,
                outcome: "detached_metadata_only".to_string(),
            }],
        };
        let _ = store.upsert_operation(&op);
        let _ = store.export_derived_host_lock(&self.paths.derived_host_lock_file());

        let receipt = Receipt {
            receipt_id: format!("rcpt-{}", Uuid::new_v4()),
            operation_id: op_id,
            plan_id: format!("detach:{instance_id}"),
            host_id: meta.host_id,
            status: OperationStatus::Applied,
            generation_advanced: true,
            final_generation: next_gen,
            summary: format!(
                "detached `{instance_id}` with zero deletions and zero process restarts"
            ),
            evidence_digests: BTreeMap::new(),
            unresolved_items: Vec::new(),
            recovery_options: Vec::new(),
            recorded_at_utc: Utc::now(),
        };
        ApiResponse::success(req.request_id.clone(), receipt)
    }

    /// Scoped uninstall (`keel uninstall <instance> [--purge]`) enforcing all 5 K25 classes and freeze guard (`R2.4`).
    pub fn uninstall(
        &self,
        req: &ApiRequest<(String, bool, bool)>,
    ) -> ApiResponse<UninstallReport> {
        if let Err(e) = req.validate_envelope(true) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        let policy = match self.load_policy() {
            Ok(p) => p,
            Err(e) => return ApiResponse::failure(req.request_id.clone(), e),
        };
        if !policy.allow_destroy {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::DestroyDenied,
                    RetrySemantics::DoNotRetryFixInput,
                    "host policy.toml forbids destructive uninstall on this machine",
                    &self.redactor,
                ),
            );
        }

        let _lock = match HostWriteLock::acquire(&self.paths.writer_lock_file()) {
            Ok(l) => l,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::HostLockBusy,
                        RetrySemantics::SafeReadRetry,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };

        let store = match StateStore::open_existing(&self.paths.state_db_file()) {
            Ok(s) => s,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };
        let meta = match store.read_host_meta() {
            Ok(m) => m,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InternalHostError,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };
        if let Some(reason) = &meta.frozen_reason {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::ForwardMigrationFrozen,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("host writes are frozen: {reason}"),
                    &self.redactor,
                ),
            );
        }
        if let Ok(intent) = self.load_intent() {
            let ext = self.collect_active_external_writers(&intent);
            if !ext.is_empty() {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::ConflictOrDrift,
                        RetrySemantics::DoNotRetryFixInput,
                        format!(
                            "returning or active legacy writer(s) detected inside write lock: {}",
                            ext.join(", ")
                        ),
                        &self.redactor,
                    ),
                );
            }
        }

        let (instance_id, purge_requested, purge_approved) = &req.payload;
        let Some(inst) = store.get_instance(instance_id).ok().flatten() else {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("instance `{instance_id}` is not claimed"),
                    &self.redactor,
                ),
            );
        };

        let all_claims = store.list_claims().unwrap_or_default();
        let inst_claims: Vec<Claim> = all_claims
            .iter()
            .filter(|c| &c.instance_id == instance_id)
            .cloned()
            .collect();
        let Some(primary_claim) = inst_claims.first().cloned() else {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("no claims found for `{instance_id}`"),
                    &self.redactor,
                ),
            );
        };

        // Gather recorded file digests from install receipt if ManagedCreated
        let all_receipts = store.list_receipts().unwrap_or_default();
        let mut managed_files = Vec::new();
        for cl in &inst_claims {
            if let Some(rel) = cl.resource_id.strip_prefix("file:") {
                let disk_p = self.paths.root.join(rel.trim_start_matches('/'));
                let recorded_sha = all_receipts
                    .iter()
                    .rev()
                    .find_map(|r| r.evidence_digests.get(rel).cloned())
                    .unwrap_or_default();
                managed_files.push((disk_p, recorded_sha));
            }
        }

        let shared_ref_count = all_claims
            .iter()
            .filter(|c| inst_claims.iter().any(|ic| ic.resource_id == c.resource_id))
            .map(|c| c.instance_id.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            .max(1);

        let effective_destroy_auth = if *purge_requested && *purge_approved {
            DestroyAuthority::ExplicitPurgeApproved
        } else {
            inst.destroy_authority
        };

        let mut persistent_paths = Vec::new();
        for (k, v) in &inst.params {
            if k.ends_with("_dir") || k.ends_with("_home") {
                let p = v.as_display_string();
                if p.starts_with('/') {
                    persistent_paths.push(self.paths.root.join(p.trim_start_matches('/')));
                }
            }
        }

        let spec = UninstallRequestSpec {
            instance_id: instance_id.clone(),
            claim: primary_claim,
            destroy_authority: effective_destroy_auth,
            granted_capabilities: req.capabilities.clone(),
            shared_ref_count,
            managed_files,
            persistent_data_paths: persistent_paths,
            purge_requested: *purge_requested,
        };

        // Stop live workload before removing managed unit/compose files if uninstall is permitted
        if backend::is_live_host_root(&self.paths)
            && spec.claim.origin == ClaimOrigin::ManagedCreated
            && let Ok(b) = self.reconstruct_binding_from_instance(&inst, None)
        {
            if b.driver == DriverKind::Systemd {
                for comp in &b.rendered_components {
                    let _ = self.run_systemctl_unit_for_binding(&b, "disable", &comp.runtime_ref);
                    let _ = self.run_systemctl_unit_for_binding(&b, "stop", &comp.runtime_ref);
                }
            } else if b.driver == DriverKind::Compose {
                for (proj, cfiles) in &b.rendered_compose_projects {
                    let full_cfiles: Vec<PathBuf> = cfiles
                        .iter()
                        .map(|cf| self.paths.root.join(cf.trim_start_matches('/')))
                        .collect();
                    let work_dir = full_cfiles
                        .first()
                        .and_then(|p| p.parent().map(Path::to_path_buf))
                        .unwrap_or_else(|| PathBuf::from("/"));
                    let cspec = ComposeProjectSpec {
                        project_name: proj.clone(),
                        working_dir: work_dir.clone(),
                        compose_files: full_cfiles,
                        profiles: Vec::new(),
                        env_file_ref: None,
                        component_digests: BTreeMap::new(),
                    };
                    let mut args = cspec.base_compose_args();
                    args.push("down".to_string());
                    let _ = run_bounded_command(
                        &BoundedCommandSpec::new("/usr/bin/docker", args, work_dir),
                        &self.redactor,
                    );
                }
            }
        }

        match execute_uninstall(&spec, &self.redactor) {
            Ok(rep) => {
                let next_gen = meta.generation + 1;
                let _ = store.remove_instance_claims_only(instance_id, next_gen);
                let _ = store.export_derived_host_lock(&self.paths.derived_host_lock_file());
                ApiResponse::success(req.request_id.clone(), rep)
            }
            Err(e) => ApiResponse::failure(req.request_id.clone(), e),
        }
    }

    /// Full outer-join verification of committed claims vs live workload observations & `host.lock` (`R1.2` / `F1` / `K10` / `A01`).
    pub fn verify(&self, req: &ApiRequest<()>) -> ApiResponse<VerifyReport> {
        if let Err(e) = req.validate_envelope(false) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        let (host, initialized, frozen_reason) = match self.current_host_state() {
            Ok(v) => v,
            Err(e) => return ApiResponse::failure(req.request_id.clone(), e),
        };
        let mut observations = self.backend.observe_all(&self.paths);
        let mut issues = Vec::new();
        if let Some(r) = &frozen_reason {
            issues.push(format!("host frozen: {r}"));
        }

        let mut derived_lock_valid = true;
        if initialized
            && let Ok(Some(store)) =
                StateStore::open_readonly_if_exists(&self.paths.state_db_file())
        {
            let expected_ids = store.list_instance_ids().unwrap_or_default();
            let expected_claims = store.list_claims().unwrap_or_default();
            let lock_path = self.paths.derived_host_lock_file();
            if !lock_path.is_file() {
                derived_lock_valid = false;
                issues.push(
                    "derived host.lock is missing; run `keel host rebuild-lock` to regenerate from committed ledger"
                        .to_string(),
                );
            } else if let Ok(raw_lock) = fs::read_to_string(&lock_path) {
                match serde_json::from_str::<DerivedHostLock>(&raw_lock) {
                    Ok(dl) => {
                        if dl.generation != host.generation
                            || dl.claimed_instances != expected_ids
                            || dl.claim_count != expected_claims.len()
                        {
                            derived_lock_valid = false;
                            issues.push(format!(
                                "derived host.lock out of sync with state.db (lock_gen={}, db_gen={})",
                                dl.generation, host.generation
                            ));
                        }
                    }
                    Err(_) => {
                        derived_lock_valid = false;
                        issues.push("derived host.lock contains corrupt JSON".to_string());
                    }
                }
            }

            // Full outer-join set difference: verify EVERY claimed instance against live runtime & probes (`F1` / `A01`)!
            for inst in store.list_instances().unwrap_or_default() {
                match self.reconstruct_binding_from_instance(&inst, None) {
                    Ok(binding) => {
                        // Also verify every claimed physical file still exists on disk
                        for cl in expected_claims
                            .iter()
                            .filter(|c| c.instance_id == inst.instance_id)
                        {
                            if let Some(rel) = cl.resource_id.strip_prefix("file:") {
                                let fp = self.paths.root.join(rel.trim_start_matches('/'));
                                if !fp.exists() {
                                    issues.push(format!(
                                        "claimed file `{rel}` for instance `{}` is missing on disk",
                                        inst.instance_id
                                    ));
                                }
                            }
                        }
                        let inst_obs = self.backend.observe_bound_instance(
                            &self.paths,
                            &binding,
                            &observations,
                            &self.redactor,
                        );
                        if inst_obs.state != ObservationState::Present || !inst_obs.is_healthy() {
                            issues.push(format!(
                                "claimed instance `{}` is unhealthy: state={:?}, active={:?}, probe_passed={:?}",
                                inst.instance_id,
                                inst_obs.state,
                                inst_obs.active_state,
                                inst_obs.probe_passed
                            ));
                        }
                        if !observations
                            .iter()
                            .any(|o| o.target_id == inst_obs.target_id)
                        {
                            observations.push(inst_obs);
                        }
                    }
                    Err(e) => {
                        issues.push(format!(
                            "failed reconstructing binding for `{}`: {}",
                            inst.instance_id, e.message
                        ));
                    }
                }
            }
        }

        for obs in &observations {
            if matches!(
                obs.state,
                ObservationState::Unauthorized
                    | ObservationState::Unavailable
                    | ObservationState::Ambiguous
            ) {
                issues.push(format!(
                    "resource `{}` is in non-healthy state `{:?}`",
                    obs.target_id, obs.state
                ));
            }
        }

        let healthy = issues.is_empty();
        let report = VerifyReport {
            host_id: host.host_id,
            generation: host.generation,
            healthy,
            frozen_reason,
            derived_lock_valid,
            observations,
            issues: issues.clone(),
        };

        if healthy {
            ApiResponse::success(req.request_id.clone(), report)
        } else {
            ApiResponse::failure_with_data(
                req.request_id.clone(),
                report,
                ApiError::unaccepted(
                    ErrorCode::ConflictOrDrift,
                    RetrySemantics::DoNotRetryFixInput,
                    issues.join("; "),
                    &self.redactor,
                ),
            )
        }
    }

    /// Daily read-only instance status separating desired, last_committed, and live_observed (`R2.2`).
    pub fn service_status(&self, req: &ApiRequest<String>) -> ApiResponse<InstanceStatusReport> {
        if let Err(e) = req.validate_envelope(false) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        let instance_id = &req.payload;
        let intent = match self.load_intent() {
            Ok(i) => i,
            Err(e) => return ApiResponse::failure(req.request_id.clone(), e),
        };
        let desired = intent
            .desired_instances
            .into_iter()
            .find(|d| &d.instance_id == instance_id);

        let last_committed = StateStore::open_readonly_if_exists(&self.paths.state_db_file())
            .ok()
            .flatten()
            .and_then(|s| s.get_instance(instance_id).ok().flatten());

        let observations = self.backend.observe_all(&self.paths);
        let live_observed = if let Some(inst) = &last_committed
            && let Ok(b) = self.reconstruct_binding_from_instance(inst, None)
        {
            self.backend
                .observe_bound_instance(&self.paths, &b, &observations, &self.redactor)
        } else {
            let insp = SystemdDriver::observe_unit(
                &self.paths,
                &format!("{instance_id}.service"),
                None,
                None,
                backend::is_live_host_root(&self.paths),
                &self.redactor,
            );
            insp.observation
        };

        let uncertainty_reason = match live_observed.state {
            ObservationState::Unavailable
            | ObservationState::Unauthorized
            | ObservationState::Ambiguous => live_observed
                .details
                .get("reason")
                .cloned()
                .or_else(|| Some(format!("{:?}", live_observed.state))),
            _ => None,
        };
        let restricted_actions = last_committed
            .as_ref()
            .map(|i| i.action_executors.clone())
            .unwrap_or_default();

        ApiResponse::success(
            req.request_id.clone(),
            InstanceStatusReport {
                instance_id: instance_id.clone(),
                sampled_at_utc: Utc::now(),
                desired,
                last_committed,
                live_observed,
                uncertainty_reason,
                restricted_actions,
            },
        )
    }

    pub fn service_logs(
        &self,
        req: &ApiRequest<(String, usize)>,
    ) -> ApiResponse<InstanceLogsReport> {
        if let Err(e) = req.validate_envelope(false) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        let (instance_id, lines) = &req.payload;
        let lines_clamped = (*lines).clamp(1, 500);
        let Some(store) = StateStore::open_readonly_if_exists(&self.paths.state_db_file())
            .ok()
            .flatten()
        else {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("state ledger uninitialized; instance `{instance_id}` unknown"),
                    &self.redactor,
                ),
            );
        };
        let Some(inst) = store.get_instance(instance_id).ok().flatten() else {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("instance `{instance_id}` is not claimed"),
                    &self.redactor,
                ),
            );
        };

        if !backend::is_live_host_root(&self.paths) {
            return ApiResponse::success(
                req.request_id.clone(),
                InstanceLogsReport {
                    instance_id: instance_id.clone(),
                    sampled_at_utc: Utc::now(),
                    lines_requested: lines_clamped,
                    truncated: false,
                    redacted_log_output: format!("(offline chroot mode: logs for `{instance_id}`)"),
                },
            );
        }

        let binding = match self.reconstruct_binding_from_instance(&inst, None) {
            Ok(b) => b,
            Err(e) => return ApiResponse::failure(req.request_id.clone(), e),
        };

        let mut combined = String::new();
        let mut truncated = false;
        if let Some((proj, cfiles)) = binding.rendered_compose_projects.iter().next() {
            let full_cfiles: Vec<PathBuf> = cfiles
                .iter()
                .map(|cf| self.paths.root.join(cf.trim_start_matches('/')))
                .collect();
            let work_dir = full_cfiles
                .first()
                .and_then(|p| p.parent().map(Path::to_path_buf))
                .unwrap_or_else(|| PathBuf::from("/"));
            let cspec = ComposeProjectSpec {
                project_name: proj.clone(),
                working_dir: work_dir.clone(),
                compose_files: full_cfiles,
                profiles: Vec::new(),
                env_file_ref: None,
                component_digests: BTreeMap::new(),
            };
            let mut args = cspec.base_compose_args();
            args.extend([
                "logs".to_string(),
                "--no-color".to_string(),
                "--tail".to_string(),
                lines_clamped.to_string(),
            ]);
            if let Ok(out) = run_bounded_command(
                &BoundedCommandSpec::new("/usr/bin/docker", args, work_dir),
                &self.redactor,
            ) {
                truncated = out.truncated;
                combined = out.stdout;
            }
        } else {
            for comp in &binding.rendered_components {
                let unit = if comp.runtime_ref.contains('.') {
                    comp.runtime_ref.clone()
                } else {
                    format!("{}.service", comp.runtime_ref)
                };
                let mut args = Vec::new();
                let mut extra_env = BTreeMap::new();
                if binding.scope == ExecutionScope::User {
                    args.push("--user".to_string());
                    if let Some(u) = &binding.service_user
                        && let Some(uid) = lookup_uid(u)
                    {
                        extra_env.insert("XDG_RUNTIME_DIR".to_string(), format!("/run/user/{uid}"));
                    }
                }
                args.extend([
                    "-u".to_string(),
                    unit,
                    "-n".to_string(),
                    lines_clamped.to_string(),
                    "--no-pager".to_string(),
                ]);
                let mut spec = BoundedCommandSpec::new("/usr/bin/journalctl", args, "/");
                spec.extra_env = extra_env;
                if let Ok(out) = run_bounded_command(&spec, &self.redactor) {
                    truncated |= out.truncated;
                    combined.push_str(&out.stdout);
                }
            }
        }

        ApiResponse::success(
            req.request_id.clone(),
            InstanceLogsReport {
                instance_id: instance_id.clone(),
                sampled_at_utc: Utc::now(),
                lines_requested: lines_clamped,
                truncated,
                redacted_log_output: self.redactor.redact_str(&combined),
            },
        )
    }

    pub fn service_probe(&self, req: &ApiRequest<String>) -> ApiResponse<InstanceProbeReport> {
        if let Err(e) = req.validate_envelope(false) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        let instance_id = &req.payload;
        let Some(inst) = StateStore::open_readonly_if_exists(&self.paths.state_db_file())
            .ok()
            .flatten()
            .and_then(|s| s.get_instance(instance_id).ok().flatten())
        else {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("instance `{instance_id}` is not claimed"),
                    &self.redactor,
                ),
            );
        };
        let live = backend::is_live_host_root(&self.paths);
        let mut outcomes = Vec::new();
        let mut seen_ids = std::collections::BTreeSet::new();
        for comp in &inst.components {
            for probe in &comp.health_probes {
                if seen_ids.insert(probe.id.clone()) {
                    outcomes.push(ProbeRunner::evaluate_probe(
                        &self.paths,
                        probe,
                        live,
                        &self.redactor,
                    ));
                }
            }
        }
        let all_passed = outcomes.iter().all(|o| o.passed);
        let rep = InstanceProbeReport {
            instance_id: instance_id.clone(),
            sampled_at_utc: Utc::now(),
            all_passed,
            outcomes,
        };
        if all_passed {
            ApiResponse::success(req.request_id.clone(), rep)
        } else {
            ApiResponse::failure_with_data(
                req.request_id.clone(),
                rep,
                ApiError::unaccepted(
                    ErrorCode::ConflictOrDrift,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("one or more health probes failed for `{instance_id}`"),
                    &self.redactor,
                ),
            )
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn service_diff(
        &self,
        req: &ApiRequest<(
            String,
            Option<PathBuf>,
            Option<String>,
            BTreeMap<String, TypedValue>,
        )>,
    ) -> ApiResponse<DiffReport> {
        if let Err(e) = req.validate_envelope(false) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        let (instance_id, catalog_opt, version_override, param_overrides) = &req.payload;
        let Some(inst) = StateStore::open_readonly_if_exists(&self.paths.state_db_file())
            .ok()
            .flatten()
            .and_then(|s| s.get_instance(instance_id).ok().flatten())
        else {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("instance `{instance_id}` is not claimed"),
                    &self.redactor,
                ),
            );
        };

        let mut desired_params = inst.params.clone();
        for (k, v) in param_overrides {
            desired_params.insert(k.clone(), v.clone());
        }
        let desired_ver = version_override.as_deref().unwrap_or(&inst.app_version);

        let (curr_spec, next_spec, tier, fwd_mig) = if let Some(cat_dir) = catalog_opt {
            match load_catalog(cat_dir) {
                Ok(cat) => {
                    if let Some((_, rm)) = cat.installable_recipes.get(&inst.recipe_id) {
                        (
                            inst.recipe_version.clone(),
                            rm.version.clone(),
                            rm.rollback_tier,
                            rm.upgrade.requires_db_forward_migration,
                        )
                    } else {
                        (
                            inst.recipe_version.clone(),
                            inst.recipe_version.clone(),
                            RollbackTier::Reversible,
                            false,
                        )
                    }
                }
                Err(e) => {
                    return ApiResponse::failure(
                        req.request_id.clone(),
                        ApiError::from_core(&e, &self.redactor),
                    );
                }
            }
        } else {
            (
                inst.recipe_version.clone(),
                inst.recipe_version.clone(),
                RollbackTier::Reversible,
                false,
            )
        };

        let effective_tier = if fwd_mig {
            RollbackTier::ForwardFixOnly
        } else {
            tier
        };
        let rep = compute_three_axis_diff(
            instance_id,
            &inst.app_version,
            desired_ver,
            &curr_spec,
            &next_spec,
            &inst.params,
            &desired_params,
            effective_tier,
        );
        ApiResponse::success(req.request_id.clone(), rep)
    }

    /// Executes bounded service lifecycle actions (`start`, `stop`, `restart`, `reload`) with Nginx pre-reload validation (`K18` / `K19` / `R2.2`).
    pub fn service_lifecycle_action(
        &self,
        req: &ApiRequest<(String, ServiceLifecycleAction)>,
    ) -> ApiResponse<Receipt> {
        if let Err(e) = req.validate_envelope(true) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        if !req.capabilities.contains(&Capability::ManageLifecycle) {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::UnauthorizedCapability,
                    RetrySemantics::DoNotRetryFixInput,
                    "missing `manage_lifecycle` capability",
                    &self.redactor,
                ),
            );
        }

        let _lock = match HostWriteLock::acquire(&self.paths.writer_lock_file()) {
            Ok(l) => l,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::HostLockBusy,
                        RetrySemantics::SafeReadRetry,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };
        let store = match StateStore::open_existing(&self.paths.state_db_file()) {
            Ok(s) => s,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };
        let meta = match store.read_host_meta() {
            Ok(m) => m,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InternalHostError,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };
        if let Some(reason) = &meta.frozen_reason {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::ForwardMigrationFrozen,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("host writes are frozen: {reason}"),
                    &self.redactor,
                ),
            );
        }

        let (instance_id, action) = &req.payload;
        let Some(inst) = store.get_instance(instance_id).ok().flatten() else {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("instance `{instance_id}` is not claimed"),
                    &self.redactor,
                ),
            );
        };

        let binding = match self.reconstruct_binding_from_instance(&inst, None) {
            Ok(b) => b,
            Err(e) => return ApiResponse::failure(req.request_id.clone(), e),
        };

        // Always validate Nginx syntax via `nginx -t` BEFORE reloading (`K18`)!
        let is_nginx = binding.driver == DriverKind::Nginx
            || binding
                .rendered_components
                .iter()
                .any(|c| c.driver == DriverKind::Nginx || c.runtime_ref == "nginx.service");
        if is_nginx
            && matches!(
                action,
                ServiceLifecycleAction::Reload | ServiceLifecycleAction::Restart
            )
        {
            let conf_path = self.paths.root.join("etc/nginx/nginx.conf");
            if backend::is_live_host_root(&self.paths)
                && let Err(e) = NginxDriver::validate_before_reload(&conf_path, &self.redactor)
            {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::from_core(&e, &self.redactor),
                );
            }
        }

        // Phase 1 (`R2.1`): Persist `Accepted` operation intent BEFORE executing any external runtime effect!
        let next_gen = meta.generation + 1;
        let op_id = format!("op-svc-{}", Uuid::new_v4());
        let mut op = Operation {
            operation_id: op_id.clone(),
            idempotency_key: req
                .idempotency_key
                .clone()
                .unwrap_or_else(|| format!("idem-{op_id}")),
            plan_id: format!("service:{:?}:{instance_id}", action),
            host_id: meta.host_id.clone(),
            trust_epoch: meta.trust_epoch,
            principal: req.principal.clone(),
            accepted_at_utc: Utc::now(),
            finished_at_utc: None,
            status: OperationStatus::Accepted,
            before_generation: meta.generation,
            after_generation: meta.generation,
            step_records: Vec::new(),
        };
        if let Err(msg) = store.upsert_operation(&op) {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InternalHostError,
                    RetrySemantics::DoNotRetryFixInput,
                    msg,
                    &self.redactor,
                ),
            );
        }
        Self::check_hard_kill_point("before_effect_0");

        if backend::is_live_host_root(&self.paths) {
            if !binding.rendered_compose_projects.is_empty() {
                for (proj, cfiles) in &binding.rendered_compose_projects {
                    let full_cfiles: Vec<PathBuf> = cfiles
                        .iter()
                        .map(|cf| self.paths.root.join(cf.trim_start_matches('/')))
                        .collect();
                    let work_dir = full_cfiles
                        .first()
                        .and_then(|p| p.parent().map(Path::to_path_buf))
                        .unwrap_or_else(|| PathBuf::from("/"));
                    let cspec = ComposeProjectSpec {
                        project_name: proj.clone(),
                        working_dir: work_dir.clone(),
                        compose_files: full_cfiles,
                        profiles: Vec::new(),
                        env_file_ref: None,
                        component_digests: BTreeMap::new(),
                    };
                    let mut args = cspec.base_compose_args();
                    match action {
                        ServiceLifecycleAction::Start => {
                            args.extend(["up".to_string(), "-d".to_string()])
                        }
                        ServiceLifecycleAction::Stop => args.push("stop".to_string()),
                        ServiceLifecycleAction::Restart | ServiceLifecycleAction::Reload => {
                            args.push("restart".to_string())
                        }
                    }
                    let out = match run_bounded_command(
                        &BoundedCommandSpec::new("/usr/bin/docker", args, work_dir),
                        &self.redactor,
                    ) {
                        Ok(o) => o,
                        Err(msg) => {
                            return ApiResponse::failure(
                                req.request_id.clone(),
                                ApiError::unaccepted(
                                    ErrorCode::InternalHostError,
                                    RetrySemantics::DoNotRetryFixInput,
                                    msg,
                                    &self.redactor,
                                ),
                            );
                        }
                    };
                    if out.exit_code != Some(0) {
                        return ApiResponse::failure(
                            req.request_id.clone(),
                            ApiError::unaccepted(
                                ErrorCode::InternalHostError,
                                RetrySemantics::DoNotRetryFixInput,
                                format!("compose {:?} failed: {}", action, out.stderr),
                                &self.redactor,
                            ),
                        );
                    }
                }
            } else {
                let verb = match action {
                    ServiceLifecycleAction::Start => "start",
                    ServiceLifecycleAction::Stop => "stop",
                    ServiceLifecycleAction::Restart => "restart",
                    ServiceLifecycleAction::Reload => "reload",
                };
                for comp in &binding.rendered_components {
                    if let Err(msg) =
                        self.run_systemctl_unit_for_binding(&binding, verb, &comp.runtime_ref)
                    {
                        op.status = OperationStatus::Unresolved;
                        op.finished_at_utc = Some(Utc::now());
                        let _ = store.upsert_operation(&op);
                        return ApiResponse::failure(
                            req.request_id.clone(),
                            ApiError::accepted_unknown(
                                ErrorCode::AcceptedOutcomeUnresolved,
                                op.operation_id,
                                msg,
                                &self.redactor,
                            ),
                        );
                    }
                }
            }
        }

        Self::check_hard_kill_point("after_effect_0");
        Self::check_hard_kill_point("before_phase2_commit");

        op.status = OperationStatus::Applied;
        op.after_generation = next_gen;
        op.finished_at_utc = Some(Utc::now());
        let rcpt = Receipt {
            receipt_id: format!("rcpt-svc-{}", Uuid::new_v4()),
            operation_id: op_id,
            plan_id: format!("service:{:?}:{instance_id}", action),
            host_id: meta.host_id,
            status: OperationStatus::Applied,
            generation_advanced: true,
            final_generation: next_gen,
            summary: format!("executed {:?} on `{instance_id}`", action),
            evidence_digests: BTreeMap::new(),
            unresolved_items: Vec::new(),
            recovery_options: Vec::new(),
            recorded_at_utc: Utc::now(),
        };
        if let Err(msg) = store.commit_phase2(next_gen, &[], &[], &op, &rcpt) {
            return ApiResponse::failure(
                req.request_id.clone(),
                ApiError::accepted_unknown(
                    ErrorCode::AcceptedOutcomeUnresolved,
                    op.operation_id,
                    msg,
                    &self.redactor,
                ),
            );
        }
        let _ = store.export_derived_host_lock(&self.paths.derived_host_lock_file());
        ApiResponse::success(req.request_id.clone(), rcpt)
    }

    pub fn history(&self, req: &ApiRequest<()>) -> ApiResponse<HistoryReport> {
        if let Err(e) = req.validate_envelope(false) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        let (host, initialized, _) = match self.current_host_state() {
            Ok(v) => v,
            Err(e) => return ApiResponse::failure(req.request_id.clone(), e),
        };
        if !initialized {
            return ApiResponse::success(
                req.request_id.clone(),
                HistoryReport {
                    host_id: host.host_id,
                    generation: 0,
                    operations: Vec::new(),
                    receipts: Vec::new(),
                },
            );
        }
        let store = match StateStore::open_readonly_if_exists(&self.paths.state_db_file()) {
            Ok(Some(s)) => s,
            _ => {
                return ApiResponse::success(
                    req.request_id.clone(),
                    HistoryReport {
                        host_id: host.host_id,
                        generation: host.generation,
                        operations: Vec::new(),
                        receipts: Vec::new(),
                    },
                );
            }
        };
        let operations = store.list_operations().unwrap_or_default();
        let receipts = store.list_receipts().unwrap_or_default();
        ApiResponse::success(
            req.request_id.clone(),
            HistoryReport {
                host_id: host.host_id,
                generation: host.generation,
                operations,
                receipts,
            },
        )
    }

    pub fn operation_get(&self, req: &ApiRequest<String>) -> ApiResponse<Operation> {
        if let Err(e) = req.validate_envelope(false) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        let store = match StateStore::open_readonly_if_exists(&self.paths.state_db_file()) {
            Ok(Some(s)) => s,
            _ => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        format!("operation `{}` not found", req.payload),
                        &self.redactor,
                    ),
                );
            }
        };
        match store.get_operation(&req.payload) {
            Ok(Some(op)) => ApiResponse::success(req.request_id.clone(), op),
            Ok(None) => ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InvalidInput,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("operation `{}` not found", req.payload),
                    &self.redactor,
                ),
            ),
            Err(msg) => ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InternalHostError,
                    RetrySemantics::SafeReadRetry,
                    msg,
                    &self.redactor,
                ),
            ),
        }
    }

    pub fn rebuild_derived_lock(&self, req: &ApiRequest<()>) -> ApiResponse<DerivedHostLock> {
        if let Err(e) = req.validate_envelope(true) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        let _lock = match HostWriteLock::acquire(&self.paths.writer_lock_file()) {
            Ok(l) => l,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::HostLockBusy,
                        RetrySemantics::SafeReadRetry,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };
        let store = match StateStore::open_existing(&self.paths.state_db_file()) {
            Ok(s) => s,
            Err(msg) => {
                return ApiResponse::failure(
                    req.request_id.clone(),
                    ApiError::unaccepted(
                        ErrorCode::InvalidInput,
                        RetrySemantics::DoNotRetryFixInput,
                        msg,
                        &self.redactor,
                    ),
                );
            }
        };
        match store.export_derived_host_lock(&self.paths.derived_host_lock_file()) {
            Ok(d) => ApiResponse::success(req.request_id.clone(), d),
            Err(msg) => ApiResponse::failure(
                req.request_id.clone(),
                ApiError::unaccepted(
                    ErrorCode::InternalHostError,
                    RetrySemantics::DoNotRetryFixInput,
                    msg,
                    &self.redactor,
                ),
            ),
        }
    }

    fn reconstruct_binding_from_instance(
        &self,
        inst: &Instance,
        recipe_opt: Option<(&PathBuf, &keel_core::RecipeManifest)>,
    ) -> Result<InstanceBinding, ApiError> {
        if let Some((rdir, rmanifest)) = recipe_opt {
            return resolve_instance_binding(
                rdir,
                rmanifest,
                &inst.instance_id,
                inst.origin.unwrap_or(ClaimOrigin::Inherited),
                Some(&inst.app_version),
                Some(inst.scope),
                inst.service_user.as_deref(),
                &inst.params,
            )
            .map_err(|e| ApiError::from_core(&e, &self.redactor));
        }

        let driver = inst
            .components
            .first()
            .map(|c| c.driver)
            .unwrap_or(DriverKind::Systemd);
        let mut rendered_files = BTreeMap::new();
        let mut claimed_compose_files = Vec::new();
        let mut claimed_compose_proj: Option<String> = None;
        if let Ok(Some(store)) = StateStore::open_readonly_if_exists(&self.paths.state_db_file()) {
            for cl in store.list_claims().unwrap_or_default() {
                if cl.instance_id == inst.instance_id {
                    if let Some(tp) = cl.resource_id.strip_prefix("file:") {
                        rendered_files.insert(tp.to_string(), (String::new(), false));
                        if tp.ends_with(".yaml") || tp.ends_with(".yml") {
                            claimed_compose_files.push(tp.to_string());
                        }
                    } else if let Some(rest) = cl.resource_id.strip_prefix("compose:")
                        && let Some((p, _)) = rest.split_once(':')
                    {
                        claimed_compose_proj = Some(p.to_string());
                    }
                }
            }
        }

        let mut rendered_compose_projects: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if driver == DriverKind::Compose {
            let proj = claimed_compose_proj
                .or_else(|| {
                    inst.params
                        .get("compose_project")
                        .map(TypedValue::as_display_string)
                })
                .unwrap_or_else(|| inst.instance_id.clone());
            if !claimed_compose_files.is_empty() {
                rendered_compose_projects.insert(proj, claimed_compose_files);
            } else if let Some(wd) = inst
                .params
                .get("work_dir")
                .map(TypedValue::as_display_string)
            {
                let mut cfiles = vec![format!("{}/compose.yaml", wd.trim_end_matches('/'))];
                if let Some(extra) = inst
                    .params
                    .get("collector_compose_file")
                    .map(TypedValue::as_display_string)
                {
                    let candidate = format!("{}/{}", wd.trim_end_matches('/'), extra);
                    if self
                        .paths
                        .root
                        .join(candidate.trim_start_matches('/'))
                        .is_file()
                    {
                        cfiles.push(candidate);
                    }
                }
                rendered_compose_projects.insert(proj, cfiles);
            }
        }
        let mut rendered_probes = Vec::new();
        for c in &inst.components {
            for p in &c.health_probes {
                if !rendered_probes
                    .iter()
                    .any(|ep: &keel_core::HealthProbeSpec| ep.id == p.id)
                {
                    rendered_probes.push(p.clone());
                }
            }
        }

        Ok(InstanceBinding {
            instance_id: inst.instance_id.clone(),
            recipe_id: inst.recipe_id.clone(),
            recipe_version: inst.recipe_version.clone(),
            recipe_spec_digest: String::new(),
            app_version: inst.app_version.clone(),
            driver,
            scope: inst.scope,
            service_user: inst.service_user.clone(),
            origin: inst.origin.unwrap_or(ClaimOrigin::Inherited),
            upgrade_authority: inst.upgrade_authority,
            action_executors: inst.action_executors.clone(),
            params: inst.params.clone(),
            rendered_files,
            rendered_file_contents: BTreeMap::new(),
            rendered_components: inst.components.clone(),
            rendered_compose_projects,
            rendered_timers: Vec::new(),
            rendered_persistent_paths: Vec::new(),
            rendered_probes,
        })
    }

    fn run_systemctl_for_binding(
        &self,
        binding: &InstanceBinding,
        action: &str,
    ) -> Result<(), String> {
        let mut args = Vec::new();
        if binding.scope == ExecutionScope::User {
            args.push("--user".to_string());
        }
        args.push(action.to_string());
        let spec = crate::bundle_restore::build_systemctl_spec_for_binding(binding, args);
        let out = run_bounded_command(&spec, &self.redactor)?;
        if out.exit_code != Some(0) {
            return Err(format!("systemctl {action} failed: {}", out.stderr));
        }
        Ok(())
    }

    fn run_systemctl_unit_for_binding(
        &self,
        binding: &InstanceBinding,
        action: &str,
        unit_ref: &str,
    ) -> Result<(), String> {
        let unit = if unit_ref.contains('.') {
            unit_ref.to_string()
        } else {
            format!("{unit_ref}.service")
        };
        let mut args = Vec::new();
        if binding.scope == ExecutionScope::User {
            args.push("--user".to_string());
        }
        args.extend([action.to_string(), unit.clone()]);
        let spec = crate::bundle_restore::build_systemctl_spec_for_binding(binding, args);
        let out = run_bounded_command(&spec, &self.redactor)?;
        if out.exit_code != Some(0) {
            return Err(format!(
                "systemctl {action} `{unit}` failed: {}",
                out.stderr
            ));
        }
        Ok(())
    }
}

fn lookup_uid(username: &str) -> Option<u32> {
    let raw = fs::read_to_string("/etc/passwd").ok()?;
    for ln in raw.lines() {
        let mut parts = ln.split(':');
        let name = parts.next()?;
        let _pw = parts.next()?;
        let uid_s = parts.next()?;
        if name == username {
            return uid_s.parse().ok();
        }
    }
    None
}

#[cfg(unix)]
fn file_dev_ino(p: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(p).ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(not(unix))]
fn file_dev_ino(_p: &Path) -> Option<(u64, u64)> {
    None
}
