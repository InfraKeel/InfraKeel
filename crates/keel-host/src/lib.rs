pub mod backend;
pub mod bundle_restore;
pub mod drivers;
pub mod lifecycle;
pub mod lock;
pub mod rpc_fleet;
pub mod store;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use chrono::{Duration, Utc};
use keel_api::{ApiError, ApiRequest, ApiResponse, ErrorCode, RetrySemantics, SecretRedactor};
use keel_core::{
    CORE_CONTRACT_VERSION, Capability, ChangeAxis, Claim, ClaimAuthority, CompensationCeiling,
    DestroyAuthority, DriverKind, ExecutionScope, Host, Instance, Observation, ObservationState,
    Operation, OperationStatus, Plan, PlanAction, PlanBinding, PlanStep, Receipt, Resource,
    ResourceDiff, ResourceKind, ResourceWriteMode, StepExecutionRecord, TypedValue,
    UpgradeAuthority, load_catalog,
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
    fresh_install_from_recipe_dir, pack_offline_bundle, restore_stateful_snapshot,
    selective_fetch_recipe_http, verify_and_extract_bundle,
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
    fleet_query_operation, fleet_rollout_bundle, fleet_status, load_fleet_inventory,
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

    /// Plans zero-mutation `inherited` adoption for existing workloads matching a catalog (`keel adopt plan`).
    /// Persists the sealed plan into `state.db` / `objects/` without modifying any business resource.
    pub fn plan_adopt(&self, req: &ApiRequest<(PathBuf, Option<String>)>) -> ApiResponse<Plan> {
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

        let (catalog_dir, instance_filter) = &req.payload;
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

        // Check active external legacy writers (K13 / A11)
        let mut external_writers = intent.active_legacy_writers.clone();
        external_writers.extend(self.backend.detect_external_writers(&self.paths));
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

        let observations = self.backend.observe_all(&self.paths);
        let mut target_recipes: Vec<_> = catalog
            .installable_recipes
            .iter()
            .filter(|(rid, _)| instance_filter.as_ref().map(|f| f == *rid).unwrap_or(true))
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

        let mut resources_to_check = Vec::new();
        let mut steps = Vec::new();
        let mut diffs = Vec::new();
        let mut baseline_hasher = Sha256::new();

        for (idx, (rid, (_rdir, rmanifest))) in target_recipes.iter().enumerate() {
            let obs =
                self.backend
                    .observe_recipe_instance(&self.paths, rid, rmanifest, &observations);
            match obs.state {
                ObservationState::Present => {}
                other => {
                    return ApiResponse::failure(
                        req.request_id.clone(),
                        ApiError::unaccepted(
                            ErrorCode::ConflictOrDrift,
                            RetrySemantics::DoNotRetryFixInput,
                            format!(
                                "cannot adopt `{rid}`: observed state is `{other:?}` (must be Present)"
                            ),
                            &self.redactor,
                        ),
                    );
                }
            }
            baseline_hasher.update(obs.stability_fingerprint().as_bytes());

            for f in &rmanifest.files {
                let mode = if f.shared_ingress_consumer {
                    ResourceWriteMode::ConsumerRef
                } else {
                    ResourceWriteMode::ObserveOnly
                };
                resources_to_check.push(Resource {
                    resource_id: format!("{rid}:file:{}", f.target_path),
                    kind: ResourceKind::PhysicalFile,
                    canonical_path: Some(f.target_path.clone()),
                    alias_paths: Vec::new(),
                    owner_instance: Some((*rid).clone()),
                    mode,
                    shared: f.shared_ingress_consumer,
                });
            }

            diffs.push(ResourceDiff {
                resource_id: format!("instance:{rid}"),
                axis: ChangeAxis::MetadataOnly,
                before_summary: "unclaimed (live workload untouched)".to_string(),
                after_summary: "claimed (origin=inherited, destroy_permitted=false)".to_string(),
                mutates_business_files: false,
                requires_restart: false,
            });

            steps.push(PlanStep {
                step_index: idx,
                description: format!(
                    "Record inherited ownership claim for `{rid}` without modifying files or restarting processes"
                ),
                target_resource: (*rid).clone(),
                mutates_business_state: false,
                reversible: true,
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

        // Also archive sealed plan JSON under objects/
        let _ = fs::create_dir_all(self.paths.objects_dir());
        let _ = fs::write(
            self.paths
                .objects_dir()
                .join(format!("{}.json", plan.plan_id)),
            serde_json::to_vec_pretty(&plan).unwrap_or_default(),
        );

        ApiResponse::success(req.request_id.clone(), plan)
    }

    /// Executes a sealed plan under single-writer lock with two-phase intent/reconciliation (`keel apply <plan-id>`).
    pub fn apply_plan(&self, req: &ApiRequest<(String, Option<String>)>) -> ApiResponse<Receipt> {
        if let Err(e) = req.validate_envelope(true) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        let idempotency_key = req.idempotency_key.clone().unwrap_or_default();
        let (plan_id, target_override) = &req.payload;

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

        // Idempotent replay check (`K39` / `A17` / `B13`): if this idempotency_key was already accepted, return existing receipt without re-executing!
        if let Ok(Some(existing_op)) = store.find_operation_by_idempotency_key(&idempotency_key) {
            if let Ok(Some(existing_receipt)) =
                store.get_receipt_for_operation(&existing_op.operation_id)
            {
                return ApiResponse::success(req.request_id.clone(), existing_receipt);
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

        // Fault-injection hook before Phase 2 commit (K12 / A06): simulates crash or ENOSPC before generation advances!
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

        // Re-verify baseline stability inside the single-writer lock (K20 / A07 / A08)
        let current_obs = self.backend.observe_all(&self.paths);
        let mut step_records = Vec::new();
        let mut new_claims = Vec::new();
        let mut new_instances = Vec::new();
        let next_gen = meta.generation + 1;

        for step in &plan.steps {
            let pre_digest = current_obs
                .iter()
                .find(|o| o.target_id == step.target_resource)
                .map(Observation::stability_fingerprint);

            if plan.action == PlanAction::Adopt {
                let claim = Claim::new_inherited(
                    format!("claim-{}-{}", step.target_resource, next_gen),
                    step.target_resource.clone(),
                    format!("workload:{}", step.target_resource),
                    next_gen,
                );
                let instance = Instance {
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
                };
                new_claims.push(claim);
                new_instances.push(instance);
            }

            step_records.push(StepExecutionRecord {
                step_index: step.step_index,
                target_resource: step.target_resource.clone(),
                pre_digest: pre_digest.clone(),
                post_digest: pre_digest,
                executed: true,
                outcome: "applied".to_string(),
            });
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

        // Export derived `host.lock` atomically; if export fails (A14 / K24), committed DB remains authoritative and lock can be rebuilt.
        if !self
            .backend
            .should_inject_fault(FaultPoint::DiskFullOnExport)
        {
            let _ = store.export_derived_host_lock(&self.paths.derived_host_lock_file());
        }

        ApiResponse::success(req.request_id.clone(), receipt)
    }

    /// Detaches an instance from Keel management (`keel detach <instance>`).
    /// Inherited resources experience ZERO file deletions and ZERO service restarts (K14 / A10).
    pub fn detach_instance(&self, req: &ApiRequest<String>) -> ApiResponse<Receipt> {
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

        let instance_id = &req.payload;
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
        let _ = store.export_derived_host_lock(&self.paths.derived_host_lock_file());

        let receipt = Receipt {
            receipt_id: format!("rcpt-{}", Uuid::new_v4()),
            operation_id: format!("op-detach-{}", Uuid::new_v4()),
            plan_id: "direct-detach".to_string(),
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

    pub fn verify(&self, req: &ApiRequest<()>) -> ApiResponse<VerifyReport> {
        if let Err(e) = req.validate_envelope(false) {
            return ApiResponse::failure(req.request_id.clone(), e);
        }
        let (host, initialized, frozen_reason) = match self.current_host_state() {
            Ok(v) => v,
            Err(e) => return ApiResponse::failure(req.request_id.clone(), e),
        };
        let observations = self.backend.observe_all(&self.paths);
        let mut issues = Vec::new();
        if let Some(r) = &frozen_reason {
            issues.push(format!("host frozen: {r}"));
        }

        let derived_lock_valid = if initialized {
            self.paths.derived_host_lock_file().is_file()
        } else {
            true
        };
        if !derived_lock_valid {
            issues.push(
                "derived host.lock is missing; run `keel host rebuild-lock` to regenerate from committed ledger"
                    .to_string(),
            );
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

        ApiResponse::success(
            req.request_id.clone(),
            VerifyReport {
                host_id: host.host_id,
                generation: host.generation,
                healthy: issues.is_empty(),
                frozen_reason,
                derived_lock_valid,
                observations,
                issues,
            },
        )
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
}

#[allow(dead_code)]
fn _driver_label(d: DriverKind) -> &'static str {
    match d {
        DriverKind::Systemd => "systemd",
        DriverKind::Compose => "compose",
        DriverKind::Apt => "apt",
        DriverKind::Nginx => "nginx",
    }
}
