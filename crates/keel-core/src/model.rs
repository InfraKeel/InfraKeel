use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("high-risk or unknown field rejected: {0}")]
    HighRiskFieldRejected(String),
    #[error("plan binding mismatch: {0}")]
    PlanBindingMismatch(String),
    #[error("plan expired at {0}")]
    PlanExpired(String),
    #[error("insufficient capability: required {required:?}")]
    InsufficientCapability { required: Capability },
    #[error("conflict detected: {0}")]
    Conflict(String),
    #[error("destroy authority denied: {0}")]
    DestroyDenied(String),
    #[error("unsupported major schema version `{version}` (read-only / rejected)")]
    UnsupportedMajorVersion { version: String },
    #[error("validation error: {0}")]
    Validation(String),
    #[error("io error: {0}")]
    Io(String),
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Inspect,
    PlanAdopt,
    PlanMutate,
    ApplyAdopt,
    ApplyUpgrade,
    ApplyInstall,
    ApplyRestore,
    ManageLifecycle,
    Detach,
    Uninstall,
    PurgeData,
    FleetDispatch,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DriverKind {
    Systemd,
    Compose,
    Apt,
    Nginx,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionScope {
    System,
    User,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ClaimOrigin {
    Inherited,
    ManagedCreated,
    UpstreamCreated,
    SharedReference,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ActionExecutor {
    LocalDriver,
    UpstreamAdapter,
    ObserveOnly,
    Denied,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ClaimAuthority {
    Inherited,
    Managed,
    ObserveOnly,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DestroyAuthority {
    Denied,
    CreationVerifiedOnly,
    ExplicitPurgeApproved,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum UpgradeAuthority {
    Keel,
    Upstream,
    ManualOnly,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RollbackTier {
    Reversible,
    GroupRestoreOnly,
    ForwardFixOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum TypedValue {
    Bool(bool),
    Int(i64),
    String(String),
    List(Vec<String>),
}

impl TypedValue {
    pub fn as_display_string(&self) -> String {
        match self {
            Self::Bool(v) => v.to_string(),
            Self::Int(v) => v.to_string(),
            Self::String(v) => v.clone(),
            Self::List(items) => items.join(","),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    pub ref_id: String,
    pub provider: String,
    pub locator: String,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum HealthProbeKind {
    Http,
    Tcp,
    SystemdUnit,
    FileExists,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HealthProbeSpec {
    pub id: String,
    pub kind: HealthProbeKind,
    pub target: String,
    #[serde(default = "default_probe_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub expected_status: Option<u16>,
}

fn default_probe_timeout_secs() -> u64 {
    5
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub host_id: String,
    pub hostname: String,
    pub trust_epoch: u64,
    pub os_id: String,
    pub os_version: String,
    pub arch: String,
    pub generation: u64,
    pub capabilities: Vec<Capability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Component {
    pub component_id: String,
    pub driver: DriverKind,
    pub runtime_ref: String,
    #[serde(default)]
    pub scope: Option<ExecutionScope>,
    #[serde(default)]
    pub service_user: Option<String>,
    #[serde(default)]
    pub version_pin: Option<String>,
    #[serde(default)]
    pub digest_pin: Option<String>,
    #[serde(default)]
    pub health_probes: Vec<HealthProbeSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Instance {
    pub instance_id: String,
    pub recipe_id: String,
    pub recipe_version: String,
    pub app_version: String,
    pub authority: ClaimAuthority,
    pub destroy_authority: DestroyAuthority,
    pub upgrade_authority: UpgradeAuthority,
    pub scope: ExecutionScope,
    #[serde(default)]
    pub service_user: Option<String>,
    #[serde(default)]
    pub params: BTreeMap<String, TypedValue>,
    #[serde(default)]
    pub secret_refs: BTreeMap<String, SecretRef>,
    #[serde(default)]
    pub components: Vec<Component>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<ClaimOrigin>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub action_executors: BTreeMap<String, ActionExecutor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstanceBinding {
    pub instance_id: String,
    pub recipe_id: String,
    pub recipe_version: String,
    pub recipe_spec_digest: String,
    pub app_version: String,
    pub driver: DriverKind,
    pub scope: ExecutionScope,
    #[serde(default)]
    pub service_user: Option<String>,
    pub origin: ClaimOrigin,
    pub upgrade_authority: UpgradeAuthority,
    #[serde(default)]
    pub action_executors: BTreeMap<String, ActionExecutor>,
    #[serde(default)]
    pub params: BTreeMap<String, TypedValue>,
    /// Map of rendered absolute `target_path` -> `(rendered_content_sha256, shared_ingress_consumer)`
    #[serde(default)]
    pub rendered_files: BTreeMap<String, (String, bool)>,
    /// Sealed rendered file bodies (`target_path` -> `rendered_body`) matching `rendered_files` SHA-256 digests
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rendered_file_contents: BTreeMap<String, String>,
    #[serde(default)]
    pub rendered_components: Vec<Component>,
    #[serde(default)]
    pub rendered_compose_projects: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub rendered_timers: Vec<String>,
    #[serde(default)]
    pub rendered_persistent_paths: Vec<String>,
    #[serde(default)]
    pub rendered_probes: Vec<HealthProbeSpec>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    PhysicalFile,
    Directory,
    SystemdUnit,
    SystemdSocket,
    SystemdTimer,
    ComposeProject,
    AptPackage,
    NginxRoute,
    ProcessIdentity,
    PersistentVolume,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ResourceWriteMode {
    Enforce,
    ObserveOnly,
    ConsumerRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub resource_id: String,
    pub kind: ResourceKind,
    #[serde(default)]
    pub canonical_path: Option<String>,
    #[serde(default)]
    pub alias_paths: Vec<String>,
    #[serde(default)]
    pub owner_instance: Option<String>,
    pub mode: ResourceWriteMode,
    #[serde(default)]
    pub shared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub claim_id: String,
    pub instance_id: String,
    pub resource_id: String,
    pub origin: ClaimOrigin,
    #[serde(default)]
    pub creation_proof: Option<String>,
    pub destroy_permitted: bool,
    pub claimed_at_utc: DateTime<Utc>,
    pub generation: u64,
}

impl Claim {
    pub fn new_inherited(
        claim_id: impl Into<String>,
        instance_id: impl Into<String>,
        resource_id: impl Into<String>,
        generation: u64,
    ) -> Self {
        Self {
            claim_id: claim_id.into(),
            instance_id: instance_id.into(),
            resource_id: resource_id.into(),
            origin: ClaimOrigin::Inherited,
            creation_proof: None,
            destroy_permitted: false,
            claimed_at_utc: Utc::now(),
            generation,
        }
    }

    pub fn verify_destroy_allowed(&self, shared_ref_count: usize) -> Result<(), CoreError> {
        if shared_ref_count > 1 {
            return Err(CoreError::DestroyDenied(format!(
                "resource `{}` is still referenced by {} instances",
                self.resource_id, shared_ref_count
            )));
        }
        if self.origin != ClaimOrigin::ManagedCreated || !self.destroy_permitted {
            return Err(CoreError::DestroyDenied(format!(
                "non-managed or non-destructible claim `{}` (origin={:?}) cannot destroy underlying resource `{}`",
                self.claim_id, self.origin, self.resource_id
            )));
        }
        if self.creation_proof.as_deref().unwrap_or("").is_empty() {
            return Err(CoreError::DestroyDenied(format!(
                "missing creation proof for resource `{}`",
                self.resource_id
            )));
        }
        Ok(())
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ObservationState {
    Present,
    Missing,
    Unauthorized,
    Unavailable,
    Ambiguous,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub target_id: String,
    pub kind: ResourceKind,
    pub state: ObservationState,
    pub observed_at_utc: DateTime<Utc>,
    #[serde(default)]
    pub invariant_digest: Option<String>,
    #[serde(default)]
    pub uid_gid_mode: Option<(u32, u32, u32)>,
    #[serde(default)]
    pub active_state: Option<String>,
    #[serde(default)]
    pub sub_state: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub probe_passed: Option<bool>,
    #[serde(default)]
    pub transient_notes: BTreeMap<String, String>,
    #[serde(default)]
    pub details: BTreeMap<String, String>,
}

impl Observation {
    /// Only `Present` with explicit passing probe (or passive config presence when no runtime probe exists)
    /// can ever be considered healthy. `Missing`, `Unauthorized`, `Unavailable`, and `Ambiguous`
    /// MUST NEVER forge health (K10).
    pub fn is_healthy(&self) -> bool {
        if self.state != ObservationState::Present {
            return false;
        }
        self.probe_passed.unwrap_or(false)
    }

    /// Computes a deterministic stability fingerprint over invariant fields only,
    /// deliberately excluding transient log length, observation timestamp, or sampling jitter (K20 / A08).
    pub fn stability_fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.target_id.as_bytes());
        hasher.update(b"|");
        hasher.update(format!("{:?}", self.kind).as_bytes());
        hasher.update(b"|");
        hasher.update(format!("{:?}", self.state).as_bytes());
        hasher.update(b"|");
        hasher.update(self.invariant_digest.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"|");
        if let Some((u, g, m)) = self.uid_gid_mode {
            hasher.update(format!("{u}:{g}:{m:o}").as_bytes());
        }
        hasher.update(b"|");
        hasher.update(self.active_state.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"|");
        hasher.update(self.started_at.as_deref().unwrap_or("").as_bytes());
        hex::encode(hasher.finalize())
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PlanAction {
    Adopt,
    Install,
    Upgrade,
    Configure,
    Restore,
    Detach,
    Uninstall,
    Purge,
}

impl PlanAction {
    pub fn required_capability(self) -> Capability {
        match self {
            Self::Adopt => Capability::ApplyAdopt,
            Self::Install => Capability::ApplyInstall,
            Self::Upgrade | Self::Configure => Capability::ApplyUpgrade,
            Self::Restore => Capability::ApplyRestore,
            Self::Detach => Capability::Detach,
            Self::Uninstall => Capability::Uninstall,
            Self::Purge => Capability::PurgeData,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlanBinding {
    pub host_id: String,
    pub trust_epoch: u64,
    pub principal: String,
    pub required_capabilities: Vec<Capability>,
    pub expected_generation: u64,
    pub target_id: String,
    pub params_digest: String,
    pub baseline_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlanStep {
    pub step_index: usize,
    pub description: String,
    pub target_resource: String,
    pub mutates_business_state: bool,
    pub reversible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_pre_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_binding: Option<InstanceBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_component: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub plan_id: String,
    pub schema_version: String,
    pub created_at_utc: DateTime<Utc>,
    pub expires_at_utc: DateTime<Utc>,
    pub action: PlanAction,
    pub binding: PlanBinding,
    pub diffs: Vec<crate::diff::ResourceDiff>,
    pub compensation_ceiling: crate::diff::CompensationCeiling,
    pub steps: Vec<PlanStep>,
}

impl Plan {
    #[allow(clippy::too_many_arguments)]
    pub fn verify_binding(
        &self,
        host_id: &str,
        trust_epoch: u64,
        principal: &str,
        granted_capabilities: &[Capability],
        current_generation: u64,
        target_id: &str,
        params_digest: &str,
        now_utc: DateTime<Utc>,
    ) -> Result<(), CoreError> {
        if now_utc > self.expires_at_utc {
            return Err(CoreError::PlanExpired(self.expires_at_utc.to_rfc3339()));
        }
        if self.binding.host_id != host_id {
            return Err(CoreError::PlanBindingMismatch(format!(
                "host_id mismatch: plan bound to `{}`, got `{host_id}`",
                self.binding.host_id
            )));
        }
        if self.binding.trust_epoch != trust_epoch {
            return Err(CoreError::PlanBindingMismatch(format!(
                "trust_epoch mismatch: plan bound to {}, got {trust_epoch}",
                self.binding.trust_epoch
            )));
        }
        if self.binding.principal != principal {
            return Err(CoreError::PlanBindingMismatch(format!(
                "principal mismatch: plan bound to `{}`, got `{principal}`",
                self.binding.principal
            )));
        }
        if self.binding.expected_generation != current_generation {
            return Err(CoreError::PlanBindingMismatch(format!(
                "generation conflict: expected {}, current is {current_generation}",
                self.binding.expected_generation
            )));
        }
        if self.binding.target_id != target_id {
            return Err(CoreError::PlanBindingMismatch(format!(
                "target_id mismatch: plan bound to `{}`, got `{target_id}`",
                self.binding.target_id
            )));
        }
        if self.binding.params_digest != params_digest {
            return Err(CoreError::PlanBindingMismatch(
                "sealed parameters digest does not match request".to_string(),
            ));
        }
        let granted: BTreeSet<Capability> = granted_capabilities.iter().copied().collect();
        for req in &self.binding.required_capabilities {
            if !granted.contains(req) {
                return Err(CoreError::InsufficientCapability { required: *req });
            }
        }
        let action_cap = self.action.required_capability();
        if !granted.contains(&action_cap) {
            return Err(CoreError::InsufficientCapability {
                required: action_cap,
            });
        }
        Ok(())
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    Accepted,
    Running,
    Applied,
    Compensated,
    Unresolved,
    FailedPrecheck,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StepExecutionRecord {
    pub step_index: usize,
    pub target_resource: String,
    pub pre_digest: Option<String>,
    pub post_digest: Option<String>,
    pub executed: bool,
    pub outcome: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub operation_id: String,
    pub idempotency_key: String,
    pub plan_id: String,
    pub host_id: String,
    pub trust_epoch: u64,
    pub principal: String,
    pub accepted_at_utc: DateTime<Utc>,
    #[serde(default)]
    pub finished_at_utc: Option<DateTime<Utc>>,
    pub status: OperationStatus,
    pub before_generation: u64,
    pub after_generation: u64,
    #[serde(default)]
    pub step_records: Vec<StepExecutionRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub receipt_id: String,
    pub operation_id: String,
    pub plan_id: String,
    pub host_id: String,
    pub status: OperationStatus,
    pub generation_advanced: bool,
    pub final_generation: u64,
    pub summary: String,
    #[serde(default)]
    pub evidence_digests: BTreeMap<String, String>,
    #[serde(default)]
    pub unresolved_items: Vec<String>,
    #[serde(default)]
    pub recovery_options: Vec<String>,
    pub recorded_at_utc: DateTime<Utc>,
}

/// Validates resource ownership graph for duplicate physical-file aliases, dual `Enforce` claims,
/// or active external legacy writers (K13 / A04 / A09 / A11).
pub fn verify_resource_exclusivity(
    resources: &[Resource],
    active_external_writers: &[String],
) -> Result<(), CoreError> {
    if !active_external_writers.is_empty() {
        return Err(CoreError::Conflict(format!(
            "active legacy or external writer(s) detected: {}",
            active_external_writers.join(", ")
        )));
    }
    let mut enforce_by_canonical: BTreeMap<String, String> = BTreeMap::new();
    let mut seen_aliases_by_canonical: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for res in resources {
        if let Some(canon) = &res.canonical_path {
            let owner = res
                .owner_instance
                .clone()
                .unwrap_or_else(|| res.resource_id.clone());
            let aliases = seen_aliases_by_canonical.entry(canon.clone()).or_default();
            aliases.insert(res.resource_id.clone());
            for a in &res.alias_paths {
                aliases.insert(a.clone());
            }
            if res.mode == ResourceWriteMode::Enforce {
                if let Some(prev_owner) = enforce_by_canonical.insert(canon.clone(), owner.clone())
                    && prev_owner != owner
                {
                    return Err(CoreError::Conflict(format!(
                        "dual enforce writers (`{prev_owner}` and `{owner}`) for canonical path `{canon}`"
                    )));
                }
                if res.alias_paths.len() > 1
                    || (res.alias_paths.len() == 1 && res.alias_paths[0] != *canon)
                {
                    return Err(CoreError::Conflict(format!(
                        "multiple path aliases ({:?}) mapped to physical path `{canon}` under enforce mode",
                        res.alias_paths
                    )));
                }
            }
        }
    }
    Ok(())
}

pub fn compute_params_digest(params: &BTreeMap<String, TypedValue>) -> String {
    let serialized = serde_json::to_vec(params).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&serialized);
    hex::encode(hasher.finalize())
}
