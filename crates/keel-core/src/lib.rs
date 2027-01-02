pub mod diff;
pub mod model;
pub mod recipe;
pub mod schema;
pub mod version;

pub const CORE_CONTRACT_VERSION: &str = "keel.core.v1";
pub const CATALOG_SCHEMA_V1: &str = "keel.catalog.v1";
pub const RECIPE_SCHEMA_V1: &str = "keel.recipe.v1";
pub const HOST_INTENT_SCHEMA_V1: &str = "keel.host.v1";

pub use diff::{
    ChangeAxis, CompensationCeiling, DiffReport, ResourceDiff, compute_three_axis_diff,
};
pub use model::{
    ActionExecutor, Capability, Claim, ClaimAuthority, ClaimOrigin, Component, CoreError,
    DestroyAuthority, DriverKind, ExecutionScope, HealthProbeKind, HealthProbeSpec, Host, Instance,
    InstanceBinding, Observation, ObservationState, Operation, OperationStatus, Plan, PlanAction,
    PlanBinding, PlanStep, Receipt, Resource, ResourceKind, ResourceWriteMode, RollbackTier,
    SecretRef, StepExecutionRecord, TypedValue, UpgradeAuthority,
};
pub use recipe::{
    ArtifactSourceKind, ArtifactSourceSpec, CatalogDoctorReport, CatalogInitMode,
    CatalogInitReport, CatalogManifest, InputSlotSpec, InputType, LintFinding, LintReport,
    LintSeverity, MigrationReport, MountSpec, NativeFileSpec, PersistentResourceSpec,
    RecipeComponentSpec, RecipeManifest, RecipeTestReport, TimerOwnershipSpec, UninstallPolicySpec,
    UpgradePolicySpec, doctor_catalog, init_catalog, init_recipe_scaffold, lint_catalog,
    lint_recipe_dir, load_catalog, migrate_catalog, resolve_instance_binding,
    restore_catalog_backup, test_catalog_recipes,
};
pub use schema::export_all_schemas;
pub use version::{
    ArtifactPinCheck, SourceCandidate, compare_versions, resolve_pinned_candidate,
    validate_oci_digest,
};
