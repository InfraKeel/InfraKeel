use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use keel_api::{ApiError, ErrorCode, RetrySemantics, SecretRedactor};
use keel_core::{
    Capability, Claim, ClaimOrigin, DestroyAuthority, Observation, Operation, OperationStatus,
    Receipt, RollbackTier, StepExecutionRecord,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{FaultPoint, HostWriteLock, StateStore};

/// Verifies lock-interior stability against the plan's baseline fingerprint (`K20` / `A07` / `A08`).
/// Transient changes (growing log byte counts, observation timestamps, PID uptime ticks) are excluded
/// by `Observation::stability_fingerprint()`, while true config/image/unit drift triggers a conflict.
pub fn verify_lock_interior_baseline(
    expected_fingerprint: &str,
    live_observation: &Observation,
    redactor: &SecretRedactor,
) -> Result<(), ApiError> {
    let live_fp = live_observation.stability_fingerprint();
    if live_fp != expected_fingerprint {
        return Err(ApiError::unaccepted(
            ErrorCode::ConflictOrDrift,
            RetrySemantics::RefreshPlanAndRetry,
            format!(
                "lock-interior drift detected on `{}`: baseline fingerprint changed (`{expected_fingerprint}` -> `{live_fp}`)",
                live_observation.target_id
            ),
            redactor,
        ));
    }
    Ok(())
}

// ============================================================================
// K21: Crash Recovery Before/After External Effects Without Duplicate Execution
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalEffectStep {
    pub step_index: usize,
    pub target_resource: String,
    pub irreversible: bool,
    pub pre_digest: String,
    pub expected_post_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryDecision {
    /// Killed BEFORE external effect occurred (live digest still equals `pre_digest`); safe to execute once or abort cleanly.
    EffectDidNotOccurExecuteOrAbort,
    /// Killed AFTER external effect already succeeded on host (live digest equals `expected_post_digest`);
    /// finalize SQLite ledger WITHOUT re-executing the external effect!
    EffectAlreadyAppliedFinalizeOnly,
    /// Live state matches neither pre-state nor expected post-state; freeze and mark `Unresolved`.
    AmbiguousEffectMarkUnresolved,
}

/// Observes live host state first after a process crash/kill and decides recovery WITHOUT ever repeating
/// an already-applied irreversible external action (`K21`).
pub fn decide_crash_recovery(
    step: &ExternalEffectStep,
    observed_live_digest: &str,
) -> RecoveryDecision {
    if observed_live_digest == step.expected_post_digest {
        RecoveryDecision::EffectAlreadyAppliedFinalizeOnly
    } else if observed_live_digest == step.pre_digest {
        RecoveryDecision::EffectDidNotOccurExecuteOrAbort
    } else {
        RecoveryDecision::AmbiguousEffectMarkUnresolved
    }
}

/// Executes a tracked external effect with deterministic kill-points before and after the host mutation (`K21`),
/// and reconciles interrupted operations by observing live host state first.
pub fn execute_tracked_effect<F, O>(
    store: &StateStore,
    op: &mut Operation,
    step: &ExternalEffectStep,
    injected_fault: Option<FaultPoint>,
    mut apply_fn: F,
    mut observe_live_digest_fn: O,
    redactor: &SecretRedactor,
) -> Result<StepExecutionRecord, ApiError>
where
    F: FnMut() -> Result<(), String>,
    O: FnMut() -> String,
{
    let live_before = observe_live_digest_fn();

    // If recovering an already-started operation, inspect actual host state BEFORE running `apply_fn`!
    match decide_crash_recovery(step, &live_before) {
        RecoveryDecision::EffectAlreadyAppliedFinalizeOnly => {
            let rec = StepExecutionRecord {
                step_index: step.step_index,
                target_resource: step.target_resource.clone(),
                pre_digest: Some(step.pre_digest.clone()),
                post_digest: Some(live_before),
                executed: false, // recovered without re-running irreversible action!
                outcome: "recovered_already_applied".to_string(),
            };
            op.step_records.push(rec.clone());
            op.status = OperationStatus::Applied;
            let _ = store.upsert_operation(op);
            return Ok(rec);
        }
        RecoveryDecision::AmbiguousEffectMarkUnresolved => {
            op.status = OperationStatus::Unresolved;
            let _ = store.upsert_operation(op);
            let _ = store.set_frozen_reason(Some("ambiguous post-crash resource digest"));
            return Err(ApiError::accepted_unknown(
                ErrorCode::AcceptedOutcomeUnresolved,
                op.operation_id.clone(),
                format!(
                    "resource `{}` live digest `{live_before}` matches neither pre nor expected post state",
                    step.target_resource
                ),
                redactor,
            ));
        }
        RecoveryDecision::EffectDidNotOccurExecuteOrAbort => {}
    }

    // Persist intent before invoking external effect
    op.status = OperationStatus::Running;
    let _ = store.upsert_operation(op);

    if injected_fault == Some(FaultPoint::BeforeExternalEffect(step.step_index)) {
        return Err(ApiError::accepted_unknown(
            ErrorCode::AcceptedOutcomeUnresolved,
            op.operation_id.clone(),
            format!("killed before external effect step {}", step.step_index),
            redactor,
        ));
    }

    if let Err(err) = apply_fn() {
        op.status = OperationStatus::Unresolved;
        let _ = store.upsert_operation(op);
        return Err(ApiError::accepted_unknown(
            ErrorCode::InternalHostError,
            op.operation_id.clone(),
            format!("external effect failed: {err}"),
            redactor,
        ));
    }

    if injected_fault == Some(FaultPoint::AfterExternalEffect(step.step_index)) {
        return Err(ApiError::accepted_unknown(
            ErrorCode::AcceptedOutcomeUnresolved,
            op.operation_id.clone(),
            format!(
                "killed immediately after external effect step {}",
                step.step_index
            ),
            redactor,
        ));
    }

    let live_after = observe_live_digest_fn();
    let rec = StepExecutionRecord {
        step_index: step.step_index,
        target_resource: step.target_resource.clone(),
        pre_digest: Some(live_before),
        post_digest: Some(live_after),
        executed: true,
        outcome: "applied".to_string(),
    };
    op.step_records.push(rec.clone());
    let _ = store.upsert_operation(op);
    Ok(rec)
}

// ============================================================================
// K22 & K23: Upgrade Switch, Probe Failure Compensation & Forward-DB Migration Freeze
// ============================================================================

#[derive(Debug, Clone)]
pub struct UpgradeSwitchSpec {
    pub instance_id: String,
    pub old_version: String,
    pub new_version: String,
    pub rollback_tier: RollbackTier,
    pub requires_db_forward_migration: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeExecutionResult {
    pub receipt: Receipt,
    pub active_version_after: String,
    pub old_image_restarted_after_db_migration: bool,
    pub host_frozen: bool,
}

/// Executes an application upgrade with post-switch business health probe verification:
/// - If new version is running and business probe passes: advances generation and commits `Applied`.
/// - If running but business probe fails on a `Reversible` service (`K22`): executes compensation back to `old_version`
///   and re-verifies the old business probe! If compensation or old probe fails, marks `Unresolved` and freezes writes.
/// - If `requires_db_forward_migration` (or `ForwardFixOnly`) and post-migration business probe fails (`K23` / `A13`):
///   NEVER runs the old image or auto-restores an old DB snapshot; immediately freezes new host writes and reports recovery options!
#[allow(clippy::too_many_arguments)]
pub fn execute_upgrade_with_compensation<S, P, C>(
    db_path: &Path,
    lock_path: &Path,
    spec: &UpgradeSwitchSpec,
    mut switch_to_new_fn: S,
    mut probe_business_fn: P,
    mut compensate_to_old_fn: C,
    redactor: &SecretRedactor,
) -> Result<UpgradeExecutionResult, ApiError>
where
    S: FnMut(&str) -> Result<(), String>,
    P: FnMut(&str) -> bool,
    C: FnMut(&str) -> Result<(), String>,
{
    let _lock = HostWriteLock::acquire(lock_path).map_err(|msg| {
        ApiError::unaccepted(
            ErrorCode::HostLockBusy,
            RetrySemantics::SafeReadRetry,
            msg,
            redactor,
        )
    })?;

    let store = StateStore::open_or_init(db_path, "local-host", 1).map_err(|msg| {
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

    if let Some(reason) = &meta.frozen_reason {
        return Err(ApiError::unaccepted(
            ErrorCode::ForwardMigrationFrozen,
            RetrySemantics::DoNotRetryFixInput,
            format!("host writes are frozen: {reason}"),
            redactor,
        ));
    }

    let op_id = format!("op-upgrade-{}", Uuid::new_v4());
    let plan_id = format!("plan-upgrade-{}", spec.instance_id);

    switch_to_new_fn(&spec.new_version).map_err(|e| {
        ApiError::accepted_unknown(
            ErrorCode::AcceptedOutcomeUnresolved,
            &op_id,
            format!(
                "failed switching `{}` to `{}`: {e}",
                spec.instance_id, spec.new_version
            ),
            redactor,
        )
    })?;

    // Workload is now running on `new_version`; verify business-level health probe!
    if probe_business_fn(&spec.new_version) {
        let next_gen = meta.generation + 1;
        let op = Operation {
            operation_id: op_id.clone(),
            idempotency_key: format!("idem-{op_id}"),
            plan_id: plan_id.clone(),
            host_id: meta.host_id.clone(),
            trust_epoch: meta.trust_epoch,
            principal: "operator".to_string(),
            accepted_at_utc: Utc::now(),
            finished_at_utc: Some(Utc::now()),
            status: OperationStatus::Applied,
            before_generation: meta.generation,
            after_generation: next_gen,
            step_records: Vec::new(),
        };
        let _ = store.upsert_operation(&op);
        let rcpt = Receipt {
            receipt_id: format!("rcpt-{}", Uuid::new_v4()),
            operation_id: op_id,
            plan_id,
            host_id: meta.host_id,
            status: OperationStatus::Applied,
            generation_advanced: true,
            final_generation: next_gen,
            summary: format!(
                "upgraded `{}` from `{}` to `{}` and verified business probe",
                spec.instance_id, spec.old_version, spec.new_version
            ),
            evidence_digests: BTreeMap::new(),
            unresolved_items: Vec::new(),
            recovery_options: Vec::new(),
            recorded_at_utc: Utc::now(),
        };
        let _ = store.commit_phase2(next_gen, &[], &[], &op, &rcpt);
        return Ok(UpgradeExecutionResult {
            receipt: rcpt,
            active_version_after: spec.new_version.clone(),
            old_image_restarted_after_db_migration: false,
            host_frozen: false,
        });
    }

    // Business probe FAILED while process is running!
    // Check K23 / A13 first: forward database migration prohibits running old image or auto-restoring old DB!
    if spec.requires_db_forward_migration || spec.rollback_tier == RollbackTier::ForwardFixOnly {
        let freeze_msg = format!(
            "forward database migration executed for `{}` -> `{}`, then business probe failed; writes frozen",
            spec.instance_id, spec.new_version
        );
        let _ = store.set_frozen_reason(Some(&freeze_msg));
        let recovery_opts = vec![
            "apply_forward_fix_release".to_string(),
            "operator_approved_consistent_group_restore".to_string(),
        ];
        let rcpt = Receipt {
            receipt_id: format!("rcpt-{}", Uuid::new_v4()),
            operation_id: op_id,
            plan_id,
            host_id: meta.host_id,
            status: OperationStatus::Unresolved,
            generation_advanced: false,
            final_generation: meta.generation,
            summary: freeze_msg,
            evidence_digests: BTreeMap::new(),
            unresolved_items: vec![format!("{}:forward_migrated_db", spec.instance_id)],
            recovery_options: recovery_opts,
            recorded_at_utc: Utc::now(),
        };
        return Ok(UpgradeExecutionResult {
            receipt: rcpt,
            active_version_after: spec.new_version.clone(),
            old_image_restarted_after_db_migration: false,
            host_frozen: true,
        });
    }

    // K22: Reversible workload -> execute compensation to `old_version` and re-probe old business!
    if spec.rollback_tier == RollbackTier::Reversible {
        let comp_ok =
            compensate_to_old_fn(&spec.old_version).is_ok() && probe_business_fn(&spec.old_version);
        if comp_ok {
            let rcpt = Receipt {
                receipt_id: format!("rcpt-{}", Uuid::new_v4()),
                operation_id: op_id,
                plan_id,
                host_id: meta.host_id,
                status: OperationStatus::Compensated,
                generation_advanced: false,
                final_generation: meta.generation,
                summary: format!(
                    "post-switch business probe failed on `{}`; compensated back to `{}` and re-verified business health",
                    spec.new_version, spec.old_version
                ),
                evidence_digests: BTreeMap::new(),
                unresolved_items: Vec::new(),
                recovery_options: Vec::new(),
                recorded_at_utc: Utc::now(),
            };
            return Ok(UpgradeExecutionResult {
                receipt: rcpt,
                active_version_after: spec.old_version.clone(),
                old_image_restarted_after_db_migration: false,
                host_frozen: false,
            });
        }
    }

    // Compensation failed or GroupRestoreOnly -> mark Unresolved and freeze writes (`K22`)!
    let freeze_msg = format!(
        "upgrade probe and compensation failed for `{}`; host writes isolated pending resolution",
        spec.instance_id
    );
    let _ = store.set_frozen_reason(Some(&freeze_msg));
    let rcpt = Receipt {
        receipt_id: format!("rcpt-{}", Uuid::new_v4()),
        operation_id: op_id,
        plan_id,
        host_id: meta.host_id,
        status: OperationStatus::Unresolved,
        generation_advanced: false,
        final_generation: meta.generation,
        summary: freeze_msg,
        evidence_digests: BTreeMap::new(),
        unresolved_items: vec![spec.instance_id.clone()],
        recovery_options: vec!["inspect_live_workload_and_restore_group".to_string()],
        recorded_at_utc: Utc::now(),
    };
    Ok(UpgradeExecutionResult {
        receipt: rcpt,
        active_version_after: "unknown".to_string(),
        old_image_restarted_after_db_migration: false,
        host_frozen: true,
    })
}

// ============================================================================
// K25: 5-Class Uninstall & Explicit `--purge` Data Boundary
// ============================================================================

#[derive(Debug, Clone)]
pub struct UninstallRequestSpec {
    pub instance_id: String,
    pub claim: Claim,
    pub destroy_authority: DestroyAuthority,
    pub granted_capabilities: Vec<Capability>,
    pub shared_ref_count: usize,
    pub managed_files: Vec<(PathBuf, String)>, // (file_path, recorded_sha256)
    pub persistent_data_paths: Vec<PathBuf>,
    pub purge_requested: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeScopeItem {
    pub path: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallReport {
    pub instance_id: String,
    pub removed_managed_files: Vec<String>,
    pub preserved_persistent_paths: Vec<String>,
    pub purged_persistent_items: Vec<PurgeScopeItem>,
}

/// Enforces all five K25 uninstall classes:
/// 1. Managed (`ManagedCreated` + valid `creation_proof`, `shared_ref_count == 1`, zero external drift)
/// 2. Inherited (`ClaimOrigin::Inherited` or missing `creation_proof` -> rejected with `DestroyDenied`)
/// 3. Shared (`shared_ref_count > 1` -> rejected with `DestroyDenied`)
/// 4. Post-modify drifted (`live_sha256 != recorded_sha256` -> rejected with `ConflictOrDrift`)
/// 5. Persistent data preserved by default; `--purge` requires `PurgeData` capability + `ExplicitPurgeApproved` and itemizes scope.
pub fn execute_uninstall(
    spec: &UninstallRequestSpec,
    redactor: &SecretRedactor,
) -> Result<UninstallReport, ApiError> {
    if !spec.granted_capabilities.contains(&Capability::Uninstall) {
        return Err(ApiError::unaccepted(
            ErrorCode::UnauthorizedCapability,
            RetrySemantics::DoNotRetryFixInput,
            "missing `uninstall` capability",
            redactor,
        ));
    }

    // Class 2 & Class 3: Inherited or shared resources denied destruction
    if let Err(core_err) = spec.claim.verify_destroy_allowed(spec.shared_ref_count) {
        return Err(ApiError::from_core(&core_err, redactor));
    }
    if spec.claim.origin == ClaimOrigin::Inherited
        || spec.destroy_authority == DestroyAuthority::Denied
    {
        return Err(ApiError::unaccepted(
            ErrorCode::DestroyDenied,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "destroy authority denied for `{}` (use `keel detach` for inherited resources)",
                spec.instance_id
            ),
            redactor,
        ));
    }

    // Class 4: Check external drift on every managed file BEFORE removing anything
    for (path, recorded_digest) in &spec.managed_files {
        let bytes = fs::read(path).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::ConflictOrDrift,
                RetrySemantics::DoNotRetryFixInput,
                format!(
                    "managed file `{}` unreadable or missing: {e}",
                    path.display()
                ),
                redactor,
            )
        })?;
        let mut h = Sha256::new();
        h.update(&bytes);
        let live_digest = hex::encode(h.finalize());
        if &live_digest != recorded_digest {
            return Err(ApiError::unaccepted(
                ErrorCode::ConflictOrDrift,
                RetrySemantics::DoNotRetryFixInput,
                format!(
                    "external drift detected on managed file `{}` (`{recorded_digest}` -> `{live_digest}`); refusing destructive uninstall",
                    path.display()
                ),
                redactor,
            ));
        }
    }

    // Class 5: Check `--purge` authorization BEFORE removing managed files so failed purge auth is atomic zero-effect!
    if spec.purge_requested
        && (!spec.granted_capabilities.contains(&Capability::PurgeData)
            || spec.destroy_authority != DestroyAuthority::ExplicitPurgeApproved)
    {
        return Err(ApiError::unaccepted(
            ErrorCode::DestroyDenied,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "purging persistent data for `{}` requires explicit `PurgeData` capability and `ExplicitPurgeApproved` authority",
                spec.instance_id
            ),
            redactor,
        ));
    }

    // Remove verified managed files
    let mut removed_managed_files = Vec::new();
    for (path, _) in &spec.managed_files {
        fs::remove_file(path).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InternalHostError,
                RetrySemantics::DoNotRetryFixInput,
                format!("failed removing `{}`: {e}", path.display()),
                redactor,
            )
        })?;
        removed_managed_files.push(path.display().to_string());
    }

    let mut preserved_persistent_paths = Vec::new();
    let mut purged_persistent_items = Vec::new();

    for p in &spec.persistent_data_paths {
        if spec.purge_requested {
            let bytes = dir_or_file_size(p);
            if p.is_dir() {
                fs::remove_dir_all(p).map_err(|e| {
                    ApiError::unaccepted(
                        ErrorCode::InternalHostError,
                        RetrySemantics::DoNotRetryFixInput,
                        format!("failed purging dir `{}`: {e}", p.display()),
                        redactor,
                    )
                })?;
            } else if p.exists() {
                fs::remove_file(p).map_err(|e| {
                    ApiError::unaccepted(
                        ErrorCode::InternalHostError,
                        RetrySemantics::DoNotRetryFixInput,
                        format!("failed purging file `{}`: {e}", p.display()),
                        redactor,
                    )
                })?;
            }
            purged_persistent_items.push(PurgeScopeItem {
                path: p.display().to_string(),
                bytes,
            });
        } else {
            preserved_persistent_paths.push(p.display().to_string());
        }
    }

    Ok(UninstallReport {
        instance_id: spec.instance_id.clone(),
        removed_managed_files,
        preserved_persistent_paths,
        purged_persistent_items,
    })
}

fn dir_or_file_size(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for e in entries.flatten() {
            total += dir_or_file_size(&e.path());
        }
    }
    total
}
