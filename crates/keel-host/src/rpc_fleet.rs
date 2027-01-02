use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use keel_api::{
    API_READONLY_LEGACY_V0, API_SCHEMA_V2, AcceptanceState, ApiError, ApiRequest, ApiResponse,
    ErrorCode, RetrySemantics, SecretRedactor,
};
use keel_core::{Capability, Operation, OperationStatus, Plan, Receipt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    FreshInstallReport, HostBackend, HostEngine, HostPaths, InspectReport, LinuxHostBackend,
    StateStore, SyntheticHostBackend, verify_and_extract_bundle,
};

pub const FLEET_INVENTORY_SCHEMA_V1: &str = "keel.fleet.v1";

// ============================================================================
// RPC Wire Protocol & Target-Side Restricted Endpoint (`keel rpc --stdio`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcServerConfig {
    pub authenticated_principal: String,
    pub allowed_capabilities: Vec<Capability>,
    pub readonly_v0: bool,
    pub max_session_secs: u64,
    pub max_concurrent: usize,
    pub per_request_hold_ms: u64,
    pub drop_response_after_commit: bool,
}

impl Default for RpcServerConfig {
    fn default() -> Self {
        Self {
            authenticated_principal: "ssh-operator".to_string(),
            allowed_capabilities: vec![
                Capability::Inspect,
                Capability::PlanAdopt,
                Capability::ApplyAdopt,
                Capability::ApplyInstall,
                Capability::Detach,
            ],
            readonly_v0: false,
            max_session_secs: 300,
            max_concurrent: 4,
            per_request_hold_ms: 0,
            drop_response_after_commit: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum RpcMethodPayload {
    Handshake {
        client_version: String,
        requested_capabilities: Vec<Capability>,
    },
    Inspect,
    Verify,
    History,
    QueryByIdempotencyKey {
        idempotency_key: String,
    },
    OperationGet {
        operation_id: String,
    },
    AdoptPlan {
        catalog_dir: PathBuf,
        #[serde(default)]
        instance: Option<String>,
    },
    ApplyPlan {
        plan_id: String,
    },
    InstallBundle {
        bundle_path: PathBuf,
        #[serde(default)]
        instance_id: Option<String>,
        #[serde(default)]
        data_verified_ready: bool,
    },
    Detach {
        instance_id: String,
    },
}

impl RpcMethodPayload {
    pub fn is_write(&self) -> bool {
        matches!(
            self,
            Self::AdoptPlan { .. }
                | Self::ApplyPlan { .. }
                | Self::InstallBundle { .. }
                | Self::Detach { .. }
        )
    }

    pub fn required_capability(&self) -> Capability {
        match self {
            Self::Handshake { .. }
            | Self::Inspect
            | Self::Verify
            | Self::History
            | Self::QueryByIdempotencyKey { .. }
            | Self::OperationGet { .. } => Capability::Inspect,
            Self::AdoptPlan { .. } => Capability::PlanAdopt,
            Self::ApplyPlan { .. } => Capability::ApplyAdopt,
            Self::InstallBundle { .. } => Capability::ApplyInstall,
            Self::Detach { .. } => Capability::Detach,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcHandshakeReport {
    pub server_version: String,
    pub protocol_version: String,
    pub state_schema: i64,
    pub host_id: String,
    pub trust_epoch: u64,
    pub generation: u64,
    pub authenticated_principal: String,
    pub effective_capabilities: Vec<Capability>,
    pub readonly_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcOperationLookup {
    pub found: bool,
    pub idempotency_key: String,
    pub operation: Option<Operation>,
    pub receipt: Option<Receipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcWriteOutcome {
    pub idempotent_replay: bool,
    pub operation: Operation,
    pub receipt: Option<Receipt>,
    pub install_report: Option<FreshInstallReport>,
}

struct RpcSlotGuard {
    file: File,
}

impl RpcSlotGuard {
    fn acquire(slots_dir: &Path, max_concurrent: usize) -> Result<Self, String> {
        if max_concurrent == 0 {
            return Err(
                "RPC concurrency quota is configured to 0 (all sessions denied)".to_string(),
            );
        }
        fs::create_dir_all(slots_dir).map_err(|e| {
            format!(
                "failed creating RPC slot dir `{}`: {e}",
                slots_dir.display()
            )
        })?;

        for idx in 0..max_concurrent {
            let slot_path = slots_dir.join(format!("slot-{idx}.lock"));
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&slot_path)
                .map_err(|e| format!("failed opening RPC slot `{}`: {e}", slot_path.display()))?;
            if try_lock_nonblocking(&file)? {
                return Ok(Self { file });
            }
        }
        Err(format!(
            "RPC concurrency quota exceeded (max_concurrent = {max_concurrent})"
        ))
    }
}

impl Drop for RpcSlotGuard {
    fn drop(&mut self) {
        let _ = unlock_file(&self.file);
    }
}

#[cfg(unix)]
fn try_lock_nonblocking(file: &File) -> Result<bool, String> {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Ok(true)
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            Ok(false)
        } else {
            Err(format!("flock failed on RPC slot: {err}"))
        }
    }
}

#[cfg(not(unix))]
fn try_lock_nonblocking(_file: &File) -> Result<bool, String> {
    Ok(true)
}

#[cfg(unix)]
fn unlock_file(file: &File) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
    Ok(())
}

#[cfg(not(unix))]
fn unlock_file(_file: &File) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn ignore_sighup_sigpipe() {
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

#[cfg(not(unix))]
fn ignore_sighup_sigpipe() {}

pub struct RpcEndpoint<B: HostBackend> {
    pub engine: HostEngine<B>,
    pub config: RpcServerConfig,
}

impl RpcEndpoint<LinuxHostBackend> {
    pub fn new_linux(root: PathBuf, config: RpcServerConfig, redactor: SecretRedactor) -> Self {
        Self {
            engine: HostEngine::new(HostPaths::new(root), LinuxHostBackend::new(), redactor),
            config,
        }
    }
}

impl<B: HostBackend> RpcEndpoint<B> {
    pub fn new_with_backend(
        paths: HostPaths,
        backend: B,
        config: RpcServerConfig,
        redactor: SecretRedactor,
    ) -> Self {
        Self {
            engine: HostEngine::new(paths, backend, redactor),
            config,
        }
    }

    fn protocol_version(&self) -> &'static str {
        if self.config.readonly_v0 {
            API_READONLY_LEGACY_V0
        } else {
            API_SCHEMA_V2
        }
    }

    fn trimmed_capabilities(&self, client_requested: &[Capability]) -> Vec<Capability> {
        if self.config.readonly_v0 {
            return vec![Capability::Inspect];
        }
        let allowed: BTreeSet<Capability> =
            self.config.allowed_capabilities.iter().copied().collect();
        client_requested
            .iter()
            .copied()
            .filter(|c| allowed.contains(c))
            .collect()
    }

    /// Runs a line-delimited JSON-RPC stdio session (`keel rpc --stdio`), enforcing session
    /// duration limits, cross-process concurrency quotas, target-side principal & capability
    /// trimming, and SIGHUP/SIGPIPE immunity after durable write acceptance.
    pub fn serve_stdio(&self) -> i32 {
        ignore_sighup_sigpipe();
        let slots_dir = self.engine.paths.var_lib_keel_dir().join("rpc-slots");
        let _slot = match RpcSlotGuard::acquire(&slots_dir, self.config.max_concurrent) {
            Ok(g) => g,
            Err(msg) => {
                let err = ApiError::unaccepted(
                    ErrorCode::HostLockBusy,
                    RetrySemantics::SafeReadRetry,
                    msg,
                    &self.engine.redactor,
                );
                let resp = ApiResponse::<serde_json::Value>::failure("req-slot-denied", err);
                println!(
                    "{}",
                    to_single_line_redacted_json(&resp, &self.engine.redactor)
                );
                let _ = std::io::stdout().flush();
                return ErrorCode::HostLockBusy.exit_code();
            }
        };

        let started = Instant::now();
        let max_dur = Duration::from_secs(self.config.max_session_secs.max(1));
        let stdin = std::io::stdin();
        let reader = BufReader::new(stdin.lock());
        let mut stdout = std::io::stdout();

        for line_res in reader.lines() {
            if started.elapsed() > max_dur {
                let err = ApiError::unaccepted(
                    ErrorCode::TransportOrTargetUnavailable,
                    RetrySemantics::SafeReadRetry,
                    format!(
                        "RPC session duration limit ({}s) exceeded",
                        self.config.max_session_secs
                    ),
                    &self.engine.redactor,
                );
                let resp = ApiResponse::<serde_json::Value>::failure("req-session-expired", err);
                let _ = writeln!(
                    stdout,
                    "{}",
                    to_single_line_redacted_json(&resp, &self.engine.redactor)
                );
                let _ = stdout.flush();
                return ErrorCode::TransportOrTargetUnavailable.exit_code();
            }

            let line = match line_res {
                Ok(l) => l,
                Err(_) => break,
            };
            if line.trim().is_empty() {
                continue;
            }

            let (resp_json, drop_after_commit) = self.handle_raw_json_line(&line);
            if drop_after_commit {
                // Simulate SSH disconnect / dropped response AFTER durable target commit (`K39` / `A17` / `B13`)!
                return 0;
            }
            if writeln!(stdout, "{resp_json}").is_err() || stdout.flush().is_err() {
                break;
            }
        }
        0
    }

    pub fn handle_raw_json_line(&self, raw_line: &str) -> (String, bool) {
        if self.config.per_request_hold_ms > 0 {
            thread::sleep(Duration::from_millis(self.config.per_request_hold_ms));
        }

        // Pre-scan raw JSON for high-risk arbitrary shell/command smuggling fields (`K36`)
        if let Ok(raw_val) = serde_json::from_str::<serde_json::Value>(raw_line)
            && let Some(payload_obj) = raw_val.get("payload").and_then(|v| v.as_object())
        {
            for forbidden in [
                "shell",
                "command",
                "raw_command",
                "exec",
                "pty",
                "port_forward",
            ] {
                if payload_obj.contains_key(forbidden) {
                    let req_id = raw_val
                        .get("request_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("req-rejected");
                    let err = ApiError::unaccepted(
                        ErrorCode::HighRiskFieldRejected,
                        RetrySemantics::DoNotRetryFixInput,
                        format!(
                            "arbitrary command/forwarding field `{forbidden}` is strictly forbidden on keel rpc"
                        ),
                        &self.engine.redactor,
                    );
                    let mut resp = ApiResponse::<serde_json::Value>::failure(req_id, err);
                    resp.schema_version = self.protocol_version().to_string();
                    return (
                        to_single_line_redacted_json(&resp, &self.engine.redactor),
                        false,
                    );
                }
            }
        }

        let req: ApiRequest<RpcMethodPayload> = match serde_json::from_str(raw_line) {
            Ok(r) => r,
            Err(e) => {
                let err = ApiError::unaccepted(
                    ErrorCode::HighRiskFieldRejected,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("malformed or unapproved RPC request structure: {e}"),
                    &self.engine.redactor,
                );
                let mut resp = ApiResponse::<serde_json::Value>::failure("req-parse-error", err);
                resp.schema_version = self.protocol_version().to_string();
                return (
                    to_single_line_redacted_json(&resp, &self.engine.redactor),
                    false,
                );
            }
        };

        let (mut resp, committed_write) = self.dispatch_request(req);
        resp.schema_version = self.protocol_version().to_string();
        let drop_now = committed_write
            && (self.config.drop_response_after_commit
                || std::env::var("KEEL_RPC_DROP_AFTER_COMMIT").ok().as_deref() == Some("1"));
        (
            to_single_line_redacted_json(&resp, &self.engine.redactor),
            drop_now,
        )
    }

    pub fn dispatch_request(
        &self,
        req: ApiRequest<RpcMethodPayload>,
    ) -> (ApiResponse<serde_json::Value>, bool) {
        let req_id = req.request_id.clone();
        let is_write = req.payload.is_write();

        // 1. Legacy read-only server check (`K37` / `A23`) & envelope validation (`K41`)
        if self.config.readonly_v0 && is_write {
            return (
                ApiResponse::failure(
                    req_id,
                    ApiError::unaccepted(
                        ErrorCode::UnsupportedVersion,
                        RetrySemantics::DoNotRetryFixInput,
                        "target endpoint only supports `keel.api.readonly.v0` and explicitly rejects write operations without shell fallback",
                        &self.engine.redactor,
                    ),
                ),
                false,
            );
        }

        if let Err(e) = req.validate_envelope(is_write) {
            return (ApiResponse::failure(req_id, e), false);
        }

        // 2. Target-side Principal Authentication & Capability Trimming (`K36` / `A19` / `K41`)
        // Client self-reported identity CANNOT spoof or override the SSH-authenticated principal!
        if req.principal != self.config.authenticated_principal {
            return (
                ApiResponse::failure(
                    req_id,
                    ApiError::unaccepted(
                        ErrorCode::UnauthorizedCapability,
                        RetrySemantics::DoNotRetryFixInput,
                        format!(
                            "self-reported principal `{}` rejected: authenticated SSH principal is `{}`",
                            req.principal, self.config.authenticated_principal
                        ),
                        &self.engine.redactor,
                    ),
                ),
                false,
            );
        }

        let effective_caps = self.trimmed_capabilities(&req.capabilities);
        let needed_cap = req.payload.required_capability();
        if !self.config.allowed_capabilities.contains(&needed_cap)
            || !effective_caps.contains(&needed_cap)
        {
            return (
                ApiResponse::failure(
                    req_id,
                    ApiError::unaccepted(
                        ErrorCode::UnauthorizedCapability,
                        RetrySemantics::DoNotRetryFixInput,
                        format!(
                            "target capability enforcement denied `{needed_cap:?}` for principal `{}`",
                            self.config.authenticated_principal
                        ),
                        &self.engine.redactor,
                    ),
                ),
                false,
            );
        }

        // 3. Read current target identity & epoch to detect reinstalled/mismatched hosts (`K34` / `K37` / `A18`)
        let detected = self.engine.backend.detect_host(&self.engine.paths);
        let existing_store =
            StateStore::open_readonly_if_exists(&self.engine.paths.state_db_file())
                .ok()
                .flatten();
        let (actual_host_id, actual_epoch, actual_gen, actual_schema) = match &existing_store {
            Some(s) => match s.read_host_meta() {
                Ok(m) => (m.host_id, m.trust_epoch, m.generation, m.state_schema),
                Err(_) => (detected.default_host_id.clone(), 1, 0, 1),
            },
            None => (detected.default_host_id.clone(), 1, 0, 1),
        };

        if req.target_identity != "*" && req.target_identity != actual_host_id {
            return (
                ApiResponse::failure(
                    req_id,
                    ApiError::unaccepted(
                        ErrorCode::ConflictOrDrift,
                        RetrySemantics::RefreshPlanAndRetry,
                        format!(
                            "target host_id mismatch: expected `{}`, actual `{actual_host_id}` (re-verify host trust)",
                            req.target_identity
                        ),
                        &self.engine.redactor,
                    ),
                ),
                false,
            );
        }
        if req.target_epoch != 0 && req.target_epoch != actual_epoch {
            return (
                ApiResponse::failure(
                    req_id,
                    ApiError::unaccepted(
                        ErrorCode::ConflictOrDrift,
                        RetrySemantics::RefreshPlanAndRetry,
                        format!(
                            "target trust_epoch mismatch: expected {}, actual {actual_epoch} (host rotated or reinstalled; re-verify trust)",
                            req.target_epoch
                        ),
                        &self.engine.redactor,
                    ),
                ),
                false,
            );
        }

        match req.payload {
            RpcMethodPayload::Handshake {
                client_version: _,
                requested_capabilities,
            } => {
                let rep = RpcHandshakeReport {
                    server_version: env!("CARGO_PKG_VERSION").to_string(),
                    protocol_version: self.protocol_version().to_string(),
                    state_schema: actual_schema,
                    host_id: actual_host_id,
                    trust_epoch: actual_epoch,
                    generation: actual_gen,
                    authenticated_principal: self.config.authenticated_principal.clone(),
                    effective_capabilities: self.trimmed_capabilities(&requested_capabilities),
                    readonly_mode: self.config.readonly_v0,
                };
                (
                    ApiResponse::success(req_id, serde_json::to_value(rep).unwrap()),
                    false,
                )
            }
            RpcMethodPayload::Inspect => {
                let sub_req = self.rebind_request(
                    &req_id,
                    &actual_host_id,
                    actual_epoch,
                    &effective_caps,
                    None,
                    (),
                );
                let r = self.engine.inspect(&sub_req);
                (map_value_resp(r), false)
            }
            RpcMethodPayload::Verify => {
                let sub_req = self.rebind_request(
                    &req_id,
                    &actual_host_id,
                    actual_epoch,
                    &effective_caps,
                    None,
                    (),
                );
                let r = self.engine.verify(&sub_req);
                (map_value_resp(r), false)
            }
            RpcMethodPayload::History => {
                let sub_req = self.rebind_request(
                    &req_id,
                    &actual_host_id,
                    actual_epoch,
                    &effective_caps,
                    None,
                    (),
                );
                let r = self.engine.history(&sub_req);
                (map_value_resp(r), false)
            }
            RpcMethodPayload::OperationGet { operation_id } => {
                let sub_req = self.rebind_request(
                    &req_id,
                    &actual_host_id,
                    actual_epoch,
                    &effective_caps,
                    None,
                    operation_id,
                );
                let r = self.engine.operation_get(&sub_req);
                (map_value_resp(r), false)
            }
            RpcMethodPayload::QueryByIdempotencyKey { idempotency_key } => {
                match StateStore::open_readonly_if_exists(&self.engine.paths.state_db_file()) {
                    Ok(Some(store)) => match store
                        .find_operation_by_idempotency_key(&idempotency_key)
                    {
                        Ok(Some(op)) => {
                            let rcpt = store
                                .get_receipt_for_operation(&op.operation_id)
                                .ok()
                                .flatten();
                            let lookup = RpcOperationLookup {
                                found: true,
                                idempotency_key,
                                operation: Some(op),
                                receipt: rcpt,
                            };
                            (
                                ApiResponse::success(req_id, serde_json::to_value(lookup).unwrap()),
                                false,
                            )
                        }
                        Ok(None) => {
                            let lookup = RpcOperationLookup {
                                found: false,
                                idempotency_key,
                                operation: None,
                                receipt: None,
                            };
                            (
                                ApiResponse::success(req_id, serde_json::to_value(lookup).unwrap()),
                                false,
                            )
                        }
                        Err(msg) => (
                            ApiResponse::failure(
                                req_id,
                                ApiError::unaccepted(
                                    ErrorCode::InternalHostError,
                                    RetrySemantics::SafeReadRetry,
                                    msg,
                                    &self.engine.redactor,
                                ),
                            ),
                            false,
                        ),
                    },
                    Ok(None) => {
                        let lookup = RpcOperationLookup {
                            found: false,
                            idempotency_key,
                            operation: None,
                            receipt: None,
                        };
                        (
                            ApiResponse::success(req_id, serde_json::to_value(lookup).unwrap()),
                            false,
                        )
                    }
                    Err(msg) => (
                        ApiResponse::failure(
                            req_id,
                            ApiError::unaccepted(
                                ErrorCode::InternalHostError,
                                RetrySemantics::SafeReadRetry,
                                msg,
                                &self.engine.redactor,
                            ),
                        ),
                        false,
                    ),
                }
            }
            RpcMethodPayload::AdoptPlan {
                catalog_dir,
                instance,
            } => {
                let idem = req
                    .idempotency_key
                    .clone()
                    .unwrap_or_else(|| format!("idem-plan-{}", Uuid::new_v4()));
                let sub_req = self.rebind_request(
                    &req_id,
                    &actual_host_id,
                    actual_epoch,
                    &effective_caps,
                    Some(idem),
                    (catalog_dir, instance),
                );
                let r: ApiResponse<Plan> = self.engine.plan_adopt(&sub_req);
                (map_value_resp(r), false)
            }
            RpcMethodPayload::ApplyPlan { plan_id } => {
                let idem_key = req.idempotency_key.clone().unwrap();
                if let Some(replay_resp) = self.check_idempotent_replay(
                    &req_id,
                    &idem_key,
                    &plan_id,
                    &actual_host_id,
                    actual_epoch,
                ) {
                    return (replay_resp, false);
                }
                let sub_req = self.rebind_request(
                    &req_id,
                    &actual_host_id,
                    actual_epoch,
                    &effective_caps,
                    Some(idem_key.clone()),
                    (plan_id, None::<String>),
                );
                let r = self.engine.apply_plan(&sub_req);
                if let Some(rcpt) = r.data {
                    let store = StateStore::open_existing(&self.engine.paths.state_db_file()).ok();
                    if let Some(s) = &store {
                        let _ = s.record_fleet_audit(
                            &format!("audit-{}", Uuid::new_v4()),
                            &self.config.authenticated_principal,
                            &format!("rpc apply_plan idem={idem_key} op={}", rcpt.operation_id),
                        );
                    }
                    let op = store
                        .and_then(|s| s.get_operation(&rcpt.operation_id).ok().flatten())
                        .unwrap_or_else(|| {
                            synthetic_op_from_receipt(&rcpt, &idem_key, actual_epoch, actual_gen)
                        });
                    let out = RpcWriteOutcome {
                        idempotent_replay: false,
                        operation: op,
                        receipt: Some(rcpt),
                        install_report: None,
                    };
                    (
                        ApiResponse::success(req_id, serde_json::to_value(out).unwrap()),
                        true,
                    )
                } else {
                    (ApiResponse::failure(req_id, r.error.unwrap()), false)
                }
            }
            RpcMethodPayload::InstallBundle {
                bundle_path,
                instance_id,
                data_verified_ready,
            } => {
                let idem_key = req.idempotency_key.clone().unwrap();
                let bundle_tag = compute_bundle_idem_tag(
                    &bundle_path,
                    instance_id.as_deref(),
                    data_verified_ready,
                );
                if let Some(replay_resp) = self.check_idempotent_replay(
                    &req_id,
                    &idem_key,
                    &bundle_tag,
                    &actual_host_id,
                    actual_epoch,
                ) {
                    return (replay_resp, false);
                }

                // Verify bundle archive first; if tampered or missing, record FailedPrecheck under idem_key so
                // subsequent retries with the same idem_key return FailedPrecheck (`NotAccepted`) rather than falsely succeeding (`F7` / `K38` / `K39`)!
                let stage_dir = self
                    .engine
                    .paths
                    .var_lib_keel_dir()
                    .join("rpc-bundle-staging")
                    .join(Uuid::new_v4().to_string());
                let (_manifest, extracted_recipe_dir) = match verify_and_extract_bundle(
                    &bundle_path,
                    &detected.arch,
                    &stage_dir,
                    &self.engine.redactor,
                ) {
                    Ok(pair) => pair,
                    Err(e) => {
                        let _ = fs::remove_dir_all(&stage_dir);
                        if let Ok(store) = StateStore::open_or_init(
                            &self.engine.paths.state_db_file(),
                            &actual_host_id,
                            actual_epoch,
                        ) {
                            let failed_op = Operation {
                                operation_id: format!("op-rpc-precheck-{}", Uuid::new_v4()),
                                idempotency_key: idem_key,
                                plan_id: bundle_tag,
                                host_id: actual_host_id,
                                trust_epoch: actual_epoch,
                                principal: self.config.authenticated_principal.clone(),
                                accepted_at_utc: Utc::now(),
                                finished_at_utc: Some(Utc::now()),
                                status: OperationStatus::FailedPrecheck,
                                before_generation: actual_gen,
                                after_generation: actual_gen,
                                step_records: Vec::new(),
                            };
                            let _ = store.upsert_operation(&failed_op);
                        }
                        return (ApiResponse::failure(req_id, e), false);
                    }
                };

                // Single atomic commit inside `fresh_install_from_recipe_dir_with_context` (eliminating outer double-commit `R4.1` / `F7`)!
                let install_res = crate::bundle_restore::fresh_install_from_recipe_dir_with_context(
                    &self.engine.paths,
                    &self.engine.backend,
                    &extracted_recipe_dir,
                    instance_id.as_deref(),
                    &BTreeMap::new(),
                    data_verified_ready,
                    Some(&idem_key),
                    Some(&self.config.authenticated_principal),
                    Some(&bundle_tag),
                    &self.engine.redactor,
                );
                let _ = fs::remove_dir_all(&stage_dir);

                match install_res {
                    Ok(rep) => {
                        let store =
                            match StateStore::open_existing(&self.engine.paths.state_db_file()) {
                                Ok(s) => s,
                                Err(msg) => {
                                    return (
                                        ApiResponse::failure(
                                            req_id,
                                            ApiError::unaccepted(
                                                ErrorCode::InternalHostError,
                                                RetrySemantics::QueryOperationByIdempotencyKey,
                                                msg,
                                                &self.engine.redactor,
                                            ),
                                        ),
                                        false,
                                    );
                                }
                            };
                        if let Err(audit_err) = store.record_fleet_audit(
                            &format!("audit-{}", Uuid::new_v4()),
                            &self.config.authenticated_principal,
                            &format!(
                                "rpc install_bundle idem={idem_key} instance={} gen={}",
                                rep.instance_id, rep.generation
                            ),
                        ) {
                            return (
                                ApiResponse::failure(
                                    req_id,
                                    ApiError::accepted_unknown(
                                        ErrorCode::InternalHostError,
                                        rep.operation_id.clone().unwrap_or_default(),
                                        format!("target fleet audit write failed: {audit_err}"),
                                        &self.engine.redactor,
                                    ),
                                ),
                                false,
                            );
                        }
                        let op = store
                            .find_operation_by_idempotency_key(&idem_key)
                            .ok()
                            .flatten()
                            .unwrap_or_else(|| Operation {
                                operation_id: rep
                                    .operation_id
                                    .clone()
                                    .unwrap_or_else(|| format!("op-rpc-{}", Uuid::new_v4())),
                                idempotency_key: idem_key,
                                plan_id: bundle_tag,
                                host_id: actual_host_id.clone(),
                                trust_epoch: actual_epoch,
                                principal: self.config.authenticated_principal.clone(),
                                accepted_at_utc: Utc::now(),
                                finished_at_utc: Some(Utc::now()),
                                status: OperationStatus::Applied,
                                before_generation: actual_gen,
                                after_generation: rep.generation,
                                step_records: Vec::new(),
                            });
                        let rcpt = store
                            .get_receipt_for_operation(&op.operation_id)
                            .ok()
                            .flatten();
                        let out = RpcWriteOutcome {
                            idempotent_replay: false,
                            operation: op,
                            receipt: rcpt,
                            install_report: Some(rep),
                        };
                        (
                            ApiResponse::success(req_id, serde_json::to_value(out).unwrap()),
                            true,
                        )
                    }
                    Err(e) => {
                        if let Ok(store) = StateStore::open_or_init(
                            &self.engine.paths.state_db_file(),
                            &actual_host_id,
                            actual_epoch,
                        ) && store
                            .find_operation_by_idempotency_key(&idem_key)
                            .ok()
                            .flatten()
                            .is_none()
                        {
                            let failed_op = Operation {
                                operation_id: format!("op-rpc-failed-{}", Uuid::new_v4()),
                                idempotency_key: idem_key,
                                plan_id: bundle_tag,
                                host_id: actual_host_id,
                                trust_epoch: actual_epoch,
                                principal: self.config.authenticated_principal.clone(),
                                accepted_at_utc: Utc::now(),
                                finished_at_utc: Some(Utc::now()),
                                status: if e.acceptance == AcceptanceState::AcceptedOutcomeUnknown {
                                    OperationStatus::Unresolved
                                } else {
                                    OperationStatus::FailedPrecheck
                                },
                                before_generation: actual_gen,
                                after_generation: actual_gen,
                                step_records: Vec::new(),
                            };
                            let _ = store.upsert_operation(&failed_op);
                        }
                        (ApiResponse::failure(req_id, e), false)
                    }
                }
            }
            RpcMethodPayload::Detach { instance_id } => {
                let idem_key = req.idempotency_key.clone().unwrap();
                let detach_tag = format!("detach:{instance_id}");
                if let Some(replay_resp) = self.check_idempotent_replay(
                    &req_id,
                    &idem_key,
                    &detach_tag,
                    &actual_host_id,
                    actual_epoch,
                ) {
                    return (replay_resp, false);
                }
                let sub_req = self.rebind_request(
                    &req_id,
                    &actual_host_id,
                    actual_epoch,
                    &effective_caps,
                    Some(idem_key.clone()),
                    instance_id,
                );
                let r = self.engine.detach_instance(&sub_req);
                if let Some(rcpt) = r.data {
                    let store = StateStore::open_existing(&self.engine.paths.state_db_file()).ok();
                    if let Some(s) = &store {
                        let _ = s.record_fleet_audit(
                            &format!("audit-{}", Uuid::new_v4()),
                            &self.config.authenticated_principal,
                            &format!("rpc detach idem={idem_key} op={}", rcpt.operation_id),
                        );
                    }
                    let op = store
                        .and_then(|s| s.get_operation(&rcpt.operation_id).ok().flatten())
                        .unwrap_or_else(|| {
                            synthetic_op_from_receipt(&rcpt, &idem_key, actual_epoch, actual_gen)
                        });
                    let out = RpcWriteOutcome {
                        idempotent_replay: false,
                        operation: op,
                        receipt: Some(rcpt),
                        install_report: None,
                    };
                    (
                        ApiResponse::success(req_id, serde_json::to_value(out).unwrap()),
                        true,
                    )
                } else {
                    (ApiResponse::failure(req_id, r.error.unwrap()), false)
                }
            }
        }
    }

    fn check_idempotent_replay(
        &self,
        req_id: &str,
        idem_key: &str,
        expected_plan_tag: &str,
        actual_host_id: &str,
        actual_epoch: u64,
    ) -> Option<ApiResponse<serde_json::Value>> {
        let store = StateStore::open_readonly_if_exists(&self.engine.paths.state_db_file())
            .ok()
            .flatten()?;
        let op = store
            .find_operation_by_idempotency_key(idem_key)
            .ok()
            .flatten()?;

        // Verify idempotency key binding (`R4.1`: target, epoch, principal, action, and parameter digest must match!)
        if op.host_id != actual_host_id
            || op.trust_epoch != actual_epoch
            || op.principal != self.config.authenticated_principal
            || (op.plan_id != expected_plan_tag && op.plan_id != "direct-detach")
        {
            return Some(ApiResponse::failure(
                req_id.to_string(),
                ApiError::unaccepted(
                    ErrorCode::ConflictOrDrift,
                    RetrySemantics::DoNotRetryFixInput,
                    format!(
                        "idempotency_key `{idem_key}` reused with mismatched target/epoch/principal or request payload (`{}` vs `{expected_plan_tag}`)",
                        op.plan_id
                    ),
                    &self.engine.redactor,
                ),
            ));
        }

        let receipt = store
            .get_receipt_for_operation(&op.operation_id)
            .ok()
            .flatten();

        match (op.status, receipt) {
            (OperationStatus::Applied, Some(rcpt)) => {
                let out = RpcWriteOutcome {
                    idempotent_replay: true,
                    operation: op,
                    receipt: Some(rcpt),
                    install_report: None,
                };
                Some(ApiResponse::success(
                    req_id.to_string(),
                    serde_json::to_value(out).unwrap(),
                ))
            }
            (OperationStatus::FailedPrecheck, _) => Some(ApiResponse::failure(
                req_id.to_string(),
                ApiError::unaccepted(
                    ErrorCode::PreflightDependencyMissing,
                    RetrySemantics::DoNotRetryFixInput,
                    format!(
                        "idempotent replay of previously rejected precheck operation `{}`",
                        op.operation_id
                    ),
                    &self.engine.redactor,
                ),
            )),
            _ => Some(ApiResponse::failure(
                req_id.to_string(),
                ApiError::accepted_unknown(
                    ErrorCode::AcceptedOutcomeUnresolved,
                    op.operation_id,
                    "idempotent replay found accepted operation without terminal Applied receipt; query and reconcile before continuing",
                    &self.engine.redactor,
                ),
            )),
        }
    }

    fn rebind_request<T>(
        &self,
        req_id: &str,
        host_id: &str,
        epoch: u64,
        caps: &[Capability],
        idem: Option<String>,
        payload: T,
    ) -> ApiRequest<T> {
        ApiRequest {
            schema_version: API_SCHEMA_V2.to_string(),
            request_id: req_id.to_string(),
            idempotency_key: idem,
            target_identity: host_id.to_string(),
            target_epoch: epoch,
            principal: self.config.authenticated_principal.clone(),
            capabilities: caps.to_vec(),
            expected_generation: None,
            payload,
        }
    }
}

fn to_single_line_redacted_json<T: Serialize>(
    resp: &ApiResponse<T>,
    redactor: &SecretRedactor,
) -> String {
    let pretty = resp.to_redacted_json(redactor);
    serde_json::from_str::<serde_json::Value>(&pretty)
        .and_then(|v| serde_json::to_string(&v))
        .unwrap_or_else(|_| pretty.replace('\n', " "))
}

fn map_value_resp<T: Serialize>(resp: ApiResponse<T>) -> ApiResponse<serde_json::Value> {
    ApiResponse {
        schema_version: resp.schema_version,
        request_id: resp.request_id,
        ok: resp.ok,
        acceptance: resp.acceptance,
        exit_code: resp.exit_code,
        responded_at_utc: resp.responded_at_utc,
        data: resp.data.and_then(|d| serde_json::to_value(d).ok()),
        error: resp.error,
    }
}

fn synthetic_op_from_receipt(
    rcpt: &Receipt,
    idem_key: &str,
    trust_epoch: u64,
    before_generation: u64,
) -> Operation {
    Operation {
        operation_id: rcpt.operation_id.clone(),
        idempotency_key: idem_key.to_string(),
        plan_id: rcpt.plan_id.clone(),
        host_id: rcpt.host_id.clone(),
        trust_epoch,
        principal: "rpc-operator".to_string(),
        accepted_at_utc: rcpt.recorded_at_utc,
        finished_at_utc: Some(rcpt.recorded_at_utc),
        status: rcpt.status,
        before_generation,
        after_generation: rcpt.final_generation,
        step_records: Vec::new(),
    }
}

// ============================================================================
// Fleet Inventory, OpenSSH Transport & Serial Rollout Coordinator (`G08`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetTransportKind {
    /// Real OpenSSH transport (`ssh -o BatchMode=yes -o StrictHostKeyChecking=yes ...`)
    OpenSsh,
    /// Simulated local root endpoint (explicitly labeled in all reports/audits; never conflated with real OpenSSH — `K40`)
    SimulatedLocal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetInventory {
    pub schema_version: String,
    #[serde(default)]
    pub audit_dir: Option<PathBuf>,
    #[serde(default)]
    pub targets: Vec<FleetTargetSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetTargetSpec {
    pub target_id: String,
    pub transport: FleetTransportKind,
    #[serde(default)]
    pub ssh_destination: Option<String>,
    #[serde(default)]
    pub ssh_port: Option<u16>,
    #[serde(default)]
    pub ssh_identity_file: Option<PathBuf>,
    #[serde(default)]
    pub known_hosts_file: Option<PathBuf>,
    #[serde(default)]
    pub ssh_binary: Option<PathBuf>,
    #[serde(default)]
    pub remote_command: Option<String>,
    #[serde(default)]
    pub authenticated_principal: Option<String>,
    #[serde(default)]
    pub expected_host_id: Option<String>,
    #[serde(default)]
    pub expected_trust_epoch: Option<u64>,
    #[serde(default)]
    pub local_root: Option<PathBuf>,
    #[serde(default)]
    pub simulated_readonly_v0: bool,
    #[serde(default)]
    pub simulated_allowed_capabilities: Option<Vec<Capability>>,
    #[serde(default)]
    pub simulated_disconnect: bool,
    #[serde(default)]
    pub simulated_drop_response_after_commit: bool,
    #[serde(default)]
    pub simulated_fail_install: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetTargetStatus {
    Online,
    TrustVerificationRequired,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetTargetStatusRecord {
    pub target_id: String,
    pub transport: FleetTransportKind,
    pub status: FleetTargetStatus,
    pub sampled_at_utc: DateTime<Utc>,
    pub protocol_version: Option<String>,
    pub readonly_mode: Option<bool>,
    pub host_id: Option<String>,
    pub trust_epoch: Option<u64>,
    pub generation: Option<u64>,
    pub claimed_instances: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetStatusReport {
    pub sampled_at_utc: DateTime<Utc>,
    pub targets: Vec<FleetTargetStatusRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetRolloutState {
    Succeeded,
    FailedBeforeAccept,
    UnknownOutcomeQueryRequired,
    TrustVerificationRequired,
    NotDispatchedDueToHalt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetTargetRolloutRecord {
    pub target_id: String,
    pub transport: FleetTransportKind,
    pub dispatched: bool,
    pub state: TargetRolloutState,
    pub idempotency_key: Option<String>,
    pub operation_id: Option<String>,
    pub receipt_id: Option<String>,
    pub final_generation: Option<u64>,
    pub sampled_at_utc: DateTime<Utc>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetBatchAuditRecord {
    pub batch_id: String,
    pub recorded_at_utc: DateTime<Utc>,
    pub halted_at_target: Option<String>,
    pub audit_file_path: String,
    pub target_records: Vec<FleetTargetRolloutRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetBatchRolloutReport {
    pub batch_id: String,
    pub all_succeeded: bool,
    pub halted_at_target: Option<String>,
    pub audit_file_path: String,
    pub targets: Vec<FleetTargetRolloutRecord>,
}

pub fn load_fleet_inventory(
    inventory_path: &Path,
    redactor: &SecretRedactor,
) -> Result<FleetInventory, ApiError> {
    let raw = fs::read_to_string(inventory_path).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InvalidInput,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "failed reading fleet inventory `{}`: {e}",
                inventory_path.display()
            ),
            redactor,
        )
    })?;
    let inv: FleetInventory = toml::from_str(&raw).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::HighRiskFieldRejected,
            RetrySemantics::DoNotRetryFixInput,
            format!("invalid fleet inventory schema: {e}"),
            redactor,
        )
    })?;
    if inv.schema_version != FLEET_INVENTORY_SCHEMA_V1 {
        return Err(ApiError::unaccepted(
            ErrorCode::UnsupportedVersion,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "unsupported fleet inventory schema_version `{}`",
                inv.schema_version
            ),
            redactor,
        ));
    }
    let mut seen = BTreeSet::new();
    for t in &inv.targets {
        if t.target_id.trim().is_empty() || !seen.insert(t.target_id.clone()) {
            return Err(ApiError::unaccepted(
                ErrorCode::ConflictOrDrift,
                RetrySemantics::DoNotRetryFixInput,
                format!(
                    "duplicate or empty target_id `{}` in fleet inventory",
                    t.target_id
                ),
                redactor,
            ));
        }
    }
    Ok(inv)
}

fn select_registered_targets<'a>(
    inv: &'a FleetInventory,
    filter_targets: &[String],
    redactor: &SecretRedactor,
) -> Result<Vec<&'a FleetTargetSpec>, ApiError> {
    if filter_targets.is_empty() {
        return Ok(inv.targets.iter().collect());
    }
    let mut selected = Vec::with_capacity(filter_targets.len());
    for wanted in filter_targets {
        let Some(found) = inv.targets.iter().find(|t| &t.target_id == wanted) else {
            return Err(ApiError::unaccepted(
                ErrorCode::UnauthorizedCapability,
                RetrySemantics::DoNotRetryFixInput,
                format!(
                    "unregistered target `{wanted}` rejected: keel fleet only accesses explicitly registered targets"
                ),
                redactor,
            ));
        };
        selected.push(found);
    }
    Ok(selected)
}

enum TransportCallFailure {
    HostKeyChanged(String),
    DisconnectedOrTimeout(String),
}

fn send_rpc_to_target(
    target: &FleetTargetSpec,
    req: &ApiRequest<RpcMethodPayload>,
    timeout_ms: u64,
    redactor: &SecretRedactor,
) -> Result<ApiResponse<serde_json::Value>, TransportCallFailure> {
    let req_line = serde_json::to_string(req).map_err(|e| {
        TransportCallFailure::DisconnectedOrTimeout(format!("failed serializing RPC request: {e}"))
    })?;

    match target.transport {
        FleetTransportKind::SimulatedLocal => {
            if target.simulated_disconnect {
                return Err(TransportCallFailure::DisconnectedOrTimeout(
                    "simulated network disconnect (target unreachable)".to_string(),
                ));
            }
            let root = target.local_root.clone().ok_or_else(|| {
                TransportCallFailure::DisconnectedOrTimeout(
                    "simulated_local target missing `local_root`".to_string(),
                )
            })?;
            let mut backend = SyntheticHostBackend::default();
            if target.simulated_fail_install {
                backend
                    .optional_binaries
                    .insert("systemctl".to_string(), false);
                backend
                    .optional_binaries
                    .insert("docker".to_string(), false);
            }
            let cfg = RpcServerConfig {
                authenticated_principal: target
                    .authenticated_principal
                    .clone()
                    .unwrap_or_else(|| req.principal.clone()),
                allowed_capabilities: target
                    .simulated_allowed_capabilities
                    .clone()
                    .unwrap_or_else(|| {
                        vec![
                            Capability::Inspect,
                            Capability::PlanAdopt,
                            Capability::ApplyAdopt,
                            Capability::ApplyInstall,
                            Capability::Detach,
                        ]
                    }),
                readonly_v0: target.simulated_readonly_v0,
                max_session_secs: 300,
                max_concurrent: 8,
                per_request_hold_ms: 0,
                drop_response_after_commit: target.simulated_drop_response_after_commit,
            };
            let ep =
                RpcEndpoint::new_with_backend(HostPaths::new(root), backend, cfg, redactor.clone());
            let (resp_line, dropped) = ep.handle_raw_json_line(&req_line);
            if dropped {
                return Err(TransportCallFailure::DisconnectedOrTimeout(
                    "RPC response lost after target durable commit (EOF before response)"
                        .to_string(),
                ));
            }
            serde_json::from_str(&resp_line).map_err(|e| {
                TransportCallFailure::DisconnectedOrTimeout(format!(
                    "invalid RPC response JSON: {e}"
                ))
            })
        }
        FleetTransportKind::OpenSsh => {
            let dest = target.ssh_destination.as_deref().ok_or_else(|| {
                TransportCallFailure::DisconnectedOrTimeout(
                    "openssh target missing `ssh_destination`".to_string(),
                )
            })?;
            let ssh_bin = target
                .ssh_binary
                .clone()
                .unwrap_or_else(|| PathBuf::from("ssh"));
            let connect_secs = (timeout_ms / 1000).clamp(1, 30);

            let mut cmd = Command::new(&ssh_bin);
            cmd.arg("-T")
                .arg("-o")
                .arg("BatchMode=yes")
                .arg("-o")
                .arg("StrictHostKeyChecking=yes")
                .arg("-o")
                .arg(format!("ConnectTimeout={connect_secs}"))
                .arg("-o")
                .arg("ForwardAgent=no")
                .arg("-o")
                .arg("ForwardX11=no")
                .arg("-o")
                .arg("ClearAllForwardings=yes");

            if let Some(kh) = &target.known_hosts_file {
                cmd.arg("-o")
                    .arg(format!("UserKnownHostsFile={}", kh.display()));
            }
            if let Some(port) = target.ssh_port {
                cmd.arg("-p").arg(port.to_string());
            }
            if let Some(id_file) = &target.ssh_identity_file {
                cmd.arg("-i").arg(id_file);
            }
            cmd.arg(dest);
            // Fixed RPC token — never a shell script or fallback command (`K36` / `K37` / `A23`)!
            cmd.arg(target.remote_command.as_deref().unwrap_or("keel-rpc-stdio"));
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd.spawn().map_err(|e| {
                TransportCallFailure::DisconnectedOrTimeout(format!(
                    "failed spawning OpenSSH client `{}`: {e}",
                    ssh_bin.display()
                ))
            })?;

            if let Some(mut child_in) = child.stdin.take() {
                let _ = writeln!(child_in, "{req_line}");
                let _ = child_in.flush();
            }

            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                let out = child.wait_with_output();
                let _ = tx.send(out);
            });

            let output = match rx.recv_timeout(Duration::from_millis(timeout_ms.max(200))) {
                Ok(Ok(o)) => o,
                Ok(Err(e)) => {
                    return Err(TransportCallFailure::DisconnectedOrTimeout(format!(
                        "OpenSSH wait error: {e}"
                    )));
                }
                Err(_) => {
                    return Err(TransportCallFailure::DisconnectedOrTimeout(format!(
                        "OpenSSH request timed out after {timeout_ms}ms"
                    )));
                }
            };

            let stdout_str = String::from_utf8_lossy(&output.stdout);
            let stderr_str = redactor.redact_str(&String::from_utf8_lossy(&output.stderr));

            let stdout_trimmed = stdout_str.trim();
            if let Ok(parsed) =
                serde_json::from_str::<ApiResponse<serde_json::Value>>(stdout_trimmed)
            {
                return Ok(parsed);
            }
            if let Some(first_json_line) = stdout_trimmed
                .lines()
                .map(str::trim)
                .find(|l| l.starts_with('{'))
                && let Ok(parsed) =
                    serde_json::from_str::<ApiResponse<serde_json::Value>>(first_json_line)
            {
                return Ok(parsed);
            }

            let lower_err = stderr_str.to_ascii_lowercase();
            if lower_err.contains("host key verification failed")
                || lower_err.contains("remote host identification has changed")
            {
                return Err(TransportCallFailure::HostKeyChanged(format!(
                    "OpenSSH host fingerprint verification failed (re-verify host trust): {}",
                    stderr_str.trim()
                )));
            }

            Err(TransportCallFailure::DisconnectedOrTimeout(format!(
                "OpenSSH transport closed without RPC response (exit={:?}): {}",
                output.status.code(),
                stderr_str.trim()
            )))
        }
    }
}

fn build_rpc_request(
    target: &FleetTargetSpec,
    principal_override: Option<&str>,
    capabilities: Vec<Capability>,
    idempotency_key: Option<String>,
    payload: RpcMethodPayload,
) -> ApiRequest<RpcMethodPayload> {
    let principal = principal_override
        .map(ToOwned::to_owned)
        .or_else(|| target.authenticated_principal.clone())
        .unwrap_or_else(|| "ssh-operator".to_string());
    ApiRequest {
        schema_version: API_SCHEMA_V2.to_string(),
        request_id: format!("req-{}", Uuid::new_v4()),
        idempotency_key,
        target_identity: target
            .expected_host_id
            .clone()
            .unwrap_or_else(|| "*".to_string()),
        target_epoch: target.expected_trust_epoch.unwrap_or(0),
        principal,
        capabilities,
        expected_generation: None,
        payload,
    }
}

/// Queries registered SSH / simulated fleet targets strictly read-only (`keel fleet status`, `K36`, `K37`, `K40`).
pub fn fleet_status(
    inventory_path: &Path,
    filter_targets: &[String],
    principal_override: Option<&str>,
    timeout_ms: u64,
    redactor: &SecretRedactor,
) -> Result<FleetStatusReport, ApiError> {
    let inv = load_fleet_inventory(inventory_path, redactor)?;
    let selected = select_registered_targets(&inv, filter_targets, redactor)?;
    let mut records = Vec::with_capacity(selected.len());

    for target in selected {
        let sampled_at = Utc::now();
        let hs_req = build_rpc_request(
            target,
            principal_override,
            vec![Capability::Inspect],
            None,
            RpcMethodPayload::Handshake {
                client_version: env!("CARGO_PKG_VERSION").to_string(),
                requested_capabilities: vec![Capability::Inspect],
            },
        );
        match send_rpc_to_target(target, &hs_req, timeout_ms, redactor) {
            Err(TransportCallFailure::HostKeyChanged(msg)) => {
                records.push(FleetTargetStatusRecord {
                    target_id: target.target_id.clone(),
                    transport: target.transport,
                    status: FleetTargetStatus::TrustVerificationRequired,
                    sampled_at_utc: sampled_at,
                    protocol_version: None,
                    readonly_mode: None,
                    host_id: None,
                    trust_epoch: None,
                    generation: None,
                    claimed_instances: Vec::new(),
                    detail: msg,
                });
            }
            Err(TransportCallFailure::DisconnectedOrTimeout(msg)) => {
                records.push(FleetTargetStatusRecord {
                    target_id: target.target_id.clone(),
                    transport: target.transport,
                    status: FleetTargetStatus::Unknown,
                    sampled_at_utc: sampled_at,
                    protocol_version: None,
                    readonly_mode: None,
                    host_id: None,
                    trust_epoch: None,
                    generation: None,
                    claimed_instances: Vec::new(),
                    detail: msg,
                });
            }
            Ok(resp) if !resp.ok => {
                let err = resp.error.unwrap();
                let status = if err.code == ErrorCode::ConflictOrDrift {
                    FleetTargetStatus::TrustVerificationRequired
                } else {
                    FleetTargetStatus::Unknown
                };
                records.push(FleetTargetStatusRecord {
                    target_id: target.target_id.clone(),
                    transport: target.transport,
                    status,
                    sampled_at_utc: sampled_at,
                    protocol_version: Some(resp.schema_version),
                    readonly_mode: None,
                    host_id: None,
                    trust_epoch: None,
                    generation: None,
                    claimed_instances: Vec::new(),
                    detail: err.message,
                });
            }
            Ok(hs_resp) => {
                let hs: RpcHandshakeReport = serde_json::from_value(hs_resp.data.unwrap())
                    .map_err(|e| {
                        ApiError::unaccepted(
                            ErrorCode::InternalHostError,
                            RetrySemantics::SafeReadRetry,
                            format!("corrupt handshake payload: {e}"),
                            redactor,
                        )
                    })?;

                // Also call read-only `Inspect` to retrieve claimed instances
                let insp_req = build_rpc_request(
                    target,
                    principal_override,
                    vec![Capability::Inspect],
                    None,
                    RpcMethodPayload::Inspect,
                );
                let claimed = match send_rpc_to_target(target, &insp_req, timeout_ms, redactor) {
                    Ok(ir) if ir.ok => ir
                        .data
                        .and_then(|d| serde_json::from_value::<InspectReport>(d).ok())
                        .map(|r| r.claimed_instances)
                        .unwrap_or_default(),
                    _ => Vec::new(),
                };

                records.push(FleetTargetStatusRecord {
                    target_id: target.target_id.clone(),
                    transport: target.transport,
                    status: FleetTargetStatus::Online,
                    sampled_at_utc: sampled_at,
                    protocol_version: Some(hs.protocol_version),
                    readonly_mode: Some(hs.readonly_mode),
                    host_id: Some(hs.host_id),
                    trust_epoch: Some(hs.trust_epoch),
                    generation: Some(hs.generation),
                    claimed_instances: claimed,
                    detail: "online".to_string(),
                });
            }
        }
    }

    Ok(FleetStatusReport {
        sampled_at_utc: Utc::now(),
        targets: records,
    })
}

/// Executes a serial batch bundle rollout across registered targets (`K38`, `K39`, `K40`).
/// - Negotiates read-only handshake first (`K37`: rejects legacy `readonly_v0` without shell fallback).
/// - Halts immediately if any target fails or becomes `unknown`, guaranteeing **zero dispatch**
///   to all subsequent targets while preserving already-committed targets (`K38` / `A20`).
/// - Persists an independent batch-level audit file (`K40`).
#[allow(clippy::too_many_arguments)]
pub fn fleet_rollout_bundle(
    inventory_path: &Path,
    filter_targets: &[String],
    batch_id: &str,
    remote_bundle_path: &Path,
    instance_id: Option<&str>,
    principal_override: Option<&str>,
    timeout_ms: u64,
    redactor: &SecretRedactor,
) -> Result<FleetBatchRolloutReport, ApiError> {
    let inv = load_fleet_inventory(inventory_path, redactor)?;
    let selected = select_registered_targets(&inv, filter_targets, redactor)?;
    let audit_dir = inv.audit_dir.clone().unwrap_or_else(|| {
        inventory_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(".keel-fleet-audit")
    });
    fs::create_dir_all(&audit_dir).map_err(|e| {
        ApiError::unaccepted(
            ErrorCode::InternalHostError,
            RetrySemantics::DoNotRetryFixInput,
            format!(
                "failed creating fleet audit dir `{}`: {e}",
                audit_dir.display()
            ),
            redactor,
        )
    })?;

    let mut results: Vec<FleetTargetRolloutRecord> = Vec::with_capacity(selected.len());
    let mut halted_at: Option<String> = None;

    for (idx, target) in selected.iter().enumerate() {
        if halted_at.is_some() {
            results.push(FleetTargetRolloutRecord {
                target_id: target.target_id.clone(),
                transport: target.transport,
                dispatched: false,
                state: TargetRolloutState::NotDispatchedDueToHalt,
                idempotency_key: None,
                operation_id: None,
                receipt_id: None,
                final_generation: None,
                sampled_at_utc: Utc::now(),
                detail: format!(
                    "zero dispatch: batch halted at earlier target `{}`",
                    halted_at.as_deref().unwrap_or("unknown")
                ),
            });
            continue;
        }

        let sampled_at = Utc::now();
        let req_caps = vec![Capability::Inspect, Capability::ApplyInstall];

        // Phase 1: Read-only handshake & trust negotiation (`K36`, `K37`)
        let hs_req = build_rpc_request(
            target,
            principal_override,
            req_caps.clone(),
            None,
            RpcMethodPayload::Handshake {
                client_version: env!("CARGO_PKG_VERSION").to_string(),
                requested_capabilities: req_caps.clone(),
            },
        );
        let hs: RpcHandshakeReport = match send_rpc_to_target(target, &hs_req, timeout_ms, redactor)
        {
            Err(TransportCallFailure::HostKeyChanged(msg)) => {
                halted_at = Some(target.target_id.clone());
                results.push(FleetTargetRolloutRecord {
                    target_id: target.target_id.clone(),
                    transport: target.transport,
                    dispatched: true,
                    state: TargetRolloutState::TrustVerificationRequired,
                    idempotency_key: None,
                    operation_id: None,
                    receipt_id: None,
                    final_generation: None,
                    sampled_at_utc: sampled_at,
                    detail: msg,
                });
                continue;
            }
            Err(TransportCallFailure::DisconnectedOrTimeout(msg)) => {
                halted_at = Some(target.target_id.clone());
                results.push(FleetTargetRolloutRecord {
                    target_id: target.target_id.clone(),
                    transport: target.transport,
                    dispatched: true,
                    state: TargetRolloutState::UnknownOutcomeQueryRequired,
                    idempotency_key: None,
                    operation_id: None,
                    receipt_id: None,
                    final_generation: None,
                    sampled_at_utc: sampled_at,
                    detail: msg,
                });
                continue;
            }
            Ok(r) if !r.ok => {
                let err = r.error.unwrap();
                let st = if err.code == ErrorCode::ConflictOrDrift {
                    TargetRolloutState::TrustVerificationRequired
                } else {
                    TargetRolloutState::FailedBeforeAccept
                };
                halted_at = Some(target.target_id.clone());
                results.push(FleetTargetRolloutRecord {
                    target_id: target.target_id.clone(),
                    transport: target.transport,
                    dispatched: true,
                    state: st,
                    idempotency_key: None,
                    operation_id: None,
                    receipt_id: None,
                    final_generation: None,
                    sampled_at_utc: sampled_at,
                    detail: err.message,
                });
                continue;
            }
            Ok(r) => serde_json::from_value(r.data.unwrap()).map_err(|e| {
                ApiError::unaccepted(
                    ErrorCode::InternalHostError,
                    RetrySemantics::DoNotRetryFixInput,
                    format!("corrupt handshake on target #{idx}: {e}"),
                    redactor,
                )
            })?,
        };

        // Explicit check for legacy read-only protocol (`K37` / `A23`): fail cleanly without shell fallback!
        if hs.readonly_mode || hs.protocol_version == API_READONLY_LEGACY_V0 {
            halted_at = Some(target.target_id.clone());
            results.push(FleetTargetRolloutRecord {
                target_id: target.target_id.clone(),
                transport: target.transport,
                dispatched: true,
                state: TargetRolloutState::FailedBeforeAccept,
                idempotency_key: None,
                operation_id: None,
                receipt_id: None,
                final_generation: None,
                sampled_at_utc: sampled_at,
                detail: format!(
                    "target supports legacy read-only protocol `{}` only; write rejected with zero shell fallback",
                    hs.protocol_version
                ),
            });
            continue;
        }

        // Phase 2: Commit write with deterministic per-target idempotency key (`K38`, `K39`)
        let idem_key = format!("{batch_id}:{}", target.target_id);
        let install_req = ApiRequest {
            schema_version: API_SCHEMA_V2.to_string(),
            request_id: format!("req-{}", Uuid::new_v4()),
            idempotency_key: Some(idem_key.clone()),
            target_identity: hs.host_id.clone(),
            target_epoch: hs.trust_epoch,
            principal: principal_override
                .map(ToOwned::to_owned)
                .or_else(|| target.authenticated_principal.clone())
                .unwrap_or_else(|| hs.authenticated_principal.clone()),
            capabilities: req_caps,
            expected_generation: Some(hs.generation),
            payload: RpcMethodPayload::InstallBundle {
                bundle_path: remote_bundle_path.to_path_buf(),
                instance_id: instance_id.map(ToOwned::to_owned),
                data_verified_ready: false,
            },
        };

        match send_rpc_to_target(target, &install_req, timeout_ms, redactor) {
            Err(TransportCallFailure::HostKeyChanged(msg)) => {
                halted_at = Some(target.target_id.clone());
                results.push(FleetTargetRolloutRecord {
                    target_id: target.target_id.clone(),
                    transport: target.transport,
                    dispatched: true,
                    state: TargetRolloutState::TrustVerificationRequired,
                    idempotency_key: Some(idem_key),
                    operation_id: None,
                    receipt_id: None,
                    final_generation: None,
                    sampled_at_utc: Utc::now(),
                    detail: msg,
                });
            }
            Err(TransportCallFailure::DisconnectedOrTimeout(msg)) => {
                halted_at = Some(target.target_id.clone());
                results.push(FleetTargetRolloutRecord {
                    target_id: target.target_id.clone(),
                    transport: target.transport,
                    dispatched: true,
                    state: TargetRolloutState::UnknownOutcomeQueryRequired,
                    idempotency_key: Some(idem_key),
                    operation_id: None,
                    receipt_id: None,
                    final_generation: None,
                    sampled_at_utc: Utc::now(),
                    detail: msg,
                });
            }
            Ok(r) if !r.ok => {
                let err = r.error.unwrap();
                halted_at = Some(target.target_id.clone());
                let st = if err.acceptance == AcceptanceState::AcceptedOutcomeUnknown {
                    TargetRolloutState::UnknownOutcomeQueryRequired
                } else {
                    TargetRolloutState::FailedBeforeAccept
                };
                results.push(FleetTargetRolloutRecord {
                    target_id: target.target_id.clone(),
                    transport: target.transport,
                    dispatched: true,
                    state: st,
                    idempotency_key: Some(idem_key),
                    operation_id: err.operation_id,
                    receipt_id: None,
                    final_generation: None,
                    sampled_at_utc: Utc::now(),
                    detail: err.message,
                });
            }
            Ok(r) => {
                let out: RpcWriteOutcome =
                    serde_json::from_value(r.data.unwrap()).map_err(|e| {
                        ApiError::unaccepted(
                            ErrorCode::InternalHostError,
                            RetrySemantics::QueryOperationByIdempotencyKey,
                            format!("corrupt write outcome JSON: {e}"),
                            redactor,
                        )
                    })?;
                // Initiator must ALSO independently verify `OperationStatus::Applied` AND `receipt.is_some()` (`R4.1` / `F7` / `K38`)!
                if out.operation.status != OperationStatus::Applied || out.receipt.is_none() {
                    halted_at = Some(target.target_id.clone());
                    let st = if out.operation.status == OperationStatus::FailedPrecheck {
                        TargetRolloutState::FailedBeforeAccept
                    } else {
                        TargetRolloutState::UnknownOutcomeQueryRequired
                    };
                    results.push(FleetTargetRolloutRecord {
                        target_id: target.target_id.clone(),
                        transport: target.transport,
                        dispatched: true,
                        state: st,
                        idempotency_key: Some(idem_key),
                        operation_id: Some(out.operation.operation_id),
                        receipt_id: None,
                        final_generation: None,
                        sampled_at_utc: Utc::now(),
                        detail: format!(
                            "halted: target returned status={:?} without terminal Applied receipt",
                            out.operation.status
                        ),
                    });
                    continue;
                }
                let final_gen = out.receipt.as_ref().map(|rc| rc.final_generation);
                let rcpt_id = out.receipt.as_ref().map(|rc| rc.receipt_id.clone());
                results.push(FleetTargetRolloutRecord {
                    target_id: target.target_id.clone(),
                    transport: target.transport,
                    dispatched: true,
                    state: TargetRolloutState::Succeeded,
                    idempotency_key: Some(idem_key),
                    operation_id: Some(out.operation.operation_id),
                    receipt_id: rcpt_id,
                    final_generation: final_gen,
                    sampled_at_utc: Utc::now(),
                    detail: format!("applied (idempotent_replay={})", out.idempotent_replay),
                });
            }
        }
    }

    // Never overwrite a previous batch audit file on retry (`R4.1`), and propagate audit persistence errors (`K40`)!
    let base_audit = audit_dir.join(format!("batch-{batch_id}.json"));
    let audit_file = if base_audit.exists() {
        audit_dir.join(format!(
            "batch-{batch_id}-attempt-{}.json",
            Utc::now().timestamp_millis()
        ))
    } else {
        base_audit
    };
    let audit_rec = FleetBatchAuditRecord {
        batch_id: batch_id.to_string(),
        recorded_at_utc: Utc::now(),
        halted_at_target: halted_at.clone(),
        audit_file_path: audit_file.to_string_lossy().to_string(),
        target_records: results.clone(),
    };
    let audit_bytes = serde_json::to_vec_pretty(&audit_rec).unwrap_or_default();
    fs::write(&audit_file, audit_bytes).map_err(|e| {
        ApiError::accepted_unknown(
            ErrorCode::InternalHostError,
            format!("batch-{batch_id}"),
            format!(
                "failed persisting batch audit file `{}`: {e}",
                audit_file.display()
            ),
            redactor,
        )
    })?;

    Ok(FleetBatchRolloutReport {
        batch_id: batch_id.to_string(),
        all_succeeded: halted_at.is_none(),
        halted_at_target: halted_at,
        audit_file_path: audit_file.to_string_lossy().to_string(),
        targets: results,
    })
}

pub fn compute_bundle_idem_tag(
    bundle_path: &Path,
    instance_id: Option<&str>,
    data_verified_ready: bool,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"install_bundle|");
    hasher.update(bundle_path.to_string_lossy().as_bytes());
    hasher.update(b"|");
    if let Ok(bytes) = fs::read(bundle_path) {
        hasher.update(&bytes);
    }
    hasher.update(b"|");
    hasher.update(instance_id.unwrap_or("").as_bytes());
    hasher.update(if data_verified_ready { b"|1" } else { b"|0" });
    format!("bundle-tag:{}", hex::encode(hasher.finalize()))
}

/// Queries a registered target for a previously submitted `idempotency_key` without re-sending any mutation (`K38`, `K39`, `A17`, `A21`, `B13`).
pub fn fleet_query_operation(
    inventory_path: &Path,
    target_id: &str,
    idempotency_key: &str,
    principal_override: Option<&str>,
    timeout_ms: u64,
    redactor: &SecretRedactor,
) -> Result<RpcOperationLookup, ApiError> {
    let inv = load_fleet_inventory(inventory_path, redactor)?;
    let selected = select_registered_targets(&inv, &[target_id.to_string()], redactor)?;
    let target = selected[0];
    let req = build_rpc_request(
        target,
        principal_override,
        vec![Capability::Inspect],
        None,
        RpcMethodPayload::QueryByIdempotencyKey {
            idempotency_key: idempotency_key.to_string(),
        },
    );
    match send_rpc_to_target(target, &req, timeout_ms, redactor) {
        Err(TransportCallFailure::HostKeyChanged(msg)) => Err(ApiError::unaccepted(
            ErrorCode::ConflictOrDrift,
            RetrySemantics::RefreshPlanAndRetry,
            msg,
            redactor,
        )),
        Err(TransportCallFailure::DisconnectedOrTimeout(msg)) => Err(ApiError::unaccepted(
            ErrorCode::TransportOrTargetUnavailable,
            RetrySemantics::SafeReadRetry,
            msg,
            redactor,
        )),
        Ok(r) if !r.ok => Err(r.error.unwrap()),
        Ok(r) => serde_json::from_value(r.data.unwrap()).map_err(|e| {
            ApiError::unaccepted(
                ErrorCode::InternalHostError,
                RetrySemantics::SafeReadRetry,
                format!("corrupt operation lookup JSON: {e}"),
                redactor,
            )
        }),
    }
}
