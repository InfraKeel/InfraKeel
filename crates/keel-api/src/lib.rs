use chrono::{DateTime, Utc};
use keel_core::{Capability, CoreError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const API_SCHEMA_V1: &str = "keel.api.v1";
pub const API_SCHEMA_V2: &str = "keel.api.v2";
pub const API_READONLY_LEGACY_V0: &str = "keel.api.readonly.v0";
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InvalidInput,
    HighRiskFieldRejected,
    NonInteractiveInputRequired,
    UnauthorizedCapability,
    PlanBindingMismatch,
    PlanExpired,
    ConflictOrDrift,
    DestroyDenied,
    UnsupportedVersion,
    HostLockBusy,
    PreflightDependencyMissing,
    VerificationFailedCompensated,
    AcceptedOutcomeUnresolved,
    ForwardMigrationFrozen,
    TransportOrTargetUnavailable,
    InternalHostError,
}

impl ErrorCode {
    pub fn exit_code(self) -> i32 {
        match self {
            Self::InvalidInput => 10,
            Self::HighRiskFieldRejected => 11,
            Self::NonInteractiveInputRequired => 12,
            Self::UnauthorizedCapability => 13,
            Self::PlanBindingMismatch => 14,
            Self::PlanExpired => 15,
            Self::ConflictOrDrift => 16,
            Self::DestroyDenied => 17,
            Self::UnsupportedVersion => 18,
            Self::HostLockBusy => 19,
            Self::PreflightDependencyMissing => 20,
            Self::VerificationFailedCompensated => 21,
            Self::AcceptedOutcomeUnresolved => 22,
            Self::ForwardMigrationFrozen => 23,
            Self::TransportOrTargetUnavailable => 24,
            Self::InternalHostError => 25,
        }
    }
}

impl From<&CoreError> for ErrorCode {
    fn from(err: &CoreError) -> Self {
        match err {
            CoreError::HighRiskFieldRejected(_) => Self::HighRiskFieldRejected,
            CoreError::PlanBindingMismatch(_) => Self::PlanBindingMismatch,
            CoreError::PlanExpired(_) => Self::PlanExpired,
            CoreError::InsufficientCapability { .. } => Self::UnauthorizedCapability,
            CoreError::Conflict(_) => Self::ConflictOrDrift,
            CoreError::DestroyDenied(_) => Self::DestroyDenied,
            CoreError::UnsupportedMajorVersion { .. } => Self::UnsupportedVersion,
            CoreError::Validation(_) => Self::InvalidInput,
            CoreError::Io(_) => Self::InternalHostError,
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AcceptanceState {
    /// Failed before durable acceptance; zero host mutation was committed.
    NotAccepted,
    /// Accepted and reached a known terminal outcome.
    AcceptedCompleted,
    /// Accepted durably by target, or interrupted during/after external effect; outcome must be queried/reconciled, never blindly replayed.
    AcceptedOutcomeUnknown,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RetrySemantics {
    DoNotRetryFixInput,
    RefreshPlanAndRetry,
    QueryOperationByIdempotencyKey,
    SafeReadRetry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiError {
    pub code: ErrorCode,
    pub exit_code: i32,
    pub acceptance: AcceptanceState,
    pub retry: RetrySemantics,
    pub message: String,
    #[serde(default)]
    pub operation_id: Option<String>,
}

impl ApiError {
    pub fn unaccepted(
        code: ErrorCode,
        retry: RetrySemantics,
        message: impl Into<String>,
        redactor: &SecretRedactor,
    ) -> Self {
        Self {
            code,
            exit_code: code.exit_code(),
            acceptance: AcceptanceState::NotAccepted,
            retry,
            message: redactor.redact_str(&message.into()),
            operation_id: None,
        }
    }

    pub fn accepted_unknown(
        code: ErrorCode,
        operation_id: impl Into<String>,
        message: impl Into<String>,
        redactor: &SecretRedactor,
    ) -> Self {
        Self {
            code,
            exit_code: code.exit_code(),
            acceptance: AcceptanceState::AcceptedOutcomeUnknown,
            retry: RetrySemantics::QueryOperationByIdempotencyKey,
            message: redactor.redact_str(&message.into()),
            operation_id: Some(operation_id.into()),
        }
    }

    pub fn from_core(err: &CoreError, redactor: &SecretRedactor) -> Self {
        let code = ErrorCode::from(err);
        let retry = match code {
            ErrorCode::PlanBindingMismatch
            | ErrorCode::PlanExpired
            | ErrorCode::ConflictOrDrift => RetrySemantics::RefreshPlanAndRetry,
            _ => RetrySemantics::DoNotRetryFixInput,
        };
        Self::unaccepted(code, retry, err.to_string(), redactor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiRequest<T> {
    pub schema_version: String,
    pub request_id: String,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    pub target_identity: String,
    pub target_epoch: u64,
    pub principal: String,
    pub capabilities: Vec<Capability>,
    #[serde(default)]
    pub expected_generation: Option<u64>,
    pub payload: T,
}

impl<T> ApiRequest<T> {
    pub fn validate_envelope(&self, is_write: bool) -> Result<(), ApiError> {
        let redactor = SecretRedactor::default();
        if self.schema_version == API_READONLY_LEGACY_V0 {
            if is_write {
                return Err(ApiError::unaccepted(
                    ErrorCode::UnsupportedVersion,
                    RetrySemantics::DoNotRetryFixInput,
                    "legacy read-only protocol `keel.api.readonly.v0` rejects write requests",
                    &redactor,
                ));
            }
            return Ok(());
        }
        if self.schema_version != API_SCHEMA_V1 && self.schema_version != API_SCHEMA_V2 {
            return Err(ApiError::unaccepted(
                ErrorCode::UnsupportedVersion,
                RetrySemantics::DoNotRetryFixInput,
                format!("unsupported API schema_version `{}`", self.schema_version),
                &redactor,
            ));
        }
        if self.request_id.trim().is_empty()
            || self.target_identity.trim().is_empty()
            || self.principal.trim().is_empty()
        {
            return Err(ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                "request_id, target_identity, and principal must be non-empty",
                &redactor,
            ));
        }
        if is_write
            && self
                .idempotency_key
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
        {
            return Err(ApiError::unaccepted(
                ErrorCode::InvalidInput,
                RetrySemantics::DoNotRetryFixInput,
                "write requests require a non-empty idempotency_key",
                &redactor,
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiResponse<T> {
    pub schema_version: String,
    pub request_id: String,
    pub ok: bool,
    pub acceptance: AcceptanceState,
    pub exit_code: i32,
    pub responded_at_utc: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

impl<T: Serialize> ApiResponse<T> {
    pub fn success(request_id: impl Into<String>, data: T) -> Self {
        Self {
            schema_version: API_SCHEMA_V1.to_string(),
            request_id: request_id.into(),
            ok: true,
            acceptance: AcceptanceState::AcceptedCompleted,
            exit_code: 0,
            responded_at_utc: Utc::now(),
            data: Some(data),
            error: None,
        }
    }

    pub fn failure(request_id: impl Into<String>, err: ApiError) -> Self {
        Self {
            schema_version: API_SCHEMA_V1.to_string(),
            request_id: request_id.into(),
            ok: false,
            acceptance: err.acceptance,
            exit_code: err.exit_code,
            responded_at_utc: Utc::now(),
            data: None,
            error: Some(err),
        }
    }

    pub fn failure_with_data(request_id: impl Into<String>, data: T, err: ApiError) -> Self {
        Self {
            schema_version: API_SCHEMA_V1.to_string(),
            request_id: request_id.into(),
            ok: false,
            acceptance: err.acceptance,
            exit_code: err.exit_code,
            responded_at_utc: Utc::now(),
            data: Some(data),
            error: Some(err),
        }
    }

    /// Serializes the response to deterministic redacted JSON without any interactive chatter (K03, K05).
    pub fn to_redacted_json(&self, redactor: &SecretRedactor) -> String {
        let mut val = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        redactor.redact_json_value(&mut val);
        serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Deterministic credential and canary secret scrubber across stdout, stderr, argv, logs, receipts, and JSON (K05).
#[derive(Debug, Clone, Default)]
pub struct SecretRedactor {
    registered_secrets: Vec<String>,
}

const SENSITIVE_KEY_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "authorization",
    "decrypt_key",
];

const INLINE_SECRET_PREFIXES: &[&str] = &[
    "KEEL_SECRET_CANARY_",
    "SECRET_CANARY_",
    "AGE-SECRET-KEY-1",
    "ghp_",
    "gho_",
    "github_pat_",
    "sk-",
];

const KV_SECRET_PREFIXES: &[&str] = &[
    "password=",
    "PASSWORD=",
    "secret=",
    "SECRET=",
    "token=",
    "TOKEN=",
    "api_key=",
    "API_KEY=",
    "credential=",
    "CREDENTIAL=",
    "Bearer ",
    "bearer ",
];

impl SecretRedactor {
    pub fn new() -> Self {
        Self {
            registered_secrets: Vec::new(),
        }
    }

    pub fn register_secret(&mut self, secret: impl Into<String>) {
        let s = secret.into();
        if s.len() >= 4 && !self.registered_secrets.contains(&s) {
            self.registered_secrets.push(s);
        }
    }

    pub fn with_secrets<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut r = Self::new();
        for s in secrets {
            r.register_secret(s);
        }
        r
    }

    pub fn redact_str(&self, input: &str) -> String {
        let mut out = input.to_string();

        // 1. Registered exact secret values
        for sec in &self.registered_secrets {
            if !sec.is_empty() && out.contains(sec) {
                out = out.replace(sec, REDACTED_PLACEHOLDER);
            }
        }

        // 2. PEM private key blocks
        while let Some(begin) = out.find("-----BEGIN ") {
            if let Some(rel_end) = out[begin..].find("PRIVATE KEY-----") {
                let first_tag_end = begin + rel_end + "PRIVATE KEY-----".len();
                if let Some(close_pos) = out[first_tag_end..].find("-----END ")
                    && let Some(close_end) = out[first_tag_end + close_pos..].find("-----")
                {
                    let full_end = first_tag_end + close_pos + close_end + 5;
                    out.replace_range(begin..full_end, REDACTED_PLACEHOLDER);
                    continue;
                }
            }
            break;
        }

        // 3. Inline token prefixes (canary markers, age secret keys, tokens)
        for prefix in INLINE_SECRET_PREFIXES {
            out = redact_token_prefix(&out, prefix);
        }

        // 4. key=value or Bearer <token> patterns
        for kv in KV_SECRET_PREFIXES {
            out = redact_kv_value(&out, kv);
        }

        out
    }

    pub fn redact_json_value(&self, val: &mut serde_json::Value) {
        match val {
            serde_json::Value::String(s) => {
                *s = self.redact_str(s);
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    self.redact_json_value(item);
                }
            }
            serde_json::Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    let lower = k.to_ascii_lowercase();
                    let is_secret_key = SENSITIVE_KEY_SUBSTRINGS
                        .iter()
                        .any(|sub| lower.contains(sub))
                        && !lower.ends_with("_ref")
                        && !lower.ends_with("_refs")
                        && lower != "secret_ref";
                    if is_secret_key {
                        *v = serde_json::Value::String(REDACTED_PLACEHOLDER.to_string());
                    } else {
                        self.redact_json_value(v);
                    }
                }
            }
            _ => {}
        }
    }

    pub fn sanitize_argv(&self, argv: &[String]) -> Vec<String> {
        let mut out = Vec::with_capacity(argv.len());
        let mut redact_next = false;
        for arg in argv {
            if redact_next {
                out.push(REDACTED_PLACEHOLDER.to_string());
                redact_next = false;
                continue;
            }
            let lower = arg.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "--password"
                    | "--secret"
                    | "--token"
                    | "--api-key"
                    | "--credential"
                    | "--passphrase"
            ) {
                out.push(arg.clone());
                redact_next = true;
                continue;
            }
            if let Some((flag, _val)) = arg.split_once('=') {
                let flag_lower = flag.to_ascii_lowercase();
                if SENSITIVE_KEY_SUBSTRINGS
                    .iter()
                    .any(|sub| flag_lower.contains(sub))
                {
                    out.push(format!("{flag}={REDACTED_PLACEHOLDER}"));
                    continue;
                }
            }
            out.push(self.redact_str(arg));
        }
        out
    }
}

fn redact_token_prefix(input: &str, prefix: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
        result.push_str(&rest[..idx]);
        result.push_str(REDACTED_PLACEHOLDER);
        let after_prefix = &rest[idx + prefix.len()..];
        let token_len = after_prefix
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
            })
            .unwrap_or(after_prefix.len());
        rest = &after_prefix[token_len..];
    }
    result.push_str(rest);
    result
}

fn redact_kv_value(input: &str, kv_prefix: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(kv_prefix) {
        result.push_str(&rest[..idx]);
        result.push_str(kv_prefix);
        let after = &rest[idx + kv_prefix.len()..];
        if let Some(stripped) = after.strip_prefix(REDACTED_PLACEHOLDER) {
            result.push_str(REDACTED_PLACEHOLDER);
            rest = stripped;
            continue;
        }
        result.push_str(REDACTED_PLACEHOLDER);
        let val_len = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '&'))
            .unwrap_or(after.len());
        rest = &after[val_len..];
    }
    result.push_str(rest);
    result
}

/// RPC envelope types used by `keel rpc --stdio` and `keel fleet` (G08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum RpcCommand {
    Handshake {
        client_version: String,
    },
    Inspect,
    Verify,
    History,
    OperationGet {
        operation_id: String,
    },
    AdoptPlan {
        catalog_dir: String,
        instance_filter: Option<String>,
    },
    ApplyPlan {
        plan_id: String,
    },
}

impl RpcCommand {
    pub fn is_write(&self) -> bool {
        matches!(self, Self::ApplyPlan { .. })
    }
}
