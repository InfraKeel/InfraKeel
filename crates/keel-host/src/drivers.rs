use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use keel_api::SecretRedactor;
use keel_core::{
    CoreError, ExecutionScope, HealthProbeKind, HealthProbeSpec, Observation, ObservationState,
    ResourceKind,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::HostPaths;

pub const DEFAULT_CMD_TIMEOUT_SECS: u64 = 15;
pub const MAX_CMD_OUTPUT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct BoundedCommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub current_dir: PathBuf,
    pub extra_env: BTreeMap<String, String>,
    pub timeout_secs: u64,
    pub max_output_bytes: usize,
}

impl BoundedCommandSpec {
    pub fn new(
        program: impl Into<String>,
        args: Vec<String>,
        current_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            program: program.into(),
            args,
            current_dir: current_dir.into(),
            extra_env: BTreeMap::new(),
            timeout_secs: DEFAULT_CMD_TIMEOUT_SECS,
            max_output_bytes: MAX_CMD_OUTPUT_BYTES,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoundedCommandOutput {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub truncated: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs a system tool with an explicit binary path, fixed working directory, cleared minimal environment,
/// wall-clock timeout, byte output cap, and automatic credential redaction (G04 / K19).
pub fn run_bounded_command(
    spec: &BoundedCommandSpec,
    redactor: &SecretRedactor,
) -> Result<BoundedCommandOutput, String> {
    let cwd = if spec.current_dir.is_dir() {
        spec.current_dir.clone()
    } else {
        std::env::temp_dir()
    };

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .current_dir(cwd)
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for (k, v) in &spec.extra_env {
        cmd.env(k, v);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| redactor.redact_str(&format!("failed spawning `{}`: {e}", spec.program)))?;

    let deadline = Instant::now() + Duration::from_secs(spec.timeout_secs.max(1));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(redactor.redact_str(&format!("wait error on `{}`: {e}", spec.program)));
            }
        }
    };

    let mut truncated = false;
    let mut stdout_buf = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        let mut limited = (&mut out).take((spec.max_output_bytes + 1) as u64);
        let _ = limited.read_to_end(&mut stdout_buf);
        if stdout_buf.len() > spec.max_output_bytes {
            stdout_buf.truncate(spec.max_output_bytes);
            truncated = true;
        }
    }

    let mut stderr_buf = Vec::new();
    if let Some(mut err) = child.stderr.take() {
        let mut limited = (&mut err).take((spec.max_output_bytes + 1) as u64);
        let _ = limited.read_to_end(&mut stderr_buf);
        if stderr_buf.len() > spec.max_output_bytes {
            stderr_buf.truncate(spec.max_output_bytes);
            truncated = true;
        }
    }

    Ok(BoundedCommandOutput {
        exit_code: status.and_then(|s| s.code()),
        timed_out,
        truncated,
        stdout: redactor.redact_str(&String::from_utf8_lossy(&stdout_buf)),
        stderr: redactor.redact_str(&String::from_utf8_lossy(&stderr_buf)),
    })
}

// ============================================================================
// 1. Systemd Driver (K10, K15, K19, A03, B01, B02)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemdUnitInspection {
    pub unit_name: String,
    pub resolved_scope: Option<ExecutionScope>,
    pub service_user: Option<String>,
    pub unit_file_path: Option<String>,
    pub socket_activated: bool,
    pub triggers_unit: Option<String>,
    pub observation: Observation,
}

pub struct SystemdDriver;

impl SystemdDriver {
    pub fn system_unit_candidates(paths: &HostPaths, unit_name: &str) -> Vec<PathBuf> {
        vec![
            paths.root.join("etc/systemd/system").join(unit_name),
            paths.root.join("lib/systemd/system").join(unit_name),
            paths.root.join("usr/lib/systemd/system").join(unit_name),
        ]
    }

    pub fn user_unit_candidates(paths: &HostPaths, user: &str, unit_name: &str) -> Vec<PathBuf> {
        vec![
            paths
                .root
                .join("home")
                .join(user)
                .join(".config/systemd/user")
                .join(unit_name),
            paths.root.join("etc/systemd/user").join(unit_name),
        ]
    }

    /// Observes a systemd unit (`.service`, `.socket`, `.timer`), disambiguating `system` vs `user`
    /// scopes with identical names (`K15` / `B02`), preserving socket-activated sleeping services (`A03` / `B01`),
    /// and distinguishing disabled vs missing vs permission-denied (`K10` / `B01`).
    pub fn observe_unit(
        paths: &HostPaths,
        unit_name: &str,
        requested_scope: Option<ExecutionScope>,
        service_user: Option<&str>,
        live_systemctl: bool,
        redactor: &SecretRedactor,
    ) -> SystemdUnitInspection {
        let kind = if unit_name.ends_with(".socket") {
            ResourceKind::SystemdSocket
        } else if unit_name.ends_with(".timer") {
            ResourceKind::SystemdTimer
        } else {
            ResourceKind::SystemdUnit
        };

        let sys_found = Self::system_unit_candidates(paths, unit_name)
            .into_iter()
            .find(|p| fs::symlink_metadata(p).is_ok());

        let mut discovered_user_units: Vec<(String, PathBuf)> = Vec::new();
        if let Some(u) = service_user {
            if let Some(p) = Self::user_unit_candidates(paths, u, unit_name)
                .into_iter()
                .find(|p| fs::symlink_metadata(p).is_ok())
            {
                discovered_user_units.push((u.to_string(), p));
            }
        } else if let Ok(home_entries) = fs::read_dir(paths.root.join("home")) {
            for entry in home_entries.flatten() {
                let uname = entry.file_name().to_string_lossy().to_string();
                let candidate = entry.path().join(".config/systemd/user").join(unit_name);
                if fs::symlink_metadata(&candidate).is_ok() {
                    discovered_user_units.push((uname, candidate));
                }
            }
        }

        // Scope disambiguation (K15 / B02): if no scope was requested and BOTH system & user units exist
        // (or >1 user owns a same-named user unit without service_user), refuse ambiguity!
        let (resolved_scope, resolved_user, chosen_path) = match requested_scope {
            None => {
                if sys_found.is_some() && !discovered_user_units.is_empty() {
                    let mut details = BTreeMap::new();
                    details.insert("reason".to_string(), "duplicate_identity".to_string());
                    details.insert(
                        "message".to_string(),
                        format!(
                            "unit `{unit_name}` exists in both system and user scopes; specify scope and service_user"
                        ),
                    );
                    return SystemdUnitInspection {
                        unit_name: unit_name.to_string(),
                        resolved_scope: None,
                        service_user: None,
                        unit_file_path: None,
                        socket_activated: false,
                        triggers_unit: None,
                        observation: Observation {
                            target_id: unit_name.to_string(),
                            kind,
                            state: ObservationState::Ambiguous,
                            observed_at_utc: Utc::now(),
                            invariant_digest: None,
                            uid_gid_mode: None,
                            active_state: None,
                            sub_state: None,
                            pid: None,
                            started_at: None,
                            probe_passed: Some(false),
                            transient_notes: BTreeMap::new(),
                            details,
                        },
                    };
                }
                if discovered_user_units.len() > 1 {
                    let mut details = BTreeMap::new();
                    details.insert("reason".to_string(), "duplicate_identity".to_string());
                    return SystemdUnitInspection {
                        unit_name: unit_name.to_string(),
                        resolved_scope: None,
                        service_user: None,
                        unit_file_path: None,
                        socket_activated: false,
                        triggers_unit: None,
                        observation: Observation {
                            target_id: unit_name.to_string(),
                            kind,
                            state: ObservationState::Ambiguous,
                            observed_at_utc: Utc::now(),
                            invariant_digest: None,
                            uid_gid_mode: None,
                            active_state: None,
                            sub_state: None,
                            pid: None,
                            started_at: None,
                            probe_passed: Some(false),
                            transient_notes: BTreeMap::new(),
                            details,
                        },
                    };
                }
                if let Some(p) = sys_found {
                    (ExecutionScope::System, None, Some(p))
                } else if let Some((u, p)) = discovered_user_units.into_iter().next() {
                    (ExecutionScope::User, Some(u), Some(p))
                } else {
                    (ExecutionScope::System, None, None)
                }
            }
            Some(ExecutionScope::System) => (ExecutionScope::System, None, sys_found),
            Some(ExecutionScope::User) => {
                if service_user.is_none() && discovered_user_units.len() != 1 {
                    let mut details = BTreeMap::new();
                    let state = if discovered_user_units.is_empty() {
                        details.insert("reason".to_string(), "no_instance".to_string());
                        ObservationState::Missing
                    } else {
                        details.insert("reason".to_string(), "duplicate_identity".to_string());
                        ObservationState::Ambiguous
                    };
                    return SystemdUnitInspection {
                        unit_name: unit_name.to_string(),
                        resolved_scope: Some(ExecutionScope::User),
                        service_user: None,
                        unit_file_path: None,
                        socket_activated: false,
                        triggers_unit: None,
                        observation: Observation {
                            target_id: unit_name.to_string(),
                            kind,
                            state,
                            observed_at_utc: Utc::now(),
                            invariant_digest: None,
                            uid_gid_mode: None,
                            active_state: None,
                            sub_state: None,
                            pid: None,
                            started_at: None,
                            probe_passed: Some(false),
                            transient_notes: BTreeMap::new(),
                            details,
                        },
                    };
                }
                if let Some((u, p)) = discovered_user_units.into_iter().next() {
                    (ExecutionScope::User, Some(u), Some(p))
                } else {
                    (
                        ExecutionScope::User,
                        service_user.map(ToString::to_string),
                        None,
                    )
                }
            }
        };

        let Some(unit_path) = chosen_path else {
            let mut details = BTreeMap::new();
            details.insert("reason".to_string(), "no_instance".to_string());
            return SystemdUnitInspection {
                unit_name: unit_name.to_string(),
                resolved_scope: Some(resolved_scope),
                service_user: resolved_user,
                unit_file_path: None,
                socket_activated: false,
                triggers_unit: None,
                observation: Observation {
                    target_id: unit_name.to_string(),
                    kind,
                    state: ObservationState::Missing,
                    observed_at_utc: Utc::now(),
                    invariant_digest: None,
                    uid_gid_mode: None,
                    active_state: Some("missing".to_string()),
                    sub_state: None,
                    pid: None,
                    started_at: None,
                    probe_passed: Some(false),
                    transient_notes: BTreeMap::new(),
                    details,
                },
            };
        };

        let raw_bytes = match fs::read(&unit_path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let mut details = BTreeMap::new();
                details.insert("reason".to_string(), "permission_denied".to_string());
                return SystemdUnitInspection {
                    unit_name: unit_name.to_string(),
                    resolved_scope: Some(resolved_scope),
                    service_user: resolved_user,
                    unit_file_path: Some(unit_path.display().to_string()),
                    socket_activated: false,
                    triggers_unit: None,
                    observation: Observation {
                        target_id: unit_name.to_string(),
                        kind,
                        state: ObservationState::Unauthorized,
                        observed_at_utc: Utc::now(),
                        invariant_digest: None,
                        uid_gid_mode: None,
                        active_state: None,
                        sub_state: None,
                        pid: None,
                        started_at: None,
                        probe_passed: Some(false),
                        transient_notes: BTreeMap::new(),
                        details,
                    },
                };
            }
            Err(_) => {
                let mut details = BTreeMap::new();
                details.insert("reason".to_string(), "missing_file".to_string());
                return SystemdUnitInspection {
                    unit_name: unit_name.to_string(),
                    resolved_scope: Some(resolved_scope),
                    service_user: resolved_user,
                    unit_file_path: Some(unit_path.display().to_string()),
                    socket_activated: false,
                    triggers_unit: None,
                    observation: Observation {
                        target_id: unit_name.to_string(),
                        kind,
                        state: ObservationState::Missing,
                        observed_at_utc: Utc::now(),
                        invariant_digest: None,
                        uid_gid_mode: None,
                        active_state: None,
                        sub_state: None,
                        pid: None,
                        started_at: None,
                        probe_passed: Some(false),
                        transient_notes: BTreeMap::new(),
                        details,
                    },
                };
            }
        };

        let mut hasher = Sha256::new();
        hasher.update(&raw_bytes);
        let digest = hex::encode(hasher.finalize());
        let unit_text = String::from_utf8_lossy(&raw_bytes);

        // Check companion socket unit for socket-activated services (A03 / B01 / K15)
        let stem = unit_name
            .strip_suffix(".service")
            .or_else(|| unit_name.strip_suffix(".socket"))
            .or_else(|| unit_name.strip_suffix(".timer"))
            .unwrap_or(unit_name);
        let companion_socket_name = format!("{stem}.socket");
        let has_companion_socket = if unit_name.ends_with(".service") {
            match resolved_scope {
                ExecutionScope::System => {
                    Self::system_unit_candidates(paths, &companion_socket_name)
                        .into_iter()
                        .any(|p| p.is_file())
                }
                ExecutionScope::User => resolved_user
                    .as_deref()
                    .map(|u| {
                        Self::user_unit_candidates(paths, u, &companion_socket_name)
                            .into_iter()
                            .any(|p| p.is_file())
                    })
                    .unwrap_or(false),
            }
        } else {
            unit_name.ends_with(".socket")
        };

        let triggers_unit = if unit_name.ends_with(".timer") {
            unit_text
                .lines()
                .find_map(|l| l.trim().strip_prefix("Unit=").map(|s| s.trim().to_string()))
                .or_else(|| Some(format!("{stem}.service")))
        } else {
            None
        };

        // Determine enablement / active state via systemd state markers or live `systemctl show`
        let mut active_state = "active".to_string();
        let mut sub_state = Some("running".to_string());
        let mut pid: Option<u32> = None;
        let mut started_at: Option<String> = None;
        let mut details = BTreeMap::new();
        details.insert(
            "scope".to_string(),
            format!("{resolved_scope:?}").to_lowercase(),
        );
        if let Some(u) = &resolved_user {
            details.insert("service_user".to_string(), u.clone());
        }

        // Check explicit file-based synthetic state override (`<root>/run/keel-sim/systemd/<unit>.state`)
        // or live `systemctl show` when `paths.root == "/"` and `live_systemctl == true`.
        let sim_state_file = paths
            .root
            .join("run/keel-sim/systemd")
            .join(format!("{unit_name}.state"));
        if let Ok(sim_raw) = fs::read_to_string(&sim_state_file) {
            for line in sim_raw.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    match k.trim() {
                        "ActiveState" => active_state = v.trim().to_string(),
                        "SubState" => sub_state = Some(v.trim().to_string()),
                        "MainPID" => pid = v.trim().parse().ok().filter(|p| *p > 0),
                        "ActiveEnterTimestamp" => started_at = Some(v.trim().to_string()),
                        "UnitFileState" => {
                            details.insert("unit_file_state".to_string(), v.trim().to_string());
                        }
                        _ => {}
                    }
                }
            }
        } else if live_systemctl && paths.root == Path::new("/") {
            let mut sys_args = Vec::new();
            if resolved_scope == ExecutionScope::User {
                sys_args.push("--user".to_string());
            }
            sys_args.extend([
                "show".to_string(),
                unit_name.to_string(),
                "--property=ActiveState,SubState,MainPID,ActiveEnterTimestamp,UnitFileState"
                    .to_string(),
            ]);
            let spec_opt = if let (ExecutionScope::User, Some(u)) =
                (resolved_scope, resolved_user.as_deref())
            {
                if let Some(uid) = lookup_unix_uid(u) {
                    let bus_path = PathBuf::from(format!("/run/user/{uid}/bus"));
                    if !bus_path.exists() {
                        // Never wake up an inactive user session bus during read-only observation!
                        None
                    } else if crate::bundle_restore::is_process_euid_root()
                        && uid != 0
                        && Path::new("/usr/sbin/runuser").is_file()
                    {
                        let mut ru_args = vec![
                            "-u".to_string(),
                            u.to_string(),
                            "--".to_string(),
                            "/usr/bin/systemctl".to_string(),
                        ];
                        ru_args.extend(sys_args);
                        let mut s = BoundedCommandSpec::new("/usr/sbin/runuser", ru_args, "/");
                        s.extra_env
                            .insert("XDG_RUNTIME_DIR".to_string(), format!("/run/user/{uid}"));
                        s.extra_env.insert(
                            "DBUS_SESSION_BUS_ADDRESS".to_string(),
                            format!("unix:path=/run/user/{uid}/bus"),
                        );
                        Some(s)
                    } else {
                        let mut s = BoundedCommandSpec::new("/usr/bin/systemctl", sys_args, "/");
                        s.extra_env
                            .insert("XDG_RUNTIME_DIR".to_string(), format!("/run/user/{uid}"));
                        s.extra_env.insert(
                            "DBUS_SESSION_BUS_ADDRESS".to_string(),
                            format!("unix:path=/run/user/{uid}/bus"),
                        );
                        Some(s)
                    }
                } else {
                    None
                }
            } else {
                Some(BoundedCommandSpec::new("/usr/bin/systemctl", sys_args, "/"))
            };
            if let Some(spec) = spec_opt
                && let Ok(out) = run_bounded_command(&spec, redactor)
            {
                if out.timed_out {
                    details.insert("reason".to_string(), "systemd_timeout".to_string());
                    return SystemdUnitInspection {
                        unit_name: unit_name.to_string(),
                        resolved_scope: Some(resolved_scope),
                        service_user: resolved_user,
                        unit_file_path: Some(unit_path.display().to_string()),
                        socket_activated: has_companion_socket,
                        triggers_unit,
                        observation: Observation {
                            target_id: unit_name.to_string(),
                            kind,
                            state: ObservationState::Unavailable,
                            observed_at_utc: Utc::now(),
                            invariant_digest: Some(digest),
                            uid_gid_mode: None,
                            active_state: None,
                            sub_state: None,
                            pid: None,
                            started_at: None,
                            probe_passed: Some(false),
                            transient_notes: BTreeMap::new(),
                            details,
                        },
                    };
                }
                for line in out.stdout.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        match k.trim() {
                            "ActiveState" => active_state = v.trim().to_string(),
                            "SubState" => sub_state = Some(v.trim().to_string()),
                            "MainPID" => pid = v.trim().parse().ok().filter(|p| *p > 0),
                            "ActiveEnterTimestamp" => {
                                if !v.trim().is_empty() {
                                    started_at = Some(v.trim().to_string());
                                }
                            }
                            "UnitFileState" => {
                                details.insert("unit_file_state".to_string(), v.trim().to_string());
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        // Socket activation rule (A03 / B01 / K15): if service is `inactive` while its companion `.socket` is active/listening,
        // treat as valid `socket-waiting` state and NEVER auto-start the service!
        let mut socket_listening = false;
        if unit_name.ends_with(".service") && active_state == "inactive" && has_companion_socket {
            let sock_insp = Self::observe_unit(
                paths,
                &companion_socket_name,
                Some(resolved_scope),
                resolved_user.as_deref(),
                live_systemctl,
                redactor,
            );
            if sock_insp.observation.active_state.as_deref() == Some("active") {
                socket_listening = true;
                active_state = "socket-waiting".to_string();
                details.insert(
                    "activation_policy".to_string(),
                    format!("deferred_via_{companion_socket_name}"),
                );
            }
        }

        let probe_passed = active_state == "active" || socket_listening;

        SystemdUnitInspection {
            unit_name: unit_name.to_string(),
            resolved_scope: Some(resolved_scope),
            service_user: resolved_user,
            unit_file_path: Some(unit_path.display().to_string()),
            socket_activated: has_companion_socket,
            triggers_unit,
            observation: Observation {
                target_id: unit_name.to_string(),
                kind,
                state: ObservationState::Present,
                observed_at_utc: Utc::now(),
                invariant_digest: Some(digest),
                uid_gid_mode: get_file_mode(&unit_path),
                active_state: Some(active_state),
                sub_state,
                pid,
                started_at,
                probe_passed: Some(probe_passed),
                transient_notes: BTreeMap::new(),
                details,
            },
        }
    }
}

fn lookup_unix_uid(username: &str) -> Option<u32> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let mut parts = line.split(':');
        let name = parts.next()?;
        let _pw = parts.next()?;
        let uid_str = parts.next()?;
        if name == username {
            return uid_str.parse().ok();
        }
    }
    None
}

// ============================================================================
// 2. Docker Compose Driver (K10, K16, K19)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComposeProjectSpec {
    pub project_name: String,
    pub working_dir: PathBuf,
    pub compose_files: Vec<PathBuf>,
    pub profiles: Vec<String>,
    pub env_file_ref: Option<PathBuf>,
    pub component_digests: BTreeMap<String, String>,
}

impl ComposeProjectSpec {
    /// Builds deterministic `docker compose` CLI arguments preserving exact project name,
    /// working directory, file order, profiles, and env-file reference without inline secrets (K16).
    pub fn base_compose_args(&self) -> Vec<String> {
        let mut args = vec![
            "compose".to_string(),
            "--project-name".to_string(),
            self.project_name.clone(),
            "--project-directory".to_string(),
            self.working_dir.display().to_string(),
        ];
        for f in &self.compose_files {
            args.push("-f".to_string());
            args.push(f.display().to_string());
        }
        for prof in &self.profiles {
            args.push("--profile".to_string());
            args.push(prof.clone());
        }
        if let Some(env_f) = &self.env_file_ref {
            args.push("--env-file".to_string());
            args.push(env_f.display().to_string());
        }
        args
    }

    pub fn single_component_update_args(&self, component_service: &str) -> Vec<String> {
        let mut args = self.base_compose_args();
        args.extend([
            "up".to_string(),
            "-d".to_string(),
            "--no-deps".to_string(),
            component_service.to_string(),
        ]);
        args
    }
}

pub struct ComposeDriver;

impl ComposeDriver {
    /// Observes a Compose project, accurately distinguishing missing compose files, zero running instances,
    /// Docker daemon failure, permission denied, and duplicate project names (K10, K16).
    pub fn observe_project(
        spec: &ComposeProjectSpec,
        live_docker: bool,
        known_project_dirs: &BTreeMap<String, BTreeSet<PathBuf>>,
        redactor: &SecretRedactor,
    ) -> Observation {
        // 1. Check duplicate project name across distinct working directories (K10 / A04)
        if let Some(dirs) = known_project_dirs.get(&spec.project_name)
            && dirs.len() > 1
        {
            let mut details = BTreeMap::new();
            details.insert("reason".to_string(), "duplicate_identity".to_string());
            details.insert(
                "message".to_string(),
                format!(
                    "multiple directories claim compose project `{}`",
                    spec.project_name
                ),
            );
            return Self::non_healthy(&spec.project_name, ObservationState::Ambiguous, details);
        }

        // 2. Check all ordered compose files exist and are readable
        if spec.compose_files.is_empty() {
            let mut details = BTreeMap::new();
            details.insert("reason".to_string(), "missing_file".to_string());
            return Self::non_healthy(&spec.project_name, ObservationState::Missing, details);
        }

        let mut hasher = Sha256::new();
        hasher.update(spec.project_name.as_bytes());
        for f in &spec.compose_files {
            match fs::read(f) {
                Ok(bytes) => {
                    hasher.update(f.to_string_lossy().as_bytes());
                    hasher.update(&bytes);
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    let mut details = BTreeMap::new();
                    details.insert("reason".to_string(), "permission_denied".to_string());
                    return Self::non_healthy(
                        &spec.project_name,
                        ObservationState::Unauthorized,
                        details,
                    );
                }
                Err(_) => {
                    let mut details = BTreeMap::new();
                    details.insert("reason".to_string(), "missing_file".to_string());
                    return Self::non_healthy(
                        &spec.project_name,
                        ObservationState::Missing,
                        details,
                    );
                }
            }
        }
        let config_digest = hex::encode(hasher.finalize());

        if !live_docker {
            let mut details = BTreeMap::new();
            details.insert("compose_project".to_string(), spec.project_name.clone());
            return Observation {
                target_id: spec.project_name.clone(),
                kind: ResourceKind::ComposeProject,
                state: ObservationState::Present,
                observed_at_utc: Utc::now(),
                invariant_digest: Some(config_digest),
                uid_gid_mode: get_file_mode(&spec.compose_files[0]),
                active_state: Some("active".to_string()),
                sub_state: Some("running".to_string()),
                pid: None,
                started_at: None,
                probe_passed: Some(true),
                transient_notes: BTreeMap::new(),
                details,
            };
        }

        // 3. Live Docker query (`docker compose ... ps -q`)
        let mut args = spec.base_compose_args();
        args.extend(["ps".to_string(), "-q".to_string()]);
        let cmd_spec = BoundedCommandSpec::new("/usr/bin/docker", args, &spec.working_dir);
        match run_bounded_command(&cmd_spec, redactor) {
            Err(err_msg) => {
                let mut details = BTreeMap::new();
                details.insert("reason".to_string(), "docker_query_failed".to_string());
                details.insert("error".to_string(), err_msg);
                Self::non_healthy(&spec.project_name, ObservationState::Unavailable, details)
            }
            Ok(out) => {
                if out.timed_out || out.exit_code != Some(0) {
                    let lower_err = out.stderr.to_ascii_lowercase();
                    let (state, reason) = if lower_err.contains("permission denied") {
                        (ObservationState::Unauthorized, "permission_denied")
                    } else {
                        (ObservationState::Unavailable, "docker_query_failed")
                    };
                    let mut details = BTreeMap::new();
                    details.insert("reason".to_string(), reason.to_string());
                    details.insert("stderr".to_string(), out.stderr);
                    return Self::non_healthy(&spec.project_name, state, details);
                }

                let container_ids: Vec<&str> = out
                    .stdout
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .collect();
                if container_ids.is_empty() {
                    let mut details = BTreeMap::new();
                    details.insert("reason".to_string(), "no_instance".to_string());
                    return Self::non_healthy(
                        &spec.project_name,
                        ObservationState::Missing,
                        details,
                    );
                }

                let mut details = BTreeMap::new();
                details.insert("compose_project".to_string(), spec.project_name.clone());
                details.insert("containers".to_string(), container_ids.join(","));
                Observation {
                    target_id: spec.project_name.clone(),
                    kind: ResourceKind::ComposeProject,
                    state: ObservationState::Present,
                    observed_at_utc: Utc::now(),
                    invariant_digest: Some(config_digest),
                    uid_gid_mode: get_file_mode(&spec.compose_files[0]),
                    active_state: Some("active".to_string()),
                    sub_state: Some("running".to_string()),
                    pid: None,
                    started_at: None,
                    probe_passed: Some(true),
                    transient_notes: BTreeMap::new(),
                    details,
                }
            }
        }
    }

    fn non_healthy(
        target: &str,
        state: ObservationState,
        details: BTreeMap<String, String>,
    ) -> Observation {
        Observation {
            target_id: target.to_string(),
            kind: ResourceKind::ComposeProject,
            state,
            observed_at_utc: Utc::now(),
            invariant_digest: None,
            uid_gid_mode: None,
            active_state: None,
            sub_state: None,
            pid: None,
            started_at: None,
            probe_passed: Some(false),
            transient_notes: BTreeMap::new(),
            details,
        }
    }
}

// ============================================================================
// 3. APT / dpkg Driver (K17)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AptSimulationReport {
    pub package: String,
    pub architecture: String,
    pub installed_version: Option<String>,
    pub candidate_version: Option<String>,
    pub available_versions: Vec<String>,
    pub origins: Vec<String>,
    pub unplanned_removals: Vec<String>,
    pub rollback_package_available: bool,
    pub automatic_rollback_promised: bool,
}

pub struct AptDriver;

impl AptDriver {
    /// Analyzes `apt-cache policy` and `apt-get -s` dry-run output to verify origins, architecture,
    /// available versions, unplanned removals, and whether the incumbent package remains available for downgrade (K17).
    pub fn analyze_policy_and_simulation(
        package: &str,
        architecture: &str,
        target_version: &str,
        policy_stdout: &str,
        sim_stdout: &str,
        allowed_removals: &[String],
    ) -> Result<AptSimulationReport, CoreError> {
        let mut installed_version: Option<String> = None;
        let mut candidate_version: Option<String> = None;
        let mut available_versions = Vec::new();
        let mut origins = Vec::new();
        let mut in_version_table = false;

        for line in policy_stdout.lines() {
            let trimmed = line.trim();
            if let Some(inst) = trimmed.strip_prefix("Installed:") {
                let v = inst.trim();
                if v != "(none)" && !v.is_empty() {
                    installed_version = Some(v.to_string());
                }
            } else if let Some(cand) = trimmed.strip_prefix("Candidate:") {
                let v = cand.trim();
                if v != "(none)" && !v.is_empty() {
                    candidate_version = Some(v.to_string());
                }
            } else if trimmed.starts_with("Version table:") {
                in_version_table = true;
            } else if in_version_table {
                let clean = trimmed.trim_start_matches("***").trim();
                let parts: Vec<&str> = clean.split_whitespace().collect();
                if parts.len() == 2 && parts[1].chars().all(|c| c.is_ascii_digit()) {
                    // Version line e.g. `1.1.0 500`
                    let ver = parts[0].to_string();
                    if !available_versions.contains(&ver) {
                        available_versions.push(ver);
                    }
                } else if parts.len() >= 2
                    && parts[0].chars().all(|c| c.is_ascii_digit())
                    && parts[1] != "/var/lib/dpkg/status"
                {
                    let origin = parts[1..].join(" ");
                    if !origins.contains(&origin) {
                        origins.push(origin);
                    }
                }
            }
        }

        if !available_versions.iter().any(|v| v == target_version) {
            return Err(CoreError::Validation(format!(
                "APT target version `{target_version}` for `{package}` is not available in configured sources"
            )));
        }

        let mut unplanned_removals = Vec::new();
        for line in sim_stdout.lines() {
            let trimmed = line.trim();
            if let Some(rem) = trimmed.strip_prefix("Remv ") {
                let pkg_name = rem.split_whitespace().next().unwrap_or("").to_string();
                if !pkg_name.is_empty() && !allowed_removals.contains(&pkg_name) {
                    unplanned_removals.push(pkg_name);
                }
            }
        }

        // Old version must still be fetchable from an actual APT repository (not just `/var/lib/dpkg/status`)
        // to promise automatic downgrade rollback!
        let rollback_package_available = match &installed_version {
            None => true,
            Some(old_ver) => {
                // Check that `old_ver` appears in `policy_stdout` backed by a non-status repo line
                Self::version_has_repo_source(policy_stdout, old_ver)
            }
        };

        let automatic_rollback_promised =
            unplanned_removals.is_empty() && rollback_package_available;

        Ok(AptSimulationReport {
            package: package.to_string(),
            architecture: architecture.to_string(),
            installed_version,
            candidate_version,
            available_versions,
            origins,
            unplanned_removals,
            rollback_package_available,
            automatic_rollback_promised,
        })
    }

    pub fn verify_rollback_promise(report: &AptSimulationReport) -> Result<(), CoreError> {
        if !report.unplanned_removals.is_empty() {
            return Err(CoreError::Conflict(format!(
                "APT preflight rejected automatic rollback promise: unplanned package removal(s) detected: {}",
                report.unplanned_removals.join(", ")
            )));
        }
        if !report.rollback_package_available {
            return Err(CoreError::Conflict(format!(
                "APT preflight rejected automatic rollback promise: incumbent version `{:?}` for `{}` is unavailable in package sources",
                report.installed_version, report.package
            )));
        }
        Ok(())
    }

    fn version_has_repo_source(policy_stdout: &str, target_ver: &str) -> bool {
        let mut inside_target = false;
        for line in policy_stdout.lines() {
            let trimmed = line.trim().trim_start_matches("***").trim();
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() == 2 && parts[1].chars().all(|c| c.is_ascii_digit()) {
                inside_target = parts[0] == target_ver;
                continue;
            }
            if inside_target
                && parts.len() >= 2
                && parts[0].chars().all(|c| c.is_ascii_digit())
                && parts[1] != "/var/lib/dpkg/status"
            {
                return true;
            }
        }
        false
    }
}

// ============================================================================
// 4. Nginx Shared Ingress Driver (K18)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NginxSiteRelation {
    pub site_file: String,
    pub canonical_file: String,
    pub enabled_via_symlink: bool,
    pub server_names: Vec<String>,
    pub shared_includes: Vec<String>,
    pub certificate_paths: Vec<String>,
    pub certificate_sha256: BTreeMap<String, String>,
    pub upstreams: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NginxTopologyReport {
    pub main_config: String,
    pub main_includes: Vec<String>,
    pub sites: Vec<NginxSiteRelation>,
    pub shared_include_consumers: BTreeMap<String, Vec<String>>,
}

pub struct NginxDriver;

impl NginxDriver {
    /// Inspects `/etc/nginx` main configuration, `sites-enabled` symlinks, shared `include` files,
    /// and TLS certificate SHA-256 fingerprints without touching TLS keys or reloading Nginx (K18).
    pub fn inspect_topology(paths: &HostPaths) -> Result<NginxTopologyReport, CoreError> {
        let nginx_dir = paths.root.join("etc/nginx");
        let main_conf = nginx_dir.join("nginx.conf");
        if !main_conf.is_file() {
            return Err(CoreError::Validation(format!(
                "nginx.conf not found at `{}`",
                main_conf.display()
            )));
        }
        let main_raw = fs::read_to_string(&main_conf)
            .map_err(|e| CoreError::Io(format!("failed reading nginx.conf: {e}")))?;

        let mut main_includes = Vec::new();
        for line in main_raw.lines() {
            let trimmed = Self::strip_nginx_comment(line).trim();
            if let Some(inc) = trimmed.strip_prefix("include ") {
                main_includes.push(inc.trim_end_matches(';').trim().to_string());
            }
        }

        let mut sites = Vec::new();
        let mut shared_include_consumers: BTreeMap<String, Vec<String>> = BTreeMap::new();

        let sites_enabled = nginx_dir.join("sites-enabled");
        if let Ok(entries) = fs::read_dir(&sites_enabled) {
            for entry in entries.flatten() {
                let p = entry.path();
                let meta = match fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                let enabled_via_symlink = meta.file_type().is_symlink();
                let canonical = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                let Ok(raw) = fs::read_to_string(&canonical) else {
                    continue;
                };

                let mut server_names = Vec::new();
                let mut shared_includes = Vec::new();
                let mut certificate_paths = Vec::new();
                let mut certificate_sha256 = BTreeMap::new();
                let mut upstreams = Vec::new();

                for line in raw.lines() {
                    let clean = Self::strip_nginx_comment(line).trim();
                    if let Some(sn) = clean.strip_prefix("server_name ") {
                        for host in sn.trim_end_matches(';').split_whitespace() {
                            server_names.push(host.to_string());
                        }
                    } else if let Some(inc) = clean.strip_prefix("include ") {
                        let inc_path = inc.trim_end_matches(';').trim().to_string();
                        shared_includes.push(inc_path.clone());
                        shared_include_consumers.entry(inc_path).or_default().push(
                            p.file_name()
                                .unwrap_or_default()
                                .to_string_lossy()
                                .to_string(),
                        );
                    } else if let Some(cert) = clean.strip_prefix("ssl_certificate ") {
                        // Deliberately matches `ssl_certificate ` (with trailing space), NEVER `ssl_certificate_key`!
                        let cert_path_str = cert.trim_end_matches(';').trim().to_string();
                        let resolved_cert = paths.root.join(cert_path_str.trim_start_matches('/'));
                        if let Ok(cert_bytes) = fs::read(&resolved_cert) {
                            let mut h = Sha256::new();
                            h.update(&cert_bytes);
                            certificate_sha256
                                .insert(cert_path_str.clone(), hex::encode(h.finalize()));
                        }
                        certificate_paths.push(cert_path_str);
                    } else if let Some(pp) = clean.strip_prefix("proxy_pass ") {
                        upstreams.push(pp.trim_end_matches(';').trim().to_string());
                    }
                }

                sites.push(NginxSiteRelation {
                    site_file: p.display().to_string(),
                    canonical_file: canonical.display().to_string(),
                    enabled_via_symlink,
                    server_names,
                    shared_includes,
                    certificate_paths,
                    certificate_sha256,
                    upstreams,
                });
            }
        }
        sites.sort_by(|a, b| a.site_file.cmp(&b.site_file));

        Ok(NginxTopologyReport {
            main_config: main_conf.display().to_string(),
            main_includes,
            sites,
            shared_include_consumers,
        })
    }

    /// Validates Nginx configuration via `nginx -t` BEFORE attempting reload.
    /// If validation fails, reload is strictly skipped so active traffic is never broken (K18).
    pub fn validate_before_reload(
        nginx_conf_path: &Path,
        redactor: &SecretRedactor,
    ) -> Result<(), CoreError> {
        let spec = BoundedCommandSpec::new(
            "/usr/sbin/nginx",
            vec![
                "-t".to_string(),
                "-c".to_string(),
                nginx_conf_path.display().to_string(),
            ],
            "/",
        );
        let out = run_bounded_command(&spec, redactor)
            .map_err(|e| CoreError::Validation(format!("nginx -t execution failed: {e}")))?;
        if out.timed_out || out.exit_code != Some(0) {
            return Err(CoreError::Validation(format!(
                "nginx configuration test (`nginx -t`) failed; refusing reload: {}",
                out.stderr.trim()
            )));
        }
        Ok(())
    }

    fn strip_nginx_comment(line: &str) -> &str {
        line.split('#').next().unwrap_or(line)
    }
}

// ============================================================================
// 5. Business Health Probe Runner (K19, K22)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeOutcome {
    pub probe_id: String,
    pub passed: bool,
    pub detail: String,
}

pub struct ProbeRunner;

impl ProbeRunner {
    pub fn evaluate_probe(
        paths: &HostPaths,
        probe: &HealthProbeSpec,
        live_systemctl: bool,
        redactor: &SecretRedactor,
    ) -> ProbeOutcome {
        let timeout = Duration::from_secs(probe.timeout_secs.clamp(1, 30));
        match probe.kind {
            HealthProbeKind::Http => {
                let client = match reqwest::blocking::Client::builder()
                    .timeout(timeout)
                    .build()
                {
                    Ok(c) => c,
                    Err(e) => {
                        return ProbeOutcome {
                            probe_id: probe.id.clone(),
                            passed: false,
                            detail: redactor.redact_str(&format!("http client init error: {e}")),
                        };
                    }
                };
                match client.get(&probe.target).send() {
                    Ok(resp) => {
                        let code = resp.status().as_u16();
                        let expected = probe.expected_status.unwrap_or(200);
                        let passed = code == expected;
                        ProbeOutcome {
                            probe_id: probe.id.clone(),
                            passed,
                            detail: format!("HTTP status {code} (expected {expected})"),
                        }
                    }
                    Err(e) => ProbeOutcome {
                        probe_id: probe.id.clone(),
                        passed: false,
                        detail: redactor.redact_str(&format!("HTTP probe failed: {e}")),
                    },
                }
            }
            HealthProbeKind::Tcp => {
                let addr_res: Result<SocketAddr, _> = probe.target.parse();
                match addr_res {
                    Ok(addr) => match TcpStream::connect_timeout(&addr, timeout) {
                        Ok(_) => ProbeOutcome {
                            probe_id: probe.id.clone(),
                            passed: true,
                            detail: format!("TCP connected to {addr}"),
                        },
                        Err(e) => ProbeOutcome {
                            probe_id: probe.id.clone(),
                            passed: false,
                            detail: format!("TCP connect failed: {e}"),
                        },
                    },
                    Err(e) => ProbeOutcome {
                        probe_id: probe.id.clone(),
                        passed: false,
                        detail: format!("invalid TCP socket address `{}`: {e}", probe.target),
                    },
                }
            }
            HealthProbeKind::SystemdUnit => {
                let insp = SystemdDriver::observe_unit(
                    paths,
                    &probe.target,
                    Some(ExecutionScope::System),
                    None,
                    live_systemctl,
                    redactor,
                );
                let passed = insp.observation.is_healthy();
                ProbeOutcome {
                    probe_id: probe.id.clone(),
                    passed,
                    detail: format!(
                        "unit `{}` state={:?} active={:?}",
                        probe.target, insp.observation.state, insp.observation.active_state
                    ),
                }
            }
            HealthProbeKind::FileExists => {
                let full = paths.root.join(probe.target.trim_start_matches('/'));
                let passed = full.exists();
                ProbeOutcome {
                    probe_id: probe.id.clone(),
                    passed,
                    detail: format!("file `{}` exists={passed}", full.display()),
                }
            }
        }
    }
}

#[cfg(unix)]
fn get_file_mode(p: &Path) -> Option<(u32, u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(p)
        .ok()
        .map(|m| (m.uid(), m.gid(), m.mode() & 0o7777))
}

#[cfg(not(unix))]
fn get_file_mode(_p: &Path) -> Option<(u32, u32, u32)> {
    Some((0, 0, 0o644))
}
