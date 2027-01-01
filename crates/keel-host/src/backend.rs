use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use chrono::Utc;
use keel_core::{
    Capability, DriverKind, Observation, ObservationState, RecipeManifest, ResourceKind,
};
use sha2::{Digest, Sha256};

use crate::HostPaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FaultPoint {
    BeforePhase2Commit,
    DiskFullOnExport,
    BeforeExternalEffect(usize),
    AfterExternalEffect(usize),
    PostSwitchProbeFail,
}

#[derive(Debug, Clone)]
pub struct DetectedHostInfo {
    pub default_host_id: String,
    pub hostname: String,
    pub os_id: String,
    pub os_version: String,
    pub arch: String,
    pub supported_capabilities: Vec<Capability>,
}

impl DetectedHostInfo {
    pub fn full_capabilities() -> Vec<Capability> {
        vec![
            Capability::Inspect,
            Capability::PlanAdopt,
            Capability::PlanMutate,
            Capability::ApplyAdopt,
            Capability::ApplyUpgrade,
            Capability::ApplyInstall,
            Capability::ApplyRestore,
            Capability::ManageLifecycle,
            Capability::Detach,
            Capability::Uninstall,
            Capability::PurgeData,
            Capability::FleetDispatch,
        ]
    }
}

pub trait HostBackend {
    fn detect_host(&self, paths: &HostPaths) -> DetectedHostInfo;
    fn probe_optional_binaries(&self) -> BTreeMap<String, bool>;
    fn detect_external_writers(&self, paths: &HostPaths) -> Vec<String>;
    fn observe_all(&self, paths: &HostPaths) -> Vec<Observation>;
    fn observe_recipe_instance(
        &self,
        paths: &HostPaths,
        instance_id: &str,
        recipe: &RecipeManifest,
        current: &[Observation],
    ) -> Observation;
    fn should_inject_fault(&self, point: FaultPoint) -> bool;
}

/// Real Linux / Ubuntu 24.04 host observer and bounded subprocess driver.
/// Gracefully disables optional capabilities when `docker`, `nginx`, or `systemctl` are absent (K28).
#[derive(Debug, Clone, Default)]
pub struct LinuxHostBackend;

impl LinuxHostBackend {
    pub fn new() -> Self {
        Self
    }

    fn binary_exists(bin: &str) -> bool {
        for dir in ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"] {
            let p = Path::new(dir).join(bin);
            if p.is_file() {
                return true;
            }
        }
        Command::new(bin)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn read_os_release(paths: &HostPaths) -> (String, String) {
        let candidate = paths.root.join("etc/os-release");
        let path = if candidate.is_file() {
            candidate
        } else {
            Path::new("/etc/os-release").to_path_buf()
        };
        let mut id = std::env::consts::OS.to_string();
        let mut ver = "unknown".to_string();
        if let Ok(raw) = fs::read_to_string(path) {
            for line in raw.lines() {
                if let Some(v) = line.strip_prefix("ID=") {
                    id = v.trim_matches('"').to_string();
                } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
                    ver = v.trim_matches('"').to_string();
                }
            }
        }
        (id, ver)
    }

    fn check_env_fault(point: FaultPoint) -> bool {
        let Ok(val) = std::env::var("KEEL_FAULT_INJECT") else {
            return false;
        };
        matches!(
            (val.as_str(), point),
            ("before_phase2_commit", FaultPoint::BeforePhase2Commit)
                | ("disk_full_on_export", FaultPoint::DiskFullOnExport)
                | ("post_switch_probe_fail", FaultPoint::PostSwitchProbeFail)
        )
    }
}

impl HostBackend for LinuxHostBackend {
    fn detect_host(&self, paths: &HostPaths) -> DetectedHostInfo {
        let (os_id, os_version) = Self::read_os_release(paths);
        let hostname = fs::read_to_string(paths.root.join("etc/hostname"))
            .or_else(|_| fs::read_to_string("/etc/hostname"))
            .map(|s| s.trim().to_string())
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("HOSTNAME").ok())
            .unwrap_or_else(|| "localhost".to_string());

        let machine_id = fs::read_to_string(paths.root.join("etc/machine-id"))
            .or_else(|_| fs::read_to_string("/etc/machine-id"))
            .map(|s| s.trim().to_string())
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("host-{hostname}"));

        let short_id = &machine_id[..machine_id.len().min(16)];
        DetectedHostInfo {
            default_host_id: format!("keel-{short_id}"),
            hostname,
            os_id,
            os_version,
            arch: std::env::consts::ARCH.to_string(),
            supported_capabilities: DetectedHostInfo::full_capabilities(),
        }
    }

    fn probe_optional_binaries(&self) -> BTreeMap<String, bool> {
        let mut map = BTreeMap::new();
        map.insert("systemctl".to_string(), Self::binary_exists("systemctl"));
        map.insert("docker".to_string(), Self::binary_exists("docker"));
        map.insert("apt-get".to_string(), Self::binary_exists("apt-get"));
        map.insert("nginx".to_string(), Self::binary_exists("nginx"));
        map.insert("ssh".to_string(), Self::binary_exists("ssh"));
        map
    }

    fn detect_external_writers(&self, paths: &HostPaths) -> Vec<String> {
        let mut writers = Vec::new();
        let legacy_lock = paths.root.join("var/lock/legacy-infra-writer.lock");
        if legacy_lock.exists() {
            writers.push(legacy_lock.display().to_string());
        }
        writers
    }

    fn observe_all(&self, paths: &HostPaths) -> Vec<Observation> {
        let mut out = Vec::new();
        let systemd_dir = paths.root.join("etc/systemd/system");
        if let Ok(entries) = fs::read_dir(&systemd_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file()
                    && p.extension()
                        .and_then(|s| s.to_str())
                        .map(|ext| matches!(ext, "service" | "socket" | "timer"))
                        .unwrap_or(false)
                {
                    let name = p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("unit")
                        .to_string();
                    let bytes = fs::read(&p).unwrap_or_default();
                    let mut h = Sha256::new();
                    h.update(&bytes);
                    let digest = hex::encode(h.finalize());
                    let kind = if name.ends_with(".socket") {
                        ResourceKind::SystemdSocket
                    } else if name.ends_with(".timer") {
                        ResourceKind::SystemdTimer
                    } else {
                        ResourceKind::SystemdUnit
                    };
                    out.push(Observation {
                        target_id: name,
                        kind,
                        state: ObservationState::Present,
                        observed_at_utc: Utc::now(),
                        invariant_digest: Some(digest),
                        uid_gid_mode: file_uid_gid_mode(&p),
                        active_state: Some("present".to_string()),
                        sub_state: None,
                        pid: None,
                        started_at: None,
                        probe_passed: Some(true),
                        transient_notes: BTreeMap::new(),
                        details: BTreeMap::new(),
                    });
                }
            }
        }
        out.sort_by(|a, b| a.target_id.cmp(&b.target_id));
        out
    }

    fn observe_recipe_instance(
        &self,
        paths: &HostPaths,
        instance_id: &str,
        recipe: &RecipeManifest,
        current: &[Observation],
    ) -> Observation {
        if let Some(existing) = current.iter().find(|o| o.target_id == instance_id) {
            return existing.clone();
        }
        // Check declared files inside `paths.root`
        if !recipe.files.is_empty() {
            let mut hasher = Sha256::new();
            for f in &recipe.files {
                let rel = f.target_path.trim_start_matches('/');
                let full = paths.root.join(rel);
                match fs::read(&full) {
                    Ok(bytes) => {
                        hasher.update(&bytes);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        return Observation {
                            target_id: instance_id.to_string(),
                            kind: driver_to_resource_kind(recipe.driver),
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
                            details: BTreeMap::new(),
                        };
                    }
                    Err(_) => {
                        return Observation {
                            target_id: instance_id.to_string(),
                            kind: driver_to_resource_kind(recipe.driver),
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
                            details: BTreeMap::new(),
                        };
                    }
                }
            }
            return Observation {
                target_id: instance_id.to_string(),
                kind: driver_to_resource_kind(recipe.driver),
                state: ObservationState::Present,
                observed_at_utc: Utc::now(),
                invariant_digest: Some(hex::encode(hasher.finalize())),
                uid_gid_mode: None,
                active_state: Some("active".to_string()),
                sub_state: None,
                pid: None,
                started_at: None,
                probe_passed: Some(true),
                transient_notes: BTreeMap::new(),
                details: BTreeMap::new(),
            };
        }

        Observation {
            target_id: instance_id.to_string(),
            kind: driver_to_resource_kind(recipe.driver),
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
            details: BTreeMap::new(),
        }
    }

    fn should_inject_fault(&self, point: FaultPoint) -> bool {
        Self::check_env_fault(point)
    }
}

fn driver_to_resource_kind(d: DriverKind) -> ResourceKind {
    match d {
        DriverKind::Systemd => ResourceKind::SystemdUnit,
        DriverKind::Compose => ResourceKind::ComposeProject,
        DriverKind::Apt => ResourceKind::AptPackage,
        DriverKind::Nginx => ResourceKind::NginxRoute,
    }
}

#[cfg(unix)]
fn file_uid_gid_mode(p: &Path) -> Option<(u32, u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(p)
        .ok()
        .map(|m| (m.uid(), m.gid(), m.mode() & 0o7777))
}

#[cfg(not(unix))]
fn file_uid_gid_mode(_p: &Path) -> Option<(u32, u32, u32)> {
    Some((0, 0, 0o644))
}

/// Deterministic synthetic backend for unit & fault-injection tests (explicitly distinct from real VM runs per K02).
#[derive(Debug, Clone)]
pub struct SyntheticHostBackend {
    pub host_info: DetectedHostInfo,
    pub observations: Vec<Observation>,
    pub optional_binaries: BTreeMap<String, bool>,
    pub external_writers: Vec<String>,
    pub injected_faults: BTreeSet<FaultPoint>,
}

impl Default for SyntheticHostBackend {
    fn default() -> Self {
        let mut optional_binaries = BTreeMap::new();
        optional_binaries.insert("systemctl".to_string(), true);
        optional_binaries.insert("docker".to_string(), true);
        optional_binaries.insert("apt-get".to_string(), true);
        optional_binaries.insert("nginx".to_string(), true);
        optional_binaries.insert("ssh".to_string(), true);

        Self {
            host_info: DetectedHostInfo {
                default_host_id: "synth-host-01".to_string(),
                hostname: "synth-ubuntu2404.example.invalid".to_string(),
                os_id: "ubuntu".to_string(),
                os_version: "24.04".to_string(),
                arch: "x86_64".to_string(),
                supported_capabilities: DetectedHostInfo::full_capabilities(),
            },
            observations: Vec::new(),
            optional_binaries,
            external_writers: Vec::new(),
            injected_faults: BTreeSet::new(),
        }
    }
}

impl HostBackend for SyntheticHostBackend {
    fn detect_host(&self, _paths: &HostPaths) -> DetectedHostInfo {
        self.host_info.clone()
    }

    fn probe_optional_binaries(&self) -> BTreeMap<String, bool> {
        self.optional_binaries.clone()
    }

    fn detect_external_writers(&self, _paths: &HostPaths) -> Vec<String> {
        self.external_writers.clone()
    }

    fn observe_all(&self, _paths: &HostPaths) -> Vec<Observation> {
        self.observations.clone()
    }

    fn observe_recipe_instance(
        &self,
        paths: &HostPaths,
        instance_id: &str,
        recipe: &RecipeManifest,
        current: &[Observation],
    ) -> Observation {
        if let Some(obs) = current.iter().find(|o| o.target_id == instance_id) {
            return obs.clone();
        }
        LinuxHostBackend.observe_recipe_instance(paths, instance_id, recipe, current)
    }

    fn should_inject_fault(&self, point: FaultPoint) -> bool {
        self.injected_faults.contains(&point)
    }
}
