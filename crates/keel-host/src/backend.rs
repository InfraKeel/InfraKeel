use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use keel_api::SecretRedactor;
use keel_core::{
    Capability, ClaimOrigin, DriverKind, ExecutionScope, HealthProbeKind, InstanceBinding,
    Observation, ObservationState, RecipeManifest, ResourceKind, resolve_instance_binding,
};
use sha2::{Digest, Sha256};

use crate::HostPaths;
use crate::drivers::{
    BoundedCommandSpec, ComposeDriver, ComposeProjectSpec, NginxDriver, ProbeRunner, SystemdDriver,
    run_bounded_command,
};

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
    fn observe_bound_instance(
        &self,
        paths: &HostPaths,
        binding: &InstanceBinding,
        current: &[Observation],
        redactor: &SecretRedactor,
    ) -> Observation {
        if let Some(existing) = current
            .iter()
            .find(|o| o.target_id == binding.instance_id && o.kind != ResourceKind::SystemdUnit)
        {
            return existing.clone();
        }
        observe_bound_instance_linux(paths, binding, current, redactor)
    }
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
        match (val.as_str(), point) {
            ("before_phase2_commit", FaultPoint::BeforePhase2Commit)
            | ("disk_full_on_export", FaultPoint::DiskFullOnExport)
            | ("post_switch_probe_fail", FaultPoint::PostSwitchProbeFail) => true,
            (s, FaultPoint::BeforeExternalEffect(i)) if s == format!("before_effect_{i}") => true,
            (s, FaultPoint::AfterExternalEffect(i)) if s == format!("after_effect_{i}") => true,
            _ => false,
        }
    }
}

pub fn is_live_host_root(paths: &HostPaths) -> bool {
    paths.root == Path::new("/")
}

pub fn should_run_live_probes(paths: &HostPaths) -> bool {
    is_live_host_root(paths) || std::env::var("KEEL_FORCE_LIVE_PROBES").ok().as_deref() == Some("1")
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
        for lock_rel in [
            "var/lock/legacy-infra-writer.lock",
            "run/legacy-infra-writer.lock",
            "etc/cron.d/legacy-infra-reconcile",
        ] {
            let p = paths.root.join(lock_rel);
            if p.exists() {
                writers.push(p.display().to_string());
            }
        }
        writers
    }

    fn observe_all(&self, paths: &HostPaths) -> Vec<Observation> {
        let mut out = Vec::new();
        let redactor = SecretRedactor::new();
        let live = is_live_host_root(paths);
        let mut seen_system_units = BTreeSet::new();

        // Scan /etc/systemd/system (and vendor dirs for non-live chroots; on live `/` limit to `/etc/systemd/system` + user dirs to keep `inspect` fast!)
        let sys_dirs: Vec<PathBuf> = if live {
            vec![paths.root.join("etc/systemd/system")]
        } else {
            vec![
                paths.root.join("etc/systemd/system"),
                paths.root.join("lib/systemd/system"),
                paths.root.join("usr/lib/systemd/system"),
            ]
        };

        for systemd_dir in sys_dirs {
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
                        if !seen_system_units.insert(name.clone()) {
                            continue;
                        }
                        let insp =
                            SystemdDriver::observe_unit(paths, &name, None, None, live, &redactor);
                        out.push(insp.observation);
                    }
                }
            }
        }

        // Also scan user-scope systemd units under `/home/*/.config/systemd/user`
        if let Ok(homes) = fs::read_dir(paths.root.join("home")) {
            for h in homes.flatten() {
                let user_name = h.file_name().to_string_lossy().to_string();
                let udir = h.path().join(".config/systemd/user");
                if let Ok(uentries) = fs::read_dir(&udir) {
                    for ue in uentries.flatten() {
                        let up = ue.path();
                        if up.is_file()
                            && up
                                .extension()
                                .and_then(|s| s.to_str())
                                .map(|ext| matches!(ext, "service" | "socket" | "timer"))
                                .unwrap_or(false)
                        {
                            let uname = up
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("unit")
                                .to_string();
                            // If a system unit of the same name was already observed without explicit scope,
                            // `SystemdDriver::observe_unit(..., None, ...)` already emitted `Ambiguous`.
                            if seen_system_units.contains(&uname) {
                                continue;
                            }
                            let insp = SystemdDriver::observe_unit(
                                paths,
                                &uname,
                                Some(ExecutionScope::User),
                                Some(&user_name),
                                live,
                                &redactor,
                            );
                            let mut obs = insp.observation;
                            obs.target_id = format!("user:{user_name}:{uname}");
                            out.push(obs);
                        }
                    }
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
        let redactor = SecretRedactor::new();
        // Build default binding when called directly without explicit recipe_dir
        let mut string_inputs = BTreeMap::new();
        let mut typed_params = BTreeMap::new();
        for (k, slot) in &recipe.inputs {
            if let Some(def) = &slot.default {
                string_inputs.insert(k.clone(), def.as_display_string());
                typed_params.insert(k.clone(), def.clone());
            }
        }
        let mut rendered_files = BTreeMap::new();
        for f in &recipe.files {
            if let Ok(tp) =
                keel_core::recipe::render_template_with_inputs(&f.target_path, &string_inputs)
            {
                rendered_files.insert(tp, (String::new(), f.shared_ingress_consumer));
            }
        }
        let mut rendered_components = Vec::new();
        let mut rendered_compose_projects: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for c in &recipe.components {
            let rref =
                keel_core::recipe::render_template_with_inputs(&c.runtime_ref, &string_inputs)
                    .unwrap_or_else(|_| c.runtime_ref.clone());
            if let Some(cp) = &c.compose_project {
                let rproj = keel_core::recipe::render_template_with_inputs(cp, &string_inputs)
                    .unwrap_or_else(|_| cp.clone());
                let entry = rendered_compose_projects.entry(rproj).or_default();
                for cf in &c.compose_files {
                    let rcf = keel_core::recipe::render_template_with_inputs(cf, &string_inputs)
                        .unwrap_or_else(|_| cf.clone());
                    if !entry.contains(&rcf) {
                        entry.push(rcf);
                    }
                }
            }
            rendered_components.push(keel_core::Component {
                component_id: c.id.clone(),
                driver: c.driver,
                runtime_ref: rref,
                scope: c.scope.or(Some(recipe.scope)),
                service_user: string_inputs.get("service_user").cloned(),
                version_pin: recipe.source.default_version.clone(),
                digest_pin: c
                    .image_digest
                    .clone()
                    .or_else(|| recipe.source.digest_pin.clone()),
                health_probes: Vec::new(),
            });
        }
        let mut rendered_probes = Vec::new();
        for p in &recipe.health_checks {
            if let Ok(rt) =
                keel_core::recipe::render_template_with_inputs(&p.target, &string_inputs)
            {
                rendered_probes.push(keel_core::HealthProbeSpec {
                    id: p.id.clone(),
                    kind: p.kind,
                    target: rt,
                    timeout_secs: p.timeout_secs,
                    expected_status: p.expected_status,
                });
            }
        }
        let fallback_binding = InstanceBinding {
            instance_id: instance_id.to_string(),
            recipe_id: recipe.id.clone(),
            recipe_version: recipe.version.clone(),
            recipe_spec_digest: recipe.spec_digest(),
            app_version: recipe
                .source
                .default_version
                .clone()
                .unwrap_or_else(|| "inherited".to_string()),
            driver: recipe.driver,
            scope: recipe.scope,
            service_user: string_inputs.get("service_user").cloned(),
            origin: ClaimOrigin::Inherited,
            upgrade_authority: recipe.upgrade.authority,
            action_executors: BTreeMap::new(),
            params: typed_params,
            rendered_files,
            rendered_file_contents: BTreeMap::new(),
            rendered_components,
            rendered_compose_projects,
            rendered_timers: Vec::new(),
            rendered_persistent_paths: Vec::new(),
            rendered_probes,
        };
        observe_bound_instance_linux(paths, &fallback_binding, current, &redactor)
    }

    fn observe_bound_instance(
        &self,
        paths: &HostPaths,
        binding: &InstanceBinding,
        current: &[Observation],
        redactor: &SecretRedactor,
    ) -> Observation {
        observe_bound_instance_linux(paths, binding, current, redactor)
    }

    fn should_inject_fault(&self, point: FaultPoint) -> bool {
        Self::check_env_fault(point)
    }
}

/// Real driver-backed instance observation (`R1.2` / `F1` / `K10`):
/// - Verifies all rendered target files on disk (missing vs permission denied vs content digest)
/// - Queries real drivers (`SystemdDriver`, `ComposeDriver`, `AptDriver`/dpkg, `NginxDriver`)
/// - Evaluates configured `HealthProbeSpec`s without waking sleeping `socket-waiting` units!
pub fn observe_bound_instance_linux(
    paths: &HostPaths,
    binding: &InstanceBinding,
    current: &[Observation],
    redactor: &SecretRedactor,
) -> Observation {
    let kind = driver_to_resource_kind(binding.driver);
    let live_runtime = is_live_host_root(paths);
    let run_net_probes = should_run_live_probes(paths);

    // If synthetic observation matching exact `instance_id` was injected (and no real files exist under `paths.root`), honor it for pure unit tests.
    if !live_runtime
        && let Some(existing) = current.iter().find(|o| o.target_id == binding.instance_id)
    {
        let any_real_file = binding
            .rendered_files
            .keys()
            .any(|tp| paths.root.join(tp.trim_start_matches('/')).exists());
        if !any_real_file {
            return existing.clone();
        }
    }

    let mut hasher = Sha256::new();
    let mut first_mode: Option<(u32, u32, u32)> = None;
    let mut details = BTreeMap::new();
    details.insert("recipe_id".to_string(), binding.recipe_id.clone());
    details.insert(
        "scope".to_string(),
        format!("{:?}", binding.scope).to_lowercase(),
    );
    if let Some(u) = &binding.service_user {
        details.insert("service_user".to_string(), u.clone());
    }

    // 1. Verify rendered target files on disk
    for target_path in binding.rendered_files.keys() {
        let full = paths.root.join(target_path.trim_start_matches('/'));
        match fs::read(&full) {
            Ok(bytes) => {
                hasher.update(target_path.as_bytes());
                hasher.update(&bytes);
                if first_mode.is_none() {
                    first_mode = file_uid_gid_mode(&full);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                details.insert("reason".to_string(), "permission_denied".to_string());
                details.insert("path".to_string(), full.display().to_string());
                return non_healthy_obs(
                    &binding.instance_id,
                    kind,
                    ObservationState::Unauthorized,
                    details,
                );
            }
            Err(_) => {
                details.insert("reason".to_string(), "missing_file".to_string());
                details.insert("path".to_string(), full.display().to_string());
                return non_healthy_obs(
                    &binding.instance_id,
                    kind,
                    ObservationState::Missing,
                    details,
                );
            }
        }
    }

    // 2. Driver-specific runtime verification
    let mut active_state = Some("active".to_string());
    let mut sub_state = Some("running".to_string());
    let mut pid: Option<u32> = None;
    let mut started_at: Option<String> = None;
    let mut any_socket_waiting = false;
    let mut runtime_healthy = true;

    // 2a. Check APT package status when `binding.driver == DriverKind::Apt` on live root
    if binding.driver == DriverKind::Apt && live_runtime {
        let pkg_name = binding
            .recipe_id
            .strip_prefix("apt-")
            .unwrap_or(&binding.recipe_id);
        let spec = BoundedCommandSpec::new(
            "/usr/bin/dpkg-query",
            vec![
                "-W".to_string(),
                "-f=${db:Status-Abbrev}|${Version}\n".to_string(),
                pkg_name.to_string(),
            ],
            "/",
        );
        match run_bounded_command(&spec, redactor) {
            Ok(out) if out.exit_code == Some(0) => {
                let line = out.stdout.lines().next().unwrap_or("").trim();
                let mut parts = line.split('|');
                let status_abbr = parts.next().unwrap_or("").trim();
                let ver = parts.next().unwrap_or("").trim();
                if !status_abbr.starts_with("ii") {
                    details.insert("reason".to_string(), "package_not_installed".to_string());
                    return non_healthy_obs(
                        &binding.instance_id,
                        kind,
                        ObservationState::Missing,
                        details,
                    );
                }
                hasher.update(format!("apt:{pkg_name}:{ver}").as_bytes());
                details.insert("installed_package_version".to_string(), ver.to_string());
            }
            _ => {
                details.insert("reason".to_string(), "package_not_installed".to_string());
                return non_healthy_obs(
                    &binding.instance_id,
                    kind,
                    ObservationState::Missing,
                    details,
                );
            }
        }
    }

    // 2b. Check Nginx topology when `binding.driver == DriverKind::Nginx`
    if binding.driver == DriverKind::Nginx {
        match NginxDriver::inspect_topology(paths) {
            Ok(topo) => {
                hasher.update(topo.main_config.as_bytes());
                for s in &topo.sites {
                    hasher.update(s.canonical_file.as_bytes());
                    for (cp, csha) in &s.certificate_sha256 {
                        hasher.update(cp.as_bytes());
                        hasher.update(csha.as_bytes());
                    }
                }
                details.insert(
                    "nginx_sites_count".to_string(),
                    topo.sites.len().to_string(),
                );
            }
            Err(e) => {
                details.insert("reason".to_string(), "nginx_config_missing".to_string());
                details.insert("message".to_string(), e.to_string());
                return non_healthy_obs(
                    &binding.instance_id,
                    kind,
                    ObservationState::Missing,
                    details,
                );
            }
        }
    }

    // 2c. Observe systemd / nginx components
    for comp in &binding.rendered_components {
        if matches!(comp.driver, DriverKind::Systemd | DriverKind::Nginx) {
            let unit_name = if comp.runtime_ref.contains('.') {
                comp.runtime_ref.clone()
            } else {
                format!("{}.service", comp.runtime_ref)
            };
            // Pass `None` scope ONLY when caller didn't explicitly disambiguate AND we want duplicate system/user detection;
            // if user scope or system scope was requested, still detect system+user collision when `service_user` was not explicitly pinned in `host.toml`!
            let req_scope = if binding.scope == ExecutionScope::System
                && binding.service_user.is_none()
                && has_both_system_and_user_unit(paths, &unit_name)
            {
                None
            } else {
                comp.scope.or(Some(binding.scope))
            };
            let insp = SystemdDriver::observe_unit(
                paths,
                &unit_name,
                req_scope,
                comp.service_user
                    .as_deref()
                    .or(binding.service_user.as_deref()),
                live_runtime,
                redactor,
            );
            if insp.observation.state != ObservationState::Present {
                let mut d = details.clone();
                for (k, v) in insp.observation.details {
                    d.insert(k, v);
                }
                return non_healthy_obs(&binding.instance_id, kind, insp.observation.state, d);
            }
            if let Some(d) = &insp.observation.invariant_digest {
                hasher.update(d.as_bytes());
            }
            if first_mode.is_none() {
                first_mode = insp.observation.uid_gid_mode;
            }
            if insp.observation.active_state.as_deref() == Some("socket-waiting") {
                any_socket_waiting = true;
                active_state = Some("socket-waiting".to_string());
            } else if insp.observation.probe_passed != Some(true) {
                runtime_healthy = false;
                active_state = insp.observation.active_state.clone();
                sub_state = insp.observation.sub_state.clone();
            } else {
                if pid.is_none() {
                    pid = insp.observation.pid;
                }
                if started_at.is_none() {
                    started_at = insp.observation.started_at.clone();
                }
            }
        }
    }

    // 2d. Observe Docker Compose projects
    if !binding.rendered_compose_projects.is_empty() {
        let known_dirs = discover_known_compose_project_dirs(paths, live_runtime, redactor);
        for (proj_name, cfiles) in &binding.rendered_compose_projects {
            let full_cfiles: Vec<PathBuf> = cfiles
                .iter()
                .map(|cf| paths.root.join(cf.trim_start_matches('/')))
                .collect();
            let work_dir = full_cfiles
                .first()
                .and_then(|p| p.parent().map(Path::to_path_buf))
                .unwrap_or_else(|| paths.root.clone());
            let env_candidate = work_dir.join(".env");
            let spec = ComposeProjectSpec {
                project_name: proj_name.clone(),
                working_dir: work_dir,
                compose_files: full_cfiles,
                profiles: Vec::new(),
                env_file_ref: env_candidate.is_file().then_some(env_candidate),
                component_digests: BTreeMap::new(),
            };
            let cobs = ComposeDriver::observe_project(&spec, live_runtime, &known_dirs, redactor);
            if cobs.state != ObservationState::Present {
                let mut d = details.clone();
                for (k, v) in cobs.details {
                    d.insert(k, v);
                }
                return non_healthy_obs(&binding.instance_id, kind, cobs.state, d);
            }
            if let Some(cd) = &cobs.invariant_digest {
                hasher.update(cd.as_bytes());
            }
            if let Some(ctrs) = cobs.details.get("containers") {
                details.insert(format!("compose_containers:{proj_name}"), ctrs.clone());
            }
        }
    }

    // If neither rendered_files nor rendered_components nor compose_projects existed, mark Missing!
    if binding.rendered_files.is_empty()
        && binding.rendered_components.is_empty()
        && binding.rendered_compose_projects.is_empty()
    {
        details.insert("reason".to_string(), "empty_binding".to_string());
        return non_healthy_obs(
            &binding.instance_id,
            kind,
            ObservationState::Missing,
            details,
        );
    }

    // 3. Evaluate configured business health probes (`R1.2` / `K19` / `K22`).
    // Never connect to TCP/HTTP endpoints of a sleeping `socket-waiting` unit so sleeping sockets stay asleep!
    let mut all_probes_passed = runtime_healthy;
    if all_probes_passed {
        for probe in &binding.rendered_probes {
            match probe.kind {
                HealthProbeKind::Http | HealthProbeKind::Tcp => {
                    if any_socket_waiting || !run_net_probes {
                        continue;
                    }
                    let outcome = ProbeRunner::evaluate_probe(paths, probe, live_runtime, redactor);
                    if !outcome.passed {
                        all_probes_passed = false;
                        details.insert(format!("failed_probe:{}", probe.id), outcome.detail);
                    }
                }
                HealthProbeKind::FileExists => {
                    let outcome = ProbeRunner::evaluate_probe(paths, probe, live_runtime, redactor);
                    if !outcome.passed {
                        all_probes_passed = false;
                        details.insert(format!("failed_probe:{}", probe.id), outcome.detail);
                    }
                }
                HealthProbeKind::SystemdUnit => {
                    if !live_runtime
                        && !paths
                            .root
                            .join("run/keel-sim/systemd")
                            .join(format!("{}.state", probe.target))
                            .is_file()
                    {
                        continue;
                    }
                    let insp = SystemdDriver::observe_unit(
                        paths,
                        &probe.target,
                        Some(binding.scope),
                        binding.service_user.as_deref(),
                        live_runtime,
                        redactor,
                    );
                    if !insp.observation.is_healthy() {
                        all_probes_passed = false;
                        details.insert(
                            format!("failed_probe:{}", probe.id),
                            format!(
                                "unit `{}` state={:?} active={:?}",
                                probe.target, insp.observation.state, insp.observation.active_state
                            ),
                        );
                    }
                }
            }
        }
    }

    let _ = resolve_instance_binding; // ensure re-export hygiene

    Observation {
        target_id: binding.instance_id.clone(),
        kind,
        state: ObservationState::Present,
        observed_at_utc: Utc::now(),
        invariant_digest: Some(hex::encode(hasher.finalize())),
        uid_gid_mode: first_mode,
        active_state,
        sub_state,
        pid,
        started_at,
        probe_passed: Some(all_probes_passed),
        transient_notes: BTreeMap::new(),
        details,
    }
}

fn has_both_system_and_user_unit(paths: &HostPaths, unit_name: &str) -> bool {
    let sys_exists = SystemdDriver::system_unit_candidates(paths, unit_name)
        .into_iter()
        .any(|p| fs::symlink_metadata(p).is_ok());
    if !sys_exists {
        return false;
    }
    if let Ok(homes) = fs::read_dir(paths.root.join("home")) {
        for h in homes.flatten() {
            if fs::symlink_metadata(h.path().join(".config/systemd/user").join(unit_name)).is_ok() {
                return true;
            }
        }
    }
    false
}

fn discover_known_compose_project_dirs(
    paths: &HostPaths,
    live_docker: bool,
    redactor: &SecretRedactor,
) -> BTreeMap<String, BTreeSet<PathBuf>> {
    let mut map: BTreeMap<String, BTreeSet<PathBuf>> = BTreeMap::new();
    // Check optional marker file `<root>/run/keel-sim/compose/projects.tsv` (`project\tworkdir`)
    if let Ok(raw) = fs::read_to_string(paths.root.join("run/keel-sim/compose/projects.tsv")) {
        for line in raw.lines() {
            if let Some((proj, dir)) = line.split_once('\t') {
                map.entry(proj.trim().to_string())
                    .or_default()
                    .insert(PathBuf::from(dir.trim()));
            }
        }
    }
    if live_docker {
        let spec = BoundedCommandSpec::new(
            "/usr/bin/docker",
            vec![
                "ps".to_string(),
                "-a".to_string(),
                "--format".to_string(),
                "{{.Label \"com.docker.compose.project\"}}\t{{.Label \"com.docker.compose.project.working_dir\"}}".to_string(),
            ],
            "/",
        );
        if let Ok(out) = run_bounded_command(&spec, redactor)
            && out.exit_code == Some(0)
        {
            for line in out.stdout.lines() {
                if let Some((p, wd)) = line.split_once('\t') {
                    let p = p.trim();
                    let wd = wd.trim();
                    if !p.is_empty() && !wd.is_empty() {
                        map.entry(p.to_string())
                            .or_default()
                            .insert(PathBuf::from(wd));
                    }
                }
            }
        }
    }
    map
}

fn non_healthy_obs(
    target_id: &str,
    kind: ResourceKind,
    state: ObservationState,
    details: BTreeMap<String, String>,
) -> Observation {
    let probe_passed = match state {
        ObservationState::Unavailable | ObservationState::Unauthorized => None,
        _ => Some(false),
    };
    Observation {
        target_id: target_id.to_string(),
        kind,
        state,
        observed_at_utc: Utc::now(),
        invariant_digest: None,
        uid_gid_mode: None,
        active_state: None,
        sub_state: None,
        pid: None,
        started_at: None,
        probe_passed,
        transient_notes: BTreeMap::new(),
        details,
    }
}

pub fn driver_to_resource_kind(d: DriverKind) -> ResourceKind {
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

    fn observe_bound_instance(
        &self,
        paths: &HostPaths,
        binding: &InstanceBinding,
        current: &[Observation],
        redactor: &SecretRedactor,
    ) -> Observation {
        if let Some(obs) = current.iter().find(|o| o.target_id == binding.instance_id) {
            return obs.clone();
        }
        observe_bound_instance_linux(paths, binding, current, redactor)
    }

    fn should_inject_fault(&self, point: FaultPoint) -> bool {
        self.injected_faults.contains(&point)
    }
}
