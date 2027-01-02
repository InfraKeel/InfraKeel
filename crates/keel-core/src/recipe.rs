use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component as PathComponent, Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::model::{
    ActionExecutor, ClaimOrigin, Component, CoreError, DriverKind, ExecutionScope, HealthProbeSpec,
    InstanceBinding, RollbackTier, TypedValue, UpgradeAuthority,
};
use crate::{CATALOG_SCHEMA_V1, RECIPE_SCHEMA_V1};

const PROHIBITED_RECIPE_KEYS: &[&str] = &[
    "shell",
    "install_script",
    "post_install_script",
    "pre_install_script",
    "network_exec",
    "implicit_fetch",
    "loop_each",
    "sudo_escalate",
    "allow_privilege_escalation",
    "global_decrypt_key",
    "master_private_key",
];

const FORBIDDEN_MOUNT_SOURCES: &[&str] = &[
    "/",
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "/var/run/docker.sock",
    "/run/docker.sock",
];

const APPROVED_EXEC_PREFIXES: &[&str] = &[
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/local/bin/",
    "/opt/",
    "/bin/",
];

const FORBIDDEN_EXEC_BINARIES: &[&str] = &[
    "/bin/sh",
    "/bin/bash",
    "/bin/dash",
    "/usr/bin/sh",
    "/usr/bin/bash",
    "/usr/bin/curl",
    "/usr/bin/wget",
    "/bin/nc",
    "/usr/bin/nc",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CatalogManifest {
    pub schema_version: String,
    pub catalog_id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_tool_req")]
    pub tool_version_req: String,
    #[serde(default)]
    pub include_examples: bool,
}

fn default_tool_req() -> String {
    ">=0.1.0".to_string()
}

impl CatalogManifest {
    pub fn default_for_dir(dir_name: &str) -> Self {
        let slug: String = dir_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let catalog_id = if slug.trim_matches('-').is_empty() {
            "local-catalog".to_string()
        } else {
            slug.trim_matches('-').to_string()
        };
        Self {
            schema_version: CATALOG_SCHEMA_V1.to_string(),
            catalog_id: catalog_id.clone(),
            title: format!("InfraKeel Catalog ({catalog_id})"),
            description: "User-maintained application deployment recipe catalog".to_string(),
            tool_version_req: default_tool_req(),
            include_examples: false,
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactSourceKind {
    OciImage,
    GithubRelease,
    AptRepository,
    LocalBundle,
    UpstreamManaged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSourceSpec {
    pub kind: ArtifactSourceKind,
    pub locator: String,
    #[serde(default)]
    pub default_version: Option<String>,
    #[serde(default)]
    pub digest_pin: Option<String>,
    #[serde(default = "default_arch_list")]
    pub architectures: Vec<String>,
}

fn default_arch_list() -> Vec<String> {
    vec!["x86_64".to_string()]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpgradePolicySpec {
    #[serde(default = "default_upgrade_authority")]
    pub authority: UpgradeAuthority,
    #[serde(default)]
    pub requires_db_forward_migration: bool,
    #[serde(default)]
    pub preflight_apt_simulation: bool,
}

fn default_upgrade_authority() -> UpgradeAuthority {
    UpgradeAuthority::Keel
}

impl Default for UpgradePolicySpec {
    fn default() -> Self {
        Self {
            authority: UpgradeAuthority::Keel,
            requires_db_forward_migration: false,
            preflight_apt_simulation: false,
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum InputType {
    String,
    Int,
    Bool,
    Port,
    Path,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InputSlotSpec {
    pub r#type: InputType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub default: Option<TypedValue>,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecipeComponentSpec {
    pub id: String,
    pub driver: DriverKind,
    pub runtime_ref: String,
    #[serde(default)]
    pub scope: Option<ExecutionScope>,
    #[serde(default)]
    pub socket_activated: bool,
    #[serde(default)]
    pub compose_project: Option<String>,
    #[serde(default)]
    pub compose_files: Vec<String>,
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default)]
    pub image_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NativeFileSpec {
    pub template: String,
    pub target_path: String,
    #[serde(default = "default_file_mode")]
    pub mode: String,
    #[serde(default)]
    pub shared_ingress_consumer: bool,
}

fn default_file_mode() -> String {
    "0644".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MountSpec {
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub privileged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PersistentResourceSpec {
    pub id: String,
    pub path: String,
    pub restore_required: bool,
    #[serde(default)]
    pub consistency_group: Option<String>,
    #[serde(default)]
    pub expected_owner: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TimerOwnershipSpec {
    pub unit_name: String,
    pub authority: UpgradeAuthority,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UninstallPolicySpec {
    #[serde(default = "default_true")]
    pub preserve_persistent_data: bool,
    #[serde(default)]
    pub shared_resources: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl Default for UninstallPolicySpec {
    fn default() -> Self {
        Self {
            preserve_persistent_data: true,
            shared_resources: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecipeManifest {
    pub schema_version: String,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub summary: String,
    pub driver: DriverKind,
    pub scope: ExecutionScope,
    pub source: ArtifactSourceSpec,
    #[serde(default)]
    pub upgrade: UpgradePolicySpec,
    pub rollback_tier: RollbackTier,
    #[serde(default)]
    pub inputs: BTreeMap<String, InputSlotSpec>,
    #[serde(default)]
    pub components: Vec<RecipeComponentSpec>,
    #[serde(default)]
    pub files: Vec<NativeFileSpec>,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    #[serde(default)]
    pub persistent_resources: Vec<PersistentResourceSpec>,
    #[serde(default)]
    pub health_checks: Vec<HealthProbeSpec>,
    #[serde(default)]
    pub timers: Vec<TimerOwnershipSpec>,
    #[serde(default)]
    pub uninstall: UninstallPolicySpec,
}

impl RecipeManifest {
    pub fn spec_digest(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        hex::encode(hasher.finalize())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CatalogInitMode {
    Standard,
    Existing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CatalogInitReport {
    pub catalog_dir: String,
    pub changed: bool,
    pub created_files: Vec<String>,
    pub preserved_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoadedCatalog {
    pub manifest: CatalogManifest,
    pub root_dir: PathBuf,
    pub installable_recipes: BTreeMap<String, (PathBuf, RecipeManifest)>,
    pub example_recipes: BTreeMap<String, (PathBuf, RecipeManifest)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CatalogDoctorReport {
    pub catalog_id: String,
    pub schema_version: String,
    pub healthy: bool,
    pub installable_recipe_ids: Vec<String>,
    pub example_recipe_ids: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LintFinding {
    pub recipe_id: String,
    pub code: String,
    pub severity: LintSeverity,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LintReport {
    pub passed: bool,
    pub checked_recipes: Vec<String>,
    pub findings: Vec<LintFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RecipeTestReport {
    pub passed: bool,
    pub tested_recipes: Vec<String>,
    pub rendered_file_digests: BTreeMap<String, String>,
    pub failures: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MigrationReport {
    pub dry_run: bool,
    pub migrated: bool,
    pub from_version: String,
    pub to_version: String,
    pub preview_diff: String,
    pub backup_path: Option<String>,
}

/// Initializes a catalog across empty directories, template copies, or `--existing` directories (K06).
/// Idempotent on re-run; existing user files are strictly preserved and never overwritten.
pub fn init_catalog(dir: &Path, _mode: CatalogInitMode) -> Result<CatalogInitReport, CoreError> {
    fs::create_dir_all(dir)
        .map_err(|e| CoreError::Io(format!("failed creating `{}`: {e}", dir.display())))?;

    let mut created_files = Vec::new();
    let mut preserved_files = Vec::new();

    let dir_name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("local-catalog");

    let catalog_toml_path = dir.join("catalog.toml");
    if catalog_toml_path.exists() {
        // Validate existing catalog.toml so we catch unsupported major versions early without overwriting.
        let _ = parse_catalog_manifest_file(&catalog_toml_path)?;
        preserved_files.push("catalog.toml".to_string());
    } else {
        let manifest = CatalogManifest::default_for_dir(dir_name);
        let rendered = toml::to_string_pretty(&manifest)
            .map_err(|e| CoreError::Validation(format!("toml encode error: {e}")))?;
        fs::write(&catalog_toml_path, rendered)
            .map_err(|e| CoreError::Io(format!("failed writing catalog.toml: {e}")))?;
        created_files.push("catalog.toml".to_string());
    }

    let recipes_dir = dir.join("recipes");
    fs::create_dir_all(&recipes_dir)
        .map_err(|e| CoreError::Io(format!("failed creating recipes/: {e}")))?;
    let gitkeep = recipes_dir.join(".gitkeep");
    let has_any_entry = fs::read_dir(&recipes_dir)
        .map(|mut it| it.next().is_some())
        .unwrap_or(false);
    if gitkeep.exists() {
        preserved_files.push("recipes/.gitkeep".to_string());
    } else if !has_any_entry {
        fs::write(&gitkeep, "")
            .map_err(|e| CoreError::Io(format!("failed writing recipes/.gitkeep: {e}")))?;
        created_files.push("recipes/.gitkeep".to_string());
    }

    let gitignore = dir.join(".gitignore");
    if gitignore.exists() {
        preserved_files.push(".gitignore".to_string());
    } else {
        fs::write(
            &gitignore,
            "# Local environment and secret files\n.env\n.env.*\n*.local\n.keel-backup/\n.DS_Store\nThumbs.db\n",
        )
        .map_err(|e| CoreError::Io(format!("failed writing .gitignore: {e}")))?;
        created_files.push(".gitignore".to_string());
    }

    let readme = dir.join("README.md");
    if readme.exists() {
        preserved_files.push("README.md".to_string());
    } else {
        fs::write(
            &readme,
            format!(
                "# {}\n\nApplication deployment recipe catalog for InfraKeel (`keel`).\n",
                dir_name
            ),
        )
        .map_err(|e| CoreError::Io(format!("failed writing README.md: {e}")))?;
        created_files.push("README.md".to_string());
    }

    Ok(CatalogInitReport {
        catalog_dir: dir.display().to_string(),
        changed: !created_files.is_empty(),
        created_files,
        preserved_files,
    })
}

pub fn init_recipe_scaffold(recipe_dir: &Path, driver: DriverKind) -> Result<PathBuf, CoreError> {
    fs::create_dir_all(recipe_dir)
        .map_err(|e| CoreError::Io(format!("failed creating `{}`: {e}", recipe_dir.display())))?;
    let recipe_toml = recipe_dir.join("recipe.toml");
    if recipe_toml.exists() {
        return Err(CoreError::Conflict(format!(
            "recipe already exists at `{}`",
            recipe_toml.display()
        )));
    }
    let id = recipe_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("sample-app")
        .to_string();

    let (source_kind, locator, files) = match driver {
        DriverKind::Systemd => {
            let unit_content = "[Unit]\nDescription=Synthetic Service {{service_name}}\n\n[Service]\nType=simple\nExecStart=/usr/bin/python3 -m http.server {{http_port}} --bind 127.0.0.1\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n";
            fs::write(recipe_dir.join("service.unit.tmpl"), unit_content)
                .map_err(|e| CoreError::Io(format!("failed writing unit template: {e}")))?;
            (
                ArtifactSourceKind::LocalBundle,
                format!("bundle://{id}"),
                vec![NativeFileSpec {
                    template: "service.unit.tmpl".to_string(),
                    target_path: format!("/etc/systemd/system/{id}.service"),
                    mode: "0644".to_string(),
                    shared_ingress_consumer: false,
                }],
            )
        }
        DriverKind::Compose => {
            let compose_content = "services:\n  app:\n    image: registry.example.invalid/synthetic/app@sha256:1111111111111111111111111111111111111111111111111111111111111111\n    ports:\n      - \"127.0.0.1:{{http_port}}:8080\"\n";
            fs::write(recipe_dir.join("compose.yaml.tmpl"), compose_content)
                .map_err(|e| CoreError::Io(format!("failed writing compose template: {e}")))?;
            (
                ArtifactSourceKind::OciImage,
                "registry.example.invalid/synthetic/app".to_string(),
                vec![NativeFileSpec {
                    template: "compose.yaml.tmpl".to_string(),
                    target_path: format!("/srv/{id}/compose.yaml"),
                    mode: "0644".to_string(),
                    shared_ingress_consumer: false,
                }],
            )
        }
        DriverKind::Apt | DriverKind::Nginx => (
            ArtifactSourceKind::AptRepository,
            format!("apt://{id}"),
            Vec::new(),
        ),
    };

    let mut inputs = BTreeMap::new();
    inputs.insert(
        "service_name".to_string(),
        InputSlotSpec {
            r#type: InputType::String,
            required: true,
            default: Some(TypedValue::String(id.clone())),
            description: "Logical service label".to_string(),
        },
    );
    inputs.insert(
        "http_port".to_string(),
        InputSlotSpec {
            r#type: InputType::Port,
            required: true,
            default: Some(TypedValue::Int(18080)),
            description: "Loopback HTTP port".to_string(),
        },
    );

    let manifest = RecipeManifest {
        schema_version: RECIPE_SCHEMA_V1.to_string(),
        id: id.clone(),
        name: format!("Synthetic {id}"),
        version: "0.1.0".to_string(),
        summary: "Synthetic application recipe".to_string(),
        driver,
        scope: ExecutionScope::System,
        source: ArtifactSourceSpec {
            kind: source_kind,
            locator,
            default_version: Some("1.0.0".to_string()),
            digest_pin: Some(
                "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            ),
            architectures: vec!["x86_64".to_string()],
        },
        upgrade: UpgradePolicySpec::default(),
        rollback_tier: RollbackTier::Reversible,
        inputs,
        components: vec![RecipeComponentSpec {
            id: "main".to_string(),
            driver,
            runtime_ref: id.clone(),
            scope: Some(ExecutionScope::System),
            socket_activated: false,
            compose_project: if driver == DriverKind::Compose {
                Some(id.clone())
            } else {
                None
            },
            compose_files: if driver == DriverKind::Compose {
                vec![format!("/srv/{id}/compose.yaml")]
            } else {
                Vec::new()
            },
            profiles: Vec::new(),
            image_digest: if driver == DriverKind::Compose {
                Some(
                    "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                        .to_string(),
                )
            } else {
                None
            },
        }],
        files,
        mounts: Vec::new(),
        persistent_resources: Vec::new(),
        health_checks: vec![HealthProbeSpec {
            id: "http-ready".to_string(),
            kind: crate::model::HealthProbeKind::Http,
            target: "http://127.0.0.1:{{http_port}}/".to_string(),
            timeout_secs: 5,
            expected_status: Some(200),
        }],
        timers: Vec::new(),
        uninstall: UninstallPolicySpec::default(),
    };

    let toml_str = toml::to_string_pretty(&manifest)
        .map_err(|e| CoreError::Validation(format!("failed serializing recipe: {e}")))?;
    fs::write(&recipe_toml, toml_str)
        .map_err(|e| CoreError::Io(format!("failed writing `{}`: {e}", recipe_toml.display())))?;
    Ok(recipe_toml)
}

pub fn parse_catalog_manifest_str(raw: &str) -> Result<CatalogManifest, CoreError> {
    let val: toml::Value = toml::from_str(raw)
        .map_err(|e| CoreError::Validation(format!("invalid catalog TOML: {e}")))?;
    check_schema_major(&val, CATALOG_SCHEMA_V1, &["keel.catalog.v0", "0", "0.1"])?;
    if let Some(sv) = val.get("schema_version").and_then(|v| v.as_str())
        && (sv == "0" || sv == "0.1" || sv == "keel.catalog.v0")
    {
        return Err(CoreError::Validation(
            "legacy v0 catalog format requires explicit `keel catalog migrate`".to_string(),
        ));
    }
    if val.get("format_version").and_then(|v| v.as_integer()) == Some(0) {
        return Err(CoreError::Validation(
            "legacy format_version=0 catalog requires explicit `keel catalog migrate`".to_string(),
        ));
    }
    toml::from_str::<CatalogManifest>(raw)
        .map_err(|e| CoreError::Validation(format!("catalog schema error: {e}")))
}

fn parse_catalog_manifest_file(path: &Path) -> Result<CatalogManifest, CoreError> {
    let raw = fs::read_to_string(path)
        .map_err(|e| CoreError::Io(format!("failed reading `{}`: {e}", path.display())))?;
    parse_catalog_manifest_str(&raw)
}

fn check_schema_major(
    val: &toml::Value,
    expected_v1: &str,
    allowed_legacy: &[&str],
) -> Result<(), CoreError> {
    if let Some(sv) = val.get("schema_version").and_then(|v| v.as_str()) {
        if sv == expected_v1 || allowed_legacy.contains(&sv) {
            return Ok(());
        }
        return Err(CoreError::UnsupportedMajorVersion {
            version: sv.to_string(),
        });
    }
    if let Some(fv) = val.get("format_version").and_then(|v| v.as_integer()) {
        if fv == 0 || fv == 1 {
            return Ok(());
        }
        return Err(CoreError::UnsupportedMajorVersion {
            version: fv.to_string(),
        });
    }
    Ok(())
}

pub fn load_catalog(dir: &Path) -> Result<LoadedCatalog, CoreError> {
    let catalog_path = dir.join("catalog.toml");
    let manifest = parse_catalog_manifest_file(&catalog_path)?;

    let recipes_root = dir.join("recipes");
    let mut installable_recipes = scan_recipes_subdir(&recipes_root)?;

    let examples_root = dir.join("examples");
    let example_recipes = if examples_root.is_dir() {
        scan_recipes_subdir(&examples_root)?
    } else {
        BTreeMap::new()
    };

    if manifest.include_examples {
        for (k, v) in &example_recipes {
            installable_recipes
                .entry(k.clone())
                .or_insert_with(|| v.clone());
        }
    }

    Ok(LoadedCatalog {
        manifest,
        root_dir: dir.to_path_buf(),
        installable_recipes,
        example_recipes,
    })
}

fn scan_recipes_subdir(
    subdir: &Path,
) -> Result<BTreeMap<String, (PathBuf, RecipeManifest)>, CoreError> {
    let mut out = BTreeMap::new();
    if !subdir.is_dir() {
        return Ok(out);
    }
    let entries = fs::read_dir(subdir)
        .map_err(|e| CoreError::Io(format!("failed reading `{}`: {e}", subdir.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| CoreError::Io(format!("dir entry error: {e}")))?;
        let path = entry.path();
        if path.is_dir() {
            let recipe_toml = path.join("recipe.toml");
            if recipe_toml.is_file() {
                let manifest = parse_recipe_file(&recipe_toml)?;
                if out.contains_key(&manifest.id) {
                    return Err(CoreError::Conflict(format!(
                        "duplicate recipe id `{}` in `{}`",
                        manifest.id,
                        subdir.display()
                    )));
                }
                out.insert(manifest.id.clone(), (path, manifest));
            }
        }
    }
    Ok(out)
}

pub fn parse_recipe_str(raw: &str) -> Result<RecipeManifest, CoreError> {
    let val: toml::Value = toml::from_str(raw)
        .map_err(|e| CoreError::Validation(format!("invalid recipe TOML: {e}")))?;
    scan_prohibited_toml_keys(&val, "")?;
    check_schema_major(&val, RECIPE_SCHEMA_V1, &["keel.recipe.v0", "0"])?;

    // Check health_checks raw probe kinds before serde error so unknown/command probes get explicit CoreError.
    if let Some(checks) = val.get("health_checks").and_then(|v| v.as_array()) {
        for chk in checks {
            if let Some(kind) = chk.get("kind").and_then(|v| v.as_str())
                && !matches!(kind, "http" | "tcp" | "systemd_unit" | "file_exists")
            {
                return Err(CoreError::HighRiskFieldRejected(format!(
                    "unapproved or command health probe kind `{kind}` is prohibited in v1"
                )));
            }
        }
    }

    toml::from_str::<RecipeManifest>(raw)
        .map_err(|e| CoreError::Validation(format!("recipe schema error: {e}")))
}

pub fn parse_recipe_file(recipe_toml: &Path) -> Result<RecipeManifest, CoreError> {
    let raw = fs::read_to_string(recipe_toml)
        .map_err(|e| CoreError::Io(format!("failed reading `{}`: {e}", recipe_toml.display())))?;
    parse_recipe_str(&raw)
}

fn scan_prohibited_toml_keys(val: &toml::Value, prefix: &str) -> Result<(), CoreError> {
    if let Some(tbl) = val.as_table() {
        for (k, v) in tbl {
            let full = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            if PROHIBITED_RECIPE_KEYS.contains(&k.as_str()) {
                return Err(CoreError::HighRiskFieldRejected(format!(
                    "prohibited high-risk field `{full}`"
                )));
            }
            scan_prohibited_toml_keys(v, &full)?;
        }
    } else if let Some(arr) = val.as_array() {
        for (idx, item) in arr.iter().enumerate() {
            scan_prohibited_toml_keys(item, &format!("{prefix}[{idx}]"))?;
        }
    }
    Ok(())
}

pub fn doctor_catalog(dir: &Path) -> Result<CatalogDoctorReport, CoreError> {
    let loaded = load_catalog(dir)?;
    let lint = lint_catalog(dir, true)?;
    let mut warnings = Vec::new();
    for f in &lint.findings {
        if f.severity == LintSeverity::Warning {
            warnings.push(format!("{}: {}", f.recipe_id, f.message));
        }
    }
    Ok(CatalogDoctorReport {
        catalog_id: loaded.manifest.catalog_id,
        schema_version: loaded.manifest.schema_version,
        healthy: lint.passed,
        installable_recipe_ids: loaded.installable_recipes.keys().cloned().collect(),
        example_recipe_ids: loaded.example_recipes.keys().cloned().collect(),
        warnings,
    })
}

/// Lints an entire catalog (both `recipes/` and optionally `examples/`) against all K08 / A15 rules.
pub fn lint_catalog(dir: &Path, include_examples: bool) -> Result<LintReport, CoreError> {
    let catalog_path = dir.join("catalog.toml");
    let _ = parse_catalog_manifest_file(&catalog_path)?;

    let mut checked_recipes = Vec::new();
    let mut findings = Vec::new();

    for sub in ["recipes", "examples"] {
        if sub == "examples" && !include_examples {
            continue;
        }
        let sub_path = dir.join(sub);
        if !sub_path.is_dir() {
            continue;
        }
        let entries = fs::read_dir(&sub_path)
            .map_err(|e| CoreError::Io(format!("failed reading `{}`: {e}", sub_path.display())))?;
        for entry in entries {
            let entry = entry.map_err(|e| CoreError::Io(format!("dir entry error: {e}")))?;
            let path = entry.path();
            if path.is_dir() && path.join("recipe.toml").exists() {
                let sub_report = lint_recipe_dir(&path)?;
                checked_recipes.extend(sub_report.checked_recipes);
                findings.extend(sub_report.findings);
            }
        }
    }

    let passed = !findings.iter().any(|f| f.severity == LintSeverity::Error);
    Ok(LintReport {
        passed,
        checked_recipes,
        findings,
    })
}

/// Lints a single recipe directory (`K08`, `A15`), verifying:
/// - No symlink escapes anywhere inside `recipe_dir`
/// - Schema validity & absence of prohibited/high-risk keys or command probes
/// - No path traversal (`..` or escaped relative templates or forbidden target paths)
/// - No over-privileged mounts
/// - No template loops or unresolved template variables in rendered files & probe targets
/// - Strict whitelist & shell-injection ban on rendered systemd unit `Exec*` directives
pub fn lint_recipe_dir(recipe_dir: &Path) -> Result<LintReport, CoreError> {
    let fallback_id = recipe_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();
    let mut findings = Vec::new();

    // 1. Check recursive symlinks inside recipe_dir before reading templates (K08 symlink escape).
    check_dir_symlinks(recipe_dir, recipe_dir, &fallback_id, &mut findings)?;

    let recipe_toml = recipe_dir.join("recipe.toml");
    let manifest = match parse_recipe_file(&recipe_toml) {
        Ok(m) => m,
        Err(err) => {
            findings.push(LintFinding {
                recipe_id: fallback_id.clone(),
                code: "RECIPE_PARSE_REJECTED".to_string(),
                severity: LintSeverity::Error,
                message: err.to_string(),
            });
            return Ok(LintReport {
                passed: false,
                checked_recipes: vec![fallback_id],
                findings,
            });
        }
    };

    let rid = manifest.id.clone();

    if manifest.schema_version != RECIPE_SCHEMA_V1 {
        findings.push(LintFinding {
            recipe_id: rid.clone(),
            code: "UNSUPPORTED_RECIPE_SCHEMA".to_string(),
            severity: LintSeverity::Error,
            message: format!(
                "expected `{RECIPE_SCHEMA_V1}`, got `{}`",
                manifest.schema_version
            ),
        });
    }

    // Build sample/default input map for effective config rendering verification.
    let sample_inputs = build_sample_inputs(&manifest);

    // 2. Check mounts for over-privileged paths or privileged flag (K08 / A15).
    for m in &manifest.mounts {
        if m.privileged {
            findings.push(LintFinding {
                recipe_id: rid.clone(),
                code: "PRIVILEGED_MOUNT_REJECTED".to_string(),
                severity: LintSeverity::Error,
                message: format!(
                    "mount `{}` -> `{}` sets privileged=true",
                    m.source, m.target
                ),
            });
        }
        let rendered_src = render_template_checked(&m.source, &sample_inputs, &rid, &mut findings);
        let clean_src = rendered_src.trim_end_matches('/');
        let norm_src = if clean_src.is_empty() && rendered_src.starts_with('/') {
            "/"
        } else {
            clean_src
        };
        if has_parent_dir_traversal(Path::new(&rendered_src))
            || has_parent_dir_traversal(Path::new(&m.target))
        {
            findings.push(LintFinding {
                recipe_id: rid.clone(),
                code: "MOUNT_PATH_TRAVERSAL".to_string(),
                severity: LintSeverity::Error,
                message: format!(
                    "mount `{}` -> `{}` contains `..` traversal",
                    m.source, m.target
                ),
            });
        }
        if FORBIDDEN_MOUNT_SOURCES.contains(&norm_src)
            || norm_src.starts_with("/etc/") && !m.read_only
            || norm_src.starts_with("/proc/")
            || norm_src.starts_with("/sys/")
            || norm_src.starts_with("/dev/")
        {
            findings.push(LintFinding {
                recipe_id: rid.clone(),
                code: "OVERPRIVILEGED_MOUNT_REJECTED".to_string(),
                severity: LintSeverity::Error,
                message: format!("over-privileged host mount source `{rendered_src}` is rejected"),
            });
        }
    }

    // 3. Check health probe targets for unresolved variables.
    for probe in &manifest.health_checks {
        let _ = render_template_checked(&probe.target, &sample_inputs, &rid, &mut findings);
    }

    // 4. Check native file templates, path boundaries, symlink escape, and rendered effective configs.
    let canon_recipe_dir = fs::canonicalize(recipe_dir).ok();
    for file_spec in &manifest.files {
        let rel_path = Path::new(&file_spec.template);
        if rel_path.is_absolute() || has_parent_dir_traversal(rel_path) {
            findings.push(LintFinding {
                recipe_id: rid.clone(),
                code: "TEMPLATE_PATH_ESCAPE".to_string(),
                severity: LintSeverity::Error,
                message: format!(
                    "template path `{}` must be relative without `..`",
                    file_spec.template
                ),
            });
            continue;
        }

        let rendered_target =
            render_template_checked(&file_spec.target_path, &sample_inputs, &rid, &mut findings);
        if !rendered_target.starts_with('/')
            || has_parent_dir_traversal(Path::new(&rendered_target))
        {
            findings.push(LintFinding {
                recipe_id: rid.clone(),
                code: "TARGET_PATH_INVALID".to_string(),
                severity: LintSeverity::Error,
                message: format!(
                    "target_path `{rendered_target}` must be an absolute normalized path without `..`"
                ),
            });
        }

        let full_tmpl = recipe_dir.join(rel_path);
        match fs::symlink_metadata(&full_tmpl) {
            Err(e) => {
                findings.push(LintFinding {
                    recipe_id: rid.clone(),
                    code: "TEMPLATE_MISSING".to_string(),
                    severity: LintSeverity::Error,
                    message: format!("missing template `{}`: {e}", file_spec.template),
                });
                continue;
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                findings.push(LintFinding {
                    recipe_id: rid.clone(),
                    code: "SYMLINK_ESCAPE_REJECTED".to_string(),
                    severity: LintSeverity::Error,
                    message: format!(
                        "template `{}` is a symlink, which is prohibited",
                        file_spec.template
                    ),
                });
                continue;
            }
            Ok(_) => {}
        }

        if let (Some(base_canon), Ok(tmpl_canon)) =
            (&canon_recipe_dir, fs::canonicalize(&full_tmpl))
            && !tmpl_canon.starts_with(base_canon)
        {
            findings.push(LintFinding {
                recipe_id: rid.clone(),
                code: "SYMLINK_ESCAPE_REJECTED".to_string(),
                severity: LintSeverity::Error,
                message: format!(
                    "template `{}` resolves outside recipe directory",
                    file_spec.template
                ),
            });
            continue;
        }

        let raw_tmpl = fs::read_to_string(&full_tmpl).map_err(|e| {
            CoreError::Io(format!(
                "failed reading template `{}`: {e}",
                full_tmpl.display()
            ))
        })?;
        let rendered_content =
            render_template_checked(&raw_tmpl, &sample_inputs, &rid, &mut findings);

        // Check global decryption key embeds
        if rendered_content.contains("-----BEGIN AGE-SECRET-KEY-----")
            || rendered_content.contains("AGE-SECRET-KEY-1")
            || rendered_content.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
            || rendered_content.contains("-----BEGIN PRIVATE KEY-----")
        {
            findings.push(LintFinding {
                recipe_id: rid.clone(),
                code: "EMBEDDED_PRIVATE_KEY_REJECTED".to_string(),
                severity: LintSeverity::Error,
                message: format!(
                    "template `{}` embeds a private or decryption key",
                    file_spec.template
                ),
            });
        }

        // Effective systemd unit inspection (K08)
        if rendered_target.ends_with(".service") || file_spec.template.contains(".unit") {
            lint_rendered_systemd_unit(&rendered_content, &rid, &file_spec.template, &mut findings);
        }

        // Effective Compose volume mount inspection (K08)
        if rendered_target.ends_with("compose.yaml")
            || rendered_target.ends_with("compose.yml")
            || rendered_target.ends_with("docker-compose.yml")
        {
            lint_rendered_compose(&rendered_content, &rid, &file_spec.template, &mut findings);
        }
    }

    let passed = !findings.iter().any(|f| f.severity == LintSeverity::Error);
    Ok(LintReport {
        passed,
        checked_recipes: vec![rid],
        findings,
    })
}

fn check_dir_symlinks(
    root: &Path,
    current: &Path,
    recipe_id: &str,
    findings: &mut Vec<LintFinding>,
) -> Result<(), CoreError> {
    let entries = fs::read_dir(current)
        .map_err(|e| CoreError::Io(format!("failed reading `{}`: {e}", current.display())))?;
    let canon_root = fs::canonicalize(root).ok();
    for entry in entries {
        let entry = entry.map_err(|e| CoreError::Io(format!("dir entry error: {e}")))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| CoreError::Io(format!("stat `{}` failed: {e}", path.display())))?;
        if meta.file_type().is_symlink() {
            let escaped = match (&canon_root, fs::canonicalize(&path)) {
                (Some(r), Ok(target)) => !target.starts_with(r),
                _ => true,
            };
            findings.push(LintFinding {
                recipe_id: recipe_id.to_string(),
                code: "SYMLINK_ESCAPE_REJECTED".to_string(),
                severity: LintSeverity::Error,
                message: format!(
                    "symlink `{}` inside recipe directory is prohibited (escaped={escaped})",
                    path.display()
                ),
            });
        } else if meta.is_dir() {
            check_dir_symlinks(root, &path, recipe_id, findings)?;
        }
    }
    Ok(())
}

fn has_parent_dir_traversal(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, PathComponent::ParentDir))
}

fn build_sample_inputs(manifest: &RecipeManifest) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, slot) in &manifest.inputs {
        if let Some(def) = &slot.default {
            out.insert(k.clone(), def.as_display_string());
        } else if !slot.required {
            out.insert(k.clone(), String::new());
        } else {
            // Synthesize a valid typed placeholder only when `required = true` has a known InputType
            let synth = match slot.r#type {
                InputType::String => format!("synth-{k}"),
                InputType::Int => "1".to_string(),
                InputType::Bool => "true".to_string(),
                InputType::Port => "18080".to_string(),
                InputType::Path => format!("/var/lib/{}/{k}", manifest.id),
            };
            out.insert(k.clone(), synth);
        }
    }
    out
}

pub fn render_template_with_inputs(
    raw: &str,
    inputs: &BTreeMap<String, String>,
) -> Result<String, CoreError> {
    let mut findings = Vec::new();
    let rendered = render_template_checked(raw, inputs, "render", &mut findings);
    if let Some(err) = findings
        .into_iter()
        .find(|f| f.severity == LintSeverity::Error)
    {
        return Err(CoreError::Validation(err.message));
    }
    Ok(rendered)
}

fn render_template_checked(
    raw: &str,
    inputs: &BTreeMap<String, String>,
    recipe_id: &str,
    findings: &mut Vec<LintFinding>,
) -> String {
    if raw.contains("{% for")
        || raw.contains("{{#each")
        || raw.contains("{% while")
        || raw.contains("{%- for")
    {
        findings.push(LintFinding {
            recipe_id: recipe_id.to_string(),
            code: "TEMPLATE_LOOP_REJECTED".to_string(),
            severity: LintSeverity::Error,
            message: "template loops are prohibited in recipe v1".to_string(),
        });
    }

    let mut rendered = raw.to_string();
    for (k, v) in inputs {
        let token = format!("{{{{{k}}}}}");
        rendered = rendered.replace(&token, v);
    }

    // Check any remaining `{{var}}` or `${var}` unresolved placeholders (K08).
    let mut rest = rendered.as_str();
    while let Some(start) = rest.find("{{") {
        if let Some(end) = rest[start + 2..].find("}}") {
            let var_name = rest[start + 2..start + 2 + end].trim();
            findings.push(LintFinding {
                recipe_id: recipe_id.to_string(),
                code: "UNRESOLVED_VARIABLE".to_string(),
                severity: LintSeverity::Error,
                message: format!("unresolved template variable `{{{{{var_name}}}}}`"),
            });
            rest = &rest[start + 2 + end + 2..];
        } else {
            findings.push(LintFinding {
                recipe_id: recipe_id.to_string(),
                code: "UNCLOSED_TEMPLATE_TOKEN".to_string(),
                severity: LintSeverity::Error,
                message: "unclosed `{{` template token".to_string(),
            });
            break;
        }
    }

    let mut env_rest = rendered.as_str();
    while let Some(start) = env_rest.find("${") {
        if let Some(end) = env_rest[start + 2..].find('}') {
            let var_name = env_rest[start + 2..start + 2 + end].trim();
            if !inputs.contains_key(var_name) {
                findings.push(LintFinding {
                    recipe_id: recipe_id.to_string(),
                    code: "UNRESOLVED_VARIABLE".to_string(),
                    severity: LintSeverity::Error,
                    message: format!("unresolved `${{{var_name}}}` expression in rendered file"),
                });
            }
            env_rest = &env_rest[start + 2 + end + 1..];
        } else {
            break;
        }
    }

    rendered
}

fn lint_rendered_systemd_unit(
    content: &str,
    recipe_id: &str,
    template_name: &str,
    findings: &mut Vec<LintFinding>,
) {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        for key in [
            "ExecStart=",
            "ExecStartPre=",
            "ExecStartPost=",
            "ExecReload=",
            "ExecStop=",
        ] {
            if let Some(cmd_raw) = trimmed.strip_prefix(key) {
                let cmd = cmd_raw.trim().trim_start_matches('-').trim();
                if cmd.is_empty() {
                    continue;
                }
                if cmd.contains(';')
                    || cmd.contains('|')
                    || cmd.contains("&&")
                    || cmd.contains("||")
                    || cmd.contains('`')
                    || cmd.contains("$(")
                {
                    findings.push(LintFinding {
                        recipe_id: recipe_id.to_string(),
                        code: "UNAPPROVED_UNIT_SHELL_SYNTAX".to_string(),
                        severity: LintSeverity::Error,
                        message: format!(
                            "unit `{template_name}` `{key}` contains shell chaining or subshell syntax"
                        ),
                    });
                }
                let exe = cmd.split_whitespace().next().unwrap_or("");
                if FORBIDDEN_EXEC_BINARIES.contains(&exe)
                    || !APPROVED_EXEC_PREFIXES.iter().any(|p| exe.starts_with(p))
                {
                    findings.push(LintFinding {
                        recipe_id: recipe_id.to_string(),
                        code: "UNAPPROVED_UNIT_EXECUTABLE".to_string(),
                        severity: LintSeverity::Error,
                        message: format!(
                            "unit `{template_name}` `{key}` executable `{exe}` is not an approved binary path"
                        ),
                    });
                }
            }
        }
    }
}

fn lint_rendered_compose(
    content: &str,
    recipe_id: &str,
    template_name: &str,
    findings: &mut Vec<LintFinding>,
) {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "privileged: true" {
            findings.push(LintFinding {
                recipe_id: recipe_id.to_string(),
                code: "COMPOSE_PRIVILEGED_REJECTED".to_string(),
                severity: LintSeverity::Error,
                message: format!("compose `{template_name}` sets `privileged: true`"),
            });
        }
        if let Some(vol) = trimmed.strip_prefix("- ") {
            let vol = vol.trim_matches('"').trim_matches('\'');
            if let Some((host_src, _rest)) = vol.split_once(':')
                && host_src.starts_with('/')
            {
                let norm = if host_src == "/" {
                    "/"
                } else {
                    host_src.trim_end_matches('/')
                };
                if FORBIDDEN_MOUNT_SOURCES.contains(&norm)
                    || norm.contains("/../")
                    || norm.ends_with("/..")
                {
                    findings.push(LintFinding {
                        recipe_id: recipe_id.to_string(),
                        code: "COMPOSE_FORBIDDEN_MOUNT".to_string(),
                        severity: LintSeverity::Error,
                        message: format!(
                            "compose `{template_name}` mounts forbidden host path `{host_src}`"
                        ),
                    });
                }
            }
        }
    }
}

/// Runs deterministic synthetic rendering and validation tests over all recipes in a catalog (K07).
pub fn test_catalog_recipes(
    dir: &Path,
    include_examples: bool,
) -> Result<RecipeTestReport, CoreError> {
    let lint = lint_catalog(dir, include_examples)?;
    if !lint.passed {
        return Ok(RecipeTestReport {
            passed: false,
            tested_recipes: lint.checked_recipes,
            rendered_file_digests: BTreeMap::new(),
            failures: lint
                .findings
                .into_iter()
                .filter(|f| f.severity == LintSeverity::Error)
                .map(|f| format!("{}: [{}] {}", f.recipe_id, f.code, f.message))
                .collect(),
        });
    }

    let loaded = load_catalog(dir)?;
    let mut tested_recipes = Vec::new();
    let mut rendered_file_digests = BTreeMap::new();
    let mut failures = Vec::new();

    let mut all_to_test: Vec<(&String, &(PathBuf, RecipeManifest))> =
        loaded.installable_recipes.iter().collect();
    if include_examples {
        for item in &loaded.example_recipes {
            if !loaded.installable_recipes.contains_key(item.0) {
                all_to_test.push(item);
            }
        }
    }
    let mut seen = BTreeSet::new();
    for (id, (rdir, manifest)) in all_to_test {
        if !seen.insert(id.clone()) {
            continue;
        }
        tested_recipes.push(id.clone());
        let inputs = build_sample_inputs(manifest);
        for f in &manifest.files {
            let tmpl_path = rdir.join(&f.template);
            match fs::read_to_string(&tmpl_path) {
                Ok(raw) => match render_template_with_inputs(&raw, &inputs) {
                    Ok(rendered) => {
                        let mut h = Sha256::new();
                        h.update(rendered.as_bytes());
                        rendered_file_digests
                            .insert(format!("{id}:{}", f.target_path), hex::encode(h.finalize()));
                    }
                    Err(e) => failures.push(format!("{id}:{}: {e}", f.template)),
                },
                Err(e) => failures.push(format!("{id}:{}: {e}", f.template)),
            }
        }
    }

    Ok(RecipeTestReport {
        passed: failures.is_empty(),
        tested_recipes,
        rendered_file_digests,
        failures,
    })
}

/// Preview (`dry_run = true`) or execute (`dry_run = false`) migration of a legacy v0 catalog to v1,
/// preserving an exact restore copy under `.keel-backup/catalog.toml.bak` (K09).
/// Unknown future major versions are strictly rejected without modifying files.
pub fn migrate_catalog(dir: &Path, dry_run: bool) -> Result<MigrationReport, CoreError> {
    let catalog_path = dir.join("catalog.toml");
    let raw = fs::read_to_string(&catalog_path)
        .map_err(|e| CoreError::Io(format!("failed reading `{}`: {e}", catalog_path.display())))?;
    let val: toml::Value = toml::from_str(&raw)
        .map_err(|e| CoreError::Validation(format!("invalid TOML in catalog.toml: {e}")))?;

    check_schema_major(&val, CATALOG_SCHEMA_V1, &["keel.catalog.v0", "0", "0.1"])?;

    let from_version = if let Some(sv) = val.get("schema_version").and_then(|v| v.as_str()) {
        sv.to_string()
    } else if let Some(fv) = val.get("format_version").and_then(|v| v.as_integer()) {
        format!("format_version={fv}")
    } else {
        return Err(CoreError::Validation(
            "catalog.toml missing `schema_version` or legacy `format_version`".to_string(),
        ));
    };

    if from_version == CATALOG_SCHEMA_V1 {
        return Ok(MigrationReport {
            dry_run,
            migrated: false,
            from_version: CATALOG_SCHEMA_V1.to_string(),
            to_version: CATALOG_SCHEMA_V1.to_string(),
            preview_diff: String::new(),
            backup_path: None,
        });
    }

    // Extract fields from legacy v0 format (`catalog_id` or `name` or `[catalog] id`)
    let catalog_id = val
        .get("catalog_id")
        .and_then(|v| v.as_str())
        .or_else(|| val.get("name").and_then(|v| v.as_str()))
        .or_else(|| {
            val.get("catalog")
                .and_then(|c| c.get("id"))
                .and_then(|v| v.as_str())
        })
        .unwrap_or("migrated-catalog")
        .to_string();

    let title = val
        .get("title")
        .and_then(|v| v.as_str())
        .or_else(|| {
            val.get("catalog")
                .and_then(|c| c.get("title"))
                .and_then(|v| v.as_str())
        })
        .unwrap_or(&catalog_id)
        .to_string();

    let description = val
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("Migrated from legacy v0 catalog format")
        .to_string();

    let upgraded = CatalogManifest {
        schema_version: CATALOG_SCHEMA_V1.to_string(),
        catalog_id,
        title,
        description,
        tool_version_req: default_tool_req(),
        include_examples: false,
    };

    let new_toml = toml::to_string_pretty(&upgraded)
        .map_err(|e| CoreError::Validation(format!("failed encoding upgraded catalog: {e}")))?;

    let preview_diff = format!(
        "--- a/catalog.toml ({from_version})\n+++ b/catalog.toml ({CATALOG_SCHEMA_V1})\n-schema: {from_version}\n+schema_version = \"{CATALOG_SCHEMA_V1}\"\n"
    );

    if dry_run {
        return Ok(MigrationReport {
            dry_run: true,
            migrated: false,
            from_version,
            to_version: CATALOG_SCHEMA_V1.to_string(),
            preview_diff,
            backup_path: None,
        });
    }

    let backup_dir = dir.join(".keel-backup");
    fs::create_dir_all(&backup_dir)
        .map_err(|e| CoreError::Io(format!("failed creating backup dir: {e}")))?;
    let backup_file = backup_dir.join("catalog.toml.bak");
    fs::write(&backup_file, raw.as_bytes())
        .map_err(|e| CoreError::Io(format!("failed writing backup copy: {e}")))?;

    let tmp_path = dir.join("catalog.toml.tmp");
    fs::write(&tmp_path, new_toml.as_bytes())
        .map_err(|e| CoreError::Io(format!("failed writing temp catalog.toml: {e}")))?;
    fs::rename(&tmp_path, &catalog_path)
        .map_err(|e| CoreError::Io(format!("failed atomic rename of catalog.toml: {e}")))?;

    Ok(MigrationReport {
        dry_run: false,
        migrated: true,
        from_version,
        to_version: CATALOG_SCHEMA_V1.to_string(),
        preview_diff,
        backup_path: Some(backup_file.display().to_string()),
    })
}

pub fn restore_catalog_backup(dir: &Path) -> Result<PathBuf, CoreError> {
    let backup_file = dir.join(".keel-backup").join("catalog.toml.bak");
    if !backup_file.is_file() {
        return Err(CoreError::Validation(format!(
            "no migration backup found at `{}`",
            backup_file.display()
        )));
    }
    let raw =
        fs::read(&backup_file).map_err(|e| CoreError::Io(format!("failed reading backup: {e}")))?;
    let catalog_path = dir.join("catalog.toml");
    fs::write(&catalog_path, &raw)
        .map_err(|e| CoreError::Io(format!("failed restoring catalog.toml: {e}")))?;
    Ok(catalog_path)
}

/// Resolves an `InstanceBinding` for `instance_id` against `manifest` (at `recipe_dir`),
/// expanding all parameters uniformly across files, components, compose paths, timers,
/// persistent directories, and health probes, and running K08 security lints on the final
/// rendered systemd units and Compose YAML (`R1.1` / `K08` / `F2`).
#[allow(clippy::too_many_arguments)]
pub fn resolve_instance_binding(
    recipe_dir: &Path,
    manifest: &RecipeManifest,
    instance_id: &str,
    origin: ClaimOrigin,
    app_version_override: Option<&str>,
    scope_override: Option<ExecutionScope>,
    service_user_override: Option<&str>,
    param_overrides: &BTreeMap<String, TypedValue>,
) -> Result<InstanceBinding, CoreError> {
    // Reject unknown input keys so typos or high-risk extra inputs never slip silently.
    for k in param_overrides.keys() {
        if !manifest.inputs.contains_key(k) {
            return Err(CoreError::Validation(format!(
                "unknown input parameter `{k}` for recipe `{}`",
                manifest.id
            )));
        }
    }

    let mut effective_params: BTreeMap<String, TypedValue> = BTreeMap::new();
    let mut string_inputs: BTreeMap<String, String> = BTreeMap::new();
    for (k, slot) in &manifest.inputs {
        if let Some(ov) = param_overrides.get(k) {
            effective_params.insert(k.clone(), ov.clone());
            string_inputs.insert(k.clone(), ov.as_display_string());
        } else if let Some(def) = &slot.default {
            effective_params.insert(k.clone(), def.clone());
            string_inputs.insert(k.clone(), def.as_display_string());
        } else if slot.required {
            return Err(CoreError::Validation(format!(
                "missing required input parameter `{k}` for recipe `{}` (instance `{instance_id}`)",
                manifest.id
            )));
        }
    }

    let effective_scope = scope_override.unwrap_or(manifest.scope);
    let effective_user = service_user_override
        .map(ToString::to_string)
        .or_else(|| string_inputs.get("service_user").cloned());
    if effective_scope == ExecutionScope::User && effective_user.as_deref().unwrap_or("").is_empty()
    {
        return Err(CoreError::Validation(format!(
            "user-scope instance `{instance_id}` (recipe `{}`) requires `service_user`",
            manifest.id
        )));
    }

    let mut findings = Vec::new();
    let mut rendered_files = BTreeMap::new();
    let mut rendered_file_contents = BTreeMap::new();
    for file_spec in &manifest.files {
        let target_path = render_template_checked(
            &file_spec.target_path,
            &string_inputs,
            &manifest.id,
            &mut findings,
        );
        if !target_path.starts_with('/') || has_parent_dir_traversal(Path::new(&target_path)) {
            return Err(CoreError::HighRiskFieldRejected(format!(
                "rendered target_path `{target_path}` for `{instance_id}` escapes root or is non-absolute"
            )));
        }
        let tmpl_path = recipe_dir.join(&file_spec.template);
        let raw_tmpl = fs::read_to_string(&tmpl_path).map_err(|e| {
            CoreError::Io(format!(
                "failed reading template `{}`: {e}",
                tmpl_path.display()
            ))
        })?;
        let rendered_body =
            render_template_checked(&raw_tmpl, &string_inputs, &manifest.id, &mut findings);

        if target_path.ends_with(".service") || file_spec.template.contains(".unit") {
            lint_rendered_systemd_unit(
                &rendered_body,
                &manifest.id,
                &file_spec.template,
                &mut findings,
            );
        }
        if target_path.ends_with("compose.yaml")
            || target_path.ends_with("compose.yml")
            || target_path.ends_with("docker-compose.yml")
        {
            lint_rendered_compose(
                &rendered_body,
                &manifest.id,
                &file_spec.template,
                &mut findings,
            );
        }

        let mut h = Sha256::new();
        h.update(rendered_body.as_bytes());
        let sha = hex::encode(h.finalize());
        rendered_file_contents.insert(target_path.clone(), rendered_body);
        if rendered_files
            .insert(
                target_path.clone(),
                (sha, file_spec.shared_ingress_consumer),
            )
            .is_some()
        {
            return Err(CoreError::Conflict(format!(
                "instance `{instance_id}` renders duplicate target file `{target_path}`"
            )));
        }
    }

    let mut rendered_probes = Vec::new();
    for p in &manifest.health_checks {
        let target =
            render_template_checked(&p.target, &string_inputs, &manifest.id, &mut findings);
        rendered_probes.push(HealthProbeSpec {
            id: p.id.clone(),
            kind: p.kind,
            target,
            timeout_secs: p.timeout_secs,
            expected_status: p.expected_status,
        });
    }

    let mut rendered_components = Vec::new();
    let mut rendered_compose_projects: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for comp in &manifest.components {
        let runtime_ref = render_template_checked(
            &comp.runtime_ref,
            &string_inputs,
            &manifest.id,
            &mut findings,
        );
        let comp_scope = Some(scope_override.or(comp.scope).unwrap_or(effective_scope));
        if let Some(proj_raw) = &comp.compose_project {
            let proj =
                render_template_checked(proj_raw, &string_inputs, &manifest.id, &mut findings);
            let mut cfiles = Vec::new();
            for cf in &comp.compose_files {
                let rcf = render_template_checked(cf, &string_inputs, &manifest.id, &mut findings);
                cfiles.push(rcf);
            }
            let entry = rendered_compose_projects.entry(proj).or_default();
            for cf in cfiles {
                if !entry.contains(&cf) {
                    entry.push(cf);
                }
            }
        }
        rendered_components.push(Component {
            component_id: comp.id.clone(),
            driver: comp.driver,
            runtime_ref,
            scope: comp_scope,
            service_user: effective_user.clone(),
            version_pin: app_version_override
                .map(ToString::to_string)
                .or_else(|| manifest.source.default_version.clone()),
            digest_pin: comp
                .image_digest
                .clone()
                .or_else(|| manifest.source.digest_pin.clone()),
            health_probes: rendered_probes.clone(),
        });
    }

    let mut rendered_timers = Vec::new();
    for t in &manifest.timers {
        rendered_timers.push(render_template_checked(
            &t.unit_name,
            &string_inputs,
            &manifest.id,
            &mut findings,
        ));
    }

    let mut rendered_persistent_paths = Vec::new();
    for pr in &manifest.persistent_resources {
        let rp = render_template_checked(&pr.path, &string_inputs, &manifest.id, &mut findings);
        if !rp.starts_with('/') || has_parent_dir_traversal(Path::new(&rp)) {
            return Err(CoreError::HighRiskFieldRejected(format!(
                "persistent resource path `{rp}` for `{instance_id}` is invalid"
            )));
        }
        rendered_persistent_paths.push(rp);
    }

    if let Some(err_f) = findings.iter().find(|f| f.severity == LintSeverity::Error) {
        let is_high_risk = err_f.code.contains("REJECTED")
            || err_f.code.contains("ESCAPE")
            || err_f.code.contains("UNAPPROVED")
            || err_f.code.contains("FORBIDDEN")
            || err_f.code.contains("OVERPRIVILEGED");
        if is_high_risk {
            return Err(CoreError::HighRiskFieldRejected(format!(
                "[{}] {}",
                err_f.code, err_f.message
            )));
        }
        return Err(CoreError::Validation(format!(
            "[{}] {}",
            err_f.code, err_f.message
        )));
    }

    let mut action_executors = BTreeMap::new();
    for ro in ["status", "logs", "probe", "diff", "detach"] {
        action_executors.insert(ro.to_string(), ActionExecutor::LocalDriver);
    }
    let runtime_exec = if manifest.upgrade.authority == UpgradeAuthority::ManualOnly {
        ActionExecutor::ObserveOnly
    } else {
        ActionExecutor::LocalDriver
    };
    for lc in ["start", "stop", "restart", "reload"] {
        action_executors.insert(lc.to_string(), runtime_exec);
    }
    let config_exec = if origin == ClaimOrigin::SharedReference {
        ActionExecutor::ObserveOnly
    } else {
        runtime_exec
    };
    action_executors.insert("configure".to_string(), config_exec);
    let upg_exec = match manifest.upgrade.authority {
        UpgradeAuthority::Keel => ActionExecutor::LocalDriver,
        UpgradeAuthority::Upstream => ActionExecutor::UpstreamAdapter,
        UpgradeAuthority::ManualOnly => ActionExecutor::Denied,
    };
    action_executors.insert("upgrade".to_string(), upg_exec);
    let uninst_exec = if origin == ClaimOrigin::ManagedCreated {
        ActionExecutor::LocalDriver
    } else {
        ActionExecutor::Denied
    };
    action_executors.insert("uninstall".to_string(), uninst_exec);

    let app_version = app_version_override
        .map(ToString::to_string)
        .or_else(|| manifest.source.default_version.clone())
        .unwrap_or_else(|| "inherited".to_string());

    Ok(InstanceBinding {
        instance_id: instance_id.to_string(),
        recipe_id: manifest.id.clone(),
        recipe_version: manifest.version.clone(),
        recipe_spec_digest: manifest.spec_digest(),
        app_version,
        driver: manifest.driver,
        scope: effective_scope,
        service_user: effective_user,
        origin,
        upgrade_authority: manifest.upgrade.authority,
        action_executors,
        params: effective_params,
        rendered_files,
        rendered_file_contents,
        rendered_components,
        rendered_compose_projects,
        rendered_timers,
        rendered_persistent_paths,
        rendered_probes,
    })
}
