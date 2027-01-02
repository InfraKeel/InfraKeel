use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use keel::{ManagementCommand, ManagementService};
use keel_api::SecretRedactor;
use keel_core::{Capability, DriverKind, ExecutionScope};
use keel_host::{RpcEndpoint, RpcServerConfig};

#[derive(Debug, Parser)]
#[command(
    name = "keel",
    version,
    about = "InfraKeel Linux application adoption, upgrade, restore, and OpenSSH fleet CLI"
)]
struct Cli {
    /// Emit deterministic machine-readable JSON without interactive chatter
    #[arg(long, global = true)]
    json: bool,

    /// Host filesystem root (defaults to `/` on Unix, or `KEEL_ROOT`)
    #[arg(long, global = true)]
    root: Option<PathBuf>,

    /// Authenticated operator principal identifier
    #[arg(long, global = true)]
    principal: Option<String>,

    /// Explicit idempotency key for write commands
    #[arg(long, global = true)]
    idempotency_key: Option<String>,

    /// Optional credential/token flag (automatically scrubbed by SecretRedactor)
    #[arg(long, global = true, hide = true)]
    token: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Observe host identity, capabilities, and workloads without mutating or initializing files
    Inspect,

    /// Plan zero-mutation adoption of existing workloads
    Adopt {
        #[command(subcommand)]
        sub: AdoptSub,
    },

    /// Apply a previously generated and bound plan
    Apply {
        /// Plan identifier (`plan-...`)
        plan_id: Option<String>,

        /// Optional target override (used to verify strict plan binding enforcement)
        #[arg(long)]
        target: Option<String>,
    },

    /// Detach a claimed instance with zero deletions and zero service restarts
    Detach { instance_id: String },

    /// Verify current host claims, derived lock consistency, and health states
    Verify,

    /// List durable operation and receipt history
    History,

    /// Query a specific durable operation record
    Operation {
        #[command(subcommand)]
        sub: OperationSub,
    },

    /// Initialize, check, or migrate recipe catalogs
    Catalog {
        #[command(subcommand)]
        sub: CatalogSub,
    },

    /// Scaffold, lint, or test application recipes
    Recipe {
        #[command(subcommand)]
        sub: RecipeSub,
    },

    /// Export canonical JSON Schemas directly from `keel`
    Schema {
        #[command(subcommand)]
        sub: SchemaSub,
    },

    /// Native driver inspection and service lifecycle operations
    Service {
        #[command(subcommand)]
        sub: ServiceSub,
    },

    /// Pack, verify, and install verified offline recipe bundles
    Bundle {
        #[command(subcommand)]
        sub: BundleSub,
    },

    /// Verify and restore stateful off-host application backups
    Backup {
        #[command(subcommand)]
        sub: BackupSub,
    },

    /// Host ledger maintenance utilities
    Host {
        #[command(subcommand)]
        sub: HostSub,
    },

    /// Restricted target-side stdio RPC endpoint for OpenSSH forced-command accounts
    Rpc {
        #[arg(long)]
        stdio: bool,
        #[arg(long, default_value = "ssh-operator")]
        authenticated_principal: String,
        #[arg(
            long,
            value_delimiter = ',',
            default_value = "inspect,plan-adopt,apply-adopt,apply-install,detach"
        )]
        allowed_capabilities: Vec<CapabilityArg>,
        #[arg(long)]
        readonly_v0: bool,
        #[arg(long, default_value_t = 300)]
        max_session_secs: u64,
        #[arg(long, default_value_t = 4)]
        max_concurrent: usize,
        #[arg(long, default_value_t = 0)]
        per_request_hold_ms: u64,
        #[arg(long)]
        drop_response_after_commit: bool,
    },

    /// Explicit OpenSSH fleet inspection, serial rollout, and idempotency lookup
    Fleet {
        #[command(subcommand)]
        sub: FleetSub,
    },
}

#[derive(Debug, Subcommand)]
enum AdoptSub {
    /// Build a zero-mutation adoption plan from a recipe catalog
    Plan {
        #[arg(long)]
        catalog: PathBuf,
        #[arg(long)]
        instance: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum OperationSub {
    /// Retrieve an operation by ID
    Get { operation_id: String },
}

#[derive(Debug, Subcommand)]
enum CatalogSub {
    /// Initialize a catalog in an empty, template-copied, or existing directory
    Init {
        dir: PathBuf,
        #[arg(long)]
        existing: bool,
    },
    /// Verify catalog schema, recipe validity, and separation of examples
    Doctor { dir: PathBuf },
    /// Preview or execute migration of legacy catalog formats
    Migrate {
        dir: PathBuf,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        restore_backup: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DriverArg {
    Systemd,
    Compose,
    Apt,
    Nginx,
}

impl From<DriverArg> for DriverKind {
    fn from(v: DriverArg) -> Self {
        match v {
            DriverArg::Systemd => Self::Systemd,
            DriverArg::Compose => Self::Compose,
            DriverArg::Apt => Self::Apt,
            DriverArg::Nginx => Self::Nginx,
        }
    }
}

#[derive(Debug, Subcommand)]
enum RecipeSub {
    /// Scaffold a synthetic v1 recipe
    Init {
        dir: PathBuf,
        #[arg(long, value_enum, default_value = "systemd")]
        driver: DriverArg,
    },
    /// Statically lint a catalog or single recipe directory
    Lint {
        path: PathBuf,
        #[arg(long)]
        include_examples: bool,
    },
    /// Render and test all recipes in a catalog
    Test {
        dir: PathBuf,
        #[arg(long)]
        include_examples: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SchemaSub {
    /// Export JSON Schemas for catalog, recipe, host, instance, and plan
    Export {
        #[arg(long)]
        out_dir: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ScopeArg {
    System,
    User,
}

impl From<ScopeArg> for ExecutionScope {
    fn from(v: ScopeArg) -> Self {
        match v {
            ScopeArg::System => ExecutionScope::System,
            ScopeArg::User => ExecutionScope::User,
        }
    }
}

#[derive(Debug, Subcommand)]
enum ServiceSub {
    /// Observe a systemd unit across system/user scopes, socket activation, and timers
    UnitStatus {
        unit_name: String,
        #[arg(long, value_enum)]
        scope: Option<ScopeArg>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        live: bool,
    },
    /// Inspect Nginx shared includes, symlinks, and TLS certificate fingerprints
    NginxTopology,
}

#[derive(Debug, Subcommand)]
enum BundleSub {
    /// Pack a recipe and its templates into a verified `.tar.gz` offline bundle
    Pack {
        #[arg(long)]
        catalog: PathBuf,
        #[arg(long)]
        recipe: String,
        #[arg(long, default_value = "x86_64")]
        arch: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify bundle integrity, architecture, path boundaries, and SHA-256 digests
    Verify {
        bundle: PathBuf,
        #[arg(long, default_value = "x86_64")]
        arch: String,
    },
    /// Install a verified offline bundle onto the host
    Install {
        bundle: PathBuf,
        #[arg(long)]
        instance: Option<String>,
        #[arg(long)]
        data_verified_ready: bool,
    },
}

#[derive(Debug, Subcommand)]
enum BackupSub {
    /// Restore and verify a stateful snapshot (UID/GID, mode, SQLite row counts, login digest)
    Restore {
        #[arg(long)]
        snapshot_dir: PathBuf,
        #[arg(long)]
        snapshot_id: String,
        #[arg(long)]
        consistency_group: String,
    },
}

#[derive(Debug, Subcommand)]
enum HostSub {
    /// Rebuild derived `/var/lib/keel/host.lock` from the authoritative SQLite ledger
    RebuildLock,
    /// Rotate host identity and trust epoch after host reinstallation
    RotateEpoch {
        #[arg(long)]
        new_host_id: Option<String>,
    },
    /// Upgrade state ledger schema from v0.1 (v1) to v0.2 (v2) or roll back from backup
    MigrateState {
        #[arg(long)]
        backup: PathBuf,
        #[arg(long)]
        rollback: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CapabilityArg {
    Inspect,
    #[value(alias = "plan_adopt")]
    PlanAdopt,
    #[value(alias = "plan_mutate")]
    PlanMutate,
    #[value(alias = "apply_adopt")]
    ApplyAdopt,
    #[value(alias = "apply_upgrade")]
    ApplyUpgrade,
    #[value(alias = "apply_install")]
    ApplyInstall,
    #[value(alias = "apply_restore")]
    ApplyRestore,
    #[value(alias = "manage_lifecycle")]
    ManageLifecycle,
    Detach,
    Uninstall,
    #[value(alias = "purge_data")]
    PurgeData,
    #[value(alias = "fleet_dispatch")]
    FleetDispatch,
}

impl From<CapabilityArg> for Capability {
    fn from(v: CapabilityArg) -> Self {
        match v {
            CapabilityArg::Inspect => Self::Inspect,
            CapabilityArg::PlanAdopt => Self::PlanAdopt,
            CapabilityArg::PlanMutate => Self::PlanMutate,
            CapabilityArg::ApplyAdopt => Self::ApplyAdopt,
            CapabilityArg::ApplyUpgrade => Self::ApplyUpgrade,
            CapabilityArg::ApplyInstall => Self::ApplyInstall,
            CapabilityArg::ApplyRestore => Self::ApplyRestore,
            CapabilityArg::ManageLifecycle => Self::ManageLifecycle,
            CapabilityArg::Detach => Self::Detach,
            CapabilityArg::Uninstall => Self::Uninstall,
            CapabilityArg::PurgeData => Self::PurgeData,
            CapabilityArg::FleetDispatch => Self::FleetDispatch,
        }
    }
}

#[derive(Debug, Subcommand)]
enum FleetSub {
    /// Query status across explicitly registered SSH targets
    Status {
        #[arg(long)]
        inventory: PathBuf,
        #[arg(long, value_delimiter = ',')]
        targets: Vec<String>,
        #[arg(long, default_value_t = 10000)]
        timeout_ms: u64,
    },
    /// Execute a serial bundle rollout across registered targets (halts immediately on failure/unknown)
    RolloutBundle {
        #[arg(long)]
        inventory: PathBuf,
        #[arg(long, value_delimiter = ',')]
        targets: Vec<String>,
        #[arg(long)]
        batch_id: String,
        #[arg(long)]
        remote_bundle: PathBuf,
        #[arg(long)]
        instance: Option<String>,
        #[arg(long, default_value_t = 15000)]
        timeout_ms: u64,
    },
    /// Query a target by original idempotency key after disconnect or initiator restart
    QueryOperation {
        #[arg(long)]
        inventory: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long)]
        idempotency_key: String,
        #[arg(long, default_value_t = 10000)]
        timeout_ms: u64,
    },
}

fn default_root_path() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/")
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir().join("keel-default-root")
    }
}

fn main() -> ExitCode {
    let raw_argv: Vec<String> = std::env::args().collect();
    let cli = Cli::parse();

    let mut redactor = SecretRedactor::new();
    if let Some(tok) = &cli.token {
        redactor.register_secret(tok.clone());
    }
    for (k, v) in std::env::vars() {
        let upper = k.to_ascii_uppercase();
        if upper.contains("SECRET") || upper.contains("TOKEN") || upper.contains("PASSWORD") {
            redactor.register_secret(v);
        }
    }
    let _sanitized_argv = redactor.sanitize_argv(&raw_argv);

    let root = cli
        .root
        .or_else(|| std::env::var("KEEL_ROOT").ok().map(PathBuf::from))
        .unwrap_or_else(default_root_path);
    let principal = cli
        .principal
        .or_else(|| std::env::var("KEEL_PRINCIPAL").ok())
        .unwrap_or_else(|| "local-operator".to_string());
    let mut service = ManagementService::new_linux(root.clone(), principal, redactor);
    service.idempotency_key = cli.idempotency_key;

    let cmd = match cli.command {
        Commands::Inspect => ManagementCommand::Inspect,
        Commands::Adopt {
            sub: AdoptSub::Plan { catalog, instance },
        } => ManagementCommand::AdoptPlan {
            catalog_dir: catalog,
            instance,
        },
        Commands::Apply { plan_id, target } => match plan_id {
            Some(pid) => ManagementCommand::Apply {
                plan_id: pid,
                target_override: target,
            },
            None => ManagementCommand::RequireInteractiveConfirmation,
        },
        Commands::Detach { instance_id } => ManagementCommand::Detach { instance_id },
        Commands::Verify => ManagementCommand::Verify,
        Commands::History => ManagementCommand::History,
        Commands::Operation {
            sub: OperationSub::Get { operation_id },
        } => ManagementCommand::OperationGet { operation_id },
        Commands::Catalog { sub } => match sub {
            CatalogSub::Init { dir, existing } => ManagementCommand::CatalogInit { dir, existing },
            CatalogSub::Doctor { dir } => ManagementCommand::CatalogDoctor { dir },
            CatalogSub::Migrate {
                dir,
                dry_run,
                restore_backup,
            } => ManagementCommand::CatalogMigrate {
                dir,
                dry_run,
                restore_backup,
            },
        },
        Commands::Recipe { sub } => match sub {
            RecipeSub::Init { dir, driver } => ManagementCommand::RecipeInit {
                dir,
                driver: driver.into(),
            },
            RecipeSub::Lint {
                path,
                include_examples,
            } => ManagementCommand::RecipeLint {
                path,
                include_examples,
            },
            RecipeSub::Test {
                dir,
                include_examples,
            } => ManagementCommand::RecipeTest {
                dir,
                include_examples,
            },
        },
        Commands::Schema {
            sub: SchemaSub::Export { out_dir },
        } => ManagementCommand::SchemaExport { out_dir },
        Commands::Service { sub } => match sub {
            ServiceSub::UnitStatus {
                unit_name,
                scope,
                user,
                live,
            } => ManagementCommand::ServiceUnitStatus {
                unit_name,
                scope: scope.map(Into::into),
                user,
                live,
            },
            ServiceSub::NginxTopology => ManagementCommand::ServiceNginxTopology,
        },
        Commands::Bundle { sub } => match sub {
            BundleSub::Pack {
                catalog,
                recipe,
                arch,
                out,
            } => ManagementCommand::BundlePack {
                catalog_dir: catalog,
                recipe_id: recipe,
                target_arch: arch,
                out_path: out,
            },
            BundleSub::Verify { bundle, arch } => ManagementCommand::BundleVerify {
                bundle_path: bundle,
                expected_arch: arch,
            },
            BundleSub::Install {
                bundle,
                instance,
                data_verified_ready,
            } => ManagementCommand::BundleInstall {
                bundle_path: bundle,
                instance_id: instance,
                data_verified_ready,
            },
        },
        Commands::Backup {
            sub:
                BackupSub::Restore {
                    snapshot_dir,
                    snapshot_id,
                    consistency_group,
                },
        } => ManagementCommand::BackupRestore {
            snapshot_dir,
            snapshot_id,
            consistency_group,
        },
        Commands::Host { sub } => match sub {
            HostSub::RebuildLock => ManagementCommand::HostRebuildLock,
            HostSub::RotateEpoch { new_host_id } => {
                ManagementCommand::HostRotateEpoch { new_host_id }
            }
            HostSub::MigrateState { backup, rollback } => ManagementCommand::HostMigrateState {
                backup_path: backup,
                rollback,
            },
        },
        Commands::Rpc {
            stdio,
            authenticated_principal,
            allowed_capabilities,
            readonly_v0,
            max_session_secs,
            max_concurrent,
            per_request_hold_ms,
            drop_response_after_commit,
        } => {
            if !stdio {
                eprintln!(
                    "error: `keel rpc` requires `--stdio` (fixed OpenSSH forced-command transport)"
                );
                return ExitCode::from(10);
            }
            let cfg = RpcServerConfig {
                authenticated_principal,
                allowed_capabilities: allowed_capabilities.into_iter().map(Into::into).collect(),
                readonly_v0,
                max_session_secs,
                max_concurrent,
                per_request_hold_ms,
                drop_response_after_commit,
            };
            let ep = RpcEndpoint::new_linux(root, cfg, SecretRedactor::new());
            let code = ep.serve_stdio();
            return ExitCode::from(code.clamp(0, 255) as u8);
        }
        Commands::Fleet { sub } => match sub {
            FleetSub::Status {
                inventory,
                targets,
                timeout_ms,
            } => ManagementCommand::FleetStatus {
                inventory_path: inventory,
                targets,
                timeout_ms,
            },
            FleetSub::RolloutBundle {
                inventory,
                targets,
                batch_id,
                remote_bundle,
                instance,
                timeout_ms,
            } => ManagementCommand::FleetRolloutBundle {
                inventory_path: inventory,
                targets,
                batch_id,
                remote_bundle_path: remote_bundle,
                instance_id: instance,
                timeout_ms,
            },
            FleetSub::QueryOperation {
                inventory,
                target,
                idempotency_key,
                timeout_ms,
            } => ManagementCommand::FleetQueryOperation {
                inventory_path: inventory,
                target_id: target,
                idempotency_key,
                timeout_ms,
            },
        },
    };

    let outcome = service.execute(cmd);
    if cli.json {
        println!("{}", outcome.json_output);
    } else if outcome.ok {
        println!("{}", outcome.text_output);
    } else {
        eprintln!("{}", outcome.text_output);
    }

    ExitCode::from(outcome.exit_code.clamp(0, 255) as u8)
}
