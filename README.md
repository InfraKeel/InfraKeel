# InfraKeel

English · [简体中文](README.zh-CN.md) · [Apache-2.0](LICENSE)

InfraKeel (`keel`) is an open-source, Rust-based Linux host and multi-machine application management CLI. It adopts existing native `systemd`, Docker Compose, APT, and Nginx workloads in place with zero unintended mutations, verifies upgrades and bounded rollbacks against explicit business health probes, restores stateful applications on fresh hosts from verified offline bundles and backups, and manages multiple machines over standard OpenSSH (`keel rpc --stdio`) without requiring a central control plane, account, or persistent daemon.

## Workspace Architecture

| Crate | Responsibility |
| --- | --- |
| `keel-core` | Pure domain models (`Host`, `Instance`, `Component`, `Resource`, `Claim`, `Observation`, `Plan`, `Operation`, `Receipt`), `catalog.toml` and `recipe.toml` v1 specification, security lints, migration planning, diffing, capability rules, and JSON Schema export |
| `keel-api` | Versioned request/response envelopes (`schema_version`, `request_id`, `target_identity`, `target_epoch`, `principal`, `capabilities`, `expected_generation`), structured error codes, and deterministic secret redaction |
| `keel-host` | Exclusive host observation, single-writer `flock` concurrency, `/etc/keel/host.toml` + `/var/lib/keel/state.db` + derived `host.lock` management, two-phase durable reconciliation, native Linux drivers (`systemd`, Docker Compose, APT/dpkg, Nginx), offline bundles, backup/restore, and `keel rpc --stdio` |
| `keel` | Unified management service callable identically from CLI text, CLI `--json`, and Rust library callers |

## Quick Start

### First Use (Zero Account, Local Directory)

```sh
# Initialize a new recipe catalog in any empty or existing directory
keel catalog init ./my-catalog
keel catalog doctor ./my-catalog

# Scaffold, lint, and test a recipe
keel recipe init ./my-catalog/recipes/demo-app --driver systemd
keel recipe lint ./my-catalog
keel recipe test ./my-catalog

# Export editor JSON Schemas directly from the tool
keel schema export --out-dir ./my-catalog/schemas
```

### In-Place Host Inspection, Zero-Mutation Adoption & Daily Lifecycle

```sh
# Read-only host inspection (never initializes /var/lib/keel or wakes sleeping sockets)
keel inspect --json

# Plan and apply zero-mutation adoption (defaults to inherited authority; reads /etc/keel/host.toml desired_instances)
keel adopt plan --catalog ./my-catalog --json
keel apply <plan-id> --json
keel verify --json
keel history --json

# Daily operations on claimed instances
keel service status demo-app --json
keel service logs demo-app --lines 50 --json
keel service probe demo-app --json
keel service diff demo-app --catalog ./my-catalog --json
keel service restart demo-app --json

# Three-axis configuration & single-component Compose upgrade planning
keel config plan demo-app --catalog ./my-catalog --inputs-file ./inputs.toml --json
keel upgrade plan demo-stack --catalog ./my-catalog --to-version 1.2.0 --component web --json

# Zero-restart detach (or explicit legacy handback check) and 5-class scoped uninstall
keel detach demo-app --json
keel uninstall demo-app --json
```

### Offline, Selective Fetch, Recovery & OpenSSH Fleet Path

```sh
# Selectively fetch one recipe at an exact 40-hex revision without cloning a full repository
keel catalog fetch --base-url https://raw.example.invalid/catalog --revision <40-hex-sha> --recipe demo-app --out-dir ./staged-catalog --json

# Pack, verify, and install a self-contained offline bundle
keel bundle pack --catalog ./my-catalog --recipe demo-app --out ./demo-app.keel.tar.gz
keel bundle verify ./demo-app.keel.tar.gz
keel bundle install ./demo-app.keel.tar.gz --inputs-file ./inputs.toml --json

# Staged stateful restore (verifies digests, UID/GID/mode, SQLite integrity & row counts before switching)
keel backup restore --snapshot-dir ./snap-01 --snapshot-id snap-001 --consistency-group app-primary --json

# Ledger online backup migration, derived lock rebuild, and OpenSSH forced-command fleet recovery
keel host rebuild-lock --json
keel host migrate-state --backup ./state-v1.bkp --json
keel fleet rollout-bundle --inventory ./fleet.toml --batch-id batch-001 --remote-bundle /var/cache/demo-app.keel.tar.gz --json
keel fleet query-operation --inventory ./fleet.toml --target node-02 --idempotency-key batch-001:node-02 --json
```

## Responsibility Model, Known Limits & Credential Hygiene

- **Origin vs. Action Authority**: `keel` separates resource origin (`inherited`, `managed_created`, `upstream_created`, `shared_reference`) from per-action execution authority (`local_driver`, `upstream_adapter`, `observe_only`, `denied`). Inherited, upstream-managed, and shared-reference files are never deleted on `detach` or default `uninstall`.
- **Credential Hygiene**: Plaintext credential CLI flags (`--token`, `--password`, `--secret`) are rejected before dispatch. Pass sensitive material via `--secret-file <path>` or restricted credential files so secrets never enter `/proc/<pid>/cmdline`, plans, logs, receipts, or JSON error envelopes.
- **Freeze & Recovery Gates**: Failed forward-only database migrations (`requires_db_forward_migration = true`) or post-mutation legacy writer handbacks (`detach --handback-legacy`) freeze write operations (`FORWARD_MIGRATION_FROZEN`) while preserving read-only inspection (`inspect`, `verify`, `service status`, `history`, `operation get`) until manual reconciliation completes.
- **Platform Scope**: Qualified on Ubuntu 24.04 LTS (`x86_64-unknown-linux-gnu`) with `systemd`, Docker Compose v2, `apt`/`dpkg`, Nginx, and OpenSSH forced-command stdio RPC (`keel rpc --stdio`). No central server, persistent agent daemon, or WebUI is required.

## Build & Verify

Primary target: **Ubuntu 24.04 LTS (`x86_64-unknown-linux-gnu`)** with Rust **1.97.1+** (Edition 2024). `x86_64-unknown-linux-musl` is supported as a standalone compatibility target.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for third-party attributions.

