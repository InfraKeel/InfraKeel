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

### In-Place Host Inspection & Zero-Mutation Adoption

```sh
# Read-only host inspection (no implicit writes or installations)
keel inspect --json

# Plan and apply zero-mutation adoption (defaults to inherited authority)
keel adopt plan --catalog ./my-catalog --json
keel apply <plan-id> --json
keel verify --json
keel history --json
```

### Offline & Fresh-Host Path

```sh
# Pack and verify a self-contained offline bundle
keel bundle pack --catalog ./my-catalog --recipe demo-app --out ./demo-app.keel.tar.gz
keel bundle verify ./demo-app.keel.tar.gz

# Install from verified offline bundle or restore stateful data before starting dependents
keel bundle install ./demo-app.keel.tar.gz --json
```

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

