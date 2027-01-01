# Repository Instructions

- Use short-lived feature branches from `main` and submit pull requests with clear scope and verification summaries.
- Keep all fixtures, tests, documentation, and error vectors strictly synthetic. Never commit real hostnames, domains, IP addresses, credentials, keys, or operational logs.
- Preserve architectural boundaries across the workspace:
  - `keel-core`: pure domain models, recipe/catalog specifications, planning, diffing, authorization rules, and JSON Schema export.
  - `keel-api`: versioned DTOs, structured error codes, and deterministic credential/secret redaction.
  - `keel-host`: exclusive host observation, locking, SQLite ledger persistence, two-phase reconciliation, native drivers, bundles, backup/restore, and SSH RPC endpoints.
  - `keel`: unified management use-cases and CLI binary (`keel`), ensuring text, `--json`, and library parity without implicit interactive reads on non-TTY streams.
- Run standard workspace verification before merging:
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`
  - `cargo test --workspace --locked`
  - `cargo build --release --locked`
- Merges to `main` do not trigger public releases.
