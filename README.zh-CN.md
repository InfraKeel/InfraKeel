# InfraKeel

[English](README.md) · 简体中文 · [Apache-2.0](LICENSE)

InfraKeel（`keel`）是一款基于 Rust 的开源 Linux 单机与多机应用管理 CLI。它支持在不改动现有业务配置、不触发意外重启的前提下原位接管既有 `systemd`、Docker Compose、APT 与 Nginx 工作负载，基于显式业务健康探针执行可解释的升级与有界补偿，利用已校验离线包与备份在全新主机恢复有状态应用，并通过标准 OpenSSH（`keel rpc --stdio`）管理多台主机，无需中心控制面、云账号、每机 Git 或强制常驻守护进程。

## 工作区结构

| Crate | 职责边界 |
| --- | --- |
| `keel-core` | 纯领域模型（`Host`、`Instance`、`Component`、`Resource`、`Claim`、`Observation`、`Plan`、`Operation`、`Receipt`）、`catalog.toml` 与 `recipe.toml` v1 规范、安全静态检查、迁移规划、三轴差异计算、授权规则与 JSON Schema 导出 |
| `keel-api` | 版本化请求/响应信封（`schema_version`、`request_id`、`target_identity`、`target_epoch`、`principal`、`capabilities`、`expected_generation`）、结构化错误码与确定性凭据脱敏 |
| `keel-host` | 独占宿主观测、宿主级单写锁、`/etc/keel/host.toml` + `/var/lib/keel/state.db` + 派生 `host.lock`、两阶段持久化对账、原生驱动（`systemd`、Docker Compose、APT/dpkg、Nginx）、离线包、备份恢复与 `keel rpc --stdio` |
| `keel` | 供 CLI 文本、CLI `--json` 与库调用共享的统一管理用例与 `keel` 可执行程序 |

## 快速开始

### 首次使用（零账号本地目录）

```sh
keel catalog init ./my-catalog
keel catalog doctor ./my-catalog
keel recipe init ./my-catalog/recipes/demo-app --driver systemd
keel recipe lint ./my-catalog
keel recipe test ./my-catalog
keel schema export --out-dir ./my-catalog/schemas
```

### 原位只读观测与零变更接管

```sh
keel inspect --json
keel adopt plan --catalog ./my-catalog --json
keel apply <plan-id> --json
keel verify --json
keel history --json
```

### 离线与空盘恢复路径

```sh
keel bundle pack --catalog ./my-catalog --recipe demo-app --out ./demo-app.keel.tar.gz
keel bundle verify ./demo-app.keel.tar.gz
keel bundle install ./demo-app.keel.tar.gz --json
```

## 构建与验证

首要验证目标为 **Ubuntu 24.04 LTS (`x86_64-unknown-linux-gnu`)**，使用 Rust **1.97.1+**（Edition 2024）；`x86_64-unknown-linux-musl` 作为独立兼容目标。

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
```

## 许可证

采用 [Apache License, Version 2.0](LICENSE) 开源许可，第三方依赖声明见 [NOTICE](NOTICE)。
