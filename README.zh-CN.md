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

### 原位只读观测、零变更接管与日常生命周期

```sh
# 只读宿主观测（不初始化 /var/lib/keel，不唤醒休眠 socket 或用户会话）
keel inspect --json

# 原位零变更接管计划与提交（默认 inherited 权限，优先解析 /etc/keel/host.toml desired_instances）
keel adopt plan --catalog ./my-catalog --json
keel apply <plan-id> --json
keel verify --json
keel history --json

# 已认领实例的日常运维命令
keel service status demo-app --json
keel service logs demo-app --lines 50 --json
keel service probe demo-app --json
keel service diff demo-app --catalog ./my-catalog --json
keel service restart demo-app --json

# 三轴独立配置变更与多组件 Compose 单组件升级计划
keel config plan demo-app --catalog ./my-catalog --inputs-file ./inputs.toml --json
keel upgrade plan demo-stack --catalog ./my-catalog --to-version 1.2.0 --component web --json

# 零重启解绑（含旧写者回交核验）与五类资源分级卸载
keel detach demo-app --json
keel uninstall demo-app --json
```

### 离线包、按需固定版本获取、状态恢复与 OpenSSH 多机恢复入口

```sh
# 按 40 位固定提交哈希按需拉取单个配方（有字节与请求数上限，绝不回退全仓克隆）
keel catalog fetch --base-url https://raw.example.invalid/catalog --revision <40-hex-sha> --recipe demo-app --out-dir ./staged-catalog --json

# 打包、校验并安装离线配方包
keel bundle pack --catalog ./my-catalog --recipe demo-app --out ./demo-app.keel.tar.gz
keel bundle verify ./demo-app.keel.tar.gz
keel bundle install ./demo-app.keel.tar.gz --inputs-file ./inputs.toml --json

# 暂存区一致性状态恢复（切换在用数据前完成摘要、属主权限、SQLite 完整性与行数校验并写入就绪证明）
keel backup restore --snapshot-dir ./snap-01 --snapshot-id snap-001 --consistency-group app-primary --json

# 账本在线一致性备份迁移、派生锁重建与 OpenSSH 受限通道幂等回查
keel host rebuild-lock --json
keel host migrate-state --backup ./state-v1.bkp --json
keel fleet rollout-bundle --inventory ./fleet.toml --batch-id batch-001 --remote-bundle /var/cache/demo-app.keel.tar.gz --json
keel fleet query-operation --inventory ./fleet.toml --target node-02 --idempotency-key batch-001:node-02 --json
```

## 责任模型、已知限制与凭据卫生

- **资源来源与操作执行权分离**：严格区分资源来源（`inherited`、`managed_created`、`upstream_created`、`shared_reference`）与动作执行者（`local_driver`、`upstream_adapter`、`observe_only`、`denied`）。历史继承、上游创建与共享引用的文件在 `detach` 或默认 `uninstall` 时绝不删除。
- **凭据不入命令行参数**：命令行明文凭据开关（`--token`、`--password`、`--secret`）在派发前直接拒绝；敏感材料须通过 `--secret-file <path>` 或受限凭据文件提供，确保凭据不出现在 `/proc/<pid>/cmdline`、计划、日志、回执或错误 JSON 中。
- **冻结与人工恢复入口**：当前向数据库迁移（`requires_db_forward_migration = true`）后业务探针失败，或在已发生受管业务变更后请求 `--handback-legacy` 回交旧写者时，宿主自动进入写冻结（`FORWARD_MIGRATION_FROZEN`），期间保留全部只读观测与历史回查命令，禁止其他写入口绕过冻结。
- **平台与拓扑边界**：面向 Ubuntu 24.04 LTS（`x86_64-unknown-linux-gnu`），支持 `systemd`（`system` / `user`）、Docker Compose v2、`apt`/`dpkg`、Nginx 及标准 OpenSSH 受限 `keel rpc --stdio`；不引入中心控制服务、专属账号、常驻 Agent 或强制 WebUI。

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
