# KW CodeReview Agent v1.3

多项目、零越权凭据隔离、证据闭环核验的 GitLab Merge Request 自动代码审查与飞书聚合通知系统。

## 一等 CLI 子命令总览（10 个）

所有子命令均支持 `--help` 查看详细参数与环境变量约定：

| 子命令 | 定位与职责 |
| :--- | :--- |
| `kwcr serve` | 控制面编排服务：MR 发现（`pull_only` / `webhook` / `webhook_with_fallback` / `hybrid`）、规则加载、两阶段公平调度、Path A UDS 单写服务与可选只读 `/dashboard` 挂载（支持 `--once` 单轮巡检） |
| `kwcr gateway` | 本地 UDS 模型计费与白名单网关：独占 `DEEPSEEK_API_KEY`，校验租约、预算、全机日预算熔断并签发权威回执 |
| `kwcr ctl` | 运维控制工具：管理 SQLite/Gateway 任务租约（`lease --acquire` / `--revoke`）及全机日预算手动熔断与提额恢复（`pause` / `resume`） |
| `kwcr review` | 零凭据沙箱只读审查循环：校验快照/清单哈希，仅凭短生命周期 `KW_TASK_TOKEN` 通过本地 UDS 调用模型与只读代码工具 |
| `kwcr verify` | 独立零凭据核验器：在父进程冻结输出目录后核验行号/证据哈希/Gateway 权威回执，执行原子 CAS 落库并生成 Outbox 投递 |
| `kwcr publish` | GitLab 出站发布器：独占 `GITLAB_WRITE_TOKEN`，按 Outbox 幂等领发 Summary 与内联评论并校验评论作者身份 |
| `kwcr feishu-flush` | 飞书通知聚合器：独占 `FEISHU_*`，支持 `immediate` / `window` / `weekly-report` 三种模式及 MR 实时状态快照过滤 |
| `kwcr doctor` | 只读环境与配置诊断：校验 Node/SQLite WAL-reset 版本、目录权限、配置文件、规则基线与可选网关健康探针 |
| `kwcr dashboard` | 本地只读可观测性看板：基于 `openReadOnlyDb` 与 `DEFERRED` 快照展示费用、耗时、质量、台账钻取与健康度降噪 |
| `kwcr inspect` | 离线/命令行查询工具：检查单份审查报告（`--report`）或按时间窗口/项目输出 SQLite 统计汇总（`--stats`） |

## 本地验证

要求 Node `>= 22.19.0`，且内置 SQLite 通过启动时的 WAL-reset 修复校验（推荐 Node 24.x、SQLite `>= 3.51.3`）。

```sh
pnpm install
pnpm typecheck
pnpm build
pnpm test
```

单跑关键测试集示例：

```sh
node --import tsx --test tests/protocol-smoke/gateway-and-runner.test.ts
node --import tsx --test tests/fault-injection/discovery-and-commands.test.ts tests/fault-injection/concurrency-lease-supervisor.test.ts
```

所有自动化测试仅使用脱敏假凭据与本地 mock。SQLite 数据库位于本机文件系统，由独立服务账号（如 `kwcr-svc`）在 `0700` 权限目录中初始化。

## 最小凭据边界表（Fail-Closed 隔离）

每个进程严格只持有本职责所需的最小凭据，启动前强制执行 fail-closed 环境变量拦截，检测到任何越界密钥即拒绝启动：

| 进程 / 子命令 | 允许持有的核心凭据 | 严格禁止持有的凭据（检测到即拒绝启动） |
| :--- | :--- | :--- |
| `kwcr serve` | `GITLAB_READ_TOKEN`、（按模式）`KW_WEBHOOK_SECRET`、`KW_INTERNAL_AUTH_SECRET`、（按需）独立 `KW_DASHBOARD_AUTH_TOKEN` | `DEEPSEEK_API_KEY`、`GITLAB_WRITE_TOKEN`、`FEISHU_*` |
| `kwcr gateway` | `DEEPSEEK_API_KEY`、`KW_GATEWAY_ADMIN_TOKEN` | `GITLAB_READ_TOKEN`、`GITLAB_WRITE_TOKEN`、`FEISHU_*` |
| `kwcr review` / `kwcr verify` | 仅短生命周期 `KW_TASK_TOKEN`（`review`）/ 零凭据（`verify`） | `DEEPSEEK_API_KEY`、`GITLAB_WRITE_TOKEN`、`FEISHU_*` |
| `kwcr publish` | `GITLAB_WRITE_TOKEN` | `DEEPSEEK_API_KEY`、`FEISHU_*` |
| `kwcr feishu-flush` | `FEISHU_WEBHOOK_MAP`、`FEISHU_SIGN_SECRET_MAP` | `GITLAB_WRITE_TOKEN`（及业务写凭据） |
| `kwcr dashboard` | 仅独立 `KW_DASHBOARD_AUTH_TOKEN`（仅环境变量传入，禁止 CLI 参数） | `DEEPSEEK_API_KEY`、`GITLAB_READ_TOKEN`、`GITLAB_WRITE_TOKEN`、`FEISHU_*`、`KW_WEBHOOK_SECRET` |

## Day-1 接入步骤（Pull-Only + `preview_only`）

1. **准备配置与目录权限**
   - 基于 `config/project-routes.yaml.example`、`config/account-map.json.example`、`config/review-policy.yaml` 与 `config/default-rules.md` 创建正式配置。
   - 仅在 `project-routes.yaml` 中登记获准试点项目，保持 `discovery.mode: pull_only` 与项目级 `publish_mode: preview_only`（零外发影子模式）。
   - 为单系统运行账号（如 `kwcr-svc`）创建 `0700` 状态与缓存目录（`/opt/kwcr/state`、`/opt/kwcr/cache`）。
2. **分进程准备 `.env.*`（权限 `0600`）**
   - 分别从 `.env.gateway.example`、`.env.serve.example`、`.env.publish.example`、`.env.feishu.example`、`.env.dashboard.example` 生成对应环境文件。
   - 注意：`KW_DASHBOARD_AUTH_TOKEN` 必须独立生成，严禁与 `KW_WEBHOOK_SECRET` 或 `KW_INTERNAL_AUTH_SECRET` 相同。
   - 飞书自定义群机器人无通讯录权限，`account-map.json` 使用人工维护的静态表或独立离线只读同步快照。
3. **运行诊断与单轮验证**
   ```sh
   pnpm build
   node dist/cli/index.js doctor --config config/project-routes.yaml --accounts config/account-map.json --rules config/default-rules.md
   node dist/cli/index.js serve --once --config config/project-routes.yaml --policy config/review-policy.yaml --db ./state/kwcr.sqlite
   ```
4. **部署常驻服务**
   - 按宿主机平台选用 `deploy/systemd/`（含 `kwcr-gateway`、`kwcr-serve`、`kwcr-dashboard` 及 `feishu-window` / `feishu-weekly` timer）或 `deploy/launchd/` 模板，替换安装目录、Node 路径与服务账号。
   - launchd `StartCalendarInterval` 使用宿主机本地时区，需按主机时区折算北京时间周一 `09:00`。
5. **按规程推进灰度切流**
   - 影子模式验收通过后，严格遵循 [运维与值班手册（docs/RUNBOOK.md）](docs/RUNBOOK.md) 中的 6 步互斥切流规程，依次完成旧链路停用、`publish_summary` 灰度、`publish_full` 放量及按需升级 Webhook 混合模式。

## 运维与值班文档

详见 [docs/RUNBOOK.md](docs/RUNBOOK.md)，包含：

- 6 步互斥切流与分钟级回滚操作规程；
- `AMBIGUOUS` 出站投递人工对账与 `resolveAmbiguousDelivery` 裁决指引；
- 全机日预算 80%/100% 熔断与 `kwcr ctl resume` 提额恢复步骤；
- Git 锁自愈告警（PM-543）与常见故障排障清单。
