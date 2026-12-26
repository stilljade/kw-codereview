# KW CodeReview Agent v1.3

零越权凭据隔离、证据闭环核验的本地 Git 代码审查一等 CLI（DeepSeek 优先 + Ports & Adapters 架构），同时支持可选的多项目 GitLab Merge Request 自动巡检、飞书聚合通知与只读可观测性看板。

## Quick Start：本机零配置极速使用（`kwcr check`，DeepSeek 优先）

**无需 GitLab / GitHub Token、飞书 Webhook、项目路由 YAML 或手动开启双终端**——只需配置 1 个模型 API Key（默认使用 DeepSeek 官方 `https://api.deepseek.com` + `deepseek-chat`，原生兼容 `deepseek-reasoner`、`deepseek-flash` 与任意 OpenAI 兼容接口），即可在任意本地 Git 仓库一条命令完成：

> 本地只读快照（对用户 `.git` 与工作区 100% 零污染） → 风险/锁文件结构预检 → 进程内短路径 UDS 网关脱敏与计费 → 只读工具取证循环 → P0 怀疑论反证复核 → Verifier 代码锚点核验 → 终端 Markdown / JSON 报告。
>
> *说明：GitLab / GitHub / 飞书 / Dashboard 均为可选外围集成，本地日常研发与 CI 门禁仅使用 `kwcr check` 即可独立运行。*

### 1. 配置模型密钥（严禁在 CLI 参数中明文传 `--api-key`）

写入本机私有环境文件 `~/.kwcr.env` 并收紧权限为 `0600`：

```sh
cat <<'EOF' > ~/.kwcr.env
DEEPSEEK_API_KEY="sk-your-deepseek-key"
# 可选覆盖：
# DEEPSEEK_MODEL="deepseek-chat"
# DEEPSEEK_BASE_URL="https://api.deepseek.com"
EOF
chmod 600 ~/.kwcr.env
```

（亦可通过环境变量 `KW_API_KEY` / `DEEPSEEK_API_KEY` / `OPENAI_API_KEY` 或 `--env-file <path>` 传入，显式环境变量优先级高于文件。）

### 2. 一条命令审查本地 Git 变更

```sh
# 审查当前工作区全部未提交变更（含未跟踪新文件，自动尊重 .gitignore）
kwcr check

# 仅审查 git add 暂存区变更（适合 pre-commit 钩子）
kwcr check --staged --fail-on p0

# 对比目标分支基线（已提交变更，或加 --include-uncommitted 合并工作区）
kwcr check --base main
kwcr check --base main --include-uncommitted

# 审查指定提交区间并原子导出 0600 报告文件
kwcr check --range HEAD~3..HEAD --out ./review-report.md
kwcr check --range main...feature-branch --format json --out ./review-report.json

# 可选持久化审查记录至本地 SQLite，并用 inspect 汇总成本与命中率统计
kwcr check --staged --db ./state/local-reviews.sqlite
kwcr inspect --stats --db ./state/local-reviews.sqlite
```

若目标仓库根目录存在 `.kwcr-rules.md` 或 `.kwcr/rules.md`（需包含非空 `## Do-Not-Flag` 章节且不得削弱全局安全底线），`kwcr check` 会自动校验并叠加项目级规则；若校验不通过则给出告警并安全回退至全局默认规则。

### 3. 审查大脑特性：0-Token 桌面地图、团队直觉模板与黄金评测集

- **0-Token 桌面地图（上下文预取 + 业务风险分级探针）**：在本地 `kwcr check` / `kwcr eval` 与生产 `kwcr review` 执行入口零模型调用单次完成两项静态预取——（1）从被改动的业务源码提取具名函数/类/方法（支持 TS/JS、Python、Go、Java/Kotlin/Swift）并有界检索跨文件调用点（即时截断防 OOM），经 `<untrusted_data type="context_map">` 安全转义注入首轮上下文，引导模型按「扶水杯协议」先查上游中间件/白名单/唯一约束防护再下结论；（2）对鉴权、计费账务、SQL 数据完整性、并发幂等、外部 I/O 超时、凭据与注入 6 类线上盲区自动生成确定性业务风险探针（`biz-risk-*`，`risk: "normal"`）纳入 `manifestHash`（确定性供应链异常如 lockfile 保持 `risk: "high"` 受 Verifier 强制 closure 硬门禁约束）。
- **`.kwcr-rules.md` 团队专属直觉模板**：可直接将 `config/project-rules.md.example` 复制到任意业务仓库根目录并命名为 `.kwcr-rules.md`（仅保留 `## 本项目线上必查红线` 与 `## Do-Not-Flag 负面清单` 两栏），沉淀团队特有的领域红线与防误报边界：
  ```sh
  cp config/project-rules.md.example /path/to/your-repo/.kwcr-rules.md
  ```
- **12 例黄金 Diff 评测集（`kwcr eval`）**：内置 6 例真实线上盲区缺陷（`true_positive`）+ 6 例反证防误报陷阱（`false_positive_trap`），隔离 Git 元数据与工作目录，端到端量化评测召回率（Recall）、陷阱误报率（False Positive Rate）、发现级精确率（Finding Precision，计入额外确认误报 Spurious Findings）、用例级精确率（Case Precision）、未完成用例数（Incomplete，`PARTIAL`/`FAILED`/`CANCELED` 严禁通过）、Verifier 核验通过率与单题 Token 成本：
  ```sh
  # 0-Token 离线列出全部 12 个黄金评测用例（无需 API Key）
  kwcr eval --list

  # 运行完整 12 例黄金评测集并导出 0600 成绩单
  kwcr eval --out ./eval-report.md
  kwcr eval --case tp-01-concurrency-double-spend,fp-01-upstream-auth-middleware --format json --out ./eval-subset.json
  ```

---

## 一等 CLI 子命令总览（12 个）

所有子命令均支持 `--help` 查看详细参数与环境变量约定：

| 子命令 | 定位与职责 |
| :--- | :--- |
| `kwcr check` | **本机零配置一等审查入口（DeepSeek 优先）**：对本地任意 Git 仓库执行 100% 零污染只读快照、0-Token 桌面地图预取、进程内临时 UDS 网关计费、工具取证、P0 怀疑论复核与锚点核验，输出 Markdown / JSON 报告 |
| `kwcr eval` | **黄金 Diff 评测集基准入口**：对内置（或自定义）12 例真阳性与反证陷阱用例运行端到端隔离 Git 审查，输出召回率、误报率、精确率、核验率与成本成绩单（`--list` 无需 API Key） |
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

## 本地开发与验证

要求 Node `>= 22.19.0`，且内置 SQLite 通过启动时的 WAL-reset 修复校验（推荐 Node 24.x、SQLite `>= 3.51.3`）。

```sh
pnpm install
pnpm typecheck
pnpm build
pnpm test
```

单跑关键测试集示例：

```sh
node --import tsx --test tests/unit/local-check.test.ts tests/unit/storage.test.ts
node --import tsx --test tests/protocol-smoke/gateway-and-runner.test.ts
node --import tsx --test tests/fault-injection/discovery-and-commands.test.ts tests/fault-injection/concurrency-lease-supervisor.test.ts
```

所有自动化测试仅使用脱敏假凭据与本地 mock。SQLite 数据库位于本机文件系统，由独立服务账号（如 `kwcr-svc`）在 `0700` 权限目录中初始化。

## 最小凭据边界表（Fail-Closed 隔离）

每个进程严格只持有本职责所需的最小凭据，启动前强制执行 fail-closed 环境变量拦截，检测到任何越界密钥即拒绝启动：

| 进程 / 子命令 | 允许持有的核心凭据 | 严格禁止持有的凭据 / 参数 |
| :--- | :--- | :--- |
| `kwcr check` / `kwcr eval` | `KW_API_KEY` / `DEEPSEEK_API_KEY` / `OPENAI_API_KEY`（由进程内隔离 UDS 网关持有，审查循环仅持短生命周期 `taskToken`；`kwcr eval --list` 零凭据运行） | 严禁 CLI `--api-key` 明文传参；无需任何 GitLab / 飞书凭据 |
| `kwcr serve` | `GITLAB_READ_TOKEN`、（按模式）`KW_WEBHOOK_SECRET`、`KW_INTERNAL_AUTH_SECRET`、（按需）独立 `KW_DASHBOARD_AUTH_TOKEN` | `DEEPSEEK_API_KEY`、`GITLAB_WRITE_TOKEN`、`FEISHU_*` |
| `kwcr gateway` | `DEEPSEEK_API_KEY`、`KW_GATEWAY_ADMIN_TOKEN` | `GITLAB_READ_TOKEN`、`GITLAB_WRITE_TOKEN`、`FEISHU_*` |
| `kwcr review` / `kwcr verify` | 仅短生命周期 `KW_TASK_TOKEN`（`review`）/ 零凭据（`verify`） | `DEEPSEEK_API_KEY`、`GITLAB_WRITE_TOKEN`、`FEISHU_*` |
| `kwcr publish` | `GITLAB_WRITE_TOKEN` | `DEEPSEEK_API_KEY`、`FEISHU_*` |
| `kwcr feishu-flush` | `FEISHU_WEBHOOK_MAP`、`FEISHU_SIGN_SECRET_MAP` | `GITLAB_WRITE_TOKEN`（及业务写凭据） |
| `kwcr dashboard` | 仅独立 `KW_DASHBOARD_AUTH_TOKEN`（仅环境变量传入，禁止 CLI 参数） | `DEEPSEEK_API_KEY`、`GITLAB_READ_TOKEN`、`GITLAB_WRITE_TOKEN`、`FEISHU_*`、`KW_WEBHOOK_SECRET` |

## 外围服务集成：Day-1 接入步骤（可选：GitLab Pull-Only + `preview_only`）

当需要将 `kwcr` 部署为团队级 GitLab MR 自动化巡检与飞书通知服务时，按以下步骤接入外围集成：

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
