# KW CodeReview Agent v1.3 运维与值班手册（RUNBOOK）

本文档面向值班工程师与系统管理员，覆盖多项目切流与回滚、`AMBIGUOUS` 出站投递人工对账、全机日预算熔断恢复，以及 Git 锁自愈告警与常见故障排查。所有示例均使用脱敏占位符（安装目录 `/opt/kwcr`、运行用户 `kwcr-svc`、域名 `gitlab.example.invalid`）。

---

## 1. 6 步互斥切流与回滚操作规程（旧链路 → kwcr v1.3）

切流核心原则：**同一项目在同一时刻只允许一条链路向 GitLab / 飞书外发**，严格禁止双写刷屏；每步完成后必须留存核验回执。

### 1.1 正向切流（6 步）

1. **Step 1：只读自检与配置校验（零外发）**
   - 核对 `/opt/kwcr/config/project-routes.yaml`、`/opt/kwcr/config/review-policy.yaml`、`/opt/kwcr/config/account-map.json` 仅包含获准试点项目，且目标项目 `publish_mode: preview_only`、全局 `discovery.mode: pull_only`。
   - 检查各进程 `.env.*` 权限为 `0600`、`/opt/kwcr/state` 与缓存目录权限为 `0700`，确认凭据隔离无越界。
   - 执行只读诊断：
     ```sh
     /usr/local/bin/node /opt/kwcr/dist/cli/index.js doctor \
       --config /opt/kwcr/config/project-routes.yaml \
       --accounts /opt/kwcr/config/account-map.json \
       --rules /opt/kwcr/config/default-rules.md \
       --gateway-admin-socket /opt/kwcr/state/gateway-admin.sock
     ```

2. **Step 2：启动本地底座并执行影子预览（`preview_only`）**
   - 启动 `kwcr gateway`（与只读 `kwcr dashboard`），再以 `pull_only + preview_only` 启动 `kwcr serve`（可先用 `--once` 验证首轮发现游标与零外发）：
     ```sh
     /usr/local/bin/node /opt/kwcr/dist/cli/index.js serve --once \
       --config /opt/kwcr/config/project-routes.yaml \
       --policy /opt/kwcr/config/review-policy.yaml \
       --db /opt/kwcr/state/kwcr.sqlite
     ```
   - 通过 `kwcr inspect --stats --since 24h` 或只读 Dashboard 核对预览产物、缓存命中率、单 MR 费用与零 Outbox 外发记录。

3. **Step 3：停用目标项目旧链路（互斥锁门）**
   - 在旧链路中**先关闭或摘除**该试点项目的 GitLab 评论与飞书推送触发器（仅停该试点项目，勿影响未切流项目）。
   - 确认旧链路在途任务已清空且无残留重试，避免新旧链路并发写入同一 MR。

4. **Step 4：开启仅汇总外发（`publish_summary`）观察**
   - 将目标项目 `publish_mode` 由 `preview_only` 切换为 `publish_summary`（或经 `KW_PROJECT_PUBLISH_MODE="<pid>:publish_summary"` 灰度放量），仅发布 GitLab Summary 评论，暂不发内联评论与飞书。
   - 观察至少 1 个工作周期（确认无 `429`/`5xx` 异常、无 `AMBIGUOUS` 积压、二审评论更新幂等且不重复发帖）。

5. **Step 5：切换至完整外发（`publish_full` / `gitlab_and_feishu`）**
   - 将目标项目切换为 `publish_full`（同步开启 GitLab Summary + 内联评论 + 飞书窗口/即时聚合），并启用 `kwcr-feishu-window`（每 5 分钟）与 `kwcr-feishu-weekly`（每周一 CST 09:00）。
   - 在只读 Dashboard「健康度与飞书降噪」页核对飞书实际 HTTP 请求数、去重抑制与 `AMBIGUOUS = 0`。

6. **Step 6：按需升级发现模式（`pull_only` → `webhook_with_fallback`）**
   - 当 GitLab 侧配置好项目/群组 Webhook、独立 `KW_WEBHOOK_SECRET` 及严格的 `KW_ALLOWED_HOSTS` / `KW_ALLOWED_ORIGINS` 后，可将 `KW_DISCOVERY_MODE` 切为 `webhook_with_fallback`（保留 5 分钟兜底巡检，避免丢包/乱序漏单）。

### 1.2 紧急回滚规程（分钟级止血）

- **单秒级止血（零外发）**：立即设置 `KW_KILL_SWITCH_PUBLISH=1` 并重启 `kwcr serve`，所有非 `off` 项目自动降级为 `preview_only`（不入 Outbox，不发 GitLab/飞书）。
- **单项目紧急摘除**：设置 `KW_PROJECT_PUBLISH_MODE="<pid>:off"` 或从 `KW_PROJECT_ALLOWLIST` 移除该项目 ID 并重载 `kwcr serve`。
- **全机暂停接单**：执行 `kwcr ctl pause --admin-socket /opt/kwcr/state/gateway-admin.sock` 并设置 `KW_GLOBAL_PAUSE=1`。
- **切回旧链路前互斥核验**：确认 `kwcr` 侧该项目的 `publish_deliveries` 已无 `PENDING` / `RETRY_WAIT` 活跃项（在途 `AMBIGUOUS` 已挂起不自动重试），再重新开启旧链路，严禁双开。

---

## 2. `AMBIGUOUS` 人工对账与 `resolveAmbiguousDelivery` 处理指南

当出站请求已执行 `startOutboxSend`（`send_started_at` 非空）但网络超时、进程崩溃或未拿到明确回执时，系统会将其状态置为 `AMBIGUOUS` 并**永久停止自动重试**，防止向 GitLab 重复刷评或向飞书群重复轰炸。若父级 GitLab `summary` 为 `AMBIGUOUS`，依赖它的飞书 `review` 投递也会被自动阻塞。

### 2.1 对账排查步骤

1. **查询待确认清单（只读）**
   - 在只读 Dashboard「健康度与飞书降噪」/「单 MR 钻取」中查看 `AMBIGUOUS` 队列，或用 SQLite 只读查询：
     ```sh
     sqlite3 -readonly /opt/kwcr/state/kwcr.sqlite \
       "SELECT delivery_id, delivery_key, run_id, channel, item_type, target_id, updated_at
        FROM publish_deliveries WHERE delivery_status = 'AMBIGUOUS' ORDER BY delivery_id;"
     ```
   - 如需检查被父级 GitLab Summary 阻塞的飞书投递，可调用 `StorageRepository.listBlockedByParentDeliveries()` 查看关联记录。

2. **核对远端实际落地状态**
   - **GitLab 通道**：打开对应 MR，检查是否已存在带有该 `run_id` / 摘要指纹的机器人评论，记下真实 `note_id` 与 `#note_<id>` 链接。
   - **飞书通道**：核对目标群组在 `updated_at` 前后是否已收到对应批次卡片（结合批次号与 MR 列表确认）。

3. **执行显式裁决（`resolveAmbiguousDelivery`）**
   - 依据核对结果，在单写维护脚本中调用 `StorageRepository.resolveAmbiguousDelivery({ deliveryKey, status, receipt, nextRetryAt })`（或先停写进程后操作）：
     - **远端确认已送达** → `status: 'SENT'`，并填入回执（GitLab Summary 必须补全 `receipt: { note_id, discussion_url: "https://gitlab.example.invalid/.../merge_requests/<iid>#note_<id>" }`，以便放行下游依赖它的飞书通知）。
     - **远端确认未送达且仍需发送** → `status: 'RETRY_WAIT'`（可设置 `nextRetryAt`），由下轮 `publish` / `feishu-flush` 重新领发。
     - **该版本已被新提交/合并/关闭取代** → `status: 'SUPERSEDED'`（若为 GitLab Summary，系统会自动级联把未发出的下游飞书投递置为 `SKIPPED`）。
     - **不可恢复错误且放弃发送** → `status: 'FAILED_FINAL'`（注意：若为 GitLab Summary，下游飞书会保持阻塞并记录 `gitlab_summary_failed_final_blocking_feishu` 审计事件）。
   - 示例裁决命令（在停机窗口或经单写路径调用）：
     ```sh
     /usr/local/bin/node --input-type=module -e '
       import { openDb, StorageRepository } from "/opt/kwcr/dist/storage/index.js";
       const db = openDb("/opt/kwcr/state/kwcr.sqlite");
       try {
         const repo = new StorageRepository(db);
         const ok = repo.resolveAmbiguousDelivery({
           deliveryKey: "<DELIVERY_KEY>",
           status: "SENT",
           receipt: {
             note_id: 12345,
             discussion_url: "https://gitlab.example.invalid/group/repo/-/merge_requests/1#note_12345"
           }
         });
         console.log({ resolved: ok });
       } finally {
         db.close();
       }
     '
     ```

---

## 3. 全机日预算熔断与 `kwcr ctl resume` 提额恢复步骤

全机日预算按 **北京时间（`Asia/Shanghai`）自然日** 统计，`effectiveSpentUsd = 已确认估算费用 + unknown_billing 预留费用`。

- **达到 80%**：记录 `daily_budget_80_percent` 审计事件（同日去重），触发运维群告警并在 Dashboard 标红提示。
- **达到 100%**：Gateway 与 FairScheduler 同步触发熔断：
  - `pause_all`：暂停全部新审查与模型请求。
  - `p0_risk_only`：仅放行命中高危路径（`auth`、`security`、`payment`、`billing`、`crypto`、`sql`、`permission`、`migration` 等）的 P0 风险审查，其余任务留在队列等待。

### 3.1 核查与提额恢复步骤

1. **确认当日消耗与异常来源**
   - 运行 `kwcr inspect --stats --since 24h --db /opt/kwcr/state/kwcr.sqlite` 或查看只读 Dashboard「费用与 Token」页，确认是否存在单个大 MR 循环刷评、异常强推风暴或 `unknown_billing` 积压。
2. **排查并消除异常后决定恢复策略**
   - **仅解除手动暂停（不改当日额度）**：
     ```sh
     KW_GATEWAY_ADMIN_TOKEN='<admin-token>' \
       /usr/local/bin/node /opt/kwcr/dist/cli/index.js ctl resume \
       --admin-socket /opt/kwcr/state/gateway-admin.sock
     ```
   - **提高当日全机日预算并恢复放行（例如提额至 $25）**：
     ```sh
     KW_GATEWAY_ADMIN_TOKEN='<admin-token>' \
       /usr/local/bin/node /opt/kwcr/dist/cli/index.js ctl resume \
       --daily-budget-usd 25 \
       --admin-socket /opt/kwcr/state/gateway-admin.sock
     ```
   - 若需同步持久化更高的日常限额，请同步更新 `/opt/kwcr/.env.gateway` 中的 `KW_DAILY_BUDGET_USD`、`/opt/kwcr/config/review-policy.yaml` 的 `budget_defaults.daily_budget_usd` 及 `.env.dashboard` 的 `KW_DAILY_BUDGET_USD`。
3. **手动紧急熔断（如发现异常飙升）**
   ```sh
   KW_GATEWAY_ADMIN_TOKEN='<admin-token>' \
     /usr/local/bin/node /opt/kwcr/dist/cli/index.js ctl pause \
     --admin-socket /opt/kwcr/state/gateway-admin.sock
   ```

---

## 4. Git 锁自愈告警与常见排障清单

### 4.1 Git 锁自愈机制（PM-543）与告警处理

- **自愈原理**：`GitRepoCache` 对每个项目维护独占协调锁（`<projectId>.lock`）与 bare repo 内部 `*.lock` 清理。清理前通过真实 PID 存活探测（`kill(pid, 0)`）与 SQLite POSIX 守卫锁串行验证——**绝不凭文件 mtime 猜锁，绝不删除活 PID 持有的锁**。
- **收到 `stale_lock_cleaned` 告警**：说明此前有预检进程异常退出遗留了死锁，已被自动回收。偶发 1 次无需手动干预；若频繁触发，需排查宿主机 OOM Killer（`dmesg`）或磁盘 I/O 卡顿。
- **收到 `consecutive_git_errors`（连续 3 次同类 Git 错误）**：
  1. 检查 `GITLAB_READ_TOKEN` 是否过期或权限不足；
  2. 检查对应 bare repo（`/opt/kwcr/cache/repos/<projectId>.git`）完整性（`git --git-dir ... fsck`）；
  3. 检查是否存在损坏的 `*.lock` 或远程 URL 变更；必要时暂停对应项目后清理损坏缓存目录重新拉取。

### 4.2 常见排障速查表

| 现象 / 报错 | 根因定位 | 处置动作 |
| :--- | :--- | :--- |
| `ServeCredentialIsolationError` / `Dashboard process must not inherit upstream credentials` | 进程环境变量混入越界密钥（如 `serve` 含 `DEEPSEEK_API_KEY` / `GITLAB_WRITE_TOKEN` / `FEISHU_*`，或 `dashboard` 含任何业务/模型凭据） | 检查对应 `.env.*` 与 systemd/launchd 继承环境，严格按最小凭据边界剥离越界变量后重启 |
| `KW_DASHBOARD_AUTH_TOKEN must not equal KW_WEBHOOK_SECRET or KW_INTERNAL_AUTH_SECRET` | `--dashboard-port` 复用了 Webhook 或内部 UDS 密钥 | 为 `KW_DASHBOARD_AUTH_TOKEN` 生成独立高熵随机值 |
| `uds_writer_socket_path_too_long` / `gateway_socket_paths_invalid` | UDS 路径长度 `>= 104` 字节（Unix `sun_path` 限制）或父目录非 `0700` | 将 socket 目录缩短（如 `/opt/kwcr/state/w.sock`）并确保父目录 `chmod 0700` 且属主为 `kwcr-svc` |
| `DEFAULT_BRANCH_NOT_PROTECTED` / `PROJECT_RULES_WEAKENS_GLOBAL_BASELINE` | 项目默认分支未受保护，或 `.kwcr/rules.md` 缺少 `## Do-Not-Flag` / 企图放宽全局安全底线 | 在 GitLab 将默认分支设为 Protected Branch，并按双层规则规范修正默认分支上的 `.kwcr/rules.md` |
| `diff_refs_pending` 反复出现 | GitLab 尚未生成 MR 的 `base_sha`/`start_sha`/`head_sha` | 系统自动指数退避等待，不判空 Diff；若持续超时，检查 GitLab 侧 Gitaly/Sidekiq 队列 |
| 队列积压但 `activeWorkers = 0` | 触发磁盘/inode 低水位保护（`min_free_disk_mb` / `min_free_inodes`）、`KW_GLOBAL_PAUSE=1` 或全机日预算熔断 | 检查 `df -h` / `df -i` 释放过期临时目录（保留活跃快照），核对 `KW_GLOBAL_PAUSE` 与 Dashboard 预算熔断条 |
| `feishu-flush --mode window` 警告未验证 MR 状态 | 未配置 `KW_MR_STATE_FILE` / `--mr-state-file` 或快照包含 `unknown` | 由只读调度端定期导出 MR 状态快照 JSON 并配置到 `.env.feishu` 的 `KW_MR_STATE_FILE` |
| 过期租约残留（服务异常重启后） | 上一进程崩溃未释放 `PREFLIGHT`/`RUNNING`/`VERIFYING` 租约 | `kwcr serve` 启动时会自动调用 `recoverExpiredLeases` 回收过期租约并重排队，同时 `ProcessSupervisor` Reaper 每 30 秒回收孤儿进程组 |
