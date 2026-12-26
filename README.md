# KW CodeReview Agent v1.3

批次 1A 提供 JSON 契约、SQLite 仓储、出站净化与飞书聚合模块。CLI 目前为编译占位，批次 1B 接入命令、网关和审查引擎后再启动服务模板。

## 本地验证

使用 Node ≥22.19.0，内置 SQLite 还须通过启动时的 WAL-reset 修复校验。本机验收版本为 Node 24.15.0、SQLite 3.51.3。

```sh
pnpm install
pnpm typecheck && pnpm test
pnpm build
```

测试只用假凭据与本地 mock。SQLite 放在本机文件系统，由服务账号在权限为 `0700` 的目录中初始化。

## Day-1 配置

- 从 `config/*.example` 建立配置。仅登记获准项目，初次接入用 `pull_only` 和 `preview_only`。飞书窗口模式需调度端提供 MR 当前状态，汇总卡链接需可信 GitLab 基址。
- 按进程配置各自的 `.env.*`，文件权限设为 `0600`。飞书 webhook 与签名密钥分别用群 ID 到值的 JSON 对象传入。
- 飞书自定义群机器人没有企业通讯录权限。账号及群成员映射使用人工维护的静态表，或独立企业自建应用定期同步生成的只读快照。
- CLI 接通后，替换 `deploy/` 模板中的安装目录、Node 路径和单系统账号。启用 gateway，路径 A 同时启用 serve。飞书窗口每五分钟运行，周报每周一运行。launchd 周期使用主机时区，需按部署主机折算北京时间 09:00。
- 飞书结果不明确时在 Outbox 挂起，值班核对原群及发送批次后处理。降幅分母使用同群、同流量的旧链路实发请求量，缺基线时显示 N/A。
