# AWS 安全监控

使用 Rust/Axum API 和 Vite、React、TypeScript 控制台。控制台提供 GuardDuty 和 CloudTrail 事件、EventBridge 实时采集、Athena 审计和 AWS 配置基线。

## 本地启动

需要 Rust 1.93 或更新版本、Node.js 22 和 npm。从项目根目录运行：

```bash
npm --prefix frontend ci
npm --prefix frontend run build
cargo run --locked --manifest-path backend/Cargo.toml
```

打开 `http://127.0.0.1:8789`。默认演示模式不访问 AWS，使用独立的 SQLite 数据库。前端开发时也可运行 `npm --prefix frontend run dev`，Vite 会将 `/api` 转发到本地 Rust 服务。

## 连接 AWS

1. 将 `.env.example` 复制为 `.env`，把 `MONITOR_MODE` 设为 `aws`，配置 `MONITOR_AWS_REGIONS` 和至少 32 字符的随机 `MONITOR_TOKEN`。在浏览器登录时输入令牌。使用 AWS CLI v2 和工作负载角色或已登录的 AWS CLI 配置，例如 `aws sso login --profile security-audit`。真实 AWS 模式默认绑定到回环地址，远程访问时通过 HTTPS 反向代理对外提供服务。
2. 参考 [monitor-iam.example.json](deploy/monitor-iam.example.json) 配置运行身份。替换工作组、区域、账户、队列、桶和前缀占位值。多个队列及其 KMS 密钥分别列出 ARN。跨账户日志、Lake Formation 管理表和 SSE-KMS 日志还须配置相应的桶、表和密钥授权。中国区将 IAM ARN 分区改为 `aws-cn`。
3. 在运行 Rust 的 EC2 上执行 [EventBridge 部署脚本](deploy/deploy-eventbridge.sh)。它使用实例角色和 AWS CLI v2 部署 [CloudFormation 模板](deploy/eventbridge-sqs.json)，默认在 `us-east-1` 和 `us-west-2` 创建规则、SQS 主队列、死信队列、KMS 密钥和 CloudWatch 告警。脚本为 Rust 角色添加仅限新队列和密钥的消费权限，并将队列地址和区域合并进 `.env`。部署身份需要管理模板资源及为运行角色附加这条内联策略的权限。

```bash
./deploy/deploy-eventbridge.sh
```

已有服务需重启才能读取新配置。用 systemd 管理时，可在部署命令追加 `--restart-unit security-monitor.service`。也可结束原前台进程，在项目根目录重新运行 `cargo run --locked --manifest-path backend/Cargo.toml`。使用 EC2 实例角色时，省略 `AWS_PROFILE`，并确保服务进程环境没有静态 AWS 凭证或覆盖 `.env` 中区域和队列的旧变量。AWS CLI 和基线扫描器通过 EC2 实例元数据获取并轮换临时凭证。

脚本支持重复传入 `--region` 指定覆盖区域，也可通过 `--profile DEPLOY_PROFILE --role-name EC2_ROLE` 使用独立部署身份。规则匹配敏感配置修改、成功停用 Trail 或 GuardDuty、Root 成功登录、失败登录及严重性 ≥ 7 的 GuardDuty 发现。CloudTrail 事件需要覆盖该区域的 Trail 正在记录对应的管理事件。

停用监控、Root 成功登录和高危 GuardDuty 进入 CloudWatch 告警。失败登录在每个账户和区域按五分钟统计，达到五次触发告警。另有投递失败、死信队列积压和主队列消息等待五分钟的告警。CloudWatch 按告警状态变化通知。要推送通知，可为相应区域传入 `--alarm-topic us-east-1=arn:aws:sns:us-east-1:123456789012:security-alerts`，主题需已有订阅，并允许 CloudWatch 发布。有加密的 SNS 主题还需在其 KMS 密钥上允许 CloudWatch 使用。删除堆栈时，模板保留队列加密密钥。

EventBridge 消息写入 SQLite 后才从 SQS 确认。重复 CloudTrail 事件会按账户、区域和事件 ID 合并。GuardDuty 发现会保留最新更新时间及本地处置状态，新更新会重新打开已处置发现。格式无效的消息留给 SQS 重试和死信队列。应用也按配置间隔读取 CloudTrail 区域事件历史和 GuardDuty 未归档发现。事件列表只保留审计摘要，不采集 CloudTrail 完整请求和响应内容。

在「集成设置」的 EventBridge 卡片点击「查看接收事件」，即可查看经 SQS 投递的事件。安全事件列表同时显示事件来源和采集渠道，IAM 策略事件可按策略名搜索。

## Security Hub 发现

对已启用 Security Hub V2 且可读取发现的区域，使用现有部署脚本添加 `Findings Imported V2` 规则，并将该区域加入 Rust 的 API 同步范围。

```bash
./deploy/deploy-eventbridge.sh --region us-east-1 --security-hub
```

部署后重启 Rust 服务。从「集成设置 → Security Hub → 查看发现」进入过滤后的事件列表。EventBridge 规则向现有加密队列投递新增与更新发现。定期同步通过 AWS CLI v2 的 `securityhub get-findings-v2` 读取 `MONITOR_SECURITY_HUB_REGIONS` 中的区域，运行角色需要 `securityhub:GetFindings`。首次同步读取最近 24 小时内更新的发现，之后按同步窗口补采。每轮每区域最多读取 3,000 条，达到上限时在集成页提示。两条渠道按发现标识、账户和区域合并，本地处置操作在监控服务内生效。 [EventBridge 事件参考](https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-securityhub.html)

## CloudTrail 和 Athena 审计

- **事件历史**调用 `LookupEvents`，适用于当前 AWS 凭证账户和每个已配置区域最近 90 天的管理事件。界面支持日期、操作名、账户、区域及仅错误筛选。每区域分页上限可用 `MONITOR_CLOUDTRAIL_PAGES` 调整，超限或部分区域不可查询时会标记结果截断。
- **Trail 日志**读取配置的 Glue/Athena 表，可查询日志历史及该表覆盖的账户、区域和数据事件。将 `ATHENA_REGION`、`ATHENA_DATABASE`、`ATHENA_TABLE`、`ATHENA_WORKGROUP` 指向已有资源。使用分区投影时可设 `ATHENA_DATE_PARTITION`（格式 `yyyy/MM/dd`）和 `ATHENA_REGION_PARTITION`（AWS 区域代码）。工作组允许客户端指定结果目录时，可通过 `ATHENA_OUTPUT_LOCATION` 配置已有结果桶的专用前缀。控制台会显示扫描量、保留查询 ID，并可导出 CSV。
- Athena 查询在后台排队，最多同时执行两项。可刷新页面或离开审计页，返回时会恢复最近一次任务。Rust 将查询 ID、状态和结果保存在 SQLite，服务重启后继续查询 AWS 状态。任务的保留天数使用 `MONITOR_RETENTION_DAYS`。`POST /api/audit` 的 Athena 模式返回 HTTP 202 和任务 ID，使用 `GET /api/audit/jobs/{id}` 查看进度及结果。
- 可在 CloudTrail 控制台用「创建 Athena 表」关联日志桶，也可使用 AWS 文档的[分区投影建表 SQL](https://docs.aws.amazon.com/athena/latest/ug/create-cloudtrail-table-partition-projection.html)。表须使用标准 CloudTrail 字段 `eventtime`、`eventname`、`eventsource`、`recipientaccountid`、`awsregion`、`useridentity.arn`、`useridentity.principalid`、`sourceipaddress`、`errorcode` 和 `eventid`。`eventtime` 为 ISO 8601 UTC 字符串。
- 在专用工作组启用强制结果输出配置，并设置每次查询的扫描量上限。示例 IAM 权限使用专用 S3 结果前缀。使用 Athena 托管结果时按工作组设置调整结果权限。应用只运行固定的参数化 SELECT 模板。

## IAM 凭证报告

侧边栏的「IAM 凭证报告」使用当前 AWS 会话查看账户的 Root 和 IAM 用户。点击用户名可查看报告中的全部凭证字段。查看需要 `iam:GetCredentialReport`。报告缺失或过期时，可点击「生成报告」，此操作需要 `iam:GenerateCredentialReport`。IAM 每四小时最多生成一份新报告，控制台不会将报告写入本地数据库。

列表显示 AWS 报告中的 AK/SK 创建或最近更新时间。打开 IAM 用户详情时，服务使用 `iam:ListAccessKeys` 读取每把密钥的准确创建时间和状态，包括停用的密钥。Root 使用报告中的时间字段。

## 安全基线

工具包的目录和扫描器从原始 ZIP 读取。Rust 启动原版 Python 扫描器，因此自动检查保留原版的阈值、证据、状态、例外和只读权限范围。控制台支持 45 项自动检查、14 项人工验收说明、资源证据和完整 JSON 报告下载。

真实 AWS 模式运行自动扫描前，准备 Python 3.10+ 和工具包依赖。Rust 的其余功能使用 AWS CLI v2。

```bash
python3 -m venv .venv
unzip -p aws-security-check-kit.zip aws-security-check-kit/requirements-tested.txt | .venv/bin/python -m pip install -r /dev/stdin
unzip -p aws-security-check-kit.zip aws-security-check-kit/read-only-policy.json > /tmp/aws-baseline-read-only.json
```

在 `.env` 中设 `BASELINE_PYTHON=.venv/bin/python`，为扫描凭证配置工具包的只读权限。按需使用 `BASELINE_ROLE_ARNS`、`BASELINE_EXTERNAL_ID` 和 `BASELINE_EXCEPTIONS`。运行服务时不会自动生成 IAM 凭证报告，缺失或过期的报告会按原工具包标为未知或失败。通过率按全部控制项计数，一项控制有多条资源结果时取最需要关注的状态。
