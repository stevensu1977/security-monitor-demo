# Security Monitor 与 AWS Security Hub 的直观区别

**Security Monitor** 是本项目自建的 AWS 审计和告警台。通常从一条操作、一个登录时间或一把 IAM 访问密钥开始查。

**AWS Security Hub** 是 AWS 托管的安全运营服务。通常从一个高风险资源或一组安全发现开始，判断影响范围和处置优先级。AWS 文档中的 **Security Hub CSPM** 负责标准、配置控制项和安全评分，也是 Security Hub 的发现来源之一。 [项目说明](README.md) · [AWS Security Hub](https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub-v2.html) · [Security Hub CSPM](https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub.html)

## 日常使用对照

| 想知道什么 | Security Monitor | AWS Security Hub |
| --- | --- | --- |
| 谁在何时做了什么？ | 直接查 CloudTrail 区域事件历史，或通过 Athena 查询 S3 中的 Trail 日志。支持按事件名称、日期、账户、区域筛选。 | 从安全发现查看关联资源和上下文。需要核对单次 API 调用的原始记录时，再查 CloudTrail 或 Athena。 |
| 这条告警是怎么来的？ | 列表显示 CloudTrail、GuardDuty 和 Security Hub 来源，以及轮询 API 或 EventBridge 的采集渠道。EventBridge 按部署规则推送事件。 | 汇总已集成来源的发现，并把漏洞、威胁和配置问题关联成暴露风险，帮助决定先处理哪个资源。 |
| 配置是否达标？ | 使用项目随附的安全检查工具包按需扫描，查看项目基线、证据和例外。 | CSPM 持续运行已启用的控制项，支持 AWS 基础安全最佳实践和 CIS AWS Foundations Benchmark 等标准，并计算安全评分。 |
| 怎么排查 IAM 凭证？ | 从 IAM 凭证报告查看状态，打开 IAM 用户详情可查看密钥的准确创建时间。 | 围绕 IAM 风险生成发现，例如未使用的访问权限，便于安排整改。 |
| 如何看多个账户和区域？ | CloudTrail 事件历史使用当前 AWS 凭证的账户与已配置区域。Athena 可查集中日志，基线扫描可按配置使用跨账户角色。 | 可配置跨区域聚合，并通过 AWS Organizations 集中管理多个账户及其安全配置。 |
| 谁维护，费用从哪里来？ | 自行维护应用、数据库、队列和规则。成本主要来自运行环境及 Athena、S3、SQS、KMS 等实际用量。 | AWS 维护服务平台。费用取决于所选方案、资源用量和启用的附加功能。 |

CSPM 的多数配置控制项使用 AWS Config 规则评估资源。 [Security Hub 功能](https://aws.amazon.com/security-hub/features/) · [CSPM 配置检查](https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub.html) · [CSPM 集中配置](https://docs.aws.amazon.com/securityhub/latest/userguide/central-configuration-intro.html) · [AWS 定价](https://aws.amazon.com/security-hub/pricing/)

## GuardDuty 与 Inspector 在 Security Hub 里怎么配合

- **Amazon GuardDuty** 根据异常 API 调用等可疑行为生成威胁发现。
- **Amazon Inspector** 扫描支持的资源并生成漏洞发现。Security Hub 接入这些扫描结果。 [Amazon Inspector 文档](https://docs.aws.amazon.com/inspector/latest/user/what-is-inspector.html)
- **AWS Security Hub** 将同一资源上的威胁、漏洞和配置问题关联起来，为 GuardDuty Finding 补充风险上下文，帮助确定处置优先级。排查具体可疑行为时，可以打开 GuardDuty 的原始 Finding。 [Security Hub 暴露发现](https://aws.amazon.com/security-hub/features/)

## 通过 SNS 发送通知

用 **Security Hub → EventBridge → Amazon SNS** 把匹配到的发现发给订阅者。EventBridge 规则使用来源 `aws.securityhub`，按所使用的事件格式选择类型。 [AWS 事件类型参考](https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-securityhub.html)

| 使用场景 | EventBridge 的 `detail-type` |
| --- | --- |
| Security Hub 的 V2 发现 | `Findings Imported V2` |
| Security Hub CSPM 的 ASFF 发现 | `Security Hub Findings - Imported` |

在 EventBridge 配好筛选条件后，把 SNS 主题设为目标并配置发布权限。可以先匹配高危和严重发现。选择邮件订阅时，收件人需要在收到的邮件中确认订阅。 [Security Hub 集成](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-cloudwatch-events.html) · [SNS 目标权限](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html#eb-sns-permissions) · [SNS 邮件订阅](https://docs.aws.amazon.com/sns/latest/dg/sns-email-notifications.html)

同一份 Security Hub V2 发现可以经 EventBridge 分别发送到 SNS 通知和 **SQS → Security Monitor** 采集。Security Monitor 也会定期通过 API 补采，并合并两个渠道收到的同一条发现。 [项目接入说明](README.md#security-hub-发现)

## 用三个场景判断先打开哪个

1. **有人说刚登录过 AWS 控制台。** 打开 Security Monitor 的「审计查询 → CloudTrail 事件历史」，按 `ConsoleLogin`、登录时间和记录所在区域查询。CloudTrail 事件历史提供最近 90 天的区域管理事件，较长历史可查已写入 S3 的 Trail 日志。 [CloudTrail 事件历史](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events-console.html) · [控制台登录事件](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)
2. **有多台 EC2，想知道哪台先修。** 打开 Security Hub 的暴露发现。如果一台 EC2 同时有 GuardDuty 的可疑活动告警、Inspector 报出的高危漏洞和公网暴露，可以结合这些线索判断是否优先处置这台实例。 [Security Hub 暴露发现](https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub-v2.html)
3. **高风险 EC2 需要追溯配置何时变更。** 在 Security Hub 找到资源与相关发现，记下账户、区域和时间，再到 Security Monitor 查 `AuthorizeSecurityGroupIngress` 等 CloudTrail 事件。用操作主体和事件 ID 定位原始 CloudTrail 记录，从请求参数核对目标安全组。 [CloudTrail 事件字段](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) · [AWS 安全组操作](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html)
