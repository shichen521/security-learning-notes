# 安全工程学习笔记

来自自建实验环境的可复现笔记。每篇都尽量给出：真实证据（事件/日志/命令输出）、可落地规则、误报与调优、以及复现步骤。

## 目录

| 文章 | 主题 | 证据来源 |
|---|---|---|
| [Kerberos S4U2Self 滥用与检测](articles/s4u2self-abuse-detection.md) | 协议转移为何危险、4769 里哪个字段是信号、一条可落地的 Sigma 规则 | 自建 Windows Server 2022 域控 `corp.test` 的 Security.evtx（真实 4769 事件） |
| [一条检测规则怎么走到上游](articles/rule-to-upstream-pr.md) | 本地验证 → 规则要素 → 推送/开 PR 的三条路 → 首次贡献 CI 门 | SigmaHQ 规则仓与三个真实 PR |
| [离线复现 SigmaHQ 规则校验](articles/offline-sigma-ci-replication.md) | 无 CI 权限时本地复现上游校验 | 本机 sigma-cli 4.1.2 / validators 0.21.0 输出 |
| [Kubernetes 审计策略模拟器](articles/05-k8s-audit-policy.md) | 策略 first-match、三类静默失败、离线模拟器 | 21 条单测 + fuzz 缺口报告 |
| [DCSync：复制 API 滥用检测](articles/07-dcsync-detection.md) | DRSUAPI `DsGetNCChanges`、三复制权 GUID、4662 SACL 前提与 Subject 允许清单、机器账户 lookalike、盲区 | 合成 4662 事件 + 三权 GUID 对照 |
| [给 OWASP CheatSheetSeries 提 PR 的三个坑](articles/06-owasp-cheatsheet-pr.md) | AI 披露闸门、默认分支、单文件范围 | 两次真实提交（#3189 被关 / #3191 进 review） |

## 使用与授权

- 正文采用 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/deed.zh) 授权，转载注明出处即可。
- 文中规则均为检测用途，未包含任何攻击工具或凭据。

## 相关公开物

- SigmaHQ 规则 PR：[#6732](https://github.com/SigmaHQ/sigma/pull/6732)（K8s 匿名请求）、[#6736](https://github.com/SigmaHQ/sigma/pull/6736)（Kerberos S4U）、[#6739](https://github.com/SigmaHQ/sigma/pull/6739)（K8s nodes/proxy）
- 检测文章仓：[detection-notes](https://github.com/shichen521/detection-notes)
- 工具/规则仓：[pe-triage](https://github.com/shichen521/pe-triage)（二进制分诊）、[semgrep-csharp-rules](https://github.com/shichen521/semgrep-csharp-rules)（C# 规则）、[k8s-audit-detections](https://github.com/shichen521/k8s-audit-detections)（K8s 审计检测 + 模拟器）
