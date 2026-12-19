# 安全工程学习笔记

以家庭实验室为底的可复现笔记。每篇尽量给出：可复现步骤、真实证据（事件/日志/命令输出）、以及「这不能证明什么」的边界。中文为主。

## 目录

| 文章 | 内容 | 证据来源 |
|---|---|---|
| [Kerberos S4U2Self 滥用检测](articles/s4u2self-abuse-detection.md) | 协议转换为什么危险、4769 的三个字段与信号、一条可落地的 Sigma 规则 | 自建 Windows Server 2022 域 `corp.test` 的 Security.evtx；真实 4769 事件 |
| [一条规则怎么走到上游](articles/rule-to-upstream-pr.md) | 本地验证 → CI 要求 → 首 PR 的真实路径：工作流批准、规则语义、token 权限 | SigmaHQ 三个真实 PR（#6732/#6736/#6739） |
| [离线复现 SigmaHQ 规则校验](articles/offline-sigma-ci-replication.md) | CI 等批准时，在本机跑同一套校验：sigma-cli + validators + 配置 | sigma-cli 4.1.2 / validators 0.21.0 实跑；0 errors / 0 issues |
| [Kubernetes 审计策略 as code](articles/05-k8s-audit-policy.md) | 审计策略的 first-match、三类静默失败、模拟器与 22 个单测 | 自写模拟器 + pytest 22 条；fuzz 缺口报告 |
| [给 OWASP CheatSheetSeries 提 PR 的三个坑](articles/06-owasp-cheatsheet-pr.md) | pr-gate 的 AI 披露闸门（#3189 被自动关）、默认分支 master、维护者要的单文件与少而准 | 真实提交：#3189 关闭 / #3191 在 review |
| [DCSync：复制 API 滥用检测](articles/07-dcsync-detection.md) | DRSUAPI/DsGetNCChanges、三复制权 GUID、4662 的 SACL 前提与 Subject 允许清单、机器账户 lookalike、盲区 | 合成 4662 事件 + 三权 GUID 对照；detection-notes 第 6 篇英文版 |
| [Kubernetes 审计日志的六个盲区](articles/08-k8s-audit-blindspots.md) | `None` 吞事件、nodes/proxy 假只读、子资源、per-rule omitStages、模拟身份字段、日志量风险 | 与英文版 08 同结构；模拟器/清单实坑 |
| [Kubernetes 审计策略模拟器](articles/k8s-audit-policy-simulator.md) | 模拟器的设计与实现：first-match、resourceNames、pods 保守匹配、omitStages（per-rule） | `sim/` 源码 + 22 个测试；policy-cookbook 4/4 实测 |
| [S4U 委派滥用：4769 里真正该看的是什么](articles/09-s4u-delegation-detection.md) | 4769 字段取舍、S4U2Self/S4U2Proxy 足迹、TransmittedServices 字段名坑与一条 Sigma 规则 | 真实 WS2022 域控 Security.evtx（30 条 4768/4769）；SigmaHQ PR #6736 |
| [H2.TE 降级走私：43 字节让后端多出一条 /admin 请求](articles/10-h2te-downgrade-smuggling.md) | HTTP/2 降级时逐跳头未清理→H1.1 后端走私；hyper-h2 两层拦截与靶场补丁 | `shichen521/http-smuggling-tecl-lab`（6 变体 19 断言）；RFC 9113 |
| [从 stripped 二进制到符号恢复：6 个可复现逆向实验](articles/11-reverse-labs-six-experiments.md) | XOR 表、LD_PRELOAD I/O hook、meet-in-the-middle、zlib patch diff、Go pclntab、stripped crackme | `shichen521/re-labs`（6 个合成 lab + WSL 冒烟） |
| [AD 攻击图：最小割与必断节点](articles/12-ad-attack-graph-mincut.md) | Menger 定理、全部最小割枚举、防御排序；合成脱敏域图 13 节点 / 15 边 | 本地 `tools/attack-graph` 实跑（k_node=2，16 个最小点割）；合成数据 |
| [小样本 SAST 评测：召回与误报的置信区间](articles/13-sast-mini-ci-calibration.md) | 4 语言 10 文件，Wilson 95% CI，记录漏报文件 | 本地 `tools/sast-mini` 实跑（recall 0.80 [0.38,0.96]，FPR 0 [0,0.43]，Java IDOR 漏报） |
| [k3s RBAC 权限图：两条提权路径与最小割](articles/14-k3s-rbac-graph-mincut.md) | SA→节点 kubeconfig / SA→admin token 两条独立路径，8 个最小点割与成组修复 | `exp6_k3s_rbac_graph.py` 实跑（k=2，EXP6: PASS）；合成攻击图 |

## 使用与授权

- 正文采用 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/deed.zh) 授权；转载注明出处即可。
- 所有攻击均为实验室用途，未针对任何真实目标或凭据。

## 相关公开仓

- 检测笔记（英文）：[detection-notes](https://github.com/shichen521/detection-notes)（7 篇 + 1 条已校验的 DCSync Sigma 规则草稿，v1.3.0）
- 二进制/逆向：[pe-triage](https://github.com/shichen521/pe-triage)、[pe-triage-cli](https://github.com/shichen521/pe-triage-cli)
- 代码审计：[semgrep-csharp-rules](https://github.com/shichen521/semgrep-csharp-rules)、[csharp-audit-playbook](https://github.com/shichen521/csharp-audit-playbook)
- 云原生：[k8s-audit-detections](https://github.com/shichen521/k8s-audit-detections)（K8s 审计检测 + 模拟器，v1.0.1）
- SAST 去噪：[sast-fp-triage](https://github.com/shichen521/sast-fp-triage)
- 其他：[http-smuggling-tecl-lab](https://github.com/shichen521/http-smuggling-tecl-lab)、[go-symbol-recovery](https://github.com/shichen521/go-symbol-recovery)、[windows-dc-lab-chains](https://github.com/shichen521/windows-dc-lab-chains)
