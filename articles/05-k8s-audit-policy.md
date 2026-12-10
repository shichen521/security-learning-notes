# Kubernetes 审计策略：先写对策略，再谈检测

> 编码：`shichen521/ai-security-teaching` · 第 5 篇 · CC BY 4.0
> 配套英文长文：`shichen521/k8s-audit-detections/articles/k8s-audit-policy-simulator.md`
> 本文用一个可离线运行的策略模拟器，讲清楚「审计策略写错时，检测规则会以什么方式静默失效」。

## 一、问题从哪来

Kubernetes 的审计日志由 API server 按 **审计策略**（`--audit-policy-file`）逐条判定：

1. 事件从策略列表**自上而下**匹配，第一条命中的规则决定该事件是否记录、记到什么级别（`None` / `Metadata` / `Request` / `RequestResponse`）。
2. 策略里**没有匹配项**时，事件被记为 `None`，也就是**不落盘**。
3. 同一级别下 `omitStages` 可以按阶段（`RequestReceived` / `ResponseStarted` / `ResponseComplete` / `Panic`）丢弃记录。

于是出现三类最常见的静默失效：

- **顺序错误**：一条宽泛的 `Metadata` 规则写在前面，后面那条 `RequestResponse` 规则永远轮不到，检测字段（request 体、response 体）根本没写进日志。
- **first-match 误判**：以为「后面的规则更具体会覆盖前面的」，实际不会。
- **无匹配不审计**：关键资源（`secrets`、`rbac`）没有显式规则，攻击直接不可见。

这三类错误不会报错、不会告警，只会在「检测查询一直没结果」时暴露。

## 二、模拟器做了什么

`sim/audit_policy_sim.py` 读一份策略 YAML 和一份事件流 JSONL，按真实语义判定每条事件的级别：

```bash
python sim/audit_policy_sim.py --policy audit-policy.yaml --events sim/events.jsonl
```

输出三件事：`rule`（命中的规则下标）、`level`（落盘级别）、`request` 摘要（是否含 body）。策略判定器支持：

- `users` / `userGroups` / `verbs` / `resources` / `namespaces` / `nonResourceURLs`，空列表表示「任意」；
- `resourceNames`（有值时必须按名匹配）；
- `omitStages`（命中后被丢弃的阶段记为 `OMITTED`，不会出现在日志里）；
- `pods/exec` 只按 `pods` 保守匹配（K8s 的真实匹配语义在此处有歧义，宁可多报）。

`sim/audit_policy_fuzz.py` 用确定性随机事件流（固定权重表）生成大量事件，统计两类缺口：

- **invisible events**：完全不会出现在审计日志里的事件；
- **weak sensitive**：敏感写（`secrets`/`roles`/`rolebindings` 的 create/update/delete）只被记为 `Metadata` 或更低——攻击发生了，但参数没留下。

`--fail-on-gap` 只在「敏感写完全不可见」时返回非零；其余缺口按 advisory 提示，避免把「本来就不该记的普通读」算成缺陷。

## 三、配套检测规则与验证

`k8s-audit-detections` 仓库里有三条 Sigma 规则（已提 SigmaHQ PR）：

| 攻击路径 | 规则要点 | 审计前提 |
|---|---|---|
| 匿名冒充特权用户/组 | `user.username: system:anonymous` + `impersonatedUser` | `impersonate` 动词在审计范围内 |
| 匿名特权写 | `system:anonymous` 对敏感资源 create/patch/update/delete | 敏感资源 `RequestResponse` 级别 |
| 节点 proxy 访问 | `nodes/proxy` 子资源 | 审计策略覆盖 `nodes` 的 `get` |

验证分四层：策略单测（21 条，含 fuzz）、事件矩阵（`docs/test-matrix.md`，8 行事件 → 期望规则/级别）、`sigma-cli` 转 SPL、以及在本仓库 fresh clone 后复跑全部测试。

## 四、边界与教训

- **策略只决定「日志是否够用」**，不决定「检测是否有效」——规则的正确性仍要靠事件回放与误报分析。
- **`Metadata` 不是「够用」**：对敏感写，Metadata 丢掉了请求体与资源名上下文。
- **匿名审计配置本身是攻击面**：把匿名认证限制到 `/healthz`、`/livez`、`/readyz`，并开启认证配置文件，才能让「匿名写」这条规则长期有数据。
- **proxy 子资源不经过 API 审计常规路径**：需要把 kubelet 日志纳入采集，否则 `nodes/proxy` 规则在审计日志里看不到执行痕迹。

## 五、可复现步骤

```bash
git clone https://github.com/shichen521/k8s-audit-detections
cd k8s-audit-detections
python -m unittest discover -s sim -p "test_*.py" -v   # 21 passed
python sim/audit_policy_fuzz.py --policy audit-policy.yaml --fail-on-gap  # exit 0
```

> 模拟器只模拟策略判定，不模拟 RBAC、准入控制与多 sink 行为；这些缺口在 README 的 Limits 里逐条列出，不假装覆盖。
