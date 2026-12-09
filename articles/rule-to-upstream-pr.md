# 一条检测规则怎么走到上游：从本地实验到 SigmaHQ PR 的完整链路

> 以 2026-12-07～09 的真实提交为例（K8s 审计规则 + Kerberos S4U 规则），记录「本地能跑」到「上游接受」之间所有会卡住的环节。

## 0. 结论先行

- 上游 PR 的第一道墙不是代码质量，而是 **CI 批准**：首次贡献者的 workflow 全部 `action_required`，维护者不点批准就永远不跑。
- 第二道墙是 **规则语义**：字段名必须与现有 ruleset 一致（如 `TransitedServices` 而非 `transited_services`），否则 `sigma check` 能过、`convert` 也能过，但审阅会打回。
- 第三道墙是 **权限**：fine-grained token 对公开上游仓库默认只读，开 PR 需要 `Pull requests: write`，且仓库必须在 token 的 repository 列表里——通常加不进去，**网页 fork 开 PR 才是稳定路径**。

## 1. 本地验证（必须做，但不够）

```bash
# 语法 + 字段合法性
sigma check rules/windows/builtin/security/win_security_kerberos_s4u_delegation.yml

# 转换（不带 pipeline，避免依赖外部数据）
sigma convert -t splunk --without-pipeline \
  rules/windows/builtin/security/win_security_kerberos_s4u_delegation.yml
```

期望转换输出：

```
EventID=4769 TransitedServices=* NOT (TransitedServices IN ("-", ""))
```

坑：`sigma check` 默认联网拉 MITRE ATT&CK 数据，断网/超时会报
`Failed to load MITRE ATT&CK data: <urlopen error [WinError 10054]>`；
用 `--without-pipeline` 或先 `sigma plugin install` 缓存可绕过。

## 2. 规则要素清单（SigmaHQ 审阅关注点）

| 要素 | 要求 | 常见打回 |
|---|---|---|
| `id` | UUIDv4，全库唯一 | 复制粘贴留下重复 id |
| `status` | 新规则 `test` | 写 `stable` |
| `logsource` | product+service 精确 | `service: security` 写成 `service: windows` |
| `detection` | 字段名与已有规则一致 | 自造 `transited_services` |
| `falsepositives` | 至少 1 条具体场景 | 写 `Unknown` |
| `tags` | `attack.tXXXX` 小写点号 | 大写/连字符 |
| `level` | 与影响匹配 | 一律 critical |

## 3. 推送与开 PR 的三条路

1. **API（token 有权限时）**：`POST /repos/{owner}/{repo}/git/refs` → `PUT /contents/...` → `POST /pulls`。
   实测：fork 的 refs/contents 可写（201），对上游 `/pulls` 返回
   `403 Resource not accessible by personal access token`——缺 `Pull requests: write` 且上游仓库不在 token 列表。
2. **网页 fork 开 PR（推荐）**：`https://github.com/<you>/<repo>/compare/master...<branch>?expand=1` → Create pull request。
3. **gh CLI**：`gh pr create --repo SigmaHQ/sigma --head you:branch`，同样受 token 权限限制。

## 4. 首次贡献的 CI 门

- 4 个 workflow（Goodlog / Validate / Rule Tests / Regression）全部 `action_required`。
- 这表示 **等待维护者批准运行**，不是失败；不要重复 push 触发，会刷新等待队列。
- 审阅评论出现前，能做的是：补 `falsepositives`、补 `references`、跑本地 `sigma check`。

## 5. 我们的实际状态（截至 2026-12-09 14:00）

- PR #6732（K8s 匿名请求/匿名提权写）：`open`、`mergeable: true`、4 CI `action_required`、0 评论。
- S4U 规则：分支 `feat/kerberos-s4u` 已推（1 文件），PR 待网页创建。
- 经验：**先做规则仓库里已有的同类规则**（如 4768 AS-REP），照着字段与结构写，审阅成本最低。

## 6. 复盘清单（可复用）

- [ ] 本地 `sigma check` + `convert` 双通过
- [ ] 与同目录同类规则逐字段对照
- [ ] id 唯一、status=test、falsepositives 具体
- [ ] 分支只含 1 个规则文件（不要把多条规则塞一个 PR）
- [ ] 开 PR 后等批准，不重复触发
- [ ] 记录 PR 链接与 CI 状态到外部物台账
