# Kubernetes 审计日志的六个盲区

*配合 [k8s-audit-detections](https://github.com/shichen521/k8s-audit-detections) 与英文版 [08-k8s-audit-blindspots](https://github.com/shichen521/detection-notes)。多数"修复"是在一条本来就正确的策略上做过度修改，把可见性改得更差。*

## 1. 文件末尾放一条不设过滤的 `level: None`

策略是**首条匹配**：`None` 规则匹配上的事件整条消失。放在末尾且无过滤，等于"其余全丢"；放在宽泛写规则之上，则所有写操作只剩下 `Metadata`。末尾不是注释区。

检查：数一遍能匹配你 top-10 事件类型的规则，若其中有 `None`，这些事件已经没了。

## 2. 把 `get nodes/proxy` 当只读

`kubectl get --raw /api/v1/nodes/<node>/proxy/logs/...` 在授权上是一个 `get`（读），在效果上是"在该节点任意容器里执行任意代码"。审计里是 `objectRef.resource: nodes`、`subresource: proxy`、`verb: get`，在常见策略下只有 `Metadata`。正确做法是给 `nodes/proxy` 单独抬到 `Request`，而不是假设它只读。

## 3. 没有枚举子资源

`pods` 不覆盖 `pods/exec`、`pods/attach`、`pods/portforward`；`deployments` 不覆盖 `deployments/scale`。需要 `RequestResponse` 或 `Request` 的规则必须显式写子资源（`resources: [pods/exec]`）。镜像错误：`resourceNames` 只匹配单对象请求，按名字限定 secret 的规则会漏掉同资源的 list。

## 4. `omitStages` 读错位置

按审计策略规范，`omitStages` 是**规则字段**；策略顶层列表只是未设置规则的回退。若你把 `omitStages: [RequestReceived]` 放在顶层，又新增一条依赖请求阶段（例如为另一原因丢了响应）的规则，它就会静默失去请求体。模拟器里的 `test_rule_level_omit_stages_drops_matching_stage` 就是因为我们真的发过这个 bug。

## 5. 审计日志 ≠ 检测覆盖

- `None` 不是"没有请求体"，是"没有事件"。
- `Metadata` 丢 `requestObject`：能看到"谁做了什么"，看不到"用什么内容"。
- `Request` 丢 `responseObject`：看到写入，看不到写入后的状态。
- 审计在授权与准入之后写盘：被准入拦截的请求仍可能出现，审计前被拒的请求则完全不可见。
- 审计规则匹配的是**请求身份**（`user.username`），不是最终生效身份；`impersonatedUser.username` 是另一字段。只按 `user.username` 写的规则，会漏掉管理员账号发起的所有模拟身份操作。

## 6. 日志量本身就是可用性风险

集群级 `secrets`/`configmaps` 的 `RequestResponse` 会产生大日志；审计 sink 要按容量设计并轮转；阻塞式 webhook 后端会拖住 apiserver。审计策略是生产变更，不是日志开关——按变更管理做（先在 staging 验证、准备好回滚路径）。

## 操作清单

仓库里有 `docs/review-checklist.md`（上线前审查清单）、`sim/`（首条匹配模拟器）、`fuzz`（盲区扫描）、`queries/`（4 条检测规则）。全部为实验室验证，不构成对任何具体生产集群的结论。
