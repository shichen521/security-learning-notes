# 给 OWASP CheatSheetSeries 提 PR：三个真实的坑

> 2026-12-10 实测。目标：给 `Kubernetes_Security_Cheat_Sheet.md` 加三条关于 `nodes/proxy` 与匿名认证的说明。第一次提交被机器人自动关闭，第二次才进入人工 review。记录过程里的坑，供后来的贡献者少走一步。

## 坑一：AI 披露不是可选项

`OWASP/CheatSheetSeries` 的 PR 模板里有一段 **AI Tool Usage Disclosure**，要求二选一：

- 勾选「No AI tool was used」；或
- 勾选「AI tool was used」，并贴出工具名、模型版本与原始 prompt。

第一次提交 #3189 时，我们漏了这一项。不到几分钟，`pr-gate` 机器人回复「AI Usage Disclosure Required」并直接 **closed**——没有人工介入，也没有「补一下再开」的机会。处理方式只有一个：按模板完整重开一个新 PR（#3191），不要试图在已关闭的 PR 上补评论。

结论：先读 `.github/pull_request_template.md`，逐段勾选，宁可多贴 prompt 原文，别留空。

## 坑二：默认分支是 master，不是 main

CheatSheetSeries 的默认分支是 **master**（detection-notes、PayloadsAllTheThings 也是）。用 GitHub Contents API 推送文件时，如果 `branch` 写 `main`，会得到 `404 Branch main not found`——看起来像权限问题，其实是分支名错。先 `GET /repos/{owner}/{repo}` 看 `default_branch`，再写推送参数。

## 坑三：一个文件、几行、按维护者口味排序

维护者在被关掉的 PR 下留了很具体的指引，几乎可以直接当验收标准：

- **先讲 `get nodes/proxy` 不是只读**：它能在节点上的任意容器里执行命令，本质是 kubelet 的未经审计入口。
- **proxy 访问绕过审计与准入**：正常 API 审计只记 API server 侧，proxy 子资源不按常规路径落审计；要补 kubelet 日志采集。
- **匿名访问收敛**：把匿名认证限制到 `/healthz`、`/livez`、`/readyz`，用认证配置文件显式关掉其他匿名端点。
- **RBAC 建议要核对审计建议**：proxy 绕过 RBAC 与准入门禁，所以建议里要提示看审计日志与准入门禁，而不是只写 RBAC。
- **NetworkPolicy 之类的断言要么给来源，要么删掉**：文档里不引用未经验证的说法。
- **保持小**：一个文件，几个 bullet，别动无关章节。

第二次提交按这个结构写：文件 diff 为 +8/−0，只改一个 section 加一段交叉引用；body 里贴 prompt 原文与模型版本，勾选全部 scope，写 `Closes #3182`。结果进入 `open` + `mergeable_state: blocked`（等 review），而不是再次被机器人关闭。

## 复盘

- 自动化门禁（pr-gate）只看模板字段，不看内容质量；模板缺项 = 立即关闭，没有申诉窗口。
- 维护者的口味（少而准、先讲风险最大的那条）比「多写几条」更重要。
- 单文件 + 小 diff 是文档类 PR 的默认安全区；想加第二个文件，先确认第一个能过。

> 本文只记录提交机制，不复制该仓库内容；具体 bullet 以已提交的 PR #3191 为准。
