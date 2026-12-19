# AD 攻击图：最小割不是「一条路径」，而是 k 个必断节点

> 合成脱敏域图的防御分析实验。目标：把一个权限提升攻击图从「找路径」升级为「找必断点」——
> 用 Menger 定理给出「你至少得断掉几个节点」，并枚举所有同规模的最小割，按影响排序出修复优先级。
> 所有节点/边均为合成脱敏数据，不代表任何真实域或 BloodHound 导出。

## 1. 为什么只看路径不够

入侵路径分析的常见做法是枚举从低权起点到域控的所有简单路径，然后挑一条「最脆」的修掉。问题在于：

- **路径数量可以很多，但真正要断的最小集合可能很小**；
- 只修一条路径上的节点，攻击者换一条并行的路就绕过去了；
- 「最短路最短」不代表「最短路最该修」——节点的**割集归属数**和**移除影响**才是防御优先级。

一条有向图上的最小点割（minimum node cut）回答的就是：**最少移除多少个中间节点，就能让起点到目标不连通**。它的大小等于起点到目标之间**内部点不相交路径的最大数量**（Menger 定理），也就是「有多少条彼此独立的攻击通道」。

## 2. 图模型

节点 = 域内实体（用户 / 组 / 计算机），边 = 可利用的关系，方向即攻击推进方向：

| 边类型 | 语义 | 方向 |
|---|---|---|
| `MemberOf` | 用户属于组 | 用户 → 组 |
| `AdminTo` | 组/用户对计算机有管理员权 | 主体 → 计算机 |
| `HasSession` | 计算机内存有某个用户会话 | 计算机 → 用户 |

合成图：13 个节点（5 用户、4 组、4 计算机）、15 条边。起点 `u_alice`，目标 `c_dc01`：

```json
{
  "start": "u_alice",
  "target": "c_dc01",
  "nodes": {
    "users":      ["u_alice", "u_bob", "u_svc_sql", "u_admin_it", "u_backup_svc"],
    "groups":     ["g_helpdesk", "g_sql_admins", "g_server_admins", "g_backup_ops"],
    "computers":  ["c_filesrv", "c_ws01", "c_sqlsrv", "c_dc01"]
  },
  "edges": [
    {"src":"u_alice","dst":"g_helpdesk","relation":"MemberOf"},
    {"src":"u_bob","dst":"g_helpdesk","relation":"MemberOf"},
    {"src":"u_svc_sql","dst":"g_sql_admins","relation":"MemberOf"},
    {"src":"u_admin_it","dst":"g_server_admins","relation":"MemberOf"},
    {"src":"u_backup_svc","dst":"g_backup_ops","relation":"MemberOf"},
    {"src":"g_helpdesk","dst":"c_filesrv","relation":"AdminTo"},
    {"src":"u_alice","dst":"c_ws01","relation":"AdminTo"},
    {"src":"g_sql_admins","dst":"c_sqlsrv","relation":"AdminTo"},
    {"src":"g_server_admins","dst":"c_dc01","relation":"AdminTo"},
    {"src":"g_backup_ops","dst":"c_dc01","relation":"AdminTo"},
    {"src":"c_filesrv","dst":"u_svc_sql","relation":"HasSession"},
    {"src":"c_filesrv","dst":"u_backup_svc","relation":"HasSession"},
    {"src":"c_ws01","dst":"u_bob","relation":"HasSession"},
    {"src":"c_ws01","dst":"u_backup_svc","relation":"HasSession"},
    {"src":"c_sqlsrv","dst":"u_admin_it","relation":"HasSession"}
  ]
}
```

## 3. 算法与指标

1. **可达性 / 最短路 / 全部简单路径**：`nx.descendants`、`nx.shortest_path`、`nx.all_simple_paths(cutoff=64)`。
2. **最小点割 / 最小边割**：`nx.minimum_node_cut`、`nx.minimum_edge_cut`（内部按单位容量最大流求解）；`nx.node_connectivity` / `nx.edge_connectivity` 给出割的大小 k。
3. **全部最小割**：小图上穷举所有大小为 k 的节点组合/边组合，逐一删除后检查 s→t 是否不连通（组合数 ≤ 5000 才穷举，否则只给示例割）。
4. **防御优先级**：按 `(出现在多少个最小割里, 移除后有多少节点失去到目标的路径, 介数中心性)` 降序排列。
5. **单点移除影响**：对每个节点单独删除，记录最短路变化、到目标失去路径的节点数、剩余连通度。

核心命令（脚本在本地 `tools/attack-graph/attack_graph.py`，可对任意同格式 JSON 运行）：

```bash
python tools/attack-graph/attack_graph.py --in <graph.json> --out <result.json>
```

## 4. 结果

```
nodes=13 edges=15 shortest=4 paths=5 k_node=2 k_edge=2
min_node_cut=['g_backup_ops', 'g_server_admins']
min_edge_cut=['g_backup_ops->c_dc01', 'g_server_admins->c_dc01']
all_min_node_cuts=16 all_min_edge_cuts=17
```

- **5 条简单路径**，长度分布：4 边 ×1、5 边 ×1、7 边 ×1、8 边 ×1、10 边 ×1。最短路为 `u_alice → c_ws01 → u_backup_svc → g_backup_ops → c_dc01`。
- **连通度 k_node = 2、k_edge = 2**：任何 1 个节点或 1 条边的移除都**不能**断开到域控的路径；存在 2 条**内部点不相交**的路径：
  - `u_alice → g_helpdesk → c_filesrv → u_svc_sql → g_sql_admins → c_sqlsrv → u_admin_it → g_server_admins → c_dc01`
  - `u_alice → c_ws01 → u_backup_svc → g_backup_ops → c_dc01`
- **最小点割示例** `{g_backup_ops, g_server_admins}`；**最小边割示例** `{g_backup_ops→c_dc01, g_server_admins→c_dc01}`。全部最小点割共 16 个：`{u_backup_svc, g_helpdesk}`、`{g_backup_ops, c_filesrv}`、`{u_backup_svc, u_svc_sql}`、`{c_ws01, c_filesrv}` 等——**只修一个点不存在**，必须一组两个。
- **防御排序**（割归属数 / 单点移除影响）：

| 排名 | 节点 | 出现在最小割中 | 移除后失去到目标路径的节点数 | 移除后最短路长度 | 介数中心性 |
|---|---|---|---|---|---|
| 1 | `g_backup_ops` | 7 / 16 | 1 | 8 | 0.045 |
| 2 | `u_backup_svc` | 7 / 16 | 0 | 8 | 0.076 |
| 3 | `c_filesrv` | 3 / 16 | 2 | 4 | 0.197 |
| 4 | `g_helpdesk` | 3 / 16 | 1 | 4 | 0.159 |
| 5 | `g_server_admins` | 2 / 16 | **4** | 4 | 0.030 |
| 6 | `u_admin_it` | 2 / 16 | 3 | 4 | 0.083 |

两个指标的取舍：`g_backup_ops` 出现在最多最小割（7 个）里，断它能同时破坏多个组合，但单独移除只让 1 个节点失去到目标的路径；`g_server_admins` 只出现在 2 个割里，但移除它会让 4 个上游节点失去到目标的路径。两者应一起断（`{g_backup_ops, g_server_admins}` 本身就是一个最小割），**不要在同一条路径上堆两个修复点**。

## 5. 这对防御意味着什么

1. **先算 k，再排修复**：k=2 意味着至少两处独立修复，修一处只是干扰不是阻断。
2. **枚举所有最小割**，按「覆盖组合数 + 影响面」排序，而不是按最短路长度。
3. **边割同样是修复面**：对本例，删掉 `g_backup_ops→c_dc01` 与 `g_server_admins→c_dc01` 两条 `AdminTo` 边就能断开所有路径，不必删账号；边割往往比点割更容易落地（改 ACL / 降权）。
4. **组合修复**：修复包应覆盖 16 个最小割中的一组，并由「删任意一个顶点后是否仍连通」验证。

## 6. 边界：这不能证明什么

- 图中节点/边为**合成脱敏数据**，未用真实 BloodHound 导出验证；不能外推到任何真实域。
- 代价模型是**单位代价**（每个节点/边都算 1），未建模修复成本、业务中断、时间维度、凭据时效与实时会话。
- 未包含血淋淋的利用细节（如凭据轮换、ACL 编辑器、Kerberos 委托），只做图论结构分析。
- 全部最小割的穷举只在组合数 ≤ 5000 时进行；大图只返回 networkx 的一个示例最小割，`node_cut_enumeration_complete=false` 表示未穷举。
- 单点移除影响假设「移除后其余图不变」，不反映真实域里的冗余关系（如多个等价组、继承权限）。

## 7. 复现

```powershell
python tools/attack-graph/attack_graph.py
# nodes=13 edges=15 shortest=4 paths=5 k_node=2 k_edge=2
# all_min_node_cuts=16 all_min_edge_cuts=17 -> ATTACK_GRAPH: PASS
```

工具输出 JSON 包含：最短路、全部简单路径、连通度、全部最小割、介数中心性、单点移除影响、防御排序、自检项与局限说明；结果文件示例见 `tools/attack-graph/results/synthetic-domain.json`。

参考：Menger 定理；networkx `minimum_node_cut` / `minimum_edge_cut` / `node_connectivity`；BloodHound 关系模型（MemberOf / AdminTo / HasSession）。
