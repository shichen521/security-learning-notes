# k3s RBAC 权限图：两条独立提权路径，最小点割是「2 个权限点」

> 用图论最小割分析 k3s 集群里「一个低权 ServiceAccount 能不能到 cluster-admin、最少断几个权限点」。
> 本文的图是**合成脱敏攻击图**，用来演示建模与割集方法；未在真实集群上验证，也不代表任何真实集群的配置。
> 脚本与结果见本地 `tmp/nine_dim_experiments/exp6_k3s_rbac_graph.py` / `.json`。

## 1. 问题：k3s 里的两条典型提权链

k3s 与 Kubernetes 一样，权限来自 RBAC（RoleBinding → Role/ClusterRole → 资源/动词）。一个业务命名空间的 ServiceAccount（`sa_analyst`）如果配了过宽的权限，常见有两条到 `cluster-admin` 的独立路径：

**路径 A：Pod 逃逸到节点，读 k3s.yaml**
```
sa_analyst → (create pods) → pod_spec_escape
  → (privileged + hostPath 挂载节点根目录) → node_host
  → (读 /etc/rancher/k3s/k3s.yaml，内含 cluster-admin kubeconfig) → kubeconfig_admin
  → (用管理员 kubeconfig) → target_cluster_admin
```

**路径 B：直接读管理员凭据 Secret**
```
sa_analyst → (get secrets) → secret_admin_token
  → (Admin Token 的 kubeconfig/凭据) → target_cluster_admin
```

两条路径共享起点 `sa_analyst` 与终点 `target_cluster_admin`，中间节点完全不相交。**任何单点修复都断不掉**——这就是把「审计报告里的单条 rule」变成「图上的割集」的意义。

## 2. 图建模

- **节点**：ServiceAccount、RBAC 角色/绑定点、资源能力（pod_spec / node / secret / kubeconfig）、目标（cluster-admin）。
- **有向边**：从「拥有者」指向「可获得的能力/资源」。
- 12 个节点、12 条边：

| 起点 | 终点 | 关系 |
|---|---|---|
| `sa_analyst` | `role_reader` | RoleBinding（含 secrets + pods） |
| `sa_analyst` | `role_secrets` | RoleBinding（含 get secrets） |
| `sa_default` | `role_viewer` | RoleBinding（只读，干扰项） |
| `sa_analyst` | `pod_spec_debug` | get pods（只能看，干扰项） |
| `role_reader` | `secret_dbcreds` | get/list secrets（数据库凭据，死路） |
| `role_reader` | `pod_spec_escape` | create pods（可提权 Pod 规格） |
| `role_secrets` | `secret_admin_token` | get secrets（管理员 Token） |
| `role_viewer` | `secret_dbcreds` | get secrets（干扰项） |
| `pod_spec_escape` | `node_host` | privileged + hostPath 挂载 |
| `node_host` | `kubeconfig_admin` | 读 `/etc/rancher/k3s/k3s.yaml` |
| `kubeconfig_admin` | `target_cluster_admin` | 管理员 kubeconfig |
| `secret_admin_token` | `target_cluster_admin` | Admin Token |

图中含两类干扰项：`sa_default → role_viewer → secret_dbcreds`（只读 SA 拿 DB 凭据）和 `sa_analyst → pod_spec_debug`（只能 get pods），它们到不了目标，不能算攻击路径。

## 3. 算法

与 AD 攻击图同构（见上一篇文章）：

1. 起点 `sa_analyst`，目标 `target_cluster_admin`；
2. 求最短路、全部简单路径、点连通度 k_node、边连通度 k_edge（Menger 定理）；
3. 用「单位容量点割 = 节点拆点后的 s-t 最小割」求最小点割；对组合数 ≤5000 的图穷举所有大小为 k 的最小割；
4. 防御排序：割归属数 → 移除后失去路径的节点数 → 介数中心性；
5. 给出成组修复动作（`defense_actions`），并用「每组修复后 s→t 是否不连通」自检。

## 4. 结果

```
nodes=12 edges=12 shortest_path_len=3
path=sa_analyst > role_secrets > secret_admin_token > target_cluster_admin
simple_paths=2 node_connectivity=2 edge_connectivity=2
min_node_cut=['kubeconfig_admin', 'secret_admin_token']
min_edge_cut=['kubeconfig_admin->target_cluster_admin', 'secret_admin_token->target_cluster_admin']
all_min_node_cuts=8 all_min_edge_cuts=15
```

- **2 条简单路径**：B（3 边，最短路）与 A（5 边：`sa_analyst → role_reader → pod_spec_escape → node_host → kubeconfig_admin → target_cluster_admin`），内部节点不相交。
- **连通度 2 / 2**：不存在单点或单边割；任何单点移除后最短路仍存在（长度保持 3 或 5）。
- **8 个最小点割**：`{role_reader, role_secrets}`、`{role_reader, secret_admin_token}`、`{role_secrets, pod_spec_escape}`、`{role_secrets, node_host}`、`{role_secrets, kubeconfig_admin}`、`{secret_admin_token, pod_spec_escape}`、`{secret_admin_token, node_host}`、`{secret_admin_token, kubeconfig_admin}`。共同点是**每条路径各取一个节点**，没有一个在两个路径都出现的中间节点。
- **15 个最小边割**同理：分别断 A 一条边、B 一条边即可。
- **防御排序**：

| 节点 | 出现在最小割中 | 移除后失去路径的节点数 | 介数中心性 |
|---|---|---|---|
| `secret_admin_token` | 4 / 8 | 1 | 0.018 |
| `role_secrets` | 4 / 8 | 0 | 0.018 |
| `kubeconfig_admin` | 2 / 8 | 3 | 0.027 |
| `node_host` | 2 / 8 | 2 | 0.045 |
| `pod_spec_escape` | 2 / 8 | 1 | 0.045 |
| `role_reader` | 2 / 8 | 0 | 0.036 |

## 5. 修复动作（必须成组）

- **方案 1（RBAC 收口）**：删/收 `role_reader` 与 `role_secrets` 两个 RoleBinding（最小点割 `{role_reader, role_secrets}`）；`reader` 不应同时授予 secrets 与 pods 权限。
- **方案 2（运行时+凭据）**：`{pod_spec_escape, secret_admin_token}`——用 PodSecurity / AdmissionPolicy 禁止 privileged + hostPath 的 Pod，并轮换/移除管理员 Token Secret。
- **方案 3（边级）**：`sa_analyst→role_reader` + `sa_analyst→role_secrets` 两条绑定的边各断一条（最小边割示例 `{kubeconfig_admin→target_cluster_admin, secret_admin_token→target_cluster_admin}` 则对应撤销管理员 kubeconfig / Token 到 cluster-admin 的可用性）。
- 保护 `node_host → kubeconfig_admin`：k3s.yaml 不落明文、节点失陷后先轮换管理员凭据；这一环节是 A 路径的特有瓶颈。
- 自检：`deny_privileged_plus_rotate_token_disconnects=true`（禁 privileged + 轮换 token 这组动作能让 s→t 断开）。

## 6. 边界：这不能证明什么

- 图为**合成攻击图**，不是从真实 k3s 集群导出的权限关系；不能据此判断任何真实集群的风险。要落到真实集群，需要用 `kubectl auth can-i --list` / RBAC 导出构建同名图结构后重跑。
- **RBAC 语义被简化**：没有展开 `ClusterRole` 聚合、`aggregationRule`、`resourceNames`、子资源（如 `pods/exec`）、`escalate`/`bind`、`nodes/proxy` 等；这些在真实环境会产生更多边。
- **运行时路径被简化**：privileged Pod 到节点、hostPath 到 k3s.yaml 的可用性依赖具体 admission 配置与节点权限；未在真实集群上利用。
- **代价单位化**：割只按节点/边数量计，没有区分修复难度与业务影响（如轮换 Token 的成本 vs 收 RBAC 的成本）。
- 没有包含「Pod 内 token 自动挂载」「service account token 时效」等动态因素；目标是静态权限可达性。
- 未验证真实 k3s 版本差异（如 k3s 默认 `/etc/rancher/k3s/k3s.yaml` 的权限、默认集群角色绑定）；文章只描述本合成图的结论。

## 7. 复现

```powershell
python tmp/nine_dim_experiments/exp6_k3s_rbac_graph.py
# nodes=12 edges=12 shortest_path_len=3 path=sa_analyst > role_secrets > secret_admin_token > target_cluster_admin
# simple_paths=2 node_connectivity=2 edge_connectivity=2
# all_min_node_cuts=8 all_min_edge_cuts=15 -> EXP6: PASS
```

自检项（全部通过）：`min_node_cut_valid`、`min_edge_cut_valid`、`node_connectivity_is_2`、`edge_connectivity_is_2`、`paths_count_is_2`、`shortest_path_len_is_3`、`all_node_cuts_is_8`、`all_edge_cuts_is_15`、`no_single_node_cut`、`secret_dbcreds_is_dead_end`、`one_cut_per_path_disconnects`、`deny_privileged_plus_rotate_token_disconnects`。
