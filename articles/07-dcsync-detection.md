# DCSync：检测「合法复制 API」被滥用

> 一句话：DCSync 不是某个工具，而是非 DC 账户调用合法的域复制 API（`DRSUAPI` 的 `DsGetNCChanges`）。只查 `mimikatz`/`secretsdump` 命令行会全漏；耐久信号是 `4662` 事件里 Object Type 为复制权 GUID、且 Subject 不是域控机器账户。

## 1. 攻击者到底做了什么

拿到 `krbtgt`、全部用户 hash、信任密钥，不需要碰 DC 磁盘上的 `ntds.dit`，而是让真的 DC 把目录「复制」给自己——和两台 DC 之间同步用的是同一套协议：

1. 绑定 `DRSUAPI`（TCP / 命名管道）；
2. 以攻击者账户调用 `DsGetNCChanges`；
3. DC 正常返回 NDR 编码的复制载荷；
4. `secretsdump.py` / `lsadump::dcsync` 离线解码。

从网络设备看，这就是「一台成员服务器在和 DC 做复制」，跟新加了一台 DC 没区别——除非检查源账户。

## 2. 需要的权限

| 权限 | GUID |
|---|---|
| Replicating Directory Changes | `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` |
| Replicating Directory Changes All | `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` |
| Replicating Directory Changes In Filtered Set | `89e95b76-444d-4c62-991a-0facbeda640c` |

只有第一个也能泄漏部分属性；第二个（All）才会返回密码材料。正常情况下这三项只属于：域控（经 Enterprise Domain Controllers）、Domain Admins / Enterprise Admins、以及被过度授权的备份/监控服务账户（很常见）。攻击者则通过复制 DC 的权限、或把自建计算机账户塞进 Domain Controllers 来获得。

## 3. 检测前先确认审计管路

`4662` 属于 DS Access 事件，只有域对象上有 Directory Service Access 的审计 SACL 才会产生：

1. 高级审计策略 → `DS Access → Audit Directory Service Access`（成功和失败都要开）；
2. 域命名上下文头对象（`dc=corp,dc=local`）的 SACL 要包含 `Replicating Directory Changes*`。

SACL 缺失时不是「干净」，是「全盲」。

## 4. 检测逻辑

```text
EventID 4662
Object Type ∈ {1131f6aa-…, 1131f6ad-…, 89e95b76-…}
Object Name = <域名上下文>
Access Mask & 0x40
SubjectUserSid ∉ <已知 DC 机器账户清单>
```

实操要点：

- **允许清单按账户（SID），不按主机。** DC 之间复制、Azure AD Connect 都可能合法触发。
- **Object Type 常显示成 `%{guid}`**，别指望友好名称，直接匹配 GUID。
- **2024–2026 的 lookalike：** 新建计算机账户（`BADPC01$`）被移进 Domain Controllers 或被直接授予复制权，然后执行 DCSync。允许清单要取自「当前 Domain Controllers 组成员」并对**新增成员**告警，而不是只做一次性快照。
- KQL 骨架：

```kusto
SecurityEvent
| where EventID == 4662
| where ObjectType has_any ("1131f6aa", "1131f6ad", "89e95b76")
| where SubjectUserSid !in (allowlist_dc_accounts)
| summarize set=make_set(SubjectUserName), count() by bin(TimeGenerated, 1h)
```

## 5. 先排除的良性来源

- DC 到 DC 的复制；
- Azure AD Connect 同步账户；
- 备份产品（Veeam / Commvault 等）的 VSS/DS API 调用；
- AD 健康检查类监控代理。

## 6. 4662 覆盖不到的地方

- 攻击者先拿下 DC（拷 `ntds.dit`、dump `lsass`）再取 `krbtgt`——根本没有 DRSUAPI 调用，没有 4662；
- 用被攻陷 DC 自己的凭据发起复制，看起来就是正常复制（除非源主机异常）；
- 只对 DS Access 开了失败审计（需要的是成功事件）。

## 7. 实验验证

1. 建测试用户 `dcsync-svc`，在域头上授予 `Replicating Directory Changes All`，打开 DS Access 成功审计；
2. `secretsdump.py -just-dc-user krbtgt CORP/dcsync-svc:Pass@10.0.0.10`；
3. 确认 4662：Object Type `1131f6ad-…`、Subject `dcsync-svc`、Access Mask `0x40`；
4. 换 DC 机器账户重跑，允许清单应抑制告警；
5. 撤销授权后事件消失。

## 8. 响了以后怎么办

隔离/快照 DC，保全 `Security.evtx`；吊销涉事账户权限与会话；若事件显示复制成功，`krbtgt` **连转两次**；同时回溯该账户的创建与提权路径——DCSync 基本不会单独出现（Kerberoast 破解、GPO 滥用、`ms-DS-MachineAccountQuota` 滥用等）。

---

*仅限实验环境；文中主机名、SID、时间均为合成数据。*
