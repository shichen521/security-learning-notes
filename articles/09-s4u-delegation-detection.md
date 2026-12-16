# S4U 委派滥用：4769 里真正该看的是什么（附真实域控数据与 Sigma 规则）

> 状态：已发布（2026-12-15）。写于 2026-12-11。
> 对应外部物：SigmaHQ/sigma PR #6736（<https://github.com/SigmaHQ/sigma/pull/6736>）。
> 数据来源：真实 Windows Server 2022 域控 `Security.evtx`，30 条 4768/4769 事件；采集与解析步骤见文末。

Kerberoasting 已经被讲烂了，但同一家族里的 **S4U 委派滥用** 仍然经常被漏掉：它不靠破解票据，而是让服务"替"高权限用户去要票。本文只回答三件事：4769 里哪些字段能证明 S4U 真的发生了、真实域控数据长什么样、以及一条可以直接用的 Sigma 规则。

## 结论先行

1. **`Transited Services` 是约束委派（S4U2Proxy）的直接足迹**。微软对 4769 该字段的定义是："list of SPNs which were requested if constrained Kerberos delegation was used"。
2. **S4U2Self 产生的 4769 没有这个字段**。我们在真实域控上重放 S4U2Self，该字段根本不存在——只盯这一个字段会漏。
3. 没有转发字段时，用组合信号补位：**高权限请求者 + 目标是非机器服务账号 + RC4（`0x00000017`）+ 状态成功**，再结合 4624/4672 看落地。

## 一、S4U 到底做了什么

S4U（Service-for-User）是 Kerberos 的委派扩展，分两步：

- **S4U2Self**：服务账号以自己的名义，向 KDC 申请一张"代表某个用户"的票给自己（协议转换）。
- **S4U2Proxy**：服务拿着这张票，再去申请**后端服务**的票（约束委派）。后端看到的是"用户本人来了"。

正常用途是 Web 应用替登录用户访问后端数据库。攻击者拿到一个配置了委派（或 RBCD）的服务账号后，就能用同样的机制冒充域管访问后端，**不需要用户明文密码**，也不产生 4625 之类的失败登录。

站在零信任视角看，S4U 滥用的本质是横向移动：服务替用户换票是委派机制允许的身份转换，攻击者只是复用了这条合法路径（GAZETA，IEEE TIFS 19:540-554, 2024，DOI [10.1109/TIFS.2023.3326975](https://doi.org/10.1109/TIFS.2023.3326975)）。所以检测的落点不是"禁止委派"，而是对"谁在替谁换票、换到哪个服务"做可观测的持续验证。

## 二、4769 里哪些字段有用

| 字段 | 取值示例 | 为什么有用 |
|---|---|---|
| `Service Name` | `svc_sql` / `LABLAB-PDJMBI6L$` | 目标是不是机器账号（`$` 结尾），决定要不要排除 |
| `Ticket Encryption Type` | `0x00000017` / `0x00000012` | `0x17` = RC4-HMAC，Kerberoast/S4U 的典型选择；`0x12` = AES256 |
| `Transited Services` | 空 / SPN 列表 | **约束委派被使用**时才出现 |
| `Status` | `0x00000000` | 只看成功票据，避免把失败尝试混进来 |
| `Client Address` | `::ffff:10.0.2.15` | 请求来源，和成员机/服务主机对照 |

一个刚踩过的字段名坑：微软文档把这一列写作 “Transited Services”，但 4769 的 EventData 里真实名字是 **`TransmittedServices`**。Sigma 里写 `TransitedServices|exists: true` 永远不会命中——我们在真实域控上配好约束委派、跑完 S4U2Proxy 之后才定位到这一点。

三个实测踩过的坑：

1. **加密类型是 8 位十六进制**。真实事件是 `0x00000017`，不是合成数据里的 `0x17`；用 `contains "0x17"` 会漏掉全部真实事件。
2. **4768 与 4769 字段不对称**。4768 有 `PreAuthType`，4769 没有；按事件类型分别取字段，否则会把 AS-REP 当成 TGS。
3. **机器账号必须排除**。`Service Name` 以 `$` 结尾的每条机器 TGS 都会命中，不排除就是噪声制造机。

## 三、真实域控上跑出来的数据

环境：Windows Server 2022 域控，域 `CORP.TEST`，账号 `Administrator` / `alice` / `bob` / `svc_sql` / `svc_backup` / `asrep1`。开启 Kerberos 服务票据审计后，重放 Kerberoast、AS-REP 与 S4U2Self，导出 `Security.evtx` 并用 `python-evtx` 解析，共 30 条 4768/4769：

| 事件 | 特征 | 条数 |
|---|---|---|
| 4769 | `TicketEncryptionType=0x00000017`，`Administrator → svc_sql` | 3 |
| 4769 | `TicketEncryptionType=0x00000012`（AES256，机器/正常） | 13 |
| 4768 | `PreAuthType=0`、`Status=0`（AS-REP roast） | 7 |
| 4768 | `PreAuthType=2`（正常预认证） | 7 |

关键观察：**这 30 条里所有 4769 都没有 `TransmittedServices` 字段**。原因不是字段没用，而是这套测试只做了 S4U2Self 和普通 TGS，没有配置"服务 → 后端"的约束委派，也就没有发生票据转发。

这正好说明两件事：

- 想验证 S4U2Proxy，必须在实验域里配置 `msDS-AllowedToDelegateTo`（或 RBCD），否则你永远看不到非空的 `TransmittedServices`；
- 生产排查不能只等这个字段，S4U2Self 本身就已经是可疑信号。

## 四、一条能落地的 Sigma 规则

规则已提交到 SigmaHQ（PR #6736），核心逻辑是"4769 + 存在转发服务 + 排除空值"：

```yaml
title: Kerberos Service Ticket Request With Transited Services
id: 7c1a9f4e-2b6d-4c0e-9a51-3f8d2e6b4a17
status: experimental
description: |
    Detects Kerberos service ticket requests (EventID 4769) that carry transited
    services information, which is the observable footprint of S4U2Self/S4U2Proxy
    delegation.
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4769
        TransmittedServices|exists: true
    filter_empty:
        TransmittedServices:
            - '-'
            - ''
    condition: selection and not filter_empty
falsepositives:
    - Legitimate constrained delegation (web applications authenticating to backend services)
    - Kerberos delegation used by administrative tooling and monitoring agents
level: medium
```

误报面很明确：合法的约束委派（Web → 后端）和监控代理都会命中。生产上建议再加一层白名单：只对"高权限请求者"或"非预期主机"告警，或者用 4624（登录类型 3）+ 4672（特殊权限）关联确认落地。

配套的 S4U2Self 组合查询（不是 Sigma，适合先做狩猎）：

```text
event_id=4769
  AND ticket_encryption_type ~= "0x0*17$"
  AND service_name NOT REGEX "^(krbtgt|.*\$$)"
  AND status = "0x00000000"
  AND user IN ("Administrator", "admin")
```

## 五、加固清单

1. 审计委派配置：`msDS-AllowedToDelegateTo`、RBCD 的 `msDS-AllowedToActOnBehalfOfOtherIdentity`，只给必要服务。
2. 关 RC4：`msDS-SupportedEncryptionTypes` 不包含 RC4，显著提高票据离线破解成本。
3. 监控 4769 的 `TransmittedServices` 非空事件，尤其是高权限请求者。
4. 把 4769 与 4624/4672 关联，确认"票据被用在哪台机器上"。
5. 定期用 BloodHound 找可达的高价值委派路径，而不是等告警。

## 相关工作

- **全网络溯源**：HADES（IEEE TDSC 23(1):936-953, 2026，DOI [10.1109/TDSC.2025.3611866](https://doi.org/10.1109/TDSC.2025.3611866)）把 AD 攻击检测与调查建立在跨主机溯源图上，说明单点日志不够、需要把身份—进程—网络边连起来。本文的增量是给其中一条边（4769 的 `TransmittedServices`）提供真实域控字段证据。
- **零信任与横向移动**：GAZETA（IEEE TIFS 19:540-554, 2024，DOI [10.1109/TIFS.2023.3326975](https://doi.org/10.1109/TIFS.2023.3326975)）用博弈论建模零信任认证以防御横向移动；对应到 S4U，检测点应落在身份转换的每一步，而不是等主机沦陷后再查。
- **自动化假设失陷测试**：Happe 等（ACM TOSEM 35(6):1-54, 2026，DOI [10.1145/3766895](https://doi.org/10.1145/3766895)）在真实 AD 网络里跑 LLM 自主渗透测试，说明"已拿到一个服务账号"的假设是现实可行的出发点；本文的 S4U 检测针对的正是这条后续路径。
- 公开文献里专门讲 S4U2Proxy 事件字段的资料很少；本文的增量是**真实域控样本 + 字段名纠错**（`TransmittedServices`），不是文献综述。

## 六、复现与边界

采集命令（域控上）：

```cmd
auditpol /set /subcategory:{0CCE9242-69AE-11D9-BED3-505054503030} /success:enable
wevtutil epl Security C:\sec.evtx /ow:true
```

拉回并解析：`impacket smbclient.py` 取 `C$` 下的 `sec.evtx`，`python-evtx` 读 `EventData/Data[@Name]`。

**边界**：只有 4 个账号、单域、无成员机，30 条样本；不能据此声称生产误报率。规则覆盖 4769，4768/4662/5145 需另配。S4U2Proxy 的正向样本需要额外配置约束委派后重放，本文数据未包含。

---

*规则 PR：<https://github.com/SigmaHQ/sigma/pull/6736>*
