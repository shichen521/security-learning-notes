# Kerberos S4U2Self 滥用与检测：从协议到真实事件

> 基于 2026-12-07 在自建 Windows Server 2022 域 `corp.test` 上的可复现实验；事件全部来自真实 DC 的 Security.evtx。
> 目的：讲清「协议转移（Protocol Transition）」为何危险、4769 里哪个字段是信号、以及一条可落地的 Sigma 规则。

## 1. 背景：S4U2Self 是什么

Kerberos 的 S4U（Service-for-User）扩展解决两个问题：

- **S4U2Self**：服务 A 在没有用户密码的情况下，替用户 U 申请「U 访问 A 自己」的服务票据（`KRB5_ST`）。典型场景是网站用表单登录，再以用户身份访问后端。
- **S4U2Proxy**：服务 A 拿 S4U2Self 得到的票据，再替 U 申请「U 访问服务 B」的票据。

S4U2Self 本身是合法能力，但它把「认证」与「代表」拆开了：只要服务账号配置了 **TRUSTED_TO_AUTH_FOR_DELEGATION**（协议转移），就能为任意用户签发票据，不需要该用户在场。

## 2. 滥用链（攻击视角）

```
低权账号 ──(1) 申请 TGT──▶ KDC
低权账号 ──(2) 申请服务票据(服务账号 SPN)──▶ KDC
低权账号 ──(3) 用该票据执行 S4U2Self, 指定 impersonate=Administrator──▶ KDC
KDC ──(4) 返回 Administrator 的 ST（TransitedServices 非空）──▶ 攻击者
```

第 (3) 步的票据请求（TGS-REQ）在 DC 上留下 **4769**，关键字段：

| 字段 | 正常 | S4U2Self 滥用 |
|---|---|---|
| `ServiceName` | 目标服务 SPN | 被滥用服务账号的 SPN |
| `TransitedServices` | `-`（空） | **非空**（记录代理链） |
| `TicketOptions` | 常见 `0x40810000` | 含可转发/可代理位 |
| `TargetUserName` | 请求者 | **被冒充的用户** |

我们实验里（impacket `getST.py -impersonate Administrator`）得到的 4769：

```
EventID=4769
TargetUserName=Administrator
ServiceName=HTTP/dc01.corp.test
TransitedServices=HTTP/dc01.corp.test
TicketOptions=0x40810000
```

同一账号在实验前的正常 4769 里 `TransitedServices=-`。**这就是最小检测信号。**

## 3. 检测规则

Sigma（提交至 SigmaHQ，PR #6732 之后的第二条）：

```yaml
title: Kerberos Service Ticket Request With Transited Services
logsource: { product: windows, service: security }
detection:
  selection:
    EventID: 4769
    TransitedServices|exists: true
  filter:
    TransitedServices: ['-', '']
  condition: selection and not filter
level: medium
```

Splunk 转换（`sigma convert -t splunk --without-pipeline`）：

```
EventID=4769 TransitedServices=* NOT (TransitedServices IN ("-", ""))
```

## 4. 误报与调优

- **合法代理**：Exchange、SharePoint、SCCM 等服务账号默认配置协议转移，`TransitedServices` 非空是常态 → 按 `ServiceName` 排除已知合法服务，或对「服务账号 + 被冒充高权用户」加权。
- **同一账号高频**：正常代理集中在少数服务账号；低权个人账号出现 S4U2Self 才是强信号。
- **与 4768 关联**：同一 `TargetUserName` 在短时间内先 4768 后多条 4769，且 `TransitedServices` 非空 → 提权链特征。

## 5. 修复

1. 审计所有配置了协议转移/委派的服务账号：`Get-ADUser -Filter {TrustedToAuthForDelegation -eq $true}`。
2. 非必要不配置协议转移；必须配置时用 **约束委派 + 服务白名单**。
3. 高权账号加入 **Protected Users**（拒绝不可委派票据）。
4. 对 4769 开集中告警：`TransitedServices` 非空且 `TargetUserName` 属于 Domain Admins 组。

## 6. 实验可复现性

- 环境：Windows Server 2022 DC（KVM，2 vCPU/2 GB），域 `corp.test`；Kali 侧 impacket 0.13.1。
- 命令：`getST.py -spn HTTP/dc01.corp.test -impersonate Administrator 'corp.test/svc_sql:...'`
- 证据：DC 真实 Security.evtx 中 4769 记录；规则对真实事件与合成事件均触发（见 `projects/detections/...`）。
- 局限：实验仅验证 S4U2Self；S4U2Proxy 需要额外 SPN 与约束配置，未在同一环境复现。
