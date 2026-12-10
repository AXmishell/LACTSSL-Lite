# 11 · 业务服务层设计

本文描述 `internal/service` 的实际行为：任务如何被规范化、调度、签发、部署、
通知，以及 DNS/监控/面板证书等子系统的状态机。接口清单见
[02-api-reference.md](02-api-reference.md)，表结构见
[03-database-schema.md](03-database-schema.md)。

## 1. 核心对象

| 类型 | 位置 | 作用 |
| --- | --- | --- |
| `Manager` | `internal/service/acme.go` | 业务总调度器：Store、运行中/排队任务、DNS 账户锁、批量并发、安全通知 worker。 |
| `TaskService` | `internal/service/task_service.go` | 任务校验/规范化、DNS 路由解析、下次运行时间。 |
| `Task` | `internal/model/model.go` | 任务实体。 |
| `PipelineNode` / `PipelineConfig` | `internal/model/pipeline.go` | `apply` / `deploy` / `notify` 节点。 |
| `Certificate` / `CertificateBundle` | `internal/model/model.go` | 主证书与 SM2 双证书包。 |
| `DNSAccount` / `DNSZoneBinding` / `DNSRoute` | `internal/model` | DNS 凭据、zone 绑定、域名路由。 |
| `DeployAccount` / `DeployRecord` | `internal/model/model.go` | 部署凭据与结果。 |
| `ZotrusOrder` / `ZotrusChallenge` | `internal/model/zotrus.go` | 零信订单与挑战。 |
| `DNSCleanupRecord` | `internal/model/dns_cleanup.go` | DNS 记录清理重试队列。 |
| `Monitor` / `MonitorCertMeta` | `internal/model/model.go` | 外部证书监控。 |
| `SecurityEvent` | `internal/model/security.go` | 安全事件 outbox。 |
| `CAPool` / `CAPoolItem` | `internal/model/ca_pool.go` | CA 调度组。 |
| `ACMECA` | `internal/model/acme.go` | 自定义 ACME 上游。 |

### 状态值

| 对象 | 值 |
| --- | --- |
| `tasks.status` | `pending`、`running`、`success`、`partial`、`failed`、`stopped`、`waiting_dns`、`rate_limited` |
| `certificates.status` | `valid`、`revoked` |
| `zotrus_orders.status` | `pending`、`verifying`、`issued`、`failed` |
| `dns_cleanup_records.state` | `active`、`pending` |
| `monitors.status` | `pending`、`valid`、`expiring`、`expired`、`error` |
| `deploy_records.status` | `success`、`failed` |
| 安全事件投递 | `recorded`、`pending`、`retrying`、`delivered`、`failed` |
| 站点预览 | `ready`、`covered`、`duplicate`、`invalid`、`skipped` |
| 批量部署 | `ready`、`deployed`、`skipped`、`conflict`、`failed` |

## 2. 任务创建与规范化

入口：`TaskService.NormalizeTask` → `internal/service/task_normalize.go`。

1. **兼容只提交 Pipeline 的客户端**：从 `apply` 节点补全顶层
   `Domains`、`DNSAccountID`、`CA`、`CAPoolID`、`KeyType`、
   `NoKeyStorage`、`RenewDays`、`AutoRenew`。
2. **域名规范化**：小写、去尾点、去重、处理通配符。标准/公共 CA 需要
   多标签域名；私有 CA 允许单标签（如 `localhost`）。
3. **忽略客户端 DNS 路由**：服务端重新解析，避免绕过账户白名单；
   更新时仅在域名未变时沿用 `PreservedDNSRoutes` 快照。
4. **流程模式**：空/`standard`、`target_beta`、`target_http01`。
5. **CA / CA Pool 互斥**：不能同时设置。Pool 必须存在、启用且至少一个
   启用候选；未指定时优先全局 `acme.ca_pool_id`，否则 `acme.ca`，
   最后 `letsencrypt`。
6. **私有 CA**：`private-ca:<id>`；校验存在与未过期。
7. **Challenge**：
   - 标准与 `target_beta` 只支持 `dns01`；
   - `target_http01` 强制 `http01`，禁止通配符/IP；
   - 零信禁止通配符；目标流程 Beta 的零信要求显式 DNS 账户或启用的绑定。
8. **KeyType**：`ecdsa`、`ecdsa384`、`rsa2048`、`rsa4096`、`sm2`；
   `sm2` 仅限零信单 CA。
9. **续期天数**：默认 `acme.renew_days`，范围 1–60。
10. **DNS 路由**：
    - 标准/零信：显式账户覆盖，否则按绑定解析；
    - 目标流程 Beta：域名运行时发现，保存时只校验账户/绑定；
    - 每个路由账户必须存在。
11. **Pipeline 规范化**：
    - `apply` 必须唯一且在首位；
    - `deploy`/`notify` 可多个；
    - 节点 ID 去重；
    - `NotifyOn` 仅 `always`/`success`/`failure`；
    - 旧客户端无 Pipeline 时按 `DeployIDs` 推导「申请 → 部署… → 通知」。
12. **落库**：创建后 `status=pending`；`enabled=true` 时立即后台执行一次
    （`task.trigger.created`）。

更新任务时：

- 域名未变时保留 DNS 路由快照；
- CA 不再是零信时清理零信订单；
- 域名/KeyType 变化时清理过期零信订单；
- `waiting_dns`/`rate_limited` 在失效场景回到 `pending`；
- 重新计算 `next_run_at`。

## 3. 调度

`Manager.Start`：

- 启动前 `ensureResumed`（数据库锁定则跳过）：
  - 只重置 `startedAt` 之前的 `running` 任务；
  - 异步对账 DNS 清理；
- 5 秒后首轮 tick，之后每 **30 秒**：
  1. 过期零信订单；
  2. 处理 DNS 清理队列（每轮最多 100 条）；
  3. `DueTasks`（每批最多 10 个）并发执行；`running`/`queued` 去重；
  4. 重试 `waiting_dns` 零信任务（订单冷却 2 分钟）；
  5. `DueMonitors` 并发检查。
- 每 **6 小时**：`Store.Maintenance()` + DNS 清理对账。
- 每个任务/监控协程都有 panic recover，写任务/系统日志。

`StopTask`：

- 可停止 `running`、`pending`、`success`、`partial`、`waiting_dns`、`rate_limited`。
- 已进入通知阶段则等待通知完成，不取消。
- 写 `stopped`、关闭自动续期、清空 `next_run_at`、保留最新证书 ID。
- 原状态为 `waiting_dns` 时立即清理 DNS 记录。

## 4. 运行管线

入口：`Manager.RunTaskWithOptions` → `runner.go`。

### 4.1 运行前

- `running.LoadOrStore` 防同一任务并发；
- `stopped` 任务先 `ResetTaskToPending` 允许手动重跑；
- `EffectivePipeline()` 得到实际节点；
- `StartTaskRun` CAS 切到 `running`（`status<>'stopped'`）；
- 写 `log.task.started`。

### 4.2 标准流程 `executeTask`

1. 找到启用的 `apply` 节点，缺失报错。
2. `runApplyForDomainsChallenge`（见 4.3）。
3. 上下文取消 → `errTaskStopped`。
4. `runDeployNodes`：按顺序部署。
5. `NoKeyStorage`：部署后清空内存私钥。
6. 汇总：
   - 无部署失败 → `success`；
   - 有部署失败 → `partial`；
   - 复用证书：消息为 `reused`/`reused_deployed`。
7. `NextRenewTimeFor` 计算下次续期。
8. `FinishTaskRun` 仅在仍为 `running` 时落状态。
9. `beginNotify` 占用通知阶段，`notifyTaskResult` 发送通知。

### 4.3 申请阶段

1. **域名**：override（目标流程组）→ apply 节点 → task。
2. **CA**：节点 → `task.CA` → `acme.ca` → `letsencrypt`；Pool 由节点/任务决定。
3. **私有 CA**：`ParsePrivateCAValue`，允许单标签。
4. **CA Pool 候选**：
   - 先只读 `SelectCACandidates(poolID,false)` 判断复用；
   - 确认需要签发后再 `advance=true` 推进游标；
   - 零信不允许出现在 Pool。
5. **KeyType**：节点 → 任务 → `acme.key_type` → `ecdsa`。
6. **证书复用**（`!ForceIssue && !NoKeyStorage && !ResumeZotrus`）：
   - 先查任务最新证书，再查同 CA/Pool 的证书；
   - 要求：`valid`、未吊销、有效期内、CA 在允许集合、域名集合完全一致、
     私钥类型匹配、SM2 bundle 完整、未进入续期窗口、实际覆盖域名且私钥匹配。
   - `NoKeyStorage` 不复用（部署需要私钥）。
7. **零信 HTTP-01**：`obtainZotrusHTTP01` → 保存证书。
8. **零信 DNS-01**：邮箱必填；SM2 走三证书订单；普通订单复用最多 7 天；
   `prepareZotrusRecords` 写记录 → `waitZotrusRecords` 等本地可见 →
   仍 pending 则 `ZotrusStillPendingError`。
9. **私有 CA**：`IssuePrivateCertificate`（默认 365 天），
   fullchain 拼接中间链（不含自签名根）。
10. **通用 ACME**：
    - 邮箱必填；非 HTTP-01 需要 DNS 路由；
    - 每个候选：加载 EAB → `Obtain`；
    - 失败按 `shouldFailoverCA` 切换；本地 DNS/账户/HTTP-01 错误不切换；
    - 全部失败：单 CA 返回原错误，多 CA 返回 `CAPoolError`。
11. **保存证书**：`CreateCertificate`；SM2 bundle 失败则删除主证书；
    零信证书落库后删除订单；`NoKeyStorage` 时数据库不保存私钥但内存保留供部署。

### 4.4 ACME 客户端阶段

`internal/acme/client/client.go: ObtainContext`：

1. `sanitizeDomains`；
2. 创建订单（HTTP-01 带 `ChallengeType: http-01`）；
3. 校验 order URL/状态/finalize URL；
4. `presentChallenges`：
   - 选择 `dns-01`/`http-01`；
   - DNS-01 优先 `RecordWriter.PresentRecord`，否则 `Provider.Present`；
   - HTTP-01 支持 `TokenPath`/`TokenType`（零信扩展）；
5. DNS-01 传播等待（HTTP-01 不等待）；
6. 提交 challenge；
7. 等待 authorization；
8. 生成私钥/CSR；
9. `UpdateForCSR` finalize；
10. 轮询订单；
11. 下载证书与 issuer；
12. defer 清理已 present 的记录/文件。

### 4.5 证书链

`chain.go`：

- 只接受 CERTIFICATE PEM 块与块间空白，拒绝尾随任意文本（防注入）；
- DER SHA-256 去重；
- 上限 512 KiB / 16 张证书；
- `BuildFullchainPEM`、`ValidateCertificateChainPEM`、
  `CertificateChainContains`。

### 4.6 失败、限流、等待

| 错误 | 处理 |
| --- | --- |
| 用户取消 | `stopped`，跳过通知 |
| `ZotrusStillPendingError` | `waiting_dns`，`next_run_at=nil`，调度器重试 |
| `RateLimitError` | `handleRateLimited` |
| 其他 | `failed`；`AutoRenew && Enabled` 时 6 小时后重试；发失败通知 |

`handleRateLimited`：

- `retryAt = RetryAt + 1min`，至少 `now + 1h`；
- 有旧证书时消息附带旧证书到期时间；
- 可自动续期：状态 `rate_limited`，`next_run_at=retryAt`；
- 否则 `failed`，提示无限流重试；
- 发送 `rate_limited`/`failed` 通知。

### 4.7 续期时间

`NextRenewTimeFor`：

- `autoRenew=false` → nil；
- `margin = renewDays * 24h`；
- 若 `margin >= lifetime`，改为 `lifetime/3`（短寿命证书避免每小时重签）；
- `target = NotAfter - margin`，最小 `now + 1min`。

`renewalDue` 使用同一规则判断。

## 5. 目标流程（Target Flow）

模式：`target_beta`（DNS-01）、`target_http01`（HTTP-01）。

`executeTargetFlow`：

1. `DiscoverTargetSitesWithDomains`：遍历 `TargetFlow.Sources`，
   调用部署插件 `plan`，合并 `SiteDomains` 手动域名，标记重复。
2. `applyTargetSelection`：`all`/`selected`/`smart`；公共 CA 过滤
   IP、`localhost`、`.local`、单标签到 `ExcludedDomains`。
3. `applyDomainFilters`：include/exclude。
4. `RecommendCertStrategy`：默认 `per_site`；域名过多 → `per_base_domain`；
   同 base → `single`；多 base 小规模 → `single`/`per_base_domain`。
5. `BuildCertGroups`：`per_site`/`single`/`per_source`/`per_base_domain`/
   `wildcard`/`custom`；合并额外域名、拆分超限组、校验域名；最多 100 组。
6. 非强制重签时 `assignReusableCertificates`：
   要求私钥可用、未吊销、有效、未进入续期；泛域名可覆盖子域。
7. 逐组：
   - `target_http01` 先 `newHTTP01Challenge` 建立域名→站点严格映射；
   - `runApplyForDomainsChallenge`，单组失败不影响其他组；
   - `deployTargetGroup` 部署到组内所有站点；
   - `NoKeyStorage` 部署后清空私钥；
   - 停止时保留已签发证书关联。
8. 汇总 `success`/`partial`/`failed`；写 `task_certificate_links`；
   `targetFlowNextRun` 取最早续期时间，失败至少 6 小时后重试；
   保存 `TargetFlow.LastResult` 并通知。

HTTP-01：

- 拒绝通配符；
- 每个域名精确匹配组内站点：多个命中 → `http01_site_ambiguous`，
  无命中 → `http01_site_unmapped`；
- `buildHTTP01Target` 合并凭据与 source 部署参数；
- `pluginapi.WriteDeployChallenge` 写/清理验证文件；
- `KeepChallenge`、`ProbeBeforeSubmit` 控制保留与预探测。

## 6. CA 与证书

### 6.1 内置 CA

| Value | 名称 | Directory URL | EAB |
| --- | --- | --- | --- |
| `letsencrypt` | Let's Encrypt | `https://acme-v02.api.letsencrypt.org/directory` | 否 |
| `zerossl` | ZeroSSL | `https://acme.zerossl.com/v2/DV90` | 是 |
| `google` | Google Trust Services | `https://dv.acme-v02.api.pki.goog/directory` | 是 |
| `litessl` | LiteSSL | `https://acme.litessl.com/acme/v2/directory` | 是 |
| `zotrus` | 零信 ZoTrus | `https://my.zotrus.com/cnacme` | 是 |
| `actalis` | Actalis | `https://acme-api.actalis.com/acme/directory` | 是 |
| `sslcom` | SSL.com | `https://acme.ssl.com/sslcom-dv-ecc` | 是 |
| `sslcom` RSA | SSL.com RSA | `https://acme.ssl.com/sslcom-dv-rsa` | 是 |

SSL.com 对 RSA 私钥使用独立目录。

### 6.2 自定义 ACME

- 表 `acme_cas`；引用值 `acme-ca:<id>`。
- `ResolveCA` 先内置再自定义；`CADef.Custom=true`。
- EAB：
  - 自定义：`acme_cas.eab_kid/eab_hmac`；
  - 内置：设置 `acme.ca.<value>.eab_kid/eab_hmac`。
- 账户密钥/URI 设置键：`acme.account_key.<ca>`、`acme.account_uri.<ca>`。
- `newACMEClient` 串行注册，避免并发首次注册。
- 注册失败清除旧账户 URI。

### 6.3 私有 CA

引用值 `private-ca:<id>`；`private_cas` 表见 03。

生成/导入：

- `GeneratePrivateCA`：校验 subject/country/email/key type/valid days；
  KeyUsage、ExtKeyUsage、SAN、NameConstraints、CRL/OCSP URL、CertificatePolicies；
  有上级 → intermediate 并限制 pathLen；无上级 → 自签名 root。
  `not_for_issuing` 仅对 root 生效。
- `ParseImportedPrivateCA`：解析证书/私钥，校验证书未过期、公私钥匹配、
  密钥强度，自动判断 root/intermediate。
- `ValidateChildCA`：校验子 CA 由父 CA 签发、父 CA 可签发、未过期、pathLen 允许。

签发：

- `IssuePrivateCertificate`：校验 CA 可签发（`NotForIssuing`、`IsCA`、
  `KeyUsageCertSign`、未过期）；生成叶子私钥；校验 ExtKeyUsage 与
  NameConstraints；默认 365 天且不超过 CA 到期；复制 CRL/OCSP 地址。
- `SignCSR`：ACME 私有 CA finalize；校验 CSR 签名/公钥强度；
  SAN 必须与 identifiers 完全一致；支持 `ChainPEM`。
- `BuildCAChainPEM` / `privateCAChain`：向上拼接，排除自签名根。

策略：

- `validateCAIssuingPolicy`：`not_for_issuing` 拒绝签发叶子，但仍可作为中间 CA 上级。
- `validateIssuingCAExtKeyUsage`：允许 `serverAuth` 或 `any`。
- `validateIssuingCAUsage`：Permitted/Excluded DNS/IP subtree。

CRL/OCSP：

- `CARevocationCapabilities`、`BuildCRL`（默认 7 天）、`BuildOCSPResponse`
  （默认 24 小时）；`revocations` 独立保存。

> 私有 CA 当前只支持 ECDSA/RSA，不支持 SM2 私有 CA；SM2 双证书仅来自零信。

### 6.4 零信 ZoTrus

- 独立 ACME 客户端 `internal/acme/zotrus`；
- 快速订单：创建订单时提交 CSR，挑战通过后直接签发，**无 finalize**；
- 订单复用最多 7 天；不支持通配符/IP；必须自动 DNS 写入；
- 可产生 SM2 三证书订单（ECC + SM2 签名 + SM2 加密）。

DNS 记录：

- `zotrusChallengeForAuthz` 读取 authorization 与 `token`/`tokenPath`/`tokenType`；
- `TXT`：`_<tokenPath>.<domain>`，值 `base64url(SHA256(keyAuthorization))`；
- `CNAME`：同名，值为 `token`（合法主机名）；
- `prepareZotrusRecords` 强制自动 DNS，失败清理；不兼容订单删除重建；
- `waitZotrusRecords` 最多 90 秒等待本地解析器可见；
- `completeZotrusOrder` 轮询 `valid`/`ready` 并下载；
- SM2 下载并校验两张证书的域名覆盖、公钥匹配、KeyUsage，组装
  `CertificateBundle{bundle_type:"sm2-dual"}`；
- HTTP-01 同样支持快速订单与验证文件写入。

### 6.5 CA Pool

- 策略：`round_robin`（游标轮询）、`random`、`priority`。
- 任务解析：节点 Pool → 任务 Pool → 全局默认（仅当未指定单 CA）。
- `SelectCACandidates`：
  1. 读 Pool，校验启用；
  2. 过滤禁用项；
  3. `ResolveCA` 校验候选，失效跳过并告警；
  4. 按 priority、value 排序；
  5. 按策略旋转/打乱；
  6. `advance=false` 不推进游标。
- 故障转移 `shouldFailoverCA`：
  - 限流、5xx、`caa`、`rejectedIdentifier`、`unsupportedIdentifier`、
    `unauthorized`、`serverInternal`、`badNonce`、`malformed`、
    `accountDoesNotExist`、`externalAccountRequired`、`userActionRequired`、
    客户端初始化失败、网络错误 → 切换；
  - DNS/账户/密钥/本地 HTTP-01 写入错误 → 不切换。
- `CAPoolError` 汇总候选；全为限流时 `Unwrap` 返回最早可重试的限流错误。

### 6.6 KeyType 与证书工具

`certcrypto.KeyType` 持久化：`P256`、`P384`、`2048`、`3072`、`4096`、`8192`。

界面映射：

- `ecdsa` → P256
- `ecdsa384` → P384
- `rsa2048` → 2048
- `rsa4096` → 4096
- `sm2` → 单独 `generateSM2Key`

`certcrypto`：`GeneratePrivateKey`、`PEMEncode`（ECDSA SEC1 / RSA PKCS#1）、
`ParsePEMPrivateKey`（PKCS#8/PKCS#1/SEC1）、`ParsePEMBundle`、
`CreateCSR`（DNS/IP SAN、OCSP Must-Staple）。

`internal/caref` 的 `rate_limits.yaml` 只是公共 CA 官方限速参考，
不参与调度、重试或失败切换；真实管理端限流在 `internal/ratelimit`。

## 7. DNS 子系统

### 7.1 Provider

- 当前所有 DNS 服务商都通过 Lua 插件注册（主程序不再内置 Go DNS provider）。
- `pluginapi.LookupDNS(name)` → `DNSPlugin.New(cfg)` 返回
  `acmeclient.Provider`。
- 可选接口：
  - `RecordWriter`：任意 TXT/CNAME（零信 CNAME 必需）；
  - `ProviderTimeout`：传播等待；
  - `DNSVerifier`：只读/写验证。

### 7.2 绑定与路由

`bestBindingForDomain`：

1. 遍历启用绑定；
2. `suffix`：域名等于 zone 或以 `.<zone>` 结尾；`exact`：仅相等；
3. 最优：zone 最长 → priority 最大 → account_id 最小；
4. 两个候选 zone/priority 完全相同但账户不同 → 报歧义。

`ResolveDNSRoutesForDomains`：每个域名独立解析，可跨账户；
`ExplicitDNSRoutesForDomains`：显式账户覆盖整张证书。
`resolveTaskDNSRoutes`：优先任务快照；目标流程新域名按绑定补全；
任务有 `DNSAccountID` 时未命中快照的域名回退到该账户；检测冲突。

### 7.3 多账户 Provider

`routedDNSProvider`：

- 为每个账户构造 provider；
- `routeByDomainExact` → 单账户兜底；
- `routeForRecord`：记录域名精确 → 记录名最长后缀 → 单账户兜底；
- 兼容旧 provider：只允许标准 `_acme-challenge.<domain>` TXT 与
  `base64url(SHA256(keyAuth))` 值；CNAME 不支持时报错；
- `dnsLocks` 按账户串行，按 ID 升序加锁避免死锁；
- `Timeout()` 取所有 provider 的最长传播等待。

### 7.4 DNS-01 创建与清理

标准 ACME：

- 由 `ObtainContext.presentChallenges` 写入；
- defer 同步清理，失败只记日志；
- **不进入**持久化清理队列。

零信/跨运行：

- 记录进入 `dns_cleanup_records`；`reason` 为 `acme`/`zotrus`；
- `active` 表示记录仍可能在使用；任务结束/失败时转 `pending`；
- `attemptDNSCleanup`：
  - 重新读取状态，已不是 pending 则跳过（避免删除仍在使用的记录）；
  - 成功删除跟踪行；
  - 失败 `attempts++`；最多 12 次，超过删除并记录；
  - 指数退避 `min(1min * 2^(n-1), 6h)`。
- `ProcessPendingDNSCleanup` 每轮最多 100 条；
- `CleanupTaskDNSRecords` 补登当前订单挑战并立即尝试；
- `ReconcileDNSCleanup` 启动/每 6 小时扫描孤儿 `active` 转 `pending`；
- `ExpireStaleZotrusOrders`：7 天未完成订单失败、清理 DNS；
  任务仍 `waiting_dns` 且无活跃订单 → `failed`。

### 7.5 凭据验证

`VerifyDNSAccount`：

- 模式 `auto`/`read`/`write`；
- 优先 `DNSVerifier` 只读探测；`auto` 下 `unsupported` 回退写测试；
- `write` 优先单进程写入+清理，旧插件回退 `Present`+`CleanUp`；
- 无测试域名时只校验插件/凭据；`write` 仍报域名错误；
- 按账户锁串行；状态 `ok`/`failed`/`unsupported`/`skipped`/`error`。

## 8. 部署子系统

### 8.1 凭据与参数

`DeployAccount`：`type`、`config`（加密）、验证状态。

`local` 是 `Credentialless` 目标：不创建目标凭据，任务部署节点使用
`deploy_type="local"`、`deploy_account_id=0` 与 `deploy_config` 表达。
历史 local 凭据行仍保留在数据库中，但目标凭据列表会过滤；创建/更新这类凭据
返回 `api.error.deploy_type_no_credential`。

部署节点 `PipelineConfig` 语义：

- 凭据型：`DeployAccountID > 0`，`DeployType` 为空；
- 直连无凭据：`DeployType` 为 `Credentialless` 类型（目前仅 `local`），
  `DeployAccountID == 0`，`DeployConfig` 保存路径、重载命令等参数；
- 两者同时存在或都缺失在规范化阶段报错。

`ProviderDef`：`Fields`（认证）、`DeployFields`（部署参数）、
`Interfaces`、`ObjectRules`、`Source`、`Deprecated`、`Credentialless`。

配置拆分：

- `FilterAuthConfig`：认证/连接字段 + 合并目标的 `target`/`domain_type`；
- `FilterDeployConfig`：部署参数；
- `MergeDeployConfig`：节点值优先，旧凭据兜底；
- `MaskProviderConfig` / `MergeProviderConfig`：脱敏与空密钥保留；
- `RequireSecretsOnChange`：改目标地址必须重填密钥，防止旧密码发往新主机。

### 8.2 内置与插件

内置：`local`、`ssh`（`deployer.go: builtinDeployers`）。
插件：`pluginapi.RegisterDeployer` / `LookupDeployer`。

对象语义 `ResolveDeployObject`：

1. 插件 `ObjectRules`（`ShowIf` 命中）；
2. 旧目标兼容规则；
3. 字段名启发式（`site`/`sites`/`website`/`websites`）；
4. 非对象目标。

单例目标（面板证书）不能用于目标流程站点发现。

### 8.3 执行

`DeployContextWithSM2Fallback`：

1. 校验证书/全链/私钥；
2. 复核证书链；
3. 补全合并目标的部署对象；
4. `deployerFor`；
5. 旧插件不支持新部署对象时回退旧 ID；
6. SM2 fallback：目标不支持双证书时只部署 ECC/RSA 主证书，
   返回 `fallbackSM2=true`；
7. 构造 `DeployRequest`。

内置 `local`：

- 校验 `cert_path`/`key_path`；拒绝冲突路径；
- `validateLocalDeployPaths` 拒绝数据目录、配置目录、程序目录、
  `/proc`、`/sys`、`/dev/fd` 等；
- 原子写入（证书 0644，私钥 0600）；
- SM2 额外文件；`reload_command` 用受限环境执行。

内置 `ssh`：

- 密码/私钥认证；默认拒绝未知主机密钥（必须指纹或显式 TOFU）；
- SFTP 临时文件、chmod、备份旧文件、替换、失败回滚；
- SM2 额外文件；远端 reload；
- `runCommand` 2 分钟超时、独立进程组、取消杀组、环境白名单、
  输出截断 64 KiB。

### 8.4 任务部署与目标流程

`runDeployNodes`：按 Pipeline 顺序，单点失败不阻断签发，汇总成功数。
部署节点先经统一解析：凭据型查询 `DeployAccount`；`local` 等无凭据目标
构造临时 `DeployAccount{ID:0, Name:<本地文件当前语言名>, Type:"local"}`，
历史 local 凭据也会在运行时转换为直连目标。

`deployOne`：创建 `DeployRecord`，调用部署，写成功/失败与日志；
local 记录的 `DeployAccountID=0`、`AccountName` 为本地文件当前语言名；
SM2 fallback/成功有明确提示。

`deployTargetGroup`：按站点账户分组；多值字段一次提交整组，
单值字段逐站点部署；统计 deployed/failed/SM2。

### 8.5 批量部署

`internal/api/batch_deploy.go`：

- 最多 100 张证书，必须 `KeyAvailable`；
- 每个目标 `resolveBatchDeployTarget`/`planBatchDeployEntries`；
- 无凭据目标（local）直接 `ready`；同一批次内以
  `local + cert_path + key_path` 为身份，重复路径的第二张证书标记
  `conflict`，避免静默覆盖；
- 单例目标同一账户只能被一张证书占用，否则 `conflict`；
- 非对象目标直接 `ready`；
- 对象目标：`Force` 用证书域名，否则 `PlanDeployObjects` +
  `MatchDeployObjects` 匹配真实站点；
- 多值字段一次部署，单值字段拆分；
- `owners` 防同一站点被多张证书覆盖；
- 汇总 `ready`/`deployed`/`skipped`/`conflict`/`failed`。

### 8.6 凭据验证

`VerifyDeployAccount`：

- `auto`/`read`/`write`；
- `local`：检查路径、父目录可写、创建并删除临时文件，不执行 reload；
- `ssh`：认证 + SFTP 目录权限，不执行远程 shell；
- 插件实现 `DeployVerifier` 时调用，否则 `unsupported`；
- TLS 错误归一化为过期/主机名不匹配/不受信任/通用失败。
- `POST /deploy/verify` 验证 `Credentialless` 目标的部署参数（如 local 路径
  可写），走同一限流与 `VerifyDeployAccount`，不写入 `deploy_accounts`。

### 8.7 本地目标迁移

`MigrateLocalDeployTargets`（标记 `migration.deploy_local_direct.v1`）：

- 在 `MigrateDeployConfigSplit`、`MigrateDeployTargets` 之后执行；
- 遍历任务 `EffectivePipeline`，引用 local 凭据的部署节点优先使用节点
  `DeployConfig`，为空时用 `ExtractDeployConfig(def, account.Config)` 兜底，
  再经 `FilterDeployConfig` 整理；
- 写入 `DeployType="local"`、`DeployAccountID=0`、`DeployConfig=cfg`，
  并同步 `task.DeployIDs = pipelineDeployIDs(pipeline)`（只保留 >0）；
- 幂等；全部成功后才写标记；不删除历史 local 账号行；
- 启动、部署插件发现完成、数据库解锁后的敏感字段迁移后均可重试。

## 9. 监控、通知与面板 TLS

### 9.1 监控

`CheckMonitor`：

- `monitorRunning` 去重；默认间隔 24h；
- `fetchCertificate`：解析 target；未授权内网时只拨公网，授权时可拨私网；
  TLS 先 `InsecureSkipVerify` 读证书，再单独校验链；10s 超时，TLS 1.2+；
- 状态：
  - 连接/握手失败 → `error`，1 小时后重试；
  - 已过期 → `expired`；未生效 → `error`；
  - 剩余 ≤30 天 → `expiring`；否则 `valid`；
  - 主机名不匹配/链不受信 → `error`；
- 快照 `cert_pem` + `cert_meta`（TLS 版本、Cipher、ALPN、远端、SNI、
  链/主机名校验、时间）；
- 仅在状态变化且新状态为 `expiring`/`expired`/`error` 时通知。

信任链 `TrustedRoots`：导入的 `trusted_cas` + 私有 CA + 系统根，
合并为 `SSL_CERT_FILE`。

### 9.2 通知

邮件设置：`smtp.host/port/username/password/from/ssl`、`notify.enabled`、`notify.to`。

`SendMail`：隐式 TLS 或 STARTTLS（未启用 SSL 时强制 STARTTLS）；
HTML 邮件；头换行清理；45s 超时；`writer.Close()` 成功即视为投递成功。

插件渠道：`notify.channels`（加密 JSON）；`mail` 或插件定义；
`SendNotifyChannel` → `pluginapi.SendNotify`；空渠道表示全部启用渠道；
失败只记日志。

任务通知：遍历 `notify` 节点，`success`/`failure`/`always` 匹配；
模板 key 见 `email.task.*`；节点 `Subject` 优先。

监控通知：直接发所有启用渠道，不走任务 Pipeline。

### 9.3 安全通知

事件见 `model/security.go`；策略设置 `security.notify.*`。

`NotifySecurity`：

- 策略关闭/事件未启用且非 Force → 返回；
- 串行化“每小时计数 + 摘要 + 插入”；
- 超限：事件仍落库但 `Notify=false`，同一小时只发一条摘要；
- 补齐收件人/渠道/时间/IP/UA/Detail 截断；
- 写 `security_events`，唤醒 worker。

投递 worker：

- 每分钟 + 唤醒；
- `ListPendingSecurityEvents` → `ClaimSecurityEvent` 原子租约 → 投递；
- 逐目标记录 `sent`/`failed`/`skipped`，每完成一个立即落库；
- 全部必需目标成功 → `delivered`；无目标 → 失败；最多 3 次；
- 重试 1 分钟，之后 `1m + (attempts-1)*4m`；跳过的插件渠道不算必需。

登录失败聚合：按用户或 IP 聚合，达阈值且距上次告警 ≥1 小时才通知；
内存 key 上限 10000；未知邮箱按 IP 聚合避免枚举。

### 9.4 面板 TLS

- 设置键 `panel_tls.config`，用数据库密钥派生的独立密钥加密；
- 数据库锁定时仍可加载证书；
- `Source`：`manual` / `acme`；
- `GetCertificate` 动态返回当前证书，换证无需重启；
- `ApplyManual` 校验证书/私钥/有效期；
- `IssueACME`：
  - 私有 CA 允许单标签，公共 CA 要求多标签；
  - 禁止零信；KeyType 限 ECDSA/RSA；仅 DNS-01；RenewDays 1–60；
  - 私有 CA → `IssuePrivateCertificate` + 链；
  - 其他 → DNS 路由 + `ObtainWithStoredCredentials`；
- `Start`：1 分钟后首检，之后每 30 分钟；
- `renewIfNeeded`：仅启用 + ACME + 自动续期；与任务相同的续期窗口；
  锁定跳过；10 分钟超时；
- 只有 HTTPS 开关/监听状态变化才需要重建监听器；启用后换证由
  `GetCertificate` 动态生效。

## 10. 扩展点速查

| 需求 | 修改点 |
| --- | --- |
| 新增标准 ACME 公共 CA | `internal/service/meta.go: CADefs` 增加 `CADef`。 |
| 新增自定义 ACME | 不改代码，管理端写 `acme_cas`，使用 `acme-ca:<id>`。 |
| 新增特殊协议 CA | 参考 `internal/acme/zotrus` 实现客户端，在 `runApplyForDomainsChallenge` 加分支；错误需能被 `rateLimitErrorFrom`/`shouldFailoverCA` 识别。 |
| 新增私有 CA 类型 | 扩展 `normalizePrivateCAKeyType`/`generateCAKey`/签发路径（当前仅 ECDSA/RSA）。 |
| 新增 CA Pool 策略 | `SelectCACandidates` + `CAPoolStrategy*`。 |
| 新增部署目标 | Lua 插件（`deployer`，可选 `planner`/`options`/`challenger`/`sm2.deploy`）；或 `builtinDeployers` + `DeployTypes`。 |
| 新增 DNS 服务商 | Lua 插件（`dns.provider`，可选 `dns.records`/`verify`）。 |
| 新增通知渠道 | Lua 插件（`notifier`）。 |
| 新增目标流程策略 | `model.Strategy*` + `RecommendCertStrategy`/`BuildCertGroups`。 |
| 新增安全事件 | `model.SecurityEvent*` + i18n + `NotifySecurity`/`RecordSecurityEvent`。 |

## 11. 关键文件

| 主题 | 文件 |
| --- | --- |
| 任务规范化 | `internal/service/task_service.go`、`task_normalize.go` |
| 任务运行/停止 | `internal/service/runner.go`、`task_run.go` |
| 调度 | `internal/service/scheduler.go` |
| ACME | `internal/service/acme.go`、`internal/acme/client/client.go` |
| 证书链 | `internal/service/chain.go` |
| CA/CA Pool | `internal/service/meta.go`、`ca.go`、`ca_pool.go` |
| 私有 CA | `privateca.go`、`privateca_issue.go`、`privateissue.go`、`revocation.go` |
| 零信 | `zotrus.go`、`zotrus_sm2.go`、`zotrus_http01.go`、`sm2_crypto.go` |
| DNS | `dnsroute.go`、`dnszone.go`、`dns_cleanup.go` |
| 部署 | `deploy.go`、`deployer.go`、`deploy_config.go`、`deploy_batch.go` |
| 目标流程 | `targetflow.go`、`targetflow_http01.go` |
| 监控/信任 | `monitor.go`、`trust.go` |
| 通知 | `notify.go`、`channels.go`、`security_notify.go` |
| 面板 TLS | `internal/paneltls/manager.go` |
| CA 参考 | `internal/caref/caref.go`、`rate_limits.yaml` |
| 证书工具 | `internal/certcrypto/crypto.go` |
