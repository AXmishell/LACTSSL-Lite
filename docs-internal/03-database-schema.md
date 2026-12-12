# 03 · 数据库结构

LACTSSL-Lite 使用 **SQLite + SQLCipher**。数据库文件始终整库加密，
不存在关闭加密的配置项。表结构由 `internal/db/schema.go` 在启动时以
`CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS` 幂等创建，
旧库通过 `internal/db/db.go` 中的 `ensure*` 函数补列，不做破坏性迁移。

## 1. 存储与加密层次

| 层 | 机制 | 位置 |
| --- | --- | --- |
| 整库 | SQLCipher（`_pragma_key=x'<64 hex>'`，WAL，busy_timeout 8s） | `internal/db/sqlcipher.go` |
| 主密钥 | `LACTSSL_LITE_DB_KEY` 或数据库同目录 / `data/db.key`（32 字节随机） | `internal/db/cipher_key.go`、`cmd/dbopen.go` |
| 敏感字段 | 字段级 AEAD：`enc:v2:`（密钥环 DEK）。v1（`security.salt`）兼容已完全移除 | `internal/keyring/vault.go`、`internal/util` |
| 口令保护 | Argon2id 派生 KEK，包装随机 DEK；恢复密钥同样包装 | `crypto_keys` + `internal/keyring` |

字段级加密的列（Store 层写入前加密、读取时解密）：

- `users.totp_secret`
- `dns_accounts.config`（JSON 凭据）
- `deploy_accounts.config`（JSON 凭据）
- `private_cas.key_pem`
- `certificates.key_pem`
- `certificate_bundles.sign_key_pem` / `enc_key_pem`
- `zotrus_orders.key_pem`
- `zotrus_sm2_orders.sign_key_pem` / `enc_key_pem`
- `acme_cas.eab_hmac`
- `security_events.smtp_snapshot`
- `settings` 中通过 `SetSecret` 写入的键（SMTP 口令、通知渠道密钥等）
- `plugin_metadata.manifest` 不含秘密；插件秘钥字段通过设置表加密保存

数据库锁定时，上述字段不可读取；API 会返回 `423 Locked`（少量状态/解锁路由除外）。

## 2. 表关系概览

```
users 1─n sessions
users 1─n passkeys
users 1─n security_events

dns_accounts 1─n dns_zone_bindings
dns_accounts 1─n tasks (dns_account_id, 仅单账户任务)

deploy_accounts 1─n deploy_records
tasks 1─n task_certificate_links n─1 certificates
tasks 1─n deploy_records
tasks 1─n zotrus_orders 1─0..1 zotrus_sm2_orders
tasks 1─n dns_cleanup_records
private_cas 1─n private_cas (parent_id, 中间 CA)
private_cas 1─n certificates (source=private / private_ca_id)
private_cas 1─n revocations
ca_pools 1─n ca_pool_items
acme_cas（自定义 ACME CA，独立）
monitors（外部证书监控，独立）
logs（operation + runtime 共用）
```

## 3. 账户、会话与安全

### `users`

| 列 | 说明 |
| --- | --- |
| `id` | 自增主键。Lite 版通常只有一个账户。 |
| `email` | 唯一登录邮箱。 |
| `password_hash` | Argon2id 密码哈希。 |
| `totp_secret` | TOTP 密钥，字段级加密；空表示未配置。 |
| `totp_enabled` | 是否启用 TOTP（0/1）。 |
| `token_version` | 令牌版本；改密/重置时递增，使旧 JWT 失效。 |
| `created_at` / `updated_at` | UTC 时间。 |

### `settings`

`key` 主键 + `value` 文本。保存 SMTP、通知渠道、会话策略、门禁入口、
面板 TLS 状态、插件仓库配置，以及从 `config.yaml` 迁移的运行配置
（限流、插件参数、系统日志、会话保持）。敏感值由 `SetSecret` 加密后写入。

运行配置相关键由 `internal/config/runtime.go` 统一定义与校验，
`config.runtime_imported_at` 标记一次性文件导入已完成，
`config.runtime_last_good` 保存最近一次成功加载的 JSON 快照。

### `crypto_keys`

数据库加密 v2 的密钥元数据。同一时间只允许一条 `status='active'`
（唯一部分索引 `idx_crypto_keys_active`）。

| 列 | 说明 |
| --- | --- |
| `id` | 密钥 UUID/随机 ID。 |
| `version` | 密钥版本。 |
| `status` | `active` / `retired`。 |
| `algorithm` | 默认 `aes-256-gcm`。 |
| `check_value` | 用于校验 DEK 是否正确的校验值。 |
| `passphrase_wrap` | 口令包装后的 DEK（JSON：KDF 参数、salt、nonce、密文）。 |
| `recovery_wrap` | 恢复密钥包装后的 DEK。 |
| `created_at` / `rotated_at` / `retired_at` | 生命周期时间。 |

> 不保存口令、恢复密钥或明文 DEK。

### `sessions`

服务端会话，`id` 与 JWT 的 `jti` 对应；撤销后令牌立即失效。

| 列 | 说明 |
| --- | --- |
| `id` | 会话/JWT ID。 |
| `user_id` | 所属用户。 |
| `ip` | 当前有效 IP（策略切换后更新）。 |
| `login_ip` / `previous_ip` | 登录 IP / 上一次 IP，用于审计与 `guarded` 策略窗口。 |
| `ip_switched_at` | IP 切换时间。 |
| `user_agent` | 登录 UA。 |
| `strong_auth` | 是否通过 Passkey 登录（强认证）。 |
| `reauth_until` | 敏感操作再认证有效期。 |
| `created_at` / `last_seen_at` / `expires_at` / `revoked_at` | 生命周期。 |
| `revoked_reason` | 撤销原因（普通失效、策略强制退出等）。 |

索引：`(user_id,last_seen_at)`、`(expires_at)`。

### `passkeys`

WebAuthn 凭据。`credential_id` 唯一；`credential` 是 `webauthn.Credential`
的 JSON（公钥、计数器等，不含私钥）。索引 `(user_id,created_at)`。

### `security_events`

安全事件 outbox，同时作为通知发送队列。

| 列 | 说明 |
| --- | --- |
| `kind` | 事件类型，如 `credential.password.changed`、`login.failed`。 |
| `fingerprint` | 去重/限频指纹。 |
| `ip` / `user_agent` | 来源信息。 |
| `detail` | JSON 键值，落库前裁剪，渲染时 HTML 转义。 |
| `recipients` / `channels` | 事件发生时的投递快照。 |
| `notify` | 是否需要通知（0/1）。 |
| `attempts` / `last_error` | 重试次数与最近错误。 |
| `deliveries` | 逐目标投递结果 JSON。 |
| `smtp_snapshot` | 旧 SMTP 配置快照，字段级加密。 |
| `created_at` / `next_attempt_at` / `delivered_at` | 队列时间。 |

## 4. DNS

### `dns_accounts`

| 列 | 说明 |
| --- | --- |
| `provider` | 内置/插件服务商 ID（如 `alidns`、`route53`）。 |
| `config` | 凭据 JSON，字段级加密。 |
| `verify_status` / `verify_message` / `verify_mode` / `verified_at` | 最近一次可用性验证结果，仅展示与预检，不参与签发。 |

### `dns_zone_bindings`

声明「域名 → DNS 账户」映射，用于把任务域名解析到唯一账户，避免前端猜 ID。

| 列 | 说明 |
| --- | --- |
| `dns_account_id` | 账户。 |
| `zone` | 规范化 zone：小写、无尾点、无通配符。 |
| `match_mode` | `suffix` 覆盖该 zone 及子域；`exact` 只匹配该域名。 |
| `priority` | zone 长度相同时数值越大越优先。 |
| `source` | `manual` / `verify`（探测回填）/ `import`。 |
| `enabled` | 是否参与匹配。 |

唯一键 `(zone,dns_account_id)`；索引 `(dns_account_id)`、`(zone)`。

### `dns_cleanup_records`

挑战流程写入的 DNS 记录的清理队列，避免上游记录泄漏。

| 列 | 说明 |
| --- | --- |
| `task_id` / `zotrus_order_id` | 关联任务或零信订单。 |
| `dns_account_id` | 写入账户。 |
| `domain` / `name` / `record_type` / `value` | 记录内容。 |
| `zone` / `relative_name` / `ttl` | 记录位置与 TTL。 |
| `token` / `key_auth` | 挑战材料（仅排障）。 |
| `reason` | 写入原因（present / 零信等）。 |
| `state` | `active`（记录仍可能在使用）或 `pending`（等待重试删除）。 |
| `attempts` / `last_error` / `next_attempt_at` | 重试信息。 |

唯一索引 `(task_id,zotrus_order_id,name,record_type,value)` 去重；
`(state,next_attempt_at,id)` 服务后台扫描。

## 5. 证书、CA 与任务

### `private_cas`

本地生成或导入的私有 CA，支持根/中间、ECDSA/RSA、路径长度与信任锚。
（当前私有 CA 不支持 SM2；SM2 双证书仅由零信流程产生。）

关键列：`name`、`common_name`、`organization`、`country`、`key_type`、
`source`（`generated`/`imported`）、`serial`、`parent_id`、`ca_type`
（`root`/`intermediate`）、`path_len`、`not_for_issuing`、
`cert_pem`、`key_pem`（字段级加密）、`not_before`、`not_after`、
`crl_number`、时间戳。

### `trusted_cas`

导入到系统 TLS 信任链的 CA **公钥**证书（无私钥）。`fingerprint` 唯一。
用于校验证书监控、通知与部署插件访问的内部 HTTPS 服务。
`GET /api/trusted-cas/bundle` 会把系统根 + 这些 CA 合并导出。

### `certificates`

| 列 | 说明 |
| --- | --- |
| `task_id` | 关联任务（0 表示非任务来源，如面板/私有 CA 手动签发）。 |
| `domains` | JSON 域名数组。 |
| `primary_domain` | 主域名。 |
| `issuer` / `ca` | 签发者与 CA 标识。 |
| `source` | `task` / `panel` / `private` / 其他来源。 |
| `private_ca_id` | 私有 CA ID。 |
| `cert_pem` / `key_pem` / `fullchain_pem` | 证书材料；`key_pem` 字段级加密。 |
| `serial` / `not_before` / `not_after` | 序列号与有效期。 |
| `status` | 默认 `valid`；吊销后写 `revoked` 与 `revoked_at`。 |
| `revoke_reason` | RFC 5280 吊销原因码。 |

索引：`(not_after)`、`(task_id)`。

### `certificate_bundles`

SM2 双证书包（主 `certificates` 行保存 ECC 证书）：

`cert_id` 主键，`bundle_type='sm2-dual'`，以及签名/加密两套
`cert_pem`、`key_pem`（加密）、`fullchain_pem`。私钥字段级加密。

### `revocations`

吊销记录独立于证书行，删除/清理证书不会把 CRL/OCSP 状态一起删掉。
`ca_id` + `serial` 唯一；索引 `(ca_id,revoked_at)`。

### `tasks`

证书申请/续期任务。核心列：

| 列 | 说明 |
| --- | --- |
| `name` / `domains` | 名称与 JSON 域名数组。 |
| `challenge` | `dns01` / `http01`（零信另有扩展流程）。 |
| `dns_account_id` / `dns_routes` | 单账户 ID 与按域名解析出的账户快照 JSON。 |
| `ca` / `ca_pool_id` | CA 标识或 CA 池。 |
| `key_type` | `ecdsa` / `rsa` / `sm2` 等。 |
| `no_key_storage` | 签发后不保存私钥（仅本次执行内存驻留）。 |
| `auto_renew` / `renew_days` | 自动续期开关与提前天数。 |
| `deploy_ids` | 旧版部署目标 ID 数组（兼容字段）。 |
| `pipeline` | 任务流程节点 JSON（apply/deploy/notify）。 |
| `flow_mode` | `standard` / `target_beta` / `target_http01`。 |
| `target_flow` | 目标流程配置 JSON。 |
| `enabled` / `status` / `message` | 调度开关与最近状态/消息。 |
| `last_run_at` / `next_run_at` | 调度时间。 |
| `cert_id` | 最近一次证书 ID。 |

`status` 取值：`pending`、`running`、`success`、`partial`、`failed`、
`stopped`、`waiting_dns`、`rate_limited`。

### `task_certificate_links`

多证书任务到证书的多对多关系：`(task_id,cert_id)` 主键 + `created_at`。
索引 `(cert_id)`。

### `deploy_records`

每次部署结果：`cert_id`、`deploy_account_id`、`account_name` 快照、
`task_id`、`status`（`success`/`failed`）、`message`、`created_at`。
索引 `(cert_id)`。

### `monitors`

外部站点证书监控：`name`、`target`、`interval_hours`、`enabled`、
`status`（`valid`/`expiring`/`expired`/`error`）、`message`、
`expires_at`、`issuer`、`allow_internal`、`last_check_at`、`next_check_at`、
`cert_pem`、`cert_meta`（TLS 版本/密码套件/链校验结果等 JSON 快照）。
列表查询不加载 `cert_pem`/`cert_meta`。

## 6. CA 池

### `acme_cas`

自定义 ACME CA：`public_id` 唯一、`name`、`directory_url`、
`eab_required`、`eab_kid`、`eab_hmac`（加密）。

### `ca_pools` / `ca_pool_items`

池策略 `strategy`（默认 `round_robin`）、`cursor`、`enabled`；
条目保存 `ca_value`、`priority`、`weight`、`enabled`。外键级联删除。

## 7. 零信（ZoTrus）与 SM2

### `zotrus_orders`

等待用户手动添加 DNS 记录的零信订单：`task_id`、`domains`、`key_type`、
`order_url`、`account_uri`、`finalize_url`、`certificate_url`、
`key_pem`（加密）、`csr_der`、`challenges`、`status`、`error`。
索引 `(task_id,created_at)`。

### `zotrus_sm2_orders`

SM2 双证书订单的附加材料，`order_id` 主键；签名/加密两套
`key_pem`（加密）、`csr_der`、`certificate_url`。

## 8. 日志

### `logs`

操作日志与系统日志统一存放，由 `category` 划分，系统日志再由 `kind` 细分：

| 列 | 说明 |
| --- | --- |
| `category` | `operation` Web/CLI 用户操作审计；`runtime` 系统日志。 |
| `kind` | `category='runtime'` 时为 `execution`（后台执行记录）或 `process`（进程日志）；`operation` 为空。 |
| `source` | 操作来源、执行来源（`task`/`deploy`/`monitor`/`notify`）或组件名。 |
| `ref_type` / `ref_id` | 关联对象（task、cert、monitor 等）。 |
| `level` | 操作日志为 `info`/`success`/`warning`/`error`；系统日志为 `debug`/`info`/`success`/`warn`/`error`。 |
| `message` | `operation` 与 `execution` 是 i18n 信封文本；`process` 是消息。 |
| `fields` | `execution` 与 `process` 的结构化字段 JSON；`operation` 为空。 |
| `request_id` | HTTP 请求关联 ID。 |
| `trace_id` | 请求或执行链路关联 ID；当前操作日志写入 `request_id`，后台执行链路预留。 |
| `ip` | 触发操作的客户端 IP；后台执行与进程日志为空。 |
| `actor_type` / `actor_id` | 操作发起方类型（`user`/`system`）与用户 ID；非操作日志为空。 |
| `action` | 操作或执行事件的动作码，当前等于 i18n key。 |
| `result` | 成功/失败结果：`success`/`failure`，按级别推导。 |
| `created_at` | UTC。 |

读取日志时按 `actor_id` 关联 `users.email`，在接口返回的 `actor_label` 中给出当前账户邮箱；该字段不落库，邮箱修改后历史记录展示当前邮箱。`actor_type='system'` 与未认证事件由展示层区分。

索引按 `category` 前缀设计：`(category,created_at,id)`、
`(category,id)`、`(category,source,created_at)`、`(category,level,created_at)`；
任务详情另用 `(category,kind,ref_type,ref_id,created_at)` 同时读取操作日志与执行记录，
行数上限按 `(category,kind,id)` 定位保留边界。

保留策略：全部日志统一保留 180 天，操作日志、执行记录、进程日志三类分别最多保留
1,000,000 行。保留天数与行数由运行配置的 `log.system.retention_days` 与
`log.system.max_rows` 控制，可在线修改。`log.system.enabled` 只控制进程日志是否
写入数据库，关闭后操作日志与执行记录照常写入。

清理边界：清空操作日志删除 `category='operation'`；清空系统日志删除
`category='runtime'`（执行记录与进程日志）；清空通知日志只删除
`category='runtime' AND kind='execution' AND source='notify'`；任务日志清理只删除该任务关联的
`kind='execution'` 记录，保留操作审计记录。

启动时 `MigrateExecutionLogs` 把旧 `operation` 中的任务、部署、监控、通知执行事件
迁到 `runtime`+`execution`，并为旧 `runtime` 行补 `kind='process'`；重复执行无副作用。

## 9. 插件状态表

| 表 | 用途 |
| --- | --- |
| `plugin_installations` | 已安装插件：`kind`+`id` 主键、版本、文件名、脚本/资源哈希、来源、仓库地址、索引 revision/digest、入口 digest、安装/更新时间。 |
| `plugin_file_meta` | 插件文件元数据：`kind`+`filename` 主键、名称、版本、entries JSON、sha256、更新时间。 |
| `plugin_metadata` | 插件 manifest 快照：`kind`+`id` 主键、版本、名称、manifest JSON、更新时间。 |

## 10. 数据保留与清理

启动时及定期清理（`Store.Maintenance`）：

- 过期会话；已撤销超过 7 天的会话。
- 全部日志按保留天数删除，并按操作日志、执行记录、进程日志三类分别限制行数；
  默认 180 天与每类 1,000,000 行。
- 部署记录超过 180 天。
- 零信订单：`issued`/`failed` 超过 30 天；所有超过 30 天的订单；孤立的 SM2 材料。

删除任务/证书时是否级联删除关联记录由 Store 的显式 SQL 决定；
吊销记录有意保留，以保证 CRL/OCSP 语义。
