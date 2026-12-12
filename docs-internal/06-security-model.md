# 06 · 安全模型

LACTSSL-Lite 是单管理员、自托管的证书管理平台。它同时持有**证书私钥**、
**DNS/部署凭据**、**通知密钥**和**面板登录态**，因此安全边界按
「即使某一层被绕过，也不能直接拿到明文密钥」设计。

## 1. 资产与威胁

| 资产 | 位置 | 主要威胁 |
| --- | --- | --- |
| 管理员登录态 | JWT Cookie + `sessions` 表 | 会话窃取、CSRF、IP 漂移、令牌重放 |
| 密码/TOTP/Passkey | `users`、`passkeys` | 在线爆破、凭据填充、重放 |
| SQLCipher 主密钥 | `data/db.key` 或 env | 文件泄露、备份泄露 |
| 字段加密 DEK | `crypto_keys`（包装后） | 离线破解、包装密文重放 |
| 证书私钥/CA 私钥 | 加密字段 | 越权读取、日志/备份泄露 |
| DNS/部署/通知凭据 | 加密字段/设置 | 越权读取、插件外发 |
| 门禁入口 | `settings.security.entry` | 扫描、日志泄露 |
| 面板 HTTPS 私钥 | 面板 TLS 设置（数据库密钥派生） | 文件/备份泄露 |

设计原则：

1. **默认拒绝**：新 API 默认要求登录；新状态变更默认过 Origin/CSRF；未知入口返回 404。
2. **纵深防御**：SQLCipher 全库 + 字段级 AEAD + 口令/恢复密钥包装 + 进程内锁定。
3. **fail-closed**：加密/数据库/监听初始化失败直接退出；未解锁时敏感接口 423。
4. **最小权限**：插件权限显式声明；部署命令环境变量白名单；私钥只走 stdin。
5. **可审计**：安全事件、操作日志、系统日志、request_id；敏感值脱敏。

## 2. 门禁入口

- 所有 API 在 `/<entry>/api`；`<entry>` 是路径秘密，不是登录凭据。
- 生成：20 位 `[A-Za-z0-9]` 随机（拒绝采样消除取模偏差）。
- 手工配置：8–32 位 `[A-Za-z0-9_-]`，禁止 `api`、`assets`、`healthz`、
  `static`、`login`、`install`、`reset`（大小写不敏感）。
- 保存到 `settings.security.entry`；旧 `config.yaml` 的 `security.entry` 只在首次升级时导入。
- `entryMiddleware` 使用常量时间比较；错误入口返回 404，并按 `entry`
  规则限流，防止扫描器枚举。
- 页面门禁：访问 `/<entry>` 写入门禁 Cookie 并跳 `/login`；
  Cookie 值 `<unix>.<HMAC>` 绑定入口与过期时间；入口修改后旧 Cookie 失效。
- 入口明文不写入日志：启动日志只记录 mask 值；访问日志把首段替换为 `:entry`。
- 未通过门禁访问 `/login`、`/install` 返回 404，不暴露登录页存在。

## 3. Cookie 与会话

### 3.1 Cookie

| Cookie | 属性 | 作用 |
| --- | --- | --- |
| `lactssl_session` / `__Host-lactssl_session` | HttpOnly、SameSite=Lax、Path=/、Secure（HTTPS） | JWT 会话。 |
| `lactssl_csrf` / `__Host-lactssl_csrf` | 非 HttpOnly、SameSite=Lax | 双提交 CSRF，值绑定会话。 |
| `lactssl_entry` / `__Host-lactssl_entry` | HttpOnly、SameSite=Lax、30 天滑动 | 门禁通过证明。 |
| `lactssl_device` / `__Host-lactssl_device` | HttpOnly、SameSite=Lax、365 天 | 设备指纹，用于安全事件。 |

HTTPS 判断：直连 TLS，或反向代理声明 `X-Forwarded-Proto: https`。
HTTPS 下使用 `__Host-` 前缀与 `Secure`，并清理旧的无前缀同名 Cookie，
避免前端读到过期 CSRF。

### 3.2 JWT

- HS256；根密钥 `security.jwt_secret` 经 HKDF-SHA256 派生子密钥
  （info `lactssl/jwt-signing-v1`）。
- Claims：`uid`、`ver`（token version）、`jti`（会话 ID）、`sub`、`iat`、
  `exp`、`iss=LACTSSL-Lite`。
- 有效期 30 天；解析强制 issuer 与过期时间，拒绝非 HS256。
- `security.session_persistence=true`：固定密钥，重启后会话保留。
- `false`：混入启动随机 nonce，重启后所有旧 JWT 失效，并清空 `sessions` 表。
- 每个受保护请求校验：
  - `jti` 对应服务端会话存在；
  - `user_id` 一致；
  - 未过期、未撤销；
  - `user.token_version == ver`；
  - IP 策略通过。

新 JWT 若找不到服务端会话，不会凭仍有效的 JWT 自动复活（防撤销绕过）。

### 3.3 会话策略

设置键：

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `security.session.mode` | `multi` | `single` 登录时撤销其他会话。 |
| `security.session.ip_policy` | `off` | `off` / `strict` / `guarded`。 |
| `security.session.ip_window_seconds` | `300` | guarded 并发检测窗口，30–86400。 |
| `security.session.ipv6_prefix` | `64` | IPv6 归并前缀，32–128。 |

IP 规范化：IPv4 精确；IPv4-mapped 先 Unmap；IPv6 去 zone 后按前缀掩码。
策略开启但无法解析 IP 时 fail closed。

- `strict`：IP 变化立即撤销会话（`ip_changed`），返回 401。
- `guarded`：首次换 IP 允许并记录；窗口内旧 IP 再次出现或出现第三个 IP
  判定并发，撤销会话（`concurrent_ip`）；窗口过后允许再次切换。
- `single`：`CreateSessionExclusive` 事务内撤销其他有效会话；
  保存策略后立即执行一次。
- UA 只记录不绑定；`StrongAuth` 表示 Passkey 登录，用于展示/审计。

撤销原因：`replaced`、`ip_changed`、`concurrent_ip`、`manual`、`logout`。

## 4. 登录凭据

### 4.1 密码

- bcrypt `DefaultCost`；最小 8 字符（rune），最大 72 字节（bcrypt 限制）。
- 用户不存在时执行等时 dummy bcrypt，降低邮箱枚举。
- 改密提升 `token_version`、删除全部会话与 Passkey，响应 `relogin: true`。
- 改邮箱提升 `token_version`、重建当前会话，并通知新旧邮箱。

### 4.2 TOTP

- 30 秒、6 位、SHA1、前后 1 个窗口。
- 防重放：`purpose|secret|code` 的 `sync.Map`，2 分钟 TTL，
  `LoadOrStore` 原子抢占。
- 用途独立命名空间：`login`、`reauth`、`totp-enroll`。
- 登录时若 TOTP 已启用且密钥可读，强制校验；数据库锁定无法读密钥时
  跳过 TOTP，由登录后的加密口令作为第二因子。
- 启用/关闭 TOTP 要求 Fresh 再认证。

### 4.3 通行密钥（WebAuthn）

- RP ID / Origin 只取 `public_url`；未配置时直接拒绝，不按 Host 推导；
  裸 IP 拒绝；非 HTTPS 仅允许 localhost/回环。
- `UserVerification: required`。
- 登录使用可发现凭据；challenge 存进程内存，5 分钟 TTL，取出即删除。
- 注册要求 resident key、排除已有凭据、`credProps`；ceremony 绑定
  `UserID` + `SessionID`，begin 后 5 分钟一次性。
- 注册前必须 Fresh 再认证；删除 Passkey 也必须 Fresh。
- 登录成功签发 `StrongAuth=true` 的会话。

## 5. 再认证

| 函数 | 行为 | 用于 |
| --- | --- | --- |
| `requireReauth` | 5 分钟内提权有效；否则密码（启用 TOTP 时连同 TOTP）。 | 一般敏感操作。 |
| `requireReauthFresh` | 始终现场验证，不接受提权。 | 改密、改邮箱、TOTP、Passkey、加密口令。 |
| `requireReauthElevated` | 无提权返回 403 + `reauth_required`，前端弹框重试。 | CA 私钥导出。 |
| `requireSessionReauth` | 交互式再认证别名。 | 备份下载/恢复、修改入口。 |

提权保存在 `sessions.reauth_until`，有效期 5 分钟。`reauthMu` 串行化校验
与落库，避免并发提交同一 TOTP 导致误报重放。

## 6. CSRF、Origin 与响应头

### 6.1 Origin

`originGuard` 对 `POST/PUT/PATCH/DELETE`：

- 无 `Origin`：`Sec-Fetch-Site: cross-site` 拒绝，其他允许（非浏览器客户端）。
- 有 `Origin`：
  - 必须是合法 http(s) 且带 Host；
  - `Sec-Fetch-Site: same-origin` 直接允许；
  - 开发模式（`LACTSSL_LITE_DEV_ORIGIN=1`）且双方回环允许；
  - 否则比较 Origin Host 与请求 Host、`security.public_url` Host；
  - 不匹配 403。

### 6.2 CSRF

- 非匿名写请求必须带 `X-LACTSSL-Lite-CSRF`。
- 请求头与 `__Host-lactssl_csrf` 或 `lactssl_csrf` 任一 Cookie 常量时间比较。
- Cookie 缺失直接失败，不退化为只看请求头。
- 无会话令牌的请求交给认证层返回 401，不伪装成 CSRF 错误。
- 登出虽在匿名白名单，处理器内部单独校验 CSRF。

### 6.3 安全响应头

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: same-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- CSP：`default-src 'self'; script-src 'self' 'nonce-<随机>'; style-src 'self'
  'unsafe-inline'; img-src 'self' data: blob; connect-src 'self';
  object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`
- HTTPS 时 `Strict-Transport-Security: max-age=31536000`。
- 默认 `Cache-Control: no-store`；静态资源由 `serveAsset` 覆盖。
- CSP nonce 随机 16 字节；生成失败退回空 nonce（拒绝内联，而不是放开）。

## 7. 限流与解锁守卫

### 7.1 内存限流

- 按 IP/用户等 key 维护固定窗口计数，进程重启重置。
- IPv6 按 `/64` 归并，防止轮换地址。
- 默认最多 10,000 个 key；满时先清过期，再淘汰普通 bucket；
  登录/再认证/初始化/入口/解锁等敏感 bucket 最后淘汰。
- 429 带 `Retry-After`（最小 1 秒）。
- 登录 IP 维度在密码校验前扣减，成功后重置；账户维度只对失败扣减，
  避免恶意锁定账户。
- 安全关键规则不允许 `max: 0`，否则启动失败。

完整规则见 [04-configuration.md](04-configuration.md#34-security)。

### 7.2 数据库解锁守卫

- `cryptoUnlock` 要求已登录；已解锁时不再校验口令（避免口令 oracle）。
- 单 IP 限流 `crypto_unlock`（默认 5 次/10 分钟）。
- 进程级失败退避：10 分钟窗口，失败超过 20 次后每次增加
  `(count-20)*500ms`，最大 10 秒；延迟可被请求取消打断，不永久封锁。
- 进程级并发上限 2 个 Argon2id 解锁（每次约 64 MiB）；满额立即 429，
  不排队，避免内存耗尽。
- 解锁成功清空限流与退避，触发后台敏感字段迁移。

## 8. 客户端 IP

- 不再校验请求是否来自可信代理，完全按设置页 `client.ip_preference` 解析：
  `auto`/`x-forwarded-for`/`x-real-ip`/`remote`。
- `auto` 依次尝试 `X-Forwarded-For`、`X-Real-IP`，最后回退 TCP 对端。
- `X-Forwarded-For` 取最右侧第一个合法地址；最多 32 hops、8 KiB。
- 转发头可被客户端伪造，只应在受控网络或前置代理已清洗入站头的部署中使用。
- `X-Forwarded-Proto` 无条件用于判断 HTTPS（Secure Cookie / Passkey）；
  `X-Forwarded-Host` 不参与同源校验。
- 解析失败最终回退 TCP 对端。

## 9. 存储加密

### 9.1 SQLCipher

- 全库加密，`_pragma_key=x'<64 hex>'`，WAL，busy_timeout 8s。
- 主密钥：`LACTSSL_LITE_DB_KEY` → 数据库同目录 `db.key` → 历史 `data/db.key` → 生成。
- 明文 SQLite 文件被拒绝；密钥文件非法时 fail closed，不自动换新密钥。
- 数据库/`-wal`/`-shm`/`db.key` 权限 `0600`，`data/` 为 `0700`。
- 连接池 `MaxOpenConns(1)`，写操作串行化。

### 9.2 字段级 v2

- 随机 32 字节 DEK，AES-256-GCM 加密字段。
- DEK 两条包装路径：
  - 口令：Argon2id（time=3，memory=64 MiB，parallelism=2，keyLen=32，salt=16 字节）；
  - 恢复密钥：HKDF-SHA256，info `lactssl/recovery-wrap-v1`。
- 包装 AAD：`LACTSSL-Lite-DB-V2|<purpose>|<keyID>`，`purpose` 为
  `passphrase`/`recovery`；数据 AAD 为 `...|data|<keyID>`，防跨用途/跨密钥重放。
- DEK 校验值：`HMAC-SHA256(DEK, "lactssl-dek-check-v2")`。
- 密文格式：`enc:v2:<keyID>:<base64(nonce||ciphertext||tag)>`，nonce 12 字节。
- 未知 `enc:` 前缀一律失败，不当明文。
- v1（`enc:v1:` / `security.salt`）兼容已完全移除；遇到旧密文直接报错，
  不再回退解密或重新加密。
- `crypto_keys` 只保存 KDF 参数、盐、包装后的 DEK 与校验值；不保存口令、
  恢复密钥或明文 DEK。

字段级加密列见 [03-database-schema.md](03-database-schema.md#1-存储与加密层次)。

### 9.3 恢复密钥

- 32 字节随机 + 2 字节校验和，Crockford Base32，分组长度 5，
  前缀 `LACTSSL-Lite-RK1-`。
- 仅初始化/恢复时展示一次；不落配置、不落数据库明文。
- 支持大小写、空格、连字符归一化。

### 9.4 锁定态

- `Initialized && !Unlocked` 时：
  - 后台任务暂停（`SecretsReady=false`）；
  - 敏感接口 423；
  - 仍允许密码/Passkey 登录并访问 5 个白名单接口；
  - 管理员输入口令或恢复密钥解锁。
- `LACTSSL_LITE_ENCRYPTION_PASSPHRASE` 可启动自动解锁；失败只记 warn。

## 10. 备份与恢复安全

- 备份 ZIP 含数据库、引导配置 `config.yaml`、`db.key`，本身已含全部秘密；
  数据库内同时包含迁移后的运行配置。下载需要登录 + Session 再认证 + 限流。
- 可选加密备份：
  - PBKDF2-HMAC-SHA256，600,000 次，16 字节盐；
  - AES-256-GCM 分块（1 MiB），AAD `LACTSSL-Lite-BACKUP-V2` + 块索引；
  - 旧格式兼容。
- 恢复前校验：
  - ZIP/manifest 结构；
  - 加密密码；
  - SQLCipher 格式与 `PRAGMA quick_check=ok`；
  - 必需表；
  - `config.yaml` 可加载（新版只校验引导字段；v1 密文不再校验）；
  - 备份内 `db.key` 与数据库实际密钥一致才安装。
- 恢复内容写入 `data/restore-pending`，下次启动应用；
  失败回滚并隔离为 `.failed-<ts>`，避免反复失败。
- 未初始化恢复需要 setup token；初始化成功后取消暂存的匿名恢复包。

## 11. 私钥与敏感数据暴露面

| 操作 | 保护 |
| --- | --- |
| 证书私钥查看/下载 | 登录 + `cert_key_view`/`cert_key_export` 限流（**不要求再认证**）。 |
| 私有 CA 私钥下载 | 登录 + Elevated 再认证 + `private_ca_key_export`。 |
| 数据库备份下载 | 登录 + Session 再认证 + `backup_download`。 |
| 修改入口 | 登录 + Session 再认证 + `entry_change`。 |
| 页面重启 | 登录 + Session 再认证 + `system_restart`；未检测到外部管理器时拒绝。 |
| 修改 SMTP/通知/出站设置 | 登录。 |
| 加密口令/恢复 | 登录 + 限流 + 进程级退避。 |
| 部署插件 | 接收证书私钥；只应启用可信插件；strict 沙箱。 |
| 本地部署 | 拒绝写入数据目录、配置、程序目录、`/proc`、`/sys`、`/dev/fd`。 |
| 部署命令 | 环境变量白名单；私钥不进入 argv/env；输出截断。 |

> 当前设计允许已登录会话直接查看证书私钥（带限流），这是为了方便
> 单管理员运维；如果威胁模型要求“每次导出私钥都再认证”，需要修改
> `cert_handlers.go` 的两个下载入口。

## 12. 插件安全

- 外部 Lua 插件以子进程运行，JSON 走 stdin/stdout；私钥只通过 stdin。
- 契约 v2 显式声明权限；未声明的 `lactssl.*` 模块不注册。
- manifest 探测阶段禁用所有网络模块。
- `strict` 沙箱（Linux）：
  - Landlock 文件白名单；
  - `no_new_privs`；
  - rlimit CPU/文件大小/句柄/进程数；
  - `umask 077`、chdir 到唯一可写临时目录；
  - 只读 `/usr`、`/lib`、`/bin`、`/etc/ssl` 等必要路径。
- 非 Linux 降级为 basic（进程隔离、超时、内存/输出限制）。
- 仓库安装校验 Lua 与配套文件 SHA-256；HTTPS 索引禁止降级到 HTTP。
  当前没有索引签名/公钥验签，只依赖 HTTPS + 哈希。
- 插件仓库/上传限制文件大小、路径穿越、允许的配套文件名。

详见 [05-plugin-system.md](05-plugin-system.md)。

## 13. 日志与错误脱敏

- 访问日志不记录查询参数、请求体、Cookie；入口替换为 `:entry`。
- 业务日志不记录口令、私钥、token、门禁入口明文；需要标识时用
  `util.MaskSecret`。
- 错误响应：
  - 5xx 对外统一 `api.error.operation_failed`，详情只进日志；
  - `failKey` 对 params 做 `SanitizeErrorText`，避免带 token 的 URL 进入响应；
  - 非中文界面遇到未本地化 CJK 错误时同样通用化。
- `request_id` 贯穿错误响应、访问日志、panic 日志、安全事件。

## 14. 安全加固清单

- [ ] 反代终止 TLS 时设置 `security.public_url`，并确保代理发送 `X-Forwarded-Proto`。
- [ ] 使用 HTTPS；面板证书可自动续期。
- [ ] 启用 TOTP 或 Passkey；敏感操作配合再认证。
- [ ] `session_persistence: false` 用于高安全环境（重启强制重新登录）。
- [ ] 会话 IP 策略按需设为 `strict`/`guarded`。
- [ ] 保护 `config.yaml`、`data/db.key`、备份 ZIP；权限 0600。
- [ ] 插件只启用可信来源；保持 `sandbox: strict`。
- [ ] 定期检查 `/security/events` 与通知投递状态。
- [ ] 升级/迁移前演练恢复，确认恢复密钥离线可用。
- [ ] 不要把 `docs-internal/` 或含真实密钥的配置提交到公共仓库。

## 15. 已知边界

- 单管理员模型：没有 RBAC；任何登录会话都是管理员。
- 证书私钥查看/下载只要求登录（限流），不要求再认证。
- 限流是进程内存态，多实例部署不共享；当前定位单机。
- `session_persistence=true` 时 JWT 根密钥长期不变，泄露 `jwt_secret`
  可伪造未撤销令牌；需保护配置文件。
- WebAuthn 在反向代理后依赖正确的 `public_url`/Host/HTTPS 判断。
- 插件沙箱在非 Linux 平台只能降级为 basic；strict 仅 Linux Landlock。
