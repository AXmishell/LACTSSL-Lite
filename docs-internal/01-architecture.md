# 01 · 系统架构与启动流程

## 1. 总体分层

```
浏览器
  │  HTTPS / HTTP
  ▼
internal/api        Gin 路由、中间件、处理器、SPA 托管
  │
  ├── internal/service   业务编排：任务、ACME、DNS、部署、监控、通知、私有 CA
  │       │
  │       └── internal/plugin  外部插件发现/执行（Lua + 沙箱）
  │
  ├── internal/store     数据访问（SQL、字段加解密、状态迁移）
  │       └── internal/db  SQLCipher 连接、Schema、方言
  │
  ├── internal/auth      密码/Passkey/JWT/会话
  ├── internal/keyring   数据库字段加密密钥环（v2）
  ├── internal/backup    备份/恢复/启动时替换
  ├── internal/paneltls  面板 HTTPS 证书与自动续期
  ├── internal/logging   结构化日志、轮转、数据库 sink
  ├── internal/i18n      多语言资源
  └── internal/webui     前端 embed 资源
```

`cmd` 只负责进程生命周期：加载配置、打开数据库、组装依赖、监听、
优雅关闭；业务逻辑不下沉到 `cmd`。

## 2. 模块职责

| 目录 | 职责 | 关键文件 |
| --- | --- | --- |
| `cmd` | 入口、启动/关闭、数据库打开、恢复应用、初始化令牌、命令行文案与 CLI 管理 | `main.go`、`setup.go`、`dbopen.go`、`restore.go`、`banner.go`、`cli.go`、`cli_process_*.go` |
| `internal/api` | 路由、认证/来源/CSRF/限流中间件、所有 HTTP 处理器、SPA 与 404 | `server.go`、`api_security.go`、`session.go`、`*_handlers.go` |
| `internal/service` | 任务执行、ACME、私有 CA、零信、DNS 路由/清理、部署、监控、通知、安全事件、调度 | `acme.go`、`runner.go`、`targetflow.go`、`zotrus*.go`、`deploy.go`、`scheduler.go` |
| `internal/store` | SQL 与事务、字段加解密、状态查询、清理 | `store.go` 及按领域拆分的文件 |
| `internal/db` | SQLCipher、Schema、索引、旧库补列、标识符方言 | `db.go`、`schema.go`、`sqlcipher.go`、`cipher_key.go` |
| `internal/keyring` | DEK/KEK、Argon2id、恢复密钥、v2 字段加密 | `keyring.go`、`vault.go`、`metadata.go` |
| `internal/auth` | 密码哈希、JWT、Passkey/WebAuthn、启动级子密钥 | `auth` 包 |
| `internal/backup` | ZIP/加密备份、恢复预检、pending 应用与回滚 | `backup.go` |
| `internal/paneltls` | 面板证书存储、热加载、ACME 申请/续期 | `paneltls` 包 |
| `internal/plugin` | 契约、发现、运行时、沙箱、仓库、SDK | `plugin.go`、`internal/*`、`sdk/*` |
| `internal/logging` | slog 初始化、轮转、数据库异步 sink | `logging.go`、`rotate.go`、`sink.go` |
| `internal/i18n` | 后端语言包、请求语言协商、文案编码 | `i18n` 包 |
| `internal/netutil` | 客户端 IP、TLS/明文同端口嗅探 | `netutil` 包 |
| `internal/ratelimit` | 内存限流器与规则定义 | `ratelimit` 包 |
| `internal/truststore` | 系统根 + 导入 CA 合并、`SSL_CERT_FILE` | `truststore.go` |
| `internal/certcrypto` | 证书/密钥生成与解析 | `crypto.go` |
| `internal/webui` | embed 前端资源 | `assets_embed.go`、`assets_dev.go` |
| `internal/util` | 通用工具、旧版 v1 加密 | `util` 包 |
| `web` | Vue 3 SPA | 见 09 |
| `plugins` | Lua 插件源码与索引 | `plugins.json`、`main/{dns,deploy,notify}` |

## 3. 启动流程

核心顺序（`cmd/main.go`）：

1. **子命令分流**
   - `__plugin_sandbox`：插件沙箱包装器（Landlock/rlimit 后 exec）。
   - `__lua_run`：Lua 运行器，复用沙箱边界。
   - `cli` 与 `start/stop/restart`：交互式管理菜单；CLI 可通过 PID 文件
     `data/lactssl.pid` 后台启停自身二进制，其他管理命令直接读写数据库/配置。
     `cli 3` 用于修改 `settings.security.entry`。
   前两者是内部隐藏命令；其余命令不进入服务启动流程。
2. **解析 `-config`**，加载引导配置（不存在则复制模板；补 `jwt_secret`）。
   数据库路径固定为 `data/lactssl.db`，不再从文件读取。
3. **应用待恢复备份** `applyPendingRestore(cfg)`：必须在打开数据库之前，
   避免运行中替换 SQLite 文件；返回的配置可能是备份中的新配置。
4. **初始化日志**：日志尽早接管 stdout 与标准库 `log`。
5. **初始化存储** `initStore`：
   - 解析 SQLCipher 密钥（env → `data/db.key` → 生成）；
   - 打开加密库并建表；
   - 创建 v2 `keyring.Vault`（v1/`security.salt` 兼容已移除）；
   - 若设置 `LACTSSL_LITE_ENCRYPTION_PASSPHRASE` 则自动解锁。
6. **加载运行配置** `config.EnsureRuntime`：首次升级时把旧 `config.yaml`
   的运行配置导入 `settings`，之后以数据库为准；再挂载系统日志 `DBSink`。
7. **业务运行时** `prepareRuntime`：
   - `service.New(st)`；
   - `SecretsReady` 绑定 vault（锁定期间后台任务暂停）；
   - 同步 TLS 信任链并设置 `SSL_CERT_FILE`；
   - 计算受保护路径（数据库/配置/程序目录），防止部署覆盖；
   - 清理系统日志；按 `session_persistence` 清理会话；
   - 读取/生成门禁入口；补默认设置；启动安全通知 worker。
8. **认证管理器**：会话保持用固定密钥派生子密钥；关闭时每次启动随机子密钥。
9. **API Server**：注入插件配置、日志、客户端 IP 模式、面板 TLS。
10. **一次性初始化令牌**：无用户时生成，设置到 Server；初始化后清空。
11. **插件发现**、部署目标迁移（锁定则跳过）。
12. **备份管理器**、`RequestRestart`/`ReloadHTTP` 回调；重启只提交退出请求。
13. **敏感字段迁移**（已解锁时异步执行 `MigrateSecretsV2`）。
14. `manager.Start(ctx)`：等待 5s 后首轮 tick，之后每 30s tick、每 6h 维护。
15. **监听**：同步 `net.Listen`，选择 `config.yaml`
    静态 TLS 或面板 TLS；启用 TLS 时再包装协议嗅探器（明文 HTTP 跳转 HTTPS）；
    打印入口；进入服务循环。
16. **信号/重载**：
    - `SIGINT/SIGTERM`：取消后台、`Shutdown`（10s）、关闭监听。
    - 备份恢复与页面重启：有序退出，正常退出码 0；Docker 的 `unless-stopped` 或 systemd 的 `Restart=always` 在进程退出后重新拉起。
    - 面板 HTTPS 开关：`ReloadHTTP` 关闭旧监听，在同进程重建。

关键设计：

- **fail-closed**：加密/数据库/监听失败直接退出，不带病启动。
- **监听先于打印入口**：端口冲突快速失败，避免打印不可访问地址。
- **恢复先于打开数据库**：文件替换不发生在连接打开期间。
- **前台同步监听**：端口占用错误在主流程返回，确保 defer 清理执行。

## 4. HTTP 请求流水线

`Server.Router()`（`internal/api/server.go`）使用 Gin：

```
requestID → resolveClientIP → accessLog → recovery → bodyLimit
→ locale → securityHeaders → cors
→ /:entry/api
   → entryMiddleware     校验门禁入口（常量时间比较）
   → originGuard         状态变更请求同源校验
   → apiRateLimit        按 IP 总量 + 匿名配额
   → csrfGuard           已认证状态变更的双提交 CSRF
   → defaultAuth         默认要求登录；匿名白名单除外
→ 业务处理器
```

- 所有管理接口都在 `/<entry>/api`；裸 `/api` 不存在。
- `defaultAuth` 是**默认拒绝**：新增路由若未登记匿名白名单就自动要求登录。
- 数据库 v2 加密已初始化但未解锁时，除 `me/logout/crypto/status/unlock/recover`
  外返回 `423 Locked`。
- `NoRoute` → `serveSPA`：静态资源、入口页、登录/安装/解锁页与控制台页面；
  未通过门禁的页面请求返回精简 404。
- 安全响应头：CSP（带每请求 nonce）、`X-Frame-Options: DENY`、
  `nosniff`、`Referrer-Policy`、`Permissions-Policy`，HTTPS 时加 HSTS。
  接口与页面默认 `Cache-Control: no-store`，静态资源单独覆盖。

## 5. 后台调度

`service.Manager.Start`：

- 启动 5s 后首轮 `tick`，之后每 30s：
  - 过期零信订单；
  - 处理待清理 DNS 记录；
  - 查询到期任务并并发执行（`running`/`queued` 去重）；
  - 重试 `waiting_dns` 的零信任务（订单冷却 2 分钟）；
  - 查询到期监控并检查（同一监控去重）。
- 每 6h：`Store.Maintenance()` + DNS 清理对账。
- 数据库锁定时 tick 直接返回，解锁后自动恢复；进程启动时只重置
  `startedAt` 之前的 `running` 任务，避免误伤当前进程刚触发的任务。
- panic 被 recover 并写入任务/系统日志，调度协程不退出。

批量执行有并发上限（`batchSem` 容量 4）；同一 DNS 账户的挑战写入按
`dnsLocks` 串行化，避免服务商凭据并发冲突。

## 6. 三条核心业务流

### 6.1 证书任务

```
创建/更新任务
  │ 规范化域名、解析 DNS 路由、计算 next_run_at
  ▼
调度器 due_tasks ──► RunTask
  │
  ├─ 读取 EffectivePipeline（apply → deploy* → notify）
  ├─ apply: ACME / 私有 CA / 零信订单
  │    ├─ DNS-01：写 TXT/CNAME → 传播等待 → 校验
  │    ├─ HTTP-01：写验证文件 → 校验 → 清理
  │    └─ 签发证书，保存 certificates / task_certificate_links
  ├─ deploy: 逐个部署目标，写 deploy_records
  ├─ notify: 邮件/插件渠道，写安全事件/执行日志
  └─ 更新 task.status / message / last_run_at / next_run_at
```

任务状态：`pending` → `running` → `success` / `partial` / `failed` /
`stopped` / `waiting_dns` / `rate_limited`。`waiting_dns` 用于零信人工添加
记录的场景，调度器会自动重试。

### 6.2 证书部署

- 部署凭据与目标插件解耦：`deploy_accounts.config` 保存认证信息，
  任务流程的部署节点保存目标参数（网站、路径、对象）。
- `deploy` 动作把证书材料通过 stdin JSON 交给插件；私钥不进 argv/env。
- 部署结果写 `deploy_records`，证书详情/任务日志可查。
- 目标流程（`target_beta`/`target_http01`）会先 `plan` 读取站点，再按策略分组
  申请证书并部署；HTTP-01 会把验证文件写到目标站点。

### 6.3 证书监控

- 定时/手动 TLS 握手读取外部站点证书。
- 保存有效期、签发者、TLS 版本、密码套件、链/主机名校验快照。
- 状态：`valid` / `expiring` / `expired` / `error`。
- `allow_internal` 允许连接私网/回环地址；默认禁止，避免 SSRF。
- 到期/异常按设置发送通知。

## 7. 数据与密钥

- 数据库始终 SQLCipher 全库加密；主密钥来自 env 或 `data/db.key`。
- 字段级 v2：随机 DEK + Argon2id 口令包装 + 恢复密钥包装；见 03/06。
- 备份包含数据库、配置与 `db.key`；恢复必须在启动前应用。
- 日志分为操作日志与系统日志，共用 `logs` 表。操作日志记录 Web/CLI 用户操作审计；
  系统日志按 `kind` 分为执行记录（任务签发、部署、监控检查、通知投递）与进程日志
  （启动、HTTP、panic、插件 stderr）。操作日志与执行记录使用 i18n 信封，执行记录
  与进程日志同时保存结构化字段；全部日志统一保留 180 天，三类各限制 1,000,000 行。

## 8. 插件运行时

- 三类：DNS、部署、通知。DNS/部署/通知能力均由 Lua 插件提供；
  `local`/`ssh` 是业务层内置部署类型，不经过插件注册表。
  外部 Lua 插件通过子进程 + stdin/stdout JSON 协议执行。
- 契约 `lactssl.plugin/v2` 声明 kind/id/version/runtime/interfaces/permissions/metadata。
- 权限未声明时对应 `lactssl.*` 模块不注册；manifest 阶段禁止网络。
- `strict` 沙箱在 Linux 使用 Landlock + `no_new_privs` + rlimit；
  其他平台降级为 basic。strict 不含 seccomp/网络命名空间/降权。
- 仓库安装会校验 Lua 的 SHA-256；配套文件不做哈希校验。

详见 [05-plugin-system.md](05-plugin-system.md)。

## 9. 扩展点

| 需求 | 推荐方式 |
| --- | --- |
| 新增 DNS 服务商 | 写 Lua DNS 插件（`dns.provider` / `dns.records`），或实现 Go `DNSPlugin` 并注册。 |
| 新增部署目标 | 写 Lua 部署插件（`deployer`，按需 `planner`/`options`/`challenger`）。 |
| 新增通知渠道 | 写 Lua 通知插件（`notifier`）。 |
| 新增公共 CA | 设置页添加自定义 ACME CA（`acme_cas`），或接入 CA 池。 |
| 新增私有 CA 能力 | `internal/service/privateca*.go` + `internal/certcrypto`。 |
| 新增接口 | `internal/api/server.go:registerAPI` + 处理器；默认自动要求认证。 |
| 新增表/列 | `internal/db/schema.go`（新表）或 `ensure*`（旧库补列）。 |
| 新增引导配置项 | `internal/config/config.go` + `config.yaml.example` + 04 文档。 |
| 新增运行配置项 | `internal/config/runtime.go`（默认值/校验/导入）+ `web` 运行配置页 + 04 文档。 |
| 新增语言 | `internal/i18n/locales/*.json` + `web/src/i18n/locales/*.ts` + registry。 |

## 10. 设计约束与注意事项

- **单管理员/单机**：Lite 版不做多租户与历史数据迁移；任务/证书语义围绕
  单实例设计。
- **默认安全**：新增 API 自动要求认证；新增状态变更自动过 Origin/CSRF；
  入口错误不泄露页面存在。
- **锁定态**：v2 未解锁时后台任务暂停、敏感接口 423；不要绕过 `SecretsReady`。
- **时间**：数据库时间统一 UTC（`nowUTC`），展示时由前端/设置时区转换。
- **文件保护**：部署目标不能写入数据库、`config.yaml`、程序目录
  （`Manager.ProtectedPaths`）；新增部署路径校验时保持该约束。
- **恢复/重启**：恢复接口不直接替换运行中的数据库，而是写 pending 并退出；
  页面重启与恢复都只提交有序退出，由外部管理器拉起；新增运维流程不要破坏该约定。
