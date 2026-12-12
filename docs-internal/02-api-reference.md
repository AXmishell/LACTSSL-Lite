# 02 · HTTP API 参考

所有接口都挂在门禁入口下：

```text
http://<host>:<port>/<entry>/api/<path>
```

- `<entry>` 是 `security.entry` 或首次启动随机生成的入口。
- 裸 `/api` 不存在，未通过入口的请求返回 404。
- 当前共 **146 条**路由，全部由 `internal/api/server.go:registerAPI` 注册。

## 1. 通用约定

### 1.1 认证与状态

| 标记 | 含义 |
| --- | --- |
| 匿名 | 不需要登录会话（仍需入口/Origin/限流）。 |
| 登录 | 需要有效会话 Cookie；每次校验 `token_version`、会话未撤销/未过期、IP 策略。 |
| CSRF | 非匿名 `POST/PUT/PATCH/DELETE` 默认校验 `X-LACTSSL-Lite-CSRF`。 |
| 再认证 | 需要 5 分钟内的密码/TOTP 提权；返回 403 + `reauth_required` 时前端重试。 |
| Fresh | 现场验证密码（启用 TOTP 时连同 TOTP），不接受会话级提权。 |
| 423 | 数据库 v2 加密已初始化但当前进程未解锁。 |

锁定态白名单：

```text
GET  /auth/me
POST /auth/logout
GET  /crypto/status
POST /crypto/unlock
POST /crypto/recover
```

匿名白名单：

```text
GET  /setup/status
POST /setup
POST /setup/restore
POST /auth/login
POST /auth/logout
GET  /auth/passkey/available
POST /auth/passkey/login/begin
POST /auth/passkey/login/finish
GET  /crypto/status
```

### 1.2 请求头

| 头 | 用途 |
| --- | --- |
| `Cookie` | 会话、CSRF、入口、设备 Cookie（HttpOnly 会话）。 |
| `X-LACTSSL-Lite-CSRF` | 双提交 CSRF，必须与会话绑定。 |
| `X-LACTSSL-Lite-Language` | 响应语言（`zh-CN`/`zh-TW`/`en-US`/`ru-RU`/`ja-JP`）。 |
| `X-LACTSSL-Lite-SETUP-TOKEN` | 初始化/初始化阶段恢复的一次性令牌。 |
| `X-Request-ID` | 可选；1–64 位 `[A-Za-z0-9._-]`，否则服务端重新生成。 |
| `X-Forwarded-For` / `X-Real-IP` | 按设置页选择的 IP 来源解析，不再校验代理来源。 |
| `X-Forwarded-Proto` | 声明 HTTPS，用于 Secure Cookie 与 Passkey 来源判断。 |

### 1.3 响应格式

成功：

```json
{ "success": true, "data": { } }
```

失败：

```json
{
  "success": false,
  "code": "api.error.xxx",
  "message": "本地化消息",
  "params": { },
  "request_id": "a1b2c3d4e5f60708"
}
```

常见状态：

| 状态 | code/含义 |
| --- | --- |
| 400 | 参数校验失败。 |
| 401 | 未登录/会话失效；TOTP 需要时 `totp_required: true`。 |
| 403 | 来源/CSRF 失败；或 `reauth_required: true`。 |
| 404 | 入口错误/资源不存在/未知 API。 |
| 409 | 冲突（面板 TLS 由配置文件管理、VACUUM 进行中等）。 |
| 413 | 备份/上传过大。 |
| 423 | `api.error.database_locked`。 |
| 429 | 限流，带 `Retry-After`。 |
| 500 | 已脱敏的通用错误，详情看日志 `request_id`。 |

### 1.4 请求体限制

- 普通 JSON：2 MiB。
- 插件上传：ZIP 插件包 32 MiB + 2 MiB 表单余量。
- 备份恢复：`256 MiB + 8 MiB`。
- 超过限制返回 413。

## 2. 初始化与认证

### 2.1 初始化

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| GET | `/setup/status` | 是否已有账户、加密是否初始化/锁定、是否设置恢复密钥。 | 匿名 |
| POST | `/setup` | 创建首个管理员、初始化 v2 加密、返回一次性恢复密钥。 | 匿名 + setup token + 无账户 + `setup` 限流 |
| POST | `/setup/restore` | 未初始化时上传备份恢复。 | 匿名 + setup token + 无账户 + `setup_restore` 限流 |

`POST /setup` 请求示例：

```json
{
  "email": "admin@example.com",
  "password": "********",
  "passphrase": "********"
}
```

响应中的 `recovery_key` 只返回一次，格式 `LACTSSL-Lite-RK1-...`。

### 2.2 登录与会话

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| POST | `/auth/login` | 密码 + TOTP；返回用户、过期时间、`unlock_required`。 | 匿名 + Origin + IP/账户/TOTP 限流 |
| POST | `/auth/logout` | 撤销当前服务端会话并清 Cookie。 | 匿名白名单，内部校验 CSRF |
| POST | `/auth/reauth` | 建立 5 分钟会话级再认证提权。 | 登录 + `reauth` 限流 |
| GET | `/auth/me` | 当前用户，含 `strong_auth`。 | 登录；锁定时允许 |
| POST | `/auth/change-password` | 修改密码；提升 token version、删除全部会话与通行密钥。 | 登录 + Fresh |
| POST | `/auth/change-email` | 修改邮箱；重建当前会话，通知新旧邮箱。 | 登录 + Fresh |
| GET | `/sessions` | 列出有效会话，标记 `current`。 | 登录 |
| DELETE | `/sessions/:id` | 撤销指定会话；不能撤销当前会话。 | 登录 |
| POST | `/sessions/revoke-others` | 撤销除当前外的全部会话。 | 登录 |

登录响应中的 `unlock_required` 表示数据库字段加密尚未解锁，需要跳 `/unlock`。

### 2.3 TOTP 与通行密钥

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| POST | `/auth/totp/setup` | 生成 TOTP secret 与 otpauth URL。 | 登录 + Fresh |
| POST | `/auth/totp/enable` | 校验验证码并启用 TOTP。 | 登录 + Fresh + 防重放 |
| POST | `/auth/totp/disable` | 关闭 TOTP。 | 登录 + Fresh |
| GET | `/auth/passkey/available` | 是否存在任何通行密钥。 | 匿名 |
| POST | `/auth/passkey/login/begin` | 生成可发现凭据登录 challenge。 | 匿名 + 限流 |
| POST | `/auth/passkey/login/finish` | 验证 assertion，签发强认证会话。 | 匿名 + 失败限流 |
| GET | `/auth/passkeys` | 列出当前用户通行密钥。 | 登录 |
| POST | `/auth/passkeys/register/begin` | 生成注册 challenge（resident key）。 | 登录 + Fresh |
| POST | `/auth/passkeys/register/finish` | 完成注册（一次性 ceremony）。 | 登录 |
| POST | `/auth/passkeys/:id/delete` | 删除指定通行密钥。 | 登录 + Fresh |

WebAuthn 的 RP ID/Origin 只取 `security.public_url`（或设置页保存的值）；未配置时直接报错，
不再按请求 Host 推导，裸 IP 会被拒绝。

## 3. 元信息与仪表盘

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| GET | `/meta` | 版本、语言、CA/CA 池/私有 CA、DNS/部署 provider、challenge/key 类型。 | 登录 |
| GET | `/status` | 进程版本、构建时间、PID、启动标识、外部进程管理器、运行时间、内存等。 | 登录 |
| GET | `/dashboard` | 统计、到期分桶、最近任务/证书/日志、服务端时间。 | 登录 |

## 4. 插件

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| GET | `/plugins` | 插件发现/安装/启用汇总。 | 登录 |
| GET | `/plugins/icons` | 图标映射（`private, max-age=300`）。 | 登录 |
| GET | `/plugins/repository` | 远程仓库索引与缓存状态。 | 登录 |
| PUT | `/plugins/repository` | 更新仓库地址/配置。 | 登录 |
| POST | `/plugins/repository/install` | 从仓库安装插件。 | 登录 |
| POST | `/plugins/rescan` | 重新扫描三个插件目录。 | 登录 |
| POST | `/plugins/upload` | 上传 ZIP 插件包，自动识别类别。 | 登录 |
| DELETE | `/plugins/files/:kind/:file` | 删除插件文件及元数据/白名单。 | 登录 |
| PUT | `/plugins/files/:kind/:file` | 启用/停用插件文件。 | 登录 |
| PUT | `/plugins/providers` | 批量启停 DNS provider。 | 登录 |
| PUT | `/plugins/providers/:id` | 单条 DNS provider 启停。 | 登录 |
| PUT | `/plugins/deployers` | 批量启停部署插件。 | 登录 |
| PUT | `/plugins/deployers/:id` | 单条部署插件启停。 | 登录 |
| PUT | `/plugins/notify-channels` | 批量启停通知渠道。 | 登录 |
| PUT | `/plugins/notify-channels/:id` | 单条通知渠道启停。 | 登录 |

`kind` 取值 `dns` / `deploy` / `notify`。

## 5. CA 与 CA 池

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| GET | `/ca-configs` | 公共 CA 列表、EAB 配置、账号注册状态。 | 登录 |
| PUT | `/ca-configs/:value` | 更新公共 CA 配置。 | 登录 |
| POST | `/ca-configs/:value/register` | 注册公共 CA ACME 账号。 | 登录 + `acme_register` |
| GET | `/acme-cas` | 自定义 ACME CA 列表。 | 登录 |
| POST | `/acme-cas` | 新建自定义 ACME CA。 | 登录 |
| PUT | `/acme-cas/:id` | 更新自定义 ACME CA。 | 登录 |
| POST | `/acme-cas/:id/register` | 注册自定义 ACME 账号。 | 登录 + `acme_register` |
| DELETE | `/acme-cas/:id` | 删除自定义 ACME CA。 | 登录 |
| GET | `/ca-pools` | CA 池列表。 | 登录 |
| POST | `/ca-pools` | 新建 CA 池。 | 登录 |
| PUT | `/ca-pools/:id` | 更新 CA 池。 | 登录 |
| DELETE | `/ca-pools/:id` | 删除 CA 池。 | 登录 |

`/ca-configs/:value` 的 `value` 是内置 CA 标识（`letsencrypt`、`zerossl` 等）。

## 6. 私有 CA 与系统信任链

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| GET | `/private-cas` | 私有 CA 列表。 | 登录 |
| POST | `/private-cas` | 创建私有 CA。 | 登录 + `private_ca_create` |
| POST | `/private-cas/import` | 导入私有 CA。 | 登录 |
| PUT | `/private-cas/:id` | 更新私有 CA。 | 登录 |
| GET | `/private-cas/:id/download` | 下载证书/链；`?type=key` 下载私钥。 | 登录；私钥需 Elevated + `private_ca_key_export` |
| DELETE | `/private-cas/:id` | 删除私有 CA。 | 登录 |
| GET | `/trusted-cas` | 系统信任链 CA 列表。 | 登录 |
| GET | `/trusted-cas/bundle` | 下载合并 PEM 信任链。 | 登录 |
| POST | `/trusted-cas/import` | 导入受信任 CA。 | 登录 |
| DELETE | `/trusted-cas/:id` | 删除受信任 CA。 | 登录 |

## 7. DNS 与部署凭据

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| GET | `/dns-accounts` | DNS 账户列表。 | 登录 |
| POST | `/dns-accounts/resolve` | 域名→账户/zone 只读匹配预览。 | 登录 |
| POST | `/dns-accounts` | 新建 DNS 账户。 | 登录 |
| POST | `/dns-accounts/:id/verify` | 验证 DNS 凭据。 | 登录 + 双重凭据限流 |
| GET | `/dns-accounts/:id/zones` | 读取 zone 绑定。 | 登录 |
| PUT | `/dns-accounts/:id/zones` | 替换 zone 绑定。 | 登录 |
| PUT | `/dns-accounts/:id` | 更新 DNS 账户。 | 登录 |
| DELETE | `/dns-accounts/:id` | 删除 DNS 账户。 | 登录 |
| GET | `/deploy-accounts` | 部署账户列表。 | 登录 |
| POST | `/deploy-accounts` | 新建部署账户。 | 登录 |
| POST | `/deploy-accounts/:id/verify` | 验证部署凭据。 | 登录 + 双重凭据限流 |
| POST | `/deploy/verify` | 验证无凭据部署目标（local）的部署参数；不写入凭据验证状态。 | 登录 + 双重凭据限流 |
| POST | `/deploy-accounts/:id/options` | 读取远端动态选项。 | 登录 |
| POST | `/deploy-accounts/:id/match` | 匹配部署目标对象。 | 登录 |
| PUT | `/deploy-accounts/:id` | 更新部署账户。 | 登录 |
| DELETE | `/deploy-accounts/:id` | 删除部署账户。 | 登录 |

凭据 `config` 在数据库中字段级加密；读取时密钥字段脱敏。

## 8. 任务

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| GET | `/tasks` | 任务列表。 | 登录 |
| POST | `/tasks` | 新建任务（创建后立即后台执行一次）。 | 登录 |
| POST | `/tasks/target-flow/preview` | 目标流站点/分组预览。 | 登录 |
| POST | `/tasks/target-flow/plan` | 目标流证书分组计划。 | 登录 |
| PUT | `/tasks/:id` | 更新任务。 | 登录 |
| DELETE | `/tasks/:id` | 删除任务。 | 登录 |
| POST | `/tasks/:id/run` | 立即运行。 | 登录 |
| POST | `/tasks/:id/stop` | 停止任务。 | 登录 |
| GET | `/tasks/:id/zotrus` | 查询零信订单。 | 登录 |
| POST | `/tasks/:id/zotrus/continue` | 继续零信订单。 | 登录 |
| POST | `/tasks/:id/zotrus/reset` | 重置零信订单。 | 登录 |
| POST | `/tasks/batch/run` | 批量运行。 | 登录 |
| POST | `/tasks/batch/stop` | 批量停止。 | 登录 |
| POST | `/tasks/batch/enabled` | 批量启停。 | 登录 |
| GET | `/tasks/:id/logs` | 任务的操作日志与执行记录。 | 登录 |
| DELETE | `/tasks/:id/logs` | 清空任务的执行记录。 | 登录 + `task_log_clear` |

任务 `status`：`pending`、`running`、`success`、`partial`、`failed`、
`stopped`、`waiting_dns`、`rate_limited`。

## 9. 证书与部署记录

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| GET | `/certificates` | 证书列表。 | 登录 |
| POST | `/certificates/cleanup` | 按条件批量清理。 | 登录 |
| POST | `/certificates/batch/deploy` | 批量部署（最多 100 张）。 | 登录 |
| GET | `/certificates/:id` | 证书详情。 | 登录 |
| GET | `/certificates/:id/analysis` | 链/算法分析。 | 登录 |
| GET | `/certificates/:id/download` | 下载证书/链/私钥。 | 登录；私钥 `cert_key_export` |
| GET | `/certificates/:id/pem` | 读取 PEM；私钥需 `cert_key_view`。 | 登录 |
| POST | `/certificates/:id/deploy` | 部署到指定目标。 | 登录 |
| DELETE | `/certificates/:id` | 删除证书。 | 登录 |
| GET | `/deployments` | 部署记录（最多 200 条）。 | 登录 |
| DELETE | `/deployments` | 清空部署记录。 | 登录 + `deployments_clear` |

> 证书私钥下载/查看只要求登录 + 限流，不要求再认证；私有 CA 私钥才要求
> Elevated 再认证。这是现有行为，改动需评估。

## 10. 监控

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| GET | `/monitors` | 监控列表。 | 登录 |
| POST | `/monitors` | 新建监控。 | 登录 |
| PUT | `/monitors/:id` | 更新监控。 | 登录 |
| DELETE | `/monitors/:id` | 删除监控。 | 登录 |
| POST | `/monitors/:id/check` | 手动检查。 | 登录 + `monitor_check` |
| GET | `/monitors/:id/detail` | 监控详情（含证书快照）。 | 登录 |

`allow_internal` 控制是否允许拨号私网/回环地址。

## 11. 日志

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| GET | `/logs` | 操作日志列表。 | 登录 |
| GET | `/logs/export` | 导出操作日志（CSV/JSON）。 | 登录 + `log_export` |
| DELETE | `/logs` | 清空操作日志。 | 登录 + `log_clear` |
| GET | `/system-logs` | 系统日志列表。 | 登录 |
| GET | `/system-logs/export` | 导出系统日志。 | 登录 + `system_log_export` |
| DELETE | `/system-logs` | 清空系统日志。 | 登录 + `system_log_clear` |
| DELETE | `/notify-logs` | 清空通知日志。 | 登录 + `notify_log_clear` |

`GET /logs` 返回操作日志，支持 `source`、`level`、`ref_type`、`ref_id`、
`actor_id`、`action`、`result`、`q`、`from`、`to` 筛选；`level` 取
`info`/`success`/`warning`/`error`，`result` 取 `success`/`failure`。
响应中的 `actor_label` 按 `actor_id` 关联当前账户邮箱生成，导出时使用同一身份。

`GET /system-logs` 返回系统日志，支持 `kind`、`component`、`level`、`q`、
`from`、`to` 筛选；`kind` 取 `execution`（后台执行记录）或 `process`（进程日志），
`level` 取 `debug`/`info`/`success`/`warn`/`error`。通知日志是
`component=notify` 且 `kind=execution` 的系统日志视图；`DELETE /notify-logs`
只删除该视图内的记录，不影响其它执行记录与进程日志。

`from`/`to` 为左闭右开区间。两类日志的列表与导出均带新增字段；
`GET /tasks/:id/logs` 同时返回两类记录，前端按 `category`/`kind` 标记。

## 12. 设置、面板 TLS、备份、数据库、通知测试

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| GET | `/settings` | 设置、会话策略、客户端 IP 候选、安全通知策略。 | 登录 |
| PUT | `/settings` | 更新设置；会话策略、来源偏好、出站/SMTP/通知均仅需登录。 | 登录 |
| GET | `/settings/config` | 读取数据库中的运行配置：会话保持、限流、插件、系统日志。 | 登录 |
| PUT | `/settings/config` | 更新运行配置；返回 `restart_required`。 | 登录 |
| GET | `/panel-tls` | 面板 HTTPS 状态与证书元数据。 | 登录 |
| PUT | `/panel-tls/manual` | 手动设置面板证书。 | 登录；config TLS 时 409 |
| POST | `/panel-tls/acme/issue` | 为面板申请 ACME 证书。 | 登录 + `panel_tls_issue`；config TLS 时拒绝 |
| PUT | `/panel-tls/enabled` | 启停面板 HTTPS。 | 登录；config TLS 时拒绝 |
| GET | `/settings/backup` | 备份信息、数据库/配置大小、待恢复。 | 登录 |
| POST | `/settings/backup/download` | 生成加密 ZIP 并下载。 | 登录 + Session 再认证 + `backup_download` |
| POST | `/settings/backup/restore` | 上传备份并安排重启恢复。 | 登录 + Session 再认证 |
| POST | `/system/restart` | 请求进程有序退出，由外部进程管理器重新拉起；返回 202 与 `manager`。 | 登录 + Session 再认证 + `system_restart` |
| GET | `/database/stats` | SQLite 页统计、文件大小、备份上限。 | 登录 |
| POST | `/database/vacuum` | VACUUM 回收空间。 | 登录 + `database_vacuum` + 互斥 |
| POST | `/settings/test-mail` | 发送测试邮件。 | 登录 + `notify_test` |
| POST | `/settings/test-channel` | 测试通知通道。 | 登录 + `notify_test` |
| POST | `/settings/test-security-notify` | 测试安全提醒。 | 登录 + `notify_test` |
| GET | `/security/events` | 最近安全事件及投递状态（limit 1–100）。 | 登录 |
| POST | `/security/entry` | 修改门禁入口。 | 登录 + Session 再认证 + `entry_change` |

`/system/restart` 与备份恢复只让进程正常退出（退出码 0）。Docker 使用原生
`restart: unless-stopped`，systemd 使用 `Restart=always`，由外部管理器完成拉起。

## 13. 数据库加密（v2 keyring）

| 方法 | 路径 | 作用 | 鉴权 |
| --- | --- | --- | --- |
| GET | `/crypto/status` | 是否初始化/解锁、恢复密钥、key_id。 | 匿名；`no-store` |
| POST | `/crypto/unlock` | 独立加密口令解锁；已解锁时不校验口令。 | 登录 + `crypto_unlock` + 退避/并发槽 |
| POST | `/crypto/recover` | 恢复密钥重置口令并返回新恢复密钥。 | 登录 + `crypto_recover` |
| POST | `/crypto/initialize` | 旧安装首次启用 v2 加密。 | 登录；仅未初始化 |
| POST | `/crypto/change-passphrase` | 修改加密口令。 | 登录 + Fresh；必须已解锁 |

`crypto/status` 响应示例：

```json
{
  "initialized": true,
  "unlocked": false,
  "locked": true,
  "recovery_key_set": true,
  "key_id": "k..."
}
```

## 14. 页面与静态资源（非 `/api`）

| 路径 | 行为 |
| --- | --- |
| `/assets/*` | 前端静态资源，公开，带 gzip/ETag/immutable 缓存。 |
| `/favicon.svg`、`/favicon.ico`、`/logo.svg` | 公开静态资源。 |
| `/<entry>` 或 `/<entry>/` | 写入门禁 Cookie，302 到 `/login`。 |
| `/<entry>/login` 等 | 写入 Cookie 后跳到裸页面，保留 query。 |
| `/login`、`/install` | 需要入口 Cookie 或已登录；否则 404。 |
| `/unlock`、`/recover` | 服务端要求已登录；否则 302 `/login`。 |
| 其他控制台路径 | 需要登录；否则入口 Cookie 存在时返回控制台 404，否则精简 404。 |
| `/api` 或 `/<entry>/api` 未匹配 | JSON 404 `api.error.api_not_found`，不返回 SPA。 |

## 15. 错误与日志定位

- 每个错误响应带 `request_id`；服务端日志也用同一 ID。
- 5xx 对外只返回通用消息，底层错误已脱敏并写入日志。
- 访问日志不记录查询参数、请求体、Cookie。
- 入口明文不会出现在访问日志路径中（路由模板替换为 `:entry`）。

## 16. 调用示例

```bash
# 登录（cookie jar 保存会话/CSRF）
curl -c cookies.txt -H 'Content-Type: application/json' \
  -X POST "http://127.0.0.1:8080/$ENTRY/api/auth/login" \
  -d '{"email":"admin@example.com","password":"..."}'

# 读取 CSRF（非 HttpOnly）
CSRF=$(awk '$6=="lactssl_csrf" || $6=="__Host-lactssl_csrf" {print $7}' cookies.txt)

# 创建任务
curl -b cookies.txt -H "X-LACTSSL-Lite-CSRF: $CSRF" \
  -H 'Content-Type: application/json' \
  -X POST "http://127.0.0.1:8080/$ENTRY/api/tasks" \
  -d '{"name":"example","domains":["example.com"],"challenge":"dns01","ca":"letsencrypt"}'

# 运行
curl -b cookies.txt -H "X-LACTSSL-Lite-CSRF: $CSRF" \
  -X POST "http://127.0.0.1:8080/$ENTRY/api/tasks/1/run"
```

非浏览器客户端可以不带 `Origin`，但仍需要 CSRF（已登录写请求）与入口。
