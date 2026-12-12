# 09 · 前端架构

前端是 Vue 3 + TypeScript + Vite 的 SPA，构建后嵌入 Go 二进制。
开发时通过 Vite 代理访问后端，生产时由 Go 直接托管 `web/dist`。

## 1. 技术栈

| 依赖 | 版本 | 用途 |
| --- | --- | --- |
| Vue | `^3.5.13` | 组合式 API / SFC。 |
| Vue Router | `^5.5.1` | `createWebHistory` 路由。 |
| Vue I18n | `^11.4.23` | 5 语言。 |
| Element Plus | `^2.9.3` | UI 组件，自动按需引入。 |
| Axios | `^1.21.1` | HTTP 客户端。 |
| qrcode | `^1.5.4` | TOTP 二维码。 |
| Vite | `^8.3.8` | 构建/开发服务器。 |
| vue-tsc | `^3.3.14` | 类型检查（构建时执行）。 |

Node 要求 `>= 22.12.0`。

## 2. 目录

```
web/
├── index.html            # 模板、首屏启动层、CSP 兼容
├── vite.config.ts        # 入口门禁模拟、API 代理、构建注入、注释清理
├── package.json
├── public/               # favicon / logo
└── src/
    ├── main.ts           # createApp、全局事件（locked/unauthorized）、挂载
    ├── App.vue           # el-config-provider + router-view
    ├── router.ts         # 路由表 + 全局守卫 + chunk 失效处理
    ├── api.ts            # axios、CSRF、错误/再认证/锁定处理、下载
    ├── store.ts          # reactive 全局状态：user/meta/settings/crypto
    ├── types.ts          # 与后端 JSON 对应的类型
    ├── env.d.ts          # __LACTSSL_LITE_VERSION__ 等全局声明
    ├── i18n/
    │   ├── index.ts      # 语言发现、setLocale、持久化
    │   ├── registry.ts   # 语言元数据、Element Plus locale 映射
    │   └── locales/{zh-CN,zh-TW,en-US,ru-RU,ja-JP}.ts
    ├── views/            # 页面组件
    │   └── tasks/        # TaskEditor/TaskTable/ZotrusPanel
    ├── components/       # Layout、ReauthDialog、TargetFlow*、PluginGroupTable 等
    ├── composables/      # 任务轮询/拖拽/目标流/DNS 路由/任务载荷
    ├── styles.css        # 全局样式
    ├── utils.ts          # 通用格式化/校验
    ├── feedback.ts       # 全局提示
    ├── loading.ts        # 加载层
    ├── prefetch.ts       # 路由预取
    ├── passkeys.ts       # WebAuthn 封装
    ├── deployConfig.ts   # 部署字段/对象规则辅助
    ├── notifyChannels.ts # 通知渠道辅助
    ├── pluginIcons.ts    # 插件图标 data URI
    ├── taskDefaults.ts   # 任务默认流程
    └── pageSize.ts / storage.ts / webrtcIp.ts / consoleEasterEgg.ts
```

## 3. 路由

`web/src/router.ts`，`createWebHistory()`。

公开页（`meta.public = true`）：

| 路径 | 组件 | 说明 |
| --- | --- | --- |
| `/login` | `Login.vue` | 密码/Passkey 登录；未初始化时引导 `/install`。 |
| `/install` | `Setup.vue` | 首次安装：setup token、管理员邮箱/密码、加密口令、恢复密钥。 |
| `/unlock` | `Unlock.vue` | 数据库字段加密解锁；需已登录。 |
| `/recover` | `Recover.vue` | 恢复密钥重置口令并生成新恢复密钥。 |

控制台（Layout 子路由）：

| 路径 | 组件 | 说明 |
| --- | --- | --- |
| `/` | → `/dashboard` | |
| `/dashboard` | `Dashboard.vue` | 统计、趋势、最近任务/证书/日志。 |
| `/certificates` | `Certificates.vue` | 证书列表、下载、分析、部署、清理。 |
| `/tasks` | `Tasks.vue` | 任务列表；编辑器在 `views/tasks/TaskEditor.vue`。 |
| `/monitors` | `Monitors.vue` | 外部证书监控。 |
| `/dns` | `Credentials.vue?tab=dns` | DNS 账户与 zone 绑定。 |
| `/ca-configs` | `CAConfigs.vue` | 公共 CA、EAB、CA 池、限速参考。 |
| `/private-cas` | `PrivateCA.vue` | 私有 CA 根/中间、签发、CRL。 |
| `/deploy` | `Credentials.vue?tab=deploy` | 部署目标凭据。 |
| `/plugins` | `Plugins.vue` | 三类插件、上传、仓库、启停。 |
| `/notifications` | `Notifications.vue` | 通知渠道、安全通知策略、测试。 |
| `/database` | `Database.vue` | 数据库统计、VACUUM、备份/恢复。 |
| `/logs` | `Logs.vue` | 操作/系统/通知三个页签，筛选、导出、清空；系统日志按执行/进程筛选，通知日志为 `component=notify` 的执行记录视图。 |
| `/system-logs` | `Logs.vue?logTab=system` | 兼容旧地址。 |
| `/sessions` | `Sessions.vue` | 登录设备与会话撤销。 |
| `/settings` | `Settings.vue` | 账户安全、语言、SMTP、面板 HTTPS、通道等；「关于」页提供服务控制与重启入口。 |
| `/:pathMatch(.*)*` | `NotFound.vue` | 控制台内 404。 |

### 守卫流程

`router.beforeEach`：

1. 设置 `document.title`。
2. 非公开页：`loadUser()`（`GET /auth/me`）；未登录 → `/login`。
3. `loadCryptoStatus()`；已初始化但未解锁 → `/unlock?redirect=<当前地址>`。
4. 首次加载 `settings` 并应用 `language`。
5. 放行。

### 旧 chunk 处理

构建更新后，旧页面可能请求已不存在的 hash chunk。`router.onError` 捕获
`dynamically imported module` / `ChunkLoadError`，每个会话只自动刷新一次
（标记 `lactssl:chunk-reload`），避免刷新循环。

## 4. API 客户端

`web/src/api.ts`。

### 4.1 Base URL

生产由 Go 在 `index.html` 注入：

```html
<script>window.__LACTSSL_LITE_API_BASE__="/<entry>/api";</script>
```

前端：

```ts
export const apiBase = window.__LACTSSL_LITE_API_BASE__ || '/api'
```

裸 `/api` 在后端不存在；如果看到 `apiBase === '/api'`，通常说明没有经过
门禁入口或开发环境没有配置入口。

### 4.2 axios 实例

```ts
axios.create({ baseURL: apiBase, timeout: 180000, withCredentials: true })
```

请求头：

- `X-LACTSSL-Lite-CSRF`：从 `__Host-lactssl_csrf` 或 `lactssl_csrf` 读取。
- `X-LACTSSL-Lite-Language`：当前 locale。

响应统一为：

```json
{ "success": true, "data": ... }
```

拦截器返回 `body.data`；非 JSON 响应直接拒绝，避免把 SPA 的
`index.html` 当成接口数据。

便捷方法：

```ts
api.get<T>(url, params?, headers?)
api.post<T>(url, data?, headers?)
api.postSlow<T>(url, data?, headers?)   // 600s，用于 ACME/部署等慢请求
api.put<T>(url, data?, headers?)
api.delete<T>(url, headers?)
api.deleteWithBody<T>(url, data?, headers?)
downloadFile(url, filename, init?)
copyText(text)
```

### 4.3 错误与再认证

`ApiError` 携带 `status`、`code`、`totpRequired`、`passkeyRequired`、
`reauthRequired`、`locked`、`data`。

| 情况 | 行为 |
| --- | --- |
| 423 / `locked=true` | 广播 `lactssl:locked`，`main.ts` 跳 `/unlock?redirect=...`。 |
| 401（非登录/me） | 广播 `lactssl:unauthorized`，跳 `/login`。 |
| 403 + `reauth_required` | `ensureReauth()` 弹出 `ReauthDialog`，成功后自动重试原请求。 |
| 会话被顶替/IP 变化 | 后端返回 code；前端写 `sessionStorage['lactssl.sessionNotice']`，登录页展示一次。 |

敏感操作（查看私钥、改密、恢复、入口修改等）由后端要求再认证；
前端只负责收集密码/TOTP 并重试。

## 5. 状态

`web/src/store.ts`：

```ts
state = {
  user, meta, settings,
  crypto: { initialized, unlocked, locked, recoveryKeySet, keyId, loaded }
}
```

方法：`loadUser()`、`loadMeta()`、`loadSettings()`、`loadCryptoStatus()`、
`logout()`。前端**不保存 JWT**；会话在 HttpOnly Cookie 中。

服务端 Cookie（`internal/api/session.go`）：

| Cookie | 说明 |
| --- | --- |
| `lactssl_session` / `__Host-lactssl_session` | JWT 会话，HttpOnly、SameSite=Lax。 |
| `lactssl_entry` / `__Host-lactssl_entry` | 门禁 Cookie，约 30 天滑动续期。 |
| `lactssl_csrf` / `__Host-lactssl_csrf` | 双提交 CSRF，非 HttpOnly。 |
| `lactssl_device` / `__Host-lactssl_device` | 设备标识，约 365 天。 |

HTTPS（或反向代理声明 `X-Forwarded-Proto: https`）时使用 `__Host-` 前缀和
`Secure`。

## 6. i18n

前端：

- `web/src/i18n/locales/*.ts`，`import.meta.glob` 自动发现。
- 默认 `zh-CN`；持久化 `localStorage['lactssl.locale']`。
- `registry.ts` 维护语言显示名、日期格式与 Element Plus locale。
- `zh-Hant` / `zh-HK` / `zh-MO` 归一到 `zh-TW`。
- `setLocale()` 同步 `<html lang>` 与 `<html dir>`。

后端（`internal/i18n`）语言包独立，返回的错误、动态元数据与日志文本会按
`X-LACTSSL-Lite-Language` / `Accept-Language` 渲染。新增文案时前后端都要加。

## 7. 构建与嵌入

### 7.1 开发服务器

`vite.config.ts`：

- 读取仓库根 `config.yaml`：
  - `server.addr` / `server.port` → 后端端口（默认 8080）。
- 门禁入口已迁移到数据库，开发时用 `LACTSSL_LITE_ENTRY` 指定，
  或从后端启动日志读取自动生成的入口。
- 开发端口 5173，host `0.0.0.0`。
- 代理：
  - `/<entry>/api` → `http://127.0.0.1:<backendPort>`
  - `/acme/`、`/pki/` → 后端
  - `changeOrigin: false`，保留 Host/Origin 以便后端同源校验。
- 模拟门禁：
  - 访问 `/<entry>/` 写入 `lactssl_entry=dev`，302 到 `/login`。
  - 裸 `/api` 返回 JSON 404。
  - 缺少开发 Cookie 的其他页面返回内置 404。
- 未配置入口时不注册 API 代理并打印警告。

推荐开发流程：

```powershell
$env:LACTSSL_LITE_ENTRY = "dev-entry-12345678"
go run ./cmd -config config.yaml

cd web
$env:LACTSSL_LITE_ENTRY = "dev-entry-12345678"
npm run dev
# http://127.0.0.1:5173/<entry>/
```

`go run` 无 `embed` tag 时读取本地 `web/dist`；如果没有构建产物，先
`npm run build` 或 `make assets`。

### 7.2 生产嵌入

`internal/webui/assets_embed.go`（构建标签 `embed`）：

```go
//go:embed all:dist
var files embed.FS
```

Makefile / scripts/build.py 在 Go 编译前把 `web/dist` 复制到 `internal/webui/dist`。
未带 `embed` tag 时 `assets_dev.go` 读取本地 `web/dist`。

`vite.config.ts` 的 `stripCommentsPlugin` 会移除 `index.html` 中的 HTML
注释与 `<style>` 内 CSS 注释，避免它们进入二进制。

### 7.3 Go 托管

`internal/api/server.go`：

- `NoRoute` → `serveSPA`。
- `/assets/*`、`/favicon.svg`、`/favicon.ico`、`/logo.svg` 由 `serveAsset`。
- 每次返回 `index.html` 时注入 API base 与 CSP nonce，并刷新门禁 Cookie。
- `/login`、`/install` 需要门禁 Cookie 或已登录；`/unlock`、`/recover`
  需要登录；控制台页面需要登录。
- 未通过门禁返回 404，不暴露登录页存在。
- 带内容哈希的 `assets/xxx-<hash>.js|css` 使用
  `Cache-Control: public, max-age=7200, immutable`；其他静态资源
  `public, max-age=7200`，并带 ETag、`Vary: Accept-Encoding`。
- 支持 `.gz` 预压缩旁路；客户端不支持 gzip 时流式解压。

## 8. 新增页面

1. 在 `web/src/views/` 创建组件。
2. 在 `router.ts` 添加路由；控制台页放在 Layout 子路由下。
3. 如果接口需要新类型，更新 `types.ts`。
4. 在 `zh-CN.ts`、`en-US.ts` 等 5 个 locale 添加文案。
5. `npm run typecheck` 与 `npm run build`。
6. 若页面需要权限/解锁状态，沿用现有守卫，不要在组件里自行判断会话。

## 9. 前端常见问题

| 现象 | 排查 |
| --- | --- |
| 所有接口 404 | 检查 `security.entry` 与访问 URL 是否包含入口；开发环境检查 `LACTSSL_LITE_ENTRY`。 |
| 登录后立即跳 `/unlock` | 数据库已初始化且当前进程未解锁；输入加密口令或恢复密钥。 |
| 保存时弹再认证 | 敏感操作需要 5 分钟内的密码/TOTP 再认证。 |
| 页面白屏且控制台报 chunk 404 | 发布后刷新一次；守卫会自动刷新一次，仍失败则强刷/清缓存。 |
| 前端类型检查失败 | `cd web && npm run typecheck`；检查 `types.ts` 是否与后端响应一致。 |
| 修改文案后界面未变 | 检查是否改的是正确的 locale key；构建后再看。 |
