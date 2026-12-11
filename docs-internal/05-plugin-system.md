# 05 · 插件系统与开发指南

LACTSSL-Lite 的 DNS 服务商、部署目标、通知渠道都可以由 **Lua 插件**提供。
DNS/部署/通知能力已全部迁移为 Lua 脚本；主程序只保留少量非插件实现
（例如内置邮件通道与 `local`/`ssh` 部署类型）。

当前索引 `plugins/plugins.json`（schema 3）包含：

- 25 个部署插件
- 227 个 DNS 插件
- 23 个通知插件

## 1. 三类插件

| 类别 `kind` | 目录（默认） | 核心能力接口 | 典型动作 |
| --- | --- | --- | --- |
| `dns` | `data/plugins/dns` | `dns.provider` | `present` / `cleanup` / `verify` |
| `deploy` | `data/plugins/deploy` | `deployer` | `deploy` / `verify` / `plan` / `options` / `challenge` |
| `notify` | `data/plugins/notify` | `notifier` | `send` |

三类目录互相隔离，不能把 `kind=deploy` 的脚本放进 DNS 目录（发现时会报类别不匹配）。

## 2. 插件目录与文件

一个插件通常是一个子目录：

```
data/plugins/deploy/1panel/
├── 1panel.lua        # 入口脚本，目录内必须恰好一个非隐藏 .lua
├── plugin.json       # 插件名称/描述 i18n（可选；运行时以 Lua manifest 为准）
├── i18n.json         # 多语言文案（可选）
└── icon.svg          # 图标（可选，也支持 png/webp）
```

目录约束：

- 每个插件目录必须**恰好一个**非隐藏普通 `.lua` 文件；多个 Lua、符号链接、
  非普通文件、组/其他用户可写（非 Windows）都会被拒绝。
- 插件根目录下的散落文件会被忽略。
- ID 需匹配契约的 `^[a-z0-9][a-z0-9_.-]{0,127}$`；宿主对 DNS 更严格
  （`^[a-z0-9][a-z0-9-]{0,63}$`），部署/通知为
  `^[a-z0-9][a-z0-9_-]{0,63}$`。
- 上传接口只接受 **ZIP 插件包**（≤32 MiB），不再支持直接上传单个 `.lua`
  文件；ZIP 内可以包含一个或多个插件目录，目录名即安装后的目录名，目录内
  为入口 Lua 与允许的配套文件（`plugin.json`、`i18n.json`、
  `icon.svg/png/webp`）。
- ZIP 安装会读取 Lua manifest 中的 `kind` 自动选择 DNS / 部署 / 通知插件
  根目录；多插件包要么整体安装成功，要么整体回滚。

### 2.1 Lua 入口

脚本必须返回一个 table：

```lua
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "1panel",
  name = "1Panel",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "deployer", version = "1", methods = { "deploy" } },
    { name = "planner",  version = "1", methods = { "plan" } },
  },
  permissions = { "network:http", "network:https", "network:private" },
  metadata = {
    deployers = {
      {
        id = "1panel",
        name = "1Panel",
        fields = { ... },          -- 凭据字段
        deploy_fields = { ... },   -- 部署参数
        object_rules = { ... },    -- 部署对象语义
      },
    },
  },
}

function plugin.deploy(ctx) ... end
function plugin.plan(ctx) ... end

return plugin
```

### 2.2 首行配套文件哈希

如果插件目录包含 `plugin.json`、`i18n.json`、`icon.svg` 等配套文件，
Lua 首行必须写：

```lua
-- lactssl-plugin-files: {"i18n.json":"<sha256>","icon.svg":"<sha256>","plugin.json":"<sha256>"}
```

- 只允许这三个文件名（`companionAllowed`）。
- 哈希按 **LF 规范化后**的内容计算（Windows CRLF 会被规范成 LF）。
- 仓库安装时先校验 Lua 的 SHA-256，再信任首行注释里的配套哈希并逐个校验。
- 哈希不匹配会拒绝安装；本地 `/plugins/check-plugin-hashes.*` 与
  `/plugins/fix-plugin-hashes.*` 脚本用于批量检查/修复。

## 3. 契约 v2

契约定义在 `internal/plugin/sdk/contract/contract.go`。

### 3.1 Manifest 字段

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `schema` | 是 | 固定 `lactssl.plugin/v2`。 |
| `kind` | 是 | `dns` / `deploy` / `notify`。 |
| `id` | 是 | `[a-z0-9][a-z0-9_.-]{0,127}`，安装记录的主键之一。 |
| `name` | 否 | 展示名。 |
| `version` | 是 | 语义化版本，`X.Y.Z`，可带 `-prerelease` / `+build`。 |
| `runtime` | 是 | 目前宿主只支持 `lua`。 |
| `entry` | 否 | 预留入口字段。 |
| `interfaces` | 是 | 能力接口数组，最多 16 个，不可重复。 |
| `permissions` | 否 | 显式权限，最多 32 个；能力隐含权限也必须显式写出。 |
| `metadata` | 是 | kind 专属元数据 JSON 对象（如 `deployers` / `providers` / `channels`）。 |

### 3.2 能力接口

| 接口 | 适用 kind | 必需方法 | 隐含权限 | 说明 |
| --- | --- | --- | --- | --- |
| `dns.provider` | dns | `present`, `cleanup` | `dns:write` | DNS-01 验证记录。 |
| `dns.records` | dns | `present`, `cleanup` | — | 任意名称/类型记录（零信 CNAME 等）。 |
| `deployer` | deploy | `deploy` | — | 把证书部署到目标系统。 |
| `notifier` | notify | `send` | — | 发送通知。 |
| `verify.read` | dns/deploy | `verify` | — | 只读凭据与连通性探测。 |
| `verify.write` | dns | `verify` | — | 单进程内写临时记录、校验、清理。 |
| `planner` | deploy | `plan` | — | 读取目标系统可部署对象。 |
| `challenger` | deploy | `challenge` | — | HTTP-01 验证文件写入/清理。 |
| `options` | deploy | `options` | — | 动态配置选项。 |

接口版本当前都是 `1`。宿主按主版本兼容协商。

### 3.3 权限

| 权限 | 授予的运行时能力 |
| --- | --- |
| `network:http` | `lactssl.http.*` 访问 http URL |
| `network:https` | `lactssl.http.*` 访问 https URL |
| `network:private` | 允许访问私网/回环地址（否则只允许公网解析结果） |
| `dns:read` | `lactssl.dns.lookup_txt` |
| `dns:write` | DNS 记录接口（由 `dns.provider` 隐含） |
| `smtp` | `lactssl.smtp.send_cert` |
| `ftp` | `lactssl.ftp.upload` |
| `fs:write` | 文件写入能力（预留） |
| `notify:send` | `lactssl.notify.*` |

**权限未声明时模块根本不会注册到 `lactssl` 表**，脚本调用会得到 `nil`。
manifest 阶段（探测/读取元数据）网络模块始终不注册，脚本无法借探测阶段发起连接。

## 4. 动作协议

宿主通过 stdin 传入 JSON 请求，通过 stdout 读取 JSON 响应；脚本返回
`nil, "错误"` 表示失败。stdout 的日志会按 `max_output_kb` 截断。

### 4.1 DNS：`present` / `cleanup` / `verify`

请求（`internal/plugin/sdk/protocol/dns.go`）：

```json
{
  "action": "present",
  "provider": "alidns",
  "config": { "access_key_id": "...", "access_key_secret": "..." },
  "domain": "example.com",
  "token": "acme-token",
  "key_auth": "token.thumbprint",
  "record_name": "_acme-challenge.example.com",
  "record_value": "TXT-value",
  "record_type": "TXT",
  "record_zone": "example.com",
  "record_relative_name": "_acme-challenge",
  "record_ttl": 600,
  "locale": "zh-CN"
}
```

脚本通常这么写：

```lua
function plugin.present(ctx)
  local record = lactssl.acme.challenge(ctx.domain or "", ctx.key_auth or "")
  local zone, err = findZone(ctx)
  if err then return nil, err end
  local _, err = apiRequest(ctx, "POST", "/record", {
    name = record.name, type = record.type, value = record.value, ttl = 600,
  })
  if err then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  -- 删除 present 写入的记录；重复删除应视为成功
  return true
end
```

约定：

- `present` 成功返回 `true`（或 table），失败返回 `nil, err`。
- `cleanup` 必须幂等：记录不存在也算成功。
- `record_name` / `record_value` 非空时表示宿主指定了自定义记录（零信），
  此时不要自己推导 `_acme-challenge`。
- `verify` 只做只读探测，`mode="read"`。

### 4.2 部署：`deploy` / `verify` / `plan` / `options` / `challenge`

`deploy` / `verify` 请求：

```json
{
  "action": "deploy",
  "provider": "1panel",
  "auth": { "panel_url": "...", "api_key": "..." },
  "config": { "target": "site", "website": "example.com" },
  "certificate": {
    "domain": "example.com",
    "domains": ["example.com", "www.example.com"],
    "issuer": "Let's Encrypt",
    "serial": "...",
    "not_before": "...",
    "not_after": "...",
    "cert_pem": "-----BEGIN CERTIFICATE-----...",
    "fullchain_pem": "-----BEGIN CERTIFICATE-----...",
    "key_pem": "-----BEGIN PRIVATE KEY-----..."
  }
}
```

`plan` 只读目标系统，返回 `{ ok=true, field="website", multiple=false, objects=[...] }`。
`options` 为动态下拉提供选项。`challenge` 用于 HTTP-01 文件写入/清理：

```json
{
  "action": "present",
  "provider": "1panel",
  "domain": "example.com",
  "site": "example.com",
  "token": "token",
  "token_path": ".well-known/pki-validation/W725.txt",
  "token_type": "HTTP",
  "key_auth": "token.thumbprint",
  "auth": {}, "config": {}, "locale": "zh-CN"
}
```

部署字段语义（`object_rules`）：

```lua
object_rules = {
  { field = "website", kind = "site", fallback = true, multiple = false },
  { singleton = true, kind = "panel" },
}
```

- `field`：`plan` 返回的对象值写入哪个部署字段。
- `fallback`：字段为空时回退到证书主域名。
- `singleton`：目标是唯一对象（面板证书），与 `field` 互斥。
- `kind`：`site` / `domain` / `bucket` / `panel`。

### 4.3 通知：`send`

```json
{
  "action": "send",
  "channel": "telegram",
  "config": { "bot_token": "...", "chat_id": "..." },
  "title": "证书续期成功",
  "body": "..."
}
```

成功返回 `true`；失败返回 `nil, err`。`telegram` 示例：

```lua
function plugin.send(ctx)
  local cfg = ctx.config or {}
  local token = lactssl.cfg.string(cfg, "bot_token", "")
  local chatID = lactssl.cfg.string(cfg, "chat_id", "")
  if token == "" or chatID == "" then return nil, "telegram not configured" end
  return lactssl.notify.send_json(
    "https://api.telegram.org/bot" .. token .. "/sendMessage",
    { chat_id = chatID, text = lactssl.util.channel_message(ctx.title or "", ctx.body or "") },
    nil
  )
end
```

## 5. Lua 运行时 API

所有模块挂在全局 `lactssl` 下，由 `internal/plugin/internal/runtime/lua/api.go` 注册。

### `lactssl.json`

| 方法 | 说明 |
| --- | --- |
| `encode(value)` | table → JSON 字符串。 |
| `decode(text)` | JSON → table；失败返回 `nil, err`。 |
| `array(table)` / `object(table)` | 强制空 table 编码为数组/对象。 |

### `lactssl.crypto`

`sha256`、`sha1`、`md5`、`md5_base64`、`hmac_sha256(_base64)`、
`hmac_sha1(_base64/_base64url)`、`hmac_sha512(_base64)`、
`rsa_sha256_sign`、`rsa_sha512_sign`、`ecdsa_sha256_sign`、
`constant_time_compare`、`random_hex`。签名类接口通常接收 PEM 私钥与待签字符串。

### `lactssl.encoding`

`base64_encode/decode`、`base64url_encode/decode`、`hex_encode/decode`、
`url_encode/decode`、`url_path_escape`、`form_encode`、`rfc3986_encode`。

### `lactssl.http`（需 `network:*`）

```lua
local resp, err = lactssl.http.request({
  url = "https://api.example.com/path",
  method = "POST",                 -- 默认：有 body 用 POST，否则 GET
  headers = { ["X-Token"] = "..." },
  query = { page = "1" },
  json = { key = "value" },        -- 与 form 二选一
  form = { a = "b" },
  body = "raw",
  content_type = "application/json",
  timeout_ms = 15000,              -- 上限 120000
  skip_verify = false,
})
-- resp = { status=200, ok=true, body="...", truncated=false, headers={...} }

local resp, err = lactssl.http.multipart({
  url = "...", fields = { a = "b" },
  files = { { field = "file", filename = "cert.pem", content = "...", content_type = "text/plain" } },
})
```

私网地址需要 `network:private`；未声明时只允许解析到公网地址。
公网目标必须使用 HTTPS；回环/私网允许 HTTP。默认不跟随重定向，
TLS 最低 1.2，响应体受全局与 `max_response_bytes` 限制。

### `lactssl.notify`（需 `notify:send`）

`send_json(url, table, headers)`、`send_form(url, table, headers)`、
`send_text(url, text, headers)`、`check_response(resp, okCodes?)`、
`bearer(token)`、`content_type_json()`。

### `lactssl.smtp`（需 `smtp`）

`send_cert(opts)`：按 `host/port/username/password/from/to/ssl/starttls` 发送证书邮件。

### `lactssl.ftp`（需 `ftp`）

`upload(opts)`：支持 FTP/FTPS/SFTP，上传证书文件到目标路径。

### `lactssl.cfg`

`string(cfg, key, fallback)`、`int(...)`、`bool(...)`、`list(...)`，
统一处理 nil/数字/布尔与前后空白。

### `lactssl.util`

`trim`、`trim_left`、`trim_right`、`lower`、`upper`、`replace`、`split`、
`join`、`contains`、`has_prefix`、`has_suffix`、`truncate_runes`、
`truncate_utf8`、`escape_json_string`、`escape_markdown`、`channel_message`、
`chain_pem`（去掉 fullchain 中第一张叶子证书）、`basic_auth(user, pass)`。

### `lactssl.time`

`now()`、`now_milli()`、`format(unix, layout)`、`format_utc(unix, layout)`。
`layout` 使用 **Go 时间布局**（如 `2006-01-02T15:04:05Z`），不是 `%Y-%m-%d`。

### `lactssl.otp`

`totp(secret, digits=6, period=30)`。

### `lactssl.url`

`add_query(url, table)`、`path_escape(s)`。

### `lactssl.acme`

`challenge(domain, keyAuth, recordName?, recordValue?, recordType?)` →
`{ fqdn, name, value, type, zone, relative_name, ttl }`。
未传自定义记录时按标准 DNS-01 计算 `_acme-challenge.<domain>` 的 TXT 值。

### `lactssl.record`

`get(ctx)` → `ctx.record`；`is_cname(ctx)` 判断记录类型。

### `lactssl.dns`（需 `dns:read`）

`lookup_txt(name)` → 字符串数组；失败返回 `nil, err`。

### `lactssl.log`

`debug/info/warn/error(message)`，受输出上限约束。

### `lactssl.contract`

插件探测阶段使用，输出 `{manifest=..., methods=[...]}`。

## 6. 元数据字段

### 6.1 DNS `metadata.providers[]`

```lua
{
  id = "alidns",
  name = "Alibaba Cloud DNS",
  aliases = { "aliyun" },
  fields = {
    { key="access_key_id", label="AccessKey ID", type="text", required=true },
    { key="access_key_secret", label="AccessKey Secret", type="password", required=true, secret=true },
  },
}
```

字段类型：`text`、`password`、`select`、`number`、`textarea`、`checkbox` 等。
`label_key` / `help_key` / `placeholder_key` 指向 `i18n.json` 的 key；
第三方插件也可以直接写 `label` / `help` / `placeholder` 字面量。

### 6.2 部署 `metadata.deployers[]`

除 `id` / `name` / `fields` 外，还支持：

- `deploy_fields`：任务流程部署节点中的参数。
- `object_rules`：部署对象语义。
- `interfaces`：该目标声明的能力（宿主元数据缓存保留）。

### 6.3 通知 `metadata.channels[]`

`fields` 中 `secret=true` 或 `type="password"` 的字段会被脱敏并加密保存。

## 7. 安装、上传与仓库

### 7.1 发现

启动时与手动 `/plugins/rescan` 时，管理器扫描三个插件目录：

- 对每个 `.lua` 执行 `manifest` 动作，读取契约与元数据。
- 校验类别、ID、版本、能力、权限、元数据。
- 用安装记录/`plugin_file_meta` 中的 SHA-256 校验脚本内容；
  上传文件没有安装记录时回退到文件元数据摘要。
- 文件级停用列表保存在设置键 `plugins.{dns,deploy,notify}.disabled_files`。

### 7.2 上传

`POST /<entry>/api/plugins/upload` 只接受 **ZIP 插件包**（最大 32 MiB）：

- 类别不再由客户端指定，而是执行 Lua manifest 后读取 `kind` 自动识别；
- ZIP 支持根目录直接放插件文件，也支持一个或多个插件目录；每个插件目录
  必须恰好一个 Lua，允许配套文件 `plugin.json`、`i18n.json`、
  `icon.svg/png/webp`；拒绝路径穿越、符号链接、隐藏文件与超限条目；
- 同一根目录中其他插件目录已有同名 Lua 时拒绝（409）；
- 覆盖时先备份目录，rename 成功后再删除备份；多插件包中任意一个失败会
  回滚本次已安装的插件；
- 新文件默认**文件级停用**；覆盖已有文件保留原启停状态；
- 安装记录 `source=upload`。

仓库安装则按索引下载 Lua 与三个允许的配套文件。

### 7.3 插件仓库

索引 schema 3（`plugins/plugins.json`）：

```json
{
  "schema": 3,
  "base_url": "https://raw.githubusercontent.com/AXmishell/LACTSSL-Lite/refs/heads/main/plugins",
  "plugins": [
    { "kind": "deploy", "id": "1panel", "version": "1.0.0",
      "name": "1Panel", "path": "main/deploy/1panel/1panel.lua",
      "lua": "1panel.lua", "sha256": "<64 hex>" }
  ]
}
```

默认索引地址为
`https://raw.githubusercontent.com/AXmishell/LACTSSL-Lite/refs/heads/main/plugins/plugins.json`，
默认下载基地址为
`https://raw.githubusercontent.com/AXmishell/LACTSSL-Lite/refs/heads/main/plugins`。

下载基地址候选顺序：

1. 设置页配置的下载地址；
2. 索引中的 `base_url`；
3. 索引文件所在目录。

如果索引是 HTTPS，则拒绝 HTTP 资产（禁止降级）。索引最大 4 MB、
最多 1000 条；单个文件最大 2 MB。下载后按 LF 规范化计算 SHA-256。

索引文件哈希记录在 `plugins/plugins.json.sha256`（纯 64 位十六进制）。
发布构建会把该文件复制到 `internal/plugin/internal/repo/dist` 并通过
`-tags embed` 写入二进制；默认索引在用户未配置哈希时自动使用该
内置值，每次同步按 LF 规范化计算远程索引的 SHA-256，不匹配则拒绝使用。
管理端「插件仓库 → 插件索引地址」下方仍可填写哈希，用于覆盖内置值或
校验自定义索引；自定义索引留空表示不校验。索引变更后用
`python scripts/verify-plugin-index.py --write` 更新哈希文件。
索引更新后，旧版本二进制会因内置哈希不匹配而拒绝同步；可在管理端
填入新哈希临时放行，或升级到包含新哈希的版本。

当前完整性模型是「HTTPS + 内置/可选索引文件哈希 + Lua SHA-256」，**没有索引
签名/公钥验签**；`IndexRevision/IndexDigest/EntryDigest` 字段当前未使用。

仓库页的「已安装」状态以磁盘为准：安装记录存在但对应 Lua 已被手工删除时，
按未安装展示，并在读取仓库列表时清理失效的安装记录。

### 7.4 启停粒度

- 类别总开关：配置 `plugins.enabled` / `deploy_plugins.enabled` / `notify_plugins.enabled`。
- **实际运行时启停以文件级停用集合为准**：
  - 设置键 `plugins.dns.disabled_files`、`plugins.deploy.disabled_files`、
    `plugins.notify.disabled_files`；
  - 值为 Lua 文件名数组，大小写不敏感；
  - 新上传/新仓库安装的文件默认加入停用集合；
  - 升级同名文件保留原启停状态；
  - API：`PUT /plugins/files/:kind/:file`。
- 条目级白名单（`plugins.{dns,deploy,notify}.enabled_*`）仍持久化并供 UI
  展示/迁移，但当前 Lua 发现流程不会用它过滤注册；不要依赖条目级开关
  停用某个 Lua 条目。
- DNS/部署/通知插件默认停用，首次安装后需要在插件页按文件启用。

## 8. 沙箱

仅作用于**上传/外部** Lua 插件；`local`/`ssh` 内置部署类型是宿主进程内的
Go 代码，不走沙箱。

| 配置 | 行为 |
| --- | --- |
| `strict` | Linux：Landlock 文件白名单 + `no_new_privs` + rlimit（CPU/文件大小/句柄/进程数）+ `umask 077` + chdir；其他平台或内核不支持时降级为 basic。 |
| `basic` | 仅进程隔离、超时、内存/输出限制，不做文件系统白名单。 |
| `off` | 不做额外限制（仅建议可信脚本）。 |

strict 的可读路径包括 `/usr`、`/lib`、`/bin`、`/etc/ssl`、`/etc/pki`、
`/etc/resolv.conf`、`/etc/hosts`、`/proc/self`、`/dev/null` 等；
唯一可写目录是本次执行的临时目录（同时作为 `cwd`/`HOME`/`TMPDIR`）。
插件脚本本身作为只读路径加入。

运行方式：

- 主程序以隐藏子命令 `__plugin_sandbox --rw DIR [--ro ...] ... -- <command>` 启动包装器。
- Lua 运行器通过 `__lua_run` 子命令启动，复用同一沙箱边界。
- 环境变量被最小化过滤；stdin 传请求，stdout 传响应，私钥不进入 argv/env。

> 重要边界：当前 `strict` **没有 seccomp、网络命名空间或 setuid/chroot 降权**。
> 文件系统与资源受限，但网络由 `lactssl.*` 权限模块控制，进程身份仍与主程序
> 相同。生产环境应以非 root 运行主程序，或用容器/系统权限补充隔离。
> `strict` 不可用时只记录一次警告并降级为 basic，不会阻止启动。

## 9. 开发新插件

1. 在 `plugins/main/{deploy,dns,notify}/<id>/` 下新建 `<id>.lua`。
2. 写 `plugin.manifest`：kind、id、version、interfaces、permissions、metadata。
3. 实现必需方法（DNS：`present`/`cleanup`；部署：`deploy`；通知：`send`）。
4. 需要动态选项时实现 `options`，需要目标发现时实现 `plan`，
   需要 HTTP-01 时实现 `challenge`。
5. 添加 `i18n.json`（至少 `zh-CN`、`en-US`），字段用 `label_key` 引用。
6. 检查并校正索引中的 Lua 哈希：
   ```bash
   python scripts/fix-plugin-index.py --rebuild   # 全自动重建索引哈希
   python scripts/verify-plugin-index.py          # 结构 + Lua + 索引文件哈希
   ```
   `--rebuild` 会按磁盘源码新增/删除条目并同步 path/lua/version/name；
   不加参数时只修 `sha256`，`--dry-run` 可预览。Go 版等价工具为
   `go run ./tools/pluginindex check|fix`。
   启用 `python scripts/install-git-hooks.py`（或 `make hooks`）后，
   提交涉及 `plugins/` 的改动时会自动重建并重新暂存索引。
7. 在 `plugins/plugins.json` 增加索引条目（kind/id/version/name/path/lua/sha256），
   然后运行 `python scripts/verify-plugin-index.py --write` 更新
   `plugins/plugins.json.sha256`。
8. 本地测试：把目录复制到 `data/plugins/<kind>/`，重启或调用 `/plugins/rescan`，
   在插件页启用后创建对应凭据/任务验证。
9. 回归：`make test`、`go test ./internal/plugin/...`、插件 SDK 测试
   `cd internal/plugin/sdk && go test ./...`。

### 最小通知插件模板

```lua
-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "example",
  name = "Example",
  version = "1.0.0",
  runtime = "lua",
  interfaces = { { name = "notifier", version = "1", methods = { "send" } } },
  permissions = { "notify:send", "network:https" },
  metadata = {
    channels = {
      { id = "example", name = "Example", fields = {
        { key = "webhook", label = "Webhook URL", type = "text", required = true },
      } },
    },
  },
}

function plugin.send(ctx)
  local url = lactssl.cfg.string(ctx.config or {}, "webhook", "")
  if url == "" then return nil, "webhook is required" end
  local resp, err = lactssl.notify.send_json(url, {
    title = ctx.title or "",
    body = ctx.body or "",
  }, nil)
  if err then return nil, err end
  return true
end

return plugin
```

## 10. 常见错误

| 错误 | 原因 |
| --- | --- |
| `不支持的插件契约` | `schema` 不是 `lactssl.plugin/v2`。 |
| `插件缺少核心能力接口` | 例如 deploy 插件没声明 `deployer`。 |
| `能力接口 "x" 需要显式声明权限 "y"` | 忘了在 `permissions` 中写隐含权限。 |
| `插件类别为 "dns"，但被放入 "deploy" 目录` | 放错目录。 |
| `插件元数据未声明任何部署目标` | `metadata.deployers` 为空。 |
| `lactssl.http` 为 nil | 没有声明 `network:http/https`，或处于 manifest 探测阶段。 |
| `脚本未声明私网访问权限` | 访问内网地址但缺少 `network:private`。 |
| `配套文件哈希不匹配` | 修改了 `i18n.json`/`icon.svg` 后没更新首行注释。 |
