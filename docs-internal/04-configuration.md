# 04 · 配置参考

LACTSSL-Lite 采用“**引导文件 + 数据库运行配置**”的混合模式：

- `config.yaml` 只保留打开数据库之前必须确定的配置：监听地址、主监听 TLS、
  进程日志、JWT 签名密钥。
- 限流、插件、会话保持、系统日志、门禁入口、对外地址等运行配置保存在数据库
  `settings` 表中，可通过界面修改。
- 数据目录固定为 `data/`，数据库固定为 `data/lactssl.db`，不再提供配置项。
- 旧版 `config.yaml` 中的运行配置会在首次升级时一次性导入数据库；之后以数据库
  为准，文件中的同名旧字段被忽略。

> 数据库内的设置通过界面修改后立即生效或按提示重启；`config.yaml` 的修改需要
> 重启进程。

## 1. 加载顺序与生效规则

1. `flag -config`（默认 `config.yaml`）确定引导配置文件路径。
2. 文件不存在 → 复制内嵌模板 `internal/config/config.yaml.example` 创建。
3. YAML 反序列化到默认值结构体（缺失字段使用内置默认值，未知字段忽略）。
4. `security.jwt_secret` 为空时生成 32 字节随机值并**就地回写**，保留用户注释与
   未知字段（`yaml.Node` 方式）。
5. 校验监听地址、TLS 组合、引导日志参数；非法配置直接拒绝启动。
6. 目录 `data/` 被创建并收紧为 `0700`，配置文件收紧为 `0600`。
7. 打开 SQLCipher 数据库后，从 `settings` 读取运行配置：
   - 首次升级（没有 `config.runtime_imported_at`）时，把旧文件中的运行配置导入；
   - 之后以 `settings` 为准；
   - 加载成功后写入 `config.runtime_last_good` 快照。

启动流程中还会确定：

- `data/` 固定相对当前工作目录，不可配置。
- 数据库固定为 `data/lactssl.db`。
- 插件目录默认为 `data/plugins/dns`、`data/plugins/deploy`、`data/plugins/notify`。

## 2. 引导配置示例

```yaml
server:
  addr: ""                 # 完整监听地址；非空时忽略 host/port
  host: ""                 # 监听网卡；空表示所有网卡
  port: 8080
  tls:
    cert: ""               # 主监听静态 TLS；与 key 同时配置
    key: ""

log:
  level: info              # debug | info | warn | error
  format: text             # text | json
  file: ""                 # 空表示只写 stdout
  also_stdout: true
  max_size_mb: 20
  max_backups: 5
  max_age_days: 30
  compress: true
  access_log: true

security:
  jwt_secret: ""           # 空则自动生成；手动配置至少 32 字符
```

## 3. 引导字段说明

### 3.1 `server`

| 键 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `addr` | string | `""` | 完整监听地址，如 `:8080`、`127.0.0.1:8080`。非空时优先于 `host` + `port`。必须是合法 `host:port`。 |
| `host` | string | `""` | 监听网卡；空表示所有网卡。 |
| `port` | int | `8080` | 监听端口，1–65535；`0` 视为 8080。 |
| `tls.cert` / `tls.key` | string | `""` | 主监听静态 TLS 证书。两者必须同时配置；非空时优先于设置页的面板证书，并且面板证书自动续期停止。 |

监听器由 `cmd/setup.go:newHTTPRuntime` 创建，TLS 最低版本为 TLS 1.2。
HTTP 服务超时：读头 15s、读/写 10min、空闲 2min、最大头 1 MiB。
启用 TLS 时同一端口会嗅探协议：明文 HTTP 请求跳转至 HTTPS（GET/HEAD 301，
其余方法 308），TLS 连接照常握手。

### 3.2 `log`

引导日志在数据库打开前初始化，因此保留在文件中；`log.system.*` 已迁移到数据库。

| 键 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `level` | string | `info` | 进程日志级别：`debug` / `info` / `warn` / `error`。 |
| `format` | string | `text` | `text` 或 `json`。 |
| `file` | string | `""` | 日志文件；空表示只输出 stdout。相对路径基于工作目录。 |
| `also_stdout` | bool | `true` | 写文件时是否同时输出 stdout。 |
| `max_size_mb` | int | `20` | 单文件上限，1–1024。 |
| `max_backups` | int | `5` | 历史文件数量，0–100；0 表示不限制。 |
| `max_age_days` | int | `30` | 历史保留天数，0–3650；0 表示不限制。 |
| `compress` | bool | `true` | 是否 gzip 压缩轮转文件。 |
| `access_log` | bool | `true` | 是否记录 HTTP 访问日志（不记录查询参数与门禁入口）。 |

### 3.3 `security`

| 键 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `jwt_secret` | string | 自动生成 | JWT 签名根密钥，至少 32 字符。为空时生成并回写。 |

`security.salt` 已完全移除；`enc:v1` 旧密文不再支持。新版数据库敏感字段统一使用
`crypto_keys` 表中的随机 KDF 盐与 v2 密钥环。

## 4. 数据库运行配置

以下配置保存在 `settings` 表，键名以代码中的 `internal/config/runtime.go` 为准。
旧版 `config.yaml` 中的同名字段只用于首次导入。

### 4.1 会话保持

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `security.session_persistence` | `true` | `true`：重启后保留会话，JWT 使用固定 `jwt_secret` 派生密钥。`false`：启动时清空 `sessions` 表，JWT 使用启动级随机子密钥。 |

### 4.2 限流

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `security.rate_limit.max_keys` | `10000` | 内存限流器最多保留的 key 数，1–1,000,000。修改后需重启。 |
| `security.rate_limit.rules` | 内置默认 | JSON 对象，按规则名配置 `{max, window_seconds}`。 |

安全关键规则（初始化、登录、TOTP、Passkey、再认证、解锁/恢复、凭据校验、门禁）
不允许把 `max` 配成 0；普通规则 `max: 0` 表示不限制。

### 4.3 插件

`plugins`（DNS）、`deploy_plugins`（部署）、`notify_plugins`（通知）结构一致，
分别保存为 `plugins.enabled`、`plugins.dir` 等键。

| 键后缀 | 类型 | 默认（DNS/部署/通知） | 说明 |
| --- | --- | --- | --- |
| `enabled` | bool | `true` | 是否加载该类别插件。 |
| `dir` | string | 空 → `data/plugins/{dns,deploy,notify}` | 插件目录，三类互相隔离。 |
| `sandbox` | string | `strict` | 仅作用于上传/外部 Lua 插件：`strict`（Linux Landlock + `no_new_privs` + rlimit）、`basic`、`off`。 |
| `memory_limit_mb` | int | `128` | 单个 Lua 进程内存上限，0 表示不限制，最大 4096。 |
| `timeout_seconds` | int | DNS 60 / 部署 300 / 通知 30 | 单次调用超时，1–600 秒。 |
| `max_output_kb` | int | `64` | Lua stdout/stderr 日志上限，1–1024 KB。 |

> 部署插件会接触证书私钥；只应启用可信来源。通知插件持有第三方推送密钥，但不接触证书私钥。

### 4.4 日志

`log.system.enabled`、`level`、`access` 只作用于 `kind='process'` 的进程日志。
`retention_days` 与 `max_rows` 是全部日志的统一保留策略，覆盖操作日志、执行记录
与进程日志，可在运行配置页在线修改。行数上限按三类日志分别计算。

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `log.system.enabled` | `true` | 是否把进程日志异步写入数据库。修改后需重启；关闭后操作日志与执行记录仍照常写入。 |
| `log.system.level` | `info` | 进程日志入数据库的最低级别。修改后需重启。 |
| `log.system.access` | `false` | 是否把访问日志写入数据库。修改后需重启。 |
| `log.system.retention_days` | `180` | 全部日志保留天数，1–365；可在线生效。 |
| `log.system.max_rows` | `1000000` | 每类日志最大行数，100–1,000,000；可在线生效。 |

### 4.5 门禁与访问地址

- `security.entry`：门禁入口路径段，设置页修改后立即生效。
- `security.public_url`：对外访问基地址，设置页修改后立即生效；这是邮件链接与
  Passkey 的唯一来源。
- `scheduler.enabled`：后台调度器开关，缺失时默认开启。CLI 的
  `lactssl cli 5/6/7` 会写入该键，运行中的服务最多约 30 秒读取一次。
- 运维可在服务主机上使用 `lactssl cli 3` 修改 `security.entry`；
  CLI 修改后需重启服务生效。

## 5. 环境变量

| 变量 | 作用 |
| --- | --- |
| `LACTSSL_LITE_DB_KEY` | 覆盖 SQLCipher 主密钥（64 位十六进制）。用于容器/密钥管理注入，避免落盘 `data/db.key`。 |
| `LACTSSL_LITE_ENCRYPTION_PASSPHRASE` | 启动时自动执行数据库加密口令解锁。未初始化时忽略；失败只记 warn，不退出。 |
| `LACTSSL_LITE_DEV_ORIGIN=1` | 仅本地开发：允许 Vite（:5173）到后端（:8080）的回环跨端口 Origin。生产禁止设置。 |
| `LACTSSL_LITE_LUA_RUNNER` | 覆盖 Lua 插件运行器可执行文件路径（测试/特殊打包场景）。 |
| `LACTSSL_LITE_EXTERNAL_RESTART` | 指定负责重新拉起进程的外部管理器名称（如 `nssm`、`supervisord`），用于未自动识别的托管方式；设置后页面重启可用。 |
| `LACTSSL_LITE_PLUGIN_CONTRACT` / `LACTSSL_LITE_LUA_TIMEOUT_MS` | 插件子进程内部使用：契约模式与单次执行超时，由宿主注入。 |
| `LANG` | 命令行错误/提示的语言推断（`i18n.ParseAcceptLanguage`）。 |
| `SSL_CERT_FILE` / `SSL_CERT_DIR` | 若外部未设置，宿主会把「系统根 + 导入的受信 CA + 私有 CA」合并包写入环境，供插件、部署命令和通知进程校验内网 HTTPS。 |

## 6. 修改、重启与迁移

- 修改 `config.yaml` 后必须重启进程。
- 运行配置通过 `PUT /api/settings/config` 保存；限流规则与日志保留策略可
  立即生效，插件、日志 sink、会话保持、`max_keys` 等返回 `restart_required`。
- 恢复备份会替换数据库与 `config.yaml`：数据库中的运行配置随数据库一起恢复，
  新配置在下次进程启动时生效；服务在恢复完成后优雅退出，需由 systemd/Docker
  等进程管理器拉起。
- 设置页「关于 → 服务控制」可请求重启。进程正常退出（退出码 0），由外部进程管理器
  重新拉起；Docker 使用原生 `restart: unless-stopped`（或 `always`），systemd 启用
  `Restart=always`。CLI `start` 启动的实例没有守护进程，页面重启不可用。
- 首次升级时自动把旧 `config.yaml` 的运行配置导入 `settings`，并写入
  `config.runtime_imported_at`。导入是幂等的；如需重新导入，删除该键后重启。

## 7. 常见校验错误

| 报错 | 原因 |
| --- | --- |
| `security.jwt_secret 长度至少需要 32 个字符` | 手动配置了过短的密钥。 |
| `server.tls.cert 与 server.tls.key 必须同时配置` | 只配了其中一个。 |
| `security.rate_limit.rules.<name> 不是已知的限流规则` | 规则名拼错或使用了已移除的规则。 |
| `...max 不能为 0（该规则属于安全关键限流）` | 把安全关键规则关掉了。 |
| `plugins.timeout_seconds 必须在 1-600 之间` | 插件超时越界。 |
| `log.system.max_rows 必须在 100-1000000 之间` | 每类日志最大行数越界。 |
