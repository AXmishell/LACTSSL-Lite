# 08 · 部署与运维

本机/单机部署优先使用发布二进制或 Docker。本文覆盖安装、升级、备份恢复、
日志排查和常见故障；配置字段细节见 [04-configuration.md](04-configuration.md)，
构建见 [07-build-release.md](07-build-release.md)。

## 1. 运行布局

```text
<工作目录>/
├── lactssl(.exe)
├── config.yaml
├── data/                     # 固定，0700
│   ├── lactssl.db            # SQLCipher 加密库
│   ├── lactssl.db-wal
│   ├── lactssl.db-shm
│   ├── db.key                # SQLCipher 密钥，0600
│   ├── restore-pending/      # 待应用恢复，启动时处理
│   └── plugins/
│       ├── dns/
│       ├── deploy/
│       └── notify/
└── logs/                     # 仅配置 log.file 后出现
```

启动：

```bash
./lactssl -config config.yaml
```

Windows：

```powershell
.\lactssl.exe -config config.yaml
```

首次启动会在当前目录生成 `config.yaml` 和 `data/`。控制台横幅会打印：

- 版本；
- 门禁入口 URL（仅首次/未初始化时）；
- 一次性初始化令牌（仅无用户时）；
- 配置文件、数据目录、前端资源来源。

> 初始化完成后不再把门禁入口写入持久化日志，避免长期泄露。

## 2. 首次初始化

1. 启动服务，记录控制台输出的入口与 setup token。
2. 浏览器访问 `http://<host>:8080/<entry>/` 或 `/install`。
   `/install` 需要门禁 Cookie 或已登录会话。
3. 填写：
   - 一次性初始化令牌；
   - 管理员邮箱；
   - 密码（至少 8 个字符；bcrypt 上限 72 字节）；
   - 数据库加密口令（至少 8 个字符）。
4. 提交后返回 `recovery_key`（仅展示一次）。格式：

   ```text
   LACTSSL-Lite-RK1-XXXXX-XXXXX-...
   ```

   32 字节随机载荷 + 2 字节校验和，Crockford Base32，分组长度 5。
   **离线保存**；丢失后无法解密 v2 字段，只能从备份恢复。
5. 登录后按需配置 SMTP、通知渠道、DNS 账户、部署凭据、任务。
6. 建议立即在「数据库」页下载一份完整备份，并确认恢复流程。

安装接口还需要 `X-LACTSSL-Lite-SETUP-TOKEN` 请求头；token 在创建首个账户后失效。

## 3. 日常运行

### 3.1 进程守护

生产建议用 systemd、Docker `restart: unless-stopped` 或 Windows 服务包装器。
服务需要能在备份恢复后退出并被重新拉起：恢复接口只负责把内容写入
`data/restore-pending` 并触发优雅退出。

「关于 → 服务控制」的页面重启与备份恢复共用同一退出路径：进程完成清理后正常
退出（退出码 0）。Docker 使用原生 `restart: unless-stopped`（或 `always`），容器在
进程退出后重新启动；systemd 设置 `Restart=always`。未检测到外部管理器时接口
返回 409；自定义包装器可设置 `LACTSSL_LITE_EXTERNAL_RESTART`。CLI `start` 只负责
拉起进程，不监视退出，因此页面重启不可用。

重启后数据库加密回到锁定状态，需要在 `/unlock` 重新输入口令；设置
`LACTSSL_LITE_ENCRYPTION_PASSPHRASE` 时可自动解锁。会话保持默认开启，登录状态
在重启后保留。

### 3.2 门禁入口

- 所有管理接口在 `/<entry>/api`；裸 `/api` 不存在。
- 入口首次随机生成，保存在 `settings.security.entry`；旧 `config.yaml`
  的 `security.entry` 只在首次升级时导入。
- 设置页可修改入口；修改立即生效。
- 无法登录或忘记入口时，可在服务主机上执行 `lactssl cli 3`：
  会显示当前入口并提示输入新入口，留空则生成随机入口。
  旧版 `lactssl entry` 命令已移除。
  CLI 直接写入 `settings.security.entry`，修改后需重启服务生效；运行中的服务仍使用
  内存中的旧入口，重启后会读取新值。若 `config.yaml` 仍配置了 `security.entry`，
  启动时会覆盖数据库值，命令会给出警告。
- 反代/TLS 终止时，确保保留 `/<entry>/` 前缀，不要把入口 rewrite 掉。

### 3.2.1 CLI 管理

`lactssl cli` 提供交互菜单，也支持直接执行子命令：

- `start` / `stop` / `restart`：后台启动或停止由 CLI 管理的实例。
  PID 写入 `data/lactssl.pid`，控制台输出写入 `data/lactssl-console.log`。
  只管理 CLI 自己启动的进程；systemd/Docker/手动启动的实例需用对应方式停止。
  启动前会检查监听端口，避免重复启动。
- `1 <邮箱>`：修改管理员用户名；`2 <新密码>`：修改密码，旧会话和通行密钥失效。
- `3 <入口>`：修改门禁入口；执行时不带参数会显示当前入口并提示输入，留空则随机生成。
- `4 <端口>`：修改 `config.yaml` 的 `server.port`，如配置了 `server.addr` 会同步替换端口；重启生效。
- `5` / `6` / `7`：启动、暂停、重启后台调度器。CLI 写入
  `settings.scheduler.enabled`，运行中的服务每轮 tick（约 30 秒）读取一次；
  已开始执行的任务不会被强制中断。
- `8`：关闭 HTTPS，清除面板证书开关和 `config.yaml` 的 `server.tls`，重启生效。
- `9`：查看版本、配置/数据库路径、监听地址、入口、HTTPS、调度器、账户和 PID。
- `10`：执行数据库 `VACUUM`，建议在低峰期或停止服务后执行。

所有命令默认读取当前目录的 `config.yaml`，也可用 `-config <路径>` 指定。

### 3.3 面板 HTTPS

来源优先级：

1. `config.yaml` 的 `server.tls.cert/key`（静态文件，优先且会停止面板证书自动续期）；
2. 设置页「面板 HTTPS」保存的证书（支持 ACME 签发与热加载）。

修改设置页 HTTPS 不需要退出进程：服务在原进程内重建监听器，会话、
数据库和后台任务保持。TLS 最低版本 1.2。

开启 HTTPS 后，同一监听端口会嗅探协议：明文 HTTP 请求自动跳到相同 Host 的
`https://` 地址（GET/HEAD 返回 301，其余方法返回 308），不再出现
`ERR_CONNECTION_RESET`；TLS 连接仍照常交给 HTTP 服务处理。

## 4. 备份

### 4.1 下载备份

页面「数据库」或接口：

```text
POST /<entry>/api/settings/backup/download
```

生成 ZIP：

```text
lactssl.db
config.yaml
db.key
manifest.json
```

数据库使用 `VACUUM INTO` 生成一致性快照；备份文件上限 256 MiB。
下载接口限流 `backup_download`（默认 5 次/10 分钟）。

加密备份（可选口令）：

- 外层 `manifest.json` + `payload.enc`；
- PBKDF2-HMAC-SHA256，600,000 次，16 字节盐；
- AES-256-GCM 分块加密，块 1 MiB；
- 文件名 `lactssl-backup-YYYYMMDD-HHmmss-encrypted.zip`。

### 4.2 恢复

已初始化实例：

```text
POST /<entry>/api/settings/backup/restore
```

未初始化实例：

```text
POST /<entry>/api/setup/restore   # 需要 setup token
```

流程：

1. 上传 ZIP/SQLite，`Stage()` 解析并校验。
2. 加密备份解密；校验 SQLCipher、`PRAGMA quick_check=ok`、必需表、
   `config.yaml` 可加载（新版只校验引导字段）。
3. 写入 `data/restore-pending/`。
4. 服务优雅退出；进程管理器拉起。
5. 启动时 `applyPendingRestore()`：
   - 备份当前配置为 `config.yaml.before-restore`；
   - 备份当前数据库为 `<db>.before-restore-<ts>`；
   - 原子替换配置/数据库/`db.key`，清理旧 WAL/SHM。
6. 任一步失败：回滚并把 pending 隔离为
   `data/restore-pending.failed-YYYYMMDD-HHMMSS`。

恢复后注意：

- 备份中的 `config.yaml` 会覆盖当前引导配置；运行配置随数据库一起恢复。
- 若使用 `LACTSSL_LITE_DB_KEY` 环境变量，它优先于备份的 `db.key`；
  迁移实例时必须同步更新或移除。
- v2 字段加密仍可能处于锁定态：登录后访问 `/unlock` 或 `/recover`。

### 4.3 迁移到新机器

1. 旧机下载备份 ZIP（建议加密）。
2. 新机准备空目录，放入二进制。
3. 已初始化则走设置页恢复；未初始化走 `/install` 的恢复入口。
4. 若新机使用环境变量密钥，确保与备份一致。
5. 解锁并检查：证书、任务、DNS/部署凭据、插件、面板 HTTPS。

## 5. 升级

1. 在「数据库」页下载备份。
2. 停止旧进程。
3. 替换二进制，保留 `data/` 与 `config.yaml`。
4. 启动新进程。
5. 检查启动横幅版本、`/logs` 系统日志、`/crypto/status`。
6. 如有前端更新，浏览器会检测旧 chunk 并自动刷新一次；仍异常则强刷。
7. 插件：`/plugins` 重新扫描或安装；也可 `POST /<entry>/api/plugins/rescan`。

兼容策略：

- 引导配置缺字段用默认值；`jwt_secret` 为空自动生成并回写。
- 运行配置首次升级时从旧 `config.yaml` 导入 `settings`，之后以数据库为准。
- 旧库只做有限补列，不做历史数据迁移。
- `security.salt` 与 `enc:v1` 兼容已完全移除；旧 v1 密文字段需重新配置或从新格式备份恢复。
- 会话保持默认开启，重启后旧登录仍有效；显式关闭则旧令牌全部失效。

## 6. 重置

> 重置会删除数据。务必先备份。

```powershell
# 停止服务后
Copy-Item -Recurse data data.bak
Copy-Item config.yaml config.yaml.bak
Remove-Item -Recurse -Force data
Remove-Item -Force config.yaml
# 重新启动并访问 /install
```

如果只想重建管理员账户：登录后修改邮箱/密码；忘记密码但保留恢复密钥时，
用 `/recover` 重置加密口令，再通过账户恢复流程处理登录密码。
丢失恢复密钥且无法解锁时，只能从备份恢复。

## 7. 日志与排障

### 7.1 看哪里

| 日志 | 位置 |
| --- | --- |
| 进程日志 | 页面「日志 → 系统日志」，类型选「进程」；`logs` 表 `category='runtime' AND kind='process'`；需 `log.system.enabled`。文件侧仍写 stdout 或 `log.file`。 |
| 执行日志 | 页面「日志 → 系统日志」，类型选「执行」；`logs` 表 `category='runtime' AND kind='execution'`；含任务签发、部署、监控检查、通知投递。 |
| 操作日志 | 页面「日志 → 操作日志」；`logs` 表 `category='operation'`；记录 Web/CLI 用户操作、操作者、IP、request_id/trace_id、动作码与结果。 |
| 通知日志 | 页面「日志 → 通知日志」；`logs` 表 `category='runtime' AND kind='execution' AND source='notify'`。 |
| 任务日志 | `/tasks/:id/logs`；该任务的执行记录（`kind='execution'`）与关联操作日志，页面按 `category`/`kind` 标记。 |

各日志页签的「清空」只删除当前页签对应范围：操作日志、系统日志或通知日志；
清空操作会以 `settings` 来源写入一条操作审计记录。

全部日志默认保留 180 天，操作日志、执行记录、进程日志三类各最多保留 1,000,000 行；
可在「系统设置 → 运行配置 → 日志」调整，保存后在线生效。

提高详细度：

```yaml
log:
  level: "debug"
  file: "logs/lactssl.log"
  also_stdout: true
  system:
    enabled: true
    level: "debug"
    access: false
```

修改后重启。访问日志默认不写数据库（`log.system.access: false`），避免高频请求
快速占用数据库。

### 7.2 常见故障

| 现象 | 排查方向 |
| --- | --- |
| 启动即退出，提示端口占用 | `server.addr` / `server.port`；监听在打印入口前同步建立，失败会快速退出。 |
| 配置校验失败 | `jwt_secret` 长度 ≥32；TLS cert/key 成对；运行配置在「设置 → 运行配置」校验。 |
| `数据库文件不是 SQLCipher 加密格式` | 误用了明文 SQLite 或换错文件；本版本不支持明文库。 |
| 数据库密钥错误/打不开 | `LACTSSL_LITE_DB_KEY` 与 `data/db.key` 不一致；恢复后环境变量未同步。 |
| 管理接口 404 | URL 缺少 `/<entry>/`；反代 rewrite 掉了入口。 |
| 登录后 423 / 跳 `/unlock` | 数据库字段加密已初始化但未解锁；输入加密口令或恢复密钥。 |
| 忘记加密口令 | 用 `/recover` + 恢复密钥；恢复密钥也丢失则只能从备份恢复。 |
| 邮件链接错误 | `public_url` 未配置或带路径；链接只使用该固定地址，不会按 Host 推导。 |
| 面板 HTTPS 不生效 | `server.tls` 优先；检查设置页面板证书是否启用/有证书。 |
| 备份恢复失败 | 查看 `data/restore-pending.failed-*` 与启动日志；确认密码、SQLCipher 密钥、配置合法性。 |
| 前端资源 404/白屏 | 生产构建是否带 `-tags embed`；开发时 `web/dist` 是否存在；旧 chunk 强刷。 |
| 部署插件访问内网 HTTPS 失败 | 导入受信 CA 或检查 `SSL_CERT_FILE` 合并包；插件是否声明 `network:private`。 |
| 系统日志页无执行记录 | 确认类型筛选为「执行」；执行记录不受 `log.system.enabled` 影响，检查任务、部署、监控或通知是否实际运行。 |
| 系统日志页无进程日志 | `log.system.enabled` 是否为 `true`、`log.system.level` 是否高于事件级别、访问日志是否被 `log.system.access` 关闭。 |
| 邮件/通知发送失败 | SMTP 配置、`public_url`、渠道密钥、`notify_test` 限流、安全事件重试状态。 |

### 7.3 数据库检查

页面「数据库」可查看文件大小、WAL/SHM、page size/count、freelist、
live/free bytes、journal mode、备份上限；可执行 VACUUM：

```text
POST /<entry>/api/database/vacuum
```

限流 `database_vacuum`（默认 3 次/10 分钟）。VACUUM 期间会占用额外磁盘空间。

### 7.4 加密状态

```text
GET /<entry>/api/crypto/status
```

```json
{
  "initialized": true,
  "unlocked": false,
  "locked": true,
  "recovery_key_set": true,
  "key_id": "k..."
}
```

解锁/恢复：

```json
POST /<entry>/api/crypto/unlock
{ "passphrase": "..." }

POST /<entry>/api/crypto/recover
{ "recovery_key": "...", "new_passphrase": "..." }
```

两个接口都要求已登录，且受进程级失败退避与并发限制保护
（Argon2id 每次约 64 MiB）。自动化部署可用
`LACTSSL_LITE_ENCRYPTION_PASSPHRASE` 启动自动解锁。

### 7.5 会话与安全事件

- 会话：`/sessions`，可撤销单个或全部其他会话。
- 安全事件：`GET /<entry>/api/security/events`，记录登录失败、凭据变更、
  通知目标变更及投递状态。
- 门禁入口修改：`POST /<entry>/api/security/entry`，有限流与再认证要求。

## 8. 容器运维

```bash
docker compose up -d
docker logs -f lactssl
docker exec -it lactssl sh
```

- 容器内数据目录 `/app/data`，配置 `/app/config/config.yaml`。
- 入口脚本按 `PUID`/`PGID` 降权（默认 1000）。
- 备份恢复后容器会退出，`restart: unless-stopped` 会自动拉起。
- 多架构镜像：`ghcr.io/axmishell/lactssl-lite`（amd64/arm64）。
- `docker-compose.yml` 默认加入外部网络 `1panel-network`，使用前确认网络存在。

## 9. 安全运维建议

- 客户端 IP 来源在设置页选择；转发头可被伪造，反代应覆盖而不是追加客户端提供的 `X-Forwarded-For`。
- 反代终止 TLS 时设置 `security.public_url`，否则邮件/Passkey 链接不可靠。
- 不要把 `data/db.key`、`config.yaml`、备份 ZIP 提交到版本库或公开存储。
- 启用 TOTP 或 Passkey；敏感操作有再认证。
- 部署插件能接触证书私钥，只启用可信来源；外部插件保持 `sandbox: strict`。
- 定期检查 `/security/events` 与 `/logs`，确认通知投递成功。
- 升级/迁移前先验证恢复流程，而不是只验证备份文件存在。
