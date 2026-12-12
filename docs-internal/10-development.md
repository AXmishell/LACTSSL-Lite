# 10 · 开发指南

## 1. 环境准备

| 工具 | 版本/说明 |
| --- | --- |
| Go | 见 `go.mod`（当前 1.27.4）。 |
| CGO 工具链 | SQLCipher 必需：Windows MinGW-w64、Linux gcc、macOS clang。 |
| Node.js / npm | `>= 22.12.0`。 |
| Python 3 | 构建、测试与版本脚本。 |
| Git | 仓库根目录为工作目录。 |
| 可选：make | Git Bash/MSYS2/WSL 下的 Makefile；Windows 原生可直接用 `scripts/build.py`。 |
| 可选：Docker | 容器构建与多架构验证。 |

## 2. 首次启动（源码）

```powershell
# 后端（当前平台）
go run ./cmd -config config.yaml

# 前端（另一个终端）
cd web
npm ci
npm run dev
```

开发前：

1. 在 `config.yaml` 设置一个可用的 `security.entry`（8–32 位）。
2. 前端 Vite 会读取该入口并代理 `/<entry>/api` 到后端。
3. 浏览器访问 `http://127.0.0.1:5173/<entry>/`。
4. 如果 `web/dist` 不存在，先 `npm run build` 或 `make assets`，
   因为无 `embed` tag 的 Go 构建会读取本地 `web/dist`。

更快的生产式验证：

```powershell
python scripts/build.py
.\dist\lactssl.exe -config config.yaml
```

## 3. 常用命令

```bash
# 格式化/静态检查
gofmt -w cmd internal
gofmt -l cmd internal
CGO_ENABLED=1 go vet ./...

# 测试
CGO_ENABLED=1 go test ./...
CGO_ENABLED=1 go test -race ./internal/...
cd internal/plugin/sdk && go test ./...

# 前端
cd web && npm run typecheck
cd web && npm run build

# 插件索引/哈希
python scripts/fix-plugin-index.py              # 保守修复 Lua 哈希并同步 .sha256
python scripts/fix-plugin-index.py --rebuild    # 全自动重建索引（新增/删除/同步字段）
python scripts/install-git-hooks.py             # 启用预提交钩子，提交时自动更新
go run ./tools/pluginindex check
go run ./tools/pluginindex fix
python scripts/verify-plugin-index.py          # 结构 + Lua + 索引文件哈希
python scripts/verify-plugin-index.py --write  # 索引变更后更新 .sha256
make plugin-index                              # 等价于 check
make plugin-index-fix                          # 修复并写入哈希文件
# 构建时会把 plugins/plugins.json.sha256 复制到
# internal/plugin/internal/repo/dist 并嵌入二进制。

# 构建
make build          # 当前平台
make assets         # 仅刷新 embed 资源
make test / test-sdk / vet / fmt-check
```

Windows 示例：

```powershell
python scripts/build.py --skip-web --no-zip
python scripts/test.py
```

## 4. 代码组织约定

### 4.1 包边界

- `cmd` 只做编排；不要直接写 SQL 或业务规则。
- `internal/api` 只做 HTTP 解析、校验、调用 service/store、错误映射；
  不直接操作文件或执行长时间任务。
- `internal/service` 承担跨实体编排、外部调用、重试、状态机。
- `internal/store` 负责 SQL、事务、字段加解密；不要在这里做业务决策。
- `internal/db` 只负责连接、Schema、迁移与方言。
- `internal/plugin` 的注册表/契约不依赖 API；插件实现不直接依赖 `store`。

### 4.2 错误与日志

- 返回错误时带上下文：`fmt.Errorf("...: %w", err)`。
- HTTP 处理器的业务日志用 `s.addLog(c, source, refID, level, i18nKey, fields)`，
  内部调用 `Store.AddOperationLog`，自动记录客户端 IP、操作者与 request_id/trace_id；
  后台任务的业务事件用 `Store.AddExecutionLogKey(...)`，写入执行记录，文案走 i18n；
  进程生命周期、调度器启停、HTTP 与 panic 等运行事件用 `logging.Component(...)` 的
  slog，写入进程日志。
- 不要记录口令、私钥、token、门禁入口明文；用 `util.MaskSecret` 或省略。
- 对外错误统一 `{ success:false, message, code? }`，避免泄露内部路径。

### 4.3 时间与 ID

- 数据库时间统一 UTC：`store.nowUTC()`。
- 展示层再转换为本地时区；任务 `next_run_at` 由 `TaskService` 计算。
- 外部 ID（ACME CA、CA 池）使用 `public_id`，不要暴露自增主键语义。

### 4.4 数据库

- 新表写进 `internal/db/schema.go` 的 `sqliteStatements()`。
- 旧库补列写 `ensure*`，必须幂等（`PRAGMA table_info` 检查）。
- 敏感列必须在 Store 层 `encryptSecret`/`decryptSecret`；不要只靠 SQLCipher。
- 查询列表不要 `SELECT *` 加载大字段（如 `cert_pem`、`cert_meta`、`fields`）。
- 索引以 `category` 等高频过滤列开头；新增查询先看 EXPLAIN。

### 4.5 API

- 新路由加到 `registerAPI`；默认自动要求登录。
- 匿名接口必须显式加入 `publicAPIRoutes`，并说明防护（Origin/一次性 token）。
- 状态变更接口自动过 `originGuard` + `csrfGuard`；新增方法不要绕过。
- 敏感操作需要再认证：使用现有 `requireReauth`/`reauth` 机制。
- 限流规则在 `internal/ratelimit` 注册；新增规则同步 `internal/config/runtime.go` 默认值与 04 文档。
- 处理器返回 `ok(c, data)` / `failKey(c, status, key)` 保持响应结构一致。

### 4.6 前端

- 新页面在 `views/`，路由在 `router.ts`，类型在 `types.ts`。
- API 只通过 `api.ts` 的封装，不直接 `axios`。
- 5 个 locale 同步新增 key；不要在模板里写死中文。
- 会话/解锁/再认证不要自行判断，沿用守卫与 `ensureReauth`。

## 5. 常见扩展步骤

### 5.1 新增一个 API

1. `internal/api/xxx_handlers.go` 写处理器。
2. `internal/api/server.go:registerAPI` 注册路由。
3. 如需新服务方法，在 `internal/service` 增加；需要 SQL 则在 `internal/store`。
4. 更新 `02-api-reference.md`。
5. 测试：处理器单测/服务测试；至少 `go test ./internal/api ./internal/service`。

### 5.2 新增配置项

引导配置（数据库打开前就要用）：

1. `internal/config/config.go`：`fileConfig` + `Config` + `defaults()` + 校验。
2. `internal/config/config.yaml.example` 写注释与默认值。
3. 在 `cmd` 注入。

运行配置（保存在数据库）：

1. `internal/config/runtime.go`：`RuntimeSettings` 字段、默认值、读取/导入/校验。
2. `internal/api/runtime_config_handlers.go` 暴露字段。
3. 前端 `views/settings/RuntimeConfigPage.vue` 增加表单项。
4. 更新 `04-configuration.md`。
5. 测试：合法/非法值、缺失字段回退默认、首次导入幂等。

### 5.3 新增数据表

1. `internal/db/schema.go` 加 `CREATE TABLE` 与索引。
2. `internal/model` 加结构体。
3. `internal/store` 加 CRUD 与加解密。
4. 如旧库需要补列，写 `ensure*`。
5. 更新 `03-database-schema.md`。
6. 测试：全新库、旧库补列、锁定态读取失败路径。

### 5.4 新增插件能力

1. 先改契约 `internal/plugin/sdk/contract/contract.go`（能力/权限/方法）。
2. 运行时 `internal/plugin/internal/runtime/lua` 注册能力与权限。
3. 主机 `internal/plugin/internal/host/{dns,deploy,notify}` 接入动作。
4. 协议 `internal/plugin/sdk/protocol` 增字段。
5. 更新 05 文档与插件脚本。
6. 测试：契约校验、权限拒绝、真实脚本 smoke。

## 6. 调试技巧

- **启动问题**：`log.level: debug`，直接前台运行看 stderr；
  Windows 下可用 `.\dist\lactssl.exe -config config.yaml`。
- **数据库**：`data/lactssl.db` 是 SQLCipher；用应用内「数据库」页或
  配置同密钥的 sqlcipher CLI 打开，不要用普通 sqlite3。
- **锁定态**：`GET /<entry>/api/crypto/status`；本地可设
  `LACTSSL_LITE_ENCRYPTION_PASSPHRASE` 自动解锁。
- **前端接口 404**：确认 URL 含入口；Vite 需要 `security.entry` 或
  `LACTSSL_LITE_ENTRY`。
- **插件不出现**：
  - 目录是否正确（`data/plugins/{dns,deploy,notify}`）；
  - 是否被文件级停用；
  - manifest 是否通过契约校验；
  - `/plugins/rescan` 后看返回的 errors/skipped。
- **插件网络失败**：是否声明 `network:http/https/private`；
  HTTPS 内网目标是否在受信 CA 合并包中。
- **ACME 失败**：看任务日志与系统日志中的 `ca`、`stage`、`429` 限流信息；
  确认 DNS zone 绑定、传播等待、CA 速率限制。

## 7. 测试策略

| 层 | 重点 |
| --- | --- |
| `internal/api` | 会话绑定/策略、CSRF、面板 TLS、插件文件冲突。 |
| `internal/service` | 部署匹配、批量部署、私有 CA 签发、零信 DNS/HTTP-01、目标流程分组。 |
| `internal/plugin` | 契约、脚本扫描、动作协议、权限、沙箱。 |
| `internal/store` | 会话、私有 CA 往返、字段加解密。 |
| `tools/pluginindex` | CRLF/LF 哈希一致性、索引与磁盘一致。 |
| 前端 | `vue-tsc` 类型检查；关键页面手工回归。 |

新增测试优先放在被测包内，使用 `t.TempDir()` 和临时 SQLCipher 库；
不要依赖真实网络或用户 `data/`。

## 8. 提交前检查清单

- [ ] `gofmt -l cmd internal tools` 为空
- [ ] `go vet ./...` 通过
- [ ] `go test ./...` 通过
- [ ] `cd web && npm run typecheck && npm run build`
- [ ] `go run ./tools/pluginindex check`（改插件时）
- [ ] 新增/修改路由、表、配置、插件协议时同步更新 `docs-internal/`
- [ ] 不把 `config.yaml` 的真实密钥、`data/`、备份、日志提交
- [ ] 涉及敏感数据时检查锁定态（423）与日志脱敏
- [ ] 涉及部署路径时检查 `ProtectedPaths` 约束

## 9. 常见坑

1. **`CGO_ENABLED=0` 构建失败**：SQLCipher 必须 CGO。
2. **Windows 路径/换行**：插件哈希按 LF 规范化；`gofmt` 与脚本统一
   按 UTF-8 处理。
3. **make 在 Windows cmd 不可用**：用 `scripts/build.py`。
4. **前端改了但二进制没变**：生产构建必须重新 `make assets` 并带 `-tags embed`。
5. **`docs-internal/` 不在 git 中**：它被 `.gitignore` 忽略，属于本地资料。
6. **不要直接改 `web/dist`**：它是构建产物；改 `web/src`。
7. **不要在 handler 里做长任务**：放到 service/后台协程，避免请求超时。
8. **恢复接口不是热替换**：它写 pending 并让进程退出，依赖进程管理器拉起。
9. **v2 未解锁时后台任务暂停**：新增后台 worker 要尊重 `SecretsReady`。
10. **插件 manifest 阶段没有网络**：不要在探测阶段发请求，放到动作阶段。
