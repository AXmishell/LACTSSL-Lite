# LACTSSL-Lite 内置文档

本目录是 LACTSSL-Lite 的内部技术文档，面向需要阅读、维护或二次开发本项目的工程师。
文档以**当前工作区代码**为准（修改于 2026-12-09），描述实际实现而不是产品愿景。

> `docs-internal/` 已被 `.gitignore` 忽略，属于本地开发资料，不会随仓库发布。

## 文档索引

| 文档 | 内容 | 适合谁 |
| --- | --- | --- |
| [01-architecture.md](01-architecture.md) | 系统分层、进程启动/关闭、后台调度、核心数据流 | 所有人 |
| [02-api-reference.md](02-api-reference.md) | 全部 HTTP 接口、认证要求、请求/响应约定 | 前端、集成方 |
| [03-database-schema.md](03-database-schema.md) | 表结构、字段语义、状态机、加密字段 | 后端、运维 |
| [04-configuration.md](04-configuration.md) | `config.yaml` 引导配置、数据库运行配置、环境变量与校验规则 | 运维、部署 |
| [05-plugin-system.md](05-plugin-system.md) | 插件契约 v2、Lua API、沙箱、安装仓库、开发步骤 | 插件开发者 |
| [06-security-model.md](06-security-model.md) | 门禁入口、会话/通行密钥、CSRF、限流、数据库加密、密钥环 | 安全审查、后端 |
| [07-build-release.md](07-build-release.md) | 前端/Go 构建、版本注入、Docker、GitHub Actions | 维护者 |
| [08-operations.md](08-operations.md) | 安装、升级、备份恢复、日志、常见故障排查 | 运维 |
| [09-frontend.md](09-frontend.md) | Vue 前端结构、路由、API 客户端、i18n、开发联调 | 前端 |
| [10-development.md](10-development.md) | 开发环境、测试、代码约定、扩展点、提交前检查 | 贡献者 |
| [11-service-design.md](11-service-design.md) | 任务规范化/调度/签发/部署、DNS/监控/通知/面板证书状态机 | 后端、排障 |

## 快速阅读路径

- **第一次接触项目**：01 → 03 → 04 → 02
- **排查线上问题**：08 → 06 → 03 → 11
- **新增一个部署/DNS/通知平台**：05 → 10 → 11 → 02
- **改动认证或加密**：06 → 03 → 02
- **改动任务/签发/部署逻辑**：11 → 03 → 02
- **打包发版**：07 → 08

## 项目一句话

LACTSSL-Lite 是一个单机自托管的 SSL/TLS 证书生命周期管理平台：
用 SQLCipher 加密的 SQLite 保存状态，用 Go 进程完成 ACME/私有 CA 签发、
DNS-01/HTTP-01 校验、证书部署、外部证书监控、通知与面板自身 HTTPS，
前端是嵌入二进制的 Vue 3 SPA。

## 关键事实速查

- 模块路径：`lactssl`；入口：`cmd/server`；Go 版本要求见 `go.mod`。
- 二进制约 26 MB，前端与语言包通过 `embed` 打进二进制。
- 数据目录固定为工作目录下的 `data/`：数据库 `lactssl.db`、SQLCipher 密钥 `db.key`、插件目录 `plugins/`。
- 所有管理接口都挂在随机/配置的门禁入口下：`/<entry>/api`，裸 `/api` 不存在。
- 数据库始终是 SQLCipher 全库加密；另有一层数据库加密口令（vault）保护敏感字段。
- 部署目标、DNS 服务商、通知渠道可来自 Lua 插件（契约 `lactssl.plugin/v2`）；
  部署另有 `local`/`ssh` 内置类型。

## 维护约定

- 修改路由、表结构、配置项或插件协议时，同步更新对应文档。
- 文档中的示例配置不要写入真实密钥、邮箱或内部地址。
- 代码路径统一使用仓库相对路径，例如 `internal/api/server.go`。
