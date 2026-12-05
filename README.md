# LACTSSL-Lite

LACTSSL-Lite 是一个**自托管、单管理员的 SSL/TLS 证书生命周期管理平台**：自动申请、续期、部署和监控证书，全部功能打包成一个二进制文件。

它面向个人、小团队和单机部署：不需要外部数据库、Redis 或额外的证书服务，启动后通过浏览器完成初始化即可使用。



## 快速开始

### Docker（推荐）

```bash
mkdir -p data config
docker run -d --name lactssl \
  -p 8080:8080 \
  -v "$PWD/data:/app/data" \
  -v "$PWD/config:/app/config" \
  ghcr.io/axmishell/lactssl-lite:latest
```

打开 `http://<主机>:8080/install`，按页面提示创建管理员账户与加密口令。

从源码构建镜像：

```bash
docker build -t lactssl-lite .
# 或使用 Makefile 自动注入版本号与构建时间
make docker
```

> 容器内服务监听 `0.0.0.0:8080`。生产环境请在前面放一层反向代理并启用 HTTPS，或配置 `server.tls`。

### 二进制

从 Release 页面下载对应平台的压缩包，解压后直接运行：

```bash
./lactssl -config config.yaml
```

首次启动会在当前目录生成 `config.yaml` 与 `data/`。

在 Windows 上从源码构建（需要 PowerShell 7、Go、Node.js 与 MinGW-w64）：

```powershell
pwsh -File scripts/build-windows.ps1
# 或直接运行
scripts\build-windows.cmd
```

产物位于 `dist/`：`lactssl.exe`、`lactssl.exe.sha256` 与 `lactssl_<版本>_windows_amd64.zip`。
可通过 `-Version`、`-BuildTime`、`-Arch`、`-SkipWeb`、`-NoZip` 调整构建行为。



## 首次初始化

1. 访问 `/install`，创建管理员邮箱与密码。
2. 设置**加密口令**：用于解锁数据库字段加密；同时会生成一次性恢复密钥，请离线保存。
3. 登录后进入 `/settings` 配置 SMTP、通知渠道与对外地址。
4. 在 `/dns` 添加 DNS 账户，在 `/tasks` 创建证书任务。
5. 可选：在 `/deploy` 添加部署目标，在 `/monitors` 添加外部证书监控。


## 配置

配置来自 `config.yaml`（可用 `-config` 指定路径）。配置模板在构建时嵌入二进制（源码位置 `internal/config/config.yaml.example`），首次启动会直接复制为 `config.yaml`。主要配置项：

```yaml
server:
  port: 8080
  trusted_proxies: []      # 反向代理 CIDR；留空表示不信任任何代理头
  tls: {cert: "", key: ""}

security:
  entry: ""                # 门禁路径；留空则随机生成
  public_url: ""           # 对外地址，用于邮件链接与 passkey
  session_persistence: true
  jwt_secret: ""           # 留空自动生成
  salt: ""                 # 旧版字段加密盐；留空自动生成

plugins:
  enabled: true
  sandbox: strict

deploy_plugins:
  enabled: true

notify_plugins:
  enabled: true
```

修改 YAML 后需重启服务。数据库内的设置（SMTP、通知渠道等）可直接在界面修改，立即生效。

插件只支持 Lua 脚本（`.lua`）：插件目录中的其他文件会被忽略，上传接口也只接受 `.lua` 文件；不再探测或执行原生可执行插件。



## 目录结构

```
cmd/server/         入口、启动流程、数据库打开
internal/api/       HTTP 路由、中间件、处理器
internal/service/   业务逻辑（ACME、DNS 路由、部署、监控、通知）
internal/store/     数据访问
internal/db/        SQLCipher 连接与表结构
internal/plugin/    插件运行时、沙箱
plugins/main/       内置 Lua 插件与元数据
plugins/sdk/        插件协议与开发 SDK
plugins/tools/      插件构建、索引与校验工具
web/                Vue 前端
```

## 许可证

[MIT](LICENSE)
