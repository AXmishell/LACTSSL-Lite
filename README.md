# LACTSSL-Lite

LACTSSL-Lite 是一个**自托管的 SSL/TLS 证书生命周期管理平台**：自动申请、续期、部署和监控证书，全部功能 All in one

它面向单机部署，不需要外部数据库、Redis 或额外的证书服务，启动后通过浏览器完成初始化即可使用



## 快速开始

从 [Release](https://github.com/AXmishell/LACTSSL-Lite/releases) 页面下载对应平台的压缩包，解压后直接运行：

```bash
./lactssl -config config.yaml
```

打开 `http://<主机>:8080/install`，按页面提示创建管理员账户与加密口令
首次启动会在当前目录生成 `config.yaml` 与 `data/`


在 Windows 上从源码构建（需要 Python 3、Go、Node.js 与 MinGW-w64）：

```cmd
python scripts\build.py
:: 构建 arm64（需要 aarch64-w64-mingw32-gcc）
python scripts\build.py --arch arm64
```

在 Linux 上构建（需要 Python 3、Go、Node.js 与 CGO 工具链）：

```bash
python3 scripts/build.py                     # 构建当前系统
python3 scripts/build.py --target windows    # 交叉构建 Windows（需 mingw-w64）
```

本地 CI 检查（gofmt、go vet、go test 与前端构建）：

```bash
python3 scripts/test.py
```


版本号默认取构建时刻的**本地时间**（如 `2026.12.04-101901`）`



## 首次初始化

1. 访问 `/install`，创建管理员邮箱与密码
2. 设置**加密口令**：用于解锁数据库字段加密；同时会生成一次性恢复密钥，请离线保存
3. 登录后进入**通知推送**配置 SMTP、通知渠道与对外地址
4. 在**DNS账户**添加上游DNS凭据配置，在**证书申请**创建证书任务
5. 可选：在**目标凭据**添加部署目标，在**监控中心**添加外部证书监控


## 配置

`config.yaml`（可用 `-config` 指定路径）只保留打开数据库前必须确定的引导配置；
首次启动会直接复制出模板。数据目录固定为 `data/`，数据库固定为 `data/lactssl.db`。

```yaml
server:
  port: 8080
  tls: {cert: "", key: ""}

log:
  level: info
  format: text
  file: ""                 # 留空只输出 stdout

security:
  jwt_secret: ""           # 留空自动生成
```

运行配置（门禁入口、对外地址、会话保持、限流、插件、系统日志）已迁移到数据库，
通过「设置 → 运行配置」修改；旧版 `config.yaml` 中的同名字段会在首次升级时自动导入。
修改 YAML 后需重启服务；数据库内的设置按页面提示立即生效或重启生效。

## 命令行管理

运行 `./lactssl cli` 进入交互菜单，也可直接执行子命令：

```bash
./lactssl cli                     # 交互菜单
./lactssl start                   # 后台启动 LACTSSL（写入 data/lactssl.pid）
./lactssl stop                    # 停止由 CLI 启动的实例
./lactssl restart                 # 重启由 CLI 启动的实例

./lactssl cli 1 admin@example.com # 修改用户名（邮箱）
./lactssl cli 2 <新密码>          # 修改密码，旧会话与通行密钥失效
./lactssl cli 3 <新入口>          # 修改门禁入口；留空/随机生成
./lactssl cli 4 9090              # 修改监听端口，重启后生效
./lactssl cli 5 / 6 / 7           # 启动 / 停止 / 重启调度器
./lactssl cli 8                   # 关闭 HTTPS（面板证书与 config.yaml 静态 TLS）
./lactssl cli 9                   # 查看面板信息
./lactssl cli 10                  # 数据库 VACUUM
```

`start` 只管理由 CLI 启动的进程（PID 文件为 `data/lactssl.pid`）。systemd、Docker
或手动启动的实例请继续使用对应方式停止。调度器开关保存在 `scheduler.enabled`，
运行中的服务最多约 30 秒读取一次。所有命令默认读取当前目录的 `config.yaml`，
也可用 `-config <路径>` 指定。

## 许可证

[MIT](LICENSE)
