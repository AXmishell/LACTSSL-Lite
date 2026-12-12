# 07 · 构建、测试与发布

## 1. 前置条件

| 用途 | 要求 |
| --- | --- |
| Go 构建 | Go 版本见 `go.mod`（当前 `go 1.27.4`），必须支持 CGO。 |
| C 编译器 | SQLCipher 依赖 CGO：Linux `gcc`/`musl-gcc`，Windows MinGW-w64 `gcc`。 |
| 前端 | Node.js `>= 22.12.0`（CI 使用 Node 24），npm。 |
| 脚本 | Python 3（构建、测试、版本与插件哈希脚本）。 |
| 打包 | `zip`、`gzip`、`tar`；Makefile 需要 `sh`、`find`。 |
| 容器 | Docker + Buildx（多架构发布）。 |

前端与语言包最终通过 `go:embed` 进入二进制，因此生产构建顺序必须是：
**前端 → 复制到 embed 目录 → Go 编译**。

## 2. Makefile

`Makefile` 是 Linux/macOS/WSL/Git Bash 下的主构建入口；Windows 原生
cmd/PowerShell 不支持其 recipe，应改用 `scripts/build.py`。

```bash
make help        # 默认目标
make build       # 当前平台二进制（含前端）
make linux       # Linux 静态二进制，默认 musl-gcc/amd64
make windows     # Windows 二进制，默认交叉工具链/amd64
make docker      # 构建本机镜像
make test        # CGO_ENABLED=1 go test ./...
make test-sdk    # internal/plugin/sdk 测试
make vet         # CGO_ENABLED=1 go vet ./...
make fmt         # gofmt -w cmd internal
make fmt-check   # 只检查
make tidy        # go mod tidy
make clean       # 删除 dist 与嵌入产物（保留 node_modules）
make distclean   # 额外删除 node_modules
make version     # 本次 VERSION / BUILD_TIME / host
```

关键变量：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `TAGS` | `embed nomsgpack validator_novalidatefn` | `embed` 启用前端、语言包与插件索引哈希嵌入。 |
| `PYTHON` | `python3`（否则 `python`） | 运行版本脚本。 |
| `BUILD_TIME` | `python scripts/build-time.py` | RFC3339 本地时间。 |
| `VERSION` | `python scripts/version.py "$(BUILD_TIME)"` | `YYYY.MM.DD-HHmmss`。 |
| `LINUX_ARCH` | `amd64` | |
| `MUSL_CC` | `musl-gcc` | Linux 静态构建。 |
| `WINDOWS_ARCH` | `amd64` | |
| `MINGW_CC` | 主机 Windows 用 `gcc`，否则 `x86_64-w64-mingw32-gcc` | |

构建目标依赖链：`assets -> web -> npm ci`。

- `web`：`npm ci --no-audit --no-fund`，然后以 `LACTSSL_LITE_VERSION`、
  `BUILD_TIME` 环境变量执行 `npm run build`。
- `assets`：复制 `web/dist` 到 `internal/webui/dist`；为
  `internal/i18n/locales/*.json` 生成 `internal/i18n/dist/*.json.gz`；
  复制 `plugins/plugins.json.sha256` 到
  `internal/plugin/internal/repo/dist/plugins.json.sha256`，供 embed 使用；
  为前端 `.js/.css/.svg/.html/.json/.txt/.map` 生成 gzip 旁路（压缩后
  不小于原文件则删除）。
- `build`：`CGO_ENABLED=1 go build -trimpath -buildvcs=false -buildmode=exe
  -tags "$(TAGS)" -ldflags "-s -w -X ...Version ...BuildTime ...BuildArch"`。

Linux 额外：`CGO_CFLAGS="-D_LARGEFILE64_SOURCE"`、
`-linkmode=external -extldflags '-static'`（musl 下不暴露 `pread64/pwrite64`）。
Windows 额外：`-extldflags '-static'`。

产物：

| 目标 | 产物 |
| --- | --- |
| 当前平台 | `dist/lactssl` 或 `dist/lactssl.exe` |
| Linux | `dist/lactssl-linux-<arch>` |
| Windows | `dist/lactssl-windows-<arch>.exe` |

版本注入变量定义在 `internal/api/build_info.go`：
`Version`、`BuildTime`、`BuildArch`。未注入时显示开发默认值。

## 3. 构建脚本（scripts/build.py）

`scripts/build.py` 在 Windows / Linux 上均可运行，默认构建当前系统：

```bash
python scripts/build.py \
  [--target windows|linux] \
  [--arch amd64|arm64] \
  [--version 1.2.3] \
  [--build-time 2026-12-04T10:10:44+08:00] \
  [--cc <编译器路径>] \
  [--skip-web] \
  [--no-zip]
```

在 Linux 上交叉构建 Windows（需要 mingw-w64）：

```bash
python3 scripts/build.py --target windows --arch amd64
```

流程：

1. 解析/生成 `BuildTime` 与 `Version`；`BuildTime` 必须是 RFC3339。
2. 检查 `go` 与 C 编译器（Windows amd64 用 `gcc`/`x86_64-w64-mingw32-gcc`，
   arm64 用 `aarch64-w64-mingw32-gcc`；Linux 默认 `musl-gcc`，回退 `gcc`）。
3. 按需 `npm ci` + `npm run build`（`--skip-web` 可跳过）。
4. 复制前端、生成 gzip 旁路与语言包。
5. `CGO_ENABLED=1 GOOS=<target> GOARCH=<arch> go build ...`。
6. 生成 `dist/<二进制>.sha256`（格式 `<hash>  <binName>`）。
7. 除非 `--no-zip`，打包 `dist/lactssl_<version>_<target>_<arch>.zip`。

产物命名：Windows 为 `lactssl.exe` / `lactssl-<arch>.exe`；
Linux 为 `lactssl` / `lactssl-<arch>`。

构建要求 Python 3、Go、Node.js 与对应 C 工具链。

### 3.1 脚本结构

`scripts/` 下每个入口脚本只负责命令行解析与流程编排，可复用逻辑集中在
`scripts/src/`：

| 模块 | 内容 |
| --- | --- |
| `common` | 仓库路径、命令查找、子进程执行与步骤输出。 |
| `buildtime` | `BUILD_TIME` 校验、当前本地时间与日期版本号。 |
| `fsutil` | 文件遍历、gzip 预压缩、SHA-256 校验和与 zip 打包。 |
| `frontend` | 前端依赖安装判断、`npm ci` 与 `npm run build`。 |
| `toolchain` | 目标平台/架构、C 编译器候选与产出文件名。 |
| `gobuild` | ldflags、CGO 环境变量与 `go build`。 |
| `pluginindex` | 插件索引、Lua 哈希与索引文件哈希校验。 |
| `pluginfix` | 按 Lua 源码校正索引哈希（保守修复与 `--rebuild` 重建）。 |

`build.py`、`test.py`、`dev.py`、`version.py`、`build-time.py`、
`verify-plugin-index.py`、`fix-plugin-index.py`、`install-git-hooks.py`
均为薄入口；`Dockerfile` 的 version 阶段会额外复制 `scripts/src/`。

本地 CI 检查（默认先自动校正插件索引哈希，`--skip-index-fix` 可关闭）：

```bash
python scripts/test.py \
  [--skip-fmt] [--skip-vet] [--skip-test] [--skip-web] \
  [--no-install] [--cover] [--race] [--timeout 10m] [--skip-index-fix]
```

## 4. Docker

### 4.1 根目录 `Dockerfile`

多阶段：

| 阶段 | 基础镜像 | 作用 |
| --- | --- | --- |
| `version` | `alpine:3.22` | 计算版本/时间。 |
| `web` | `node:24-alpine` | `npm ci` + `npm run build`。 |
| `build` | `golang:1.27.4-alpine` | 安装 `build-base gzip`，生成 gzip 旁路，CGO 静态编译。 |
| runtime | `alpine:3.22` | 安装 `ca-certificates`、`tzdata`、`su-exec`，创建 UID/GID 1000 的 `lactssl` 用户。 |

```bash
docker build \
  --build-arg VERSION=2026.12.09-110838 \
  --build-arg BUILD_TIME=2026-12-09T11:08:38+08:00 \
  -t lactssl-lite:latest .
```

运行：

```bash
docker run -d --name lactssl -p 8080:8080 \
  -v "$PWD/data:/app/data" \
  -v "$PWD/config:/app/config" \
  -e TZ="Asia/Shanghai" \
  -e PUID="$(id -u)" -e PGID="$(id -g)" \
  lactssl-lite:latest
```

入口：`/usr/local/bin/lactssl-entrypoint`，默认参数 `-config /app/config/config.yaml`。

### 4.2 入口脚本

`docker/entrypoint.sh`：

- `PUID`/`PGID` 默认 1000，必须是数字。
- 以 root 启动时创建 `/app/data`、`/app/config`，`chown` 后
  `exec su-exec $PUID:$PGID /app/lactssl "$@"`。
- 以非 root 启动时直接 exec。

### 4.3 docker-compose

`docker-compose.yml` 使用
`ghcr.io/axmishell/lactssl-lite:latest`，挂载 `./data` 与 `./config`，
通过 `TZ` 环境变量设置容器时区（默认 `Asia/Shanghai`，镜像已安装 `tzdata`），
`restart: unless-stopped`，并加入外部网络 `1panel-network`。
直接使用前需确认该网络存在，或删除/修改 networks 配置。

### 4.4 发布镜像

`docker/Dockerfile.release` 只复制预编译的
`lactssl-linux-${TARGETARCH}/lactssl`，不重新编译；由 Release CI 使用。

## 5. GitHub Actions

### 5.1 CI（`.github/workflows/ci.yml`）

触发：push `main`、tag `v*`、PR 到 `main`、手动。

步骤：

1. checkout + setup-go（读取 `go.mod`）。
2. `go run ./tools/pluginindex check` 校验插件索引与 Lua 哈希。
3. `python3 scripts/verify-plugin-index.py --quiet` 校验索引结构与
   `plugins/plugins.json.sha256`。
4. `gofmt -l cmd internal tools`。
5. `CGO_ENABLED=1 go vet ./...`。
6. `CGO_ENABLED=1 go test ./...`。
7. setup-node 24。
8. `cd web && npm ci && npm run build`。

### 5.2 Release（`.github/workflows/release.yml`）

触发：tag `v*` 或手动输入版本。

- `prepare`：`BUILD_TIMEZONE=Asia/Shanghai`，由提交时间生成 `build_time`，
  版本号取 tag 去掉 `v`，否则用 `scripts/version.py`。
- `binaries`：
  - Linux amd64：`musl-gcc`
  - Linux arm64：Zig `0.13.0`，`zig cc -target aarch64-linux-musl`
  - Windows amd64：`x86_64-w64-mingw32-gcc`
  - 打包 tar.gz/zip（附 README、LICENSE），生成 `dist/SHA256SUMS`。
- `release`：仅 tag 触发，上传三个产物与 `SHA256SUMS` 到 GitHub Release。
- `docker`：复用 binaries 产物，组装 `dist/docker-context`，用 Buildx
  推送 `ghcr.io/<owner>/<repo>`：tag 名、版本号、`latest`（仅 tag）、`sha-<short>`；
  平台 `linux/amd64,linux/arm64`。

## 6. 测试

```bash
make test                           # 全部 Go 测试（CGO）
make test-sdk                       # 插件 SDK
cd internal/plugin/sdk && go test ./...
go test ./internal/plugin/...       # 插件主机/运行时
go test -race ./internal/...        # 并发敏感改动
```

测试注意事项：

- 数据库测试需要 CGO/SQLCipher，不能 `CGO_ENABLED=0`。
- 插件运行时测试会启动 Lua 子进程；Linux 下涉及 Landlock 的用例需要内核支持。
- 前端类型检查包含在 `npm run build` 中（`vue-tsc --noEmit`）。

## 7. 发布前检查清单

- [ ] `gofmt -l cmd internal tools` 为空
- [ ] `go vet ./...` 通过
- [ ] `go test ./...` 通过
- [ ] `cd web && npm run build` 通过
- [ ] 插件哈希：`python scripts/fix-plugin-index.py --rebuild`（构建时也会自动校正）
- [ ] 索引文件哈希：`python scripts/verify-plugin-index.py --quiet`
- [ ] 版本号/构建时间符合 `YYYY.MM.DD-HHmmss` / RFC3339
- [ ] `internal/webui/dist` 已更新（生产构建）
- [ ] Docker 镜像可启动，`/app/data` 与 `/app/config` 可写
- [ ] 升级测试：旧 `data/` 能打开，新增列迁移成功
- [ ] 备份/恢复回归：下载、加密备份、启动恢复
