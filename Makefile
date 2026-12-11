# LACTSSL-Lite 构建入口
#
# 生产构建包含三部分：
#   1. 前端静态资源（web/dist）
#   2. 预压缩语言包与前端资源（internal/i18n/dist、internal/webui/dist）
#   3. 带 CGO（SQLCipher 全库加密）并嵌入前端资源的 Go 二进制
#
# 目标依赖：assets -> web -> npm ci，最终由 build/linux/windows 产出二进制。
#
# 运行环境：Linux、macOS、WSL，或安装了 make 的 Git Bash/MSYS2。
# 需要 sh、gzip、find、npm、go、python3；Windows 原生 cmd/PowerShell 不支持这些
# recipe，请改用 scripts/build.py。
# Windows 下建议在 Git Bash 中执行，例如：
#   PATH="/usr/bin:$PATH" mingw32-make build

ifeq ($(OS),Windows_NT)
SHELL := sh.exe
endif

MODULE    := lactssl
CMD_PKG   := ./cmd
DIST_DIR  := dist
WEB_DIR   := web
WEBUI_DIR := internal/webui/dist
I18N_DIR  := internal/i18n/dist
INDEX_HASH_DIR := internal/plugin/internal/repo/dist
TAGS      := embed nomsgpack validator_novalidatefn

HOST_OS   := $(shell go env GOOS)
HOST_ARCH := $(shell go env GOARCH)
HOST_EXT  := $(if $(filter windows,$(HOST_OS)),.exe,)
BIN       := $(DIST_DIR)/lactssl$(HOST_EXT)

# 构建时间与版本号同源，取本地时间并带时区偏移（如 2026-12-06T19:25:00+08:00）；
# 版本号使用其中的本地墙上时间，格式与 scripts/version.py 保持一致。
# 可通过 make VERSION=... BUILD_TIME=... PYTHON=... 覆盖。
PYTHON    ?= $(shell command -v python3 >/dev/null 2>&1 && echo python3 || echo python)
BUILD_TIME ?= $(shell $(PYTHON) scripts/build-time.py)
BUILD_TIME := $(BUILD_TIME)
VERSION ?= $(shell $(PYTHON) scripts/version.py "$(BUILD_TIME)")
VERSION := $(VERSION)

# ldflags 注入构建信息；参数为 GOOS/GOARCH。
ldflags = -s -w -X '$(MODULE)/internal/api.Version=$(VERSION)' -X '$(MODULE)/internal/api.BuildTime=$(BUILD_TIME)' -X '$(MODULE)/internal/api.BuildArch=$(1)'

# 当前平台构建时为避免依赖 MinGW 运行库，静态链接 C 部分。
ifeq ($(HOST_OS),windows)
HOST_LDFLAGS_EXTRA := -extldflags '-static'
else
HOST_LDFLAGS_EXTRA :=
endif

# Linux 静态构建默认使用 musl-gcc；原生构建可覆盖为 gcc。
LINUX_ARCH ?= amd64
MUSL_CC    ?= musl-gcc
LINUX_BIN  := $(DIST_DIR)/lactssl-linux-$(LINUX_ARCH)

# Windows 交叉构建默认使用 mingw-w64；在 Windows 本机构建时使用 gcc。
WINDOWS_ARCH ?= amd64
MINGW_CC     ?= $(if $(filter windows,$(HOST_OS)),gcc,x86_64-w64-mingw32-gcc)
WINDOWS_BIN  := $(DIST_DIR)/lactssl-windows-$(WINDOWS_ARCH).exe

.DEFAULT_GOAL := help

.PHONY: all help build web assets linux windows docker test test-sdk plugin-index plugin-index-fix hooks vet fmt fmt-check tidy clean distclean version

all: build

help:
	@echo "LACTSSL-Lite 构建目标"
	@echo ""
	@echo "  make build        构建当前平台生产二进制（含前端资源）：$(BIN)"
	@echo "  make linux        构建 Linux 静态二进制（默认 musl-gcc，amd64）"
	@echo "  make windows      构建 Windows 二进制（默认交叉工具链，amd64）"
	@echo "  make docker       构建 Docker 镜像"
	@echo "  make test         运行主模块测试"
	@echo "  make test-sdk     运行插件 SDK 测试"
	@echo "  make plugin-index 校验插件索引、Lua 哈希与索引文件哈希"
	@echo "  make plugin-index-fix 校正插件索引并写入索引文件哈希"
	@echo "  make hooks        启用 .githooks 预提交钩子（自动更新插件哈希）"
	@echo "  make vet          运行 go vet"
	@echo "  make fmt          格式化 Go 代码"
	@echo "  make fmt-check    检查 Go 代码格式"
	@echo "  make tidy         整理 go.mod/go.sum"
	@echo "  make clean        删除构建产物（保留 node_modules）"
	@echo "  make distclean    删除构建产物与 node_modules"
	@echo "  make version      显示本次构建的版本信息"
	@echo ""
	@echo "可覆盖变量：VERSION、BUILD_TIME、PYTHON、LINUX_ARCH、MUSL_CC、WINDOWS_ARCH、MINGW_CC"
	@echo "示例：make build VERSION=1.2.3 BUILD_TIME=2026-12-04T10:10:44+08:00"

version:
	@echo "version:    $(VERSION)"
	@echo "build_time: $(BUILD_TIME)"
	@echo "host:       $(HOST_OS)/$(HOST_ARCH)"

# 前端依赖：package-lock.json 变化或 node_modules 被删除时重新安装。
$(WEB_DIR)/node_modules/.package-lock.json: $(WEB_DIR)/package.json $(WEB_DIR)/package-lock.json
	cd $(WEB_DIR) && npm ci --no-audit --no-fund

web: $(WEB_DIR)/node_modules/.package-lock.json
	cd $(WEB_DIR) && \
		LACTSSL_LITE_VERSION="$(VERSION)" \
		BUILD_TIME="$(BUILD_TIME)" \
		npm run build

# 将前端产物复制进 embed 目录，并只保留 gzip 表示（与 Dockerfile 一致）。
assets: web
	rm -rf $(WEBUI_DIR)
	cp -R $(WEB_DIR)/dist $(WEBUI_DIR)
	mkdir -p $(I18N_DIR)
	rm -f $(I18N_DIR)/*.json.gz
	for file in internal/i18n/locales/*.json; do \
		gzip -9 -n -c "$$file" > "$(I18N_DIR)/$$(basename "$$file").gz"; \
	done
	$(PYTHON) scripts/fix-plugin-index.py --rebuild --quiet
	@test -f plugins/plugins.json.sha256 || { \
		echo "错误: 缺少 plugins/plugins.json.sha256，请先运行 $(PYTHON) scripts/fix-plugin-index.py --rebuild" >&2; \
		exit 1; \
	}
	@mkdir -p $(INDEX_HASH_DIR)
	cp plugins/plugins.json.sha256 $(INDEX_HASH_DIR)/plugins.json.sha256
	cd $(WEBUI_DIR) && \
		find . -type f ! -name '*.gz' | \
		while IFS= read -r file; do \
			gzip -9 -n -c "$$file" > "$$file.gz"; \
			rm -f "$$file"; \
		done

build: assets
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=1 go build \
		-trimpath -buildvcs=false -buildmode=exe \
		-tags "$(TAGS)" \
		-ldflags "$(call ldflags,$(HOST_OS)/$(HOST_ARCH)) $(HOST_LDFLAGS_EXTRA)" \
		-o $(BIN) $(CMD_PKG)

linux: assets
	@command -v $(MUSL_CC) >/dev/null 2>&1 || { \
		echo "错误: 未找到 $(MUSL_CC)，请安装 musl 工具链或通过 MUSL_CC=... 指定交叉编译器" >&2; \
		exit 1; \
	}
	@mkdir -p $(DIST_DIR)
	# musl 不通过 _GNU_SOURCE 暴露 pread64/pwrite64，需显式开启 _LARGEFILE64_SOURCE。
	CGO_ENABLED=1 GOOS=linux GOARCH=$(LINUX_ARCH) CC=$(MUSL_CC) \
		CGO_CFLAGS="-D_LARGEFILE64_SOURCE" go build \
		-trimpath -buildvcs=false -buildmode=exe \
		-tags "$(TAGS)" \
		-ldflags "$(call ldflags,linux/$(LINUX_ARCH)) -linkmode=external -extldflags '-static'" \
		-o $(LINUX_BIN) $(CMD_PKG)

windows: assets
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=1 GOOS=windows GOARCH=$(WINDOWS_ARCH) CC=$(MINGW_CC) go build \
		-trimpath -buildvcs=false -buildmode=exe \
		-tags "$(TAGS)" \
		-ldflags "$(call ldflags,windows/$(WINDOWS_ARCH)) -extldflags '-static'" \
		-o $(WINDOWS_BIN) $(CMD_PKG)

docker:
	docker build \
		--build-arg VERSION=$(VERSION) \
		--build-arg BUILD_TIME=$(BUILD_TIME) \
		-t lactssl-lite:$(VERSION) .

test:
	CGO_ENABLED=1 go test ./...

test-sdk:
	cd internal/plugin/sdk && CGO_ENABLED=1 go test ./...

plugin-index:
	go run ./tools/pluginindex check
	$(PYTHON) scripts/verify-plugin-index.py

plugin-index-fix:
	go run ./tools/pluginindex fix
	$(PYTHON) scripts/verify-plugin-index.py --write

hooks:
	$(PYTHON) scripts/install-git-hooks.py

vet:
	CGO_ENABLED=1 go vet ./...

fmt:
	gofmt -w cmd internal

fmt-check:
	@out=$$(gofmt -l cmd internal); \
	if [ -n "$$out" ]; then \
		echo "以下文件需要 gofmt:" >&2; \
		echo "$$out" >&2; \
		exit 1; \
	fi

tidy:
	go mod tidy

clean:
	rm -rf $(DIST_DIR) $(WEBUI_DIR) $(I18N_DIR) $(INDEX_HASH_DIR) $(WEB_DIR)/dist

distclean: clean
	rm -rf $(WEB_DIR)/node_modules
