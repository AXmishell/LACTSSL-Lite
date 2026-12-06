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
# 需要 sh、gzip、find、npm、go；Windows 原生 cmd/PowerShell 不支持这些 recipe。
# Windows 下建议在 Git Bash 中执行，例如：
#   PATH="/usr/bin:$PATH" mingw32-make build

ifeq ($(OS),Windows_NT)
SHELL := sh.exe
endif

MODULE    := lactssl
CMD_PKG   := ./cmd/server
DIST_DIR  := dist
WEB_DIR   := web
WEBUI_DIR := internal/webui/dist
I18N_DIR  := internal/i18n/dist
TAGS      := embed nomsgpack validator_novalidatefn

HOST_OS   := $(shell go env GOOS)
HOST_ARCH := $(shell go env GOARCH)
HOST_EXT  := $(if $(filter windows,$(HOST_OS)),.exe,)
BIN       := $(DIST_DIR)/lactssl$(HOST_EXT)

# 构建时间与版本号同源，取本地时间并带时区偏移（如 2026-12-06T19:25:00+08:00）；
# 版本号使用其中的本地墙上时间，格式与 scripts/version.sh 保持一致。
# 可通过 make VERSION=... BUILD_TIME=... 覆盖。
BUILD_TIME ?= $(shell sh scripts/build-time.sh)
BUILD_TIME := $(BUILD_TIME)
VERSION ?= $(shell sh scripts/version.sh "$(BUILD_TIME)")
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

.PHONY: all help build web assets linux windows docker test test-sdk plugin-gen plugin-check vet fmt fmt-check tidy clean distclean version

all: build

help:
	@echo "LACTSSL-Lite 构建目标"
	@echo ""
	@echo "  make build        构建当前平台生产二进制（含前端资源）：$(BIN)"
	@echo "  make linux        构建 Linux 静态二进制（默认 musl-gcc，amd64）"
	@echo "  make windows      构建 Windows 二进制（默认交叉工具链，amd64）"
	@echo "  make docker       构建 Docker 镜像"
	@echo "  make test         运行主模块测试"
	@echo "  make test-sdk     运行 plugins/sdk 测试"
	@echo "  make plugin-gen   重新生成插件目录、i18n 聚合与 plugins.json"
	@echo "  make plugin-check 校验插件目录元数据与 i18n 一致性"
	@echo "  make vet          运行 go vet"
	@echo "  make fmt          格式化 Go 代码"
	@echo "  make fmt-check    检查 Go 代码格式"
	@echo "  make tidy         整理 go.mod/go.sum"
	@echo "  make clean        删除构建产物（保留 node_modules）"
	@echo "  make distclean    删除构建产物与 node_modules"
	@echo "  make version      显示本次构建的版本信息"
	@echo ""
	@echo "可覆盖变量：VERSION、BUILD_TIME、LINUX_ARCH、MUSL_CC、WINDOWS_ARCH、MINGW_CC"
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

# 将前端产物复制进 embed 目录，并生成与 Dockerfile 一致的 gzip 旁路文件。
assets: web
	rm -rf $(WEBUI_DIR)
	cp -R $(WEB_DIR)/dist $(WEBUI_DIR)
	mkdir -p $(I18N_DIR)
	rm -f $(I18N_DIR)/*.json.gz
	for file in internal/i18n/locales/*.json; do \
		gzip -9 -n -c "$$file" > "$(I18N_DIR)/$$(basename "$$file").gz"; \
	done
	cd $(WEBUI_DIR) && \
		find . -type f \( -name '*.js' -o -name '*.css' -o -name '*.svg' -o -name '*.html' -o -name '*.json' -o -name '*.txt' -o -name '*.map' \) | \
		while IFS= read -r file; do \
			gzip -9 -n -c "$$file" > "$$file.gz"; \
			if [ "$$(wc -c < "$$file.gz")" -ge "$$(wc -c < "$$file")" ]; then rm -f "$$file.gz"; fi; \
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
	cd plugins/sdk && CGO_ENABLED=1 go test ./...

# 插件源码生成：catalog/data.json、i18n/locales 与 plugins.json。
plugin-gen:
	go run ./plugins/tools/plugin/cataloggen
	go run ./plugins/tools/plugin/i18ngen
	go run ./plugins/tools/plugin/pluginctl manifest

# 插件一致性检查：目录/ID/清单、生成结果与 i18n。
plugin-check:
	go run ./plugins/tools/plugin/metadatacheck
	go run ./plugins/tools/plugin/i18ncheck

vet:
	CGO_ENABLED=1 go vet ./...

fmt:
	gofmt -w cmd internal plugins/sdk plugins/tools

fmt-check:
	@out=$$(gofmt -l cmd internal plugins/sdk plugins/tools); \
	if [ -n "$$out" ]; then \
		echo "以下文件需要 gofmt:" >&2; \
		echo "$$out" >&2; \
		exit 1; \
	fi

tidy:
	go mod tidy
	cd plugins/sdk && go mod tidy

clean:
	rm -rf $(DIST_DIR) $(WEBUI_DIR) $(I18N_DIR) $(WEB_DIR)/dist

distclean: clean
	rm -rf $(WEB_DIR)/node_modules
