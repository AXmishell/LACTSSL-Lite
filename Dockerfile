# LACTSSL-Lite 生产镜像。
#
# 构建流程：
#   version：统一计算版本号与构建时间
#   web：构建 Vue 前端（web/dist）
#   build：把前端产物、预压缩语言包嵌入静态链接的 Go 二进制
#   运行镜像：仅保留二进制、CA 证书、时区数据与入口脚本
#
# 构建：
#   docker build -t lactssl-lite .
#   make docker                 # 自动注入 VERSION / BUILD_TIME
#
# 运行：
#   docker run -d --name lactssl --restart unless-stopped -p 8080:8080 \
#     -v "$PWD/data:/app/data" -v "$PWD/config:/app/config" \
#     -e TZ="Asia/Shanghai" \
#     -e PUID="$(id -u)" -e PGID="$(id -g)" \
#     lactssl-lite

ARG NODE_IMAGE=node:24-alpine
ARG GO_IMAGE=golang:1.27.4-alpine
ARG RUNTIME_IMAGE=alpine:3.22

# 统一计算版本号：优先使用调用方传入的 VERSION / BUILD_TIME，
# 否则用当前本地时间（带时区偏移）按 scripts/version.py 的格式生成。
# 注意：直接 docker build 时容器内默认是 UTC；make docker 会传入宿主机的本地 BUILD_TIME。
FROM ${RUNTIME_IMAGE} AS version
ARG VERSION=
ARG BUILD_TIME=
WORKDIR /version
RUN apk add --no-cache python3
COPY scripts/version.py scripts/build-time.py ./
COPY scripts/src ./src/
RUN set -eu; \
    build_time="${BUILD_TIME:-$(python3 build-time.py)}"; \
    version="${VERSION:-$(python3 version.py "$build_time")}"; \
    printf '%s' "$version" > version; \
    printf '%s' "$build_time" > build_time

# 前端静态资源。
FROM ${NODE_IMAGE} AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json web/.npmrc ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
COPY --from=version /version/version /version/build_time /tmp/
RUN LACTSSL_LITE_VERSION="$(cat /tmp/version)" \
    BUILD_TIME="$(cat /tmp/build_time)" \
    npm run build

# Go 二进制：CGO 静态链接 SQLCipher，并把前端与压缩语言包嵌入二进制。
FROM ${GO_IMAGE} AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
RUN apk add --no-cache build-base gzip
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./internal/webui/dist
COPY --from=version /version/version /version/build_time /tmp/

# 与 Makefile 的 assets 目标保持一致：
#   - 语言包压缩为 internal/i18n/dist/<locale>.json.gz
#   - 插件索引哈希复制到 internal/plugin/internal/repo/dist 供 embed 使用
#   - 前端资源只保留 gzip 表示（internal/webui/dist 下只有 <name>.gz）
# gzip -n 不写入时间戳，保证同一份源码构建结果可复现。
RUN set -eu; \
    mkdir -p internal/i18n/dist internal/plugin/internal/repo/dist; \
    for file in internal/i18n/locales/*.json; do \
        gzip -9 -n -c "$file" > "internal/i18n/dist/$(basename "$file").gz"; \
    done; \
    cp plugins/plugins.json.sha256 internal/plugin/internal/repo/dist/plugins.json.sha256; \
    cd internal/webui/dist; \
    find . -type f ! -name '*.gz' | while IFS= read -r file; do \
        gzip -9 -n -c "$file" > "$file.gz"; \
        rm -f "$file"; \
    done

# musl 不通过 _GNU_SOURCE 暴露 pread64/pwrite64，需显式开启 _LARGEFILE64_SOURCE。
RUN set -eu; \
    version="$(cat /tmp/version)"; \
    build_time="$(cat /tmp/build_time)"; \
    target_os="${TARGETOS:-$(go env GOOS)}"; \
    target_arch="${TARGETARCH:-$(go env GOARCH)}"; \
    CGO_ENABLED=1 GOOS="$target_os" GOARCH="$target_arch" \
        CGO_CFLAGS="-D_LARGEFILE64_SOURCE" go build \
        -trimpath -buildvcs=false -buildmode=exe \
        -tags "embed nomsgpack validator_novalidatefn" \
        -ldflags "-s -w -X 'lactssl/internal/api.Version=${version}' -X 'lactssl/internal/api.BuildTime=${build_time}' -X 'lactssl/internal/api.BuildArch=${target_os}/${target_arch}' -linkmode=external -extldflags '-static'" \
        -o /out/lactssl ./cmd

# 运行镜像。
FROM ${RUNTIME_IMAGE}
RUN apk add --no-cache ca-certificates tzdata su-exec \
    && addgroup -S -g 1000 lactssl \
    && adduser -S -D -H -u 1000 -G lactssl -h /app lactssl \
    && mkdir -p /app/data /app/config \
    && chown -R lactssl:lactssl /app
WORKDIR /app
COPY --from=build --chown=lactssl:lactssl /out/lactssl /app/lactssl
COPY docker/entrypoint.sh /usr/local/bin/lactssl-entrypoint
RUN chmod 0755 /usr/local/bin/lactssl-entrypoint

# 入口脚本在 root 下启动时按 PUID/PGID 调整数据目录权限并降权运行；
# 以其他用户启动时直接执行二进制。
EXPOSE 8080
VOLUME ["/app/data", "/app/config"]
ENTRYPOINT ["/usr/local/bin/lactssl-entrypoint"]
CMD ["-config", "/app/config/config.yaml"]
