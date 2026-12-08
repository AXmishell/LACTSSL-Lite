#!/usr/bin/env bash
# 检查插件文件哈希：先校验 Lua 中的配套文件哈希，再校验索引中的 Lua 哈希。
set -euo pipefail
cd "$(dirname "$0")/.."
exec go run ./tools/pluginindex check "$@"
