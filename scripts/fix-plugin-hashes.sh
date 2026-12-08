#!/usr/bin/env bash
# 校正插件文件哈希：先写回 Lua 配套哈希，再更新索引中的 Lua 哈希。
set -euo pipefail
cd "$(dirname "$0")/.."
exec go run ./tools/pluginindex fix "$@"
