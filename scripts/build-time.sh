#!/bin/sh
# 输出当前构建时刻的 RFC3339 本地时间（含时区偏移），供 Makefile / Dockerfile 使用。
# 例如 2026-12-06T19:25:00+08:00；无法取得时区偏移时回退为 UTC 的 Z 形式。
# 版本号（scripts/version.sh）取该时间里的本地墙上时间，因此两者始终一致。

set -eu

stamp=$(date +%Y-%m-%dT%H:%M:%S)
offset=$(date +%z)
if [ -z "$offset" ]; then
	printf '%sZ\n' "$stamp"
	exit 0
fi

# date +%z 输出 +0800，插入冒号得到 RFC3339 的 +08:00。
printf '%s%s:%s\n' "$stamp" "${offset%??}" "${offset#???}"
