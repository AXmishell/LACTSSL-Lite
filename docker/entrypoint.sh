#!/bin/sh
# LACTSSL-Lite 容器入口。
#
# 以 root 启动时（默认）先把数据与配置目录交给 PUID/PGID，
# 再用 su-exec 降权运行，避免主进程长期拥有 root 权限；
# 以非 root 启动时直接运行，目录权限由调用方保证。

set -eu

PUID="${PUID:-1000}"
PGID="${PGID:-1000}"

case "$PUID" in
	''|*[!0-9]*)
		echo "lactssl: PUID 必须是数字: $PUID" >&2
		exit 1
		;;
esac
case "$PGID" in
	''|*[!0-9]*)
		echo "lactssl: PGID 必须是数字: $PGID" >&2
		exit 1
		;;
esac

if [ "$(id -u)" = "0" ]; then
	mkdir -p /app/data /app/config
	# 兼容 bind mount：宿主机目录可能属于其他 UID。
	chown -R "$PUID:$PGID" /app/data /app/config 2>/dev/null || true
	exec su-exec "$PUID:$PGID" /app/lactssl "$@"
fi

exec /app/lactssl "$@"
