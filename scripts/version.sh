#!/bin/sh
# 根据 UTC 构建时刻生成构建版本号。
# 用法: sh scripts/version.sh [BUILD_TIME]
# BUILD_TIME 必须是 RFC3339 UTC 形式 YYYY-MM-DDTHH:MM:SSZ；
# 省略时取当前 UTC 时间。成功时只输出一行版本号，形如 2026.12.03-101530。

set -eu

if [ "$#" -gt 0 ]; then
	build_time=$1
else
	build_time=$(date -u +%Y-%m-%dT%H:%M:%SZ)
fi

fail() {
	echo "version.sh: 无效的 BUILD_TIME: $build_time（要求 YYYY-MM-DDTHH:MM:SSZ）" >&2
	exit 2
}

# 严格校验格式：长度、分隔符与数字位缺一不可。
case $build_time in
	[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z) ;;
	*) fail ;;
esac

# 用参数展开截取各段，不依赖 GNU sed，兼容 BSD/macOS。
date_part=${build_time%%T*}
time_part=${build_time#*T}
time_part=${time_part%Z}

year=${date_part%%-*}
rest=${date_part#*-}
month=${rest%%-*}
day=${rest#*-}
hour=${time_part%%:*}
rest=${time_part#*:}
minute=${rest%%:*}
second=${rest#*:}

# 校验各字段取值范围，避免把明显错误的日期写进版本号。
case $month in 0[1-9]|1[0-2]) ;; *) fail ;; esac
case $day in 0[1-9]|[12][0-9]|3[01]) ;; *) fail ;; esac
case $hour in [01][0-9]|2[0-3]) ;; *) fail ;; esac
case $minute in [0-5][0-9]) ;; *) fail ;; esac
case $second in [0-5][0-9]) ;; *) fail ;; esac

printf '%s.%s.%s-%s%s%s\n' "$year" "$month" "$day" "$hour" "$minute" "$second"
