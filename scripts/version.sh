#!/bin/sh
# 根据构建时刻生成构建版本号。
# 版本号取构建时刻所在时区的本地墙上时间，不再换算成 UTC，
# 避免本地构建的版本号与开发者看到的日期时间相差几个小时。
# 用法: sh scripts/version.sh [BUILD_TIME]
# BUILD_TIME 必须是 RFC3339 形式：YYYY-MM-DDTHH:MM:SSZ 或 YYYY-MM-DDTHH:MM:SS+08:00；
# 省略时取当前本地时间。成功时只输出一行版本号，形如 2026.12.03-101530。

set -eu

if [ "$#" -gt 0 ]; then
	build_time=$1
else
	build_time=$(sh "$(dirname "$0")/build-time.sh")
fi

fail() {
	echo "version.sh: 无效的 BUILD_TIME: $build_time（要求 YYYY-MM-DDTHH:MM:SSZ 或 YYYY-MM-DDTHH:MM:SS+08:00）" >&2
	exit 2
}

# 严格校验格式：日期时间部分 + Z 或 ±HH:MM 时区偏移。
case $build_time in
	[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z | \
		[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9][+-][0-9][0-9]:[0-9][0-9]) ;;
	*) fail ;;
esac

# 用参数展开截取各段，不依赖 GNU sed，兼容 BSD/macOS。
date_part=${build_time%%T*}
time_part=${build_time#*T}
zone=${time_part#*:}
zone=${zone#*:}
zone=${zone#??}
case $zone in
	Z) ;;
	*)
		zone_hour=${zone#?}
		zone_hour=${zone_hour%:*}
		zone_minute=${zone##*:}
		case $zone_hour in [01][0-9]|2[0-3]) ;; *) fail ;; esac
		case $zone_minute in [0-5][0-9]) ;; *) fail ;; esac
		;;
esac
case $time_part in
	*Z) time_part=${time_part%Z} ;;
	*) time_part=${time_part%[+-][0-9][0-9]:[0-9][0-9]} ;;
esac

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
