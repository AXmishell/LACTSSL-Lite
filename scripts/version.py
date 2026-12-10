#!/usr/bin/env python3
"""根据构建时刻生成构建版本号。

版本号取构建时刻所在时区的本地墙上时间，不再换算成 UTC，
避免本地构建的版本号与开发者看到的日期时间相差几个小时。

用法: python scripts/version.py [BUILD_TIME]

BUILD_TIME 必须是 RFC3339 形式：YYYY-MM-DDTHH:MM:SSZ 或
YYYY-MM-DDTHH:MM:SS+08:00；省略时取当前本地时间。
成功时只输出一行版本号，形如 2026.12.03-101530。
"""

from __future__ import annotations

import re
import sys
from datetime import datetime
from typing import Optional

BUILD_TIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$"
)


def fail(build_time: str) -> int:
    print(
        "version.py: 无效的 BUILD_TIME: "
        f"{build_time}"
        "（要求 YYYY-MM-DDTHH:MM:SSZ 或 YYYY-MM-DDTHH:MM:SS+08:00）",
        file=sys.stderr,
    )
    return 2


def local_build_time() -> str:
    now = datetime.now().astimezone()
    if now.utcoffset() is None:
        return now.strftime("%Y-%m-%dT%H:%M:%SZ")
    return now.isoformat(timespec="seconds")


def main(argv: Optional[list[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    build_time = args[0] if args else local_build_time()

    # 严格校验格式：日期时间部分 + Z 或 ±HH:MM 时区偏移。
    if not BUILD_TIME_RE.match(build_time):
        return fail(build_time)

    try:
        wall_clock = datetime.strptime(build_time[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return fail(build_time)

    zone = build_time[19:]
    if zone != "Z":
        zone_hour = int(zone[1:3])
        zone_minute = int(zone[4:6])
        if zone_hour > 23 or zone_minute > 59:
            return fail(build_time)

    # 校验各字段取值范围，避免把明显错误的日期写进版本号。
    print(wall_clock.strftime("%Y.%m.%d-%H%M%S"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
