#!/usr/bin/env python3
"""根据构建时刻生成构建版本号。

版本号取构建时刻所在时区的本地墙上时间，不再换算成 UTC，
避免本地构建的版本号与开发者看到的日期时间相差几个小时。

解析与格式化逻辑位于 scripts/src/buildtime.py。

用法: python scripts/version.py [BUILD_TIME]

BUILD_TIME 必须是 RFC3339 形式：YYYY-MM-DDTHH:MM:SSZ 或
YYYY-MM-DDTHH:MM:SS+08:00；省略时取当前本地时间。
成功时只输出一行版本号，形如 2026.12.03-101530。
"""

from __future__ import annotations

import sys
from typing import Optional

from src.buildtime import format_date_version, local_build_time, parse_build_time


def fail(build_time: str) -> int:
    print(
        "version.py: 无效的 BUILD_TIME: "
        f"{build_time}"
        "（要求 YYYY-MM-DDTHH:MM:SSZ 或 YYYY-MM-DDTHH:MM:SS+08:00）",
        file=sys.stderr,
    )
    return 2


def main(argv: Optional[list[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    build_time = args[0] if args else local_build_time()

    wall_clock = parse_build_time(build_time)
    if wall_clock is None:
        return fail(build_time)

    print(format_date_version(wall_clock))
    return 0


if __name__ == "__main__":
    sys.exit(main())
