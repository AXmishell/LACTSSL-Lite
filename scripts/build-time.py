#!/usr/bin/env python3
"""输出当前构建时刻的 RFC3339 本地时间（含时区偏移）。

供 Makefile / Dockerfile 使用，例如 2026-12-06T19:25:00+08:00。
版本号（scripts/version.py）取该时间里的本地墙上时间，因此两者始终一致。

实现位于 scripts/src/buildtime.py。
"""

from __future__ import annotations

import sys

from src.buildtime import local_build_time


def main() -> int:
    print(local_build_time())
    return 0


if __name__ == "__main__":
    sys.exit(main())
