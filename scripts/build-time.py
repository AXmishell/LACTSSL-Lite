#!/usr/bin/env python3
"""输出当前构建时刻的 RFC3339 本地时间（含时区偏移）。

供 Makefile / Dockerfile 使用，例如 2026-12-06T19:25:00+08:00。
版本号（scripts/version.py）取该时间里的本地墙上时间，因此两者始终一致。
"""

from __future__ import annotations

import sys
from datetime import datetime


def main() -> int:
    now = datetime.now().astimezone()
    # 无法取得时区偏移时回退为 UTC 的 Z 形式。
    if now.utcoffset() is None:
        print(now.strftime("%Y-%m-%dT%H:%M:%SZ"))
    else:
        print(now.isoformat(timespec="seconds"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
