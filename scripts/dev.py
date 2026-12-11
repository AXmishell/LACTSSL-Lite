#!/usr/bin/env python3
"""开发用一键脚本：先构建，再用 config.yaml 启动。

等效于在仓库根目录执行：
  python scripts/build.py
  dist/lactssl.exe -config config.yaml

用法（在仓库根目录或任意目录执行均可）：
  python scripts/dev.py
"""

from __future__ import annotations

import subprocess
import sys

from src.common import REPO_ROOT
from src.toolchain import binary_name, default_arch, host_os


def main() -> int:
    # 1. 构建（等于 python scripts/build.py）
    build_cmd = [sys.executable, str(REPO_ROOT / "scripts" / "build.py")]
    try:
        completed = subprocess.run(build_cmd, cwd=str(REPO_ROOT))
    except OSError as exc:
        print(f"错误: 无法执行构建脚本：{exc}", file=sys.stderr)
        return 1
    if completed.returncode != 0:
        print(f"错误: 构建失败（退出码 {completed.returncode}）", file=sys.stderr)
        return completed.returncode

    # 2. 启动二进制（等于 dist/lactssl.exe -config config.yaml）
    bin_path = REPO_ROOT / "dist" / binary_name(host_os(), default_arch())
    if not bin_path.is_file():
        print(f"错误: 未找到构建产物：{bin_path}", file=sys.stderr)
        return 1

    run_cmd = [str(bin_path), "-config", "config.yaml"]
    try:
        completed = subprocess.run(run_cmd, cwd=str(REPO_ROOT))
    except OSError as exc:
        print(f"错误: 无法启动程序：{exc}", file=sys.stderr)
        return 1
    return completed.returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        # Ctrl+C 交给子进程处理，这里只需安静退出。
        sys.exit(130)
