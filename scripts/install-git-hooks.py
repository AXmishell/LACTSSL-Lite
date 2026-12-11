#!/usr/bin/env python3
"""启用仓库自带的 Git 钩子目录 `.githooks`。

预提交钩子只在暂存区包含 `plugins/` 变更时运行
`python scripts/fix-plugin-index.py --rebuild --quiet`，随后把更新后的
`plugins/plugins.json` 与 `plugins/plugins.json.sha256` 重新暂存。

用法：
    python scripts/install-git-hooks.py
    python scripts/install-git-hooks.py --uninstall
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from src.common import (
    REPO_ROOT,
    ScriptError,
    invoke_native,
    resolve_command,
    run_capture,
)

HOOKS_NAME = ".githooks"
HOOKS_DIR = REPO_ROOT / HOOKS_NAME


def uninstall(git_exe: str) -> int:
    completed = run_capture(
        [git_exe, "config", "--unset", "core.hooksPath"], REPO_ROOT
    )
    if completed.returncode not in (0, 5):
        message = (completed.stdout + completed.stderr).strip()
        raise ScriptError(f"移除 core.hooksPath 失败：{message}")
    print("已移除 core.hooksPath 配置（Git 恢复默认钩子目录）")
    return 0


def install(git_exe: str) -> int:
    if not HOOKS_DIR.is_dir():
        raise ScriptError(f"缺少钩子目录：{HOOKS_DIR}")
    hook = HOOKS_DIR / "pre-commit"
    if not hook.is_file():
        raise ScriptError(f"缺少预提交钩子：{hook}")

    invoke_native([git_exe, "config", "core.hooksPath", HOOKS_NAME], REPO_ROOT)
    try:
        os.chmod(hook, 0o755)
    except OSError as exc:
        print(f"警告: 无法设置可执行权限 {hook}: {exc}", file=sys.stderr)

    print(f"已启用 Git 钩子目录: {HOOKS_DIR}")
    print("暂存 plugins/ 变更时，预提交钩子会自动重建索引哈希并重新暂存。")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="启用仓库自带的 Git 钩子。")
    parser.add_argument(
        "--uninstall", action="store_true", help="移除 core.hooksPath 配置。"
    )
    args = parser.parse_args(argv)
    try:
        git_exe = resolve_command("git")
        return uninstall(git_exe) if args.uninstall else install(git_exe)
    except ScriptError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
