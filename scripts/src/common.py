"""脚本共享基础设施：仓库路径、命令查找与子进程执行。"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Dict, Iterable, List, Optional

# scripts/src/common.py -> scripts/src -> scripts -> 仓库根目录
REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"


class ScriptError(RuntimeError):
    """脚本执行中的可预期错误，入口脚本会统一打印为“错误: ...”。"""


def write_step(message: str) -> None:
    """输出一个构建/检查步骤标题。"""
    print(f"==> {message}", flush=True)


def resolve_command(name: str) -> str:
    """查找可执行文件，找不到时抛出错误。"""
    found = shutil.which(name)
    if not found:
        raise ScriptError(f"未找到 {name}，请先安装并加入 PATH。")
    return found


def find_command(candidates: Iterable[str]) -> Optional[str]:
    """返回第一个可用的可执行文件，找不到时返回 None。"""
    for candidate in candidates:
        found = shutil.which(candidate)
        if found:
            return found
    return None


def invoke_native(
    argv: List[str], working_directory: Path, env: Optional[Dict[str, str]] = None
) -> None:
    """在指定目录（可选指定环境变量）执行命令，失败时抛出错误。"""
    display = subprocess.list2cmdline(argv)
    try:
        completed = subprocess.run(argv, cwd=str(working_directory), env=env)
    except OSError as exc:
        raise ScriptError(f"命令执行失败：{display}（{exc}）") from exc
    if completed.returncode != 0:
        raise ScriptError(f"命令失败（退出码 {completed.returncode}）：{display}")


def run_capture(
    argv: List[str], working_directory: Optional[Path] = None
) -> subprocess.CompletedProcess:
    """执行命令并捕获 UTF-8 输出；命令本身能否运行决定是否抛错。"""
    try:
        return subprocess.run(
            argv,
            cwd=str(working_directory) if working_directory else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        raise ScriptError(
            f"命令执行失败：{subprocess.list2cmdline(argv)}（{exc}）"
        ) from exc
