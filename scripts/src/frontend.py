"""前端（web/）依赖安装与构建。"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from .common import invoke_native

NPM_INSTALL_ARGS = ("ci", "--no-audit", "--no-fund")

# package.json / package-lock.json 比安装戳记新时需要重新安装依赖。
PACKAGE_FILES = ("package.json", "package-lock.json")


def npm_stamp(web_dir: Path) -> Path:
    """npm ci 成功后写入的依赖戳记文件。"""
    return web_dir / "node_modules" / ".package-lock.json"


def needs_npm_install(web_dir: Path) -> bool:
    """依赖缺失或 package 文件更新时返回 True。"""
    stamp = npm_stamp(web_dir)
    if not stamp.exists():
        return True
    stamp_time = stamp.stat().st_mtime_ns
    for name in PACKAGE_FILES:
        package_file = web_dir / name
        if package_file.exists() and package_file.stat().st_mtime_ns > stamp_time:
            return True
    return False


def npm_install(npm_exe: str, web_dir: Path) -> None:
    invoke_native([npm_exe, *NPM_INSTALL_ARGS], web_dir)


def npm_build(
    npm_exe: str,
    web_dir: Path,
    version: Optional[str] = None,
    build_time: Optional[str] = None,
) -> None:
    """执行 npm run build（含 vue-tsc 类型检查），按需注入版本信息。"""
    env = None
    if version is not None or build_time is not None:
        env = os.environ.copy()
        if version is not None:
            env["LACTSSL_LITE_VERSION"] = version
        if build_time is not None:
            env["BUILD_TIME"] = build_time
    invoke_native([npm_exe, "run", "build"], web_dir, env)
