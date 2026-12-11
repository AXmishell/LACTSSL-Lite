"""目标平台、架构与 C 工具链探测。"""

from __future__ import annotations

import os
import platform
from typing import List

from .common import ScriptError, find_command, resolve_command

# Unix 架构名到 Go 架构名的映射。
ARCH_ALIASES = {
    "amd64": "amd64",
    "x86_64": "amd64",
    "x64": "amd64",
    "arm64": "arm64",
    "aarch64": "arm64",
}


def host_os() -> str:
    system = platform.system().lower()
    if system == "windows":
        return "windows"
    if system == "linux":
        return "linux"
    raise ScriptError(
        f"当前系统 {platform.system() or '未知'} 暂不支持，请使用 --target windows|linux 指定目标。"
    )


def default_arch() -> str:
    machine = platform.machine().lower()
    arch = ARCH_ALIASES.get(machine)
    if not arch:
        raise ScriptError(
            f"无法识别当前架构 {machine or '未知'}，请通过 --arch amd64|arm64 指定。"
        )
    return arch


def cc_candidates(target: str, arch: str) -> List[str]:
    """按目标平台与架构给出候选 C 编译器（按优先级）。"""
    if target == "windows":
        if arch == "arm64":
            return ["aarch64-w64-mingw32-gcc"]
        # Windows 本机构建用 gcc；在 Linux 上交叉编译用 mingw-w64。
        if host_os() == "windows":
            return ["gcc", "x86_64-w64-mingw32-gcc"]
        return ["x86_64-w64-mingw32-gcc"]

    if arch == "arm64":
        return ["aarch64-linux-musl-gcc", "aarch64-linux-gnu-gcc"]
    return ["musl-gcc", "gcc"]


def find_cc(target: str, arch: str, explicit: str = "") -> str:
    """选择 C 编译器：显式指定优先，否则自动探测。"""
    if explicit:
        return resolve_command(explicit)

    candidates = cc_candidates(target, arch)
    found = find_command(candidates)
    if found:
        return found

    hint = (
        "请安装 mingw-w64，或通过 --cc 指定。"
        if target == "windows"
        else "请安装 musl 工具链或 gcc，或通过 --cc 指定。"
    )
    raise ScriptError(
        "未找到 C 编译器（尝试过：" + ", ".join(candidates) + "）。" + hint
    )


def detect_cc() -> str:
    """CGO / SQLCipher 需要 C 编译器：优先使用外部 CC，其次自动探测。"""
    env_cc = os.environ.get("CC", "").strip()
    if env_cc:
        candidates = [env_cc]
    elif os.name == "nt":
        candidates = ["gcc", "x86_64-w64-mingw32-gcc"]
    else:
        candidates = ["cc", "gcc"]

    found = find_command(candidates)
    if found:
        return found
    raise ScriptError(
        "未找到 C 编译器（尝试过："
        + ", ".join(candidates)
        + "）。请安装 C 工具链，或通过环境变量 CC 指定。"
    )


def binary_name(target: str, arch: str) -> str:
    """默认产出文件名：amd64 不带架构后缀，其余带 -<arch>。"""
    suffix = ".exe" if target == "windows" else ""
    if arch == "amd64":
        return f"lactssl{suffix}"
    return f"lactssl-{arch}{suffix}"
