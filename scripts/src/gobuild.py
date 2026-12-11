"""Go 二进制构建：ldflags、CGO 环境变量与 go build 调用。"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict

from .common import invoke_native

MODULE = "lactssl"
CMD_PACKAGE = "./cmd"
TAGS = "embed nomsgpack validator_novalidatefn"


def go_ldflags(version: str, build_time: str, build_arch: str) -> str:
    """注入版本信息，并按目标平台选择静态链接参数。"""
    ld_flags = (
        f"-s -w -X '{MODULE}/internal/api.Version={version}' "
        f"-X '{MODULE}/internal/api.BuildTime={build_time}' "
        f"-X '{MODULE}/internal/api.BuildArch={build_arch}' "
    )
    if build_arch.startswith("windows/"):
        # Windows 静态链接 C 部分，避免依赖 MinGW 运行库。
        ld_flags += "-extldflags '-static'"
    else:
        # 与 Makefile 的 linux 目标一致：外部链接并静态链接 musl/glibc。
        ld_flags += "-linkmode=external -extldflags '-static'"
    return ld_flags


def go_env(target: str, arch: str, cc_exe: str) -> Dict[str, str]:
    """构造 CGO 交叉编译环境变量。"""
    env = os.environ.copy()
    env["CGO_ENABLED"] = "1"
    env["GOOS"] = target
    env["GOARCH"] = arch
    env["CC"] = cc_exe
    if target == "linux":
        # musl 不通过 _GNU_SOURCE 暴露 pread64/pwrite64，需显式开启 _LARGEFILE64_SOURCE。
        env["CGO_CFLAGS"] = "-D_LARGEFILE64_SOURCE"
    else:
        # musl 相关宏仅用于 Linux，构建 Windows 时显式清除，避免继承外部环境。
        env.pop("CGO_CFLAGS", None)
    return env


def build_binary(
    go_exe: str,
    repo_root: Path,
    output: Path,
    target: str,
    arch: str,
    cc_exe: str,
    version: str,
    build_time: str,
) -> None:
    """编译目标平台的静态二进制。"""
    output.parent.mkdir(parents=True, exist_ok=True)
    argv = [
        go_exe,
        "build",
        "-trimpath",
        "-buildvcs=false",
        "-buildmode=exe",
        "-tags",
        TAGS,
        "-ldflags",
        go_ldflags(version, build_time, f"{target}/{arch}"),
        "-o",
        str(output),
        CMD_PACKAGE,
    ]
    invoke_native(argv, repo_root, go_env(target, arch, cc_exe))
