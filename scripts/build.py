#!/usr/bin/env python3
"""跨平台构建 LACTSSL-Lite 发布二进制

支持在 Windows 或 Linux 上运行，可构建 Windows / Linux 二进制：
  1. 构建前端静态资源（web/dist）
  2. 复制到 internal/webui/dist 并只保留 .gz 预压缩文件
  3. 压缩 internal/i18n/locales 到 internal/i18n/dist
  4. 按 Lua 源码自动校正 plugins 索引哈希（plugins/plugins.json）
  5. 复制 plugins/plugins.json.sha256 到 internal/plugin/internal/repo/dist
  6. 使用 CGO + embed 标签编译目标平台二进制

目标平台默认为当前系统，可通过 --target 交叉构建：
  Windows：amd64 -> dist/lactssl.exe，其它架构 -> dist/lactssl-<arch>.exe
  Linux：  amd64 -> dist/lactssl，    其它架构 -> dist/lactssl-<arch>
另生成 dist/<二进制>.sha256 校验和，以及
dist/lactssl_<版本>_<目标系统>_<架构>.zip 压缩包（可用 --no-zip 关闭）。

可复用逻辑见 scripts/src/（构建时间、gzip 压缩、前端、Go 编译等），
本脚本只负责命令行参数与构建步骤编排。

用法示例：
  python scripts/build.py
  python scripts/build.py --version 1.2.3 --build-time 2026-12-04T10:10:44+08:00
  python scripts/build.py --target linux --arch amd64
  # 在 Linux 上交叉编译 Windows 版本（需要 mingw-w64）
  python scripts/build.py --target windows --arch amd64
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from src.buildtime import resolve_build_time, version_from_build_time
from src.common import REPO_ROOT, ScriptError, resolve_command, write_step
from src.frontend import needs_npm_install, npm_build, npm_install
from src.fsutil import (
    copy_file,
    create_zip,
    gzip_files,
    gzip_tree,
    replace_tree,
    reset_dir,
    write_sha256_sidecar,
)
from src.gobuild import build_binary
from src.pluginindex import read_index_hash_file
from src.pluginfix import rebuild as rebuild_plugin_index
from src.toolchain import binary_name, default_arch, find_cc, host_os


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="跨平台构建 LACTSSL-Lite 发布二进制。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        default=None,
        help="版本号。省略时按构建时间生成日期版本，形如 2026.12.04-101901。",
    )
    parser.add_argument(
        "--build-time",
        dest="build_time",
        default=None,
        help=(
            "本地构建时间，RFC3339 格式，带时区偏移"
            "（如 2026-12-04T10:10:44+08:00）或 Z。省略时取当前本地时间。"
        ),
    )
    parser.add_argument(
        "--target",
        default=None,
        choices=("windows", "linux"),
        help="目标系统，默认当前系统。",
    )
    parser.add_argument(
        "--arch",
        default=None,
        choices=("amd64", "arm64"),
        help="目标架构，默认当前系统架构。",
    )
    parser.add_argument(
        "--cc",
        default=None,
        help=(
            "C 编译器。省略时自动选择：Windows 使用 gcc/mingw-w64，"
            "Linux 使用 musl-gcc（或 gcc）。"
        ),
    )
    parser.add_argument(
        "--skip-web",
        action="store_true",
        help="跳过 npm ci / npm run build，复用现有的 web/dist。",
    )
    parser.add_argument(
        "--no-zip",
        action="store_true",
        help="只生成二进制与校验和，不打包 zip。",
    )
    parser.add_argument(
        "--skip-index-fix",
        action="store_true",
        help="跳过插件索引哈希自动校正，直接使用现有索引与哈希文件。",
    )
    return parser.parse_args(argv)


def build(args: argparse.Namespace) -> int:
    web_dir = REPO_ROOT / "web"
    web_dist = web_dir / "dist"
    webui_embed = REPO_ROOT / "internal" / "webui" / "dist"
    i18n_locales = REPO_ROOT / "internal" / "i18n" / "locales"
    i18n_embed = REPO_ROOT / "internal" / "i18n" / "dist"
    index_hash_src = REPO_ROOT / "plugins" / "plugins.json.sha256"
    index_hash_embed = (
        REPO_ROOT / "internal" / "plugin" / "internal" / "repo" / "dist"
    )
    dist_dir = REPO_ROOT / "dist"

    target = args.target or host_os()
    arch = args.arch or default_arch()

    if target == "linux" and host_os() == "windows" and not args.cc:
        raise ScriptError(
            "在 Windows 上构建 Linux 需要 Linux 交叉工具链"
            "（如 x86_64-linux-musl-gcc），请通过 --cc 指定。"
        )

    build_time = resolve_build_time(args.build_time)
    if args.version is None or not args.version.strip():
        # 版本号取 BUILD_TIME 里的本地墙上时间，不再换算成 UTC。
        version = version_from_build_time(build_time)
    else:
        version = args.version.strip()
    if not version:
        raise ScriptError("Version 不能为空。")

    bin_name = binary_name(target, arch)
    bin_path = dist_dir / bin_name
    zip_path = dist_dir / f"lactssl_{version}_{target}_{arch}.zip"

    print("LACTSSL-Lite 构建")
    print(f"  版本:     {version}")
    print(f"  构建时间: {build_time}")
    print(f"  目标:     {target}/{arch}")
    print(f"  源码目录: {REPO_ROOT}")
    print("", flush=True)

    # ------------------------------------------------------------------
    # 依赖检查
    # ------------------------------------------------------------------
    go_exe = resolve_command("go")
    cc_exe = find_cc(target, arch, args.cc or "")

    # ------------------------------------------------------------------
    # 1. 前端
    # ------------------------------------------------------------------
    if args.skip_web:
        if not web_dist.exists():
            raise ScriptError(f"已指定 --skip-web，但前端产物不存在：{web_dist}")
        write_step("跳过前端构建，复用 web/dist")
    else:
        npm_exe = resolve_command("npm")

        if needs_npm_install(web_dir):
            write_step("安装前端依赖（npm ci）")
            npm_install(npm_exe, web_dir)

        write_step("构建前端（npm run build）")
        npm_build(npm_exe, web_dir, version=version, build_time=build_time)

    # ------------------------------------------------------------------
    # 2. 嵌入资源：复制前端并只保留 gzip 表示
    # ------------------------------------------------------------------
    write_step("复制前端资源到 internal/webui/dist")
    replace_tree(web_dist, webui_embed)

    write_step("预压缩前端资源（只保留 .gz）")
    gzip_tree(webui_embed)

    write_step("压缩语言包到 internal/i18n/dist")
    reset_dir(i18n_embed)

    locale_files = sorted(i18n_locales.glob("*.json")) if i18n_locales.exists() else []
    locale_files = [path for path in locale_files if path.is_file()]
    if not locale_files:
        raise ScriptError(f"未找到语言包：{i18n_locales}/*.json")
    gzip_files(locale_files, i18n_embed)

    # ------------------------------------------------------------------
    # 3. 插件索引哈希：按 Lua 源码自动校正后再嵌入
    # ------------------------------------------------------------------
    if args.skip_index_fix:
        write_step("跳过插件索引哈希校正")
    else:
        write_step("按 Lua 源码校正插件索引哈希")
        if (
            rebuild_plugin_index(
                REPO_ROOT / "plugins" / "main",
                REPO_ROOT / "plugins" / "plugins.json",
                index_hash_src,
                quiet=True,
            )
            != 0
        ):
            raise ScriptError("插件索引哈希校正失败，请检查插件目录后重试。")

    write_step("写入插件索引哈希到 internal/plugin/internal/repo/dist")
    if not index_hash_src.is_file():
        raise ScriptError(
            "缺少 plugins/plugins.json.sha256，请先运行："
            "python scripts/fix-plugin-index.py --rebuild"
        )
    read_index_hash_file(index_hash_src)
    reset_dir(index_hash_embed)
    copy_file(index_hash_src, index_hash_embed / "plugins.json.sha256")

    # ------------------------------------------------------------------
    # 4. Go 二进制
    # ------------------------------------------------------------------
    write_step("编译 Go 二进制")
    build_binary(
        go_exe=go_exe,
        repo_root=REPO_ROOT,
        output=bin_path,
        target=target,
        arch=arch,
        cc_exe=cc_exe,
        version=version,
        build_time=build_time,
    )

    # ------------------------------------------------------------------
    # 5. 校验和与压缩包
    # ------------------------------------------------------------------
    write_step("生成 SHA256 校验和")
    hash_path = write_sha256_sidecar(bin_path, name=bin_name)

    if not args.no_zip:
        write_step("打包 zip")
        create_zip(zip_path, bin_path, arcname=bin_name)

    bin_size = round(bin_path.stat().st_size / (1024 * 1024), 2)
    print()
    print("构建完成")
    print(f"  二进制: {bin_path} ({bin_size} MB)")
    print(f"  校验和: {hash_path}")
    if not args.no_zip:
        zip_size = round(zip_path.stat().st_size / (1024 * 1024), 2)
        print(f"  压缩包: {zip_path} ({zip_size} MB)")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    try:
        return build(args)
    except ScriptError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("已取消。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
