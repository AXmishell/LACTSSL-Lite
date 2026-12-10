#!/usr/bin/env python3
"""跨平台构建 LACTSSL-Lite 发布二进制

支持在 Windows 或 Linux 上运行，可构建 Windows / Linux 二进制：
  1. 构建前端静态资源（web/dist）
  2. 复制到 internal/webui/dist 并只保留 .gz 预压缩文件
  3. 压缩 internal/i18n/locales 到 internal/i18n/dist
  4. 复制 plugins/plugins.json.sha256 到 internal/plugin/internal/repo/dist
  5. 使用 CGO + embed 标签编译目标平台二进制

目标平台默认为当前系统，可通过 --target 交叉构建：
  Windows：amd64 -> dist/lactssl.exe，其它架构 -> dist/lactssl-<arch>.exe
  Linux：  amd64 -> dist/lactssl，    其它架构 -> dist/lactssl-<arch>
另生成 dist/<二进制>.sha256 校验和，以及
dist/lactssl_<版本>_<目标系统>_<架构>.zip 压缩包（可用 --no-zip 关闭）。

用法示例：
  python scripts/build.py
  python scripts/build.py --version 1.2.3 --build-time 2026-12-04T10:10:44+08:00
  python scripts/build.py --target linux --arch amd64
  # 在 Linux 上交叉编译 Windows 版本（需要 mingw-w64）
  python scripts/build.py --target windows --arch amd64
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional

BUILD_TIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$"
)

TAGS = "embed nomsgpack validator_novalidatefn"

# Unix 架构名到 Go 架构名的映射。
ARCH_ALIASES = {
    "amd64": "amd64",
    "x86_64": "amd64",
    "x64": "amd64",
    "arm64": "arm64",
    "aarch64": "arm64",
}


class BuildError(RuntimeError):
    """构建过程中的可预期错误。"""


def write_step(message: str) -> None:
    print(f"==> {message}", flush=True)


def host_os() -> str:
    system = platform.system().lower()
    if system == "windows":
        return "windows"
    if system == "linux":
        return "linux"
    raise BuildError(
        f"当前系统 {platform.system() or '未知'} 暂不支持，请使用 --target windows|linux 指定目标。"
    )


def default_arch() -> str:
    machine = platform.machine().lower()
    arch = ARCH_ALIASES.get(machine)
    if not arch:
        raise BuildError(f"无法识别当前架构 {machine or '未知'}，请通过 --arch amd64|arm64 指定。")
    return arch


def resolve_command(name: str) -> str:
    """查找可执行文件，找不到时抛出错误。"""
    found = shutil.which(name)
    if not found:
        raise BuildError(f"未找到 {name}，请先安装并加入 PATH。")
    return found


def find_command(candidates: Iterable[str]) -> Optional[str]:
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
        raise BuildError(f"命令执行失败：{display}（{exc}）") from exc
    if completed.returncode != 0:
        raise BuildError(f"命令失败（退出码 {completed.returncode}）：{display}")


def resolve_build_time(value: Optional[str]) -> str:
    if not value or not value.strip():
        return datetime.now().astimezone().isoformat(timespec="seconds")

    value = value.strip()
    # 只接受带时区的 RFC3339 形式，避免版本号把本地时间误当成 UTC。
    if not BUILD_TIME_RE.match(value):
        raise BuildError(
            f"无效的 BuildTime：{value}"
            "（要求 YYYY-MM-DDTHH:MM:SSZ 或 YYYY-MM-DDTHH:MM:SS+08:00）"
        )

    try:
        datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError as exc:
        raise BuildError(f"无效的 BuildTime：{value}（日期时间超出有效范围）") from exc

    zone = value[19:]
    if zone != "Z":
        zone_hour = int(zone[1:3])
        zone_minute = int(zone[4:6])
        if zone_hour > 23 or zone_minute > 59:
            raise BuildError(f"无效的 BuildTime：{value}（时区偏移超出有效范围）")
    return value


def format_date_version(wall_clock: datetime) -> str:
    return wall_clock.strftime("%Y.%m.%d-%H%M%S")


def compress_gzip_file(source: Path, destination: Path) -> None:
    """写入 gzip 文件，mtime 固定为 0 以获得可复现结果。"""
    with source.open("rb") as f_in, destination.open("wb") as f_out:
        with gzip.GzipFile(
            filename="", mode="wb", fileobj=f_out, compresslevel=9, mtime=0
        ) as gz:
            shutil.copyfileobj(f_in, gz)


def iter_files(root: Path) -> Iterable[Path]:
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            yield Path(dirpath) / filename


def needs_npm_install(web_dir: Path, stamp: Path) -> bool:
    if not stamp.exists():
        return True
    stamp_time = stamp.stat().st_mtime_ns
    for name in ("package.json", "package-lock.json"):
        package_file = web_dir / name
        if package_file.exists() and package_file.stat().st_mtime_ns > stamp_time:
            return True
    return False


def cc_candidates(target: str, arch: str) -> List[str]:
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


def binary_name(target: str, arch: str) -> str:
    suffix = ".exe" if target == "windows" else ""
    if arch == "amd64":
        return f"lactssl{suffix}"
    return f"lactssl-{arch}{suffix}"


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
    return parser.parse_args(argv)


def build(args: argparse.Namespace) -> int:
    repo_root = Path(__file__).resolve().parent.parent

    web_dir = repo_root / "web"
    web_dist = web_dir / "dist"
    webui_embed = repo_root / "internal" / "webui" / "dist"
    i18n_locales = repo_root / "internal" / "i18n" / "locales"
    i18n_embed = repo_root / "internal" / "i18n" / "dist"
    index_hash_src = repo_root / "plugins" / "plugins.json.sha256"
    index_hash_embed = (
        repo_root / "internal" / "plugin" / "internal" / "repo" / "dist"
    )
    dist_dir = repo_root / "dist"

    target = args.target or host_os()
    arch = args.arch or default_arch()

    if target == "linux" and host_os() == "windows" and not args.cc:
        raise BuildError(
            "在 Windows 上构建 Linux 需要 Linux 交叉工具链"
            "（如 x86_64-linux-musl-gcc），请通过 --cc 指定。"
        )

    build_time = resolve_build_time(args.build_time)
    if args.version is None or not args.version.strip():
        # 版本号取 BUILD_TIME 里的本地墙上时间，不再换算成 UTC。
        version = format_date_version(
            datetime.strptime(build_time[:19], "%Y-%m-%dT%H:%M:%S")
        )
    else:
        version = args.version.strip()
    if not version:
        raise BuildError("Version 不能为空。")

    bin_name = binary_name(target, arch)
    bin_path = dist_dir / bin_name
    zip_path = dist_dir / f"lactssl_{version}_{target}_{arch}.zip"

    print("LACTSSL-Lite 构建")
    print(f"  版本:     {version}")
    print(f"  构建时间: {build_time}")
    print(f"  目标:     {target}/{arch}")
    print(f"  源码目录: {repo_root}")
    print("", flush=True)

    # ------------------------------------------------------------------
    # 依赖检查
    # ------------------------------------------------------------------
    go_exe = resolve_command("go")

    if args.cc:
        cc_exe = resolve_command(args.cc)
    else:
        candidates = cc_candidates(target, arch)
        cc_exe = find_command(candidates)
        if not cc_exe:
            hint = (
                "请安装 mingw-w64，或通过 --cc 指定。"
                if target == "windows"
                else "请安装 musl 工具链或 gcc，或通过 --cc 指定。"
            )
            raise BuildError(
                "未找到 C 编译器（尝试过：" + ", ".join(candidates) + "）。" + hint
            )

    # ------------------------------------------------------------------
    # 1. 前端
    # ------------------------------------------------------------------
    if args.skip_web:
        if not web_dist.exists():
            raise BuildError(f"已指定 --skip-web，但前端产物不存在：{web_dist}")
        write_step("跳过前端构建，复用 web/dist")
    else:
        npm_exe = resolve_command("npm")

        npm_stamp = web_dir / "node_modules" / ".package-lock.json"
        if needs_npm_install(web_dir, npm_stamp):
            write_step("安装前端依赖（npm ci）")
            invoke_native([npm_exe, "ci", "--no-audit", "--no-fund"], web_dir)

        write_step("构建前端（npm run build）")
        env = os.environ.copy()
        env["LACTSSL_LITE_VERSION"] = version
        env["BUILD_TIME"] = build_time
        invoke_native([npm_exe, "run", "build"], web_dir, env)

    # ------------------------------------------------------------------
    # 2. 嵌入资源：复制前端并只保留 gzip 表示
    # ------------------------------------------------------------------
    write_step("复制前端资源到 internal/webui/dist")
    if webui_embed.exists():
        shutil.rmtree(webui_embed)
    shutil.copytree(web_dist, webui_embed)

    write_step("预压缩前端资源（只保留 .gz）")
    for file in sorted(iter_files(webui_embed)):
        gz_path = file.with_name(file.name + ".gz")
        compress_gzip_file(file, gz_path)
        # 只保留压缩表示，原始文件删除；客户端不接受 gzip 时服务端流式解压。
        file.unlink()

    write_step("压缩语言包到 internal/i18n/dist")
    if i18n_embed.exists():
        shutil.rmtree(i18n_embed)
    i18n_embed.mkdir(parents=True, exist_ok=True)

    locale_files = sorted(i18n_locales.glob("*.json")) if i18n_locales.exists() else []
    locale_files = [path for path in locale_files if path.is_file()]
    if not locale_files:
        raise BuildError(f"未找到语言包：{i18n_locales}/*.json")
    for file in locale_files:
        compress_gzip_file(file, i18n_embed / (file.name + ".gz"))

    write_step("写入插件索引哈希到 internal/plugin/internal/repo/dist")
    if not index_hash_src.is_file():
        raise BuildError(
            "缺少 plugins/plugins.json.sha256，请先运行："
            "python scripts/verify-plugin-index.py --write"
        )
    index_hash_text = index_hash_src.read_text(encoding="utf-8-sig").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}(?:\s+.*)?", index_hash_text):
        raise BuildError("plugins/plugins.json.sha256 内容非法（需要 64 位十六进制）")
    if index_hash_embed.exists():
        shutil.rmtree(index_hash_embed)
    index_hash_embed.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(index_hash_src, index_hash_embed / "plugins.json.sha256")

    # ------------------------------------------------------------------
    # 4. Go 二进制
    # ------------------------------------------------------------------
    write_step("编译 Go 二进制")
    dist_dir.mkdir(parents=True, exist_ok=True)

    ld_flags = (
        f"-s -w -X 'lactssl/internal/api.Version={version}' "
        f"-X 'lactssl/internal/api.BuildTime={build_time}' "
        f"-X 'lactssl/internal/api.BuildArch={target}/{arch}' "
    )
    if target == "windows":
        # Windows 静态链接 C 部分，避免依赖 MinGW 运行库。
        ld_flags += "-extldflags '-static'"
    else:
        # 与 Makefile 的 linux 目标一致：外部链接并静态链接 musl/glibc。
        ld_flags += "-linkmode=external -extldflags '-static'"

    go_args = [
        go_exe,
        "build",
        "-trimpath",
        "-buildvcs=false",
        "-buildmode=exe",
        "-tags",
        TAGS,
        "-ldflags",
        ld_flags,
        "-o",
        str(bin_path),
        "./cmd/server",
    ]

    go_env = os.environ.copy()
    go_env["CGO_ENABLED"] = "1"
    go_env["GOOS"] = target
    go_env["GOARCH"] = arch
    go_env["CC"] = cc_exe
    if target == "linux":
        # musl 不通过 _GNU_SOURCE 暴露 pread64/pwrite64，需显式开启 _LARGEFILE64_SOURCE。
        go_env["CGO_CFLAGS"] = "-D_LARGEFILE64_SOURCE"
    else:
        # musl 相关宏仅用于 Linux，构建 Windows 时显式清除，避免继承外部环境。
        go_env.pop("CGO_CFLAGS", None)

    invoke_native(go_args, repo_root, go_env)

    # ------------------------------------------------------------------
    # 5. 校验和与压缩包
    # ------------------------------------------------------------------
    write_step("生成 SHA256 校验和")
    digest = hashlib.sha256()
    with bin_path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    hash_hex = digest.hexdigest()
    hash_path = Path(str(bin_path) + ".sha256")
    with hash_path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(f"{hash_hex}  {bin_name}\n")

    if not args.no_zip:
        write_step("打包 zip")
        if zip_path.exists():
            zip_path.unlink()
        with zipfile.ZipFile(
            zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
        ) as archive:
            archive.write(bin_path, arcname=bin_name)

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
    except BuildError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("已取消。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
