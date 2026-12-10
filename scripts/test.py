#!/usr/bin/env python3
"""在本地运行 LACTSSL-Lite 的 CI 检查。

与 .github/workflows/ci.yml 保持一致，在 Windows / Linux 上复现同一套检查：
  1. 插件索引结构、Lua 哈希与 plugins/plugins.json.sha256 校验
  2. gofmt 格式检查（cmd、internal、tools）
  3. go vet ./...
  4. CGO_ENABLED=1 go test ./...（含插件 SDK 测试）
  5. 前端依赖安装（npm ci）与构建（npm run build，含 vue-tsc 类型检查）

任一步失败都会在结束时汇总并以非 0 退出码结束，可直接用于本地预检或 CI。

依赖：Python 3、Go、Node.js（含 npm）；CGO / SQLCipher 需要 C 编译器
（Windows 下为 MinGW-w64 gcc，Linux 下为 gcc/cc）。

用法示例：
  python scripts/test.py
  python scripts/test.py --skip-web --cover
  python scripts/test.py --skip-fmt --skip-web --race
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = REPO_ROOT / "web"
COVER_FILE = REPO_ROOT / "coverage.out"


class CheckError(RuntimeError):
    """检查项失败。"""


def write_step(message: str) -> None:
    print(f"==> {message}", flush=True)


def resolve_command(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise CheckError(f"未找到 {name}，请先安装并加入 PATH。")
    return found


def invoke_native(argv: List[str], working_directory: Path) -> None:
    display = subprocess.list2cmdline(argv)
    try:
        completed = subprocess.run(argv, cwd=str(working_directory))
    except OSError as exc:
        raise CheckError(f"命令执行失败：{display}（{exc}）") from exc
    if completed.returncode != 0:
        raise CheckError(f"命令失败（退出码 {completed.returncode}）：{display}")


def detect_cc() -> str:
    """CGO / SQLCipher 需要 C 编译器：优先使用外部 CC，其次自动探测。"""
    env_cc = os.environ.get("CC", "").strip()
    if env_cc:
        candidates = [env_cc]
    elif os.name == "nt":
        candidates = ["gcc", "x86_64-w64-mingw32-gcc"]
    else:
        candidates = ["cc", "gcc"]

    for candidate in candidates:
        found = shutil.which(candidate)
        if found:
            return found
    raise CheckError(
        "未找到 C 编译器（尝试过："
        + ", ".join(candidates)
        + "）。请安装 C 工具链，或通过环境变量 CC 指定。"
    )


def test_go_format(gofmt_exe: str) -> None:
    """gofmt 只接受 LF。

    Windows 上 core.autocrlf=true 的检出会得到 CRLF，这类“差异”不应判定为
    格式错误；真正的缩进/排版问题仍然失败。
    """
    try:
        completed = subprocess.run(
            [gofmt_exe, "-l", "cmd", "internal", "tools"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        raise CheckError(f"gofmt 执行失败：{exc}") from exc
    if completed.returncode != 0:
        message = (completed.stdout + completed.stderr).strip()
        raise CheckError(f"gofmt 执行失败：{message}")

    reported = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    if not reported:
        print("  所有 Go 文件格式正确")
        return

    real_issues: List[str] = []
    crlf_only = 0
    for rel in reported:
        path = REPO_ROOT / rel
        try:
            # newline="" 保留原始的 CRLF，便于识别仅行尾差异。
            with path.open("r", encoding="utf-8", newline="") as f:
                content = f.read()
        except OSError as exc:
            raise CheckError(f"无法读取 {rel}：{exc}") from exc

        if "\r\n" in content:
            fd, tmp_name = tempfile.mkstemp(suffix=".go")
            os.close(fd)
            try:
                with open(tmp_name, "w", encoding="utf-8", newline="\n") as f:
                    f.write(content.replace("\r\n", "\n"))
                check = subprocess.run(
                    [gofmt_exe, "-l", tmp_name],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                if check.returncode != 0:
                    message = (check.stdout + check.stderr).strip()
                    raise CheckError(f"gofmt 执行失败：{message}")
                if not check.stdout.strip():
                    crlf_only += 1
                    continue
            finally:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

        real_issues.append(rel)

    if crlf_only > 0:
        print(f"  忽略 {crlf_only} 个仅行尾为 CRLF 的文件（core.autocrlf 检出）")

    if real_issues:
        raise CheckError(
            "以下文件需要 gofmt（可执行 gofmt -w）：\n" + "\n".join(real_issues)
        )


def invoke_plugin_index() -> None:
    """与 CI 一致：校验插件索引结构、Lua 哈希与索引文件哈希。"""
    script = REPO_ROOT / "scripts" / "verify-plugin-index.py"
    invoke_native([sys.executable, str(script), "--quiet"], REPO_ROOT)


def invoke_go_vet(go_exe: str) -> None:
    invoke_native([go_exe, "vet", "./..."], REPO_ROOT)


def invoke_go_test(go_exe: str, args: argparse.Namespace) -> None:
    go_args = [go_exe, "test", "-count=1", "-timeout", args.timeout]
    if args.race:
        go_args.append("-race")
    if args.cover:
        if COVER_FILE.exists():
            COVER_FILE.unlink()
        go_args.append(f"-coverprofile={COVER_FILE}")
    go_args.append("./...")
    invoke_native(go_args, REPO_ROOT)


def invoke_web_build(npm_exe: str, no_install: bool) -> None:
    npm_stamp = WEB_DIR / "node_modules" / ".package-lock.json"
    need_install = not npm_stamp.exists()
    if not need_install and not no_install:
        stamp_time = npm_stamp.stat().st_mtime_ns
        for name in ("package.json", "package-lock.json"):
            package_file = WEB_DIR / name
            if (
                package_file.exists()
                and package_file.stat().st_mtime_ns > stamp_time
            ):
                need_install = True
                break

    if no_install:
        node_modules = WEB_DIR / "node_modules"
        if not node_modules.exists():
            raise CheckError(f"已指定 --no-install，但依赖目录不存在：{node_modules}")
        print("  跳过 npm ci，复用现有 node_modules")
    elif need_install:
        invoke_native(
            [npm_exe, "ci", "--no-audit", "--no-fund"], WEB_DIR
        )
    else:
        print("  依赖已是最新，跳过 npm ci")

    # npm run build 会先执行 vue-tsc --noEmit，再做 vite 生产构建。
    invoke_native([npm_exe, "run", "build"], WEB_DIR)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="在本地运行 LACTSSL-Lite 的 CI 检查。"
    )
    parser.add_argument("--skip-fmt", action="store_true", help="跳过 gofmt 检查。")
    parser.add_argument("--skip-vet", action="store_true", help="跳过 go vet。")
    parser.add_argument("--skip-test", action="store_true", help="跳过 Go 测试。")
    parser.add_argument(
        "--skip-web", action="store_true", help="跳过前端依赖安装与构建。"
    )
    parser.add_argument(
        "--no-install", action="store_true", help="跳过 npm ci，直接使用现有 node_modules。"
    )
    parser.add_argument(
        "--cover", action="store_true", help="生成合并覆盖率报告 coverage.out。"
    )
    parser.add_argument(
        "--race", action="store_true", help="以 -race 运行 Go 测试（需要 CGO）。"
    )
    parser.add_argument(
        "--timeout", default="10m", help="Go 测试超时时间，默认 10m。"
    )
    return parser.parse_args(argv)


def run(args: argparse.Namespace) -> int:
    skipped = []
    if args.skip_fmt:
        skipped.append("fmt")
    if args.skip_vet:
        skipped.append("vet")
    if args.skip_test:
        skipped.append("test")
    if args.skip_web:
        skipped.append("web")

    print("LACTSSL-Lite 本地 CI 检查")
    print(f"  源码目录: {REPO_ROOT}")
    print(f"  跳过项:   {', '.join(skipped) if skipped else '无'}")
    print("", flush=True)

    go_exe = ""
    if not (args.skip_fmt and args.skip_vet and args.skip_test):
        go_exe = resolve_command("go")
    gofmt_exe = "" if args.skip_fmt else resolve_command("gofmt")
    npm_exe = "" if args.skip_web else resolve_command("npm")
    cc_exe = "" if args.skip_test else detect_cc()

    checks: List[Tuple[str, Callable[[], None]]] = [
        ("插件索引与哈希校验", invoke_plugin_index)
    ]
    if not args.skip_fmt:
        checks.append(("gofmt 格式检查", lambda: test_go_format(gofmt_exe)))
    if not args.skip_vet:
        checks.append(("go vet", lambda: invoke_go_vet(go_exe)))
    if not args.skip_test:
        checks.append(("go test", lambda: invoke_go_test(go_exe, args)))
    if not args.skip_web:
        checks.append(
            ("前端类型检查与构建", lambda: invoke_web_build(npm_exe, args.no_install))
        )

    if not checks:
        print("没有要执行的检查（所有步骤均被跳过）。")
        return 0

    old_cgo = os.environ.get("CGO_ENABLED")
    old_cc = os.environ.get("CC")
    failed: List[str] = []
    total_start = time.perf_counter()

    try:
        os.environ["CGO_ENABLED"] = "1"
        if cc_exe:
            os.environ["CC"] = cc_exe

        for name, action in checks:
            write_step(name)
            start = time.perf_counter()
            try:
                action()
            except Exception as exc:  # noqa: BLE001 - 汇总所有失败，不中断后续检查
                failed.append(name)
                elapsed = time.perf_counter() - start
                print(f"    失败（{elapsed:.1f}s）：{exc}")
            else:
                elapsed = time.perf_counter() - start
                print(f"    通过（{elapsed:.1f}s）")
            print("", flush=True)
    finally:
        if old_cgo is None:
            os.environ.pop("CGO_ENABLED", None)
        else:
            os.environ["CGO_ENABLED"] = old_cgo
        if old_cc is None:
            os.environ.pop("CC", None)
        else:
            os.environ["CC"] = old_cc

    total_elapsed = time.perf_counter() - total_start
    print(f"总耗时 {total_elapsed:.1f}s")
    if failed:
        print(f"CI 检查失败：{'、'.join(failed)}")
        return 1

    print("所有 CI 检查通过")
    if args.cover:
        print(f"  覆盖率报告: {COVER_FILE}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    try:
        return run(args)
    except CheckError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("已取消。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
