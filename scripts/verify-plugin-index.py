#!/usr/bin/env python3
"""独立校验 plugins 索引完整性、索引文件哈希与 Lua 插件哈希。

本脚本仅依赖 Python 标准库，不调用 `tools/pluginindex`。默认只读，
`--write` 时会更新索引哈希文件。它做三类检查：

1. 索引完整性：`plugins/plugins.json` 的 JSON 结构、schema、base_url、
   条目字段、kind/id 唯一性、路径合法性与排序；
2. 索引文件哈希：按 LF 规范化后计算索引的 SHA-256，与
   `plugins/plugins.json.sha256` 中记录的值对比；`--write` 可写入；
3. Lua 哈希：扫描插件目录中的 Lua 文件，按 LF 规范化后计算 SHA-256，
   与索引中的 `sha256` 对比，并核对 path/lua/version/name 与源码一致。

索引哈希可在管理端「插件仓库 → 插件索引地址」旁的哈希值输入框填写，
填写后每次同步都会校验远程索引，不匹配时拒绝使用。

哈希规则与 Go 实现保持一致：先把 CRLF 统一为 LF，再做 SHA-256，
这样 Windows 工作区与 CI（LF）得到相同结果。

用法：
    python scripts/verify-plugin-index.py
    python scripts/verify-plugin-index.py --root plugins/main --index plugins/plugins.json
    python scripts/verify-plugin-index.py --write   # 索引变更后更新 .sha256
    python scripts/verify-plugin-index.py --quiet

退出码：0 表示全部通过，1 表示发现问题（错误或警告），2 表示参数/IO 错误。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_VERSION = 3
LEGACY_FILES_COMMENT = b"-- lactssl-plugin-files: "

ALLOWED_INDEX_KEYS = {"schema", "base_url", "description", "plugins"}
ALLOWED_ENTRY_KEYS = {"kind", "id", "version", "name", "path", "lua", "sha256"}

NAME_RE = re.compile(r'^\s*name\s*=\s*"([^"]*)"', re.MULTILINE)
VERSION_RE = re.compile(r'^\s*version\s*=\s*"([^"]*)"', re.MULTILINE)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class Report:
    """收集检查结果，区分错误与警告。"""

    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def error(self, message: str) -> None:
        self.errors.append(message)

    def warn(self, message: str) -> None:
        self.warnings.append(message)

    @property
    def failed(self) -> bool:
        return bool(self.errors or self.warnings)


def repo_path(value: str) -> Path:
    """相对路径按仓库根目录解析，避免依赖当前工作目录。"""
    path = Path(value)
    return path if path.is_absolute() else REPO_ROOT / path


def canonical_bytes(data: bytes) -> bytes:
    """把 CRLF 统一为 LF，与 Go 端 hash 规则一致。"""
    return data.replace(b"\r\n", b"\n")


def lua_sha256(data: bytes) -> str:
    return hashlib.sha256(canonical_bytes(data)).hexdigest()


def index_sha256(data: bytes) -> str:
    """索引文件哈希同样按 LF 规范化后计算。"""
    return hashlib.sha256(canonical_bytes(data)).hexdigest()


def first_match(pattern: re.Pattern[str], text: str) -> str:
    match = pattern.search(text)
    return match.group(1) if match else ""


def subdirs(root: Path) -> list[str]:
    return sorted(
        entry.name
        for entry in root.iterdir()
        if entry.is_dir() and not entry.name.startswith(".")
    ) if root.is_dir() else []


def scan_plugins(root: Path, report: Report) -> list[dict[str, object]]:
    """扫描 <root>/<kind>/<id>/*.lua，返回实际存在的插件列表。"""
    if not root.is_dir():
        report.error(f"插件根目录不存在: {root}")
        return []

    base = root.parent
    plugins: list[dict[str, object]] = []
    for kind in subdirs(root):
        kind_dir = root / kind
        for plugin_id in subdirs(kind_dir):
            plugin_dir = kind_dir / plugin_id
            luas = sorted(
                entry.name
                for entry in plugin_dir.iterdir()
                if entry.is_file() and entry.suffix.lower() == ".lua"
            )
            key = f"{kind}/{plugin_id}"
            if not luas:
                report.error(f"{key}: 插件目录中没有 Lua 脚本")
                continue
            if len(luas) > 1:
                report.error(f"{key}: 插件目录中有多个 Lua 脚本: {', '.join(luas)}")
                continue

            lua_name = luas[0]
            lua_path = plugin_dir / lua_name
            raw = lua_path.read_bytes()
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                report.error(f"{key}: Lua 文件不是合法 UTF-8: {exc}")
                text = ""

            try:
                rel_path = lua_path.relative_to(base).as_posix()
            except ValueError:
                report.error(f"{key}: Lua 文件不在插件仓库目录内: {lua_path}")
                rel_path = ""

            if raw.startswith(LEGACY_FILES_COMMENT):
                report.warn(f"{key}: Lua 首行仍保留历史哈希注释，可用 fix 流程移除")

            plugins.append(
                {
                    "kind": kind,
                    "id": plugin_id,
                    "key": key,
                    "lua": lua_name,
                    "path": rel_path,
                    "sha256": lua_sha256(raw),
                    "version": first_match(VERSION_RE, text),
                    "name": first_match(NAME_RE, text),
                }
            )
    return plugins


def read_index(
    path: Path, report: Report
) -> tuple[dict[str, object], bytes] | None:
    try:
        data = path.read_bytes()
    except OSError as exc:
        report.error(f"无法读取索引 {path}: {exc}")
        return None

    try:
        index = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        report.error(f"索引 {path} 不是合法 JSON: {exc}")
        return None

    if not isinstance(index, dict):
        report.error(f"索引 {path} 顶层必须是对象")
        return None

    print(f"索引文件: {path}")
    print(f"索引 SHA-256: {index_sha256(data)}")
    return index, data


def read_index_hash(path: Path, report: Report) -> str | None:
    """读取索引哈希文件；兼容 sha256sum 的 "<hash>  <name>" 格式。"""
    try:
        text = path.read_bytes().decode("utf-8-sig").strip()
    except FileNotFoundError:
        report.error(f"索引哈希文件不存在: {path}（可运行 --write 生成）")
        return None
    except (OSError, UnicodeDecodeError) as exc:
        report.error(f"无法读取索引哈希文件 {path}: {exc}")
        return None

    if not text:
        report.error(f"索引哈希文件为空: {path}")
        return None
    value = text.split()[0].lower()
    if not SHA256_RE.match(value):
        report.error(f"索引哈希文件内容非法（需要 64 位十六进制）: {path}")
        return None
    return value


def write_index_hash(path: Path, digest: str) -> None:
    """写入纯 hash + LF，避免 Windows 文本模式产生 CRLF。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((digest + "\n").encode("ascii"))


def validate_entry(
    entry: object, position: int, report: Report
) -> tuple[str, str] | None:
    """校验单个条目结构，返回 (kind, id) 供后续对比。"""
    where = f"plugins[{position}]"
    if not isinstance(entry, dict):
        report.error(f"{where}: 条目必须是对象")
        return None

    unknown = sorted(set(entry) - ALLOWED_ENTRY_KEYS)
    if unknown:
        report.error(f"{where}: 存在未知字段: {', '.join(unknown)}")

    values: dict[str, str] = {}
    for field in ("kind", "id", "version", "name", "path", "lua", "sha256"):
        value = entry.get(field)
        if field in ("name",) and value is None:
            continue
        if not isinstance(value, str) or not value.strip():
            report.error(f"{where}: 缺少有效的 {field} 字段")
            continue
        values[field] = value

    if len(values) < 6:
        return None

    key = f"{values['kind']}/{values['id']}"
    where = f"{key}"
    for field in ("kind", "id"):
        value = values[field]
        if "/" in value or "\\" in value or value in (".", ".."):
            report.error(f"{where}: {field} 含有非法路径字符: {value!r}")

    rel = values["path"]
    rel_posix = rel.replace("\\", "/")
    if rel != rel_posix:
        report.error(f"{where}: path 必须使用 / 分隔: {rel}")
    if rel_posix.startswith("/") or ".." in rel_posix.split("/"):
        report.error(f"{where}: path 不能是绝对路径或包含 ..: {rel}")

    if not SHA256_RE.match(values["sha256"]):
        report.error(f"{where}: sha256 必须是 64 位小写十六进制")

    if Path(rel_posix).name != values["lua"]:
        report.error(
            f"{where}: path 文件名与 lua 不一致（{rel_posix} vs {values['lua']}）"
        )

    return values["kind"], values["id"]


def validate_index(index: dict[str, object], report: Report) -> dict[str, dict]:
    unknown = sorted(set(index) - ALLOWED_INDEX_KEYS)
    if unknown:
        report.error(f"索引存在未知顶层字段: {', '.join(unknown)}")

    schema = index.get("schema")
    if schema != SCHEMA_VERSION:
        report.error(f"schema 必须是 {SCHEMA_VERSION}，实际为 {schema!r}")

    base_url = index.get("base_url")
    if not isinstance(base_url, str) or not base_url.strip():
        report.error("base_url 必须是非空字符串")
    elif not base_url.endswith("/"):
        report.error(f"base_url 应以 / 结尾: {base_url}")

    plugins = index.get("plugins")
    if not isinstance(plugins, list) or not plugins:
        report.error("plugins 必须是非空数组")
        return {}

    entries: dict[str, dict] = {}
    order: list[tuple[str, str]] = []
    for position, entry in enumerate(plugins):
        validated = validate_entry(entry, position, report)
        if validated is None:
            continue
        key = f"{validated[0]}/{validated[1]}"
        if key in entries:
            report.error(f"{key}: 索引中存在重复条目")
            continue
        assert isinstance(entry, dict)
        entries[key] = entry
        order.append(validated)

    if order != sorted(order):
        report.error("plugins 未按 kind/id 升序排列")

    return entries


def compare(
    plugins: list[dict[str, object]],
    entries: dict[str, dict],
    report: Report,
) -> None:
    seen: set[str] = set()
    for plugin in plugins:
        key = str(plugin["key"])
        seen.add(key)
        entry = entries.get(key)
        if entry is None:
            report.error(f"{key}: 索引缺少该插件")
            continue

        if str(entry.get("sha256", "")).lower() != plugin["sha256"]:
            report.error(
                f"{key}: Lua 哈希不匹配（索引 {entry.get('sha256')}，实际 {plugin['sha256']}）"
            )

        if entry.get("path") != plugin["path"] or entry.get("lua") != plugin["lua"]:
            report.error(
                f"{key}: 路径不一致（索引 {entry.get('path')}/{entry.get('lua')}，"
                f"实际 {plugin['path']}/{plugin['lua']}）"
            )

        if entry.get("version") != plugin["version"]:
            report.error(
                f"{key}: version 不一致（索引 {entry.get('version')!r}，"
                f"Lua {plugin['version']!r}）"
            )

        indexed_name = entry.get("name", "")
        if indexed_name != plugin["name"]:
            report.error(
                f"{key}: name 不一致（索引 {indexed_name!r}，Lua {plugin['name']!r}）"
            )

    for key in sorted(set(entries) - seen):
        report.error(f"{key}: 索引中存在磁盘已不存在的插件")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="独立校验 plugins 索引完整性与 Lua 插件哈希。"
    )
    parser.add_argument("--root", default="plugins/main", help="插件源码根目录")
    parser.add_argument("--index", default="plugins/plugins.json", help="索引文件路径")
    parser.add_argument(
        "--hash-file",
        default="",
        help="索引哈希文件路径；默认在索引文件旁生成 <index>.sha256",
    )
    parser.add_argument(
        "--write", action="store_true", help="校验通过后把索引哈希写入哈希文件"
    )
    parser.add_argument(
        "--quiet", action="store_true", help="只输出摘要与问题，不输出成功条目细节"
    )
    args = parser.parse_args(argv)

    index_path = repo_path(args.index)
    root = repo_path(args.root)
    hash_path = (
        repo_path(args.hash_file)
        if args.hash_file
        else index_path.with_name(index_path.name + ".sha256")
    )

    report = Report()
    loaded = read_index(index_path, report)
    index = loaded[0] if loaded is not None else None
    index_digest = index_sha256(loaded[1]) if loaded is not None else ""
    entries = validate_index(index, report) if index is not None else {}

    plugins = scan_plugins(root, report)
    if entries:
        compare(plugins, entries, report)

    if index_digest:
        if args.write:
            if report.errors:
                print("索引存在错误，未写入索引哈希", file=sys.stderr)
            else:
                try:
                    write_index_hash(hash_path, index_digest)
                except OSError as exc:
                    report.error(f"无法写入索引哈希文件 {hash_path}: {exc}")
                else:
                    print(f"索引哈希文件: {hash_path}")
                    print(f"已写入索引哈希: {index_digest}")
        else:
            recorded = read_index_hash(hash_path, report)
            if recorded is not None and recorded != index_digest:
                report.error(
                    f"索引哈希不匹配（文件 {recorded}，实际 {index_digest}）；"
                    f"索引变更后可运行 --write 更新 {hash_path.name}"
                )

    for message in report.errors:
        print(f"错误: {message}", file=sys.stderr)
    for message in report.warnings:
        print(f"警告: {message}", file=sys.stderr)

    print(
        f"检查完成: {len(plugins)} 个 Lua 插件，索引 {len(entries)} 条，"
        f"{len(report.errors)} 个错误，{len(report.warnings)} 个警告"
    )
    if report.failed:
        return 1
    print("索引完整性与 Lua 哈希校验全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
