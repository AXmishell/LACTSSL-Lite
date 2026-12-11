"""校正 `plugins/plugins.json` 中与 Lua 源码不一致的哈希。

提供两种模式：

- 默认（保守）：只更新每个条目的 `sha256`，结构错误、条目增删等问题只报告；
- `--rebuild`（全自动）：按磁盘扫描结果重建 `plugins` 数组，自动新增缺失条目、
  删除已不存在的条目、同步 path/lua/version/name，并重算全部 `sha256`。

两种模式都会在之后同步 `plugins.json.sha256`，避免校验脚本接着报
“索引哈希不匹配”。哈希规则与校验脚本、Go 端一致：CRLF 统一为 LF 后再
计算 SHA-256。索引文件按 2 空格缩进、UTF-8、LF、末尾换行写出，与 Go
`writeIndex` 相同。

用法：
    python scripts/fix-plugin-index.py                 # 保守修复哈希
    python scripts/fix-plugin-index.py --rebuild       # 全自动重建索引
    python scripts/fix-plugin-index.py --dry-run       # 只预览，不写文件
    python scripts/fix-plugin-index.py --sync-meta     # 顺带校正 path/lua/version/name

退出码：0 表示已无待修复项，1 表示仍有问题需人工处理，2 表示参数/IO 错误。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from .common import ScriptError
from .pluginindex import (
    SCHEMA_VERSION,
    Report,
    canonical_bytes,
    index_sha256,
    read_index,
    read_index_hash_file,
    repo_path,
    scan_plugins,
    validate_index,
    write_index_hash,
)

ENTRY_ORDER = ("kind", "id", "version", "name", "path", "lua", "sha256")
META_FIELDS = ("path", "lua", "version", "name")
DEFAULT_BASE_URL = "https://raw.githubusercontent.com/AXmishell/LACTSSL-Lite/refs/heads/main/plugins/"


def serialize_index(index: dict) -> bytes:
    """按 Go `writeIndex` 的格式输出：2 空格缩进、UTF-8、LF、末尾换行。"""
    return (json.dumps(index, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def reorder_entry(entry: dict) -> None:
    """把字段顺序调整为索引的规范顺序，保证新增 name 等字段时格式稳定。"""
    ordered = {field: entry[field] for field in ENTRY_ORDER if field in entry}
    ordered.update((key, value) for key, value in entry.items() if key not in ordered)
    entry.clear()
    entry.update(ordered)


def entry_from_plugin(plugin: dict) -> dict:
    """把扫描结果转换为索引条目；name 为空时省略，与 Go 的 omitempty 一致。"""
    entry = {field: plugin[field] for field in ENTRY_ORDER}
    if not entry["name"]:
        entry.pop("name")
    return entry


def collect_updates(
    entry: dict, plugin: dict, sync_meta: bool
) -> List[Tuple[str, object, object]]:
    """返回需要写入的 (字段, 旧值, 新值) 列表。"""
    updates: List[Tuple[str, object, object]] = []
    if str(entry.get("sha256", "")).lower() != plugin["sha256"]:
        updates.append(("sha256", entry.get("sha256", ""), plugin["sha256"]))
    if sync_meta:
        for field in META_FIELDS:
            old = entry.get(field, "")
            if old != plugin[field]:
                updates.append((field, old, plugin[field]))
    return updates


def write_hash_file(
    path: Path, digest: str, dry_run: bool, report: Report, quiet: bool = False
) -> bool:
    """索引哈希文件与索引不一致时更新；dry-run 只提示。返回是否已改动。"""
    recorded: Optional[str] = None
    if path.exists():
        try:
            recorded = read_index_hash_file(path)
        except ScriptError as exc:
            report.error(str(exc))
            return False
    if recorded == digest:
        if not quiet:
            print(f"索引哈希文件已是最新: {path}")
        return False
    if dry_run:
        print(f"将写入索引哈希文件: {path}")
        print(f"  索引 SHA-256: {digest}")
        return True

    try:
        write_index_hash(path, digest)
    except OSError as exc:
        report.error(f"无法写入索引哈希文件 {path}: {exc}")
        return False
    if quiet:
        print(f"索引哈希文件已更新: {path}")
    else:
        print(f"已写入索引哈希文件: {path}")
        print(f"  索引 SHA-256: {digest}")
    return True


def fix(
    root: Path,
    index_path: Path,
    hash_path: Path,
    sync_meta: bool,
    dry_run: bool,
    quiet: bool = False,
) -> int:
    report = Report()
    loaded = read_index(index_path, report, quiet=quiet)
    if loaded is None:
        return report_issues(report, quiet)

    index, _ = loaded
    entries = validate_index(index, report)
    plugins = scan_plugins(root, report)
    if report.errors:
        return report_issues(report, quiet)

    seen = set()
    changed = 0
    for plugin in plugins:
        key = str(plugin["key"])
        seen.add(key)
        entry = entries.get(key)
        if entry is None:
            report.error(f"{key}: 索引缺少该插件（请手动添加条目，或使用 --rebuild）")
            continue

        updates = collect_updates(entry, plugin, sync_meta)
        if not updates:
            continue

        if not sync_meta:
            for field in META_FIELDS:
                if entry.get(field, "") != plugin[field]:
                    report.error(
                        f"{key}: {field} 不一致（索引 {entry.get(field, '')!r}，"
                        f"Lua {plugin[field]!r}）；如需一并校正可加 --sync-meta 或 --rebuild"
                    )

        changed += 1
        if not quiet:
            print(f"{'将更新' if dry_run else '更新'} {key}:")
            for field, old, new in updates:
                print(f"  {field}: {old} -> {new}")
        if not dry_run:
            for field, _, new in updates:
                entry[field] = new
            reorder_entry(entry)

    for key in sorted(set(entries) - seen):
        report.error(f"{key}: 索引中存在磁盘已不存在的插件（请删除条目，或使用 --rebuild）")

    if dry_run:
        if changed:
            print(f"预览完成: {changed} 个条目需要更新（未写入文件）")
            print(f"索引变更后，将同步更新索引哈希文件: {hash_path}")
        else:
            print("索引中的 Lua 哈希已是最新")
            write_hash_file(
                hash_path, index_sha256(serialize_index(index)), True, report, quiet
            )
        return report_issues(report, quiet)

    if changed:
        data = serialize_index(index)
        try:
            index_path.write_bytes(data)
        except OSError as exc:
            report.error(f"无法写入索引文件 {index_path}: {exc}")
            return report_issues(report, quiet)
        print(f"已写入索引文件: {index_path}（{changed} 个条目已更新）")
        write_hash_file(hash_path, index_sha256(data), False, report, quiet)
    else:
        print("索引中的 Lua 哈希已是最新")
        # 索引没变也要确保哈希文件与当前内容一致。
        write_hash_file(
            hash_path, index_sha256(index_path.read_bytes()), False, report, quiet
        )

    return report_issues(report, quiet)


def read_index_lenient(
    path: Path, report: Report
) -> Optional[Tuple[dict, bytes]]:
    """重建模式读取索引：缺失时返回空索引，不要求现有条目结构合法。"""
    if not path.exists():
        index = {
            "schema": SCHEMA_VERSION,
            "base_url": DEFAULT_BASE_URL,
            "plugins": [],
        }
        return index, b""

    try:
        raw = path.read_bytes()
    except OSError as exc:
        report.error(f"无法读取索引 {path}: {exc}")
        return None
    try:
        index = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        report.error(f"索引 {path} 不是合法 JSON: {exc}")
        return None
    if not isinstance(index, dict):
        report.error(f"索引 {path} 顶层必须是对象")
        return None
    return index, raw


def rebuild(
    root: Path,
    index_path: Path,
    hash_path: Path,
    dry_run: bool = False,
    quiet: bool = False,
) -> int:
    """全自动重建索引：条目集合、字段与哈希全部以磁盘源码为准。"""
    report = Report()
    loaded = read_index_lenient(index_path, report)
    if loaded is None:
        return report_issues(report, quiet)
    index, raw = loaded

    plugins = scan_plugins(root, report)
    if report.errors:
        return report_issues(report, quiet)

    new_entries = [entry_from_plugin(plugin) for plugin in plugins]
    new_map = {f"{entry['kind']}/{entry['id']}": entry for entry in new_entries}

    old_map = {}
    old_entries = index.get("plugins")
    if isinstance(old_entries, list):
        for entry in old_entries:
            if (
                isinstance(entry, dict)
                and isinstance(entry.get("kind"), str)
                and isinstance(entry.get("id"), str)
            ):
                old_map[f"{entry['kind']}/{entry['id']}"] = entry

    added = sorted(set(new_map) - set(old_map))
    removed = sorted(set(old_map) - set(new_map))
    updated: List[Tuple[str, List[str]]] = []
    for key in sorted(set(old_map) & set(new_map)):
        fields = [
            field
            for field in ENTRY_ORDER
            if old_map[key].get(field, "") != new_map[key].get(field, "")
        ]
        if fields:
            updated.append((key, fields))

    if not quiet:
        for key in added:
            print(f"新增 {key}")
        for key in removed:
            print(f"删除 {key}")
        for key, fields in updated:
            changes = ", ".join(
                f"{field} {old_map[key].get(field, '')!r} -> "
                f"{new_map[key].get(field, '')!r}"
                for field in fields
            )
            print(f"更新 {key}: {changes}")

    index.setdefault("schema", SCHEMA_VERSION)
    if not index.get("base_url"):
        index["base_url"] = DEFAULT_BASE_URL
    index["plugins"] = new_entries

    data = serialize_index(index)
    index_changed = canonical_bytes(raw) != data
    if dry_run:
        if added or removed or updated or index_changed:
            print(
                f"预览完成: 新增 {len(added)}、删除 {len(removed)}、"
                f"更新 {len(updated)} 个条目（未写入文件）"
            )
        else:
            print(f"索引已是最新（{len(new_entries)} 个条目）")
        write_hash_file(hash_path, index_sha256(data), True, report, quiet)
        return report_issues(report, quiet)

    if index_changed:
        try:
            index_path.write_bytes(data)
        except OSError as exc:
            report.error(f"无法写入索引文件 {index_path}: {exc}")
            return report_issues(report, quiet)
        print(
            f"已写入索引文件: {index_path}"
            f"（新增 {len(added)}、删除 {len(removed)}、更新 {len(updated)}）"
        )
    else:
        print(f"索引已是最新（{len(new_entries)} 个条目）")

    write_hash_file(hash_path, index_sha256(data), False, report, quiet)
    return report_issues(report, quiet)


def report_issues(report: Report, quiet: bool = False) -> int:
    for message in report.errors:
        print(f"错误: {message}", file=sys.stderr)
    for message in report.warnings:
        print(f"警告: {message}", file=sys.stderr)
    if report.errors:
        print(f"校正未完成: {len(report.errors)} 个问题需要处理")
        return 1
    if not quiet:
        print("索引哈希校正完成")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="校正 plugins 索引中与 Lua 源码不一致的哈希。"
    )
    parser.add_argument("--root", default="plugins/main", help="插件源码根目录")
    parser.add_argument("--index", default="plugins/plugins.json", help="索引文件路径")
    parser.add_argument(
        "--hash-file",
        default="",
        help="索引哈希文件路径；默认在索引文件旁生成 <index>.sha256",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--rebuild",
        action="store_true",
        help="全自动重建索引：新增/删除条目、同步字段并重算全部哈希",
    )
    mode.add_argument(
        "--sync-meta",
        action="store_true",
        help="保守模式下一并按源码校正 path/lua/version/name",
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="只打印将要修改的内容，不写文件"
    )
    parser.add_argument(
        "--quiet", action="store_true", help="只输出摘要与问题，不输出条目细节"
    )
    args = parser.parse_args(argv)

    index_path = repo_path(args.index)
    root = repo_path(args.root)
    hash_path = (
        repo_path(args.hash_file)
        if args.hash_file
        else index_path.with_name(index_path.name + ".sha256")
    )

    if args.rebuild:
        return rebuild(root, index_path, hash_path, args.dry_run, args.quiet)
    return fix(
        root, index_path, hash_path, args.sync_meta, args.dry_run, args.quiet
    )
