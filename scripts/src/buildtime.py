"""构建时间（RFC3339）与日期版本号（YYYY.MM.DD-HHmmss）的生成与校验。

版本号取构建时刻所在时区的本地墙上时间，不换算成 UTC，避免本地构建的
版本号与开发者看到的日期时间相差几个小时。
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

from .common import ScriptError

BUILD_TIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$"
)

DATE_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S"
DATE_VERSION_FORMAT = "%Y.%m.%d-%H%M%S"


def local_build_time() -> str:
    """返回当前本地时间的 RFC3339 表示（含时区偏移，退化时为 UTC 的 Z）。"""
    now = datetime.now().astimezone()
    if now.utcoffset() is None:
        return now.strftime(DATE_TIME_FORMAT + "Z")
    return now.isoformat(timespec="seconds")


def _validate_build_time(value: str) -> datetime:
    """严格校验 BUILD_TIME，返回其中的墙上时间；非法时抛出 ValueError。"""
    if not BUILD_TIME_RE.match(value):
        raise ValueError("要求 YYYY-MM-DDTHH:MM:SSZ 或 YYYY-MM-DDTHH:MM:SS+08:00")

    try:
        wall_clock = datetime.strptime(value[:19], DATE_TIME_FORMAT)
    except ValueError as exc:
        raise ValueError("日期时间超出有效范围") from exc

    zone = value[19:]
    if zone != "Z":
        zone_hour = int(zone[1:3])
        zone_minute = int(zone[4:6])
        if zone_hour > 23 or zone_minute > 59:
            raise ValueError("时区偏移超出有效范围")

    return wall_clock


def parse_build_time(value: str) -> Optional[datetime]:
    """返回 BUILD_TIME 中的墙上时间，格式非法时返回 None。"""
    try:
        return _validate_build_time(value)
    except ValueError:
        return None


def resolve_build_time(value: Optional[str]) -> str:
    """规范化 --build-time 参数；为空时取当前本地时间。"""
    if not value or not value.strip():
        return local_build_time()

    value = value.strip()
    try:
        _validate_build_time(value)
    except ValueError as exc:
        raise ScriptError(f"无效的 BuildTime：{value}（{exc}）") from exc
    return value


def format_date_version(wall_clock: datetime) -> str:
    return wall_clock.strftime(DATE_VERSION_FORMAT)


def version_from_build_time(build_time: str) -> str:
    """按构建时间生成日期版本号，例如 2026.12.04-101901。"""
    wall_clock = parse_build_time(build_time)
    if wall_clock is None:
        raise ScriptError(f"无效的 BuildTime：{build_time}")
    return format_date_version(wall_clock)
