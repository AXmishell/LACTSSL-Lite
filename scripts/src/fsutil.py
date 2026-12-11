"""文件系统与归档辅助：遍历、gzip 预压缩、SHA-256 与 zip 打包。"""

from __future__ import annotations

import gzip
import hashlib
import os
import shutil
import zipfile
from pathlib import Path
from typing import Iterable, List, Optional

from .common import ScriptError


def iter_files(root: Path) -> Iterable[Path]:
    """按目录顺序遍历 root 下的所有文件。"""
    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in filenames:
            yield Path(dirpath) / filename


def compress_gzip_file(source: Path, destination: Path) -> None:
    """写入 gzip 文件，mtime 固定为 0 以获得可复现结果。"""
    with source.open("rb") as f_in, destination.open("wb") as f_out:
        with gzip.GzipFile(
            filename="", mode="wb", fileobj=f_out, compresslevel=9, mtime=0
        ) as gz:
            shutil.copyfileobj(f_in, gz)


def replace_tree(source: Path, destination: Path) -> None:
    """用 source 完整替换 destination。"""
    if not source.exists():
        raise ScriptError(f"源目录不存在：{source}")
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source, destination)


def reset_dir(path: Path) -> None:
    """删除并重建目录，清除上一次构建的残留文件。"""
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def gzip_tree(directory: Path) -> List[Path]:
    """把目录内每个文件压缩为 <name>.gz 并删除原文件。

    只保留压缩表示，客户端不接受 gzip 时由服务端流式解压。
    """
    written: List[Path] = []
    for file in sorted(iter_files(directory)):
        gz_path = file.with_name(file.name + ".gz")
        compress_gzip_file(file, gz_path)
        file.unlink()
        written.append(gz_path)
    return written


def gzip_files(sources: Iterable[Path], destination: Path) -> List[Path]:
    """把若干文件压缩为 destination/<name>.gz。"""
    destination.mkdir(parents=True, exist_ok=True)
    written: List[Path] = []
    for source in sources:
        gz_path = destination / (source.name + ".gz")
        compress_gzip_file(source, gz_path)
        written.append(gz_path)
    return written


def copy_file(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)


def sha256_file(path: Path) -> str:
    """分块计算文件 SHA-256。"""
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_sha256_sidecar(
    path: Path, name: Optional[str] = None, digest: Optional[str] = None
) -> Path:
    """写入 sha256sum 兼容的 "<hash>  <name>" 校验和文件，返回其路径。"""
    hash_path = Path(str(path) + ".sha256")
    hash_hex = digest or sha256_file(path)
    with hash_path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(f"{hash_hex}  {name or path.name}\n")
    return hash_path


def create_zip(destination: Path, source: Path, arcname: Optional[str] = None) -> Path:
    """把单个文件打包为 zip（最高压缩等级）。"""
    if destination.exists():
        destination.unlink()
    with zipfile.ZipFile(
        destination, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as archive:
        archive.write(source, arcname=arcname or source.name)
    return destination
