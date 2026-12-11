#!/usr/bin/env python3
"""独立校验 plugins 索引完整性、索引文件哈希与 Lua 插件哈希。

本脚本仅依赖 Python 标准库，不调用 `tools/pluginindex`。默认只读，
`--write` 时会更新索引哈希文件。具体检查项见 scripts/src/pluginindex.py：

1. 索引完整性：JSON 结构、schema、base_url、条目字段、kind/id 唯一性、
   路径合法性与排序；
2. 索引文件哈希：与 `plugins/plugins.json.sha256` 对比，`--write` 可写入；
3. Lua 哈希：按 LF 规范化后的 SHA-256 与索引中的 `sha256` 对比，
   并核对 path/lua/version/name 与源码一致。

索引哈希可在管理端「插件仓库 → 插件索引地址」旁的哈希值输入框填写，
填写后每次同步都会校验远程索引，不匹配时拒绝使用。

用法：
    python scripts/verify-plugin-index.py
    python scripts/verify-plugin-index.py --root plugins/main --index plugins/plugins.json
    python scripts/verify-plugin-index.py --write   # 索引变更后更新 .sha256
    python scripts/verify-plugin-index.py --quiet

退出码：0 表示全部通过，1 表示发现问题（错误或警告），2 表示参数/IO 错误。
"""

from __future__ import annotations

import sys

from src.pluginindex import main

if __name__ == "__main__":
    sys.exit(main())
