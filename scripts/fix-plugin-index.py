#!/usr/bin/env python3
"""校正 plugins 索引中与 Lua 源码不一致的哈希。

两种模式（具体规则见 scripts/src/pluginfix.py）：

- 默认保守：只更新已有条目的 `sha256`，条目增删与字段漂移仅提示；
- `--rebuild`：全自动重建，按磁盘扫描结果新增/删除条目、同步
  path/lua/version/name 并重算全部哈希。

两种模式都会同步更新 `plugins.json.sha256`。`--dry-run` 只预览不落盘，
`--quiet` 只输出摘要。Git 预提交钩子与 build/test 流程都调用
`--rebuild --quiet`。

用法：
    python scripts/fix-plugin-index.py                  # 保守修复哈希
    python scripts/fix-plugin-index.py --rebuild        # 全自动重建索引
    python scripts/fix-plugin-index.py --dry-run --rebuild
    python scripts/fix-plugin-index.py --sync-meta      # 只补字段漂移
    python scripts/fix-plugin-index.py --root plugins/main --index plugins/plugins.json

退出码：0 表示无待修复项，1 表示仍有问题需人工处理，2 表示参数/IO 错误。
"""

from __future__ import annotations

import sys

from src.pluginfix import main

if __name__ == "__main__":
    sys.exit(main())
