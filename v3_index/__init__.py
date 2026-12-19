"""v3.1 Phase 2 文件树内存索引、符号索引与 Git 引擎统一导出。"""
from __future__ import annotations

from v3_index.daemon import IndexDaemon, is_index_daemon_enabled
from v3_index.file_index import FileEntry, IndexState, ProjectFileIndex
from v3_index.git_engine import get_git_status_fast, git_inspect
from v3_index.symbol_index import SymbolIndex, SymbolRecord, is_treesitter_enabled

__all__ = [
    "IndexState",
    "FileEntry",
    "ProjectFileIndex",
    "IndexDaemon",
    "is_index_daemon_enabled",
    "SymbolRecord",
    "SymbolIndex",
    "is_treesitter_enabled",
    "git_inspect",
    "get_git_status_fast",
]
