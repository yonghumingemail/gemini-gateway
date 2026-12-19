"""文件工具集门面（Facade）：按读 / Git / 备份 / 写拆分后的统一兼容导出入口。"""
from __future__ import annotations

from fs_backup import (
    list_backups,
    restore_backup,
    restore_batch,
    undo_edit,
)
from fs_git import git_diff, git_history, git_status
from fs_read import (
    invalidate_snapshot_cache,
    list_files,
    outline_file,
    read_file,
    read_files,
    search_files,
    workspace_snapshot,
)
from fs_write import (
    batch_edit,
    delete_file,
    edit_file,
    move_file,
    write_file,
    write_note,
)

__all__ = [
    "batch_edit",
    "delete_file",
    "edit_file",
    "git_diff",
    "git_history",
    "git_status",
    "invalidate_snapshot_cache",
    "list_backups",
    "list_files",
    "move_file",
    "outline_file",
    "read_file",
    "read_files",
    "restore_backup",
    "restore_batch",
    "search_files",
    "undo_edit",
    "workspace_snapshot",
    "write_file",
    "write_note",
]
