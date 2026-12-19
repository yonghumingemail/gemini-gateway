#!/usr/bin/env python3
"""Diff 防复发门禁：检查 git diff 新增的生产 .py 拦截/报错行是否被覆盖率命中。

仅使用 Python 标准库：
- 通过 `git diff -U0 <base>` 提取生产 .py 文件的新增/修改行号；
- 用 `ast` 识别 `ast.Raise` 与返回 `False` / `None` / 含 `"ok": False` 字典的 `ast.Return`；
- 与 `run_coverage.py --include-line-numbers --json-out` 输出的 `covered_lines` 求差集；
- 存在未覆盖拦截行时打印 `file:line` 并返回非零退出码。
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PROD_PY_SUBDIRS = ("", "v3_state", "v3_index", "admin")
EXCLUDED_ROOT_PY = frozenset({"verify_all.py"})
HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def is_prod_py(rel_posix: str) -> bool:
    """判断相对路径是否属于生产 .py 文件（根目录 + v3_state + v3_index + admin 递归子包）。"""
    p = Path(rel_posix)
    if p.suffix != ".py" or "__pycache__" in p.parts:
        return False
    parent = p.parent.as_posix()
    if parent == ".":
        return p.name not in EXCLUDED_ROOT_PY
    return parent in PROD_PY_SUBDIRS or (len(p.parts) >= 2 and p.parts[0] == "admin")


def parse_diff_added_lines(diff_text: str) -> dict[str, set[int]]:
    """从 `git diff -U0` 输出提取每个生产 .py 文件的新增/修改行号集合。"""
    added: dict[str, set[int]] = {}
    cur_file: str | None = None
    old_rem = new_rem = 0
    for line in diff_text.splitlines():
        if old_rem > 0 or new_rem > 0:
            marker = line[:1]
            if marker in ("+", "-", " ", "\\"):
                if marker in ("-", " "):
                    old_rem = max(0, old_rem - 1)
                if marker in ("+", " "):
                    new_rem = max(0, new_rem - 1)
                continue
            # 截断的 hunk 不得吞掉后续文件头。
            old_rem = new_rem = 0

        if line.startswith("diff --git "):
            cur_file = None
        elif line.startswith("+++ b/"):
            cand = line[6:].strip()
            cur_file = cand if is_prod_py(cand) else None
        elif line.startswith("+++ "):
            cur_file = None
        elif line.startswith("@@ "):
            m = HUNK_RE.match(line)
            if not m:
                continue
            old_rem, start, new_rem = map(int, m.groups(default="1"))
            if cur_file and new_rem > 0:
                added.setdefault(cur_file, set()).update(range(start, start + new_rem))
    return added


def merge_untracked_prod_py_lines(
    added_by_file: dict[str, set[int]],
    untracked_paths: list[str],
    repo_root: Path,
) -> dict[str, set[int]]:
    """将未追踪的新建生产 .py 文件全部行号合并进 added_by_file。"""
    for raw in untracked_paths:
        rel = raw.strip().replace("\\", "/")
        if not rel or not is_prod_py(rel):
            continue
        file_path = repo_root / rel
        if not file_path.is_file():
            continue
        line_count = len(file_path.read_text(encoding="utf-8-sig").splitlines())
        if line_count > 0:
            added_by_file.setdefault(rel, set()).update(range(1, line_count + 1))
    return added_by_file


def _is_guard_return(node: ast.Return) -> bool:
    val = node.value
    if isinstance(val, ast.Constant) and (val.value is False or val.value is None):
        return True
    return isinstance(val, ast.Dict) and any(
        isinstance(k, ast.Constant) and k.value == "ok"
        and isinstance(v, ast.Constant) and v.value is False
        for k, v in zip(val.keys, val.values)
    )


def _is_guard_stmt(node: ast.AST) -> bool:
    return isinstance(node, ast.Raise) or (
        isinstance(node, ast.Return) and _is_guard_return(node)
    )


def _guard_spans(nodes) -> list[tuple[int, set[int]]]:
    spans = []
    for node in nodes:
        if _is_guard_stmt(node):
            end = getattr(node, "end_lineno", None) or node.lineno
            spans.append((node.lineno, set(range(node.lineno, end + 1))))
    return sorted(spans, key=lambda span: span[0])


def _inline_spans(nodes) -> list[tuple[int, set[int]]]:
    return _guard_spans(
        stmt for node in nodes if isinstance(node, (ast.If, ast.ExceptHandler))
        for stmt in node.body if stmt.lineno == node.lineno
    )


def find_guard_statements(source: str, filename: str = "<string>") -> list[tuple[int, set[int]]]:
    return _guard_spans(ast.walk(ast.parse(source, filename=filename)))


def find_inline_guard_statements(source: str, filename: str = "<string>") -> list[tuple[int, set[int]]]:
    return _inline_spans(ast.walk(ast.parse(source, filename=filename)))


def find_uncovered_diff_guards(
    added_by_file: dict[str, set[int]],
    covered_by_file: dict[str, set[int]],
    repo_root: Path,
) -> list[str]:
    """计算所有新增拦截行中未被 covered_lines 命中或与 if/except 同行的 `file:line` 列表。"""
    missed: list[str] = []
    for rel_path in sorted(added_by_file):
        file_path = repo_root / rel_path
        if not file_path.is_file():
            continue
        added_lines = added_by_file[rel_path]
        covered_lines = covered_by_file.get(rel_path, set())
        source = file_path.read_text(encoding="utf-8-sig")
        nodes = list(ast.walk(ast.parse(source, filename=rel_path)))
        inline_lines: set[int] = set()
        for start_ln, stmt_lines in _inline_spans(nodes):
            if stmt_lines & added_lines:
                inline_lines.add(start_ln)
                missed.append(
                    f"{rel_path}:{start_ln} (inline guard on same line as if/except; split into separate lines)"
                )
        for start_ln, stmt_lines in _guard_spans(nodes):
            if start_ln in inline_lines:
                continue
            if (stmt_lines & added_lines) and not (stmt_lines & covered_lines):
                missed.append(f"{rel_path}:{start_ln}")
    return missed


def load_covered_lines_map(coverage_json: Path) -> dict[str, set[int]]:
    """读取 run_coverage.py --include-line-numbers --json-out 生成的覆盖行映射。"""
    payload = json.loads(coverage_json.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("coverage JSON 顶层必须为 JSON 对象。")
    if payload.get("tests_ok") is not True:
        raise ValueError("coverage JSON 中 tests_ok 不为 true，拒绝使用未通过测试的覆盖率数据。")
    py_section = payload.get("python")
    if not isinstance(py_section, dict):
        raise ValueError("coverage JSON 缺少有效的 python 对象。")
    rows = py_section.get("files") or []
    if not isinstance(rows, list):
        raise ValueError("coverage JSON 中 python.files 必须为列表。")
    result: dict[str, set[int]] = {}
    for row in rows:
        # 先读取每条记录的文件名，不能让畸形记录被 covered_lines 过滤悄悄略过。
        rel = str(row.get("file", "")).replace("\\", "/")
        if "covered_lines" in row:
            result[rel] = {int(ln) for ln in row["covered_lines"]}
    if rows and not result:
        raise ValueError(
            "coverage JSON 缺少 covered_lines 字段，请先使用 "
            "scripts/run_coverage.py --include-line-numbers --json-out <path> 生成。"
        )
    return result


def _git_output(action: str, *args: str) -> str | None:
    command = ["git", "-c", "core.quotepath=false"]
    if action == "diff":
        command.extend(["-c", "diff.noprefix=false"])
    try:
        proc = subprocess.run(
            [*command, action, *args, "--", "*.py"], cwd=str(REPO_ROOT),
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
        )
    except subprocess.TimeoutExpired:
        print(f"[FAIL] git {action} timed out after 60s.", file=sys.stderr)
        return None
    if proc.returncode:
        print(f"[FAIL] git {action} failed (exit={proc.returncode}): {proc.stderr.strip()}", file=sys.stderr)
        return None
    return proc.stdout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check that added guard/raise/reject lines in git diff are covered by tests."
    )
    parser.add_argument(
        "--coverage-json",
        required=True,
        help="Path to JSON generated by scripts/run_coverage.py --include-line-numbers --json-out",
    )
    parser.add_argument("--base", default="HEAD", help="Git base ref for diff (default: HEAD)")
    args = parser.parse_args(argv)

    if not args.base or args.base.startswith("-"):
        print(
            f"[FAIL] Invalid --base ref (must not start with '-'): {args.base!r}",
            file=sys.stderr,
        )
        return 2

    cov_path = Path(args.coverage_json)
    if not cov_path.is_file():
        print(f"[FAIL] Coverage JSON not found: {cov_path}", file=sys.stderr)
        return 2
    try:
        covered_map = load_covered_lines_map(cov_path)
    except Exception as exc:
        print(f"[FAIL] Invalid coverage JSON: {exc}", file=sys.stderr)
        return 2

    diff = _git_output("diff", "--no-ext-diff", "-U0", args.base)
    if diff is None:
        return 2
    added_by_file = parse_diff_added_lines(diff)
    if args.base == "HEAD":
        untracked = _git_output("ls-files", "--others", "--exclude-standard")
        if untracked is None:
            return 2
        merge_untracked_prod_py_lines(added_by_file, untracked.splitlines(), REPO_ROOT)

    missed = find_uncovered_diff_guards(added_by_file, covered_map, REPO_ROOT)
    if missed:
        print(f"[FAIL] {len(missed)} added guard/rejection line(s) failed gate:", file=sys.stderr)
        for item in missed:
            print(f"  {item}", file=sys.stderr)
        return 1

    print("[PASS] All added guard/rejection lines in diff are covered.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
