"""Ruff E/F/B 轻量差异门禁：保留全量统计报告，仅阻断本次变更引入的新增违规。

设计理由：
1. 仓库存在大量历史 Python 违规（尤其默认 88 字符 E501 约 8600+ 条与存量 E402/F401/B023），
   严禁全仓 --fix 引入高风险大面积改动；
2. 默认检查 --select E,F,B --ignore E501（聚焦语法/导入/常见缺陷，不以 88 列换行噪声阻塞中文注释）；
3. 通过标准输入或 --diff-file 接收 unified=0 差异（避免直接起 git 子进程），输出全量报告并仅拦截差异行上的违规。
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def parse_unified_diff_lines(diff_text: str) -> dict[str, set[int]]:
    """解析 git diff --unified=0 输出，返回 {posix_rel_path: {新增/修改行号}}。"""
    changed: dict[str, set[int]] = {}
    current_path: str | None = None
    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ "):
            # 兼容普通 unified diff 附带的制表符时间戳及含空格路径的引号包裹（推荐上游配合 -c core.quotepath=false）
            target = raw_line[4:].split("\t", 1)[0].strip()
            if len(target) >= 2 and target[0] == '"' and target[-1] == '"':
                target = target[1:-1]
            if target == "/dev/null":
                current_path = None
                continue
            if target.startswith("b/"):
                target = target[2:]
            current_path = target.replace("\\", "/").lstrip("./")
            changed.setdefault(current_path, set())
            continue
        if current_path is None:
            continue
        m = _HUNK_RE.match(raw_line)
        if not m:
            continue
        start = int(m.group(1))
        count = 1 if m.group(2) is None else int(m.group(2))
        if count > 0:
            changed[current_path].update(range(start, start + count))
    return {p: lines for p, lines in changed.items() if lines}


def _rel_posix(filename: str, root: Path) -> str:
    path = Path(filename)
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return filename.replace("\\", "/").lstrip("./")


def filter_diff_violations(
    diagnostics: list[dict],
    changed_lines: dict[str, set[int]],
    root: Path = ROOT,
) -> list[dict]:
    """筛出落在差异新增/修改行区间内的 Ruff 告警。"""
    hits: list[dict] = []
    for diag in diagnostics:
        rel = _rel_posix(str(diag.get("filename", "")), root)
        lines = changed_lines.get(rel)
        if not lines:
            continue
        loc = diag.get("location") or {}
        end_loc = diag.get("end_location") or loc
        start_row = int(loc.get("row", 0) or 0)
        end_row = int(end_loc.get("row", start_row) or start_row)
        if any(row in lines for row in range(start_row, max(start_row, end_row) + 1)):
            hits.append({**diag, "_rel": rel})
    return hits


def run_ruff_json(ruff_bin: str, select: str, ignore: str, root: Path = ROOT) -> list[dict]:
    # tests/*.py 习惯先 sys.path.insert 再导本地模块，豁免测试文件 E402，生产代码继续严格拦截 E402
    cmd = [
        ruff_bin,
        "check",
        "--select",
        select,
        "--per-file-ignores",
        "tests/*.py:E402",
        "--output-format",
        "json",
        ".",
    ]
    if ignore:
        cmd.extend(["--ignore", ignore])
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    # Ruff: 0 = 无违规, 1 = 有违规, 2 = 配置或命令行异常
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"ruff check failed (exit {proc.returncode}): {proc.stderr.strip()}")
    raw = proc.stdout.strip()
    return json.loads(raw) if raw else []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ruff E/F/B full report + diff-only blocking gate.")
    parser.add_argument("--ruff", default="ruff", help="Path or command name for ruff executable")
    parser.add_argument("--select", default="E,F,B", help="Ruff rule families (default: E,F,B)")
    parser.add_argument("--ignore", default="E501", help="Ignored rules (default: E501)")
    parser.add_argument("--diff-file", default="", help="Path to unified=0 diff file; defaults to stdin")
    parser.add_argument("--no-diff", action="store_true", help="Report full statistics only without diff blocking")
    args = parser.parse_args(argv)

    diagnostics = run_ruff_json(args.ruff, args.select, args.ignore, ROOT)
    counts = Counter(str(d.get("code") or "UNKNOWN") for d in diagnostics)
    print(f"[Ruff Full Report] select={args.select} ignore={args.ignore or 'none'} total={len(diagnostics)}")
    for code, cnt in counts.most_common():
        print(f"  {cnt:>5d}  {code}")

    if args.no_diff:
        print("[INFO] Diff gate skipped (--no-diff); full report emitted.")
        return 0

    if args.diff_file:
        diff_text = Path(args.diff_file).read_text(encoding="utf-8", errors="replace")
    elif not sys.stdin.isatty():
        diff_text = sys.stdin.read()
    else:
        diff_text = ""

    changed_lines = parse_unified_diff_lines(diff_text)
    if not changed_lines:
        print("[PASS] No changed Python lines in diff; 0 new Ruff violations.")
        return 0

    hits = filter_diff_violations(diagnostics, changed_lines, ROOT)
    if not hits:
        print(f"[PASS] Checked {len(changed_lines)} changed Python file(s); 0 new Ruff violations.")
        return 0

    print(f"[FAIL] Found {len(hits)} Ruff violation(s) on changed lines:", file=sys.stderr)
    for item in hits:
        loc = item.get("location") or {}
        print(
            f"  {item['_rel']}:{loc.get('row', 0)}:{loc.get('column', 0)} "
            f"[{item.get('code')}] {item.get('message')}",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
