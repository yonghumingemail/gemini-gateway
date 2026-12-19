#!/usr/bin/env python3
"""双端覆盖率采集器（Python sys.monitoring + Node.js NODE_V8_COVERAGE）。

零第三方依赖：
- Python 端：基于 Python 3.12 标准库 sys.monitoring 采集项目生产 .py 文件行覆盖率，
  并校验总行覆盖率底线（默认 >= 81.1%，低于底线返回非零退出码）。
- JS 端：通过 NODE_V8_COVERAGE 环境变量收集 unittest 期间所有 Node VM 子进程产生的
  V8 覆盖率 JSON，聚合 admin_static/*.js 与 extension/*.js 的行覆盖率并输出汇总。
"""
from __future__ import annotations

import argparse
import bisect
import json
import os
import shutil
import sys
import tempfile
import time
import types
import unittest
from collections import Counter
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import unquote, urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MIN_PY_COVERAGE = 81.1

# 根目录中非网关生产运行时的独立调试/批量脚本（不纳入生产行覆盖率统计）
EXCLUDED_ROOT_PY: frozenset[str] = frozenset({"verify_all.py"})

# 生产 Python 目录（相对仓库根；空串表示根目录顶层 *.py）
PROD_PY_SUBDIRS: tuple[str, ...] = ("", "v3_state", "v3_index", "admin")

# 前端 JS 目标目录（相对仓库根）
FRONTEND_JS_SUBDIRS: tuple[str, ...] = ("admin_static", "extension")


def _norm_path(p: Path | str) -> str:
    return os.path.normcase(os.path.abspath(str(p)))


def _source_files(root: Path, subdirs: tuple[str, ...], extension: str) -> Iterable[Path]:
    for sub in subdirs:
        base = root / sub
        if not base.is_dir():
            continue
        recursive = sub == "admin" or extension == "js"
        pattern = f"**/*.{extension}" if recursive else f"*.{extension}"
        yield from (path for path in sorted(base.glob(pattern)) if path.is_file())


def discover_prod_py_files(repo_root: Path) -> list[Path]:
    """根目录、v3_state、v3_index 只取顶层；admin 递归。"""
    return [
        path for path in _source_files(repo_root, PROD_PY_SUBDIRS, "py")
        if "__pycache__" not in path.relative_to(repo_root).parts
        and not (path.parent == repo_root and path.name in EXCLUDED_ROOT_PY)
    ]


def discover_frontend_js_files(repo_root: Path) -> list[Path]:
    return list(_source_files(repo_root, FRONTEND_JS_SUBDIRS, "js"))


def _collect_code_lines(code: types.CodeType, out: set[int]) -> None:
    """递归收集 code 对象及其嵌套 code 对象的所有可执行行号（源自 co_lines）。"""
    for _, _, lineno in code.co_lines():
        if lineno is not None and lineno > 0:
            out.add(lineno)
    for const in code.co_consts:
        if isinstance(const, types.CodeType):
            _collect_code_lines(const, out)


def compute_py_executable_lines(py_path: Path) -> set[int]:
    """编译 .py 文件并提取全部字节码对应的可执行行号集合。"""
    source = py_path.read_text(encoding="utf-8-sig")
    code = compile(source, str(py_path), "exec")
    lines: set[int] = set()
    _collect_code_lines(code, lines)
    return lines


class PyLineMonitor:
    """基于 Python 3.12 sys.monitoring 的低开销行覆盖率采集器。"""

    def __init__(self, target_files: list[Path]) -> None:
        self._target_map: dict[str, Path] = {_norm_path(p): p for p in target_files}
        self.executed: dict[str, set[int]] = {k: set() for k in self._target_map}
        self._code_cache: dict[types.CodeType, str | None] = {}
        self._tool_id: int | None = None

    def _acquire_tool_id(self) -> int:
        mon = sys.monitoring
        preferred = [mon.COVERAGE_ID, 2, 3, 4, 5, 0]
        for tid in preferred:
            if mon.get_tool(tid) is None:
                mon.use_tool_id(tid, "gemini_gateway_coverage")
                return tid
        raise RuntimeError("No free sys.monitoring tool_id available")

    def start(self) -> None:
        mon = sys.monitoring
        tid = self._acquire_tool_id()
        self._tool_id = tid
        target_map = self._target_map
        executed = self.executed
        code_cache = self._code_cache
        disable = mon.DISABLE

        def _on_line(code: types.CodeType, line_number: int) -> Any:
            norm = code_cache.get(code)
            if norm is None:
                if code in code_cache:
                    return disable
                fn = code.co_filename
                if not fn or fn.startswith("<"):
                    code_cache[code] = None
                    return disable
                cand = _norm_path(fn)
                if cand in target_map:
                    code_cache[code] = cand
                    norm = cand
                else:
                    code_cache[code] = None
                    return disable
            executed[norm].add(line_number)
            # PEP 669: LINE 事件返回 DISABLE 仅禁用当前指令偏移，避免循环热点重复回调
            return disable

        mon.register_callback(tid, mon.events.LINE, _on_line)
        mon.set_events(tid, mon.events.LINE)

    def stop(self) -> None:
        if self._tool_id is None:
            return
        mon = sys.monitoring
        tid = self._tool_id
        self._tool_id = None
        try:
            mon.set_events(tid, 0)
            mon.register_callback(tid, mon.events.LINE, None)
        finally:
            try:
                mon.free_tool_id(tid)
            except Exception:
                pass


def _build_js_line_index(js_path: Path) -> tuple[list[int], list[int], set[int], int]:
    """构建 JS 文件每行的 UTF-16 偏移索引与有效代码行集合。

    返回:
        starts: 每行起始 UTF-16 offset（0-indexed，长度 = 行数）
        ends:   每行结束 UTF-16 offset（不含行尾换行或含换行）
        code_lines: 1-based 非空非纯注释的有效代码行号集合
        total_utf16: 文件总 UTF-16 code unit 长度
    """
    text = js_path.read_text(encoding="utf-8-sig")
    raw_lines = text.splitlines(keepends=True)
    starts: list[int] = []
    ends: list[int] = []
    code_lines: set[int] = set()
    offset = 0
    in_block_comment = False

    for idx, line in enumerate(raw_lines, start=1):
        u16_len = len(line.encode("utf-16-le")) // 2
        starts.append(offset)
        ends.append(offset + u16_len)
        offset += u16_len

        stripped = line.strip()
        if in_block_comment or stripped.startswith("/*"):
            end_pos = stripped.find("*/", 0 if in_block_comment else 2)
            in_block_comment = end_pos == -1
            if in_block_comment:
                continue
            stripped = stripped[end_pos + 2 :].strip()
        if stripped and not stripped.startswith("//"):
            code_lines.add(idx)

    return starts, ends, code_lines, offset


def _resolve_v8_script_url(
    url: str,
    by_norm: dict[str, Path],
    by_basename: dict[str, Path],
) -> Path | None:
    """将 V8 coverage 中的 script.url 映射到目标前端 JS 文件。"""
    if not url or url.startswith("node:") or url.startswith("eval"):
        return None
    candidate = url
    if url.startswith("file://"):
        parsed = urlparse(url)
        candidate = unquote(parsed.path)
        # Windows file:///C:/... 去掉前导斜杠
        if len(candidate) >= 3 and candidate[0] == "/" and candidate[2] == ":":
            candidate = candidate[1:]
    norm = _norm_path(candidate)
    if norm in by_norm:
        return by_norm[norm]
    base = os.path.basename(candidate.replace("\\", "/"))
    return by_basename.get(base)


def _apply_v8_script_ranges(
    functions: list[dict[str, Any]],
    starts: list[int],
    ends: list[int],
    total_utf16: int,
    covered_lines: set[int],
) -> None:
    """将单个 V8 script 的嵌套 ranges 精确合并为行命中集合（并集写入 covered_lines）。"""
    # 夹取 UTF-16 区间并离散化断点；短区间覆盖长区间，同长度保持原起点优先级。
    ranges = []
    for fn in functions:
        for entry in fn.get("ranges") or ():
            start = max(0, int(entry.get("startOffset", 0)))
            end = min(total_utf16, int(entry.get("endOffset", 0)))
            count = int(entry.get("count", 0))
            if start < end:
                ranges.append((start, end, count))
    if not ranges:
        return

    points = sorted({point for start, end, _ in ranges for point in (start, end)})
    idx = {point: i for i, point in enumerate(points)}
    hits = [False] * (len(points) - 1)
    for start, end, count in sorted(ranges, key=lambda r: (r[0] - r[1], r[0])):
        left, right = idx[start], idx[end]
        hits[left:right] = [count > 0] * (right - left)

    # [start, end) 命中且仅命中行尾 > start、行首 < end 的行；并入之前的脚本样本。
    for i, hit in enumerate(hits):
        if hit:
            first = bisect.bisect_right(ends, points[i])
            after = bisect.bisect_left(starts, points[i + 1])
            covered_lines.update(range(first + 1, after + 1))


def aggregate_js_coverage(
    v8_dir: Path,
    js_files: list[Path],
    repo_root: Path,
    include_line_numbers: bool = False,
) -> dict[str, Any]:
    """解析 NODE_V8_COVERAGE 目录下的 JSON 并汇总前端 JS 行覆盖率。"""
    by_norm = {_norm_path(p): p for p in js_files}
    # 仅将全局唯一的 basename 纳入回落表；若多目录出现同名文件，强制走完整路径匹配避免静默覆盖
    basename_counts = Counter(path.name for path in js_files)
    by_basename = {p.name: p for p in js_files if basename_counts[p.name] == 1}

    line_index: dict[Path, tuple[list[int], list[int], set[int], int]] = {
        p: _build_js_line_index(p) for p in js_files
    }
    covered_by_file: dict[Path, set[int]] = {p: set() for p in js_files}
    v8_json_count = 0
    matched_script_hits = 0

    for json_path in sorted(v8_dir.glob("*.json")):
        v8_json_count += 1
        try:
            payload = json.loads(json_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        for entry in payload.get("result") or ():
            target = _resolve_v8_script_url(str(entry.get("url", "")), by_norm, by_basename)
            if target is None:
                continue
            matched_script_hits += 1
            starts, ends, _, total_utf16 = line_index[target]
            _apply_v8_script_ranges(entry.get("functions") or [], starts, ends, total_utf16, covered_by_file[target])

    files = ((p, line_index[p][2], covered_by_file[p]) for p in js_files)
    return {
        "v8_json_files": v8_json_count,
        "matched_script_entries": matched_script_hits,
        **_line_report(files, repo_root, include_line_numbers),
    }


def build_py_report(
    py_files: list[Path],
    executed: dict[str, set[int]],
    repo_root: Path,
    include_line_numbers: bool = False,
) -> dict[str, Any]:
    """汇总 Python 生产文件行覆盖率。"""
    files = ((p, compute_py_executable_lines(p), executed.get(_norm_path(p), set())) for p in py_files)
    return _line_report(files, repo_root, include_line_numbers)


def _line_report(
    files: Iterable[tuple[Path, set[int], set[int]]], root: Path, include_numbers: bool,
) -> dict[str, Any]:
    def counts(covered: int, executable: int) -> dict[str, Any]:
        pct = covered / executable * 100.0 if executable else 0.0
        return {"covered": covered, "executable": executable, "percent": round(pct, 2)}

    rows = []
    total_cov = total_exec = 0
    for path, executable, observed in files:
        covered = observed & executable
        total_cov += len(covered)
        total_exec += len(executable)
        row = {"file": path.relative_to(root).as_posix(), **counts(len(covered), len(executable))}
        if include_numbers:
            row["covered_lines"] = sorted(covered)
        rows.append(row)
    return {**counts(total_cov, total_exec), "files": rows}


def _print_summary(
    py_report: dict[str, Any],
    js_report: dict[str, Any],
    min_py_cov: float,
    elapsed_s: float,
    min_js_cov: float | None = None,
) -> None:
    print("\n=== Dual Coverage Summary (Python sys.monitoring + Node NODE_V8_COVERAGE) ===")
    print(f"Elapsed: {elapsed_s:.2f}s")
    js_stats = f"(v8_files={js_report['v8_json_files']}, matched_entries={js_report['matched_script_entries']})"
    if min_js_cov is not None:
        js_stats = f"| Floor: >= {min_js_cov:.1f}% {js_stats}"
    for label, report, detail in (
        ("[Python]", py_report, f"| Floor: >= {min_py_cov:.1f}%"),
        ("[JS]", js_report, js_stats),
    ):
        print(
            f"\n{label:<8} Total Line Coverage: {report['covered']}/{report['executable']} "
            f"({report['percent']:.2f}%) {detail}"
        )
        print(f"  {'File':<36} {'Covered':>8} {'Total':>8} {'Pct':>8}")
        print(f"  {'-' * 36} {'-' * 8} {'-' * 8} {'-' * 8}")
        rows = report["files"]
        if label == "[Python]":
            rows = sorted(rows, key=lambda row: (row["percent"], row["file"]))
        for row in rows:
            print(f"  {row['file']:<36} {row['covered']:>8d} {row['executable']:>8d} {row['percent']:>7.2f}%")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run unittest suite with Python sys.monitoring + Node NODE_V8_COVERAGE."
    )
    parser.add_argument(
        "--min-py-coverage",
        type=float,
        default=DEFAULT_MIN_PY_COVERAGE,
        help=f"Minimum Python total line coverage percent (default: {DEFAULT_MIN_PY_COVERAGE})",
    )
    parser.add_argument("--min-js-coverage", type=float, default=None,
                        help="Minimum JavaScript line coverage percent (optional)")
    parser.add_argument("--pattern", default="test*.py", help="unittest discover filename pattern (default: test*.py)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output (verbosity=2)")
    parser.add_argument("--json-out", default="", help="Optional path to write machine-readable JSON coverage summary")
    parser.add_argument(
        "--include-line-numbers", action="store_true", help="Include sorted covered_lines per file in JSON output",
    )
    parser.add_argument(
        "--no-fail-under", action="store_true",
        help="Do not fail exit code when coverage is below threshold (debug only)",
    )
    args = parser.parse_args(argv)
    if args.min_js_coverage is not None and not 0 <= args.min_js_coverage <= 100:
        parser.error("--min-js-coverage must be between 0 and 100")

    repo_root = REPO_ROOT
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    py_files = discover_prod_py_files(repo_root)
    js_files = discover_frontend_js_files(repo_root)

    v8_dir = Path(tempfile.mkdtemp(prefix="gw_v8_cov_"))
    prev_v8_env = os.environ.get("NODE_V8_COVERAGE")
    os.environ["NODE_V8_COVERAGE"] = str(v8_dir)

    monitor = PyLineMonitor(py_files)
    t0 = time.monotonic()
    tests_run = 0
    tests_ok = False
    try:
        monitor.start()
        try:
            loader = unittest.TestLoader()
            suite = loader.discover(start_dir=str(repo_root / "tests"), pattern=args.pattern)
            runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1)
            result = runner.run(suite)
            tests_run = result.testsRun
            tests_ok = result.wasSuccessful() and tests_run > 0
        finally:
            monitor.stop()

        # 若测试期间启动了持久 ESM Node Worker，须在聚合前优雅关闭以刷新 NODE_V8_COVERAGE 落盘
        harness_mod = sys.modules.get("tests.helpers.node_vm_harness")
        if harness_mod is not None and hasattr(harness_mod, "shutdown_esm_worker"):
            harness_mod.shutdown_esm_worker()

        elapsed_s = time.monotonic() - t0
        py_report = build_py_report(py_files, monitor.executed, repo_root, args.include_line_numbers)
        js_report = aggregate_js_coverage(v8_dir, js_files, repo_root, args.include_line_numbers)
    finally:
        if prev_v8_env is None:
            os.environ.pop("NODE_V8_COVERAGE", None)
        else:
            os.environ["NODE_V8_COVERAGE"] = prev_v8_env
        shutil.rmtree(v8_dir, ignore_errors=True)

    _print_summary(py_report, js_report, args.min_py_coverage, elapsed_s, args.min_js_coverage)

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "tests_ok": tests_ok, "min_py_coverage": args.min_py_coverage,
            "min_js_coverage": args.min_js_coverage,
            "python": py_report, "javascript": js_report,
        }
        out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if not tests_ok:
        if tests_run == 0:
            print("[FAIL] No unit tests were discovered/run (testsRun == 0).", file=sys.stderr)
        else:
            print("[FAIL] Unit tests failed.", file=sys.stderr)
        return 1

    if args.no_fail_under:
        print(
            f"[INFO] Floor check skipped (--no-fail-under): "
            f"Python coverage {py_report['percent']:.2f}% | JS coverage {js_report['percent']:.2f}%."
        )
        return 0

    if args.min_js_coverage is not None:
        covered, total = js_report["covered"], js_report["executable"]
        if (not total and args.min_js_coverage > 0) or covered * 100.0 < args.min_js_coverage * total:
            no_v8_note = " (no V8 JS coverage data collected)" if js_report.get("v8_json_files", 0) == 0 else ""
            print(
                f"[FAIL] JS coverage {covered}/{total} below {args.min_js_coverage}%{no_v8_note}",
                file=sys.stderr,
            )
            return 1

    total_cov = py_report["covered"]
    total_exec = py_report["executable"]
    below_floor = (total_exec == 0 and args.min_py_coverage > 0) or (
        total_cov * 100.0 < args.min_py_coverage * total_exec
    )
    if below_floor:
        actual_pct = (total_cov / total_exec * 100.0) if total_exec else 0.0
        print(
            f"[FAIL] Python line coverage {actual_pct:.4f}% ({total_cov}/{total_exec}) "
            f"is below floor {args.min_py_coverage:.1f}%.",
            file=sys.stderr,
        )
        return 1

    js_pass = (
        f"JS coverage {js_report['percent']:.2f}% >= {args.min_js_coverage:.1f}%"
        if args.min_js_coverage is not None
        else f"JS coverage {js_report['percent']:.2f}%"
    )
    print(f"[PASS] Python coverage {py_report['percent']:.2f}% >= {args.min_py_coverage:.1f}% | {js_pass}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
