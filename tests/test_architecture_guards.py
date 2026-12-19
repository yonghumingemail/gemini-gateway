"""架构红线机械门禁：依赖方向、高危裸调用、关键方法接线与仓库卫生。"""
from __future__ import annotations

import ast
import os
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tests.helpers.node_vm_harness import ADMIN_STATIC_DIR

ROOT = Path(__file__).resolve().parent.parent
_SKIP_DIRS = frozenset({
    "tests", "__pycache__", "backups", "tmp", "node_modules",
    "dist", "build", "extension", "data", "data-gpt", "runtime", "venv",
})
_FORBIDDEN_CORE_IMPORTS = frozenset({"admin", "server"})
_CORE_EXACT = frozenset({
    "agent_dispatch.py", "jobs.py", "exec_runner.py", "win_job.py",
    "config.py", "cli_presets.py", "redact.py", "path_guard.py",
})
# 实测全仓现有 os.replace 底层原语最小白名单；新增业务模块应复用 win_platform 封装：
# - win_platform.py: 统一原子写原语
# - fs_backup.py: 备份还原搬移原语
# - exec_runner.py / jobs.py / server.py: 仅含审计/诊断日志轮转搬移
_OS_REPLACE_ALLOWLIST = frozenset({
    "win_platform.py", "fs_backup.py",
    "exec_runner.py", "jobs.py", "server.py",
})
# 实测全仓直接调用含 "git" 字面量 subprocess 的最小合法白名单；新增业务模块必须复用 fs_git 封装
_BARE_GIT_SUBPROCESS_ALLOWLIST = frozenset({
    "config.py",
    "fs_git.py",
    "fs_read.py",
    "v3_index/git_engine.py",
    "scripts/check_diff_guard_coverage.py",
    "scripts/benchmark_phase3_proof.py",
    "scripts/export_release_tree.py",
})
_SUBPROCESS_EXEC_FUNCS = frozenset({"run", "Popen", "check_output", "check_call", "call"})
_CRITICAL_DB_METHODS = ("delete_project_symbols", "prune_telemetry", "exchange_oauth_refresh_token")


def _iter_prod_py() -> list[Path]:
    return [
        p for p in sorted(ROOT.rglob("*.py"))
        if not any(part in _SKIP_DIRS or part.startswith(".") for part in p.relative_to(ROOT).parts[:-1])
    ]


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _parse_ast(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))


def _is_core_module(rel_path: str) -> bool:
    if rel_path in _CORE_EXACT or rel_path.startswith(("v3_state/", "v3_index/")):
        return True
    return "/" not in rel_path and rel_path.startswith("fs_") and rel_path.endswith(".py")


def _find_qualified_calls(tree: ast.Module, mod: str, func: str) -> list[int]:
    mod_aliases: set[str] = set()
    func_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name == mod:
                    mod_aliases.add(a.asname or a.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == mod:
            for a in node.names:
                if a.name == func:
                    func_aliases.add(a.asname or a.name)
    if not mod_aliases and not func_aliases:
        return []
    hits: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if isinstance(fn, ast.Attribute) and fn.attr == func and isinstance(fn.value, ast.Name) and fn.value.id in mod_aliases:
            hits.append(node.lineno)
        elif isinstance(fn, ast.Name) and fn.id in func_aliases:
            hits.append(node.lineno)
    return sorted(hits)


class TestArchitectureGuards(unittest.TestCase):
    def test_guard1_core_modules_never_import_admin_or_server(self) -> None:
        violations: list[str] = []
        for path in _iter_prod_py():
            rp = _rel(path)
            if not _is_core_module(rp):
                continue
            for node in ast.walk(_parse_ast(path)):
                if isinstance(node, ast.Import):
                    for a in node.names:
                        if a.name.split(".", 1)[0] in _FORBIDDEN_CORE_IMPORTS:
                            violations.append(f"{rp}:{node.lineno} import {a.name}")
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    if node.module.split(".", 1)[0] in _FORBIDDEN_CORE_IMPORTS:
                        violations.append(f"{rp}:{node.lineno} from {node.module} import ...")
        self.assertEqual(violations, [], "底层核心模块禁止反向依赖 admin/server:\n" + "\n".join(violations))

    @staticmethod
    def _find_admin_route_cross_imports(tree: ast.Module, rel_path: str) -> list[str]:
        """检查单个 admin/routes_*.py AST 是否横向 import 其他 admin.routes_* 模块。"""
        violations: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    parts = a.name.split(".")
                    if (len(parts) >= 2 and parts[0] == "admin" and parts[1].startswith("routes_")) or parts[0].startswith("routes_"):
                        violations.append(f"{rel_path}:{node.lineno} import {a.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if node.level == 0:
                    parts = mod.split(".")
                    if (len(parts) >= 2 and parts[0] == "admin" and parts[1].startswith("routes_")) or parts[0].startswith("routes_"):
                        violations.append(f"{rel_path}:{node.lineno} from {mod} import ...")
                else:
                    if mod.startswith("routes_") or (
                        not mod and any(a.name.startswith("routes_") for a in node.names)
                    ):
                        violations.append(f"{rel_path}:{node.lineno} from {'.' * node.level}{mod} import ...")
        return violations

    def test_guard1b_admin_routes_never_cross_import(self) -> None:
        """Guard 1b：若 admin/ 目录存在，admin/routes_*.py 之间禁止横向互相 import。"""
        # 反证自测：跨路由 import 必须拦截，共享基础设施 import 放行
        bad_tree = ast.parse("from .routes_tasks import router\nimport admin.routes_monitor\nfrom .deps import get_cfg\n")
        bad_hits = self._find_admin_route_cross_imports(bad_tree, "admin/routes_demo.py")
        self.assertEqual(len(bad_hits), 2, f"应拦截 admin/routes_*.py 横向 import，实际：{bad_hits}")

        admin_dir = ROOT / "admin"
        if not admin_dir.is_dir():
            return
        violations: list[str] = []
        for path in sorted(admin_dir.rglob("routes_*.py")):
            if "__pycache__" in path.relative_to(ROOT).parts:
                continue
            rp = _rel(path)
            violations.extend(self._find_admin_route_cross_imports(_parse_ast(path), rp))
        self.assertEqual(violations, [], "admin/routes_*.py 之间禁止互相 import:\n" + "\n".join(violations))

    def test_guard2_no_bare_compare_digest(self) -> None:
        violations = [
            f"{_rel(p)}:{ln}"
            for p in _iter_prod_py() if _rel(p) != "win_platform.py"
            for ln in _find_qualified_calls(_parse_ast(p), "hmac", "compare_digest")
        ]
        self.assertEqual(
            violations, [],
            "禁止裸调 hmac.compare_digest，请改用 win_platform.const_time_equals:\n" + "\n".join(violations),
        )

    def test_guard2_no_bare_os_replace_outside_allowlist(self) -> None:
        violations = [
            f"{_rel(p)}:{ln}"
            for p in _iter_prod_py() if _rel(p) not in _OS_REPLACE_ALLOWLIST
            for ln in _find_qualified_calls(_parse_ast(p), "os", "replace")
        ]
        self.assertEqual(violations, [], "白名单外业务模块禁止裸调 os.replace:\n" + "\n".join(violations))

    def test_guard4_critical_db_methods_have_production_callers(self) -> None:
        called: set[str] = set()
        targets = set(_CRITICAL_DB_METHODS)
        for path in _iter_prod_py():
            if _rel(path) == "v3_state/db.py":
                continue
            for node in ast.walk(_parse_ast(path)):
                if isinstance(node, ast.Call):
                    fn = node.func
                    name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
                    if name in targets:
                        called.add(name)
        missing = [m for m in _CRITICAL_DB_METHODS if m not in called]
        self.assertEqual(missing, [], f"v3_state/db.py 关键方法缺少生产代码调用点: {missing}")

    def test_guard5_gitignore_hygiene(self) -> None:
        import subprocess

        entries = {
            ln.strip() for ln in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        }
        self.assertTrue("*.bak" in entries or "config.local.json.bak" in entries, ".gitignore 缺少 *.bak/config.local.json.bak")
        required_ignores = (
            ".smart-orchestration/",
            ".venv/",
            "data/",
            "data-gpt/",
            "runtime/",
            "projects.json",
            "projects.json.lock",
            "config.local.json",
            "config.local.json.*",
            "native-host/gw_host.exe",
            "native-host/com.gemini_gateway.host.json",
            "native-host/*.gemini_gateway.json",
            ".env",
            ".env.*",
            "credentials.json",
        )
        missing_ignores = [item for item in required_ignores if item not in entries]
        self.assertEqual(missing_ignores, [], f".gitignore 缺少关键本机产物忽略项: {missing_ignores}")

        # 双重门禁：校验 git 索引中不存在上述禁止入库的二进制、锁文件与关键凭据产物
        forbidden_pathspecs = (
            ".venv",
            "data",
            "data-gpt",
            "runtime",
            "projects.json",
            "projects.json.lock",
            "config.local.json",
            "config.local.json.*",
            "native-host/gw_host.exe",
            "native-host/com.gemini_gateway.host.json",
            "native-host/*.gemini_gateway.json",
            ".env",
            ".env.*",
            "credentials.json",
            "credentials.json.*",
            ":(glob)**/credentials.json",
            ":(glob)**/.env",
            ":(glob)**/.env.*",
            ":(glob)**/*.pem",
            ":(glob)**/*.key",
            ":(glob)**/*.p12",
            ":(glob)**/*.pfx",
            ":(glob)**/*.exe",
            ":(glob)**/*.db",
            ":(glob)**/*.sqlite3",
        )
        proc = subprocess.run(
            ["git", "ls-files", "--", *forbidden_pathspecs],
            env=os.environ.copy(),
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, f"git ls-files 执行失败: {proc.stderr}")
        tracked_forbidden = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        self.assertEqual(tracked_forbidden, [], f"禁止入库的本机产物已被 git 追踪: {tracked_forbidden}")

    def test_guard6_no_uncontrolled_git_subprocess(self) -> None:
        def _is_git_cmd_expr(expr: ast.expr | None, git_vars: set[str]) -> bool:
            if expr is None:
                return False
            if isinstance(expr, (ast.List, ast.Tuple)) and expr.elts:
                first = expr.elts[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    return first.value.strip().lower() in ("git", "git.exe")
            if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
                s = expr.value.strip().lower()
                return s == "git" or s.startswith(("git ", "git.exe "))
            if isinstance(expr, ast.Name) and expr.id in git_vars:
                return True
            return False

        violations: list[str] = []
        for path in _iter_prod_py():
            rp = _rel(path)
            if rp in _BARE_GIT_SUBPROCESS_ALLOWLIST:
                continue
            tree = _parse_ast(path)
            mod_aliases: set[str] = set()
            func_aliases: set[str] = set()
            git_vars: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for a in node.names:
                        if a.name == "subprocess":
                            mod_aliases.add(a.asname or a.name)
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "subprocess":
                    for a in node.names:
                        if a.name in _SUBPROCESS_EXEC_FUNCS:
                            func_aliases.add(a.asname or a.name)
                elif isinstance(node, ast.Assign) and _is_git_cmd_expr(node.value, set()):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            git_vars.add(tgt.id)
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    if _is_git_cmd_expr(node.value, set()):
                        git_vars.add(node.target.id)
            if not mod_aliases and not func_aliases:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                fn = node.func
                is_subp = (
                    isinstance(fn, ast.Attribute)
                    and fn.attr in _SUBPROCESS_EXEC_FUNCS
                    and isinstance(fn.value, ast.Name)
                    and fn.value.id in mod_aliases
                ) or (isinstance(fn, ast.Name) and fn.id in func_aliases)
                if not is_subp:
                    continue
                cmd_arg = node.args[0] if node.args else next(
                    (kw.value for kw in node.keywords if kw.arg == "args"), None
                )
                if _is_git_cmd_expr(cmd_arg, git_vars):
                    violations.append(f"{rp}:{node.lineno}")
        self.assertEqual(
            violations, [],
            "白名单外业务模块禁止裸调含 'git' 的 subprocess，请复用 fs_git 只读封装:\n" + "\n".join(violations),
        )

    def test_guard7_mcp_version_locked_to_1x(self) -> None:
        """机械门禁：mcp 锁定 1.x（协议上限 2025-11-25），严禁升级至 mcp 2.x。"""
        import importlib.metadata

        req_in = (ROOT / "requirements.in").read_text(encoding="utf-8")
        mcp_in_lines = [
            ln.strip() for ln in req_in.splitlines()
            if ln.strip() and not ln.strip().startswith("#") and re.match(r"(?i)^mcp\b", ln.strip())
        ]
        self.assertTrue(mcp_in_lines, "requirements.in 缺少 mcp 依赖声明")
        self.assertTrue(
            any(re.search(r"<\s*2(\.0)?\b", ln) for ln in mcp_in_lines),
            f"requirements.in 中 mcp 缺少 <2.0 上界约束: {mcp_in_lines}",
        )

        req_txt = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        m_pin = re.search(r"(?mi)^mcp==(\d+)\.(\d+)\.(\d+)", req_txt)
        self.assertIsNotNone(m_pin, "requirements.txt 缺少 mcp==1.x.y 精确锁版本")
        assert m_pin is not None
        self.assertEqual(int(m_pin.group(1)), 1, f"requirements.txt 禁止升级至 mcp 2.x，当前: {m_pin.group(0)}")

        installed = importlib.metadata.version("mcp")
        major = int(installed.split(".", 1)[0])
        self.assertEqual(major, 1, f"运行环境已安装非 1.x 版本 mcp=={installed}，违反协议红线")

    @staticmethod
    def _find_rust_pyfunctions_missing_gil_release(src: str) -> tuple[int, list[str]]:
        """静态扫描 Rust #[pyfunction] 块，校验均释放 GIL（allow_threads / detach）。"""
        lines = src.splitlines()
        total = 0
        violations: list[str] = []
        i = 0
        n = len(lines)
        while i < n:
            if re.match(r"^\s*#\[pyfunction\b", lines[i]):
                j = i + 1
                while j < n and (
                    not lines[j].strip()
                    or lines[j].lstrip().startswith("#[")
                    or lines[j].lstrip().startswith("//")
                ):
                    j += 1
                fn_header = []
                fn_name = ""
                while j < n:
                    fn_header.append(lines[j])
                    if not fn_name:
                        m_fn = re.search(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)", lines[j])
                        if m_fn:
                            fn_name = m_fn.group(1)
                    if "{" in lines[j]:
                        break
                    j += 1
                if fn_name and j < n:
                    total += 1
                    depth = 0
                    body_lines: list[str] = []
                    k = j
                    while k < n:
                        code_part = re.sub(r"//.*$", "", lines[k])
                        body_lines.append(code_part)
                        depth += code_part.count("{") - code_part.count("}")
                        if depth <= 0 and "{" in "".join(body_lines):
                            break
                        k += 1
                    body_text = "\n".join(body_lines)
                    if ".allow_threads(" not in body_text and ".detach(" not in body_text:
                        violations.append(f"{fn_name} (line {i + 1})")
                    i = k + 1
                    continue
            i += 1
        return total, violations

    def test_guard8_rust_pyfunctions_release_gil(self) -> None:
        """机械门禁：gw_core/src/lib.rs 中所有 #[pyfunction] 必须通过 allow_threads/detach 释放 GIL。"""
        lib_rs = (ROOT / "gw_core" / "src" / "lib.rs").read_text(encoding="utf-8")
        total, violations = self._find_rust_pyfunctions_missing_gil_release(lib_rs)
        self.assertGreaterEqual(total, 8, f"Fail-Closed: 预期至少 8 个 #[pyfunction]，实际仅解析到 {total}")
        self.assertEqual(violations, [], f"gw_core/src/lib.rs 存在未释放 GIL 的 #[pyfunction]: {violations}")

        # 反证自测：缺少 allow_threads 的合成 #[pyfunction] 必须被拦截
        bad_rs = "#[pyfunction]\nfn heavy_sync(py: Python<'_>) -> usize {\n    42\n}\n"
        bad_total, bad_hits = self._find_rust_pyfunctions_missing_gil_release(bad_rs)
        self.assertEqual(bad_total, 1)
        self.assertEqual(len(bad_hits), 1)
        self.assertIn("heavy_sync", bad_hits[0])

    def test_guard9_jobs_watchdog_joins_before_closing_job_handle(self) -> None:
        """机械门禁：jobs.py::_collect_job_loop 必须先 join watchdog 线程，再释放 Win32 Job Handle。"""
        tree = _parse_ast(ROOT / "jobs.py")
        collect_fn: ast.FunctionDef | None = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "_collect_job_loop":
                collect_fn = node
                break
        self.assertIsNotNone(collect_fn, "jobs.py 未找到 _collect_job_loop")
        assert collect_fn is not None

        stop_wd_fn: ast.FunctionDef | None = None
        for stmt in collect_fn.body:
            if isinstance(stmt, ast.FunctionDef) and stmt.name == "_stop_watchdog":
                stop_wd_fn = stmt
                break
        self.assertIsNotNone(stop_wd_fn, "_collect_job_loop 缺少 _stop_watchdog 辅助函数")
        assert stop_wd_fn is not None
        has_join = any(
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "join"
            for n in ast.walk(stop_wd_fn)
        )
        self.assertTrue(has_join, "_stop_watchdog 必须调用 watchdog_thread.join(...)")

        # 遍历 _collect_job_loop 顶层逻辑（跳过嵌套 def 定义体），校验 _stop_watchdog() 早于释放 Job Handle
        stop_lines: list[int] = []
        close_lines: list[int] = []

        def _walk_outer(node: ast.AST) -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
                    if child.func.id == "_stop_watchdog":
                        stop_lines.append(child.lineno)
                    elif child.func.id in ("_handoff_or_close_job_handle", "close_job_handle"):
                        close_lines.append(child.lineno)
                _walk_outer(child)

        _walk_outer(collect_fn)
        self.assertTrue(stop_lines, "_collect_job_loop 主体未调用 _stop_watchdog()")
        self.assertTrue(close_lines, "_collect_job_loop 主体未调用 Job Handle 关闭原语")
        self.assertLess(
            min(stop_lines),
            min(close_lines),
            f"释放 Win32 Job Handle (line {min(close_lines)}) 必须晚于 _stop_watchdog() (line {min(stop_lines)})",
        )

    @staticmethod
    def _find_ps51_chain_ops(src: str) -> list[int]:
        """剥离 PowerShell 注释与字符串字面量后，检测 PS 5.1 非法链式操作符 && / ||。"""
        # 用等行数空白替换块注释 <# ... #>，保留准确行号
        cleaned = re.sub(
            r"<#[\s\S]*?#>",
            lambda m: "\n" * m.group(0).count("\n"),
            src,
        )
        bad_lines: list[int] = []
        for lineno, raw_line in enumerate(cleaned.splitlines(), start=1):
            out: list[str] = []
            i = 0
            n = len(raw_line)
            in_single = False
            in_double = False
            while i < n:
                ch = raw_line[i]
                if in_single:
                    if ch == "'" and i + 1 < n and raw_line[i + 1] == "'":
                        i += 2
                        continue
                    if ch == "'":
                        in_single = False
                    i += 1
                    continue
                if in_double:
                    if ch == "`" and i + 1 < n:
                        i += 2
                        continue
                    if ch == '"':
                        in_double = False
                    i += 1
                    continue
                if ch == "#":
                    break
                if ch == "'":
                    in_single = True
                    i += 1
                    continue
                if ch == '"':
                    in_double = True
                    i += 1
                    continue
                out.append(ch)
                i += 1
            code = "".join(out)
            if "&&" in code or "||" in code:
                bad_lines.append(lineno)
        return bad_lines

    @staticmethod
    def _powershell_files() -> list[Path]:
        return [
            p for p in sorted(ROOT.rglob("*.ps1"))
            if not any(part in _SKIP_DIRS or part.startswith(".") for part in p.relative_to(ROOT).parts[:-1])
        ]

    def test_guard10_powershell_51_compat_and_check_ps1_coverage(self) -> None:
        """机械门禁：全仓 *.ps1 严禁使用 PS 7 专属 &&/||，且全部纳管至 check.ps1 AST 检查清单。"""
        ps_files = self._powershell_files()
        self.assertGreaterEqual(len(ps_files), 5, f"Fail-Closed: 预期至少 5 个 .ps1 文件，实际 {len(ps_files)}")

        op_violations: list[str] = []
        for p in ps_files:
            bad_lines = self._find_ps51_chain_ops(p.read_text(encoding="utf-8-sig"))
            for ln in bad_lines:
                op_violations.append(f"{_rel(p)}:{ln}")
        self.assertEqual(op_violations, [], f"PowerShell 5.1 脚本严禁使用 && 或 ||:\n" + "\n".join(op_violations))

        # 反证自测：代码行中的 && 必须命中，注释与字符串内的 && 不误报
        sample = 'Write-Host "a && b"\n# comment && ok\npython a.py && python b.py\n'
        self.assertEqual(self._find_ps51_chain_ops(sample), [3])

    def test_private_check_ps1_covers_all_powershell_scripts(self) -> None:
        ps_files = self._powershell_files()
        check_ps1_text = (ROOT / "check.ps1").read_text(encoding="utf-8-sig")
        missing_in_check = [_rel(p) for p in ps_files if f'"{_rel(p)}"' not in check_ps1_text]
        self.assertEqual(missing_in_check, [], f"以下 *.ps1 未纳入 check.ps1 [3/4] AST 校验清单: {missing_in_check}")


def _task_updates(source: str):
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for child in ast.walk(node):
            if isinstance(child, ast.Constant) and isinstance(child.value, str):
                sql = re.sub(r'["\x60\[\]]', '', child.value.lower())
                if re.search(r"\bupdate\s+agent_tasks\b", sql):
                    yield node.name, " ".join(sql.split())


class TestWaveOptAdminJs(unittest.TestCase):
    """合并自原 tests/test_wave_opt_admin_js.py：旧版单体 JS 下线门禁。"""

    def test_legacy_monolith_absent(self) -> None:
        for legacy_name in ("common.js", "app.js", "tasks.js", "monitor.js", "cli_modal.js"):
            self.assertFalse((ADMIN_STATIC_DIR / legacy_name).exists(), f"旧单体文件不应存在: {legacy_name}")


class TestDependencyHygiene(unittest.TestCase):
    """合并自原 tests/test_wave3_deps.py：依赖净化与锁定验证。"""

    def test_requirements_in_and_txt_clean_and_pinned(self) -> None:
        req_in = (ROOT / "requirements.in").read_text(encoding="utf-8")
        req_txt = (ROOT / "requirements.txt").read_text(encoding="utf-8")

        in_pkgs = [
            line.strip().lower()
            for line in req_in.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertFalse(any(p.startswith("fastapi") for p in in_pkgs), f"fastapi still in requirements.in: {in_pkgs}")
        self.assertTrue(any(p.startswith("watchfiles") for p in in_pkgs), "watchfiles missing from requirements.in")

        txt_lower = req_txt.lower()
        self.assertNotIn("pyinstaller", txt_lower)
        self.assertRegex(req_txt, re.compile(r"(?mi)^watchfiles==[^\s]+"))


class TestAgentTaskWriteGuards(unittest.TestCase):
    """合并自原 tests/test_agent_task_write_guards.py：agent_tasks 单行写请求作用域与版本校验。"""

    def test_all_single_row_updates_are_request_scoped_and_versioned(self) -> None:
        seen = set()
        for filename in ("v3_state/db.py", "agent_dispatch.py", "admin/routes_tasks.py", "jobs.py"):
            for name, sql in _task_updates((ROOT / filename).read_text(encoding="utf-8-sig")):
                with self.subTest(filename=filename, method=name):
                    self.assertEqual(filename, "v3_state/db.py")
                    self.assertNotRegex(sql, r"\bwhere\b.*\btask_id\s*=")
                    self.assertIn("revision = revision + 1", sql)
                    if name in {"mark_orphans_on_boot", "mark_orphaned_agent_tasks"}:
                        self.assertIn("where boot_epoch", sql)
                        continue
                    self.assertIn("where client_request_id = ? and revision = ?", sql)
                    seen.add(name)
        self.assertTrue({"start_task", "finalize_task", "transition_review",
                         "backfill_orphan_bundle"}.issubset(seen))


class TestSingleEntry(unittest.TestCase):
    """合并自原 tests/test_single_entry.py：单入口监听器与原生模块无公网数据面门禁。"""

    def test_one_asgi_listener_even_with_retired_environment_switch(self) -> None:
        import main_v3

        cfg = SimpleNamespace(host="127.0.0.1", port=8787, data_dir=None)
        app = SimpleNamespace(state=SimpleNamespace())
        with (
            patch.dict(os.environ, {"GATEWAY_AXUM_DATAPLANE": "1"}),
            patch.object(main_v3, "_acquire_single_instance_mutex", return_value=None),
            patch.object(main_v3, "startup_native_status", return_value="rust_native"),
            patch.object(main_v3, "load_v3_configs", return_value=(cfg, cfg)),
            patch.object(main_v3, "build_v3_host_app", return_value=app) as build,
            patch.object(main_v3.gw_logging, "quiet_mcp_loggers"),
            patch.object(main_v3.uvicorn, "Config") as config,
            patch.object(main_v3.uvicorn, "Server") as server,
        ):
            main_v3.main([])
        build.assert_called_once_with(cfg, cfg)
        config.assert_called_once()
        self.assertIs(config.call_args.args[0], app)
        self.assertEqual((config.call_args.kwargs["host"], config.call_args.kwargs["port"]),
                         ("127.0.0.1", 8787))
        server.assert_called_once_with(config.return_value)
        server.return_value.run.assert_called_once_with()
        self.assertEqual(app.state.native_status, "rust_native")
        self.assertFalse(hasattr(app.state, "axum_bridge"))
        self.assertFalse(hasattr(app.state, "stop_axum_sync"))

    def test_native_module_has_no_public_network_plane(self) -> None:
        import gw_core

        forbidden = {"start_axum_dataplane", "stop_axum_dataplane", "axum_sync_tokens",
                     "axum_sync_projects", "axum_drain_telemetry", "axum_dataplane_stats"}
        self.assertFalse(forbidden.intersection(dir(gw_core)))
        self.assertTrue(callable(getattr(gw_core, "git_recent_log_fast", None)))
        self.assertFalse((ROOT / "axum_bridge.py").exists())
        self.assertFalse((ROOT / "gw_core" / "src" / "axum_dataplane.rs").exists())


if __name__ == "__main__":
    unittest.main()
