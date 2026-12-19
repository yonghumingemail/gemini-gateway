# === FILE: tests/test_quality_gates.py ===
"""Wave 1 / W3-1 工程化质量门禁：禁止对前端 JS 做纯静态字符串/正则断言伪测试，及空跑假 Node VM 测试。

规则摘要（详见 docs/DEV_QUALITY_GATE.md）：
1. 任何 tests/test_*.py 中的 test_* 函数，若读取 admin_static/*.js 或 extension/*.js 源码并做
   assertIn / assertNotIn / assertRegex / assertNotRegex 静态匹配，但同一测试内未运行与被测 JS
   存在真实数据流关联的 Node VM 行为测试，一律拦截失败；
2. 任何 test_* 函数若调用 run_node_vm(...) / _run_node(...) 但脚本与被测前端 JS 无真实数据流关联
   或未实际执行 VM（例如 run_node_vm("console.log('ok')") 空跑），一律拦截失败；
3. 白名单明确豁免：
   - CSS 规则检查（admin_static/*.css、extension/*.css）；
   - G-5 安全正则扫描（反向禁令 / 危险 DOM 自动化 API 禁用扫描）。
"""
from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path
from unittest import mock

from tests.helpers.node_vm_harness import require_node

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = REPO_ROOT / "tests"

# 静态字符串 / 正则断言方法及其目标源码参数位置（位置索引, 关键字名）
STATIC_JS_ASSERT_TARGETS: dict[str, tuple[int, str]] = {
    "assertIn": (1, "container"),
    "assertNotIn": (1, "container"),
    "assertRegex": (0, "text"),
    "assertNotRegex": (0, "text"),
}

# 真实 Node VM 执行特征标记
VM_EXEC_MARKERS: tuple[str, ...] = (
    "vm.runInNewContext",
    "vm.runInContext",
    "vm.Script",
    "createMockBrowserEnv",
    "loadScript(",
)

# G-5 安全正则扫描特征关键字（仅用于识别反向禁令/安全扫描用例）
G5_SECURITY_KEYWORDS: tuple[str, ...] = (
    "dispatchEvent",
    "execCommand",
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "host_permissions",
    "reverse_prohibition",
    "security_gate",
    "g5_",
)


def _expr_mentions_frontend_dir(node: ast.AST, js_dir_vars: set[str] | None = None) -> bool:
    """判断表达式是否指向 admin_static 或 extension 目录（含递归子目录）。"""
    dir_vars = js_dir_vars or set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in dir_vars:
            return True
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            if "admin_static" in sub.value or "extension" in sub.value:
                return True
        if isinstance(sub, ast.Name) and any(
            tok in sub.id.upper() for tok in ("EXT_DIR", "ADMIN_STATIC", "EXTENSION")
        ):
            return True
    return False


def _expr_mentions_frontend_js(
    node: ast.AST,
    js_path_vars: set[str],
    js_dir_vars: set[str] | None = None,
) -> bool:
    """判断表达式是否指向 admin_static/**/*.js 或 extension/**/*.js（不含 .css）。"""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in js_path_vars:
            return True
    str_lits = [
        sub.value
        for sub in ast.walk(node)
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str)
    ]
    has_js_file = any(s.endswith(".js") for s in str_lits)
    if not has_js_file:
        return False
    return _expr_mentions_frontend_dir(node, js_dir_vars)


def _collect_module_js_path_vars(tree: ast.Module) -> tuple[set[str], set[str]]:
    """收集模块顶层指向 admin_static/**/*.js 或 extension/**/*.js 的路径/目录常量名。"""
    js_vars: set[str] = set()
    dir_vars: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            if _expr_mentions_frontend_js(stmt.value, js_vars, dir_vars):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        js_vars.add(tgt.id)
            elif _expr_mentions_frontend_dir(stmt.value, dir_vars):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        dir_vars.add(tgt.id)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            if isinstance(stmt.target, ast.Name):
                if _expr_mentions_frontend_js(stmt.value, js_vars, dir_vars):
                    js_vars.add(stmt.target.id)
                elif _expr_mentions_frontend_dir(stmt.value, dir_vars):
                    dir_vars.add(stmt.target.id)
    return js_vars, dir_vars


def _is_read_text_of_js(
    node: ast.AST,
    js_path_vars: set[str],
    js_dir_vars: set[str] | None = None,
) -> bool:
    """判断表达式是否为读取前端 JS 文件文本的调用（.read_text() / open(...).read()）。"""
    if not isinstance(node, ast.Call):
        return False
    if isinstance(node.func, ast.Attribute) and node.func.attr in ("read_text", "read"):
        return _expr_mentions_frontend_js(node.func.value, js_path_vars, js_dir_vars)
    return False


def _expr_references_vars(node: ast.AST, var_names: set[str]) -> bool:
    """判断表达式树中是否引用了指定变量名集合中的任意变量。"""
    if not var_names:
        return False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in var_names:
            return True
    return False


def _expr_has_vm_marker(
    expr: ast.AST,
    local_str_exprs: dict[str, list[ast.AST]],
    _seen: set[str] | None = None,
) -> bool:
    """判断脚本表达式（或其引用的局部字符串变量）是否包含真实 Node VM 执行特征。"""
    seen = set() if _seen is None else _seen
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            if any(marker in sub.value for marker in VM_EXEC_MARKERS):
                return True
        elif isinstance(sub, ast.Name) and sub.id in local_str_exprs and sub.id not in seen:
            seen.add(sub.id)
            for assigned in local_str_exprs[sub.id]:
                if _expr_has_vm_marker(assigned, local_str_exprs, seen):
                    return True
    return False


def _expr_links_frontend_js(
    expr: ast.AST,
    local_str_exprs: dict[str, list[ast.AST]],
    js_path_vars: set[str],
    js_src_vars: set[str],
    _seen: set[str] | None = None,
    js_dir_vars: set[str] | None = None,
) -> bool:
    """判断表达式（或其引用的局部脚本变量）是否与前端 JS 路径或源码变量存在数据流关联。"""
    if _expr_mentions_frontend_js(expr, js_path_vars, js_dir_vars) or _expr_references_vars(expr, js_src_vars):
        return True
    seen = set() if _seen is None else _seen
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Name) and sub.id in local_str_exprs and sub.id not in seen:
            seen.add(sub.id)
            for assigned in local_str_exprs[sub.id]:
                if _expr_links_frontend_js(
                    assigned, local_str_exprs, js_path_vars, js_src_vars, seen, js_dir_vars
                ):
                    return True
    return False


def _inspect_node_vm_calls(
    func_node: ast.AST,
    local_js_path_vars: set[str],
    js_src_vars: set[str],
    local_str_exprs: dict[str, list[ast.AST]],
    local_js_dir_vars: set[str] | None = None,
) -> tuple[bool, list[int]]:
    """分析函数内的 Node VM 执行调用。

    返回 (has_real_vm, fake_vm_lines)：
    - has_real_vm: 是否存在至少一处与前端 JS 存在真实数据流关联且执行 VM 的调用；
    - fake_vm_lines: 所有空跑/走过场的 run_node_vm / _run_node 调用行号（缺数据流或无 VM 特征）。
    """
    has_real_vm = False
    fake_vm_lines: list[int] = []

    for sub in ast.walk(func_node):
        if not isinstance(sub, ast.Call):
            continue

        # 1. 显式 run_node_vm(...) 或 self._run_node(...) / obj.run_node_vm(...)
        is_vm_helper = (
            (isinstance(sub.func, ast.Name) and sub.func.id == "run_node_vm")
            or (
                isinstance(sub.func, ast.Attribute)
                and sub.func.attr in ("_run_node", "run_node_vm")
            )
        )
        if is_vm_helper:
            if not sub.args:
                fake_vm_lines.append(sub.lineno)
                continue
            script_arg = sub.args[0]
            extra_args = sub.args[1:]
            has_js_dataflow = any(
                _expr_links_frontend_js(
                    arg, local_str_exprs, local_js_path_vars, js_src_vars, js_dir_vars=local_js_dir_vars
                )
                for arg in extra_args
            ) or _expr_links_frontend_js(
                script_arg, local_str_exprs, local_js_path_vars, js_src_vars, js_dir_vars=local_js_dir_vars
            )
            has_vm_exec = _expr_has_vm_marker(script_arg, local_str_exprs)
            if has_js_dataflow and has_vm_exec:
                has_real_vm = True
            else:
                fake_vm_lines.append(sub.lineno)
            continue

        # 2. 原生 subprocess.run([node_bin, "-e", js_harness, str(js_path)], ...)
        if (
            isinstance(sub.func, ast.Attribute)
            and sub.func.attr == "run"
            and sub.args
            and isinstance(sub.args[0], (ast.List, ast.Tuple))
        ):
            cmd_elts = sub.args[0].elts
            has_js_in_cmd = any(
                _expr_links_frontend_js(
                    elt, local_str_exprs, local_js_path_vars, js_src_vars, js_dir_vars=local_js_dir_vars
                )
                for elt in cmd_elts
            )
            has_vm_in_cmd = any(
                _expr_has_vm_marker(elt, local_str_exprs) for elt in cmd_elts
            )
            if has_js_in_cmd and has_vm_in_cmd:
                has_real_vm = True

    return has_real_vm, fake_vm_lines


def _extract_static_assert_target(call_node: ast.Call) -> ast.AST | None:
    """提取 assertIn / assertNotIn / assertRegex / assertNotRegex 的被测源码参数节点。"""
    if not isinstance(call_node.func, ast.Attribute):
        return None
    spec = STATIC_JS_ASSERT_TARGETS.get(call_node.func.attr)
    if spec is None:
        return None
    pos_idx, kw_name = spec
    if len(call_node.args) > pos_idx:
        return call_node.args[pos_idx]
    for kw in call_node.keywords:
        if kw.arg == kw_name:
            return kw.value
    return None


def _is_g5_security_func_name(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """判断函数名是否为显式 G-5 安全扫描用例。"""
    fname_lower = func_node.name.lower()
    return any(k in fname_lower for k in ("g5", "security_gate", "reverse_prohibition", "forbidden_dom"))


def _is_g5_security_assertion(call_node: ast.Call) -> bool:
    """判断单条 assertNotIn / assertNotRegex 断言是否命中 G-5 安全关键字（仅豁免该单条断言）。"""
    if not isinstance(call_node.func, ast.Attribute):
        return False
    if call_node.func.attr not in ("assertNotIn", "assertNotRegex"):
        return False
    for sub in ast.walk(call_node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            if any(kw in sub.value for kw in G5_SECURITY_KEYWORDS):
                return True
    return False


def scan_source_for_js_pseudo_tests(source: str, filename: str) -> list[str]:
    """扫描单个 Python 测试源码，返回所有违规静态 JS 伪测试与假 VM 空跑说明列表。"""
    tree = ast.parse(source, filename=filename)
    module_js_path_vars, module_js_dir_vars = _collect_module_js_path_vars(tree)
    violations: list[str] = []

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.name.startswith("test_"):
            continue

        # 收集函数内局部 JS 路径变量、目录变量、JS 源码字符串变量与局部赋值表达式
        local_js_path_vars = set(module_js_path_vars)
        local_js_dir_vars = set(module_js_dir_vars)
        js_src_vars: set[str] = set()
        local_str_exprs: dict[str, list[ast.AST]] = {}
        for sub in ast.walk(node):
            if isinstance(sub, ast.Assign):
                for tgt in sub.targets:
                    if isinstance(tgt, ast.Name):
                        local_str_exprs.setdefault(tgt.id, []).append(sub.value)
                if _expr_mentions_frontend_js(sub.value, local_js_path_vars, local_js_dir_vars) and not _is_read_text_of_js(
                    sub.value, local_js_path_vars, local_js_dir_vars
                ):
                    for tgt in sub.targets:
                        if isinstance(tgt, ast.Name):
                            local_js_path_vars.add(tgt.id)
                elif _expr_mentions_frontend_dir(sub.value, local_js_dir_vars):
                    for tgt in sub.targets:
                        if isinstance(tgt, ast.Name):
                            local_js_dir_vars.add(tgt.id)
                if _is_read_text_of_js(sub.value, local_js_path_vars, local_js_dir_vars) or (
                    isinstance(sub.value, ast.Subscript)
                    and _expr_references_vars(sub.value.value, js_src_vars)
                ):
                    for tgt in sub.targets:
                        if isinstance(tgt, ast.Name):
                            js_src_vars.add(tgt.id)

        has_real_vm, fake_vm_lines = _inspect_node_vm_calls(
            node, local_js_path_vars, js_src_vars, local_str_exprs, local_js_dir_vars
        )

        # 1. 拦截空跑 / 无前端 JS 数据流关联的假 Node VM 调用
        if fake_vm_lines:
            lines_str = ", ".join(f"L{ln}" for ln in sorted(set(fake_vm_lines)))
            violations.append(
                f"{filename}:{node.lineno}::{node.name} 在 {lines_str} 调用 run_node_vm/_run_node "
                "但未与被测前端 JS 变量建立真实数据流关联或未实际执行 VM（禁止空跑假 VM 绕过门禁）"
            )

        # 2. 查找对前端 JS 源码变量的 assertIn / assertNotIn / assertRegex / assertNotRegex 静态断言
        #    仅显式 G-5 命名函数整体豁免静态扫描；其余函数仅豁免单条字面量命中 G5_SECURITY_KEYWORDS 的断言。
        if _is_g5_security_func_name(node):
            continue

        static_assert_lines: list[int] = []
        static_assert_names: set[str] = set()
        for sub in ast.walk(node):
            if not isinstance(sub, ast.Call):
                continue
            target_expr = _extract_static_assert_target(sub)
            if target_expr is None:
                continue
            if _is_g5_security_assertion(sub):
                continue
            if (
                (isinstance(target_expr, ast.Name) and target_expr.id in js_src_vars)
                or (
                    isinstance(target_expr, ast.Subscript)
                    and _expr_references_vars(target_expr.value, js_src_vars)
                )
                or _is_read_text_of_js(target_expr, local_js_path_vars, local_js_dir_vars)
            ):
                static_assert_lines.append(sub.lineno)
                if isinstance(sub.func, ast.Attribute):
                    static_assert_names.add(sub.func.attr)

        if static_assert_lines and not has_real_vm:
            lines_str = ", ".join(f"L{ln}" for ln in sorted(set(static_assert_lines)))
            methods_str = "/".join(sorted(static_assert_names))
            violations.append(
                f"{filename}:{node.lineno}::{node.name} 在 {lines_str} 对前端 JS 源码做 {methods_str} 静态匹配，"
                "但未运行与被测 JS 关联的 Node VM 行为测试（请使用 tests/helpers/node_vm_harness.py + dom_shim.js，"
                "详见 docs/DEV_QUALITY_GATE.md）"
            )
    return violations


class TestQualityGates(unittest.TestCase):
    """工程化质量门禁自检与全仓测试扫描。"""

    def test_no_static_js_assert_in_pseudo_tests(self) -> None:
        """全仓 tests/test_*.py 不得存在纯静态 JS 字符串/正则伪测试或空跑假 VM 测试。"""
        all_violations: list[str] = []
        for test_file in sorted(TESTS_DIR.glob("test_*.py")):
            if test_file.name == "test_quality_gates.py":
                continue
            src = test_file.read_text(encoding="utf-8")
            all_violations.extend(scan_source_for_js_pseudo_tests(src, test_file.name))

        self.assertEqual(
            all_violations,
            [],
            "检测到禁止的前端 JS 静态伪测试或空跑假 VM 测试：\n  - " + "\n  - ".join(all_violations),
        )

    def test_gate_detector_self_check(self) -> None:
        """门禁检测器反证自测：拦截静态伪测试与空跑假 VM、放行真实 Node VM 行为测试、放行 CSS 与 G-5 安全扫描。"""
        # 1. 应拦截：读 admin_static/app.js 做 assertIn 且无 Node VM
        bad_pseudo = '''
import unittest
from pathlib import Path
REPO_ROOT = Path(".")
class T(unittest.TestCase):
    def test_bad_pseudo(self):
        js = (REPO_ROOT / "admin_static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("gw-stale-banner", js)
'''
        hits = scan_source_for_js_pseudo_tests(bad_pseudo, "test_sample_bad.py")
        self.assertEqual(len(hits), 1, f"应拦截 assertIn 静态 JS 伪测试，实际：{hits}")

        # 2. 应拦截：读 admin_static/app.js 做 assertNotIn / assertRegex / assertNotRegex（非 G-5 安全扫描）
        bad_regex_and_notin = '''
import unittest
from pathlib import Path
REPO_ROOT = Path(".")
class T(unittest.TestCase):
    def test_bad_not_in(self):
        js = (REPO_ROOT / "admin_static" / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("old_banner_id", js)

    def test_bad_regex(self):
        js = (REPO_ROOT / "extension" / "background.js").read_text(encoding="utf-8")
        self.assertRegex(js, r"admin/live_state")

    def test_bad_not_regex(self):
        js = (REPO_ROOT / "extension" / "content.js").read_text(encoding="utf-8")
        self.assertNotRegex(js, r"legacyHelper")
'''
        hits_ext = scan_source_for_js_pseudo_tests(bad_regex_and_notin, "test_sample_regex.py")
        self.assertEqual(len(hits_ext), 3, f"应拦截 assertNotIn/assertRegex/assertNotRegex 伪测试，实际：{hits_ext}")

        # 3. 应拦截：空跑假 VM 测试 run_node_vm("console.log('ok')")（单独空跑与企图绕过静态断言均应拦截）
        bad_fake_vm = '''
import unittest
from tests.helpers.node_vm_harness import run_node_vm
class T(unittest.TestCase):
    def test_fake_vm(self):
        run_node_vm("console.log('ok')")
'''
        hits_fake = scan_source_for_js_pseudo_tests(bad_fake_vm, "test_sample_fake_vm.py")
        self.assertEqual(len(hits_fake), 1, f"应拦截空跑 run_node_vm(\"console.log('ok')\")，实际：{hits_fake}")

        bad_bypass_vm = '''
import unittest
from pathlib import Path
from tests.helpers.node_vm_harness import run_node_vm
REPO_ROOT = Path(".")
class T(unittest.TestCase):
    def test_bypass_attempt(self):
        js = (REPO_ROOT / "admin_static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("gw-stale-banner", js)
        run_node_vm("console.log('ok')")
'''
        hits_bypass = scan_source_for_js_pseudo_tests(bad_bypass_vm, "test_sample_bypass.py")
        self.assertGreaterEqual(len(hits_bypass), 1, f"应拦截空跑假 VM 绕过尝试，实际：{hits_bypass}")

        # 4. 应放行：真实 Node VM 行为测试（与前端 JS 路径有真实数据流关联且含 VM 执行）
        good_vm = '''
import unittest
from pathlib import Path
from tests.helpers.node_vm_harness import run_node_vm
REPO_ROOT = Path(".")
APP_JS = REPO_ROOT / "admin_static" / "app.js"
class T(unittest.TestCase):
    def test_good_vm(self):
        script = "const fs=require('fs'),vm=require('vm'); vm.runInNewContext(fs.readFileSync(process.argv[1],'utf8'), {});"
        run_node_vm(script, str(APP_JS))
'''
        self.assertEqual(scan_source_for_js_pseudo_tests(good_vm, "test_sample_vm.py"), [])

        # 5. 应放行：CSS 规则静态断言
        good_css = '''
import unittest
from pathlib import Path
REPO_ROOT = Path(".")
class T(unittest.TestCase):
    def test_good_css(self):
        css = (REPO_ROOT / "admin_static" / "app.css").read_text(encoding="utf-8")
        self.assertIn(".version-badge[hidden]", css)
'''
        self.assertEqual(scan_source_for_js_pseudo_tests(good_css, "test_sample_css.py"), [])

        # 6. 应放行：G-5 安全正则扫描；但普通函数混入安全关键字不得整函数豁免，且 G-5 函数也不得跳过空跑假 VM 检查
        good_g5 = '''
import unittest
from pathlib import Path
REPO_ROOT = Path(".")
class T(unittest.TestCase):
    def test_g5_security_scan(self):
        js = (REPO_ROOT / "extension" / "content.js").read_text(encoding="utf-8")
        self.assertNotIn("execCommand(", js)
'''
        self.assertEqual(scan_source_for_js_pseudo_tests(good_g5, "test_sample_g5.py"), [])

        mixed_g5_and_pseudo = '''
import unittest
from pathlib import Path
REPO_ROOT = Path(".")
class T(unittest.TestCase):
    def test_mixed_security_and_pseudo(self):
        js = (REPO_ROOT / "admin_static" / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", js)
        self.assertIn("gw-stale-banner", js)
'''
        hits_mixed = scan_source_for_js_pseudo_tests(mixed_g5_and_pseudo, "test_sample_mixed.py")
        self.assertEqual(len(hits_mixed), 1, f"普通函数仅豁免单条 G-5 断言，非安全断言应被拦截，实际：{hits_mixed}")

        g5_with_fake_vm = '''
import unittest
from pathlib import Path
from tests.helpers.node_vm_harness import run_node_vm
REPO_ROOT = Path(".")
class T(unittest.TestCase):
    def test_g5_with_fake_vm(self):
        js = (REPO_ROOT / "extension" / "content.js").read_text(encoding="utf-8")
        self.assertNotIn("execCommand(", js)
        run_node_vm("console.log('ok')")
'''
        hits_g5_fake = scan_source_for_js_pseudo_tests(g5_with_fake_vm, "test_sample_g5_fake.py")
        self.assertEqual(len(hits_g5_fake), 1, f"G-5 函数也不得跳过空跑假 VM 检查，实际：{hits_g5_fake}")

        # 7. 应拦截：admin_static/v2/**/*.js 递归子目录（含通过目录变量拼接）的静态 assertIn 伪测试
        bad_v2_nested = '''
import unittest
from pathlib import Path
REPO_ROOT = Path(".")
V2_DIR = REPO_ROOT / "admin_static" / "v2"
class T(unittest.TestCase):
    def test_v2_direct(self):
        js = (REPO_ROOT / "admin_static" / "v2" / "main.js").read_text(encoding="utf-8")
        self.assertIn("renderTasks", js)

    def test_v2_via_dir_var(self):
        js = (V2_DIR / "state.js").read_text(encoding="utf-8")
        self.assertIn("store", js)
'''
        hits_v2 = scan_source_for_js_pseudo_tests(bad_v2_nested, "test_sample_v2.py")
        self.assertEqual(len(hits_v2), 2, f"应拦截 admin_static/v2/**/*.js 静态伪测试，实际：{hits_v2}")

    def test_no_dangerous_dom_or_eval_in_admin_static_js(self) -> None:
        """安全红线：admin_static/**/*.js 严禁使用 innerHTML/outerHTML/insertAdjacentHTML/eval/new Function。"""
        admin_static_dir = REPO_ROOT / "admin_static"
        js_files = sorted(p for p in admin_static_dir.rglob("*.js") if p.is_file())
        self.assertTrue(js_files, "admin_static/ 下未发现任何 .js 文件")

        violations: list[str] = []
        for js_file in js_files:
            rel = js_file.relative_to(REPO_ROOT).as_posix()
            violations.extend(scan_js_for_dangerous_dom_or_eval(js_file.read_text(encoding="utf-8-sig"), rel))
        self.assertEqual(
            violations,
            [],
            "检测到前端生产 JS 存在禁止的 DOM 注入或动态执行原语：\n  - " + "\n  - ".join(violations),
        )

        # 反证自测：注释与字符串字面量放行，真实调用必须拦截
        safe_sample = (
            "// el.innerHTML = 'x'\n"
            "/* new Function('return 1') */\n"
            'const msg = "outerHTML insertAdjacentHTML eval(1)";\n'
            "const tpl = `innerHTML`;\n"
        )
        self.assertEqual(scan_js_for_dangerous_dom_or_eval(safe_sample, "safe.js"), [])

        bad_sample = (
            "el.innerHTML = html;\n"
            "el.outerHTML = html;\n"
            "el.insertAdjacentHTML('beforeend', html);\n"
            "eval(code);\n"
            "const fn = new Function('a', 'return a');\n"
        )
        bad_hits = scan_js_for_dangerous_dom_or_eval(bad_sample, "bad.js")
        self.assertEqual(len(bad_hits), 5, f"应拦截 5 类危险 JS 原语，实际：{bad_hits}")

    def test_no_gw_test_hook_in_admin_static_js(self) -> None:
        """反向质量门禁：admin_static/**/*.js 严禁出现 __GW_TEST__ 测试后门。"""
        admin_static_dir = REPO_ROOT / "admin_static"
        js_files = sorted(p for p in admin_static_dir.rglob("*.js") if p.is_file())
        self.assertTrue(js_files, "admin_static/ 下未发现任何 .js 文件")
        hits = []
        for js_file in js_files:
            text = js_file.read_text(encoding="utf-8-sig")
            if "__GW_TEST__" in text:
                hits.append(js_file.relative_to(REPO_ROOT).as_posix())
        self.assertEqual(hits, [], f"检测到禁止的 __GW_TEST__ 后门：{hits}")

    def test_legacy_monolith_assets_removed(self) -> None:
        """反向质量门禁：旧版单体 JS/CSS 与 html_legacy.py 彻底清理且不得回流。"""
        legacy_files = (
            "admin_static/app.js",
            "admin_static/app.css",
            "admin_static/cli_modal.js",
            "admin_static/common.js",
            "admin_static/monitor.js",
            "admin_static/monitor.css",
            "admin_static/tasks.js",
            "admin_static/tasks.css",
            "admin/html_legacy.py",
        )
        existing = [rel for rel in legacy_files if (REPO_ROOT / rel).exists()]
        self.assertEqual(existing, [], f"检测到旧单体资产回流：{existing}")

    def test_require_node_fails_explicitly_when_missing(self) -> None:
        """W3-2 验收：缺 node 时 require_node() 必须显式抛出 RuntimeError 失败，绝不静默跳过。"""
        with mock.patch("tests.helpers.node_vm_harness.shutil.which", return_value=None):
            with self.assertRaises(RuntimeError) as ctx:
                require_node()
        self.assertIn("node", str(ctx.exception).lower())

    def test_no_new_orig_sentinels_or_inspect_signature_in_prod_py(self) -> None:
        """W1 AST 守卫：禁止生产 .py 新增 _ORIG_* 测试感知哨兵或 inspect.signature 反射，且白名单陈旧条目自动报错。"""
        orig_found, sig_found = scan_prod_py_for_test_awareness(REPO_ROOT)

        new_orig = sorted(orig_found - ORIG_SENTINEL_WHITELIST)
        stale_orig = sorted(ORIG_SENTINEL_WHITELIST - orig_found)
        self.assertEqual(
            new_orig,
            [],
            f"检测到禁止新增的生产 _ORIG_* 测试感知哨兵: {new_orig}",
        )
        self.assertEqual(
            stale_orig,
            [],
            f"ORIG_SENTINEL_WHITELIST 存在已清理的陈旧条目，请及时收缩白名单: {stale_orig}",
        )

        new_sig = sorted(sig_found - INSPECT_SIGNATURE_WHITELIST)
        stale_sig = sorted(INSPECT_SIGNATURE_WHITELIST - sig_found)
        self.assertEqual(
            new_sig,
            [],
            f"检测到禁止新增的生产 inspect.signature 反射调用: {new_sig}",
        )
        self.assertEqual(
            stale_sig,
            [],
            f"INSPECT_SIGNATURE_WHITELIST 存在已清理的陈旧条目，请及时收缩白名单: {stale_sig}",
        )

    def test_prod_ast_guard_and_diff_guard_self_check(self) -> None:
        """反证自测：验证 _ORIG_* / inspect.signature 扫描器与 check_diff_guard_coverage.py 准确拦截与放行。"""
        bad_src = (
            "import inspect\n"
            "_ORIG_FOO = len\n"
            "def f(fn):\n"
            "    return inspect.signature(fn)\n"
        )
        orig_hits, sig_hits = scan_source_for_test_awareness(bad_src, "demo.py")
        self.assertEqual(orig_hits, {("demo.py", "_ORIG_FOO")})
        self.assertEqual(sig_hits, {("demo.py", "fn")})

        from scripts import check_diff_guard_coverage as diff_guard

        diff_text = (
            "diff --git a/demo.py b/demo.py\n"
            "--- a/demo.py\n"
            "+++ b/demo.py\n"
            "@@ -1,0 +2,4 @@\n"
            "+    if not ok:\n"
            "+        return {'ok': False, 'error': 'denied'}\n"
            "+    if bad:\n"
            "+        raise ValueError('bad')\n"
        )
        added = diff_guard.parse_diff_added_lines(diff_text)
        self.assertEqual(added, {"demo.py": {2, 3, 4, 5}})

        sample_code = (
            "def check(ok, bad):\n"
            "    if not ok:\n"
            "        return {'ok': False, 'error': 'denied'}\n"
            "    if bad:\n"
            "        raise ValueError('bad')\n"
            "    return {'ok': True}\n"
        )
        guards = diff_guard.find_guard_statements(sample_code, "demo.py")
        self.assertEqual([ln for ln, _ in guards], [3, 5])


PROD_PY_SUBDIRS: tuple[str, ...] = ("", "v3_state", "v3_index", "admin")
EXCLUDED_PROD_ROOT_PY: frozenset[str] = frozenset({"verify_all.py"})

# 存量白名单（只减不增；清理后若未同步移除条目会自动报错）
ORIG_SENTINEL_WHITELIST: frozenset[tuple[str, str]] = frozenset(
    {
        ("fs_read.py", "_ORIG_IS_LINK_OR_JUNCTION"),
        ("v3_index/git_engine.py", "_ORIG_SUBPROCESS_RUN"),
    }
)

INSPECT_SIGNATURE_WHITELIST: frozenset[tuple[str, str]] = frozenset(
    {
        ("verify_runner.py", "get_stream_fn"),
        ("verify_runner.py", "job_manager.start_job"),
    }
)


def scan_source_for_test_awareness(
    source: str, rel_posix: str
) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    """扫描单个生产 .py 源码中的 _ORIG_* 赋值/注解与 inspect.signature(...) 调用。"""
    tree = ast.parse(source, filename=rel_posix)
    orig_hits: set[tuple[str, str]] = set()
    sig_hits: set[tuple[str, str]] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id.startswith("_ORIG_"):
                    orig_hits.add((rel_posix, tgt.id))
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and node.target.id.startswith("_ORIG_"):
                orig_hits.add((rel_posix, node.target.id))
        elif isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "inspect"
                and node.func.attr == "signature"
            ):
                arg_desc = ast.unparse(node.args[0]) if node.args else "<no-arg>"
                sig_hits.add((rel_posix, arg_desc))
    return orig_hits, sig_hits


def scan_prod_py_for_test_awareness(
    repo_root: Path,
) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    """扫描全仓生产 .py 文件的 _ORIG_* 哨兵与 inspect.signature 反射调用。"""
    all_orig: set[tuple[str, str]] = set()
    all_sig: set[tuple[str, str]] = set()
    for sub in PROD_PY_SUBDIRS:
        base = repo_root / sub if sub else repo_root
        if not base.is_dir():
            continue
        iterator = base.rglob("*.py") if sub == "admin" else base.glob("*.py")
        for py_file in sorted(iterator):
            if not py_file.is_file():
                continue
            if "__pycache__" in py_file.relative_to(repo_root).parts:
                continue
            if not sub and py_file.name in EXCLUDED_PROD_ROOT_PY:
                continue
            rel = py_file.relative_to(repo_root).as_posix()
            orig_h, sig_h = scan_source_for_test_awareness(
                py_file.read_text(encoding="utf-8-sig"), rel
            )
            all_orig.update(orig_h)
            all_sig.update(sig_h)
    return all_orig, all_sig


_DANGEROUS_JS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("innerHTML", re.compile(r"\binnerHTML\b")),
    ("outerHTML", re.compile(r"\bouterHTML\b")),
    ("insertAdjacentHTML", re.compile(r"\binsertAdjacentHTML\b")),
    ("eval()", re.compile(r"\beval\s*\(")),
    ("new Function()", re.compile(r"\bnew\s+Function\s*\(")),
)


def strip_js_comments_and_strings(source: str) -> str:
    """剥离 JS 注释与字符串/模板字面量内容，保留换行符与模板插值 ${...} 代码。"""
    out: list[str] = []
    n = len(source)
    i = 0
    # 栈元素记录模板字面量插值嵌套的花括号深度
    tpl_brace_stack: list[int] = []

    def _consume_template_body(start: int) -> int:
        j = start
        while j < n:
            c = source[j]
            if c == "\\":
                out.append("\n" if c == "\n" else " ")
                if j + 1 < n:
                    out.append("\n" if source[j + 1] == "\n" else " ")
                j += 2
                continue
            if c == "`":
                out.append(" ")
                return j + 1
            if c == "$" and j + 1 < n and source[j + 1] == "{":
                out.append("  ")
                tpl_brace_stack.append(1)
                return j + 2
            out.append("\n" if c == "\n" else " ")
            j += 1
        return j

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                c = source[i]
                if c == "\\":
                    out.append(" ")
                    if i + 1 < n:
                        out.append("\n" if source[i + 1] == "\n" else " ")
                    i += 2
                    continue
                out.append("\n" if c == "\n" else " ")
                i += 1
                if c == quote:
                    break
            continue
        if ch == "`":
            out.append(" ")
            i = _consume_template_body(i + 1)
            continue
        if tpl_brace_stack:
            if ch == "{":
                tpl_brace_stack[-1] += 1
            elif ch == "}":
                tpl_brace_stack[-1] -= 1
                if tpl_brace_stack[-1] == 0:
                    tpl_brace_stack.pop()
                    out.append(" ")
                    i = _consume_template_body(i + 1)
                    continue
        out.append(ch)
        i += 1
    return "".join(out)


def scan_js_for_dangerous_dom_or_eval(source: str, rel_posix: str) -> list[str]:
    """扫描 JS 代码（忽略注释与字符串字面量）是否含 innerHTML/outerHTML/insertAdjacentHTML/eval/new Function。"""
    stripped = strip_js_comments_and_strings(source)
    hits: list[str] = []
    for lineno, line in enumerate(stripped.splitlines(), start=1):
        for label, pat in _DANGEROUS_JS_PATTERNS:
            if pat.search(line):
                hits.append(f"{rel_posix}:{lineno} 禁止使用 {label}")
    return hits


if __name__ == "__main__":
    unittest.main()
