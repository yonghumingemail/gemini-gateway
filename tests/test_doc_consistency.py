"""从实际注册、配置读取和仓库路径核对用户与代理看到的说明。"""
from __future__ import annotations

import ast
import asyncio
import json
import re
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent


def _catalog(readme: str) -> list[str]:
    """只取工具表的名称列，不让正文示例或相似前缀掩盖漏项。"""
    section = readme.partition("## MCP 工具清单")[2].split("\n## ", 1)[0]
    return [
        name for row in section.splitlines() if row.startswith("|") and row.count("|") >= 3
        for name in re.findall(r"`([^`]+)`", row.split("|")[2])
    ]


def _instruction_errors(text: str, schemas: dict) -> list[str]:
    """只检查形如 tool_name(...) 的简单示例，不执行示例或猜测自然语言。"""
    errors = []
    hits = 0
    for match in re.finditer(r"(?<![\w.])([a-z][a-z0-9_]*_[a-z0-9_]+) *\([^()\n]*\)", text, re.ASCII):
        try:
            call = ast.parse(match[0], mode="eval").body
        except SyntaxError:
            continue  # 参数提示，如 read_file(start_line/end_line 或 symbol)
        name = match[1]
        if name not in schemas:
            errors.append(f"{name}: 未注册的工具")
            continue
        hits += 1
        schema = schemas[name]
        fields = schema["properties"]
        kwargs = {kw.arg: kw.value for kw in call.keywords}
        # 不猜位置参数、展开或省略号代表哪些字段；已写明的键和字面量仍可核对。
        placeholders = {key for key, value in kwargs.items() if any(
            isinstance(n, ast.Constant) and n.value is ... for n in ast.walk(value)
        )}
        if not call.args and None not in kwargs and not placeholders:
            for key in set(schema.get("required", ())) - kwargs.keys():
                errors.append(f"{name}: 缺少必填参数 {key}")
        validator = Draft202012Validator(schema)
        for key, value in kwargs.items():
            if key is None:
                continue
            if key not in fields:
                errors.append(f"{name}: 未知参数 {key}")
            elif key not in placeholders:
                try:
                    literal = ast.literal_eval(value)
                except (ValueError, TypeError):
                    continue  # 变量或表达式不求值
                for issue in validator.descend(literal, fields[key]):
                    errors.append(f"{name}.{key}: {issue.message}")
    if not hits:
        errors.append("实际 MCP instructions 未匹配到工具调用示例")
    return errors


def _extract_local_cfg_keys(config_path: Path) -> set[str]:
    """用 AST 提取 config.py 中所有 local_cfg.get("...") 键名。"""
    tree = ast.parse(config_path.read_text(encoding="utf-8"))
    return {
        node.args[0].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "local_cfg"
        and node.func.attr == "get"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
    }


class DocConsistencyTest(unittest.TestCase):
    def test_release_installation_scope(self):
        for name in ("README.md", "README_EN.md", "skills/gemini-gateway/SKILL.md"):
            text = (ROOT / name).read_text("utf-8")
            for required in ("wheelhouse", "uv.exe", "CPython 3.12", "%TEMP%", "Install.cmd"):
                self.assertIn(required, text)
            self.assertRegex(text, r"联网|[Ii]nternet")
            self.assertRegex(text, r"缓存|cache")
            for unsupported in ("全新离线安装", "完全离线安装", "Guides offline installation",
                                ":8787/admin"):
                self.assertNotIn(unsupported, text)

    def test_mcp_catalog_and_live_instructions(self) -> None:
        """只装配临时双通道，不启动服务、派发任务或连接客户端。"""
        from config import GatewayConfig
        from gateway_host import build_v3_host_app

        registered: set[str] = set()
        for dispatch in (False, True):
            with tempfile.TemporaryDirectory() as tmp, patch.object(Path, "home", return_value=Path(tmp)):
                root = Path(tmp)
                a = GatewayConfig(
                    project_root=root, data_dir=root / "data", public_base_url="https://example.test",
                    login_password="offline-test", enable_dispatch=dispatch,
                )
                b = replace(a, public_base_url=a.public_base_url + "/gpt", data_dir=root / "data-gpt")
                host = build_v3_host_app(a, b, projects_file=root / "projects.json")
                try:
                    for app in (host.state.app_a, host.state.app_b):
                        mcp = app.state.mcp
                        tools = asyncio.run(mcp.list_tools())
                        schemas = {t.name: t.inputSchema for t in tools}
                        registered.update(schemas)
                        with self.subTest(channel=app.state.channel_id, dispatch=dispatch):
                            self.assertGreaterEqual(len(schemas), 24)
                            # 客户端注册密钥不能随访问令牌一起过期。
                            registration = mcp.settings.auth.client_registration_options
                            self.assertIsNone(registration.client_secret_expiry_seconds)
                            self.assertEqual(_instruction_errors(mcp.instructions or "", schemas), [])
                            lines = (mcp.instructions or "").splitlines()
                            start = next(i for i, line in enumerate(lines)
                                         if "仅约束网页端 Gemini 子代理，不限制本机 CLI" in line)
                            protocol = "\n".join(lines[start:start + 3])
                            for term in ("禁止携带 @Gemini Gateway", "主代理", "不得抓取外部网页"):
                                self.assertIn(term, protocol)
                            for name in ("AGENTS.md", "skills/gemini-gateway/SKILL.md",
                                         "workflows/dual-team.md", "workflows/gemini-team.md"):
                                self.assertIn(protocol, (ROOT / name).read_text(encoding="utf-8"))
                finally:
                    host.state.close_v3_resources()
        self.assertCountEqual(_catalog((ROOT / "README.md").read_text(encoding="utf-8")), registered)

    def test_instruction_examples_reject_drift(self) -> None:
        schemas = {"read_file": {"required": ["rel_path"], "properties": {
            "rel_path": {"type": "string"}, "start_line": {"type": "integer"},
        }}}
        valid = 'read_file(rel_path="a.py")；read_file(...)；read_file(start_line/end_line 或 symbol)'
        self.assertEqual(_instruction_errors(valid, schemas), [])
        self.assertTrue(_instruction_errors("无任何调用示例", schemas))
        for bad in ("no_such_tool()", "read_file()", "read_file(rel_path=123)",
                    "read_file(rel_path=-1)", "read_file(rel_path=[])", "read_file(path=...)",
                    "read_file(rel_path=path, start_line=True)"):
            with self.subTest(example=bad):
                self.assertTrue(_instruction_errors(valid + "；" + bad, schemas))

    def test_get_task_status_wait_s_cap(self) -> None:
        """确保工作流与技能文档中的 get_task_status wait_s 示例不超过 server.py 规定的 15 秒上限。"""
        docs = sorted((ROOT / "workflows").glob("*.md")) + sorted((ROOT / "skills").rglob("*.md"))
        call_re = re.compile(r"\bget_task_status\s*\(([^)\n]*)\)")
        wait_re = re.compile(r"\bwait_s\s*=\s*(\d+)")
        matched_calls = 0
        matched_rows = 0
        violations: list[str] = []
        for doc in docs:
            rel = doc.relative_to(ROOT).as_posix()
            text = doc.read_text(encoding="utf-8")
            for lineno, line in enumerate(text.splitlines(), 1):
                for m in call_re.finditer(line):
                    for wm in wait_re.finditer(m.group(1)):
                        matched_calls += 1
                        val = int(wm.group(1))
                        if val > 15:
                            violations.append(f"{rel}:{lineno}: get_task_status(..., wait_s={val})")
                if re.match(r"^\|\s*`get_task_status`\s*\|", line):
                    for wm in wait_re.finditer(line):
                        matched_rows += 1
                        val = int(wm.group(1))
                        if val > 15:
                            violations.append(f"{rel}:{lineno}: table get_task_status wait_s={val}")
        self.assertGreaterEqual(matched_calls, 1, "未匹配到任何 get_task_status(... wait_s=N ...) 示例")
        self.assertGreaterEqual(matched_rows, 1, "未匹配到任何 get_task_status 表格 wait_s=N 示例")
        self.assertEqual(violations, [])

    def test_all_local_config_keys_in_example(self) -> None:
        cfg_keys = _extract_local_cfg_keys(ROOT / "config.py")
        example = json.loads((ROOT / "config.local.example.json").read_text(encoding="utf-8"))
        deprecated_compat_keys = {"dot_delegate_model"}
        self.assertEqual(sorted(cfg_keys - set(example.keys()) - deprecated_compat_keys), [])

    def test_document_links_and_source_paths(self) -> None:
        """Markdown 链接相对当前文档；内联代码路径以仓库为根，扩展手册也允许同目录文件。"""
        from scripts.export_release_tree import forbidden_reason, is_whitelisted

        def check_export_target(target: Path) -> None:
            rel = target.relative_to(ROOT).as_posix()
            if target.is_dir():
                # 目录不在文件白名单内；拒绝禁用目录和没有任何可导出文件的空壳。
                self.assertIsNone(forbidden_reason(rel), rel)
                self.assertTrue(any(
                    p.is_file() and is_whitelisted(p.relative_to(ROOT).as_posix())
                    for p in target.rglob("*")
                ), rel)
            else:
                self.assertTrue(is_whitelisted(rel), rel)

        source = re.compile(r"`([\w./-]+\.(?:py|js|mjs|css|md|ps1|rs|toml|bat|txt|in|json)|(?:[\w.-]+/)+)`")
        generated = {
            ".venv/", "data/", "data-gpt/", "runtime/", "config.local.json", "projects.json",
            "data/credentials.json", "SHA256SUMS.txt",
            # 官方 MCP Events / Dot 交接运行期生成的任务与回执文件名，非仓库源文件。
            "task.json", "result.json",
        }
        extension_doc = ROOT / "extension/README.md"
        workflow_docs = sorted((ROOT / "workflows").glob("*.md"))
        self.assertTrue(
            {ROOT / "workflows/dual-team.md"}.issubset(workflow_docs),
            workflow_docs,
        )
        self.assertNotIn(ROOT / "workflows/daily-dispatch.md", workflow_docs)
        docs = [
            ROOT / "AGENTS.md",
            ROOT / "README.md",
            ROOT / "README_EN.md",
            ROOT / "skills/gemini-gateway/SKILL.md",
            *workflow_docs,
            *(p for p in sorted((ROOT / "docs").glob("*.md")) if p.name != "OPTIMIZATION_DECISION_LOG.md"),
        ]
        if extension_doc.parent.is_dir():
            self.assertTrue(extension_doc.is_file(), extension_doc)
            docs.append(extension_doc)
        for doc in docs:
            text = doc.read_text(encoding="utf-8")
            links = re.findall(r"\]\((?![a-z]+:|#)([^\s)#]+)(?:#[^)]*)?\)", text)
            targets = [(doc.parent / path).resolve() for path in links]
            if doc in {ROOT / "README.md", ROOT / "README_EN.md"}:
                other = "README_EN.md" if doc.name == "README.md" else "README.md"
                self.assertIn(ROOT / other, targets)
                self.assertIn(ROOT / "workflows/dual-team.md", targets)
                self.assertIn(ROOT / "workflows/gemini-team.md", targets)
                self.assertIn(ROOT / "docs/DEV_QUALITY_GATE.md", targets)
                self.assertNotIn(":8787/admin", text)
                self.assertNotIn("~/.gemini/gateway/workflows/", text)
                self.assertIn("127.0.0.1:8788/admin", text)
            if doc == extension_doc:
                self.assertIn(ROOT / "extension/manifest.json", targets)
            if doc == ROOT / "AGENTS.md":
                self.assertIn("extension/README.md", text)
            if doc in workflow_docs:
                # 公开工作流文档面向外部客户端，不得残留已清理的内部开发术语与临时交接路径。
                for forbidden in ("轨道 D", "runs/LATEST_HANDOFF.md"):
                    self.assertNotIn(forbidden, text, f"{doc.name}: {forbidden}")
                self.assertNotRegex(text, r"轨道\s*[A-Z]", doc.name)
            exported = is_whitelisted(doc.relative_to(ROOT).as_posix())
            for target in targets:
                self.assertTrue(target.is_relative_to(ROOT) and target.exists(), f"{doc.name} -> {target}")
                # 全仓存在也不等于能随包导出；不为缺失的链接开例外。
                if exported:
                    check_export_target(target)
            paths = set(source.findall(text)) - generated
            # 只定位命令中的脚本/测试文件，不执行文档示例（可能触发发布）。
            paths.update(re.findall(r"\./([\w/.-]+\.ps1)\b", text.replace("\\", "/")))
            paths.update(re.findall(r"\btests/test_\w+\.js\b", text))
            paths.update(f"tests/{name}.py" for name in re.findall(r"\btests\.(test_\w+)\b", text))
            for path in sorted(paths):
                with self.subTest(doc=doc.relative_to(ROOT), path=path):
                    target = ROOT / path
                    if doc.parent == ROOT / "extension" and not target.exists():
                        target = doc.parent / path
                    self.assertTrue(target.resolve().is_relative_to(ROOT), path)
                    self.assertTrue(target.is_dir() if path.endswith("/") else target.is_file(), path)
                    if exported:
                        check_export_target(target.resolve())


if __name__ == "__main__":
    unittest.main()
