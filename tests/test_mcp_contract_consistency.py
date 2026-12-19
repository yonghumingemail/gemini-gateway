"""从 server.py 的 AST 核对核心 MCP 工具与参数；实际注册和提示词见 test_doc_consistency。"""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVER_PY = REPO_ROOT / "server.py"


def extract_mcp_tool_signatures(server_path: Path = SERVER_PY) -> dict[str, set[str]]:
    """通过 Python AST 提取 server.py 中所有 @mcp.tool 工具名及其允许的公开参数集合。"""
    tree = ast.parse(server_path.read_text(encoding="utf-8"), filename=str(server_path))
    tools: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        mcp_dec = None
        for dec in node.decorator_list:
            if "mcp.tool" in ast.unparse(dec):
                mcp_dec = dec
                break
        if mcp_dec is None:
            continue
        tool_name = node.name
        if isinstance(mcp_dec, ast.Call):
            for kw in mcp_dec.keywords:
                if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    tool_name = kw.value.value
        params = {
            arg.arg
            for arg in (*node.args.args, *node.args.kwonlyargs)
            if arg.arg not in ("self", "ctx")
        }
        tools[tool_name] = params
    return tools


class TestMcpContractConsistency(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.signatures = extract_mcp_tool_signatures(SERVER_PY)

    def test_server_ast_extracts_core_mcp_tools(self):
        self.assertGreaterEqual(len(self.signatures), 20)
        self.assertIn("read_file", self.signatures)
        self.assertIn("rel_path", self.signatures["read_file"])
        self.assertNotIn("path", self.signatures["read_file"])
        self.assertIn("write_file", self.signatures)
        self.assertIn("rel_path", self.signatures["write_file"])
        self.assertIn("get_task_status", self.signatures)
        self.assertIn("task_id", self.signatures["get_task_status"])
        self.assertIn("project", self.signatures["get_task_status"])

if __name__ == "__main__":
    unittest.main()
