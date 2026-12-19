"""v2.2 改造最小回归测试防线（覆盖 §7.2 全部 5 条必补用例及 P0/P1 关键边界）。"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import fs_tools
import verify_runner
from config import GatewayConfig
from server import build_app


class GatewayV22RegressionTests(unittest.TestCase):
    def test_1_mcp_schema_no_defs_and_readonly_hints(self) -> None:
        """断言 1：导出全部 FastMCP 工具 Schema，只读工具 destructiveHint=False、复合数组含 items.properties、零 $defs/$ref。"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            proj = td_path / "proj"
            proj.mkdir()
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=td_path / "data",
                login_password="test-password",
                allow_write=True,
                enable_dispatch=False,
            )
            app = build_app(cfg)
            mcp = app.state.mcp
            tools = asyncio.run(mcp.list_tools())
            self.assertGreaterEqual(len(tools), 14)

            readonly_names = {
                "list_projects",
                "list_files",
                "search_files",
                "read_file",
                "read_files",
                "outline_file",
                "git_diff",
                "git_status",
                "list_verify_profiles",
            }
            by_name = {t.name: t for t in tools}
            self.assertTrue(readonly_names.issubset(by_name.keys()))

            for name in readonly_names:
                ann = by_name[name].annotations
                self.assertIsNotNone(ann, f"{name} 缺少 annotations")
                self.assertTrue(ann.readOnlyHint, f"{name}.readOnlyHint 应为 True")
                self.assertIs(ann.destructiveHint, False, f"{name}.destructiveHint 必须显式为 False")

            rv_ann = by_name["run_verify"].annotations
            self.assertIsNotNone(rv_ann)
            self.assertIs(rv_ann.readOnlyHint, False)
            self.assertIs(rv_ann.destructiveHint, False)

            # 复合参数必须内联 items.properties，且全局无 $defs / $ref
            read_files_schema = by_name["read_files"].inputSchema
            self.assertIn("path", read_files_schema["properties"]["files"]["items"]["properties"])

            batch_edit_schema = by_name["batch_edit"].inputSchema
            self.assertIn("path", batch_edit_schema["properties"]["files"]["items"]["properties"])

            edit_file_schema = by_name["edit_file"].inputSchema
            edits_anyof = edit_file_schema["properties"]["edits"]["anyOf"]
            arr_branch = next(b for b in edits_anyof if b.get("type") == "array")
            self.assertIn("old_text", arr_branch["items"]["properties"])

            dumped = json.dumps([t.model_dump() for t in tools], ensure_ascii=False)
            self.assertNotIn('"$defs"', dumped)
            self.assertNotIn('"$ref"', dumped)

    def test_2_bom_and_crlf_roundtrip(self) -> None:
        """断言 2：带 UTF-8 BOM + CRLF 的 .py/.cs 经 outline_file -> edit_file 后保留 BOM 且 git_diff 仅含改动行。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            data_dir = base / "data"
            subprocess.run(["git", "init"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Tester"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)

            py_file = proj / "sample.py"
            cs_file = proj / "Player.cs"
            py_body = "def greet():\r\n    return 'hello'\r\n\r\ndef bye():\r\n    return 'bye'\r\n"
            cs_body = "public class Player\r\n{\r\n    void Awake()\r\n    {\r\n        int x = 1;\r\n    }\r\n}\r\n"
            py_file.write_bytes(b"\xef\xbb\xbf" + py_body.encode("utf-8"))
            cs_file.write_bytes(b"\xef\xbb\xbf" + cs_body.encode("utf-8"))

            subprocess.run(["git", "add", "sample.py", "Player.cs"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "init"], env=os.environ.copy(), cwd=proj, capture_output=True, check=True)

            py_out = fs_tools.outline_file(proj, "sample.py")
            self.assertTrue(py_out["ok"])
            self.assertEqual([s["name"] for s in py_out["symbols"]], ["greet", "bye"])

            cs_out = fs_tools.outline_file(proj, "Player.cs")
            self.assertTrue(cs_out["ok"])
            self.assertIn("Player.Awake", [s["name"] for s in cs_out["symbols"]])

            e1 = fs_tools.edit_file(proj, "sample.py", old_text="return 'hello'", new_text="return 'hi'", data_dir=data_dir)
            e2 = fs_tools.edit_file(proj, "Player.cs", old_text="int x = 1;", new_text="int x = 2;", data_dir=data_dir)
            self.assertTrue(e1["ok"])
            self.assertTrue(e2["ok"])

            self.assertTrue(py_file.read_bytes().startswith(b"\xef\xbb\xbf"))
            self.assertTrue(cs_file.read_bytes().startswith(b"\xef\xbb\xbf"))
            self.assertIn(b"\r\n", py_file.read_bytes())
            self.assertIn(b"\r\n", cs_file.read_bytes())

            diff_res = fs_tools.git_diff(proj, rel_path="sample.py")
            self.assertTrue(diff_res["ok"])
            self.assertIn("-    return 'hello'", diff_res["diff"])
            self.assertIn("+    return 'hi'", diff_res["diff"])
            self.assertNotIn("def bye", diff_res["diff"].replace(" def bye", ""))

    def test_3_csharp_outline_positive_and_negative(self) -> None:
        """断言 3：C# outline_file 命中无修饰符/泛型空格/=> 方法，且控制流与 new 零误报。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            cs_file = proj / "Enemy.cs"
            cs_file.write_text(
                "\n".join(
                    [
                        "public class Enemy",
                        "{",
                        "    private int _hp;",
                        "    void Awake()",
                        "    {",
                        "        if (_hp <= 0) { return; }",
                        "        while (true) { break; }",
                        "        var f = new Foo();",
                        "    }",
                        "    Dictionary<string, int> Get()",
                        "    {",
                        "        return new Dictionary<string, int>();",
                        "    }",
                        "    int Hp => _hp;",
                        "}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res = fs_tools.outline_file(proj, "Enemy.cs")
            self.assertTrue(res["ok"])
            names = [s["name"] for s in res["symbols"]]
            self.assertEqual(names, ["Enemy", "Enemy.Awake", "Enemy.Get", "Enemy.Hp"])

    def test_4_line_number_anti_pollution(self) -> None:
        """断言 4：复制 '755| ' 触发纠错提示，且编辑 Markdown 数字首列表格不被误杀。"""
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            py_file = proj / "demo.py"
            py_file.write_text("def foo():\n    x = 1\n    return x\n", encoding="utf-8")

            bad_old = fs_tools.edit_file(
                proj,
                "demo.py",
                old_text="1| def foo():\n2|     x = 1\n3|     return x",
                new_text="def foo():\n    x = 2\n    return x",
            )
            self.assertFalse(bad_old["ok"])
            self.assertIn("行号前缀", bad_old["error"])

            bad_new = fs_tools.edit_file(
                proj,
                "demo.py",
                old_text="def foo():\n    x = 1\n    return x",
                new_text="1| def foo():\n2|     x = 2\n3|     return x",
            )
            self.assertFalse(bad_new["ok"])
            self.assertIn("行号前缀", bad_new["error"])

            md_file = proj / "table.md"
            md_file.write_text("| ID | Name |\n|---|---|\n| 1 | A |\n1| Alice\n", encoding="utf-8")
            ok_md = fs_tools.edit_file(
                proj,
                "table.md",
                old_text="1| Alice",
                new_text="1| Bob",
            )
            self.assertTrue(ok_md["ok"], ok_md)

    def test_5_batch_edit_full_errors_and_dry_run(self) -> None:
        """断言 5：batch_edit 2 文件各 2 处错误一次全报；dry_run=True 不写盘、不备份、不触发 verify_profile。"""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            proj.mkdir()
            data_dir = base / "data"
            (proj / "a.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
            (proj / "b.py").write_text("p = 1\nq = 2\n", encoding="utf-8")

            fail_res = fs_tools.batch_edit(
                proj,
                [
                    {
                        "path": "a.py",
                        "edits": [
                            {"old_text": "missing_a1", "new_text": "1"},
                            {"old_text": "missing_a2", "new_text": "2"},
                        ],
                    },
                    {
                        "path": "b.py",
                        "edits": [
                            {"old_text": "missing_b1", "new_text": "1"},
                            {"old_text": "missing_b2", "new_text": "2"},
                        ],
                    },
                ],
                data_dir=data_dir,
            )
            self.assertFalse(fail_res["ok"])
            self.assertEqual(fail_res["failed_count"], 2)
            self.assertIn("第 1 处替换", fail_res["errors"][0]["error"])
            self.assertIn("第 2 处替换", fail_res["errors"][0]["error"])
            self.assertIn("第 1 处替换", fail_res["errors"][1]["error"])
            self.assertIn("第 2 处替换", fail_res["errors"][1]["error"])

            # 注册一个会写标记文件的 verify profile，验证 dry_run=True 不会触发它
            marker = proj / "verify_ran.txt"
            verify_runner.add_project_profile(
                data_dir,
                proj,
                "touch_marker",
                f'python -c "from pathlib import Path; Path({str(marker)!r}).write_text(\'ran\')"',
            )
            cfg = GatewayConfig(
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="test-password",
                allow_write=True,
                enable_dispatch=False,
            )
            app = build_app(cfg)
            mcp = app.state.mcp
            tools = asyncio.run(mcp.list_tools())
            self.assertTrue(any(t.name == "batch_edit" for t in tools))

            # 直接调用 MCP 工具 batch_edit(dry_run=True, verify_profile="touch_marker")
            raw_res = asyncio.run(
                mcp.call_tool(
                    "batch_edit",
                    {
                        "files": [
                            {"path": "a.py", "old_text": "x = 1", "new_text": "x = 10"},
                            {"path": "b.py", "old_text": "p = 1", "new_text": "p = 10"},
                        ],
                        "verify_profile": "touch_marker",
                        "dry_run": True,
                    },
                )
            )
            if isinstance(raw_res, tuple):
                result_dict = raw_res[1]
            else:
                result_dict = json.loads(raw_res[0].text)
            self.assertTrue(result_dict["ok"])
            self.assertTrue(result_dict["dry_run"])
            self.assertNotIn("verify", result_dict)
            self.assertFalse(marker.exists())
            self.assertEqual((proj / "a.py").read_text(encoding="utf-8"), "x = 1\ny = 2\n")
            self.assertFalse((data_dir / "backups").exists())

    def test_6_read_line_numbers_search_filter_and_verify_trim(self) -> None:
        """补充回归：read_file 行号与合并截断提示、search_files 资源过滤与 subpath 拦截、verify_runner errors_first。"""
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            proj = parent / "proj"
            proj.mkdir()
            outside = parent / "outside"
            outside.mkdir()
            (outside / "secret.txt").write_text("OUTSIDE_MARKER\n", encoding="utf-8")

            long_file = proj / "long.txt"
            long_file.write_text("\n".join(f"line_{i}" for i in range(1, 601)) + "\n", encoding="utf-8")
            rf = fs_tools.read_file(proj, "long.txt")
            self.assertTrue(rf["ok"])
            self.assertTrue(rf["content"].startswith("1| line_1"))
            self.assertIn("start_line=401", rf["notice"])

            (proj / "Player.cs").write_text("public class Health {}\n", encoding="utf-8")
            (proj / "Scene.unity").write_text("Health: 100\n", encoding="utf-8")
            sr_default = fs_tools.search_files(proj, "Health")
            self.assertTrue(sr_default["ok"])
            self.assertEqual([m["path"] for m in sr_default["matches"]], ["Player.cs"])

            sr_assets = fs_tools.search_files(proj, "Health", include_assets=True)
            self.assertEqual({m["path"] for m in sr_assets["matches"]}, {"Player.cs", "Scene.unity"})

            blocked = fs_tools.list_files(proj, subpath="../outside")
            self.assertFalse(blocked["ok"])
            self.assertRegex(
                blocked.get("error", ""),
                r"越界|超出|逃逸|穿越|项目目录|之外",
                f"路径穿越报错应明确说明越界拒绝原因，实际: {blocked!r}",
            )

        # verify_runner errors_first + 字符级头部保留
        noisy_lines = [f"Building target {i}..." + ("x" * 120) for i in range(120)]
        noisy_lines[10] = "Assets/Scripts/Enemy.cs(12,5): error CS1002: ; expected"
        trimmed, trunc = verify_runner._trim_output("\n".join(noisy_lines))
        self.assertTrue(trunc)
        self.assertIn("error CS1002", trimmed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
