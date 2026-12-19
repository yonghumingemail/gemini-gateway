"""验证编排 Skill 的入口、角色引用和可移植团队预设，不派发任务。"""
from __future__ import annotations

import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills/gw-orchestrator"
ROLES = ("macro_planner", "planner", "executor", "reviewer")
TEAMS = {"daily_lite": ROLES[1:], "large_task": ROLES}


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class OrchestratorSkillTests(unittest.TestCase):
    def test_entry_and_tool_map(self):
        text = read(SKILL / "SKILL.md")
        lines = text.splitlines()
        self.assertLess(len(lines), 120)
        self.assertEqual(lines[0], "---")
        header = lines[1:lines.index("---", 1)]
        fields = dict(line.split(": ", 1) for line in header if line.strip())
        self.assertEqual(fields["name"], SKILL.name)
        self.assertTrue(fields["description"].strip())
        self.assertIn("仅约束网页端 Gemini 子代理，不限制本机 CLI", text)
        self.assertIn("可选客户端 Agent Skill 包", text)
        self.assertIn("read_file", text)
        for token in ("readonly", "parallel", "wave_id"):
            self.assertIn(f"`{token}`", text)
        for name in ("workspace_snapshot", "dispatch_task", "get_task_status",
                     "wake_dot_review", "get_dot_review_status", "interrupt_task"):
            self.assertRegex(text, rf"(?m)^\|\s*`{name}`\s*\|")
        for name in ("dual-team",):
            guide = read(ROOT / "workflows" / f"{name}.md")
            # 工作流说明以目录形式引用可选客户端 Skill 包，避免跨项目直接 read_file 读取 SKILL.md。
            self.assertIn("skills/gw-orchestrator/", guide)
            self.assertIn("声明式流程预设", guide)

    def test_roles_and_team_references(self):
        roles = json.loads(read(SKILL / "templates/roles_catalog.json"))["roles"]
        self.assertTrue(set(ROLES).issubset(roles))
        for name, role in roles.items():
            with self.subTest(role=name):
                self.assertEqual(role["adapter"], "auto")
                reference = SKILL / "references" / f"{name}.md"
                self.assertEqual(role["reference"], reference.relative_to(ROOT).as_posix())
                self.assertTrue(read(reference).strip())

        # 团队文件采用 YAML 1.2 的 JSON 兼容子集，不要求用户另装 YAML 库。
        entry = read(SKILL / "SKILL.md")
        for name, expected in TEAMS.items():
            with self.subTest(team=name):
                path = SKILL / "templates/teams" / f"{name}.yaml"
                self.assertTrue(path.is_file(), path)
                self.assertIn(f"]({path.relative_to(SKILL).as_posix()})", entry)
                team = json.loads(read(path))
                self.assertEqual(team["name"], name)
                self.assertIsInstance(team["description"], str)
                self.assertTrue(team["description"].strip())
                self.assertIsInstance(team["stages"], list)
                for stage in team["stages"]:
                    self.assertIsInstance(stage, dict)
                    # 校验可选声明式阶段提示字段类型必须为布尔值，防止误写为字符串或整数。
                    for hint in ("readonly", "parallel"):
                        if hint in stage:
                            self.assertIsInstance(stage[hint], bool)
                    self.assertTrue({"readonly", "parallel"}.issubset(stage))
                stages = [stage["role"] for stage in team["stages"]]
                self.assertEqual(stages, list(expected))
                self.assertTrue(all(role in roles for role in stages))

    def test_portable_presets_and_local_links(self):
        for path in SKILL.rglob("*"):
            if path.suffix not in {".json", ".yaml", ".md"} or not path.is_file():
                continue
            with self.subTest(file=path.relative_to(SKILL)):
                text = read(path)
                self.assertNotRegex(text, r"(?i)example-private-project|[a-z]:[\\/]|\\\\[^\\\s]+\\")
                if path.suffix != ".md":
                    self.assertNotRegex(text, r'"(?:model|model_name|replan_loop|review_loop)"\s*:')
                    continue
                for link in re.findall(r"\]\(([^)#\s]+)(?:#[^)]*)?\)", text):
                    target = (path.parent / link).resolve()
                    self.assertTrue(target.is_relative_to(ROOT) and target.is_file(), link)
                for token in re.findall(r"`([^`\n]+)`", text):
                    if re.fullmatch(r"[\w./-]+\.(?:md|json|ya?ml|py|ps1|cmd|bat)", token):
                        target = (ROOT / token).resolve()
                        self.assertTrue(target.is_relative_to(ROOT) and target.is_file(), token)


if __name__ == "__main__":
    unittest.main()
