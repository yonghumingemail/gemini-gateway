"""Wave 3-B 定向单测：依赖净化验证。"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


class TestDependencyHygiene(unittest.TestCase):
    def test_requirements_in_and_txt_clean_and_pinned(self) -> None:
        req_in = (ROOT_DIR / "requirements.in").read_text(encoding="utf-8")
        req_txt = (ROOT_DIR / "requirements.txt").read_text(encoding="utf-8")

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


if __name__ == "__main__":
    unittest.main()
