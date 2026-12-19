"""Port 80 browsers serialize the management origin without the default port."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from starlette.testclient import TestClient

from config import GatewayConfig
from gateway_host import build_v3_host_app


class TestAdminBootstrapDefaultOrigin(unittest.TestCase):
    ORIGIN = "http://127.0.0.1"
    HEADERS = {
        "Origin": ORIGIN, "Sec-Fetch-Site": "same-origin", "X-Gateway-CSRF": "1",
    }

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        project = root / "project"
        project.mkdir()
        common = {
            "project_root": project, "port": 8787, "admin_port": 80, "login_password": "fixture",
        }
        a = GatewayConfig(public_base_url="https://node.example", data_dir=root / "a", **common)
        b = GatewayConfig(public_base_url="https://node.example/gpt", data_dir=root / "b", **common)
        host = build_v3_host_app(a, b, projects_file=root / "projects.json")
        self.enterContext(TestClient(host))
        self.admin = self.enterContext(TestClient(
            host.state.admin_app, base_url=self.ORIGIN, client=("127.0.0.1", 50000),
            follow_redirects=False,
        ))
        ticket_file = root / "ticket.json"
        host.state.admin_app.state.bootstrap.issue_ticket_file(ticket_file)
        handoff = json.loads(ticket_file.read_text(encoding="utf-8"))
        self.ticket = handoff["ticket"]
        self.assertEqual(handoff["url"], f"http://127.0.0.1:80/bootstrap#{self.ticket}")

    def redeem(self, **headers):
        return self.admin.post("/bootstrap", headers=self.HEADERS | headers, json={"ticket": self.ticket})

    def test_default_origin_works_from_ticket_to_management_api_and_form(self):
        self.assertEqual(self.admin.get("/bootstrap").status_code, 200)
        self.assertEqual(self.redeem().status_code, 200)
        self.assertEqual(self.admin.get("/admin").status_code, 200)
        self.assertEqual(self.admin.get("/admin/api/tasks", headers=self.HEADERS).status_code, 200)
        # An invalid form reaches the endpoint (400) without registering anything.
        denied = self.admin.post("/admin/add_project", headers={"Origin": self.ORIGIN}, data={})
        self.assertEqual(denied.status_code, 400)

    def test_public_origin_is_still_rejected_at_exchange_and_after_login(self):
        public_headers = self.HEADERS | {"Origin": "http://127.0.0.1:8787"}
        self.assertEqual(self.redeem(Origin=public_headers["Origin"]).status_code, 403)
        self.assertEqual(self.redeem().status_code, 200)
        self.assertEqual(self.admin.get("/admin/api/tasks", headers=public_headers).status_code, 403)
        self.assertEqual(self.admin.post("/admin/add_project", headers=public_headers, data={}).status_code, 403)
