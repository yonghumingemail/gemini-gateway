# -*- coding: utf-8 -*-
"""Wave 1-1 单元测试：Tailscale LocalAPI Named Pipe 直连与 本机优先的分阶段启动。"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import autostart_launcher
import public_url


def _make_chunked_response(chunks: list[bytes], *, with_ext: bool = False) -> bytes:
    """构造标准 HTTP/1.1 Transfer-Encoding: chunked 响应字节流。"""
    parts = [
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Connection: close\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
    ]
    for idx, ch in enumerate(chunks):
        ext = b";ext=1" if (with_ext and idx == 0) else b""
        parts.append(f"{len(ch):x}".encode("ascii") + ext + b"\r\n")
        parts.append(ch + b"\r\n")
    parts.append(b"0\r\nX-Trailer: ok\r\n\r\n")
    return b"".join(parts)


class TestTailscaleLocalApiPipe(unittest.TestCase):
    """覆盖 Tailscale LocalAPI Named Pipe HTTP 解析与 CLI 无缝回退逻辑。"""

    def test_pipe_parses_content_length_response_and_self_dns_name(self) -> None:
        payload = json.dumps(
            {
                "BackendState": "Running",
                "Self": {"DNSName": "demo-node.tail1234.test.ts.net."},
            }
        ).encode("utf-8")
        raw = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(payload)}\r\n".encode("ascii")
            + b"Connection: close\r\n\r\n"
            + payload
        )

        with (
            mock.patch.object(public_url.os, "name", "nt"),
            mock.patch.object(
                public_url, "_query_tailscale_localapi_windows", return_value=raw
            ) as m_pipe,
            mock.patch.object(public_url.subprocess, "run") as m_cli,
        ):
            dns = public_url.detect_tailscale_dns_name(timeout_s=8.0)

        self.assertEqual(dns, "demo-node.tail1234.test.ts.net")
        m_pipe.assert_called_once_with(
            public_url._TAILSCALE_NAMED_PIPE,
            timeout_s=public_url.LOCALAPI_TIMEOUT_S,
        )
        # Named Pipe 成功时绝不应再拉起 tailscale.exe
        m_cli.assert_not_called()

    def test_pipe_parses_chunked_response_and_cert_domains_fallback(self) -> None:
        payload = json.dumps(
            {
                "BackendState": "Running",
                "Self": {"DNSName": ""},
                "CertDomains": ["fallback-cert.tail9999.test.ts.net."],
            }
        ).encode("utf-8")
        # 拆成多段并带 chunk extension 验证解码器完整性
        raw = _make_chunked_response(
            [payload[:19], payload[19:47], payload[47:]], with_ext=True
        )

        with (
            mock.patch.object(public_url.os, "name", "nt"),
            mock.patch.object(
                public_url, "_query_tailscale_localapi_windows", return_value=raw
            ),
            mock.patch.object(public_url.subprocess, "run") as m_cli,
        ):
            dns = public_url.detect_tailscale_dns_name(timeout_s=0.6)

        self.assertEqual(dns, "fallback-cert.tail9999.test.ts.net")
        m_cli.assert_not_called()

    def test_pipe_failures_fallback_seamlessly_to_cli(self) -> None:
        cli_stdout = json.dumps(
            {
                "BackendState": "Running",
                "Self": {"DNSName": "cli-node.tail5555.test.ts.net."},
            }
        )
        fake_proc = subprocess.CompletedProcess(
            args=["tailscale.exe", "status", "--json"],
            returncode=0,
            stdout=cli_stdout,
            stderr="",
        )

        failure_cases = [
            FileNotFoundError("pipe not found"),
            PermissionError("access denied"),
            TimeoutError("pipe timeout"),
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\n\r\ndeny",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        ]

        for case in failure_cases:
            with self.subTest(case=case):
                pipe_patch = (
                    mock.patch.object(
                        public_url, "_query_tailscale_localapi_windows", side_effect=case
                    )
                    if isinstance(case, Exception)
                    else mock.patch.object(
                        public_url, "_query_tailscale_localapi_windows", return_value=case
                    )
                )
                with (
                    mock.patch.object(public_url.os, "name", "nt"),
                    pipe_patch,
                    mock.patch.object(
                        public_url, "tailscale_exe", return_value=r"C:\example\Tailscale\tailscale.exe"
                    ),
                    mock.patch.object(
                        public_url.subprocess, "run", return_value=fake_proc
                    ) as m_run,
                ):
                    dns = public_url.detect_tailscale_dns_name()

                self.assertEqual(dns, "cli-node.tail5555.test.ts.net")
                m_run.assert_called_once()

    def test_retry_and_env_override_preserved(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"GATEWAY_PUBLIC_BASE_URL": "https://env-override.example.ts.net/"},
            clear=False,
        ):
            self.assertEqual(
                public_url.resolve_public_base_url(),
                "https://env-override.example.ts.net",
            )
            self.assertEqual(
                public_url.resolve_public_base_url(explicit="https://arg.example.ts.net/"),
                "https://arg.example.ts.net",
            )

        with (
            mock.patch.object(
                public_url,
                "detect_tailscale_base_url",
                side_effect=["", "https://retried.example.ts.net"],
            ) as m_detect,
            mock.patch.object(public_url.time, "sleep") as m_sleep,
        ):
            res = public_url.detect_tailscale_base_url_with_retry(retries=1, delay_s=2.0)

        self.assertEqual(res, "https://retried.example.ts.net")
        self.assertEqual(m_detect.call_count, 2)
        m_sleep.assert_called_once_with(2.0)


class TestLocalFirstLaunch(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name) / "gateway/state"
        self.state.mkdir(parents=True)
        project = Path(tmp.name) / "project"
        project.mkdir()
        self.options = types.SimpleNamespace(project_dir=str(project), skip_funnel=False, installing=False,
                                             interactive=True, recover_origin=None)
        for name, value in (("current_instance", None), ("stop_instance", None)):
            self.enterContext(mock.patch.object(autostart_launcher.lifecycle, name, return_value=value))
        self.open = self.enterContext(mock.patch("os.startfile"))
        self.enterContext(mock.patch.object(public_url, "tailscale_exe", return_value=""))
        self.probe = self.enterContext(mock.patch.object(public_url, "probe_funnel_active", return_value=False))
        self.start = self.enterContext(mock.patch.object(autostart_launcher, "start_gateway", return_value="local"))
        self.enable = self.enterContext(mock.patch.object(autostart_launcher, "enable_tailscale"))
        self.funnel = self.enterContext(mock.patch.object(public_url, "ensure_funnel"))
        self.enterContext(mock.patch("subprocess.Popen"))

    def test_logged_in_requires_explicit_consent_even_after_legacy_launch(self):
        pref = self.state / "launch.json"
        with mock.patch.object(public_url, "tailscale_exe", return_value="ts"), \
                mock.patch.object(public_url, "detect_tailscale_base_url", return_value="https://node.example"), \
                mock.patch("builtins.input", return_value="n"):
            for prior in ({}, {"local": False, "bootstrapped": True}):
                pref.write_text(json.dumps(prior))
                autostart_launcher.launch(self.state, self.options)
                self.assertEqual(self.start.call_args.args[2], autostart_launcher.LOCAL)
                self.assertIs(json.loads(pref.read_text())["funnel_consent"], False)
            self.funnel.assert_not_called()
            self.options.interactive = False
            autostart_launcher.launch(self.state, self.options)
            self.funnel.assert_not_called()
            pref.write_text(json.dumps({"funnel_consent": True, "origin": "https://node.example"}))
            autostart_launcher.launch(self.state, self.options)
            self.funnel.assert_called_once()

    def test_invalid_launch_record_and_changed_host_do_not_grant_access(self):
        self.options.interactive = False
        with mock.patch.object(public_url, "tailscale_exe", return_value="ts"), \
                mock.patch.object(public_url, "detect_tailscale_base_url", return_value="https://new.example"):
            for raw in ("{", '{"funnel_consent":true,"origin":"https://old.example"}'):
                (self.state / "launch.json").write_text(raw)
                autostart_launcher.launch(self.state, self.options)
                self.assertEqual(self.start.call_args.args[2], autostart_launcher.LOCAL)
                self.funnel.assert_not_called()

    def test_running_instance_uses_password_login(self):
        autostart_launcher.lifecycle.current_instance.return_value = {"pid": 42}
        autostart_launcher.launch(self.state, self.options)
        self.start.assert_not_called()
        self.open.assert_called_once_with("http://127.0.0.1:8788/admin")

    def test_login_and_mapping_wait_for_local_health(self):
        calls = mock.Mock()
        calls.attach_mock(self.start, "start")
        calls.attach_mock(self.enable, "login")
        calls.attach_mock(self.funnel, "funnel")
        self.start.side_effect = ["expired", "new"]
        self.enable.return_value = "https://node.example"
        with mock.patch("builtins.input", return_value="y"):
            autostart_launcher.launch(self.state, self.options)
        self.assertEqual([c[0] for c in calls.mock_calls], ["start", "login", "start", "funnel"])
        self.assertFalse(self.start.call_args_list[0].args[3])
        self.assertTrue(self.start.call_args_list[1].args[3])
        self.assertEqual(self.start.call_args_list[0].args[2], "http://127.0.0.1:8787")
        self.assertEqual(self.start.call_args_list[1].args[2], "https://node.example")
        self.assertEqual(self.open.call_args_list, [mock.call("new")])

    def test_start_failure_never_enables_public_access(self):
        self.start.side_effect = RuntimeError("failed boot")
        with mock.patch("builtins.input", return_value="y"), self.assertRaisesRegex(RuntimeError, "failed boot"):
            autostart_launcher.launch(self.state, self.options)
        self.enable.assert_not_called()
        self.funnel.assert_not_called()
        self.open.assert_not_called()

    def test_skip_funnel_warns_on_persistent_mapping(self):
        self.options.skip_funnel = True
        self.probe.return_value = True
        with mock.patch("builtins.print") as output:
            autostart_launcher.launch(self.state, self.options)
        self.assertIn("-SkipFunnel", str(output.call_args_list))
        self.funnel.assert_not_called()
        self.probe.assert_called_once_with(force_refresh=True)
        self.assertEqual(self.start.call_args.args[2], autostart_launcher.LOCAL)

    def test_failed_login_keeps_local_gateway(self):
        self.enable.side_effect = RuntimeError("no login")
        with mock.patch("builtins.input", return_value="y"):
            autostart_launcher.launch(self.state, self.options)
        self.start.assert_called_once()
        self.funnel.assert_not_called()
        self.open.assert_called_once_with("http://127.0.0.1:8788/admin")

    def test_noninteractive_missing_tailscale_never_prompts(self):
        self.options.interactive = False
        with mock.patch("builtins.input", side_effect=AssertionError):
            autostart_launcher.launch(self.state, self.options)
        self.enable.assert_not_called()
        self.open.assert_not_called()
        self.assertFalse(self.start.call_args.args[3])
