"""login_throttle.py 专项行为单测（W3-4）。

覆盖：
1. 5 次 / 60s 滑动窗口封锁与等待时间计算、跨 IP 隔离；
2. 窗口过期自动解封与空条目清理、严格边界（now - t == window_s）；
3. 登录成功 reset 清零与幂等性；
4. _MAX_TRACKED_IPS 三级淘汰（过窗清理 -> 优先淘汰未达阈值 -> FIFO 淘汰最早条目）；
5. 多线程并发安全；
6. 边界输入（空字符串 IP、IPv6、特殊字符、自定义参数）；
7. /authorize HTTP 端到端 429 + Retry-After 与登录成功 reset。
"""
from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from starlette.testclient import TestClient

import config as config_mod
import login_throttle
from login_throttle import (
    DEFAULT_MAX_FAILURES,
    DEFAULT_WINDOW_S,
    LoginThrottle,
)
import server


class _FakeClock:
    """可控单调时钟，用于精确验证滑动窗口与过期边界。"""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, delta: float) -> None:
        self.now += float(delta)


class TestLoginThrottleUnit(unittest.TestCase):
    def test_defaults_and_five_failures_block_within_60s(self) -> None:
        self.assertEqual(DEFAULT_MAX_FAILURES, 5)
        self.assertEqual(DEFAULT_WINDOW_S, 60.0)
        self.assertEqual(login_throttle._MAX_TRACKED_IPS, 2048)

        clock = _FakeClock(100.0)
        with mock.patch("login_throttle.time.monotonic", side_effect=clock):
            t = LoginThrottle()
            ip = "203.0.113.10"

            self.assertEqual(t.blocked_for(ip), 0.0)
            for i in range(4):
                t.record_failure(ip)
                self.assertEqual(t.blocked_for(ip), 0.0, f"第 {i + 1} 次失败不应触发封锁")
                clock.advance(2.0)

            # 第 5 次失败发生在 t=108.0，最早一次在 t=100.0，应封锁 60 - (108 - 100) = 52s
            t.record_failure(ip)
            wait = t.blocked_for(ip)
            self.assertAlmostEqual(wait, 52.0, places=6)

            # 不同 IP 互相独立，不受影响
            self.assertEqual(t.blocked_for("203.0.113.11"), 0.0)

    def test_sliding_window_expiry_and_auto_unblock(self) -> None:
        clock = _FakeClock(500.0)
        with mock.patch("login_throttle.time.monotonic", side_effect=clock):
            t = LoginThrottle(max_failures=5, window_s=60.0)
            ip = "198.51.100.7"

            # t=500 错 2 次
            t.record_failure(ip)
            t.record_failure(ip)
            # t=530 错 3 次 -> 共 5 次触发封锁，剩余 30s
            clock.advance(30.0)
            for _ in range(3):
                t.record_failure(ip)
            self.assertAlmostEqual(t.blocked_for(ip), 30.0, places=6)

            # t=559.5 仍在 60s 窗口内，剩余 0.5s
            clock.advance(29.5)
            self.assertAlmostEqual(t.blocked_for(ip), 0.5, places=6)

            # t=560.0：严格 boundary (now - t == 60.0 不满足 < 60.0)，t=500 的 2 次滑出，自动解封
            clock.advance(0.5)
            self.assertEqual(t.blocked_for(ip), 0.0)
            self.assertEqual(len(t._failures[ip]), 3)

            # 再推进 30.0s 到 t=590.0：全部 5 次均滑出窗口，条目应被彻底 pop 清理
            clock.advance(30.0)
            self.assertEqual(t.blocked_for(ip), 0.0)
            self.assertNotIn(ip, t._failures)

    def test_reset_clears_only_target_ip_and_is_idempotent(self) -> None:
        clock = _FakeClock(200.0)
        with mock.patch("login_throttle.time.monotonic", side_effect=clock):
            t = LoginThrottle()
            ip_a = "192.0.2.1"
            ip_b = "192.0.2.2"

            # 对不存在的 IP reset 应安全幂等
            t.reset("192.0.2.99")

            for _ in range(5):
                t.record_failure(ip_a)
                t.record_failure(ip_b)
            self.assertGreater(t.blocked_for(ip_a), 0.0)
            self.assertGreater(t.blocked_for(ip_b), 0.0)

            # 登录成功 reset ip_a：ip_a 立即解封并清零，ip_b 仍被封锁
            t.reset(ip_a)
            self.assertEqual(t.blocked_for(ip_a), 0.0)
            self.assertNotIn(ip_a, t._failures)
            self.assertGreater(t.blocked_for(ip_b), 0.0)

            # 清零后重新从 0 计数：再错 4 次仍不封锁
            for _ in range(4):
                t.record_failure(ip_a)
            self.assertEqual(t.blocked_for(ip_a), 0.0)

    def test_eviction_tier1_prunes_expired_entries_first(self) -> None:
        """一级淘汰：超限时先全量清理已过窗条目，保留未过窗条目。"""
        clock = _FakeClock(1000.0)
        with (
            mock.patch("login_throttle.time.monotonic", side_effect=clock),
            mock.patch.object(login_throttle, "_MAX_TRACKED_IPS", 3),
        ):
            t = LoginThrottle(max_failures=5, window_s=60.0)
            # t=1000 记录 2 个旧 IP
            t.record_failure("old-1")
            t.record_failure("old-2")
            # t=1050 记录 1 个活跃 IP
            clock.advance(50.0)
            t.record_failure("fresh-1")
            # t=1065：old-1/old-2 已过期，新写入 fresh-2 使总数达到 4 > 3，触发一级清理
            clock.advance(15.0)
            t.record_failure("fresh-2")

            self.assertNotIn("old-1", t._failures)
            self.assertNotIn("old-2", t._failures)
            self.assertIn("fresh-1", t._failures)
            self.assertIn("fresh-2", t._failures)
            self.assertLessEqual(len(t._failures), 3)

    def test_eviction_tier2_drops_unblocked_before_blocked(self) -> None:
        """二级淘汰：全部未过窗时，优先淘汰未达封锁阈值的 IP，保护已封锁 IP。"""
        clock = _FakeClock(2000.0)
        with (
            mock.patch("login_throttle.time.monotonic", side_effect=clock),
            mock.patch.object(login_throttle, "_MAX_TRACKED_IPS", 3),
        ):
            t = LoginThrottle(max_failures=2, window_s=60.0)
            # 两个已封锁 IP
            for _ in range(2):
                t.record_failure("blocked-1")
                t.record_failure("blocked-2")
            # 一个未达阈值的 IP
            t.record_failure("unblocked-1")
            self.assertEqual(len(t._failures), 3)

            # 写入第 4 个 IP（未达阈值），超限触发二级淘汰，应优先淘汰 unblocked-1，保留 blocked-1/blocked-2
            t.record_failure("unblocked-2")
            self.assertLessEqual(len(t._failures), 3)
            self.assertIn("blocked-1", t._failures)
            self.assertIn("blocked-2", t._failures)
            self.assertGreater(t.blocked_for("blocked-1"), 0.0)
            self.assertGreater(t.blocked_for("blocked-2"), 0.0)
            self.assertNotIn("unblocked-1", t._failures)

    def test_eviction_tier3_drops_oldest_when_all_blocked(self) -> None:
        """三级淘汰：所有条目均已达封锁阈值且未过窗时，按最早插入顺序丢弃多余条目。"""
        clock = _FakeClock(3000.0)
        with (
            mock.patch("login_throttle.time.monotonic", side_effect=clock),
            mock.patch.object(login_throttle, "_MAX_TRACKED_IPS", 2),
        ):
            # max_failures=1 时，每个新 IP 失败一次即达到封锁阈值，必然落入三级淘汰
            t = LoginThrottle(max_failures=1, window_s=60.0)
            t.record_failure("b-1")
            clock.advance(1.0)
            t.record_failure("b-2")
            self.assertEqual(list(t._failures.keys()), ["b-1", "b-2"])

            clock.advance(1.0)
            t.record_failure("b-3")
            self.assertEqual(len(t._failures), 2)
            self.assertNotIn("b-1", t._failures)
            self.assertIn("b-2", t._failures)
            self.assertIn("b-3", t._failures)
            self.assertGreater(t.blocked_for("b-2"), 0.0)
            self.assertGreater(t.blocked_for("b-3"), 0.0)

    def test_edge_inputs_and_custom_params(self) -> None:
        clock = _FakeClock(4000.0)
        with mock.patch("login_throttle.time.monotonic", side_effect=clock):
            # 空串 IP（server.py 无 client.host 时的保守退化桶）与 IPv6
            t = LoginThrottle(max_failures=2, window_s=10.0)
            for ip in ("", "::1", "2001:db8::cafe", "weird/ip:with spaces"):
                t.record_failure(ip)
                self.assertEqual(t.blocked_for(ip), 0.0)
                t.record_failure(ip)
                self.assertAlmostEqual(t.blocked_for(ip), 10.0, places=6)

            # window_s=0.0 时任意记录都会被立即判为过窗（now - t < 0.0 为 False），永不封锁
            t_zero = LoginThrottle(max_failures=1, window_s=0.0)
            t_zero.record_failure("127.0.0.1")
            self.assertEqual(t_zero.blocked_for("127.0.0.1"), 0.0)

    def test_concurrent_thread_safety(self) -> None:
        """多线程并发 record_failure / blocked_for / reset 无竞态异常且状态一致。"""
        with mock.patch.object(login_throttle, "_MAX_TRACKED_IPS", 32):
            t = LoginThrottle(max_failures=5, window_s=60.0)
            errors: list[BaseException] = []
            barrier = threading.Barrier(12)

            def worker(tid: int) -> None:
                try:
                    barrier.wait(timeout=5.0)
                    # 公共热 IP 压测
                    for _ in range(10):
                        t.record_failure("hot-ip")
                        _ = t.blocked_for("hot-ip")
                    # 分散 IP 触发并发淘汰与 reset
                    for j in range(15):
                        ip = f"10.0.{tid}.{j}"
                        t.record_failure(ip)
                        _ = t.blocked_for(ip)
                        if j % 3 == 0:
                            t.reset(ip)
                except BaseException as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=15.0)
                self.assertFalse(th.is_alive(), "并发测试线程超时未结束")

            self.assertEqual(errors, [])
            self.assertLessEqual(len(t._failures), 32)
            self.assertGreater(t.blocked_for("hot-ip"), 0.0)


class TestLoginEndpointThrottleIntegration(unittest.TestCase):
    def test_login_post_429_retry_after_window_unblock_and_success_reset(self) -> None:
        """端到端校验 POST /authorize：5 次 401 后第 6 次 429+Retry-After、过窗解封、成功 reset。"""
        clock = _FakeClock(5000.0)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = root / "proj"
            data_dir = root / "data"
            proj.mkdir()
            data_dir.mkdir()
            cfg = config_mod.GatewayConfig(
                host="127.0.0.1",
                port=8787,
                public_base_url="http://127.0.0.1:8787",
                project_root=proj,
                data_dir=data_dir,
                login_password="correct-password-xyz",
            )
            with mock.patch("login_throttle.time.monotonic", side_effect=clock):
                app = server.build_app(cfg)
                with TestClient(
                    app,
                    base_url="http://127.0.0.1:8787",
                    client=("203.0.113.55", 50000),
                    headers={"Origin": "http://127.0.0.1:8787", "Sec-Fetch-Site": "same-origin"},
                ) as client_a:
                    # 1) 连续 4 次失败 -> 401，随后输对密码 -> 303 并 reset 计数
                    for _ in range(4):
                        r = client_a.post(
                            "/authorize",
                            data={"password": "wrong", "next": "/admin"},
                            follow_redirects=False,
                        )
                        self.assertEqual(r.status_code, 401)

                    r_ok = client_a.post(
                        "/authorize",
                        data={"password": "correct-password-xyz", "next": "/admin"},
                        follow_redirects=False,
                    )
                    self.assertEqual(r_ok.status_code, 303)

                    # 2) reset 后再连错 5 次 -> 5 次均 401
                    for i in range(5):
                        r = client_a.post(
                            "/authorize",
                            data={"password": "wrong", "next": "/admin"},
                            follow_redirects=False,
                        )
                        self.assertEqual(r.status_code, 401, f"第 {i + 1} 次应返回 401")

                    # 3) 第 6 次（即使密码正确）必须返回 429 且带正整数 Retry-After
                    r_429 = client_a.post(
                        "/authorize",
                        data={"password": "correct-password-xyz", "next": "/admin"},
                        follow_redirects=False,
                    )
                    self.assertEqual(r_429.status_code, 429)
                    retry_after = r_429.headers.get("retry-after", "")
                    self.assertTrue(retry_after.isdigit(), f"Retry-After 应为整数: {retry_after!r}")
                    self.assertGreaterEqual(int(retry_after), 1)
                    self.assertLessEqual(int(retry_after), 61)

                    # 4) 另一来源 IP 不受影响，可直接登录成功（不重复进入 lifespan）
                    client_b = TestClient(
                        app,
                        base_url="http://127.0.0.1:8787",
                        client=("203.0.113.88", 50001),
                    headers={"Origin": "http://127.0.0.1:8787", "Sec-Fetch-Site": "same-origin"},
                    )
                    try:
                        r_other = client_b.post(
                            "/authorize",
                            data={"password": "correct-password-xyz", "next": "/admin"},
                            follow_redirects=False,
                        )
                        self.assertEqual(r_other.status_code, 303)
                    finally:
                        client_b.close()

                    # 5) 窗口推进 60s 后自动解封，client_a 输对密码恢复 303
                    clock.advance(60.0)
                    r_unblocked = client_a.post(
                        "/authorize",
                        data={"password": "correct-password-xyz", "next": "/admin"},
                        follow_redirects=False,
                    )
                    self.assertEqual(r_unblocked.status_code, 303)

    def test_oauth_register_counts_success_and_failure_including_loopback(self) -> None:
        """/register 按来源独立限流；成功与失败都会计数，回环也不可豁免。"""
        clock = _FakeClock(6000.0)
        allowed_uri = "https://oauth-redirect.googleusercontent.com/r/w04"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = root / "proj"
            data_dir = root / "data"
            proj.mkdir()
            data_dir.mkdir()
            cfg = config_mod.GatewayConfig(
                host="127.0.0.1",
                port=8787,
                public_base_url="https://example.ts.net",
                project_root=proj,
                data_dir=data_dir,
                login_password="correct-password-xyz",
            )
            with mock.patch("login_throttle.time.monotonic", side_effect=clock):
                app = server.build_app(cfg)
                with TestClient(
                    app,
                    base_url="https://example.ts.net",
                    client=("198.51.100.77", 51000),
                ) as client_ok:
                    # 1) M2-P1-04/M2-P2-06：/register 在进入下游前无条件原子计数，10 次 201 合法注册后第 11 次触发 429
                    for i in range(10):
                        r = client_ok.post(
                            "/register",
                            json={
                                "client_name": f"ok-client-{i}",
                                "redirect_uris": [allowed_uri],
                                "grant_types": ["authorization_code", "refresh_token"],
                                "response_types": ["code"],
                                "token_endpoint_auth_method": "none",
                            },
                        )
                        self.assertIn(r.status_code, (200, 201), f"第 {i + 1} 次合法注册应成功: {r.text}")
                        self.assertNotEqual(r.status_code, 429)

                    r_ok_429 = client_ok.post(
                        "/register",
                        json={
                            "client_name": "ok-client-11",
                            "redirect_uris": [allowed_uri],
                            "grant_types": ["authorization_code", "refresh_token"],
                            "response_types": ["code"],
                            "token_endpoint_auth_method": "none",
                        },
                    )
                    self.assertEqual(r_ok_429.status_code, 429)
                    retry_after_ok = r_ok_429.headers.get("retry-after", "")
                    self.assertTrue(retry_after_ok.isdigit() and int(retry_after_ok) > 0)

                    # 2) 另一公网 IP 连续 10 次 4xx 失败注册后，第 11 次同样触发 429 + Retry-After
                    client_bad = TestClient(
                        app,
                        base_url="https://example.ts.net",
                        client=("198.51.100.78", 51002),
                    )
                    try:
                        for i in range(10):
                            r_bad = client_bad.post(
                                "/register",
                                json={
                                    "client_name": f"bad-client-{i}",
                                    "redirect_uris": ["https://evil.example.com/cb"],
                                    "grant_types": ["authorization_code", "refresh_token"],
                                    "response_types": ["code"],
                                    "token_endpoint_auth_method": "none",
                                },
                            )
                            self.assertGreaterEqual(r_bad.status_code, 400)
                            self.assertNotEqual(r_bad.status_code, 429, f"第 {i + 1} 次失败尚未超阈值")

                        r_429 = client_bad.post(
                            "/register",
                            json={
                                "client_name": "blocked-after-10-4xx",
                                "redirect_uris": [allowed_uri],
                                "grant_types": ["authorization_code", "refresh_token"],
                                "response_types": ["code"],
                                "token_endpoint_auth_method": "none",
                            },
                        )
                        self.assertEqual(r_429.status_code, 429)
                        retry_after = r_429.headers.get("retry-after", "")
                        self.assertTrue(retry_after.isdigit() and int(retry_after) > 0)
                    finally:
                        client_bad.close()

                    # 3) 代理可能直连回环；第 11、12 次同样应触发 429，且不共享前两组 IP 的计数。
                    client_loop = TestClient(
                        app,
                        base_url="https://example.ts.net",
                        client=("127.0.0.1", 51001),
                    )
                    try:
                        for i in range(12):
                            r_lb = client_loop.post(
                                "/register",
                                json={
                                    "client_name": f"loop-bad-{i}",
                                    "redirect_uris": ["https://evil.example.com/cb"],
                                    "grant_types": ["authorization_code"],
                                    "response_types": ["code"],
                                    "token_endpoint_auth_method": "none",
                                },
                            )
                            if i < 10:
                                self.assertEqual(r_lb.status_code, 400)
                            else:
                                self.assertEqual(r_lb.status_code, 429)
                                self.assertGreater(int(r_lb.headers["retry-after"]), 0)
                    finally:
                        client_loop.close()


if __name__ == "__main__":
    unittest.main()
