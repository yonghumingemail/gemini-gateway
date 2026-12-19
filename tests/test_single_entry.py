"""Single-authority admission: no real server, configuration or persisted state."""

from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import os


class TestSingleEntry(unittest.TestCase):
    def test_one_asgi_listener_even_with_retired_environment_switch(self):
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

    def test_native_module_has_no_public_network_plane(self):
        import gw_core

        forbidden = {"start_axum_dataplane", "stop_axum_dataplane", "axum_sync_tokens",
                     "axum_sync_projects", "axum_drain_telemetry", "axum_dataplane_stats"}
        self.assertFalse(forbidden.intersection(dir(gw_core)))
        self.assertTrue(callable(getattr(gw_core, "git_recent_log_fast", None)))
        root = Path(__file__).resolve().parents[1]
        self.assertFalse((root / "axum_bridge.py").exists())
        self.assertFalse((root / "gw_core" / "src" / "axum_dataplane.rs").exists())
