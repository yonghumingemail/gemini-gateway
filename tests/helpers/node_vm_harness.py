# === FILE: tests/helpers/node_vm_harness.py ===
"""共享 Node VM 前端行为测试基础设施。

核心原则：
1. 缺 node 时明确失败（RuntimeError），绝不静默 skipTest；
2. 统一提供 run_node_vm() 与 check_js_syntax()，供全仓前端行为测试复用；
3. 暴露 DOM_SHIM_PATH 与 CONTRACTS_PATH，配合 tests/fixtures/admin_api_contracts.json 做单源契约测试。
"""
from __future__ import annotations

import atexit
import json
import os
import queue
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
HELPERS_DIR = Path(__file__).resolve().parent
DOM_SHIM_PATH = HELPERS_DIR / "dom_shim.js"
VM_PRELOAD_PATH = HELPERS_DIR / "vm_import_scripts_preload.js"
ESM_WORKER_PATH = HELPERS_DIR / "esm_worker.mjs"
ADMIN_STATIC_DIR = REPO_ROOT / "admin_static"
CONTRACTS_PATH = REPO_ROOT / "tests" / "fixtures" / "admin_api_contracts.json"


def require_node() -> str:
    """定位本机 node 可执行文件；缺失时显式失败而非静默跳过。"""
    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError(
            "缺少 node 可执行文件，无法运行前端 JS 语法与 Node VM 行为测试。"
            "请安装 Node.js 并将其加入 PATH（详见 docs/DEV_QUALITY_GATE.md）。"
        )
    return node_bin


def check_js_syntax(js_path: Path | str, *, timeout_s: int = 15) -> subprocess.CompletedProcess[str]:
    """对单个 JS 文件执行 `node --check` 语法检查，失败时抛出 AssertionError。"""
    node_bin = require_node()
    target = Path(js_path)
    if not target.is_file():
        raise FileNotFoundError(f"待检查 JS 文件不存在：{target}")
    proc = subprocess.run(
        [node_bin, "--check", str(target)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout_s,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"JS 语法检查失败 ({target.name}, exit={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def run_node_vm(
    script: str,
    *args: str,
    timeout_s: int = 30,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """通过本机 node -e 执行前端 VM 行为测试脚本。

    - 缺 node 时由 require_node() 立即抛出 RuntimeError；
    - 默认 check=True，非零退出码会抛出带完整 stdout/stderr 的 AssertionError。
    """
    node_bin = require_node()
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    proc = subprocess.run(
        [node_bin, "-r", str(VM_PRELOAD_PATH), "-e", script, *[str(a) for a in args]],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout_s,
        env=run_env,
        check=False,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Node VM 行为测试失败 (exit={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def load_admin_api_contracts() -> dict[str, Any]:
    """读取前后端协议契约单源夹具 tests/fixtures/admin_api_contracts.json。"""
    return json.loads(CONTRACTS_PATH.read_text(encoding="utf-8"))


class EsmNodeWorker:
    """Session 级常驻 Node ESM Worker（stdin/stdout NDJSON JSON-RPC）。"""

    def __init__(self, *, worker_path: Path | None = None) -> None:
        self._worker_path = worker_path or ESM_WORKER_PATH
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._stdout_queue: queue.Queue[str | None] = queue.Queue()
        self._stderr_lines: list[str] = []
        self._next_id = 1

    def _reader_loop(self, pipe: Any, target_queue: queue.Queue[str | None]) -> None:
        try:
            for line in pipe:
                target_queue.put(line)
        finally:
            target_queue.put(None)

    def _stderr_loop(self, pipe: Any) -> None:
        try:
            for line in pipe:
                self._stderr_lines.append(line.rstrip("\r\n"))
                if len(self._stderr_lines) > 100:
                    self._stderr_lines.pop(0)
        except Exception:
            pass

    def start(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        node_bin = require_node()
        self._stdout_queue = queue.Queue()
        self._stderr_lines = []
        self._proc = subprocess.Popen(
            [node_bin, "--experimental-vm-modules", str(self._worker_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            cwd=str(REPO_ROOT),
        )
        threading.Thread(
            target=self._reader_loop,
            args=(self._proc.stdout, self._stdout_queue),
            daemon=True,
        ).start()
        threading.Thread(
            target=self._stderr_loop,
            args=(self._proc.stderr,),
            daemon=True,
        ).start()

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc and self._proc.poll() is None else None

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_s: float = 30.0,
    ) -> dict[str, Any]:
        with self._lock:
            self.start()
            assert self._proc is not None and self._proc.stdin is not None
            req_id = self._next_id
            self._next_id += 1
            payload = json.dumps({"id": req_id, "method": method, "params": params or {}}, ensure_ascii=False)
            self._proc.stdin.write(payload + "\n")
            self._proc.stdin.flush()

            try:
                raw_line = self._stdout_queue.get(timeout=timeout_s)
            except queue.Empty as exc:
                self.close()
                raise TimeoutError(
                    f"ESM Node Worker 请求超时 ({method}, {timeout_s}s). STDERR:\n"
                    + "\n".join(self._stderr_lines)
                ) from exc

            if raw_line is None:
                rc = self._proc.poll()
                stderr_tail = "\n".join(self._stderr_lines)
                self.close()
                raise RuntimeError(f"ESM Node Worker 意外退出 (exit={rc}). STDERR:\n{stderr_tail}")

            resp = json.loads(raw_line)
            if not resp.get("ok"):
                err = resp.get("error") or {}
                name = err.get("name", "Error")
                msg = err.get("message", "Unknown worker error")
                stack = err.get("stack", "")
                raise AssertionError(f"ESM Node Worker 执行失败 [{name}]: {msg}\n{stack}")
            return resp.get("result") or {}

    def ping(self, *, timeout_s: float = 10.0) -> dict[str, Any]:
        return self.request("ping", {}, timeout_s=timeout_s)

    def run_esm_test(
        self,
        test_code: str,
        *,
        entry_path: str | Path | None = None,
        module_sources: dict[str, str] | None = None,
        env_options: dict[str, Any] | None = None,
        base_dir: str | Path | None = None,
        test_as_module: bool = False,
        test_filename: str | None = None,
        timeout_s: float = 30.0,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "testCode": test_code,
            "testAsModule": bool(test_as_module),
        }
        if entry_path is not None:
            params["entryPath"] = str(entry_path)
        if module_sources is not None:
            params["moduleSources"] = module_sources
        if env_options is not None:
            params["envOptions"] = env_options
        if base_dir is not None:
            params["baseDir"] = str(base_dir)
        if test_filename is not None:
            params["testFilename"] = test_filename
        return self.request("run_esm_test", params, timeout_s=timeout_s)

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.poll() is None and proc.stdin is not None:
                proc.stdin.write(json.dumps({"id": 0, "method": "shutdown"}) + "\n")
                proc.stdin.flush()
                proc.stdin.close()
                proc.wait(timeout=2.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


_SESSION_ESM_WORKER: EsmNodeWorker | None = None
_SESSION_WORKER_LOCK = threading.Lock()


def get_esm_worker() -> EsmNodeWorker:
    """获取或启动 session 级常驻 ESM Node Worker。"""
    global _SESSION_ESM_WORKER
    with _SESSION_WORKER_LOCK:
        if _SESSION_ESM_WORKER is None:
            _SESSION_ESM_WORKER = EsmNodeWorker()
        _SESSION_ESM_WORKER.start()
        return _SESSION_ESM_WORKER


def shutdown_esm_worker() -> None:
    """关闭 session 级常驻 ESM Node Worker。"""
    global _SESSION_ESM_WORKER
    with _SESSION_WORKER_LOCK:
        if _SESSION_ESM_WORKER is not None:
            _SESSION_ESM_WORKER.close()
            _SESSION_ESM_WORKER = None


atexit.register(shutdown_esm_worker)


def run_esm_vm(
    test_code: str,
    *,
    entry_path: str | Path | None = None,
    module_sources: dict[str, str] | None = None,
    env_options: dict[str, Any] | None = None,
    base_dir: str | Path | None = None,
    test_as_module: bool = False,
    test_filename: str | None = None,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    """通过常驻 ESM Node Worker 执行原生 ES Module 前端行为测试。"""
    worker = get_esm_worker()
    return worker.run_esm_test(
        test_code,
        entry_path=entry_path,
        module_sources=module_sources,
        env_options=env_options,
        base_dir=base_dir,
        test_as_module=test_as_module,
        test_filename=test_filename,
        timeout_s=timeout_s,
    )
