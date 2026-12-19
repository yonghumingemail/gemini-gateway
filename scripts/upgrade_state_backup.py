"""安装、升级、卸载共用的本机生命周期操作。"""
from __future__ import annotations

import argparse
import http.client
import http.cookies
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import urlencode

# setup.ps1 仅将 RESTORE_FAILED 视为“停机完成，允许回切程序但不能重启”。
STOP_FAILED = 41
RESTORE_FAILED = 43
PROJECT_CANCELLED = 44
PROJECT_INVALID = 45
LOCAL = "http://127.0.0.1:8787"
ADMIN = "http://127.0.0.1:8788"
EXCLUDED = {"backups", "install.log", "install.lock", "autostart.log", "gateway.log"}


def copy_state_file(source, destination):
    path = Path(source)
    if path.is_symlink() or path.is_junction():
        raise ValueError("拒绝备份链接")
    if path.suffix.lower() not in (".db", ".sqlite", ".sqlite3"):
        return shutil.copy2(source, destination)
    # 即使进程正常退出，最后一次提交仍可能只在 WAL 里。
    deadline = time.monotonic() + 60

    def check_timeout(*_):
        if time.monotonic() > deadline:
            raise TimeoutError("数据库备份超时")

    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as src, \
            closing(sqlite3.connect(destination)) as dst:
        src.backup(dst, pages=512, progress=check_timeout)
        if dst.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise ValueError("数据库备份校验失败")


def backup_state(state: Path, saved: Path):
    def ignore(directory, names):
        excluded = set()
        for name in names:
            path = Path(directory) / name
            main, _, suffix = name.rpartition("-")
            sidecar = suffix in ("wal", "shm", "journal") and main.lower().endswith((".db", ".sqlite", ".sqlite3"))
            if (Path(directory) == state and name in EXCLUDED) or sidecar:
                excluded.add(name)
            elif path.is_symlink() or path.is_junction():
                raise ValueError("状态目录包含链接，已中止升级")
        return excluded

    shutil.copytree(state, saved, ignore=ignore, copy_function=copy_state_file)


def restore_state(state: Path, saved: Path):
    # 先完整准备恢复副本，将失败版本数据另存，避免覆盖唯一备份。
    recovered = saved.parent / "recovered"
    failed = saved.parent / "failed-state"
    shutil.copytree(saved, recovered)
    failed.mkdir()
    for path in state.iterdir():
        if path.name not in EXCLUDED:
            path.rename(failed / path.name)
    for path in recovered.iterdir():
        path.rename(state / path.name)


def validate_health(rows, origin, *, idle=False):
    first = None
    for row, suffix in zip(rows, ("", "/gpt"), strict=True):
        identity = {key: row.get(key) for key in ("pid", "started_at", "boot_py_fingerprint")}
        if (type(identity["pid"]) is not int or identity["pid"] < 1
                or any(not isinstance(identity[k], str) or not identity[k].strip()
                       for k in ("started_at", "boot_py_fingerprint"))
                or (first and first != identity) or row.get("ok") is not True
                or row.get("native_status") != "rust_native" or row.get("v3_single_port") is not True
                or row.get("admin_port") != 8788 or row.get("public_url") != origin + suffix):
            raise RuntimeError(f"{suffix}/health 身份或启动契约不符合预期")
        if idle:
            # A 的 update_busy 汇总两个作业管理器和脱离请求的投递；B 独立校验自身请求与作业。
            flags = ["mcp_busy", "mcp_busy_30s"]
            if not suffix or "update_busy" in row:
                flags.append("update_busy")
            if (type(row.get("running_jobs_count")) is not int or row["running_jobs_count"] != 0
                    or any(row.get(k) is not False for k in flags)):
                raise RuntimeError("网关仍有请求、后台任务或缺少空闲证明，稍后再试")
        first = identity
    return first


def listeners():
    # 使用操作系统的监听表，不能让端口占用者自己声明归属。
    netstat = Path(os.environ["SystemRoot"]) / "System32/netstat.exe"
    result = subprocess.run([str(netstat), "-ano"], check=True, capture_output=True,
                            timeout=8, creationflags=subprocess.CREATE_NO_WINDOW)
    found = {}
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) != 5 or fields[0] != b"TCP" or fields[3] != b"LISTENING":
            continue
        port = int(fields[1].rsplit(b":", 1)[-1])
        if port in (8787, 8788):
            pid = int(fields[-1])
            if port == 8788 and fields[1] not in (b"127.0.0.1:8788", b"[::1]:8788"):
                raise RuntimeError(f"管理端口 8788 未隔离，请先释放 PID {pid}")
            if found.setdefault(port, pid) != pid:
                raise RuntimeError(f"端口 {port} 有多个监听 PID，请先释放")
    return found


def local_json(path, headers=None):
    # 直接回环，禁止系统代理和自动重定向携带本地凭证。
    port = 8788 if headers else 8787
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as conn:
        if headers:
            conn.request("POST", path, b'{"if_idle":true}', headers)
        else:
            conn.request("GET", path)
        response = conn.getresponse()
        if headers and response.status == 409:
            raise RuntimeError("网关当前有任务运行，已中止停机，请空闲后重试")
        if response.status != 200:
            raise RuntimeError(f"{path} HTTP {response.status}")
        data = json.loads(response.read(65536))
        if not isinstance(data, dict):
            raise RuntimeError("本机响应格式错误")
        return data


def health(origin, *, idle=False):
    return validate_health([local_json(path) for path in ("/health", "/gpt/health")], origin, idle=idle)


def save_json(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value), encoding="utf-8")
    temporary.replace(path)


def read_record(path):
    return json.loads(path.read_text("utf-8-sig")) if path.exists() else {}


def current_instance(state, *, idle=False, require_record=False):
    ports = listeners()
    try:
        record = json.loads((state / "instance.json").read_text("utf-8-sig"))
    except FileNotFoundError:
        if require_record:
            raise RuntimeError("缺少已交接实例记录，无法确认当前进程已退出") from None
        record = None
    else:
        if (not isinstance(record, dict) or type(record.get("pid")) is not int or record["pid"] < 1
                or any(not isinstance(record.get(k), str) or not record[k].strip()
                       for k in ("origin", "started_at", "boot_py_fingerprint"))):
            raise RuntimeError("实例记录无效，请人工核对进程和端口")
    if not ports:
        if record is not None and process_alive(record["pid"]):
            raise RuntimeError("实例仍在启动、退出或 PID 已复用，请检查后重试")
        return None
    if record is not None and ports == {8787: record["pid"], 8788: record["pid"]}:
        identity = health(record["origin"], idle=idle)
        if all(record.get(k) == v for k, v in identity.items()):
            return record
    raise RuntimeError(f"监听端口与本安装不符，请释放端口后重试（端口: PID {ports}）")


def admin_login(password: str) -> str:
    body = urlencode({"password": password}).encode("utf-8")
    headers = {
        "Origin": ADMIN,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    with closing(http.client.HTTPConnection("127.0.0.1", 8788, timeout=3)) as conn:
        conn.request("POST", "/login", body, headers)
        response = conn.getresponse()
        response.read(65536)
        if response.status != 303:
            raise RuntimeError(f"/login HTTP {response.status}")
        raw_cookies = response.headers.get_all("Set-Cookie") or []
        jar = http.cookies.SimpleCookie()
        for raw in raw_cookies:
            jar.load(raw)
        morsel = jar.get("gw_admin_session")
        session = morsel.value if morsel is not None else ""
        if not session:
            raise RuntimeError("管理端登录未返回有效 gw_admin_session")
        return session


def stop_instance(state, *, require_record=False, unlink_record: bool = True):
    record = current_instance(state, idle=True, require_record=require_record)
    if not record:
        return
    password = (os.environ.get("GATEWAY_LOGIN_PASSWORD")
                or read_record(state / "data/credentials.json").get("login_password"))
    if not password:
        raise RuntimeError("缺少管理端登录口令，拒绝优雅停机")
    expected_ports = {8787: record["pid"], 8788: record["pid"]}
    if listeners() != expected_ports:
        raise RuntimeError("登录前端口归属发生变化")
    session = admin_login(password)
    headers = {
        "Origin": ADMIN,
        "Sec-Fetch-Site": "same-origin",
        "X-Gateway-CSRF": "1",
        "Content-Type": "application/json",
        "Cookie": f"gw_admin_session={session}",
    }
    if listeners() != expected_ports:
        raise RuntimeError("停机前端口归属发生变化")
    result = local_json("/admin/api/shutdown", headers)
    if result.get("ok") is not True or result.get("shutting_down") is not True:
        raise RuntimeError("网关拒绝优雅停机")
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if not listeners() and not process_alive(record["pid"]):
            if unlink_record:
                (state / "instance.json").unlink(missing_ok=True)
            return record
        time.sleep(.4)
    raise RuntimeError("等待网关释放原生模块超时")


def process_alive(pid):
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = wintypes.HANDLE
    handle = kernel.OpenProcess(0x00100000, False, pid)
    if not handle:
        return ctypes.get_last_error() != 87
    try:
        return kernel.WaitForSingleObject(wintypes.HANDLE(handle), 0) != 0
    finally:
        kernel.CloseHandle(wintypes.HANDLE(handle))


def remove_new_funnel(state, snapshot=None):
    record = state / "funnel.json"
    if record.is_file() and (snapshot is None or not (snapshot / "funnel.json").exists()):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import public_url
        public_url.remove_funnel(record)


def select_project(state: Path, project_dir: str = "", *, interactive: bool = False, output: Path | None = None):
    """在换版与标记 unconfirmed 之前完成项目目录选择和校验，不提前写入 projects.json。"""
    repo_root = str(Path(__file__).resolve().parents[1])
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    import folder_picker

    try:
        selected, source = folder_picker.resolve_project_with_source(
            state / "projects.json",
            project_dir,
            interactive=interactive,
            protected_root=state.parent,
            persist=False,
        )
    except folder_picker.ProjectSelectionCancelled as exc:
        if output is not None:
            save_json(output, {"ok": False, "cancelled": True, "error": str(exc)})
        print(str(exc), file=sys.stderr)
        return PROJECT_CANCELLED
    except (ValueError, OSError) as exc:
        if output is not None:
            save_json(output, {"ok": False, "cancelled": False, "error": str(exc)})
        print(str(exc), file=sys.stderr)
        return PROJECT_INVALID
    if output is not None:
        save_json(output, {"ok": True, "project_dir": str(selected), "source": source})
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("select-project", "prepare", "restore", "uninstall", "verify"))
    parser.add_argument("archive", nargs="?", type=Path)
    parser.add_argument("--start-state", choices=("not-attempted", "unconfirmed", "accepted"),
                        default="unconfirmed")
    parser.add_argument("--project-dir", default="")
    parser.add_argument("--interactive", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    state = Path(os.environ["LOCALAPPDATA"]) / "GeminiGateway/state"
    if args.operation == "select-project":
        return select_project(state, args.project_dir, interactive=args.interactive, output=args.output)
    if args.operation == "verify":
        if not current_instance(state):
            raise RuntimeError("没有可验证的网关")
        return
    if args.operation == "prepare":
        # running.json 是恢复凭据，只有确认双端口和原 PID 均退出后才允许生成；
        # 停机期间保留 instance.json，直到 running.json 成功落盘后再删除，避免写盘失败丢失恢复线索。
        running = stop_instance(state, unlink_record=False)
        if running:
            save_json(args.archive / "running.json", running)
        (state / "instance.json").unlink(missing_ok=True)
        # 旧 app 即将移出安装根；不能依赖新启动器从已移动的目录推断原配置。
        legacy = state.parent / "app/config.local.json"
        target = state / "config.local.json"
        if legacy.exists() and not target.exists():
            sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
            from config import migrate_legacy_local_config
            if legacy.is_symlink() or not migrate_legacy_local_config(target, app_root=legacy.parent):
                raise RuntimeError("旧版配置迁移失败，保留原程序目录")
        backup_state(state, args.archive / "snapshot")
        return
    if args.operation == "uninstall":
        stop_instance(state)
        remove_new_funnel(state)
        return

    try:
        # 失败的启动器可能已丢掉未交接 worker 的 PID 文件。
        # 即使有 instance.json，它也可能属于前一次而非这次失败的启动。
        if args.start_state == "unconfirmed":
            raise RuntimeError("新实例启动未完成交接，缺少本次启动的退出证明")
        stop_instance(state, require_record=args.start_state == "accepted")
    except Exception as exc:
        print(f"新实例停机未确认：{exc}", file=sys.stderr)
        return STOP_FAILED
    try:
        snapshot = args.archive / "snapshot"
        remove_new_funnel(state, snapshot)
        restore_state(state, snapshot)
    except Exception as exc:
        print(f"已停机，状态恢复失败：{exc}", file=sys.stderr)
        return RESTORE_FAILED
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
