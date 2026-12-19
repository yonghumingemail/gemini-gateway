# === FILE: win_job.py ===
"""跨平台进程树绑定与强制回收模块（Windows Job Object + POSIX 进程组）。"""
from __future__ import annotations

import logging
import os
import signal
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO, Mapping, Sequence

_logger = logging.getLogger(__name__)
_SPAWN_LOCK = threading.Lock()
_DEFAULT_ACTIVE_PROCESS_LIMIT = 512
_MAX_ACTIVE_PROCESS_LIMIT = 2048
_ACTIVE_PROCESS_LIMIT_ENV = "GATEWAY_JOB_ACTIVE_PROCESS_LIMIT"


def _resolve_active_process_limit(active_process_limit: int | None = None) -> int:
    """解析 Job Object 活跃进程数上限（默认 512，支持参数/环境变量，物理上限 2048，严禁关闭）。"""
    raw = os.environ.get(_ACTIVE_PROCESS_LIMIT_ENV, "").strip() if active_process_limit is None else active_process_limit
    if isinstance(raw, bool):
        return _DEFAULT_ACTIVE_PROCESS_LIMIT
    try:
        parsed = int(raw)
    except (TypeError, ValueError):
        return _DEFAULT_ACTIVE_PROCESS_LIMIT
    return min(parsed, _MAX_ACTIVE_PROCESS_LIMIT) if parsed > 0 else _DEFAULT_ACTIVE_PROCESS_LIMIT


if os.name == "nt":
    import ctypes
    from ctypes import wintypes
    import msvcrt

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _JOB_OBJECT_BASIC_PROCESS_ID_LIST = 3
    _JOB_OBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION = 8
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    _JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _ERROR_MORE_DATA = 234
    _PID_LIST_STRUCT_CACHE: dict[int, type] = {}

    # CreateProcessW / Pipe / Wait 常量（根除子进程与 Job Object 绑定竞态）
    _CREATE_SUSPENDED = 0x00000004
    _CREATE_NO_WINDOW = 0x08000000
    _CREATE_UNICODE_ENVIRONMENT = 0x00000400
    _STARTF_USESTDHANDLES = 0x00000100
    _HANDLE_FLAG_INHERIT = 0x00000001
    _GENERIC_READ = 0x80000000
    _FILE_SHARE_READ = 0x00000001
    _FILE_SHARE_WRITE = 0x00000002
    _OPEN_EXISTING = 3
    _INFINITE = 0xFFFFFFFF
    _WAIT_OBJECT_0 = 0x00000000
    _WAIT_TIMEOUT = 0x00000102
    _INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("TotalUserTime", ctypes.c_int64),
            ("TotalKernelTime", ctypes.c_int64),
            ("ThisPeriodTotalUserTime", ctypes.c_int64),
            ("ThisPeriodTotalKernelTime", ctypes.c_int64),
            ("TotalPageFaultCount", wintypes.DWORD),
            ("TotalProcesses", wintypes.DWORD),
            ("ActiveProcesses", wintypes.DWORD),
            ("TotalTerminatedProcesses", wintypes.DWORD),
        ]

    class _JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicInfo", _JOBOBJECT_BASIC_ACCOUNTING_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
        ]

    def _make_job_pid_list_buffer(capacity: int) -> tuple[Any, int]:
        """按需构造并缓存足够槽位的 JOBOBJECT_BASIC_PROCESS_ID_LIST 缓冲，避免 >64 进程时静默截断。"""
        cap = max(64, ((max(1, int(capacity)) + 63) // 64) * 64)
        cap = min(cap, _MAX_ACTIVE_PROCESS_LIMIT * 2)
        struct_cls = _PID_LIST_STRUCT_CACHE.get(cap)
        if struct_cls is None:
            class _JOBOBJECT_BASIC_PROCESS_ID_LIST_DYN(ctypes.Structure):
                _fields_ = [
                    ("NumberOfAssignedProcesses", wintypes.DWORD),
                    ("NumberOfProcessIdsInList", wintypes.DWORD),
                    ("ProcessIdList", ctypes.c_size_t * cap),
                ]
            struct_cls = _JOBOBJECT_BASIC_PROCESS_ID_LIST_DYN
            _PID_LIST_STRUCT_CACHE[cap] = struct_cls
        return struct_cls(), cap

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", wintypes.LPVOID),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class _STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.POINTER(wintypes.BYTE)),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    def _bind(function: Any, result_type: Any, *args: Any) -> None:
        """Assign both sides of each signature; HANDLE must not fall back to a 32-bit int."""
        function.argtypes = list(args)
        function.restype = result_type

    _handle_ptr = ctypes.POINTER(wintypes.HANDLE)
    _dword_ptr = ctypes.POINTER(wintypes.DWORD)
    _security_ptr = ctypes.POINTER(_SECURITY_ATTRIBUTES)
    _job_info_args = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)

    _bind(_kernel32.CreateJobObjectW, wintypes.HANDLE, wintypes.LPVOID, wintypes.LPCWSTR)
    _bind(_kernel32.SetInformationJobObject, wintypes.BOOL, *_job_info_args)
    _bind(_kernel32.QueryInformationJobObject, wintypes.BOOL, *_job_info_args, _dword_ptr)
    _bind(_kernel32.AssignProcessToJobObject, wintypes.BOOL, wintypes.HANDLE, wintypes.HANDLE)
    _bind(_kernel32.TerminateJobObject, wintypes.BOOL, wintypes.HANDLE, wintypes.UINT)
    _bind(_kernel32.CloseHandle, wintypes.BOOL, wintypes.HANDLE)
    _bind(_kernel32.CreatePipe, wintypes.BOOL, _handle_ptr, _handle_ptr, _security_ptr, wintypes.DWORD)
    _bind(_kernel32.SetHandleInformation, wintypes.BOOL, wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD)
    _bind(
        _kernel32.CreateFileW, wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        _security_ptr, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )
    _bind(
        _kernel32.CreateProcessW, wintypes.BOOL, wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.LPVOID,
        wintypes.LPVOID, wintypes.BOOL, wintypes.DWORD, wintypes.LPVOID, wintypes.LPCWSTR,
        ctypes.POINTER(_STARTUPINFOW), ctypes.POINTER(_PROCESS_INFORMATION),
    )
    _bind(_kernel32.ResumeThread, wintypes.DWORD, wintypes.HANDLE)
    _bind(_kernel32.WaitForSingleObject, wintypes.DWORD, wintypes.HANDLE, wintypes.DWORD)
    _bind(_kernel32.GetExitCodeProcess, wintypes.BOOL, wintypes.HANDLE, _dword_ptr)
    _bind(_kernel32.TerminateProcess, wintypes.BOOL, wintypes.HANDLE, wintypes.UINT)


class JobProcess:
    """Windows CreateProcessW(CREATE_SUSPENDED) 进程的轻量句柄包装，兼容 subprocess.Popen 常用接口。"""

    def __init__(
        self,
        *,
        args: Any,
        pid: int,
        process_handle: int,
        stdout: BinaryIO | None = None,
        job_bound: bool = True,
        job_bind_error: str | None = None,
    ) -> None:
        self.args = args
        self.pid = int(pid)
        self._handle: int | None = int(process_handle)
        self.stdout: BinaryIO | None = stdout
        self.returncode: int | None = None
        self.job_bound: bool = bool(job_bound)
        self.job_bind_error: str | None = job_bind_error
        self.exit_code_error: str | None = None
        self._lock = threading.Lock()
        self._handle_refs: int = 0
        self._close_pending: bool = False

    def _close_process_handle_locked(self) -> None:
        self._close_pending = True
        if self._handle_refs > 0:
            return
        h = self._handle
        if h is not None:
            self._handle = None
            if os.name == "nt":
                try:
                    _kernel32.CloseHandle(wintypes.HANDLE(h))
                except Exception:
                    pass

    @contextmanager
    def _borrow_handle(self) -> Iterator[int | None]:
        """在锁外阻塞等待期间借用进程句柄，保证并发 close() 延迟至引用归零后再 CloseHandle。"""
        with self._lock:
            if self._close_pending or self._handle is None:
                h: int | None = None
            else:
                h = self._handle
                self._handle_refs += 1
        try:
            yield h
        finally:
            if h is not None:
                with self._lock:
                    self._handle_refs -= 1
                    if self._handle_refs == 0 and self._close_pending:
                        self._close_process_handle_locked()

    def _read_exit_locked(self, handle: int) -> int | None:
        if self.returncode is None:
            code = wintypes.DWORD(0)
            ok = _kernel32.GetExitCodeProcess(wintypes.HANDLE(handle), ctypes.byref(code))
            if not ok:
                self.exit_code_error = "get_exit_code_failed"
                return None
            self.returncode = int(code.value)
            self.exit_code_error = None
        return self.returncode

    def poll(self) -> int | None:
        with self._lock:
            handle = self._handle
            if self.returncode is None and handle is not None and not self._close_pending and os.name == "nt":
                res = _kernel32.WaitForSingleObject(wintypes.HANDLE(handle), 0)
                if res == _WAIT_OBJECT_0:
                    return self._read_exit_locked(handle)
                if res != _WAIT_TIMEOUT:
                    self.exit_code_error = "wait_failed"
            return self.returncode

    def wait(self, timeout: float | None = None) -> int | None:
        with self._lock:
            if self.returncode is not None:
                return self.returncode
        with self._borrow_handle() as h:
            if h is None or os.name != "nt":
                with self._lock:
                    if self.returncode is not None:
                        return self.returncode
                    self.exit_code_error = "handle_closed" if os.name == "nt" else "unsupported_platform"
                    return None

            ms = _INFINITE if timeout is None else max(0, int(float(timeout) * 1000))
            res = _kernel32.WaitForSingleObject(wintypes.HANDLE(h), ms)
            if res == _WAIT_TIMEOUT:
                raise subprocess.TimeoutExpired(self.args, timeout if timeout is not None else 0)
            if res != _WAIT_OBJECT_0:
                with self._lock:
                    if self.returncode is None:
                        self.exit_code_error = "wait_failed"
                    return self.returncode
            with self._lock:
                return self._read_exit_locked(h)

    def terminate(self) -> None:
        self.kill()

    def kill(self) -> None:
        with self._lock:
            h = self._handle
            if h is not None and not self._close_pending and os.name == "nt":
                try:
                    _kernel32.TerminateProcess(wintypes.HANDLE(h), 1)
                except Exception:
                    pass

    def close(self) -> None:
        """显式释放管道读端与进程句柄，防止 Windows 句柄泄漏。"""
        with self._lock:
            stdout = self.stdout
            self.stdout = None
            self._close_process_handle_locked()
        if stdout is not None:
            try:
                stdout.close()
            except Exception:
                pass

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


def _create_kill_on_close_job(active_process_limit: int | None = None) -> int | None:
    """创建 Windows Job Object：两段式优先启用 KILL_ON_JOB_CLOSE | ActiveProcessLimit（默认 512，上限 2048），失败则降级为仅 KILL_ON_JOB_CLOSE。

    为什么不启用 JobMemoryLimit：Windows JobMemoryLimit 限制的是 Commit Charge，容易误杀 Node.js/.NET/Rust 等工具链。
    """
    if os.name != "nt":
        return None
    job = _kernel32.CreateJobObjectW(None, None)
    if not job:
        return None
    limit_count = _resolve_active_process_limit(active_process_limit)

    def set_limits(count: int | None) -> bool:
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        limits = info.BasicLimitInformation
        limits.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if count is not None:
            limits.LimitFlags |= _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            limits.ActiveProcessLimit = count
        return bool(_kernel32.SetInformationJobObject(
            job, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, ctypes.byref(info), ctypes.sizeof(info),
        ))

    if not set_limits(limit_count):
        err_first = ctypes.get_last_error()
        # Nested jobs may reject the process limit. Kill-on-close is mandatory even on fallback.
        if not set_limits(None):
            _kernel32.CloseHandle(job)
            return None
        _logger.warning("win_job: ActiveProcessLimit=%s 设置失败(err=%s)，已降级为仅 KILL_ON_JOB_CLOSE", limit_count, err_first)
    return int(job)


def spawn_in_job_object(
    argv: Sequence[str] | str,
    *,
    cwd: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    creationflags: int = 0,
    stdin_path: str | Path | None = None,
    active_process_limit: int | None = None,
) -> tuple[Any, int | None]:
    """以无竞态方式拉起子进程并先绑定 Job Object 再恢复主线程，stdout/stderr 合并至可读管道。

    为什么这么改：
    旧路径先 Popen 再 attach_process_to_job 存在时间窗竞态——子进程若在绑定前快速派生孙进程，
    孙进程会脱离 Job Object 导致急停或超时时残留孤儿。Windows 下通过 CreateProcessW(CREATE_SUSPENDED)
    -> AssignProcessToJobObject -> ResumeThread -> CloseHandle(hThread) 彻底根除绑定竞态；
    同时支持可选 stdin_path 将长提示词文件无损重定向到子进程标准输入。
    """
    if os.name != "nt":
        args_list = list(argv) if not isinstance(argv, str) else [argv]
        stdin_fp = open(stdin_path, "rb") if stdin_path is not None else None
        try:
            proc = subprocess.Popen(
                args_list,
                cwd=str(cwd) if cwd is not None else None,
                env=dict(env) if env is not None else None,
                stdin=stdin_fp if stdin_fp is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
                start_new_session=True,
            )
            return proc, None
        finally:
            if stdin_fp is not None:
                stdin_fp.close()

    cmdline = argv if isinstance(argv, str) else subprocess.list2cmdline([str(a) for a in argv])
    cmd_buf = ctypes.create_unicode_buffer(cmdline)

    sa_inherit = _SECURITY_ATTRIBUTES()
    sa_inherit.nLength = ctypes.sizeof(_SECURITY_ATTRIBUTES)
    sa_inherit.lpSecurityDescriptor = None
    sa_inherit.bInheritHandle = True

    env_buf = None
    flags = _CREATE_SUSPENDED | _CREATE_NO_WINDOW | int(creationflags or 0)
    if env is not None:
        env_items = sorted(((str(k), str(v)) for k, v in env.items()), key=lambda kv: kv[0].upper())
        env_block = "\0".join(f"{k}={v}" for k, v in env_items) + "\0\0"
        env_buf = ctypes.create_unicode_buffer(env_block)
        flags |= _CREATE_UNICODE_ENVIRONMENT

    cwd_str = str(cwd) if cwd is not None else None
    stdin_target = str(stdin_path) if stdin_path is not None else "NUL"
    pi = _PROCESS_INFORMATION()

    # 串行化 CreatePipe -> CreateProcessW(bInheritHandles=True) -> CloseHandle(h_write/h_nul)，
    # 防止并发作业互相继承对方管道写端导致父进程读不到 EOF。
    with _SPAWN_LOCK:
        h_read = wintypes.HANDLE()
        h_write = wintypes.HANDLE()
        if not _kernel32.CreatePipe(ctypes.byref(h_read), ctypes.byref(h_write), ctypes.byref(sa_inherit), 0):
            raise ctypes.WinError(ctypes.get_last_error())

        # 禁止子进程继承管道读端，防止子进程退出后父进程永远读不到 EOF
        if not _kernel32.SetHandleInformation(h_read, _HANDLE_FLAG_INHERIT, 0):
            err = ctypes.get_last_error()
            _kernel32.CloseHandle(h_read)
            _kernel32.CloseHandle(h_write)
            raise ctypes.WinError(err)

        h_nul = _kernel32.CreateFileW(
            stdin_target,
            _GENERIC_READ,
            _FILE_SHARE_READ | _FILE_SHARE_WRITE,
            ctypes.byref(sa_inherit),
            _OPEN_EXISTING,
            0,
            None,
        )
        if h_nul == _INVALID_HANDLE_VALUE or not h_nul:
            err = ctypes.get_last_error()
            _kernel32.CloseHandle(h_read)
            _kernel32.CloseHandle(h_write)
            raise ctypes.WinError(err)

        si = _STARTUPINFOW()
        si.cb = ctypes.sizeof(_STARTUPINFOW)
        si.dwFlags = _STARTF_USESTDHANDLES
        si.hStdInput = h_nul
        si.hStdOutput = h_write
        si.hStdError = h_write

        try:
            ok = _kernel32.CreateProcessW(
                None,
                cmd_buf,
                None,
                None,
                True,
                flags,
                ctypes.cast(env_buf, wintypes.LPVOID) if env_buf is not None else None,
                cwd_str,
                ctypes.byref(si),
                ctypes.byref(pi),
            )
            if not ok:
                raise ctypes.WinError(ctypes.get_last_error())
        except Exception:
            _kernel32.CloseHandle(h_read)
            raise
        finally:
            # 父进程立即关闭写端与 NUL 句柄，确保仅子进程持有写端以正常触发 EOF
            _kernel32.CloseHandle(h_write)
            _kernel32.CloseHandle(h_nul)

    job_handle: int | None = None
    job_bound = False
    job_bind_error: str | None = None
    try:
        job_handle = _create_kill_on_close_job(active_process_limit=active_process_limit)
        if job_handle is not None:
            if not _kernel32.AssignProcessToJobObject(wintypes.HANDLE(job_handle), pi.hProcess):
                err_assign = ctypes.get_last_error()
                job_bind_error = f"assign_job_failed(err={err_assign})"
                close_job_handle(job_handle)
                job_handle = None
            else:
                job_bound = True
        else:
            job_bind_error = "create_job_failed"

        if not job_bound:
            _logger.warning(
                "win_job: Job Object 绑定失败(%s)，进程 pid=%s 进入降级态（无法保证整棵进程树回收）",
                job_bind_error,
                int(pi.dwProcessId),
            )

        if _kernel32.ResumeThread(pi.hThread) == 0xFFFFFFFF:
            raise ctypes.WinError(ctypes.get_last_error())
    except BaseException:
        # 任意绑定/恢复异常都必须终止挂起子进程并回收全部句柄，杜绝僵尸进程与句柄泄漏
        _kernel32.TerminateProcess(pi.hProcess, 1)
        if job_handle is not None:
            close_job_handle(job_handle)
            job_handle = None
        _kernel32.CloseHandle(pi.hProcess)
        _kernel32.CloseHandle(h_read)
        raise
    finally:
        # 无论恢复成功与否都立即释放主线程句柄，避免句柄泄漏
        _kernel32.CloseHandle(pi.hThread)

    read_fd: int | None = None
    try:
        read_fd = msvcrt.open_osfhandle(int(h_read.value), os.O_RDONLY)
        stdout_fp = os.fdopen(read_fd, "rb", buffering=0)
    except Exception:
        # open_osfhandle 成功后句柄所有权已移交 CRT fd，须通过 os.close(read_fd) 统一释放
        if read_fd is not None:
            try:
                os.close(read_fd)
            except OSError:
                pass
        else:
            _kernel32.CloseHandle(h_read)
        _kernel32.TerminateProcess(pi.hProcess, 1)
        _kernel32.CloseHandle(pi.hProcess)
        if job_handle is not None:
            close_job_handle(job_handle)
        raise

    proc = JobProcess(
        args=argv,
        pid=int(pi.dwProcessId),
        process_handle=int(pi.hProcess),
        stdout=stdout_fp,
        job_bound=job_bound,
        job_bind_error=job_bind_error,
    )
    return proc, job_handle


def close_job_handle(job_handle: int | None) -> None:
    if os.name == "nt" and job_handle:
        try:
            _kernel32.CloseHandle(wintypes.HANDLE(job_handle))
        except Exception:
            pass


def query_job_accounting(job_handle: int | None) -> dict[str, Any] | None:
    """零依赖只读查询 Windows Job Object 整棵进程树的 CPU、I/O 与活跃进程列表（单次系统调用）。"""
    if os.name != "nt" or not job_handle:
        return None
    try:
        def query(kind: int, buffer: Any) -> bool:
            returned = wintypes.DWORD(0)
            return bool(_kernel32.QueryInformationJobObject(
                wintypes.HANDLE(int(job_handle)), kind, ctypes.byref(buffer), ctypes.sizeof(buffer), ctypes.byref(returned),
            ))

        acct = _JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION()
        if not query(_JOB_OBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION, acct):
            return None

        user_s = max(0.0, float(acct.BasicInfo.TotalUserTime) * 1e-7)
        kernel_s = max(0.0, float(acct.BasicInfo.TotalKernelTime) * 1e-7)
        read_bytes = int(acct.IoInfo.ReadTransferCount)
        write_bytes = int(acct.IoInfo.WriteTransferCount)
        other_bytes = int(acct.IoInfo.OtherTransferCount)

        active_procs = int(acct.BasicInfo.ActiveProcesses)
        pids: list[int] = []
        capacity = max(64, active_procs + 16)
        for attempt in range(4):  # One read plus up to three ERROR_MORE_DATA retries.
            pid_buf, cap = _make_job_pid_list_buffer(capacity)
            if not query(_JOB_OBJECT_BASIC_PROCESS_ID_LIST, pid_buf):
                if int(ctypes.get_last_error() or 0) != _ERROR_MORE_DATA:
                    break
                if attempt < 3:
                    assigned = int(getattr(pid_buf, "NumberOfAssignedProcesses", 0) or 0)
                    capacity = max(assigned + 16, cap * 2)
                    continue
            # A final partial buffer still contains valid process IDs up to its actual capacity.
            count = min(int(pid_buf.NumberOfProcessIdsInList), cap)
            pids = [int(pid_buf.ProcessIdList[i]) for i in range(count) if int(pid_buf.ProcessIdList[i]) > 0]
            break

        return {
            "active_processes": active_procs,
            "total_processes": int(acct.BasicInfo.TotalProcesses),
            "total_user_time_s": round(user_s, 4),
            "total_kernel_time_s": round(kernel_s, 4),
            "total_cpu_time_s": round(user_s + kernel_s, 4),
            "read_bytes": read_bytes,
            "write_bytes": write_bytes,
            "other_bytes": other_bytes,
            "total_io_bytes": read_bytes + write_bytes + other_bytes,
            "read_ops": int(acct.IoInfo.ReadOperationCount),
            "write_ops": int(acct.IoInfo.WriteOperationCount),
            "pids": pids,
        }
    except Exception:
        return None


def terminate_job_only(job_handle: int | None) -> bool:
    """Windows 下仅调用 TerminateJobObject 瞬杀整棵进程树，绝不关闭句柄（句柄由唯一所有者释放）。"""
    if os.name != "nt" or not job_handle:
        return False
    try:
        return bool(_kernel32.TerminateJobObject(wintypes.HANDLE(job_handle), 1))
    except Exception:
        return False


def terminate_process_tree(proc: subprocess.Popen[Any], job_handle: int | None = None) -> bool:
    """强制终止整棵进程树并等待 proc.wait(5)，仅在可证明整树已终止时返回 True。"""
    if os.name == "nt":
        job_terminated = False
        if job_handle:
            try:
                job_terminated = terminate_job_only(job_handle)
            finally:
                close_job_handle(job_handle)

        if proc.poll() is not None:
            # 仅父进程已退出不能证明后代已终止；只有在 Job Object 已终止时才确认整树终止
            return bool(job_terminated)

        if not job_terminated:
            best_effort_ok = False
            try:
                res = subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=5,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                # rc=0 成功，rc=128 表示进程已不存在（幂等成功），但降级路径仍不可宣称整树已确认终止
                if res.returncode in (0, 128):
                    best_effort_ok = True
            except (OSError, subprocess.TimeoutExpired):
                pass
            if not best_effort_ok:
                try:
                    proc.kill()
                except OSError:
                    pass

        try:
            wait_rc = proc.wait(timeout=5)
            parent_exited = wait_rc is not None or proc.poll() is not None
            # Windows 降级态或 TerminateJobObject 失败时，绝不将 tree_kill_confirmed 置为 True
            return bool(job_terminated and parent_exited)
        except subprocess.TimeoutExpired:
            return False

    # 即使父进程已退出，同进程组仍可能有孤儿孙进程存活；先按 pgid 清扫进程组再确认父进程退出
    pgid_killed = False
    try:
        try:
            pgid = os.getpgid(proc.pid)
        except ProcessLookupError:
            pgid = proc.pid
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pgid_killed = True
        else:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            pgid_killed = True
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass

    try:
        wait_rc = proc.wait(timeout=5)
        return bool(pgid_killed and (wait_rc is not None or proc.poll() is not None))
    except subprocess.TimeoutExpired:
        return False
