"""
folder_picker.py
----------------
Windows 原生“选择文件夹”对话框（IFileOpenDialog），在 Python 进程内直接
通过 ctypes 调 COM，不再 spawn PowerShell / 现场编译 C# / 依赖 dll 缓存。

为什么要这样做（背景，别删）：
    旧方案每次点击都要起一个 powershell.exe 子进程，哪怕做了 dll 缓存，
    “跨进程 + 依赖另一个运行时”这件事本身就决定了下限——用户感知仍然是
    “慢了一拍”，而且对话框有时会被别的窗口压住。
    浏览器原生对话框快，是因为它是本进程原生代码直接调 COM，没有进程切换、
    没有另一个运行时的启动开销。这个文件就是把同一条路径搬到 Python 里。

本文件只做一件事：进程内 COM 调用 IFileOpenDialog，没有任何子进程。
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
import uuid

__all__ = ["PICK_IN_FLIGHT_CODE", "pick_folder"]

IS_WINDOWS = sys.platform == "win32"
PICK_IN_FLIGHT_CODE = "PICK_IN_FLIGHT"
_PICK_LOCK = threading.Lock()


if IS_WINDOWS:
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    ole32 = ctypes.windll.ole32

    PVOID = ctypes.c_void_p

    # ------------------------------------------------------------------
    # 常量（GUID / vtable 下标 / 位标志）——照规格逐字抄，不要“顺手”改写法
    # ------------------------------------------------------------------
    CLSID_FileOpenDialog = "{DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7}"
    IID_IFileOpenDialog = "{D57C7288-D4AD-4768-BE02-9D969532D960}"
    IID_IShellItem = "{43826D1E-E718-42EE-BC55-A1E261C37BFE}"

    FOS_PICKFOLDERS = 0x00000020
    FOS_FORCEFILESYSTEM = 0x00000040
    FOS_PATHMUSTEXIST = 0x00000800
    SIGDN_FILESYSPATH = 0x80058000
    ERROR_CANCELLED = 0x800704C7  # Show() 返回它表示用户点了取消，不是错误

    CLSCTX_INPROC_SERVER = 0x1
    COINIT_APARTMENTTHREADED = 0x2

    WS_EX_TOPMOST = 0x00000008
    WS_EX_TOOLWINDOW = 0x00000080
    WS_POPUP = 0x80000000
    WM_CLOSE = 0x0010

    # 真实 COM vtable 里，每个接口最前面永远是 IUnknown 的
    # QueryInterface(0) / AddRef(1) / Release(2)。规格里给的 IFileDialog /
    # IShellItem 方法表是“跳过这 3 个之后，从接口自己的第一个方法记 0”的
    # 习惯写法，内存里的 vtable 数组并不知道这个省略——所以调用时必须把
    # 表里的序号统一 +3 还原成数组里真实的下标。这里错了不会报错提示你，
    # 而是直接调到隔壁的方法，轻则拿到乱七八糟的 HRESULT，重则直接崩溃。
    _IUNKNOWN_SLOT_COUNT = 3

    # ------------------------------------------------------------------
    # 结构体
    # ------------------------------------------------------------------
    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", ctypes.c_ulong),
            ("Data2", ctypes.c_ushort),
            ("Data3", ctypes.c_ushort),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_uint32),
            ("style", ctypes.c_uint32),
            ("lpfnWndProc", ctypes.c_void_p),
            ("cbClsExtra", ctypes.c_int32),
            ("cbWndExtra", ctypes.c_int32),
            ("hInstance", ctypes.c_void_p),
            ("hIcon", ctypes.c_void_p),
            ("hCursor", ctypes.c_void_p),
            ("hbrBackground", ctypes.c_void_p),
            ("lpszMenuName", ctypes.c_wchar_p),
            ("lpszClassName", ctypes.c_wchar_p),
            ("hIconSm", ctypes.c_void_p),
        ]

    # ------------------------------------------------------------------
    # WinAPI 签名——显式声明 argtypes/restype，否则 64 位下的指针/句柄一旦
    # 超过 32 位范围，ctypes 默认的“猜类型”会直接 OverflowError 或传错参数。
    # ------------------------------------------------------------------
    user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
    user32.RegisterClassExW.restype = ctypes.c_uint16

    user32.UnregisterClassW.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p]
    user32.UnregisterClassW.restype = ctypes.c_int32

    user32.CreateWindowExW.argtypes = [
        ctypes.c_uint32, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32,
        ctypes.c_int32, ctypes.c_int32, ctypes.c_int32, ctypes.c_int32,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ]
    user32.CreateWindowExW.restype = ctypes.c_void_p

    user32.DestroyWindow.argtypes = [ctypes.c_void_p]
    user32.DestroyWindow.restype = ctypes.c_int32

    WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_void_p)
    user32.EnumWindows.argtypes = [WNDENUMPROC, ctypes.c_void_p]
    user32.EnumWindows.restype = ctypes.c_int32

    user32.GetWindowThreadProcessId.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32),
    ]
    user32.GetWindowThreadProcessId.restype = ctypes.c_uint32

    user32.GetWindowTextLengthW.argtypes = [ctypes.c_void_p]
    user32.GetWindowTextLengthW.restype = ctypes.c_int32

    user32.GetWindowTextW.argtypes = [
        ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int32,
    ]
    user32.GetWindowTextW.restype = ctypes.c_int32

    user32.PostMessageW.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p,
    ]
    user32.PostMessageW.restype = ctypes.c_int32

    def _find_own_window_by_title(title: str) -> int | None:
        """仅在本进程 PID 内按窗口标题查找句柄，避免误关系统其他同名窗口。"""
        my_pid = os.getpid()
        found: list[int] = []

        def _cb(hwnd, _lparam):
            pid = ctypes.c_uint32(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value != my_pid:
                return 1
            length = user32.GetWindowTextLengthW(hwnd)
            if length > 0:
                buf = ctypes.create_unicode_buffer(length + 1)
                user32.GetWindowTextW(hwnd, buf, length + 1)
                if buf.value == title:
                    found.append(hwnd)
                    return 0
            return 1

        user32.EnumWindows(WNDENUMPROC(_cb), 0)
        return found[0] if found else None

    kernel32.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
    kernel32.GetModuleHandleW.restype = ctypes.c_void_p

    ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    ole32.CoInitializeEx.restype = ctypes.c_int32

    ole32.CoUninitialize.argtypes = []
    ole32.CoUninitialize.restype = None

    ole32.CoCreateInstance.argtypes = [
        ctypes.POINTER(GUID), ctypes.c_void_p, ctypes.c_uint32,
        ctypes.POINTER(GUID), ctypes.POINTER(PVOID),
    ]
    ole32.CoCreateInstance.restype = ctypes.c_int32

    ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    ole32.CoTaskMemFree.restype = None

    ole32.CLSIDFromString.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(GUID)]
    ole32.CLSIDFromString.restype = ctypes.c_int32

    # ------------------------------------------------------------------
    # DPI 感知：必须在模块导入时、创建任何窗口之前做一次。
    # 原因：Windows 按“窗口创建那一刻进程的 DPI 感知状态”决定要不要替这个
    # 窗口做位图缩放；如果窗口（哪怕只是 1x1 的 owner 窗口）先创建了，再设
    # DPI 感知已经来不及，对话框在高 DPI / 多屏缩放不一致的机器上就会出现
    # 模糊或定位偏移。
    # 失败不当致命错误：老系统没有这个 API（Win10 1703 以前），或者宿主进程
    # （比如把这个脚本打包成 exe 的外层程序）已经设置过 DPI 感知，两种情况
    # 都会失败，但都不影响功能，忽略即可。
    # ------------------------------------------------------------------
    try:
        _set_dpi_ctx = getattr(user32, "SetProcessDpiAwarenessContext", None)
        if _set_dpi_ctx is not None:
            _set_dpi_ctx.argtypes = [ctypes.c_void_p]
            _set_dpi_ctx.restype = ctypes.c_int32
            # -4 = DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2（Win32 里这个
            # “句柄”本来就是用负数反解释出来的哨兵值，不是真内存地址）。
            _set_dpi_ctx(ctypes.c_void_p(-4))
    except OSError:
        pass

    # ------------------------------------------------------------------
    # 裸 COM vtable 调用：没有 comtypes，手工从接口指针里取函数指针再调用。
    # ------------------------------------------------------------------
    def _method(ptr, index, restype, *argtypes):
        """
        取出 COM 接口 ptr 的 vtable 第 index 个函数指针（绝对下标，从 0 数，
        包含 IUnknown 的 3 个方法），绑定成一个可调用对象。
        下标来自接口的真实内存布局，顺序错了会调用到别的方法甚至直接崩溃，
        调用方必须自己核对清楚传的是“绝对下标”还是下面 `_iunknown_method`
        用的“跳过 IUnknown 后的相对下标”。
        """
        vtable_addr = ctypes.cast(ptr, ctypes.POINTER(PVOID))[0]
        func_addr = ctypes.cast(
            vtable_addr + index * ctypes.sizeof(PVOID), ctypes.POINTER(PVOID)
        )[0]
        functype = ctypes.WINFUNCTYPE(restype, PVOID, *argtypes)
        return functype(func_addr)

    def _iunknown_method(ptr, local_index, restype, *argtypes):
        """IFileDialog / IShellItem 文档表里的序号，统一 +3 还原成真实下标。"""
        return _method(ptr, local_index + _IUNKNOWN_SLOT_COUNT, restype, *argtypes)

    def _release(ptr):
        # Release 本身就是 IUnknown 的方法，天然排在 2 号位，不需要也不能
        # 再加 3。
        func = _method(ptr, 2, ctypes.c_uint32)
        return func(ptr)

    def _parse_guid(guid_str: str) -> GUID:
        guid = GUID()
        hr = ole32.CLSIDFromString(guid_str, ctypes.byref(guid))
        if hr < 0:
            raise OSError(
                f"解析 GUID 失败：{guid_str}，COM 调用失败：0x{hr & 0xFFFFFFFF:08X}"
            )
        return guid

    def _co_create_file_open_dialog():
        clsid = _parse_guid(CLSID_FileOpenDialog)
        iid = _parse_guid(IID_IFileOpenDialog)
        out = PVOID()
        hr = ole32.CoCreateInstance(
            ctypes.byref(clsid), None, CLSCTX_INPROC_SERVER,
            ctypes.byref(iid), ctypes.byref(out),
        )
        return hr, out.value

    def _fd_set_options(ptr, options):
        # SetOptions：文档表第 6 位 → 真实 vtable 下标 9。
        func = _iunknown_method(ptr, 6, ctypes.c_int32, ctypes.c_uint32)
        return func(ptr, options)

    def _fd_set_title(ptr, title):
        # SetTitle：文档表第 14 位 → 真实下标 17。
        func = _iunknown_method(ptr, 14, ctypes.c_int32, ctypes.c_wchar_p)
        return func(ptr, title)

    def _fd_show(ptr, hwnd_owner):
        # Show 来自 IModalWindow，必须排在 IFileDialog 自己方法的最前面：
        # 文档表第 0 位 → 真实下标 3。阻塞调用，会一直等到用户关闭对话框，
        # 这期间调用方线程完全卡住，join 不能打断它（见 pick_folder 的超时处理）。
        func = _iunknown_method(ptr, 0, ctypes.c_int32, PVOID)
        return func(ptr, hwnd_owner)

    def _fd_get_result(ptr):
        # GetResult：文档表第 17 位 → 真实下标 20。
        out = PVOID()
        func = _iunknown_method(ptr, 17, ctypes.c_int32, ctypes.POINTER(PVOID))
        hr = func(ptr, ctypes.byref(out))
        return hr, out.value

    def _si_get_display_name(ptr, sigdn):
        # GetDisplayName：文档表第 2 位 → 真实下标 5。
        out = PVOID()
        func = _iunknown_method(
            ptr, 2, ctypes.c_int32, ctypes.c_uint32, ctypes.POINTER(PVOID)
        )
        hr = func(ptr, sigdn, ctypes.byref(out))
        return hr, out.value

    # ------------------------------------------------------------------
    # topmost owner 窗口
    # ------------------------------------------------------------------
    def _create_owner_window(class_name: str):
        """
        建一个 1x1、屏幕外、WS_EX_TOPMOST 的无边框窗口，专门拿来当
        IFileOpenDialog::Show 的 owner。

        为什么一定要用真实的 topmost owner，而不是“先弹出再用 FindWindow
        抢 z-order”的看门狗方案：Windows 对“对话框压在谁上面”的规则是
        “对话框天然压在它的 owner 之上”，owner 本身是 topmost 的话，这个
        关系在对话框刚出现的那一帧就已经成立，没有“等窗口出现、再发一次
        SetWindowPos 抢位置”的时间窗口。看门狗方案本质是在和系统的
        窗口枚举时序赛跑，实测仍有小概率在抢到之前就被用户看到“对话框被
        压住了”，换成真 topmost owner 就没有这个竞态。
        """
        hinstance = kernel32.GetModuleHandleW(None)

        # DefWindowProcW 本身就是合法的窗口过程（签名完全匹配 WNDPROC），
        # 这里只是把它的函数地址原样塞进 WNDCLASSEXW，不需要在 Python 里
        # 自己实现一个消息回调——避免引入 Python 回调跨线程生命周期管理的
        # 额外复杂度，这个窗口本来就不需要处理任何自定义消息。
        def_wnd_proc_addr = ctypes.cast(user32.DefWindowProcW, ctypes.c_void_p).value

        wndclass = WNDCLASSEXW()
        wndclass.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wndclass.style = 0
        wndclass.lpfnWndProc = def_wnd_proc_addr
        wndclass.cbClsExtra = 0
        wndclass.cbWndExtra = 0
        wndclass.hInstance = hinstance
        wndclass.hIcon = None
        wndclass.hCursor = None
        wndclass.hbrBackground = None
        wndclass.lpszMenuName = None
        wndclass.lpszClassName = class_name
        wndclass.hIconSm = None

        atom = user32.RegisterClassExW(ctypes.byref(wndclass))
        if not atom:
            return None, None, hinstance

        hwnd = user32.CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            class_name,
            "",
            WS_POPUP,
            -3000, -3000, 1, 1,
            None, None, hinstance, None,
        )
        if not hwnd:
            user32.UnregisterClassW(class_name, hinstance)
            return None, None, hinstance

        return hwnd, atom, hinstance

    # ------------------------------------------------------------------
    # 弹窗线程主体
    # ------------------------------------------------------------------
    def _dialog_thread_proc(title: str, result_box: dict) -> None:
        """
        在专门的工作线程里跑完整套 COM 流程。

        为什么必须是独立线程、而且必须是 STA：
        IFileOpenDialog 内部大量用到 Shell 的 UI 自动化和拖拽相关 COM
        组件，这些组件只认 STA（单线程套间），公寓线程里收发的 COM 调用
        依赖一个和线程绑定的消息循环来做跨线程编组。调用方是
        asyncio.to_thread 派生的普通工作线程，线程模型未定、也可能被
        复用做别的事，所以这里专门开一个新线程，自己初始化 COM，用完
        立刻退出，绝不把这个线程里创建出来的 COM 接口指针传到别的线程
        上去用（跨线程用 COM 接口必须走代理/marshal，这里完全不需要，
        最简单的做法就是不传）。
        """
        owner_hwnd = None
        wnd_class_atom = None
        hinstance = None
        dialog_ptr = None
        item_ptr = None
        name_ptr = None
        com_initialized = False
        class_name = f"QuickFolderPickerOwner_{uuid.uuid4().hex}"

        try:
            hr = ole32.CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            # S_OK(0)/S_FALSE(1) 都算成功，S_FALSE 只是说明这个线程之前
            # 已经初始化过 COM；真正的失败是返回值为负（高位是 1）。
            if hr < 0:
                result_box["error"] = f"COM 初始化失败：0x{hr & 0xFFFFFFFF:08X}"
                return
            com_initialized = True

            owner_hwnd, wnd_class_atom, hinstance = _create_owner_window(class_name)
            if not owner_hwnd:
                result_box["error"] = "创建置顶 owner 窗口失败"
                return

            hr, dialog_ptr = _co_create_file_open_dialog()
            if hr < 0 or not dialog_ptr:
                result_box["error"] = f"创建文件夹选择对话框失败：0x{hr & 0xFFFFFFFF:08X}"
                return

            hr = _fd_set_options(
                dialog_ptr, FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST
            )
            if hr < 0:
                result_box["error"] = f"设置对话框选项失败：0x{hr & 0xFFFFFFFF:08X}"
                return

            hr = _fd_set_title(dialog_ptr, title)
            if hr < 0:
                result_box["error"] = f"设置对话框标题失败：0x{hr & 0xFFFFFFFF:08X}"
                return

            hr = _fd_show(dialog_ptr, owner_hwnd)
            if hr < 0:
                if (hr & 0xFFFFFFFF) == ERROR_CANCELLED:
                    result_box["path"] = ""
                    result_box["error"] = ""
                else:
                    result_box["error"] = f"COM 调用失败：0x{hr & 0xFFFFFFFF:08X}"
                return

            hr, item_ptr = _fd_get_result(dialog_ptr)
            if hr < 0 or not item_ptr:
                result_box["error"] = f"获取选择结果失败：0x{hr & 0xFFFFFFFF:08X}"
                return

            hr, name_ptr = _si_get_display_name(item_ptr, SIGDN_FILESYSPATH)
            if hr < 0 or not name_ptr:
                result_box["error"] = f"读取所选路径失败：0x{hr & 0xFFFFFFFF:08X}"
                return

            path = ctypes.wstring_at(name_ptr)
            result_box["path"] = path
            result_box["error"] = ""

        except Exception as exc:  # noqa: BLE001 — 兜底，绝不能让线程静默吞异常
            result_box["error"] = f"文件夹选择过程发生异常：{exc!r}"
        finally:
            # GetDisplayName 返回的宽字符串是 Shell 用 CoTaskMemAlloc 分配
            # 的，必须在 finally 中配对用 CoTaskMemFree 释放，且各项 COM/Win32
            # 清理彼此隔离，避免前一项异常导致后续资源泄漏。
            if name_ptr:
                try:
                    ole32.CoTaskMemFree(name_ptr)
                except Exception:
                    pass
            if item_ptr:
                try:
                    _release(item_ptr)
                except Exception:
                    pass
            if dialog_ptr:
                try:
                    _release(dialog_ptr)
                except Exception:
                    pass
            if owner_hwnd:
                try:
                    user32.DestroyWindow(owner_hwnd)
                except Exception:
                    pass
            if wnd_class_atom and hinstance is not None:
                try:
                    user32.UnregisterClassW(class_name, hinstance)
                except Exception:
                    pass
            if com_initialized:
                try:
                    ole32.CoUninitialize()
                except Exception:
                    pass
            result_box["done"] = True


def pick_folder(title: str, timeout_s: int = 120) -> tuple[str, str]:
    """返回 (选中路径, 错误文案)。取消返回 ("", "")；并发占用返回 ("", PICK_IN_FLIGHT_CODE)；出错返回 ("", 原因)。"""
    if not IS_WINDOWS:
        return "", "原生文件夹选择只在 Windows 上可用"

    if not _PICK_LOCK.acquire(blocking=False):
        return "", PICK_IN_FLIGHT_CODE

    try:
        result_box: dict = {"path": None, "error": None, "done": False}
        thread = threading.Thread(
            target=_dialog_thread_proc, args=(title, result_box), daemon=True
        )
        thread.start()
        thread.join(timeout_s)

        if thread.is_alive():
            # Show() 是阻塞调用，没法从外部 join 打断。按本进程 PID + 标题查找
            # 对话框窗口并发送 WM_CLOSE，避免误关系统其他同名窗口。
            dlg_hwnd = _find_own_window_by_title(title)
            if dlg_hwnd:
                user32.PostMessageW(dlg_hwnd, WM_CLOSE, 0, 0)
            # 找不到窗口（标题被改过 / 窗口已经自己关了）也不能崩，等一小段
            # 时间让线程自然收尾。
            thread.join(2.0)
            # 复核 result_box：若用户在超时瞬间已点击确定并写入路径，正常返回结果
            if result_box.get("path"):
                return result_box["path"], ""
            if result_box.get("error"):
                return "", result_box["error"]
            return "", f"等待选择超时（{timeout_s} 秒），已取消"

        if result_box.get("error"):
            return "", result_box["error"]
        return result_box.get("path") or "", ""
    finally:
        _PICK_LOCK.release()


class ProjectSelectionCancelled(ValueError):
    """用户取消了项目目录选择，保持 ValueError 子类以兼容既有调用方。"""


def resolve_project_with_source(
    projects_file,
    project_dir="",
    *,
    interactive=False,
    protected_root=None,
    persist=True,
    project_source="",
):
    """解析项目目录并保留来源标识（arg/env/stored/picked）；env 来源仅当次生效，绝不写盘。"""
    from pathlib import Path
    from admin import projects_store as store

    def check_protected(target):
        if protected_root is not None:
            root = Path(protected_root).resolve()
            if target.is_relative_to(root) or root.is_relative_to(target):
                raise ValueError("项目目录不得与网关程序、凭据或备份目录重叠")

    def choose_with_source(data):
        entries = data["projects"]
        if project_dir:
            error = store.validate_project_root_path(project_dir)
            if error:
                raise ValueError(error)
            effective_source = "env" if project_source == "env" else (project_source or "arg")
            return Path(project_dir).resolve(), effective_source
        env_raw = os.environ.get("GATEWAY_PROJECT_DIR", "").strip()
        if env_raw and not store.validate_project_root_path(env_raw):
            return Path(env_raw).resolve(), "env"
        for raw in (data["default"], entries.get(data["active"]), *entries.values()):
            if raw and not store.validate_project_root_path(raw):
                return Path(raw).resolve(), "stored"
        return None, ""

    def _same_project_path(target, raw):
        try:
            return os.path.normcase(os.path.realpath(target)) == os.path.normcase(os.path.realpath(raw))
        except (OSError, ValueError):
            return False

    initial_data = store.load_projects(projects_file)
    selected, source = choose_with_source(initial_data)
    if selected is None:
        if not interactive:
            raise ValueError("请先运行 launch-v3.ps1 选择项目")
        raw, error = pick_folder("选择 Gemini Gateway 项目目录")
        if error:
            raise ValueError(error)
        if not raw:
            raise ProjectSelectionCancelled("已取消选择项目")
        if error := store.validate_project_root_path(raw):
            raise ValueError(error)
        selected = Path(raw).resolve()
        source = "picked"

    # 换版前预检（persist=False）也必须完成受保护目录校验，避免把非法目录拖到换版之后才报错。
    check_protected(selected)
    if not persist:
        return selected, source

    # 未经用户显式确认的 GATEWAY_PROJECT_DIR（无论是否交互或经由 setup.ps1 预选）仅本次生效，
    # 绝不静默持久化写入或覆盖默认项目。
    if source == "env":
        saved_default = (initial_data.get("default") or "").strip()
        mode_prefix = "" if interactive else "非交互模式"
        if not saved_default:
            print(f"警告：{mode_prefix}使用 GATEWAY_PROJECT_DIR（{selected}），仅本次生效，未写入默认项目")
        elif not _same_project_path(selected, saved_default):
            print(f"警告：GATEWAY_PROJECT_DIR 仅本次生效（{selected}），未覆盖已保存默认项目（{saved_default}）")
        return selected, source

    def initialize(data):
        nonlocal selected
        # 对话框停留期间其他窗口可能已经提交了有效清单。
        fresh, fresh_source = choose_with_source(data)
        selected = fresh or selected
        check_protected(selected)
        if fresh_source == "env":
            return
        entries = data["projects"]
        if any(not store.validate_project_root_path(raw) for raw in entries.values()):
            return
        base = store.default_project_name(str(selected))
        if store.invalid_name_reason(base):
            base = "project"
        name = base
        index = 1
        while name in entries:
            index += 1
            name = f"{base}-{index}"
        entries[name] = str(selected)
        data.update(active=name, default=str(selected))

    store.update_projects(projects_file, initialize)
    return selected, source


def resolve_project(
    projects_file,
    project_dir="",
    *,
    interactive=False,
    protected_root=None,
    persist=True,
    project_source="",
):
    """仅首次选择时写默认项目，命令行临时切换不覆盖已有偏好；persist=False 时仅预选校验不写盘。"""
    selected, _ = resolve_project_with_source(
        projects_file,
        project_dir,
        interactive=interactive,
        protected_root=protected_root,
        persist=persist,
        project_source=project_source,
    )
    return selected
