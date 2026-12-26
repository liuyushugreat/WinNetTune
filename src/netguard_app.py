# Decompiled with PyLingual (https://pylingual.io)
# Internal filename: 'netguard_app.py'
# Bytecode version: 3.12.0rc2 (3531)
# Source timestamp: 1970-01-01 00:00:00 UTC (0)

"""网络动态优化工具入口：DPI 感知、单实例、管理员提权与启动异常兜底。"""
from __future__ import annotations
import ctypes
import subprocess
import sys
import traceback
from pathlib import Path
MUTEX_NAME = 'Local\\NetGuardOptTool_SingleInstance_v1'
APP_TITLE = '网络动态优化工具'
def _enable_dpi_awareness() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    else:
        return
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        return None
    return
def _set_app_id() -> None:
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID('NetGuard.OptTool.1')
    except Exception:
        return None
def _acquire_single_instance():
    k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    k32.CreateMutexW.restype = ctypes.c_void_p
    handle = k32.CreateMutexW(None, False, MUTEX_NAME)
    already = ctypes.get_last_error() == 183
    return (handle, already)
def _release_single_instance(handle) -> None:
    try:
        if handle:
            ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))
    except Exception:
        pass
def _parse_args(argv: list[str]) -> dict:
    opts = {'log_dir': None, 'diag_interval': None, 'probe_interval': None, 'auto_guard': True, 'no_elevate': False, 'no_tray': False}
    for arg in argv:
        if arg.startswith('--log-dir='):
            opts['log_dir'] = arg.split('=', 1)[1].strip().strip('\"') or None
        else:
            if arg.startswith('--diag-interval='):
                try:
                    opts['diag_interval'] = max(5.0, float(arg.split('=', 1)[1]))
                except Exception:
                    pass
            else:
                if arg.startswith('--probe-interval='):
                    try:
                        opts['probe_interval'] = max(2.0, float(arg.split('=', 1)[1]))
                    except Exception:
                        pass
                else:
                    if arg == '--no-elevate':
                        opts['no_elevate'] = True
                    else:
                        if arg == '--no-guard':
                            opts['auto_guard'] = False
                        else:
                            if arg == '--no-tray':
                                opts['no_tray'] = True
    return opts
def _tk_root_hidden():
    import tkinter as tk
    r = tk.Tk()
    r.withdraw()
    try:
        r.attributes('-topmost', True)
    except Exception:
        pass
    return r
def _launch_elevated(extra_args: list[str]) -> bool:
    """用 runas 重新启动自身，触发 Windows UAC 提权。"""
    try:
        shell32 = ctypes.WinDLL('shell32', use_last_error=True)
        shell32.ShellExecuteW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int]
        shell32.ShellExecuteW.restype = ctypes.c_void_p
    except Exception:
        return False
    if getattr(sys, 'frozen', False):
        exe = sys.executable
        params = subprocess.list2cmdline(extra_args)
        cwd = str(Path(sys.executable).resolve().parent)
    else:
        exe = sys.executable
        script = str(Path(__file__).resolve())
        params = subprocess.list2cmdline([script] + extra_args)
        cwd = str(Path(__file__).resolve().parent)
    try:
        rc = shell32.ShellExecuteW(None, 'runas', exe, params, cwd, 1)
        return int(rc or 0) > 32
    except Exception:
        return False
def _write_boot_error(err: str) -> None:
    try:
        from netguard_core import default_log_dir, ERROR_LOG_FILENAME
        d = default_log_dir()
        d.mkdir(parents=True, exist_ok=True)
        with open(d / ERROR_LOG_FILENAME, 'a', encoding='utf-8') as fh:
            fh.write('\n[启动失败]\n' + err + '\n')
    except Exception:
        pass
def _show_error(message: str) -> None:
    try:
        from tkinter import messagebox
        r = _tk_root_hidden()
        messagebox.showerror(APP_TITLE, message)
        r.destroy()
    except Exception:
        return None
def main() -> None:
    _enable_dpi_awareness()
    _set_app_id()

    args = sys.argv[1:]
    opts = _parse_args(args)

    from netguard_core import GuardEngine, default_log_dir, is_admin

    admin = is_admin()

    mutex_handle, already = _acquire_single_instance()
    if already:
        _show_error('网络动态优化工具已经在运行中。\n\n请在任务栏或屏幕右下角的系统托盘（盾牌图标）中双击打开它。')
        return

    if not admin and not opts['no_elevate']:
        _release_single_instance(mutex_handle)
        mutex_handle = None
        launch_args = [a for a in args if a != '--no-elevate']
        if _launch_elevated(launch_args):
            return
        mutex_handle, already = _acquire_single_instance()
        if already:
            _show_error('网络动态优化工具已经在运行中。\n\n请在任务栏或屏幕右下角的系统托盘（盾牌图标）中双击打开它。')
            return

    log_dir = Path(opts['log_dir']) if opts['log_dir'] else default_log_dir()
    relaunched = False
    try:
        import tkinter as tk
        from netguard_core import DIAG_INTERVAL, DOH_PROBE_INTERVAL
        from netguard_gui import GuardGUI

        root = tk.Tk()
        diag_interval = opts['diag_interval'] if opts['diag_interval'] is not None else DIAG_INTERVAL
        probe_interval = opts['probe_interval'] if opts['probe_interval'] is not None else DOH_PROBE_INTERVAL
        gui = GuardGUI(
            root,
            log_dir=log_dir,
            diag_interval=diag_interval,
            probe_interval=probe_interval,
            auto_guard=opts['auto_guard'],
            use_tray=not opts['no_tray'],
        )
        root.mainloop()
        relaunched = bool(getattr(gui, 'relaunch_admin', False))
    except Exception:
        tb = traceback.format_exc()
        _write_boot_error(tb)
        _show_error('程序启动或运行失败，详情已写入日志目录的“错误日志.txt”。\n\n' + tb.splitlines()[-1])
    finally:
        _release_single_instance(mutex_handle)
    if relaunched:
        if not _launch_elevated([a for a in args if a != '--no-elevate']):
            _show_error('未能以管理员身份重新启动（可能取消了用户账户控制授权）。\n\n可再次打开本工具并同意授权，或直接右键“以管理员身份运行”。')
if __name__ == '__main__':
    main()