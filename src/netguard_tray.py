# Decompiled with PyLingual (https://pylingual.io)
# Internal filename: 'netguard_tray.py'
# Bytecode version: 3.12.0rc2 (3531)
# Source timestamp: 1970-01-01 00:00:00 UTC (0)

"""系统托盘图标（纯 ctypes，无第三方依赖）。\n\n做法：子类化 Tk 主窗口的顶层窗口过程，接收托盘回调消息（WM_TRAY），\n左键单击/双击 → 打开主窗口；右键 → 弹出菜单（打开主窗口 / 立即全面检测 /\n重启 Chrome 使其生效 / 退出并恢复默认设置）。\n\n只依赖 Windows 自带的 shell32 / user32，打包后随 exe 一起工作。\n"""
from __future__ import annotations
import ctypes
from ctypes import wintypes
from pathlib import Path
user32 = ctypes.WinDLL('user32', use_last_error=True)
shell32 = ctypes.WinDLL('shell32', use_last_error=True)
LRESULT = ctypes.c_ssize_t
WM_NULL = 0
WM_COMMAND = 273
WM_TRAY = 32788
WM_LBUTTONUP = 514
WM_LBUTTONDBLCLK = 515
WM_RBUTTONUP = 517
WM_CONTEXTMENU = 123
NIM_ADD = 0
NIM_MODIFY = 1
NIM_DELETE = 2
NIF_MESSAGE = 1
NIF_ICON = 2
NIF_TIP = 4
NIF_INFO = 16
NIIF_INFO = 1
NIIF_WARNING = 2
MF_STRING = 0
MF_SEPARATOR = 2048
TPM_RIGHTBUTTON = 2
TPM_NONOTIFY = 128
TPM_RETURNCMD = 256
GWLP_WNDPROC = (-4)
GA_ROOT = 2
IMAGE_ICON = 1
LR_LOADFROMFILE = 16
LR_DEFAULTSIZE = 64
SM_CXSMICON = 49
SM_CYSMICON = 50
class GUID(ctypes.Structure):
    _fields_ = [('Data1', wintypes.DWORD), ('Data2', wintypes.WORD), ('Data3', wintypes.WORD), ('Data4', ctypes.c_ubyte * 8)]
class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [('cbSize', wintypes.DWORD), ('hWnd', wintypes.HWND), ('uID', wintypes.UINT), ('uFlags', wintypes.UINT), ('uCallbackMessage', wintypes.UINT), ('hIcon', wintypes.HICON), ('szTip', wintypes.WCHAR * 128), ('dwState', wintypes.DWORD), ('dwStateMask', wintypes.DWORD), ('szInfo', wintypes.WCHAR * 256), ('uVersion', wintypes.UINT), ('szInfoTitle', wintypes.WCHAR * 64), ('dwInfoFlags', wintypes.DWORD), ('guidItem', GUID), ('hBalloonIcon', wintypes.HICON)]
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
SetWindowLongPtrW = getattr(user32, 'SetWindowLongPtrW', None) or user32.SetWindowLongW
SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
SetWindowLongPtrW.restype = ctypes.c_void_p
user32.CallWindowProcW.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.CallWindowProcW.restype = LRESULT
user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
user32.GetAncestor.restype = wintypes.HWND
user32.LoadImageW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.UINT]
user32.LoadImageW.restype = wintypes.HANDLE
user32.GetSystemMetrics.argtypes = [ctypes.c_int]
user32.GetSystemMetrics.restype = ctypes.c_int
user32.CreatePopupMenu.restype = wintypes.HMENU
user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
user32.AppendMenuW.restype = wintypes.BOOL
user32.DestroyMenu.argtypes = [wintypes.HMENU]
user32.DestroyMenu.restype = wintypes.BOOL
user32.TrackPopupMenuEx.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.HWND, ctypes.c_void_p]
user32.TrackPopupMenuEx.restype = ctypes.c_int
user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
user32.SetForegroundWindow.argtypes = [wintypes.HWND]
user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.DestroyIcon.argtypes = [wintypes.HICON]
shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
shell32.Shell_NotifyIconW.restype = wintypes.BOOL
class TrayIcon:
    """在主窗口上挂一个托盘图标；menu = [(id, text), None, (id, text), ...]。"""
    def __init__(self, root, icon_path: str, tooltip: str, menu: list, on_command=None):
        self.root = root
        self.menu = list(menu)
        self.on_command = on_command
        self._commands = []
        self.uid = 1
        self.visible = False
        self._hwnd = None
        self._old_proc = None
        self._proc = None
        self._hicon = None
        self._icon_path = str(icon_path)
        self._hwnd = self._find_hwnd(root)
        if not self._hwnd:
            raise RuntimeError('未找到主窗口句柄')
        else:
            self._hicon = self._load_icon()
            if not self._hicon:
                raise RuntimeError('加载托盘图标失败')
            else:
                self._proc = WNDPROC(self._wndproc)
                self._old_proc = SetWindowLongPtrW(self._hwnd, GWLP_WNDPROC, ctypes.cast(self._proc, ctypes.c_void_p))
                if not self._old_proc:
                    self._proc = None
                    self._destroy_icon(force=True)
                    raise RuntimeError('子类化主窗口失败')
                else:
                    nid = self._base_nid()
                    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
                    nid.uCallbackMessage = WM_TRAY
                    nid.hIcon = self._hicon
                    nid.szTip = tooltip[:127]
                    if not shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)):
                        err = ctypes.get_last_error()
                        self._restore_proc()
                        self._destroy_icon(force=True)
                        raise RuntimeError(f'Shell_NotifyIconW(NIM_ADD) 失败：{err}')
                    else:
                        self.visible = True
    @staticmethod
    def _find_hwnd(root):
        try:
            h = root.winfo_id()
        except Exception:
            return None
        top = user32.GetAncestor(h, GA_ROOT)
        return top or h
    def _load_icon(self):
        cx = user32.GetSystemMetrics(SM_CXSMICON) or 16
        cy = user32.GetSystemMetrics(SM_CYSMICON) or 16
        if Path(self._icon_path).exists():
            h = user32.LoadImageW(None, self._icon_path, IMAGE_ICON, cx, cy, LR_LOADFROMFILE)
            if h:
                return h
            else:
                h = user32.LoadImageW(None, self._icon_path, IMAGE_ICON, 0, 0, LR_LOADFROMFILE)
                if h:
                    return h
        return None
    def _base_nid(self) -> NOTIFYICONDATAW:
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = self._hwnd
        nid.uID = self.uid
        return nid
    def _wndproc(self, hwnd, msg, wparam, lparam):
        if msg == WM_TRAY:
            try:
                if lparam in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    self._commands.append(0)
                    return 0
                else:
                    if lparam in (WM_RBUTTONUP, WM_CONTEXTMENU):
                        self._show_menu()
            except Exception:
                return 0
            return 0
        else:
            if self._old_proc:
                return user32.CallWindowProcW(self._old_proc, hwnd, msg, wparam, lparam)
            else:
                return 0
    def take_commands(self) -> list[int]:
        """界面线程定时调用：取走窗口过程收集到的托盘命令（0=打开主窗口，或菜单项 id）。"""
        cmds = list(self._commands)
        self._commands.clear()
        return cmds
    def _show_menu(self) -> None:
        hmenu = user32.CreatePopupMenu()
        if not hmenu:
            return
        else:
            try:
                for item in self.menu:
                    if item is None:
                        user32.AppendMenuW(hmenu, MF_SEPARATOR, 0, None)
                    else:
                        user32.AppendMenuW(hmenu, MF_STRING, int(item[0]), str(item[1]))
                pt = wintypes.POINT()
                user32.GetCursorPos(ctypes.byref(pt))
                user32.SetForegroundWindow(self._hwnd)
                cmd = user32.TrackPopupMenuEx(hmenu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, self._hwnd, None)
                user32.PostMessageW(self._hwnd, WM_NULL, 0, 0)
                if cmd:
                    self._commands.append(int(cmd))
            finally:
                user32.DestroyMenu(hmenu)
    def set_tip(self, text: str) -> None:
        if not self.visible:
            return
        else:
            nid = self._base_nid()
            nid.uFlags = NIF_TIP
            nid.szTip = str(text)[:127]
            shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))
    def balloon(self, title: str, text: str) -> None:
        if not self.visible:
            return
        else:
            nid = self._base_nid()
            nid.uFlags = NIF_INFO
            nid.szInfoTitle = str(title)[:63]
            nid.szInfo = str(text)[:255]
            nid.dwInfoFlags = NIIF_INFO
            shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))
    def _restore_proc(self) -> None:
        if self._hwnd and self._old_proc:
                try:
                    SetWindowLongPtrW(self._hwnd, GWLP_WNDPROC, self._old_proc)
                except Exception:
                    pass
                self._old_proc = None
    def _destroy_icon(self, force: bool=True) -> None:
        if self._hicon:
            try:
                user32.DestroyIcon(self._hicon)
            except Exception:
                pass
        self._hicon = None
    def remove(self) -> None:
        if self.visible:
            try:
                nid = self._base_nid()
                shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
            except Exception:
                pass
            self.visible = False
        self._restore_proc()
        self._destroy_icon(force=True)
        self._proc = None