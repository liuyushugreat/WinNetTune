# Decompiled with PyLingual (https://pylingual.io)
# Internal filename: 'netguard_gui.py'
# Bytecode version: 3.12.0rc2 (3531)
# Source timestamp: 1970-01-01 00:00:00 UTC (0)

"""网络动态优化工具图形界面（Tkinter，无控制台窗口）。"""
from __future__ import annotations
import json
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from collections import deque
from pathlib import Path
from tkinter import messagebox, ttk
from netguard_core import APP_NAME, APP_VERSION, CREATE_NO_WINDOW, DIAG_INTERVAL, DOH_PROBE_INTERVAL, FOLDER_NAME, SITES, GuardEngine, _conclusion_text, _sys_cell, chrome_running, default_log_dir, find_chrome_exe, fmt_clock, fmt_dt, fmt_hms
from deepseek_ai import DEFAULT_BASE_URL, DEFAULT_MODEL, DeepSeekClient, DeepSeekConfig, DeepSeekError, build_context
from strategy_store import ACTION_TYPES, describe_action, normalize_strategy
from url_diag import diagnose_url, format_diag_text, parse_url
FONT = 'Microsoft YaHei UI'
BG = '#F1F5F9'
CARD = '#FFFFFF'
BORDER = '#D9E2EC'
NAVY = '#0F2742'
NAVY_SOFT = '#B9CADD'
TEXT = '#172033'
MUTED = '#64748B'
BLUE = '#2563EB'
BLUE_DARK = '#1D4ED8'
GREEN = '#15803D'
GREEN_BRIGHT = '#16A34A'
AMBER = '#B45309'
RED = '#DC2626'
LIGHT = '#F8FAFC'
EVENT_LIMIT = 400
def resource_path(rel: str) -> str:
    base = getattr(sys, '_MEIPASS', None)
    if base:
        return str(Path(base) / rel)
    else:
        return str(Path(__file__).resolve().parent.parent / rel)
def _plain_md(text: str) -> str:
    return text.replace('**', '').replace('`', '')
class GuardGUI:
    def __init__(
        self,
        root: tk.Tk,
        log_dir: Path | str | None = None,
        diag_interval: float = DIAG_INTERVAL,
        probe_interval: float = DOH_PROBE_INTERVAL,
        auto_guard: bool = True,
        on_relaunch_admin=None,
        use_tray: bool = True,
    ):
        self.root = root
        self.log_dir = Path(log_dir) if log_dir else default_log_dir()
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.on_relaunch_admin = on_relaunch_admin
        self.relaunch_admin = False
        self._closing = False
        self._destroyed = False
        self.use_tray = bool(use_tray)
        self._tray = None
        self._tray_hint_shown = False
        self._tray_tip = ''
        self._pill_text = '正在启动…'
        self._restarting = False
        try:
            dpi = float(root.winfo_fpixels('1i'))
        except Exception:
            dpi = 96.0
        self.scale = max(1.0, min(2.5, dpi / 96.0))
        self.ui_queue = queue.Queue()
        self.engine = GuardEngine(log_dir=self.log_dir, ui_queue=self.ui_queue, auto_guard=auto_guard, diag_interval=diag_interval, probe_interval=probe_interval)
        self._snap = None
        self._pending_snap = None
        self._events_by_id = {}
        self._event_order = deque()
        self._diag_ts = None
        self._site_iids = {}
        self._event_iids = set()
        self._label_cache = {}
        self._icon_path = resource_path('assets/guard.ico')
        self._url_win = None
        self._url_busy = False
        self._url_var = None
        self._url_status = None
        self._url_result = None
        self._url_send_btn = None
        self._url_cfg_label = None
        self._ds_cfg_win = None
        self._ds_key_var = None
        self._ds_model_var = None
        self._ds_url_var = None
        self._ds_timeout_var = None
        self._ds_status = None
        self._ds_test_btn = None
        self._strategy_win = None
        self._strategy_tree = None
        self._setup_window()
        self._setup_style()
        self._build_header()
        self._build_banner()
        self._build_cards()
        self._build_conclusion()
        self._build_sites_card()
        self._build_footer()
        self._build_toolbar()
        self._build_ai_bar()
        self._build_events_card()
        self.root.protocol('WM_DELETE_WINDOW', self._on_window_close)
        self.root.bind('<F5>', lambda _e: self._on_diag_click())
        self.root.bind('<Control-o>', lambda _e: self.open_log())
        try:
            if Path(self._icon_path).exists():
                self.root.iconbitmap(default=self._icon_path)
        except Exception:
            pass
        self._init_tray()
        self.engine.start()
        self.root.after(120, self._poll)
    def px(self, v: float) -> int:
        return int(round(v * self.scale))
    def _setup_window(self) -> None:
        self.root.configure(bg=BG)
        self.root.title(f'{APP_NAME} · Chrome 上网护航')
        sw, sh = (self.root.winfo_screenwidth(), self.root.winfo_screenheight())
        w = min(self.px(1340), int(sw * 0.94))
        h = min(self.px(960), int(sh * 0.92))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2 - self.px(8))
        self.root.geometry(f'{w}x{h}+{x}+{y}')
        self.root.minsize(min(self.px(1080), sw - 24), min(self.px(700), sh - 60))
    def _setup_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use('clam')
        except tk.TclError:
            pass
        style.configure('Site.Treeview', background=CARD, fieldbackground=CARD, foreground=TEXT, rowheight=self.px(25), font=(FONT, 9), borderwidth=0, relief='flat')
        style.configure('Site.Treeview.Heading', background='#EEF2F7', foreground='#334155', font=(FONT, 9, 'bold'), relief='flat', padding=(self.px(6), self.px(6)), borderwidth=0)
        style.map('Site.Treeview.Heading', background=[('active', '#E2E8F0')])
        style.map('Site.Treeview', background=[('selected', '#DBEAFE')], foreground=[('selected', TEXT)])
        style.configure('Event.Treeview', background=CARD, fieldbackground=CARD, foreground=TEXT, rowheight=self.px(25), font=(FONT, 9), borderwidth=0, relief='flat')
        style.configure('Event.Treeview.Heading', background='#EEF2F7', foreground='#334155', font=(FONT, 9, 'bold'), relief='flat', padding=(self.px(6), self.px(5)), borderwidth=0)
        style.map('Event.Treeview.Heading', background=[('active', '#E2E8F0')])
        style.map('Event.Treeview', background=[('selected', '#DBEAFE')], foreground=[('selected', TEXT)])
        style.configure('Guard.Vertical.TScrollbar', troughcolor=CARD, background='#CBD5E1', bordercolor=CARD, arrowcolor=MUTED, relief='flat')
    def _make_button(self, parent, text: str, command, kind: str='secondary') -> tk.Button:
        palette = {'primary': {'bg': BLUE, 'fg': '#FFFFFF', 'activebackground': BLUE_DARK, 'activeforeground': '#FFFFFF', 'highlightbackground': BLUE}, 'secondary': {'bg': CARD, 'fg': TEXT, 'activebackground': '#EFF4FA', 'activeforeground': TEXT, 'highlightbackground': '#CBD5E1'}, 'danger': {'bg': CARD, 'fg': '#B91C1C', 'activebackground': '#FEF2F2', 'activeforeground': '#B91C1C', 'highlightbackground': '#FCA5A5'}, 'warn': {'bg': '#F59E0B', 'fg': '#FFFFFF', 'activebackground': '#D97706', 'activeforeground': '#FFFFFF', 'highlightbackground': '#F59E0B'}}[kind]
        btn = tk.Button(parent, text=text, command=command, font=(FONT, 9), relief='flat', bd=0, cursor='hand2', padx=self.px(14), pady=self.px(6), highlightthickness=1, bg=palette['bg'], fg=palette['fg'], activebackground=palette['activebackground'], activeforeground=palette['activeforeground'], highlightbackground=palette['highlightbackground'], disabledforeground='#94A3B8')
        return btn
    def _autowrap(self, label: tk.Label) -> None:
        state = {'w': 0}
        def _on_conf(event):
            width = max(60, event.width - 2)
            if abs(width - state['w']) > 2:
                state['w'] = width
                label.configure(wraplength=width)
        label.bind('<Configure>', _on_conf)
    def _set_label(self, label: tk.Label, text: str, fg: str | None=None, bg: str | None=None) -> None:
        key = str(label)
        old = self._label_cache.get(key)
        sig = (text, fg, bg)
        if old == repr(sig):
            return
        else:
            self._label_cache[key] = repr(sig)
            label.configure(text=text)
            if fg is not None:
                label.configure(fg=fg)
            if bg is not None:
                label.configure(bg=bg)
    def _build_header(self) -> None:
        bar = tk.Frame(self.root, bg=NAVY)
        bar.pack(fill='x', side='top')
        inner = tk.Frame(bar, bg=NAVY)
        inner.pack(fill='x', padx=self.px(18), pady=self.px(9))
        left = tk.Frame(inner, bg=NAVY)
        left.pack(side='left', fill='x', expand=True)
        tk.Label(left, text=f'{APP_NAME}', font=(FONT, 16, 'bold'), bg=NAVY, fg='#FFFFFF').pack(anchor='w')
        tk.Label(left, text='专治“上一会儿网就很多国外网站打不开” · 为 Chrome 启用安全 DNS，动态绕过被污染的系统 DNS', font=(FONT, 9), bg=NAVY, fg=NAVY_SOFT).pack(anchor='w', pady=(self.px(3), 0))
        right = tk.Frame(inner, bg=NAVY)
        right.pack(side='right', anchor='e')
        self.lbl_pill = tk.Label(right, text='正在启动…', font=(FONT, 10, 'bold'), bg=BLUE, fg='#FFFFFF', padx=self.px(14), pady=self.px(6))
        self.lbl_pill.pack(anchor='e')
        self.lbl_session = tk.Label(right, text='', font=(FONT, 8), bg=NAVY, fg=NAVY_SOFT)
        self.lbl_session.pack(anchor='e', pady=(self.px(3), 0))
    def _build_banner(self) -> None:
        self.banner = tk.Frame(self.root, bg='#FEF3C7', highlightbackground='#FDE68A', highlightthickness=1)
        if self.engine.admin:
            return
        else:
            self.banner.pack(fill='x', padx=self.px(14), pady=(self.px(10), 0))
            inner = tk.Frame(self.banner, bg='#FEF3C7')
            inner.pack(fill='x', padx=self.px(12), pady=self.px(7))
            tk.Label(inner, text='当前不是管理员：只能诊断，无法写入 Chrome 安全 DNS 策略。点击右侧按钮重启并授权（Windows 会弹出“用户账户控制”，请选择“是”）。', font=(FONT, 9), bg='#FEF3C7', fg='#92400E').pack(side='left', fill='x', expand=True)
            self.btn_elevate = self._make_button(inner, '以管理员身份重启（推荐）', self._do_elevate, 'warn')
            self.btn_elevate.pack(side='right', padx=(self.px(10), 0))
    def _build_cards(self) -> None:
        wrap = tk.Frame(self.root, bg=BG)
        wrap.pack(fill='x', padx=self.px(14), pady=(self.px(8), 0))
        for i in range(4):
            wrap.grid_columnconfigure(i, weight=1, uniform='card')
        specs = [('card_state', '守护状态', '正在启动…', '—', BLUE, '—'), ('card_chrome', 'CHROME 安全 DNS', '检查中…', '—', BLUE, '—'), ('card_tunnel', '隧道 / 网络路径', '检查中…', '—', BLUE, '—'), ('card_dns', '系统 DNS 污染', '等待检测', '—', BLUE, '首次全面检测约需 5～12 秒')]
        self.card_labels = {}
        for i, (key, caption, value, sub, color, subtext) in enumerate(specs):
            card = tk.Frame(wrap, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
            card.grid(row=0, column=i, sticky='nsew', padx=(0 if i == 0 else self.px(6), 0 if i == 3 else self.px(6)))
            box = tk.Frame(card, bg=CARD)
            box.pack(fill='both', expand=True, padx=self.px(14), pady=self.px(9))
            tk.Label(box, text=caption, font=(FONT, 9), bg=CARD, fg=MUTED).pack(anchor='w')
            val = tk.Label(box, text=value, font=(FONT, 13, 'bold'), bg=CARD, fg=color)
            val.pack(anchor='w', pady=(self.px(3), self.px(3)))
            sub_lbl = tk.Label(box, text=sub, font=(FONT, 8), bg=CARD, fg=MUTED, justify='left', anchor='w')
            sub_lbl.pack(anchor='w', fill='x')
            self._autowrap(sub_lbl)
            self.card_labels[key] = (val, sub_lbl)
    def _build_conclusion(self) -> None:
        self.concl_frame = tk.Frame(self.root, highlightthickness=1, bg='#EFF6FF', highlightbackground='#BFDBFE')
        self.concl_frame.pack(fill='x', padx=self.px(14), pady=(self.px(8), 0))
        self.concl_label = tk.Label(self.concl_frame, text='正在读取状态…', font=(FONT, 9, 'bold'), bg='#EFF6FF', fg='#1D4ED8', justify='left', anchor='w')
        self.concl_label.pack(fill='x', padx=self.px(12), pady=self.px(8))
        self._autowrap(self.concl_label)
    def _build_sites_card(self) -> None:
        card = tk.Frame(self.root, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill='both', expand=False, padx=self.px(14), pady=(self.px(8), 0))
        head = tk.Frame(card, bg=CARD)
        head.pack(fill='x', padx=self.px(12), pady=(self.px(8), self.px(2)))
        tk.Label(head, text='关键网站：系统 DNS 返回 vs 安全 DNS 返回（DoH）', font=(FONT, 10, 'bold'), bg=CARD, fg=TEXT).pack(side='left')
        tk.Label(head, text='双击任意一行看完整解析与失败原因', font=(FONT, 8), bg=CARD, fg=MUTED).pack(side='left', padx=(self.px(10), 0))
        self.lbl_sites_meta = tk.Label(head, text='首次检测中…', font=(FONT, 8), bg=CARD, fg=MUTED)
        self.lbl_sites_meta.pack(side='right')
        self.tree_sites = ttk.Treeview(card, columns=('site', 'sys', 'doh', 'verdict', 'cost', 'detail'), show='headings', style='Site.Treeview', height=len(SITES), selectmode='browse')
        heads = {'site': ('网站 / 域名', 'w', 174, 150, False), 'sys': ('系统 DNS 返回（Chrome 默认）', 'w', 232, 190, False), 'doh': ('安全 DNS 返回（DoH）', 'w', 196, 160, False), 'verdict': ('判定', 'center', 74, 66, False), 'cost': ('解析耗时', 'e', 70, 62, False), 'detail': ('说明', 'w', 300, 180, True)}
        for col, (txt, anchor, width, minw, stretch) in heads.items():
            self.tree_sites.heading(col, text=txt, anchor=anchor)
            self.tree_sites.column(col, width=self.px(width), minwidth=self.px(minw), anchor=anchor, stretch=stretch)
        self.tree_sites.tag_configure('poisoned', background='#FEF2F2', foreground='#991B1B')
        self.tree_sites.tag_configure('blocked', background='#FEF2F2', foreground='#991B1B')
        self.tree_sites.tag_configure('slow', background='#FFFBEB', foreground='#92400E')
        self.tree_sites.tag_configure('clean', background=CARD, foreground=TEXT)
        self.tree_sites.tag_configure('unknown', background='#F8FAFC', foreground=MUTED)
        self.tree_sites.tag_configure('nodata', background='#F8FAFC', foreground=MUTED)
        self.tree_sites.pack(fill='x', padx=self.px(6), pady=(0, self.px(6)))
        self.tree_sites.bind('<Double-1>', self._on_site_double)
    def _build_events_card(self) -> None:
        card = tk.Frame(self.root, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill='both', expand=True, padx=self.px(14), pady=(self.px(8), 0))
        head = tk.Frame(card, bg=CARD)
        head.pack(fill='x', padx=self.px(12), pady=(self.px(9), self.px(2)))
        tk.Label(head, text='动态优化事件（最新在上）', font=(FONT, 10, 'bold'), bg=CARD, fg=TEXT).pack(side='left')
        self.lbl_events_meta = tk.Label(head, text='', font=(FONT, 8), bg=CARD, fg=MUTED)
        self.lbl_events_meta.pack(side='right')
        body = tk.Frame(card, bg=CARD)
        body.pack(fill='both', expand=True, padx=self.px(6), pady=(0, self.px(6)))
        self.tree_events = ttk.Treeview(body, columns=('time', 'kind', 'text'), show='headings', style='Event.Treeview', height=5, selectmode='browse')
        for col, (txt, anchor, width, minw, stretch) in {'time': ('时间', 'center', 66, 60, False), 'kind': ('类型', 'w', 78, 66, False), 'text': ('内容（双击查看完整内容）', 'w', 720, 240, True)}.items():
            self.tree_events.heading(col, text=txt, anchor=anchor)
            self.tree_events.column(col, width=self.px(width), minwidth=self.px(minw), anchor=anchor, stretch=stretch)
        self.tree_events.tag_configure('info', foreground=TEXT)
        self.tree_events.tag_configure('good', foreground=GREEN)
        self.tree_events.tag_configure('warn', foreground=AMBER)
        self.tree_events.tag_configure('error', foreground='#B91C1C')
        sb = ttk.Scrollbar(body, orient='vertical', command=self.tree_events.yview, style='Guard.Vertical.TScrollbar')
        self.tree_events.configure(yscrollcommand=sb.set)
        sb.pack(side='right', fill='y')
        self.tree_events.pack(side='left', fill='both', expand=True)
        self.tree_events.bind('<Double-1>', self._on_event_double)
    def _build_toolbar(self) -> None:
        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill='x', side='bottom', padx=self.px(14), pady=(self.px(8), 0))
        left = tk.Frame(bar, bg=BG)
        left.pack(side='left')
        self.btn_diag = self._make_button(left, '立即全面检测', self._on_diag_click, 'primary')
        self.btn_diag.pack(side='left')
        self.btn_flush = self._make_button(left, '刷新系统 DNS 缓存', self._on_flush_click, 'secondary')
        self.btn_flush.pack(side='left', padx=(self.px(8), 0))
        self.btn_undo = self._make_button(left, '一键恢复默认', self._on_undo_click, 'danger')
        self.btn_undo.pack(side='left', padx=(self.px(8), 0))
        self.btn_chrome = self._make_button(left, '重启 Chrome 使其生效', self._on_restart_chrome, 'secondary')
        self.btn_chrome.pack(side='left', padx=(self.px(8), 0))
        right = tk.Frame(bar, bg=BG)
        right.pack(side='right')
        self.btn_log = self._make_button(right, '打开优化日志', self.open_log, 'secondary')
        self.btn_log.pack(side='right')
        self.btn_folder = self._make_button(right, '打开日志文件夹', self.open_folder, 'secondary')
        self.btn_folder.pack(side='right', padx=(0, self.px(8)))
        self.auto_var = tk.BooleanVar(value=True)
        self.chk_auto = tk.Checkbutton(bar, text='自动守护（DoH 不可用时自动切回）', variable=self.auto_var, command=self._on_auto_toggle, font=(FONT, 9), bg=BG, fg=TEXT, activebackground=BG, activeforeground=TEXT, selectcolor=CARD, highlightthickness=0, bd=0, cursor='hand2')
        self.chk_auto.pack(side='left', padx=(self.px(16), 0))
    def _build_ai_bar(self) -> None:
        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill='x', side='bottom', padx=self.px(14), pady=(self.px(6), 0))
        left = tk.Frame(bar, bg=BG)
        left.pack(side='left')
        self.btn_url = self._make_button(left, '输入打不开网址', self._open_url_dialog, 'warn')
        self.btn_url.pack(side='left')
        self.btn_strategy = self._make_button(left, '优化策略管理', self._open_strategy_dialog, 'secondary')
        self.btn_strategy.pack(side='left', padx=(self.px(8), 0))
        self.btn_ds_cfg = self._make_button(left, 'DeepSeek 设置', self._open_deepseek_settings, 'secondary')
        self.btn_ds_cfg.pack(side='left', padx=(self.px(8), 0))
        tk.Label(left, text='DeepSeek 仅在点击「发送」时调用，完成后自动断开；后台动态监控不调用', font=(FONT, 8), bg=BG, fg=MUTED).pack(side='left', padx=(self.px(10), 0))
        right = tk.Frame(bar, bg=BG)
        right.pack(side='right')
        self.btn_optlog = self._make_button(right, '打开网络优化日志', self.open_optlog, 'secondary')
        self.btn_optlog.pack(side='right')
    def _build_footer(self) -> None:
        foot = tk.Frame(self.root, bg=BG)
        foot.pack(fill='x', side='bottom', padx=self.px(16), pady=(self.px(4), self.px(6)))
        self.lbl_footer = tk.Label(foot, text='', font=(FONT, 8), bg=BG, fg=MUTED, anchor='w', justify='left')
        self.lbl_footer.pack(side='left', fill='x', expand=True)
        tk.Label(foot, text='点 ✕ 收起托盘继续守护 · 右键托盘图标可退出并恢复默认', font=(FONT, 8), bg=BG, fg=MUTED).pack(side='right')
    def _poll(self) -> None:
        if self._destroyed:
            return
        else:
            try:
                for _ in range(120):
                    item = self.ui_queue.get_nowait()
                    kind = item[0]
                    if kind == 'snapshot':
                        self._pending_snap = item[1]
                    elif kind == 'event':
                        self._on_event(item[1])
                    elif kind == 'restart_done':
                        self._restarting = False
                        self._on_restart_done(item[1], item[2])
                    elif kind == 'ds_progress':
                        self._on_ds_progress(item[1])
                    elif kind == 'ds_done':
                        self._on_ds_done(item[1])
            except queue.Empty:
                pass
            if self._tray is not None and (not self._closing):
                    try:
                        for cmd in self._tray.take_commands():
                            self._on_tray_command(cmd)
                    except Exception:
                        pass
            if self._pending_snap is not None and (not self._closing):
                    snap = self._pending_snap
                    self._pending_snap = None
                    try:
                        self._apply_snapshot(snap)
                    except Exception:
                        pass
            if not self._closing:
                self.root.after(150, self._poll)
    def _on_event(self, ev: dict) -> None:
        if self._closing:
            return
        else:
            eid = f"ev{ev['id']}"
            if eid in self._event_iids:
                return
            else:
                self._event_iids.add(eid)
                self._events_by_id[ev['id']] = ev
                self._event_order.append(ev['id'])
                try:
                    self.tree_events.insert('', 0, iid=eid, values=(ev['time'], ev['kind'], ev['text']), tags=(ev.get('level', 'info'),))
                except tk.TclError:
                    return None
                while len(self._event_order) > EVENT_LIMIT:
                    old = self._event_order.popleft()
                    oid = f'ev{old}'
                    self._events_by_id.pop(old, None)
                    self._event_iids.discard(oid)
                    try:
                        self.tree_events.delete(oid)
                    except tk.TclError:
                        pass
                self.lbl_events_meta.configure(text=f'共 {len(self._event_order)} 条')
    def _apply_snapshot(self, snap: dict) -> None:
        self._snap = snap
        admin = bool(snap.get('admin'))
        auto = bool(snap.get('auto_guard'))
        pol = snap.get('policy', {})
        doh = snap.get('doh', {})
        tun = snap.get('tunnel', {})
        ipv4 = snap.get('ipv4', {})
        counts = snap.get('counts', {})
        if pol.get('secure_active'):
            pill, pbg = ('安全 DNS 已生效', GREEN_BRIGHT)
        else:
            if not admin:
                pill, pbg = ('仅诊断模式', '#D97706')
            else:
                if not auto:
                    pill, pbg = ('自动守护已关闭', '#64748B')
                else:
                    if snap.get('diag_running') and (not (snap.get('diagnosis') or {}).get('ts')):
                        pill, pbg = ('正在检测…', BLUE)
                    else:
                        pill, pbg = ('守护中', BLUE)
        self._set_label(self.lbl_pill, pill, '#FFFFFF', pbg)
        self._pill_text = pill
        self._sync_tray_tip(pill)
        self._set_label(self.lbl_session, f"会话 {snap.get('session', '')} · 启动于 {fmt_clock(snap.get('started_at'))} · {('管理员' if admin else '普通权限')}")
        v, s = self.card_labels['card_state']
        if not admin:
            v1, c1 = ('仅诊断', AMBER)
        else:
            if auto:
                v1, c1 = ('运行中 · 自动守护', GREEN)
            else:
                v1, c1 = ('运行中 · 守护关闭', MUTED)
        self._set_label(v, v1, c1)
        self._set_label(s, f"已运行 {fmt_hms(snap.get('now', 0) - snap.get('started_at', 0))} · 自动调整 {snap.get('adjust_count', 0)} 次 · 刷新 DNS {snap.get('flush_count', 0)} 次")
        v, s = self.card_labels['card_chrome']
        if pol.get('secure_active'):
            v2, c2 = ('已启用 · 强制 DoH', GREEN)
            s2 = f"→ {pol.get('templates') or snap.get('desired_tpl', '')}"
        else:
            if pol.get('write_error'):
                v2, c2 = ('写入失败', RED)
                s2 = str(pol.get('write_error'))[:120]
            else:
                if not admin:
                    v2, c2 = ('未启用', AMBER)
                    s2 = '需要管理员权限：点上方黄色按钮重启授权'
                else:
                    if not auto:
                        v2, c2 = ('已关闭', MUTED)
                        s2 = 'Chrome 使用系统 DNS（默认设置）'
                    else:
                        if not doh.get('available'):
                            v2, c2 = ('暂用系统 DNS', AMBER)
                            s2 = '安全 DNS 不可用；恢复后自动切回安全 DNS'
                        else:
                            v2, c2 = ('启用中…', MUTED)
                            s2 = f"准备写入 → {snap.get('desired_tpl', '')}"
        self._set_label(v, v2, c2)
        self._set_label(s, s2)
        v, s = self.card_labels['card_tunnel']
        if tun.get('vpn_active'):
            v3, c3 = ('隧道已接管流量', GREEN)
        else:
            if tun:
                v3, c3 = ('未检测到隧道', AMBER)
            else:
                v3, c3 = ('检查中…', MUTED)
        sub3 = f"默认路由：{tun.get('summary') or '—'}"
        if ipv4.get('known'):
            sub3 += f"\nIPv4 优先：{('是' if ipv4.get('ipv4_preferred') else '否（IPv6 可能拖慢连接）')}"
        self._set_label(v, v3, c3)
        self._set_label(s, sub3)
        v, s = self.card_labels['card_dns']
        if counts.get('done'):
            bad, slow, total = (counts.get('bad', 0), counts.get('slow', 0), counts.get('total', 0))
            if bad or slow:
                v4, c4 = (f'检出 {bad} / {total}', RED if bad else AMBER)
                bits = []
                if bad:
                    bits.append('污染/异常')
                if slow:
                    bits.append('解析缓慢')
                tail = 'Chrome 已通过安全 DNS 绕过' if pol.get('secure_active') else 'Chrome 尚未受保护'
                s4 = f"系统 DNS 返回不可用或伪造地址（{'、'.join(bits)}）；{tail}"
            else:
                v4, c4 = ('未检出污染', GREEN)
                s4 = '系统 DNS 返回与安全 DNS 一致'
        else:
            v4, c4 = ('检测中…' if snap.get('diag_running') else '等待检测', MUTED)
            s4 = '首次全面检测约需 5～12 秒'
        self._set_label(v, v4, c4)
        self._set_label(s, s4)
        if pol.get('secure_active'):
            cbg, cbd, cfg = ('#ECFDF5', '#A7F3D0', '#166534')
        else:
            if not admin or (auto and (not doh.get('available'))) or pol.get('write_error'):
                cbg, cbd, cfg = ('#FFFBEB', '#FDE68A', '#92400E')
            else:
                if not auto:
                    cbg, cbd, cfg = ('#F1F5F9', '#CBD5E1', '#475569')
                else:
                    cbg, cbd, cfg = ('#EFF6FF', '#BFDBFE', '#1D4ED8')
        try:
            self.concl_frame.configure(bg=cbg, highlightbackground=cbd)
            self.concl_label.configure(bg=cbg)
        except tk.TclError:
            pass
        self._set_label(self.concl_label, '诊断结论：' + _plain_md(_conclusion_text(snap)), cfg, cbg)
        diag = snap.get('diagnosis')
        if diag and diag.get('ts') != self._diag_ts:
                self._diag_ts = diag.get('ts')
                self._refresh_sites(diag)
        if diag and diag.get('ts'):
            self._set_label(self.lbl_sites_meta, f"最近检测 {diag.get('time', '')} · 耗时 {diag.get('duration_ms', 0) / 1000:.1f} 秒" + (' · 正在后台复检…' if snap.get('diag_running') else ''))
        else:
            if snap.get('diag_running'):
                self._set_label(self.lbl_sites_meta, '首次全面检测进行中…')
            else:
                self._set_label(self.lbl_sites_meta, '等待检测')
        managed = bool(pol.get('managed'))
        try:
            self.btn_undo.configure(state='normal' if managed and admin else 'disabled')
            self.btn_diag.configure(state='disabled' if snap.get('diag_running') else 'normal', text='检测中…' if snap.get('diag_running') else '立即全面检测')
            self.btn_flush.configure(state='normal' if admin else 'disabled')
            self.chk_auto.configure(state='normal' if admin else 'disabled')
            self.btn_chrome.configure(state='disabled' if not admin or self._restarting else 'normal', text='正在重启 Chrome…' if self._restarting else '重启 Chrome 使其生效')
        except tk.TclError:
            pass
        if bool(self.auto_var.get()) != auto:
            self.auto_var.set(auto)
        self._set_label(self.lbl_footer, f"日志：{snap.get('log_path', '')}　·　最后更新 {fmt_clock(snap.get('now'))}　·　{('管理员权限：已获得' if admin else '管理员权限：未获得（仅诊断）')}")
    def _refresh_sites(self, diag: dict) -> None:
        for s in diag.get('sites', []):
            iid = 'site:' + s['domain']
            bad = {b['ip']: b.get('reason', '') for b in s.get('bad_ips', [])}
            sys_parts = []
            for ip in (s.get('sys_v4') or [])[:2] + (s.get('sys_v6') or [])[:1]:
                sys_parts.append(f'{ip}（异常）' if ip in bad else ip)
            total = len(s.get('sys_v4') or []) + len(s.get('sys_v6') or [])
            if total > len(sys_parts):
                sys_parts.append('…')
            sys_txt = '；'.join(sys_parts) if sys_parts else f"解析失败：{s.get('sys_err') or '无结果'}"
            doh_parts = list((s.get('doh_v4') or [])[:2]) + list((s.get('doh_v6') or [])[:1])
            doh_total = len(s.get('doh_v4') or []) + len(s.get('doh_v6') or [])
            if doh_total > len(doh_parts):
                doh_parts.append('…')
            if doh_parts:
                doh_txt = '；'.join(doh_parts)
            else:
                if s.get('doh_err'):
                    doh_txt = f"查询失败：{s.get('doh_err')}"
                else:
                    doh_txt = '（无记录）'
            values = (f"{s['label']} · {s['domain']}", sys_txt, doh_txt, s.get('verdict_text', '未知'), f"{s.get('sys_ms', 0)} ms", s.get('summary', ''))
            verdict = s.get('verdict', 'unknown')
            if iid in self._site_iids and self.tree_sites.exists(iid):
                self.tree_sites.item(iid, values=values, tags=(verdict,))
            else:
                self.tree_sites.insert('', 'end', iid=iid, values=values, tags=(verdict,))
                self._site_iids[s['domain']] = iid
        try:
            self.tree_sites.configure(height=max(len(SITES), len(self.tree_sites.get_children())))
        except tk.TclError:
            pass
    def _on_diag_click(self) -> None:
        if self._closing:
            return
        else:
            self.engine.request_diagnosis()
            self._set_label(self.btn_diag, '检测中…')
            try:
                self.btn_diag.configure(state='disabled')
            except tk.TclError:
                return None
    def _on_flush_click(self) -> None:
        if self._closing:
            return
        else:
            self.engine.request_flush()
    def _on_undo_click(self) -> None:
        if self._closing:
            return
        else:
            if not messagebox.askyesno('一键恢复默认', '将撤销本程序对 Chrome 的全部优化：\n• 删除/还原 Chrome 的 DnsOverHttpsMode、DnsOverHttpsTemplates 策略值\n• 关闭自动守护（Chrome 回到系统 DNS）\n• 刷新系统 DNS 缓存\n\n确定要恢复默认吗？', parent=self.root):
                return
            else:
                self.engine.request_undo()
    def _on_auto_toggle(self) -> None:
        if self._closing or not self.engine.admin:
            return None
        else:
            want = bool(self.auto_var.get())
            if not want and (not messagebox.askyesno('关闭自动守护', '关闭自动守护会撤销本程序写入的 Chrome 策略并恢复默认，Chrome 将重新使用系统 DNS。\n\n确定关闭吗？', parent=self.root)):
                self.auto_var.set(True)
                return
            else:
                self.engine.request_set_auto(want)
    def _on_site_double(self, event) -> None:
        iid = self.tree_sites.identify_row(event.y)
        if not iid or not self._snap:
            return None
        else:
            diag = self._snap.get('diagnosis')
            if not diag:
                return
            else:
                domain = iid.split(':', 1)[1]
                site = next((s for s in diag.get('sites', []) if s['domain'] == domain), None)
                if not site:
                    return
                else:
                    bad = {b['ip']: b.get('reason', '') for b in site.get('bad_ips', [])}
                    lines = [f"{site['label']}（{site['domain']}）", '', f"判定：{site.get('verdict_text', '')}", f"说明：{site.get('summary', '')}", '', f"系统 DNS 解析（耗时 {site.get('sys_ms', 0)} ms）："]
                    for ip in site.get('sys_v4') or []:
                        lines.append(f'  • {ip}' + (f'　异常：{bad[ip]}' if ip in bad else ''))
                    for ip in site.get('sys_v6') or []:
                        lines.append(f'  • {ip}' + (f'　异常：{bad[ip]}' if ip in bad else ''))
                    if not site.get('sys_v4') and (not site.get('sys_v6')):
                            lines.append(f"  （无结果：{site.get('sys_err') or '解析失败'}）")
                    lines.append('')
                    lines.append(f"安全 DNS 解析（DoH {site.get('doh_ms', 0)} ms）：")
                    for ip in site.get('doh_v4') or []:
                        lines.append(f'  • {ip}')
                    for ip in site.get('doh_v6') or []:
                        lines.append(f'  • {ip}')
                    if not site.get('doh_v4') and (not site.get('doh_v6')):
                            lines.append(f"  （{site.get('doh_err') or '无记录'}）")
                    if site.get('bad_ips'):
                        lines.append('')
                        lines.append('被验证为异常的系统 DNS 地址：')
                        for b in site['bad_ips']:
                            lines.append(f"  • {b['ip']}　{b.get('reason', '')}")
                    self._show_text_dialog(f"站点详情 · {site['domain']}", '\n'.join(lines))
    def _on_event_double(self, event) -> None:
        iid = self.tree_events.identify_row(event.y)
        if not iid or not iid.startswith('ev'):
            return None
        else:
            try:
                eid = int(iid[2:])
            except ValueError:
                return None
            ev = self._events_by_id.get(eid)
            if not ev:
                return
            else:
                self._show_text_dialog(f"事件详情 · {ev['time']} {ev['kind']}", f"时间：{fmt_dt(ev['ts'])}\n类型：{ev['kind']}\n级别：{('信息' if ev.get('level') == 'info' else ev.get('level'))}\n\n{ev['text']}")
    def _show_text_dialog(self, title: str, text: str) -> None:
        win = tk.Toplevel(self.root)
        win.title(title)
        win.configure(bg=BG)
        try:
            win.transient(self.root)
        except tk.TclError:
            pass
        w, h = (self.px(600), self.px(420))
        x = self.root.winfo_x() + (self.root.winfo_width() - w) // 2
        y = self.root.winfo_y() + (self.root.winfo_height() - h) // 2
        win.geometry(f'{w}x{h}+{max(0, x)}+{max(0, y)}')
        box = tk.Frame(win, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        box.pack(fill='both', expand=True, padx=self.px(12), pady=(self.px(12), self.px(8)))
        txt = tk.Text(box, wrap='word', font=(FONT, 10), bg=CARD, fg=TEXT, relief='flat', padx=self.px(12), pady=self.px(10), bd=0, insertwidth=0)
        txt.insert('1.0', text)
        txt.configure(state='disabled')
        txt.pack(fill='both', expand=True)
        btn = self._make_button(win, '关闭', win.destroy, 'secondary')
        btn.pack(pady=(0, self.px(12)))
        win.bind('<Escape>', lambda _e: win.destroy())
        try:
            win.grab_set()
        except tk.TclError:
            return None
    # ---------------- 智能分析 / 优化策略 / DeepSeek ----------------
    def _win_alive(self, win) -> bool:
        try:
            return bool(win is not None and win.winfo_exists())
        except tk.TclError:
            return False
    def _center_toplevel(self, win, width: int, height: int) -> None:
        w, h = (self.px(width), self.px(height))
        try:
            rx, ry, rw, rh = (self.root.winfo_x(), self.root.winfo_y(), self.root.winfo_width(), self.root.winfo_height())
            x = rx + max(0, (rw - w) // 2)
            y = ry + max(0, (rh - h) // 2)
        except tk.TclError:
            x, y = (60, 60)
        win.geometry(f'{w}x{h}+{max(0, x)}+{max(0, y)}')
    def _set_text_widget(self, widget, text: str) -> None:
        try:
            widget.configure(state='normal')
            widget.delete('1.0', 'end')
            widget.insert('1.0', text)
            widget.configure(state='disabled')
        except tk.TclError:
            pass
    def _set_url_status(self, text: str, color: str | None=None) -> None:
        if self._win_alive(self._url_win) and self._url_status is not None:
            try:
                self._url_status.configure(text=text, fg=color or MUTED)
            except tk.TclError:
                pass
    def _set_url_result(self, text: str) -> None:
        if self._url_result is not None:
            self._set_text_widget(self._url_result, text)
    def _refresh_url_dialog_cfg(self) -> None:
        if not self._win_alive(self._url_win) or self._url_cfg_label is None:
            return
        try:
            cfg = DeepSeekConfig(self.log_dir)
            if cfg.is_configured():
                self._url_cfg_label.configure(text=f'DeepSeek 已配置：模型 {cfg.model} · 密钥 {cfg.masked_key()}（仅点击「发送」时调用）', fg=GREEN)
            else:
                self._url_cfg_label.configure(text='DeepSeek 未配置：请点击「DeepSeek 设置」填写 API Key（未配置时只做本地诊断并记录日志）', fg=AMBER)
        except tk.TclError:
            pass
    def _open_url_dialog(self) -> None:
        if self._win_alive(self._url_win):
            try:
                self._url_win.deiconify()
                self._url_win.lift()
                self._url_win.focus_force()
            except tk.TclError:
                pass
            return
        win = tk.Toplevel(self.root)
        win.title('输入打不开网址 · DeepSeek 分析')
        win.configure(bg=BG)
        try:
            win.transient(self.root)
        except tk.TclError:
            pass
        self._center_toplevel(win, 780, 620)
        self._url_win = win
        desc = ('把打不开的网址粘贴到下面，点击「发送」：\n'
                '① 软件先做本地探测（系统 DNS / 安全 DNS / TLS / 代理 / 隧道）；\n'
                '② 仅此时调用 DeepSeek 分析原因，并制定新增/删减优化策略的方案；\n'
                '③ 分析完成、策略更新并写入「网络优化日志.md」后，DeepSeek 连接自动关闭；\n'
                '平时后台动态监控不会调用 DeepSeek。')
        card = tk.Frame(win, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill='x', padx=self.px(12), pady=(self.px(12), self.px(8)))
        tk.Label(card, text='输入打不开的网址', font=(FONT, 12, 'bold'), bg=CARD, fg=TEXT).pack(anchor='w', padx=self.px(12), pady=(self.px(10), self.px(4)))
        tip = tk.Label(card, text=desc, font=(FONT, 9), bg=CARD, fg=MUTED, justify='left', anchor='w')
        tip.pack(fill='x', padx=self.px(12))
        self._autowrap(tip)
        row = tk.Frame(card, bg=CARD)
        row.pack(fill='x', padx=self.px(12), pady=(self.px(10), self.px(6)))
        self._url_var = tk.StringVar(value='')
        entry = tk.Entry(row, textvariable=self._url_var, font=(FONT, 10), relief='solid', bd=1)
        entry.pack(side='left', fill='x', expand=True, ipady=self.px(4))
        self._url_send_btn = self._make_button(row, '发送', self._on_url_send, 'primary')
        self._url_send_btn.pack(side='left', padx=(self.px(8), 0))
        self._url_cfg_label = tk.Label(card, text='', font=(FONT, 8), bg=CARD, fg=MUTED, anchor='w', justify='left')
        self._url_cfg_label.pack(fill='x', padx=self.px(12), pady=(0, self.px(4)))
        self._refresh_url_dialog_cfg()
        self._url_status = tk.Label(card, text='等待输入网址…', font=(FONT, 9), bg=CARD, fg=MUTED, anchor='w', justify='left')
        self._url_status.pack(fill='x', padx=self.px(12), pady=(self.px(2), self.px(10)))
        body = tk.Frame(win, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        body.pack(fill='both', expand=True, padx=self.px(12), pady=(0, self.px(8)))
        self._url_result = tk.Text(body, wrap='word', font=(FONT, 9), bg=CARD, fg=TEXT, relief='flat', padx=self.px(10), pady=self.px(8), bd=0, height=16)
        sb = ttk.Scrollbar(body, orient='vertical', command=self._url_result.yview, style='Guard.Vertical.TScrollbar')
        self._url_result.configure(yscrollcommand=sb.set)
        sb.pack(side='right', fill='y')
        self._url_result.pack(side='left', fill='both', expand=True)
        self._set_url_result('粘贴打不开的网址后点击「发送」，这里会显示本地诊断、DeepSeek 分析结论、策略变更与日志编号。\n\n提示：DeepSeek 只在你点击「发送」时被调用一次，分析并更新策略后自动断开连接。')
        btns = tk.Frame(win, bg=BG)
        btns.pack(fill='x', pady=(0, self.px(10)), padx=self.px(12))
        self._make_button(btns, 'DeepSeek 设置', self._open_deepseek_settings, 'secondary').pack(side='left')
        self._make_button(btns, '关闭', win.destroy, 'secondary').pack(side='right')
        self._autowrap(self._url_cfg_label)
        self._url_busy = False
        entry.bind('<Return>', lambda _e: self._on_url_send())
        entry.focus_set()
    def _on_url_send(self) -> None:
        if self._url_busy:
            return
        text = self._url_var.get().strip() if self._url_var is not None else ''
        parsed = parse_url(text)
        if not parsed.get('ok'):
            messagebox.showwarning('网址无效', parsed.get('error', '请输入有效的网址'), parent=self._url_win if self._win_alive(self._url_win) else self.root)
            return
        self._url_busy = True
        if self._url_send_btn is not None:
            try:
                self._url_send_btn.configure(state='disabled', text='分析中…')
            except tk.TclError:
                pass
        self._set_url_status('正在本地探测（系统 DNS / 安全 DNS / TLS / 代理 / 隧道）…', BLUE)
        self._set_url_result('正在本地探测，请稍候…')
        threading.Thread(target=self._url_worker, args=(text,), name='url-analyze', daemon=True).start()
    def _url_worker(self, text: str) -> None:
        payload = {'dialog': 'url', 'ok': False, 'url': text}
        try:
            snap = self.engine.snapshot()
            diag = diagnose_url(text, snap)
            if not diag.get('ok'):
                payload['error'] = diag.get('error', '网址无法解析')
                return
            payload['diag'] = diag
            self.ui_queue.put(('ds_progress', {'dialog': 'url', 'text': f"本地诊断完成：{diag.get('verdict_text', '')}；正在调用 DeepSeek 分析（完成后自动断开连接）…"}))
            cfg = DeepSeekConfig(self.log_dir)
            if not cfg.is_configured():
                suggestions = diag.get('suggestions') or []
                entry = self.engine.optlog.add(
                    problem=f"打不开的网址：{diag['url']}",
                    cause=f"本地诊断判定：{diag.get('verdict_text', '')}。{diag.get('summary', '')}",
                    strategy='；'.join(suggestions) if suggestions else '—',
                    source='本地诊断（未配置 DeepSeek API Key）',
                    url=diag['url'], host=diag['host'], local_diag=format_diag_text(diag),
                    status='已记录（未调用 DeepSeek）',
                )
                payload.update({'ok': True, 'no_key': True, 'analysis': None, 'entry': entry, 'result': {'need_restart': False, 'actions': [], 'changes_text': ''}})
                return
            context = build_context(diag=diag, snap=snap, strategies=self.engine.strategies.all(), recent_optlog=self.engine.optlog.recent_text(8), log_path=str(self.engine.log_path))
            client = DeepSeekClient(cfg)
            try:
                analysis = client.analyze(context)
            finally:
                client.close()
            self.ui_queue.put(('ds_progress', {'dialog': 'url', 'text': 'DeepSeek 分析完成，正在应用优化策略并写入网络优化日志（连接已自动关闭）…'}))
            result = self._apply_strategy_ops(
                add=analysis.get('strategies_add') or [],
                update=analysis.get('strategies_update') or [],
                remove=analysis.get('strategies_remove') or [],
                actions_now=analysis.get('actions_now') or [],
                source='DeepSeek 分析',
                problem=analysis.get('problem') or f"打不开的网址：{diag['url']}",
                cause=analysis.get('cause') or '—',
                strategy='；'.join([x for x in [analysis.get('summary', ''), analysis.get('evidence', '')] if x]) or '—',
                url=diag['url'], host=diag['host'], local_diag=format_diag_text(diag),
                status='已应用策略并记录',
            )
            payload.update({'ok': True, 'analysis': analysis, 'result': result, 'deepseek_closed': True})
        except DeepSeekError as exc:
            payload['error'] = f'DeepSeek 调用失败：{exc}'
            diag = payload.get('diag')
            if diag:
                try:
                    entry = self.engine.optlog.add(
                        problem=f"打不开的网址：{diag['url']}",
                        cause=f"DeepSeek 调用失败：{exc}；本地判定：{diag.get('verdict_text', '')}（{diag.get('summary', '')}）",
                        strategy='；'.join(diag.get('suggestions') or []) or '—',
                        source='本地诊断（DeepSeek 调用失败）',
                        url=diag['url'], host=diag['host'], local_diag=format_diag_text(diag),
                        status='已记录（DeepSeek 未完成分析）',
                    )
                    payload['entry'] = entry
                except Exception:
                    pass
        except Exception as exc:
            payload['error'] = f'{type(exc).__name__}: {exc}'
        finally:
            self.ui_queue.put(('ds_done', payload))
    def _format_changes(self, summary: dict, action_results: list[dict]) -> str:
        bits = []
        for item in summary.get('added') or []:
            bits.append(f"新增策略「{item.get('name', '')}」")
        for item in summary.get('updated') or []:
            bits.append(f"更新策略「{item.get('name', '')}」")
        for item in summary.get('removed') or []:
            bits.append(f"删除策略「{item.get('name', '')}」")
        for skip in summary.get('skipped') or []:
            bits.append(f'跳过：{skip}')
        for r in action_results or []:
            t = r.get('type', '')
            if r.get('ok') is None:
                bits.append(f"{t}：{r.get('detail', '')}")
            elif r.get('ok'):
                bits.append(f"{t}：{r.get('detail', '成功')}")
            else:
                bits.append(f"{t}失败：{r.get('detail', '')}")
        return '；'.join(bits)
    def _apply_strategy_ops(self, *, add=None, update=None, remove=None, actions_now=None, source: str='手动', problem: str='', cause: str='', strategy: str='', url: str='', host: str='', local_diag: str='', status: str='已完成') -> dict:
        """统一的策略变更入口：应用增删改 → 通知守护引擎 → 执行一次性动作 → 写入网络优化日志。"""
        summary = self.engine.strategies.apply_batch(add=add or [], update=update or [], remove=remove or [], source=source)
        self.engine.apply_strategy_changes(source=source)
        action_results = []
        need_restart = False
        for item in summary.get('immediate') or []:
            t = item.get('type')
            if t == 'restart_chrome':
                need_restart = True
                action_results.append({'ok': None, 'type': t, 'detail': f"策略「{item.get('name', '')}」要求重启 Chrome，等待确认"})
                continue
            r = self.engine.execute_action(t, item.get('params') or {}, source=f"{source}（策略「{item.get('name', '')}」）")
            action_results.append(r)
        for t in actions_now or []:
            t = str(t)
            if t == 'restart_chrome':
                need_restart = True
                action_results.append({'ok': None, 'type': t, 'detail': '需要重启 Chrome 使策略立即生效，等待确认'})
            elif t == 'advisory':
                continue
            elif t in ('flush_dns', 'ipv4_prefer'):
                action_results.append(self.engine.execute_action(t, {}, source=source))
        changes_text = self._format_changes(summary, action_results)
        if need_restart:
            changes_text = (changes_text + '；' if changes_text else '') + '建议重启 Chrome 使其生效'
        if not changes_text:
            changes_text = '无策略变更'
        entry = self.engine.optlog.add(problem=problem or '优化策略调整', cause=cause or '—', strategy=strategy or '—', source=source, url=url, host=host, local_diag=local_diag, changes=changes_text, status=status)
        return {'summary': summary, 'actions': action_results, 'need_restart': need_restart, 'changes_text': changes_text, 'entry': entry}
    def _build_url_result_text(self, payload: dict) -> str:
        lines = []
        if payload.get('error'):
            lines.append(f"【错误】{payload['error']}")
            lines.append('')
        diag = payload.get('diag')
        if diag:
            lines.append('【本地诊断】')
            lines.append(f"网址：{diag.get('url', '')}")
            lines.append(format_diag_text(diag, multiline=False))
            lines.append('')
        analysis = payload.get('analysis')
        if analysis:
            lines.append('【DeepSeek 分析】')
            lines.append(f"问题：{analysis.get('problem', '')}")
            lines.append(f"原因：{analysis.get('cause', '')}")
            if analysis.get('evidence'):
                lines.append(f"依据：{analysis['evidence']}")
            if analysis.get('summary'):
                lines.append(f"建议：{analysis['summary']}")
            conf = analysis.get('confidence')
            if conf:
                lines.append(f"置信度：{conf:.2f}")
            lines.append('')
        result = payload.get('result') or {}
        if result.get('changes_text') or (result.get('summary') and (result['summary'].get('added') or result['summary'].get('updated') or result['summary'].get('removed') or result['summary'].get('skipped'))):
            lines.append('【策略变更与执行】')
            lines.append(result.get('changes_text') or '无策略变更')
            if result.get('need_restart'):
                lines.append('提示：需要重启 Chrome 后策略立即生效。')
            lines.append('')
        entry = payload.get('entry') or result.get('entry')
        if entry:
            lines.append(f"【日志】已写入「网络优化日志.md」#{entry.get('id')} · {entry.get('time', '')}")
        elif payload.get('deepseek_closed') or payload.get('no_key'):
            lines.append(f"【日志】已写入：{self.engine.optlog.path}")
        if payload.get('deepseek_closed'):
            lines.append('DeepSeek 连接已自动关闭（本次仅在点击「发送」时调用）。')
        elif payload.get('no_key'):
            lines.append('未配置 DeepSeek API Key：本次仅做了本地诊断并记录，未调用 DeepSeek。')
        return '\n'.join(lines)
    def _on_ds_progress(self, payload: dict) -> None:
        if payload.get('dialog') == 'url':
            self._set_url_status(payload.get('text', ''), BLUE)
    def _on_ds_done(self, payload: dict) -> None:
        if self._closing:
            return
        dialog = payload.get('dialog', 'url')
        if dialog == 'ds_test':
            ok = bool(payload.get('ok'))
            msg = payload.get('msg') or payload.get('error') or ''
            if self._win_alive(self._ds_cfg_win):
                try:
                    if self._ds_test_btn is not None:
                        self._ds_test_btn.configure(state='normal', text='测试连接')
                    if self._ds_status is not None:
                        self._ds_status.configure(text=('测试成功：' if ok else '测试失败：') + msg, fg=GREEN if ok else RED)
                except tk.TclError:
                    pass
            parent = self._ds_cfg_win if self._win_alive(self._ds_cfg_win) else self.root
            if ok:
                messagebox.showinfo('DeepSeek 测试连接', msg, parent=parent)
            else:
                messagebox.showwarning('DeepSeek 测试连接', msg, parent=parent)
            return
        self._url_busy = False
        self._refresh_strategy_window()
        win = self._url_win if self._win_alive(self._url_win) else None
        if win is not None and self._url_send_btn is not None:
            try:
                self._url_send_btn.configure(state='normal', text='发送')
            except tk.TclError:
                pass
        if payload.get('error') and not payload.get('ok'):
            self._set_url_status(f"失败：{payload.get('error', '')}", RED)
            self._set_url_result(self._build_url_result_text(payload))
            if win is not None:
                messagebox.showwarning('打不开网址分析', payload.get('error', ''), parent=win)
            return
        if payload.get('deepseek_closed'):
            status_txt, color = ('完成：DeepSeek 分析完成，策略已更新，连接已自动关闭', GREEN)
        elif payload.get('no_key'):
            status_txt, color = ('完成：未配置 DeepSeek API Key，已做本地诊断并记录（未调用 DeepSeek）', AMBER)
        else:
            status_txt, color = ('完成', GREEN)
        self._set_url_status(status_txt, color)
        self._set_url_result(self._build_url_result_text(payload))
        if payload.get('error'):
            messagebox.showwarning('打不开网址分析', payload.get('error', ''), parent=win if win is not None else self.root)
        if (payload.get('result') or {}).get('need_restart'):
            self._confirm_restart_from_strategy(win)
    def _confirm_restart_from_strategy(self, parent=None) -> None:
        parent = parent if self._win_alive(parent) else self.root
        if messagebox.askyesno('重启 Chrome 使其生效', '当前优化策略建议立即重启 Chrome，让新的 DNS 策略生效。\n\n将关闭当前所有 Chrome 窗口并重新打开（已打开标签页通常会自动恢复）。\n\n现在重启吗？', parent=parent):
            self._begin_restart_chrome()
    def _open_deepseek_settings(self) -> None:
        if self._win_alive(self._ds_cfg_win):
            try:
                self._ds_cfg_win.deiconify()
                self._ds_cfg_win.lift()
                self._ds_cfg_win.focus_force()
            except tk.TclError:
                pass
            return
        cfg = DeepSeekConfig(self.log_dir)
        win = tk.Toplevel(self.root)
        win.title('DeepSeek 设置')
        win.configure(bg=BG)
        try:
            win.transient(self.root)
        except tk.TclError:
            pass
        self._center_toplevel(win, 640, 460)
        self._ds_cfg_win = win
        card = tk.Frame(win, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill='x', padx=self.px(12), pady=(self.px(12), self.px(8)))
        tk.Label(card, text='DeepSeek API 设置', font=(FONT, 12, 'bold'), bg=CARD, fg=TEXT).pack(anchor='w', padx=self.px(12), pady=(self.px(10), self.px(4)))
        note = tk.Label(card, text='API Key 只保存在本机日志目录的 deepseek_config.json 中，不会上传到别处。\nDeepSeek 仅在你于「输入打不开网址」对话框点击「发送」时被调用一次，完成后自动断开连接；后台动态监控不会调用。', font=(FONT, 8), bg=CARD, fg=MUTED, justify='left', anchor='w')
        note.pack(fill='x', padx=self.px(12), pady=(0, self.px(8)))
        self._autowrap(note)
        self._ds_key_var = tk.StringVar(value=cfg.api_key)
        self._ds_model_var = tk.StringVar(value=cfg.model or DEFAULT_MODEL)
        self._ds_url_var = tk.StringVar(value=cfg.base_url or DEFAULT_BASE_URL)
        self._ds_timeout_var = tk.StringVar(value=str(int(cfg.timeout or 60)))
        form = tk.Frame(card, bg=CARD)
        form.pack(fill='x', padx=self.px(12), pady=(0, self.px(8)))
        form.grid_columnconfigure(1, weight=1)
        def _row(r, label):
            tk.Label(form, text=label, font=(FONT, 9), bg=CARD, fg=TEXT).grid(row=r, column=0, sticky='w', padx=(0, self.px(8)), pady=self.px(5))
        _row(0, 'DeepSeek API Key')
        key_entry = tk.Entry(form, textvariable=self._ds_key_var, font=(FONT, 9), show='*')
        key_entry.grid(row=0, column=1, sticky='we', pady=self.px(5))
        show_var = tk.BooleanVar(value=False)
        def _toggle_key():
            try:
                key_entry.configure(show='' if show_var.get() else '*')
            except tk.TclError:
                pass
        tk.Checkbutton(form, text='显示密钥', variable=show_var, command=_toggle_key, font=(FONT, 8), bg=CARD, fg=MUTED, activebackground=CARD, activeforeground=TEXT, selectcolor=CARD, highlightthickness=0, bd=0).grid(row=0, column=2, sticky='w', padx=(self.px(6), 0))
        _row(1, '模型')
        ttk.Combobox(form, textvariable=self._ds_model_var, values=(DEFAULT_MODEL, 'deepseek-reasoner'), font=(FONT, 9)).grid(row=1, column=1, columnspan=2, sticky='we', pady=self.px(5))
        _row(2, 'API 地址')
        tk.Entry(form, textvariable=self._ds_url_var, font=(FONT, 9)).grid(row=2, column=1, columnspan=2, sticky='we', pady=self.px(5))
        _row(3, '超时（秒）')
        tk.Entry(form, textvariable=self._ds_timeout_var, font=(FONT, 9), width=8).grid(row=3, column=1, columnspan=2, sticky='w', pady=self.px(5))
        self._ds_status = tk.Label(card, text=('当前：已配置（' + cfg.masked_key() + '）') if cfg.is_configured() else '当前：未配置 API Key', font=(FONT, 9), bg=CARD, fg=GREEN if cfg.is_configured() else AMBER, anchor='w', justify='left')
        self._ds_status.pack(fill='x', padx=self.px(12), pady=(0, self.px(8)))
        btns = tk.Frame(win, bg=BG)
        btns.pack(fill='x', padx=self.px(12), pady=(0, self.px(10)))
        def _collect() -> DeepSeekConfig:
            out = DeepSeekConfig(self.log_dir)
            out.api_key = self._ds_key_var.get().strip()
            out.model = (self._ds_model_var.get() or '').strip() or DEFAULT_MODEL
            out.base_url = (self._ds_url_var.get() or '').strip() or DEFAULT_BASE_URL
            try:
                out.timeout = max(5.0, min(300.0, float(self._ds_timeout_var.get())))
            except Exception:
                out.timeout = 60.0
            return out
        def _save():
            new_cfg = _collect()
            try:
                new_cfg.save()
            except Exception as exc:
                messagebox.showerror('保存失败', str(exc), parent=win)
                return
            self._ds_status.configure(text=('已保存：已配置（' + new_cfg.masked_key() + '）') if new_cfg.is_configured() else '已保存：未填写 API Key（点击发送时只会做本地诊断）', fg=GREEN if new_cfg.is_configured() else AMBER)
            self._refresh_url_dialog_cfg()
            messagebox.showinfo('DeepSeek 设置', '设置已保存。\n' + ('DeepSeek 仅在你点击「发送」时调用一次，完成后自动断开连接。' if new_cfg.is_configured() else '当前未填写 API Key，点击「发送」时只会做本地诊断并记录日志。'), parent=win)
        def _test():
            new_cfg = _collect()
            if not new_cfg.is_configured():
                messagebox.showwarning('测试连接', '请先填写 DeepSeek API Key', parent=win)
                return
            if self._ds_test_btn is not None:
                try:
                    self._ds_test_btn.configure(state='disabled', text='测试中…')
                except tk.TclError:
                    pass
            if self._ds_status is not None:
                self._ds_status.configure(text='正在测试连接（完成后自动断开）…', fg=BLUE)
            threading.Thread(target=self._ds_test_worker, args=(new_cfg,), name='ds-test', daemon=True).start()
        save_btn = self._make_button(btns, '保存设置', _save, 'primary')
        save_btn.pack(side='left')
        self._ds_test_btn = self._make_button(btns, '测试连接', _test, 'secondary')
        self._ds_test_btn.pack(side='left', padx=(self.px(8), 0))
        self._make_button(btns, '关闭', win.destroy, 'secondary').pack(side='right')
    def _ds_test_worker(self, cfg: DeepSeekConfig) -> None:
        client = DeepSeekClient(cfg)
        try:
            ok, msg = client.test()
        except DeepSeekError as exc:
            ok, msg = (False, str(exc))
        except Exception as exc:
            ok, msg = (False, f'{type(exc).__name__}: {exc}')
        finally:
            client.close()
        self.ui_queue.put(('ds_done', {'dialog': 'ds_test', 'ok': ok, 'msg': msg}))
    def _open_strategy_dialog(self) -> None:
        if self._win_alive(self._strategy_win):
            try:
                self._strategy_win.deiconify()
                self._strategy_win.lift()
                self._strategy_win.focus_force()
            except tk.TclError:
                pass
            self._refresh_strategy_window()
            return
        win = tk.Toplevel(self.root)
        win.title('优化策略管理')
        win.configure(bg=BG)
        try:
            win.transient(self.root)
        except tk.TclError:
            pass
        self._center_toplevel(win, 900, 540)
        self._strategy_win = win
        top = tk.Frame(win, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        top.pack(fill='x', padx=self.px(12), pady=(self.px(12), self.px(8)))
        info = tk.Label(top, text='优化策略库由本工具、用户和 DeepSeek 动态维护：可新增、删除、启用/停用策略，修改后实时生效（守护引擎立即按新策略对齐网络优化状态）。\n内置核心策略（锁定）由守护引擎实时执行，不可删除；DeepSeek 仅在你点击「发送」分析打不开网址时才会调整策略。', font=(FONT, 9), bg=CARD, fg=MUTED, justify='left', anchor='w')
        info.pack(fill='x', padx=self.px(12), pady=self.px(9))
        self._autowrap(info)
        body = tk.Frame(win, bg=BG)
        body.pack(fill='both', expand=True, padx=self.px(12), pady=(0, self.px(8)))
        cols = {'id': ('策略 ID', 'w', 180, 120, False), 'name': ('名称', 'w', 230, 160, True), 'action': ('动作', 'w', 230, 150, True), 'state': ('状态', 'center', 84, 70, False), 'source': ('来源', 'center', 84, 60, False), 'last': ('最近执行', 'center', 130, 90, False)}
        self._strategy_tree = ttk.Treeview(body, columns=tuple(cols.keys()), show='headings', style='Site.Treeview', height=12, selectmode='browse')
        for col, (txt, anchor, width, minw, stretch) in cols.items():
            self._strategy_tree.heading(col, text=txt, anchor=anchor)
            self._strategy_tree.column(col, width=self.px(width), minwidth=self.px(minw), anchor=anchor, stretch=stretch)
        sb = ttk.Scrollbar(body, orient='vertical', command=self._strategy_tree.yview, style='Guard.Vertical.TScrollbar')
        self._strategy_tree.configure(yscrollcommand=sb.set)
        sb.pack(side='right', fill='y')
        self._strategy_tree.pack(side='left', fill='both', expand=True)
        btns = tk.Frame(win, bg=BG)
        btns.pack(fill='x', padx=self.px(12), pady=(0, self.px(10)))
        self._make_button(btns, '新增策略', self._open_add_strategy_dialog, 'primary').pack(side='left')
        self._make_button(btns, '启用/停用', self._strategy_toggle, 'secondary').pack(side='left', padx=(self.px(8), 0))
        self._make_button(btns, '删除策略', self._strategy_delete, 'danger').pack(side='left', padx=(self.px(8), 0))
        self._make_button(btns, '刷新', self._refresh_strategy_window, 'secondary').pack(side='left', padx=(self.px(8), 0))
        self._make_button(btns, '关闭', win.destroy, 'secondary').pack(side='right')
        self._refresh_strategy_window()
    def _refresh_strategy_window(self) -> None:
        tree = self._strategy_tree
        if not self._win_alive(self._strategy_win) or tree is None:
            return
        try:
            tree.delete(*tree.get_children())
        except tk.TclError:
            return
        try:
            items = self.engine.strategies.all()
        except Exception:
            items = []
        for s in items:
            act = describe_action(s.get('action') or {})
            state = '启用' if s.get('enabled') else '停用'
            if s.get('locked'):
                state += '（锁定）'
            try:
                tree.insert('', 'end', iid=s['id'], values=(s['id'], s.get('name', ''), act, state, s.get('source', ''), s.get('last_applied') or '—'))
            except tk.TclError:
                pass
    def _strategy_selected(self) -> dict | None:
        tree = self._strategy_tree
        if not self._win_alive(self._strategy_win) or tree is None:
            return None
        sel = tree.selection()
        if not sel:
            return None
        return self.engine.strategies.get(sel[0])
    def _strategy_toggle(self) -> None:
        s = self._strategy_selected()
        if not s:
            messagebox.showinfo('优化策略管理', '请先选中一条策略', parent=self._strategy_win)
            return
        if s.get('locked'):
            messagebox.showinfo('优化策略管理', '这是内置核心策略（锁定），不能停用或删除。', parent=self._strategy_win)
            return
        want = not bool(s.get('enabled'))
        result = self._apply_strategy_ops(update=[{'id': s['id'], 'enabled': want}], source='手动', problem=f"{'启用' if want else '停用'}优化策略：{s.get('name', s['id'])}", cause='用户在「优化策略管理」中调整策略', strategy=f"策略「{s.get('name', '')}」已{'启用' if want else '停用'}", status='已完成')
        self._refresh_strategy_window()
        if result.get('need_restart'):
            self._confirm_restart_from_strategy(self._strategy_win)
    def _strategy_delete(self) -> None:
        s = self._strategy_selected()
        if not s:
            messagebox.showinfo('优化策略管理', '请先选中一条策略', parent=self._strategy_win)
            return
        if s.get('locked'):
            messagebox.showinfo('优化策略管理', '这是内置核心策略（锁定），不能删除。', parent=self._strategy_win)
            return
        if not messagebox.askyesno('删除策略', f"确定删除优化策略「{s.get('name', s['id'])}」吗？\n策略 ID：{s['id']}\n\n删除后该策略不再参与实时优化。", parent=self._strategy_win):
            return
        self._apply_strategy_ops(remove=[s['id']], source='手动', problem=f"删除优化策略：{s.get('name', s['id'])}", cause='用户在「优化策略管理」中删除策略', strategy=f"策略「{s.get('name', '')}」已删除，不再参与实时优化", status='已完成')
        self._refresh_strategy_window()
    def _open_add_strategy_dialog(self) -> None:
        parent = self._strategy_win if self._win_alive(self._strategy_win) else self.root
        win = tk.Toplevel(self.root)
        win.title('新增优化策略')
        win.configure(bg=BG)
        try:
            win.transient(parent)
        except tk.TclError:
            pass
        self._center_toplevel(win, 600, 440)
        card = tk.Frame(win, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill='x', padx=self.px(12), pady=(self.px(12), self.px(8)))
        card.grid_columnconfigure(1, weight=1)
        name_var = tk.StringVar(value='')
        desc_var = tk.StringVar(value='')
        type_var = tk.StringVar(value='watch_site')
        params_var = tk.StringVar(value='{"domain": "www.example.com"}')
        enabled_var = tk.BooleanVar(value=True)
        tk.Label(card, text='策略名称', font=(FONT, 9), bg=CARD, fg=TEXT).grid(row=0, column=0, sticky='w', padx=(self.px(12), self.px(8)), pady=(self.px(10), self.px(4)))
        tk.Entry(card, textvariable=name_var, font=(FONT, 9)).grid(row=0, column=1, sticky='we', padx=(0, self.px(12)), pady=(self.px(10), self.px(4)))
        tk.Label(card, text='说明（可选）', font=(FONT, 9), bg=CARD, fg=TEXT).grid(row=1, column=0, sticky='w', padx=(self.px(12), self.px(8)))
        tk.Entry(card, textvariable=desc_var, font=(FONT, 9)).grid(row=1, column=1, sticky='we', padx=(0, self.px(12)), pady=self.px(4))
        tk.Label(card, text='动作类型', font=(FONT, 9), bg=CARD, fg=TEXT).grid(row=2, column=0, sticky='w', padx=(self.px(12), self.px(8)))
        type_box = ttk.Combobox(card, textvariable=type_var, values=list(ACTION_TYPES.keys()), state='readonly', font=(FONT, 9))
        type_box.grid(row=2, column=1, sticky='we', padx=(0, self.px(12)), pady=self.px(4))
        hint = tk.Label(card, text='', font=(FONT, 8), bg=CARD, fg=MUTED, justify='left', anchor='w')
        hint.grid(row=3, column=0, columnspan=2, sticky='we', padx=self.px(12), pady=(0, self.px(4)))
        self._autowrap(hint)
        tk.Label(card, text='参数（JSON）', font=(FONT, 9), bg=CARD, fg=TEXT).grid(row=4, column=0, sticky='w', padx=(self.px(12), self.px(8)))
        tk.Entry(card, textvariable=params_var, font=(FONT, 9)).grid(row=4, column=1, sticky='we', padx=(0, self.px(12)), pady=self.px(4))
        tk.Checkbutton(card, text='添加后立即启用', variable=enabled_var, font=(FONT, 9), bg=CARD, fg=TEXT, activebackground=CARD, activeforeground=TEXT, selectcolor=CARD, highlightthickness=0, bd=0).grid(row=5, column=0, columnspan=2, sticky='w', padx=self.px(12), pady=(self.px(4), self.px(10)))
        def _on_type(_e=None):
            info = ACTION_TYPES.get(type_var.get()) or {}
            params_txt = '；'.join(f'{k}：{v}' for k, v in (info.get('params') or {}).items()) or '无参数（{}）'
            hint.configure(text=f"{info.get('label', '')} —— {params_txt}")
        type_box.bind('<<ComboboxSelected>>', _on_type)
        _on_type()
        def _do_add():
            try:
                params = json.loads(params_var.get().strip() or '{}')
            except Exception as exc:
                messagebox.showwarning('参数格式错误', f'参数必须是 JSON 对象，例如 {{"domain": "www.example.com"}}\n\n{exc}', parent=win)
                return
            if not isinstance(params, dict):
                messagebox.showwarning('参数格式错误', '参数必须是 JSON 对象（例如 {"domain": "www.example.com"}）', parent=win)
                return
            payload = {'name': name_var.get().strip(), 'description': desc_var.get().strip(), 'action': {'type': type_var.get(), 'params': params}, 'enabled': bool(enabled_var.get())}
            try:
                item = normalize_strategy(payload, source='手动', existing_ids={s['id'] for s in self.engine.strategies.all()})
            except ValueError as exc:
                messagebox.showwarning('策略无效', str(exc), parent=win)
                return
            result = self._apply_strategy_ops(add=[item], source='手动', problem=f"新增优化策略：{item['name']}", cause='用户在「优化策略管理」中手动新增策略', strategy=f"策略「{item['name']}」（{describe_action(item['action'])}）", status='已添加并生效' if item.get('enabled') else '已添加（未启用）')
            win.destroy()
            self._refresh_strategy_window()
            if result.get('need_restart'):
                self._confirm_restart_from_strategy(self._strategy_win)
        btns = tk.Frame(win, bg=BG)
        btns.pack(fill='x', padx=self.px(12), pady=(0, self.px(10)))
        self._make_button(btns, '添加策略', _do_add, 'primary').pack(side='left')
        self._make_button(btns, '取消', win.destroy, 'secondary').pack(side='right')
    def open_optlog(self) -> None:
        try:
            p = self.engine.optlog.path
            os.startfile(str(p if p.exists() else self.log_dir))
        except Exception as exc:
            messagebox.showwarning('打开失败', f'无法打开网络优化日志：{exc}', parent=self.root)
    def open_log(self) -> None:
        try:
            if self.engine.log_path.exists():
                os.startfile(str(self.engine.log_path))
            else:
                os.startfile(str(self.log_dir))
        except Exception as exc:
            messagebox.showwarning('打开失败', f'无法打开日志：{exc}', parent=self.root)
    def open_folder(self) -> None:
        try:
            os.startfile(str(self.log_dir))
        except Exception as exc:
            messagebox.showwarning('打开失败', f'无法打开文件夹：{exc}', parent=self.root)
    def _do_elevate(self) -> None:
        if self._closing:
            return
        else:
            if not messagebox.askokcancel('以管理员身份重启', '将关闭当前窗口并以管理员身份重新启动本工具。\n点击“确定”后，Windows 会弹出“用户账户控制”窗口，请选择“是”。', parent=self.root):
                return
            else:
                self.relaunch_admin = True
                self.on_close()
    def _init_tray(self) -> None:
        if not self.use_tray:
            return
        else:
            try:
                from netguard_tray import TrayIcon
                self.root.update_idletasks()
                menu = [(1, '打开主窗口'), (2, '立即全面检测'), (3, '重启 Chrome 使其生效'), None, (10, '退出并恢复默认设置')]
                self._tray = TrayIcon(self.root, self._icon_path, f'{APP_NAME} · 正在启动…', menu, self._on_tray_command)
            except Exception:
                self._tray = None
    def _sync_tray_tip(self, pill: str) -> None:
        if self._tray is None:
            return
        else:
            tip = f'{APP_NAME} · {pill}'
            if tip == self._tray_tip:
                return
            else:
                self._tray_tip = tip
                try:
                    self._tray.set_tip(tip)
                except Exception:
                    return None
    def _on_tray_command(self, cmd: int) -> None:
        if self._closing:
            return
        else:
            if cmd in (0, 1):
                self._restore_from_tray()
            else:
                if cmd == 2:
                    self._restore_from_tray()
                    self._on_diag_click()
                else:
                    if cmd == 3:
                        self._restore_from_tray()
                        self._on_restart_chrome()
                    else:
                        if cmd == 10:
                            self._tray_quit()
    def _restore_from_tray(self) -> None:
        if self._closing:
            return
        else:
            try:
                self.root.deiconify()
                self.root.state('normal')
                self.root.lift()
                self.root.focus_force()
            except tk.TclError:
                return None
    def _on_window_close(self) -> None:
        """点窗口右上角 ✕：有托盘就收起到托盘继续守护，避免误关导致优化失效。"""
        if self._closing:
            return
        else:
            if self._tray is not None and getattr(self._tray, 'visible', False):
                try:
                    self.root.withdraw()
                except tk.TclError:
                    pass
                if not self._tray_hint_shown:
                    self._tray_hint_shown = True
                    try:
                        self._tray.balloon(APP_NAME, '窗口已收起到系统托盘，守护继续运行。\n退出并恢复默认设置：右键托盘图标 → “退出并恢复默认设置”。')
                    except Exception:
                        return None
            else:
                if messagebox.askyesno('退出网络动态优化工具', '关闭窗口将停止守护，并把 Chrome 的安全 DNS 设置恢复为默认。\n\n确定退出吗？', parent=self.root):
                    self.on_close()
    def _tray_quit(self) -> None:
        if self._closing:
            return
        else:
            self._restore_from_tray()
            if not messagebox.askyesno('退出并恢复默认设置', '退出后会停止守护，并把 Chrome 的安全 DNS 设置恢复为默认（Chrome 回到系统 DNS）。\n\n确定退出吗？', parent=self.root):
                return
            else:
                self.on_close()
    def _on_restart_chrome(self) -> None:
        if self._closing or self._restarting:
            return None
        else:
            if not self.engine.admin:
                messagebox.showwarning(APP_NAME, '需要管理员权限才能重启 Chrome 使设置生效。请先点“以管理员身份重启”。', parent=self.root)
                return
            else:
                if not messagebox.askyesno('重启 Chrome 使其生效', '将关闭当前所有 Chrome 窗口并重新打开，让新的安全 DNS 设置立即生效。\n\n已打开的标签页通常会自动恢复；若没有恢复，重新打开 Chrome 后按 Ctrl+Shift+T 可恢复。\n\n确定继续吗？', parent=self.root):
                    return
                else:
                    self._begin_restart_chrome()
    def _begin_restart_chrome(self) -> None:
        if self._closing or self._restarting:
            return None
        if not self.engine.admin:
            messagebox.showwarning(APP_NAME, '需要管理员权限才能重启 Chrome 使设置生效。请先点“以管理员身份重启”。', parent=self.root)
            return None
        self._restarting = True
        try:
            if self._snap is not None:
                self._apply_snapshot(self._snap)
            self.btn_chrome.configure(state='disabled', text='正在重启 Chrome…')
        except tk.TclError:
            pass
        threading.Thread(target=self._do_restart_chrome, name='restart-chrome', daemon=True).start()
    def _do_restart_chrome(self) -> None:
        detail, level = ('', 'good')
        taskkill = os.path.join(os.environ.get('SystemRoot', 'C:\\Windows'), 'System32', 'taskkill.exe')
        if not os.path.exists(taskkill):
            taskkill = 'taskkill'
        try:
            if chrome_running():
                subprocess.run([taskkill, '/IM', 'chrome.exe'], capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=8)
                deadline = time.time() + 5.0
                while time.time() < deadline and chrome_running():
                        time.sleep(0.4)
                if chrome_running():
                    subprocess.run([taskkill, '/F', '/IM', 'chrome.exe'], capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=8)
                    time.sleep(1.0)
            exe = find_chrome_exe()
            if exe and os.path.exists(exe):
                os.startfile(exe)
                detail = 'Chrome 已重新打开：新的安全 DNS 设置已生效，请再试一次打开 www.x.com'
                level = 'good'
            else:
                detail = '已关闭 Chrome，但未找到 chrome.exe，请手动重新打开 Chrome'
                level = 'warn'
        except Exception as exc:
            detail = f'重启 Chrome 失败：{type(exc).__name__}: {exc}；请手动完全退出 Chrome 后重新打开'
            level = 'warn'
        try:
            self.engine.user_event('操作', detail, level)
        except Exception:
            pass
        try:
            self.ui_queue.put(('restart_done', detail, level))
        except Exception:
            return
    def _on_restart_done(self, detail: str, level: str) -> None:
        if self._closing:
            return
        else:
            try:
                if self._snap is not None:
                    self._apply_snapshot(self._snap)
            except Exception:
                pass
            try:
                if level == 'warn':
                    messagebox.showwarning('重启 Chrome', detail, parent=self.root)
                else:
                    messagebox.showinfo('重启 Chrome', detail, parent=self.root)
            except tk.TclError:
                return None
    def on_close(self) -> None:
        if self._closing:
            return
        else:
            self._closing = True
            try:
                self._set_label(self.lbl_footer, '正在停止守护并恢复默认设置，请稍候…')
                self.root.update_idletasks()
            except Exception:
                pass
            try:
                self.engine.stop(restore_on_exit=True)
            except Exception:
                pass
            try:
                if self._tray is not None:
                    self._tray.remove()
            except Exception:
                pass
            self._tray = None
            self._destroyed = True
            try:
                self.root.destroy()
            except Exception:
                return None