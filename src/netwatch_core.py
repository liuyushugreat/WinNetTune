# Decompiled with PyLingual (https://pylingual.io)
# Internal filename: 'netwatch_core.py'
# Bytecode version: 3.12.0rc2 (3531)
# Source timestamp: 1970-01-01 00:00:00 UTC (0)

"""上网监听工具核心模块（Windows，普通权限，无第三方抓包驱动）。\n\n只采集元数据：TCP/UDP 端点与进程、关键站点 DNS/TCP/TLS 探测结果、\n网卡/DNS/路由/系统代理/代理与 VPN 相关进程/hosts 的变化。\n不读取、不解密、不保存任何 HTTPS 内容或账号密码。\n"""
from __future__ import annotations
import ctypes
import os
import queue
import re
import shutil
import socket
import ssl
import struct
import threading
import time
import traceback
import uuid
from collections import Counter, OrderedDict, deque
from ctypes import wintypes
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
import psutil
try:
    import winreg
except ImportError:
    winreg = None
APP_NAME = '上网监听工具'
APP_VERSION = '1.0.0'
LOG_FOLDER_NAME = '上网监听日志'
LOG_FILENAME = '网络监听日志.md'
HISTORY_FOLDER = '历史日志'
CONN_POLL_SEC = 1.0
ENV_POLL_SEC = 4.0
PROBE_INTERVAL_SEC = 30.0
FLUSH_INTERVAL_SEC = 2.0
STATUS_INTERVAL_SEC = 0.5
FAILURE_REMINDER_SEC = 300.0
DETAIL_LIMIT = 1500
ANOMALY_LIMIT = 250
TIMELINE_LIMIT = 200
PROBE_HISTORY_LIMIT = 1000
UI_EVENT_LIMIT = 300
CONN_DEDUP_SEC = 120.0
PROBE_CONNECT_TIMEOUT = 3.0
PROBE_TLS_TIMEOUT = 3.5
PROBE_DNS_TIMEOUT = 8.0
PROBE_ATTEMPT_GRACE = 1.5
MAX_IPS_PER_FAMILY = 3
LOOPBACK_NAMES = {'::1', 'localhost', '127.0.0.1'}
PROBE_SITES = [{'label': 'X（推特）', 'domain': 'x.com'}, {'label': 'ChatGPT', 'domain': 'chatgpt.com'}, {'label': 'OpenAI 登录', 'domain': 'auth.openai.com'}, {'label': 'OpenAI API', 'domain': 'api.openai.com'}, {'label': 'Google', 'domain': 'www.google.com'}, {'label': 'YouTube', 'domain': 'www.youtube.com'}, {'label': 'GitHub', 'domain': 'github.com'}]
SITE_BY_DOMAIN = {s['domain']: s for s in PROBE_SITES}
SITE_ORDER = [s['domain'] for s in PROBE_SITES]
PROXY_PROC_RE = re.compile('(clash|mihomo|v2ray|xray|sing-?box|shadowsocks|ss-local|ssr-|trojan|wireguard|openvpn|tailscale|zerotier|warp|cloudflare|quickq|hiddify|nekoray|nekobox|qv2ray|flclash|clash.?verge|verge.?clash|v2rayn|tun2socks|gost|naive|hysteria|tuic|anyconnect|forticlient|globalprotect|nordvpn|expressvpn|surfshark|protonvpn|windscribe|mullvad|outline|psiphon|lantern|privoxy|proxifier|netch|sstap|shadowrocket|letsvpn|astrill|surfboard|vpn|proxy|(?<![a-z0-9])tor\\.exe)', re.IGNORECASE)
PROXY_PORTS = {10880, 10881, 9090, 9091, 6152, 6153, 5001, 8080, 8081, 8082, 8085, 7070, 2080, 2081, 2082, 2083, 4000, 2086, 2087, 9000, 8234, 2096, 8118, 10808, 10809, 10810, 1080, 1081, 3128, 1086, 1087, 1088, 8888, 8889, 20808, 20170, 20171, 20172, 7890, 7891, 7892, 7893, 7894, 7895, 4444, 10080}
VIRTUAL_ADAPTER_RE = re.compile('(virtual|vmware|virtualbox|hyper-v|vethernet|wintun|wireguard|tailscale|zerotier|openvpn|tap-windows|tap adapter|tunnel|vpn|clash|mihomo|sing-?box|quickq|proxy|teredo|isatap|pseudo|loopback|bluetooth|wan miniport|npcap|loopback)', re.IGNORECASE)
LOCAL_NOISE_PIDS = {0, 4}
CTX_TIMEOUT_CODES = {10060, 1460}
ERROR_TEXT = {10013: '访问被拒绝', 10014: '地址无效', 10038: '非套接字操作', 10048: '地址已被占用', 10049: '地址不可用', 10050: '网络已断开', 10051: '网络不可达', 10052: '网络连接丢失', 10053: '连接中止', 10054: '连接被重置', 10055: '缓冲区不足', 10056: '已连接', 10057: '套接字未连接', 10058: '套接字已关闭', 10060: '连接超时', 10061: '连接被拒绝', 10064: '主机已关闭', 10065: '主机不可达'}
DNS_ERROR_TEXT = {1460: '查询超时', 9002: 'DNS 服务器故障（SERVFAIL）', 9003: '域名不存在（NXDOMAIN）', 9005: 'DNS 服务器拒绝请求（REFUSED）', 9006: 'DNS 名称不存在', 9007: 'DNS 记录不存在', 9501: '无记录（NODATA）', 9502: 'DNS 记录已存在', 9560: '没有可用的 DNS 服务器'}
DNS_NO_RECORD_CODES = {9501}
def now_ts() -> float:
    return time.time()
def fmt_dt(ts: float | None=None) -> str:
    return datetime.fromtimestamp(now_ts() if ts is None else ts).strftime('%Y-%m-%d %H:%M:%S')
def fmt_clock(ts: float | None=None) -> str:
    return datetime.fromtimestamp(now_ts() if ts is None else ts).strftime('%H:%M:%S')
def fmt_hms(seconds: float) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f'{h:02d}:{m:02d}:{s:02d}'
def fmt_duration_cn(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f'{seconds} 秒'
    else:
        if seconds < 3600:
            return f'{seconds // 60} 分 {seconds % 60} 秒'
        else:
            return f'{seconds // 3600} 小时 {seconds % 3600 // 60} 分'
def local_tz_text() -> str:
    off = datetime.now().astimezone().utcoffset()
    if off is None:
        return '本地时间'
    else:
        total = int(off.total_seconds())
        sign = '+' if total >= 0 else '-'
        total = abs(total)
        return f'UTC{sign}{total // 3600:02d}:{total % 3600 // 60:02d}'
def md_cell(value, limit: int=320) -> str:
    """转义 Markdown 表格单元内容。"""
    if value is None:
        s = ''
    else:
        if isinstance(value, (list, tuple, set)):
            s = '、'.join((str(x) for x in value))
        else:
            s = str(value)
    s = s.replace('\r\n', ' ').replace('\r', ' ').replace('\n', '')
    s = ''.join((ch for ch in s if ch >= ' ' or ch == '\t'))
    s = s.replace('|', '\\|')
    if limit and len(s) > limit:
            s = s[:max(0, limit - 1)] + '…'
    return s
def sanitize_proxy_value(value) -> str:
    """隐藏代理地址里可能出现的账号密码 / PAC 查询参数。"""
    if value is None:
        return ''
    else:
        s = str(value).strip()
        if not s:
            return ''
        else:
            s = re.sub('(?i)([a-z][a-z0-9+.-]*://)[^/@\\s]+@', '\\1***@', s)
            if s.lower().startswith(('http://', 'https://')):
                m = re.match('(?i)^(https?://[^/?#\\s]+)([^?#\\s]*)([?#].*)?$', s)
                if m:
                    tail = '?<已隐藏>' if m.group(3) else ''
                    s = m.group(1) + m.group(2) + tail
            return s
def ip_is_loopback(ip: str) -> bool:
    if not ip:
        return False
    else:
        return ip.startswith('127.') or ip == '::1' or ip.lower() == 'localhost'
def _proc_base(name: str) -> str:
    return re.sub('\\s*（.*?）\\s*$', '', name or '').strip()
def fmt_endpoint(ip: str, port: int) -> str:
    if ':' in ip and (not ip.startswith('[')):
        return f'[{ip}]:{port}'
    else:
        return f'{ip}:{port}'
def site_label(domain: str) -> str:
    s = SITE_BY_DOMAIN.get(domain)
    if s:
        return s['label']
    else:
        return domain
def get_desktop_dir() -> Path:
    """优先用 Windows 已知文件夹取桌面（兼容 OneDrive 重定向）。"""
    try:
        class GUID(ctypes.Structure):
            _fields_ = [
                ('Data1', wintypes.DWORD),
                ('Data2', wintypes.WORD),
                ('Data3', wintypes.WORD),
                ('Data4', ctypes.c_ubyte * 8),
            ]
        shell32 = ctypes.WinDLL('shell32', use_last_error=True)
        ole32 = ctypes.WinDLL('ole32', use_last_error=True)
        guid = GUID.from_buffer_copy(uuid.UUID('B4BFCC3A-DB2C-424C-B029-7FE99A87C641').bytes_le)
        ptr = ctypes.c_wchar_p()
        shell32.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE, ctypes.POINTER(ctypes.c_wchar_p)]
        shell32.SHGetKnownFolderPath.restype = ctypes.c_long
        rc = shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(ptr))
        if rc == 0 and ptr.value:
            path = Path(ptr.value)
            ole32.CoTaskMemFree(ctypes.cast(ptr, ctypes.c_void_p))
            if path.is_dir():
                return path
    except Exception:
        pass
    return Path(os.environ.get('USERPROFILE') or str(Path.home())) / 'Desktop'
def default_log_dir() -> Path:
    return get_desktop_dir() / LOG_FOLDER_NAME
def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False
iphlpapi = ctypes.WinDLL('iphlpapi', use_last_error=True)
class _SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [('lpSockaddr', ctypes.c_void_p), ('iSockaddrLength', ctypes.c_int)]
class _IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    pass
_IP_ADAPTER_UNICAST_ADDRESS._fields_ = [('Length', wintypes.ULONG), ('Flags', wintypes.DWORD), ('Next', ctypes.POINTER(_IP_ADAPTER_UNICAST_ADDRESS)), ('Address', _SOCKET_ADDRESS)]
class _IP_ADAPTER_DNS_SERVER_ADDRESS(ctypes.Structure):
    pass
_IP_ADAPTER_DNS_SERVER_ADDRESS._fields_ = [('Length', wintypes.ULONG), ('Reserved', wintypes.DWORD), ('Next', ctypes.POINTER(_IP_ADAPTER_DNS_SERVER_ADDRESS)), ('Address', _SOCKET_ADDRESS)]
class _IP_ADAPTER_ADDRESSES(ctypes.Structure):
    pass
_IP_ADAPTER_ADDRESSES._fields_ = [('Length', wintypes.ULONG), ('IfIndex', wintypes.DWORD), ('Next', ctypes.POINTER(_IP_ADAPTER_ADDRESSES)), ('AdapterName', ctypes.c_char_p), ('FirstUnicastAddress', ctypes.POINTER(_IP_ADAPTER_UNICAST_ADDRESS)), ('FirstAnycastAddress', ctypes.c_void_p), ('FirstMulticastAddress', ctypes.c_void_p), ('FirstDnsServerAddress', ctypes.POINTER(_IP_ADAPTER_DNS_SERVER_ADDRESS)), ('DnsSuffix', wintypes.LPWSTR), ('Description', wintypes.LPWSTR), ('FriendlyName', wintypes.LPWSTR), ('PhysicalAddress', ctypes.c_ubyte * 8), ('PhysicalAddressLength', wintypes.ULONG), ('Flags', wintypes.ULONG), ('Mtu', wintypes.ULONG), ('IfType', wintypes.ULONG), ('OperStatus', ctypes.c_int)]
iphlpapi.GetAdaptersAddresses.argtypes = [wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG)]
iphlpapi.GetAdaptersAddresses.restype = wintypes.ULONG
class _MIB_IPFORWARDROW(ctypes.Structure):
    _fields_ = [(n, wintypes.DWORD) for n in ['dwForwardDest', 'dwForwardMask', 'dwForwardPolicy', 'dwForwardNextHop', 'dwForwardIfIndex', 'dwForwardType', 'dwForwardProto', 'dwForwardAge', 'dwForwardNextHopAS', 'dwForwardMetric1', 'dwForwardMetric2', 'dwForwardMetric3', 'dwForwardMetric4', 'dwForwardMetric5']]
iphlpapi.GetIpForwardTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL]
iphlpapi.GetIpForwardTable.restype = wintypes.DWORD
def _sockaddr_to_ip(ptr, length: int) -> str:
    if not ptr or length <= 0:
        return ''
    else:
        raw = ctypes.string_at(ptr, min(length, 32))
        if len(raw) < 2:
            return ''
        else:
            fam = struct.unpack_from('<H', raw, 0)[0]
            if fam == socket.AF_INET and len(raw) >= 8:
                return socket.inet_ntop(socket.AF_INET, raw[4:8])
            else:
                if fam == socket.AF_INET6 and len(raw) >= 24:
                    return socket.inet_ntop(socket.AF_INET6, raw[8:24])
                else:
                    return ''
def _clean_ipv6(ip: str) -> bool:
    low = ip.lower()
    if not ip or low in ('::', '::1'):
        return False
    else:
        if low.startswith('fe80:'):
            return False
        else:
            if low.startswith('fec0:0:0:ffff:'):
                return False
            else:
                return True
def get_adapters() -> list[dict]:
    """读取网卡、地址与 DNS 服务器；失败时退回 psutil 的最小信息。"""
    flags = 134
    size = wintypes.ULONG(32768)
    buf = None
    rc = 1
    for _ in range(4):
        buf = ctypes.create_string_buffer(size.value)
        rc = iphlpapi.GetAdaptersAddresses(socket.AF_UNSPEC, flags, None, buf, ctypes.byref(size))
        if rc == 0:
            break
        else:
            if rc != 111:
                break
    adapters = []
    if rc == 0 and buf is not None:
            try:
                ptr = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES))
                while ptr:
                    a = ptr.contents
                    v4, v6, dns = ([], [], [])
                    u = a.FirstUnicastAddress
                    guard = 0
                    while u and guard < 64:
                            guard += 1
                            ip = _sockaddr_to_ip(u.contents.Address.lpSockaddr, u.contents.Address.iSockaddrLength)
                            if ip and ':' not in ip and (not ip.startswith('127.')) and (ip not in v4):
                                v4.append(ip)
                            else:
                                if ip and ':' in ip and _clean_ipv6(ip) and (ip not in v6) and (not ip.startswith('169.254.')):
                                                    v6.append(ip)
                            u = u.contents.Next
                    d = a.FirstDnsServerAddress
                    guard = 0
                    while d and guard < 32:
                            guard += 1
                            ip = _sockaddr_to_ip(d.contents.Address.lpSockaddr, d.contents.Address.iSockaddrLength)
                            if ip and 'fec0:0:0:ffff:' not in ip.lower() and (ip not in dns):
                                        dns.append(ip)
                            d = d.contents.Next
                    mac = ''
                    try:
                        n = min(int(a.PhysicalAddressLength), 8)
                        if n:
                            mac = ':'.join((f'{a.PhysicalAddress[i]:02X}' for i in range(n)))
                    except Exception:
                        pass
                    adapters.append({'index': int(a.IfIndex), 'name': (a.FriendlyName or f'网卡 {a.IfIndex}').strip(), 'desc': (a.Description or '').strip(), 'if_type': int(a.IfType), 'oper_status': int(a.OperStatus), 'up': int(a.OperStatus) == 1, 'v4': v4, 'v6': v6, 'dns': dns, 'mac': mac, 'mtu': int(a.Mtu)})
                    ptr = a.Next
            except Exception:
                adapters = []
    if not adapters:
        adapters = _fallback_adapters()
    adapters.sort(key=lambda x: (x['index'], x['name']))
    return adapters
def _fallback_adapters() -> list[dict]:
    out = []
    try:
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        for i, (name, pairs) in enumerate(addrs.items(), start=1):
            v4, v6 = ([], [])
            for p in pairs:
                if p.family == socket.AF_INET and p.address and (not p.address.startswith('127.')):
                    v4.append(p.address)
                else:
                    if p.family == socket.AF_INET6 and p.address and _clean_ipv6(p.address):
                                v6.append(p.address.split('%')[0])
            st = stats.get(name)
            out.append({'index': i, 'name': name, 'desc': '', 'if_type': 0, 'oper_status': 1 if st and st.isup else 2, 'up': bool(st and st.isup), 'v4': v4, 'v6': v6, 'dns': [], 'mac': '', 'mtu': getattr(st, 'mtu', 0) if st else 0})
    except Exception:
        pass
    return out
def is_virtual_adapter(name: str, desc: str) -> bool:
    return bool(VIRTUAL_ADAPTER_RE.search(f'{name} {desc}'))
def _ip_to_int(ip: str) -> int:
    return struct.unpack('<I', socket.inet_aton(ip))[0]
def _mask_to_prefix(mask: str) -> int:
    try:
        return bin(_ip_to_int(mask)).count('1')
    except Exception:
        return 0
def get_effective_routes(adapters: list[dict]) -> tuple[list[dict], list[dict]]:
    """返回 (全部分流/默认路由, 默认路由候选)。只读 IPv4，足够观察 VPN 抢占默认路由。"""
    size = wintypes.ULONG(0)
    iphlpapi.GetIpForwardTable(None, ctypes.byref(size), False)
    if size.value <= 0:
        return ([], [])
    buf = ctypes.create_string_buffer(size.value)
    rc = iphlpapi.GetIpForwardTable(buf, ctypes.byref(size), False)
    if rc != 0:
        return ([], [])
    row_size = ctypes.sizeof(_MIB_IPFORWARDROW)
    raw = buf.raw
    if len(raw) < 4:
        return ([], [])
    count = struct.unpack_from('<I', raw, 0)[0]
    if count > 4096:
        count = 4096
    by_index = {a['index']: a for a in adapters}
    routes = []
    for i in range(count):
        off = 4 + i * row_size
        if off + row_size > len(raw):
            break
        r = _MIB_IPFORWARDROW.from_buffer_copy(raw, off)
        try:
            dest = socket.inet_ntoa(struct.pack('<I', r.dwForwardDest))
            mask = socket.inet_ntoa(struct.pack('<I', r.dwForwardMask))
            via = socket.inet_ntoa(struct.pack('<I', r.dwForwardNextHop))
        except Exception:
            continue
        plen = _mask_to_prefix(mask)
        if_index = int(r.dwForwardIfIndex)
        if not if_index:
            continue
        first_octet = int(dest.split('.')[0])
        if dest.startswith('127.') or 224 <= first_octet <= 239 or dest == '255.255.255.255':
            continue
        if dest.startswith('169.254.') or dest == '0.0.0.0' and mask == '255.255.255.255':
            continue
        a = by_index.get(if_index)
        if_name = a['name'] if a else f'接口 {if_index}'
        desc = a['desc'] if a else ''
        virtual = is_virtual_adapter(if_name, desc) if a else False
        is_defaultish = plen == 0 or (mask == '128.0.0.0' and dest in ('0.0.0.0', '128.0.0.0'))
        vpn_like = virtual and (not re.search('vethernet|hyper-v', f'{if_name} {desc}', re.IGNORECASE))
        if not is_defaultish and (not vpn_like):
            continue
        if plen >= 31 and dest.endswith('.255'):
            continue
        routes.append({
            'prefix': f'{dest}/{plen}',
            'dest': dest,
            'mask': mask,
            'plen': plen,
            'via': via,
            'if_index': if_index,
            'if_name': if_name,
            'if_desc': desc,
            'virtual': virtual,
            'metric': int(r.dwForwardMetric1),
            'type': int(r.dwForwardType),
        })
    seen = set()
    uniq = []
    for r in routes:
        key = (r['prefix'], r['via'], r['if_index'], r['metric'])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(r)
    routes = uniq
    defaults = [r for r in routes if r['plen'] == 0 or (r['mask'] == '128.0.0.0' and r['dest'] in ['0.0.0.0', '128.0.0.0'])]
    defaults.sort(key=lambda r: (r['metric'], r['prefix'], r['if_index']))
    routes.sort(key=lambda r: (r['plen'], r['metric'], r['prefix'], r['if_index']))
    return (routes, defaults)
def describe_route(r: dict) -> str:
    via = r['via'] if r['via'] != '0.0.0.0' else '0.0.0.0（on-link）'
    return f"{r['prefix']} → {via}（{r['if_name']}，跃点 {r['metric']}）"
def default_route_brief(r: dict | None) -> str:
    if not r:
        return '无'
    else:
        via = r['via'] if r['via'] != '0.0.0.0' else 'on-link'
        return f"{r['prefix']} → {via}（{r['if_name']}，跃点 {r['metric']}）"
PROXY_REG_PATH = 'Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
def _reg_value(root, subkey: str, name: str, default=None):
    if winreg is None:
        return default
    try:
        with winreg.OpenKey(root, subkey) as k:
            val, _typ = winreg.QueryValueEx(k, name)
            return val
    except OSError:
        return default
def get_wininet_proxy() -> dict:
    enable_raw = _reg_value(winreg.HKEY_CURRENT_USER, PROXY_REG_PATH, 'ProxyEnable', 0) if winreg else 0
    try:
        enabled = bool(int(enable_raw))
    except Exception:
        enabled = bool(enable_raw)
    return {'enabled': enabled, 'server': sanitize_proxy_value(_reg_value(winreg.HKEY_CURRENT_USER, PROXY_REG_PATH, 'ProxyServer', '') or ''), 'override': str(_reg_value(winreg.HKEY_CURRENT_USER, PROXY_REG_PATH, 'ProxyOverride', '') or ''), 'pac': sanitize_proxy_value(_reg_value(winreg.HKEY_CURRENT_USER, PROXY_REG_PATH, 'AutoConfigURL', '') or ''), 'auto_detect': bool(_reg_value(winreg.HKEY_CURRENT_USER, PROXY_REG_PATH, 'AutoDetect', 0) or 0)}
def proxy_brief(p: dict) -> str:
    parts = []
    server = sanitize_proxy_value(p.get('server', '')) if p.get('server') else ''
    pac = sanitize_proxy_value(p.get('pac', '')) if p.get('pac') else ''
    if p.get('enabled') and server:
        parts.append(f'已启用（{server}）')
    else:
        if p.get('enabled'):
            parts.append('已开启但未填写代理服务器')
        else:
            parts.append('未启用（浏览器直连）')
            if server:
                parts.append(f'保留的代理服务器：{server}')
    if pac:
        parts.append(f'PAC 自动配置：{pac}')
    if p.get('auto_detect'):
        parts.append('已开启“自动检测设置”')
    return '；'.join(parts)
def proxy_risk(p: dict) -> bool:
    return bool(p.get('enabled') or p.get('pac'))
def get_env_proxies() -> dict:
    keys = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy']
    out = {}
    seen_lower = set()
    for k in keys:
        v = os.environ.get(k)
        if not v:
            continue
        else:
            vl = k.lower()
            if vl in seen_lower:
                continue
            else:
                seen_lower.add(vl)
                if 'no_proxy' in vl:
                    out[k] = v.strip()[:240]
                else:
                    out[k] = sanitize_proxy_value(v)
    return out
def get_hosts_lines() -> list[str]:
    root = os.environ.get('SystemRoot', 'C:\\Windows')
    path = Path(root) / 'System32' / 'drivers' / 'etc' / 'hosts'
    lines = []
    try:
        with open(path, 'r', encoding='utf-8-sig', errors='ignore') as f:
            for raw in f:
                line = raw.split('#', 1)[0].strip()
                if line:
                    lines.append(' '.join(line.split()))
                if len(lines) >= 80:
                    break
        return lines
    except OSError:
        return []
def get_proxy_processes() -> list[dict]:
    found = {}
    try:
        for p in psutil.process_iter(['pid', 'name']):
            try:
                name = p.info.get('name') or ''
                if name and PROXY_PROC_RE.search(name):
                        found[int(p.info['pid'])] = name
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
            else:
                pass
    except Exception:
        pass
    return [{'pid': pid, 'name': name} for pid, name in sorted(found.items(), key=lambda kv: (kv[1].lower(), kv[0]))]
def summarize_proxy_procs(procs: list[dict], limit: int=80) -> str:
    if not procs:
        return '未发现常见的代理 / VPN 程序'
    else:
        counts = Counter((p['name'] for p in procs))
        ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))
        parts = []
        for name, cnt in ordered[:limit]:
            parts.append(f'{name} ×{cnt}' if cnt > 1 else name)
        if len(ordered) > limit:
            parts.append(f'等共 {len(ordered)} 个程序')
        return '、'.join(parts)
def _bind_is_local(bind: str) -> bool:
    b = (bind or '').strip('[]').lower()
    return b in ['127.0.0.1', '0.0.0.0', '::1', '::', 'localhost'] or b.startswith('127.')
def get_proxy_listeners(proc_name_fn) -> list[dict]:
    raw_out = []
    try:
        conns = psutil.net_connections(kind='tcp')
    except Exception:
        return []
    for c in conns:
        try:
            if c.status != psutil.CONN_LISTEN or not c.laddr:
                continue
            else:
                port = int(c.laddr.port)
                pid = int(c.pid or 0)
                if port <= 0:
                    continue
                else:
                    pname = proc_name_fn(pid) if pid else 'System'
                    pname_base = re.sub('\\s*（.*?）\\s*$', '', pname)
                    by_proc = bool(PROXY_PROC_RE.search(pname_base))
                    if not by_proc and port not in PROXY_PORTS:
                            continue
                    raw_out.append({'bind': c.laddr.ip, 'port': port, 'pid': pid, 'name': pname_base, 'by_proc': by_proc, 'local': _bind_is_local(c.laddr.ip)})
        except Exception:
            pass
    raw_out.sort(key=lambda x: (0 if x['local'] else 1, 0 if x['by_proc'] else 1, x['port'], x['bind']))
    out = []
    seen = set()
    for l in raw_out:
        key = (l['port'], l['name'].lower())
        if key in seen:
            continue
        else:
            seen.add(key)
            out.append(l)
    out.sort(key=lambda x: (0 if x['local'] else 1, 0 if x['port'] in PROXY_PORTS else 1, x['port'], x['name'].lower()))
    return out[:30]
def fmt_listener(l: dict) -> str:
    return f"{fmt_endpoint(l['bind'], l['port'])}（{l['name']}，PID {l['pid']}）"
def snapshot_fps(snap: dict) -> dict:
    active = snap['active_adapters']
    defaults = snap['defaults']
    default_prefixes = {r['prefix'] for r in defaults}
    other_routes = [r for r in snap['routes'] if r['prefix'] not in default_prefixes or r['plen'] > 1]
    return {
        'adapters': tuple(sorted((a['index'], a['name'], a['desc'], tuple(a['v4']), tuple(a['v6'])) for a in active)),
        'dns': tuple(sorted((a['name'], tuple(a['dns'])) for a in active if a['dns'])),
        'defaults': tuple(sorted((r['prefix'], r['via'], r['if_index'], r['if_name'], r['metric']) for r in defaults)),
        'other_routes': tuple(sorted((r['prefix'], r['via'], r['if_index'], r['if_name'], r['metric'], r['virtual']) for r in other_routes)),
        'proxy': (snap['proxy']['enabled'], snap['proxy']['server'], snap['proxy']['pac'], snap['proxy']['auto_detect'], snap['proxy']['override']),
        'env_proxy': tuple(sorted(snap['env_proxy'].items())),
        'hosts': tuple(snap['hosts']),
        'proxy_procs': tuple(sorted({p['name'].lower() for p in snap['proxy_procs']})),
        'proxy_listeners': tuple(sorted((l['bind'], l['port'], l['name'].lower()) for l in snap['proxy_listeners'])),
    }
def take_env_snapshot(proc_name_fn) -> dict:
    adapters = get_adapters()
    active = [a for a in adapters if a['up'] and a['if_type'] != 24 and (a['v4'] or a['v6'] or a['dns'])]
    routes, defaults = get_effective_routes(adapters)
    proxy = get_wininet_proxy()
    env_proxy = get_env_proxies()
    hosts = get_hosts_lines()
    proxy_procs = get_proxy_processes()
    listeners = get_proxy_listeners(proc_name_fn)
    snap = {'taken_at': now_ts(), 'adapters': adapters, 'active_adapters': active, 'routes': routes, 'defaults': defaults, 'proxy': proxy, 'env_proxy': env_proxy, 'hosts': hosts, 'proxy_procs': proxy_procs, 'proxy_listeners': listeners}
    snap['fp'] = snapshot_fps(snap)
    return snap
def _adapter_addr_text(a: dict) -> str:
    ips = []
    if a['v4']:
        ips.append('IPv4 ' + ', '.join(a['v4']))
    if a['v6']:
        ips.append('IPv6 ' + ', '.join(a['v6'][:2]) + ('…' if len(a['v6']) > 2 else ''))
    if a['dns']:
        ips.append('DNS ' + ', '.join(a['dns']))
    return '；'.join(ips) if ips else '无地址'
def _route_key(r) -> tuple:
    return (r[0], r[1], r[2], r[3], r[4])
def describe_env_changes(prev: dict, new: dict) -> list[dict]:
    """比较两次网络环境快照，返回需要写入日志的变化。"""
    old_fp, new_fp = (prev['fp'], new['fp'])
    if old_fp == new_fp:
        return []
    else:
        changes = []
        if old_fp['adapters'] != new_fp['adapters']:
            om = {a['index']: a for a in prev['active_adapters']}
            nm = {a['index']: a for a in new['active_adapters']}
            for idx in sorted(set(nm) - set(om)):
                a = nm[idx]
                kind = '虚拟网卡' if is_virtual_adapter(a['name'], a['desc']) else '网卡'
                changes.append(('warn', '网卡上线', f"{kind}「{a['name']}」上线（{a['desc'] or '无描述'}）：{_adapter_addr_text(a)}"))
            for idx in sorted(set(om) - set(nm)):
                a = om[idx]
                changes.append(('warn', '网卡下线', f"网卡「{a['name']}」下线或消失（{a['desc'] or '无描述'}）"))
            for idx in sorted(set(om) & set(nm)):
                if om[idx]['name'] != nm[idx]['name'] or om[idx]['desc'] != nm[idx]['desc'] or om[idx]['v4'] != nm[idx]['v4'] or (om[idx]['v6'] != nm[idx]['v6']):
                    oa, na = (om[idx], nm[idx])
                    changes.append(('warn', '网卡变化', f"「{oa['name']}」地址/状态变化：{_adapter_addr_text(oa)} → {_adapter_addr_text(na)}"))
        if old_fp['defaults'] != new_fp['defaults']:
            old_defs, new_defs = (prev['defaults'], new['defaults'])
            old_best = default_route_brief(old_defs[0] if old_defs else None)
            new_best = default_route_brief(new_defs[0] if new_defs else None)
            old_keys = {_route_key(r) for r in old_fp['defaults']}
            new_keys = {_route_key(r) for r in new_fp['defaults']}
            added = [r for r in new_defs if _route_key((r['prefix'], r['via'], r['if_index'], r['if_name'], r['metric'])) not in old_keys]
            removed = [r for r in old_defs if _route_key((r['prefix'], r['via'], r['if_index'], r['if_name'], r['metric'])) not in new_keys]
            parts = [f'首选由「{old_best}」变为「{new_best}」'] if old_best != new_best else ['默认路由集合发生变化']
            if added:
                parts.append('新增 ' + '、'.join((default_route_brief(r) for r in added[:3])))
            if removed:
                parts.append('移除 ' + '、'.join((default_route_brief(r) for r in removed[:3])))
            changes.append(('warn', '默认路由变化', '；'.join(parts)))
        if old_fp['other_routes'] != new_fp['other_routes']:
            old_keys = set(old_fp['other_routes'])
            new_keys = set(new_fp['other_routes'])
            added_keys = new_keys - old_keys
            removed_keys = old_keys - new_keys
            def _rkey6(r):
                return (r['prefix'], r['via'], r['if_index'], r['if_name'], r['metric'], r['virtual'])
            added = [r for r in new['routes'] if _rkey6(r) in added_keys]
            removed = [r for r in prev['routes'] if _rkey6(r) in removed_keys]
            parts = []
            if added:
                parts.append('新增 ' + '、'.join((f"{r['prefix']} → {r['if_name']}（跃点 {r['metric']}）" for r in added[:4])))
            if removed:
                parts.append('移除 ' + '、'.join((f"{r['prefix']} → {r['if_name']}（跃点 {r['metric']}）" for r in removed[:4])))
            if len(added) > 4:
                parts.append(f'另有 {len(added) - 4} 条新增路由')
            if len(removed) > 4:
                parts.append(f'另有 {len(removed) - 4} 条移除路由')
            changes.append(('warn', '分流路由变化', '；'.join(parts) if parts else '虚拟网卡/分流路由集合发生变化'))
        if old_fp['dns'] != new_fp['dns']:
            od, nd = (dict(old_fp['dns']), dict(new_fp['dns']))
            parts = []
            for name in sorted(set(od) | set(nd)):
                o, n = (list(od.get(name, ())), list(nd.get(name, ())))
                if o != n:
                    parts.append(f"{name}：{('、'.join(o) if o else '无')} → {('、'.join(n) if n else '无')}")
            changes.append(('warn', 'DNS 服务器变化', '；'.join(parts[:5]) if parts else 'DNS 配置发生变化'))
        if old_fp['proxy'] != new_fp['proxy']:
            op, np = (prev['proxy'], new['proxy'])
            ob, nb = (proxy_brief(op), proxy_brief(np))
            if ob == nb:
                oo, no = (op.get('override') or '无', np.get('override') or '无')
                changes.append(('warn', '系统代理变化', f'代理绕过列表（ProxyOverride）：{oo} → {no}'))
            else:
                changes.append(('warn', '系统代理变化', f'{ob} → {nb}'))
        if old_fp['env_proxy'] != new_fp['env_proxy']:
            def brief_env(d):
                if not d:
                    return '无'
                else:
                    parts_env = []
                    for k, v in d.items():
                        vv = v if 'no_proxy' in k.lower() else sanitize_proxy_value(v)
                        parts_env.append(f'{k}={vv}')
                    return '，'.join(parts_env)
            changes.append(('info', '环境变量代理变化', f"{brief_env(prev['env_proxy'])} → {brief_env(new['env_proxy'])}"))
        if old_fp['proxy_procs'] != new_fp['proxy_procs']:
            old_map = {p['name'].lower(): p['name'] for p in prev['proxy_procs']}
            new_map = {p['name'].lower(): p['name'] for p in new['proxy_procs']}
            added = [new_map[k] for k in sorted(set(new_map) - set(old_map))]
            removed = [old_map[k] for k in sorted(set(old_map) - set(new_map))]
            parts = []
            if added:
                parts.append('新增 ' + '、'.join(added[:8]))
            if removed:
                parts.append('减少 ' + '、'.join(removed[:8]))
            if len(added) > 8:
                parts.append(f'另有 {len(added) - 8} 个新增进程')
            if len(removed) > 8:
                parts.append(f'另有 {len(removed) - 8} 个减少进程')
            changes.append(('warn', '代理/VPN 进程变化', '；'.join(parts) if parts else '代理/VPN 相关进程列表发生变化'))
        if old_fp['proxy_listeners'] != new_fp['proxy_listeners']:
            old_set = set(old_fp['proxy_listeners'])
            new_set = set(new_fp['proxy_listeners'])
            added = [l for l in new['proxy_listeners'] if (l['bind'], l['port'], l['name'].lower()) in new_set - old_set]
            removed = [l for l in prev['proxy_listeners'] if (l['bind'], l['port'], l['name'].lower()) in old_set - new_set]
            parts = []
            if added:
                parts.append('新增 ' + '、'.join((fmt_listener(l) for l in added[:5])))
            if removed:
                parts.append('减少 ' + '、'.join((fmt_listener(l) for l in removed[:5])))
            changes.append(('warn', '本地代理端口变化', '；'.join(parts) if parts else '本地代理监听端口发生变化'))
        if old_fp['hosts'] != new_fp['hosts']:
            old_set, new_set = (set(old_fp['hosts']), set(new_fp['hosts']))
            added = sorted(new_set - old_set)
            removed = sorted(old_set - new_set)
            parts = []
            if added:
                parts.append('新增 ' + '；'.join(added[:4]))
            if removed:
                parts.append('移除 ' + '；'.join(removed[:4]))
            if len(added) > 4:
                parts.append(f'另有 {len(added) - 4} 条新增')
            if len(removed) > 4:
                parts.append(f'另有 {len(removed) - 4} 条移除')
            changes.append(('warn', 'hosts 文件变化', '；'.join(parts) if parts else 'hosts 自定义记录发生变化'))
        if not changes:
            changes.append(('info', '网络环境变化', '检测到网络环境元数据变化（未归类）'))
        return [{'level': lv, 'title': tt, 'detail': dd} for lv, tt, dd in changes]
def format_env_panel(snap: dict | None) -> list[tuple[str, str]]:
    """给 GUI 左侧“当前网络环境”面板生成带标签的文本行。"""
    if not snap:
        return [('muted', '正在采集网络环境…')]
    else:
        lines = []
        active = snap['active_adapters']
        lines.append(('h', '网卡与 DNS（活动）'))
        if active:
            for a in active:
                virt = is_virtual_adapter(a['name'], a['desc'])
                addr = []
                if a['v4']:
                    addr.append(', '.join(a['v4']))
                if a['v6']:
                    v6txt = a['v6'][0]
                    if len(v6txt) > 18:
                        v6txt = v6txt[:16] + '…'
                    addr.append('IPv6 ' + v6txt + (f" 等{len(a['v6'])}个" if len(a['v6']) > 1 else ''))
                ip_txt = '；'.join(addr) if addr else '无 IP'
                dns_txt = '；DNS ' + ', '.join(a['dns']) if a['dns'] else ''
                tag = 'warn' if virt else 'item'
                prefix = '● [虚拟] ' if virt else '● '
                lines.append((tag, f"{prefix}{a['name']} — {ip_txt}{dns_txt}"))
                if virt and a['desc']:
                        lines.append(('muted', f"    {a['desc']}"))
        else:
            lines.append(('warn', '未发现处于活动状态的网卡'))
        lines.append(('h', '默认路由（按跃点）'))
        defaults = snap['defaults']
        if defaults:
            best_metric = min((r['metric'] for r in defaults))
            for r in defaults[:5]:
                is_best = r['metric'] == best_metric
                via = r['via'] if r['via'] != '0.0.0.0' else 'on-link'
                txt = f"{('●' if is_best else '○')} {r['prefix']} → {via}（{r['if_name']}，跃点 {r['metric']}）"
                if is_best:
                    txt += '  当前首选'
                lines.append(('primary' if is_best else 'item', txt))
            if len(defaults) > 5:
                lines.append(('muted', f'… 另有 {len(defaults) - 5} 条默认路由'))
        else:
            lines.append(('warn', '未发现 IPv4 默认路由（外网可能不可用）'))
        lines.append(('h', '系统代理 / PAC'))
        pr = snap['proxy']
        lines.append(('warn' if proxy_risk(pr) else 'item', proxy_brief(pr)))
        envp = snap['env_proxy']
        if envp:
            txt = '，'.join((f'{k}={v}' for k, v in envp.items()))
            lines.append(('muted', f'环境变量代理（仅命令行等继承该环境的程序）：{txt}'))
        lines.append(('h', '代理 / VPN 相关进程'))
        lines.append(('warn' if snap['proxy_procs'] else 'item', summarize_proxy_procs(snap['proxy_procs'], limit=10)))
        lines.append(('h', '本地代理监听端口'))
        ls = snap['proxy_listeners']
        if ls:
            for l in ls[:6]:
                txt = f"{fmt_endpoint(l['bind'], l['port'])}（{l['name']}，PID {l['pid']}）"
                lines.append(('warn' if l['by_proc'] else 'item', txt))
            if len(ls) > 6:
                lines.append(('muted', f'… 另有 {len(ls) - 6} 个监听端口'))
        else:
            lines.append(('item', '未发现代理程序监听或常见代理端口'))
        hosts = snap['hosts']
        lines.append(('h', 'hosts 文件'))
        if hosts:
            preview = '；'.join(hosts[:3])
            lines.append(('warn', f'{len(hosts)} 条自定义记录：{preview}' + ('…' if len(hosts) > 3 else '')))
            return lines
        else:
            lines.append(('item', '无自定义 hosts 记录'))
            return lines
_dnsapi = ctypes.WinDLL('dnsapi', use_last_error=True)
class _DNS_RECORD(ctypes.Structure):
    pass
class _DNS_A(ctypes.Structure):
    _fields_ = [('ip', ctypes.c_ubyte * 4)]
class _DNS_AAAA(ctypes.Structure):
    _fields_ = [('ip', ctypes.c_ubyte * 16)]
class _DNS_DATA(ctypes.Union):
    _fields_ = [('A', _DNS_A), ('AAAA', _DNS_AAAA), ('raw', ctypes.c_ubyte * 16)]
_DNS_RECORD._fields_ = [('pNext', ctypes.POINTER(_DNS_RECORD)), ('pName', wintypes.LPWSTR), ('wType', wintypes.WORD), ('wDataLength', wintypes.WORD), ('Flags', wintypes.DWORD), ('dwTtl', wintypes.DWORD), ('dwReserved', wintypes.DWORD), ('Data', _DNS_DATA)]
_dnsapi.DnsQuery_W.argtypes = [wintypes.LPCWSTR, wintypes.WORD, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(_DNS_RECORD)), ctypes.c_void_p]
_dnsapi.DnsQuery_W.restype = wintypes.DWORD
_dnsapi.DnsRecordListFree.argtypes = [ctypes.POINTER(_DNS_RECORD), ctypes.c_int]
_dnsapi.DnsRecordListFree.restype = None
DNS_QUERY_BYPASS_CACHE = 8
DNS_TYPE_A = 1
DNS_TYPE_AAAA = 28
_SSL_CTX = ssl.create_default_context()
def dns_error_text(rc: int) -> str:
    return DNS_ERROR_TEXT.get(rc, f'DNS 错误码 {rc}')
def dns_query_uncached(host: str, qtype: int) -> tuple[list[str], str | None, int]:
    """绕过本地 DNS 缓存直查系统 DNS 服务器。返回 (地址列表, 错误, 耗时 ms)。"""
    started = time.perf_counter()
    res = ctypes.POINTER(_DNS_RECORD)()
    try:
        rc = int(_dnsapi.DnsQuery_W(host, qtype, DNS_QUERY_BYPASS_CACHE, None, ctypes.byref(res), None))
    except Exception as exc:
        return ([], f'DNS 查询调用失败：{exc}', int((time.perf_counter() - started) * 1000))
    elapsed = int((time.perf_counter() - started) * 1000)
    ips = []
    try:
        p = res
        guard = 0
        while p and guard < 64:
                guard += 1
                rec = p.contents
                if qtype == DNS_TYPE_A and rec.wType == DNS_TYPE_A:
                    ip = socket.inet_ntop(socket.AF_INET, bytes(rec.Data.A.ip))
                    if ip not in ips:
                        ips.append(ip)
                else:
                    if qtype == DNS_TYPE_AAAA and rec.wType == DNS_TYPE_AAAA:
                            ip = socket.inet_ntop(socket.AF_INET6, bytes(rec.Data.AAAA.ip))
                            if ip not in ips:
                                ips.append(ip)
                p = rec.pNext
    finally:
        if res:
            try:
                _dnsapi.DnsRecordListFree(res, 1)
            except Exception:
                pass
    if rc == 0 or rc in DNS_NO_RECORD_CODES:
        return (ips, None, elapsed)
    else:
        return ([], dns_error_text(rc), elapsed)
def _tcp_error_code(exc: BaseException) -> str:
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return 'timeout'
    else:
        winerr = getattr(exc, 'winerror', None)
        if winerr in CTX_TIMEOUT_CODES:
            return 'timeout'
        else:
            if winerr == 10061 or isinstance(exc, ConnectionRefusedError):
                return 'refused'
            else:
                if winerr in [10051, 10064, 10065]:
                    return 'unreachable'
                else:
                    if winerr in [10052, 10054, 10053]:
                        return 'reset'
                    else:
                        if winerr == 10050:
                            return 'network_down'
                        else:
                            return 'tcp_error'
def _tcp_error_text(exc: BaseException, code: str) -> str:
    winerr = getattr(exc, 'winerror', None)
    if code == 'timeout':
        return 'TCP 连接超时'
    else:
        if code == 'refused':
            return 'TCP 连接被拒绝'
        else:
            if code == 'unreachable':
                return '主机/网络不可达'
            else:
                if code == 'reset':
                    return 'TCP 连接被重置'
                else:
                    if code == 'network_down':
                        return '网络已断开'
                    else:
                        msg = ERROR_TEXT.get(winerr) or getattr(exc, 'strerror', None) or str(exc) or exc.__class__.__name__
                        return f'TCP 连接失败（{msg}）'
def tcp_tls_probe_ip(domain: str, ip: str, connect_timeout: float, tls_timeout: float) -> dict:
    family = 'IPv6' if ':' in ip else 'IPv4'
    started = time.perf_counter()
    sock = None
    tcp_ms = None
    try:
        sock = socket.create_connection((ip, 443), timeout=connect_timeout)
        tcp_ms = int((time.perf_counter() - started) * 1000)
        sock.settimeout(tls_timeout)
        try:
            with _SSL_CTX.wrap_socket(sock, server_hostname=domain) as tls:
                version = tls.version() or 'TLS'
                total = int((time.perf_counter() - started) * 1000)
                sock = None
            return {'ip': ip, 'family': family, 'ok': True, 'stage': 'ok', 'code': 'ok', 'error': '', 'ms': total, 'tcp_ms': tcp_ms, 'tls': version}
        except ssl.SSLCertVerificationError as exc:
            total = int((time.perf_counter() - started) * 1000)
            reason = getattr(exc, 'verify_message', '') or str(exc)
            reason = reason.replace('certificate verify failed:', '').strip() or '证书校验失败'
            return {'ip': ip, 'family': family, 'ok': False, 'stage': 'tls', 'code': 'cert', 'error': f'TLS 证书校验失败（{reason[:100]}）', 'ms': total, 'tcp_ms': tcp_ms, 'tls': ''}
        except (ssl.SSLError, OSError) as exc:
            total = int((time.perf_counter() - started) * 1000)
            if isinstance(exc, (socket.timeout, TimeoutError)):
                err = 'TLS 握手超时'
                code = 'timeout'
            else:
                winerr = getattr(exc, 'winerror', None)
                reason = getattr(exc, 'reason', None) or ERROR_TEXT.get(winerr) or str(exc) or exc.__class__.__name__
                code = 'tls_reset' if 'EOF' in str(reason).upper() or 'RESET' in str(reason).upper() or winerr in [10054, 10053, 10052] else 'tls_error'
                err = f'TLS 握手失败（{str(reason)[:100]}）'
            return {'ip': ip, 'family': family, 'ok': False, 'stage': 'tls', 'code': code, 'error': err, 'ms': total, 'tcp_ms': tcp_ms, 'tls': ''}
    except OSError as exc:
        total = int((time.perf_counter() - started) * 1000)
        code = _tcp_error_code(exc)
        return {'ip': ip, 'family': family, 'ok': False, 'stage': 'tcp', 'code': code, 'error': _tcp_error_text(exc, code), 'ms': total, 'tcp_ms': tcp_ms, 'tls': ''}
    except Exception as exc:
        total = int((time.perf_counter() - started) * 1000)
        return {'ip': ip, 'family': family, 'ok': False, 'stage': 'tcp', 'code': 'probe_error', 'error': f'探测异常（{str(exc)[:80]}）', 'ms': total, 'tcp_ms': tcp_ms, 'tls': ''}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
def _dns_query_pair(host: str) -> tuple[tuple, tuple, int]:
    """并发查询 A 与 AAAA，整体限时，避免单个 DNS 卡死拖慢整轮探测。"""
    started = time.monotonic()
    q = queue.Queue()
    def work(qtype: int, key: str) -> None:
        try:
            ips, err, ms = dns_query_uncached(host, qtype)
        except Exception as exc:
            ips, err, ms = ([], f'DNS 查询调用失败：{exc}', 0)
        q.put((key, ips, err, ms))
    for qtype, key in ((DNS_TYPE_A, 'a'), (DNS_TYPE_AAAA, 'aaaa')):
        threading.Thread(target=work, args=(qtype, key), name=f'DNS-{host}-{key}', daemon=True).start()
    results = {}
    deadline = started + PROBE_DNS_TIMEOUT
    for _ in range(2):
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        try:
            key, ips, err, ms = q.get(timeout=rem)
        except queue.Empty:
            break
        results[key] = (ips, err, ms)
    total = int((time.monotonic() - started) * 1000)
    timeout_res = ([], f'查询超时（超过 {PROBE_DNS_TIMEOUT:.0f} 秒）', total)
    return (results.get('a', timeout_res), results.get('aaaa', timeout_res), total)
def _probe_ips_parallel(domain: str, ips: list[str]) -> list[dict]:
    """对多个地址并发做 TCP+TLS 握手，整体限时；全部线程为 daemon，不阻塞程序退出。"""
    if not ips:
        return []
    q = queue.Queue()
    def work(idx: int, ip: str) -> None:
        try:
            res = tcp_tls_probe_ip(domain, ip, PROBE_CONNECT_TIMEOUT, PROBE_TLS_TIMEOUT)
        except Exception as exc:
            res = {'ip': ip, 'family': 'IPv6' if ':' in ip else 'IPv4', 'ok': False, 'stage': 'tls', 'code': 'probe_error', 'error': f'探测异常（{str(exc)[:80]}）', 'ms': 0, 'tcp_ms': None, 'tls': ''}
        q.put((idx, res))
    for idx, ip in enumerate(ips):
        threading.Thread(target=work, args=(idx, ip), name=f'ProbeIP-{domain}-{idx}', daemon=True).start()
    deadline = time.monotonic() + PROBE_CONNECT_TIMEOUT + PROBE_TLS_TIMEOUT + PROBE_ATTEMPT_GRACE
    results = {}
    for _ in range(len(ips)):
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        try:
            idx, res = q.get(timeout=rem)
        except queue.Empty:
            break
        results[idx] = res
    limit_ms = int((PROBE_CONNECT_TIMEOUT + PROBE_TLS_TIMEOUT + PROBE_ATTEMPT_GRACE) * 1000)
    for idx, ip in enumerate(ips):
        if idx not in results:
            results[idx] = {'ip': ip, 'family': 'IPv6' if ':' in ip else 'IPv4', 'ok': False, 'stage': 'tls', 'code': 'timeout', 'error': '探测超时（连接或 TLS 握手未在限定时间内完成）', 'ms': limit_ms, 'tcp_ms': None, 'tls': ''}
    return [results[i] for i in range(len(ips))]
def _attempt_brief(a: dict) -> str:
    if a['ok']:
        return f"{a['ip']} 成功（{a['tls']}，{a['ms']} ms）"
    else:
        return f"{a['ip']} {a['error']}（{a['ms']} ms）"
def probe_domain(site: dict) -> dict:
    """探测一个域名的 DNS 与 HTTPS(TCP+TLS) 可达性，返回结构化结果。"""
    label = site['label']
    domain = site['domain']
    started_wall = now_ts()
    started = time.perf_counter()
    (a_ips, a_err, a_ms), (aaaa_ips, aaaa_err, aaaa_ms), dns_ms = _dns_query_pair(domain)
    probe_ips = a_ips[:MAX_IPS_PER_FAMILY] + aaaa_ips[:MAX_IPS_PER_FAMILY]
    attempts = _probe_ips_parallel(domain, probe_ips)
    total_ms = int((time.perf_counter() - started) * 1000)
    ok_atts = [a for a in attempts if a['ok']]
    bad_atts = [a for a in attempts if not a['ok']]
    dns_errors = []
    if a_err:
        dns_errors.append(f'IPv4 {a_err}')
    if aaaa_err:
        dns_errors.append(f'IPv6 {aaaa_err}')
    summary_parts = []
    if not attempts:
        status = 'ERR'
        status_text = 'DNS 解析失败' if dns_errors else 'DNS 无结果'
        if dns_errors:
            summary = 'DNS 解析失败：' + '；'.join(dns_errors)
        else:
            summary = 'DNS 未返回任何 IPv4/IPv6 地址'
        latency_ms = total_ms
    else:
        if not ok_atts:
            status = 'ERR'
            has_cert = any((a['code'] == 'cert' for a in bad_atts))
            has_tls = any((a['stage'] == 'tls' for a in bad_atts))
            all_tcp = all((a['stage'] == 'tcp' for a in bad_atts))
            codes = {a['code'] for a in bad_atts}
            if has_cert:
                status_text = 'TLS 证书校验失败'
            else:
                if has_tls:
                    status_text = 'TLS 握手失败'
                else:
                    if all_tcp and codes == {'timeout'}:
                        status_text = 'TCP 连接超时'
                    else:
                        if all_tcp and codes == {'refused'}:
                            status_text = 'TCP 连接被拒绝'
                        else:
                            if all_tcp and codes <= {'unreachable', 'network_down', 'tcp_error'}:
                                status_text = '网络不可达'
                            else:
                                status_text = 'TCP 连接失败'
            parts = [_attempt_brief(a) for a in bad_atts[:5]]
            if len(bad_atts) > 5:
                parts.append(f'另有 {len(bad_atts) - 5} 个地址失败')
            if dns_errors:
                parts.append('DNS 异常：' + '；'.join(dns_errors))
            summary = '；'.join(parts)
            latency_ms = total_ms
        else:
            best = min(ok_atts, key=lambda a: a['ms'])
            latency_ms = best['ms']
            if bad_atts or dns_errors:
                status = 'WARN'
                status_text = '部分线路可用'
                ok_sum = f"可用 {best['ip']}（{best['tls']}，{best['ms']} ms）"
                fail_parts = [_attempt_brief(a) for a in bad_atts[:4]]
                if len(bad_atts) > 4:
                    fail_parts.append(f'另有 {len(bad_atts) - 4} 个地址失败')
                summary = ok_sum
                if fail_parts:
                    summary += '；失败线路：' + '；'.join(fail_parts)
                if dns_errors:
                    summary += '；DNS 异常：' + '；'.join(dns_errors)
            else:
                status = 'OK'
                status_text = '可访问'
                summary = f"TCP+TLS 握手成功：{best['ip']}（{best['tls']}，{best['ms']} ms）"
    status_label = {'OK': '正常', 'WARN': '部分异常', 'ERR': '不可用'}[status]
    fail_pattern = sorted((f"{a['family']}:{a['stage']}:{a['code']}" for a in bad_atts))
    if status == 'OK':
        fingerprint = 'OK'
        fail_sig = ''
    else:
        fail_sig = f"{status}|{status_text}|dnsA={a_err or ''}|dnsAAAA={aaaa_err or ''}|" + ','.join(fail_pattern)
        fingerprint = fail_sig
    return {'label': label, 'domain': domain, 'ts': started_wall, 'time_str': fmt_clock(started_wall), 'status': status, 'status_label': status_label, 'status_text': status_text, 'latency_ms': latency_ms, 'total_ms': total_ms, 'dns_ms': dns_ms, 'dns_a': a_ips, 'dns_aaaa': aaaa_ips, 'dns_err_a': a_err, 'dns_err_aaaa': aaaa_err, 'attempts': attempts, 'summary': summary, 'fingerprint': fingerprint, **{'fail_sig': fail_sig}}
def probe_result_cell(res: dict) -> str:
    return f"{res['status_label']} · {res['status_text']}"
class LogBook:
    """一次运行会话的全部日志状态；只由监控线程读写。"""
    def __init__(self, log_dir: Path, history_dir: Path, archived_name: str | None):
        self.log_dir = log_dir
        self.history_dir = history_dir
        self.log_path = log_dir / LOG_FILENAME
        self.archived_name = archived_name
        self.session_id = 'S-' + datetime.now().strftime('%Y%m%d-%H%M%S')
        self.start_dt = datetime.now()
        self.start_ts = self.start_dt.timestamp()
        self.end_ts = None
        self.running = True
        self.seq = 0
        self.events_total = 0
        self.conn_events = 0
        self.udp_events = 0
        self.warn_events = 0
        self.error_events = 0
        self.suppressed_events = 0
        self.detail_events = deque()
        self.anomalies = deque(maxlen=ANOMALY_LIMIT)
        self.timeline = deque(maxlen=TIMELINE_LIMIT)
        self.probe_history = deque(maxlen=PROBE_HISTORY_LIMIT)
        self.archived_conns = 0
        self.archive_path = history_dir / f'连接明细_{self.session_id}.md'
        self.archive_header_written = self.archive_path.exists() and self.archive_path.stat().st_size > 0
        self.last_write_ts = None
        self.last_write_error = ''
        self.probes = OrderedDict()
        self.failure_info = {}
        self.current_env = None
        self.env_fp = None
        self.env_changes_count = 0
        self.admin = is_admin()
        self.initial_probe_done = False
        self.round_reason = ''
        self.last_round_started_ts = None
        self.probing = False
        self.round_total = 0
        self.round_done = 0
    def add_event(
        self, kind: str, label: str, level: str, title: str, process: str,
        target: str, detail: str, ts: float | None = None, log_detail: bool | None = None,
    ) -> dict:
        ts = now_ts() if ts is None else ts
        self.seq += 1
        self.events_total += 1
        title = title or ''
        detail = detail or ''
        message = f'{title}：{detail}' if title and detail else title or detail
        ev = {'seq': self.seq, 'id': f'E{self.seq:05d}', 'ts': ts, 'time': fmt_clock(ts), 'datetime': fmt_dt(ts), 'kind': kind, 'label': label, 'level': level, 'title': title, 'process': process or '—', 'target': target or '—', 'detail': detail, 'message': message}
        if level == 'warn':
            self.warn_events += 1
        else:
            if level == 'error':
                self.error_events += 1
        if kind == 'conn':
            self.conn_events += 1
        else:
            if kind == 'udp':
                self.udp_events += 1
        if level in ['warn', 'error']:
            self.anomalies.append(ev)
        if kind == 'net':
            self.timeline.append(ev)
            self.env_changes_count += 1
        if log_detail is None:
            log_detail = kind in ('conn', 'udp')
        if log_detail:
            self.detail_events.append(ev)
            while len(self.detail_events) > DETAIL_LIMIT:
                old = self.detail_events.popleft()
                self._archive_detail(old)
        return ev
    def _archive_detail(self, ev: dict) -> None:
        try:
            self.history_dir.mkdir(parents=True, exist_ok=True)
            with open(self.archive_path, 'a', encoding='utf-8', newline='\n') as f:
                if not self.archive_header_written:
                    f.write(f'# 连接明细存档（会话 {self.session_id}）\n\n> 主日志 {LOG_FILENAME} 只保留最近 {DETAIL_LIMIT} 条连接/UDP 明细；更早的条目按时间顺序追加在此文件中。\n\n| 时间 | 类型 | 进程 (PID) | 目标 | 说明 |\n|---|---|---|---|---|\n')
                    self.archive_header_written = True
                f.write(f"| {md_cell(ev['datetime'], 30)} | {md_cell(ev['label'], 24)} | {md_cell(ev['process'], 90)} | {md_cell(ev['target'], 80)} | {md_cell(ev['message'], 420)} |\n")
            self.archived_conns += 1
        except OSError as exc:
            self.last_write_error = f'写入连接明细存档失败：{exc}'
            return None
    def apply_probe_result(self, res: dict) -> list[dict]:
        """应用一条探测结果，返回本次新产生的事件（由监控线程转发给界面）。"""
        domain = res['domain']
        prev = self.probes.get(domain)
        res = dict(res)
        res['first_seen'] = prev['first_seen'] if prev else res['ts']
        status = res['status']
        summary = res['summary']
        event_ts = now_ts()
        added = []
        is_first = prev is None
        changed = is_first or prev['fingerprint'] != res['fingerprint']
        if changed:
            self.probe_history.append(res)
        if is_first:
            if status == 'ERR':
                added.append(self.add_event('probe', '探测异常', 'error', '探测失败', '本机探测', domain, summary, ts=event_ts, log_detail=False))
                self.failure_info[domain] = {'since': event_ts, 'fail_sig': res['fail_sig'], 'last_reminder': event_ts}
            else:
                if status == 'WARN':
                    added.append(self.add_event('probe', '探测异常', 'warn', '探测异常（部分线路可用）', '本机探测', domain, summary, ts=event_ts, log_detail=False))
                    self.failure_info.pop(domain, None)
        else:
            if prev['status'] != status:
                if status == 'ERR':
                    added.append(self.add_event('probe', '探测异常', 'error', '探测失败', '本机探测', domain, f"{summary}；此前：{prev['status_label']}（{prev['status_text']}）", ts=event_ts, log_detail=False))
                    self.failure_info[domain] = {'since': event_ts, 'fail_sig': res['fail_sig'], 'last_reminder': event_ts}
                else:
                    if status == 'WARN':
                        self.failure_info.pop(domain, None)
                        if prev['status'] == 'ERR':
                            added.append(self.add_event('probe', '探测恢复', 'info', '探测恢复（部分线路可用）', '本机探测', domain, summary, ts=event_ts, log_detail=False))
                        else:
                            added.append(self.add_event('probe', '探测异常', 'warn', '探测异常（部分线路可用）', '本机探测', domain, summary, ts=event_ts, log_detail=False))
                    else:
                        self.failure_info.pop(domain, None)
                        detail = f"已恢复可访问（最快 {res['latency_ms']} ms）"
                        if prev['status'] == 'WARN':
                            detail = f"已完全恢复（所有已解析地址均通过，最快 {res['latency_ms']} ms）"
                        added.append(self.add_event('probe', '探测恢复', 'info', '探测恢复', '本机探测', domain, detail, ts=event_ts, log_detail=False))
            else:
                if status == 'ERR':
                    fi = self.failure_info.get(domain)
                    if fi is None:
                        self.failure_info[domain] = {'since': event_ts, 'fail_sig': res['fail_sig'], 'last_reminder': event_ts}
                    else:
                        if prev['fail_sig'] != res['fail_sig']:
                            added.append(self.add_event('probe', '探测异常', 'error', '探测仍失败（原因变化）', '本机探测', domain, summary, ts=event_ts, log_detail=False))
                            fi['fail_sig'] = res['fail_sig']
                            fi['last_reminder'] = res['ts']
                else:
                    if status == 'WARN':
                        self.failure_info.pop(domain, None)
                    else:
                        self.failure_info.pop(domain, None)
        self.probes[domain] = res
        return added
    def maybe_reminders(self, now: float | None=None) -> list[dict]:
        now = now_ts() if now is None else now
        added = []
        for domain, fi in list(self.failure_info.items()):
            res = self.probes.get(domain)
            if not res or res['status'] != 'ERR':
                self.failure_info.pop(domain, None)
            else:
                if now - fi.get('last_reminder', 0) >= FAILURE_REMINDER_SEC:
                    dur = now - fi.get('since', now)
                    added.append(self.add_event('probe', '探测异常', 'error', '探测仍失败', '本机探测', domain, f"已持续 {fmt_duration_cn(dur)}：{res['summary']}", ts=now, log_detail=False))
                    fi['last_reminder'] = now
        return added
    def render(self) -> str:
        runtime = (self.end_ts or now_ts()) - self.start_ts
        status_text = '正在记录' if self.running else '已停止（正常退出）'
        tz = local_tz_text()
        L = []
        A = L.append
        A('# 上网监听日志')
        A('')
        if self.running:
            A(f'> 本文件由「{APP_NAME}」自动生成并持续刷新（约每 {int(FLUSH_INTERVAL_SEC)} 秒）。关闭工具窗口即停止记录。')
        else:
            A(f'> 本文件由「{APP_NAME}」自动生成。本次监听已正常结束，窗口关闭后不再更新。')
        A(f'> 会话编号：`{self.session_id}` ｜ 开始时间：{fmt_dt(self.start_ts)}（{tz}） ｜ 最后更新：{fmt_dt(self.last_write_ts or now_ts())} ｜ 状态：**{status_text}**')
        A('')
        A('## 一、当前状态')
        A('')
        A(f'- 运行状态：**{status_text}**')
        if self.running:
            A(f'- 已运行：`{fmt_hms(runtime)}`（自 {fmt_dt(self.start_ts)} 起）')
        else:
            A(f'- 运行时段：{fmt_dt(self.start_ts)} 至 {fmt_dt(self.end_ts or now_ts())}，共 `{fmt_hms(runtime)}`')
        dup_txt = f'（另有 {self.suppressed_events} 条同进程同目标的重复连接已合并，不逐条列出）' if self.suppressed_events else ''
        A(f'- 本次会话事件：连接 {self.conn_events} 条{dup_txt}、UDP {self.udp_events} 条、警告 {self.warn_events} 条、错误 {self.error_events} 条；逐条记录共 {self.events_total} 条')
        A(f'- 日志文件：`{self.log_path}`')
        A(f'- 日志目录：`{self.log_dir}`')
        if self.archived_name:
            A(f'- 上一次日志已归档为：`{HISTORY_FOLDER}\\{self.archived_name}`')
        A(f"- 运行权限：{('管理员' if self.admin else '普通权限（无需管理员）')}")
        A('- 采集范围：TCP/UDP 端点元数据、关键站点 DNS/TCP/TLS 探测、网卡/DNS/路由/系统代理/代理与 VPN 相关进程/hosts 变化。')
        A('- 隐私说明：不读取、不解密、不保存 HTTPS 内容、账号密码或聊天内容；日志仅保存在本机。')
        A('')
        A('## 二、关键网站即时状态')
        A('')
        A(f'> 每 {int(PROBE_INTERVAL_SEC)} 秒自动探测一次（可点击“立即探测”）。DNS 查询绕过本地缓存，同时检查 IPv4/IPv6，并逐个地址尝试 443 端口的 TCP + TLS 握手（校验证书与域名）。')
        A('> TLS 握手成功即判定为“可访问”，不等同于浏览器页面一定能正常渲染；它能区分 DNS 失败、TCP 不通、TLS 被重置/证书异常。')
        A('> 结果说明：正常 = 可访问；部分异常 = 有地址失败但仍有地址可用；不可用 = 全部失败。')
        A('')
        if self.round_reason:
            A(f"- 最近一轮探测：{self.round_reason}，开始于 {(fmt_dt(self.last_round_started_ts) if self.last_round_started_ts else '—')}" + ('（进行中）' if self.probing else ''))
        else:
            A('- 最近一轮探测：等待首次探测…')
        A('')
        A('| 网站 | 域名 | 当前结果 | 耗时 | IPv4 解析 (A) | IPv6 解析 (AAAA) | 说明 | 最近探测 |')
        A('|---|---|---|---|---|---|---|---|')
        for domain in SITE_ORDER:
            site = SITE_BY_DOMAIN[domain]
            res = self.probes.get(domain)
            if not res:
                A(f"| {md_cell(site['label'], 30)} | `{domain}` | 等待首次探测 | — | — | — | — | — |")
            else:
                a_txt = '<br>'.join(res['dns_a']) if res['dns_a'] else '查询失败' if res['dns_err_a'] else '—'
                aaaa_txt = '<br>'.join(res['dns_aaaa']) if res['dns_aaaa'] else '查询失败' if res['dns_err_aaaa'] else '—'
                result_txt = f"**{res['status_label']}**（{res['status_text']}）"
                A(f"| {md_cell(site['label'], 30)} | `{domain}` | {md_cell(result_txt, 60)} | {res['latency_ms']} ms | {md_cell(a_txt, 160)} | {md_cell(aaaa_txt, 180)} | {md_cell(res['summary'], 360)} | {res['time_str']} |")
        A('')
        A(f'## 三、异常与重点事件（最近 {len(self.anomalies)} 条，最多保留 {ANOMALY_LIMIT} 条）')
        A('')
        A('> 自动汇总所有“警告 / 错误”级别事件：站点探测失败或部分异常、TCP 连接未建立、网络环境（网卡/DNS/路由/代理/VPN/hosts）变化等。')
        A('')
        if self.anomalies:
            A('| 编号 | 时间 | 类型 | 目标 | 说明 |')
            A('|---|---|---|---|---|')
            for ev in self.anomalies:
                A(f"| {ev['id']} | {ev['time']} | {md_cell(ev['label'], 24)} | {md_cell(ev['target'], 60)} | {md_cell(ev['message'], 420)} |")
        else:
            A('暂无异常或警告事件。')
        A('')
        A('## 四、当前网络环境')
        A('')
        env = self.current_env
        if not env:
            A('正在采集网络环境…')
            A('')
        else:
            A('### 4.1 活动网卡与 DNS')
            A('')
            A('| 网卡 | 类型 / 描述 | IPv4 地址 | IPv6（全局） | DNS 服务器 |')
            A('|---|---|---|---|---|')
            if env['active_adapters']:
                for a in env['active_adapters']:
                    virt = is_virtual_adapter(a['name'], a['desc'])
                    kind = ('虚拟网卡 / ' if virt else '物理或系统网卡 / ') + (a['desc'] or '无描述')
                    A(f"| {md_cell(a['name'], 40)} | {md_cell(kind, 70)} | {md_cell(', '.join(a['v4']) or '—', 60)} | {md_cell(', '.join(a['v6']) or '—', 120)} | {md_cell(', '.join(a['dns']) or '—', 100)} |")
            else:
                A('| — | 未发现活动网卡 | — | — | — |')
            A('')
            A('### 4.2 默认 / 分流路由（IPv4）')
            A('')
            A('> 默认路由按跃点从低到高排列；跃点最低者优先承载外网流量。VPN/代理的 TUN 网卡常通过更低跃点的默认路由或 0.0.0.0/1、128.0.0.0/1 接管流量。')
            A('')
            A('| 目标网段 | 网关 | 网卡 | 跃点 | 备注 |')
            A('|---|---|---|---|---|')
            defaults = env['defaults']
            default_keys = {(r['prefix'], r['via'], r['if_index'], r['metric']) for r in defaults}
            best_metric = min((r['metric'] for r in defaults), default=None)
            for r in defaults:
                note = '当前首选默认路由' if best_metric is not None and r['metric'] == best_metric else '默认路由候选'
                if r['virtual']:
                    note += '；虚拟网卡'
                A(f"| {r['prefix']} | {md_cell(r['via'], 40)} | {md_cell(r['if_name'], 40)} | {r['metric']} | {note} |")
            for r in env['routes']:
                if (r['prefix'], r['via'], r['if_index'], r['metric']) in default_keys:
                    continue
                note = '虚拟网卡分流路由' if r['virtual'] else '其他路由'
                A(f"| {r['prefix']} | {md_cell(r['via'], 40)} | {md_cell(r['if_name'], 40)} | {r['metric']} | {note} |")
            if not defaults and (not env['routes']):
                    A('| — | — | — | — | 未读取到有效 IPv4 路由 |')
            A('')
            A('### 4.3 系统代理、环境变量代理与 hosts')
            A('')
            A(f"- 系统代理（WinINET，浏览器通常使用）：{proxy_brief(env['proxy'])}")
            ep = env['env_proxy']
            A('- 环境变量代理（仅当前进程环境，可能影响命令行工具）：' + ('，'.join((f'`{k}={v}`' for k, v in ep.items())) if ep else '无'))
            hosts = env['hosts']
            if hosts:
                A(f'- hosts 自定义记录（{len(hosts)} 条，最多显示 20 条）：')
                for line in hosts[:20]:
                    A(f'  - `{line}`')
                if len(hosts) > 20:
                    A(f'  - … 另有 {len(hosts) - 20} 条')
            else:
                A('- hosts 自定义记录：无')
            A('')
            A('### 4.4 疑似代理 / VPN 程序与本地监听')
            A('')
            A('- 进程：' + summarize_proxy_procs(env['proxy_procs']))
            if env['proxy_listeners']:
                A('- 本地监听端口：')
                for l in env['proxy_listeners']:
                    note = '（进程名命中代理特征）' if l['by_proc'] else '（常见代理端口）'
                    A(f"  - `{fmt_endpoint(l['bind'], l['port'])}` — {l['name']}，PID {l['pid']} {note}")
            else:
                A('- 本地监听端口：未发现代理程序监听或常见代理端口')
            A('')
        A('## 五、网络环境变化时间线')
        A('')
        A(f'> 每 {int(ENV_POLL_SEC)} 秒比较一次网卡、DNS、路由、系统代理、代理/VPN 相关进程、本地代理监听端口与 hosts；仅在发生变化时追加。')
        A('')
        A(f'- `{fmt_clock(self.start_ts)}` 初始基线已建立（详见“四、当前网络环境”；后续变化会按时间追加在下方）。')
        for ev in self.timeline:
            A(f"- `{ev['time']}` **[{ev['title']}]** {md_cell(ev['message'], 600)}")
        A('')
        A(f'## 六、关键网站探测状态变化记录（最近 {len(self.probe_history)} 条，最多保留 {PROBE_HISTORY_LIMIT} 条）')
        A('')
        A('> 仅当结果或失败类型（例如 IPv6 超时、IPv4 TLS 重置、DNS 查询失败、证书异常）发生变化时追加一行；仅是解析 IP 地址轮换、或结果稳定不变时不重复记录，完整最新状态与最新解析地址见“二、关键网站即时状态”。')
        A('')
        if self.probe_history:
            A('| 时间 | 站点 | 结果 | 耗时 | IPv4 解析 | IPv6 解析 | 说明 |')
            A('|---|---|---|---|---|---|---|')
            for res in self.probe_history:
                a_txt = ', '.join(res['dns_a']) if res['dns_a'] else '—'
                aaaa_txt = ', '.join(res['dns_aaaa']) if res['dns_aaaa'] else '—'
                A(f"| {fmt_dt(res['ts'])} | {md_cell(res['label'] + '（' + res['domain'] + '）', 50)} | {md_cell(res['status_label'] + ' · ' + res['status_text'], 50)} | {res['latency_ms']} ms | {md_cell(a_txt, 110)} | {md_cell(aaaa_txt, 130)} | {md_cell(res['summary'], 320)} |")
        else:
            A('等待首次探测结果…')
        A('')
        A(f'## 七、连接活动明细（当前显示最近 {len(self.detail_events)} 条，最多保留 {DETAIL_LIMIT} 条）')
        A('')
        A('> 逐条记录监听开始后新出现的对外 TCP/UDP 端点，同一连接只记一次；启动时已有的普通连接只汇总数量，避免背景连接刷屏；启动时已处于 SYN_SENT 的连接尝试会逐条记录。')
        A('> TCP 若停留在 SYN_SENT 后消失，会标为“连接异常”（可能超时或被拦截）。')
        A(f'> 为避免后台程序刷屏：同一进程到同一目标在 {int(CONN_DEDUP_SEC)} 秒内的重复连接/重复失败只列第一次。')
        if self.archived_conns:
            A(f'> 更早的 {self.archived_conns} 条已按时间顺序追加到 `{HISTORY_FOLDER}\\连接明细_{self.session_id}.md`。')
        else:
            A(f'> 超过 {DETAIL_LIMIT} 条后，更早条目会自动追加到 `{HISTORY_FOLDER}\\连接明细_{self.session_id}.md`（本次尚未产生归档）。')
        A('')
        if self.detail_events:
            A('| 时间 | 类型 | 进程 (PID) | 目标 | 说明 |')
            A('|---|---|---|---|---|')
            for ev in self.detail_events:
                A(f"| {ev['time']} | {md_cell(ev['label'], 24)} | {md_cell(ev['process'], 80)} | {md_cell(ev['target'], 70)} | {md_cell(ev['message'], 360)} |")
        else:
            A('暂无连接活动记录。')
        A('')
        A('---')
        A(f'*自动刷新于 {fmt_dt(self.last_write_ts or now_ts())} ｜ 会话 {self.session_id} ｜ 状态：{status_text}*')
        A('')
        return '\n'.join(L)
class Monitor:
    """后台监控线程：轮询连接、定时探测、检测环境变化、动态重写 Markdown。"""
    def __init__(
        self,
        log_dir: Path | str | None = None,
        ui_queue: queue.Queue | None = None,
        probe_interval: float = PROBE_INTERVAL_SEC,
        env_interval: float = ENV_POLL_SEC,
        conn_interval: float = CONN_POLL_SEC,
        flush_interval: float = FLUSH_INTERVAL_SEC,
        keep_archive: bool = True,
    ):
        self.log_dir = Path(log_dir) if log_dir else default_log_dir()
        self.ui_queue = ui_queue or queue.Queue()
        self.probe_interval = float(probe_interval)
        self.env_interval = float(env_interval)
        self.conn_interval = float(conn_interval)
        self.flush_interval = float(flush_interval)
        self.keep_archive = keep_archive
        self.stop_event = threading.Event()
        self.cmd_queue = queue.Queue()
        self.probe_results = queue.Queue()
        self.thread = threading.Thread(target=self._run, name='NetWatchMonitor', daemon=True)
        self.book = None
        self._proc_cache = {}
        self._prev_active = None
        self._active_tracked = {}
        self._domain_ip_map = {}
        self._round_active = False
        self._round_id = 0
        self._round_pending_domains = set()
        self._manual_pending = False
        self._conn_recent = {}
        self._failure_recent = {}
        self._last_conn_poll = 0.0
        self._last_env_poll = 0.0
        self._last_probe_start = 0.0
        self._last_flush = 0.0
        self._last_status = 0.0
        self._last_ui_event_flush = 0.0
        self._pending_ui_events = deque(maxlen=800)
        self._dirty = True
        self._fatal_error = ''
        self._archive_name = None
    def start(self) -> None:
        self.thread.start()
    def request_stop(self) -> None:
        self.stop_event.set()
        try:
            self.cmd_queue.put_nowait('stop')
        except Exception:
            return None
    def request_probe_now(self) -> None:
        try:
            self.cmd_queue.put_nowait('probe_now')
        except Exception:
            return None
    def is_alive(self) -> bool:
        return self.thread.is_alive()
    def _ui(self, msg: dict) -> None:
        try:
            self.ui_queue.put_nowait(msg)
        except Exception:
            return None
    def proc_name(self, pid: int) -> str:
        if pid <= 0:
            return 'System'
        else:
            if pid == 4:
                return 'System'
            else:
                now = time.monotonic()
                hit = self._proc_cache.get(pid)
                if hit and now - hit[1] < 25.0:
                    return hit[0]
                else:
                    name = ''
                    ttl = 25.0
                    try:
                        name = psutil.Process(pid).name() or f'PID {pid}'
                    except psutil.NoSuchProcess:
                        name = f'PID {pid}（进程已退出）'
                        ttl = 4.0
                    except psutil.AccessDenied:
                        name = f'PID {pid}（无权限读取进程名）'
                        ttl = 30.0
                    except Exception:
                        name = f'PID {pid}'
                        ttl = 8.0
                    self._proc_cache[pid] = (name, now)
                    if len(self._proc_cache) > 4000:
                        for k in [k for k, v in self._proc_cache.items() if now - v[1] > 120]:
                            self._proc_cache.pop(k, None)
                    return name
    def _emit_event(self, ev: dict) -> None:
        self._dirty = True
        self._pending_ui_events.append(ev)
    def _add_event(self, **kwargs) -> dict:
        assert self.book is not None
        ev = self.book.add_event(**kwargs)
        self._emit_event(ev)
        return ev
    def _prepare_paths(self) -> None:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        history = self.log_dir / HISTORY_FOLDER
        history.mkdir(parents=True, exist_ok=True)
        main = self.log_dir / LOG_FILENAME
        if self.keep_archive and main.exists():
            try:
                if main.stat().st_size > 0:
                    ts = datetime.fromtimestamp(main.stat().st_mtime).strftime('%Y%m%d-%H%M%S')
                    cand = history / f'网络监听日志_{ts}.md'
                    n = 2
                    while cand.exists():
                        cand = history / f'网络监听日志_{ts}_{n}.md'
                        n += 1
                    try:
                        os.replace(main, cand)
                    except OSError:
                        shutil.copy2(main, cand)
                    self._archive_name = cand.name
            except OSError:
                self._archive_name = None
    def _run(self) -> None:
        try:
            self._run_inner()
        except Exception:
            self._fatal_error = traceback.format_exc()
            self._write_crash_error()
            self._ui({'type': 'fatal', 'error': self._fatal_error})
            if self.book is not None:
                try:
                    self.book.running = False
                    self.book.end_ts = now_ts()
                    self._write_log(force=True)
                except Exception:
                    pass
    def _write_crash_error(self) -> None:
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            with open(self.log_dir / '错误日志.txt', 'a', encoding='utf-8') as f:
                f.write(f'\n[{fmt_dt()}] {APP_NAME} 监控线程异常：\n{self._fatal_error}\n')
        except Exception:
            pass
    def _run_inner(self) -> None:
        self._prepare_paths()
        self.book = LogBook(self.log_dir, self.log_dir / HISTORY_FOLDER, self._archive_name)
        self._add_event(kind='system', label='系统', level='info', title='监听开始', process='—', target='—', detail=f'会话 {self.book.session_id}；日志将约每 {int(self.flush_interval)} 秒自动刷新', log_detail=False)
        self._write_log(force=True)
        try:
            snap = take_env_snapshot(self.proc_name)
            self.book.current_env = snap
            self.book.env_fp = snap['fp']
        except Exception as exc:
            self._add_event(kind='net', label='环境', level='warn', title='环境采集失败', process='—', target='—', detail=str(exc), log_detail=False)
        self._last_env_poll = time.monotonic()
        self._poll_connections(initial=True)
        self._last_conn_poll = time.monotonic()
        self._start_probe_round('启动')
        self._last_flush = time.monotonic()
        self._last_status = 0.0
        while not self.stop_event.is_set():
            self._drain_commands()
            now = time.monotonic()
            if now - self._last_conn_poll >= self.conn_interval:
                self._poll_connections(initial=False)
                self._last_conn_poll = time.monotonic()
            self._drain_probe_results()
            if now - self._last_env_poll >= self.env_interval:
                self._poll_env()
                self._last_env_poll = time.monotonic()
            for ev in self.book.maybe_reminders():
                self._emit_event(ev)
            if not self._round_active and (self._manual_pending or now - self._last_probe_start >= self.probe_interval):
                    reason = '手动' if self._manual_pending else '周期'
                    self._manual_pending = False
                    self._start_probe_round(reason)
            if self._dirty or now - self._last_flush >= self.flush_interval:
                self._write_log(force=False)
                self._last_flush = time.monotonic()
            if now - self._last_status >= STATUS_INTERVAL_SEC:
                self._push_status()
                self._last_status = now
            self.stop_event.wait(0.1)
        self._finalize()
    def _finalize(self) -> None:
        book = self.book
        if book is None:
            return
        else:
            try:
                self._drain_probe_results()
            except Exception:
                pass
            book.running = False
            book.end_ts = now_ts()
            if self._round_active:
                book.round_reason = f'{book.round_reason}（退出时本轮探测尚未完成）'.strip()
            book.probing = False
            ev = book.add_event(kind='system', label='系统', level='info', title='监听停止', process='—', target='—', detail=f'窗口关闭，本次会话结束，共运行 {fmt_hms(book.end_ts - book.start_ts)}', ts=book.end_ts, log_detail=False)
            self._emit_event(ev)
            self._write_log(force=True)
            self._push_status()
            self._ui({'type': 'stopped', 'log_path': str(book.log_path), 'error': book.last_write_error})
    def _drain_commands(self) -> None:
        while True:
            try:
                cmd = self.cmd_queue.get_nowait()
            except queue.Empty:
                return None
            if cmd == 'probe_now':
                self._manual_pending = True
            else:
                if cmd == 'stop':
                    self.stop_event.set()
    def _poll_env(self) -> None:
        book = self.book
        if book is None:
            return
        else:
            if book.current_env is None:
                try:
                    snap = take_env_snapshot(self.proc_name)
                    book.current_env = snap
                    book.env_fp = snap['fp']
                except Exception as exc:
                    book.last_write_error = f'采集网络环境失败：{exc}'
                    return
            else:
                try:
                    snap = take_env_snapshot(self.proc_name)
                except Exception as exc:
                    book.last_write_error = f'采集网络环境失败：{exc}'
                    return
                changes = describe_env_changes(book.current_env, snap)
                for ch in changes:
                    self._add_event(kind='net', label='环境变化', level=ch['level'], title=ch['title'], process='系统', target='网络环境', detail=ch['detail'], log_detail=False)
                book.current_env = snap
                book.env_fp = snap['fp']
    def _collect_connections(self) -> tuple[list[dict], set[tuple[int, int]]] | None:
        """返回标准化连接记录列表与监听端口集合；读取失败返回 None。"""
        try:
            conns = psutil.net_connections(kind='inet')
        except Exception:
            return None
        listening = set()
        rows = []
        for c in conns:
            try:
                pid = int(c.pid or 0)
                laddr = c.laddr
                raddr = c.raddr
                if pid in LOCAL_NOISE_PIDS or pid == os.getpid() or (not laddr):
                    continue
                else:
                    proto = 'tcp' if c.type == socket.SOCK_STREAM else 'udp'
                    if proto == 'tcp' and c.status == psutil.CONN_LISTEN:
                            listening.add((pid, int(laddr.port)))
                    if not raddr:
                        continue
                    else:
                        rip = raddr.ip
                        rport = int(raddr.port)
                        lip = laddr.ip
                        lport = int(laddr.port)
                        if not rip or not rport or ip_is_loopback(rip):
                            continue
                        else:
                            if proto == 'tcp':
                                status = c.status
                                if status not in (psutil.CONN_ESTABLISHED, psutil.CONN_SYN_SENT):
                                    continue
                                else:
                                    if status == psutil.CONN_ESTABLISHED and (pid, lport) in listening:
                                            continue
                            else:
                                status = 'UDP'
                            rows.append({'key': (pid, proto, lip, lport, rip, rport), 'pid': pid, 'proto': proto, 'lip': lip, 'lport': lport, 'rip': rip, 'rport': rport, 'status': status})
            except Exception:
                pass
        return (rows, listening)
    def _domain_hint(self, ip: str) -> str:
        domains = self._domain_ip_map.get(ip)
        if not domains:
            return ''
        else:
            ordered = [d for d in SITE_ORDER if d in domains]
            if not ordered:
                ordered = sorted(domains)
            shown = '、'.join(ordered[:3])
            return f'；IP 匹配探测域名：{shown}' if shown else ''
    def _dedupe_seen(self, table: dict, key: tuple, window: float) -> bool:
        """同一进程→同一目标在 window 秒内只记一次，返回 True 表示应跳过。"""
        now = time.monotonic()
        last = table.get(key)
        if last is not None and now - last < window:
            return True
        table[key] = now
        if len(table) > 3000:
            for k in [k for k, t in table.items() if now - t > window]:
                table.pop(k, None)
        return False
    def _poll_connections(self, initial: bool) -> None:
        book = self.book
        if book is None:
            return
        else:
            collected = self._collect_connections()
            if collected is None:
                return
            else:
                rows, _listening = collected
                cur = {}
                for r in rows:
                    cur[r['key']] = r
                if initial or self._prev_active is None:
                    baseline_est = baseline_syn = baseline_udp = 0
                    for key in sorted(cur, key=lambda k: (cur[k]['proto'], cur[k]['rip'], cur[k]['rport'], cur[k]['pid'])):
                        r = cur[key]
                        rec = {'status': r['status'], 'established': r['status'] == psutil.CONN_ESTABLISHED, 'pid': r['pid'], 'proto': r['proto']}
                        self._active_tracked[key] = rec
                        if r['proto'] == 'udp':
                            baseline_udp += 1
                        else:
                            if r['status'] == psutil.CONN_SYN_SENT:
                                baseline_syn += 1
                                self._add_event(kind='conn', label='连接', level='info', title='已有连接尝试', process=f"{self.proc_name(r['pid'])} (PID {r['pid']})", target=fmt_endpoint(r['rip'], r['rport']), detail=f"启动时该 TCP 连接正停留在 SYN_SENT（尚未建立），目标端口 {r['rport']}{self._domain_hint(r['rip'])}", ts=now_ts(), log_detail=True)
                            else:
                                baseline_est += 1
                    self._add_event(kind='system', label='系统', level='info', title='连接基线', process='—', target='—', detail=f'启动时已有对外连接：TCP 已建立 {baseline_est} 条（不逐条列出）、TCP 尝试中 {baseline_syn} 条（已记录）、UDP 端点 {baseline_udp} 条；之后的新连接将逐条记录', log_detail=False)
                    self._prev_active = cur
                else:
                    prev = self._prev_active
                    new_keys = [k for k in cur if k not in prev]
                    gone_keys = [k for k in prev if k not in cur]
                    for key in sorted(new_keys, key=lambda k: (cur[k]['proto'], cur[k]['rip'], cur[k]['rport'], cur[k]['pid'])):
                        r = cur[key]
                        pname = self.proc_name(r['pid'])
                        base = _proc_base(pname)
                        target = fmt_endpoint(r['rip'], r['rport'])
                        proc = f"{pname} (PID {r['pid']})"
                        dedupe_key = (base.lower(), r['proto'], r['rip'], r['rport'])
                        if r['proto'] == 'udp':
                            if not self._dedupe_seen(self._conn_recent, dedupe_key, CONN_DEDUP_SEC):
                                self._add_event(kind='udp', label='UDP', level='info', title='UDP 端点', process=proc, target=target, detail='新出现的对外 UDP 端点', ts=now_ts(), log_detail=True)
                            else:
                                book.suppressed_events += 1
                            self._active_tracked[key] = {'status': 'UDP', 'established': True, 'pid': r['pid'], 'proto': 'udp'}
                        else:
                            if r['status'] == psutil.CONN_SYN_SENT:
                                if not self._dedupe_seen(self._conn_recent, dedupe_key, CONN_DEDUP_SEC):
                                    self._add_event(kind='conn', label='连接', level='info', title='发起连接', process=proc, target=target, detail=f"TCP 正在建立（SYN_SENT），目标端口 {r['rport']}{self._domain_hint(r['rip'])}", ts=now_ts(), log_detail=True)
                                else:
                                    book.suppressed_events += 1
                                self._active_tracked[key] = {'status': 'SYN_SENT', 'established': False, 'pid': r['pid'], 'proto': 'tcp'}
                            else:
                                if not self._dedupe_seen(self._conn_recent, dedupe_key, CONN_DEDUP_SEC):
                                    self._add_event(kind='conn', label='连接', level='info', title='建立连接', process=proc, target=target, detail=f"TCP 已建立，目标端口 {r['rport']}{self._domain_hint(r['rip'])}", ts=now_ts(), log_detail=True)
                                else:
                                    book.suppressed_events += 1
                                self._active_tracked[key] = {'status': psutil.CONN_ESTABLISHED, 'established': True, 'pid': r['pid'], 'proto': 'tcp'}
                    for key, r in cur.items():
                        if key in prev and r['proto'] == 'tcp':
                                rec = self._active_tracked.get(key, {'established': False, 'pid': r['pid'], 'proto': 'tcp'})
                                if r['status'] == psutil.CONN_ESTABLISHED and (not rec.get('established')):
                                        rec['established'] = True
                                        pname = self.proc_name(r['pid'])
                                        dedupe_key = (_proc_base(pname).lower(), 'tcp', r['rip'], r['rport'])
                                        if not self._dedupe_seen(self._conn_recent, dedupe_key, CONN_DEDUP_SEC):
                                            self._add_event(kind='conn', label='连接', level='info', title='连接建立', process=f"{pname} (PID {r['pid']})", target=fmt_endpoint(r['rip'], r['rport']), detail=f"此前的 TCP 尝试已建立连接，目标端口 {r['rport']}", ts=now_ts(), log_detail=True)
                                        else:
                                            book.suppressed_events += 1
                                rec['status'] = r['status']
                                self._active_tracked[key] = rec
                    for key in gone_keys:
                        rec = self._active_tracked.pop(key, None)
                        if rec and rec.get('proto') == 'tcp' and (not rec.get('established')):
                                    old = prev.get(key, {})
                                    ip = key[4]
                                    if old.get('status') == psutil.CONN_SYN_SENT:
                                        pid = rec.get('pid', key[0])
                                        pname = self.proc_name(pid)
                                        fail_key = (_proc_base(pname).lower(), ip, key[5])
                                        if not self._dedupe_seen(self._failure_recent, fail_key, CONN_DEDUP_SEC):
                                            detail = f'TCP 连接停留在 SYN_SENT 后消失（可能超时或被拦截），目标端口 {key[5]}{self._domain_hint(ip)}'
                                            self._add_event(kind='conn', label='连接异常', level='warn', title='连接未建立', process=f'{pname} (PID {pid})', target=fmt_endpoint(ip, key[5]), detail=detail, ts=now_ts(), log_detail=True)
                                        else:
                                            book.suppressed_events += 1
                    self._prev_active = cur
    def _start_probe_round(self, reason: str) -> None:
        book = self.book
        if book is None:
            return
        else:
            self._round_id += 1
            rid = self._round_id
            self._round_active = True
            self._round_pending_domains = set(SITE_ORDER)
            book.probing = True
            book.round_reason = reason
            book.round_total = len(SITE_ORDER)
            book.round_done = 0
            book.last_round_started_ts = now_ts()
            self._last_probe_start = time.monotonic()
            def worker(site: dict, round_id: int) -> None:
                try:
                    res = probe_domain(site)
                except Exception as exc:
                    res = {'label': site['label'], 'domain': site['domain'], 'ts': now_ts(), 'time_str': fmt_clock(), 'status': 'ERR', 'status_label': '不可用', 'status_text': '探测程序异常', 'latency_ms': 0, 'total_ms': 0, 'dns_ms': 0, 'dns_a': [], 'dns_aaaa': [], 'dns_err_a': None, 'dns_err_aaaa': None, 'attempts': [], 'summary': f'探测程序异常：{exc}', 'fingerprint': f'ERR|exc|{exc}', 'fail_sig': f'ERR|exc|{exc}'}
                res['round_id'] = round_id
                res['trigger'] = reason
                self.probe_results.put(res)
            for site in PROBE_SITES:
                t = threading.Thread(target=worker, args=(site, rid), name=f"Probe-{site['domain']}", daemon=True)
                t.start()
    def _drain_probe_results(self) -> None:
        book = self.book
        if book is None:
            return
        while True:
            try:
                res = self.probe_results.get_nowait()
            except queue.Empty:
                break
            if res.get('round_id') != self._round_id:
                continue
            domain = res['domain']
            if domain in self._round_pending_domains:
                self._round_pending_domains.discard(domain)
                book.round_done += 1
            for ev in book.apply_probe_result(res):
                self._emit_event(ev)
            ip_map = {}
            for other in book.probes.values():
                for ip in list(other.get('dns_a', [])) + list(other.get('dns_aaaa', [])):
                    ip_map.setdefault(ip, set()).add(other['domain'])
            self._domain_ip_map = ip_map
            if not self._round_pending_domains:
                self._round_active = False
                book.probing = False
        if self._round_active and not self._round_pending_domains:
            self._round_active = False
            book.probing = False
    def _write_log(self, force: bool) -> None:
        book = self.book
        if book is None:
            return
        text = book.render()
        tmp = book.log_path.with_name(f'.{LOG_FILENAME}.{os.getpid()}.tmp')
        try:
            book.log_dir.mkdir(parents=True, exist_ok=True)
            with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
                f.write(text)
            os.replace(tmp, book.log_path)
            book.last_write_ts = now_ts()
            book.last_write_error = ''
            self._dirty = False
        except OSError as exc:
            book.last_write_error = f'写日志失败：{exc}'
            try:
                with open(book.log_path, 'w', encoding='utf-8', newline='\n') as f:
                    f.write(text)
                book.last_write_ts = now_ts()
                book.last_write_error = ''
                self._dirty = False
            except OSError as exc2:
                book.last_write_error = f'写日志失败：{exc2}'
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
    def _push_status(self) -> None:
        book = self.book
        if book is None:
            return
        sent = 0
        while self._pending_ui_events and sent < 300:
            ev = self._pending_ui_events.popleft()
            self._ui({'type': 'event', 'event': ev})
            sent += 1
        probes = []
        for domain in SITE_ORDER:
            probes.append(book.probes.get(domain))
        env_lines = format_env_panel(book.current_env)
        self._ui({
            'type': 'status',
            'running': book.running,
            'elapsed': (book.end_ts or now_ts()) - book.start_ts,
            'session_id': book.session_id,
            'started_str': fmt_dt(book.start_ts),
            'log_path': str(book.log_path),
            'log_dir': str(book.log_dir),
            'probes': probes,
            'env_lines': env_lines,
            'probing': bool(book.probing),
            'round_reason': book.round_reason,
            'round_done': book.round_done,
            'round_total': book.round_total,
            'stats': {
                'conn': book.conn_events,
                'udp': book.udp_events,
                'warn': book.warn_events,
                'error': book.error_events,
                'total': book.events_total,
                'detail': len(book.detail_events),
                'suppressed': book.suppressed_events,
                'anomalies': len(book.anomalies),
                'timeline': len(book.timeline),
                'archived': book.archived_conns,
                'env_changes': book.env_changes_count,
            },
            'last_write': fmt_dt(book.last_write_ts) if book.last_write_ts else '尚未写入',
            'last_write_clock': fmt_clock(book.last_write_ts) if book.last_write_ts else '—',
            'write_error': book.last_write_error,
            'archived_name': book.archived_name or '',
            'env_changed_at': book.timeline[-1]['time'] if book.timeline else '',
            'admin': book.admin,
        })
if __name__ == '__main__':
    import sys
    secs = float(sys.argv[1]) if len(sys.argv) > 1 else 8.0
    out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).resolve().parent / '_test_log'
    q: queue.Queue = queue.Queue()
    m = Monitor(log_dir=out_dir, ui_queue=q, keep_archive=False)
    m.start()
    deadline = time.time() + secs
    while time.time() < deadline and m.is_alive():
        time.sleep(0.2)
    m.request_stop()
    m.thread.join(timeout=8)
    time.sleep(0.3)
    while not q.empty():
        msg = q.get_nowait()
        if msg.get('type') == 'status':
            print('STATUS', msg['stats'], 'probing', msg['probing'])
            for ln in msg['env_lines']:
                print('  ENV', ln[0], ln[1])
    print('log:', out_dir / LOG_FILENAME, 'exists:', (out_dir / LOG_FILENAME).exists())
    if m._fatal_error:
        print('FATAL:', m._fatal_error)
