# Decompiled with PyLingual (https://pylingual.io)
# Internal filename: 'netguard_core.py'
# Bytecode version: 3.12.0rc2 (3531)
# Source timestamp: 1970-01-01 00:00:00 UTC (0)

"""网络动态优化核心引擎（Chrome 安全 DNS 动态守护 + 动态优化策略）。

针对本机监听日志暴露的问题：
    系统 DNS 对 x.com / chatgpt.com / google 等国外域名频繁返回被污染/伪造的地址
    （包括伪造的 IPv6 地址，如 2a03:2880:...:face:b00c、2001::1 等）。Chrome 解析到
    这些错误 IP 后，出现 TLS 证书不匹配、握手被重置或 TCP 超时，表现为“上了一会网
    之后很多国外网站打不开”；同时 IPv6 线路不可用，Chrome 尝试伪造 IPv6 时会卡住数秒。

本模块的优化措施：
    1) 管理员权限下为 Chrome 写入策略：
         HKLM\\Software\\Policies\\Google\\Chrome
           DnsOverHttpsMode      = secure
           DnsOverHttpsTemplates = https://1.1.1.1/dns-query   （或 8.8.8.8）
       Chrome 之后只走 DoH（经当前可用的隧道）解析，完全绕开被污染的系统 DNS。
    2) 动态守护：持续探测 DoH 可达性；隧道断开或 DoH 不可达时自动把 Chrome 切回
       系统 DNS（DnsOverHttpsMode=off），恢复后自动切回安全 DNS，避免“全部打不开”。
    3) 持续把诊断结论、措施、站点比对各事件写入 优化日志.md（约每 2 秒刷新）。
    4) 正常退出或用户点“一键恢复默认”时，把上述两个注册表值还原为程序启动前的状态。
    5) 动态优化策略（strategy_store）：监测站点列表、检测到新 DNS 污染时自动刷新 DNS 缓存、
       Chrome DoH 节点覆盖、IPv4 优先等，可由界面或 DeepSeek 动态增删并实时生效。
    6) 网络优化日志（optlog）：把实时发现的问题、原因与解决策略按时间戳写入 网络优化日志.md，
       供软件与 DeepSeek 分析模块随时读取。
"""
from __future__ import annotations
import base64
import ctypes
import http.client
import json
import os
import queue
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import traceback
import winreg
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from datetime import datetime
from pathlib import Path
from netwatch_core import default_route_brief, fmt_clock, fmt_dt, get_adapters, get_effective_routes, is_admin, md_cell, now_ts
from optlog import OptimizationLog
from strategy_store import STRATEGY_FILENAME, StrategyStore, describe_action
APP_NAME = '网络动态优化工具'
APP_VERSION = '2.1.0'
FOLDER_NAME = '网络动态优化'
LOG_FILENAME = '优化日志.md'
HISTORY_FOLDER = '历史日志'
STATE_FILENAME = '运行状态.json'
ERROR_LOG_FILENAME = '错误日志.txt'
CHROME_POLICY_SUBKEY = 'Software\\Policies\\Google\\Chrome'
POLICY_VALUES = ('DnsOverHttpsMode', 'DnsOverHttpsTemplates')
DOH_ENDPOINTS = [('Cloudflare', '1.1.1.1'), ('Google', '8.8.8.8')]
DEFAULT_ENDPOINT_IP = '1.1.1.1'
PROBE_DOMAIN = 'x.com'
SITES = [{'domain': 'x.com', 'label': 'X（推特）'}, {'domain': 'www.x.com', 'label': 'X 主页 www'}, {'domain': 'chatgpt.com', 'label': 'ChatGPT'}, {'domain': 'auth.openai.com', 'label': 'OpenAI 登录'}, {'domain': 'api.openai.com', 'label': 'OpenAI API'}, {'domain': 'www.google.com', 'label': 'Google'}, {'domain': 'www.youtube.com', 'label': 'YouTube'}, {'domain': 'github.com', 'label': 'GitHub'}, {'domain': 'en.wikipedia.org', 'label': '维基百科'}, {'domain': 'www.instagram.com', 'label': 'Instagram'}, {'domain': 'claude.ai', 'label': 'Claude'}]
DOH_PROBE_INTERVAL = 5.0
DIAG_INTERVAL = 45.0
TUNNEL_POLL_INTERVAL = 3.0
LOG_FLUSH_INTERVAL = 2.0
DOH_TIMEOUT = 5.0
TLS_TIMEOUT = 2.2
SYS_WAIT_MAX = 8.0
TLS_WAIT_MAX = 6.0
TLS_CACHE_TTL = 150.0
EVENT_LIMIT = 400
SLOW_SYS_MS = 3000
VERDICT_TEXT = {'poisoned': '污染', 'blocked': '解析失败', 'slow': '解析缓慢', 'clean': '正常', 'nodata': '无记录', 'unknown': '未知'}
LEVEL_TEXT = {'info': '信息', 'good': '成功', 'warn': '警告', 'error': '错误'}
def default_log_dir() -> Path:
    """绿色模式：日志就放在 exe 所在目录。"""
    if getattr(sys, 'frozen', False):
        return Path(sys.executable).resolve().parent
    else:
        return Path(__file__).resolve().parent.parent / 'release' / FOLDER_NAME
def fmt_hms(seconds: float) -> str:
    seconds = max(0, int(seconds))
    return f'{seconds // 3600:02d}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}'
def _short(text, limit: int) -> str:
    text = str(text)
    if len(text) <= limit:
        return text
    else:
        return text[:limit - 1] + '…'
def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + '.tmp')
    tmp.write_text(text, encoding='utf-8')
    os.replace(tmp, path)
def _ep_name(ip: str) -> str:
    for name, endpoint_ip in DOH_ENDPOINTS:
        if endpoint_ip == ip:
            return name
    return ip
CREATE_NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 134217728)
def chrome_running() -> bool:
    """是否有 Chrome 进程正在运行（决定是否需要提示/重启 Chrome 使新策略立即生效）。"""
    try:
        out = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq chrome.exe', '/NH', '/FO', 'CSV'], capture_output=True, text=True, errors='replace', creationflags=CREATE_NO_WINDOW, timeout=5).stdout.lower()
        return '\"chrome.exe\"' in out
    except Exception:
        return False
def find_chrome_exe() -> str:
    """定位 chrome.exe 路径（优先注册表 App Paths）。"""
    try:
        k = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\chrome.exe',
        )
        p = str(winreg.QueryValue(k, None) or '').strip('"')
        if p and os.path.exists(p):
            return p
    except Exception:
        pass
    bases = [
        os.environ.get('PROGRAMFILES', 'C:\\Program Files'),
        os.environ.get('PROGRAMFILES(X86)', 'C:\\Program Files (x86)'),
        os.path.join(os.environ.get('LOCALAPPDATA', ''), 'Google') if os.environ.get('LOCALAPPDATA') else '',
    ]
    candidates = []
    for b in bases:
        if not b:
            continue
        if b.lower().endswith('\\google'):
            candidates.append(os.path.join(b, 'Chrome', 'Application', 'chrome.exe'))
        else:
            candidates.append(os.path.join(b, 'Google', 'Chrome', 'Application', 'chrome.exe'))
    for p in candidates:
        if os.path.exists(p):
            return p
    return ''
_SYS_POOL = ThreadPoolExecutor(max_workers=12, thread_name_prefix='guard-sysdns')
_TLS_POOL = ThreadPoolExecutor(max_workers=12, thread_name_prefix='guard-tls')
def system_resolve(host: str) -> dict:
    """调用系统解析器（会合并各网卡 DNS，与 Chrome 普通模式看到的结果一致）。"""
    started = time.perf_counter()
    out = {'v4': [], 'v6': [], 'ok': False, 'err': '', 'ms': 0}
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for fam, _type, _proto, _canon, sa in infos:
            ip = sa[0]
            if fam == socket.AF_INET:
                if ip not in out['v4']:
                    out['v4'].append(ip)
            else:
                if fam == socket.AF_INET6:
                    if ip not in out['v6']:
                        out['v6'].append(ip)
        out['ok'] = bool(out['v4'] or out['v6'])
        if not out['ok']:
            out['err'] = '没有解析结果'
    except socket.gaierror as exc:
        out['err'] = f"解析失败（错误码 {getattr(exc, 'errno', '?')}）"
    except OSError as exc:
        out['err'] = f'解析异常：{exc}'
    out['ms'] = int((time.perf_counter() - started) * 1000)
    return out
class DohError(Exception):
    pass
def _encode_dns_query(host: str, qtype: int) -> bytes:
    qid = struct.unpack('>H', os.urandom(2))[0]
    header = struct.pack('>HHHHHH', qid, 256, 1, 0, 0, 0)
    labels = [p for p in host.rstrip('.').split('.') if p]
    q = b''.join((bytes([len(p)]) + p.encode('ascii') for p in labels)) + b'\x00'
    return header + q + struct.pack('>HH', qtype, 1)
def _skip_dns_name(data: bytes, offset: int) -> int:
    i = offset
    n = len(data)
    while i < n:
        length = data[i]
        if length == 0:
            return i + 1
        if length & 192 == 192:
            return i + 2
        i += 1 + length
    return i
def _parse_dns_response(data: bytes) -> dict:
    if len(data) < 12:
        raise DohError('DNS 响应过短')
    else:
        flags, qdcount, ancount = struct.unpack_from('>HHH', data, 2)
        rcode = flags & 15
        i = 12
        for _ in range(qdcount):
            i = _skip_dns_name(data, i) + 4
        ips = []
        for _ in range(ancount):
            i = _skip_dns_name(data, i)
            if i + 10 > len(data):
                break
            else:
                typ, _cls, _ttl, rdlen = struct.unpack_from('>HHIH', data, i)
                i += 10
                if i + rdlen > len(data):
                    break
                else:
                    if typ == 1 and rdlen == 4:
                        ips.append(socket.inet_ntoa(data[i:i + 4]))
                    else:
                        if typ == 28 and rdlen == 16:
                                ips.append(socket.inet_ntop(socket.AF_INET6, data[i:i + 16]))
                    i += rdlen
        return {'rcode': rcode, 'ips': ips}
class DohClient:
    """到单个 DoH 节点（IP 直连，证书按 IP 校验）的客户端，带长连接复用。"""
    def __init__(self, ip: str, timeout: float=DOH_TIMEOUT):
        self.ip = ip
        self.timeout = timeout
        self._conn = None
        self._lock = threading.Lock()
    def close(self) -> None:
        with self._lock:
            self._close_locked()
    def _close_locked(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
    def query(self, host: str, qtype: str='A') -> dict:
        qtype_num = 1 if qtype == 'A' else 28
        raw = _encode_dns_query(host, qtype_num)
        url = '/dns-query?dns=' + base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')
        headers = {'accept': 'application/dns-message', 'user-agent': 'NetGuard/1.0'}
        last = None
        with self._lock:
            for _attempt in (0, 1):
                started = time.perf_counter()
                try:
                    if self._conn is None:
                        ctx = ssl.create_default_context()
                        self._conn = http.client.HTTPSConnection(self.ip, 443, timeout=self.timeout, context=ctx)
                        self._conn.connect()
                    self._conn.request('GET', url, headers=headers)
                    resp = self._conn.getresponse()
                    body = resp.read()
                    if resp.status != 200:
                        raise DohError(f'HTTP {resp.status}')
                    res = _parse_dns_response(body)
                    res['ms'] = int((time.perf_counter() - started) * 1000)
                    res['ip'] = self.ip
                    return res
                except Exception as exc:
                    last = exc
                    self._close_locked()
        if isinstance(last, DohError):
            raise last
        if isinstance(last, (socket.timeout, TimeoutError)):
            raise DohError('连接超时')
        if isinstance(last, ssl.SSLError):
            raise DohError(f'TLS 异常：{_short(last, 60)}')
        raise DohError(f'{type(last).__name__}: {_short(last, 80)}')
def resolve_doh(client: DohClient, host: str) -> dict:
    """用安全 DNS 同时查询 A 与 AAAA，返回干净结果。"""
    started = time.perf_counter()
    out = {'v4': [], 'v6': [], 'ok': False, 'err': '', 'v6_err': '', 'ms': 0}
    try:
        ra = client.query(host, 'A')
        out['v4'] = ra['ips']
    except DohError as exc:
        out['err'] = str(exc)
        out['ms'] = int((time.perf_counter() - started) * 1000)
        return out
    try:
        rb = client.query(host, 'AAAA')
        out['v6'] = rb['ips']
    except DohError as exc:
        out['v6_err'] = str(exc)
    out['ok'] = True
    out['ms'] = int((time.perf_counter() - started) * 1000)
    return out
_tls_cache: dict[tuple[str, str], tuple[float, dict]] = {}
_tls_cache_lock = threading.Lock()
def _tls_probe_uncached(ip: str, host: str, timeout: float=TLS_TIMEOUT) -> dict:
    family = socket.AF_INET6 if ':' in ip else socket.AF_INET
    started = time.perf_counter()
    stage = 'tcp'
    sock = None
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, 443))
        stage = 'tls'
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(sock, server_hostname=host):
            sock = None
        return {'ok': True, 'stage': 'ok', 'reason': '可正常访问', 'ms': int((time.perf_counter() - started) * 1000)}
    except ssl.SSLCertVerificationError:
        return {'ok': False, 'stage': 'tls', 'reason': '证书不匹配', 'ms': int((time.perf_counter() - started) * 1000)}
    except (socket.timeout, TimeoutError):
        reason = '连接超时' if stage == 'tcp' else 'TLS 握手超时'
        return {'ok': False, 'stage': stage, 'reason': reason, 'ms': int((time.perf_counter() - started) * 1000)}
    except ConnectionResetError:
        return {'ok': False, 'stage': stage, 'reason': '连接被重置', 'ms': int((time.perf_counter() - started) * 1000)}
    except ssl.SSLError:
        return {'ok': False, 'stage': stage, 'reason': 'TLS 握手失败', 'ms': int((time.perf_counter() - started) * 1000)}
    except OSError:
        return {'ok': False, 'stage': stage, 'reason': '无法连接', 'ms': int((time.perf_counter() - started) * 1000)}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
def tls_probe(ip: str, host: str, timeout: float=TLS_TIMEOUT) -> dict:
    key = (host, ip)
    now = time.time()
    with _tls_cache_lock:
        hit = _tls_cache.get(key)
        if hit and now - hit[0] < TLS_CACHE_TTL:
            return hit[1]
    res = _tls_probe_uncached(ip, host, timeout)
    with _tls_cache_lock:
        if len(_tls_cache) > 1200:
            _tls_cache.clear()
        _tls_cache[key] = (now, res)
    return res
def pick_check_ips(sysr: dict, doh_set: set[str]) -> list[str]:
    """从系统解析结果中挑出“安全 DNS 没返回”的地址去验证，每族最多 2 个。"""
    extra_v4 = [ip for ip in sysr.get('v4', []) if ip not in doh_set]
    extra_v6 = [ip for ip in sysr.get('v6', []) if ip not in doh_set]
    return extra_v4[:2] + extra_v6[:2]
def classify_site(site: dict, sysr: dict, dohr: dict | None, tls_map: dict[str, dict], ts: float) -> dict:
    """综合系统解析、安全解析与 TLS 验证结果，给出判定。"""
    domain = site['domain']
    rec = {'domain': domain, 'label': site['label'], 'ts': ts, 'time': fmt_clock(ts), 'sys_v4': list(sysr.get('v4', [])), 'sys_v6': list(sysr.get('v6', [])), 'sys_ms': int(sysr.get('ms', 0)), 'sys_ok': bool(sysr.get('ok')), 'sys_err': sysr.get('err', ''), 'doh_v4': [], 'doh_v6': [], 'doh_ms': 0, 'doh_err': '', 'verdict': 'unknown', 'verdict_text': VERDICT_TEXT['unknown'], 'bad_ips': [], 'good_ips': [], **{'summary': ''}}
    sys_ips = rec['sys_v4'] + rec['sys_v6']
    if not dohr or not dohr.get('ok'):
        rec['doh_err'] = (dohr or {}).get('err', '安全 DNS 不可用')
        rec['summary'] = '安全 DNS 不可用，无法与系统 DNS 比对'
        return rec
    else:
        rec['doh_v4'] = list(dohr.get('v4', []))
        rec['doh_v6'] = list(dohr.get('v6', []))
        rec['doh_ms'] = int(dohr.get('ms', 0))
        doh_set = set(rec['doh_v4']) | set(rec['doh_v6'])
        if not sys_ips:
            if doh_set:
                rec['verdict'] = 'blocked'
                rec['summary'] = f"系统 DNS 解析失败（{rec['sys_err'] or '无结果'}）；安全 DNS 可解析出 {len(doh_set)} 个地址"
            else:
                rec['verdict'] = 'nodata'
                rec['summary'] = '系统 DNS 与安全 DNS 均没有解析结果'
            rec['verdict_text'] = VERDICT_TEXT[rec['verdict']]
            return rec
        else:
            extra = [ip for ip in sys_ips if ip not in doh_set]
            bad = []
            good = []
            for ip in pick_check_ips(sysr, doh_set):
                r = tls_map.get(ip)
                if r is None:
                    continue
                else:
                    if r.get('ok'):
                        good.append(ip)
                    else:
                        bad.append({'ip': ip, 'reason': r.get('reason', '无法连接'), 'stage': r.get('stage', '')})
            if bad:
                rec['verdict'] = 'poisoned'
                rec['bad_ips'] = bad
                rec['good_ips'] = good
                bad_txt = '、'.join(f"{b['ip']} {b['reason']}" for b in bad[:2])
                doh_txt = '、'.join(list(rec['doh_v4'])[:2] + list(rec['doh_v6'])[:1]) or '（无记录）'
                rec['summary'] = f'系统 DNS 返回 {len(extra)} 个异常地址（{bad_txt}）；安全 DNS 解析为 {doh_txt}'
            else:
                if rec['sys_ms'] >= SLOW_SYS_MS:
                    rec['verdict'] = 'slow'
                    rec['good_ips'] = good
                    rec['summary'] = f"系统 DNS 解析耗时 {rec['sys_ms'] / 1000:.1f} 秒（过慢）；安全 DNS 仅 {rec['doh_ms']} ms"
                else:
                    rec['verdict'] = 'clean'
                    rec['good_ips'] = good
                    if not extra:
                        rec['summary'] = f'系统 DNS 与安全 DNS 一致（{len(sys_ips)} 个地址）'
                    else:
                        rec['summary'] = f'系统 DNS 多出 {len(extra)} 个地址，已验证可正常访问（CDN 轮换）'
            rec['verdict_text'] = VERDICT_TEXT[rec['verdict']]
            return rec
def _policy_key_path() -> tuple[int, str]:
    """默认 HKLM\\Software\\Policies\\Google\\Chrome；单元测试可用环境变量指到 HKCU 下的测试键。"""
    root = winreg.HKEY_CURRENT_USER if os.environ.get('NETGUARD_TEST_POLICY_ROOT') == 'HKCU' else winreg.HKEY_LOCAL_MACHINE
    sub = os.environ.get('NETGUARD_TEST_POLICY_SUBKEY') or CHROME_POLICY_SUBKEY
    return (root, sub)
def policy_reg_path_text() -> str:
    return 'HKLM\\' + CHROME_POLICY_SUBKEY
def read_policy_values() -> dict:
    root, sub = _policy_key_path()
    out = {name: {'present': False, 'value': None, 'type': None} for name in POLICY_VALUES}
    try:
        key = winreg.OpenKey(root, sub, 0, winreg.KEY_READ)
    except OSError:
        return out
    try:
        for name in POLICY_VALUES:
            try:
                value, vtype = winreg.QueryValueEx(key, name)
                out[name] = {'present': True, 'value': value, 'type': vtype}
            except FileNotFoundError:
                pass
            else:
                pass
    finally:
        winreg.CloseKey(key)
    return out
def _delete_value_quiet(key, name: str) -> None:
    try:
        winreg.DeleteValue(key, name)
    except FileNotFoundError:
        return None
def write_policy_values(mode: str | None, templates: str | None) -> None:
    root, sub = _policy_key_path()
    key = winreg.CreateKeyEx(root, sub, 0, winreg.KEY_SET_VALUE | winreg.KEY_READ)
    try:
        if mode is None:
            _delete_value_quiet(key, 'DnsOverHttpsMode')
        else:
            winreg.SetValueEx(key, 'DnsOverHttpsMode', 0, winreg.REG_SZ, mode)
        if templates is None:
            _delete_value_quiet(key, 'DnsOverHttpsTemplates')
        else:
            winreg.SetValueEx(key, 'DnsOverHttpsTemplates', 0, winreg.REG_SZ, templates)
    finally:
        winreg.CloseKey(key)
def restore_policy_values(original: dict) -> None:
    """按“写入前快照”恢复两个策略值：原来不存在则删除，原来有则写回原值。"""
    root, sub = _policy_key_path()
    try:
        key = winreg.OpenKey(root, sub, 0, winreg.KEY_SET_VALUE | winreg.KEY_READ)
    except FileNotFoundError:
        return
    try:
        for name in POLICY_VALUES:
            item = (original or {}).get(name) or {'present': False}
            if item.get('present'):
                vtype = item.get('type') or winreg.REG_SZ
                winreg.SetValueEx(key, name, 0, vtype, item.get('value'))
            else:
                _delete_value_quiet(key, name)
    finally:
        winreg.CloseKey(key)
def _empty_original() -> dict:
    return {name: {'present': False, 'value': None, 'type': None} for name in POLICY_VALUES}
def flush_system_dns(admin: bool | None=None) -> bool:
    try:
        dnsapi = ctypes.WinDLL('dnsapi')
        dnsapi.DnsFlushResolverCache.restype = ctypes.c_uint32
        if dnsapi.DnsFlushResolverCache():
            return True
    except Exception:
        pass
    try:
        flags = 134217728 if os.name == 'nt' else 0
        r = subprocess.run(['ipconfig', '/flushdns'], capture_output=True, timeout=10, creationflags=flags)
        return r.returncode == 0
    except Exception:
        return False
def check_ipv4_preferred() -> dict:
    """解析 netsh 前缀策略，判断系统是否已优先 IPv4（::ffff:0:0/96 优先级高于 ::/0）。"""
    res = {'known': False, 'ipv4_preferred': None, 'map_prec': None, 'v6_prec': None, 'detail': ''}
    try:
        flags = 134217728
        r = subprocess.run(['netsh', 'interface', 'ipv6', 'show', 'prefixpolicies'], capture_output=True, timeout=10, creationflags=flags)
        raw = r.stdout or b''
        text = None
        for enc in ['gbk', 'mbcs', 'utf-8']:
            try:
                text = raw.decode(enc)
            except Exception:
                pass
            else:
                break
        if not text:
            return res
        else:
            prec = {}
            for line in text.splitlines():
                m = re.match('^\\s*(\\d+)\\s+(\\d+)\\s+(\\S+)\\s*$', line)
                if m:
                    prec[m.group(3).lower()] = int(m.group(1))
            v4 = prec.get('::ffff:0:0/96')
            v6 = prec.get('::/0')
            if v4 is not None and v6 is not None:
                    res.update({'known': True, 'map_prec': v4, 'v6_prec': v6, 'ipv4_preferred': v4 > v6, 'detail': f'IPv4 映射前缀优先级 {v4}，IPv6 默认前缀优先级 {v6}'})
    except Exception as exc:
        res['detail'] = f'检测失败：{exc}'
    return res
class GuardEngine:
    """后台守护引擎：探测 + 比对 + 自动写入/恢复 Chrome 策略 + 刷新 Markdown 日志。"""
    def __init__(
        self,
        log_dir: Path | str | None = None,
        ui_queue: queue.Queue | None = None,
        auto_guard: bool = True,
        diag_interval: float = DIAG_INTERVAL,
        probe_interval: float = DOH_PROBE_INTERVAL,
        admin: bool | None = None,
        archive_old_log: bool = True,
    ):
        self.log_dir = Path(log_dir) if log_dir else default_log_dir()
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.log_dir / LOG_FILENAME
        self.state_path = self.log_dir / STATE_FILENAME
        self.optlog = OptimizationLog(self.log_dir)
        self.strategies = StrategyStore(self.log_dir / STRATEGY_FILENAME)
        self._strategy_rev = self.strategies.revision
        self._sites_cache = self._build_sites()
        self._poison_logged = set()
        self._last_poison_flush = 0.0
        self._ipv4_warned = False
        self._last_strategy_refresh = 0.0
        self.ui_queue = ui_queue
        self.auto_guard = bool(auto_guard)
        self.diag_interval = float(diag_interval)
        self.probe_interval = float(probe_interval)
        if admin is None:
            self.admin = is_admin() or os.environ.get('NETGUARD_TEST_ADMIN') == '1'
        else:
            self.admin = bool(admin)
        self._archive_old_log_enabled = archive_old_log
        self._lock = threading.RLock()
        self._action_lock = threading.RLock()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = None
        self.started_at = now_ts()
        self._session = 'G-' + time.strftime('%Y%m%d-%H%M%S')
        self._archived_name = ''
        self._events = []
        self._events_seq = 0
        self._log_error = ''
        self._log_last_write = 0.0
        self._doh_clients = {}
        self._active_ip = DEFAULT_ENDPOINT_IP
        self._doh_healthy = False
        self._doh_ms = 0
        self._doh_err = ''
        self._doh_checked_at = 0.0
        self._candidates = {}
        self._tunnel = {}
        self._ipv4_pref = {'known': False, 'ipv4_preferred': None, 'detail': ''}
        self._ipv4_checked_at = 0.0
        self._policy = read_policy_values()
        self._managed = False
        self._original = _empty_original()
        self._applied_mode = None
        self._applied_tpl = None
        self._policy_write_error = ''
        self._write_backoff_until = 0.0
        self._adjust_count = 0
        self._flush_count = 0
        self._diagnosis = None
        self._diag_running = False
        self._poison_sig = None
        self._chrome_running = False
        self._chrome_checked_at = 0.0
        self._chrome_restart_hinted = False
        self._pending_diag = False
        self._pending_flush = False
        self._pending_undo = False
        self._pending_reconcile = False
        self._last_diag = 0.0
        self._last_probe = 0.0
        self._last_tunnel = 0.0
        self._last_reconcile = 0.0
    def start(self) -> None:
        if self._thread is not None:
            return
        else:
            self._thread = threading.Thread(target=self._run, name='guard-engine', daemon=True)
            self._thread.start()
    def stop(self, restore_on_exit: bool=True) -> None:
        """停止守护；正常退出时把 Chrome 策略恢复为启动前的状态。"""
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=12.0)
            self._thread = None
        with self._action_lock:
            if restore_on_exit and self._managed:
                if not self.admin:
                    self._add_event('退出', '程序退出：无管理员权限，未能恢复 Chrome 策略；请以管理员身份重新打开并点“一键恢复默认”', 'warn')
                else:
                    try:
                        restore_policy_values(self._original)
                        self._policy = read_policy_values()
                        self._managed = False
                        self._applied_mode = None
                        self._applied_tpl = None
                        self._original = _empty_original()
                        self._save_state()
                        ok = flush_system_dns()
                        self._add_event('退出', '程序退出：已将 Chrome 的 DNS 策略恢复为默认（删除安全 DNS 设置并刷新系统 DNS 缓存）' if ok else '程序退出：已将 Chrome 的 DNS 策略恢复为默认（系统 DNS 缓存刷新失败）', 'good')
                        self._optlog_add_quiet(
                            problem='程序退出并恢复默认',
                            cause='用户退出程序',
                            strategy='将 Chrome 的 DNS 策略恢复为启动前状态并刷新系统 DNS 缓存',
                            source='用户操作',
                            status='已恢复默认',
                        )
                    except Exception as exc:
                        self._add_event('错误', f'退出时恢复默认设置失败：{exc}；下次启动会继续接管，也可手动点“一键恢复默认”', 'error')
                    else:
                        pass
            else:
                self._add_event('退出', '程序退出：守护停止（当前没有需要恢复的设置）' if not self._managed else '程序退出：守护停止（优化设置保留）', 'info')
            for client in self._doh_clients.values():
                client.close()
        try:
            self._write_log(final=True)
        except Exception:
            return
    def request_diagnosis(self) -> None:
        self._pending_diag = True
        self._wake.set()
    def request_flush(self) -> None:
        self._pending_flush = True
        self._wake.set()
    def request_undo(self) -> None:
        self._pending_undo = True
        self._wake.set()
    def request_set_auto(self, enabled: bool) -> None:
        with self._lock:
            if enabled:
                self.auto_guard = True
                self._add_event('守护', '已开启自动守护：DoH 可用时启用 Chrome 安全 DNS，不可用时自动切回系统 DNS', 'info')
                self._pending_reconcile = True
            else:
                self._pending_undo = True
        self._wake.set()
    def _all_sites(self) -> list[dict]:
        sites = [dict(s) for s in SITES]
        seen = {s['domain'] for s in sites}
        try:
            extra = self.strategies.watch_sites()
        except Exception:
            extra = []
        for item in extra:
            domain = item.get('domain')
            if not domain or domain in seen:
                continue
            seen.add(domain)
            sites.append({'domain': domain, 'label': item.get('label') or f'监测站点 {domain}'})
        return sites
    def _build_sites(self) -> list[dict]:
        """基础监测站点 + 策略库中启用的 watch_site 监测域名。"""
        return self._all_sites()
    def _sync_strategies(self, force: bool=False) -> bool:
        """策略库发生变化后刷新监测站点并触发 Chrome 策略重新对齐。"""
        try:
            self.strategies.refresh_if_changed()
        except Exception:
            pass
        rev = self.strategies.revision
        if not force and rev == self._strategy_rev:
            return False
        self._strategy_rev = rev
        new_sites = self._build_sites()
        old_domains = {s['domain'] for s in self._sites_cache}
        with self._lock:
            self._sites_cache = new_sites
            self._pending_reconcile = True
        added = [s['domain'] for s in new_sites if s['domain'] not in old_domains]
        if added:
            self._add_event('策略', f"实时监测站点已更新：新增 {'、'.join(added)}（后续全面检测会持续监测这些域名）", 'info')
        self._wake.set()
        return True
    def apply_strategy_changes(self, source: str='手动') -> None:
        """策略库被界面 / DeepSeek 修改后调用：立即刷新监测站点与 Chrome DoH 覆盖并触发重新对齐。"""
        self._sync_strategies(force=True)
        extra = ''
        try:
            override = self.strategies.chrome_doh_override()
        except Exception:
            override = None
        if override:
            if override.get('mode') == 'off':
                extra = '；Chrome 安全 DNS 覆盖：强制使用系统 DNS'
            elif override.get('endpoint'):
                extra = f"；Chrome 安全 DNS 节点覆盖：{override['endpoint']}"
        self._add_event('策略', f'{source}：优化策略已更新，正在按新策略重新对齐网络优化状态{extra}', 'info')
    def execute_action(self, action_type: str, params: dict | None=None, source: str='手动') -> dict:
        """执行一次性的网络优化动作（策略 / DeepSeek actions_now 共用入口）。"""
        params = params or {}
        if action_type == 'flush_dns':
            ok = self._do_flush(f'{source}：刷新系统 DNS 缓存', announce=True)
            return {'ok': bool(ok), 'type': action_type, 'detail': '刷新系统 DNS 缓存成功' if ok else '刷新系统 DNS 缓存失败'}
        if action_type == 'ipv4_prefer':
            return self._apply_ipv4_prefer(bool(params.get('enable', True)), source=source)
        if action_type == 'restart_chrome':
            return {'ok': False, 'type': action_type, 'detail': '重启 Chrome 需要界面确认后执行', 'needs_gui': True}
        if action_type == 'advisory':
            text = str(params.get('text') or '').strip()
            if text:
                self._add_event('建议', text, 'info')
            return {'ok': True, 'type': action_type, 'detail': text or '已记录建议'}
        return {'ok': False, 'type': action_type, 'detail': f'未知动作类型：{action_type}'}
    def _apply_ipv4_prefer(self, enable: bool=True, source: str='策略') -> dict:
        if not self.admin:
            detail = '需要管理员权限才能调整系统 IPv4 优先'
            self._add_event('警告', f'{source}：{detail}', 'warn')
            return {'ok': False, 'type': 'ipv4_prefer', 'detail': detail}
        if not enable:
            return {'ok': True, 'type': 'ipv4_prefer', 'detail': '当前仅支持启用 IPv4 优先，未做修改'}
        cur = check_ipv4_preferred()
        if cur.get('known') and cur.get('ipv4_preferred'):
            self._ipv4_pref = cur
            detail = f"系统已启用 IPv4 优先（{cur.get('detail', '')}），无需调整"
            self._add_event('策略', f'{source}：{detail}', 'info')
            return {'ok': True, 'type': 'ipv4_prefer', 'detail': detail}
        try:
            r = subprocess.run(['netsh', 'interface', 'ipv6', 'set', 'prefixpolicy', '::ffff:0:0/96', '60', '4'], capture_output=True, timeout=10, creationflags=CREATE_NO_WINDOW)
            out = ''
            try:
                out = (r.stderr or r.stdout or b'').decode('gbk', errors='replace').strip()
            except Exception:
                pass
            after = check_ipv4_preferred()
            self._ipv4_pref = after
            self._ipv4_checked_at = now_ts()
            if r.returncode == 0 and after.get('known') and after.get('ipv4_preferred'):
                detail = f"已设置系统 IPv4 优先（{after.get('detail', '')}）"
                self._add_event('优化', f'{source}：{detail}', 'good')
                return {'ok': True, 'type': 'ipv4_prefer', 'detail': detail}
            detail = f'设置 IPv4 优先失败（返回码 {r.returncode}）：{_short(out, 120) or "netsh 无输出"}'
            self._add_event('错误', f'{source}：{detail}', 'error')
            return {'ok': False, 'type': 'ipv4_prefer', 'detail': detail}
        except Exception as exc:
            detail = f'设置 IPv4 优先异常：{type(exc).__name__}: {exc}'
            self._add_event('错误', f'{source}：{detail}', 'error')
            return {'ok': False, 'type': 'ipv4_prefer', 'detail': detail}
    def strategy_summary(self) -> dict:
        try:
            items = self.strategies.all()
        except Exception:
            items = []
        return {
            'total': len(items),
            'enabled': sum((1 for s in items if s.get('enabled'))),
            'custom': sum((1 for s in items if not s.get('locked'))),
            'items': [{'id': s.get('id'), 'name': s.get('name'), 'enabled': bool(s.get('enabled')), 'locked': bool(s.get('locked')), 'source': s.get('source', ''), 'action': describe_action(s.get('action') or {})} for s in items],
        }
    def events_snapshot(self) -> list[dict]:
        with self._lock:
            return [dict(e) for e in self._events]
    def user_event(self, kind: str, text: str, level: str='info') -> dict:
        """供界面层记录用户操作类事件（如“重启 Chrome 使其生效”）。"""
        return self._add_event(kind, text, level)
    def refresh_chrome_state(self, force: bool=False) -> bool:
        now = time.monotonic()
        if not force and now - self._chrome_checked_at < 5.0:
            return self._chrome_running
        else:
            self._chrome_checked_at = now
            self._chrome_running = chrome_running()
            return self._chrome_running
    def _add_event(self, kind: str, text: str, level: str='info') -> dict:
        with self._lock:
            self._events_seq += 1
            ev = {'id': self._events_seq, 'ts': now_ts(), 'time': fmt_clock(), 'kind': kind, 'level': level, 'text': text}
            self._events.append(ev)
            if len(self._events) > EVENT_LIMIT:
                del self._events[:len(self._events) - EVENT_LIMIT]
        if self.ui_queue is not None:
            try:
                self.ui_queue.put(('event', dict(ev)))
            except Exception:
                pass
        return ev
    def _optlog_add_quiet(self, **fields) -> None:
        """写入《网络优化日志.md》；失败不影响守护主流程。"""
        try:
            self.optlog.add(**fields)
        except Exception:
            pass
    def _load_state(self) -> None:
        try:
            if not self.state_path.exists():
                return
            data = json.loads(self.state_path.read_text(encoding='utf-8'))
        except Exception:
            return
        if data.get('managed'):
            self._managed = True
            orig = data.get('original') or {}
            self._original = _empty_original()
            for name in POLICY_VALUES:
                item = orig.get(name) or {}
                self._original[name] = {'present': bool(item.get('present')), 'value': item.get('value'), 'type': item.get('type')}
            self._add_event('守护', '检测到上次运行遗留的 Chrome 安全 DNS 设置，已继续接管；退出或点“一键恢复默认”会还原', 'warn')
    def _save_state(self) -> None:
        try:
            if self._managed:
                data = {'managed': True, 'original': self._original, 'session': self._session, 'updated': fmt_dt()}
                _atomic_write(self.state_path, json.dumps(data, ensure_ascii=False, indent=2))
            elif self.state_path.exists():
                self.state_path.unlink()
        except Exception:
            pass
    def _client(self, ip: str) -> DohClient:
        client = self._doh_clients.get(ip)
        if client is None:
            client = DohClient(ip)
            self._doh_clients[ip] = client
        return client
    def _probe_one(self, ip: str) -> dict:
        client = self._client(ip)
        started = time.perf_counter()
        try:
            r = client.query(PROBE_DOMAIN, 'A')
            if not r.get('ips'):
                return {'ok': False, 'ms': int((time.perf_counter() - started) * 1000), 'err': '无解析结果'}
            else:
                return {'ok': True, 'ms': int((time.perf_counter() - started) * 1000), 'err': ''}
        except DohError as exc:
            return {'ok': False, 'ms': int((time.perf_counter() - started) * 1000), 'err': str(exc)}
    def _probe_doh_cycle(self, initial: bool=False) -> None:
        all_ips = [ip for _n, ip in DOH_ENDPOINTS]
        cands = {}
        if initial:
            order = all_ips
        else:
            order = [self._active_ip] + [ip for ip in all_ips if ip != self._active_ip]
        healthy = []
        try:
            override_ep = (self.strategies.chrome_doh_override() or {}).get('endpoint')
        except Exception:
            override_ep = None
        for idx, ip in enumerate(order):
            if self._stop.is_set():
                return
            else:
                r = self._probe_one(ip)
                cands[ip] = r
                if r['ok']:
                    healthy.append(ip)
                    if not initial and idx == 0:
                        if not override_ep or ip == override_ep or cands.get(override_ep, {}).get('ok'):
                            break
                    if initial and len(healthy) >= 1 and (idx + 1 < len(order)):
                                pass
        prev_healthy = self._doh_healthy
        prev_ip = self._active_ip
        best = None
        if healthy:
            best = min(healthy, key=lambda ip: cands[ip]['ms'])
        with self._lock:
            self._candidates = cands
            self._doh_checked_at = now_ts()
            if best:
                self._doh_healthy = True
                self._active_ip = best
                self._doh_ms = cands[best]['ms']
                self._doh_err = ''
            else:
                self._doh_healthy = False
                self._doh_ms = 0
                errs = [f"{ip} {cands[ip]['err']}" for ip in cands if ip in cands]
                self._doh_err = '；'.join(errs) if errs else '无可用 DoH 节点'
        if initial:
            if self._doh_healthy:
                self._add_event('检测', f'安全 DNS 节点可用：{_ep_name(self._active_ip)}（{self._active_ip}），往返约 {self._doh_ms} ms', 'good')
            else:
                self._add_event('警告', f'安全 DNS 节点暂不可用（{self._doh_err}）；通常是 VPN / 代理隧道未连接或未接管流量', 'warn')
        else:
            if prev_healthy and (not self._doh_healthy):
                self._pending_reconcile = True
            else:
                if not prev_healthy and self._doh_healthy:
                    self._pending_reconcile = True
                    self._add_event('检测', f'安全 DNS 恢复可用：{_ep_name(self._active_ip)}（{self._active_ip}，{self._doh_ms} ms）', 'good')
                else:
                    if self._doh_healthy and prev_ip != self._active_ip:
                            self._pending_reconcile = True
    def _check_tunnel(self, initial: bool=False) -> None:
        try:
            adapters = get_adapters()
            _routes, defaults = get_effective_routes(adapters)
        except Exception as exc:
            self._tunnel = {'ok': False, 'vpn_active': False, 'summary': f'读取路由失败：{exc}', 'defaults': []}
            return
        top = defaults[0] if defaults else None
        vpn_like = False
        if top is not None:
            name_desc = f"{top['if_name']} {top['if_desc']}"
            vpn_like = bool(top.get('virtual')) and (not re.search('vethernet|hyper-v', name_desc, re.I))
        new = {'ok': top is not None, 'vpn_active': vpn_like, 'top_name': top['if_name'] if top else '', 'top_metric': top['metric'] if top else None, 'summary': default_route_brief(top), 'defaults': [default_route_brief(d) for d in defaults[:4]], 'checked_at': now_ts()}
        old = self._tunnel or {}
        self._tunnel = new
        if initial:
            if vpn_like:
                self._add_event('启动', f"VPN 隧道正在接管默认路由：{new['summary']}", 'info')
            else:
                self._add_event('警告', f"当前默认路由没有经过 VPN 隧道（{new['summary'] or '无默认路由'}）；访问国外网站前请先连接 VPN / 代理工具", 'warn')
        else:
            if old.get('vpn_active') != vpn_like:
                if vpn_like:
                    self._add_event('守护', f"隧道已接管默认路由：{new['summary']}", 'good')
                else:
                    self._add_event('守护', f"默认路由已不经过隧道（当前：{new['summary'] or '无默认路由'}）；若 VPN / 代理已断开，国外网站将暂时无法访问", 'warn')
    def _refresh_ipv4_pref(self) -> None:
        self._ipv4_pref = check_ipv4_preferred()
        self._ipv4_checked_at = now_ts()
        ipv4 = self._ipv4_pref or {}
        if ipv4.get('known') and (not ipv4.get('ipv4_preferred')) and (not self._ipv4_warned):
            self._ipv4_warned = True
            self._add_event('提示', f"系统当前未启用 IPv4 优先（{ipv4.get('detail', '')}）：IPv6 线路不可用时 Chrome 可能卡住数秒；可在「优化策略管理」新增 ipv4_prefer 策略自动调整", 'warn')
    def _desired_policy(self) -> dict | None:
        if not self.auto_guard:
            return
        override = {}
        try:
            override = self.strategies.chrome_doh_override() or {}
        except Exception:
            override = {}
        if override.get('mode') == 'off':
            return {'mode': 'off', 'templates': None}
        endpoint = None
        ep = override.get('endpoint')
        if ep in ('1.1.1.1', '8.8.8.8'):
            cand = (self._candidates or {}).get(ep)
            if cand is not None and cand.get('ok'):
                endpoint = ep
        if endpoint is None:
            if not self._doh_healthy:
                return {'mode': 'off', 'templates': None}
            endpoint = self._active_ip
        return {'mode': 'secure', 'templates': f'https://{endpoint}/dns-query'}
    def _policy_write_failed(self, msg: str) -> None:
        self._write_backoff_until = time.monotonic() + 5.0
        if self._policy_write_error != msg:
            self._add_event('错误', f'写入 Chrome 策略失败：{msg}（请确认以管理员身份运行，且安全软件未拦截注册表写入）', 'error')
        self._policy_write_error = msg
    def _do_flush(self, reason: str, announce: bool=True) -> bool:
        ok = flush_system_dns()
        if ok:
            self._flush_count += 1
            if announce:
                self._add_event('刷新', f'{reason}：成功', 'info')
            return ok
        else:
            if announce:
                self._add_event('警告', f'{reason}：失败', 'warn')
            return ok
    def _reconcile_policy(self) -> None:
        if not self.admin:
            return
        if time.monotonic() < self._write_backoff_until:
            return
        with self._action_lock:
            desired = self._desired_policy()
            if desired is None:
                return
            cur = read_policy_values()
            self._policy = cur
            cur_mode = cur['DnsOverHttpsMode']['value'] if cur['DnsOverHttpsMode']['present'] else None
            cur_tpl = cur['DnsOverHttpsTemplates']['value'] if cur['DnsOverHttpsTemplates']['present'] else None
            if desired['mode'] == 'secure':
                tpl = desired['templates']
                if cur_mode == 'secure' and cur_tpl == tpl:
                    if not self._managed:
                        self._original = {k: dict(v) for k, v in cur.items()}
                        self._managed = True
                        self._save_state()
                        self._add_event('守护', f'检测到 Chrome 已处于目标安全 DNS 状态（{tpl}），已纳入守护，退出时恢复原状', 'info')
                    elif self._applied_mode != 'secure':
                        self._add_event('守护', f'已确认 Chrome 安全 DNS 生效：{tpl}', 'good')
                    self._applied_mode, self._applied_tpl = ('secure', tpl)
                    self._policy_write_error = ''
                    return
                if not self._managed:
                    self._original = {k: dict(v) for k, v in cur.items()}
                    self._managed = True
                    self._save_state()
                prev_mode, prev_tpl = (self._applied_mode, self._applied_tpl)
                try:
                    write_policy_values('secure', tpl)
                except Exception as exc:
                    self._policy_write_failed(f'{type(exc).__name__}: {exc}')
                    return
                self._policy = read_policy_values()
                ok = self._policy['DnsOverHttpsMode']['value'] == 'secure' and self._policy['DnsOverHttpsTemplates']['value'] == tpl
                if not ok:
                    self._policy_write_failed('写入后回读校验不一致')
                    return
                self._policy_write_error = ''
                self._applied_mode, self._applied_tpl = ('secure', tpl)
                self._adjust_count += 1
                if prev_mode is None:
                    self._add_event('优化', f'已为 Chrome 启用安全 DNS：强制 DoH → {tpl}，Chrome 不再使用被污染的系统 DNS', 'good')
                    self._optlog_add_quiet(
                        problem='系统 DNS 对国外域名返回被污染/伪造地址，Chrome 默认解析到错误 IP，表现为“上一会儿网就很多国外网站打不开”',
                        cause='系统 DNS 污染/劫持（详情见「优化日志.md」关键网站解析对比）+ IPv6 线路不可用导致卡顿',
                        strategy=f'为 Chrome 写入安全 DNS 策略（DnsOverHttpsMode=secure，DoH → {tpl}），绕开被污染的系统 DNS，并刷新系统 DNS 缓存',
                        source='动态守护（实时）',
                        status='已自动处理',
                        changes=f'注册表 HKLM\\Software\\Policies\\Google\\Chrome：DnsOverHttpsMode=secure、DnsOverHttpsTemplates={tpl}',
                    )
                elif prev_mode == 'off':
                    self._add_event('优化', f'安全 DNS 已恢复可用，Chrome 已切回安全 DNS（{tpl}）', 'good')
                    self._optlog_add_quiet(
                        problem='安全 DNS 已恢复可用，但 Chrome 此前被切回系统 DNS，仍处于被污染解析影响状态',
                        cause='VPN 隧道/安全 DNS 节点已恢复连通',
                        strategy=f'将 Chrome 切回安全 DNS（DoH → {tpl}）并刷新系统 DNS 缓存',
                        source='动态守护（实时）',
                        status='已自动处理',
                        changes=f'DnsOverHttpsMode=secure、DnsOverHttpsTemplates={tpl}',
                    )
                elif prev_tpl != tpl:
                    self._add_event('优化', f'安全 DNS 节点已切换：{prev_tpl} → {tpl}（原节点探测失败）', 'good')
                else:
                    self._add_event('优化', f'检测到 Chrome 安全 DNS 策略被外部改动，已重新写入：{tpl}', 'warn')
                self._do_flush('刷新系统 DNS 缓存', announce=True)
                if prev_mode != 'secure' and self._chrome_running and (not self._chrome_restart_hinted):
                    self._chrome_restart_hinted = True
                    self._add_event('提示', '检测到 Chrome 正在运行：策略一般几秒内自动生效；若仍打不开网页，请点“重启 Chrome 使其生效”（或完全关闭 Chrome 后重新打开）', 'warn')
                return
            if not self._managed:
                self._applied_mode = None
                self._applied_tpl = None
                return
            if cur_mode == 'off' and (not cur['DnsOverHttpsTemplates']['present']):
                if self._applied_mode != 'off':
                    self._applied_mode, self._applied_tpl = ('off', None)
                return
            try:
                write_policy_values('off', None)
            except Exception as exc:
                self._policy_write_failed(f'{type(exc).__name__}: {exc}')
                return
            self._policy = read_policy_values()
            if self._policy['DnsOverHttpsMode']['value'] != 'off':
                self._policy_write_failed('写入后回读校验不一致')
                return
            self._policy_write_error = ''
            self._applied_mode, self._applied_tpl = ('off', None)
            self._adjust_count += 1
            reason = self._doh_err or '隧道未接管或安全 DNS 不可达'
            self._add_event('守护', f'安全 DNS 当前不可用（{reason}）：已将 Chrome 切回系统 DNS，避免所有网页都打不开；恢复后会自动切回', 'warn')
            self._optlog_add_quiet(
                problem=f'安全 DNS 当前不可用（{reason}），Chrome 走安全 DNS 时会导致所有网页打不开',
                cause='VPN 隧道断开/未接管，或 DoH 节点不可达',
                strategy='自动将 Chrome 切回系统 DNS（避免全断网），隧道/节点恢复后自动切回安全 DNS',
                source='动态守护（实时）',
                status='已自动处理',
                changes='DnsOverHttpsMode=off（已删除 DnsOverHttpsTemplates）',
            )
    def _undo_all(self) -> None:
        if not self.admin:
            self._add_event('警告', '未获得管理员权限，无法撤销/写入 Chrome 策略；请点“以管理员身份重启”', 'warn')
            return
        else:
            with self._action_lock:
                self.auto_guard = False
                if not self._managed:
                    self._applied_mode = None
                    self._applied_tpl = None
                    self._add_event('恢复', '当前没有由本程序写入的设置，无需撤销', 'info')
                    return
                else:
                    try:
                        restore_policy_values(self._original)
                        self._policy = read_policy_values()
                        self._managed = False
                        self._applied_mode = None
                        self._applied_tpl = None
                        self._original = _empty_original()
                        self._save_state()
                        self._adjust_count += 1
                        self._add_event('恢复', '已撤销全部优化：Chrome 的 DnsOverHttpsMode / DnsOverHttpsTemplates 已恢复为默认（删除），Chrome 回到系统 DNS', 'good')
                        self._optlog_add_quiet(
                            problem='用户点击「一键恢复默认」',
                            cause='用户手动撤销自动优化',
                            strategy='撤销本程序写入的 Chrome 安全 DNS 策略并恢复为启动前状态，刷新系统 DNS 缓存；自动守护关闭',
                            source='用户操作',
                            status='已恢复默认',
                            changes='DnsOverHttpsMode / DnsOverHttpsTemplates 已还原为启动前状态',
                        )
                        self._do_flush('刷新系统 DNS 缓存', announce=True)
                    except Exception as exc:
                        self._add_event('错误', f'撤销失败：{exc}', 'error')
    def _run_diagnosis(self) -> None:
        self._diag_running = True
        try:
            self._publish()
        except Exception:
            pass
        started = time.monotonic()
        try:
            sites_now = self._build_sites()
            with self._lock:
                self._sites_cache = sites_now
            domains = [s['domain'] for s in sites_now]
            sys_futs = {d: _SYS_POOL.submit(system_resolve, d) for d in domains}
            doh_results = {}
            if self._doh_healthy:
                client = self._client(self._active_ip)
                for domain in domains:
                    if self._stop.is_set():
                        return
                    doh_results[domain] = resolve_doh(client, domain)
            elif self._doh_checked_at == 0.0:
                self._probe_doh_cycle()
                if self._doh_healthy:
                    client = self._client(self._active_ip)
                    for domain in domains:
                        if self._stop.is_set():
                            return
                        doh_results[domain] = resolve_doh(client, domain)
            sys_results = {}
            deadline = time.monotonic() + SYS_WAIT_MAX
            for domain in domains:
                remain = max(0.15, deadline - time.monotonic())
                try:
                    sys_results[domain] = sys_futs[domain].result(timeout=remain)
                except FuturesTimeout:
                    sys_results[domain] = {'v4': [], 'v6': [], 'ok': False, 'err': '解析超时', 'ms': int(SYS_WAIT_MAX * 1000)}
                except Exception as exc:
                    sys_results[domain] = {'v4': [], 'v6': [], 'ok': False, 'err': f'解析异常：{type(exc).__name__}', 'ms': 0}
            jobs = []
            for site in sites_now:
                d = site['domain']
                dohr = doh_results.get(d)
                if not dohr or not dohr.get('ok'):
                    continue
                doh_set = set(dohr.get('v4', [])) | set(dohr.get('v6', []))
                for ip in pick_check_ips(sys_results[d], doh_set):
                    jobs.append((d, ip))
            tls_results = {}
            if jobs:
                futs = {_TLS_POOL.submit(tls_probe, ip, d): (d, ip) for d, ip in jobs}
                deadline2 = time.monotonic() + TLS_WAIT_MAX
                for fut, key in futs.items():
                    remain = max(0.05, deadline2 - time.monotonic())
                    try:
                        tls_results[key] = fut.result(timeout=remain)
                    except FuturesTimeout:
                        tls_results[key] = {'ok': False, 'stage': 'timeout', 'reason': '探测超时', 'ms': int(TLS_TIMEOUT * 1000)}
                    except Exception:
                        tls_results[key] = {'ok': False, 'stage': 'err', 'reason': '探测失败', 'ms': 0}
            ts = now_ts()
            sites_out = []
            for site in sites_now:
                d = site['domain']
                dohr = doh_results.get(d)
                tls_map = {}
                if dohr and dohr.get('ok'):
                    doh_set = set(dohr.get('v4', [])) | set(dohr.get('v6', []))
                    for ip in pick_check_ips(sys_results[d], doh_set):
                        if (d, ip) in tls_results:
                            tls_map[ip] = tls_results[d, ip]
                sites_out.append(classify_site(site, sys_results[d], dohr, tls_map, ts))
            diag = {'ts': ts, 'time': fmt_clock(ts), 'duration_ms': int((time.monotonic() - started) * 1000), 'doh_available': self._doh_healthy, 'doh_ip': self._active_ip, 'sites': sites_out}
            with self._lock:
                self._diagnosis = diag
            self._log_diagnosis(diag)
        except Exception as exc:
            self._add_event('错误', f'全面检测异常：{type(exc).__name__}: {exc}', 'error')
        finally:
            self._diag_running = False
            try:
                self._write_log()
                self._publish()
            except Exception:
                pass
    def _log_diagnosis(self, diag: dict) -> None:
        sites = diag['sites']
        sig = tuple(((s['domain'], s['verdict']) for s in sites))
        if sig == self._poison_sig:
            return
        else:
            self._poison_sig = sig
            bad = [s for s in sites if s['verdict'] in ['poisoned', 'blocked']]
            slows = [s for s in sites if s['verdict'] == 'slow']
            protected = self._policy_secure_active()
            if bad or slows:
                parts = []
                if bad:
                    parts.append('、'.join((s['domain'] for s in bad)) + f'（共 {len(bad)} 个）被污染/解析异常')
                if slows:
                    parts.append('、'.join((s['domain'] for s in slows)) + ' 解析缓慢')
                tail = 'Chrome 正走安全 DNS，不受影响' if protected else 'Chrome 尚未受安全 DNS 保护'
                self._add_event('检测', f"全面检测：{'；'.join(parts)}；{tail}", 'warn' if not protected else 'info')
                if bad:
                    self._maybe_auto_flush_on_poison(bad)
            else:
                if self._doh_healthy:
                    self._add_event('检测', f'全面检测：{len(sites)} 个域名的系统 DNS 均正常，与安全 DNS 一致', 'good')
    def _maybe_auto_flush_on_poison(self, bad: list[dict]) -> None:
        """实时优化：发现新的 DNS 污染域名时，按策略库中的 on_poison 策略自动刷新系统 DNS 缓存并写入优化日志。"""
        try:
            cfg = self.strategies.flush_on_poison()
        except Exception:
            cfg = None
        bad_domains = {s['domain'] for s in bad}
        new_bad = bad_domains - self._poison_logged
        self._poison_logged |= bad_domains
        if not new_bad or not cfg:
            return
        interval = float(cfg.get('min_interval_sec') or 120)
        now = time.monotonic()
        if now - self._last_poison_flush < interval:
            return
        self._last_poison_flush = now
        names = '、'.join(sorted(new_bad))
        ok = self._do_flush(f"检测到新的 DNS 污染（{names}），按策略「{cfg.get('name', '自动刷新 DNS 缓存')}」自动刷新系统 DNS 缓存", announce=True)
        self._optlog_add_quiet(
            problem=f"全面检测发现 {len(new_bad)} 个新的域名解析被污染/异常：{names}",
            cause='系统 DNS 返回被污染/伪造地址或解析异常（详见「优化日志.md」关键网站解析对比）',
            strategy=f"按优化策略「{cfg.get('name', '')}」自动刷新系统 DNS 缓存{'成功' if ok else '失败'}；Chrome 侧由安全 DNS 动态守护持续绕过被污染的解析",
            source='动态守护（实时）',
            status='已自动处理' if ok else '处理失败',
            changes=f"执行动作：flush_dns（触发方式 on_poison，最小间隔 {int(interval)} 秒）",
        )
    def _policy_secure_active(self) -> bool:
        with self._lock:
            mode = self._policy['DnsOverHttpsMode']['value'] if self._policy['DnsOverHttpsMode']['present'] else None
            return mode == 'secure'
    def _counts(self) -> dict:
        d = self._diagnosis
        total = len(self._sites_cache) if self._sites_cache else len(SITES)
        if not d:
            return {'total': total, 'bad': 0, 'slow': 0, 'clean': 0, 'unknown': total, 'done': False}
        else:
            sites = d['sites']
            bad = sum((1 for s in sites if s['verdict'] in ['poisoned', 'blocked']))
            slow = sum((1 for s in sites if s['verdict'] == 'slow'))
            clean = sum((1 for s in sites if s['verdict'] == 'clean'))
            unknown = len(sites) - bad - slow - clean
            return {'total': len(sites), 'bad': bad, 'slow': slow, 'clean': clean, 'unknown': unknown, 'done': True}
    def snapshot(self) -> dict:
        with self._lock:
            mode = self._policy['DnsOverHttpsMode']['value'] if self._policy['DnsOverHttpsMode']['present'] else None
            tpl = self._policy['DnsOverHttpsTemplates']['value'] if self._policy['DnsOverHttpsTemplates']['present'] else None
            return {
                'session': self._session,
                'started_at': self.started_at,
                'now': now_ts(),
                'admin': self.admin,
                'auto_guard': self.auto_guard,
                'managed': self._managed,
                'policy': {
                    'mode': mode,
                    'templates': tpl,
                    'secure_active': mode == 'secure',
                    'managed': self._managed,
                    'write_error': self._policy_write_error,
                },
                'desired_tpl': f'https://{self._active_ip}/dns-query',
                'doh': {
                    'available': self._doh_healthy,
                    'ip': self._active_ip,
                    'name': _ep_name(self._active_ip),
                    'ms': self._doh_ms,
                    'err': self._doh_err,
                    'checked_at': self._doh_checked_at,
                    'candidates': {k: dict(v) for k, v in self._candidates.items()},
                    'probe_domain': PROBE_DOMAIN,
                },
                'tunnel': dict(self._tunnel or {}),
                'ipv4': dict(self._ipv4_pref or {}),
                'diagnosis': self._diagnosis,
                'counts': self._counts(),
                'adjust_count': self._adjust_count,
                'flush_count': self._flush_count,
                'chrome_running': self._chrome_running,
                'diag_running': self._diag_running,
                'strategies': self.strategy_summary(),
                'extra_sites': [s['domain'] for s in self._sites_cache if s['domain'] not in {b['domain'] for b in SITES}],
                **{
                    'log_path': str(self.log_path),
                    'optlog_path': str(self.optlog.path),
                    'events_total': self._events_seq,
                    'archived': self._archived_name,
                },
            }
    def _publish(self) -> None:
        if self.ui_queue is None:
            return
        else:
            try:
                self.ui_queue.put(('snapshot', self.snapshot()))
            except Exception:
                return None
            return
    def _run(self) -> None:
        try:
            if self._archive_old_log_enabled:
                self._archived_name = self._archive_old_log_file()
            self._load_state()
            self._add_event('启动', f"程序启动 · {('管理员权限' if self.admin else '普通权限（仅诊断，不修改系统设置）')} · 日志：{self.log_path}", 'info')
            if not self.admin:
                self._add_event('警告', '未获得管理员权限：无法写入 Chrome 安全 DNS 策略；请点“以管理员身份重启”完成优化', 'warn')
            self._check_tunnel(initial=True)
            self._refresh_ipv4_pref()
            self.refresh_chrome_state(force=True)
            self._probe_doh_cycle(initial=True)
            self._reconcile_policy()
            self._publish()
            self._write_log()
            self._last_diag = 0.0
            self._last_probe = time.monotonic()
            self._last_tunnel = time.monotonic()
            while not self._stop.is_set():
                now = time.monotonic()
                try:
                    if self._sync_strategies():
                        now = time.monotonic()
                    if self._pending_undo:
                        self._pending_undo = False
                        self._pending_reconcile = False
                        self._undo_all()
                    if self._pending_flush:
                        self._pending_flush = False
                        self._do_flush('手动刷新系统 DNS 缓存')
                    if self._pending_diag or (now - self._last_diag >= self.diag_interval and (not self._diag_running)):
                        self._pending_diag = False
                        self._run_diagnosis()
                        self._last_diag = time.monotonic()
                        now = time.monotonic()
                    if self._stop.is_set():
                        break
                    if self._pending_reconcile or now - self._last_probe >= self.probe_interval:
                        self._last_probe = now
                        self._pending_reconcile = False
                        self._probe_doh_cycle()
                        self._reconcile_policy()
                    if now - self._last_tunnel >= TUNNEL_POLL_INTERVAL:
                        self._last_tunnel = now
                        self._check_tunnel()
                        self._refresh_ipv4_pref()
                        self.refresh_chrome_state()
                    if now - self._last_reconcile >= 1.0:
                        self._last_reconcile = now
                        self._reconcile_policy()
                    if now - self._log_last_write >= LOG_FLUSH_INTERVAL:
                        self._write_log()
                    self._publish()
                except Exception as exc:
                    self._add_event('错误', f'后台循环异常：{type(exc).__name__}: {exc}', 'error')
                self._wake.wait(0.35)
                self._wake.clear()
        except Exception:
            tb = traceback.format_exc()
            self._add_event('错误', '后台线程发生未处理异常，详情见 错误日志.txt', 'error')
            try:
                with open(self.log_dir / ERROR_LOG_FILENAME, 'a', encoding='utf-8') as fh:
                    fh.write(f'\n[{fmt_dt()}] 会话 {self._session}\n{tb}\n')
            except Exception:
                pass
        finally:
            try:
                self._write_log(final=True)
            except Exception:
                pass
    def _archive_old_log_file(self) -> str:
        try:
            if self.log_path.exists() and self.log_path.stat().st_size > 0:
                hist = self.log_dir / HISTORY_FOLDER
                hist.mkdir(parents=True, exist_ok=True)
                dst = hist / f"优化日志_{time.strftime('%Y%m%d-%H%M%S')}.md"
                shutil.copy2(self.log_path, dst)
                return dst.name
        except Exception:
            pass
        return ''
    def _write_log(self, final: bool=False) -> None:
        snap = self.snapshot()
        with self._lock:
            events = [dict(e) for e in self._events]
        snap['final'] = final
        text = render_markdown(snap, events)
        try:
            _atomic_write(self.log_path, text)
            self._log_last_write = time.monotonic()
            if self._log_error:
                self._log_error = ''
        except Exception as exc:
            self._log_error = str(exc)
def _fmt_ip_list(ips: list[str], limit: int=3) -> list[str]:
    parts = []
    for ip in ips[:limit]:
        parts.append(ip)
    if len(ips) > limit:
        parts.append('…')
    return parts
def _sys_cell(site: dict) -> str:
    bad = {b['ip']: b['reason'] for b in site.get('bad_ips', [])}
    parts = []
    for ip in (site.get('sys_v4') or [])[:2] + (site.get('sys_v6') or [])[:1]:
        tag = f'（异常：{bad[ip]}）' if ip in bad else ''
        parts.append(f'`{ip}`{tag}')
    total = len(site.get('sys_v4') or []) + len(site.get('sys_v6') or [])
    if total > len(parts):
        parts.append('…')
    if not parts:
        parts.append(f"解析失败：{site.get('sys_err') or '无结果'}")
    return '；'.join(parts)
def _doh_cell(site: dict) -> str:
    v4 = _fmt_ip_list(site.get('doh_v4') or [], 2)
    v6 = _fmt_ip_list(site.get('doh_v6') or [], 1)
    items = [f'`{ip}`' if ip != '…' else '…' for ip in v4 + v6]
    if not items:
        return '（无记录）' if not site.get('doh_err') else f"查询失败：{site['doh_err']}"
    else:
        return '；'.join(items)
def _status_line(snap: dict) -> str:
    if snap.get('final'):
        return '已停止（正常退出）'
    else:
        if not snap.get('admin'):
            return '仅诊断（未授权管理员）'
        else:
            if not snap.get('auto_guard'):
                return '自动守护已关闭（已恢复默认）'
            else:
                if snap.get('policy', {}).get('secure_active'):
                    return '守护中 · 安全 DNS 已生效'
                else:
                    if snap.get('doh', {}).get('available'):
                        return '守护中 · 正在启用安全 DNS'
                    else:
                        return '守护中 · 暂用系统 DNS'
def _conclusion_text(snap: dict) -> str:
    pol = snap.get('policy', {})
    doh = snap.get('doh', {})
    counts = snap.get('counts', {})
    if pol.get('secure_active'):
        tpl = pol.get('templates') or snap.get('desired_tpl')
        bad = counts.get('bad', 0)
        slow = counts.get('slow', 0)
        hint = ' Chrome 正在运行：若仍打不开网页，请点“重启 Chrome 使其生效”。' if snap.get('chrome_running') else ''
        if counts.get('done') and (bad or slow):
            extra = f'系统 DNS 本轮对 {bad} 个域名返回污染/异常地址' + (f'、{slow} 个解析缓慢' if slow else '')
            return f'**已生效** —— Chrome 正在使用安全 DNS（`{tpl}`）；{extra}，已被 Chrome 绕过，不再影响上网。{hint}'
        else:
            if counts.get('done'):
                return f'**已生效** —— Chrome 正在使用安全 DNS（`{tpl}`）；本轮系统 DNS 未检出污染。{hint}'
            else:
                return f'**已生效** —— Chrome 正在使用安全 DNS（`{tpl}`）；正在完成首轮站点比对…{hint}'
    else:
        if not snap.get('admin'):
            return '**仅诊断模式** —— 未获得管理员权限，没有修改 Chrome 设置；点击“以管理员身份重启”后才会启用优化。'
        else:
            if not snap.get('auto_guard'):
                return '**自动守护已关闭** —— 已撤销本程序写入的 Chrome 策略，Chrome 使用系统 DNS。勾选“自动守护”可重新开启。'
            else:
                if not doh.get('available'):
                    return '**暂用系统 DNS** —— 安全 DNS 当前不可达（通常是 VPN / 代理未连接或未接管流量），为避免所有网页打不开，Chrome 已切回系统 DNS；隧道恢复后会自动切回安全 DNS。'
                else:
                    return '**正在启用** —— 正在把安全 DNS 策略写入 Chrome…'
def render_markdown(snap: dict, events: list[dict]) -> str:
    A = []
    A.append('# 网络动态优化日志')
    A.append('')
    A.append('> 本文件由「网络动态优化工具」自动生成并持续刷新（约每 2 秒）。关闭窗口会收起到系统托盘继续守护；要退出并恢复默认设置，请右键托盘图标 → “退出并恢复默认设置”。')
    archived = f" ｜ 上次日志已归档为：`{snap['archived']}`" if snap.get('archived') else ''
    A.append(f"> 会话编号：`{snap.get('session', '')}` ｜ 开始时间：{fmt_dt(snap.get('started_at'))} ｜ 最后更新：{fmt_dt(snap.get('now'))} ｜ 状态：**{_status_line(snap)}**{archived}")
    A.append('')
    A.append('## 一、诊断结论与当前防护')
    A.append('')
    A.append('- **根因**（来自《网络监听日志》与本工具实时复核）：系统 DNS 对多个国外域名返回被污染/伪造的地址（例如 x.com、chatgpt.com 被解析到与目标无关的 IP 或伪造的 IPv6 地址；wikipedia 被解析到 2001::1 等）。Chrome 连到这些错误 IP 后，表现为 TLS 证书不匹配、TLS 握手被重置或 TCP 连接超时，于是“上了一会网之后很多国外网站打不开”；同时 IPv6 线路不可用，Chrome 尝试伪造 IPv6 地址时会卡住数秒。')
    A.append('- **优化原理**：给 Chrome 写入安全 DNS 策略（`DnsOverHttpsMode=secure`），让 Chrome 直接通过加密的 DoH（经当前可用的隧道）解析域名，完全绕开被污染的系统 DNS；当隧道断开或 DoH 不可达时自动切回系统 DNS，恢复后自动切回安全 DNS，避免出现“所有网站都打不开”的情况。')
    A.append(f'- **当前防护**：{_conclusion_text(snap)}')
    if snap.get('optlog_path'):
        A.append(f"- **网络优化日志**：`{snap.get('optlog_path')}`（按时间戳记录上网问题、原因与解决策略，供软件与 DeepSeek 分析随时读取）")
    extra = snap.get('extra_conclusion')
    if extra:
        A.append(f'- {extra}')
    counts = snap.get('counts', {})
    if counts.get('done'):
        A.append(f"- **系统 DNS 检测**：{counts.get('total', 0)} 个关键域名中，污染/异常 {counts.get('bad', 0)} 个、解析缓慢 {counts.get('slow', 0)} 个、正常 {counts.get('clean', 0)} 个（详见第三节）")
    tun = snap.get('tunnel') or {}
    if tun:
        tun_txt = '已接管默认路由：' + str(tun.get('summary')) if tun.get('vpn_active') else '未接管（当前：' + str(tun.get('summary') or '无默认路由') + '）'
        A.append(f'- **隧道 / 默认路由**：{tun_txt}')
    ipv4 = snap.get('ipv4') or {}
    if ipv4.get('known'):
        A.append(f"- **IPv4 优先**：{('已启用' if ipv4.get('ipv4_preferred') else '未启用')}（{ipv4.get('detail', '')}）")
    A.append(f"- **本次会话**：自动调整 {snap.get('adjust_count', 0)} 次、刷新系统 DNS 缓存 {snap.get('flush_count', 0)} 次")
    A.append('')
    A.append('## 二、当前优化措施')
    A.append('')
    A.append('| 项目 | 当前状态 | 说明 |')
    A.append('|---|---|---|')
    mode_txt = snap.get('policy', {}).get('mode')
    tpl_txt = snap.get('policy', {}).get('templates')
    A.append(f"| 守护模式 | {('自动守护中' if snap.get('auto_guard') else '自动守护已关闭')} | DoH 健康时强制 Chrome 使用安全 DNS；不可达时自动切回系统 DNS |")
    A.append(f"| Chrome 安全 DNS 模式 | {('`' + str(mode_txt) + '`' if mode_txt else '未设置（默认）')} | 注册表 `{policy_reg_path_text()}\\DnsOverHttpsMode` |")
    A.append(f"| Chrome 安全 DNS 地址 | {('`' + str(tpl_txt) + '`' if tpl_txt else '未设置')} | 注册表 `{policy_reg_path_text()}\\DnsOverHttpsTemplates` |")
    doh = snap.get('doh') or {}
    if doh.get('available'):
        doh_txt = f"可用（{doh.get('name')} {doh.get('ip')}，{doh.get('ms')} ms，探测域名 {doh.get('probe_domain')}）"
    else:
        doh_txt = f"不可用（{doh.get('err') or '未探测'}）"
    A.append(f"| 安全 DNS 探测 | {doh_txt} | 探测时间 {(fmt_clock(doh.get('checked_at')) if doh.get('checked_at') else '—')} |")
    A.append(f"| 写入的注册表值 | {('DnsOverHttpsMode、DnsOverHttpsTemplates（由本程序写入，退出或恢复默认时还原）' if snap.get('managed') else '无（当前没有由本程序写入的设置）')} | 不修改其它任何 Chrome 策略 |")
    strat = snap.get('strategies') or {}
    A.append(f"| 优化策略库 | 共 {strat.get('total', 0)} 条，启用 {strat.get('enabled', 0)} 条 | 可在主界面「优化策略管理」查看/增删；DeepSeek 仅在你于「输入打不开网址」对话框点击发送时被调用，分析并调整策略后自动断开，后台监控不调用 |")
    A.append('| Chrome 进程 | ' + ('正在运行' if snap.get('chrome_running') else '未运行') + ' | ' + ('如仍打不开网页，点“重启 Chrome 使其生效”或完全退出 Chrome 后重开（已打开的标签页可按 Ctrl+Shift+T 恢复）' if snap.get('chrome_running') else 'Chrome 下次启动时直接读取安全 DNS 策略') + ' |')
    A.append('')
    diag = snap.get('diagnosis')
    A.append('## 三、关键网站解析对比')
    A.append('')
    if not diag:
        A.append('> 首次全面检测进行中（约需 5～12 秒），完成后这里会出现逐站点对比。')
    else:
        A.append(f"> 最近一次全面检测：{fmt_dt(diag.get('ts'))}，耗时 {diag.get('duration_ms', 0) / 1000:.1f} 秒。系统 DNS 返回 = Chrome 默认会拿到的解析结果；安全 DNS 返回 = DoH（经隧道）拿到的干净结果。")
        A.append('')
        A.append('| 网站 | 系统 DNS 返回 | 安全 DNS 返回（DoH） | 判定 | 系统解析耗时 | 说明 |')
        A.append('|---|---|---|---|---|---|')
        for s in diag.get('sites', []):
            A.append(f"| {s['label']}（`{s['domain']}`） | {_sys_cell(s)} | {_doh_cell(s)} | **{s.get('verdict_text', '')}** | {s.get('sys_ms', 0)} ms | {md_cell(s.get('summary', ''), 260)} |")
    A.append('')
    A.append(f'## 四、动态事件记录（最近 {len(events)} 条，最新在上）')
    A.append('')
    A.append('> 只记录关键变化与操作：启用/切换/切回安全 DNS、隧道变化、检测结论变化、手动操作等；稳定重复的状态不刷屏。')
    A.append('')
    A.append('| 时间 | 类型 | 说明 |')
    A.append('|---|---|---|')
    for ev in reversed(events):
        A.append(f"| {ev.get('time', '')} | {ev.get('kind', '')} | {md_cell(ev.get('text', ''), 360)} |")
    A.append('')
    A.append('## 五、撤销方法与说明')
    A.append('')
    A.append('- 点窗口右上角 ✕：窗口收起到系统托盘，守护继续运行，Chrome 的安全 DNS 设置保持生效（不会断掉保护）。')
    A.append('- 退出并恢复默认：右键任务栏右下角的盾牌托盘图标 → “退出并恢复默认设置”，程序会停止守护并把 Chrome 的两个策略值还原为启动前状态。')
    A.append('- 只恢复不退出：点窗口里的“一键恢复默认”（撤销全部设置，程序仍驻留但不再守护）。')
    A.append('- 程序被强制结束或异常退出：重新打开本工具会继续接管；要撤销可按上面方式退出，或点“一键恢复默认”。')
    A.append('- 手动撤销：删除注册表 `HKLM\\Software\\Policies\\Google\\Chrome` 下的 `DnsOverHttpsMode` 与 `DnsOverHttpsTemplates` 两个值即可（不会动其它策略）。')
    A.append('- 本工具会：写入/还原上述 Chrome 策略值、刷新系统 DNS 缓存、按「优化策略库」执行已启用的优化策略（如持续监测指定网站、检测到新污染时自动刷新 DNS、IPv4 优先等）；不读取、不修改网页内容与账号数据。')
    A.append('- DeepSeek 仅在你于「输入打不开网址」对话框点击「发送」时被调用一次：分析完成后更新优化策略、写入「网络优化日志.md」并自动断开连接；后台动态监控不会调用 DeepSeek。')
    A.append('- 注意：本工具不替代 VPN / 代理工具 —— 隧道未连接时国外网站本身无法访问，此时工具会自动让 Chrome 使用系统 DNS，保证国内网站正常。')
    A.append('')
    return '\n'.join(A)
if __name__ == '__main__':
    secs = float(sys.argv[1]) if len(sys.argv) > 1 else 12.0
    log_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else default_log_dir()
    eng = GuardEngine(log_dir=log_dir, ui_queue=None)
    eng.start()
    t0 = time.time()
    try:
        while time.time() - t0 < secs:
            time.sleep(1.0)
            snap = eng.snapshot()
            print(f"[{fmt_clock()}] admin={snap['admin']} doh={snap['doh']['available']}/{snap['doh']['ip']}/{snap['doh']['ms']}ms policy={snap['policy']['mode']}/{snap['policy']['templates']} counts={snap['counts']}", flush=True)
    finally:
        eng.stop(restore_on_exit=True)
    for ev in eng.events_snapshot():
        print(f"  {ev['time']} [{ev['kind']}] {ev['text']}")