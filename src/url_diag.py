"""打不开网址的本地诊断（不调用任何外部 AI 服务）。

仅采集域名解析、TCP/TLS 探测、系统代理、hosts、隧道/Chrome 策略等网络元数据，
供界面展示、写入《网络优化日志.md》以及作为 DeepSeek 分析的输入。
"""
from __future__ import annotations
import ipaddress
import re
import time
from urllib.parse import urlsplit, urlunsplit

import netguard_core as guard
from netwatch_core import (
    fmt_clock,
    get_env_proxies,
    get_hosts_lines,
    get_wininet_proxy,
    now_ts,
    probe_domain,
    proxy_brief,
    proxy_risk,
)

_HOST_RE = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
_TLS_TIMEOUT = 3.0
_DOH_TIMEOUT = 4.0


def parse_url(text: str) -> dict:
    """解析用户粘贴的网址；支持省略协议（自动补 https://）。"""
    raw = str(text or '').strip().strip('"\'<>')
    if not raw:
        return {'ok': False, 'error': '请输入打不开的网址'}
    if '://' not in raw:
        raw = 'https://' + raw
    try:
        parts = urlsplit(raw)
    except Exception as exc:
        return {'ok': False, 'error': f'网址格式无法解析：{exc}'}
    scheme = (parts.scheme or 'https').lower()
    if scheme not in ('http', 'https'):
        return {'ok': False, 'error': '仅支持 http / https 网址'}
    host = (parts.hostname or '').strip().rstrip('.').lower()
    if not host:
        return {'ok': False, 'error': '网址里没有找到域名'}
    try:
        host = host.encode('idna').decode('ascii').lower()
    except Exception:
        pass
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass
    if not is_ip and not _HOST_RE.match(host):
        return {'ok': False, 'error': f'域名格式不正确：{host}'}
    try:
        port = parts.port or (443 if scheme == 'https' else 80)
    except ValueError:
        return {'ok': False, 'error': '端口号无效'}
    host_txt = host if port in (80, 443) else f'{host}:{port}'
    url = urlunsplit((scheme, host_txt, parts.path or '/', parts.query, ''))
    return {
        'ok': True,
        'url': url,
        'scheme': scheme,
        'host': host,
        'port': port,
        'path': (parts.path or '/') + (('?' + parts.query) if parts.query else ''),
        'is_ip': is_ip,
    }


def _proxy_info() -> dict:
    try:
        proxy = get_wininet_proxy()
    except Exception as exc:
        return {'brief': f'读取失败：{exc}', 'risk': False, 'enabled': False, 'server': '', 'pac': '', 'env': {}}
    try:
        env = get_env_proxies()
    except Exception:
        env = {}
    return {
        'brief': proxy_brief(proxy),
        'risk': bool(proxy_risk(proxy)),
        'enabled': bool(proxy.get('enabled')),
        'server': proxy.get('server', ''),
        'pac': proxy.get('pac', ''),
        'env': env,
    }


def _hosts_hits(host: str) -> list[str]:
    hits = []
    try:
        for line in get_hosts_lines():
            parts = line.split()
            if len(parts) >= 2 and host in [p.lower().rstrip('.') for p in parts[1:]]:
                hits.append(line)
    except Exception:
        pass
    return hits


def _doh_resolve(host: str, preferred_ip: str | None = None) -> dict:
    endpoints = []
    if preferred_ip:
        endpoints.append(preferred_ip)
    for ip in ('1.1.1.1', '8.8.8.8'):
        if ip not in endpoints:
            endpoints.append(ip)
    last = {'ip': endpoints[0], 'ok': False, 'v4': [], 'v6': [], 'err': '', 'ms': 0}
    for ip in endpoints:
        client = None
        try:
            client = guard.DohClient(ip, timeout=_DOH_TIMEOUT)
            r = guard.resolve_doh(client, host)
            last = {'ip': ip, 'ok': bool(r.get('ok')), 'v4': list(r.get('v4') or []), 'v6': list(r.get('v6') or []), 'err': str(r.get('err') or ''), 'ms': int(r.get('ms') or 0)}
            if r.get('ok'):
                return last
        except Exception as exc:
            last = {'ip': ip, 'ok': False, 'v4': [], 'v6': [], 'err': f'{type(exc).__name__}: {exc}', 'ms': 0}
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass
    return last


def diagnose_url(url_text: str, engine_snap: dict | None = None) -> dict:
    """对网址做本地诊断，返回结构化结果 + 中文判定/建议。"""
    parsed = parse_url(url_text)
    if not parsed.get('ok'):
        return {'ok': False, 'error': parsed.get('error', '网址无效')}
    snap = engine_snap or {}
    host = parsed['host']
    started = time.time()
    out = {
        'ok': True,
        'ts': now_ts(),
        'time': fmt_clock(),
        'url': parsed['url'],
        'host': host,
        'parsed': parsed,
        'sys_dns': {},
        'doh': {},
        'tls': [],
        'probe': None,
        'proxy': {},
        'hosts_hit': [],
        'engine': {
            'admin': bool(snap.get('admin')),
            'auto_guard': bool(snap.get('auto_guard')),
            'managed': bool(snap.get('managed')),
            'policy': snap.get('policy', {}),
            'doh': {k: (snap.get('doh') or {}).get(k) for k in ('available', 'ip', 'name', 'ms', 'err')},
            'tunnel': snap.get('tunnel', {}),
            'ipv4': snap.get('ipv4', {}),
            'chrome_running': bool(snap.get('chrome_running')),
        },
        'verdict': 'unknown',
        'verdict_text': '未知',
        'summary': '',
        'suggestions': [],
    }
    out['proxy'] = _proxy_info()
    out['hosts_hit'] = _hosts_hits(host)

    probe = None
    try:
        probe = probe_domain({'label': host, 'domain': host})
        out['probe'] = {k: probe.get(k) for k in ('status', 'status_label', 'status_text', 'latency_ms', 'total_ms', 'dns_a', 'dns_aaaa', 'dns_err_a', 'dns_err_aaaa', 'attempts', 'summary')}
    except Exception as exc:
        out['probe'] = {'status': 'ERR', 'status_text': '探测异常', 'summary': f'探测异常：{exc}', 'attempts': []}

    sysr = {'v4': [], 'v6': [], 'ok': False, 'err': '', 'ms': 0}
    if not parsed['is_ip']:
        try:
            sysr = guard.system_resolve(host)
        except Exception as exc:
            sysr = {'v4': [], 'v6': [], 'ok': False, 'err': f'{type(exc).__name__}: {exc}', 'ms': 0}
        out['sys_dns'] = sysr
        out['doh'] = _doh_resolve(host, (snap.get('doh') or {}).get('ip'))

    # TLS 探测：系统 DNS 返回的 IP（最多 3 个）+ DoH 返回的 IP（最多 3 个）
    doh_set = set(out['doh'].get('v4') or []) | set(out['doh'].get('v6') or []) if not parsed['is_ip'] else set()
    sys_ips = (list(sysr.get('v4') or [])[:3] + list(sysr.get('v6') or [])[:2]) if not parsed['is_ip'] else [host]
    candidates = []
    seen = set()
    for ip in sys_ips:
        if ip not in seen:
            seen.add(ip)
            candidates.append((ip, ip in doh_set))
    for ip in list(doh_set)[:3]:
        if ip not in seen:
            seen.add(ip)
            candidates.append((ip, True))
    tls = []
    for ip, in_doh in candidates[:6]:
        try:
            r = guard.tls_probe(ip, host, timeout=_TLS_TIMEOUT)
        except Exception as exc:
            r = {'ok': False, 'stage': 'err', 'reason': f'探测异常：{exc}', 'ms': 0}
        tls.append({'ip': ip, 'in_doh': bool(in_doh), 'ok': bool(r.get('ok')), 'stage': r.get('stage', ''), 'reason': r.get('reason', ''), 'ms': int(r.get('ms') or 0)})
    out['tls'] = tls

    _classify(out, parsed, probe, sysr)
    out['duration_ms'] = int((time.time() - started) * 1000)
    return out


def _classify(out: dict, parsed: dict, probe: dict | None, sysr: dict) -> None:
    host = parsed['host']
    snap = out.get('engine') or {}
    tunnel = snap.get('tunnel') or {}
    vpn_active = bool(tunnel.get('vpn_active'))
    probe_status = (probe or {}).get('status') or 'ERR'
    probe_text = (probe or {}).get('status_text') or ''
    doh = out.get('doh') or {}
    tls = out.get('tls') or []
    sys_v4 = list(sysr.get('v4') or [])
    sys_v6 = list(sysr.get('v6') or [])
    sys_ips = sys_v4 + sys_v6
    doh_set = set(doh.get('v4') or []) | set(doh.get('v6') or [])
    bad_sys = [t for t in tls if (not t['ok']) and (not t['in_doh'])]
    bad_doh = [t for t in tls if (not t['ok']) and t['in_doh']]
    ok_doh = [t for t in tls if t['ok'] and t['in_doh']]
    suggestions: list[str] = []

    def _reasons(items):
        return '、'.join(sorted({f"{t['ip']} {t['reason']}" for t in items}))

    verdict = 'unknown'
    verdict_text = '未知'
    summary = ''
    if parsed.get('is_ip'):
        if probe_status == 'OK':
            verdict, verdict_text, summary = 'ok', '本地可访问', f'目标 IP {host} 的 TCP/TLS 连接正常'
        else:
            verdict, verdict_text, summary = 'unreachable', '目标 IP 不可达', f'无法连接 {host}：{probe_text or (probe or {}).get("summary", "")}'
    elif doh.get('ok') and not sys_ips:
        verdict, verdict_text = 'dns_fail', '系统 DNS 解析失败'
        summary = f"系统 DNS 解析失败（{sysr.get('err') or '无结果'}）；安全 DNS 可解析为 {'、'.join((doh.get('v4') or [])[:2] + (doh.get('v6') or [])[:1]) or '（无记录）'}"
    elif bad_sys:
        verdict, verdict_text = 'poisoned', '系统 DNS 污染/异常'
        summary = f"系统 DNS 返回 {len(bad_sys)} 个异常地址（{_reasons(bad_sys)}）；" + (f"安全 DNS 解析为 {'、'.join((doh.get('v4') or [])[:2])}" if doh.get('ok') else '安全 DNS 当前不可用')
    elif probe_status == 'OK':
        verdict, verdict_text = 'ok', '本地可访问'
        summary = f"DNS 解析与 TCP/TLS 连接正常（{(probe or {}).get('summary', '')}）"
    elif probe_status == 'WARN':
        verdict, verdict_text = 'partial', '部分线路异常但可访问'
        summary = str((probe or {}).get('summary', ''))
    else:
        has_cert = any(('证书' in str((a or {}).get('error', '')) or (a or {}).get('code') == 'cert') for a in ((probe or {}).get('attempts') or []))
        all_timeout = bool((probe or {}).get('attempts')) and all(((a or {}).get('stage') == 'tcp' and (a or {}).get('code') == 'timeout') for a in ((probe or {}).get('attempts') or []))
        if has_cert:
            verdict, verdict_text = 'cert', 'TLS 证书校验失败'
            summary = f"TLS 证书不匹配/校验失败（疑似 DNS 污染或中间人劫持）：{probe_text}"
        elif (not vpn_active) and all_timeout:
            verdict, verdict_text = 'no_tunnel', '连接超时（隧道未接管）'
            summary = f"默认路由当前未经过 VPN 隧道（{tunnel.get('summary') or '无默认路由'}），访问国外站点超时"
        else:
            verdict, verdict_text = 'unreachable', '目标不可达'
            summary = f"TCP/TLS 探测失败：{probe_text}；{(probe or {}).get('summary', '')}"

    # 本地建议
    if verdict in ('poisoned', 'dns_fail', 'cert'):
        suggestions.append('保持「Chrome 安全 DNS 动态守护」开启：为 Chrome 写入 DnsOverHttps 策略（DoH），绕过被污染的系统 DNS')
        suggestions.append('刷新系统 DNS 缓存；如 Chrome 正在运行，重启 Chrome 使策略立即生效')
        suggestions.append(f'把域名 {host} 加入持续监测列表（watch_site 策略），后续实时检测会持续关注')
    elif verdict == 'no_tunnel':
        suggestions.append('请先连接 VPN / 代理工具并确认其已接管默认路由（0.0.0.0/0）')
        suggestions.append('检查系统代理设置是否被异常改动')
    elif verdict in ('unreachable', 'partial'):
        suggestions.append('检查 VPN/代理工具连接状态与节点；确认未被防火墙或安全软件拦截')
        if verdict == 'partial':
            suggestions.append('若 IPv6 线路不可用导致卡顿，可添加 ipv4_prefer 策略启用系统 IPv4 优先')
    elif verdict == 'ok':
        suggestions.append('本地网络探测可访问：若 Chrome 仍打不开，请刷新 DNS 缓存、重启 Chrome，或清理该站点缓存/Cookie')
    if out.get('hosts_hit'):
        suggestions.append(f"hosts 文件存在该域名的映射（{out['hosts_hit'][0][:80]}），请确认是否指向了错误地址")
    if (out.get('proxy') or {}).get('risk'):
        suggestions.append(f"检测到系统代理设置（{out['proxy'].get('brief', '')}），若代理软件异常请关闭或修正")
    ipv4 = snap.get('ipv4') or {}
    if ipv4.get('known') and not ipv4.get('ipv4_preferred'):
        suggestions.append('系统当前未启用 IPv4 优先，IPv6 线路不可用时可能卡顿数秒（可添加 ipv4_prefer 策略自动调整）')

    out['verdict'] = verdict
    out['verdict_text'] = verdict_text
    out['summary'] = summary
    out['suggestions'] = suggestions


def format_diag_text(diag: dict, multiline: bool = False) -> str:
    """把诊断结果格式化为文本（供界面展示 / 写入网络优化日志）。"""
    if not diag or not diag.get('ok'):
        return str((diag or {}).get('error') or '无诊断结果')
    lines = []
    lines.append(f"判定：{diag.get('verdict_text', '')} —— {diag.get('summary', '')}")
    sysr = diag.get('sys_dns') or {}
    if not (diag.get('parsed') or {}).get('is_ip'):
        lines.append(f"系统 DNS：IPv4 {'、'.join(sysr.get('v4') or []) or '无'}；IPv6 {'、'.join(sysr.get('v6') or []) or '无'}（耗时 {sysr.get('ms', 0)} ms{('；' + str(sysr.get('err'))) if sysr.get('err') else ''}）")
        doh = diag.get('doh') or {}
        if doh.get('ok'):
            lines.append(f"安全 DNS（{doh.get('ip', '')}）：IPv4 {'、'.join(doh.get('v4') or []) or '无'}；IPv6 {'、'.join(doh.get('v6') or []) or '无'}（{doh.get('ms', 0)} ms）")
        else:
            lines.append(f"安全 DNS（{doh.get('ip', '')}）：不可用（{doh.get('err') or '未知错误'}）")
    tls = diag.get('tls') or []
    if tls:
        bits = [f"{t['ip']}（{'安全DNS' if t['in_doh'] else '系统DNS'}）" + ('可访问' if t['ok'] else f"{t.get('reason') or '失败'}") for t in tls[:5]]
        lines.append('TLS 探测：' + '；'.join(bits))
    probe = diag.get('probe') or {}
    if probe:
        lines.append(f"站点探测：{probe.get('status_text', '') or '—'}（{probe.get('summary', '')}）")
    proxy = diag.get('proxy') or {}
    if proxy:
        lines.append(f"系统代理：{proxy.get('brief', '—')}")
    if diag.get('hosts_hit'):
        lines.append(f"hosts 命中：{'；'.join(diag['hosts_hit'][:2])}")
    eng = diag.get('engine') or {}
    tun = eng.get('tunnel') or {}
    pol = eng.get('policy') or {}
    lines.append(f"隧道：{'已接管默认路由' if tun.get('vpn_active') else '未接管'}（{tun.get('summary') or '无默认路由'}）；Chrome 安全 DNS：{'已启用' if pol.get('secure_active') else '未启用'}")
    ipv4 = eng.get('ipv4') or {}
    if ipv4.get('known'):
        lines.append(f"IPv4 优先：{'是' if ipv4.get('ipv4_preferred') else '否'}")
    sugg = diag.get('suggestions') or []
    if sugg:
        lines.append('建议：' + '；'.join(sugg))
    if multiline:
        return '\n'.join('  • ' + x for x in lines)
    return '；'.join(lines)


if __name__ == '__main__':
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else 'https://www.youtube.com/watch?v=test'
    p = parse_url(target)
    print('parse:', p)
    if p.get('ok'):
        d = diagnose_url(target)
        print('---')
        print(format_diag_text(d, multiline=True))
