"""动态网络优化策略库：可被界面、守护引擎与 DeepSeek 分析模块动态增删。

策略 = 名称/说明/动作/启用状态/来源 等；动作类型由 ACTION_TYPES 定义，
其中 persistent 类动作由守护引擎持续执行，immediate 类动作在添加/启用时执行一次。
"""
from __future__ import annotations
import copy
import json
import os
import re
import threading
import uuid
from datetime import datetime
from pathlib import Path

STRATEGY_FILENAME = '策略库.json'
STRATEGY_VERSION = 1

DOMAIN_RE = re.compile(r'^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$')
ID_RE = re.compile(r'^[A-Za-z0-9_.-]{2,48}$')

ALLOWED_DOH_ENDPOINTS = ('1.1.1.1', '8.8.8.8')
DOH_MODES = ('auto', 'off')

ACTION_TYPES = {
    'watch_site': {
        'label': '持续监测指定网站',
        'persistent': True,
        'immediate': False,
        'params': {'domain': '必填：要持续监测的域名，如 www.youtube.com', 'label': '可选：显示名称'},
    },
    'chrome_doh': {
        'label': 'Chrome 安全 DNS 策略覆盖',
        'persistent': True,
        'immediate': False,
        'params': {'mode': 'auto（默认，自动切换）或 off（强制让 Chrome 改用系统 DNS）', 'endpoint': '可选：固定 Chrome DoH 节点 1.1.1.1 或 8.8.8.8'},
    },
    'flush_dns': {
        'label': '刷新系统 DNS 缓存',
        'persistent': False,
        'immediate': True,
        'params': {'trigger': 'immediate（立即执行，默认）或 on_poison（检测到新的 DNS 污染时自动执行）', 'min_interval_sec': '可选：on_poison 的最小间隔秒数，默认 120'},
    },
    'ipv4_prefer': {
        'label': '设置系统 IPv4 优先',
        'persistent': False,
        'immediate': True,
        'params': {'enable': 'true（默认，仅支持启用）'},
    },
    'restart_chrome': {
        'label': '重启 Chrome 使策略生效',
        'persistent': False,
        'immediate': True,
        'params': {},
    },
    'advisory': {
        'label': '仅记录建议',
        'persistent': False,
        'immediate': False,
        'params': {'text': '建议内容'},
    },
}

BUILTIN_STRATEGIES = [
    {
        'id': 'builtin.chrome_doh',
        'name': 'Chrome 安全 DNS 动态守护',
        'description': '持续探测安全 DNS（DoH）可用性，自动为 Chrome 写入/切换/还原 DnsOverHttps 策略，绕开被污染的系统 DNS；隧道断开时自动切回系统 DNS 避免全断网',
        'action': {'type': 'advisory', 'params': {'text': '由守护引擎内置实时执行（核心策略）'}},
        'enabled': True,
        'locked': True,
        'source': '内置（核心）',
    },
    {
        'id': 'builtin.tunnel_watch',
        'name': 'VPN 隧道与默认路由守护',
        'description': '实时检测默认路由是否经过 VPN 隧道，隧道断开/恢复时联动切换 Chrome DNS 策略',
        'action': {'type': 'advisory', 'params': {'text': '由守护引擎内置实时执行（核心策略）'}},
        'enabled': True,
        'locked': True,
        'source': '内置（核心）',
    },
    {
        'id': 'builtin.ipv4_check',
        'name': 'IPv4 优先检查',
        'description': '实时检查系统 IPv6 前缀优先级；未启用 IPv4 优先时提示（可让 DeepSeek 或用户添加 ipv4_prefer 策略自动调整）',
        'action': {'type': 'advisory', 'params': {'text': '由守护引擎内置实时执行（核心策略）'}},
        'enabled': True,
        'locked': True,
        'source': '内置（核心）',
    },
]

DEFAULT_STRATEGIES = [
    {
        'id': 'default.flush_on_poison',
        'name': '发现新的 DNS 污染时自动刷新系统 DNS 缓存',
        'description': '全面检测发现新的被污染/异常域名时自动刷新系统 DNS 缓存（可停用或删除）',
        'action': {'type': 'flush_dns', 'params': {'trigger': 'on_poison', 'min_interval_sec': 120}},
        'enabled': True,
        'source': '默认',
    },
]


def _now_text() -> str:
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + '.tmp')
    tmp.write_text(text, encoding='utf-8')
    os.replace(tmp, path)


def _norm_domain(value) -> str:
    text = str(value or '').strip().lower()
    if '://' in text:
        try:
            from urllib.parse import urlsplit

            text = urlsplit(text).hostname or ''
        except Exception:
            text = ''
    text = text.split('/', 1)[0].split(':', 1)[0].strip().rstrip('.')
    if text.startswith('www.') and text.count('.') >= 2:
        pass
    return text


def _norm_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value or '').strip().lower() in ('1', 'true', 'yes', 'on', '启用', '是')


def normalize_action(action, strict: bool = True) -> dict:
    """校验并规范化 action；strict=True 时非法内容抛出 ValueError。"""
    if isinstance(action, str):
        action = {'type': action, 'params': {}}
    if not isinstance(action, dict):
        raise ValueError('action 必须是对象，例如 {"type": "flush_dns", "params": {}}')
    atype = str(action.get('type') or '').strip()
    if atype not in ACTION_TYPES:
        raise ValueError(f"不支持的动作类型：{atype or '（空）'}（可用：{'、'.join(ACTION_TYPES)}）")
    params = action.get('params')
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise ValueError('action.params 必须是对象')
    out = {}
    if atype == 'watch_site':
        domain = _norm_domain(params.get('domain') or params.get('host') or params.get('url'))
        if not domain or not DOMAIN_RE.match(domain):
            raise ValueError(f'watch_site 需要合法的域名，例如 www.youtube.com（收到：{params.get("domain")!r}）')
        out['domain'] = domain
        label = str(params.get('label') or '').strip()[:60]
        if label:
            out['label'] = label
    elif atype == 'chrome_doh':
        mode = str(params.get('mode') or 'auto').strip().lower()
        if mode == 'secure':
            mode = 'auto'
        if mode not in DOH_MODES:
            raise ValueError(f"chrome_doh 的 mode 只能是 {' / '.join(DOH_MODES)}（收到：{mode!r}）")
        out['mode'] = mode
        endpoint = str(params.get('endpoint') or '').strip()
        if endpoint in ALLOWED_DOH_ENDPOINTS:
            out['endpoint'] = endpoint
        elif endpoint:
            raise ValueError(f"chrome_doh 的 endpoint 只能是 {' / '.join(ALLOWED_DOH_ENDPOINTS)}（收到：{endpoint!r}）")
    elif atype == 'flush_dns':
        trigger = str(params.get('trigger') or 'immediate').strip().lower()
        if trigger not in ('immediate', 'on_poison'):
            trigger = 'immediate'
        out['trigger'] = trigger
        try:
            interval = int(float(params.get('min_interval_sec') or 120))
        except Exception:
            interval = 120
        out['min_interval_sec'] = max(30, min(3600, interval))
    elif atype == 'ipv4_prefer':
        enable = _norm_bool(params.get('enable', True))
        if not enable:
            raise ValueError('ipv4_prefer 仅支持 enable=true（启用 IPv4 优先）')
        out['enable'] = True
    elif atype == 'restart_chrome':
        out = {}
    elif atype == 'advisory':
        text = str(params.get('text') or '').strip()[:300]
        if text:
            out['text'] = text
    return {'type': atype, 'params': out}


def normalize_strategy(raw: dict, source: str = '手动', existing_ids=None) -> dict:
    """把外部传入（DeepSeek / 界面）的策略对象规范化为内部结构；非法时抛出 ValueError。"""
    if not isinstance(raw, dict):
        raise ValueError('策略必须是 JSON 对象')
    name = str(raw.get('name') or '').strip()[:80]
    atype_raw = raw.get('action')
    if not isinstance(atype_raw, dict):
        atype_raw = {'type': str(raw.get('type') or raw.get('action_type') or '').strip(), 'params': raw.get('params') or {}}
    action = normalize_action(atype_raw)
    if not name:
        name = f"{ACTION_TYPES[action['type']]['label']}策略"
    sid = str(raw.get('id') or '').strip()
    if sid and not ID_RE.match(sid):
        sid = ''
    if not sid:
        sid = f"auto-{action['type']}-{uuid.uuid4().hex[:6]}"
    existing_ids = set(existing_ids or [])
    if sid in existing_ids and not raw.get('id'):
        sid = f"{sid}-{uuid.uuid4().hex[:4]}"
    ts = _now_text()
    return {
        'id': sid,
        'name': name,
        'description': str(raw.get('description') or '').strip()[:300],
        'action': action,
        'enabled': _norm_bool(raw.get('enabled', True)),
        'locked': False,
        'source': str(raw.get('source') or source)[:40],
        'created_at': str(raw.get('created_at') or ts),
        'updated_at': ts,
        'last_applied': str(raw.get('last_applied') or ''),
        'apply_count': int(raw.get('apply_count') or 0),
    }


def describe_action(action) -> str:
    if not isinstance(action, dict):
        return '未知动作'
    atype = str(action.get('type') or '')
    p = action.get('params') if isinstance(action.get('params'), dict) else {}
    if atype == 'watch_site':
        return f"持续监测站点：{p.get('domain', '')}" + (f"（{p.get('label')}）" if p.get('label') else '')
    if atype == 'chrome_doh':
        bits = [f"模式 {p.get('mode', 'auto')}"]
        if p.get('endpoint'):
            bits.append(f"节点 {p['endpoint']}")
        return 'Chrome 安全 DNS 覆盖：' + '，'.join(bits)
    if atype == 'flush_dns':
        if p.get('trigger') == 'on_poison':
            return f"检测到新污染时自动刷新 DNS 缓存（间隔≥{p.get('min_interval_sec', 120)}秒）"
        return '立即刷新系统 DNS 缓存'
    if atype == 'ipv4_prefer':
        return '设置为系统 IPv4 优先'
    if atype == 'restart_chrome':
        return '重启 Chrome 使策略生效'
    if atype == 'advisory':
        return '仅记录建议' + (f"：{p.get('text', '')[:60]}" if p.get('text') else '')
    return atype or '未知动作'


class StrategyStore:
    """策略库持久化与动态增删接口（线程安全）。"""

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._custom: list[dict] = []
        self._revision = 0
        self._file_sig = None
        self._load()

    @property
    def revision(self) -> int:
        return self._revision

    def _sig(self):
        try:
            st = self.path.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def _load(self) -> None:
        with self._lock:
            self._custom = []
            data = None
            if self.path.exists():
                try:
                    data = json.loads(self.path.read_text(encoding='utf-8'))
                except Exception:
                    data = None
            if isinstance(data, dict) and isinstance(data.get('custom'), list):
                existing = set()
                for raw in data['custom']:
                    try:
                        item = normalize_strategy(raw, source='手动', existing_ids=existing)
                        item['created_at'] = str(raw.get('created_at') or item['created_at'])
                        item['updated_at'] = str(raw.get('updated_at') or item['updated_at'])
                        item['last_applied'] = str(raw.get('last_applied') or '')
                        item['apply_count'] = int(raw.get('apply_count') or 0)
                        item['locked'] = False
                        self._custom.append(item)
                        existing.add(item['id'])
                    except Exception:
                        continue
            elif not self.path.exists():
                for raw in DEFAULT_STRATEGIES:
                    try:
                        self._custom.append(normalize_strategy(copy.deepcopy(raw), source='默认'))
                    except Exception:
                        continue
                self._save_locked()
            self._file_sig = self._sig()

    def _save_locked(self) -> None:
        payload = {'version': STRATEGY_VERSION, 'updated': _now_text(), 'custom': self._custom}
        _atomic_write(self.path, json.dumps(payload, ensure_ascii=False, indent=2))
        self._file_sig = self._sig()

    def refresh_if_changed(self) -> bool:
        """外部（例如用户手改 策略库.json）修改后重新加载。"""
        sig = self._sig()
        if sig is None or sig == self._file_sig:
            return False
        self._load()
        with self._lock:
            self._revision += 1
        return True

    def all(self) -> list[dict]:
        with self._lock:
            builtin = []
            ts = _now_text()
            for b in BUILTIN_STRATEGIES:
                item = copy.deepcopy(b)
                item.setdefault('created_at', ts)
                item.setdefault('updated_at', ts)
                item.setdefault('last_applied', '实时运行中')
                item.setdefault('apply_count', 0)
                builtin.append(item)
            return builtin + [copy.deepcopy(c) for c in self._custom]

    def custom(self) -> list[dict]:
        with self._lock:
            return [copy.deepcopy(c) for c in self._custom]

    def get(self, sid: str) -> dict | None:
        sid = str(sid or '')
        with self._lock:
            for b in BUILTIN_STRATEGIES:
                if b['id'] == sid:
                    item = copy.deepcopy(b)
                    ts = _now_text()
                    item.setdefault('created_at', ts)
                    item.setdefault('updated_at', ts)
                    item.setdefault('last_applied', '实时运行中')
                    item.setdefault('apply_count', 0)
                    return item
            for c in self._custom:
                if c['id'] == sid:
                    return copy.deepcopy(c)
        return None

    def _existing_ids_locked(self) -> set[str]:
        ids = {b['id'] for b in BUILTIN_STRATEGIES}
        ids.update(c['id'] for c in self._custom)
        return ids

    def _is_locked_locked(self, sid: str) -> bool:
        return any(b['id'] == sid for b in BUILTIN_STRATEGIES)

    def add(self, raw: dict, source: str = '手动') -> dict:
        """新增策略；若 id 已存在且非锁定，则按更新处理。"""
        with self._lock:
            sid = str((raw or {}).get('id') or '').strip()
            if sid and self._is_locked_locked(sid):
                raise ValueError(f'「{sid}」是内置核心策略（锁定），不能新增/覆盖')
            item = normalize_strategy(raw, source=source, existing_ids=self._existing_ids_locked())
            for idx, c in enumerate(self._custom):
                if c['id'] == item['id']:
                    item['created_at'] = c.get('created_at') or item['created_at']
                    self._custom[idx] = item
                    self._save_locked()
                    self._revision += 1
                    return copy.deepcopy(item)
            self._custom.append(item)
            self._save_locked()
            self._revision += 1
            return copy.deepcopy(item)

    def update(self, sid: str, changes: dict) -> dict:
        """按字段更新已有策略（enabled / params / name / description / action）。"""
        sid = str(sid or '')
        with self._lock:
            if self._is_locked_locked(sid):
                raise ValueError('内置核心策略（锁定）不可修改')
            idx = next((i for i, c in enumerate(self._custom) if c['id'] == sid), None)
            if idx is None:
                raise KeyError(f'未找到策略：{sid}')
            cur = self._custom[idx]
            item = copy.deepcopy(cur)
            if 'name' in changes and str(changes.get('name') or '').strip():
                item['name'] = str(changes['name']).strip()[:80]
            if 'description' in changes:
                item['description'] = str(changes.get('description') or '').strip()[:300]
            if 'enabled' in changes:
                item['enabled'] = _norm_bool(changes.get('enabled'))
            if 'action' in changes and changes.get('action'):
                item['action'] = normalize_action(changes['action'])
            if 'params' in changes and isinstance(changes.get('params'), dict):
                merged = dict(item['action'].get('params') or {})
                merged.update(changes['params'])
                item['action'] = normalize_action({'type': item['action']['type'], 'params': merged})
            if 'type' in changes and changes.get('type'):
                item['action'] = normalize_action({'type': changes['type'], 'params': item['action'].get('params') or {}})
            item['updated_at'] = _now_text()
            self._custom[idx] = item
            self._save_locked()
            self._revision += 1
            return copy.deepcopy(item)

    def set_enabled(self, sid: str, enabled: bool) -> dict:
        return self.update(sid, {'enabled': enabled})

    def remove(self, sid: str) -> bool:
        sid = str(sid or '')
        with self._lock:
            if self._is_locked_locked(sid):
                raise ValueError('内置核心策略（锁定）不可删除')
            before = len(self._custom)
            self._custom = [c for c in self._custom if c['id'] != sid]
            if len(self._custom) == before:
                return False
            self._save_locked()
            self._revision += 1
            return True

    def _immediate_of(self, item: dict) -> dict | None:
        act = item.get('action') or {}
        atype = act.get('type')
        params = act.get('params') or {}
        if atype == 'flush_dns' and params.get('trigger') == 'on_poison':
            return None
        if atype in ('flush_dns', 'ipv4_prefer', 'restart_chrome'):
            return {'id': item['id'], 'name': item.get('name', ''), 'type': atype, 'params': dict(params)}
        return None

    def apply_batch(self, add: list | None = None, update: list | None = None, remove: list | None = None, source: str = 'DeepSeek') -> dict:
        """批量应用策略变更（DeepSeek/界面统一入口）。返回变更摘要，不抛异常（非法项记入 skipped）。"""
        summary = {'added': [], 'updated': [], 'removed': [], 'skipped': [], 'immediate': [], 'changed': False}
        with self._lock:
            for sid in remove or []:
                sid = str(sid or '').strip()
                if not sid:
                    continue
                if self._is_locked_locked(sid):
                    summary['skipped'].append(f'内置核心策略不可删除：{sid}')
                    continue
                name = next((c.get('name', sid) for c in self._custom if c['id'] == sid), sid)
                if self.remove(sid):
                    summary['removed'].append({'id': sid, 'name': name})
                    summary['changed'] = True
                else:
                    summary['skipped'].append(f'未找到要删除的策略：{sid}')
            for raw in update or []:
                if not isinstance(raw, dict):
                    summary['skipped'].append(f'更新项格式无效：{raw!r}')
                    continue
                sid = str(raw.get('id') or '').strip()
                if not sid:
                    summary['skipped'].append('更新项缺少 id')
                    continue
                if self._is_locked_locked(sid):
                    summary['skipped'].append(f'内置核心策略不可修改：{sid}')
                    continue
                before = self.get(sid)
                if before is None:
                    summary['skipped'].append(f'未找到要更新的策略：{sid}')
                    continue
                changes = {k: raw.get(k) for k in ('name', 'description', 'enabled', 'params', 'action', 'type') if k in raw and raw.get(k) is not None}
                if not changes:
                    summary['skipped'].append(f'更新项没有可修改字段：{sid}')
                    continue
                try:
                    after = self.update(sid, changes)
                except Exception as exc:
                    summary['skipped'].append(f'更新策略 {sid} 失败：{exc}')
                    continue
                summary['updated'].append({'id': sid, 'name': after.get('name', sid)})
                summary['changed'] = True
                was_enabled = bool(before.get('enabled'))
                if after.get('enabled') and (not was_enabled or before.get('action') != after.get('action')):
                    imm = self._immediate_of(after)
                    if imm:
                        summary['immediate'].append(imm)
            for raw in add or []:
                if not isinstance(raw, dict):
                    summary['skipped'].append(f'新增项格式无效：{raw!r}')
                    continue
                raw_sid = str(raw.get('id') or '').strip()
                existing = next((c for c in self._custom if c['id'] == raw_sid), None) if raw_sid else None
                if raw_sid and self._is_locked_locked(raw_sid):
                    summary['skipped'].append(f'内置核心策略不可覆盖：{raw_sid}')
                    continue
                if existing is not None:
                    changes = {k: raw.get(k) for k in ('name', 'description', 'enabled', 'params', 'action', 'type') if k in raw and raw.get(k) is not None}
                    if not changes:
                        summary['skipped'].append(f'策略已存在：{raw_sid}')
                        continue
                    try:
                        after = self.update(raw_sid, changes)
                    except Exception as exc:
                        summary['skipped'].append(f'更新策略 {raw_sid} 失败：{exc}')
                        continue
                    summary['updated'].append({'id': raw_sid, 'name': after.get('name', raw_sid)})
                    summary['changed'] = True
                    if after.get('enabled'):
                        imm = self._immediate_of(after)
                        if imm:
                            summary['immediate'].append(imm)
                    continue
                try:
                    item = normalize_strategy(raw, source=source, existing_ids=self._existing_ids_locked())
                except ValueError as exc:
                    summary['skipped'].append(f"新增策略失败：{exc}")
                    continue
                self._custom.append(item)
                summary['added'].append({'id': item['id'], 'name': item['name'], 'type': item['action']['type']})
                summary['changed'] = True
                if item.get('enabled'):
                    imm = self._immediate_of(item)
                    if imm:
                        summary['immediate'].append(imm)
            if summary['changed']:
                self._save_locked()
                self._revision += 1
        return summary

    def mark_applied(self, sid: str) -> None:
        with self._lock:
            for c in self._custom:
                if c['id'] == sid:
                    c['last_applied'] = _now_text()
                    c['apply_count'] = int(c.get('apply_count') or 0) + 1
                    self._save_locked()
                    self._revision += 1
                    return

    # ---- 供守护引擎读取的查询接口 ----
    def watch_sites(self) -> list[dict]:
        with self._lock:
            out = []
            for c in self._custom:
                if not c.get('enabled'):
                    continue
                act = c.get('action') or {}
                if act.get('type') != 'watch_site':
                    continue
                params = act.get('params') or {}
                domain = params.get('domain')
                if domain:
                    out.append({'domain': domain, 'label': params.get('label') or '', 'id': c['id'], 'name': c.get('name', '')})
            return out

    def chrome_doh_override(self) -> dict | None:
        """启用的 chrome_doh 覆盖策略（最后更新者生效）；无覆盖返回 None。"""
        with self._lock:
            chosen = None
            for c in self._custom:
                if not c.get('enabled'):
                    continue
                act = c.get('action') or {}
                if act.get('type') != 'chrome_doh':
                    continue
                params = act.get('params') or {}
                mode = params.get('mode') or 'auto'
                endpoint = params.get('endpoint')
                if mode == 'auto' and not endpoint:
                    continue
                chosen = {'mode': mode, 'endpoint': endpoint, 'id': c['id'], 'name': c.get('name', '')}
            return chosen

    def flush_on_poison(self) -> dict | None:
        with self._lock:
            chosen = None
            for c in self._custom:
                if not c.get('enabled'):
                    continue
                act = c.get('action') or {}
                if act.get('type') != 'flush_dns':
                    continue
                params = act.get('params') or {}
                if params.get('trigger') != 'on_poison':
                    continue
                chosen = {'id': c['id'], 'name': c.get('name', ''), 'min_interval_sec': int(params.get('min_interval_sec') or 120)}
            return chosen

    def count(self) -> dict:
        items = self.all()
        return {'total': len(items), 'enabled': sum((1 for s in items if s.get('enabled'))), 'custom': len([s for s in items if not s.get('locked')])}


if __name__ == '__main__':
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        store = StrategyStore(Path(td) / STRATEGY_FILENAME)
        print('all:', [(s['id'], s['enabled']) for s in store.all()])
        summary = store.apply_batch(
            add=[
                {'name': '监测 YouTube', 'action': {'type': 'watch_site', 'params': {'domain': 'https://www.youtube.com/watch?v=1', 'label': 'YouTube'}}},
                {'name': '清理错误 DNS', 'action': {'type': 'flush_dns', 'params': {'trigger': 'immediate'}}},
                {'name': '坏策略', 'action': {'type': 'nope', 'params': {}}},
            ],
            update=[{'id': 'default.flush_on_poison', 'enabled': False}],
            remove=['builtin.chrome_doh', 'not-exist'],
            source='自测',
        )
        print('summary:', json.dumps(summary, ensure_ascii=False))
        print('watch:', store.watch_sites())
        print('flush_on_poison:', store.flush_on_poison())
