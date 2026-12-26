"""DeepSeek 分析客户端（仅由「输入打不开网址」对话框点击「发送」时调用）。

设计约束（按需求）：
    1. 只在用户点击「发送」时调用 DeepSeek；后台动态监控（GuardEngine）永远不会调用本模块；
    2. 每次调用使用独立 HTTPS 短连接（Connection: close），请求结束立即关闭，不保留任何会话；
       analyze() 返回后连接已经关闭，由调用方再 close() 标记会话结束；
    3. 输出为严格 JSON，包含原因分析 + 策略增删建议，供 StrategyStore 动态应用。
"""
from __future__ import annotations
import json
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from strategy_store import ACTION_TYPES

DEEPSEEK_CONFIG_FILENAME = 'deepseek_config.json'
DEFAULT_BASE_URL = 'https://api.deepseek.com'
DEFAULT_MODEL = 'deepseek-chat'
DEFAULT_TIMEOUT = 60.0

_IMMEDIATE_ACTION_TYPES = ('flush_dns', 'ipv4_prefer', 'restart_chrome', 'advisory')


class DeepSeekError(Exception):
    pass


class DeepSeekConfig:
    """DeepSeek 配置（保存在本机日志目录）：API Key、模型、API 地址、超时。"""

    def __init__(self, log_dir: Path | str):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.log_dir / DEEPSEEK_CONFIG_FILENAME
        self.api_key = ''
        self.model = DEFAULT_MODEL
        self.base_url = DEFAULT_BASE_URL
        self.timeout = DEFAULT_TIMEOUT
        self.load()

    def load(self) -> None:
        try:
            if not self.path.exists():
                return
            data = json.loads(self.path.read_text(encoding='utf-8'))
            if not isinstance(data, dict):
                return
            self.api_key = str(data.get('api_key') or '').strip()
            self.model = str(data.get('model') or DEFAULT_MODEL).strip() or DEFAULT_MODEL
            self.base_url = str(data.get('base_url') or DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL
            try:
                self.timeout = max(5.0, min(300.0, float(data.get('timeout') or DEFAULT_TIMEOUT)))
            except Exception:
                self.timeout = DEFAULT_TIMEOUT
        except Exception:
            pass

    def save(self) -> None:
        payload = {
            'api_key': self.api_key.strip(),
            'model': self.model.strip() or DEFAULT_MODEL,
            'base_url': self.base_url.strip() or DEFAULT_BASE_URL,
            'timeout': float(self.timeout or DEFAULT_TIMEOUT),
            'updated': time.strftime('%Y-%m-%d %H:%M:%S'),
        }
        tmp = self.path.with_name(self.path.name + '.tmp')
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
        os.replace(tmp, self.path)

    def is_configured(self) -> bool:
        return bool(self.api_key.strip())

    def masked_key(self) -> str:
        key = self.api_key.strip()
        if not key:
            return '（未填写）'
        if len(key) <= 8:
            return key[:2] + '****'
        return f'{key[:3]}****{key[-4:]}'


def chat_endpoint(base_url: str) -> str:
    base = (base_url or DEFAULT_BASE_URL).strip().rstrip('/')
    if base.endswith('/chat/completions'):
        return base
    return base + '/chat/completions'


def _brief_error_body(text: str) -> str:
    body = re.sub(r'<[^>]+>', ' ', str(text or ''))
    body = ' '.join(body.split())
    return body[:200]


def parse_json_object(content: str) -> dict:
    """从模型输出中提取 JSON 对象（容忍代码块包裹与前后杂文本）。"""
    text = str(content or '').strip()
    if text.startswith('```'):
        text = re.sub(r'^```[a-zA-Z]*\s*', '', text)
        text = re.sub(r'\s*```\s*$', '', text)
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    start = text.find('{')
    end = text.rfind('}')
    if start >= 0 and end > start:
        try:
            data = json.loads(text[start:end + 1])
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    raise DeepSeekError('DeepSeek 返回的分析结果不是合法 JSON')


def normalize_analysis(data: dict, fallback_text: str = '') -> dict:
    """规范化 DeepSeek 返回的分析结果。"""
    data = data if isinstance(data, dict) else {}
    add = []
    for item in data.get('strategies_add') or []:
        if isinstance(item, dict):
            add.append(item)
        elif isinstance(item, str) and item.strip():
            add.append({'name': item.strip(), 'action': {'type': 'advisory', 'params': {'text': item.strip()}}})
    update = []
    for item in data.get('strategies_update') or []:
        if isinstance(item, dict) and item.get('id'):
            update.append(item)
    remove = [str(x).strip() for x in (data.get('strategies_remove') or []) if str(x).strip()]
    actions_now = []
    for x in data.get('actions_now') or []:
        name = str(x).strip()
        if name in _IMMEDIATE_ACTION_TYPES and name not in actions_now:
            actions_now.append(name)
    try:
        confidence = float(data.get('confidence', 0))
    except Exception:
        confidence = 0.0
    confidence = max(0.0, min(1.0, confidence))
    return {
        'problem': str(data.get('problem') or '').strip()[:300],
        'cause': str(data.get('cause') or fallback_text or '').strip()[:2000],
        'evidence': str(data.get('evidence') or '').strip()[:1000],
        'summary': str(data.get('summary') or data.get('strategy') or '').strip()[:1000],
        'confidence': confidence,
        'strategies_add': add,
        'strategies_update': update,
        'strategies_remove': remove,
        'actions_now': actions_now,
        'raw': str(fallback_text or '')[:2000],
    }


def build_context(*, diag: dict, snap: dict, strategies: list[dict], recent_optlog: str, log_path: str) -> dict:
    """组装发给 DeepSeek 的分析上下文（只包含网络诊断元数据，不含网页内容）。"""
    return {
        '分析目标': '用户粘贴了一个打不开的网址，请结合本地实时诊断数据、当前网络状态、现有优化策略与历史《网络优化日志》判断原因，并给出可执行的策略变更。',
        '打不开的网址': diag.get('url', ''),
        '域名': diag.get('host', ''),
        '本地诊断': {
            '判定': diag.get('verdict_text', ''),
            '摘要': diag.get('summary', ''),
            '系统DNS': diag.get('sys_dns', {}),
            '安全DNS(DoH)': diag.get('doh', {}),
            'TLS探测': diag.get('tls', []),
            '站点探测': {k: (diag.get('probe') or {}).get(k) for k in ('status', 'status_text', 'summary', 'dns_a', 'dns_aaaa', 'attempts')},
            '系统代理': diag.get('proxy', {}),
            'hosts命中': diag.get('hosts_hit', []),
            '本地建议': diag.get('suggestions', []),
        },
        '当前网络状态': {
            '管理员权限': bool(snap.get('admin')),
            '自动守护': bool(snap.get('auto_guard')),
            'Chrome策略': snap.get('policy', {}),
            '安全DNS探测': {k: (snap.get('doh') or {}).get(k) for k in ('available', 'ip', 'name', 'ms', 'err')},
            '隧道默认路由': snap.get('tunnel', {}),
            'IPv4优先': snap.get('ipv4', {}),
            'Chrome运行中': bool(snap.get('chrome_running')),
            '日志文件': log_path,
        },
        '现有优化策略': [
            {
                'id': s.get('id'),
                'name': s.get('name'),
                'description': s.get('description', ''),
                'action': s.get('action'),
                'enabled': bool(s.get('enabled')),
                'locked': bool(s.get('locked')),
                'source': s.get('source', ''),
                'last_applied': s.get('last_applied', ''),
            }
            for s in (strategies or [])
        ],
        '历史网络优化日志（摘要，最新在上）': recent_optlog,
        '可用动作类型': {k: {'说明': v['label'], '参数': v['params']} for k, v in ACTION_TYPES.items()},
    }


SYSTEM_PROMPT = """你是「网络动态优化工具」的联网故障分析引擎。用户在对话框粘贴了一个打不开的网址（该域名已由软件做过本地实时探测）。
你需要结合提供的诊断数据、网络状态、现有优化策略与历史《网络优化日志》，判断打不开的原因，并制定“新增/修改/删除优化策略”的方案，让软件实时解决这个上网问题并保持当前上网状态最优化。

必须只输出一个 JSON 对象（不要 Markdown 代码块、不要任何多余文字），字段固定如下：
{
  "problem": "一句话概括问题",
  "cause": "原因分析（结合给出的证据，中文，不超过 200 字）",
  "evidence": "关键证据（中文，不超过 150 字）",
  "summary": "给用户的解决策略/建议（中文，不超过 150 字）",
  "confidence": 0.0 到 1.0 的小数,
  "strategies_add": [
    {"id": "可选，英文数字和 -_.", "name": "策略名", "description": "策略说明", "enabled": true, "action": {"type": "动作类型", "params": {}}}
  ],
  "strategies_update": [
    {"id": "现有策略id", "enabled": true 或 false, "params": {} , "description": "可选的新说明"}
  ],
  "strategies_remove": ["要从现有策略中删除的策略id"],
  "actions_now": ["立即执行的动作类型，最多 2 个"]
}

可用动作类型（action.type）及参数：
- watch_site：{"domain":"必填，域名，如 www.youtube.com","label":"可选显示名"} —— 把该域名加入持续实时监测列表（以后全面检测会一直监测它）
- flush_dns：{"trigger":"immediate 或 on_poison","min_interval_sec":120} —— 立即刷新系统 DNS 缓存；on_poison 表示发现新的 DNS 污染时自动刷新
- chrome_doh：{"mode":"auto 或 off","endpoint":"可选：1.1.1.1 或 8.8.8.8"} —— 覆盖 Chrome 安全 DNS 策略（auto=工具自动切换，off=强制 Chrome 用系统 DNS）
- ipv4_prefer：{"enable":true} —— 设置系统 IPv4 优先（解决 IPv6 线路不可用导致的卡顿/超时）
- restart_chrome：{} —— 重启 Chrome 让注册表策略立即生效（会由用户确认）
- advisory：{"text":"建议内容"} —— 只记录建议，不自动执行

约束：
1. 只能对“现有优化策略”里 id 存在且 locked 为 false 的策略做 strategies_update / strategies_remove；不要编造 id。
2. 优先复用现有策略，只有确实需要才新增策略；新增策略的 action.type 必须是上面列出的类型之一，参数必须合法。
3. 如果诊断显示网络本身正常、或原因是 VPN 隧道未连接等软件无法自动修复的问题，请如实说明，不要为了改策略而硬改策略；此时可将 strategies_add / strategies_update / strategies_remove 都留空。
4. actions_now 只能从 flush_dns、ipv4_prefer、restart_chrome、advisory 中选，最多 2 个；不确定就留空。
5. 所有字符串使用中文（域名、id、参数值除外）。"""


def build_analysis_messages(context: dict) -> list[dict]:
    user_text = json.dumps(context, ensure_ascii=False, indent=1)
    if len(user_text) > 14000:
        user_text = user_text[:14000] + '\n…（已截断）'
    return [
        {'role': 'system', 'content': SYSTEM_PROMPT},
        {'role': 'user', 'content': user_text},
    ]


class DeepSeekClient:
    """一次性 DeepSeek 客户端：请求结束连接即关闭，不保留任何会话（用完即关）。"""

    def __init__(self, config: DeepSeekConfig):
        self.config = config
        self._lock = threading.Lock()
        self._closed = False
        self._requests = 0

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        """结束本次 DeepSeek 会话（连接已在请求结束时关闭，这里只做状态标记）。"""
        with self._lock:
            self._closed = True

    def _chat(self, messages: list[dict], *, json_mode: bool = True, max_tokens: int = 1800, temperature: float = 0.2) -> str:
        if self._closed:
            raise DeepSeekError('DeepSeek 会话已关闭，请重新点击「发送」')
        if not self.config.is_configured():
            raise DeepSeekError('未配置 DeepSeek API Key，请先在「DeepSeek 设置」中填写')
        endpoint = chat_endpoint(self.config.base_url)
        payload = {
            'model': self.config.model or DEFAULT_MODEL,
            'messages': messages,
            'stream': False,
            'temperature': temperature,
            'max_tokens': max_tokens,
        }
        if json_mode:
            payload['response_format'] = {'type': 'json_object'}
        body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        req = urllib.request.Request(
            endpoint,
            data=body,
            method='POST',
            headers={
                'Content-Type': 'application/json',
                'Authorization': f'Bearer {self.config.api_key.strip()}',
                'Connection': 'close',
                'Accept': 'application/json',
                'User-Agent': 'WinNetTune-DeepSeek/1.0',
            },
        )
        timeout = float(self.config.timeout or DEFAULT_TIMEOUT)
        raw = b''
        errors = {401: 'API Key 无效或未授权（401）', 402: 'DeepSeek 账户余额不足（402）', 400: '请求参数有误（400）', 404: 'API 地址不正确（404）', 429: '请求过于频繁（429），请稍后再试', 500: 'DeepSeek 服务内部错误（500）', 503: 'DeepSeek 服务繁忙（503）'}
        try:
            # 使用 with 保证响应流在请求结束时关闭；同时 header 指定 Connection: close，不保留长连接。
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            detail = ''
            try:
                detail = exc.read().decode('utf-8', errors='replace')[:500]
            except Exception:
                pass
            msg = errors.get(exc.code, f'HTTP {exc.code} 请求失败')
            if detail:
                msg += f'：{_brief_error_body(detail)}'
            raise DeepSeekError(msg) from exc
        except (socket.timeout, TimeoutError) as exc:
            raise DeepSeekError(f'DeepSeek 请求超时（{int(timeout)} 秒）') from exc
        except urllib.error.URLError as exc:
            reason = getattr(exc, 'reason', exc)
            if isinstance(reason, (socket.timeout, TimeoutError)):
                raise DeepSeekError(f'DeepSeek 请求超时（{int(timeout)} 秒）') from exc
            raise DeepSeekError(f'无法连接 DeepSeek（{reason}），请检查网络与 API 地址') from exc
        except Exception as exc:
            raise DeepSeekError(f'调用 DeepSeek 失败：{type(exc).__name__}: {exc}') from exc
        finally:
            with self._lock:
                self._requests += 1
        try:
            data = json.loads(raw.decode('utf-8', errors='replace'))
        except Exception as exc:
            raise DeepSeekError('DeepSeek 返回内容不是合法 JSON') from exc
        if isinstance(data, dict) and data.get('error'):
            err = data['error']
            raise DeepSeekError(f"DeepSeek 返回错误：{err.get('message', err) if isinstance(err, dict) else err}")
        try:
            content = data['choices'][0]['message']['content']
        except Exception as exc:
            raise DeepSeekError('DeepSeek 返回格式异常（缺少 choices）') from exc
        return str(content or '')

    def test(self) -> tuple[bool, str]:
        """测试 API Key / 模型 / 地址是否可用；测试完连接即关闭。"""
        try:
            content = self._chat(
                [{'role': 'user', 'content': '请只回复两个字符：OK'}],
                json_mode=False,
                max_tokens=8,
                temperature=0,
            )
        except DeepSeekError as exc:
            return False, str(exc)
        return True, f"连接成功（模型 {self.config.model}，回复：{content.strip()[:30] or '空'}）；测试连接已自动关闭"

    def analyze(self, context: dict) -> dict:
        """调用 DeepSeek 分析打不开的网址；返回规范化结果后连接已关闭（调用方再 close()）。"""
        content = self._chat(build_analysis_messages(context), json_mode=True, max_tokens=1800, temperature=0.2)
        try:
            data = parse_json_object(content)
        except DeepSeekError:
            data = {}
            return normalize_analysis(data, fallback_text=content)
        return normalize_analysis(data, fallback_text=content)


if __name__ == '__main__':
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        cfg = DeepSeekConfig(td)
        print('configured:', cfg.is_configured(), cfg.masked_key(), cfg.model, cfg.base_url)
        cfg.api_key = 'demo-key-for-local-self-test'
        cfg.save()
        cfg2 = DeepSeekConfig(td)
        print('reloaded:', cfg2.is_configured(), cfg2.masked_key())
        print('endpoint:', chat_endpoint(cfg2.base_url), chat_endpoint('https://api.deepseek.com/v1'))
        sample = '```json\n{"problem":"DNS 污染","cause":"系统 DNS 返回伪造地址","strategies_add":[{"name":"监测站点","action":{"type":"watch_site","params":{"domain":"www.youtube.com"}}}],"actions_now":["flush_dns","bad"],"confidence":0.9}\n```'
        analysis = normalize_analysis(parse_json_object(sample), sample)
        print('analysis:', json.dumps(analysis, ensure_ascii=False)[:400])
