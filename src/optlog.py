"""网络优化日志（网络优化日志.md）读写模块。

按时间戳记录上网遇到的各种问题、原因分析与解决策略；
条目同时保存为结构化 JSON（供软件/DeepSeek 读取），Markdown 文件始终完整重渲染。
"""
from __future__ import annotations
import json
import os
import threading
from datetime import datetime
from pathlib import Path

from netwatch_core import fmt_dt, md_cell, now_ts

OPTLOG_FILENAME = '网络优化日志.md'
OPTLOG_DATA_FILENAME = '网络优化日志.json'
OPTLOG_LIMIT = 2000


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + '.tmp')
    tmp.write_text(text, encoding='utf-8')
    os.replace(tmp, path)


def fmt_stamp(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')


class OptimizationLog:
    """网络优化日志：问题 + 原因 + 解决策略（带时间戳）。"""

    def __init__(self, log_dir: Path | str):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.log_dir / OPTLOG_FILENAME
        self.data_path = self.log_dir / OPTLOG_DATA_FILENAME
        self._lock = threading.RLock()
        self._entries: list[dict] = []
        self._seq = 0
        self._load()
        if not self.path.exists():
            try:
                with self._lock:
                    self._write_file_locked()
            except Exception:
                pass

    def _load(self) -> None:
        with self._lock:
            self._entries = []
            self._seq = 0
            try:
                if self.data_path.exists():
                    data = json.loads(self.data_path.read_text(encoding='utf-8'))
                    entries = data.get('entries') if isinstance(data, dict) else None
                    if isinstance(entries, list):
                        for raw in entries:
                            if isinstance(raw, dict):
                                entry = dict(raw)
                                try:
                                    entry['id'] = int(entry.get('id') or 0)
                                except Exception:
                                    entry['id'] = 0
                                self._entries.append(entry)
                                self._seq = max(self._seq, entry['id'])
            except Exception:
                self._entries = []
                self._seq = 0

    def _save_json_locked(self) -> None:
        payload = {'version': 1, 'updated': fmt_dt(), 'entries': self._entries}
        _atomic_write(self.data_path, json.dumps(payload, ensure_ascii=False, indent=2))

    def _write_file_locked(self) -> None:
        _atomic_write(self.path, self.render())

    def add(
        self,
        *,
        problem: str,
        cause: str = '',
        strategy: str = '',
        source: str = '手动',
        url: str = '',
        host: str = '',
        local_diag: str = '',
        changes: str = '',
        status: str = '已记录',
        result: str = '',
    ) -> dict:
        """追加一条问题/策略记录（带时间戳）并立即落盘。"""
        with self._lock:
            ts = now_ts()
            self._seq += 1
            entry = {
                'id': self._seq,
                'ts': ts,
                'time': fmt_stamp(ts),
                'source': str(source or '手动'),
                'url': str(url or ''),
                'host': str(host or ''),
                'problem': str(problem or ''),
                'local_diag': str(local_diag or ''),
                'cause': str(cause or ''),
                'strategy': str(strategy or ''),
                'changes': str(changes or ''),
                'status': str(status or ''),
                'result': str(result or ''),
            }
            self._entries.append(entry)
            if len(self._entries) > OPTLOG_LIMIT:
                del self._entries[:len(self._entries) - OPTLOG_LIMIT]
            self._save_json_locked()
            self._write_file_locked()
            return dict(entry)

    def entries(self, limit: int | None = None) -> list[dict]:
        with self._lock:
            items = [dict(e) for e in self._entries]
        if limit is not None and limit > 0:
            items = items[-limit:]
        return items

    def count(self) -> int:
        with self._lock:
            return len(self._entries)

    def recent_text(self, limit: int = 8) -> str:
        """最近的记录摘要，供 DeepSeek 分析时作为历史上下文。"""
        items = self.entries(limit)
        if not items:
            return '（暂无历史记录）'
        lines = []
        for e in reversed(items):
            url_txt = f"｜网址：{e['url']}" if e.get('url') else ''
            lines.append(
                f"[#{e.get('id')} {e.get('time', '')}｜{e.get('source', '')}{url_txt}] "
                f"问题：{md_cell(e.get('problem', ''), 120)}；原因：{md_cell(e.get('cause', ''), 120)}；"
                f"策略：{md_cell(e.get('strategy', ''), 120)}；结果：{md_cell(e.get('status', ''), 40)}"
            )
        return '\n'.join(lines)

    def render(self) -> str:
        with self._lock:
            entries = list(self._entries)
        out = []
        out.append('# 网络优化日志')
        out.append('')
        out.append('> 本文件记录上网遇到的各种问题、原因分析与解决策略（均带时间戳），由「网络动态优化工具」自动维护。')
        out.append('> 软件与 DeepSeek 分析模块会随时读取本文件作为分析依据；DeepSeek 仅在你点击「发送」分析打不开网址时调用，完成后自动断开连接。')
        out.append('')
        total = len(entries)
        last = entries[-1].get('time', '—') if entries else '—'
        out.append(f'> 记录总数：{total} 条 ｜ 最近更新：{last}')
        out.append('')
        out.append('## 一、记录索引（最新在上）')
        out.append('')
        if not entries:
            out.append('> 暂无记录。遇到打不开的网址时，请在主界面点击「输入打不开网址」，粘贴网址后点击「发送」。')
        else:
            out.append('| 编号 | 时间 | 来源 | 问题 / 网址 | 处理结果 |')
            out.append('|---|---|---|---|---|')
            for e in reversed(entries):
                prob = e.get('problem', '')
                if e.get('url'):
                    prob = f"{prob}（{e['url']}）" if e['url'] not in prob else prob
                out.append(
                    f"| #{e.get('id', '')} | {e.get('time', '')} | {md_cell(e.get('source', ''), 40)} | "
                    f"{md_cell(prob, 140)} | {md_cell(e.get('status', ''), 60)} |"
                )
        out.append('')
        out.append('## 二、问题与解决策略详情（最新在上）')
        out.append('')
        if not entries:
            out.append('> 暂无记录。')
        for e in reversed(entries):
            title = e.get('problem', '') or '未命名问题'
            if e.get('url') and e['url'] not in title:
                title = f"{title}（{e['url']}）"
            out.append(f"### [#{e.get('id', '')}] {e.get('time', '')} ｜ {md_cell(title, 160)}")
            out.append('')
            out.append(f"- **时间**：{e.get('time', '')}")
            out.append(f"- **来源**：{e.get('source', '')}")
            if e.get('url'):
                out.append(f"- **网址**：{e['url']}")
            if e.get('host'):
                out.append(f"- **域名**：{e['host']}")
            out.append(f"- **问题现象**：{md_cell(e.get('problem', ''), 600)}")
            if e.get('local_diag'):
                out.append(f"- **本地诊断**：{md_cell(e.get('local_diag', ''), 1200)}")
            out.append(f"- **原因分析**：{md_cell(e.get('cause', ''), 1200)}")
            out.append(f"- **解决策略**：{md_cell(e.get('strategy', ''), 1200)}")
            if e.get('changes'):
                out.append(f"- **策略变更与执行**：{md_cell(e.get('changes', ''), 1200)}")
            out.append(f"- **处理结果**：{md_cell(e.get('status', ''), 200)}")
            out.append('')
        out.append('---')
        out.append('')
        out.append('> 说明：本日志仅记录网络故障现象、诊断结论与优化策略，不包含任何网页内容或账号数据。')
        out.append('')
        return '\n'.join(out)


if __name__ == '__main__':
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        log = OptimizationLog(td)
        e1 = log.add(problem='打不开 https://www.youtube.com', cause='系统 DNS 返回 2001::1（异常）', strategy='启用 Chrome 安全 DNS 并刷新 DNS 缓存', source='自测', url='https://www.youtube.com', host='www.youtube.com', changes='新增策略「watch_site」', status='已处理')
        e2 = log.add(problem='检测到新的 DNS 污染', cause='系统 DNS 污染', strategy='自动刷新系统 DNS 缓存', source='动态守护（实时）', status='已自动处理')
        print('entries:', log.count(), e1['id'], e2['id'])
        print(log.path.read_text(encoding='utf-8')[:400])
        print('---recent---')
        print(log.recent_text(2))
