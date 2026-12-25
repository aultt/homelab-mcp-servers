"""Pure helpers for mcp-loki: bounds, redaction, projection. Stdlib only.

Kept free of the MCP SDK and requests so the unit tests run
on a bare Python.
"""
import json
import math
import re
from datetime import datetime, timedelta, timezone

MAX_LOG_WINDOW = timedelta(hours=24)
MAX_METRIC_WINDOW = timedelta(days=7)
MAX_LINES = 500
MAX_LINE_CHARS = 2000
MAX_SERIES = 50
MAX_POINTS = 500
MIN_STEP = timedelta(minutes=1)

_DURATION = re.compile(r'^\s*(\d+)\s*([smhdw])\s*$')
_UNITS = {'s': 'seconds', 'm': 'minutes', 'h': 'hours', 'd': 'days', 'w': 'weeks'}


class BoundsError(ValueError):
    """A request outside the server's fixed limits. The message is safe to return."""


def parse_duration(text):
    match = _DURATION.match(text or '')
    if not match:
        raise BoundsError(f'duration must look like 15m, 2h or 7d, got {text!r}')
    amount, unit = int(match.group(1)), match.group(2)
    if amount <= 0:
        raise BoundsError('duration must be positive')
    return timedelta(**{_UNITS[unit]: amount})


def parse_time(text):
    """RFC3339 or unix seconds -> aware datetime."""
    text = (text or '').strip()
    if re.fullmatch(r'\d+(\.\d+)?', text):
        return datetime.fromtimestamp(float(text), tz=timezone.utc)
    try:
        value = datetime.fromisoformat(text.replace('Z', '+00:00'))
    except ValueError:
        raise BoundsError(f'time must be RFC3339 or unix seconds, got {text!r}') from None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def window(since='1h', start='', end='', maximum=MAX_LOG_WINDOW, now=None):
    """(start, end) as aware datetimes. `start`/`end` win over `since`."""
    now = now or datetime.now(timezone.utc)
    end_at = parse_time(end) if end else now
    start_at = parse_time(start) if start else end_at - parse_duration(since)
    if start_at >= end_at:
        raise BoundsError('start must be before end')
    if end_at - start_at > maximum:
        raise BoundsError(f'window {end_at - start_at} exceeds the {maximum} limit; narrow it')
    return start_at, end_at


def to_ns(moment):
    return str(int(moment.timestamp() * 1_000_000_000))


def bounded_limit(limit, maximum=MAX_LINES):
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        raise BoundsError('limit must be an integer') from None
    if not 1 <= limit <= maximum:
        raise BoundsError(f'limit must be between 1 and {maximum}')
    return limit


def metric_step(step, start_at, end_at):
    """A step of at least MIN_STEP that yields at most MAX_POINTS points."""
    requested = parse_duration(step) if step else MIN_STEP
    needed = (end_at - start_at) / MAX_POINTS
    chosen = max(requested, MIN_STEP, needed)
    return f'{max(1, math.ceil(chosen.total_seconds()))}s'


_SELECTOR = re.compile(r'\{\s*[A-Za-z_][A-Za-z0-9_]*\s*(=|!=|=~|!~)\s*"')


def require_selector(logql):
    """Loki rejects an empty selector; also refuse `{}` and selectors with only negative matchers."""
    if not logql or '{' not in logql:
        raise BoundsError('LogQL needs a stream selector such as {namespace="vault"}')
    if not re.search(r'[A-Za-z_][A-Za-z0-9_]*\s*(=|=~)\s*"[^"]+"', logql) or not _SELECTOR.search(logql):
        raise BoundsError('the stream selector needs at least one positive label matcher with a '
                          'value, e.g. {namespace="web"}')
    return logql.strip()


def is_metric_query(logql):
    return bool(re.match(r'\s*(sum|avg|min|max|count|topk|bottomk|stddev|stdvar|quantile_over_time|'
                         r'rate|count_over_time|bytes_rate|bytes_over_time|absent_over_time|'
                         r'sum_over_time|avg_over_time|max_over_time|min_over_time|first_over_time|'
                         r'last_over_time|sort|sort_desc|label_replace|vector)\b', logql))


# Best-effort secret redaction. Logs are not supposed to carry secrets; these
# patterns catch the usual leaks before a line leaves the server.
_REDACTIONS = (
    (re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)', re.S),
     '[REDACTED PRIVATE KEY]'),
    (re.compile(r'(?i)(authorization["\']?\s*[:=]\s*["\']?(?:bearer|basic|token)\s+)[A-Za-z0-9._~+/=-]+'),
     r'\1[REDACTED]'),
    (re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b'), '[REDACTED JWT]'),
    (re.compile(r'\b(AKIA|ASIA)[0-9A-Z]{16}\b'), '[REDACTED AWS KEY]'),
    (re.compile(r'\b(hvs|hvb|hvr)\.[A-Za-z0-9_-]{20,}'), '[REDACTED VAULT TOKEN]'),
    (re.compile(r'\b(gh[pousr]_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9_-]{20,})'), '[REDACTED TOKEN]'),
    (re.compile(r'(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|'
                r'secret[_-]?id|private[_-]?key)["\']?\s*[:=]\s*["\']?)(?!\[REDACTED)[^\s"\',&;}]{4,}'),
     r'\1[REDACTED]'),
    (re.compile(r'(?i)(://[^/\s:@]+:)[^@\s/]+@'), r'\1[REDACTED]@'),
)


def redact(line):
    for pattern, replacement in _REDACTIONS:
        line = pattern.sub(replacement, line)
    return line


def clip(line, maximum=MAX_LINE_CHARS):
    return line if len(line) <= maximum else line[:maximum] + f'… [+{len(line) - maximum} chars]'


def flatten_streams(result, limit):
    """Loki `streams` result -> newest-first rows of {time, labels, line}, redacted and clipped."""
    rows = []
    for stream in result or []:
        labels = {k: v for k, v in (stream.get('stream') or {}).items()
                  if k in ('namespace', 'pod', 'container', 'app', 'node')}
        for timestamp, line in stream.get('values') or []:
            rows.append((int(timestamp), labels, line))
    rows.sort(key=lambda row: row[0], reverse=True)
    return [{'time': datetime.fromtimestamp(ns / 1e9, tz=timezone.utc).isoformat(timespec='milliseconds'),
             'labels': labels, 'line': clip(redact(line))} for ns, labels, line in rows[:limit]]


_NORMALIZE = (
    (re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?'), '<time>'),
    (re.compile(r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b', re.I), '<uuid>'),
    (re.compile(r'\b[0-9a-f]{12,}\b', re.I), '<hex>'),
    (re.compile(r'\b\d+(\.\d+)*\b'), '<n>'),
    (re.compile(r'\s+'), ' '),
)


def normalize(line):
    """Collapse the variable parts of a log line so repeats group together."""
    line = redact(line)
    for pattern, replacement in _NORMALIZE:
        line = pattern.sub(replacement, line)
    return line.strip()[:300]


def summarize_errors(rows, top=20):
    """rows: [{labels, line}] -> top pods and top normalized messages with one example each."""
    by_pod, by_message = {}, {}
    for row in rows:
        pod = row['labels'].get('pod', '?')
        by_pod[pod] = by_pod.get(pod, 0) + 1
        key = normalize(row['line'])
        entry = by_message.setdefault(key, {'count': 0, 'example': row['line'], 'pods': set()})
        entry['count'] += 1
        entry['pods'].add(pod)
    messages = sorted(by_message.items(), key=lambda item: item[1]['count'], reverse=True)[:top]
    return {
        'lines_scanned': len(rows),
        'top_pods': [{'pod': pod, 'count': count}
                     for pod, count in sorted(by_pod.items(), key=lambda item: item[1], reverse=True)[:top]],
        'top_messages': [{'pattern': key, 'count': entry['count'], 'pods': sorted(entry['pods'])[:5],
                          'example': clip(entry['example'], 500)} for key, entry in messages],
    }


def project_vault_audit(line):
    """One Vault audit JSON line -> metadata only (never request or response data)."""
    try:
        start = line.index('{')
        record = json.loads(line[start:])
    except (ValueError, json.JSONDecodeError):
        return None
    if record.get('type') not in ('request', 'response'):
        return None
    auth = record.get('auth') or {}
    request = record.get('request') or {}
    return {
        'time': record.get('time'),
        'type': record.get('type'),
        'operation': request.get('operation'),
        'path': request.get('path'),
        'mount_type': request.get('mount_type'),
        'display_name': auth.get('display_name'),
        'policies': auth.get('policies') or auth.get('token_policies') or [],
        'remote_address': request.get('remote_address'),
        'error': clip(redact(record.get('error') or ''), 300) or None,
    }


def escape_logql(text):
    return text.replace('\\', '\\\\').replace('"', '\\"')


def summarize_matrix(result):
    """Loki matrix/vector result -> at most MAX_SERIES series of [time, value]."""
    series = []
    for item in (result or [])[:MAX_SERIES]:
        values = item.get('values') or ([item['value']] if item.get('value') else [])
        series.append({'metric': item.get('metric') or {},
                       'values': [[datetime.fromtimestamp(float(t), tz=timezone.utc).isoformat(), v]
                                  for t, v in values]})
    return {'series': series, 'truncated': len(result or []) > MAX_SERIES}
