"""Pure helpers for mcp-litellm: bounds, the read-only key check, projections.

Stdlib only, so the unit tests run on a bare Python. Nothing here talks to the network.

Every projection copies named fields into a new dict (an allowlist). LiteLLM's
responses carry key hashes (`token`, the `api_keys` breakdown keys, `by_key[].id`)
and a masked `key_name`; none of those are ever copied out. Keys are named by alias.
"""
import re
from datetime import date, datetime, timedelta, timezone

# The only proxy routes the server calls, all GET. The key the server runs with must
# carry exactly these (or a subset) as its `allowed_routes`; see check_read_only_key.
READ_ROUTES = (
    '/key/info',
    '/key/list',
    '/user/daily/activity',
    '/gateway/errors/activity',
)

MAX_WINDOW_DAYS = 90
MAX_TOP = 50
MAX_KEYS = 100
SPEND_BY = ('key', 'model', 'day')

_WINDOW = re.compile(r'^\s*(\d+)\s*([dw])\s*$')
_ALIAS = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$')
# LiteLLM virtual keys and master keys start with sk-. Error bodies sometimes echo
# a masked or partial key back ("Received API Key = sk-...abcd"); never pass one on.
_KEY_SHAPE = re.compile(r'sk-[A-Za-z0-9_.\-]{4,}')
_BEARER = re.compile(r'(?i)(bearer\s+)\S+')


class BoundsError(ValueError):
    """A request outside the server's fixed limits. The message is safe to return."""


class ReadOnlyKeyError(RuntimeError):
    """The configured key is not limited to READ_ROUTES. The server refuses to serve."""


def window_days(text):
    """'7d' or '2w' -> whole days, 1..MAX_WINDOW_DAYS. LiteLLM aggregates per UTC day."""
    match = _WINDOW.match(text or '')
    if not match:
        raise BoundsError(f'window must look like 1d, 7d or 4w, got {text!r}')
    days = int(match.group(1)) * (7 if match.group(2) == 'w' else 1)
    if not 1 <= days <= MAX_WINDOW_DAYS:
        raise BoundsError(f'window must be between 1d and {MAX_WINDOW_DAYS}d')
    return days


def date_range(days, now=None):
    """(start_date, end_date) as YYYY-MM-DD, inclusive, ending today (UTC)."""
    today = (now or datetime.now(timezone.utc)).date()
    return (today - timedelta(days=days - 1)).isoformat(), today.isoformat()


def bounded_top(top, maximum=MAX_TOP):
    try:
        top = int(top)
    except (TypeError, ValueError):
        raise BoundsError('top must be an integer') from None
    if not 1 <= top <= maximum:
        raise BoundsError(f'top must be between 1 and {maximum}')
    return top


def check_alias(alias):
    if not _ALIAS.match(alias or ''):
        raise BoundsError('alias must be a key alias such as ci-reviewer')
    return alias


def redact(text):
    """Strip anything shaped like a LiteLLM key or a bearer credential."""
    text = _BEARER.sub(r'\1[redacted]', str(text))
    return _KEY_SHAPE.sub('sk-[redacted]', text)


def check_read_only_key(info):
    """Refuse a key that can reach any route outside READ_ROUTES.

    `info` is the `info` object of GET /key/info for the server's own key. An empty
    or missing `allowed_routes` means "every route the role allows", so it is refused
    too: the proxy_admin_viewer role alone still allows every GET in the proxy.
    Returns the sorted routes on success.
    """
    if not isinstance(info, dict):
        raise ReadOnlyKeyError('GET /key/info returned no key info')
    routes = info.get('allowed_routes')
    if not isinstance(routes, list) or not routes:
        raise ReadOnlyKeyError('the key has no allowed_routes, so it is not limited to reads; '
                               'refusing to serve')
    extra = sorted(str(r) for r in routes if r not in READ_ROUTES)
    if extra:
        raise ReadOnlyKeyError(f'the key allows routes outside the read set: {extra}; refusing to serve')
    if info.get('blocked'):
        raise ReadOnlyKeyError('the server key itself is blocked')
    return sorted(routes)


def _num(value):
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _int(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _iso(value):
    if value in (None, ''):
        return None
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return str(value)


def _parse_dt(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def project_key(row, now=None):
    """One key's status, without its hash or masked name. `state` is the first of
    blocked, expired, over_budget or ok."""
    now = now or datetime.now(timezone.utc)
    spend = round(_num(row.get('spend')), 4)
    max_budget = row.get('max_budget')
    max_budget = None if max_budget in (None, '') else round(_num(max_budget), 4)
    expires = _parse_dt(row.get('expires'))
    expired = bool(expires and expires <= now)
    over_budget = max_budget is not None and spend >= max_budget
    metadata = row.get('metadata') if isinstance(row.get('metadata'), dict) else {}
    if row.get('blocked'):
        state = 'blocked'
    elif expired:
        state = 'expired'
    elif over_budget:
        state = 'over_budget'
    else:
        state = 'ok'
    models = row.get('models') if isinstance(row.get('models'), list) else []
    return {
        'alias': row.get('key_alias'),
        'state': state,
        'blocked': bool(row.get('blocked')),
        'spend_usd': spend,
        'max_budget_usd': max_budget,
        'budget_used_pct': (round(100 * spend / max_budget, 1) if max_budget else None),
        'budget_duration': row.get('budget_duration'),
        'budget_reset_at': _iso(row.get('budget_reset_at')),
        'expires': _iso(row.get('expires')),
        'expired': expired,
        'models': [str(m) for m in models][:50] or 'all',
        'user_id': row.get('user_id'),
        'team': metadata.get('team'),
        'tier': metadata.get('tier'),
        'created_at': _iso(row.get('created_at')),
        'updated_at': _iso(row.get('updated_at')),
    }


def _metrics(raw):
    raw = raw if isinstance(raw, dict) else {}
    return {
        'spend_usd': _num(raw.get('spend')),
        'requests': _int(raw.get('api_requests')),
        'failed_requests': _int(raw.get('failed_requests')),
        'prompt_tokens': _int(raw.get('prompt_tokens')),
        'completion_tokens': _int(raw.get('completion_tokens')),
    }


def _add(total, part):
    for name, value in part.items():
        total[name] = total.get(name, 0) + value
    return total


def _rounded(row):
    return {k: (round(v, 4) if isinstance(v, float) else v) for k, v in row.items()}


def summarize_spend(results, by, top):
    """Fold /user/daily/activity `results` into rows grouped by key alias, model or day.

    by=key groups the `api_keys` breakdown by alias (the breakdown is keyed by key
    hash, which is dropped). by=model uses `model_groups` (the public model names
    callers ask for) and falls back to `models` when a day has none.
    """
    if by not in SPEND_BY:
        raise BoundsError(f'by must be one of {", ".join(SPEND_BY)}')
    totals, groups = {}, {}
    for day in results or []:
        if not isinstance(day, dict):
            continue
        _add(totals, _metrics(day.get('metrics')))
        if by == 'day':
            groups[str(day.get('date'))] = _add(groups.get(str(day.get('date')), {}),
                                                _metrics(day.get('metrics')))
            continue
        breakdown = day.get('breakdown') if isinstance(day.get('breakdown'), dict) else {}
        if by == 'key':
            entries = breakdown.get('api_keys') or {}
            for entry in entries.values():
                entry = entry if isinstance(entry, dict) else {}
                meta = entry.get('metadata') if isinstance(entry.get('metadata'), dict) else {}
                name = meta.get('key_alias') or '(no alias)'
                groups[name] = _add(groups.get(name, {}), _metrics(entry.get('metrics')))
        else:
            entries = breakdown.get('model_groups') or breakdown.get('models') or {}
            for name, entry in entries.items():
                entry = entry if isinstance(entry, dict) else {}
                groups[str(name)] = _add(groups.get(str(name), {}), _metrics(entry.get('metrics')))
    if by == 'day':
        ordered = sorted(groups.items())
    else:
        ordered = sorted(groups.items(), key=lambda item: (-item[1].get('spend_usd', 0), item[0]))
    rows = [{by: name, **_rounded(values)} for name, values in ordered[:top]]
    return {'total': _rounded(totals) if totals else _rounded(_metrics({})), 'rows': rows,
            'groups': len(groups), 'truncated': len(groups) > top}


def _entity(entry):
    """An error-activity entity row without its id (for keys, the id is the key hash)."""
    entry = entry if isinstance(entry, dict) else {}
    return {
        'label': entry.get('label'),
        'requests': _int(entry.get('api_requests')),
        'failed_requests': _int(entry.get('failed_requests')),
        'top_status_code': entry.get('top_status_code'),
        'top_status_code_requests': _int(entry.get('top_status_code_requests')),
    }


def summarize_errors(body, top):
    """Project /gateway/errors/activity. Models are labelled by their id (the model
    group); keys by alias only."""
    body = body if isinstance(body, dict) else {}
    status = [{'status_code': s.get('status_code'), 'failed_requests': _int(s.get('failed_requests'))}
              for s in body.get('by_status_code') or [] if isinstance(s, dict)]
    status.sort(key=lambda s: -s['failed_requests'])
    by_model = []
    for entry in body.get('by_model') or []:
        row = _entity(entry)
        row['model'] = (entry or {}).get('id')
        row.pop('label', None)
        by_model.append(row)
    by_key = []
    for entry in body.get('by_key') or []:
        row = _entity(entry)
        row['alias'] = row.pop('label') or '(no alias)'
        by_key.append(row)
    for rows in (by_model, by_key):
        rows.sort(key=lambda r: -r['failed_requests'])
    by_date = [{'date': d.get('date'),
                'successful_requests': _int(d.get('successful_requests')),
                'failed_requests': _int(d.get('failed_requests')),
                'client_errors_4xx': _int(d.get('client_errors')),
                'server_errors_5xx': _int(d.get('server_errors'))}
               for d in body.get('by_date') or [] if isinstance(d, dict)]
    by_date.sort(key=lambda d: d['date'] or '')
    ok, failed = _int(body.get('total_successful_requests')), _int(body.get('total_failed_requests'))
    return {
        'successful_requests': ok,
        'failed_requests': failed,
        'failure_rate_pct': round(100 * failed / (ok + failed), 2) if ok + failed else 0.0,
        'rate_limited_429': sum(s['failed_requests'] for s in status if s['status_code'] == 429),
        'by_status_code': status[:top],
        'by_model': by_model[:top],
        'by_key': by_key[:top],
        'by_date': by_date,
    }
