"""Read-only LiteLLM proxy client. GET only, and only the routes in READ_ROUTES."""
import logging
from typing import Any, Dict, List

import requests

from litellm_reads import READ_ROUTES, redact

logger = logging.getLogger(__name__)

MAX_PAGES = 20
PAGE_SIZE = 100


class LiteLLMClient:
    def __init__(self, url: str, api_key: str, timeout: int = 60):
        if not api_key:
            raise ValueError('no LiteLLM key configured (LITELLM_API_KEY or LITELLM_API_KEY_FILE)')
        self.url = url.rstrip('/')
        self.timeout = timeout
        self.session = requests.Session()
        # Never logged, never returned. Only the Authorization header carries it.
        self.session.headers['Authorization'] = f'Bearer {api_key}'

    def _get(self, path: str, **params) -> Any:
        if path not in READ_ROUTES:
            raise ValueError(f'{path} is not a read route this server calls')
        response = self.session.get(f'{self.url}{path}', timeout=self.timeout,
                                    params={k: v for k, v in params.items() if v not in (None, '')})
        if response.status_code >= 400:
            raise RuntimeError(f'LiteLLM HTTP {response.status_code} on {path}: '
                               f'{redact(response.text.strip())[:500]}')
        return response.json()

    def own_key_info(self) -> Dict[str, Any]:
        """GET /key/info with no key: LiteLLM answers for the calling key."""
        return (self._get('/key/info') or {}).get('info') or {}

    def list_keys(self, alias: str = '', size: int = 100) -> Dict[str, Any]:
        # Exact alias match (substring_matching stays off). Sorted by the caller.
        return self._get('/key/list', key_alias=alias or None, return_full_object='true',
                         size=size, page=1)

    def daily_activity(self, start_date: str, end_date: str) -> Dict[str, Any]:
        """All pages of /user/daily/activity (every user: the key's role is an admin
        viewer), at most MAX_PAGES. Returns {results, pages, complete}."""
        results: List[Any] = []
        page = 1
        while True:
            body = self._get('/user/daily/activity', start_date=start_date, end_date=end_date,
                             page=page, page_size=PAGE_SIZE,
                             include_current_utc_day='true') or {}
            results.extend(body.get('results') or [])
            meta = body.get('metadata') or {}
            more = bool(meta.get('has_more')) or page < int(meta.get('total_pages') or 1)
            if not more:
                return {'results': results, 'pages': page, 'complete': True}
            if page >= MAX_PAGES:
                return {'results': results, 'pages': page, 'complete': False}
            page += 1

    def error_activity(self, start_date: str, end_date: str) -> Dict[str, Any]:
        return self._get('/gateway/errors/activity', start_date=start_date, end_date=end_date) or {}
