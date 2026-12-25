"""Read-only Loki HTTP client. Only GET endpoints of /loki/api/v1."""
import logging
from typing import Any, Dict, List, Optional

import requests

logger = logging.getLogger(__name__)


class LokiClient:
    def __init__(self, url: str, timeout: int = 60, tenant: str = ''):
        self.url = url.rstrip('/')
        self.timeout = timeout
        # A tenant header is sent only if one is configured (Loki with auth_enabled: true).
        self.headers = {'X-Scope-OrgID': tenant} if tenant else {}
        self.session = requests.Session()

    def _get(self, path: str, **params) -> Dict[str, Any]:
        response = self.session.get(f'{self.url}/loki/api/v1{path}', headers=self.headers,
                                    params={k: v for k, v in params.items() if v not in (None, '')},
                                    timeout=self.timeout)
        if response.status_code >= 400:
            # Loki explains a bad query in the body; pass it back, it holds no secrets.
            raise RuntimeError(f'Loki HTTP {response.status_code}: {response.text.strip()[:500]}')
        body = response.json()
        if body.get('status') not in (None, 'success'):
            raise RuntimeError(f'Loki error: {str(body)[:500]}')
        return body

    def query_range(self, query: str, start_ns: str, end_ns: str, limit: Optional[int] = None,
                    direction: str = 'backward', step: str = '') -> Dict[str, Any]:
        return self._get('/query_range', query=query, start=start_ns, end=end_ns, limit=limit,
                         direction=direction, step=step)['data']

    def labels(self, start_ns: str, end_ns: str) -> List[str]:
        return self._get('/labels', start=start_ns, end=end_ns).get('data') or []

    def label_values(self, label: str, start_ns: str, end_ns: str, query: str = '') -> List[str]:
        return self._get(f'/label/{label}/values', start=start_ns, end=end_ns,
                         query=query).get('data') or []
