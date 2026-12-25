"""UniFi OS Integrations API v1 client (read-only, X-API-KEY auth).

GET only: there is no method here that sends a body or a non-GET verb.
"""
import logging
from typing import Any, Dict, Optional
import requests
import urllib3

logger = logging.getLogger(__name__)


class UnifiHTTPError(Exception):
    """A non-2xx answer from the controller; `status` is the HTTP status code.

    Timeouts and connection errors are not this class: they stay requests
    exceptions, so callers can tell "the controller has no such endpoint" (404)
    apart from "the controller did not answer".
    """

    def __init__(self, message: str, status: int):
        super().__init__(message)
        self.status = status


class UnifiClient:
    def __init__(self, base_url: str, api_key: str, verify_tls: bool = True, timeout: int = 30):
        self.base = base_url.rstrip("/") + "/proxy/network/integration/v1"
        # Some read-only data (e.g. port forwards) is absent from Integrations
        # v1 and only exists on the legacy API, which the same API key can read.
        self.legacy_base = base_url.rstrip("/") + "/proxy/network/api"
        # Zone-based firewall policies, zones and content filtering exist only on
        # the v2 surface (/proxy/network/v2/api/site/<name>/...), same key.
        self.v2_base = base_url.rstrip("/") + "/proxy/network/v2/api"
        self.timeout = timeout
        self.verify = verify_tls
        if not verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self.s = requests.Session()
        self.s.headers.update({"X-API-KEY": api_key,
                                "Accept": "application/json"})

    def get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Any:
        r = self.s.get(f"{self.base}{path}", params=params or {},
                        timeout=self.timeout, verify=self.verify)
        if not r.ok:
            raise UnifiHTTPError(f"UniFi GET {path} -> {r.status_code}: {r.text[:300]}", r.status_code)
        return r.json() if r.text else None

    def get_all(self, path: str, page: int = 200, max_items: int = 5000) -> list:
        """Every item of a paged Integrations v1 list ({offset, limit, count, totalCount, data}).

        The controller caps `limit` at 200 (Network 11.1.61 answers limit=500 with 200), so a
        longer list takes several pages. Raises if the pages do not add up to totalCount, so a
        caller never reports a partial list as the whole one.
        """
        out, offset, total = [], 0, None
        while True:
            body = self.get(path, params={"limit": page, "offset": offset}) or {}
            data = body.get("data") or []
            total = body.get("totalCount", total)
            out.extend(data)
            offset += len(data)
            if not data or total is None or offset >= total or offset >= max_items:
                break
        if total is not None and len(out) != total:
            raise ValueError(f"UniFi GET {path}: read {len(out)} of totalCount {total}")
        return out

    def get_legacy(self, path: str, params: Optional[Dict[str, Any]] = None) -> Any:
        """GET against the legacy /proxy/network/api surface.

        Legacy paths key on the site NAME (e.g. 'default'), not the
        Integrations v1 site UUID.
        """
        r = self.s.get(f"{self.legacy_base}{path}", params=params or {},
                        timeout=self.timeout, verify=self.verify)
        if not r.ok:
            raise UnifiHTTPError(f"UniFi GET (legacy) {path} -> {r.status_code}: {r.text[:300]}", r.status_code)
        return r.json() if r.text else None

    def get_v2(self, path: str, params: Optional[Dict[str, Any]] = None) -> Any:
        """GET against the v2 /proxy/network/v2/api surface (site NAME, e.g. 'default')."""
        r = self.s.get(f"{self.v2_base}{path}", params=params or {},
                        timeout=self.timeout, verify=self.verify)
        if not r.ok:
            raise UnifiHTTPError(f"UniFi GET (v2) {path} -> {r.status_code}: {r.text[:300]}", r.status_code)
        return r.json() if r.text else None
