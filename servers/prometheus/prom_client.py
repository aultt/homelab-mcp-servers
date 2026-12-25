"""Prometheus + Alertmanager HTTP client."""
import logging
from typing import Any, Dict, List, Optional
import requests

logger = logging.getLogger(__name__)

# /api/v1/rules accepts type=alert|record, but the rules it RETURNS are typed
# "alerting"/"recording". Passing the response vocabulary back as the request
# parameter is a 400, so accept either spelling and normalise.
_RULE_TYPES = {"alert": "alert", "alerting": "alert",
               "record": "record", "recording": "record"}

class PromClient:
    def __init__(self, prom_url: str, am_url: str, timeout: int = 30):
        self.prom_url = prom_url.rstrip("/")
        self.am_url = am_url.rstrip("/")
        self.timeout = timeout

    def _get(self, base: str, path: str, **params) -> Dict[str, Any]:
        r = requests.get(f"{base}{path}", params={k: v for k, v in params.items()
                                                   if v is not None}, timeout=self.timeout)
        r.raise_for_status()
        return r.json()

    def query(self, promql: str, time: Optional[str] = None) -> Dict[str, Any]:
        data = self._get(self.prom_url, "/api/v1/query", query=promql, time=time)
        if data.get("status") != "success":
            raise Exception(f"Prometheus query failed: {data}")
        return data["data"]

    def query_range(self, promql: str, start: str, end: str, step: str) -> Dict[str, Any]:
        data = self._get(self.prom_url, "/api/v1/query_range",
                         query=promql, start=start, end=end, step=step)
        if data.get("status") != "success":
            raise Exception(f"Prometheus range query failed: {data}")
        return data["data"]

    def list_alerts(self, state: Optional[str] = None) -> List[Dict[str, Any]]:
        # Try Alertmanager API first (richer info), fall back to Prometheus /api/v1/alerts
        try:
            if not self.am_url:
                raise ValueError("ALERTMANAGER_URL is not set")
            r = requests.get(f"{self.am_url}/api/v2/alerts", timeout=self.timeout)
            r.raise_for_status()
            alerts = r.json()
            out = []
            for a in alerts:
                s = a.get("status", {})
                if state and state not in s.get("state", "") and not (
                        state == "firing" and s.get("state") == "active"):
                    continue
                out.append({"labels": a.get("labels", {}),
                            "annotations": a.get("annotations", {}),
                            "starts_at": a.get("startsAt"),
                            "ends_at": a.get("endsAt"),
                            "state": s.get("state"),
                            "silenced_by": s.get("silencedBy") or [],
                            "inhibited_by": s.get("inhibitedBy") or [],
                            "fingerprint": a.get("fingerprint")})
            return out
        except Exception as e:
            logger.warning(f"Alertmanager unavailable, falling back to Prometheus: {e}")
            data = self._get(self.prom_url, "/api/v1/alerts")
            alerts = data.get("data", {}).get("alerts", [])
            return ([a for a in alerts if a.get("state") == state] if state else alerts)

    def list_targets(self, state: Optional[str] = None) -> List[Dict[str, Any]]:
        data = self._get(self.prom_url, "/api/v1/targets", state="any")
        active = data.get("data", {}).get("activeTargets", [])
        out = []
        for t in active:
            if state and t.get("health") != state:
                continue
            out.append({"job": t.get("labels", {}).get("job"),
                        "instance": t.get("labels", {}).get("instance"),
                        "health": t.get("health"),
                        "last_scrape": t.get("lastScrape"),
                        "last_error": t.get("lastError"),
                        "scrape_url": t.get("scrapeUrl"),
                        "namespace": t.get("labels", {}).get("namespace")})
        return out

    def list_rules(self, rule_type: Optional[str] = None) -> List[Dict[str, Any]]:
        params = {}
        if rule_type:
            key = _RULE_TYPES.get(rule_type.strip().lower())
            if key is None:
                raise ValueError(
                    f"rule_type must be one of {sorted(_RULE_TYPES)}, got {rule_type!r}")
            params["type"] = key
        data = self._get(self.prom_url, "/api/v1/rules", **params)
        groups = data.get("data", {}).get("groups", [])
        out = []
        for g in groups:
            for r in g.get("rules", []):
                out.append({"group": g.get("name"), "file": g.get("file"),
                            "name": r.get("name"), "type": r.get("type"),
                            "query": r.get("query"),
                            "duration": r.get("duration"),
                            "labels": r.get("labels", {}),
                            "annotations": r.get("annotations", {}),
                            "health": r.get("health"),
                            "last_error": r.get("lastError"),
                            "alerts_count": len(r.get("alerts", []))})
        return out

    def metric_metadata(self, metric: Optional[str] = None) -> Dict[str, Any]:
        params = {"metric": metric} if metric else {}
        data = self._get(self.prom_url, "/api/v1/metadata", **params)
        return data.get("data", {})

    def list_silences(self) -> List[Dict[str, Any]]:
        if not self.am_url:
            raise ValueError("ALERTMANAGER_URL is not set, so silences cannot be read")
        r = requests.get(f"{self.am_url}/api/v2/silences", timeout=self.timeout)
        r.raise_for_status()
        sils = r.json()
        out = []
        for s in sils:
            if s.get("status", {}).get("state") != "active":
                continue
            out.append({"id": s.get("id"),
                        "matchers": s.get("matchers", []),
                        "starts_at": s.get("startsAt"),
                        "ends_at": s.get("endsAt"),
                        "created_by": s.get("createdBy"),
                        "comment": s.get("comment")})
        return out
