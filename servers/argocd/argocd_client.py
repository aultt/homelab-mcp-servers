"""Read-only ArgoCD REST API client."""
import json, logging, difflib, re
from typing import Any, Dict, List
import requests
import urllib3

logger = logging.getLogger(__name__)

# Application names are DNS-1123 subdomains. Checking them keeps a crafted name
# (e.g. "x/../../settings") from reaching a different API path.
APP_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
# A git SHA, branch, tag or chart version. Sent as a query parameter, never in the path.
REVISION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+-]{0,127}$")
LIST_FILTERS = ("", "out_of_sync", "degraded", "missing", "hook_failed")
# Hook phases and per-resource results that mean a hook did not succeed.
HOOK_FAILED_PHASES = {"Failed", "Error"}
FAILED_RESULTS = {"SyncFailed"}
HOOK_ANNOTATIONS = ("argocd.argoproj.io/hook", "helm.sh/hook")
MANIFESTS_MAX_CHARS = 200000
OPERATION_MAX_RESOURCES = 200


def check_app_name(name: str) -> str:
    if not isinstance(name, str) or not APP_NAME.match(name):
        raise ValueError(f"invalid application name: {name!r}")
    return name

class ArgoClient:
    def __init__(self, base_url: str, token: str, verify_tls: bool = True, timeout: int = 30):
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self.verify = verify_tls
        self.s = requests.Session()
        self.s.headers.update({"Authorization": f"Bearer {token}",
                               "Content-Type": "application/json"})
        self.s.verify = verify_tls
        if not verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _get(self, path: str, params: Dict[str, Any] = None) -> Any:
        r = self.s.get(f"{self.base}{path}", params=params or {}, timeout=self.timeout)
        if not r.ok:
            raise Exception(f"ArgoCD GET {path} -> {r.status_code}: {r.text[:300]}")
        return r.json() if r.text else {}

    def get_app(self, name: str) -> Dict[str, Any]:
        a = self._get(f"/api/v1/applications/{check_app_name(name)}")
        status = a.get("status", {})
        sync = status.get("sync", {})
        health = status.get("health", {})
        spec = a.get("spec", {})
        src = spec.get("source", {}) or (spec.get("sources", [{}]) or [{}])[0]
        conds = [{"type": c.get("type"), "message": c.get("message")}
                 for c in (status.get("conditions") or [])]
        return {"name": a.get("metadata", {}).get("name"),
                "sync_status": sync.get("status"),
                "health_status": health.get("status"),
                "health_message": health.get("message"),
                "revision": (sync.get("revision") or "")[:8] or None,
                "operation_state": (status.get("operationState", {}) or {}).get("phase"),
                "conditions": conds,
                "destination": spec.get("destination", {}),
                "source": {"repoURL": src.get("repoURL"), "path": src.get("path"),
                           "targetRevision": src.get("targetRevision"),
                           "chart": src.get("chart")}}

    def get_app_diff(self, name: str, max_chars: int) -> Dict[str, Any]:
        data = self._get(f"/api/v1/applications/{check_app_name(name)}/managed-resources")
        out = []
        for it in data.get("items", []):
            ident = {"group": it.get("group"), "kind": it.get("kind"),
                     "namespace": it.get("namespace"), "name": it.get("name")}
            target_raw = it.get("targetState")
            # normalizedLiveState is what ArgoCD compares against targetState
            live_raw = it.get("normalizedLiveState") or it.get("liveState")
            target = _load(target_raw)
            live = _load(live_raw)
            if target and not live:
                change = "create"
            elif live and not target:
                change = "prune"
            elif _canon(target) == _canon(live):
                continue  # in sync, skip
            else:
                change = "modify"
            diff = "\n".join(difflib.unified_diff(
                _canon(live).splitlines(), _canon(target).splitlines(),
                fromfile="live", tofile="desired", lineterm=""))
            out.append({**ident, "change": change, "diff": diff})
        full = json.dumps(out)
        truncated = len(full) > max_chars
        # Truncate by dropping/trimming diffs, not by slicing JSON (which would
        # produce invalid JSON). Trim each diff proportionally if over budget.
        if truncated:
            budget = max(1000, max_chars - 500)
            per = max(200, budget // max(1, len(out)))
            for r in out:
                if len(r["diff"]) > per:
                    r["diff"] = r["diff"][:per] + "\n... (diff truncated)"
        return {"app": name, "out_of_sync_count": len(out),
                "truncated": truncated, "total_chars": len(full),
                "resources": out}

    def get_app_resource_tree(self, name: str) -> Dict[str, Any]:
        data = self._get(f"/api/v1/applications/{check_app_name(name)}/resource-tree")
        nodes = []
        for n in data.get("nodes", []):
            health = n.get("health", {}) or {}
            nodes.append({"group": n.get("group"), "kind": n.get("kind"),
                          "namespace": n.get("namespace"), "name": n.get("name"),
                          "health": health.get("status"),
                          "health_message": health.get("message"),
                          "created_at": n.get("createdAt")})
        return {"app": name, "node_count": len(nodes), "nodes": nodes}

    def get_app_sync_history(self, name: str, limit: int) -> Dict[str, Any]:
        a = self._get(f"/api/v1/applications/{check_app_name(name)}")
        history = (a.get("status", {}) or {}).get("history", []) or []
        rows = []
        for h in history[-limit:][::-1]:
            # Multi-source apps store revisions/sources as lists;
            # single-source apps use revision/source. Normalize to lists.
            revs = h.get("revisions") or ([h["revision"]] if h.get("revision") else [])
            srcs = h.get("sources") or ([h["source"]] if h.get("source") else [])
            rows.append({"id": h.get("id"),
                         "revisions": [(r or "")[:8] for r in revs] or None,
                         "deployed_at": h.get("deployedAt"),
                         "deploy_started_at": h.get("deployStartedAt"),
                         "sources": [{"repoURL": (s or {}).get("repoURL"),
                                      "path": (s or {}).get("path"),
                                      "targetRevision": (s or {}).get("targetRevision"),
                                      "chart": (s or {}).get("chart")} for s in srcs] or None})
        return {"app": name, "count": len(rows), "total_available": len(history),
                "truncated": len(history) > len(rows), "history": rows}

    # -- filtered list, rendered manifests, operation and hook state --

    def list_apps(self, filter: str = "") -> Dict[str, Any]:
        if filter not in LIST_FILTERS:
            raise ValueError(f"filter must be one of {', '.join(repr(f) for f in LIST_FILTERS)}")
        data = self._get("/api/v1/applications")
        items = data.get("items") or []
        rows = []
        for a in items:
            row = _app_summary(a)
            if filter and not _matches(row, filter):
                continue
            rows.append(row)
        rows.sort(key=lambda r: r["name"] or "")
        return {"filter": filter or "all", "count": len(rows), "total_apps": len(items),
                "apps": rows}

    def get_app_manifests(self, name: str, revision: str = "", kind: str = "",
                          resource_name: str = "", max_chars: int = 50000) -> Dict[str, Any]:
        check_app_name(name)
        max_chars = max(1000, min(int(max_chars), MANIFESTS_MAX_CHARS))
        params = {}
        if revision:
            if not REVISION.match(revision):
                raise ValueError(f"invalid revision: {revision!r}")
            params["revision"] = revision
        data = self._get(f"/api/v1/applications/{name}/manifests", params)
        objects = []
        for raw in data.get("manifests") or []:
            obj = _load(raw)
            if not isinstance(obj, dict):
                continue
            meta = obj.get("metadata") or {}
            if kind and (obj.get("kind") or "").lower() != kind.lower():
                continue
            if resource_name and meta.get("name") != resource_name:
                continue
            objects.append(_redact_secret(obj))
        index, bodies, used, omitted = [], [], 0, 0
        for obj in objects:
            meta = obj.get("metadata") or {}
            anns = meta.get("annotations") or {}
            hook = {k: anns[k] for k in HOOK_ANNOTATIONS if k in anns}
            ident = {"apiVersion": obj.get("apiVersion"), "kind": obj.get("kind"),
                     "namespace": meta.get("namespace"), "name": meta.get("name")}
            if hook:
                ident["hook"] = hook
            index.append(ident)
            body = json.dumps(obj, sort_keys=True)
            # Whole manifests only, so every returned body is valid JSON.
            if used + len(body) <= max_chars:
                bodies.append(obj)
                used += len(body)
            else:
                omitted += 1
        return {"app": name,
                "revision": data.get("revision") or None,
                "revisions": data.get("revisions") or None,
                "source_type": data.get("sourceType") or None,
                "count": len(index), "returned": len(bodies), "omitted": omitted,
                "truncated": omitted > 0, "index": index, "manifests": bodies}

    def get_operation_state(self, name: str) -> Dict[str, Any]:
        a = self._get(f"/api/v1/applications/{check_app_name(name)}")
        status = a.get("status") or {}
        op = status.get("operationState") or {}
        result = (op.get("syncResult") or {})
        hooks, failed, resources = [], [], result.get("resources") or []
        for r in resources:
            row = {"group": r.get("group") or None, "kind": r.get("kind"),
                   "namespace": r.get("namespace") or None, "name": r.get("name"),
                   "status": r.get("status"), "message": _clip(r.get("message")),
                   "sync_phase": r.get("syncPhase")}
            if r.get("hookType"):
                row["hook_type"] = r.get("hookType")
                row["hook_phase"] = r.get("hookPhase")
                hooks.append(row)
            elif r.get("status") in FAILED_RESULTS:
                failed.append(row)
        sync_op = ((op.get("operation") or {}).get("sync") or {})
        pending = a.get("operation") or None
        return {"app": name,
                "phase": op.get("phase") or None,
                "message": _clip(op.get("message")),
                "started_at": op.get("startedAt"),
                "finished_at": op.get("finishedAt"),
                "retry_count": op.get("retryCount") or 0,
                "initiated_by": _initiator(op.get("operation") or {}),
                "sync_revision": (sync_op.get("revision") or "")[:8] or None,
                "sync_revisions": [(r or "")[:8] for r in sync_op.get("revisions") or []] or None,
                "result_revision": (result.get("revision") or "")[:8] or None,
                "operation_pending": pending is not None,
                "pending_initiated_by": _initiator(pending or {}) if pending else None,
                "resource_count": len(resources),
                "hooks": hooks[:OPERATION_MAX_RESOURCES],
                "failed_resources": failed[:OPERATION_MAX_RESOURCES],
                "truncated": len(hooks) > OPERATION_MAX_RESOURCES
                or len(failed) > OPERATION_MAX_RESOURCES}


def _app_summary(a: Dict[str, Any]) -> Dict[str, Any]:
    status = a.get("status") or {}
    op = status.get("operationState") or {}
    failed_hooks = [
        {"kind": r.get("kind"), "name": r.get("name"), "hook_type": r.get("hookType"),
         "hook_phase": r.get("hookPhase"), "message": _clip(r.get("message"), 200)}
        for r in ((op.get("syncResult") or {}).get("resources") or [])
        if r.get("hookType") and (r.get("hookPhase") in HOOK_FAILED_PHASES
                                  or r.get("status") in FAILED_RESULTS)]
    return {"name": (a.get("metadata") or {}).get("name"),
            "sync_status": (status.get("sync") or {}).get("status"),
            "health_status": (status.get("health") or {}).get("status"),
            "operation_phase": op.get("phase") or None,
            "operation_message": _clip(op.get("message"), 300),
            "failed_hooks": failed_hooks,
            "conditions": [c.get("type") for c in status.get("conditions") or []]}


def _matches(row: Dict[str, Any], filter: str) -> bool:
    if filter == "out_of_sync":
        return row["sync_status"] == "OutOfSync"
    if filter == "degraded":
        return row["health_status"] == "Degraded"
    if filter == "missing":
        return row["health_status"] == "Missing"
    if filter == "hook_failed":
        return bool(row["failed_hooks"])
    return True


def _initiator(op: Dict[str, Any]):
    by = op.get("initiatedBy") or {}
    if by.get("automated"):
        return "automated"
    return by.get("username") or None


def _clip(text, limit: int = 1000):
    if not text:
        return None
    text = str(text)
    return text if len(text) <= limit else text[:limit] + "... (truncated)"


def _redact_secret(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Never return Secret values, even if ArgoCD would. Keys stay, values do not."""
    if obj.get("kind") != "Secret" or (obj.get("apiVersion") or "v1") != "v1":
        return obj
    obj = dict(obj)
    for field in ("data", "stringData"):
        if isinstance(obj.get(field), dict):
            obj[field] = {k: "<redacted>" for k in obj[field]}
    meta = obj.get("metadata")
    if isinstance(meta, dict) and isinstance(meta.get("annotations"), dict):
        anns = dict(meta["annotations"])
        if "kubectl.kubernetes.io/last-applied-configuration" in anns:
            anns["kubectl.kubernetes.io/last-applied-configuration"] = "<redacted>"
        obj["metadata"] = {**meta, "annotations": anns}
    return obj


def _load(raw):
    if not raw:
        return None
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return None

def _canon(obj) -> str:
    """Stable, diff-friendly rendering with noisy metadata stripped."""
    if obj is None:
        return ""
    if isinstance(obj, dict):
        meta = obj.get("metadata")
        if isinstance(meta, dict):
            meta = dict(meta)
            meta.pop("managedFields", None)
            meta.pop("resourceVersion", None)
            meta.pop("generation", None)
            meta.pop("creationTimestamp", None)
            meta.pop("uid", None)
            anns = meta.get("annotations")
            if isinstance(anns, dict):
                anns = dict(anns)
                anns.pop("kubectl.kubernetes.io/last-applied-configuration", None)
                meta["annotations"] = anns
            obj = {**obj, "metadata": meta}
        obj = {k: v for k, v in obj.items() if k != "status"}
    return json.dumps(obj, indent=2, sort_keys=True)
