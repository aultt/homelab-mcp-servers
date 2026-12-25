"""Velero CRD client via kubernetes CustomObjectsApi."""
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from kubernetes import client, config

logger = logging.getLogger(__name__)

GROUP = "velero.io"
VERSION = "v1"

class VeleroClient:
    def __init__(self, namespace: str):
        try:
            config.load_incluster_config()
        except config.ConfigException:
            config.load_kube_config()
        self.namespace = namespace
        self.co = client.CustomObjectsApi()

    def _list(self, plural: str) -> List[Dict[str, Any]]:
        r = self.co.list_namespaced_custom_object(GROUP, VERSION, self.namespace, plural)
        return r.get("items", [])

    def _summarize_backup(self, b: Dict[str, Any]) -> Dict[str, Any]:
        m = b.get("metadata", {})
        s = b.get("status", {})
        spec = b.get("spec", {})
        return {"name": m.get("name"),
                "creation_timestamp": m.get("creationTimestamp"),
                "phase": s.get("phase"),
                "schedule": m.get("labels", {}).get("velero.io/schedule-name"),
                "storage_location": spec.get("storageLocation"),
                "ttl": spec.get("ttl"),
                "expiration": s.get("expiration"),
                "start_timestamp": s.get("startTimestamp"),
                "completion_timestamp": s.get("completionTimestamp"),
                "errors": s.get("errors", 0),
                "warnings": s.get("warnings", 0),
                "items_backed_up": s.get("progress", {}).get("itemsBackedUp"),
                "total_items": s.get("progress", {}).get("totalItems"),
                "failure_reason": s.get("failureReason")}

    def list_backups(self, phase: Optional[str] = None,
                      schedule: Optional[str] = None) -> List[Dict[str, Any]]:
        items = self._list("backups")
        out = [self._summarize_backup(b) for b in items]
        if phase:
            out = [b for b in out if b["phase"] == phase]
        if schedule:
            out = [b for b in out if b["schedule"] == schedule]
        return sorted(out, key=lambda b: b.get("creation_timestamp") or "", reverse=True)

    def get_backup(self, name: str) -> Dict[str, Any]:
        b = self.co.get_namespaced_custom_object(GROUP, VERSION, self.namespace, "backups", name)
        return {"metadata": b.get("metadata", {}),
                "spec": b.get("spec", {}),
                "status": b.get("status", {})}

    def list_schedules(self) -> List[Dict[str, Any]]:
        items = self._list("schedules")
        out = []
        for s in items:
            m, sp, st = s.get("metadata", {}), s.get("spec", {}), s.get("status", {})
            out.append({"name": m.get("name"),
                        "schedule": sp.get("schedule"),
                        "ttl": sp.get("template", {}).get("ttl"),
                        "paused": sp.get("paused", False),
                        "last_backup": st.get("lastBackup"),
                        "phase": st.get("phase")})
        return out

    def list_restores(self, phase: Optional[str] = None) -> List[Dict[str, Any]]:
        items = self._list("restores")
        out = []
        for r in items:
            m, sp, st = r.get("metadata", {}), r.get("spec", {}), r.get("status", {})
            out.append({"name": m.get("name"),
                        "creation_timestamp": m.get("creationTimestamp"),
                        "backup_name": sp.get("backupName"),
                        "phase": st.get("phase"),
                        "errors": st.get("errors", 0),
                        "warnings": st.get("warnings", 0),
                        "completion_timestamp": st.get("completionTimestamp"),
                        "failure_reason": st.get("failureReason")})
        if phase:
            out = [r for r in out if r["phase"] == phase]
        return sorted(out, key=lambda r: r.get("creation_timestamp") or "", reverse=True)

    def list_storage_locations(self) -> List[Dict[str, Any]]:
        items = self._list("backupstoragelocations")
        out = []
        for l in items:
            m, sp, st = l.get("metadata", {}), l.get("spec", {}), l.get("status", {})
            out.append({"name": m.get("name"),
                        "provider": sp.get("provider"),
                        "bucket": sp.get("objectStorage", {}).get("bucket"),
                        "prefix": sp.get("objectStorage", {}).get("prefix"),
                        "default": sp.get("default", False),
                        "phase": st.get("phase"),
                        "last_validation": st.get("lastValidationTime")})
        return out

    def recent_failures(self, hours: int) -> Dict[str, List[Dict[str, Any]]]:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        def _young(ts: Optional[str]) -> bool:
            if not ts: return False
            try:
                return datetime.fromisoformat(ts.replace("Z", "+00:00")) >= cutoff
            except Exception:
                return False
        backups = [b for b in self.list_backups()
                    if b.get("phase") not in ("Completed", "InProgress", "New")
                    and _young(b.get("creation_timestamp"))]
        restores = [r for r in self.list_restores()
                     if r.get("phase") not in ("Completed", "InProgress", "New")
                     and _young(r.get("creation_timestamp"))]
        return {"backups": backups, "restores": restores}
