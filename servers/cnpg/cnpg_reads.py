"""Stdlib-only helpers for the CNPG server: name checks and projections of CNPG and
barman-cloud plugin objects. Kept free of HTTP clients so the tests run on a bare Python."""
import json
import re
from datetime import datetime, timezone

K8S_NAME = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")


class BoundsError(ValueError):
    """A request outside the server's bounds. Reported to the caller, never raised to MCP."""


def check_k8s_name(value: str, what: str) -> str:
    if not isinstance(value, str) or not K8S_NAME.match(value):
        raise BoundsError(f"{what} must be a Kubernetes name")
    return value


# --- CNPG projections ---------------------------------------------------------------

def _parse_time(value):
    """CNPG writes both RFC3339 and Go's '2026-01-31 12:00:00 +0000 UTC'."""
    if not value or not isinstance(value, str):
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%d %H:%M:%S %z %Z"):
        try:
            t = datetime.strptime(value, fmt)
            return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _days_until(value, now):
    t = _parse_time(value)
    return round((t - now).total_seconds() / 86400, 1) if t else None


def _conditions(status: dict) -> dict:
    return {c.get("type"): {"status": c.get("status"), "reason": c.get("reason"),
                            "message": (c.get("message") or "")[:300],
                            "since": c.get("lastTransitionTime")}
            for c in status.get("conditions", []) if isinstance(c, dict)}


def cluster_summary(cluster: dict, lag_seconds: dict, now: datetime) -> dict:
    """Health of one CNPG Cluster. No Secrets, no spec beyond shape."""
    meta, spec, status = cluster.get("metadata", {}), cluster.get("spec", {}), cluster.get("status", {})
    fenced = []
    raw = (meta.get("annotations") or {}).get("cnpg.io/fencedInstances")
    if raw:
        try:
            fenced = json.loads(raw)
        except ValueError:
            fenced = ["<unparseable annotation>"]
    expirations = (status.get("certificates") or {}).get("expirations") or {}
    certs = {name: {"expires": when, "days_left": _days_until(when, now)}
             for name, when in sorted(expirations.items())}
    soonest = min((c["days_left"] for c in certs.values() if c["days_left"] is not None), default=None)
    conditions = _conditions(status)
    instances = status.get("instanceNames") or []
    primary = status.get("currentPrimary")
    replicas = []
    for name in instances:
        if name == primary:
            continue
        replicas.append({"name": name, "lag_seconds": lag_seconds.get(name),
                         "healthy": name in ((status.get("instancesStatus") or {}).get("healthy") or [])})
    return {
        "namespace": meta.get("namespace"), "name": meta.get("name"),
        "phase": status.get("phase"),
        "ready": conditions.get("Ready", {}).get("status") == "True",
        "instances": spec.get("instances"), "ready_instances": status.get("readyInstances"),
        "primary": primary, "target_primary": status.get("targetPrimary"),
        "switchover_pending": bool(primary and status.get("targetPrimary") and primary != status.get("targetPrimary")),
        "replicas": replicas,
        "max_replica_lag_seconds": max((r["lag_seconds"] for r in replicas if r["lag_seconds"] is not None), default=None),
        "fenced_instances": fenced,
        "timeline": status.get("timelineID"),
        "image": status.get("image"),
        "postgres_major": (status.get("pgDataImageInfo") or {}).get("majorVersion"),
        "certificates": certs, "soonest_certificate_days": soonest,
        "continuous_archiving": conditions.get("ContinuousArchiving"),
        "last_backup_condition": conditions.get("LastBackupSucceeded"),
        "conditions": conditions,
    }


def lag_from_prometheus(result: list, cluster: str) -> dict:
    """cnpg_pg_replication_lag has no cluster label; its pods are <cluster>-<n>."""
    pod = re.compile("^" + re.escape(cluster) + r"-\d+$")
    lags = {}
    for row in result or []:
        name = (row.get("metric") or {}).get("pod", "")
        if pod.match(name):
            try:
                lags[name] = float(row["value"][1])
            except (KeyError, IndexError, TypeError, ValueError):
                continue
    return lags


def backup_summary(cluster: dict, backups: list, scheduled: list, object_stores: list,
                   now: datetime) -> dict:
    """Backup health from the sources that stay correct under the barman-cloud plugin.

    The Cluster's own .status.lastSuccessfulBackup and .firstRecoverabilityPoint are frozen
    under the plugin, so they are not used: the
    LastBackupSucceeded and ContinuousArchiving conditions, the Backup objects and the
    ObjectStore's serverRecoveryWindow are.
    """
    meta, spec, status = cluster.get("metadata", {}), cluster.get("spec", {}), cluster.get("status", {})
    name = meta.get("name")
    conditions = _conditions(status)
    mine = [b for b in backups if (b.get("spec", {}).get("cluster") or {}).get("name") == name]
    mine.sort(key=lambda b: (b.get("status") or {}).get("stoppedAt") or b["metadata"].get("creationTimestamp", ""),
              reverse=True)
    rows = []
    for b in mine[:10]:
        st = b.get("status") or {}
        rows.append({"name": b["metadata"].get("name"), "phase": st.get("phase"),
                     "method": b.get("spec", {}).get("method"),
                     "started": st.get("startedAt"), "stopped": st.get("stoppedAt"),
                     "error": (st.get("error") or "")[:300] or None})
    completed = [r for r in rows if r["phase"] == "completed"]
    last_ok = completed[0]["stopped"] if completed else None
    last_ok_t = _parse_time(last_ok)
    store_names = [p.get("parameters", {}).get("barmanObjectName")
                   for p in spec.get("plugins", []) if p.get("name") == "barman-cloud.cloudnative-pg.io"]
    window = None
    for store in object_stores:
        if store.get("metadata", {}).get("name") in store_names:
            window = ((store.get("status") or {}).get("serverRecoveryWindow") or {}).get(name)
    schedules = [{"name": s["metadata"].get("name"), "schedule": s.get("spec", {}).get("schedule"),
                  "suspended": bool(s.get("spec", {}).get("suspend")),
                  "last": (s.get("status") or {}).get("lastScheduleTime"),
                  "next": (s.get("status") or {}).get("nextScheduleTime")}
                 for s in scheduled if (s.get("spec", {}).get("cluster") or {}).get("name") == name]
    return {
        "namespace": meta.get("namespace"), "name": name,
        "object_stores": store_names,
        "continuous_archiving": conditions.get("ContinuousArchiving"),
        "last_backup_condition": conditions.get("LastBackupSucceeded"),
        "last_completed_backup": last_ok,
        "hours_since_last_completed": round((now - last_ok_t).total_seconds() / 3600, 1) if last_ok_t else None,
        "recovery_window": window,
        "recovery_window_days": (round((now - _parse_time(window.get("firstRecoverabilityPoint"))).total_seconds() / 86400, 1)
                                 if window and _parse_time(window.get("firstRecoverabilityPoint")) else None),
        "scheduled_backups": schedules,
        "recent_backups": rows,
        "note": ("Cluster .status.lastSuccessfulBackup/.firstRecoverabilityPoint are not used: "
                 "they are frozen under the barman-cloud plugin."),
    }
