"""MCP server for read-only CloudNativePG cluster and backup health.

Kubernetes: GET only, with the pod's ServiceAccount, on postgresql.cnpg.io clusters, backups
and scheduledbackups and barmancloud.cnpg.io objectstores (deploy/rbac/cnpg.yaml grants
get/list on exactly those). Replication lag comes from Prometheus when PROMETHEUS_URL is set.
It never connects to a database.
"""
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

import httpx
from mcp.server.fastmcp import FastMCP

import cnpg_reads as cr
from cnpg_reads import BoundsError

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

SA_DIR = Path(os.getenv("K8S_SA_DIR", "/var/run/secrets/kubernetes.io/serviceaccount"))
K8S_API = os.getenv("K8S_API", "https://kubernetes.default.svc")
# Optional: without it, replication lag is null.
PROMETHEUS_URL = os.getenv("PROMETHEUS_URL", "").strip()
# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))

CNPG = "/apis/postgresql.cnpg.io/v1"
BARMAN = "/apis/barmancloud.cnpg.io/v1"


def _k8s_get(path: str) -> dict:
    token = (SA_DIR / "token").read_text().strip()
    with httpx.Client(base_url=K8S_API, verify=str(SA_DIR / "ca.crt"), timeout=15,
                      headers={"Authorization": f"Bearer {token}"}, trust_env=False) as http:
        resp = http.get(path)
        resp.raise_for_status()
        return resp.json()


def _list(group_path: str, plural: str, namespace: str = "") -> list:
    path = f"{group_path}/namespaces/{namespace}/{plural}" if namespace else f"{group_path}/{plural}"
    return _k8s_get(path).get("items", [])


def _find_cluster(name: str, namespace: str) -> dict:
    cr.check_k8s_name(name, "name")
    if namespace:
        cr.check_k8s_name(namespace, "namespace")
        return _k8s_get(f"{CNPG}/namespaces/{namespace}/clusters/{name}")
    matches = [c for c in _list(CNPG, "clusters") if c["metadata"]["name"] == name]
    if len(matches) != 1:
        raise BoundsError(f"{len(matches)} clusters named {name}; pass namespace")
    return matches[0]


def _lag(cluster: dict) -> dict:
    if not PROMETHEUS_URL:
        return {}
    ns, name = cluster["metadata"]["namespace"], cluster["metadata"]["name"]
    query = f'cnpg_pg_replication_lag{{namespace="{ns}",pod=~"{name}-[0-9]+"}}'
    try:
        with httpx.Client(timeout=10, trust_env=False) as http:
            resp = http.get(PROMETHEUS_URL + "/api/v1/query", params={"query": query})
            resp.raise_for_status()
            return cr.lag_from_prometheus(resp.json()["data"]["result"], name)
    except (httpx.HTTPError, KeyError, ValueError) as e:
        logger.warning("replication lag unavailable: %s", type(e).__name__)
        return {}


def _result(fn):
    try:
        return json.dumps(fn(), default=str)
    except BoundsError as e:
        return json.dumps({"error": str(e), "kind": "bounds"})
    except httpx.HTTPStatusError as e:
        return json.dumps({"error": f"HTTP {e.response.status_code} from {e.request.url.path}",
                           "kind": "upstream"})
    except Exception as e:  # report, never raise into the transport
        logger.warning("call failed: %s", type(e).__name__)
        return json.dumps({"error": type(e).__name__, "kind": "internal"})


mcp = FastMCP(
    "CloudNativePG",
    host=MCP_HOST, port=MCP_PORT, stateless_http=True, json_response=True,
    instructions=(
        "Read-only CloudNativePG inspection. Use these tools to see every CNPG cluster's "
        "health (primary, replicas, replication lag, fencing, certificate expiry) and each "
        "cluster's backup health (archiving, last completed backup, recovery window from "
        "the barman-cloud ObjectStore). It cannot change clusters or backups, and it never "
        "connects to a database."),
)


@mcp.tool()
def list_clusters() -> str:
    """List every CNPG cluster with phase, ready instances, primary and soonest cert expiry.

    Returns {count, clusters:[{namespace, name, phase, ready, instances, ready_instances,
    primary, continuous_archiving, soonest_certificate_days}]}.
    """
    def run():
        now = datetime.now(timezone.utc)
        rows = []
        for c in _list(CNPG, "clusters"):
            s = cr.cluster_summary(c, {}, now)
            rows.append({k: s[k] for k in ("namespace", "name", "phase", "ready", "instances",
                                           "ready_instances", "primary", "soonest_certificate_days")}
                        | {"continuous_archiving": (s["continuous_archiving"] or {}).get("status")})
        return {"count": len(rows), "clusters": rows}
    return _result(run)


@mcp.tool()
def cluster_status(name: str, namespace: str = "") -> str:
    """Health of one CNPG cluster.

    Args:
        name: Cluster name, e.g. app-db.
        namespace: Optional; needed only if the name exists in more than one namespace.

    Returns primary and target primary, replicas with replication lag (seconds, from
    Prometheus; null when unavailable), fenced instances, timeline, image and Postgres
    major, certificate expirations with days left, and every status condition.
    """
    def run():
        cluster = _find_cluster(name, namespace)
        return cr.cluster_summary(cluster, _lag(cluster), datetime.now(timezone.utc))
    return _result(run)


@mcp.tool()
def backup_status(name: str, namespace: str = "") -> str:
    """Backup health of one CNPG cluster.

    Args:
        name: Cluster name.
        namespace: Optional; needed only if the name exists in more than one namespace.

    Returns WAL archiving (ContinuousArchiving condition), the LastBackupSucceeded condition,
    the last completed Backup and hours since, the barman-cloud ObjectStore recovery window
    (first recoverability point, last successful and failed backup), schedules and the ten
    most recent Backup objects. The Cluster's own lastSuccessfulBackup and
    firstRecoverabilityPoint are not used: they are frozen under the plugin.
    """
    def run():
        cluster = _find_cluster(name, namespace)
        ns = cluster["metadata"]["namespace"]
        try:
            stores = _list(BARMAN, "objectstores", ns)
        except httpx.HTTPStatusError:
            stores = []
        return cr.backup_summary(cluster, _list(CNPG, "backups", ns),
                                 _list(CNPG, "scheduledbackups", ns), stores,
                                 datetime.now(timezone.utc))
    return _result(run)


if __name__ == "__main__":
    logger.info("Starting CloudNativePG MCP server on port %s", MCP_PORT)
    mcp.run(transport="streamable-http")
