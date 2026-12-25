"""MCP server for TrueNAS SCALE read-only inspection (JSON-RPC over WebSocket)."""
import os, json, logging, datetime
from truenas_client import TrueNasClient
from mcp.server.fastmcp import FastMCP

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

def required(name: str) -> str:
    """A setting with no safe default. Exits with a readable message when it is missing."""
    value = os.getenv(name, "").strip()
    if not value:
        raise SystemExit(f"{name} is required; see this server's README.md")
    return value


URL = required("TRUENAS_URL")
API_KEY = required("TRUENAS_API_KEY")
VERIFY_TLS = os.getenv("VERIFY_TLS", "true").lower() == "true"

nas = TrueNasClient(URL, API_KEY, VERIFY_TLS)

# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))
mcp = FastMCP("TrueNAS", host=MCP_HOST, port=MCP_PORT,
              stateless_http=True, json_response=True,
              instructions="Read-only TrueNAS SCALE inspection (pools, datasets, snapshots, alerts, shares).")

@mcp.tool()
def list_pools() -> str:
    """List ZFS pools with health, size, free, fragmentation."""
    try: return json.dumps(nas.call("pool.query"))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def get_pool(name: str) -> str:
    """Get full details for a single pool by name."""
    try: return json.dumps(nas.call("pool.query", [[["name", "=", name]]]))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_datasets() -> str:
    """List datasets (name, type, used, available, mountpoint)."""
    try:
        data = nas.call("pool.dataset.query")
        keep = ["name", "type", "used", "available", "mountpoint", "encrypted",
                "compression", "deduplication", "quota", "refquota"]
        return json.dumps([{k: d.get(k) for k in keep} for d in data])
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_snapshots(dataset: str = "", limit: int = 100, offset: int = 0) -> str:
    """List ZFS snapshots, optionally filtered by dataset prefix (paginated).

    Returns an envelope: total_matching, returned, offset, limit, truncated,
    snapshots[]. When `truncated` is true more snapshots match than were
    returned — page with `offset` or narrow with `dataset`.

    Args:
        dataset: Filter to snapshots whose dataset starts with this prefix
        limit: Max snapshots returned in this page
        offset: Number of matching snapshots to skip
    """
    try:
        filters = []
        if dataset:
            filters = [["dataset", "^", dataset]]
        total = None
        try:
            count = nas.call("pool.snapshot.query", [filters, {"count": True}])
            total = count if isinstance(count, int) else None
        except Exception:
            pass  # count is best-effort; truncated below is still exact
        # Fetch one extra to detect more rows without trusting the count query.
        options = {"limit": limit + 1}
        if offset:
            options["offset"] = offset
        data = nas.call("pool.snapshot.query", [filters, options])
        truncated = len(data) > limit
        page = data[:limit]
        return json.dumps({"total_matching": total,
                           "returned": len(page),
                           "offset": offset,
                           "limit": limit,
                           "truncated": truncated,
                           "snapshots": page})
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_alerts() -> str:
    """List active TrueNAS alerts."""
    try: return json.dumps(nas.call("alert.list"))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_replications() -> str:
    """List replication tasks and their state."""
    try: return json.dumps(nas.call("replication.query"))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def get_disks() -> str:
    """List physical disks with model, serial, size, SMART status."""
    try: return json.dumps(nas.call("disk.query"))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_iscsi_targets() -> str:
    """List iSCSI targets."""
    try: return json.dumps(nas.call("iscsi.target.query"))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_iscsi_extents() -> str:
    """List iSCSI extents."""
    try: return json.dumps(nas.call("iscsi.extent.query"))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_iscsi_sessions() -> str:
    """List active iSCSI sessions on TrueNAS: initiator IQN and address, target IQN and alias.

    A session whose target has no matching attached volume on the initiator's node is
    probably leaked: a CSI driver can lose track of a session it opened.
    """
    try:
        keep = ["initiator", "initiator_addr", "initiator_alias", "target", "target_alias"]
        return json.dumps([{k: s.get(k) for k in keep} for s in nas.call("iscsi.global.sessions")])
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_nfs_shares() -> str:
    """List NFS shares."""
    try: return json.dumps(nas.call("sharing.nfs.query"))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_services() -> str:
    """List system services and running state."""
    try: return json.dumps(nas.call("service.query"))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_jobs(state: str = "") -> str:
    """List recent jobs (state filter: RUNNING/SUCCESS/FAILED/ABORTED)."""
    try:
        filters = []
        if state:
            filters = [["state", "=", state]]
        jobs = nas.call("core.get_jobs", [filters, {"limit": 50}])
        return json.dumps(jobs)
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_system_info() -> str:
    """Get TrueNAS version, uptime, hostname, hardware info."""
    try: return json.dumps(nas.call("system.info"))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def rest_api_usage(days: int = 7) -> str:
    """Report deprecated REST (LEGACY_REST) API authentications from the audit log.

    TrueNAS removes the REST API in 26.04, so any remaining REST client breaks
    on upgrade. Returns per-(user, address, day) counts plus the identity and
    called methods, so a caller can name the client rather than guess.

    IMPORTANT — read `retention` before trusting a zero result. The middleware
    audit DB keeps only a rolling window (~8 days), so `total == 0` means
    "no REST usage within the retained window", NOT "never". Judge upgrade
    readiness by `retention.oldest` covering a representative period.

    Do NOT use the RESTAPIUsage alert for this: its text says "in the last 24
    hours" but its count is the whole retained window, and `last_occurrence`
    is when the alert last evaluated, not when REST was last used.
    """
    try:
        # Aggregate page by page: keeping all 40,000 rows before
        # aggregating peaked near the 256Mi limit and OOM-killed the server.
        # Pages arrive newest first, so the first row fixes the cutoff.
        iso = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc) \
            .strftime("%Y-%m-%dT%H:%M:%SZ")
        by_client, methods = {}, {}
        newest = oldest = cutoff = last_seen = None
        scanned, offset = 0, 0
        while offset < 40000:
            page = nas.call("audit.query", [{
                "services": ["MIDDLEWARE"],
                "query-options": {"limit": 2000, "offset": offset,
                                  "order_by": ["-message_timestamp"]},
            }])
            if not page:
                break
            for r in page:
                ts = r.get("message_timestamp", 0)
                scanned += 1
                newest = ts if newest is None else max(newest, ts)
                oldest = ts if oldest is None else min(oldest, ts)
                if cutoff is None:
                    cutoff = ts - days * 86400
                if (r.get("service_data") or {}).get("protocol") != "LEGACY_REST":
                    continue
                if ts < cutoff:
                    continue
                user, addr = r.get("username"), r.get("address")
                if r.get("event") == "AUTHENTICATION":
                    key = f"{user}|{addr}|{iso(ts)[:10]}"
                    by_client[key] = by_client.get(key, 0) + 1
                    last_seen = ts if last_seen is None else max(last_seen, ts)
                elif r.get("event") == "METHOD_CALL":
                    m = (r.get("event_data") or {}).get("method", "-")
                    mk = f"{user}|{m}"
                    methods[mk] = methods.get(mk, 0) + 1
            del page
            offset += 2000
        if not scanned:
            return json.dumps({"error": "audit log returned no records"})

        clients = [{"username": k.split("|")[0], "address": k.split("|")[1],
                    "day": k.split("|")[2], "authentications": v}
                   for k, v in sorted(by_client.items(), key=lambda kv: -kv[1])]
        return json.dumps({
            "window_days": days,
            "total_rest_authentications": sum(by_client.values()),
            "last_rest_use": iso(last_seen) if last_seen is not None else None,
            "clients": clients,
            "methods_called": [{"username": k.split("|")[0], "method": k.split("|")[1],
                                "calls": v}
                               for k, v in sorted(methods.items(), key=lambda kv: -kv[1])],
            "retention": {"oldest": iso(oldest), "newest": iso(newest),
                          "audit_rows_scanned": scanned},
        })
    except Exception as e:
        return json.dumps({"error": str(e)})

if __name__ == "__main__":
    logger.info(f"Starting TrueNAS MCP server on port {MCP_PORT} → {URL} (verify_tls={VERIFY_TLS})")
    mcp.run(transport="streamable-http")
