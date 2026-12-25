"""MCP server for bounded, read-only Loki log queries."""
import json
import logging
import os
import re

from mcp.server.fastmcp import FastMCP

import logql
from logql import BoundsError
from loki_client import LokiClient

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

def required(name: str) -> str:
    """A setting with no safe default. Exits with a readable message when it is missing."""
    value = os.getenv(name, "").strip()
    if not value:
        raise SystemExit(f"{name} is required; see this server's README.md")
    return value


LOKI_URL = required("LOKI_URL")
# Where Vault's audit log lands, for vault_audit.
VAULT_AUDIT_SELECTOR = os.getenv("VAULT_AUDIT_SELECTOR", '{namespace="vault"}')
# Optional sentence telling clients what your Loki holds (labels, retention, useful streams).
LOKI_NOTES = os.getenv("LOKI_NOTES", "").strip()
loki = LokiClient(url=LOKI_URL, timeout=int(os.getenv("LOKI_TIMEOUT", "60")),
                  tenant=os.getenv("LOKI_TENANT", ""))

# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))

mcp = FastMCP(
    "Loki",
    host=MCP_HOST, port=MCP_PORT, stateless_http=True, json_response=True,
    instructions=(
        "Read-only Loki log queries. Labels depend on the log collector: call "
        "list_labels first. error_summary needs the namespace, pod and container labels. "
        + (LOKI_NOTES + " " if LOKI_NOTES else "") +
        "Every query is bounded (logs: 24h, 500 lines; metrics: 7d, 50 series) and "
        "returned lines are passed through a best-effort secret redactor."),
)

LABEL_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
K8S_NAME = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")


def _result(fn):
    try:
        return json.dumps(fn())
    except BoundsError as e:
        return json.dumps({"error": str(e), "kind": "bounds"})
    except Exception as e:  # Loki/network errors: report, never raise into the transport
        logger.warning("loki call failed: %s", e)
        return json.dumps({"error": str(e)})


@mcp.tool()
def query_logs(logql_query: str, since: str = "1h", start: str = "", end: str = "",
               limit: int = 100, direction: str = "backward") -> str:
    """Run a LogQL log query (not a metric query) over a bounded window.

    Args:
        logql_query: LogQL with a stream selector and optional filters, e.g.
            '{namespace="web",container="app"} |= "error"'.
        since: Look-back from now when start is empty (e.g. 15m, 2h, 1d). Max 24h.
        start: Optional RFC3339 or unix-seconds start; overrides since.
        end: Optional RFC3339 or unix-seconds end (default now).
        limit: Lines to return, 1-500 (default 100).
        direction: 'backward' (newest first, default) or 'forward'.

    Returns {query, start, end, count, truncated, lines:[{time, labels, line}]}.
    Lines are redacted for common secret shapes and clipped at 2000 chars.
    """
    def run():
        query = logql.require_selector(logql_query)
        if logql.is_metric_query(query):
            raise BoundsError("that is a metric query; use log_metrics")
        if direction not in ("backward", "forward"):
            raise BoundsError("direction must be backward or forward")
        count = logql.bounded_limit(limit)
        start_at, end_at = logql.window(since, start, end, logql.MAX_LOG_WINDOW)
        data = loki.query_range(query, logql.to_ns(start_at), logql.to_ns(end_at),
                                limit=count, direction=direction)
        rows = logql.flatten_streams(data.get("result"), count)
        return {"query": query, "start": start_at.isoformat(), "end": end_at.isoformat(),
                "count": len(rows), "truncated": len(rows) >= count, "lines": rows}
    return _result(run)


@mcp.tool()
def log_metrics(logql_query: str, since: str = "6h", start: str = "", end: str = "",
                step: str = "") -> str:
    """Run a LogQL metric query (count_over_time, rate, sum by, topk...) as a range.

    Args:
        logql_query: Metric LogQL, e.g.
            'sum by (pod) (count_over_time({namespace="web"} |= "error" [5m]))'.
        since: Look-back from now when start is empty. Max 7d.
        start / end: Optional RFC3339 or unix seconds.
        step: Resolution such as 1m or 15m; raised automatically to keep <=500 points.

    Returns {query, start, end, step, series:[{metric, values:[[time, value]]}], truncated}
    with at most 50 series.
    """
    def run():
        query = logql.require_selector(logql_query)
        if not logql.is_metric_query(query):
            raise BoundsError("that is a log query; use query_logs")
        start_at, end_at = logql.window(since, start, end, logql.MAX_METRIC_WINDOW)
        resolution = logql.metric_step(step, start_at, end_at)
        data = loki.query_range(query, logql.to_ns(start_at), logql.to_ns(end_at), step=resolution)
        return {"query": query, "start": start_at.isoformat(), "end": end_at.isoformat(),
                "step": resolution, **logql.summarize_matrix(data.get("result"))}
    return _result(run)


@mcp.tool()
def list_labels(since: str = "6h") -> str:
    """List the label names present in Loki over a window (max 7d)."""
    def run():
        start_at, end_at = logql.window(since, maximum=logql.MAX_METRIC_WINDOW)
        return {"labels": sorted(loki.labels(logql.to_ns(start_at), logql.to_ns(end_at)))}
    return _result(run)


@mcp.tool()
def label_values(label: str, selector: str = "", since: str = "6h") -> str:
    """List the values of one label, optionally within a stream selector.

    Args:
        label: Label name, e.g. namespace, pod, container, app.
        selector: Optional stream selector to narrow it, e.g. '{namespace="vault"}'.
        since: Window, max 7d.
    """
    def run():
        if not LABEL_NAME.match(label or ""):
            raise BoundsError("label must be a plain label name")
        query = logql.require_selector(selector) if selector else ""
        start_at, end_at = logql.window(since, maximum=logql.MAX_METRIC_WINDOW)
        values = loki.label_values(label, logql.to_ns(start_at), logql.to_ns(end_at), query)
        return {"label": label, "count": len(values), "values": sorted(values)[:500],
                "truncated": len(values) > 500}
    return _result(run)


@mcp.tool()
def error_summary(namespace: str, since: str = "1h", pattern: str = "",
                  container: str = "", top: int = 20) -> str:
    """Summarize error lines in one namespace: top pods and top repeated messages.

    Args:
        namespace: Kubernetes namespace (required).
        since: Window, max 24h.
        pattern: Optional case-insensitive regex for an error line; the default
            matches the words error, exception, fatal, panic, traceback and
            failed, and level=error/fatal.
        container: Optional container name to narrow the stream.
        top: How many pods and message patterns to return (1-50).

    Scans up to 500 matching lines (newest first); numbers, IDs and timestamps
    are collapsed so repeats of one message group together.
    """
    def run():
        if not K8S_NAME.match(namespace or ""):
            raise BoundsError("namespace must be a Kubernetes namespace name")
        if container and not K8S_NAME.match(container):
            raise BoundsError("container must be a Kubernetes container name")
        matchers = f'namespace="{logql.escape_logql(namespace)}"'
        if container:
            matchers += f',container="{logql.escape_logql(container)}"'
        # Word boundaries: `string_rcode=NOERROR` (blackbox-exporter) is not an error.
        regex = pattern or r"\b(error|exception|fatal|panic|traceback|failed)\b|level=(error|fatal)"
        query = f'{{{matchers}}} |~ "(?i)({logql.escape_logql(regex)})"'
        start_at, end_at = logql.window(since, maximum=logql.MAX_LOG_WINDOW)
        data = loki.query_range(query, logql.to_ns(start_at), logql.to_ns(end_at),
                                limit=logql.MAX_LINES, direction="backward")
        rows = logql.flatten_streams(data.get("result"), logql.MAX_LINES)
        summary = logql.summarize_errors(rows, top=max(1, min(int(top), 50)))
        return {"namespace": namespace, "query": query, "start": start_at.isoformat(),
                "end": end_at.isoformat(), "scan_capped": len(rows) >= logql.MAX_LINES, **summary}
    return _result(run)


@mcp.tool()
def vault_audit(path_prefix: str = "", operation: str = "", since: str = "1h",
                denied_only: bool = False, limit: int = 100) -> str:
    """Read Vault audit entries as metadata only (no request or response data).

    Args:
        path_prefix: Only paths starting with this, e.g. 'secret/data/' or 'auth/approle/'.
        operation: Only this operation: read, list, create, update, delete.
        since: Window, max 24h.
        denied_only: Only entries whose error mentions 'permission denied'.
        limit: Entries to return, 1-500.

    Returns {count, entries:[{time, type, operation, path, mount_type,
    display_name, policies, remote_address, error}]}.
    """
    def run():
        count = logql.bounded_limit(limit)
        query = VAULT_AUDIT_SELECTOR + ' |= "\\"type\\":\\"response\\""'
        if path_prefix:
            query += f' |= "{logql.escape_logql(path_prefix)}"'
        if denied_only:
            query += ' |= "permission denied"'
        start_at, end_at = logql.window(since, maximum=logql.MAX_LOG_WINDOW)
        data = loki.query_range(query, logql.to_ns(start_at), logql.to_ns(end_at),
                                limit=logql.MAX_LINES, direction="backward")
        entries = []
        for stream in data.get("result") or []:
            for _, line in stream.get("values") or []:
                entry = logql.project_vault_audit(line)
                if not entry or not (entry["path"] or "").startswith(path_prefix):
                    continue
                if operation and entry["operation"] != operation:
                    continue
                entries.append(entry)
        entries.sort(key=lambda e: e["time"] or "", reverse=True)
        return {"query": query, "count": min(len(entries), count), "entries": entries[:count],
                "truncated": len(entries) > count}
    return _result(run)


if __name__ == "__main__":
    logger.info(f"Starting Loki MCP server on port {MCP_PORT} -> {LOKI_URL}")
    mcp.run(transport="streamable-http")
