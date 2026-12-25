"""MCP server for Prometheus PromQL queries and alert state."""
import os, json, logging
from datetime import datetime, timedelta, timezone
from prom_client import PromClient
import workload_resources as resources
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


PROM_URL = required("PROMETHEUS_URL")
# Optional: without it, list_alerts reads Prometheus and list_silences returns an error.
AM_URL = os.getenv("ALERTMANAGER_URL", "").strip()

prom = PromClient(prom_url=PROM_URL, am_url=AM_URL)

# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))

mcp = FastMCP("Prometheus",
              host=MCP_HOST,
              port=MCP_PORT,
              stateless_http=True,
              json_response=True,
              instructions="Query Prometheus and Alertmanager. "
              "Use these tools to run PromQL queries (instant + range), "
              "list firing/pending alerts, inspect targets and rules, "
              "summarise one workload's CPU and memory against its requests and "
              "limits, and find the most CPU-throttled containers.")

@mcp.tool()
def query(promql: str, time: str = "") -> str:
    """Run an instant PromQL query.

    Args:
        promql: PromQL expression (e.g. 'sum(rate(http_requests_total[5m]))')
        time: RFC3339 timestamp or unix epoch (empty = now)
    """
    try:
        return json.dumps(prom.query(promql, time or None))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def query_range(promql: str, start: str, end: str, step: str = "60s") -> str:
    """Run a PromQL range query.

    Args:
        promql: PromQL expression
        start: RFC3339 or unix epoch start time
        end: RFC3339 or unix epoch end time
        step: Step duration (e.g. '15s', '1m', '5m')
    """
    try:
        return json.dumps(prom.query_range(promql, start, end, step))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_alerts(state: str = "") -> str:
    """List alerts from Alertmanager.

    Args:
        state: Filter by state ('firing', 'pending', 'inactive'); empty = all active
    """
    try:
        return json.dumps(prom.list_alerts(state or None))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_targets(state: str = "") -> str:
    """List Prometheus scrape targets.

    Args:
        state: Filter by health ('up', 'down', 'unknown'); empty = all
    """
    try:
        return json.dumps(prom.list_targets(state or None))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_rules(rule_type: str = "") -> str:
    """List Prometheus recording and alerting rules.

    Args:
        rule_type: Filter by type. Accepts 'alert'/'alerting' or
            'record'/'recording'; empty = both. Note the returned `type`
            field reads 'alerting'/'recording' either way.
    """
    try:
        return json.dumps(prom.list_rules(rule_type or None))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def metric_metadata(metric: str = "") -> str:
    """Get metadata (type, help text) for one metric or all metrics.

    Args:
        metric: Metric name (empty = all metrics)
    """
    try:
        return json.dumps(prom.metric_metadata(metric or None))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def workload_resources(namespace: str, workload: str, window: str = "7d") -> str:
    """Right-sizing summary for one workload: usage against requests and limits.

    Per container: CPU (cores) and memory (bytes) p50/p95/max over the window,
    the current request and limit and p95 as a fraction of each, the CFS
    throttle ratio (throttled / total periods), OOM events, restarts and the
    last termination reasons. Covers every pod of the workload seen in the
    window, including replaced ones.

    Args:
        namespace: Kubernetes namespace (DNS label), e.g. 'monitoring'
        workload: Deployment, StatefulSet, DaemonSet or CronJob name, e.g. 'grafana'
            (a CronJob by its own name, not a Job's)
        window: 1h to 7d, e.g. '24h' or '7d'

    CPU percentiles are of 5m average rates, so bursts shorter than 5m show in
    the throttle ratio rather than in CPU max.
    """
    try:
        return json.dumps(resources.workload_resources(prom.query, namespace, workload, window))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def top_throttled(window: str = "24h", min_ratio: float = 0.05, namespace: str = "",
                  limit: int = 20) -> str:
    """The most CPU-throttled containers, by throttled / total CFS periods.

    One row per (namespace, workload, container), worst first, with the current
    CPU limit. Containers with under 100 CFS periods in the window are left out.

    Args:
        window: 1h to 7d, e.g. '24h' or '7d'
        min_ratio: Smallest throttle ratio to return, 0 < min_ratio <= 1 (0.05 = 5%)
        namespace: Limit to one namespace; empty = all
        limit: Rows to return, 1 to 50
    """
    try:
        return json.dumps(resources.top_throttled(prom.query, window, min_ratio, namespace, limit))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_silences() -> str:
    """List active Alertmanager silences."""
    try:
        return json.dumps(prom.list_silences())
    except Exception as e:
        return json.dumps({"error": str(e)})

if __name__ == "__main__":
    logger.info(f"Starting Prometheus MCP server on port {MCP_PORT} → {PROM_URL}")
    mcp.run(transport="streamable-http")
