"""MCP server for Trivy Operator vulnerability + config audit reports."""
import os, json, logging
from trivy_client import TrivyClient
from mcp.server.fastmcp import FastMCP

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

trivy = TrivyClient()

# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))
mcp = FastMCP("Trivy", host=MCP_HOST, port=MCP_PORT,
              stateless_http=True, json_response=True,
              instructions="Inspect Trivy Operator reports: vulnerabilities, config audits, exposed secrets, and image-to-image CVE comparisons from existing reports.")

@mcp.tool()
def vulnerability_summary(severity: str = "", namespace: str = "",
                          include_inactive: bool = False) -> str:
    """Counts of vulnerability findings by namespace and workload (no per-CVE detail).

    Use this FIRST for cluster-wide posture: it covers every report with a small
    payload, unlike list_vulnerabilities which returns at most `limit` findings.
    Reports for workloads that run nowhere (old ReplicaSets scaled to 0, finished
    Jobs) are excluded by default; `excluded_inactive_reports` says how many, and
    `inactive_filter` is "unavailable" if that lookup failed (nothing excluded).

    Args:
        severity: Filter (CRITICAL/HIGH/MEDIUM/LOW); empty = all
        namespace: Filter by namespace; empty = all
        include_inactive: Also count reports for workloads that run nowhere
            (ReplicaSets scaled to 0, finished Jobs). Default false.
    """
    try: return json.dumps(trivy.vulnerability_summary(severity or None, namespace or None,
                                                       include_inactive))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_vulnerabilities(severity: str = "", namespace: str = "", limit: int = 100,
                         offset: int = 0, include_inactive: bool = False) -> str:
    """List vulnerability findings across workloads (paginated).

    Returns an envelope: total_matching, returned, offset, limit, truncated,
    by_namespace, findings[]. When `truncated` is true more findings match than
    were returned — page with `offset` or narrow by `namespace`. Never treat a
    truncated page as full cluster coverage; use vulnerability_summary for that.

    Args:
        severity: Filter (CRITICAL/HIGH/MEDIUM/LOW); empty = all
        namespace: Filter by namespace; empty = all
        limit: Max findings returned in this page
        offset: Number of matching findings to skip (stable ordering)
        include_inactive: Also count reports for workloads that run nowhere
            (ReplicaSets scaled to 0, finished Jobs). Default false.
    """
    try: return json.dumps(trivy.list_vulnerabilities(severity or None, namespace or None,
                                                      limit, offset, include_inactive))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def get_workload_vulns(namespace: str, workload: str) -> str:
    """Get vulnerability reports for a specific workload (e.g. 'replicaset-foo-abc123').

    `inactive: true` means the workload runs nowhere (ReplicaSet scaled to 0 or a
    finished Job), so its findings are not live exposure. `report_updated_at` is
    when the operator last wrote the report; reports live up to 168h, so one that is
    days old is normal. `image` is the repository, tag and digest that was scanned.
    """
    try: return json.dumps(trivy.get_workload_vulns(namespace, workload))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def compare_images(old_ref: str, new_ref: str, namespace: str = "", limit: int = 50) -> str:
    """Compare two images' HIGH/CRITICAL CVEs: which an update fixes, introduces or keeps.

    Reads the Trivy Operator's existing VulnerabilityReports; it never scans. An image
    has a report only while a ReplicaSet or Job references it (old ReplicaSets scaled
    to 0 count) and for up to 168h, so an image that has not run recently returns an
    error saying so. Give refs as repository:tag or repository@sha256:digest (digest is
    exact; a tag that matches several digests is refused). Docker Hub names may be
    short (`nginx:1.27`). Findings are keyed by (CVE, package). Check `warning`: two
    reports scanned days apart differ by CVEs published in between, not only by the
    image.

    Args:
        old_ref: The image before the update
        new_ref: The image after the update
        namespace: Only search reports in this namespace; empty = all
        limit: Max IDs listed per fixed/introduced/unchanged (counts are always full)
    """
    try: return json.dumps(trivy.compare_images(old_ref, new_ref, namespace or None,
                                                max(0, min(limit, 500))))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_config_audits(severity: str = "", namespace: str = "",
                       include_inactive: bool = False) -> str:
    """List config audit findings (workloads with insecure config).

    Excludes ReplicaSets scaled to 0 and finished Jobs unless include_inactive.
    """
    try: return json.dumps(trivy.list_config_audits(severity or None, namespace or None,
                                                    include_inactive))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_exposed_secrets(namespace: str = "", include_inactive: bool = False) -> str:
    """List exposed secret reports (secrets accidentally baked into images).

    Excludes ReplicaSets scaled to 0 and finished Jobs unless include_inactive.
    """
    try: return json.dumps(trivy.list_exposed_secrets(namespace or None, include_inactive))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_rbac_assessments(severity: str = "", namespace: str = "") -> str:
    """List failed RBAC assessment checks (over-permissive roles/serviceaccounts).

    Args:
        severity: Filter (CRITICAL/HIGH/MEDIUM/LOW); empty = all
        namespace: Filter by namespace; empty = all
    """
    try: return json.dumps(trivy.list_rbac_assessments(severity or None, namespace or None))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_infra_assessments(severity: str = "", namespace: str = "") -> str:
    """List failed infrastructure assessment checks (node/kubelet/CIS hardening findings).

    Args:
        severity: Filter (CRITICAL/HIGH/MEDIUM/LOW); empty = all
        namespace: Filter by namespace; empty = all
    """
    try: return json.dumps(trivy.list_infra_assessments(severity or None, namespace or None))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_compliance_reports() -> str:
    """List ClusterComplianceReports (e.g. CIS/NSA) with pass/fail summary per control."""
    try: return json.dumps(trivy.list_compliance_reports())
    except Exception as e: return json.dumps({"error": str(e)})

if __name__ == "__main__":
    logger.info(f"Starting Trivy MCP server on port {MCP_PORT}")
    mcp.run(transport="streamable-http")
