"""MCP server for read-only ArgoCD inspection (status, diff, tree, history, manifests, hooks)."""
import os, json, logging
from argocd_client import ArgoClient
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


URL = required("ARGOCD_URL")
TOKEN = required("ARGOCD_TOKEN")
VERIFY_TLS = os.getenv("VERIFY_TLS", "true").lower() == "true"

argo = ArgoClient(URL, TOKEN, VERIFY_TLS)

# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))
mcp = FastMCP("ArgoCD", host=MCP_HOST, port=MCP_PORT,
              stateless_http=True, json_response=True,
              instructions="Read-only ArgoCD inspection. Use these tools to list "
              "Applications filtered to the out-of-sync, degraded, missing or hook-failed "
              "ones, and to get an Application's status/conditions, its live-vs-desired "
              "diff, its rendered desired manifests, its resource tree with per-resource "
              "health, its sync history, and its current or last operation with each "
              "hook's phase and message. No sync/rollback/delete operations are exposed.")

@mcp.tool()
def get_app(name: str) -> str:
    """Get an ArgoCD Application: sync status, health, conditions, current revision, source.

    Args:
        name: Application name (e.g. 'guestbook')
    """
    try:
        return json.dumps(argo.get_app(name))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_app_diff(name: str, max_chars: int = 20000) -> str:
    """Get the live-vs-desired diff for an Application (the "why is it OutOfSync" answer).

    Reads managed-resources and produces a compact unified diff per out-of-sync
    resource (created / pruned / modified). Truncated to max_chars to avoid
    context blowout; `truncated`/`total_chars` reported when so.

    Args:
        name: Application name
        max_chars: Max total diff characters returned (default 20000)
    """
    try:
        return json.dumps(argo.get_app_diff(name, max_chars))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_app_resource_tree(name: str) -> str:
    """Get an Application's resource tree with per-resource health status and message.

    Args:
        name: Application name
    """
    try:
        return json.dumps(argo.get_app_resource_tree(name))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_app_sync_history(name: str, limit: int = 10) -> str:
    """Get an Application's recent sync operations (revisions, deployedAt, sources).

    Handles both single-source and multi-source apps; `revisions`
    and `sources` are always returned as lists.

    Args:
        name: Application name
        limit: Max history entries, most recent first (default 10)
    """
    try:
        return json.dumps(argo.get_app_sync_history(name, limit))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_apps(filter: str = "") -> str:
    """List Applications with sync, health, operation phase and failed hooks.

    Args:
        filter: '' for all, or one of 'out_of_sync' (sync OutOfSync), 'degraded'
            (health Degraded), 'missing' (health Missing), 'hook_failed' (the last
            operation has a hook whose phase is Failed/Error or result SyncFailed)
    """
    try:
        return json.dumps(argo.list_apps(filter))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_app_manifests(name: str, revision: str = "", kind: str = "",
                      resource_name: str = "", max_chars: int = 50000) -> str:
    """Get an Application's rendered desired manifests (what ArgoCD would apply).

    Returns an `index` of every rendered object (kind, namespace, name, and its
    hook annotations if any) and the full bodies that fit in max_chars; whole
    manifests are dropped, never cut, and `omitted`/`truncated` say so. Secret
    values are always replaced with "<redacted>".

    Args:
        name: Application name
        revision: Git SHA, branch, tag or chart version to render (default: the
            app's target revision). Single-source apps only.
        kind: Only objects of this kind (e.g. 'Job', 'CustomResourceDefinition')
        resource_name: Only objects with this metadata.name
        max_chars: Budget for the returned bodies (default 50000, max 200000)
    """
    try:
        return json.dumps(argo.get_app_manifests(name, revision, kind, resource_name, max_chars))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_operation_state(name: str) -> str:
    """Get an Application's current or last operation and each hook's result.

    Returns the phase (Running/Succeeded/Failed/Error/Terminating), message,
    start/finish times, retry count, who initiated it, the synced revision(s),
    whether another operation is pending, every hook resource (hook_type,
    hook_phase, status, message) and every non-hook resource whose result was
    SyncFailed.

    Args:
        name: Application name
    """
    try:
        return json.dumps(argo.get_operation_state(name))
    except Exception as e:
        return json.dumps({"error": str(e)})

if __name__ == "__main__":
    logger.info(f"Starting ArgoCD MCP server on port {MCP_PORT}")
    mcp.run(transport="streamable-http")
