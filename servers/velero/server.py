"""MCP server for Velero backup/restore CRD inspection."""
import os, json, logging
from velero_client import VeleroClient
from mcp.server.fastmcp import FastMCP

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

NAMESPACE = os.getenv("VELERO_NAMESPACE", "velero")
velero = VeleroClient(NAMESPACE)

# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))
mcp = FastMCP("Velero", host=MCP_HOST, port=MCP_PORT,
              stateless_http=True, json_response=True,
              instructions=f"Inspect Velero backups, restores, schedules, and storage locations in namespace {NAMESPACE}.")

@mcp.tool()
def list_backups(phase: str = "", schedule: str = "") -> str:
    """List Velero backups.

    Args:
        phase: Filter by phase (Completed, Failed, PartiallyFailed, InProgress)
        schedule: Filter by schedule name
    """
    try: return json.dumps(velero.list_backups(phase or None, schedule or None))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def get_backup(name: str) -> str:
    """Get full status of a specific backup."""
    try: return json.dumps(velero.get_backup(name))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_schedules() -> str:
    """List all Velero backup schedules."""
    try: return json.dumps(velero.list_schedules())
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_restores(phase: str = "") -> str:
    """List Velero restores filtered by phase."""
    try: return json.dumps(velero.list_restores(phase or None))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_storage_locations() -> str:
    """List BackupStorageLocations and their availability."""
    try: return json.dumps(velero.list_storage_locations())
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def recent_failures(hours: int = 24) -> str:
    """List backups and restores with non-Completed phase in last N hours."""
    try: return json.dumps(velero.recent_failures(hours))
    except Exception as e: return json.dumps({"error": str(e)})

if __name__ == "__main__":
    logger.info(f"Starting Velero MCP server on port {MCP_PORT} (ns={NAMESPACE})")
    mcp.run(transport="streamable-http")
