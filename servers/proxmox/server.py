"""MCP server for Proxmox VE with streamable HTTP transport."""
import os, json, logging
from proxmox_client import ProxmoxClient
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


PROXMOX_HOST = required("PROXMOX_HOST")
PROXMOX_PORT = int(os.getenv("PROXMOX_PORT", "8006"))
PROXMOX_TOKEN_ID = required("PROXMOX_TOKEN_ID")
PROXMOX_TOKEN_SECRET = required("PROXMOX_TOKEN_SECRET")
PROXMOX_VERIFY_SSL = os.getenv("PROXMOX_VERIFY_SSL", "true").lower() == "true"

proxmox = ProxmoxClient(host=PROXMOX_HOST, port=PROXMOX_PORT,
                         token_name=PROXMOX_TOKEN_ID, token_value=PROXMOX_TOKEN_SECRET,
                         verify_ssl=PROXMOX_VERIFY_SSL)

# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))

mcp = FastMCP("Proxmox VE",
              host=MCP_HOST,
              port=MCP_PORT,
              stateless_http=True,
              json_response=True,
              instructions="Read-only Proxmox VE inspection. Use these tools to check "
              "cluster health, list nodes, VMs and storage, and get node and VM "
              "status and resource utilization. It cannot power VMs on or off or "
              "change anything: every call is a GET.")

@mcp.tool()
def get_cluster_status() -> str:
    """Get overall Proxmox cluster health including node count, quorum status, and online/offline breakdown."""
    try:
        result = proxmox.get_cluster_status()
        nodes = result.get("nodes", [])
        nodes_online = result.get("nodes_online", 0)
        return json.dumps({"cluster": result.get("cluster"), "nodes_total": len(nodes),
                           "nodes_online": nodes_online, "nodes_offline": len(nodes) - nodes_online,
                           "quorum": result.get("quorum", False),
                           "status": "healthy" if nodes_online == len(nodes) else "degraded"})
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_nodes() -> str:
    """List all nodes in the Proxmox cluster with their status, uptime, CPU cores, and memory."""
    try:
        nodes = proxmox.get_nodes()
        return json.dumps([{"node": n.get("node"), "status": n.get("status"),
                            "uptime": n.get("uptime"), "cores": n.get("maxcpu"),
                            "memory_used": n.get("mem"), "memory_total": n.get("maxmem")}
                           for n in nodes])
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_node_status(node: str) -> str:
    """Get detailed resource utilization of a specific Proxmox node.

    Args:
        node: The node name (e.g. 'pve1')
    """
    try:
        return json.dumps(proxmox.get_node_status(node))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_vms() -> str:
    """List all virtual machines across all cluster nodes with their ID, name, status, and resource allocation."""
    try:
        vms = proxmox.get_vms()
        return json.dumps([{"vmid": int(v.get("vmid")), "name": v.get("name"),
                            "node": v.get("node"), "status": v.get("status"),
                            "cores": v.get("cpus"), "memory": v.get("maxmem"),
                            "disk": v.get("maxdisk")} for v in vms])
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_vm_status(vm_id: int) -> str:
    """Get detailed status and resource utilization of a specific virtual machine.

    Args:
        vm_id: The numeric VM ID (e.g. 100, 201)
    """
    try:
        return json.dumps(proxmox.get_vm_status(vm_id))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_storage() -> str:
    """List all storage pools and datastores in the cluster with type, content, and capacity."""
    try:
        storage = proxmox.get_storage()
        return json.dumps([{"storage": s.get("storage"), "type": s.get("type"),
                            "content": s.get("content", ""), "enabled": s.get("enabled", 1),
                            "used": s.get("used"), "available": s.get("avail"),
                            "total": s.get("total")} for s in storage])
    except Exception as e:
        return json.dumps({"error": str(e)})

if __name__ == "__main__":
    logger.info(f"Starting Proxmox MCP server on port {MCP_PORT}")
    mcp.run(transport="streamable-http")
