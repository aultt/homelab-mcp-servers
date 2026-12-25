"""MCP server for Vault metadata + health.
SECURITY: this server intentionally does NOT expose any tool that reads KV secret data.
The Vault policy it logs in with (policy.hcl) must DENY 'read' on 'secret/data/*'.
"""
import os, json, logging
from vault_client import DEFAULT_JWT_PATH, VaultClient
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


VAULT_URL = required("VAULT_ADDR")
AUTH_METHOD = os.getenv("VAULT_AUTH_METHOD", "approle")

# Kubernetes auth uses the pod's projected ServiceAccount token, so nothing is stored.
# Prefer it inside a cluster; AppRole is for running anywhere else.
if AUTH_METHOD == "kubernetes":
    vault = VaultClient(VAULT_URL, k8s_role=required("VAULT_K8S_ROLE"),
                        jwt_path=os.getenv("VAULT_JWT_PATH", DEFAULT_JWT_PATH),
                        k8s_mount=os.getenv("VAULT_K8S_MOUNT", "kubernetes"))
elif AUTH_METHOD == "approle":
    vault = VaultClient(VAULT_URL, required("VAULT_ROLE_ID"), required("VAULT_SECRET_ID"))
else:
    raise SystemExit(f"VAULT_AUTH_METHOD must be kubernetes or approle, not {AUTH_METHOD!r}")

# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))
mcp = FastMCP("Vault", host=MCP_HOST, port=MCP_PORT,
              stateless_http=True, json_response=True,
              instructions=("Inspect Vault health and metadata. "
                            "This server CANNOT read secret data — only paths and configuration."))

@mcp.tool()
def health() -> str:
    """Get Vault server health, version, sealed, HA status."""
    try: return json.dumps(vault.health())
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def seal_status() -> str:
    """Get seal status (sealed, threshold, recovery seal info)."""
    try: return json.dumps(vault.seal_status())
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_secret_paths(mount: str = "secret", path: str = "") -> str:
    """List metadata keys (path names) under a KV-v2 mount.

    Args:
        mount: KV mount point (default 'secret')
        path: Path prefix within the mount (empty = root)
    """
    try: return json.dumps(vault.list_secret_paths(mount, path))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_policies() -> str:
    """List Vault policy names."""
    try: return json.dumps(vault.list_policies())
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_auth_methods() -> str:
    """List enabled auth methods (paths and types)."""
    try: return json.dumps(vault.list_auth_methods())
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_audit_devices() -> str:
    """List enabled audit devices."""
    try: return json.dumps(vault.list_audit_devices())
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_approle_secret_ids(role: str = "") -> str:
    """AppRole SecretID metadata: one entry per live SecretID of a role.

    Returns accessor_prefix (first 8 characters only), creation_time,
    expiration_time, last_updated_time, secret_id_ttl, secret_id_num_uses,
    days_left/expired (or expires "never"). Never the SecretID, the full
    accessor, the RoleID or SecretID metadata. Vault keeps no last-login time
    for unlimited-use SecretIDs; see the note in the result.

    Args:
        role: AppRole role name, e.g. 'my-app'.
            Empty returns the list of role names.
    """
    try: return json.dumps(vault.list_approle_secret_ids(role))
    except Exception as e: return json.dumps({"error": str(e)})

if __name__ == "__main__":
    logger.info(f"Starting Vault MCP server on port {MCP_PORT} → {VAULT_URL}")
    mcp.run(transport="streamable-http")
