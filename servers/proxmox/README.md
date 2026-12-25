# Proxmox VE

Cluster health, nodes, virtual machines and storage.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `get_cluster_status` | Get overall Proxmox cluster health including node count, quorum status, and online/offline breakdown |
| `list_nodes` | List all nodes in the Proxmox cluster with their status, uptime, CPU cores, and memory |
| `get_node_status` | Get detailed resource utilization of a specific Proxmox node |
| `list_vms` | List all virtual machines across all cluster nodes with their ID, name, status, and resource allocation |
| `get_vm_status` | Get detailed status and resource utilization of a specific virtual machine |
| `list_storage` | List all storage pools and datastores in the cluster with type, content, and capacity |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `PROXMOX_HOST` | yes |  | Host name, without a scheme |
| `PROXMOX_PORT` | no | `8006` |  |
| `PROXMOX_TOKEN_ID` | yes |  | `user@realm!tokenname` |
| `PROXMOX_TOKEN_SECRET` | yes |  | The token's secret |
| `PROXMOX_VERIFY_SSL` | no | `true` | `false` skips certificate checks |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

A user with the built-in `PVEAuditor` role on `/`, and an API token for it. With privilege separation on, give the token the role as well.

## Limits

- `list_vms` covers QEMU virtual machines, not LXC containers.
- A node that does not answer is skipped, so a missing machine can mean an unreachable node.
- A private CA: set `REQUESTS_CA_BUNDLE` to its PEM file rather than turning verification off.
