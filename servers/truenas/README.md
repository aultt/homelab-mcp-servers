# TrueNAS SCALE

Pools, datasets, snapshots, disks, shares, iSCSI, services, jobs and alerts.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `list_pools` | List ZFS pools with health, size, free, fragmentation |
| `get_pool` | Get full details for a single pool by name |
| `list_datasets` | List datasets (name, type, used, available, mountpoint) |
| `list_snapshots` | List ZFS snapshots, optionally filtered by dataset prefix (paginated) |
| `list_alerts` | List active TrueNAS alerts |
| `list_replications` | List replication tasks and their state |
| `get_disks` | List physical disks with model, serial, size, SMART status |
| `list_iscsi_targets` | List iSCSI targets |
| `list_iscsi_extents` | List iSCSI extents |
| `list_iscsi_sessions` | List active iSCSI sessions on TrueNAS: initiator IQN and address, target IQN and alias |
| `list_nfs_shares` | List NFS shares |
| `list_services` | List system services and running state |
| `list_jobs` | List recent jobs (state filter: RUNNING/SUCCESS/FAILED/ABORTED) |
| `get_system_info` | Get TrueNAS version, uptime, hostname, hardware info |
| `rest_api_usage` | Report deprecated REST (LEGACY_REST) API authentications from the audit log |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `TRUENAS_URL` | yes |  | Base URL, such as `https://truenas.example.com` |
| `TRUENAS_API_KEY` | yes |  | API key |
| `VERIFY_TLS` | no | `true` | `false` skips certificate checks |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

An API key of a user with the `READONLY_ADMIN` role. The server uses JSON-RPC over WebSocket, because the REST API answered 403 to that role on SCALE 25.

## Limits

- Use `https`. With `http` the API key crosses the network in clear text.
- A private CA: set `SSL_CERT_FILE` to its PEM file rather than turning verification off.
