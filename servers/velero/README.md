# Velero

Backups, restores, schedules, storage locations and recent failures.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `list_backups` | List Velero backups |
| `get_backup` | Get full status of a specific backup |
| `list_schedules` | List all Velero backup schedules |
| `list_restores` | List Velero restores filtered by phase |
| `list_storage_locations` | List BackupStorageLocations and their availability |
| `recent_failures` | List backups and restores with non-Completed phase in last N hours |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `VELERO_NAMESPACE` | no | `velero` |  |
| `KUBECONFIG` | no | `~/.kube/config` | Used only outside a pod |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

[`deploy/rbac/velero.yaml`](../../deploy/rbac/velero.yaml): `get` and `list` on four Velero resources.

## Limits

- A completed backup is not a restore test.
