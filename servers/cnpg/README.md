# CloudNativePG

Health and backup state of CloudNativePG clusters that use the barman-cloud plugin.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `list_clusters` | List every CNPG cluster with phase, ready instances, primary and soonest cert expiry |
| `cluster_status` | Health of one CNPG cluster |
| `backup_status` | Backup health of one CNPG cluster |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `PROMETHEUS_URL` | no |  | Where to read `cnpg_pg_replication_lag`; without it, lag is null |
| `K8S_API` | no | `https://kubernetes.default.svc` | Kubernetes API address |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

A ServiceAccount with [`deploy/rbac/cnpg.yaml`](../../deploy/rbac/cnpg.yaml). ⚠️ Unlike the other Kubernetes servers, this one reads only the pod's mounted ServiceAccount token, so it runs inside a cluster and not with a kubeconfig.

## Limits

- Backup health comes from the `ObjectStore` status of the barman-cloud plugin. Clusters that use the older in-tree `barmanObjectStore` show no recovery window.
- A healthy backup status is not a restore test.
