# Temporal

Workflows, schedules and task queue workers, without any payload.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `list_workflows` | List workflow executions by status in a bounded window, newest first |
| `workflow_summary` | Summarise one workflow run: status, pending activities, per-activity counts, retries and failure messages |
| `list_schedules` | List schedules with their recent and next runs |
| `task_queue_pollers` | Show which workers poll a task queue, for workflow and activity tasks, and when each last polled - to check that the workers are alive |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `TEMPORAL_ADDRESS` | yes |  | `host:port` of the frontend |
| `TEMPORAL_NAMESPACES` | no | `default` | Comma-separated; the first is the default and no other can be named |
| `TEMPORAL_AUTH` | no | `none` | `none`, `api-key` or `vault` |
| `TEMPORAL_TLS` | no | on when a TLS file or name is set | `true` for TLS with public CAs |
| `TEMPORAL_TLS_CA_FILE` | no |  | Private CA |
| `TEMPORAL_TLS_CERT_FILE`, `TEMPORAL_TLS_KEY_FILE` | no |  | Client certificate for mTLS |
| `TEMPORAL_TLS_SERVER_NAME` | no |  | Expected name in the server's certificate |
| `TEMPORAL_API_KEY`, `TEMPORAL_API_KEY_FILE` | no |  | For `api-key`; the file is read again on every call |
| `VAULT_ADDR`, `TEMPORAL_JWT_ROLE`, `TEMPORAL_AUTH_DIR` | no |  | For `vault`: `TEMPORAL_AUTH_DIR` holds the files `role_id`, `secret_id` and `client_id` |
| `TEMPORAL_RPC_TIMEOUT` | no | `20` | Seconds per call |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

Use an identity that can only read. With `vault`, the server mints a 15-minute token and refuses it unless every permission in it is `<namespace>:read`. With `none` and `api-key` it cannot check: a namespace *read* API key is your job.

## Limits

- A token is never sent without TLS: the server refuses to start with that combination.
- Workflow inputs, results and heartbeats are never returned. Failure messages are, and they can contain data.
- The image is Debian based, because `temporalio` has no Alpine wheels. Scanners list many Debian findings with no fix
  available; none of the high or critical ones had a fix in December 2026.
