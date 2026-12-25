# Loki

Bounded log and metric queries, error summaries, and Vault audit entries as metadata.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `query_logs` | Run a LogQL log query (not a metric query) over a bounded window |
| `log_metrics` | Run a LogQL metric query (count_over_time, rate, sum by, topk...) as a range |
| `list_labels` | List the label names present in Loki over a window (max 7d) |
| `label_values` | List the values of one label, optionally within a stream selector |
| `error_summary` | Summarize error lines in one namespace: top pods and top repeated messages |
| `vault_audit` | Read Vault audit entries as metadata only (no request or response data) |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `LOKI_URL` | yes |  | Base URL, without `/loki/api/v1` |
| `LOKI_TENANT` | no |  | Sent as `X-Scope-OrgID` |
| `LOKI_TIMEOUT` | no | `60` | Seconds per request |
| `VAULT_AUDIT_SELECTOR` | no | `{namespace="vault"}` | Stream selector for `vault_audit` |
| `LOKI_NOTES` | no |  | Extra text for the instructions, such as your label names |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

Loki has no users of its own. Restrict who can reach it, and who can reach this server.

## Limits

- Log lines pass through a redactor for common credential shapes. It is best effort: a secret in an unusual format gets through.
- A log query covers at most 24 hours and 500 lines; a metric query at most 7 days and 50 series.
- A private CA: set `REQUESTS_CA_BUNDLE` to its PEM file rather than turning verification off.
