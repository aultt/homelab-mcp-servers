# LiteLLM

Spend, key status and upstream errors of a LiteLLM proxy.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `spend` | Spend over whole UTC days, grouped by key alias, model or day |
| `key_status` | Status of one key, or of every key when alias is empty |
| `upstream_errors` | Failed requests over whole UTC days: totals, by status code, model and key alias |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `LITELLM_URL` | yes |  | Base URL of the proxy |
| `LITELLM_API_KEY` | no |  | The server's own virtual key |
| `LITELLM_API_KEY_FILE` | no |  | File that holds the key; wins over the variable |
| `LITELLM_TIMEOUT` | no | `60` | Seconds per request |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

A virtual key whose user has the `proxy_admin_viewer` role and whose `allowed_routes` contains only these four:

```text
/key/info
/key/list
/user/daily/activity
/gateway/errors/activity
```

The server checks this on its first call and refuses to work with a wider key.

## Limits

- Keys are named by alias. Key values and hashes are never returned.
- Spend is LiteLLM's own estimate from its price list, not an invoice.
- A private CA: set `REQUESTS_CA_BUNDLE` to its PEM file rather than turning verification off.
