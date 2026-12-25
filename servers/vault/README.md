# HashiCorp Vault

Seal state, secret *paths*, policies, auth methods, audit devices and AppRole SecretID expiry. Never a secret value.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `health` | Get Vault server health, version, sealed, HA status |
| `seal_status` | Get seal status (sealed, threshold, recovery seal info) |
| `list_secret_paths` | List metadata keys (path names) under a KV-v2 mount |
| `list_policies` | List Vault policy names |
| `list_auth_methods` | List enabled auth methods (paths and types) |
| `list_audit_devices` | List enabled audit devices |
| `list_approle_secret_ids` | AppRole SecretID metadata: one entry per live SecretID of a role |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `VAULT_ADDR` | yes |  | Base URL |
| `VAULT_AUTH_METHOD` | no | `approle` | `approle` or `kubernetes` |
| `VAULT_ROLE_ID`, `VAULT_SECRET_ID` | for `approle` |  |  |
| `VAULT_K8S_ROLE` | for `kubernetes` |  | Vault role to log in as |
| `VAULT_K8S_MOUNT` | no | `kubernetes` | Auth mount |
| `VAULT_JWT_PATH` | no | `/var/run/secrets/vault/token` | Projected ServiceAccount token, with the audience your role expects |
| `VAULT_VERIFY_TLS` | no | `true` | `false` skips certificate checks |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

A role with [`policy.hcl`](policy.hcl) and a short token lifetime. The policy denies `secret/data/*` and everything that issues or destroys a SecretID; `tests/test_policy_vault.py` checks that against a real Vault in dev mode. If your KV mount is not `secret`, change the paths.

## Limits

- Path names can be sensitive too.
- `policy.hcl` needs `sudo` on `sys/audit`, because Vault protects that path. Remove the block if you do not need `list_audit_devices`.
- A private CA: set `REQUESTS_CA_BUNDLE` to its PEM file rather than turning verification off.
