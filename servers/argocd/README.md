# ArgoCD

Applications, their diffs, rendered manifests, sync history and hook results. Secret values in manifests and diffs are redacted.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `get_app` | Get an ArgoCD Application: sync status, health, conditions, current revision, source |
| `get_app_diff` | Get the live-vs-desired diff for an Application (the "why is it OutOfSync" answer) |
| `get_app_resource_tree` | Get an Application's resource tree with per-resource health status and message |
| `get_app_sync_history` | Get an Application's recent sync operations (revisions, deployedAt, sources) |
| `list_apps` | List Applications with sync, health, operation phase and failed hooks |
| `get_app_manifests` | Get an Application's rendered desired manifests (what ArgoCD would apply) |
| `get_operation_state` | Get an Application's current or last operation and each hook's result |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `ARGOCD_URL` | yes |  | Base URL, such as `https://argocd.example.com` |
| `ARGOCD_TOKEN` | yes |  | Token of a read-only account |
| `VERIFY_TLS` | no | `true` | `false` skips certificate checks |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

Add a local account with only the `apiKey` capability (`accounts.mcp: apiKey` in `argocd-cm`), allow it to read applications in `argocd-rbac-cm`, and create its token with `argocd account generate-token --account mcp`:

```csv
p, mcp, applications, get, */*, allow
p, mcp, projects, get, *, allow
```

## Limits

- Rendered manifests and diffs show everything except Secret values: a password in a ConfigMap or an environment variable is visible.
- A private CA: set `REQUESTS_CA_BUNDLE` to its PEM file rather than turning verification off.
