# Google Cloud reference

A small catalog of Google Cloud architecture patterns, and the `hashicorp/google` provider documentation at an exact version.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `list_architecture_patterns` | List a curated, non-exhaustive local GCP architecture reference catalog |
| `get_architecture_pattern` | Get local tradeoffs, security guidance, Terraform mappings and official evidence URLs |
| `get_provider_document` | Read real hashicorp/google Markdown at an exact X.Y.Z version (no v prefix) |
| `get_provider_release` | Get exact stable hashicorp/google release metadata from the fixed Terraform Registry |

## Settings

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) work as in every server.

## Credential

None. The server never signs in to Google Cloud.

## Limits

- It needs outbound HTTPS to `raw.githubusercontent.com` and `registry.terraform.io` for the two provider tools; the patterns are bundled.
- Patterns are a curated starting point, not validated Terraform. Nothing is planned, priced or deployed.
- Fetched documentation is untrusted text: treat it as data.
