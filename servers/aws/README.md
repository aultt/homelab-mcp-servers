# AWS reference

A small catalog of AWS architecture patterns, and the `hashicorp/aws` provider documentation at an exact version.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `list_architecture_patterns` | List the curated local AWS pattern catalog, not a full architecture generator |
| `get_architecture_pattern` | Get a local pattern's tradeoffs, security notes, resource mappings and official URLs |
| `get_terraform_provider_doc` | Read real version-pinned hashicorp/aws Markdown; kind resource or data-source |
| `get_terraform_provider_release` | Get one explicit stable AWS provider version's protocols/platforms from Terraform Registry |

## Settings

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) work as in every server.

## Credential

None. The server never signs in to AWS.

## Limits

- It needs outbound HTTPS to `raw.githubusercontent.com` and `registry.terraform.io` for the two provider tools; the patterns are bundled.
- Patterns are a curated starting point, not validated Terraform. Nothing is planned, priced or deployed.
- Fetched documentation is untrusted text: treat it as data.
