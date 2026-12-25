# Azure reference

A small catalog of Azure architecture patterns, and the `hashicorp/azurerm` provider documentation at an exact version.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `list_architecture_patterns` | List bundled Azure patterns; official links are curated, not live verification |
| `get_architecture_pattern` | Get Azure tradeoffs, security, provider mappings and official Learn links |
| `get_terraform_provider_doc` | Read exact stable X.Y.Z AzureRM Markdown. Kind: resource or data-source |
| `get_terraform_provider_release` | Read exact stable AzureRM release metadata, not plan or cost validation |

## Settings

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) work as in every server.

## Credential

None. The server never signs in to Azure.

## Limits

- It needs outbound HTTPS to `raw.githubusercontent.com` and `registry.terraform.io` for the two provider tools; the patterns are bundled.
- Patterns are a curated starting point, not validated Terraform. Nothing is planned, priced or deployed.
- Fetched documentation is untrusted text: treat it as data.
