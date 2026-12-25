"""Credential-free Azure architecture and Terraform advisory MCP."""

import os

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

import azure_reference as reference

# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))

mcp = FastMCP("Azure Advisory", host=MCP_HOST, port=MCP_PORT,
              stateless_http=True, json_response=True, instructions=reference.HANDOFF)
OFFLINE = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
HTTP = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True)


def safe_call(function, *args):
    try:
        return function(*args)
    except reference.ReferenceError as exc:
        return {**reference.metadata("local:azure-advisory-error"), "error": str(exc)}
    except Exception:
        return {**reference.metadata("local:azure-advisory-error"), "error": "reference_unavailable"}


@mcp.tool(annotations=OFFLINE)
def list_architecture_patterns() -> dict:
    """List bundled Azure patterns; official links are curated, not live verification."""
    return safe_call(reference.list_patterns)


@mcp.tool(annotations=OFFLINE)
def get_architecture_pattern(name: str) -> dict:
    """Get Azure tradeoffs, security, provider mappings and official Learn links."""
    return safe_call(reference.get_pattern, name)


@mcp.tool(annotations=HTTP)
def get_terraform_provider_doc(version: str, kind: str, name: str) -> dict:
    """Read exact stable X.Y.Z AzureRM Markdown. Kind: resource or data-source.

    Name is the document stem without azurerm_, e.g. storage_account.
    No latest, main, prerelease, arbitrary URL, path or execution is accepted.
    """
    return safe_call(reference.get_provider_doc, version, kind, name)


@mcp.tool(annotations=HTTP)
def get_terraform_provider_release(version: str) -> dict:
    """Read exact stable AzureRM release metadata, not plan or cost validation."""
    return safe_call(reference.get_provider_release, version)


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
