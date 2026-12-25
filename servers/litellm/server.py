"""MCP server for read-only LiteLLM spend, key status and upstream errors."""
import json
import logging
import os
import threading

from mcp.server.fastmcp import FastMCP

import litellm_reads as reads
from litellm_client import LiteLLMClient
from litellm_reads import BoundsError, ReadOnlyKeyError

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

def required(name: str) -> str:
    """A setting with no safe default. Exits with a readable message when it is missing."""
    value = os.getenv(name, "").strip()
    if not value:
        raise SystemExit(f"{name} is required; see this server's README.md")
    return value


LITELLM_URL = required("LITELLM_URL")
# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))


def _api_key():
    path = os.getenv("LITELLM_API_KEY_FILE", "")
    if path:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    return os.getenv("LITELLM_API_KEY", "").strip()


_client = None
_checked_routes = None
_lock = threading.Lock()


def client():
    """The proxy client, built once the server's own key has been shown to be read-only.

    Checked on first use, not at import, so the image starts (and its smoke test runs)
    with no proxy reachable. Until the check passes, every tool returns its error.
    """
    global _client, _checked_routes
    with _lock:
        if _client is None:
            candidate = LiteLLMClient(LITELLM_URL, _api_key(),
                                      timeout=int(os.getenv("LITELLM_TIMEOUT", "60")))
            _checked_routes = reads.check_read_only_key(candidate.own_key_info())
            logger.info("server key is limited to %s", _checked_routes)
            _client = candidate
        return _client


mcp = FastMCP(
    "LiteLLM",
    host=MCP_HOST, port=MCP_PORT, stateless_http=True, json_response=True,
    instructions=(
        "Read-only LiteLLM proxy reads: spend by key alias, model or day, key status "
        "(blocked, budget, expiry) and failed requests by model and status code. "
        "Windows are whole UTC days, up to 90d, and include today. Keys are named by "
        "alias; key values and key hashes are never returned. The server's own key is "
        "a proxy_admin_viewer key limited to four GET routes, and the server refuses "
        "to serve if it is not. It cannot generate, update, block or unblock keys. "
        "Spend is LiteLLM's own cost estimate from its price map, not a "
        "provider's invoice."),
)


def _result(fn):
    try:
        return json.dumps(fn())
    except BoundsError as e:
        return json.dumps({"error": str(e), "kind": "bounds"})
    except ReadOnlyKeyError as e:
        logger.error("refusing to serve: %s", e)
        return json.dumps({"error": str(e), "kind": "key_not_read_only"})
    except Exception as e:  # proxy/network errors: report, never raise into the transport
        message = reads.redact(e)
        logger.warning("litellm call failed: %s", message)
        return json.dumps({"error": message})


@mcp.tool()
def spend(by: str = "key", window: str = "7d", top: int = 20) -> str:
    """Spend over whole UTC days, grouped by key alias, model or day.

    Args:
        by: 'key' (per key alias), 'model' (per model name callers use) or 'day'.
        window: Days ending today, e.g. 1d, 7d, 30d or 4w. Max 90d.
        top: Rows to return for by=key/model, 1-50 (by=day returns every day).

    Returns {by, start_date, end_date, total:{spend_usd, requests, failed_requests,
    prompt_tokens, completion_tokens}, rows:[...], groups, truncated, complete}.
    `complete` is false if the proxy had more pages than the server reads.
    """
    def run():
        if by not in reads.SPEND_BY:
            raise BoundsError(f"by must be one of {', '.join(reads.SPEND_BY)}")
        count = reads.bounded_top(top) if by != "day" else reads.MAX_WINDOW_DAYS
        start_date, end_date = reads.date_range(reads.window_days(window))
        activity = client().daily_activity(start_date, end_date)
        summary = reads.summarize_spend(activity["results"], by, count)
        return {"by": by, "start_date": start_date, "end_date": end_date,
                "complete": activity["complete"], **summary}
    return _result(run)


@mcp.tool()
def key_status(alias: str = "") -> str:
    """Status of one key, or of every key when alias is empty.

    Args:
        alias: Key alias, e.g. ci-reviewer. Empty lists all
            keys (up to 100), sorted by alias.

    Returns {count, keys:[{alias, state (blocked|expired|over_budget|ok), blocked,
    spend_usd, max_budget_usd, budget_used_pct, budget_duration, budget_reset_at,
    expires, expired, models, user_id, team, tier, created_at, updated_at}]}.
    Never returns the key or its hash.
    """
    def run():
        name = reads.check_alias(alias) if alias else ""
        body = client().list_keys(name, size=reads.MAX_KEYS)
        rows = [r for r in body.get("keys") or [] if isinstance(r, dict)]
        if name:
            rows = [r for r in rows if r.get("key_alias") == name]
        keys = sorted((reads.project_key(r) for r in rows), key=lambda k: k["alias"] or "")
        if name and not keys:
            return {"alias": name, "count": 0, "keys": [], "note": "no key has that alias"}
        total = int(body.get("total_count") or len(rows))
        return {"count": len(keys), "keys": keys, "truncated": total > len(rows)}
    return _result(run)


@mcp.tool()
def upstream_errors(window: str = "1d", top: int = 20) -> str:
    """Failed requests over whole UTC days: totals, by status code, model and key alias.

    Args:
        window: Days ending today, e.g. 1d or 7d. Max 90d.
        top: Rows per breakdown, 1-50.

    Returns {start_date, end_date, successful_requests, failed_requests,
    failure_rate_pct, rate_limited_429, by_status_code, by_model, by_key, by_date}.
    4xx (client_errors_4xx) includes budget and rate limits answered by the proxy;
    5xx (server_errors_5xx) are provider or proxy failures.
    """
    def run():
        count = reads.bounded_top(top)
        start_date, end_date = reads.date_range(reads.window_days(window))
        body = client().error_activity(start_date, end_date)
        return {"start_date": start_date, "end_date": end_date,
                **reads.summarize_errors(body, count)}
    return _result(run)


if __name__ == "__main__":
    logger.info(f"Starting LiteLLM MCP server on port {MCP_PORT} -> {LITELLM_URL}")
    mcp.run(transport="streamable-http")
