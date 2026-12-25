"""MCP server for read-only Temporal workflow, schedule and worker state.

Three ways to authenticate, chosen by TEMPORAL_AUTH:

- `none`: no credential, for a local or network-restricted Temporal.
- `api-key`: a Temporal Cloud API key, or any static bearer token the server accepts.
- `vault`: a 15-minute JWT minted by Vault's identity secrets engine through an AppRole. The JWT
  is refused unless every permission in it is `<namespace>:read`, so Temporal's default
  authorizer denies a write even if code here tried one.

Only `vault` proves on the client side that the credential is read-only. With the other two, give
the server a read-only identity yourself. In every mode only the calls in ALLOWED_RPCS are made
(tests/test_mcp_temporal.py checks this statically).
"""
import asyncio
import json
import logging
import os
import ssl
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from google.protobuf.json_format import MessageToDict
from mcp.server.fastmcp import FastMCP
from temporalio.api.enums.v1 import TaskQueueType
from temporalio.api.taskqueue.v1 import TaskQueue
from temporalio.api.workflowservice.v1 import DescribeTaskQueueRequest
from temporalio.client import Client, TLSConfig

import temporal_reads as tr
from temporal_reads import BoundsError, Unauthorized

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

def required(name: str) -> str:
    """A setting with no safe default. Exits with a readable message when it is missing."""
    value = os.getenv(name, "").strip()
    if not value:
        raise SystemExit(f"{name} is required; see this server's README.md")
    return value


TEMPORAL_ADDRESS = required("TEMPORAL_ADDRESS")
# The namespaces a caller may name; the first is the default.
NAMESPACES = tuple(n.strip() for n in os.getenv("TEMPORAL_NAMESPACES", "default").split(",") if n.strip())
if not NAMESPACES:
    raise SystemExit("TEMPORAL_NAMESPACES names no namespace")
AUTH = os.getenv("TEMPORAL_AUTH", "none").strip()
if AUTH not in ("none", "api-key", "vault"):
    raise SystemExit("TEMPORAL_AUTH must be none, api-key or vault")
TLS_CA = os.getenv("TEMPORAL_TLS_CA_FILE", "")
TLS_CERT = os.getenv("TEMPORAL_TLS_CERT_FILE", "")
TLS_KEY = os.getenv("TEMPORAL_TLS_KEY_FILE", "")
TLS_NAME = os.getenv("TEMPORAL_TLS_SERVER_NAME", "")
# TLS is on when asked for, or when any TLS file or name is set.
TLS = (os.getenv("TEMPORAL_TLS", "").strip().lower() in ("1", "true", "yes")
       or bool(TLS_CA or TLS_CERT or TLS_KEY or TLS_NAME))
if bool(TLS_CERT) != bool(TLS_KEY):
    raise SystemExit("set both TEMPORAL_TLS_CERT_FILE and TEMPORAL_TLS_KEY_FILE, or neither")
if AUTH != "none" and not TLS:
    raise SystemExit(f"TEMPORAL_AUTH={AUTH} needs TLS: without it the token crosses the network in clear text")
# api-key: a file wins over the variable, and is read again on every call, so it can be rotated.
API_KEY = os.getenv("TEMPORAL_API_KEY", "").strip()
API_KEY_FILE = os.getenv("TEMPORAL_API_KEY_FILE", "").strip()
if AUTH == "api-key" and not (API_KEY or API_KEY_FILE):
    raise SystemExit("TEMPORAL_AUTH=api-key needs TEMPORAL_API_KEY or TEMPORAL_API_KEY_FILE")
# vault: role_id, secret_id and client_id are files in TEMPORAL_AUTH_DIR.
VAULT = required("VAULT_ADDR").rstrip("/") if AUTH == "vault" else ""
ROLE = required("TEMPORAL_JWT_ROLE") if AUTH == "vault" else ""
ISSUER = VAULT + "/v1/identity/oidc"
AUTH_DIR = os.getenv("TEMPORAL_AUTH_DIR", "/var/run/secrets/temporal-auth")
PERMISSIONS = [f"{n}:read" for n in NAMESPACES]
LIFETIME = 900
REFRESH_SECONDS = 300
STOP_MARGIN = 120
RPC_TIMEOUT = timedelta(seconds=int(os.getenv("TEMPORAL_RPC_TIMEOUT", "20")))
# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))

# The only client calls this server makes. Signal, terminate, reset, cancel, start,
# schedule create/update/delete/trigger/pause are not here and never will be.
ALLOWED_RPCS = frozenset({
    "list_workflows", "get_workflow_handle", "describe", "fetch_history_events",
    "list_schedules", "describe_task_queue",
})


def _secret(name: str) -> str:
    raw = (Path(AUTH_DIR) / name).read_bytes()[:4097]
    value = raw.decode("ascii").strip()
    if not value or len(raw) > 4096 or any(not 32 < ord(c) < 127 for c in value):
        raise Unauthorized("credential-invalid")
    return value


class Lease:
    """A 15-minute read-only JWT, re-minted every 5 minutes; no unauthenticated fallback."""

    def __init__(self, clock=time.time, transport=None):
        self.clock = clock
        self.http = httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False,
                                      transport=transport)
        self.token, self.expires, self.refreshed = None, 0, 0.0
        self.lock = asyncio.Lock()

    async def get(self) -> str:
        async with self.lock:
            now = self.clock()
            if self.token and now - self.refreshed < REFRESH_SECONDS and self.expires - now > STOP_MARGIN:
                return self.token
            try:
                audience = _secret("client_id")
                login = await self.http.post(VAULT + "/v1/auth/approle/login", json={
                    "role_id": _secret("role_id"), "secret_id": _secret("secret_id")})
                login.raise_for_status()
                vault_token = login.json()["auth"]["client_token"]
                minted = await self.http.get(VAULT + "/v1/identity/oidc/token/" + ROLE,
                                             headers={"X-Vault-Token": vault_token})
                minted.raise_for_status()
                data = minted.json()["data"]
                if data.get("client_id") != audience or data.get("ttl") != LIFETIME:
                    raise Unauthorized("jwt-role")
                self.expires = tr.check_jwt(data["token"], ISSUER, audience, PERMISSIONS,
                                            LIFETIME, self.clock(), STOP_MARGIN)
                self.token, self.refreshed = data["token"], self.clock()
            except (httpx.HTTPError, KeyError, ValueError, TypeError, OSError, Unauthorized) as e:
                logger.warning("temporal authorization refresh failed (%s)", type(e).__name__)
                if not self.token or self.expires - self.clock() <= STOP_MARGIN:
                    raise Unauthorized("temporal-authorization-unavailable") from None
            return self.token


def _tls() -> TLSConfig | bool:
    if not TLS:
        return False
    ca = Path(TLS_CA).read_bytes() if TLS_CA else None
    cert = Path(TLS_CERT).read_bytes() if TLS_CERT else None
    key = Path(TLS_KEY).read_bytes() if TLS_KEY else None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # fail early on unreadable material
    if ca:
        context.load_verify_locations(cadata=ca.decode("ascii"))
    if cert:
        context.load_cert_chain(TLS_CERT, TLS_KEY)
    return TLSConfig(server_root_ca_cert=ca, domain=TLS_NAME or None,
                     client_cert=cert, client_private_key=key)


lease = Lease()
_clients: dict = {}
_connect_lock = asyncio.Lock()


async def _token() -> str | None:
    if AUTH == "vault":
        return await lease.get()
    if AUTH == "api-key":
        if not API_KEY_FILE:
            return API_KEY
        try:
            value = Path(API_KEY_FILE).read_text().strip()
        except OSError:
            value = ""
        if not value:
            raise Unauthorized("api-key-file-unreadable")
        return value
    return None


async def _client(namespace: str) -> Client:
    """One connection per namespace, made on first use (the server starts without Temporal).

    TLS files are read at connect. A connection older than 12 hours is replaced, so a
    certificate that is renewed at least 12 hours before it expires is always picked up.
    """
    tr.check_namespace(namespace, NAMESPACES)
    token = await _token()
    async with _connect_lock:
        entry = _clients.get(namespace)
        if entry and time.time() - entry[1] < 12 * 3600:
            entry[0].api_key = token
            return entry[0]
        client = await Client.connect(TEMPORAL_ADDRESS, namespace=namespace, tls=_tls(),
                                      api_key=token)
        _clients[namespace] = (client, time.time())
        return client


async def _result(coro):
    try:
        return json.dumps(await coro, default=str)
    except BoundsError as e:
        return json.dumps({"error": str(e), "kind": "bounds"})
    except Unauthorized as e:
        return json.dumps({"error": str(e), "kind": "authorization"})
    except Exception as e:  # Temporal/network errors: report, never raise into the transport
        logger.warning("temporal call failed: %s", type(e).__name__)
        return json.dumps({"error": tr.redact(str(e)), "kind": type(e).__name__})


def _ts(value):
    return value.astimezone(timezone.utc).isoformat() if isinstance(value, datetime) else None


mcp = FastMCP(
    "Temporal",
    host=MCP_HOST, port=MCP_PORT, stateless_http=True, json_response=True,
    instructions=(
        "Read-only Temporal inspection (namespaces "
        + ", ".join(NAMESPACES) + "). Use these tools to find failed, timed-out and "
        "long-running workflows, summarise one workflow's activities, retries and failures, "
        "see each schedule's last and next run, and check that a task queue has live "
        "workers. Payloads are never returned. It cannot signal, cancel, terminate, reset "
        "or start workflows, or edit schedules."),
)


@mcp.tool()
async def list_workflows(namespace: str = "", task_queue: str = "",
                         status: str = "failed", window: str = "24h",
                         long_running_after: str = "", limit: int = 50) -> str:
    """List workflow executions by status in a bounded window, newest first.

    Args:
        namespace: Temporal namespace (default: the first configured one).
        task_queue: Optional task queue to filter on.
        status: failed, timed_out, terminated, canceled, completed, continued_as_new or
            running.
        window: How far back to look, 1m-7d (e.g. 6h, 2d). Closed statuses match on close
            time; running matches on start time.
        long_running_after: With status=running, only workflows started more than this
            long ago (e.g. 2h) - the long-running ones.
        limit: 1-200 (default 50).

    Returns {namespace, query, count, truncated, workflows:[{workflow_id, run_id,
    workflow_type, task_queue, status, start_time, close_time, history_length}]}.
    """
    namespace = namespace or NAMESPACES[0]

    async def run():
        delta = tr.parse_window(window)
        threshold = tr.parse_window(long_running_after) if long_running_after else None
        if threshold and status != "running":
            raise BoundsError("long_running_after only applies to status=running")
        cap = tr.clamp_limit(limit, tr.MAX_WORKFLOWS)
        query = tr.list_query(task_queue, status, delta, datetime.now(timezone.utc), threshold)
        client = await _client(namespace)
        rows = []
        async for wf in client.list_workflows(query, limit=cap + 1, page_size=min(cap + 1, 100),
                                              rpc_timeout=RPC_TIMEOUT):
            rows.append({
                "workflow_id": wf.id, "run_id": wf.run_id,
                "workflow_type": wf.workflow_type, "task_queue": wf.task_queue,
                "status": wf.status.name.lower() if wf.status else None,
                "start_time": _ts(wf.start_time), "close_time": _ts(wf.close_time),
                "history_length": wf.history_length,
            })
        return {"namespace": namespace, "query": query, "count": min(len(rows), cap),
                "truncated": len(rows) > cap, "workflows": rows[:cap]}
    return await _result(run())


@mcp.tool()
async def workflow_summary(workflow_id: str, run_id: str = "",
                           namespace: str = "") -> str:
    """Summarise one workflow run: status, pending activities, per-activity counts,
    retries and failure messages. Inputs, results and heartbeat payloads are not read.

    Args:
        workflow_id: The workflow id.
        run_id: Optional run id (default: the latest run).
        namespace: Temporal namespace (default: the first configured one).

    Returns {namespace, workflow_id, run_id, workflow_type, task_queue, status,
    start_time, close_time, history_length, pending_activities:[...], history:{...}}.
    History is read up to 2000 events; history.history_truncated says if it was cut.
    """
    namespace = namespace or NAMESPACES[0]

    async def run():
        tr.check_name(workflow_id, "workflow_id")
        if run_id:
            tr.check_name(run_id, "run_id")
        client = await _client(namespace)
        handle = client.get_workflow_handle(workflow_id, run_id=run_id or None)
        desc = await handle.describe(rpc_timeout=RPC_TIMEOUT)
        pending = [MessageToDict(p) for p in desc.raw_description.pending_activities]
        events, truncated = [], False
        async for event in handle.fetch_history_events(page_size=500, rpc_timeout=RPC_TIMEOUT):
            if len(events) >= tr.MAX_HISTORY_EVENTS:
                truncated = True
                break
            events.append(MessageToDict(event))
        return {
            "namespace": namespace, "workflow_id": desc.id, "run_id": desc.run_id,
            "workflow_type": desc.workflow_type, "task_queue": desc.task_queue,
            "status": desc.status.name.lower() if desc.status else None,
            "start_time": _ts(desc.start_time), "close_time": _ts(desc.close_time),
            "history_length": desc.history_length,
            "pending_activities": tr.summarize_pending(pending),
            "history": tr.summarize_history(events, truncated),
        }
    return await _result(run())


@mcp.tool()
async def list_schedules(namespace: str = "") -> str:
    """List schedules with their recent and next runs.

    Args:
        namespace: Temporal namespace (default: the first configured one).

    Returns {namespace, count, schedules:[{schedule_id, workflow_type, paused, note,
    recent_actions:[{scheduled_at, started_at, workflow_id}], next_action_times:[...]}]}.
    """
    namespace = namespace or NAMESPACES[0]

    async def run():
        client = await _client(namespace)
        rows = []
        async for s in await client.list_schedules(page_size=100, rpc_timeout=RPC_TIMEOUT):
            if len(rows) >= 200:
                break
            info, sched = s.info, s.schedule
            action = getattr(sched, "action", None) if sched else None
            state = getattr(sched, "state", None) if sched else None
            rows.append({
                "schedule_id": s.id,
                "workflow_type": getattr(action, "workflow", None),
                "paused": getattr(state, "paused", None),
                "note": tr.redact(getattr(state, "note", "") or ""),
                "recent_actions": [{
                    "scheduled_at": _ts(a.scheduled_at), "started_at": _ts(a.started_at),
                    "workflow_id": getattr(a.action, "workflow_id", None),
                } for a in (info.recent_actions if info else [])][-5:],
                "next_action_times": [_ts(t) for t in (info.next_action_times if info else [])][:5],
            })
        return {"namespace": namespace, "count": len(rows), "schedules": rows}
    return await _result(run())


@mcp.tool()
async def task_queue_pollers(task_queue: str, namespace: str = "") -> str:
    """Show which workers poll a task queue, for workflow and activity tasks, and when
    each last polled - to check that the workers are alive.

    Args:
        task_queue: The task queue name.
        namespace: Temporal namespace (default: the first configured one).

    Returns {namespace, task_queue, workflow:[{identity, last_access_time}],
    activity:[...], alive: bool (any poller seen in the last 5 minutes)}.
    """
    namespace = namespace or NAMESPACES[0]

    async def run():
        tr.check_name(task_queue, "task_queue")
        client = await _client(namespace)
        out = {"namespace": namespace, "task_queue": task_queue}
        now = datetime.now(timezone.utc)
        alive = False
        for label, kind in (("workflow", TaskQueueType.TASK_QUEUE_TYPE_WORKFLOW),
                            ("activity", TaskQueueType.TASK_QUEUE_TYPE_ACTIVITY)):
            resp = await client.workflow_service.describe_task_queue(
                DescribeTaskQueueRequest(namespace=namespace, task_queue=TaskQueue(name=task_queue),
                                         task_queue_type=kind),
                timeout=RPC_TIMEOUT)
            pollers = []
            for p in resp.pollers[:50]:
                seen = p.last_access_time.ToDatetime(tzinfo=timezone.utc) if p.HasField("last_access_time") else None
                alive = alive or bool(seen and now - seen < timedelta(minutes=5))
                pollers.append({"identity": p.identity, "last_access_time": _ts(seen)})
            out[label] = pollers
        out["alive"] = alive
        return out
    return await _result(run())


if __name__ == "__main__":
    logger.info("Starting Temporal MCP server on port %s (namespaces %s)", MCP_PORT, ",".join(NAMESPACES))
    mcp.run(transport="streamable-http")
