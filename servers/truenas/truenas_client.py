"""TrueNAS SCALE JSON-RPC over WebSocket client (read-only).

SCALE 25.x deprecated REST v2.0 role enforcement: READONLY_ADMIN keys
receive 403 on REST endpoints, but JSON-RPC at wss://<host>/api/current
honors the role correctly.

One logged-in WebSocket is kept and reused for every call. The
client used to open a new connection and log in with the API key for each
tool call. TrueNAS's middlewared grew by about 0.13 MiB per such call, and
not at all in a minute with no calls, so the per-call login is the suspected
cause of that growth.

A reused connection can go stale: TrueNAS restarts, the socket idles out, or
the session is no longer authenticated. The client then reconnects, logs in
and retries the call once. Every method this server calls is a read, so the
retry is safe. A call that fails on a connection opened for it is not
retried, so a timeout costs one timeout, not two.

The sync websockets API is used on purpose: it needs no event loop, so it
works from FastMCP's tool handlers, which already run inside one.
"""
import json, logging, ssl, threading, time
from typing import Any, List, Optional
from urllib.parse import urlparse

from websockets.exceptions import ConnectionClosed
from websockets.sync.client import connect

logger = logging.getLogger(__name__)

# Failures that mean "this connection is unusable": reconnect and retry once.
_STALE = (ConnectionClosed, OSError, TimeoutError)


class TrueNasAuthError(Exception):
    """The API key was rejected at login. Never retried."""


def _not_authenticated(error: Any) -> bool:
    """True when a JSON-RPC error says the session is no longer logged in."""
    text = json.dumps(error) if not isinstance(error, str) else error
    return "ENOTAUTHENTICATED" in text or "Not authenticated" in text


class TrueNasClient:
    def __init__(self, base_url: str, api_key: str, verify_tls: bool = True, timeout: int = 30):
        parsed = urlparse(base_url)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        scheme = "wss" if parsed.scheme == "https" else "ws"
        self.url = f"{scheme}://{host}:{port}/api/current"
        self.api_key = api_key
        self.timeout = timeout
        if parsed.scheme == "https":
            self.ssl_ctx = ssl.create_default_context()
            if not verify_tls:
                self.ssl_ctx.check_hostname = False
                self.ssl_ctx.verify_mode = ssl.CERT_NONE
        else:
            self.ssl_ctx = None
        self._next_id = 0
        self._ws = None
        # One request at a time on the shared connection, so responses can't interleave.
        self._lock = threading.Lock()
        # Successful logins since start. Each one is a new TrueNAS session; tests read it.
        self.logins = 0

    def _id(self) -> int:
        self._next_id += 1
        return self._next_id

    def _rpc(self, ws, method: str, params: List[Any]) -> dict:
        """Send one request and return its response, skipping notifications."""
        rid = self._id()
        ws.send(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}))
        deadline = time.monotonic() + self.timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"no response to {method} within {self.timeout}s")
            msg = json.loads(ws.recv(timeout=remaining))
            if msg.get("id") == rid:
                return msg
            # A notification or an unrelated id: not ours, keep reading.

    def _open(self):
        ws = connect(self.url, ssl=self.ssl_ctx, open_timeout=self.timeout,
                     close_timeout=5, max_size=64 * 1024 * 1024)
        try:
            login = self._rpc(ws, "auth.login_with_api_key", [self.api_key])
        except BaseException:
            ws.close()
            raise
        if not login.get("result"):
            ws.close()
            raise TrueNasAuthError(f"TrueNAS auth failed: {login.get('error') or login}")
        self.logins += 1
        logger.info("TrueNAS session opened (logins since start: %d)", self.logins)
        return ws

    def _drop(self) -> None:
        ws, self._ws = self._ws, None
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass

    def call(self, method: str, params: Optional[List[Any]] = None) -> Any:
        params = params if params is not None else []
        with self._lock:
            for attempt in (1, 2):
                fresh = self._ws is None
                try:
                    if fresh:
                        self._ws = self._open()
                    resp = self._rpc(self._ws, method, params)
                except TrueNasAuthError:
                    self._drop()
                    raise
                except _STALE as e:
                    self._drop()
                    if fresh or attempt == 2:
                        raise Exception(f"TrueNAS {method} failed: {e}") from e
                    logger.warning("TrueNAS connection stale (%s); reconnecting", type(e).__name__)
                    continue
                error = resp.get("error")
                if error is not None and _not_authenticated(error) and not fresh and attempt == 1:
                    self._drop()
                    logger.warning("TrueNAS session no longer authenticated; logging in again")
                    continue
                if error is not None:
                    raise Exception(f"TrueNAS {method} error: {error}")
                return resp.get("result")
        raise Exception(f"TrueNAS {method} failed after reconnecting")
