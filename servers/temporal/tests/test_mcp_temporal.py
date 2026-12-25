"""Temporal server: bounds, query building, read-only JWT checks, history summaries,
redaction, and a static check that server.py makes only read calls. Stdlib only."""
import ast
import base64
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone

IMAGE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(IMAGE))
import temporal_reads as tr  # noqa: E402

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
ISSUER = "https://vault.example.com/v1/identity/oidc"
READ = ["orders:read", "billing:read"]


def jwt(claims):
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJSUzI1NiJ9.{body}.c2lnbmF0dXJl"


def claims(**over):
    base = {"iss": ISSUER, "aud": "client-1", "permissions": list(READ),
            "iat": 1_000_000, "exp": 1_000_900}
    base.update(over)
    return base


class Bounds(unittest.TestCase):
    def test_window(self):
        self.assertEqual(tr.parse_window("6h"), timedelta(hours=6))
        self.assertEqual(tr.parse_window("7d"), timedelta(days=7))
        for bad in ("8d", "0m", "", "1w", "-1h", "1h; drop"):
            with self.assertRaises(tr.BoundsError, msg=bad):
                tr.parse_window(bad)

    def test_names_refuse_query_syntax(self):
        self.assertEqual(tr.check_name("orders-worker", "q"), "orders-worker")
        for bad in ('x" OR 1=1', "a b", "", "x" * 201, "'x'"):
            with self.assertRaises(tr.BoundsError, msg=bad):
                tr.check_name(bad, "q")

    def test_namespace_allowlist(self):
        self.assertEqual(tr.check_namespace("orders", ("orders",)), "orders")
        with self.assertRaises(tr.BoundsError):
            tr.check_namespace("temporal-system", ("orders",))

    def test_limit(self):
        self.assertEqual(tr.clamp_limit(200, 200), 200)
        for bad in (0, 201, "5"):
            with self.assertRaises(tr.BoundsError):
                tr.clamp_limit(bad, 200)


class Query(unittest.TestCase):
    def test_closed_status_uses_close_time(self):
        q = tr.list_query("orders", "failed", timedelta(hours=24), NOW)
        self.assertEqual(q, 'TaskQueue = "orders" AND ExecutionStatus = "Failed" '
                            'AND CloseTime > "2026-12-01T12:00:00Z"')

    def test_long_running(self):
        q = tr.list_query("", "running", timedelta(days=2), NOW, timedelta(hours=2))
        self.assertEqual(q, 'ExecutionStatus = "Running" AND StartTime > "2026-11-30T12:00:00Z" '
                            'AND StartTime < "2026-12-02T10:00:00Z"')

    def test_unknown_status(self):
        with self.assertRaises(tr.BoundsError):
            tr.list_query("", "paused", timedelta(hours=1), NOW)


class Jwt(unittest.TestCase):
    def check(self, token, permissions=READ, now=1_000_010):
        return tr.check_jwt(token, ISSUER, "client-1", permissions, 900, now, 120)

    def test_read_token_accepted(self):
        self.assertEqual(self.check(jwt(claims())), 1_000_900)

    def test_write_or_admin_grant_refused(self):
        for perms in (["orders:write"], READ + ["orders:admin"], ["orders:read"]):
            with self.assertRaises(tr.Unauthorized, msg=perms):
                self.check(jwt(claims(permissions=perms)))
        with self.assertRaises(tr.Unauthorized):
            self.check(jwt(claims(permissions=["orders:write"])), permissions=["orders:write"])

    def test_shape_issuer_audience_lifetime_time(self):
        for token in ("abc", jwt(claims(iss="https://evil")), jwt(claims(aud="other")),
                      jwt(claims(exp=1_003_600)), "a.!!!.c"):
            with self.assertRaises(tr.Unauthorized):
                self.check(token)
        with self.assertRaises(tr.Unauthorized):
            self.check(jwt(claims()), now=1_000_800)  # inside the stop margin


class History(unittest.TestCase):
    def test_summary_counts_retries_failures_and_no_payloads(self):
        events = [
            {"eventId": "1", "eventType": "EVENT_TYPE_WORKFLOW_EXECUTION_STARTED",
             "workflowExecutionStartedEventAttributes": {"input": {"payloads": [{"data": "c2VjcmV0"}]}}},
            {"eventId": "5", "eventType": "EVENT_TYPE_ACTIVITY_TASK_SCHEDULED",
             "activityTaskScheduledEventAttributes": {"activityType": {"name": "call_model"}}},
            {"eventId": "6", "eventType": "EVENT_TYPE_ACTIVITY_TASK_STARTED",
             "activityTaskStartedEventAttributes": {"scheduledEventId": "5", "attempt": 3,
                                                    "lastFailure": {"message": "429 token=abc123"}}},
            {"eventId": "7", "eventType": "EVENT_TYPE_ACTIVITY_TASK_FAILED",
             "activityTaskFailedEventAttributes": {"scheduledEventId": "5",
                                                   "failure": {"message": "boom", "cause": {"message": "Authorization: Bearer xyz.abc"}}}},
            {"eventId": "8", "eventType": "EVENT_TYPE_TIMER_STARTED"},
            {"eventId": "9", "eventType": "EVENT_TYPE_WORKFLOW_EXECUTION_FAILED",
             "workflowExecutionFailedEventAttributes": {"failure": {"message": "gave up"}}},
        ]
        s = tr.summarize_history(events, truncated=False)
        self.assertEqual(s["result"], "failed")
        self.assertEqual(s["activities"]["call_model"]["max_attempt"], 3)
        self.assertEqual(s["activities"]["call_model"]["failed"], 1)
        self.assertEqual(s["retried_activities"], ["call_model"])
        self.assertEqual(s["timers"], 1)
        text = json.dumps(s)
        self.assertNotIn("c2VjcmV0", text)
        self.assertNotIn("abc123", text)
        self.assertNotIn("xyz.abc", text)
        self.assertIn("gave up", text)

    def test_pending(self):
        p = tr.summarize_pending([{"activityId": "1", "activityType": {"name": "fetch"},
                                   "state": "PENDING_ACTIVITY_STATE_STARTED", "attempt": 2,
                                   "heartbeatDetails": {"payloads": [{"data": "eA=="}]},
                                   "lastFailure": {"message": "password=hunter2"}}])
        self.assertEqual(p[0]["state"], "started")
        self.assertNotIn("heartbeat_details", p[0])
        self.assertNotIn("hunter2", json.dumps(p))


class Redact(unittest.TestCase):
    def test_shapes_and_clip(self):
        for secret in ("hvs.AAAAAAAAAAAAAAAAAAAAAAAAAAAA", "AKIA" + "ABCDEFGHIJKLMNOP",
                       "https://u:p@host/x", "sk-abcdefghijklmnopqrstu"):
            self.assertNotIn(secret, tr.redact(f"x {secret} y"))
        self.assertTrue(tr.redact("a" * 5000).endswith("chars clipped]"))


class ReadOnlyServer(unittest.TestCase):
    """server.py may call only the read RPCs it declares; no write verb appears as a call."""
    FORBIDDEN = {"signal", "signal_with_start_workflow", "terminate", "cancel", "reset",
                 "start_workflow", "execute_workflow", "execute_update", "start_update",
                 "create_schedule", "get_schedule_handle", "delete", "update", "trigger",
                 "pause", "unpause", "backfill", "query", "request_cancel_workflow_execution",
                 "terminate_workflow_execution", "reset_workflow_execution",
                 "signal_workflow_execution", "delete_schedule", "patch_schedule"}

    def setUp(self):
        self.tree = ast.parse((IMAGE / "server.py").read_text())
        allowed = None
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "ALLOWED_RPCS" for t in node.targets):
                allowed = {e.value for e in node.value.args[0].elts}
        self.allowed = allowed

    def test_allowed_set_is_read_only(self):
        self.assertIsNotNone(self.allowed)
        self.assertFalse(self.allowed & self.FORBIDDEN)

    def test_no_forbidden_calls(self):
        calls = {n.func.attr for n in ast.walk(self.tree)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        self.assertFalse(calls & self.FORBIDDEN, calls & self.FORBIDDEN)
        temporal_calls = calls & ({"list_workflows", "get_workflow_handle", "describe",
                                   "fetch_history_events", "list_schedules",
                                   "describe_task_queue"} | self.FORBIDDEN)
        self.assertLessEqual(temporal_calls, self.allowed)

    def test_tools_match_smoke(self):
        tools = sorted(f.name for f in ast.walk(self.tree)
                       if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
                       and any("tool" in ast.unparse(d) for d in f.decorator_list))
        smoke = (IMAGE / "smoke.sh").read_text()
        listed = smoke.split("mcp_tools 8080 \\\n", 1)[1].split("\n", 1)[0].split()
        self.assertEqual(tools, sorted(listed))


class Settings(unittest.TestCase):
    """Each case imports server.py in a fresh interpreter: the settings are read at import."""

    def load(self, **env):
        base = {k: v for k, v in os.environ.items() if not k.startswith(("TEMPORAL_", "VAULT_"))}
        base.update({"TEMPORAL_ADDRESS": "127.0.0.1:9", "PYTHONPATH": str(IMAGE)}, **env)
        return subprocess.run([sys.executable, "-c", "import server; print(server.TLS, server._tls())"],
                              env=base, capture_output=True, text=True, timeout=60)

    def setUp(self):
        if importlib.util.find_spec("temporalio") is None or importlib.util.find_spec("mcp") is None:
            self.skipTest("temporalio or mcp not installed")

    def test_plain_connection_is_the_default(self):
        result = self.load()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ["False", "False"])

    def test_a_token_is_never_sent_without_tls(self):
        for env in ({"TEMPORAL_AUTH": "api-key", "TEMPORAL_API_KEY": "fixture"},
                    {"TEMPORAL_AUTH": "vault", "VAULT_ADDR": "https://vault.example.com",
                     "TEMPORAL_JWT_ROLE": "reader"}):
            with self.subTest(auth=env["TEMPORAL_AUTH"]):
                result = self.load(**env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("needs TLS", result.stderr)
                result = self.load(**env, TEMPORAL_TLS="true")
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_incomplete_settings_are_refused(self):
        for env, message in (({"TEMPORAL_AUTH": "token"}, "must be none, api-key or vault"),
                             ({"TEMPORAL_AUTH": "api-key", "TEMPORAL_TLS": "true"}, "TEMPORAL_API_KEY"),
                             ({"TEMPORAL_AUTH": "vault", "TEMPORAL_TLS": "true"}, "VAULT_ADDR is required"),
                             ({"TEMPORAL_TLS_CERT_FILE": "/x"}, "or neither"),
                             ({"TEMPORAL_ADDRESS": ""}, "TEMPORAL_ADDRESS is required")):
            with self.subTest(env=env):
                result = self.load(**env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)


if __name__ == "__main__":
    unittest.main()
