"""Stdlib-only helpers for mcp-temporal: bounds, query building, JWT shape checks,
history summaries and redaction. Kept free of the Temporal SDK so the tests run on
a bare Python."""
import base64
import json
import re
from datetime import datetime, timedelta, timezone

MAX_WINDOW = timedelta(days=7)
MAX_WORKFLOWS = 200
MAX_HISTORY_EVENTS = 2000
MAX_FAILURES = 20
MAX_TEXT = 1000

STATUSES = {
    "running": "Running",
    "completed": "Completed",
    "failed": "Failed",
    "canceled": "Canceled",
    "terminated": "Terminated",
    "continued_as_new": "ContinuedAsNew",
    "timed_out": "TimedOut",
}

# Temporal task queue and workflow ids are free-form strings; accept the conservative
# subset so nothing reaches a visibility query unescaped.
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,199}$")
DURATION = re.compile(r"^(\d{1,4})([mhd])$")


class BoundsError(ValueError):
    """A request outside the server's bounds. Reported to the caller, never raised to MCP."""


def parse_window(window: str) -> timedelta:
    m = DURATION.match(window or "")
    if not m:
        raise BoundsError("window must look like 30m, 6h or 2d")
    amount, unit = int(m.group(1)), m.group(2)
    delta = {"m": timedelta(minutes=amount), "h": timedelta(hours=amount),
             "d": timedelta(days=amount)}[unit]
    if delta <= timedelta(0) or delta > MAX_WINDOW:
        raise BoundsError("window must be between 1m and 7d")
    return delta


def check_name(value: str, what: str) -> str:
    if not isinstance(value, str) or not NAME.match(value):
        raise BoundsError(f"{what} must match {NAME.pattern}")
    return value


def check_namespace(namespace: str, allowed: tuple) -> str:
    if namespace not in allowed:
        raise BoundsError(f"namespace must be one of {', '.join(allowed)}")
    return namespace


def clamp_limit(limit: int, maximum: int) -> int:
    if not isinstance(limit, int) or limit < 1 or limit > maximum:
        raise BoundsError(f"limit must be 1-{maximum}")
    return limit


def _rfc3339(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def list_query(task_queue: str, status: str, window: timedelta, now: datetime,
               long_running: timedelta | None = None) -> str:
    """A visibility query. Every value is validated first, so quoting is safe."""
    if status not in STATUSES:
        raise BoundsError(f"status must be one of {', '.join(STATUSES)}")
    parts = []
    if task_queue:
        parts.append(f'TaskQueue = "{check_name(task_queue, "task_queue")}"')
    parts.append(f'ExecutionStatus = "{STATUSES[status]}"')
    if status == "running":
        # Long-running: started before (now - threshold) and still open; the window bounds
        # how far back we look so the query stays cheap.
        threshold = long_running or timedelta(0)
        parts.append(f'StartTime > "{_rfc3339(now - window)}"')
        if threshold > timedelta(0):
            parts.append(f'StartTime < "{_rfc3339(now - threshold)}"')
    else:
        parts.append(f'CloseTime > "{_rfc3339(now - window)}"')
    return " AND ".join(parts)


# --- redaction ----------------------------------------------------------------------

_SECRETS = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]+"), r"\1\2 [REDACTED]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "[REDACTED-JWT]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|secret_id|role_id)(\"?\s*[:=]\s*\"?)[^\s\"',}]+"), r"\1\2[REDACTED]"),
    (re.compile(r"\bhv[sbr]\.[A-Za-z0-9_-]{20,}"), "[REDACTED-VAULT-TOKEN]"),
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"), "[REDACTED-API-KEY]"),
    (re.compile(r"(?i)(https?://)[^/\s:@]+:[^/\s@]+@"), r"\1[REDACTED]@"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S), "[REDACTED-PRIVATE-KEY]"),
]


def redact(text) -> str:
    if text is None:
        return ""
    text = str(text)
    for pattern, replacement in _SECRETS:
        text = pattern.sub(replacement, text)
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT] + f"... [{len(text) - MAX_TEXT} chars clipped]"
    return text


# --- JWT lease shape ------------------------------------------------------------------

class Unauthorized(RuntimeError):
    pass


def check_jwt(token, issuer: str, audience: str, permissions: list, lifetime: int,
              now: float, stop_margin: int) -> int:
    """Bound the lease shape; Temporal verifies the signature.

    The permissions must be exactly the read grants this server asks for: a token that
    carries write or admin for any namespace is refused rather than used.
    """
    parts = token.split(".") if isinstance(token, str) and len(token) <= 16384 else []
    if len(parts) != 3:
        raise Unauthorized("jwt-shape")
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except ValueError:
        raise Unauthorized("jwt-shape") from None
    if (not isinstance(claims, dict) or claims.get("iss") != issuer or claims.get("aud") != audience
            or sorted(claims.get("permissions") or []) != sorted(permissions)):
        raise Unauthorized("jwt-claims")
    if any(not p.endswith(":read") for p in permissions):
        raise Unauthorized("jwt-not-read-only")
    issued, expires = claims.get("iat"), claims.get("exp")
    if type(issued) is not int or type(expires) is not int or expires - issued != lifetime:
        raise Unauthorized("jwt-lifetime")
    if not now - 60 <= issued <= now + 30 or expires - now <= stop_margin:
        raise Unauthorized("jwt-time")
    return expires


# --- history summary ------------------------------------------------------------------

def _event_type(event: dict) -> str:
    t = event.get("eventType", "")
    return t.removeprefix("EVENT_TYPE_") if isinstance(t, str) else str(t)


def _failure_message(failure: dict | None) -> str:
    if not isinstance(failure, dict):
        return ""
    message = failure.get("message", "")
    cause = failure.get("cause")
    if isinstance(cause, dict) and cause.get("message"):
        message = f"{message} (cause: {cause.get('message')})"
    return redact(message)


def summarize_history(events: list, truncated: bool) -> dict:
    """Activities, failures and retries from history events (protobuf JSON dicts).

    Payloads (inputs, results, heartbeat details) are never read or returned.
    """
    scheduled = {}  # scheduledEventId -> activity type
    activities = {}
    failures = []
    timers = 0
    workflow_result = None
    for event in events:
        kind = _event_type(event)
        eid = str(event.get("eventId", ""))
        when = event.get("eventTime", "")
        if kind == "ACTIVITY_TASK_SCHEDULED":
            attrs = event.get("activityTaskScheduledEventAttributes", {})
            name = (attrs.get("activityType") or {}).get("name", "?")
            scheduled[eid] = name
            activities.setdefault(name, {"scheduled": 0, "completed": 0, "failed": 0,
                                         "timed_out": 0, "canceled": 0, "max_attempt": 0})
            activities[name]["scheduled"] += 1
        elif kind in ("ACTIVITY_TASK_STARTED",):
            attrs = event.get("activityTaskStartedEventAttributes", {})
            name = scheduled.get(str(attrs.get("scheduledEventId", "")), "?")
            attempt = int(attrs.get("attempt", 1) or 1)
            if name in activities:
                activities[name]["max_attempt"] = max(activities[name]["max_attempt"], attempt)
            if attrs.get("lastFailure") and len(failures) < MAX_FAILURES:
                failures.append({"time": when, "event": kind, "activity": name,
                                 "attempt": attempt,
                                 "message": _failure_message(attrs.get("lastFailure"))})
        elif kind in ("ACTIVITY_TASK_COMPLETED", "ACTIVITY_TASK_FAILED",
                      "ACTIVITY_TASK_TIMED_OUT", "ACTIVITY_TASK_CANCELED"):
            key = {"ACTIVITY_TASK_COMPLETED": "completed", "ACTIVITY_TASK_FAILED": "failed",
                   "ACTIVITY_TASK_TIMED_OUT": "timed_out", "ACTIVITY_TASK_CANCELED": "canceled"}[kind]
            attr_key = {"completed": "activityTaskCompletedEventAttributes",
                        "failed": "activityTaskFailedEventAttributes",
                        "timed_out": "activityTaskTimedOutEventAttributes",
                        "canceled": "activityTaskCanceledEventAttributes"}[key]
            attrs = event.get(attr_key, {})
            name = scheduled.get(str(attrs.get("scheduledEventId", "")), "?")
            if name in activities:
                activities[name][key] += 1
            if key in ("failed", "timed_out") and len(failures) < MAX_FAILURES:
                failures.append({"time": when, "event": kind, "activity": name,
                                 "message": _failure_message(attrs.get("failure"))})
        elif kind == "TIMER_STARTED":
            timers += 1
        elif kind in ("WORKFLOW_EXECUTION_FAILED", "WORKFLOW_EXECUTION_TIMED_OUT",
                      "WORKFLOW_EXECUTION_TERMINATED", "WORKFLOW_EXECUTION_CANCELED",
                      "WORKFLOW_EXECUTION_COMPLETED", "WORKFLOW_EXECUTION_CONTINUED_AS_NEW"):
            workflow_result = kind.removeprefix("WORKFLOW_EXECUTION_").lower()
            if kind == "WORKFLOW_EXECUTION_FAILED" and len(failures) < MAX_FAILURES:
                attrs = event.get("workflowExecutionFailedEventAttributes", {})
                failures.append({"time": when, "event": kind,
                                 "message": _failure_message(attrs.get("failure"))})
            if kind == "WORKFLOW_EXECUTION_TERMINATED":
                attrs = event.get("workflowExecutionTerminatedEventAttributes", {})
                failures.append({"time": when, "event": kind,
                                 "message": redact(attrs.get("reason", ""))})
        elif kind == "WORKFLOW_TASK_FAILED" and len(failures) < MAX_FAILURES:
            attrs = event.get("workflowTaskFailedEventAttributes", {})
            failures.append({"time": when, "event": kind, "cause": attrs.get("cause", ""),
                             "message": _failure_message(attrs.get("failure"))})
    return {
        "events_read": len(events),
        "history_truncated": truncated,
        "result": workflow_result or "open",
        "activities": activities,
        "retried_activities": sorted(n for n, a in activities.items() if a["max_attempt"] > 1),
        "timers": timers,
        "failures": failures,
        "failures_capped": len(failures) >= MAX_FAILURES,
    }


def summarize_pending(pending: list) -> list:
    """Pending activities from DescribeWorkflowExecution (protobuf JSON dicts), no payloads."""
    out = []
    for p in pending[:50]:
        out.append({
            "activity_id": p.get("activityId", ""),
            "activity_type": (p.get("activityType") or {}).get("name", ""),
            "state": str(p.get("state", "")).removeprefix("PENDING_ACTIVITY_STATE_").lower(),
            "attempt": p.get("attempt", 0),
            "maximum_attempts": p.get("maximumAttempts", 0),
            "last_started_time": p.get("lastStartedTime", ""),
            "last_heartbeat_time": p.get("lastHeartbeatTime", ""),
            "next_attempt_schedule_time": p.get("nextAttemptScheduleTime", ""),
            "last_worker_identity": p.get("lastWorkerIdentity", ""),
            "last_failure": _failure_message(p.get("lastFailure")),
        })
    return out
