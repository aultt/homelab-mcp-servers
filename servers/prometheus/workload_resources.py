"""Fixed right-sizing reads: per-workload usage against requests/limits, and the
most CPU-throttled containers.

The PromQL is built here from validated inputs only. Namespace and workload must
be DNS names and the window one of a bounded set of durations, so no caller text
reaches a query unescaped. Every read is an instant query.

Pods map to workloads through kube-prometheus-stack's recording rule
`namespace_workload_pod:kube_pod_owner:relabel`. That rule emits two rows for a
CronJob's pod (workload_type `job` with the Job's name, and `CronJob`), so the
non-job row wins and `job` is used only for a bare Job.
The rule spells the CronJob type `CronJob` and the others in lower case
(`deployment`, `statefulset`, `job`), so outputs report `workload_type` in lower case.

Stdlib only, so the unit tests run in CI without the image's dependencies.
"""

import math
import re
from typing import Callable, Dict, List, Optional, Tuple

OWNER_RULE = "namespace_workload_pod:kube_pod_owner:relabel"
CONTAINERS = 'container!="",container!="POD"'
# rate() window and subquery step for the CPU and memory percentiles.
STEP = "5m"
# top_throttled ignores containers with fewer CFS periods than this in the
# window: a few hundred milliseconds of runtime say nothing about the limit.
MIN_PERIODS = 100

_NAMESPACE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_WORKLOAD = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_WINDOW = re.compile(r"^([1-9][0-9]{0,3})([mhd])$")
_UNIT_SECONDS = {"m": 60, "h": 3600, "d": 86400}
MIN_WINDOW_SECONDS = 3600
MAX_WINDOW_SECONDS = 7 * 86400

Vector = List[Tuple[Dict[str, str], float]]
QueryFn = Callable[[str], dict]


def check_namespace(value: str) -> str:
    if not isinstance(value, str) or not _NAMESPACE.match(value):
        raise ValueError(f"namespace must be a DNS label, got {value!r}")
    return value


def check_workload(value: str) -> str:
    if not isinstance(value, str) or not _WORKLOAD.match(value):
        raise ValueError(f"workload must be a DNS name, got {value!r}")
    return value


def check_window(value: str) -> str:
    m = _WINDOW.match(value or "") if isinstance(value, str) else None
    if not m:
        raise ValueError(f"window must look like 1h, 24h or 7d, got {value!r}")
    seconds = int(m.group(1)) * _UNIT_SECONDS[m.group(2)]
    if not MIN_WINDOW_SECONDS <= seconds <= MAX_WINDOW_SECONDS:
        raise ValueError(f"window must be between 1h and 7d, got {value!r}")
    return value


def owner_map(selector: str, window: Optional[str] = None) -> str:
    """One (namespace, pod) -> (workload, workload_type) row per pod.

    With a window, every pod that existed during it; without, pods that exist
    at the evaluation time (used inside subqueries, where that is each step).
    """
    def rows(kind: str) -> str:
        sel = f"{OWNER_RULE}{{{kind}{',' + selector if selector else ''}}}"
        if window:
            sel = f"max_over_time({sel}[{window}])"
        return f"max by (namespace, pod, workload, workload_type) ({sel})"
    owners, bare_jobs = rows('workload_type!="job"'), rows('workload_type="job"')
    return f"topk by (namespace, pod) (1, {owners} or on (namespace, pod) {bare_jobs})"


def _kind(workload_type: str) -> str:
    """Workload type as callers see it: lower case, whatever the rule emitted."""
    return workload_type.lower()


def _join(expr: str, owners: str, labels: str = "") -> str:
    return f"{expr} * on (namespace, pod) group_left ({labels}) {owners}"


def _vector(query: QueryFn, promql: str) -> Vector:
    data = query(promql)
    if data.get("resultType") != "vector":
        raise ValueError(f"expected an instant vector, got {data.get('resultType')!r}")
    out = []
    for row in data.get("result", []):
        try:
            value = float(row["value"][1])
        except (KeyError, IndexError, TypeError, ValueError):
            continue
        if math.isnan(value) or math.isinf(value):
            continue
        out.append((row.get("metric", {}), value))
    return out


def _round(value: Optional[float], digits: int = 4) -> Optional[float]:
    return None if value is None else round(value, digits)


def _ratio(num: Optional[float], den: Optional[float]) -> Optional[float]:
    if num is None or not den:
        return None
    return round(num / den, 3)


def workload_queries(namespace: str, workload: str, window: str) -> Dict[str, str]:
    """The PromQL for workload_resources, by result key. Inputs must be checked."""
    sel = f'namespace="{namespace}",workload="{workload}"'
    ns = f'namespace="{namespace}"'
    pods_now = owner_map(sel)
    pods_window = owner_map(sel, window)
    cpu_rate = (f"max by (namespace, pod, container) "
                f"(rate(container_cpu_usage_seconds_total{{{ns},{CONTAINERS}}}[{STEP}]))")
    mem = (f"max by (namespace, pod, container) "
           f"(container_memory_working_set_bytes{{{ns},{CONTAINERS}}})")

    def over(fn: str, inner: str, q: str = "") -> str:
        sub = f"({_join(inner, pods_now)})[{window}:{STEP}]"
        args = f"{q}, {sub}" if q else sub
        return f"max by (container) ({fn}({args}))"

    def increase(metric: str) -> str:
        inner = (f"max by (namespace, pod, container) "
                 f"(increase({metric}{{{ns},{CONTAINERS}}}[{window}]))")
        return f"sum by (container) ({_join(inner, pods_window)})"

    def spec(metric: str) -> str:
        inner = f'{metric}{{{ns},resource=~"cpu|memory"}}'
        return f"max by (container, resource) ({_join(inner, pods_now)})"

    return {
        "pods": f"count by (workload_type) ({pods_window})",
        "cpu_p50": over("quantile_over_time", cpu_rate, "0.5"),
        "cpu_p95": over("quantile_over_time", cpu_rate, "0.95"),
        "cpu_max": over("max_over_time", cpu_rate),
        "memory_p50": over("quantile_over_time", mem, "0.5"),
        "memory_p95": over("quantile_over_time", mem, "0.95"),
        # Raw samples, not the 5m subquery, so a short spike still counts.
        "memory_max": (f"max by (container) ("
                       + _join(f"max by (namespace, pod, container) (max_over_time("
                               f"container_memory_working_set_bytes{{{ns},{CONTAINERS}}}[{window}]))",
                               pods_window) + ")"),
        "requests": spec("kube_pod_container_resource_requests"),
        "limits": spec("kube_pod_container_resource_limits"),
        "throttled_periods": increase("container_cpu_cfs_throttled_periods_total"),
        "periods": increase("container_cpu_cfs_periods_total"),
        "oom_events": increase("container_oom_events_total"),
        "restarts": increase("kube_pod_container_status_restarts_total"),
        "last_terminated_reason": (
            "max by (container, reason) ("
            + _join(f"(kube_pod_container_status_last_terminated_reason{{{ns}}} == 1)", pods_now)
            + ")"),
    }


def workload_resources(query: QueryFn, namespace: str, workload: str, window: str = "7d") -> dict:
    namespace = check_namespace(namespace)
    workload = check_workload(workload)
    window = check_window(window)
    queries = workload_queries(namespace, workload, window)

    pods = _vector(query, queries["pods"])
    if not pods:
        return {"error": f"no pods of workload {namespace}/{workload} in the last {window} "
                         f"(names come from {OWNER_RULE}; a CronJob is named without its Job suffix)"}

    containers: Dict[str, dict] = {}

    def row(name: str) -> dict:
        return containers.setdefault(name, {
            "container": name,
            "cpu_cores": {}, "memory_bytes": {},
            "throttle": {}, "restarts": 0, "oom_events": 0, "last_terminated_reasons": [],
        })

    for key, section, field in (
            ("cpu_p50", "cpu_cores", "p50"), ("cpu_p95", "cpu_cores", "p95"),
            ("cpu_max", "cpu_cores", "max"),
            ("memory_p50", "memory_bytes", "p50"), ("memory_p95", "memory_bytes", "p95"),
            ("memory_max", "memory_bytes", "max")):
        for labels, value in _vector(query, queries[key]):
            row(labels.get("container", ""))[section][field] = (
                _round(value, 5) if section == "cpu_cores" else int(value))

    for key in ("requests", "limits"):
        for labels, value in _vector(query, queries[key]):
            section = "cpu_cores" if labels.get("resource") == "cpu" else "memory_bytes"
            row(labels.get("container", ""))[section][key[:-1]] = (
                _round(value, 5) if section == "cpu_cores" else int(value))

    throttled = {l.get("container", ""): v for l, v in _vector(query, queries["throttled_periods"])}
    periods = {l.get("container", ""): v for l, v in _vector(query, queries["periods"])}
    for name in set(throttled) | set(periods):
        t, p = throttled.get(name), periods.get(name)
        row(name)["throttle"] = {"ratio": _ratio(t, p),
                                 "throttled_periods": None if t is None else int(round(t)),
                                 "periods": None if p is None else int(round(p))}

    for key in ("oom_events", "restarts"):
        for labels, value in _vector(query, queries[key]):
            row(labels.get("container", ""))[key] = int(round(value))
    for labels, _ in _vector(query, queries["last_terminated_reason"]):
        reasons = row(labels.get("container", ""))["last_terminated_reasons"]
        if labels.get("reason") and labels["reason"] not in reasons:
            reasons.append(labels["reason"])

    for c in containers.values():
        for section in ("cpu_cores", "memory_bytes"):
            s = c[section]
            if s.get("p95") is not None:
                s["p95_of_request"] = _ratio(s["p95"], s.get("request"))
                s["p95_of_limit"] = _ratio(s["p95"], s.get("limit"))
                s["max_of_limit"] = _ratio(s.get("max"), s.get("limit"))

    return {
        "namespace": namespace,
        "workload": workload,
        "workload_types": sorted({_kind(l.get("workload_type", "")) for l, _ in pods}),
        "pods_seen": int(sum(v for _, v in pods)),
        "window": window,
        "containers": sorted(containers.values(), key=lambda c: c["container"]),
        "notes": [
            f"CPU percentiles and max are of {STEP} average rates sampled every {STEP}; "
            "bursts shorter than that show in the throttle ratio, not in cpu max.",
            "throttle.ratio is throttled / total CFS periods over the window; it is "
            "None for a container with no CPU limit.",
            "requests and limits are the current values; restarts and oom_events count "
            "every pod of the workload seen in the window.",
        ],
    }


def top_throttled_query(window: str, min_ratio: float, namespace: str = "") -> str:
    selector = f'namespace="{namespace}",' if namespace else ""
    owners = owner_map(f'namespace="{namespace}"' if namespace else "", window)
    labels = "namespace, workload, workload_type, container"

    def total(metric: str) -> str:
        inner = (f"max by (namespace, pod, container) "
                 f"(increase({metric}{{{selector}{CONTAINERS}}}[{window}]))")
        return f"sum by ({labels}) ({_join(inner, owners, 'workload, workload_type')})"

    throttled = total("container_cpu_cfs_throttled_periods_total")
    periods = total("container_cpu_cfs_periods_total")
    return f"({throttled} / ({periods} > {MIN_PERIODS})) >= {min_ratio!r}"


def top_throttled(query: QueryFn, window: str = "24h", min_ratio: float = 0.05,
                  namespace: str = "", limit: int = 20) -> dict:
    window = check_window(window)
    if namespace:
        namespace = check_namespace(namespace)
    try:
        min_ratio = float(min_ratio)
    except (TypeError, ValueError):
        raise ValueError(f"min_ratio must be a number, got {min_ratio!r}") from None
    if not 0 < min_ratio <= 1:
        raise ValueError(f"min_ratio must be in (0, 1], got {min_ratio!r}")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 50:
        raise ValueError(f"limit must be an integer 1..50, got {limit!r}")

    rows = _vector(query, top_throttled_query(window, min_ratio, namespace))
    labels = "namespace, workload, workload_type, container"
    owners_now = owner_map(f'namespace="{namespace}"' if namespace else "")
    ns_sel = f'namespace="{namespace}",' if namespace else ""
    limits_q = (f"max by ({labels}) ("
                + _join(f'kube_pod_container_resource_limits{{{ns_sel}resource="cpu"}}',
                        owners_now, "workload, workload_type") + ")")
    cpu_limits = {tuple(l.get(k, "") for k in ("namespace", "workload", "workload_type", "container")): v
                  for l, v in _vector(query, limits_q)}

    rows.sort(key=lambda r: r[1], reverse=True)
    out = []
    for labels_, ratio in rows[:limit]:
        key = tuple(labels_.get(k, "") for k in ("namespace", "workload", "workload_type", "container"))
        out.append({"namespace": key[0], "workload": key[1], "workload_type": _kind(key[2]),
                    "container": key[3], "throttle_ratio": round(ratio, 3),
                    "cpu_limit_cores": _round(cpu_limits.get(key), 5)})
    return {"window": window, "min_ratio": min_ratio, "namespace": namespace or None,
            "matched": len(rows), "returned": len(out), "containers": out,
            "notes": [f"Containers with fewer than {MIN_PERIODS} CFS periods in the window are left out.",
                      "cpu_limit_cores is the current limit; None means the workload has no "
                      "running pod now or no CPU limit."]}
