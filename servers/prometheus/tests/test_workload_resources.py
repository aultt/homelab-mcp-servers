"""Unit tests for the fixed right-sizing reads. Stdlib only, no Prometheus."""
import importlib.util
from pathlib import Path
import re
import unittest

SPEC = importlib.util.spec_from_file_location(
    "tested_workload_resources", Path(__file__).resolve().parents[1] / "workload_resources.py")
wr = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wr)


def vector(*rows):
    return {"resultType": "vector",
            "result": [{"metric": labels, "value": [0, str(value)]} for labels, value in rows]}


class FakeProm:
    """Answers each query by which key of workload_queries it is."""

    def __init__(self, answers):
        self.answers = answers
        self.seen = []

    def __call__(self, promql):
        self.seen.append(promql)
        for key, value in self.answers.items():
            if key(promql):
                return value
        return vector()


def balanced(promql):
    depth = 0
    for ch in promql:
        depth += {"(": 1, ")": -1}.get(ch, 0)
        if depth < 0:
            return False
    return depth == 0


class ValidationTests(unittest.TestCase):
    def test_rejects_promql_injection(self):
        for bad in ('apps"}', 'apps",namespace=~".*', "Apps", "a b", "", "x" * 64, "-apps"):
            with self.assertRaises(ValueError, msg=bad):
                wr.check_namespace(bad)
        for bad in ('web"} or vector(1)', "web\\", "Web", "web_1", ""):
            with self.assertRaises(ValueError, msg=bad):
                wr.check_workload(bad)
        self.assertEqual(wr.check_workload("web.ingest"), "web.ingest")

    def test_window_is_bounded(self):
        for ok in ("1h", "60m", "24h", "7d", "168h"):
            self.assertEqual(wr.check_window(ok), ok)
        for bad in ("30m", "8d", "1w", "0h", "1h]", "5m:1m", "", None, "1d offset 1d"):
            with self.assertRaises(ValueError, msg=bad):
                wr.check_window(bad)

    def test_top_throttled_arguments(self):
        prom = FakeProm({})
        for kwargs in ({"min_ratio": 0}, {"min_ratio": 1.5}, {"min_ratio": "x"},
                       {"limit": 0}, {"limit": 51}, {"limit": True}, {"namespace": 'a"'},
                       {"window": "30d"}):
            with self.assertRaises(ValueError, msg=kwargs):
                wr.top_throttled(prom, **kwargs)
        self.assertEqual(prom.seen, [])


class QueryShapeTests(unittest.TestCase):
    def test_every_query_parses_and_is_scoped(self):
        queries = wr.workload_queries("apps", "web", "7d")
        for key, promql in queries.items():
            self.assertTrue(balanced(promql), key)
            self.assertIn('namespace="apps"', promql, key)
            self.assertIn('workload="web"', promql, key)
            # Every caller-supplied value appears only inside a label matcher or range.
            self.assertEqual(set(re.findall(r"\[([^\]]+)\]", promql)) - {"5m", "7d", "7d:5m"}, set(), key)

    def test_cronjob_row_wins_over_job_row(self):
        owners = wr.owner_map('namespace="apps"', "1d")
        self.assertTrue(owners.startswith("topk by (namespace, pod) (1, "))
        first, second = owners.split(" or on (namespace, pod) ")
        self.assertIn('workload_type!="job"', first)
        self.assertIn('workload_type="job"', second)

    def test_top_throttled_query(self):
        promql = wr.top_throttled_query("24h", 0.1, "monitoring")
        self.assertTrue(balanced(promql))
        self.assertIn("container_cpu_cfs_throttled_periods_total", promql)
        self.assertIn(f"> {wr.MIN_PERIODS}", promql)
        self.assertTrue(promql.endswith(">= 0.1"))
        self.assertEqual(promql.count('namespace="monitoring"'), 6)
        self.assertNotIn("namespace=\"\"", wr.top_throttled_query("24h", 0.1))


def answers_for(queries, mapping):
    return {(lambda q, p=queries[k]: q == p): v for k, v in mapping.items()}


class WorkloadResourcesTests(unittest.TestCase):
    def test_assembles_one_row_per_container(self):
        q = wr.workload_queries("apps", "web", "7d")
        c = {"container": "web"}
        prom = FakeProm(answers_for(q, {
            "pods": vector(({"workload_type": "deployment"}, 2)),
            "cpu_p50": vector((c, 0.0002)), "cpu_p95": vector((c, 0.0004)),
            "cpu_max": vector((c, 0.002)),
            "memory_p50": vector((c, 15e6)), "memory_p95": vector((c, 17.5e6)),
            "memory_max": vector((c, 20.9e6)),
            "requests": vector(({"container": "web", "resource": "cpu"}, 0.01),
                               ({"container": "web", "resource": "memory"}, 16777216)),
            "limits": vector(({"container": "web", "resource": "cpu"}, 0.25),
                             ({"container": "web", "resource": "memory"}, 67108864)),
            "throttled_periods": vector((c, 4718.3)), "periods": vector((c, 41000)),
            "oom_events": vector((c, 0)), "restarts": vector((c, 1.0000001)),
            "last_terminated_reason": vector(({"container": "web", "reason": "Error"}, 1)),
        }))
        out = wr.workload_resources(prom, "apps", "web", "7d")
        self.assertEqual(len(prom.seen), len(q))
        self.assertEqual(out["pods_seen"], 2)
        self.assertEqual(out["workload_types"], ["deployment"])
        (row,) = out["containers"]
        self.assertEqual(row["cpu_cores"]["p95"], 0.0004)
        self.assertEqual(row["cpu_cores"]["limit"], 0.25)
        self.assertEqual(row["cpu_cores"]["p95_of_request"], 0.04)
        self.assertEqual(row["memory_bytes"]["max"], 20900000)
        self.assertEqual(row["memory_bytes"]["p95_of_limit"], 0.261)
        self.assertEqual(row["throttle"], {"ratio": 0.115, "throttled_periods": 4718, "periods": 41000})
        self.assertEqual((row["restarts"], row["oom_events"]), (1, 0))
        self.assertEqual(row["last_terminated_reasons"], ["Error"])

    def test_no_limit_means_no_ratio(self):
        q = wr.workload_queries("apps", "web", "1h")
        c = {"container": "web"}
        prom = FakeProm(answers_for(q, {
            "pods": vector(({"workload_type": "deployment"}, 1)),
            "cpu_p95": vector((c, 0.5)), "periods": vector((c, 0)),
        }))
        (row,) = wr.workload_resources(prom, "apps", "web", "1h")["containers"]
        self.assertIsNone(row["cpu_cores"]["p95_of_limit"])
        self.assertIsNone(row["throttle"]["ratio"])

    def test_unknown_workload_is_an_error_not_an_empty_report(self):
        prom = FakeProm({})
        out = wr.workload_resources(prom, "apps", "nope", "24h")
        self.assertIn("no pods of workload apps/nope", out["error"])
        self.assertEqual(len(prom.seen), 1)

    def test_nan_and_matrix_results(self):
        prom = FakeProm({(lambda q: True): vector(({"workload_type": "deployment"}, "NaN"))})
        self.assertIn("error", wr.workload_resources(prom, "apps", "web", "1h"))
        prom = FakeProm({(lambda q: True): {"resultType": "matrix", "result": []}})
        with self.assertRaises(ValueError):
            wr.workload_resources(prom, "apps", "web", "1h")


class TopThrottledTests(unittest.TestCase):
    def test_sorted_limited_and_joined_with_limits(self):
        def row(wl, ratio, ns="monitoring", c="main"):
            return ({"namespace": ns, "workload": wl, "workload_type": "deployment",
                     "container": c}, ratio)
        prom = FakeProm({
            (lambda q: "cfs_throttled" in q): vector(row("a", 0.2), row("b", 0.9), row("c", 0.5)),
            (lambda q: "resource_limits" in q): vector(row("b", 0.1)),
        })
        out = wr.top_throttled(prom, "24h", 0.1, "", 2)
        self.assertEqual(out["matched"], 3)
        self.assertEqual([r["workload"] for r in out["containers"]], ["b", "c"])
        self.assertEqual(out["containers"][0]["cpu_limit_cores"], 0.1)
        self.assertIsNone(out["containers"][1]["cpu_limit_cores"])
        self.assertIsNone(out["namespace"])

    def test_workload_type_is_lower_case_and_limit_still_joins(self):
        # The owner rule spells the CronJob type `CronJob`; the
        # limit lookup must still match on the rule's own spelling.
        labels = {"namespace": "monitoring", "workload": "assess", "workload_type": "CronJob",
                  "container": "main"}
        prom = FakeProm({
            (lambda q: "cfs_throttled" in q): vector((labels, 0.4)),
            (lambda q: "resource_limits" in q): vector((labels, 1.0)),
        })
        row = wr.top_throttled(prom, "24h", 0.1, "", 5)["containers"][0]
        self.assertEqual(row["workload_type"], "cronjob")
        self.assertEqual(row["cpu_limit_cores"], 1.0)


if __name__ == "__main__":
    unittest.main()
