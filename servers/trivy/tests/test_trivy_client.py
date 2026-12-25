import gc
import importlib.util
import json
from pathlib import Path
import sys
import tracemalloc
import types
import unittest
from unittest.mock import Mock, patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
# Exercise the shipped reader without kubeconfig, credentials or installed SDK.
SPEC = importlib.util.spec_from_file_location(
    "tested_trivy_client", Path(__file__).resolve().parents[1] / "trivy_client.py")
MODULE = importlib.util.module_from_spec(SPEC)
with patch.dict("sys.modules", {
    "kubernetes": types.SimpleNamespace(client=Mock(), config=Mock()),
}):
    SPEC.loader.exec_module(MODULE)
cve_compare = MODULE.cve_compare


def report(name, namespace="apps"):
    return {
        "metadata": {"name": name, "namespace": namespace,
                     "labels": {"trivy-operator.resource.name": name,
                                "trivy-operator.resource.kind": "Deployment"}},
        "report": {
            "vulnerabilities": [
                {"vulnerabilityID": "CVE-1", "severity": "HIGH", "resource": "pkg",
                 "fixedVersion": "2", "score": {"nvd": 8}},
                {"vulnerabilityID": "CVE-2", "severity": "LOW", "resource": "other"},
            ],
            "checks": [{"checkID": "failed", "severity": "HIGH", "success": False},
                       {"checkID": "passed", "severity": "HIGH", "success": True}],
            "secrets": [{"ruleID": "fixture", "match": "x" * 100}],
        },
        "status": {"summary": {"passCount": 1, "failCount": 1}},
    }


class TrivyPaginationTests(unittest.TestCase):
    def setUp(self):
        self.reader = MODULE.TrivyClient.__new__(MODULE.TrivyClient)
        self.reader.co = Mock()
        self.pages = [
            {"metadata": {"continue": "next"}, "items": [report("z")]},
            {"metadata": {}, "items": [report("a", "mcp")]},
        ]
        self.reader.co.list_cluster_custom_object.side_effect = self.pages
        self.reader.co.list_namespaced_custom_object.side_effect = self.pages

    def test_summary_censuses_all_pages_without_expanding_response(self):
        result = self.reader.vulnerability_summary("HIGH", None)
        self.assertEqual(result["total_findings"], 2)
        self.assertEqual(result["unique_cves"], 1)
        self.assertEqual(result["fixable_findings"], 2)
        self.assertEqual(result["by_namespace"], {"apps": 1, "mcp": 1})
        calls = self.reader.co.list_cluster_custom_object.call_args_list
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0].args, (MODULE.GROUP, MODULE.VERSION, "vulnerabilityreports"))
        self.assertEqual(calls[0].kwargs, {"limit": 25, "_request_timeout": (5, 30)})
        self.assertEqual(calls[1].kwargs["_continue"], "next")

    def test_namespaced_list_is_lazy_and_uses_continuation(self):
        reports = self.reader._list("configauditreports", "apps")
        self.reader.co.list_namespaced_custom_object.assert_not_called()
        self.assertEqual(next(reports)["metadata"]["name"], "z")
        self.assertEqual(self.reader.co.list_namespaced_custom_object.call_count, 1)
        self.assertEqual(next(reports)["metadata"]["name"], "a")
        self.assertEqual(list(reports), [])
        call = self.reader.co.list_namespaced_custom_object.call_args
        self.assertEqual(call.args, (MODULE.GROUP, MODULE.VERSION, "apps", "configauditreports"))
        self.assertEqual(call.kwargs["_continue"], "next")

    def test_finding_pages_preserve_sort_offsets_counts_and_score(self):
        # API pages need not arrive in the reader's report-name sort order.
        self.pages[0]["items"] = [report("z"), report("a")]
        result = self.reader.list_vulnerabilities(None, None, 2, 1)
        self.assertEqual(result["total_matching"], 6)
        self.assertEqual(result["by_namespace"], {"apps": 4, "mcp": 2})
        self.assertEqual(result["returned"], 2)
        self.assertTrue(result["truncated"])
        self.assertEqual([(v["namespace"], v["workload"], v["vuln_id"])
                          for v in result["findings"]],
                         [("apps", "a", "CVE-2"), ("apps", "z", "CVE-1")])
        self.assertEqual(result["findings"][1]["score"], {"nvd": 8})

    def test_legacy_unlimited_and_negative_offset(self):
        result = self.reader.list_vulnerabilities("HIGH", None, 0, -5)
        self.assertEqual(result["offset"], 0)
        self.assertEqual(result["returned"], 2)
        self.assertFalse(result["truncated"])

    def test_offset_past_end_retains_full_census(self):
        result = self.reader.list_vulnerabilities(None, None, 2, 20)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["total_matching"], 4)
        self.assertFalse(result["truncated"])

    def test_no_matching_findings_preserves_empty_envelope(self):
        result = self.reader.list_vulnerabilities("CRITICAL", None, 10)
        self.assertEqual(result, {
            "total_matching": 0, "returned": 0, "offset": 0, "limit": 10,
            "truncated": False, "by_namespace": {},
            # No apps/batch clients on this fixture: the lookup fails safe.
            "inactive_filter": "unavailable", "excluded_inactive_reports": 0,
            "findings": [],
        })

    def test_workload_on_second_page_and_early_stop(self):
        self.assertEqual(self.reader.get_workload_vulns("apps", "a")["metadata"]["name"], "a")
        self.reader.co.list_namespaced_custom_object.reset_mock(side_effect=True)
        self.reader.co.list_namespaced_custom_object.side_effect = self.pages
        self.assertEqual(self.reader.get_workload_vulns("apps", "z")["metadata"]["name"], "z")
        self.assertEqual(self.reader.co.list_namespaced_custom_object.call_count, 1)

    def test_all_other_readers_visit_later_pages(self):
        for method, args, plural in [
            ("list_config_audits", ("HIGH", None), "configauditreports"),
            ("list_exposed_secrets", (None,), "exposedsecretreports"),
            ("list_rbac_assessments", ("HIGH", None), "rbacassessmentreports"),
            ("list_infra_assessments", ("HIGH", None), "infraassessmentreports"),
            ("list_compliance_reports", (), "clustercompliancereports"),
        ]:
            with self.subTest(method=method):
                self.reader.co.list_cluster_custom_object.side_effect = self.pages
                result = getattr(self.reader, method)(*args)
                self.assertEqual(len(result), 2)
                self.assertEqual(self.reader.co.list_cluster_custom_object.call_args.args[-1], plural)
                if method == "list_exposed_secrets":
                    self.assertEqual(len(result[1]["match"]), 60)

    def test_later_page_failure_never_returns_partial_success(self):
        for method, args in [
            ("vulnerability_summary", (None, None)),
            ("list_vulnerabilities", (None, None, 1)),
        ]:
            with self.subTest(method=method):
                self.reader.co.list_cluster_custom_object.side_effect = [
                    self.pages[0], RuntimeError("expired snapshot")]
                with self.assertRaisesRegex(RuntimeError, "expired snapshot"):
                    getattr(self.reader, method)(*args)

    def test_empty_page_with_continuation_is_not_end(self):
        self.pages[0]["items"] = []
        self.assertEqual(self.reader.vulnerability_summary(None, None)["total_findings"], 2)

    def test_repeated_token_fails_closed(self):
        self.pages[1]["metadata"]["continue"] = "next"
        with self.assertRaisesRegex(RuntimeError, "repeated"):
            self.reader.vulnerability_summary(None, None)


def ns_obj(**kw):
    return types.SimpleNamespace(**kw)


def rs(name, replicas, namespace="apps"):
    return ns_obj(metadata=ns_obj(name=name, namespace=namespace),
                  spec=ns_obj(replicas=replicas))


def job(name, finished, active=0, namespace="apps", kind="Complete"):
    conds = [ns_obj(type=kind, status="True")] if finished else []
    return ns_obj(metadata=ns_obj(name=name, namespace=namespace),
                  status=ns_obj(conditions=conds, active=active))


def page(items, cont=None):
    return ns_obj(items=items, metadata=ns_obj(_continue=cont))


def kind_report(name, kind, namespace="apps"):
    rep = report(name, namespace)
    rep["metadata"]["labels"]["trivy-operator.resource.kind"] = kind
    return rep


class InactiveWorkloadTests(unittest.TestCase):
    """Reports for workloads that run nowhere are not live exposure."""

    def setUp(self):
        self.reader = MODULE.TrivyClient.__new__(MODULE.TrivyClient)
        self.reader.co = Mock()
        self.reader.apps = Mock()
        self.reader.batch = Mock()
        self.reports = [
            kind_report("shop-new", "ReplicaSet"),
            kind_report("shop-old", "ReplicaSet"),
            kind_report("probe-done", "Job"),
            kind_report("probe-running", "Job"),
            kind_report("valkey", "StatefulSet"),
        ]
        self.reader.co.list_cluster_custom_object.side_effect = (
            lambda *a, **k: {"metadata": {}, "items": self.reports})
        self.reader.co.list_namespaced_custom_object.side_effect = (
            lambda *a, **k: {"metadata": {}, "items": self.reports})
        rs_pages = [page([rs("shop-new", 1)], "more"), page([rs("shop-old", 0)])]
        self.reader.apps.list_replica_set_for_all_namespaces.side_effect = rs_pages
        self.reader.apps.list_namespaced_replica_set.side_effect = [
            page([rs("shop-new", 1), rs("shop-old", 0)])]
        jobs = page([job("probe-done", True), job("probe-running", False, active=1)])
        self.reader.batch.list_job_for_all_namespaces.return_value = jobs
        self.reader.batch.list_namespaced_job.return_value = jobs

    def workloads(self, result):
        return sorted(w["workload"] for w in result["top_workloads"])

    def test_summary_excludes_scaled_to_zero_and_finished_jobs(self):
        result = self.reader.vulnerability_summary("HIGH", None)
        self.assertEqual(self.workloads(result),
                         ["apps/probe-running", "apps/shop-new", "apps/valkey"])
        self.assertEqual(result["total_findings"], 3)
        self.assertEqual(result["inactive_filter"], "applied")
        self.assertEqual(result["excluded_inactive_reports"], 2)
        # ReplicaSet listing followed its continuation token.
        calls = self.reader.apps.list_replica_set_for_all_namespaces.call_args_list
        self.assertEqual(calls[1].kwargs["_continue"], "more")

    def test_include_inactive_restores_the_full_census(self):
        result = self.reader.vulnerability_summary("HIGH", None, include_inactive=True)
        self.assertEqual(result["total_findings"], 5)
        self.assertEqual(result["inactive_filter"], "disabled")
        self.assertEqual(result["excluded_inactive_reports"], 0)
        self.reader.apps.list_replica_set_for_all_namespaces.assert_not_called()

    def test_list_vulnerabilities_reports_exclusion(self):
        result = self.reader.list_vulnerabilities("HIGH", None, 10)
        self.assertEqual(result["total_matching"], 3)
        self.assertEqual(result["excluded_inactive_reports"], 2)
        self.assertNotIn("shop-old", {f["workload"] for f in result["findings"]})

    def test_namespace_scope_uses_namespaced_lists(self):
        result = self.reader.vulnerability_summary("HIGH", "apps")
        self.assertEqual(result["excluded_inactive_reports"], 2)
        self.reader.apps.list_namespaced_replica_set.assert_called_once()
        self.assertEqual(self.reader.apps.list_namespaced_replica_set.call_args.args, ("apps",))
        self.reader.apps.list_replica_set_for_all_namespaces.assert_not_called()

    def test_lookup_failure_excludes_nothing_and_says_so(self):
        self.reader.batch.list_job_for_all_namespaces.side_effect = RuntimeError("403")
        result = self.reader.vulnerability_summary("HIGH", None)
        self.assertEqual(result["total_findings"], 5)
        self.assertEqual(result["inactive_filter"], "unavailable")
        self.assertEqual(result["excluded_inactive_reports"], 0)

    def test_unset_replicas_is_active_and_failed_job_is_inactive(self):
        self.reader.apps.list_replica_set_for_all_namespaces.side_effect = [
            page([rs("shop-new", None), rs("shop-old", None)])]
        self.reader.batch.list_job_for_all_namespaces.return_value = page(
            [job("probe-done", True, kind="Failed"), job("probe-running", True, active=1)])
        result = self.reader.vulnerability_summary("HIGH", None)
        self.assertEqual(self.workloads(result),
                         ["apps/probe-running", "apps/shop-new", "apps/shop-old",
                          "apps/valkey"])

    def test_same_name_other_kind_or_namespace_is_kept(self):
        self.reports.append(kind_report("shop-old", "StatefulSet"))
        self.reports.append(kind_report("shop-old", "ReplicaSet", namespace="other"))
        result = self.reader.list_vulnerabilities("HIGH", None, 0)
        kept = {(f["namespace"], f["workload_kind"], f["workload"]) for f in result["findings"]}
        self.assertIn(("apps", "StatefulSet", "shop-old"), kept)
        self.assertIn(("other", "ReplicaSet", "shop-old"), kept)
        self.assertNotIn(("apps", "ReplicaSet", "shop-old"), kept)

    def test_workload_lookup_flags_inactive_instead_of_hiding(self):
        self.assertTrue(self.reader.get_workload_vulns("apps", "shop-old")["inactive"])
        self.reader.apps.list_namespaced_replica_set.side_effect = [
            page([rs("shop-new", 1), rs("shop-old", 0)])]
        self.assertFalse(self.reader.get_workload_vulns("apps", "shop-new")["inactive"])

    def test_report_age_and_image_come_before_the_bulky_fields(self):
        target = next(r for r in self.reports if r["metadata"]["name"] == "shop-old")
        target["report"]["updateTimestamp"] = "2026-11-18T17:33:10Z"
        target["report"]["artifact"] = {"repository": "r", "tag": "t", "digest": "sha256:d"}
        result = self.reader.get_workload_vulns("apps", "shop-old")
        self.assertEqual(result["report_updated_at"], "2026-11-18T17:33:10Z")
        self.assertEqual(result["image"]["digest"], "sha256:d")
        # Agents see only the first 8,000 characters of a result.
        self.assertEqual(list(result)[:2], ["report_updated_at", "image"])

    def test_missing_report_age_is_none_not_an_error(self):
        result = self.reader.get_workload_vulns("apps", "shop-old")
        self.assertIsNone(result["report_updated_at"])
        self.assertIsNone(result["image"])

    def test_exposed_secrets_name_the_workload_to_check(self):
        for report in self.reports:
            report["report"]["updateTimestamp"] = "2026-11-18T17:33:10Z"
        found = self.reader.list_exposed_secrets(None, include_inactive=True)
        self.assertTrue(found)
        for secret in found:
            self.assertTrue(secret["workload"])
            self.assertTrue(secret["workload_kind"])
            self.assertEqual(secret["report_updated_at"], "2026-11-18T17:33:10Z")

    def test_config_audits_and_secrets_skip_inactive(self):
        audits = self.reader.list_config_audits("HIGH", None)
        self.assertEqual(sorted({a["resource"] for a in audits}),
                         ["probe-running", "shop-new", "valkey"])
        self.reader.apps.list_replica_set_for_all_namespaces.side_effect = [
            page([rs("shop-old", 0)])]
        secrets = self.reader.list_exposed_secrets(None)
        self.assertEqual(len(secrets), 3)


class SyntheticMemoryTests(unittest.TestCase):
    @staticmethod
    def api_page(*args, **kwargs):
        start = int(kwargs.get("_continue", "0"))
        size = kwargs.get("limit", 150)
        end = min(start + size, 150)
        items = []
        for i in range(start, end):
            item = report(f"report-{i:04d}")
            item["report"]["vulnerabilities"] = [
                {"vulnerabilityID": f"CVE-{j}", "severity": "HIGH",
                 "resource": "pkg", "description": f"{i}-{j}-" + "d" * 2048}
                for j in range(100)
            ]
            items.append(item)
        # Model the SDK's HTTP JSON body + decoded objects, not shared fixture refs.
        return json.loads(json.dumps({
            "metadata": {"continue": str(end) if end < 150 else ""},
            "items": items,
        }))

    def peak(self, method):
        reader = MODULE.TrivyClient.__new__(MODULE.TrivyClient)
        reader.co = Mock()
        reader.co.list_cluster_custom_object.side_effect = self.api_page
        gc.collect()
        tracemalloc.start()
        try:
            if method == "summary":
                result = reader.vulnerability_summary(None, None)
                self.assertEqual(result["total_findings"], 15000)
            else:
                result = reader.list_vulnerabilities(None, None, 10)
                self.assertEqual(result["total_matching"], 15000)
                self.assertEqual(result["returned"], 10)
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    def test_summary_and_small_response_do_not_materialize_full_report_corpus(self):
        for method in ("summary", "findings"):
            with self.subTest(method=method):
                peak = self.peak(method)
                print(f"{method}: synthetic 15000-finding peak={peak / 1048576:.1f} MiB")
                # Unpaged baseline exceeds 90 MiB on this fixture. This is a
                # regression bound for traced allocations, not a production RSS claim.
                self.assertLess(peak, 40 * 1048576)


def image_report(name, server, repository, tag, digest, updated, vulns, namespace="apps"):
    return {
        "metadata": {"name": name, "namespace": namespace,
                     "labels": {"trivy-operator.resource.name": name,
                                "trivy-operator.resource.kind": "ReplicaSet"}},
        "report": {"registry": {"server": server},
                   "artifact": {"repository": repository, "tag": tag, "digest": digest},
                   "updateTimestamp": updated,
                   "vulnerabilities": [
                       {"vulnerabilityID": cve, "resource": pkg, "severity": sev}
                       for cve, pkg, sev in vulns]},
    }


OLD_D = "sha256:" + "a" * 64
NEW_D = "sha256:" + "b" * 64


class CompareImagesTests(unittest.TestCase):
    """compare_images reads existing reports only and shares cve_compare."""

    def reader(self, reports):
        reader = MODULE.TrivyClient.__new__(MODULE.TrivyClient)
        reader.co = Mock()
        reader.co.list_cluster_custom_object.return_value = {"items": reports, "metadata": {}}
        reader.co.list_namespaced_custom_object.return_value = {"items": reports, "metadata": {}}
        # compare_images must not consult workload activity: the old image usually
        # lives only in a ReplicaSet scaled to 0.
        reader.apps = Mock()
        reader.batch = Mock()
        return reader

    def corpus(self):
        return [
            image_report("rs-old", "registry.example.com", "platform/app", "old", OLD_D,
                         "2026-12-01T00:00:00Z",
                         [("CVE-FIX", "openssl", "CRITICAL"), ("CVE-KEEP", "zlib", "HIGH"),
                          ("CVE-LOW", "x", "LOW"), ("CVE-MOVE", "libA", "HIGH")]),
            image_report("rs-new", "registry.example.com", "platform/app", "new", NEW_D,
                         "2026-12-01T06:00:00Z",
                         [("CVE-NEW", "curl", "HIGH"), ("CVE-KEEP", "zlib", "HIGH"),
                          ("CVE-MOVE", "libB", "HIGH"), ("CVE-MED", "y", "MEDIUM")]),
            image_report("rs-other", "index.docker.io", "library/postgres",
                         "postgres:16-alpine", "sha256:" + "c" * 64,
                         "2026-12-01T00:00:00Z", [("CVE-PG", "pg", "HIGH")]),
        ]

    def test_fixed_introduced_unchanged_by_digest(self):
        reader = self.reader(self.corpus())
        result = reader.compare_images(f"registry.example.com/platform/app:old@{OLD_D}",
                                       f"registry.example.com/platform/app@{NEW_D}")
        self.assertNotIn("error", result)
        ids = lambda key: [(f["id"], f["package"]) for f in result[key]]
        self.assertEqual(ids("fixed"), [("CVE-FIX", "openssl"), ("CVE-MOVE", "libA")])
        self.assertEqual(ids("introduced"), [("CVE-MOVE", "libB"), ("CVE-NEW", "curl")])
        self.assertEqual(ids("unchanged"), [("CVE-KEEP", "zlib")])
        self.assertEqual((result["fixed_count"], result["introduced_count"],
                          result["unchanged_count"]), (2, 2, 1))
        self.assertEqual(result["old"]["counts"], {"CRITICAL": 1, "HIGH": 2})
        self.assertEqual(result["new"]["counts"], {"CRITICAL": 0, "HIGH": 3})
        self.assertEqual(result["fixed"][0]["severity"], "CRITICAL")
        self.assertEqual(result["old"]["report"], "apps/rs-old")
        self.assertFalse(result["truncated"])
        self.assertNotIn("warning", result)
        reader.apps.list_replica_set_for_all_namespaces.assert_not_called()

    def test_tag_and_docker_hub_short_names_match(self):
        reader = self.reader(self.corpus())
        result = reader.compare_images("postgres:16-alpine", "postgres:16-alpine")
        self.assertNotIn("error", result)
        self.assertEqual(result["unchanged_count"], 1)
        self.assertTrue(result["old"]["scanned_image"].startswith("docker.io/library/postgres:"))

    def test_missing_report_is_an_error_not_a_scan(self):
        reader = self.reader(self.corpus())
        result = reader.compare_images(f"registry.example.com/platform/app@{OLD_D}",
                                       "registry.example.com/platform/app:never")
        self.assertIn("does not scan", result["error"])
        self.assertEqual(result["new"]["matched_reports"], 0)
        self.assertEqual(result["old"]["counts"], {"CRITICAL": 1, "HIGH": 2})

    def test_tag_matching_two_digests_is_refused(self):
        corpus = self.corpus()
        corpus.append(image_report("rs-old2", "registry.example.com", "platform/app", "old",
                                   "sha256:" + "d" * 64, "2026-12-01T00:00:00Z", []))
        result = self.reader(corpus).compare_images("registry.example.com/platform/app:old",
                                                    f"registry.example.com/platform/app@{NEW_D}")
        self.assertIn("matches 2 digests", result["error"])

    def test_newest_report_wins_and_scan_skew_warns(self):
        corpus = self.corpus()
        corpus.append(image_report("rs-old-rescan", "registry.example.com", "platform/app", "old",
                                   OLD_D, "2026-11-28T00:00:00Z", [("CVE-STALE", "s", "HIGH")]))
        corpus[1]["report"]["updateTimestamp"] = "2026-12-04T00:00:00Z"
        result = self.reader(corpus).compare_images(f"registry.example.com/platform/app@{OLD_D}",
                                                    f"registry.example.com/platform/app@{NEW_D}")
        self.assertEqual(result["old"]["matched_reports"], 2)
        self.assertEqual(result["old"]["report"], "apps/rs-old")
        self.assertIn("3.0 days apart", result["warning"])

    def test_limit_caps_ids_not_counts(self):
        result = self.reader(self.corpus()).compare_images(
            f"registry.example.com/platform/app@{OLD_D}", f"registry.example.com/platform/app@{NEW_D}",
            limit=1)
        self.assertEqual(len(result["fixed"]), 1)
        self.assertEqual(result["fixed_count"], 2)
        self.assertTrue(result["truncated"])

    def test_refs_need_a_tag_or_digest(self):
        result = self.reader(self.corpus()).compare_images("registry.example.com/platform/app",
                                                           f"registry.example.com/platform/app@{NEW_D}")
        self.assertIn("old_ref needs", result["error"])


class CveCompareModuleTests(unittest.TestCase):
    def test_normalize_repo_docker_hub_forms(self):
        for ref in ("nginx", "docker.io/nginx", "index.docker.io/library/nginx",
                    "docker.io/library/nginx"):
            self.assertEqual(cve_compare.normalize_repo(ref), "docker.io/library/nginx")
        self.assertEqual(cve_compare.normalize_repo("registry.local:5000/side"),
                         "registry.local:5000/side")
        self.assertEqual(cve_compare.normalize_repo("bitnami/redis"), "docker.io/bitnami/redis")

    def test_split_ref(self):
        self.assertEqual(cve_compare.split_ref("registry.local:5000/side:2.0@sha256:ab"),
                         ("registry.local:5000/side", "2.0", "sha256:ab"))
        self.assertEqual(cve_compare.split_ref("busybox"), ("busybox", "", ""))

    def test_compare_with_no_old_image(self):
        diff = cve_compare.compare(None, {("CVE-1", "p"): "HIGH"})
        self.assertEqual(diff, {"fixed": [], "introduced": [("CVE-1", "p")], "unchanged": []})


if __name__ == "__main__":
    unittest.main()
