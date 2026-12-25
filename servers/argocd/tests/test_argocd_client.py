"""Unit tests for the read-only ArgoCD client.

Run without the image's dependencies or an ArgoCD: `requests` and `urllib3` are
stubbed, and every API answer is a fixture.
"""
import importlib.util
import json
from pathlib import Path
import types
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location(
    "tested_argocd_client", Path(__file__).resolve().parents[1] / "argocd_client.py")
MODULE = importlib.util.module_from_spec(SPEC)
with patch.dict("sys.modules", {
    "requests": types.SimpleNamespace(Session=Mock),
    "urllib3": types.SimpleNamespace(
        disable_warnings=Mock(), exceptions=types.SimpleNamespace(InsecureRequestWarning=Warning)),
}):
    SPEC.loader.exec_module(MODULE)


def app(name, sync="Synced", health="Healthy", op=None, conditions=None):
    status = {"sync": {"status": sync}, "health": {"status": health}}
    if op is not None:
        status["operationState"] = op
    if conditions:
        status["conditions"] = conditions
    return {"metadata": {"name": name}, "status": status}


HOOK_FAILED_OP = {
    "phase": "Failed",
    "message": "one or more synchronization tasks completed unsuccessfully",
    "startedAt": "2026-12-03T10:00:00Z",
    "finishedAt": "2026-12-03T10:01:00Z",
    "retryCount": 2,
    "operation": {"initiatedBy": {"automated": True},
                  "sync": {"revision": "0123456789abcdef"}},
    "syncResult": {
        "revision": "0123456789abcdef",
        "resources": [
            {"kind": "Job", "namespace": "apps", "name": "seed", "hookType": "PostSync",
             "hookPhase": "Failed", "status": "Synced", "message": "Job has reached the backoff limit",
             "syncPhase": "PostSync"},
            {"kind": "Job", "namespace": "apps", "name": "migrate", "hookType": "PreSync",
             "hookPhase": "Succeeded", "status": "Synced", "syncPhase": "PreSync"},
            {"group": "apiextensions.k8s.io", "kind": "CustomResourceDefinition",
             "name": "widgets.example.com", "status": "SyncFailed",
             "message": "x" * 5000, "syncPhase": "Sync"},
            {"kind": "Service", "namespace": "apps", "name": "web", "status": "Synced",
             "syncPhase": "Sync"},
        ],
    },
}


class Client(unittest.TestCase):
    def setUp(self):
        self.client = MODULE.ArgoClient("https://argocd.test", "token")
        self.calls = []
        self.answers = {}

        def fake_get(path, params=None):
            self.calls.append((path, params or {}))
            return self.answers[path]
        self.client._get = fake_get


class ListApps(Client):
    def setUp(self):
        super().setUp()
        self.answers["/api/v1/applications"] = {"items": [
            app("web"),
            app("shop", op=HOOK_FAILED_OP),
            app("payments", sync="OutOfSync", health="Degraded"),
            app("gone", sync="OutOfSync", health="Missing"),
        ]}

    def names(self, filter):
        return [a["name"] for a in self.client.list_apps(filter)["apps"]]

    def test_all_sorted(self):
        out = self.client.list_apps("")
        self.assertEqual([a["name"] for a in out["apps"]], ["gone", "payments", "shop", "web"])
        self.assertEqual(out["filter"], "all")
        self.assertEqual(out["total_apps"], 4)

    def test_filters(self):
        self.assertEqual(self.names("out_of_sync"), ["gone", "payments"])
        self.assertEqual(self.names("degraded"), ["payments"])
        self.assertEqual(self.names("missing"), ["gone"])
        self.assertEqual(self.names("hook_failed"), ["shop"])

    def test_failed_hook_detail(self):
        row = self.client.list_apps("hook_failed")["apps"][0]
        self.assertEqual(row["operation_phase"], "Failed")
        self.assertEqual([h["name"] for h in row["failed_hooks"]], ["seed"])
        self.assertEqual(row["failed_hooks"][0]["hook_type"], "PostSync")

    def test_unknown_filter_refused_before_any_call(self):
        with self.assertRaises(ValueError):
            self.client.list_apps("healthy")
        self.assertEqual(self.calls, [])


class Manifests(Client):
    PATH = "/api/v1/applications/demo/manifests"

    def setUp(self):
        super().setUp()
        objs = [
            {"apiVersion": "v1", "kind": "Secret",
             "metadata": {"name": "creds", "namespace": "apps", "annotations": {
                 "kubectl.kubernetes.io/last-applied-configuration": "{\"data\":{\"pw\":\"c2VjcmV0\"}}"}},
             "data": {"pw": "c2VjcmV0"}, "stringData": {"token": "plain"}},
            {"apiVersion": "batch/v1", "kind": "Job",
             "metadata": {"name": "seed", "namespace": "apps",
                          "annotations": {"argocd.argoproj.io/hook": "PostSync"}},
             "spec": {"template": {"spec": {"containers": [{"name": "c", "image": "busybox"}]}}}},
            {"apiVersion": "v1", "kind": "ConfigMap",
             "metadata": {"name": "big", "namespace": "apps"}, "data": {"k": "v" * 3000}},
        ]
        self.answers[self.PATH] = {"manifests": [json.dumps(o) for o in objs],
                                   "revision": "abc123", "sourceType": "Directory"}

    def test_secret_values_redacted(self):
        out = self.client.get_app_manifests("demo")
        text = json.dumps(out)
        self.assertNotIn("c2VjcmV0", text)
        self.assertNotIn("plain", text)
        secret = out["manifests"][0]
        self.assertEqual(secret["data"], {"pw": "<redacted>"})
        self.assertEqual(secret["stringData"], {"token": "<redacted>"})

    def test_index_marks_hooks(self):
        out = self.client.get_app_manifests("demo")
        job = [i for i in out["index"] if i["kind"] == "Job"][0]
        self.assertEqual(job["hook"], {"argocd.argoproj.io/hook": "PostSync"})
        self.assertEqual(out["count"], 3)
        self.assertEqual(out["revision"], "abc123")

    def test_budget_drops_whole_manifests(self):
        out = self.client.get_app_manifests("demo", max_chars=1000)
        self.assertTrue(out["truncated"])
        self.assertEqual(out["omitted"], 1)
        self.assertEqual(len(out["index"]), 3)
        self.assertEqual([m["kind"] for m in out["manifests"]], ["Secret", "Job"])

    def test_kind_and_name_filters(self):
        out = self.client.get_app_manifests("demo", kind="job")
        self.assertEqual([m["metadata"]["name"] for m in out["manifests"]], ["seed"])
        out = self.client.get_app_manifests("demo", resource_name="big")
        self.assertEqual([m["kind"] for m in out["manifests"]], ["ConfigMap"])

    def test_revision_is_a_query_parameter(self):
        self.client.get_app_manifests("demo", revision="feature/x")
        self.assertEqual(self.calls[-1], (self.PATH, {"revision": "feature/x"}))

    def test_bad_revision_and_name_refused_before_any_call(self):
        for kwargs in ({"name": "demo", "revision": "../x?y=1"},
                       {"name": "demo", "revision": "a b"},
                       {"name": "../settings"},
                       {"name": "Demo"}):
            with self.assertRaises(ValueError):
                self.client.get_app_manifests(**kwargs)
        self.assertEqual(self.calls, [])

    def test_max_chars_is_capped(self):
        self.client.get_app_manifests("demo", max_chars=10**9)  # no error, cap applies
        out = self.client.get_app_manifests("demo", max_chars=0)
        self.assertTrue(out["truncated"])


class OperationState(Client):
    def setUp(self):
        super().setUp()
        a = app("shop", op=HOOK_FAILED_OP)
        a["operation"] = {"initiatedBy": {"username": "admin"}, "sync": {}}
        self.answers["/api/v1/applications/shop"] = a
        self.answers["/api/v1/applications/fresh"] = app("fresh")

    def test_hooks_and_failures(self):
        out = self.client.get_operation_state("shop")
        self.assertEqual(out["phase"], "Failed")
        self.assertEqual(out["retry_count"], 2)
        self.assertEqual(out["initiated_by"], "automated")
        self.assertEqual(out["sync_revision"], "01234567")
        self.assertEqual(out["result_revision"], "01234567")
        self.assertEqual({h["name"]: h["hook_phase"] for h in out["hooks"]},
                         {"seed": "Failed", "migrate": "Succeeded"})
        self.assertEqual([f["kind"] for f in out["failed_resources"]], ["CustomResourceDefinition"])
        self.assertLess(len(out["failed_resources"][0]["message"]), 1100)
        self.assertEqual(out["resource_count"], 4)
        self.assertTrue(out["operation_pending"])
        self.assertEqual(out["pending_initiated_by"], "admin")

    def test_never_synced(self):
        out = self.client.get_operation_state("fresh")
        self.assertIsNone(out["phase"])
        self.assertEqual(out["hooks"], [])
        self.assertFalse(out["operation_pending"])


class ExistingToolsCheckNames(Client):
    def test_path_traversal_refused(self):
        for call in (self.client.get_app, self.client.get_app_resource_tree,
                     lambda n: self.client.get_app_diff(n, 1000),
                     lambda n: self.client.get_app_sync_history(n, 5)):
            with self.assertRaises(ValueError):
                call("a/../../settings")
        self.assertEqual(self.calls, [])


class ReadOnly(unittest.TestCase):
    def test_client_only_issues_get(self):
        source = (Path(__file__).resolve().parents[1] / "argocd_client.py").read_text()
        for verb in ("post", "put", "patch", "delete"):
            self.assertNotIn(f"self.s.{verb}(", source)


if __name__ == "__main__":
    unittest.main()
