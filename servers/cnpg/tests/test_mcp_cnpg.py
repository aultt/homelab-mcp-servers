"""CNPG server: name checks, Cluster/Backup/ObjectStore projections and a static check that
server.py only reads. Stdlib only."""
import ast
import pathlib
import re
import sys
import unittest
from datetime import datetime, timezone

IMAGE = pathlib.Path(__file__).resolve().parents[1]
ROOT = IMAGE.parents[1]
sys.path.insert(0, str(IMAGE))
import cnpg_reads as cr  # noqa: E402

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)

CLUSTER = {
    "metadata": {"name": "app-db", "namespace": "apps", "annotations": {}},
    "spec": {"instances": 3, "plugins": [{"name": "barman-cloud.cloudnative-pg.io", "isWALArchiver": True,
                                          "parameters": {"barmanObjectName": "app-db-store"}}]},
    "status": {
        "phase": "Cluster in healthy state", "currentPrimary": "app-db-5", "targetPrimary": "app-db-5",
        "instanceNames": ["app-db-4", "app-db-5", "app-db-6"], "readyInstances": 3,
        "instancesStatus": {"healthy": ["app-db-4", "app-db-5", "app-db-6"]},
        "timelineID": 18, "pgDataImageInfo": {"majorVersion": 17},
        "certificates": {"expirations": {"app-db-ca": "2027-02-06 13:49:17 +0000 UTC",
                                         "app-db-server": "2026-12-12 12:00:00 +0000 UTC"}},
        # Frozen under the plugin: must never be reported as the last backup.
        "lastSuccessfulBackup": "2026-06-26T00:00:00Z", "firstRecoverabilityPoint": "2026-06-01T00:00:00Z",
        "conditions": [
            {"type": "Ready", "status": "True", "reason": "ClusterIsReady"},
            {"type": "ContinuousArchiving", "status": "True", "reason": "ContinuousArchivingSuccess"},
            {"type": "LastBackupSucceeded", "status": "True", "reason": "LastBackupSucceeded"},
        ],
    },
}


def backup(name, stopped, phase="completed", cluster="app-db"):
    return {"metadata": {"name": name, "creationTimestamp": stopped},
            "spec": {"cluster": {"name": cluster}, "method": "plugin"},
            "status": {"phase": phase, "startedAt": stopped, "stoppedAt": stopped}}


class Bounds(unittest.TestCase):

    def test_names(self):
        for bad in ("App", "x'; drop", "a" * 64, ""):
            with self.assertRaises(cr.BoundsError):
                cr.check_k8s_name(bad, "name")


class ClusterProjection(unittest.TestCase):
    def test_summary(self):
        s = cr.cluster_summary(CLUSTER, {"app-db-4": 0.0, "app-db-6": 1.5}, NOW)
        self.assertTrue(s["ready"])
        self.assertEqual(s["primary"], "app-db-5")
        self.assertEqual([r["name"] for r in s["replicas"]], ["app-db-4", "app-db-6"])
        self.assertEqual(s["max_replica_lag_seconds"], 1.5)
        self.assertEqual(s["soonest_certificate_days"], 10.0)
        self.assertFalse(s["switchover_pending"])
        self.assertEqual(s["fenced_instances"], [])

    def test_fencing_and_switchover(self):
        c = {**CLUSTER, "metadata": {**CLUSTER["metadata"],
                                     "annotations": {"cnpg.io/fencedInstances": '["app-db-4"]'}},
             "status": {**CLUSTER["status"], "targetPrimary": "app-db-6"}}
        s = cr.cluster_summary(c, {}, NOW)
        self.assertEqual(s["fenced_instances"], ["app-db-4"])
        self.assertTrue(s["switchover_pending"])
        self.assertIsNone(s["max_replica_lag_seconds"])

    def test_lag_matches_only_this_clusters_pods(self):
        result = [{"metric": {"pod": "app-db-6"}, "value": [0, "2"]},
                  {"metric": {"pod": "app-db-extra-1"}, "value": [0, "9"]},
                  {"metric": {"pod": "other-db-4"}, "value": [0, "9"]}]
        self.assertEqual(cr.lag_from_prometheus(result, "app-db"), {"app-db-6": 2.0})


class BackupProjection(unittest.TestCase):
    def test_uses_backups_and_object_store_not_frozen_status(self):
        backups = [backup("app-db-daily-1", "2026-12-01T03:15:57Z"),
                   backup("app-db-daily-2", "2026-12-02T03:15:57Z"),
                   backup("app-db-daily-3", "2026-12-02T04:00:00Z", phase="failed"),
                   backup("other-1", "2026-12-02T05:00:00Z", cluster="other")]
        stores = [{"metadata": {"name": "app-db-store"}, "status": {"serverRecoveryWindow": {"app-db": {
            "firstRecoverabilityPoint": "2026-11-02T03:15:00Z",
            "lastSuccessfulBackupTime": "2026-12-02T03:15:57Z"}}}}]
        scheduled = [{"metadata": {"name": "app-db-daily"},
                      "spec": {"cluster": {"name": "app-db"}, "schedule": "0 15 3 * * *"},
                      "status": {"lastScheduleTime": "2026-12-02T03:15:00Z", "nextScheduleTime": "2026-12-03T03:15:00Z"}}]
        s = cr.backup_summary(CLUSTER, backups, scheduled, stores, NOW)
        self.assertEqual(s["last_completed_backup"], "2026-12-02T03:15:57Z")
        self.assertEqual(s["hours_since_last_completed"], 8.7)
        self.assertEqual(s["recovery_window_days"], 30.4)
        self.assertEqual([b["name"] for b in s["recent_backups"]],
                         ["app-db-daily-3", "app-db-daily-2", "app-db-daily-1"])
        self.assertEqual(s["scheduled_backups"][0]["next"], "2026-12-03T03:15:00Z")
        self.assertNotIn("2026-06-26", str(s))

    def test_no_store_status(self):
        s = cr.backup_summary(CLUSTER, [], [], [], NOW)
        self.assertIsNone(s["recovery_window"])
        self.assertIsNone(s["last_completed_backup"])


class ReadOnlyServer(unittest.TestCase):
    def setUp(self):
        self.tree = ast.parse((IMAGE / "server.py").read_text())
        self.calls = [n for n in ast.walk(self.tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]

    def test_http_is_get_only(self):
        verbs = {c.func.attr for c in self.calls} & {"post", "put", "patch", "delete", "request", "stream"}
        self.assertEqual(verbs, set())


    def test_rbac_is_get_list_on_cnpg_only(self):
        rbac = (ROOT / "deploy/rbac/cnpg.yaml").read_text()
        self.assertEqual(re.findall(r"verbs: \[([^\]]*)\]", rbac), ['"get", "list"'] * 2)
        self.assertEqual(re.findall(r"apiGroups: \[([^\]]*)\]", rbac),
                         ['"postgresql.cnpg.io"', '"barmancloud.cnpg.io"'])

    def test_tools_match_smoke(self):
        tools = sorted(f.name for f in ast.walk(self.tree)
                       if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
                       and any("tool" in ast.unparse(d) for d in f.decorator_list))
        smoke = (IMAGE / "smoke.sh").read_text()
        listed = smoke.split("mcp_tools 8080 \\\n", 1)[1].split("\n", 1)[0].split()
        self.assertEqual(tools, sorted(listed))


if __name__ == "__main__":
    unittest.main()
