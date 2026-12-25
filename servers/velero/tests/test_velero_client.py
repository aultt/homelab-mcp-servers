"""Unit tests for the Velero client, with the Kubernetes API faked."""
from datetime import datetime, timedelta, timezone
from unittest import mock
import unittest

from velero_client import VeleroClient


def item(name, phase, hours_old=1, schedule=None):
    created = datetime.now(timezone.utc) - timedelta(hours=hours_old)
    labels = {"velero.io/schedule-name": schedule} if schedule else {}
    return {"metadata": {"name": name, "labels": labels,
                         "creationTimestamp": created.strftime("%Y-%m-%dT%H:%M:%SZ")},
            "spec": {"backupName": "daily"}, "status": {"phase": phase}}


class Reads(unittest.TestCase):
    def setUp(self):
        self.client = VeleroClient.__new__(VeleroClient)
        self.client.namespace = "velero"
        self.client.co = mock.Mock()
        self.items = {
            "backups": [item("good", "Completed", schedule="daily"), item("bad", "PartiallyFailed"),
                        item("old", "Failed", hours_old=100), item("now", "InProgress")],
            "restores": [item("r-bad", "Failed"), item("r-good", "Completed")]}
        self.client.co.list_namespaced_custom_object.side_effect = (
            lambda group, version, namespace, plural: {"items": self.items[plural]})

    def test_recent_failures_skips_good_running_and_old(self):
        out = self.client.recent_failures(24)
        self.assertEqual([b["name"] for b in out["backups"]], ["bad"])
        self.assertEqual([r["name"] for r in out["restores"]], ["r-bad"])

    def test_filters(self):
        self.assertEqual([b["name"] for b in self.client.list_backups(phase="Completed")], ["good"])
        self.assertEqual([b["name"] for b in self.client.list_backups(schedule="daily")], ["good"])


if __name__ == "__main__":
    unittest.main()
