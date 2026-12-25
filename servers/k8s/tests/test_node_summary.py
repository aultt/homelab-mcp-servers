import json
import unittest
from unittest.mock import Mock

from kubernetes import client

from k8s_client import K8sClient

# A typical cap on one tool result; the summary must stay well under it.
TOOL_RESULT_MAX_CHARS = 8000


def node(name, zone, ready="True", control_plane=False, gpus=None,
         pressure=(), unschedulable=False, extra_labels=40):
    conds = [client.V1NodeCondition(type="Ready", status=ready)]
    for t in ("MemoryPressure", "DiskPressure", "PIDPressure"):
        conds.append(client.V1NodeCondition(type=t, status="True" if t in pressure else "False"))
    labels = {"topology.kubernetes.io/zone": zone, "kubernetes.io/hostname": name}
    # Noise labels like the real nodes carry; the summary must drop them.
    labels.update({"noise.example/%d" % i: "x" * 20 for i in range(extra_labels)})
    if control_plane:
        conds.append(client.V1NodeCondition(type="EtcdIsVoter", status="True"))
        labels["node-role.kubernetes.io/control-plane"] = "true"
        labels["node-role.kubernetes.io/etcd"] = "true"
    alloc = {"cpu": "8", "memory": "24608568Ki", "pods": "110"}
    if gpus:
        alloc["nvidia.com/gpu"] = gpus
    return client.V1Node(
        metadata=client.V1ObjectMeta(name=name, labels=labels),
        spec=client.V1NodeSpec(unschedulable=unschedulable),
        status=client.V1NodeStatus(
            conditions=conds, allocatable=alloc, capacity=alloc,
            node_info=client.V1NodeSystemInfo(
                kubelet_version="v1.34.0", os_image="Ubuntu", container_runtime_version="c",
                architecture="amd64", boot_id="b", kernel_version="k", kube_proxy_version="p",
                machine_id="m", operating_system="linux", system_uuid="u")))


def cluster(**overrides):
    nodes = [node("node-%d" % i, "zone-a", control_plane=True) for i in (1, 2, 3)]
    nodes += [node("node-%d" % i, "zone-b") for i in (4, 5, 6)]
    nodes += [node("node-7", "zone-gpu", gpus="2"), node("node-8", "zone-b", gpus="2")]
    for i, n in enumerate(nodes):
        if n.metadata.name.replace('-', '_') in overrides:
            nodes[i] = overrides[n.metadata.name.replace('-', '_')]
    return list(reversed(nodes))


class NodeSummaryTests(unittest.TestCase):
    def summarize(self, nodes):
        k8s = K8sClient.__new__(K8sClient)
        k8s.core = Mock()
        k8s.core.list_node.return_value = client.V1NodeList(items=nodes)
        return k8s.list_nodes_summary()

    def test_every_node_is_listed_and_fits_the_tool_budget(self):
        result = self.summarize(cluster())
        self.assertEqual(result["count"], 8)
        self.assertEqual(result["ready_count"], 8)
        self.assertEqual([r["name"] for r in result["nodes"]], ["node-%d" % i for i in range(1, 9)])
        self.assertEqual(result["not_ready"], [])
        self.assertEqual(result["with_problems"], {})
        self.assertLess(len(json.dumps(result)), TOOL_RESULT_MAX_CHARS // 4)

    def test_roles_zone_and_gpus(self):
        rows = {r["name"]: r for r in self.summarize(cluster())["nodes"]}
        self.assertEqual(rows["node-1"]["roles"], ["control-plane", "etcd"])
        self.assertEqual(rows["node-4"]["roles"], [])
        self.assertEqual(rows["node-7"]["zone"], "zone-gpu")
        self.assertEqual((rows["node-7"]["gpus"], rows["node-8"]["gpus"], rows["node-1"]["gpus"]),
                         ("2", "2", "0"))
        # EtcdIsVoter=True is healthy, not a problem.
        self.assertEqual(rows["node-1"]["problems"], [])

    def test_not_ready_pressure_and_cordon_are_named(self):
        result = self.summarize(cluster(
            node_5=node("node-5", "zone-b", ready="False"),
            node_8=node("node-8", "zone-b", gpus="2", pressure=("DiskPressure", "MemoryPressure")),
            node_2=node("node-2", "zone-a", control_plane=True, unschedulable=True)))
        self.assertEqual(result["count"], 8)
        self.assertEqual(result["ready_count"], 7)
        self.assertEqual(result["not_ready"], ["node-5"])
        self.assertEqual(result["with_problems"], {"node-8": ["DiskPressure", "MemoryPressure"]})
        self.assertEqual(result["unschedulable"], ["node-2"])

    def test_missing_ready_condition_is_not_ready(self):
        bare = node("node-6", "zone-b")
        bare.status.conditions = []
        result = self.summarize(cluster(node_6=bare))
        self.assertEqual(result["not_ready"], ["node-6"])


if __name__ == "__main__":
    unittest.main()
