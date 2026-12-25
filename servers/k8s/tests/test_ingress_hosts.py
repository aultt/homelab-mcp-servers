import json
import unittest
from unittest.mock import Mock

from kubernetes import client

from k8s_client import K8sClient

# A typical cap on one tool result; the inventory must stay well under it.
TOOL_RESULT_MAX_CHARS = 8000


def ingress(ns, name, hosts, tls_hosts=None):
    rules = [client.V1IngressRule(host=h, http=client.V1HTTPIngressRuleValue(paths=[
        client.V1HTTPIngressPath(path="/", path_type="Prefix", backend=client.V1IngressBackend(
            service=client.V1IngressServiceBackend(
                name="svc", port=client.V1ServiceBackendPort(number=80))))]))
             for h in hosts]
    tls = [client.V1IngressTLS(hosts=tls_hosts, secret_name=name + "-tls")] if tls_hosts else None
    return client.V1Ingress(metadata=client.V1ObjectMeta(namespace=ns, name=name),
                            spec=client.V1IngressSpec(ingress_class_name="nginx", rules=rules, tls=tls))


class IngressHostsTests(unittest.TestCase):
    def inventory(self, items):
        k8s = K8sClient.__new__(K8sClient)
        k8s.net = Mock()
        k8s.net.list_ingress_for_all_namespaces.return_value = client.V1IngressList(items=items)
        return k8s.list_ingress_hosts()

    def test_every_host_is_listed_and_fits_the_tool_budget(self):
        items = [ingress("apps", "app%d" % i, ["app%d.example.com" % i], ["app%d.example.com" % i])
                 for i in range(60)]
        result = self.inventory(items)
        self.assertEqual(result["count"], 60)
        self.assertEqual(result["without_tls"], [])
        self.assertEqual(len(result["hosts"]), 60)
        self.assertLess(len(json.dumps(result)), TOOL_RESULT_MAX_CHARS)

    def test_sorted_tls_coverage_and_multi_host_ingress(self):
        result = self.inventory([
            ingress("shop", "shop", ["shop-b.example.com", "request.example.com"],
                    ["shop-b.example.com", "request.example.com"]),
            ingress("apps", "plain", ["plain.example.com"]),
            ingress("apps", "partial", ["a.example.com", "b.example.com"], ["a.example.com"]),
        ])
        self.assertEqual([r["host"] for r in result["hosts"]],
                         ["a.example.com", "b.example.com", "plain.example.com", "request.example.com",
                          "shop-b.example.com"])
        self.assertEqual(result["without_tls"], ["b.example.com", "plain.example.com"])
        self.assertEqual(result["count"], 5)

    def test_hostless_rules_are_skipped(self):
        result = self.inventory([ingress("apps", "default", [None])])
        self.assertEqual(result, {"count": 0, "rows": 0, "without_tls": [], "hosts": []})


if __name__ == "__main__":
    unittest.main()
