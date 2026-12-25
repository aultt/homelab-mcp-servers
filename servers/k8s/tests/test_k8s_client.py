import json
import unittest
from unittest.mock import Mock

from kubernetes.client.rest import ApiException

from k8s_client import K8sClient


class ExternalSecretInspectionTests(unittest.TestCase):
    def setUp(self):
        self.client = K8sClient.__new__(K8sClient)
        self.client.custom = Mock()
        self.client.core = Mock(spec=[])
        self.resource = {
            "metadata": {"namespace": "apps", "name": "example"},
            "spec": {"secretStoreRef": {"name": "vault"}},
            "status": {
                "conditions": [{"type": "Ready", "status": "True",
                                "reason": "SecretSynced", "message": "Secret was synced"}],
                "refreshTime": "2026-09-15T06:00:00Z",
                "syncedResourceVersion": "opaque-version-not-a-time",
            },
        }

    def inspect(self, namespace=""):
        response = {"items": [self.resource]}
        self.client.custom.list_cluster_custom_object.return_value = response
        self.client.custom.list_namespaced_custom_object.return_value = response
        result = self.client.list_external_secrets(namespace)
        self.assertEqual(len(result), 1)
        self.assertEqual(self.client.core.mock_calls, [])
        return result[0]

    def test_explicit_keys_preserve_status_and_target(self):
        self.resource["spec"].update({
            "target": {"name": "destination"},
            "data": [{"secretKey": "username"}, {"secretKey": "password"},
                     {"secretKey": "username"}],
        })
        result = self.inspect("apps")
        self.assertEqual(result["declared_keys"], ["password", "username"])
        self.assertEqual(result["template_keys"], [])
        self.assertTrue(result["declared_key_set_complete"])
        self.assertEqual(result["indeterminate_key_sources"], [])
        self.assertEqual(result["target_secret"], "destination")
        self.assertEqual(result["store"], "vault")
        self.assertEqual(result["ready"], "True")
        self.assertEqual(result["ready_reason"], "SecretSynced")
        self.assertEqual(result["ready_message"], "Secret was synced")
        self.assertEqual(result["refresh_time"], "2026-09-15T06:00:00Z")
        self.assertEqual(result["synced_resource_version"], "opaque-version-not-a-time")
        self.assertEqual(result["sync_called_at"], result["synced_resource_version"])
        self.client.custom.list_namespaced_custom_object.assert_called_once_with(
            "external-secrets.io", "v1", "apps", "externalsecrets")
        self.client.custom.list_cluster_custom_object.assert_not_called()

    def test_omitted_target_and_empty_declarations_are_not_live_contents(self):
        for target in (None, {}, {"name": ""}):
            with self.subTest(target=target):
                self.resource["spec"]["target"] = target
                result = self.inspect()
                self.assertEqual(result["target_secret"], "example")
                self.assertEqual(result["declared_keys"], [])
                self.assertEqual(result["template_keys"], [])
                self.assertIn("not live Secret contents", result["key_scope"])
        self.client.custom.list_cluster_custom_object.assert_called_with(
            "external-secrets.io", "v1", "externalsecrets")
        self.client.custom.list_namespaced_custom_object.assert_not_called()

    def test_dynamic_sources_are_indeterminate_without_exposing_values(self):
        for data_from in ([{"extract": {"key": "PROVIDER_SENTINEL"}}],
                          [{"find": {"name": {"regexp": "PROVIDER_SENTINEL"}},
                            "rewrite": [{"regexp": {"source": ".*", "target": "REWRITE_SENTINEL"}}]}]):
            with self.subTest(data_from=data_from):
                self.resource["spec"]["dataFrom"] = data_from
                result = self.inspect()
                self.assertFalse(result["declared_key_set_complete"])
                self.assertEqual(result["indeterminate_key_sources"], ["spec.dataFrom"])
                self.assertEqual(result["declared_keys"], [])
                self.assertNotIn("SENTINEL", json.dumps(result))

    def test_template_keys_never_include_values_or_metadata(self):
        self.resource["spec"].update({
            "data": [{"secretKey": "password", "remoteRef": {
                "key": "PROVIDER_SENTINEL", "property": "PROPERTY_SENTINEL"}}],
            "target": {"template": {
                "data": {"config.yaml": "TEMPLATE_VALUE_SENTINEL", "token": "{{ .password }}"},
                "metadata": {"annotations": {"ANNOTATION_SENTINEL": "METADATA_SENTINEL"}},
            }},
        })
        result = self.inspect()
        self.assertEqual(result["declared_keys"], ["password"])
        self.assertEqual(result["template_keys"], ["config.yaml", "token"])
        self.assertTrue(result["declared_key_set_complete"])
        self.assertNotIn("SENTINEL", json.dumps(result))
        self.assertNotIn("{{ .password }}", json.dumps(result))

    def test_template_from_and_data_from_report_both_unknown_sources(self):
        self.resource["spec"]["dataFrom"] = [{"extract": {"key": "PROVIDER_SENTINEL"}}]
        self.resource["spec"]["target"] = {"template": {
            "templateFrom": [{"literal": "LITERAL_SENTINEL"},
                             {"configMap": {"name": "REFERENCE_SENTINEL"}}],
        }}
        result = self.inspect()
        self.assertFalse(result["declared_key_set_complete"])
        self.assertEqual(result["indeterminate_key_sources"],
                         ["spec.dataFrom", "spec.target.template.templateFrom"])
        self.assertNotIn("SENTINEL", json.dumps(result))

    def test_template_only_and_mixed_declarations(self):
        self.resource["spec"]["target"] = {"template": {
            "data": {"config": "VALUE_SENTINEL"}, "mergePolicy": "Replace",
        }}
        result = self.inspect()
        self.assertEqual(result["template_keys"], ["config"])
        self.assertEqual(result["declared_keys"], [])
        self.assertTrue(result["declared_key_set_complete"])
        self.resource["spec"]["data"] = [{"secretKey": "input"}]
        self.resource["spec"]["dataFrom"] = [{"extract": {"key": "SOURCE_SENTINEL"}}]
        result = self.inspect()
        self.assertEqual(result["template_keys"], ["config"])
        self.assertEqual(result["declared_keys"], ["input"])
        self.assertFalse(result["declared_key_set_complete"])
        self.assertNotIn("SENTINEL", json.dumps(result))

    def test_template_from_alone_is_indeterminate(self):
        self.resource["spec"]["target"] = {"template": {
            "templateFrom": [{"target": "Annotations", "literal": "VALUE_SENTINEL"}],
        }}
        result = self.inspect()
        self.assertFalse(result["declared_key_set_complete"])
        self.assertEqual(result["indeterminate_key_sources"],
                         ["spec.target.template.templateFrom"])
        self.assertNotIn("SENTINEL", json.dumps(result))

    def test_absent_status_does_not_imply_synchronization(self):
        self.resource.pop("status")
        result = self.inspect()
        for field in ("ready", "ready_reason", "ready_message", "refresh_time",
                      "synced_resource_version", "sync_called_at"):
            self.assertIsNone(result[field])

    def test_crd_error_is_not_an_empty_inventory(self):
        self.client.custom.list_cluster_custom_object.side_effect = ApiException(
            status=403, reason="Forbidden")
        self.assertEqual(self.client.list_external_secrets(),
                         [{"error": "external-secrets CRD not available: Forbidden"}])


if __name__ == "__main__":
    unittest.main()
