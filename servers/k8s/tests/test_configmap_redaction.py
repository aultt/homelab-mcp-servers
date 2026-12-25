"""Table-driven tests for the ConfigMap redaction.

The cases that matter most are the negative controls. A redactor tested only on secrets can
redact everything and still pass, and a tool that hides `true` sends people back to raw kubectl.
"""
import inspect
import unittest

import k8s_client as K

HEX40 = "a" * 40
CERT = ("-----BEGIN CERTIFICATE-----\n"
        + "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1234567890abcdef\n" * 6
        + "-----END CERTIFICATE-----\n")
# Built from parts so that secret scanners do not report this file.
KEY_HEAD = "-----BEGIN RSA " + "PRIVATE KEY-----"
KEY_TAIL = "-----END RSA " + "PRIVATE KEY-----"

POSITIVES = [
    ("credential url", "git.credentials", f"https://bot:{HEX40}@git.example.com", {"credential-url", "long-hex"}),
    ("pem private key", "tls", KEY_HEAD + "\nMIIE", {"pem-private-key"}),
    ("jwt", "cfg", "auth: eyJhbGciOiJIUzI1NiJ9.payload", {"jwt"}),
    ("bare 40-hex token", "cfg", f"value is {HEX40} here", {"long-hex"}),
    ("aws access key id", "cfg", "AKIA" + "IOSFODNN7EXAMPLE", {"aws-akid"}),
    ("azure client secret", "cfg", "abc8Q~" + "kJ2mNpQrStUvWxYz0123456789_-ABCD", {"azure-secret"}),
    ("high-entropy base64", "cfg", "dGhpc2lzYXZlcnlsb25n" + "YmFzZTY0c3RyaW5ndmFsdWVoZXJl", {"high-entropy"}),
    ("suspicious key name alone", "admin_password", "hunter2", {"suspicious-key-name"}),
    ("hyphenated key suffix", "git.commit-signing-key", "somevalue", {"suspicious-key-name"}),
]

NEGATIVES = [
    ("boolean under a secret-shaped key", "SECRET_SCANNER_ENABLED", "true"),
    ("false", "git.commit-sign-off", "false"),
    ("empty value under a key-shaped name", "git.commit-signing-key", ""),
    ("log level", "log.level", "info"),
    ("duration", "interval", "30m"),
    ("integer", "replicas", "3"),
    ("plain hostname", "argocd", "serverAddress:https://argocd-server.argocd.svc"),
    ("public certificate", "ca.crt", CERT),
    ("templated credential url", "init.sh", 'psql "postgres://ro:${PGPASSWORD}@db:5432"'),
    ("templated credential url, $VAR form", "init.sh", "url=postgres://ro:$PGPASSWORD@db"),
]


class Classify(unittest.TestCase):
    def test_secrets_are_caught(self):
        for label, key, value, rules in POSITIVES:
            with self.subTest(label):
                self.assertLessEqual(rules, set(K._classify_value(key, value)))

    def test_ordinary_values_are_not(self):
        for label, key, value in NEGATIVES:
            with self.subTest(label):
                self.assertEqual(K._classify_value(key, value), [])

    def test_an_exemption_does_not_cover_a_secret_beside_it(self):
        bundle = CERT + KEY_HEAD + "\nMIIEowIBAAKCAQEA\n" + KEY_TAIL + "\n"
        self.assertLessEqual({"pem-private-key", "high-entropy"}, set(K._classify_value("tls", bundle)))
        mixed = "a=postgres://ro:${PGPASSWORD}@db\nb=https://bot:" + HEX40 + "@git.example.com\n"
        self.assertIn("credential-url", K._classify_value("init.sh", mixed))


class Render(unittest.TestCase):
    def test_a_withheld_value_names_the_rule_and_the_length(self):
        value = f"https://u:{HEX40}@h"
        out = K._render_value("git.credentials", value, 4000)
        self.assertTrue(out["redacted"])
        self.assertTrue(out["value"].startswith(f"<redacted: {len(value)} chars, matched "))
        self.assertNotIn(HEX40, out["value"])

    def test_clear_and_empty_values(self):
        out = K._render_value("log.level", "info", 4000)
        self.assertEqual((out["value"], out["redacted"], out["empty"]), ("info", False, False))
        self.assertTrue(K._render_value("note", "", 4000)["empty"])

    def test_long_value_is_truncated_and_says_so(self):
        # Realistic config: one unbroken run of characters would match as high-entropy.
        text = "".join(f"setting_{i}: value-{i}\n" for i in range(900))
        out = K._render_value("big.conf", text, 4000)
        self.assertFalse(out["redacted"])
        self.assertTrue(out.get("truncated"))
        self.assertEqual((out["chars"], len(out["value"])), (len(text), 4000))


class GetConfigMap(unittest.TestCase):
    def setUp(self):
        class Meta:
            creation_timestamp = None

        class ConfigMap:
            metadata = Meta()
            data = {"log.level": "info", "git.credentials": f"https://u:{HEX40}@h"}
            binary_data = {"blob": b"\x00\x01"}

        class Core:
            def read_namespaced_config_map(self, name, namespace):
                return ConfigMap()

        self.client = K.K8sClient.__new__(K.K8sClient)
        self.client.core = Core()

    def test_there_is_no_bypass(self):
        names = set(inspect.signature(K.K8sClient.get_configmap).parameters)
        self.assertFalse(names & {"unredacted", "raw", "no_redact", "redact", "plaintext", "show_secrets"})
        self.assertIn("_render_value", inspect.getsource(K.K8sClient.get_configmap))

    def test_envelope(self):
        out = self.client.get_configmap("apps", "example")
        self.assertEqual(out["data"]["log.level"]["value"], "info")
        self.assertTrue(out["data"]["git.credentials"]["redacted"])
        self.assertEqual((out["redacted_count"], out["key_count"]), (1, 3))
        self.assertEqual(out["binary_keys"][0]["key"], "blob")
        self.assertNotIn("value", out["binary_keys"][0])

    def test_a_missing_key_is_reported_not_shown_as_empty(self):
        out = self.client.get_configmap("apps", "example", keys="log.level,nope")
        self.assertEqual(out["missing_keys"], ["nope"])
        self.assertEqual(list(out["data"]), ["log.level"])


if __name__ == "__main__":
    unittest.main()
