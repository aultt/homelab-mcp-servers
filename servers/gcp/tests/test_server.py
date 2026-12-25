import asyncio
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

SOURCE_ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("gcp_advisory", SOURCE_ROOT / "server.py")
server = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(server)

MARKDOWN = b'---\nlayout: "google"\npage_title: "Google: google_compute_instance"\n---\n# google_compute_instance\nReference data.\n'
RELEASE = {"version": "7.1.0", "protocols": ["5.0"], "platforms": [{"os": "linux", "arch": "amd64"}]}


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.patcher = patch.object(server.requests, "Session")
        self.factory = self.patcher.start()
        self.addCleanup(self.patcher.stop)
        self.session = self.factory.return_value.__enter__.return_value
        self.response = MagicMock()
        self.session.get.return_value.__enter__.return_value = self.response
        self.respond(MARKDOWN, "text/plain")

    def respond(self, payload, content_type):
        self.response.status_code = 200
        self.response.headers = {"Content-Type": content_type, "Content-Length": str(len(payload))}
        self.response.iter_content.return_value = [payload]

    def test_real_path_and_transport_boundary(self):
        result = server.get_provider_document("7.1.0", "resource", "google_compute_instance")
        self.assertEqual(result["markdown"], MARKDOWN.decode())
        args, kwargs = self.session.get.call_args
        self.assertEqual(args[0], "https://raw.githubusercontent.com/hashicorp/terraform-provider-google/v7.1.0/website/docs/r/compute_instance.html.markdown")
        self.assertFalse(kwargs["allow_redirects"])
        self.assertTrue(kwargs["stream"])
        self.assertEqual(kwargs["timeout"], (4, 4))
        self.assertEqual(kwargs["verify"], server.certifi.where())
        self.assertEqual(kwargs["headers"]["Accept-Encoding"], "identity")
        self.assertFalse(self.session.trust_env)
        self.assertIsNone(self.session.auth)
        self.assertEqual(self.session.proxies, {})
        self.assertTrue(result["untrusted_reference_content"])
        self.assertFalse(result["plan_run"])
        self.assertFalse(result["terraform_validated"])
        self.assertIn("pull request", result["handoff"])
        self.assertIn("human", result["handoff"])
        self.session.get.return_value.__exit__.assert_called_once()

    def test_data_source_and_prefix(self):
        for name in ("compute_instance", "google_compute_instance"):
            with self.subTest(name=name):
                result = server.get_provider_document("7.1.0", "data-source", name)
                self.assertNotIn("error", result)
                self.assertIn("/d/compute_instance.html.markdown", result["source"])

    def test_generated_google_frontmatter(self):
        payload = b'---\n# -------- generated comment --------\nsubcategory: "Compute Engine"\ndescription: |-\n  Manages a VM.\n---\n# google_compute_instance\nReference data.\n'
        self.respond(payload, "text/plain")
        result = server.get_provider_document("7.1.0", "resource", "compute_instance")
        self.assertEqual(result["markdown"], payload.decode())
        self.respond(payload.replace(b"# google_compute_instance\n", b"# google_other\n"), "text/plain")
        self.assertEqual(server.get_provider_document("7.1.0", "resource", "compute_instance")["error"], "invalid_markdown")

    def test_invalid_inputs_never_fetch(self):
        for version in ("latest", "main", "v7.1.0", "7.1", "07.1.0", "7.1.0-rc1", "7.1.0/../main", "7.1.0?x", "７.1.0", "7.1.0\n"):
            with self.subTest(version=version):
                self.assertEqual(server.get_provider_document(version, "resource", "compute_instance")["error"], "invalid_version")
                self.assertEqual(server.get_provider_release(version)["error"], "invalid_version")
        for name in ("../compute_instance", "https://evil", "compute_instance.html", "google_", "google_google_compute_instance", "Compute_Instance", "compute__instance", "x" * 129, "compute_instance\n", "compute_instance%2f"):
            with self.subTest(name=name):
                self.assertEqual(server.get_provider_document("7.1.0", "resource", name)["error"], "invalid_name")
        for kind in ("r", "d", "resource/../d", "data"):
            self.assertEqual(server.get_provider_document("7.1.0", kind, "compute_instance")["error"], "invalid_kind")
        self.factory.assert_not_called()

    def test_http_failures_and_redirects(self):
        for code in (301, 302, 307, 401, 404, 429, 500):
            self.response.status_code = code
            self.assertEqual(server.get_provider_document("7.1.0", "resource", "compute_instance")["error"], "reference_http_failure")
        self.response.iter_content.assert_not_called()

    def test_length_and_stream_bounds(self):
        for length in (str(server.MAX_BYTES + 1), "-1", "garbage", "999999999999999"):
            self.response.headers["Content-Length"] = length
            self.assertEqual(server.get_provider_document("7.1.0", "resource", "compute_instance")["error"], "download_limit")
        self.response.headers = {"Content-Type": "text/plain"}
        self.response.iter_content.return_value = [b"a" * server.MAX_BYTES, b"b"]
        self.assertEqual(server.get_provider_document("7.1.0", "resource", "compute_instance")["error"], "download_limit")

    def test_deadline(self):
        with patch.object(server.time, "monotonic", side_effect=[0, server.MAX_SECONDS + 1]):
            self.assertEqual(server.get_provider_document("7.1.0", "resource", "compute_instance")["error"], "download_timeout")

    def test_encoded_response_rejected(self):
        self.response.headers["Content-Encoding"] = "gzip"
        self.assertEqual(server.get_provider_document("7.1.0", "resource", "compute_instance")["error"], "invalid_content_encoding")
        self.response.iter_content.assert_not_called()

    def test_exact_byte_limit_and_stream_failure(self):
        self.response.headers = {"Content-Type": "text/plain"}
        self.response.iter_content.return_value = [b"a" * server.MAX_BYTES]
        self.assertEqual(len(server.download("https://example.invalid", "text/plain")), server.MAX_BYTES)
        self.response.iter_content.side_effect = server.requests.Timeout("secret")
        self.assertEqual(server.get_provider_document("7.1.0", "resource", "compute_instance")["error"], "reference_unavailable")

    def test_malformed_documents(self):
        for payload in (b"", b"<html>error</html>", b"\xff", MARKDOWN.replace(b"google_compute_instance", b"google_other"), MARKDOWN.replace(b'"google"', b'"aws"'), MARKDOWN + b"\x00"):
            self.respond(payload, "text/plain")
            result = server.get_provider_document("7.1.0", "resource", "compute_instance")
            self.assertIn("error", result)
            self.assertNotIn("markdown", result)
        self.respond(MARKDOWN, "text/html")
        self.assertEqual(server.get_provider_document("7.1.0", "resource", "compute_instance")["error"], "invalid_content_type")
        self.respond(MARKDOWN, "text/plain")
        self.response.headers["Content-Length"] = str(len(MARKDOWN) + 1)
        self.assertEqual(server.get_provider_document("7.1.0", "resource", "compute_instance")["error"], "incomplete_response")

    def test_sanitized_errors(self):
        for exc in (server.requests.Timeout("secret-proxy-password"), server.requests.exceptions.SSLError("secret-cert"), RuntimeError("secret")):
            self.session.get.side_effect = exc
            result = server.get_provider_document("7.1.0", "resource", "compute_instance")
            self.assertEqual(result["error"], "reference_unavailable")
            self.assertNotIn("secret", json.dumps(result).replace("secrets", ""))

    def test_registry_exact_release_and_projection(self):
        self.respond(json.dumps({"versions": [RELEASE]}).encode(), "application/json")
        result = server.get_provider_release("7.1.0")
        self.assertEqual(result["release"], RELEASE)
        self.assertEqual(result["source"], server.REGISTRY_URL)
        self.assertEqual(server.get_provider_release("7.2.0")["error"], "version_not_found")

    def test_registry_historical_integer_protocols(self):
        entries = [RELEASE, {**RELEASE, "version": "1.5.0", "protocols": ["4"]}]
        self.respond(json.dumps({"versions": entries}).encode(), "application/json")
        self.assertEqual(server.get_provider_release("7.1.0")["release"], RELEASE)
        self.assertEqual(server.get_provider_release("1.5.0")["release"]["protocols"], ["4"])

    def test_registry_malformed(self):
        for value in ([], {}, {"versions": []}, {"versions": [RELEASE, RELEASE]}, {"versions": [{"version": "7.1.0"}]}, {"versions": [{**RELEASE, "platforms": [{"os": "../../evil", "arch": "amd64"}]}]}, {"versions": [{**RELEASE, "protocols": "5.0"}]}):
            self.respond(json.dumps(value).encode(), "application/json")
            self.assertEqual(server.get_provider_release("7.1.0")["error"], "invalid_registry_metadata")
        self.respond(b"not json secret", "application/json")
        self.assertEqual(server.get_provider_release("7.1.0")["error"], "reference_unavailable")
        for payload in (b'{"versions": [], "versions": []}', b'{"versions": NaN}'):
            self.respond(payload, "application/json")
            self.assertEqual(server.get_provider_release("7.1.0")["error"], "invalid_registry_metadata")


class CatalogTests(unittest.TestCase):
    def test_actual_fastmcp_catalog(self):
        self.assertEqual(Path(server.__file__).resolve(), (SOURCE_ROOT / "server.py").resolve())
        catalog = asyncio.run(server.mcp.list_tools())
        self.assertEqual({tool.name for tool in catalog}, {"list_architecture_patterns", "get_architecture_pattern", "get_provider_document", "get_provider_release"})
        for tool in catalog:
            self.assertTrue(tool.annotations.readOnlyHint)
            self.assertFalse(tool.annotations.destructiveHint)
            self.assertEqual(tool.annotations.openWorldHint, tool.name.startswith("get_provider_"))
        self.assertTrue(server.mcp.settings.stateless_http)
        self.assertTrue(server.mcp.settings.json_response)
        self.assertEqual(server.mcp.settings.port, 8080)

    def test_local_guides_and_unknown(self):
        with patch.object(server.requests, "Session") as session:
            patterns = server.list_architecture_patterns()["patterns"]
            self.assertEqual(len(patterns), 4)
            for pattern in patterns:
                guide = server.get_architecture_pattern(pattern["id"])["guide"]
                for field in ("tradeoffs", "security", "resources", "data_sources", "evidence_urls"):
                    self.assertTrue(guide[field])
                self.assertTrue(all(url.startswith("https://cloud.google.com/") for url in guide["evidence_urls"]))
            self.assertEqual(server.get_architecture_pattern("unknown")["error"], "unknown_pattern")
            session.assert_not_called()


if __name__ == "__main__":
    unittest.main()
