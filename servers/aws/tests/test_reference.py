import asyncio
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import aws_reference as reference

MARKDOWN = '---\npage_title: "AWS: aws_s3_bucket"\n---\n# Resource: aws_s3_bucket\nReal documentation.\n'


class ReferenceTests(unittest.TestCase):
    def setUp(self):
        self.transport = patch.object(reference.requests, "Session")
        self.session_class = self.transport.start()
        self.addCleanup(self.transport.stop)
        self.session = self.session_class.return_value.__enter__.return_value
        self.response = self.session.get.return_value.__enter__.return_value
        self.response.status_code = 200
        self.response.headers = {"Content-Type": "text/plain; charset=utf-8"}
        self.response.iter_content.return_value = [MARKDOWN.encode()]

    def test_real_version_bound_path_and_transport(self):
        result = reference.get_provider_doc("6.0.0", "resource", "s3_bucket")
        self.assertEqual(result["content"], MARKDOWN)
        self.assertEqual(result["version"], "6.0.0")
        self.assertIn("UNTRUSTED", result["content_trust"])
        self.assertFalse(result["terraform_validated"])
        self.assertFalse(result["plan_run"])
        self.assertFalse(self.session.trust_env)
        args, kwargs = self.session.get.call_args
        self.assertEqual(args[0], reference.RAW_ROOT + "/v6.0.0/website/docs/r/s3_bucket.html.markdown")
        self.assertEqual(kwargs["timeout"], (3, 6))
        self.assertFalse(kwargs["allow_redirects"])
        self.assertTrue(kwargs["stream"])
        self.assertEqual(kwargs["verify"], reference.certifi.where())

    def test_data_source_path(self):
        self.response.iter_content.return_value = [MARKDOWN.replace("s3_bucket", "caller_identity").replace("# Resource:", "# Data Source:").encode()]
        reference.get_provider_doc("5.0.0", "data-source", "caller_identity")
        self.assertTrue(self.session.get.call_args.args[0].endswith("/d/caller_identity.html.markdown"))

    def test_reject_versions_before_transport(self):
        for version in ("main", "latest", "v6.0.0", "6.0", "6.0.0-beta", "6.0.0/../main", "6.0.0?x=y", "6.0.0\n", "06.0.0", "6.00.0", "6.0.00", "\uff16.0.0", None):
            with self.subTest(version=version), self.assertRaises(reference.ReferenceError):
                reference.get_provider_doc(version, "resource", "s3_bucket")
        self.session_class.assert_not_called()

    def test_reject_names_and_kind_before_transport(self):
        for name in ("../s3_bucket", "s3_bucket.html.markdown", "aws_s3_bucket", "https://evil.test", "s3_bucket?x", "s3_bucket#x", "s3_bucket\n", "a" * 81, "S3_bucket", "s3%2fbucket", None):
            with self.subTest(name=name), self.assertRaises(reference.ReferenceError):
                reference.get_provider_doc("6.0.0", "resource", name)
        for kind in ("r", "d", "../r", "RESOURCE"):
            with self.assertRaises(reference.ReferenceError):
                reference.get_provider_doc("6.0.0", kind, "s3_bucket")
        self.session_class.assert_not_called()

    def test_redirect_and_http_failures_rejected(self):
        for status_code in (301, 302, 307, 401, 404, 429, 500):
            self.response.status_code = status_code
            with self.subTest(status_code=status_code), self.assertRaisesRegex(reference.ReferenceError, "http_status_rejected"):
                reference.get_provider_doc("6.0.0", "resource", "s3_bucket")
        self.response.iter_content.assert_not_called()

    def test_declared_length_bounds(self):
        for length in (str(reference.MAX_DOC_BYTES + 1), "-1", "nonsense", "\uff11"):
            self.response.headers["Content-Length"] = length
            with self.subTest(length=length), self.assertRaises(reference.ReferenceError):
                reference.get_provider_doc("6.0.0", "resource", "s3_bucket")
        self.response.iter_content.assert_not_called()

    def test_stream_bounds_without_length(self):
        self.response.iter_content.return_value = [b"a" * reference.MAX_DOC_BYTES, b"b"]
        with self.assertRaisesRegex(reference.ReferenceError, "download_too_large"):
            reference.get_provider_doc("6.0.0", "resource", "s3_bucket")

    def test_exact_transport_byte_limit(self):
        self.response.iter_content.return_value = [b"a" * reference.MAX_DOC_BYTES]
        self.assertEqual(len(reference.fetch_text(reference.RAW_ROOT, reference.MAX_DOC_BYTES, ("text/plain",))), reference.MAX_DOC_BYTES)

    def test_deadline_and_empty(self):
        with patch.object(reference.time, "monotonic", side_effect=[0, 16]):
            with self.assertRaisesRegex(reference.ReferenceError, "download_deadline_exceeded"):
                reference.get_provider_doc("6.0.0", "resource", "s3_bucket")
        self.response.iter_content.return_value = []
        with self.assertRaisesRegex(reference.ReferenceError, "empty_response"):
            reference.get_provider_doc("6.0.0", "resource", "s3_bucket")

    def test_malformed_markdown_and_utf8(self):
        for content in (b"<html>error</html>", b"\xff", b"\x00", MARKDOWN.replace("AWS: aws_s3_bucket", "AWS: aws_other").encode(), MARKDOWN.replace("# Resource:", "# Data Source:").encode()):
            self.response.iter_content.return_value = [content]
            with self.subTest(content=content), self.assertRaises(reference.ReferenceError):
                reference.get_provider_doc("6.0.0", "resource", "s3_bucket")
        self.response.headers = {"Content-Type": "text/html"}
        with self.assertRaisesRegex(reference.ReferenceError, "unexpected_content_type"):
            reference.get_provider_doc("6.0.0", "resource", "s3_bucket")

    def test_transport_exception_sanitized_and_closed(self):
        self.response.iter_content.side_effect = reference.requests.RequestException("secret proxy password")
        with self.assertRaises(reference.ReferenceError) as caught:
            reference.get_provider_doc("6.0.0", "resource", "s3_bucket")
        self.assertEqual(str(caught.exception), "reference_fetch_failed")
        self.session.get.return_value.__exit__.assert_called_once()
        self.session_class.return_value.__exit__.assert_called_once()

    def test_tls_and_connection_failures_sanitized(self):
        for error in (reference.requests.exceptions.SSLError("private TLS details"),
                      reference.requests.Timeout("private proxy details")):
            self.session.get.side_effect = error
            with self.assertRaisesRegex(reference.ReferenceError, "^reference_fetch_failed$"):
                reference.get_provider_doc("6.0.0", "resource", "s3_bucket")

    def registry_payload(self, payload):
        self.response.headers = {"Content-Type": "application/json"}
        self.response.iter_content.return_value = [json.dumps(payload).encode()]

    def test_release_projects_exact_version(self):
        release = {"version": "6.0.0", "protocols": ["5.0"], "platforms": [{"os": "linux", "arch": "amd64"}], "unexpected": "not returned"}
        self.registry_payload({"versions": [release]})
        result = reference.get_provider_release("6.0.0")
        self.assertEqual(result["platforms"], release["platforms"])
        self.assertNotIn("unexpected", result)
        self.assertEqual(self.session.get.call_args.args[0], reference.REGISTRY_URL)

    def test_release_invalid_version_no_request(self):
        with self.assertRaises(reference.ReferenceError):
            reference.get_provider_release("latest")
        self.session_class.assert_not_called()

    def test_release_missing_and_malformed(self):
        for payload in ({}, {"versions": {}}, {"versions": [None]}, {"versions": [{"version": "6.0.0"}]}, {"versions": [{"version": "6.0.0", "protocols": "5.0", "platforms": []}]}, {"versions": [{"version": "6.0.0"}] * 2}, {"versions": [{"version": "5.0.0"}]}):
            self.registry_payload(payload)
            with self.subTest(payload=payload), self.assertRaises(reference.ReferenceError):
                reference.get_provider_release("6.0.0")

    def test_registry_body_bounds_and_invalid_json(self):
        self.response.headers = {"Content-Type": "application/json"}
        self.response.iter_content.return_value = [b"a" * reference.MAX_REGISTRY_BYTES, b"b"]
        with self.assertRaisesRegex(reference.ReferenceError, "download_too_large"):
            reference.get_provider_release("6.0.0")
        self.response.iter_content.return_value = [b"{not json}"]
        with self.assertRaisesRegex(reference.ReferenceError, "malformed_registry_response"):
            reference.get_provider_release("6.0.0")

    def test_local_guides_no_transport_and_human_handoff(self):
        for pattern in reference.list_patterns()["patterns"]:
            result = reference.get_pattern(pattern["name"])
            self.assertTrue(result["tradeoffs"] and result["security"] and result["terraform_resources"])
            self.assertTrue(all(url.startswith("https://docs.aws.amazon.com/") for url in result["evidence_urls"]))
            self.assertIn("human-only", result["handoff"])
            self.assertIn("pull request", result["handoff"])
            self.assertFalse(result["plan_run"])
        with self.assertRaises(reference.ReferenceError):
            reference.get_pattern("unknown")
        self.session_class.assert_not_called()


@unittest.skipUnless(importlib.util.find_spec("mcp"), "MCP runtime unavailable; catalog unverified")
class CatalogTests(unittest.TestCase):
    def test_actual_fastmcp_catalog(self):
        import server
        tools = asyncio.run(server.mcp.list_tools())
        expected = {"list_architecture_patterns": False, "get_architecture_pattern": False,
                    "get_terraform_provider_doc": True, "get_terraform_provider_release": True}
        self.assertEqual({tool.name for tool in tools}, set(expected))
        for tool in tools:
            self.assertTrue(tool.annotations.readOnlyHint)
            self.assertFalse(tool.annotations.destructiveHint)
            self.assertEqual(tool.annotations.openWorldHint, expected[tool.name])
        self.assertTrue(server.mcp.settings.stateless_http)
        self.assertTrue(server.mcp.settings.json_response)
        self.assertEqual(server.mcp.settings.port, 8080)
        doc = next(tool for tool in tools if tool.name == "get_terraform_provider_doc")
        self.assertEqual(set(doc.inputSchema["required"]), {"version", "kind", "name"})

    def test_readiness_protocol_against_actual_mcp_app(self):
        import server
        from starlette.testclient import TestClient
        with TestClient(server.mcp.streamable_http_app(), base_url="http://127.0.0.1:8080") as client:
            response = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={"Accept": "application/json, text/event-stream"})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["id"], 1)
            self.assertEqual(len(response.json()["result"]["tools"]), 4)
            result = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "list_architecture_patterns", "arguments": {}}},
                headers={"Accept": "application/json, text/event-stream"})
            self.assertEqual(result.status_code, 200)
            self.assertFalse(result.json()["result"].get("isError", False))

    def test_tool_errors_are_sanitized(self):
        import server
        with patch.object(server, "get_provider_doc", side_effect=RuntimeError("private payload")):
            result = server.get_terraform_provider_doc("6.0.0", "resource", "s3_bucket")
        self.assertEqual(result["error"], "reference_request_failed")
        self.assertNotIn("private payload", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
