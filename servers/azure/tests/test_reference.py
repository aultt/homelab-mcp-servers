import asyncio
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import azure_reference as reference
import server

DOCUMENT = ('---\npage_title: "Azure Resource Manager: azurerm_storage_account"\n'
            'description: example\n---\n# azurerm_storage_account\n\nReference content.\n')
RELEASE = {"version": "4.81.0", "protocols": ["5.0"],
           "platforms": [{"os": "linux", "arch": "amd64"}]}


class ReferenceTests(unittest.TestCase):
    def test_patterns_offline_and_copy_isolated(self):
        with patch.object(reference.requests, "Session", side_effect=AssertionError("network forbidden")):
            catalog = reference.list_patterns()
            self.assertEqual(len(catalog["patterns"]), 5)
            for entry in catalog["patterns"]:
                guide = reference.get_pattern(entry["name"])
                self.assertTrue(guide["tradeoffs"])
                self.assertTrue(guide["security"])
                self.assertTrue(guide["terraform_resources"])
                self.assertTrue(guide["terraform_data_sources"])
                self.assertTrue(all(url.startswith("https://learn.microsoft.com/") for url in guide["evidence_urls"]))
                guide["security"].append("changed")
                self.assertNotIn("changed", reference.get_pattern(entry["name"])["security"])
        self.assertIn("Humans alone", catalog["handoff"])
        self.assertFalse(catalog["cost_validated"])

    def test_invalid_inputs_never_fetch(self):
        with patch.object(reference, "fetch_text") as fetch:
            for version in ("latest", "main", "v4.81.0", "04.81.0", "4.081.0", "4.81.00", "4.81.0-beta", "4.81.0/../../main", "４.81.0", "4.81.0?x", None):
                with self.subTest(version=version), self.assertRaises(reference.ReferenceError):
                    reference.get_provider_doc(version, "resource", "storage_account")
                with self.assertRaises(reference.ReferenceError):
                    reference.get_provider_release(version)
            for name in ("azurerm_storage_account", "../storage_account", "https://example.com", "storage_account.html.markdown", "storage_account?x", "a" * 81, "storage__account", None):
                with self.subTest(name=name), self.assertRaises(reference.ReferenceError):
                    reference.get_provider_doc("4.81.0", "resource", name)
            with self.assertRaises(reference.ReferenceError):
                reference.get_provider_doc("4.81.0", "provider", "storage_account")
            fetch.assert_not_called()

    def test_document_fixed_source_and_metadata(self):
        for kind, directory in (("resource", "r"), ("data-source", "d")):
            document = DOCUMENT if kind == "resource" else DOCUMENT.replace("# azurerm_", "# Data Source: azurerm_")
            with patch.object(reference, "fetch_text", return_value=document) as fetch:
                result = reference.get_provider_doc("4.81.0", kind, "storage_account")
            self.assertEqual(result["source"], f"{reference.RAW_ROOT}/v4.81.0/website/docs/{directory}/storage_account.html.markdown")
            fetch.assert_called_once_with(result["source"], reference.MAX_DOC_BYTES, ("text/plain", "text/markdown"))
            self.assertEqual(result["version"], "4.81.0")
            self.assertEqual(result["provider"], "hashicorp/azurerm")
            self.assertTrue(result["untrusted_reference_content"])
            self.assertFalse(result["plan_run"])
            self.assertEqual(result["content"], document)

    def test_document_kind_must_match_observed_upstream_heading(self):
        for kind, document in (("data-source", DOCUMENT),
                               ("resource", DOCUMENT.replace("# azurerm_", "# Data Source: azurerm_"))):
            with patch.object(reference, "fetch_text", return_value=document):
                with self.assertRaisesRegex(reference.ReferenceError, "document_identity_mismatch"):
                    reference.get_provider_doc("4.81.0", kind, "storage_account")

    def test_wrong_and_ambiguous_document_identity(self):
        for text in ("not Markdown", DOCUMENT.replace("storage_account", "virtual_network"),
                     DOCUMENT.replace("# azurerm_storage_account", "# azurerm_virtual_network"),
                     DOCUMENT.replace("description: example", 'page_title: "Azure Resource Manager: azurerm_storage_account"'),
                     DOCUMENT + "# azurerm_storage_account\n"):
            with self.subTest(text=text), patch.object(reference, "fetch_text", return_value=text):
                with self.assertRaises(reference.ReferenceError):
                    reference.get_provider_doc("4.81.0", "resource", "storage_account")

    def test_registry_exact_release(self):
        with patch.object(reference, "fetch_text", return_value=json.dumps({"versions": [RELEASE]})) as fetch:
            result = reference.get_provider_release("4.81.0")
        fetch.assert_called_once_with(reference.REGISTRY_URL, reference.MAX_REGISTRY_BYTES, ("application/json",))
        self.assertEqual(result["platforms"], RELEASE["platforms"])
        self.assertEqual(result["protocols"], ["5.0"])
        with patch.object(reference, "fetch_text", return_value=json.dumps({"versions": [RELEASE]})):
            with self.assertRaisesRegex(reference.ReferenceError, "version_not_found"):
                reference.get_provider_release("4.80.0")

    def test_registry_rejects_malformed_duplicate_and_nonfinite_json(self):
        payloads = ["not json", "[]", '{"versions":[],"versions":[]}',
                    '{"versions":NaN}', '{"versions":Infinity}',
                    json.dumps({"versions": [RELEASE, RELEASE]}),
                    json.dumps({"versions": [None]}),
                    json.dumps({"versions": []})]
        for fields in ({"protocols": []}, {"protocols": ["5.0", "5.0"]},
                       {"protocols": [True]}, {"platforms": []},
                       {"platforms": RELEASE["platforms"] * 2},
                       {"platforms": [{"os": "linux", "arch": "amd64", "url": "https://evil.invalid"}]},
                       {"platforms": [{"os": "../linux", "arch": "amd64"}]}):
            payloads.append(json.dumps({"versions": [{**RELEASE, **fields}]}))
        for payload in payloads:
            with self.subTest(payload=payload), patch.object(reference, "fetch_text", return_value=payload):
                with self.assertRaisesRegex(reference.ReferenceError, "malformed_registry_response"):
                    reference.get_provider_release("4.81.0")

    def test_sanitized_error_boundary(self):
        for function, args in ((server.get_terraform_provider_doc, ("4.81.0", "resource", "storage_account")),
                               (server.get_terraform_provider_release, ("4.81.0",))):
            with patch.object(reference, "fetch_text", side_effect=RuntimeError("credential=https://secret.invalid")):
                result = function(*args)
            self.assertEqual(result["error"], "reference_unavailable")
            self.assertNotIn("secret.invalid", json.dumps(result))
        self.assertEqual(server.get_architecture_pattern("not-a-pattern")["error"], "unknown_pattern")

    def test_real_fastmcp_catalog_annotations(self):
        tools = asyncio.run(server.mcp.list_tools())
        self.assertEqual({tool.name for tool in tools}, {
            "list_architecture_patterns", "get_architecture_pattern",
            "get_terraform_provider_doc", "get_terraform_provider_release"})
        for tool in tools:
            self.assertTrue(tool.annotations.readOnlyHint)
            self.assertFalse(tool.annotations.destructiveHint)
            self.assertEqual(tool.annotations.openWorldHint, tool.name.startswith("get_terraform_"))
        self.assertTrue(server.mcp.settings.stateless_http)
        self.assertTrue(server.mcp.settings.json_response)


class TransportTests(unittest.TestCase):
    def fetch(self, chunks=None, headers=None, status=200, limit=100):
        response = MagicMock()
        response.__enter__.return_value = response
        response.status_code = status
        response.headers = {"Content-Type": "text/plain", **(headers or {})}
        response.iter_content.return_value = chunks if chunks is not None else [b"good"]
        session = MagicMock()
        session.__enter__.return_value = session
        session.get.return_value = response
        with patch.object(reference.requests, "Session", return_value=session):
            text = reference.fetch_text(reference.RAW_ROOT + "/v4.81.0/website/docs/r/storage_account.html.markdown", limit, ("text/plain",))
        return text, session, response

    def test_verified_tls_no_redirect_environment_or_auth(self):
        text, session, response = self.fetch(headers={"Content-Length": "4"})
        self.assertEqual(text, "good")
        self.assertFalse(session.trust_env)
        self.assertIsNone(session.auth)
        self.assertEqual(session.proxies, {})
        options = session.get.call_args.kwargs
        self.assertEqual(options["verify"], reference.certifi.where())
        self.assertFalse(options["allow_redirects"])
        self.assertEqual(options["timeout"], (3, 6))
        self.assertTrue(options["stream"])
        self.assertEqual(options["headers"]["Accept-Encoding"], "identity")
        response.iter_content.assert_called_once_with(chunk_size=8192)
        response.__exit__.assert_called_once()
        session.__exit__.assert_called_once()

    def test_reject_status_type_encoding_length_and_partial_reads(self):
        cases = [{"status": 302}, {"status": 404}, {"headers": {"Content-Type": "text/html"}},
                 {"headers": {"Content-Encoding": "gzip"}}, {"headers": {"Content-Length": "-1"}},
                 {"headers": {"Content-Length": "101"}}, {"headers": {"Content-Length": "４"}},
                 {"headers": {"Content-Length": "6"}}, {"chunks": []},
                 {"chunks": [b"a" * 51, b"b" * 50]}, {"chunks": [b"\xff"]}, {"chunks": [b"\x00"]}]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(reference.ReferenceError):
                self.fetch(**case)

    def test_deadline_between_chunks_and_after_completion(self):
        for times in ([0, 16], [0, 1, 16]):
            with patch.object(reference.time, "monotonic", side_effect=times):
                with self.assertRaisesRegex(reference.ReferenceError, "download_deadline_exceeded"):
                    self.fetch()

    def test_transport_exception_sanitized(self):
        with patch.object(reference.requests, "Session", side_effect=RuntimeError("private payload")):
            with self.assertRaisesRegex(reference.ReferenceError, "^reference_fetch_failed$"):
                reference.fetch_text(reference.REGISTRY_URL, 100, ("application/json",))


if __name__ == "__main__":
    unittest.main()
