"""Real -dev Vault check of policy.hcl.

Skipped unless VAULT_TEST_BINARY points at a vault binary; it starts its own
-dev server on a random localhost port and never touches another Vault:

    VAULT_TEST_BINARY=$(command -v vault) python -m unittest test_policy_vault -v
"""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.request

import hvac
import vault_client

POLICY = Path(vault_client.__file__).with_name("policy.hcl")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(os.environ.get("VAULT_TEST_BINARY"), "set VAULT_TEST_BINARY to run against a real -dev Vault")
class RealVault(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addr = f"http://127.0.0.1:{free_port()}"
        cls.home = tempfile.TemporaryDirectory()
        cls.proc = subprocess.Popen(
            [os.environ["VAULT_TEST_BINARY"], "server", "-dev", "-dev-root-token-id=root",
             f"-dev-listen-address={cls.addr.removeprefix('http://')}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={"HOME": cls.home.name, "PATH": os.environ.get("PATH", "")})
        for _ in range(100):
            try:
                urllib.request.urlopen(cls.addr + "/v1/sys/health", timeout=1)
                break
            except Exception:
                time.sleep(0.1)
        root = cls.root = hvac.Client(url=cls.addr, token="root")
        root.sys.enable_auth_method("approle")
        root.sys.create_or_update_policy("mcp-vault", POLICY.read_text())
        root.write("auth/approle/role/mcp-vault", token_policies="mcp-vault",
                   token_ttl="1h", secret_id_ttl=0)
        root.write("auth/approle/role/example", token_policies="default", secret_id_ttl="720h")
        for _ in range(2):
            root.write("auth/approle/role/example/secret-id")
        role_id = root.read("auth/approle/role/mcp-vault/role-id")["data"]["role_id"]
        secret_id = root.write("auth/approle/role/mcp-vault/secret-id")["data"]["secret_id"]
        os.environ["VAULT_VERIFY_TLS"] = "false"
        # Logs in through AppRole exactly as the server does.
        cls.client = vault_client.VaultClient(cls.addr, role_id, secret_id)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(10)
        cls.home.cleanup()

    def test_tool_works_under_the_policy(self):
        self.assertIn("example", self.client.list_approle_secret_ids("")["roles"])
        result = self.client.list_approle_secret_ids("example", now=datetime.now(timezone.utc))
        self.assertEqual(result["count"], 2)
        for entry in result["secret_ids"]:
            self.assertNotIn("error", entry)
            self.assertEqual(len(entry["accessor_prefix"]), 8)
            self.assertAlmostEqual(entry["days_left"], 30, delta=0.1)
        own = self.client.list_approle_secret_ids("mcp-vault")["secret_ids"]
        self.assertEqual([e.get("expires") for e in own], ["never"])
        full = set(self.root.list("auth/approle/role/example/secret-id")["data"]["keys"])
        text = json.dumps(result)
        for accessor in full:
            self.assertNotIn(accessor, text)

    def test_existing_tools_still_work(self):
        self.assertIn("mcp-vault", self.client.list_policies())
        self.assertIn("approle/", self.client.list_auth_methods())

    def test_policy_cannot_issue_read_or_destroy(self):
        accessor = self.root.list("auth/approle/role/example/secret-id")["data"]["keys"][0]
        c = self.client.client
        denied = [
            ("post", "auth/approle/role/example/secret-id", {}),
            ("post", "auth/approle/role/example/custom-secret-id", {"secret_id": "x" * 36}),
            ("get", "auth/approle/role/example/role-id", None),
            ("get", "auth/approle/role/example", None),
            ("post", "auth/approle/role/example", {"secret_id_ttl": 0}),
            ("post", "auth/approle/role/example/secret-id/lookup", {"secret_id": "x"}),
            ("post", "auth/approle/role/example/secret-id/destroy", {"secret_id": "x"}),
            ("post", "auth/approle/role/example/secret-id-accessor/destroy", {"secret_id_accessor": accessor}),
            ("get", "secret/data/anything", None),
        ]
        for method, path, body in denied:
            with self.subTest(method=method, path=path):
                with self.assertRaises(hvac.exceptions.Forbidden):
                    getattr(c.adapter, method)(f"/v1/{path}", **({"json": body} if body is not None else {}))
        self.assertEqual(len(self.root.list("auth/approle/role/example/secret-id")["data"]["keys"]), 2)


if __name__ == "__main__":
    unittest.main()
