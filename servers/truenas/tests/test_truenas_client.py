"""Offline tests for truenas_client's shared connection.

A local websockets server on 127.0.0.1 plays TrueNAS.
"""
import json, threading, unittest

from websockets.sync.server import serve

from truenas_client import TrueNasAuthError, TrueNasClient

GOOD_KEY = "good-key"


class FakeTrueNas:
    """Answers auth.login_with_api_key and a few test methods, and counts sessions."""

    def __init__(self):
        self.connections = []
        self.logins = 0
        self.expire_sessions = False  # answer the next non-login call ENOTAUTHENTICATED
        self.server = serve(self._handle, "127.0.0.1", 0)
        self.port = self.server.socket.getsockname()[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def _handle(self, ws):
        self.connections.append(ws)
        authed = False
        for raw in ws:
            req = json.loads(raw)
            rid, method, params = req["id"], req["method"], req.get("params", [])
            if method == "auth.login_with_api_key":
                authed = params == [GOOD_KEY]
                self.logins += authed
                ws.send(json.dumps({"jsonrpc": "2.0", "id": rid, "result": authed}))
                continue
            if not authed or self.expire_sessions:
                self.expire_sessions = False
                ws.send(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {
                    "code": -32001, "message": "Not authenticated",
                    "data": {"errname": "ENOTAUTHENTICATED"}}}))
                continue
            if method == "test.notify_first":
                ws.send(json.dumps({"jsonrpc": "2.0", "method": "collection_update",
                                    "params": {"msg": "changed"}}))
            if method == "test.silent":
                continue  # never answers
            if method == "test.fail":
                ws.send(json.dumps({"jsonrpc": "2.0", "id": rid,
                                    "error": {"code": 22, "message": "EINVAL"}}))
                continue
            ws.send(json.dumps({"jsonrpc": "2.0", "id": rid,
                                "result": {"method": method, "params": params}}))

    def drop_all(self):
        for ws in list(self.connections):
            ws.close()

    def stop(self):
        if self.thread.is_alive():
            self.server.shutdown()
            self.thread.join(timeout=5)


class SharedConnectionTests(unittest.TestCase):
    def setUp(self):
        self.nas = FakeTrueNas()
        self.client = TrueNasClient(f"http://127.0.0.1:{self.nas.port}", GOOD_KEY, timeout=2)

    def tearDown(self):
        self.client._drop()
        self.nas.stop()

    def test_url_is_json_rpc_endpoint(self):
        self.assertEqual(self.client.url, f"ws://127.0.0.1:{self.nas.port}/api/current")
        https = TrueNasClient("https://truenas.example:8443", GOOD_KEY)
        self.assertEqual(https.url, "wss://truenas.example:8443/api/current")

    def test_many_calls_share_one_login(self):
        for i in range(5):
            self.assertEqual(self.client.call("pool.query", [i]),
                             {"method": "pool.query", "params": [i]})
        self.assertEqual(self.nas.logins, 1)
        self.assertEqual(len(self.nas.connections), 1)
        self.assertEqual(self.client.logins, 1)

    def test_reconnects_after_server_drops_connection(self):
        self.client.call("system.info")
        self.nas.drop_all()
        self.assertEqual(self.client.call("system.info")["method"], "system.info")
        self.assertEqual(self.nas.logins, 2)

    def test_logs_in_again_when_session_expires(self):
        self.client.call("system.info")
        self.nas.expire_sessions = True
        self.assertEqual(self.client.call("alert.list")["method"], "alert.list")
        self.assertEqual(self.nas.logins, 2)

    def test_skips_notifications(self):
        self.assertEqual(self.client.call("test.notify_first")["method"], "test.notify_first")

    def test_rpc_error_raises_and_keeps_connection(self):
        with self.assertRaisesRegex(Exception, "test.fail error"):
            self.client.call("test.fail")
        self.client.call("system.info")
        self.assertEqual(self.nas.logins, 1)

    def test_bad_key_raises_without_retry(self):
        bad = TrueNasClient(f"http://127.0.0.1:{self.nas.port}", "wrong", timeout=2)
        with self.assertRaises(TrueNasAuthError):
            bad.call("system.info")
        self.assertEqual(len(self.nas.connections), 1)
        self.assertEqual(self.nas.logins, 0)

    def test_timeout_on_fresh_connection_is_not_retried(self):
        with self.assertRaisesRegex(Exception, "test.silent failed"):
            self.client.call("test.silent")
        self.assertEqual(len(self.nas.connections), 1)

    def test_unreachable_host_raises(self):
        self.nas.stop()
        with self.assertRaisesRegex(Exception, "system.info failed"):
            self.client.call("system.info")

    def test_concurrent_calls_stay_paired(self):
        results, errors = {}, []

        def worker(n):
            try:
                results[n] = self.client.call("pool.query", [n])["params"]
            except Exception as e:  # pragma: no cover - reported below
                errors.append(e)

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(results, {n: [n] for n in range(8)})
        self.assertEqual(self.nas.logins, 1)


if __name__ == "__main__":
    unittest.main()
