"""Credential-free compatibility controls for the Vault MCP image."""
from datetime import datetime, timedelta, timezone
import importlib.metadata
import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock

import jwt
import vault_client


class DependencyTests(unittest.TestCase):
    def test_security_fixed_dependency_and_existing_sdk_versions(self):
        # Installed versions must equal the image's own pins, and the two security pins must
        # stay at or above their fixed releases.
        pins = {}
        for line in Path(vault_client.__file__).with_name('requirements.txt').read_text().splitlines():
            line = line.strip()
            if line and not line.startswith('#'):
                name, version = line.split('==', 1)
                pins[name.split('[', 1)[0]] = version
        self.assertEqual(set(pins), {'mcp', 'hvac', 'PyJWT', 'certifi'})
        for name, version in pins.items():
            with self.subTest(package=name):
                self.assertEqual(importlib.metadata.version(name), version)

        def release(value):
            return tuple(int(part) for part in value.split('.'))
        # CVE-2026-102268 fix, and the oldest certifi this was tested with.
        self.assertGreaterEqual(release(pins['PyJWT']), (2, 14, 0))
        self.assertGreaterEqual(release(pins['certifi']), (2026, 10, 23))
        self.assertLess(release(pins['mcp']), (2,))  # mcp must stay < 2

    def test_jwt_round_trip_rejects_wrong_key_and_expired_token(self):
        key = b'local-test-signing-key-not-a-credential'
        claims = {'sub': 'fixture', 'iss': 'local-fixture', 'aud': 'mcp-vault-tests',
                  'exp': datetime.now(timezone.utc) + timedelta(minutes=5)}
        token = jwt.encode(claims, key, algorithm='HS256')
        options = {'algorithms': ['HS256'], 'audience': 'mcp-vault-tests', 'issuer': 'local-fixture'}
        self.assertEqual(jwt.decode(token, key, **options)['sub'], 'fixture')
        with self.assertRaises(jwt.InvalidSignatureError):
            jwt.decode(token, b'another-local-test-key-not-a-credential', **options)
        expired = jwt.encode({**claims, 'exp': datetime.now(timezone.utc) - timedelta(minutes=1)},
                             key, algorithm='HS256')
        with self.assertRaises(jwt.ExpiredSignatureError):
            jwt.decode(expired, key, **options)

    def test_crypto_extra_is_still_installed(self):
        self.assertIn('RS256', jwt.algorithms.get_default_algorithms())


class ToolCatalogTests(unittest.IsolatedAsyncioTestCase):
    async def test_exact_metadata_only_catalog_and_tool_results(self):
        client = mock.Mock()
        expected = {
            'health': {'sealed': False},
            'seal_status': {'sealed': False},
            'list_secret_paths': ['fixture/'],
            'list_policies': ['default'],
            'list_auth_methods': {'approle/': {'type': 'approle'}},
            'list_audit_devices': {'file/': {'type': 'file'}},
            'list_approle_secret_ids': {'roles': ['fixture-role']},
        }
        for name, result in expected.items():
            getattr(client, name).return_value = result
        spec = importlib.util.spec_from_file_location(
            'mcp_vault_test_server', Path(vault_client.__file__).with_name('server.py'))
        server = importlib.util.module_from_spec(spec)
        with mock.patch.dict('os.environ', {'VAULT_ADDR': 'https://vault.invalid',
                                           'VAULT_ROLE_ID': 'fixture-role',
                                           'VAULT_SECRET_ID': 'fixture-secret'}), \
                mock.patch.object(vault_client, 'VaultClient', return_value=client):
            spec.loader.exec_module(server)
        self.assertEqual({tool.name for tool in await server.mcp.list_tools()}, set(expected))
        for name, result in expected.items():
            with self.subTest(tool=name):
                self.assertEqual(json.loads(getattr(server, name)()), result)
        client.list_secret_paths.assert_called_once_with('secret', '')
        client.list_approle_secret_ids.assert_called_once_with('')


class AppRoleSecretIdTests(unittest.TestCase):
    """list_approle_secret_ids against a faked hvac adapter (no Vault, no network)."""

    NOW = datetime(2026, 12, 3, 1, 0, tzinfo=timezone.utc)
    LIVE = 'aaaaaaaa-1111-2222-3333-444444444444'
    OLD = 'bbbbbbbb-1111-2222-3333-444444444444'
    FOREVER = 'cccccccc-1111-2222-3333-444444444444'

    def make_client(self, lookups, keys=None):
        client = vault_client.VaultClient.__new__(vault_client.VaultClient)
        client.client = mock.Mock()
        client._login = mock.Mock()
        adapter = client.client.adapter
        adapter.list.side_effect = lambda path: {'data': {'keys': keys if keys is not None else list(lookups)}}
        def post(path, json):
            result = lookups[json['secret_id_accessor']]
            if isinstance(result, Exception):
                raise result
            return {'data': result}
        adapter.post.side_effect = post
        return client

    def test_metadata_only_prefix_and_days_left(self):
        client = self.make_client({
            self.LIVE: {'creation_time': '2026-11-22T23:40:36.123456789Z',
                        'expiration_time': '2026-12-22T23:40:36.123456789Z',
                        'last_updated_time': '2026-11-22T23:40:36.123456789Z',
                        'secret_id_ttl': 2592000, 'secret_id_num_uses': 0,
                        'metadata': {'note': 'operator text'}, 'secret_id': 'must-not-leak'},
            self.OLD: {'creation_time': '2026-11-12T18:24:00Z',
                       'expiration_time': '2026-11-30T18:24:00Z', 'secret_id_ttl': 2592000},
            self.FOREVER: {'creation_time': '2026-10-01T00:00:00Z',
                           'expiration_time': '0001-01-01T00:00:00Z', 'secret_id_ttl': 0},
        })
        result = client.list_approle_secret_ids('fixture-role', now=self.NOW)
        text = json.dumps(result)
        for leak in ('must-not-leak', 'operator text', self.LIVE, self.OLD, self.FOREVER):
            self.assertNotIn(leak, text)
        self.assertEqual(result['count'], 3)
        by = {e['accessor_prefix']: e for e in result['secret_ids']}
        self.assertEqual([e['accessor_prefix'] for e in result['secret_ids']],
                         ['cccccccc', 'bbbbbbbb', 'aaaaaaaa'])
        self.assertEqual(by['aaaaaaaa']['expired'], False)
        self.assertAlmostEqual(by['aaaaaaaa']['days_left'], 19.94, places=1)
        self.assertEqual(by['bbbbbbbb']['expired'], True)
        self.assertEqual(by['cccccccc']['expires'], 'never')
        self.assertNotIn('metadata', by['aaaaaaaa'])
        self.assertIn('note', result)
        client.client.adapter.post.assert_any_call(
            '/v1/auth/approle/role/fixture-role/secret-id-accessor/lookup',
            json={'secret_id_accessor': self.LIVE})

    def test_lookup_error_is_per_secret_id(self):
        client = self.make_client({self.LIVE: Exception('permission denied on ' + self.LIVE)})
        entry, = client.list_approle_secret_ids('fixture-role', now=self.NOW)['secret_ids']
        self.assertEqual(entry['accessor_prefix'], 'aaaaaaaa')
        self.assertIn('error', entry)

    def test_empty_role_lists_roles_and_bad_names_are_refused(self):
        client = self.make_client({}, keys=['b-role', 'a-role'])
        self.assertEqual(client.list_approle_secret_ids(''), {'roles': ['a-role', 'b-role']})
        for bad in ('../sys', 'a/b', 'role?x', ' role', '.hidden'):
            with self.subTest(role=bad):
                self.assertEqual(client.list_approle_secret_ids(bad), {'error': 'invalid role name'})
        client.client.adapter.post.assert_not_called()

    def test_missing_role_or_no_secret_ids_is_empty(self):
        import hvac
        client = self.make_client({})
        client.client.adapter.list.side_effect = hvac.exceptions.InvalidPath()
        self.assertEqual(client.list_approle_secret_ids('fixture-role', now=self.NOW)['count'], 0)


class LazyLoginTests(unittest.TestCase):
    """The server must start while Vault is down or sealed (no login at startup)."""

    def make_client(self):
        fake = mock.Mock()
        fake.token = None
        with mock.patch.object(vault_client.hvac, 'Client', return_value=fake):
            client = vault_client.VaultClient('https://vault.invalid', 'role', 'secret')
        return client, fake

    def test_constructor_does_not_log_in(self):
        client, fake = self.make_client()
        fake.auth.approle.login.assert_not_called()
        self.assertIsNone(fake.token)

    def test_vault_down_fails_the_call_not_the_process(self):
        client, fake = self.make_client()
        fake.auth.approle.login.side_effect = ConnectionError('vault down')
        with self.assertRaises(ConnectionError):
            client.list_policies()
        fake.sys.list_acl_policies.assert_not_called()
        # Once Vault answers, the next call logs in and succeeds; later calls reuse the token.
        fake.auth.approle.login.side_effect = None
        fake.auth.approle.login.return_value = {'auth': {'client_token': 'hvs.test'}}
        fake.sys.list_acl_policies.return_value = {'data': {'keys': ['default']}}
        client.list_policies()
        client.list_policies()
        self.assertEqual(fake.token, 'hvs.test')
        self.assertEqual(fake.auth.approle.login.call_count, 2)

    def test_health_and_seal_status_need_no_login(self):
        client, fake = self.make_client()
        fake.auth.approle.login.side_effect = AssertionError('must not log in')
        fake.sys.read_seal_status.return_value = {'sealed': True}
        self.assertEqual(client.seal_status(), {'sealed': True})
        fake.sys.read_health_status.return_value = {'sealed': True, 'initialized': True}
        client.health()
        fake.auth.approle.login.assert_not_called()


class KubernetesAuthTests(unittest.TestCase):
    """Kubernetes auth login, with hvac's auth adapters faked (no Vault, no network)."""

    def setUp(self):
        import tempfile
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.jwt = Path(self.dir.name) / 'token'
        self.jwt.write_text('jwt-one\n')

    def make_client(self):
        client = vault_client.VaultClient('http://127.0.0.1:1', k8s_role='mcp-vault',
                                          jwt_path=str(self.jwt), k8s_mount='kubernetes')
        client.client = mock.Mock()
        client.client.token = None
        client.client.auth.kubernetes.login.side_effect = [
            {'auth': {'client_token': 'token-1'}}, {'auth': {'client_token': 'token-2'}}]
        return client

    def test_login_rereads_the_rotated_token_file(self):
        client = self.make_client()
        self.assertEqual(client.auth_method, 'kubernetes')
        client._login()
        self.assertEqual(client.client.token, 'token-1')
        self.jwt.write_text('jwt-two\n')  # the kubelet rotated the projected token
        client._login()
        self.assertEqual(client.client.token, 'token-2')
        calls = client.client.auth.kubernetes.login.call_args_list
        self.assertEqual([c.kwargs['jwt'] for c in calls], ['jwt-one', 'jwt-two'])
        for c in calls:
            self.assertEqual((c.kwargs['role'], c.kwargs['mount_point'], c.kwargs['use_token']),
                             ('mcp-vault', 'kubernetes', False))
        client.client.auth.approle.login.assert_not_called()

    def test_expired_token_logs_in_again_with_the_current_jwt(self):
        client = self.make_client()
        fn = mock.Mock(side_effect=[Exception('permission denied: invalid token'), 'ok'])
        client.client.token = 'stale'
        self.jwt.write_text('jwt-two\n')
        self.assertEqual(client._call(fn), 'ok')
        self.assertEqual(client.client.auth.kubernetes.login.call_args.kwargs['jwt'], 'jwt-two')

    def test_missing_token_file_fails_the_call_not_the_process(self):
        client = self.make_client()
        self.jwt.unlink()
        with self.assertRaises(FileNotFoundError):
            client._call(mock.Mock())

    def test_constructor_needs_exactly_one_method(self):
        with self.assertRaises(ValueError):
            vault_client.VaultClient('http://127.0.0.1:1')
        with self.assertRaises(ValueError):
            vault_client.VaultClient('http://127.0.0.1:1', 'role-id')
        with self.assertRaises(ValueError):
            vault_client.VaultClient('http://127.0.0.1:1', 'role-id', 'secret-id', k8s_role='mcp-vault')
        self.assertEqual(vault_client.VaultClient('http://127.0.0.1:1', 'role-id', 'secret-id').auth_method,
                         'approle')


class ServerAuthSelectionTests(unittest.TestCase):
    """server.py picks the login method from VAULT_AUTH_METHOD."""

    def load(self, env):
        spec = importlib.util.spec_from_file_location(
            'mcp_vault_auth_server', Path(vault_client.__file__).with_name('server.py'))
        server = importlib.util.module_from_spec(spec)
        with mock.patch.dict('os.environ', env, clear=True), \
                mock.patch.object(vault_client, 'VaultClient') as client:
            spec.loader.exec_module(server)
        return client

    def test_kubernetes(self):
        client = self.load({'VAULT_ADDR': 'https://vault.invalid', 'VAULT_K8S_ROLE': 'mcp-vault', 'VAULT_AUTH_METHOD': 'kubernetes',
                            'VAULT_K8S_MOUNT': 'kubernetes', 'VAULT_JWT_PATH': '/run/token'})
        self.assertEqual(client.call_args.kwargs,
                         {'k8s_role': 'mcp-vault', 'jwt_path': '/run/token', 'k8s_mount': 'kubernetes'})

    def test_approle_is_the_default(self):
        client = self.load({'VAULT_ADDR': 'https://vault.invalid', 'VAULT_ROLE_ID': 'role-id', 'VAULT_SECRET_ID': 'secret-id'})
        self.assertEqual(client.call_args.args[1:], ('role-id', 'secret-id'))

    def test_unknown_method_is_refused(self):
        with self.assertRaises(SystemExit):
            self.load({'VAULT_ADDR': 'https://vault.invalid', 'VAULT_AUTH_METHOD': 'token'})


if __name__ == '__main__':
    unittest.main()
