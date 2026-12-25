"""Branch, compare, commit and registry-digest tools."""
import hashlib
import json
import unittest
from unittest import mock
from unittest.mock import Mock

import refs
from gitea_client import GiteaClient

SHA = 'a' * 40
OTHER = 'b' * 40


def client():
    c = GiteaClient.__new__(GiteaClient)
    c.registry = 'https://gitea.example'
    c.username = 'bot'
    c._token = 'tok'
    c.timeout = 5
    return c


def branch(name, sha=SHA, ts='2026-12-01T00:00:00Z', protected=False):
    return {'name': name, 'protected': protected,
            'commit': {'id': sha, 'timestamp': ts, 'message': 'subject\nbody'}}


class RefChecks(unittest.TestCase):
    def test_refs(self):
        for good in ('main', 'feature/login', 'v1.2.3', 'release-1.25'):
            refs.check_ref(good)
        for bad in ('', '-x', '/x', 'a..b', 'x/', 'a//b', 'x.lock', 'a b', 'a@{1}', 'a?b', None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                refs.check_ref(bad)

    def test_prefixes(self):
        for good in ('', 'agent/', 'feature/', 'release-'):
            refs.check_prefix(good)
        for bad in ('/', '-', 'a//', '../', 'x y'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                refs.check_prefix(bad)

    def test_package_and_tag(self):
        refs.check_package('web')
        refs.check_package('team/my.app_x')
        refs.check_tag(SHA)
        for bad in ('MCP', '../x', 'a//b', '-a', 'a/'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                refs.check_package(bad)
        for bad in ('', '.x', 'a/b', 'x' * 129, 'a:b'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                refs.check_tag(bad)


class ClientReads(unittest.TestCase):
    def test_list_branches_filters_pages_and_sorts(self):
        c = client()
        page1 = [branch(f'other-{i}') for i in range(48)] + [
            branch('agent/a', ts='2026-11-01T00:00:00Z'), branch('main', protected=True)]
        page2 = [branch('agent/b', ts='2026-12-02T00:00:00Z')]
        c._req = Mock(side_effect=[page1, page2])
        out = c.list_branches('o', 'r', 'agent/', limit=10)
        self.assertEqual([b['name'] for b in out['branches']], ['agent/b', 'agent/a'])
        self.assertEqual(out['branches'][0]['message'], 'subject')
        self.assertEqual((out['scanned'], out['matched'], out['complete']), (51, 2, True))
        self.assertEqual(c._req.call_args_list[1].kwargs['params'], {'page': 2, 'limit': 50})

    def test_list_branches_reports_page_cap(self):
        c = client()
        c._req = Mock(return_value=[branch(f'x-{i}') for i in range(50)])
        out = c.list_branches('o', 'r', '', max_pages=2)
        self.assertFalse(out['complete'])
        self.assertEqual(c._req.call_count, 2)

    def test_compare_aggregates_commits(self):
        c = client()
        c._req = Mock(return_value={'total_commits': 2, 'commits': [
            {'sha': SHA, 'commit': {'message': 'one\n\nmore', 'author': {'name': 'a', 'date': 'd1'}},
             'stats': {'additions': 3, 'deletions': 1},
             'files': [{'filename': 'b.py', 'status': 'added'}, {'filename': 'a.py', 'status': 'modified'}]},
            {'sha': OTHER, 'commit': {'message': 'two', 'author': {'name': 'b', 'date': 'd2'}},
             'stats': {'additions': 2, 'deletions': 0},
             'files': [{'filename': 'b.py', 'status': 'modified'}]}]})
        out = c.compare_refs('o', 'r', 'main', 'feature/x', max_files=1)
        self.assertEqual(c._req.call_args.args, ('GET', '/repos/o/r/compare/main...feature/x'))
        self.assertEqual([x['message'] for x in out['commits']], ['one', 'two'])
        self.assertEqual(out['files'], [{'filename': 'a.py', 'status': 'modified'}])
        self.assertEqual((out['changed_files'], out['files_truncated']), (2, True))
        self.assertEqual((out['additions_summed'], out['deletions_summed']), (5, 1))
        self.assertTrue(out['commits_complete'])

    def test_compare_refuses_bad_refs_before_any_request(self):
        c = client()
        c._req = Mock()
        for base, head in (('main', 'a..b'), ('../x', 'y'), ('main', 'x?y=1')):
            with self.subTest(head=head), self.assertRaises(ValueError):
                c.compare_refs('o', 'r', base, head)
        c._req.assert_not_called()

    def test_get_commit(self):
        c = client()
        c._req = Mock(return_value={
            'sha': SHA, 'html_url': 'u', 'commit': {
                'message': 'msg', 'author': {'name': 'a', 'email': 'a@x', 'date': 'd'},
                'committer': {'name': 'c', 'date': 'e'}},
            'parents': [{'sha': OTHER}], 'stats': {'additions': 1, 'deletions': 2, 'total': 3},
            'files': [{'filename': 'f', 'status': 'modified'}]})
        out = c.get_commit('o', 'r', SHA[:12])
        self.assertEqual(c._req.call_args.args, ('GET', f'/repos/o/r/git/commits/{SHA[:12]}'))
        self.assertEqual(out['parents'], [OTHER])
        self.assertEqual(out['stats']['total'], 3)
        self.assertNotIn('a@x', json.dumps(out))


def response(status, body=b'', headers=None):
    r = Mock()
    r.status_code = status
    r.ok = 200 <= status < 300
    r.content = body
    r.headers = headers or {}
    r.json = Mock(side_effect=lambda: json.loads(body))
    return r


class PackageDigest(unittest.TestCase):
    INDEX = json.dumps({'mediaType': 'application/vnd.oci.image.index.v1+json', 'manifests': [
        {'digest': 'sha256:' + '1' * 64, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
         'platform': {'os': 'linux', 'architecture': 'amd64'}}]}).encode()

    def digest(self, body):
        return 'sha256:' + hashlib.sha256(body).hexdigest()

    def test_token_exchange_then_digest(self):
        challenge = {'WWW-Authenticate': 'Bearer realm="https://gitea.example/v2/token",'
                                         'service="container_registry",scope="*"'}
        ok = response(200, self.INDEX, {'Docker-Content-Digest': self.digest(self.INDEX),
                                        'Content-Type': 'application/vnd.oci.image.index.v1+json'})
        token = response(200, b'{"token": "jwt"}')
        with mock.patch('gitea_client.requests.get', side_effect=[response(401, b'', challenge), token, ok]) as get:
            out = client().package_digest('platform', 'web', SHA)
        self.assertEqual(out['digest'], self.digest(self.INDEX))
        self.assertEqual(out['platforms'][0]['architecture'], 'amd64')
        self.assertEqual(out['reference'], f'gitea.example/platform/web:{SHA}')
        token_call = get.call_args_list[1]
        self.assertEqual(token_call.args[0], 'https://gitea.example/v2/token')
        self.assertEqual(token_call.kwargs['auth'], ('bot', 'tok'))
        self.assertEqual(token_call.kwargs['params']['scope'], 'repository:platform/web:pull')
        self.assertEqual(get.call_args_list[2].kwargs['headers']['Authorization'], 'Bearer jwt')

    def test_token_never_sent_to_a_foreign_realm(self):
        challenge = {'WWW-Authenticate': 'Bearer realm="https://evil.example/token"'}
        with mock.patch('gitea_client.requests.get', side_effect=[response(401, b'', challenge)]) as get:
            with self.assertRaisesRegex(ValueError, 'realm'):
                client().package_digest('platform', 'web', SHA)
        self.assertEqual(get.call_count, 1)

    def test_missing_scope_is_named(self):
        challenge = {'WWW-Authenticate': 'Bearer realm="https://gitea.example/v2/token"'}
        with mock.patch('gitea_client.requests.get',
                        side_effect=[response(401, b'', challenge), response(403)]):
            with self.assertRaisesRegex(PermissionError, 'read:package'):
                client().package_digest('platform', 'web', SHA)

    def test_digest_mismatch_refused(self):
        bad = response(200, self.INDEX, {'Docker-Content-Digest': 'sha256:' + '0' * 64})
        with mock.patch('gitea_client.requests.get', side_effect=[bad]):
            with self.assertRaisesRegex(ValueError, 'does not match'):
                client().package_digest('platform', 'web', SHA)

    def test_unknown_tag(self):
        with mock.patch('gitea_client.requests.get', side_effect=[response(404)]):
            self.assertFalse(client().package_digest('platform', 'web', 'nope')['found'])


if __name__ == '__main__':
    unittest.main()
