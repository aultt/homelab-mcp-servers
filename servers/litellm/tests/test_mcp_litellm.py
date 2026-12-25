"""Tests for the LiteLLM server. Stdlib only.

The pure helpers run directly. The client and server are checked by AST, so CI needs
neither requests nor the MCP SDK: only GET, only the four read routes, and exactly the
three tools.
"""
import ast
import importlib.util
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

IMAGE = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('litellm_reads', IMAGE / 'litellm_reads.py')
reads = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reads)
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
HASH = 'd' * 64


class BoundsTests(unittest.TestCase):
    def test_windows(self):
        self.assertEqual(reads.window_days('7d'), 7)
        self.assertEqual(reads.window_days(' 4w '), 28)
        self.assertEqual(reads.window_days('90d'), 90)
        for bad in ('0d', '91d', '13w', '24h', '1y', 'week', ''):
            with self.subTest(bad=bad), self.assertRaises(reads.BoundsError):
                reads.window_days(bad)

    def test_date_range_is_inclusive_and_ends_today(self):
        self.assertEqual(reads.date_range(1, now=NOW), ('2026-12-02', '2026-12-02'))
        self.assertEqual(reads.date_range(7, now=NOW), ('2026-11-26', '2026-12-02'))

    def test_top_and_alias(self):
        self.assertEqual(reads.bounded_top('20'), 20)
        for bad in (0, 51, 'x', None):
            with self.subTest(bad=bad), self.assertRaises(reads.BoundsError):
                reads.bounded_top(bad)
        self.assertEqual(reads.check_alias('ci-reviewer'), 'ci-reviewer')
        self.assertEqual(reads.check_alias('chat@example.com'), 'chat@example.com')
        for bad in ('', '-x', 'a b', 'a/b', 'x' * 200, "a'or'1"):
            with self.subTest(bad=bad), self.assertRaises(reads.BoundsError):
                reads.check_alias(bad)


class ReadOnlyKeyTests(unittest.TestCase):
    def test_exact_read_routes_pass(self):
        info = {'allowed_routes': list(reads.READ_ROUTES), 'blocked': None}
        self.assertEqual(reads.check_read_only_key(info), sorted(reads.READ_ROUTES))
        self.assertEqual(reads.check_read_only_key({'allowed_routes': ['/key/list']}), ['/key/list'])

    def test_unrestricted_or_wider_keys_are_refused(self):
        refused = [
            None,
            {},
            {'allowed_routes': None},          # unset = everything the role allows
            {'allowed_routes': []},            # empty = everything the role allows
            {'allowed_routes': ['/key/list', '/key/update']},
            {'allowed_routes': ['management_routes']},
            {'allowed_routes': ['llm_api_routes']},
            {'allowed_routes': ['/key']},      # a prefix would admit /key/block
            {'allowed_routes': list(reads.READ_ROUTES), 'blocked': True},
        ]
        for info in refused:
            with self.subTest(info=info), self.assertRaises(reads.ReadOnlyKeyError):
                reads.check_read_only_key(info)

    def test_read_routes_are_all_reads(self):
        for route in reads.READ_ROUTES:
            self.assertFalse(any(w in route for w in ('generate', 'update', 'delete', 'block',
                                                       'regenerate', 'reset', 'new')), route)


class RedactionTests(unittest.TestCase):
    def test_key_shapes_are_removed(self):
        for text, secret in {
            'Authentication Error, Received API Key = ' + 'sk-abcd1234efgh5678': 'sk-abcd1234efgh5678',
            'Authorization: Bearer sk-live-xyz.123': 'sk-live-xyz.123',
            'header Bearer abc.def.ghi': 'abc.def.ghi',
            'masked sk-...wxyz': 'sk-...wxyz',
        }.items():
            with self.subTest(text=text):
                self.assertNotIn(secret, reads.redact(text))
        self.assertEqual(reads.redact('budget exceeded for key alias'), 'budget exceeded for key alias')


class KeyProjectionTests(unittest.TestCase):
    ROW = {'token': HASH, 'key_name': 'sk-...AbCd', 'key_alias': 'ci-security',
           'spend': 12.5, 'max_budget': 40.0, 'budget_duration': '30d',
           'budget_reset_at': '2026-12-20T00:00:00Z', 'expires': None, 'models': [],
           'blocked': None, 'user_id': 'ci-security@example.com',
           'metadata': {'team': 'platform', 'tier': 'agent', 'logging': [{'secret': 'x'}]},
           'allowed_routes': [], 'permissions': {}, 'created_at': '2026-11-13T00:00:00Z'}

    def test_projection_drops_hash_and_masked_name(self):
        out = reads.project_key(dict(self.ROW), now=NOW)
        text = json.dumps(out)
        self.assertNotIn(HASH, text)
        self.assertNotIn('sk-', text)
        self.assertNotIn('logging', text)
        self.assertEqual(out['state'], 'ok')
        self.assertEqual(out['budget_used_pct'], 31.2)
        self.assertEqual(out['models'], 'all')
        self.assertEqual((out['team'], out['tier']), ('platform', 'agent'))

    def test_states_in_order(self):
        cases = [({'blocked': True, 'spend': 99}, 'blocked'),
                 ({'expires': '2026-12-01T00:00:00Z'}, 'expired'),
                 ({'spend': 40.0}, 'over_budget'),
                 ({'max_budget': None, 'spend': 1000}, 'ok'),
                 ({'expires': '2027-01-01T00:00:00+00:00'}, 'ok')]
        for change, state in cases:
            with self.subTest(change=change):
                self.assertEqual(reads.project_key({**self.ROW, **change}, now=NOW)['state'], state)
        self.assertEqual(reads.project_key({**self.ROW, 'models': ['model-c']}, now=NOW)['models'],
                         ['model-c'])


def _metrics(spend, requests, failed=0):
    return {'spend': spend, 'api_requests': requests, 'failed_requests': failed,
            'prompt_tokens': requests * 100, 'completion_tokens': requests * 10}


# Shaped like /user/daily/activity (SpendAnalyticsPaginatedResponse.results[]).
DAYS = [
    {'date': '2026-12-01', 'metrics': _metrics(3.0, 30, 1),
     'breakdown': {'model_groups': {'model-a': {'metrics': _metrics(2.0, 20, 1),
                                                       'api_key_breakdown': {HASH: {'metrics': {}}}},
                                    'model-b': {'metrics': _metrics(1.0, 10)}},
                   'api_keys': {HASH: {'metrics': _metrics(2.5, 25, 1),
                                       'metadata': {'key_alias': 'ci-reviewer', 'team_id': None}},
                                'f' * 64: {'metrics': _metrics(0.5, 5), 'metadata': {'key_alias': None}}}}},
    {'date': '2026-12-02', 'metrics': _metrics(1.0, 10),
     'breakdown': {'models': {'azure/model-a': {'metrics': _metrics(1.0, 10)}},
                   'api_keys': {HASH: {'metrics': _metrics(1.0, 10),
                                       'metadata': {'key_alias': 'ci-reviewer'}}}}},
]


class SpendTests(unittest.TestCase):
    def test_by_key_groups_by_alias_and_drops_hashes(self):
        out = reads.summarize_spend(DAYS, 'key', 10)
        self.assertNotIn(HASH, json.dumps(out))
        self.assertNotIn('f' * 64, json.dumps(out))
        self.assertEqual(out['rows'][0], {'key': 'ci-reviewer', 'spend_usd': 3.5, 'requests': 35,
                                          'failed_requests': 1, 'prompt_tokens': 3500,
                                          'completion_tokens': 350})
        self.assertEqual(out['rows'][1]['key'], '(no alias)')
        self.assertEqual(out['total']['spend_usd'], 4.0)

    def test_by_model_prefers_model_groups(self):
        out = reads.summarize_spend(DAYS, 'model', 10)
        self.assertEqual([r['model'] for r in out['rows']],
                         ['model-a', 'azure/model-a', 'model-b'])
        self.assertNotIn(HASH, json.dumps(out))

    def test_by_day_and_truncation(self):
        out = reads.summarize_spend(DAYS, 'day', 90)
        self.assertEqual([r['day'] for r in out['rows']], ['2026-12-01', '2026-12-02'])
        out = reads.summarize_spend(DAYS, 'model', 1)
        self.assertTrue(out['truncated'])
        self.assertEqual(len(out['rows']), 1)
        with self.assertRaises(reads.BoundsError):
            reads.summarize_spend(DAYS, 'user', 5)
        self.assertEqual(reads.summarize_spend([], 'key', 5)['total']['spend_usd'], 0.0)


class ErrorTests(unittest.TestCase):
    BODY = {'total_successful_requests': 970, 'total_failed_requests': 30,
            'by_status_code': [{'status_code': 400, 'failed_requests': 5},
                               {'status_code': 429, 'failed_requests': 20},
                               {'status_code': 500, 'failed_requests': 5}],
            'by_model': [{'id': 'model-a', 'label': None, 'api_requests': 500, 'failed_requests': 22,
                          'top_status_code': 429, 'top_status_code_requests': 20}],
            'by_key': [{'id': HASH, 'label': 'ci-reviewer', 'api_requests': 400, 'failed_requests': 21,
                        'top_status_code': 429, 'top_status_code_requests': 20},
                       {'id': 'e' * 64, 'label': None, 'api_requests': 9, 'failed_requests': 9}],
            'by_date': [{'date': '2026-12-02', 'successful_requests': 970, 'failed_requests': 30,
                         'client_errors': 25, 'server_errors': 5}]}

    def test_projection(self):
        out = reads.summarize_errors(self.BODY, 10)
        text = json.dumps(out)
        self.assertNotIn(HASH, text)
        self.assertNotIn('e' * 64, text)
        self.assertEqual(out['failure_rate_pct'], 3.0)
        self.assertEqual(out['rate_limited_429'], 20)
        self.assertEqual(out['by_status_code'][0]['status_code'], 429)
        self.assertEqual(out['by_model'][0]['model'], 'model-a')
        self.assertEqual([k['alias'] for k in out['by_key']], ['ci-reviewer', '(no alias)'])
        self.assertEqual(out['by_date'][0]['server_errors_5xx'], 5)
        self.assertEqual(reads.summarize_errors({}, 5)['failure_rate_pct'], 0.0)


class SourceTests(unittest.TestCase):
    """The client only GETs the read routes; the server defines exactly three tools."""

    def test_client_is_get_only_on_read_routes(self):
        tree = ast.parse((IMAGE / 'litellm_client.py').read_text())
        verbs = {n.func.attr for n in ast.walk(tree)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and n.func.attr in ('get', 'post', 'put', 'patch', 'delete', 'request', 'head')
                 and ast.unparse(n.func.value).endswith('session')}
        self.assertEqual(verbs, {'get'})
        paths = {n.args[0].value for n in ast.walk(tree)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == '_get'
                 and n.args and isinstance(n.args[0], ast.Constant)}
        self.assertEqual(paths, set(reads.READ_ROUTES))

    def test_no_other_module_imports_an_http_client(self):
        http = {'requests', 'urllib', 'httpx', 'http', 'aiohttp', 'socket'}
        for name in ('server.py', 'litellm_reads.py'):
            tree = ast.parse((IMAGE / name).read_text())
            imported = {a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            imported |= {n.module.split('.')[0] for n in ast.walk(tree)
                         if isinstance(n, ast.ImportFrom) and n.module}
            with self.subTest(name=name):
                self.assertFalse(imported & http, imported & http)

    def test_tools(self):
        tree = ast.parse((IMAGE / 'server.py').read_text())
        tools = sorted(f.name for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
                       and any(ast.unparse(d) == 'mcp.tool()' for d in f.decorator_list))
        self.assertEqual(tools, ['key_status', 'spend', 'upstream_errors'])
        smoke = (IMAGE / 'smoke.sh').read_text()
        self.assertIn('spend key_status upstream_errors', smoke)

    def test_dockerfile_copies_every_module(self):
        dockerfile = (IMAGE / 'Dockerfile').read_text()
        for name in ('server.py', 'litellm_client.py', 'litellm_reads.py'):
            self.assertIn(name, dockerfile)


if __name__ == '__main__':
    unittest.main()
