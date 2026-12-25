"""Tests for the pure helpers in logql.py. Stdlib only."""
import importlib.util
import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

IMAGE = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('logql', IMAGE / 'logql.py')
logql = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(logql)
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


class BoundsTests(unittest.TestCase):
    def test_durations_and_windows(self):
        self.assertEqual(logql.parse_duration('15m'), timedelta(minutes=15))
        self.assertEqual(logql.parse_duration('7d'), timedelta(days=7))
        start, end = logql.window('2h', now=NOW)
        self.assertEqual((end - start), timedelta(hours=2))
        start, end = logql.window(start='2026-12-02T10:00:00Z', end='2026-12-02T11:00:00Z', now=NOW)
        self.assertEqual(start.hour, 10)
        for bad in ('0m', '1y', 'soon', ''):
            with self.subTest(bad=bad), self.assertRaises(logql.BoundsError):
                logql.parse_duration(bad)

    def test_window_limits(self):
        with self.assertRaises(logql.BoundsError):
            logql.window('25h', now=NOW)
        logql.window('7d', maximum=logql.MAX_METRIC_WINDOW, now=NOW)
        with self.assertRaises(logql.BoundsError):
            logql.window('8d', maximum=logql.MAX_METRIC_WINDOW, now=NOW)
        with self.assertRaises(logql.BoundsError):
            logql.window(start='2026-12-02T11:00:00Z', end='2026-12-02T10:00:00Z', now=NOW)

    def test_limit_and_step(self):
        self.assertEqual(logql.bounded_limit('100'), 100)
        for bad in (0, 501, 'x'):
            with self.subTest(bad=bad), self.assertRaises(logql.BoundsError):
                logql.bounded_limit(bad)
        start, end = NOW - timedelta(days=7), NOW
        step = int(logql.metric_step('1m', start, end).rstrip('s'))
        self.assertLessEqual((end - start).total_seconds() / step, logql.MAX_POINTS)
        self.assertEqual(logql.metric_step('', NOW - timedelta(hours=1), NOW), '60s')

    def test_selector_and_query_kind(self):
        self.assertEqual(logql.require_selector(' {namespace="vault"} |= "x" '), '{namespace="vault"} |= "x"')
        for bad in ('', '|= "x"', '{}', '{namespace!="x"}', '{namespace=""}'):
            with self.subTest(bad=bad), self.assertRaises(logql.BoundsError):
                logql.require_selector(bad)
        self.assertTrue(logql.is_metric_query('sum by (pod) (count_over_time({namespace="a"}[5m]))'))
        self.assertTrue(logql.is_metric_query('rate({namespace="a"}[1m])'))
        self.assertFalse(logql.is_metric_query('{namespace="a"} |= "sum"'))


class RedactionTests(unittest.TestCase):
    def test_secret_shapes_are_redacted(self):
        cases = {
            'Authorization: Bearer abc.def.ghi-123': 'abc.def.ghi-123',
            'password=hunter22 user=x': 'hunter22',
            '{"token": "s3cr3tvalue"}': 's3cr3tvalue',
            'client_secret: Xy9_zz00': 'Xy9_zz00',
            'jwt ' + 'eyJhbGciOiJIUzI1NiJ9' + '.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U':
                'eyJhbGciOiJIUzI1NiJ9',
            'key AKIA' + 'ABCDEFGHIJKLMNOP used': 'AKIA' + 'ABCDEFGHIJKLMNOP',
            'vault hvs.CAESIJabcdefghijklmnopqrstuvwxyz': 'hvs.CAESIJabcdefghijklmnopqrstuvwxyz',
            'url https://bot:pa55word@git.example.com/x': 'pa55word',
            '-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----': 'MIIabc',
        }
        for line, secret in cases.items():
            with self.subTest(line=line[:30]):
                self.assertNotIn(secret, logql.redact(line))

    def test_ordinary_lines_survive(self):
        for line in ('level=info msg="synced app web" revision=5cb0e20c',
                     'GET /api/v1/repos 200 12ms', 'token refreshed for vault'):
            with self.subTest(line=line):
                self.assertEqual(logql.redact(line), line)

    def test_clip(self):
        self.assertEqual(logql.clip('abc', 5), 'abc')
        self.assertTrue(logql.clip('a' * 10, 4).startswith('aaaa… [+6 chars]'))


class ShapingTests(unittest.TestCase):
    def test_flatten_streams_is_newest_first_redacted_and_limited(self):
        result = [{'stream': {'namespace': 'a', 'pod': 'p1', 'job': 'x', 'service_name': 's'},
                   'values': [['1700000000000000000', 'old'], ['1700000002000000000', 'password=abcd1234']]},
                  {'stream': {'namespace': 'a', 'pod': 'p2'}, 'values': [['1700000001000000000', 'mid']]}]
        rows = logql.flatten_streams(result, 2)
        self.assertEqual([r['labels']['pod'] for r in rows], ['p1', 'p2'])
        self.assertNotIn('abcd1234', rows[0]['line'])
        self.assertNotIn('job', rows[0]['labels'])

    def test_error_summary_groups_variable_parts(self):
        rows = [{'labels': {'pod': 'a'}, 'line': 'error id=1234 at 2026-12-02T10:00:00Z'},
                {'labels': {'pod': 'a'}, 'line': 'error id=99 at 2026-12-02T11:00:00Z'},
                {'labels': {'pod': 'b'}, 'line': 'panic in 0xdeadbeefcafe0123'}]
        summary = logql.summarize_errors(rows, top=5)
        self.assertEqual(summary['lines_scanned'], 3)
        self.assertEqual(summary['top_pods'][0], {'pod': 'a', 'count': 2})
        self.assertEqual(summary['top_messages'][0]['count'], 2)
        self.assertIn('<n>', summary['top_messages'][0]['pattern'])

    def test_vault_audit_projection_keeps_metadata_only(self):
        record = {'time': '2026-12-02T06:00:00Z', 'type': 'response',
                  'auth': {'display_name': 'approle', 'policies': ['default', 'app'],
                           'client_token': 'hmac-sha256:abc'},
                  'request': {'operation': 'read', 'path': 'secret/data/app/x', 'mount_type': 'kv',
                              'remote_address': '192.0.2.10', 'data': {'k': 'hmac-sha256:zzz'}},
                  'response': {'data': {'value': 'hmac-sha256:yyy'}}}
        entry = logql.project_vault_audit('stdout F ' + json.dumps(record))
        self.assertEqual(entry['path'], 'secret/data/app/x')
        self.assertEqual(entry['policies'], ['default', 'app'])
        self.assertNotIn('hmac', json.dumps(entry))
        self.assertIsNone(logql.project_vault_audit('not json'))
        self.assertIsNone(logql.project_vault_audit(json.dumps({'type': 'other'})))

    def test_matrix_is_capped(self):
        result = [{'metric': {'pod': str(i)}, 'values': [[1700000000, '1']]} for i in range(60)]
        out = logql.summarize_matrix(result)
        self.assertEqual(len(out['series']), logql.MAX_SERIES)
        self.assertTrue(out['truncated'])

    def test_escape(self):
        self.assertEqual(logql.escape_logql('a"b\\c'), 'a\\"b\\\\c')


if __name__ == '__main__':
    unittest.main()
