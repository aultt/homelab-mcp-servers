"""Paged reads: PR diffs, issue bodies and repository search."""
import base64
import importlib
import json
import os
import unittest
from unittest.mock import Mock, patch

from gitea_client import GiteaClient

ENV = {'GITEA_URL': 'https://127.0.0.1:9', 'GITEA_TOKEN': 'fixture', 'GITEA_USERNAME': 'fixture',
       'DEFAULT_OWNER': 'owner', 'DEFAULT_REPO': 'repo'}


class ReviewDiffPagingTests(unittest.TestCase):
    def setUp(self):
        self.client = GiteaClient.__new__(GiteaClient)
        self.revision = {'head': {'sha': 'a' * 40}, 'base': {'sha': 'b' * 40}}
        self.client.get_pr = Mock(return_value=self.revision)
        self.diff = 'diff --git a/example b/example\n' + '+"escaped\\value"\n' * 2200 + '+TAIL_DEFECT\n'
        self.client._req_text = Mock(return_value=self.diff)

    def test_complete_diff_fits_serialized_pages_without_losing_tail(self):
        offset, digest, parts = 0, '', []
        while True:
            page = self.client.get_pr_diff('owner', 'repo', 1, 20000, offset=offset,
                expected_head_sha='a' * 40, expected_base_sha='b' * 40, expected_diff_sha256=digest)
            self.assertLessEqual(len(json.dumps(page)), 7000)
            self.assertEqual(page['offset'], offset)
            self.assertFalse(page['truncated'])
            digest = page['diff_sha256']
            parts.append(page['diff'])
            if page['complete']:
                self.assertIsNone(page['next_offset'])
                break
            self.assertGreater(page['next_offset'], offset)
            offset = page['next_offset']
        self.assertEqual(''.join(parts), self.diff)
        self.assertIn('TAIL_DEFECT', parts[-1])
        self.assertGreater(len(parts), 1)

    def test_changed_revision_or_diff_refuses_continuation(self):
        for defect in ('head', 'base', 'diff'):
            with self.subTest(defect=defect), self.assertRaises(ValueError):
                self.client.get_pr_diff('owner', 'repo', 1, 4000, offset=1,
                    expected_head_sha=('c' if defect == 'head' else 'a') * 40,
                    expected_base_sha=('c' if defect == 'base' else 'b') * 40,
                    expected_diff_sha256='0' * 64)

    def test_revision_change_during_fetch_refuses_page(self):
        self.client.get_pr.side_effect = [self.revision, {**self.revision, 'head': {'sha': 'c' * 40}}]
        with self.assertRaises(ValueError):
            self.client.get_pr_diff('owner', 'repo', 1, 4000, offset=0,
                expected_head_sha='a' * 40, expected_base_sha='b' * 40)

    def test_legacy_diff_contract_unchanged(self):
        result = self.client.get_pr_diff('owner', 'repo', 1, 20)
        self.assertTrue(result['truncated'])
        self.assertEqual(result['diff'], self.diff[:20])

    def test_invalid_continuation_empty_diff_and_transport_failure(self):
        for offset, size in ((-1, 100), (1, 0), (1, 100), (len(self.diff) + 1, 100)):
            with self.subTest(offset=offset, size=size), self.assertRaises(ValueError):
                self.client.get_pr_diff('owner', 'repo', 1, size, offset=offset,
                    expected_head_sha='a' * 40, expected_base_sha='b' * 40)
        self.client._req_text.return_value = ''
        result = self.client.get_pr_diff('owner', 'repo', 1, 6000, offset=0,
            expected_head_sha='a' * 40, expected_base_sha='b' * 40)
        self.assertEqual(result['total_chars'], 0)
        self.assertTrue(result['complete'])
        self.client._req_text.side_effect = TimeoutError('PRIVATE_RESPONSE')
        with patch.dict(os.environ, ENV):
            server = importlib.import_module('server')
        with patch.object(server, 'gitea', self.client):
            result = json.loads(server.get_pr_diff(1, offset=0, expected_head_sha='a' * 40,
                                                 expected_base_sha='b' * 40))
        self.assertFalse(result['review_complete'])
        self.assertNotIn('PRIVATE_RESPONSE', json.dumps(result))

    def test_unicode_and_json_escaping_fit_the_size_budget(self):
        self.client._req_text.return_value = '+"\\\t\u2603\n' * 3000
        result = self.client.get_pr_diff('owner', 'repo', 1, 20000, offset=0,
            expected_head_sha='a' * 40, expected_base_sha='b' * 40)
        serialized = json.dumps(result)
        self.assertLessEqual(len(serialized), 7000)
        self.assertEqual(result['diff'], self.client._req_text.return_value[:result['next_offset']])

    def test_mcp_wrapper_delivers_complete_pinned_pages(self):
        with patch.dict(os.environ, ENV):
            server = importlib.import_module('server')
        with patch.object(server, 'gitea', self.client):
            text = server.get_pr_diff(1, offset=0, expected_head_sha='a' * 40, expected_base_sha='b' * 40)
            page = json.loads(text)
            self.assertLessEqual(len(text), 7000)
            self.assertTrue(page['has_more'])
            next_page = json.loads(server.get_pr_diff(1, offset=page['next_offset'],
                expected_head_sha=page['head_sha'], expected_base_sha=page['base_sha'],
                expected_diff_sha256=page['diff_sha256']))
        self.assertEqual(next_page['offset'], len(page['diff']))
        self.assertEqual(next_page['diff_sha256'], page['diff_sha256'])


class IssueAndSearchTests(unittest.TestCase):
    def setUp(self):
        self.client = GiteaClient.__new__(GiteaClient)

    def test_issue_body_pages_are_bounded_complete_and_pinned(self):
        body = 'requirement line\n' * 900
        issue = {'number': 35, 'title': 'Example', 'state': 'open',
                 'body': body, 'user': {'login': 'someone'}, 'labels': [],
                 'updated_at': '2026-09-22T12:00:00Z'}
        self.client._req = Mock(return_value=issue)
        first = self.client.get_issue('owner', 'repo', 35, max_chars=6000)
        self.assertLessEqual(len(json.dumps(first)), 7000)
        self.assertFalse(first['complete'])
        pages = [first]
        while not pages[-1]['complete']:
            pages.append(self.client.get_issue('owner', 'repo', 35,
                offset=pages[-1]['next_offset'], max_chars=6000,
                expected_updated_at=first['updated_at'],
                expected_body_sha256=first['body_sha256']))
        self.assertTrue(pages[-1]['complete'])
        self.assertEqual(''.join(page['body'] for page in pages), body)
        changed = {**issue, 'body': body + 'changed\n'}
        self.client._req.return_value = changed
        with self.assertRaises(ValueError):
            self.client.get_issue('owner', 'repo', 35, offset=first['next_offset'],
                expected_updated_at=first['updated_at'],
                expected_body_sha256=first['body_sha256'])

    def test_complete_search_reports_total_with_bounded_samples(self):
        tree = [{'type': 'blob', 'path': f'docs/{index}.md'} for index in range(30)]
        self.client._list_tree = Mock(return_value=(tree, len(tree), False))
        self.client._req = Mock(side_effect=lambda *args, **kwargs: [
            {'path': path, 'content': base64.b64encode(b'needle\n').decode()}
            for path in kwargs['json']['files']])
        result = self.client.search_repo('owner', 'repo', 'needle',
                                         max_matches=5, complete_scan=True)
        self.assertTrue(result['search_complete'])
        self.assertFalse(result['scan_truncated'])
        self.assertEqual(result['content_matches_total'], 30)
        self.assertEqual(len(result['content_matches']), 5)
        self.assertTrue(result['results_truncated'])

    def test_incomplete_search_cannot_prove_absence(self):
        tree = [{'type': 'blob', 'path': 'docs/one.md'}]
        self.client._list_tree = Mock(return_value=(tree, 2, True))
        self.client._req = Mock(return_value=[
            {'path': 'docs/one.md', 'content': base64.b64encode(b'other\n').decode()}])
        result = self.client.search_repo('owner', 'repo', 'needle',
                                         max_matches=5, complete_scan=True)
        self.assertFalse(result['search_complete'])
        self.assertTrue(result['scan_truncated'])


if __name__ == '__main__':
    unittest.main()
