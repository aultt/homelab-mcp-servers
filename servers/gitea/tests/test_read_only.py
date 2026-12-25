"""The server registers only read tools, and the client can send only reads.

Each server case imports server.py in a fresh interpreter, because settings are read at import.
"""
import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

IMAGE = Path(__file__).resolve().parents[1]

READ_TOOLS = {
    'list_repos', 'get_file', 'search_repo', 'list_prs', 'get_pr', 'get_pr_diff',
    'get_pr_reviews', 'get_pr_status_checks', 'list_labels', 'list_issues', 'get_issue',
    'get_issue_comments', 'list_action_runs', 'get_run_jobs', 'get_job_logs',
    'list_branches', 'compare', 'get_commit', 'get_package_digest',
}

PROGRAM = (
    'import asyncio, json, server\n'
    'tools = asyncio.run(server.mcp.list_tools())\n'
    'print(json.dumps({"tools": sorted(t.name for t in tools),'
    ' "instructions": server.mcp.instructions, "no_repo": server.get_pr(1)}))\n'
)


def run_server(**env):
    base = {k: v for k, v in os.environ.items() if not k.startswith(('GITEA_', 'DEFAULT_'))}
    base.update({'GITEA_URL': 'https://127.0.0.1:9', 'GITEA_TOKEN': 'fixture',
                 'GITEA_USERNAME': 'fixture', 'PYTHONPATH': str(IMAGE)}, **env)
    return subprocess.run([sys.executable, '-c', PROGRAM], env=base,
                          capture_output=True, text=True, timeout=60)


class ServerTests(unittest.TestCase):
    def test_exactly_the_read_tools(self):
        result = run_server()
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertEqual(set(out['tools']), READ_TOOLS)
        self.assertTrue(out['instructions'].startswith('Read-only'))

    def test_a_call_without_a_repo_is_refused_when_there_is_no_default(self):
        out = json.loads(run_server().stdout.strip().splitlines()[-1])
        self.assertIn('repo is required', out['no_repo'])

    def test_required_settings(self):
        for name in ('GITEA_URL', 'GITEA_TOKEN', 'GITEA_USERNAME'):
            with self.subTest(name=name):
                result = run_server(**{name: ''})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f'{name} is required', result.stderr)


class ClientTests(unittest.TestCase):
    def test_every_request_is_a_read(self):
        """GET everywhere, except POST /file-contents: Gitea's batch file read."""
        tree = ast.parse((IMAGE / 'gitea_client.py').read_text())
        seen = set()
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            if node.func.attr in ('_req', '_req_text'):
                verb = ast.literal_eval(node.args[0])
                path = ast.unparse(node.args[1])
                seen.add(verb)
                self.assertTrue(verb == 'GET' or (verb == 'POST' and '/file-contents' in path), path)
            self.assertNotIn(node.func.attr, ('post', 'put', 'patch', 'delete'))
        self.assertEqual(seen, {'GET', 'POST'})


if __name__ == '__main__':
    unittest.main()
