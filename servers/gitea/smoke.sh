#!/bin/sh
# Offline smoke test for the gitea image: run it with `smoke/run.sh gitea IMAGE`.
# The container has no network, so every upstream is unreachable. Credentials are placeholders.
set -eu
. /smoke/lib.sh
python_is 3.12
pip_absent
[ "$(id -u):$(id -g)" = 1000:1000 ] || fail "runs as $(id -u):$(id -g), want 1000:1000"
reqs_installed /app/requirements.lock
[ ! -e /app/tests ] || fail "tests shipped in the image"
cd /app
# The entrypoint starts and answers MCP: exactly the tools server.py defines.
serve env GITEA_URL=https://127.0.0.1:9 GITEA_TOKEN=smoke-placeholder GITEA_USERNAME=smoke python server.py
mcp_tools 8080 \
  list_repos get_file search_repo list_prs get_pr get_pr_diff get_pr_reviews get_pr_status_checks \
  list_labels list_issues get_issue get_issue_comments list_action_runs get_run_jobs get_job_logs \
  list_branches compare get_commit get_package_digest
stop_server
