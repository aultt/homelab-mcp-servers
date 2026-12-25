#!/bin/sh
# Offline smoke test for the velero image: run it with `smoke/run.sh velero IMAGE`.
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
serve env KUBECONFIG="$(fake_kubeconfig)" python server.py
mcp_tools 8080 \
  list_backups get_backup list_schedules list_restores list_storage_locations recent_failures
stop_server
