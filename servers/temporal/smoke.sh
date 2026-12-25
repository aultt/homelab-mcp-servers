#!/bin/sh
# Offline smoke test for the temporal image: run it with `smoke/run.sh temporal IMAGE`.
# The container has no network, so every upstream is unreachable. Credentials are placeholders.
set -eu
. /smoke/lib.sh
python_is 3.12
pip_absent
[ "$(id -u):$(id -g)" = 1000:1000 ] || fail "runs as $(id -u):$(id -g), want 1000:1000"
reqs_installed /app/requirements.lock
[ ! -e /app/tests ] || fail "tests shipped in the image"
no_rust_sources
cd /app
# The entrypoint starts and answers MCP: exactly the tools server.py defines.
serve env TEMPORAL_ADDRESS=127.0.0.1:9 python server.py
mcp_tools 8080 \
  list_workflows workflow_summary list_schedules task_queue_pollers
stop_server
