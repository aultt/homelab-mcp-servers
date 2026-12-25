#!/bin/sh
# Offline smoke test for the loki image: run it with `smoke/run.sh loki IMAGE`.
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
serve env LOKI_URL=http://127.0.0.1:9 python server.py
mcp_tools 8080 \
  query_logs log_metrics list_labels label_values error_summary vault_audit
stop_server
