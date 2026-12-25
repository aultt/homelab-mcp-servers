#!/bin/sh
# Offline smoke test for the cnpg image: run it with `smoke/run.sh cnpg IMAGE`.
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
serve env K8S_API=https://127.0.0.1:9 PROMETHEUS_URL=http://127.0.0.1:9 python server.py
mcp_tools 8080 \
  list_clusters cluster_status backup_status
stop_server
