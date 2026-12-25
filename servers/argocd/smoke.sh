#!/bin/sh
# Offline smoke test for the argocd image: run it with `smoke/run.sh argocd IMAGE`.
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
serve env ARGOCD_URL=https://127.0.0.1:9 ARGOCD_TOKEN=smoke-placeholder python server.py
mcp_tools 8080 \
  get_app get_app_diff get_app_resource_tree get_app_sync_history \
  list_apps get_app_manifests get_operation_state
stop_server
