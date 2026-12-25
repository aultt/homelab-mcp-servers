#!/bin/sh
# Offline smoke test for the truenas image: run it with `smoke/run.sh truenas IMAGE`.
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
serve env TRUENAS_URL=https://127.0.0.1:9 TRUENAS_API_KEY=smoke-placeholder python server.py
mcp_tools 8080 \
  list_pools get_pool list_datasets list_snapshots list_alerts list_replications get_disks \
  list_iscsi_targets list_iscsi_extents list_iscsi_sessions list_nfs_shares list_services list_jobs get_system_info rest_api_usage
stop_server
