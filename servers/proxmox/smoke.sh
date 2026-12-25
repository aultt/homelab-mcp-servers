#!/bin/sh
# Offline smoke test for the proxmox image: run it with `smoke/run.sh proxmox IMAGE`.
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
serve env PROXMOX_HOST=127.0.0.1 PROXMOX_PORT=9 PROXMOX_TOKEN_ID=smoke@pve!reader \
  PROXMOX_TOKEN_SECRET=smoke-placeholder python server.py
mcp_tools 8080 \
  get_cluster_status list_nodes get_node_status list_vms get_vm_status list_storage
stop_server
