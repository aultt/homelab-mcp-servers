#!/bin/sh
# Offline smoke test for the unifi image: run it with `smoke/run.sh unifi IMAGE`.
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
serve env UNIFI_URL=https://127.0.0.1:9 UNIFI_API_KEY=smoke-placeholder python server.py
mcp_tools 8080 \
  list_sites list_devices get_device list_clients get_wan_status list_port_forwards \
  list_networks list_firewall_policies get_dns_settings list_wifi_broadcasts list_thread_networks \
  get_security_settings
stop_server
