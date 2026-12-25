#!/bin/sh
# Offline smoke test for the azure image: run it with `smoke/run.sh azure IMAGE`.
# The container has no network, so every upstream is unreachable. Credentials are placeholders.
set -eu
. /smoke/lib.sh
python_is 3.12
pip_absent
[ "$(id -u):$(id -g)" = 1000:1000 ] || fail "runs as $(id -u):$(id -g), want 1000:1000"
reqs_installed /app/requirements.lock
[ ! -e /app/tests ] || fail "tests shipped in the image"
cd /app
# The entrypoint starts and answers MCP with exactly the tools server.py defines.
serve python server.py
mcp_tools 8080 \
  list_architecture_patterns get_architecture_pattern \
  get_terraform_provider_doc get_terraform_provider_release
stop_server
