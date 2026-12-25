#!/bin/sh
# Offline smoke test for the litellm image: run it with `smoke/run.sh litellm IMAGE`.
# The container has no network, so every upstream is unreachable. Credentials are placeholders.
set -eu
. /smoke/lib.sh
python_is 3.12
pip_absent
[ "$(id -u):$(id -g)" = 1000:1000 ] || fail "runs as $(id -u):$(id -g), want 1000:1000"
reqs_installed /app/requirements.lock
[ ! -e /app/tests ] || fail "tests shipped in the image"
cd /app
# The entrypoint starts and answers MCP with exactly the tools server.py defines. The
# read-only key check runs on first tool use, so a dummy key and no proxy are enough here.
serve env LITELLM_URL=http://127.0.0.1:9 LITELLM_API_KEY=sk-smoke python server.py
mcp_tools 8080 \
  spend key_status upstream_errors
stop_server
