#!/bin/sh
# Offline smoke test for the vault image: run it with `smoke/run.sh vault IMAGE`.
# The container has no network, so every upstream is unreachable. Credentials are placeholders.
set -eu
. /smoke/lib.sh
python_is 3.12
pip_absent
[ "$(id -u):$(id -g)" = 1000:1000 ] || fail "runs as $(id -u):$(id -g), want 1000:1000"
reqs_installed /app/requirements.lock
[ ! -e /app/tests ] || fail "tests shipped in the image"
cd /app
# A local fake answers any Vault login (the first tool call logs in).
fake_json 18200 '{"auth": {"client_token": "smoke-placeholder", "lease_duration": 3600, "renewable": true}}'
# The entrypoint starts and answers MCP with exactly the tools server.py defines, under
# both login methods: AppRole (the default) and Kubernetes auth.
serve env VAULT_ADDR=http://127.0.0.1:18200 VAULT_ROLE_ID=smoke-placeholder \
  VAULT_SECRET_ID=smoke-placeholder python server.py
mcp_tools 8080 \
  health seal_status list_secret_paths list_policies list_auth_methods list_audit_devices \
  list_approle_secret_ids
# Wait for the AppRole server to exit, so the next probe cannot reach it on :8080.
first=$SERVER
stop_server
wait "$first" 2>/dev/null || true
printf 'smoke-placeholder' >/tmp/smoke-jwt
serve env VAULT_ADDR=http://127.0.0.1:18200 VAULT_AUTH_METHOD=kubernetes VAULT_K8S_ROLE=smoke \
  VAULT_JWT_PATH=/tmp/smoke-jwt python server.py
mcp_tools 8080 \
  health seal_status list_secret_paths list_policies list_auth_methods list_audit_devices \
  list_approle_secret_ids
stop_server
