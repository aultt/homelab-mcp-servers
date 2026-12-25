#!/bin/sh
# Offline smoke test for the k8s image: run it with `smoke/run.sh k8s IMAGE`.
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
serve env KUBECONFIG="$(fake_kubeconfig)" python server.py
mcp_tools 8080 \
  list_pods describe_pod get_pod_logs list_nodes describe_node list_events get_workload_health \
  list_pvcs list_pvs list_configmaps get_configmap list_argocd_apps list_ingresses list_certificates \
  list_external_secrets list_custom_resources get_custom_resource list_hpas list_network_policies list_rbac
stop_server
