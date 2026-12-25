"""MCP server for Kubernetes read-only cluster observability."""
import os, json, logging
from k8s_client import K8sClient, explain_empty_selection
from mcp.server.fastmcp import FastMCP

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

k8s = K8sClient()

# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))

mcp = FastMCP("Kubernetes",
              host=MCP_HOST,
              port=MCP_PORT,
              stateless_http=True,
              json_response=True,
              instructions="Read-only Kubernetes cluster observability. "
              "Use these tools to inspect pods, nodes, workloads, events, PVCs, "
              "ArgoCD apps, ingresses, and HPAs. No write operations available; "
              "no Secret data is exposed.")

@mcp.tool()
def list_pods(namespace: str = "", label_selector: str = "",
              status_phase: str = "") -> str:
    """List pods, optionally filtered by namespace, label selector, and status phase.

    Args:
        namespace: Limit to a single namespace (empty = all namespaces)
        label_selector: Standard label selector (e.g. 'app.kubernetes.io/name=foo').
            Most pods have no 'app' label, so do not guess one: omit this and match
            the pod name prefix instead. A selector that matches nothing returns a
            note, and is not evidence that a workload is not running.
        status_phase: Filter by phase (Pending, Running, Succeeded, Failed, Unknown)
    """
    try:
        return json.dumps(explain_empty_selection(
            k8s.list_pods(namespace, label_selector, status_phase), label_selector))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def describe_pod(namespace: str, name: str) -> str:
    """Describe a pod: status, conditions, container statuses, restart counts, recent events.

    Args:
        namespace: The pod's namespace
        name: The pod name
    """
    try:
        return json.dumps(k8s.describe_pod(namespace, name))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_pod_logs(namespace: str, name: str, container: str = "",
                 tail_lines: int = 200, previous: bool = False) -> str:
    """Fetch logs for a pod (optionally a specific container, optionally previous instance).

    Args:
        namespace: The pod's namespace
        name: The pod name
        container: Container name (empty = first container)
        tail_lines: Number of lines from the end (default 200, max 5000)
        previous: Fetch logs from the previous (crashed) container instance
    """
    try:
        return json.dumps(k8s.get_pod_logs(namespace, name, container,
                                            min(tail_lines, 5000), previous))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_nodes(summary: bool = False) -> str:
    """List all cluster nodes with conditions, taints, capacity, and allocatable resources.

    Args:
        summary: Return a compact inventory instead: node count, ready count,
            NotReady / pressure / unschedulable node names, and one short row per
            node (name, ready, problems, zone, roles, GPUs, kubelet version).
            Use this for cluster-wide health sweeps; the full form exceeds most
            tool-result budgets on a cluster of any size.
    """
    try:
        if summary:
            return json.dumps(k8s.list_nodes_summary())
        return json.dumps(k8s.list_nodes())
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def describe_node(name: str) -> str:
    """Describe a node: conditions, taints, labels, capacity, allocatable, pod count.

    Args:
        name: Node name (e.g. 'node-1')
    """
    try:
        return json.dumps(k8s.describe_node(name))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_events(namespace: str = "", since_minutes: int = 30,
                type_filter: str = "") -> str:
    """List recent events.

    Args:
        namespace: Limit to a single namespace (empty = all)
        since_minutes: Only events newer than this many minutes (default 30)
        type_filter: Filter by event type ('Normal' or 'Warning'; empty = both)
    """
    try:
        return json.dumps(k8s.list_events(namespace, since_minutes, type_filter))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_workload_health(namespace: str, kind: str, name: str) -> str:
    """Get ready vs desired replica counts and condition summary for a workload.

    Args:
        namespace: The workload's namespace
        kind: Deployment | StatefulSet | DaemonSet | ReplicaSet
        name: The workload name
    """
    try:
        return json.dumps(k8s.get_workload_health(namespace, kind, name))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_pvcs(namespace: str = "") -> str:
    """List PersistentVolumeClaims with status, capacity, storage class, and bound PV.

    Args:
        namespace: Limit to a single namespace (empty = all)
    """
    try:
        return json.dumps(k8s.list_pvcs(namespace))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_pvs() -> str:
    """List PersistentVolumes with status, capacity, storage class, claim ref, and reclaim policy."""
    try:
        return json.dumps(k8s.list_pvs())
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_configmaps(namespace: str = "", label_selector: str = "",
                    limit: int = 200) -> str:
    """Inventory ConfigMaps: key names and value lengths. Never returns a value.

    Use this to find which ConfigMap holds a setting, then get_configmap to read it.

    Args:
        namespace: Limit to a single namespace (empty = all namespaces)
        label_selector: Standard label selector (e.g. 'app=foo')
        limit: Max ConfigMaps to return (response reports total_matching/truncated)
    """
    try:
        return json.dumps(k8s.list_configmaps(namespace, label_selector, limit))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_configmap(namespace: str, name: str, keys: str = "",
                  max_value_chars: int = 4000) -> str:
    """Read ConfigMap values. Credential-shaped values are ALWAYS redacted.

    ConfigMaps are not marked sensitive but routinely hold credentials, so any
    value matching a secret shape (credential URL, PEM key, JWT, long hex, AWS
    key id, high-entropy base64) or sitting under a key named like a secret is
    replaced with '<redacted: N chars, matched <rules>>'. There is no parameter
    that disables this. To read a raw value, name it deliberately with kubectl.

    Args:
        namespace: The ConfigMap's namespace
        name: The ConfigMap name
        keys: Comma-separated keys to return (empty = all); absent ones are
              reported in missing_keys
        max_value_chars: Truncate long values (truncation is reported, not silent)
    """
    try:
        return json.dumps(k8s.get_configmap(namespace, name, keys, max_value_chars))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_argocd_apps(namespace: str = "argocd") -> str:
    """List ArgoCD Applications with sync status and health.

    Args:
        namespace: ArgoCD namespace (default 'argocd')
    """
    try:
        return json.dumps(k8s.list_argocd_apps(namespace))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_ingresses(namespace: str = "", hosts_only: bool = False) -> str:
    """List Ingress resources with hosts, paths, TLS, and ingress class.

    Args:
        namespace: Limit to a single namespace (empty = all)
        hosts_only: Return a compact host inventory instead: distinct host count,
            hosts without TLS, and one row per host (host, namespace, ingress,
            tls). Use this to check every host, e.g. against an allowlist; the
            full form exceeds most tool-result budgets on a busy cluster.
    """
    try:
        if hosts_only:
            return json.dumps(k8s.list_ingress_hosts(namespace))
        return json.dumps(k8s.list_ingresses(namespace))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_certificates(namespace: str = "") -> str:
    """List cert-manager Certificates with renewal status, ready condition, and expiration.

    Args:
        namespace: Limit to a single namespace (empty = all)
    """
    try:
        return json.dumps(k8s.list_certificates(namespace))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_external_secrets(namespace: str = "") -> str:
    """List ExternalSecret readiness, refresh time, target and declared destination keys.

    Keys describe configuration only, not live Secret contents. dataFrom/templateFrom
    make the declared key set indeterminate. Template/provider values are never returned.
    synced_resource_version is an opaque ESO version, not a timestamp or credential hash.
    sync_called_at is a deprecated alias for that version; use refresh_time for time.
    Unmanaged Secrets are out of scope; this tool never calls the Secret API.

    Args:
        namespace: Limit to a single namespace (empty = all)
    """
    try:
        return json.dumps(k8s.list_external_secrets(namespace))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_custom_resources(group: str, version: str, plural: str,
                          namespace: str = "", label_selector: str = "") -> str:
    """List custom resources of an arbitrary CRD type (read-only, generic).

    Use this for CRDs that have no dedicated tool: CNPG Clusters, tofu-controller
    Terraforms, blackbox Probes, and any other CRD the server's ClusterRole grants.
    Access is gated by RBAC — Secret-bearing CRDs are intentionally not granted and
    return a permission error.

    Args:
        group: API group (e.g. 'postgresql.cnpg.io', 'infra.contrib.fluxcd.io')
        version: API version (e.g. 'v1', 'v1alpha1')
        plural: Resource plural name (e.g. 'clusters', 'terraforms', 'probes')
        namespace: Limit to a namespace (empty = cluster-wide / all namespaces)
        label_selector: Standard label selector (e.g. 'app=foo')
    """
    try:
        return json.dumps(k8s.list_custom_resources(group, version, plural,
                                                    namespace, label_selector))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_custom_resource(group: str, version: str, plural: str, name: str,
                        namespace: str = "") -> str:
    """Get a single custom resource of an arbitrary CRD type (read-only, generic).

    Args:
        group: API group (e.g. 'postgresql.cnpg.io')
        version: API version (e.g. 'v1')
        plural: Resource plural name (e.g. 'clusters')
        name: Resource name
        namespace: The resource's namespace (empty = cluster-scoped CRD)
    """
    try:
        return json.dumps(k8s.get_custom_resource(group, version, plural, name, namespace))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_hpas(namespace: str = "") -> str:
    """List HorizontalPodAutoscalers: scale target, min/max, current/desired replicas, metrics.

    Use before recommending a replica change — never set `replicas` on a workload with an HPA.

    Args:
        namespace: Limit to a single namespace (empty = all)
    """
    try:
        return json.dumps(k8s.list_hpas(namespace))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_network_policies(namespace: str = "") -> str:
    """List NetworkPolicies with pod selector, policy types, and ingress/egress rule summary.

    Args:
        namespace: Limit to a single namespace (empty = all)
    """
    try:
        return json.dumps(k8s.list_network_policies(namespace))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_rbac(namespace: str = "", include_cluster: bool = False) -> str:
    """List RBAC objects for a security audit (roles, rolebindings, serviceaccounts).

    Args:
        namespace: Limit namespaced objects to one namespace (empty = all namespaces)
        include_cluster: Also include ClusterRoles (name + rule count) and
            ClusterRoleBindings (roleRef + subjects)
    """
    try:
        return json.dumps(k8s.list_rbac(namespace, include_cluster))
    except Exception as e:
        return json.dumps({"error": str(e)})

if __name__ == "__main__":
    logger.info(f"Starting Kubernetes MCP server on port {MCP_PORT}")
    mcp.run(transport="streamable-http")
