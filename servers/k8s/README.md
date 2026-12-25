# Kubernetes

Pods, logs, nodes, events, workloads, storage, networking, RBAC and custom resources.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `list_pods` | List pods, optionally filtered by namespace, label selector, and status phase |
| `describe_pod` | Describe a pod: status, conditions, container statuses, restart counts, recent events |
| `get_pod_logs` | Fetch logs for a pod (optionally a specific container, optionally previous instance) |
| `list_nodes` | List all cluster nodes with conditions, taints, capacity, and allocatable resources |
| `describe_node` | Describe a node: conditions, taints, labels, capacity, allocatable, pod count |
| `list_events` | List recent events |
| `get_workload_health` | Get ready vs desired replica counts and condition summary for a workload |
| `list_pvcs` | List PersistentVolumeClaims with status, capacity, storage class, and bound PV |
| `list_pvs` | List PersistentVolumes with status, capacity, storage class, claim ref, and reclaim policy |
| `list_configmaps` | Inventory ConfigMaps: key names and value lengths. Never returns a value |
| `get_configmap` | Read ConfigMap values. Credential-shaped values are ALWAYS redacted |
| `list_argocd_apps` | List ArgoCD Applications with sync status and health |
| `list_ingresses` | List Ingress resources with hosts, paths, TLS, and ingress class |
| `list_certificates` | List cert-manager Certificates with renewal status, ready condition, and expiration |
| `list_external_secrets` | List ExternalSecret readiness, refresh time, target and declared destination keys |
| `list_custom_resources` | List custom resources of an arbitrary CRD type (read-only, generic) |
| `get_custom_resource` | Get a single custom resource of an arbitrary CRD type (read-only, generic) |
| `list_hpas` | List HorizontalPodAutoscalers: scale target, min/max, current/desired replicas, metrics |
| `list_network_policies` | List NetworkPolicies with pod selector, policy types, and ingress/egress rule summary |
| `list_rbac` | List RBAC objects for a security audit (roles, rolebindings, serviceaccounts) |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `KUBECONFIG` | no | `~/.kube/config` | Used only outside a pod |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

[`deploy/rbac/k8s.yaml`](../../deploy/rbac/k8s.yaml): `get` and `list` only, and no Secrets. ⚠️ Outside a pod the server uses your current kubeconfig context with all of *your* rights. No tool writes, but the custom resource tools can then read any custom resource you can.

## Limits

- ConfigMap values that look like credentials are always redacted, with no option to turn that off. Redaction is pattern matching: it is a safety net, not a guarantee.
- Pod logs and custom resources are not redacted.
- `list_argocd_apps`, `list_certificates` and `list_external_secrets` need those operators installed.
