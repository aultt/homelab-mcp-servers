# Trivy Operator

Vulnerability, configuration, secret, RBAC and compliance reports, and image comparisons.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `vulnerability_summary` | Counts of vulnerability findings by namespace and workload (no per-CVE detail) |
| `list_vulnerabilities` | List vulnerability findings across workloads (paginated) |
| `get_workload_vulns` | Get vulnerability reports for a specific workload (e.g. 'replicaset-foo-abc123') |
| `compare_images` | Compare two images' HIGH/CRITICAL CVEs: which an update fixes, introduces or keeps |
| `list_config_audits` | List config audit findings (workloads with insecure config) |
| `list_exposed_secrets` | List exposed secret reports (secrets accidentally baked into images) |
| `list_rbac_assessments` | List failed RBAC assessment checks (over-permissive roles/serviceaccounts) |
| `list_infra_assessments` | List failed infrastructure assessment checks (node/kubelet/CIS hardening findings) |
| `list_compliance_reports` | List ClusterComplianceReports (e.g. CIS/NSA) with pass/fail summary per control |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `KUBECONFIG` | no | `~/.kube/config` | Used only outside a pod |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

[`deploy/rbac/trivy.yaml`](../../deploy/rbac/trivy.yaml): `get` and `list` on Trivy reports, and `list` on ReplicaSets and Jobs.

## Limits

- It reads existing reports and never starts a scan. No report is not the same as no vulnerability.
- Reports of ReplicaSets scaled to 0 and of finished Jobs are skipped by default; `include_inactive` brings them back.
