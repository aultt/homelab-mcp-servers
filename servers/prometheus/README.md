# Prometheus and Alertmanager

PromQL, alerts, targets, rules, silences, and fixed right-sizing reads.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `query` | Run an instant PromQL query |
| `query_range` | Run a PromQL range query |
| `list_alerts` | List alerts from Alertmanager |
| `list_targets` | List Prometheus scrape targets |
| `list_rules` | List Prometheus recording and alerting rules |
| `metric_metadata` | Get metadata (type, help text) for one metric or all metrics |
| `workload_resources` | Right-sizing summary for one workload: usage against requests and limits |
| `top_throttled` | The most CPU-throttled containers, by throttled / total CFS periods |
| `list_silences` | List active Alertmanager silences |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `PROMETHEUS_URL` | yes |  | Base URL |
| `ALERTMANAGER_URL` | no |  | Without it, `list_alerts` uses Prometheus and `list_silences` returns an error |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

Neither has users of its own. Restrict who can reach them, and who can reach this server.

## Limits

- `workload_resources` and `top_throttled` expect the cAdvisor and kube-state-metrics series and the `namespace_workload_pod:kube_pod_owner:relabel` rule, as kube-prometheus-stack installs them.
- With several Alertmanager replicas, an alert that reached only one of them can be missing.
- A private CA: set `REQUESTS_CA_BUNDLE` to its PEM file rather than turning verification off.
