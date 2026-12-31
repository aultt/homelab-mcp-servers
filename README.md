# Homelab MCP servers

17 small [Model Context Protocol](https://modelcontextprotocol.io/) servers that let an AI assistant look at a
homelab or platform without being able to change it: Kubernetes, ArgoCD, Vault, Prometheus, Loki, Gitea, Temporal,
TrueNAS, Proxmox, UniFi and more. 138 tools, all of them reads. Each server is a few hundred lines of Python in its own
container image.

This is a proof of concept from a homelab, shared as is. Review it before you point it at anything that matters.

⚠️ **The servers do not check who is calling.** Anyone who can reach the port can use the credential behind it. They
listen on `127.0.0.1` by default; do not expose one without something in front that signs callers in.

## Architecture

![An assistant calls MCP servers on loopback or through a restricted Kubernetes Service; each server holds one read-only credential and calls one system](architecture.png)

Source: [architecture.mmd](architecture.mmd). Render it again with
`npx @mermaid-js/mermaid-cli -i architecture.mmd -o architecture.png -s 2`.

| Server | Tools | What it reads | Credential |
|---|---|---|---|
| [argocd](servers/argocd/) | 7 | Applications, their diffs, rendered manifests, sync history and hook results | read-only account or key |
| [aws](servers/aws/) | 4 | A small catalog of AWS architecture patterns, and the `hashicorp/aws` provider documentation at an exact version | none |
| [azure](servers/azure/) | 4 | A small catalog of Azure architecture patterns, and the `hashicorp/azurerm` provider documentation at an exact version | none |
| [cnpg](servers/cnpg/) | 3 | Health and backup state of CloudNativePG clusters that use the barman-cloud plugin | Kubernetes RBAC |
| [gcp](servers/gcp/) | 4 | A small catalog of Google Cloud architecture patterns, and the `hashicorp/google` provider documentation at an exact version | none |
| [gitea](servers/gitea/) | 19 | Repositories, files, pull requests, issues, Actions runs and logs, and container image digests | read-only account or key |
| [k8s](servers/k8s/) | 20 | Pods, logs, nodes, events, workloads, storage, networking, RBAC and custom resources | Kubernetes RBAC |
| [litellm](servers/litellm/) | 3 | Spend, key status and upstream errors of a LiteLLM proxy | read-only account or key |
| [loki](servers/loki/) | 6 | Bounded log and metric queries, error summaries, and Vault audit entries as metadata | network access only |
| [prometheus](servers/prometheus/) | 9 | PromQL, alerts, targets, rules, silences, and fixed right-sizing reads | network access only |
| [proxmox](servers/proxmox/) | 6 | Cluster health, nodes, virtual machines and storage | read-only account or key |
| [temporal](servers/temporal/) | 4 | Workflows, schedules and task queue workers, without any payload | read-only account or key |
| [trivy](servers/trivy/) | 9 | Vulnerability, configuration, secret, RBAC and compliance reports, and image comparisons | Kubernetes RBAC |
| [truenas](servers/truenas/) | 15 | Pools, datasets, snapshots, disks, shares, iSCSI, services, jobs and alerts | read-only account or key |
| [unifi](servers/unifi/) | 12 | Devices, clients, WAN state, networks, firewall policies, DNS, Wi-Fi and a security summary | ⚠️ API key, not read-only |
| [vault](servers/vault/) | 7 | Seal state, secret *paths*, policies, auth methods, audit devices and AppRole SecretID expiry | read-only account or key |
| [velero](servers/velero/) | 6 | Backups, restores, schedules, storage locations and recent failures | Kubernetes RBAC |

## How it works, and where it stops

1. The assistant calls a tool over streamable HTTP at `/mcp`. The servers are stateless, so any replica can answer.
2. The server checks the arguments and calls one upstream system with its own credential, not the caller's.
3. It returns trimmed JSON. Values that are secrets by design, such as ArgoCD Secret data, are redacted.

Read-only should hold twice: no server has a tool that writes, and the credential should not be able to write either. The
tests check the first. The second is up to you: each README describes the smallest credential, and UniFi, Loki and
Prometheus offer no read-only one.

| Do not assume | Because |
|---|---|
| Only my assistant can call it | There is no authentication. Loopback, a NetworkPolicy or a signing-in proxy has to do that |
| Loopback protects the container too | In the image a server listens on all interfaces, and the MCP library's check of the `Host` header, which stops a web page from reaching a local server, is then off. Publish the port on `127.0.0.1`, and prefer running without a container on a workstation you browse from |
| Users keep their own permissions | Everyone who calls a server gets the rights of its one credential |
| Read-only means harmless | Logs, manifests, file contents and network maps go to your model provider |
| Redaction catches every secret | It matches known shapes. Pod logs and custom resources are not redacted at all |
| Tool output is safe to follow | Logs, issues and web pages can hold text written to steer a model. Give the assistant no write tool it does not need |

## What has been tested

| Check | Result |
|---|---|
| Earlier private versions of all 17 servers | In use in the author's homelab in December 2026, on k3s |
| Unit tests of this copy | Pass offline on Python 3.12, with faked upstreams |
| Vault policy | Passes against a real Vault in dev mode |
| Images of this copy | All 17 build, and answer `tools/list` with no network, on arm64 |
| Live, this copy: `k8s`, `trivy`, `velero`, `prometheus`, `loki` | 30 calls to a real k3s cluster answered without an error (December 2026), run as local processes with the author's own kubeconfig |
| Live, this copy: `aws` | Started from the steps below in a fresh folder; the provider tools fetched real documentation |
| Live, this copy: `azure`, `gcp` | One call each, run as local processes, fetched real provider release data from the Terraform Registry |
| Live, this copy: the other 9 | Not run against a real system since they were edited for publication |
| Temporal `none` and `api-key` sign-in | Added for this copy. Only the settings are tested, never a real connection |
| `compose.yaml`, `deploy/` | Syntax and Kubernetes schemas checked, never run. The RBAC files are rewritten from ones in use |
| amd64 images of this copy | Not built by the author; CI builds them |

## Before you start

- Python 3.12, or Docker. There are no prebuilt images: you build your own.
- A read-only credential for each system. Each server's README says which one, and how little it needs.
- An MCP client that supports streamable HTTP.

## Run one server

The AWS reference server needs no credential, so it is the easiest first try:

```bash
python3.12 -m venv .venv
.venv/bin/pip install --require-hashes -r servers/aws/requirements.lock
.venv/bin/python servers/aws/server.py
```

It now listens on `http://127.0.0.1:8080/mcp`. Check it from a second terminal:

```bash
python3 smoke/mcp_probe.py http://127.0.0.1:8080/mcp \
  list_architecture_patterns get_architecture_pattern get_terraform_provider_doc get_terraform_provider_release
```

Then add it to your client; [mcp.json.example](mcp.json.example) shows the format. For Claude Code:

```bash
claude mcp add --transport http aws-reference http://127.0.0.1:8080/mcp
```

For the other servers, set the variables from their README first.

**With Docker:** copy `.env.example` to `.env`, fill in what you use, and start only those servers. Each publishes its
port on `127.0.0.1` only.

```bash
docker compose up --build -d aws prometheus
```

**On Kubernetes:** build and push the image to your registry, apply the server's file in [deploy/rbac](deploy/rbac), then
adapt [deploy/kubernetes.yaml](deploy/kubernetes.yaml), which runs the `k8s` server behind a NetworkPolicy.

## Layout

| Path | Content |
|---|---|
| `servers/<name>/` | `server.py` (the tools), client modules, `Dockerfile`, `requirements.txt`, `requirements.lock`, `smoke.sh`, `tests/`, README |
| `deploy/` | RBAC per Kubernetes server, and one example Deployment |
| `smoke/` | Runs an image without a network and compares its tools with the expected list |
| `tests/` | Checks across all servers: no write tool, no false claim, no write verb in RBAC |

## Validate offline

```bash
tests/run.sh                                                   # needs the lock files installed
docker build -t mcp-k8s servers/k8s && smoke/run.sh k8s mcp-k8s
```

### Update the dependencies

`requirements.txt` holds the direct pins. After changing one, write the full tree with hashes to `requirements.lock`,
for example with [uv](https://docs.astral.sh/uv/):

```bash
uv pip compile servers/k8s/requirements.txt --universal --python-version 3.12 --generate-hashes -o servers/k8s/requirements.lock
```

## Design choices

- **One server per system.** Each holds one credential, so a problem in one does not expose the others.
- **Fixed tools before free-form queries.** Tools answer a question ("which backups failed?") in a small, stable shape.
  PromQL and LogQL are the exceptions, and are bounded.
- **Errors are answers.** A failed call returns `{"error": …}`, never an empty list that reads as "all is well".
- **No silent cut-offs.** Trimmed output says so and gives the full count.
- **Hash-locked installs, pinned base images, no pip in the image.**

## Lessons learned

- **An empty result misleads a model.** A selector that matched nothing looked like "no pods". It now says that this is
  not evidence of absence.
- **A redactor needs negative tests.** One that hides `true` sends people back to `kubectl`, where nothing is hidden.
- **Instructions drift from tools.** One server still claimed that it could start virtual machines long after those tools were
  gone, and the model planned around them. A test now compares the two.
- **Log in once.** One login per call made the TrueNAS middleware grow by about 0.13 MiB each time.

## Not covered

- Signing callers in, per-user permissions, rate limits, and audit logs of who asked what.
- Anything that writes. The Gitea server's write tools were removed for this copy.
- Prebuilt images, a Helm chart, high availability.

Security reports: see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
