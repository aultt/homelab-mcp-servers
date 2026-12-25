# Gitea

Repositories, files, pull requests, issues, Actions runs and logs, and container image digests.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `list_repos` | List repos owned by user/org (defaults to authenticated user) |
| `get_file` | Get file contents at path on a branch |
| `search_repo` | Locate files by CONTENT and/or path across the repo |
| `list_prs` | List pull requests (state: open/closed/all) |
| `get_pr` | Get a single pull request by number |
| `get_pr_diff` | Get the unified diff of a pull request |
| `get_pr_reviews` | List reviews on a pull request |
| `get_pr_status_checks` | Get CI status / check-run results for a pull request's head commit |
| `list_labels` | List the labels defined on the repository |
| `list_issues` | List repo issues (NOT pull requests) |
| `get_issue` | Get a bounded page of one repo issue and its markdown body |
| `get_issue_comments` | List comments on an issue (oldest first) |
| `list_action_runs` | List Gitea Actions workflow runs, newest first |
| `get_run_jobs` | Get the jobs of an Actions run, with per-step status |
| `get_job_logs` | Get the log of one Actions job |
| `list_branches` | List branches, optionally only those whose name starts with prefix |
| `compare` | Compare two refs: the commits and files head adds over base (base...head) |
| `get_commit` | Get one commit: message, author, parents, stats and changed files |
| `get_package_digest` | Resolve a container image tag in the Gitea registry to its digest |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `GITEA_URL` | yes |  | Base URL, such as `https://gitea.example.com` |
| `GITEA_TOKEN` | yes |  | Access token |
| `GITEA_USERNAME` | yes |  | Name of the token's account |
| `DEFAULT_OWNER` | no |  | Owner used when a call names none |
| `DEFAULT_REPO` | no |  | Repository used when a call names none |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

A separate account that is only a reader of the repositories it needs, with a token limited to `read:repository`, `read:issue`, `read:package` and `read:user`. A team needs the *Actions* unit too, or the Actions tools get a 403.

## Limits

- `search_repo` sends one `POST`, to Gitea's batch file read `/file-contents`. Every other request is a `GET`.
- Job logs and files are returned as they are. Whatever is committed or printed there, the model sees.
- A private CA: set `REQUESTS_CA_BUNDLE` to its PEM file rather than turning verification off.
