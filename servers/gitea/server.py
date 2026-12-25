"""MCP server for reading a Gitea instance: files, PRs, issues, Actions runs and registry digests."""
import json
import logging
import os

from gitea_client import GiteaClient
from mcp.server.fastmcp import FastMCP

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)


def required(name: str) -> str:
    """A setting with no safe default. Exits with a readable message when it is missing."""
    value = os.getenv(name, "").strip()
    if not value:
        raise SystemExit(f"{name} is required; see this server's README.md")
    return value


GITEA_URL = required("GITEA_URL")
TOKEN = required("GITEA_TOKEN")
# Only get_package_digest uses the username: the registry's token endpoint wants Basic auth.
USERNAME = required("GITEA_USERNAME")
# Optional: used when a call names no owner or repo.
DEFAULT_OWNER = os.getenv("DEFAULT_OWNER", "").strip()
DEFAULT_REPO = os.getenv("DEFAULT_REPO", "").strip()
# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))

gitea = GiteaClient(GITEA_URL, TOKEN, USERNAME)


def _owner(owner: str) -> str:
    if not (owner or DEFAULT_OWNER):
        raise ValueError("owner is required: this server has no DEFAULT_OWNER")
    return owner or DEFAULT_OWNER


def _target(owner: str, repo: str) -> tuple:
    if not (repo or DEFAULT_REPO):
        raise ValueError("repo is required: this server has no DEFAULT_REPO")
    return _owner(owner), repo or DEFAULT_REPO


mcp = FastMCP("Gitea",
              host=MCP_HOST, port=MCP_PORT,
              stateless_http=True, json_response=True,
              instructions=("Read-only Gitea access: repos, files, branches, commits, PRs, issues, "
                            "Actions runs and registry digests. No write tools are exposed."
                            + (f" Default repo {DEFAULT_OWNER}/{DEFAULT_REPO}."
                               if DEFAULT_OWNER and DEFAULT_REPO else
                               " Pass owner and repo on every call.")))


@mcp.tool()
def list_repos(owner: str = "") -> str:
    """List repos owned by user/org (defaults to authenticated user)."""
    try: return json.dumps(gitea.list_repos(owner or None))
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def get_file(path: str, owner: str = "", repo: str = "", ref: str = "main") -> str:
    """Get file contents at path on a branch.

    Args:
        path: Repo-relative file path
        owner: Repo owner (default: DEFAULT_OWNER)
        repo: Repo name (default: DEFAULT_REPO)
        ref: Branch, tag, or commit (default main)
    """
    try:
        return json.dumps(gitea.get_file(*_target(owner, repo), path, ref))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def search_repo(query: str, path_glob: str = "", ref: str = "main",
                owner: str = "", repo: str = "", max_matches: int = 20,
                complete_scan: bool = False) -> str:
    """Locate files by CONTENT and/or path across the repo. Use this to
    FIND the correct file before get_file instead of guessing paths --
    e.g. pass an alert name to discover which chart defines it.

    Returns path-name matches (files whose PATH contains the query) AND
    content matches (path + line number + line text). Backed by a recursive
    tree listing + a batched file-contents fetch, so it costs a couple of
    API calls, not one-per-file.

    Args:
        query: Case-insensitive substring to find (alert name, key, value).
        path_glob: Optional fnmatch glob restricting which files are
                   content-scanned (e.g. "charts/*prometheusrule*",
                   "*.yaml"). Note: * also matches "/". Omit to scan all
                   text files.
        ref: Branch/tag/commit (default main).
        max_matches: Maximum content-match samples returned (1..20).
        complete_scan: Continue through every candidate file and report total
                       matches. Required before treating zero hits as absence.
    """
    try:
        if max_matches < 1 or max_matches > 20:
            raise ValueError("max_matches must be 1..20")
        return json.dumps(gitea.search_repo(*_target(owner, repo),
                                             query, path_glob, ref,
                                             max_matches=max_matches,
                                             complete_scan=complete_scan))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_prs(state: str = "open", owner: str = "", repo: str = "") -> str:
    """List pull requests (state: open/closed/all)."""
    try:
        return json.dumps(gitea.list_prs(*_target(owner, repo), state))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_pr(number: int, owner: str = "", repo: str = "") -> str:
    """Get a single pull request by number.

    Returns {number,title,state,body,user,head,base,mergeable,merged,
    draft,additions,deletions,changed_files,url,created_at,updated_at}.
    head/base are {ref,sha} objects. Symmetric with get_issue.
    """
    try:
        return json.dumps(gitea.get_pr(*_target(owner, repo),
                                        number))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_pr_diff(number: int, max_chars: int = 20000,
                 owner: str = "", repo: str = "", offset: int | None = None,
                 expected_head_sha: str = "", expected_base_sha: str = "",
                 expected_diff_sha256: str = "") -> str:
    """Get the unified diff of a pull request.

    Returns {number,diff,truncated,total_chars}. The diff is truncated to
    max_chars (default 20000) to avoid context blowout on large PRs; when
    truncated, `truncated=true` and `total_chars` is the full length.

    For complete bounded review, pass offset=0 and expected_head_sha/base_sha
    from get_pr. Pages fit 7000 serialized JSON characters (below the agent
    loop's 8000 cap). Follow next_offset with the SAME head/base and returned
    diff_sha256 in expected_diff_sha256 until complete=true. Concatenate pages
    by offset; boundaries may split lines. has_more is pagination, not truncation.
    Any revision/hash mismatch requires restarting review. A final page alone
    does not establish complete coverage; all offsets from zero are required.
    """
    try:
        if offset is None:
            return json.dumps(gitea.get_pr_diff(*_target(owner, repo), number, max_chars))
        return json.dumps(gitea.get_pr_diff(*_target(owner, repo),
                                             number, max_chars, offset, expected_head_sha,
                                             expected_base_sha, expected_diff_sha256))
    except Exception as e:
        if offset is not None:
            return json.dumps({"error": "diff_page_unavailable", "review_complete": False,
                               "details": "Read failed or revision changed; do not approve incomplete evidence."})
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_pr_reviews(number: int, owner: str = "", repo: str = "") -> str:
    """List reviews on a pull request.

    Returns {id,user,state,body,commit_id,submitted_at} rows. `state` is
    APPROVED / REQUEST_CHANGES / COMMENT / PENDING.
    """
    try:
        return json.dumps(gitea.get_pr_reviews(*_target(owner, repo),
                                                number))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_pr_status_checks(number: int, owner: str = "", repo: str = "") -> str:
    """Get CI status / check-run results for a pull request's head commit.

    Resolves the PR head SHA, then reads Gitea's combined commit status.
    Returns {number,sha,state,total_count,statuses:[{context,state,
    target_url,description,created_at}]}. `state` is the rollup:
    success / pending / failure / error / warning (empty string = no
    statuses reported for the commit). Use before approving a PR —
    never approve a PR whose CI is failing or still pending.
    """
    try:
        return json.dumps(gitea.get_pr_status_checks(*_target(owner, repo), number))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_labels(owner: str = "", repo: str = "") -> str:
    """List the labels defined on the repository.

    Returns {id,name,color,description} rows. Reads the first 50.
    """
    try:
        return json.dumps(gitea.list_labels(*_target(owner, repo)))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_issues(state: str = "open", labels: str = "",
                 owner: str = "", repo: str = "", include_body: bool = False) -> str:
    """List repo issues (NOT pull requests).

    state: open|closed|all. labels: comma-separated label names to filter
    (server-side AND). Returns slim {number,title,state,user,labels,url,
    created_at} rows. Set include_body=True to also return each issue's
    markdown body (token-heavier; default off for cheap bulk listing).
    """
    try:
        return json.dumps(gitea.list_issues(*_target(owner, repo),
                                              state, labels, include_body))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_issue(number: int, owner: str = "", repo: str = "", offset: int = 0,
              max_chars: int = 6000, expected_updated_at: str = "",
              expected_body_sha256: str = "") -> str:
    """Get a bounded page of one repo issue and its markdown body.

    Returns {number,title,state,body,user,labels,milestone,assignees,url,
    created_at,updated_at,body_offset,body_total_chars,body_sha256,next_offset,
    has_more,complete}. Refuses pull requests (use list_prs/PR tools). Continue
    with next_offset and pin expected_updated_at + expected_body_sha256.
    """
    try:
        return json.dumps(gitea.get_issue(*_target(owner, repo),
                                           number, offset, max_chars,
                                           expected_updated_at,
                                           expected_body_sha256))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_issue_comments(number: int, owner: str = "", repo: str = "") -> str:
    """List comments on an issue (oldest first).

    Returns {id,user,body,created_at,updated_at} rows. Use this to read
    prior triage notes before re-triaging an issue.
    """
    try:
        return json.dumps(gitea.get_issue_comments(*_target(owner, repo), number))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_action_runs(workflow: str = "", branch: str = "", event: str = "",
                     status: str = "", limit: int = 20,
                     owner: str = "", repo: str = "") -> str:
    """List Gitea Actions workflow runs, newest first.

    workflow: a workflow FILENAME, e.g. "validate.yml" (not a display name).
    branch / event / status: optional server-side filters, e.g.
    branch="main", event="schedule"|"push"|"pull_request"|"workflow_dispatch",
    status="failure"|"success"|"in_progress".

    Returns {runs,returned,total_count,more_available}. Each run has
    {id,run_number,workflow,ref,event,status,conclusion,head_branch,head_sha,
    actor,run_attempt,started_at,completed_at,url}.

    Gitea caps page size at 50 regardless of `limit`, so this pages
    internally; a `limit` above 50 is honoured rather than silently
    truncated. `conclusion` is null while `status` is "in_progress" — that
    is a running job, NOT a failure. Use `id` (not `run_number`) with
    get_run_jobs; `url` and the API both key on `id`.
    """
    try:
        return json.dumps(gitea.list_action_runs(*_target(owner, repo),
                                                  workflow, branch, event,
                                                  status, limit))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_run_jobs(run_id: int, owner: str = "", repo: str = "") -> str:
    """Get the jobs of an Actions run, with per-step status.

    run_id is the run's `id` from list_action_runs, NOT its `run_number`.

    Returns {run_id,jobs,total_count}; each job has {id,name,status,
    conclusion,runner_name,started_at,completed_at,url,steps,failed_steps}.
    `failed_steps` names the steps that failed and usually identifies the
    cause without needing get_job_logs at all.
    """
    try:
        return json.dumps(gitea.get_run_jobs(*_target(owner, repo), run_id))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_job_logs(job_id: int, max_chars: int = 20000, raw: bool = False,
                 owner: str = "", repo: str = "") -> str:
    """Get the log of one Actions job.

    job_id is a job `id` from get_run_jobs (not a run id).

    Returns {job_id,logs,truncated,total_chars,raw_chars,returned,lines,
    timestamps_stripped}. Every line is prefixed with an RFC3339 timestamp;
    these are stripped by default for readability — pass raw=True to keep
    them (and any ANSI colour codes).

    When the log exceeds max_chars the TAIL is returned, not the head,
    because a failing job's error is at the end; `returned` reports which.

    Job logs contain the echoed shell script as well as its output, so a
    phrase can appear because it was printed by the runner rather than
    executed. Count occurrences before concluding a step ran.
    """
    try:
        return json.dumps(gitea.get_job_logs(*_target(owner, repo),
                                              job_id, max_chars, raw))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_branches(prefix: str = "", limit: int = 100,
                  owner: str = "", repo: str = "") -> str:
    """List branches, optionally only those whose name starts with prefix.

    prefix: e.g. "feature/" or "release-" (empty = all).
    limit: rows returned (1..500), newest commit first.

    Returns {prefix,branches,returned,matched,scanned,complete}; each branch
    has {name,sha,committed_at,message,protected}. `complete` is false when
    the listing hit its page cap, so a branch missing from the rows is then
    not proof that it does not exist.
    """
    try:
        if limit < 1 or limit > 500:
            raise ValueError("limit must be 1..500")
        return json.dumps(gitea.list_branches(*_target(owner, repo),
                                               prefix, limit))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def compare(base: str, head: str, max_files: int = 300,
            owner: str = "", repo: str = "") -> str:
    """Compare two refs: the commits and files head adds over base (base...head).

    base/head: branch, tag or commit SHA, e.g. base="main",
    head="feature/login". Same three-dot meaning as a PR from head into base.

    Returns {base,head,total_commits,commits_complete,commits,files,
    changed_files,files_truncated,additions_summed,deletions_summed}. Each
    commit is {sha,message (first line),author,date}; each file is
    {filename,status}. Line counts are summed per commit, so a line touched
    by two commits counts twice; use get_pr_diff for the exact diff.
    """
    try:
        if max_files < 1 or max_files > 1000:
            raise ValueError("max_files must be 1..1000")
        return json.dumps(gitea.compare_refs(*_target(owner, repo),
                                              base, head, max_files))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_commit(sha: str, max_files: int = 300, owner: str = "", repo: str = "") -> str:
    """Get one commit: message, author, parents, stats and changed files.

    sha: a full or abbreviated commit SHA (a branch or tag name also works,
    resolving to its current head).

    Returns {sha,url,message,author,authored_at,committer,committed_at,
    parents,stats:{additions,deletions,total},files:[{filename,status}],
    changed_files,files_truncated}. A merge commit has two parents.
    """
    try:
        if max_files < 1 or max_files > 1000:
            raise ValueError("max_files must be 1..1000")
        return json.dumps(gitea.get_commit(*_target(owner, repo),
                                            sha, max_files))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_package_digest(package: str, tag: str, owner: str = "") -> str:
    """Resolve a container image tag in the Gitea registry to its digest.

    package: the image name under the owner, e.g. "web" for
    gitea.example.com/platform/web. tag: e.g. a 40-character commit SHA.

    Returns {found,owner,package,tag,reference,digest,media_type,platforms}.
    `digest` is sha256 of the manifest body the registry served, checked
    against its Docker-Content-Digest header. For a multi-platform index,
    `platforms` lists each child {digest,os,architecture,variant}; a deployment
    may pin either the index or one child, so compare against what it already
    pins. Tags are mutable: pin `tag` + `digest` together. found=false means the tag does not exist.

    Needs a token with read:package; without it the call returns an error
    naming the missing scope.
    """
    try:
        return json.dumps(gitea.package_digest(_owner(owner), package, tag))
    except Exception as e:
        return json.dumps({"error": str(e)})


if __name__ == "__main__":
    logger.info(f"Starting Gitea MCP server on port {MCP_PORT} → {GITEA_URL}")
    mcp.run(transport="streamable-http")
