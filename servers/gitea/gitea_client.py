"""Gitea v1 REST API client."""
import base64
import fnmatch
import hashlib
import json
import logging
import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote
import requests

from refs import (MANIFEST_ACCEPT, check_commit_ref, check_package, check_prefix, check_ref,
                  check_tag, platform_entries)

logger = logging.getLogger(__name__)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_LOG_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T[\d:.]+Z ?", re.MULTILINE)

# Text file extensions eligible for content grep in search_repo. Keeps the
# batched file-contents fetch off binaries/images.
_TEXT_EXTS = {"yaml", "yml", "tpl", "json", "md", "txt", "sh", "py",
              "tf", "hcl", "toml", "env", "conf", "cfg", "ini", "xml",
              "properties", "gotmpl", "j2"}


class GiteaClient:
    def __init__(self, base_url: str, token: str, username: str, timeout: int = 30):
        self.base = base_url.rstrip("/") + "/api/v1"
        self.registry = base_url.rstrip("/")
        self.username = username
        self._token = token
        self.timeout = timeout
        self.s = requests.Session()
        self.s.headers.update({"Authorization": f"token {token}",
                                "Accept": "application/json"})

    def _req(self, method: str, path: str, **kwargs) -> Any:
        r = self.s.request(method, f"{self.base}{path}", timeout=self.timeout, **kwargs)
        if not r.ok:
            raise Exception(f"Gitea {method} {path} -> {r.status_code}: {r.text[:300]}")
        return r.json() if r.text else {}

    def _req_text(self, method: str, path: str, **kwargs) -> str:
        # Like _req but returns the raw response body (e.g. a PR .diff,
        # which is text/plain, not JSON).
        r = self.s.request(method, f"{self.base}{path}", timeout=self.timeout, **kwargs)
        if not r.ok:
            raise Exception(f"Gitea {method} {path} -> {r.status_code}: {r.text[:300]}")
        return r.text or ""

    def list_repos(self, owner: Optional[str] = None) -> List[Dict[str, Any]]:
        # /user/repos and /users/{o}/repos require read:user and /orgs/{o}/repos
        # requires read:organization.
        # /repos/search needs only a repository scope, so filter by owner
        # here rather than asking Gitea to scope the listing.
        repos: List[Dict[str, Any]] = []
        for page in range(1, 6):
            data = self._req("GET", "/repos/search",
                             params={"limit": 50, "page": page})
            batch = data.get("data") or []
            repos.extend(batch)
            if len(batch) < 50:
                break
        if owner:
            want = owner.lower()
            repos = [r for r in repos
                     if (r.get("owner") or {}).get("login", "").lower() == want]
        return [{"full_name": r.get("full_name"), "private": r.get("private"),
                 "default_branch": r.get("default_branch"),
                 "description": r.get("description"),
                 "updated_at": r.get("updated_at")} for r in repos]

    def get_file(self, owner: str, repo: str, path: str, ref: str) -> Dict[str, Any]:
        data = self._req("GET", f"/repos/{owner}/{repo}/contents/{path}",
                          params={"ref": ref})
        content = base64.b64decode(data.get("content", "")).decode("utf-8", errors="replace")
        return {"path": data.get("path"), "sha": data.get("sha"),
                "size": data.get("size"), "content": content}

    def _list_tree(self, owner: str, repo: str, ref: str,
                    max_pages: int = 50) -> tuple:
        # Gitea caps per_page at DefaultGitTreesPerPage (1000), so any repo
        # larger than that MUST be paged or the tail is dropped in silence.
        # Loop on total_count, NOT the per-page `truncated` flag: that flag
        # means "this page did not cover everything", so it is true on page 1
        # of a complete two-page walk and false on the final page -- using it
        # as the loop condition either stops early or never starts.
        entries: List[Dict[str, Any]] = []
        total: Optional[int] = None
        for page in range(1, max_pages + 1):
            t = self._req("GET", f"/repos/{owner}/{repo}/git/trees/{ref}",
                           params={"recursive": "true", "per_page": 1000,
                                   "page": page})
            batch = t.get("tree", []) or []
            if total is None:
                total = t.get("total_count")
            entries.extend(batch)
            if not batch or (total is not None and len(entries) >= total):
                break
        incomplete = total is not None and len(entries) < total
        return entries, (total if total is not None else len(entries)), incomplete

    def search_repo(self, owner: str, repo: str, query: str,
                     path_glob: str = "", ref: str = "main",
                     max_files: int = 2000, max_matches: int = 60,
                     complete_scan: bool = False) -> Dict[str, Any]:
        # Gitea 1.25 has no git/grep API. Strategy: recursive tree ->
        # filter text files -> batched file-contents POST -> in-memory grep.
        # Path-substring hits are scanned first so a capped scan still
        # covers the most likely files.
        #
        # Two independent caps have each silently truncated this: max_files
        # (200, then 1000) and the unpaginated tree listing (1000 entries =
        # 831 of 1332 text files). Both reported a miss as a clean "no match".
        # max_files must stay above the repo's text-file count; the full-scan
        # cost is bounded by max_matches, so only a near-zero-match query
        # walks everything -- precisely when a partial scan is worthless.
        entries, tree_total, tree_truncated = self._list_tree(owner, repo, ref)
        blobs = [e.get("path") for e in entries
                 if e.get("type") == "blob" and e.get("path")]
        ql = query.lower()
        all_path_hits = [p for p in blobs if ql in p.lower()]
        path_hits = all_path_hits[:50]

        def _is_text(p):
            return "." in p and p.rsplit(".", 1)[-1].lower() in _TEXT_EXTS
        text_blobs = [p for p in blobs if _is_text(p)]
        if path_glob:
            g = path_glob.lower()
            scan = [p for p in text_blobs if fnmatch.fnmatch(p.lower(), g)]
        else:
            scan = text_blobs
        hit = [p for p in scan if ql in p.lower()]
        rest = [p for p in scan if ql not in p.lower()]
        ordered = hit + rest
        scan_truncated = len(ordered) > max_files
        ordered = ordered[:max_files]

        matches = []
        content_matches_total = 0
        for i in range(0, len(ordered), 50):
            if not complete_scan and len(matches) >= max_matches:
                break
            chunk = ordered[i:i + 50]
            resp = self._req("POST", f"/repos/{owner}/{repo}/file-contents",
                              params={"ref": ref}, json={"files": chunk})
            for fo in (resp or []):
                if not fo or (not complete_scan and len(matches) >= max_matches):
                    if not complete_scan and len(matches) >= max_matches:
                        break
                    continue
                fp, cb = fo.get("path"), fo.get("content")
                if not cb:
                    continue
                try:
                    body = base64.b64decode(cb).decode("utf-8", errors="replace")
                except Exception:
                    continue
                for ln, line in enumerate(body.splitlines(), 1):
                    if ql in line.lower():
                        content_matches_total += 1
                        if len(matches) < max_matches:
                            matches.append({"path": fp, "line": ln,
                                            "text": line.strip()[:200]})
                        if not complete_scan and len(matches) >= max_matches:
                            break
        incomplete = scan_truncated or tree_truncated
        notes = []
        results_truncated = (len(all_path_hits) > len(path_hits)
                             or content_matches_total > len(matches)
                             or (not complete_scan and len(matches) >= max_matches))
        if results_truncated:
            notes.append("content_matches capped at %d" % max_matches)
        # Name the limit that was hit and print a denominator that is not the
        # numerator. The old single message derived both counts from the
        # already-truncated tree, so tree truncation rendered as "831 of 831"
        # and read like a formatting bug rather than a correct warning.
        if scan_truncated:
            notes.append(
                "INCOMPLETE SCAN (max_files) - only %d of %d candidate text "
                "files were searched (max_files=%d)."
                % (len(ordered), len(scan), max_files))
        if tree_truncated:
            notes.append(
                "INCOMPLETE SCAN (tree listing) - only %d of %d repository "
                "tree entries were retrieved, so some files were never "
                "candidates." % (len(entries), tree_total))
        if incomplete:
            # Stated as a warning, not just a boolean: a caller that reads
            # only the match list would otherwise treat a truncated scan as
            # proof of absence.
            notes.append(
                "An empty or short result here is NOT evidence the string is "
                "absent from the repository. Narrow with path_glob or raise "
                "max_files before concluding anything from a miss.")
        search_complete = (not incomplete and
                   (complete_scan or len(matches) < max_matches))
        return {"query": query, "ref": ref, "path_hits": path_hits,
            "path_hits_total": len(all_path_hits),
            "content_matches": matches,
            "content_matches_total": content_matches_total,
            "results_truncated": results_truncated,
            "search_complete": search_complete,
            "files_scanned": len(ordered),
                "files_available": len(scan),
                "tree_entries": len(entries), "tree_total": tree_total,
                "scan_truncated": incomplete,
                "note": " | ".join(notes)}

    def compare(self, owner: str, repo: str, base: str, head: str) -> Dict[str, Any]:
        # GET /repos/{owner}/{repo}/compare/{base}...{head}
        return self._req("GET", f"/repos/{owner}/{repo}/compare/{base}...{head}")

    def list_prs(self, owner: str, repo: str, state: str) -> List[Dict[str, Any]]:
        prs = self._req("GET", f"/repos/{owner}/{repo}/pulls", params={"state": state})
        return [{"number": p.get("number"), "title": p.get("title"),
                 "state": p.get("state"), "user": p.get("user", {}).get("login"),
                 "head": p.get("head", {}).get("ref"),
                 "base": p.get("base", {}).get("ref"),
                 "url": p.get("html_url"),
                 "created_at": p.get("created_at"),
                 "mergeable": p.get("mergeable")} for p in prs]

    def get_pr(self, owner: str, repo: str, number: int) -> Dict[str, Any]:
        p = self._req("GET", f"/repos/{owner}/{repo}/pulls/{number}")
        return {"number": p.get("number"), "title": p.get("title"),
                "state": p.get("state"), "body": p.get("body"),
                "user": p.get("user", {}).get("login"),
                "labels": [l.get("name") for l in p.get("labels", [])],
                "head": {"ref": p.get("head", {}).get("ref"),
                         "sha": p.get("head", {}).get("sha")},
                "base": {"ref": p.get("base", {}).get("ref"),
                         "sha": p.get("base", {}).get("sha")},
                "mergeable": p.get("mergeable"), "merged": p.get("merged"),
                "draft": p.get("draft"),
                "additions": p.get("additions"), "deletions": p.get("deletions"),
                "changed_files": p.get("changed_files"),
                "url": p.get("html_url"),
                "created_at": p.get("created_at"),
                "updated_at": p.get("updated_at")}

    def get_pr_diff(self, owner: str, repo: str, number: int,
                    max_chars: int, offset: Optional[int] = None,
                    expected_head_sha: str = "", expected_base_sha: str = "",
                    expected_diff_sha256: str = "") -> Dict[str, Any]:
        if offset is not None:
            return self._get_pr_diff_page(owner, repo, number, max_chars, offset,
                                          expected_head_sha, expected_base_sha, expected_diff_sha256)
        diff = self._req_text("GET", f"/repos/{owner}/{repo}/pulls/{number}.diff")
        total = len(diff)
        truncated = total > max_chars
        return {"number": number,
                "diff": diff[:max_chars] if truncated else diff,
                "truncated": truncated, "total_chars": total}

    def _get_pr_diff_page(self, owner: str, repo: str, number: int, max_chars: int,
                          offset: int, head_sha: str, base_sha: str, diff_sha256: str) -> Dict[str, Any]:
        if (type(offset) is not int or offset < 0 or type(max_chars) is not int or max_chars <= 0
                or not re.fullmatch(r"[a-f0-9]{40}", head_sha)
                or not re.fullmatch(r"[a-f0-9]{40}", base_sha)
                or (diff_sha256 and not re.fullmatch(r"[a-f0-9]{64}", diff_sha256))
                or (offset > 0 and not diff_sha256)):
            raise ValueError("invalid revision-pinned diff page request")
        before = self.get_pr(owner, repo, number)
        if (before["head"]["sha"], before["base"]["sha"]) != (head_sha, base_sha):
            raise ValueError("PR revision changed; restart review")
        diff = self._req_text("GET", f"/repos/{owner}/{repo}/pulls/{number}.diff")
        after = self.get_pr(owner, repo, number)
        if (after["head"]["sha"], after["base"]["sha"]) != (head_sha, base_sha):
            raise ValueError("PR revision changed during diff read; restart review")
        digest = hashlib.sha256(diff.encode()).hexdigest()
        if diff_sha256 and digest != diff_sha256:
            raise ValueError("PR diff changed; restart review")
        if offset > len(diff):
            raise ValueError("diff page offset is out of range")
        def page(end):
            result = {"number": number, "head_sha": head_sha, "base_sha": base_sha,
                      "diff_sha256": digest, "offset": offset, "next_offset": end if end < len(diff) else None,
                      "total_chars": len(diff), "diff": diff[offset:end], "truncated": False,
                      "complete": end == len(diff), "has_more": end < len(diff)}
            return result
        lower, upper = offset, min(offset + max_chars, len(diff))
        while lower < upper:
            middle = (lower + upper + 1) // 2
            if len(json.dumps(page(middle))) <= 7000:
                lower = middle
            else:
                upper = middle - 1
        if lower == offset and offset < len(diff):
            raise ValueError("diff page cannot fit transport budget")
        return page(lower)

    def get_pr_reviews(self, owner: str, repo: str, number: int) -> List[Dict[str, Any]]:
        rows = self._req("GET", f"/repos/{owner}/{repo}/pulls/{number}/reviews")
        return [{"id": rv.get("id"),
                 "user": rv.get("user", {}).get("login"),
                 "state": rv.get("state"), "body": rv.get("body"),
                 "commit_id": rv.get("commit_id"),
                 "submitted_at": rv.get("submitted_at")} for rv in rows]

    def get_pr_status_checks(self, owner: str, repo: str, number: int) -> Dict[str, Any]:
        # Resolve the PR head SHA, then read the combined commit status.
        # Gitea CombinedStatus: {state, sha, total_count, statuses[]}; each
        # CommitStatus uses `status` (not `state`) for its own value —
        # handle both defensively.
        p = self._req("GET", f"/repos/{owner}/{repo}/pulls/{number}")
        sha = (p.get("head", {}) or {}).get("sha")
        if not sha:
            return {"number": number, "error": "could not resolve PR head SHA"}
        st = self._req("GET", f"/repos/{owner}/{repo}/commits/{sha}/status")
        statuses = [{"context": s.get("context"),
                     "state": s.get("status") or s.get("state"),
                     "target_url": s.get("target_url"),
                     "description": s.get("description"),
                     "created_at": s.get("created_at")}
                    for s in st.get("statuses", [])]
        return {"number": number, "sha": sha,
                "state": st.get("state"),
                "total_count": st.get("total_count", len(statuses)),
                "statuses": statuses}

    def list_labels(self, owner: str, repo: str) -> List[Dict[str, Any]]:
        rows = self._req("GET", f"/repos/{owner}/{repo}/labels",
                         params={"limit": 50})
        return [{"id": l.get("id"), "name": l.get("name"),
                 "color": l.get("color"),
                 "description": l.get("description")} for l in rows]

    def list_issues(self, owner: str, repo: str, state: str, labels: str,
                    include_body: bool = False) -> List[Dict[str, Any]]:
        # Gitea's /issues endpoint returns both issues AND PRs; filter PRs out
        # client-side via the `pull_request` field (present only on PRs).
        params = {"state": state, "type": "issues", "limit": 50}
        if labels:
            params["labels"] = labels
        rows = self._req("GET", f"/repos/{owner}/{repo}/issues", params=params)
        out = []
        for it in rows:
            if it.get("pull_request"):  # belt-and-suspenders
                continue
            row = {"number": it.get("number"), "title": it.get("title"),
                   "state": it.get("state"),
                   "user": it.get("user", {}).get("login"),
                   "labels": [l.get("name") for l in it.get("labels", [])],
                   "url": it.get("html_url"),
                   "created_at": it.get("created_at")}
            if include_body:
                row["body"] = it.get("body")
            out.append(row)
        return out

    def get_issue(self, owner: str, repo: str, number: int,
                  offset: int = 0, max_chars: int = 6000,
                  expected_updated_at: str = "",
                  expected_body_sha256: str = "") -> Dict[str, Any]:
        if offset < 0 or max_chars < 1 or max_chars > 6000:
            raise ValueError("offset must be >= 0 and max_chars must be 1..6000")
        it = self._req("GET", f"/repos/{owner}/{repo}/issues/{number}")
        if it.get("pull_request"):
            raise Exception(f"#{number} is a pull request, not an issue. "
                            f"Use list_prs / PR tools instead.")
        body = it.get("body") or ""
        updated_at = it.get("updated_at") or ""
        body_sha256 = hashlib.sha256(body.encode("utf-8")).hexdigest()
        if expected_updated_at and updated_at != expected_updated_at:
            raise ValueError("issue changed while body pages were being read")
        if expected_body_sha256 and body_sha256 != expected_body_sha256:
            raise ValueError("issue body changed while pages were being read")
        if offset > len(body):
            raise ValueError("offset exceeds issue body length")
        end = min(offset + max_chars, len(body))
        complete = end == len(body)
        return {"number": it.get("number"), "title": it.get("title"),
                "state": it.get("state"), "body": body[offset:end],
                "body_offset": offset, "body_total_chars": len(body),
                "body_sha256": body_sha256,
                "next_offset": None if complete else end,
                "has_more": not complete, "complete": complete,
                "user": it.get("user", {}).get("login"),
                "labels": [l.get("name") for l in it.get("labels", [])],
                "milestone": (it.get("milestone") or {}).get("title"),
                "assignees": [a.get("login") for a in (it.get("assignees") or [])],
                "url": it.get("html_url"),
                "created_at": it.get("created_at"),
                "updated_at": updated_at}

    def get_issue_comments(self, owner: str, repo: str, number: int) -> List[Dict[str, Any]]:
        rows = self._req("GET", f"/repos/{owner}/{repo}/issues/{number}/comments")
        return [{"id": c.get("id"),
                 "user": c.get("user", {}).get("login"),
                 "body": c.get("body"),
                 "created_at": c.get("created_at"),
                 "updated_at": c.get("updated_at")} for c in rows]

    @staticmethod
    def _run_row(r: Dict[str, Any]) -> Dict[str, Any]:
        # `path` is "<workflow>.yml@<ref>", never a bare filename -- splitting it
        # is the only way to filter or display the workflow name.
        path = r.get("path") or ""
        workflow, _, ref = path.partition("@")
        return {"id": r.get("id"), "run_number": r.get("run_number"),
                "workflow": workflow or None, "ref": ref or None,
                "event": r.get("event"), "status": r.get("status"),
                # null while status is in_progress -- NOT a failure.
                "conclusion": r.get("conclusion"),
                "head_branch": r.get("head_branch"), "head_sha": r.get("head_sha"),
                "actor": (r.get("actor") or {}).get("login"),
                "run_attempt": r.get("run_attempt"),
                "started_at": r.get("started_at"),
                "completed_at": r.get("completed_at"),
                # `url` is the collection endpoint, not this run -- use html_url,
                # which keys on the internal id, not run_number.
                "url": r.get("html_url")}

    def list_action_runs(self, owner: str, repo: str, workflow: str = "",
                         branch: str = "", event: str = "", status: str = "",
                         limit: int = 20, max_pages: int = 20) -> Dict[str, Any]:
        # Gitea caps page size at 50 no matter what `limit` asks for (asking 100
        # returns 50), so anything above that MUST be paged or it silently
        # under-reports.
        path = (f"/repos/{owner}/{repo}/actions/workflows/{workflow}/runs"
                if workflow else f"/repos/{owner}/{repo}/actions/runs")
        base: Dict[str, Any] = {"limit": 50}
        for k, v in (("branch", branch), ("event", event), ("status", status)):
            if v:
                base[k] = v  # all three are honoured server-side
        runs: List[Dict[str, Any]] = []
        total: Optional[int] = None
        for page in range(1, max_pages + 1):
            d = self._req("GET", path, params={**base, "page": page})
            batch = d.get("workflow_runs") or []
            if total is None:
                total = d.get("total_count")
            runs.extend(batch)
            # A short page is the last page; stop there rather than trusting
            # total_count, which is not always scoped to the active filters.
            if not batch or len(batch) < 50 or len(runs) >= limit:
                break
        rows = [self._run_row(r) for r in runs[:limit]]
        return {"runs": rows, "returned": len(rows),
                "total_count": total,
                "more_available": len(runs) > len(rows) or (
                    total is not None and total > len(rows))}

    def get_run_jobs(self, owner: str, repo: str, run_id: int) -> Dict[str, Any]:
        d = self._req("GET", f"/repos/{owner}/{repo}/actions/runs/{run_id}/jobs")
        jobs = []
        for j in d.get("jobs") or []:
            steps = [{"number": s.get("number"), "name": s.get("name"),
                      "status": s.get("status"), "conclusion": s.get("conclusion")}
                     for s in (j.get("steps") or [])]
            jobs.append({"id": j.get("id"), "name": j.get("name"),
                         "status": j.get("status"),
                         "conclusion": j.get("conclusion"),
                         "run_id": j.get("run_id"),
                         "runner_name": j.get("runner_name"),
                         "started_at": j.get("started_at"),
                         "completed_at": j.get("completed_at"),
                         "url": j.get("html_url"),
                         "steps": steps,
                         # Usually answers "which step failed" without paying
                         # for the log fetch at all.
                         "failed_steps": [s["name"] for s in steps
                                          if s["conclusion"] == "failure"]})
        return {"run_id": run_id, "jobs": jobs,
                "total_count": d.get("total_count", len(jobs))}

    def get_job_logs(self, owner: str, repo: str, job_id: int,
                     max_chars: int, raw: bool = False) -> Dict[str, Any]:
        # ONLY the flat form works; /actions/runs/{run}/jobs/{job}/logs is a 404.
        text = self._req_text("GET", f"/repos/{owner}/{repo}/actions/jobs/{job_id}/logs")
        raw_chars = len(text)
        if not raw:
            # Every line is prefixed with an RFC3339 timestamp;
            # ANSI codes are usually already stripped server-side but not always,
            # and removing absent codes is a no-op.
            text = _ANSI_RE.sub("", text)
            text = _LOG_TS_RE.sub("", text)
        total = len(text)
        truncated = total > max_chars
        # Truncate from the FRONT: a failing job's error is at the end, so
        # head-truncation (what get_pr_diff does) would discard the answer.
        body = text[-max_chars:] if truncated else text
        return {"job_id": job_id, "logs": body, "truncated": truncated,
                "total_chars": total, "raw_chars": raw_chars,
                "returned": "tail" if truncated else "full",
                "lines": body.count("\n") + (1 if body else 0),
                "timestamps_stripped": not raw}

    # --- Branches, commits, compare, registry digests -------------

    def list_branches(self, owner: str, repo: str, prefix: str = "",
                      limit: int = 100, max_pages: int = 40) -> Dict[str, Any]:
        """Branches whose name starts with `prefix`, newest commit first."""
        check_prefix(prefix)
        rows: List[Dict[str, Any]] = []
        scanned = 0
        complete = False
        for page in range(1, max_pages + 1):
            batch = self._req("GET", f"/repos/{owner}/{repo}/branches",
                              params={"page": page, "limit": 50}) or []
            scanned += len(batch)
            for b in batch:
                name = b.get("name") or ""
                if not name.startswith(prefix):
                    continue
                commit = b.get("commit") or {}
                rows.append({"name": name, "sha": commit.get("id"),
                             "committed_at": commit.get("timestamp"),
                             "message": (commit.get("message") or "").split("\n", 1)[0][:200],
                             "protected": bool(b.get("protected"))})
            if len(batch) < 50:
                complete = True
                break
        rows.sort(key=lambda r: r.get("committed_at") or "", reverse=True)
        return {"prefix": prefix, "branches": rows[:limit], "returned": min(len(rows), limit),
                "matched": len(rows), "scanned": scanned, "complete": complete}

    def compare_refs(self, owner: str, repo: str, base: str, head: str,
                     max_files: int = 300) -> Dict[str, Any]:
        """Commits and changed files in base...head (what a PR from head into base adds)."""
        check_ref(base, "base")
        check_ref(head, "head")
        d = self.compare(owner, repo, base, head)
        commits = d.get("commits") or []
        files: Dict[str, str] = {}
        additions = deletions = 0
        rows = []
        for c in commits:
            info = c.get("commit") or {}
            author = info.get("author") or {}
            rows.append({"sha": c.get("sha"),
                         "message": (info.get("message") or "").split("\n", 1)[0][:200],
                         "author": author.get("name"), "date": author.get("date")})
            stats = c.get("stats") or {}
            additions += int(stats.get("additions") or 0)
            deletions += int(stats.get("deletions") or 0)
            for f in c.get("files") or []:
                if isinstance(f, dict) and f.get("filename"):
                    # The last commit to touch a file decides its status.
                    files[f["filename"]] = f.get("status") or ""
        names = sorted(files)
        declared = d.get("total_commits")
        return {"base": base, "head": head,
                "total_commits": declared if isinstance(declared, int) else len(commits),
                "commits_complete": not isinstance(declared, int) or declared == len(commits),
                "commits": rows,
                "files": [{"filename": n, "status": files[n]} for n in names[:max_files]],
                "changed_files": len(names), "files_truncated": len(names) > max_files,
                # Summed per commit, so a line re-touched by a later commit counts twice.
                "additions_summed": additions, "deletions_summed": deletions}

    def get_commit(self, owner: str, repo: str, ref: str, max_files: int = 300) -> Dict[str, Any]:
        check_commit_ref(ref)
        c = self._req("GET", f"/repos/{owner}/{repo}/git/commits/{quote(ref, safe='')}",
                      params={"stat": "true", "files": "true", "verification": "false"})
        info = c.get("commit") or {}
        author = info.get("author") or {}
        committer = info.get("committer") or {}
        files = [{"filename": f.get("filename"), "status": f.get("status")}
                 for f in (c.get("files") or []) if isinstance(f, dict)]
        stats = c.get("stats") or {}
        return {"sha": c.get("sha"), "url": c.get("html_url"),
                "message": info.get("message"),
                "author": author.get("name"), "authored_at": author.get("date"),
                "committer": committer.get("name"), "committed_at": committer.get("date"),
                "parents": [p.get("sha") for p in (c.get("parents") or [])],
                "stats": {"additions": stats.get("additions"),
                          "deletions": stats.get("deletions"), "total": stats.get("total")},
                "files": files[:max_files], "changed_files": len(files),
                "files_truncated": len(files) > max_files}

    def package_digest(self, owner: str, package: str, tag: str) -> Dict[str, Any]:
        """Resolve a container tag in this Gitea's registry to its manifest digest.

        Reads only: one manifest GET, plus the registry's token exchange. Needs a token
        with read:package and an account whose team has Packages read.
        """
        check_package(package)
        check_tag(tag)
        url = f"{self.registry}/v2/{owner}/{package}/manifests/{tag}"
        headers = {"Accept": MANIFEST_ACCEPT}
        r = requests.get(url, headers=headers, timeout=self.timeout)
        if r.status_code == 401:
            challenge = r.headers.get("WWW-Authenticate", "")
            realm = re.search(r'realm="([^"]+)"', challenge)
            service = re.search(r'service="([^"]+)"', challenge)
            if not realm:
                raise ValueError("registry answered 401 without a token realm")
            # The token goes only to this Gitea's own realm, never to a host it names.
            if not realm.group(1).startswith(self.registry + "/"):
                raise ValueError("registry token realm is not on %s" % self.registry)
            params = {"scope": f"repository:{owner}/{package}:pull"}
            if service:
                params["service"] = service.group(1)
            t = requests.get(realm.group(1), params=params, timeout=self.timeout,
                             auth=(self.username, self._token))
            if t.status_code in (401, 403):
                raise PermissionError(
                    "registry token refused (%d): the token needs read:package and the "
                    "account's team Packages read" % t.status_code)
            if not t.ok:
                raise ValueError("registry token endpoint -> %d" % t.status_code)
            payload = t.json() or {}
            bearer = payload.get("token") or payload.get("access_token")
            if not bearer:
                raise ValueError("registry token endpoint returned no token")
            r = requests.get(url, headers=dict(headers, Authorization=f"Bearer {bearer}"),
                             timeout=self.timeout)
        if r.status_code in (401, 403):
            raise PermissionError(
                "registry refused the manifest read (%d): the token needs read:package and "
                "the account's team Packages read" % r.status_code)
        if r.status_code == 404:
            return {"found": False, "owner": owner, "package": package, "tag": tag}
        if not r.ok:
            raise ValueError("registry manifest GET -> %d" % r.status_code)
        computed = "sha256:" + hashlib.sha256(r.content).hexdigest()
        header = r.headers.get("Docker-Content-Digest", "")
        if header and header != computed:
            raise ValueError("Docker-Content-Digest %s does not match the manifest body %s"
                             % (header, computed))
        try:
            body = r.json()
        except ValueError:
            body = {}
        return {"found": True, "owner": owner, "package": package, "tag": tag,
                "reference": f"{self.registry.split('://', 1)[-1]}/{owner}/{package}:{tag}",
                "digest": computed,
                "media_type": r.headers.get("Content-Type", "").split(";")[0],
                "platforms": platform_entries(body)}
