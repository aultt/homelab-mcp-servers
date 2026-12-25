"""HIGH/CRITICAL before-and-after comparison of two images' vulnerability findings.

Used by the `compare_images` tool. Standard library only, so a script can reuse it
outside the image.

A finding is keyed by (vulnerability ID, package). One CVE in two packages is two
findings, and a CVE that moves from one package to another is one fixed and one
introduced.
"""
from typing import Dict, List, Optional, Tuple

SEVERITIES = ("CRITICAL", "HIGH")

Findings = Dict[Tuple[str, str], str]  # (cve, package) -> severity


def image_repo(ref: str) -> str:
    """`quay.io/x/y:v1@sha256:...` -> `quay.io/x/y` (a registry port is not a tag)."""
    ref = ref.split("@", 1)[0]
    head, _, last = ref.rpartition("/")
    return (head + "/" if head else "") + last.split(":", 1)[0]


def split_ref(ref: str) -> Tuple[str, str, str]:
    """(repository, tag, digest); tag and digest are "" when the ref has none."""
    ref = ref.strip()
    base, _, digest = ref.partition("@")
    last = base.rpartition("/")[2]
    tag = last.split(":", 1)[1] if ":" in last else ""
    return image_repo(ref), tag, digest


def normalize_repo(repo: str) -> str:
    """Docker Hub spellings to one form: `nginx`, `docker.io/library/nginx` and
    `index.docker.io/library/nginx` are all `docker.io/library/nginx`."""
    repo = repo.strip().lower()
    first, sep, rest = repo.partition("/")
    if not sep or not ("." in first or ":" in first or first == "localhost"):
        first, rest = "docker.io", repo
    if first in ("index.docker.io", "registry-1.docker.io"):
        first = "docker.io"
    if first == "docker.io" and "/" not in rest:
        rest = "library/" + rest
    return f"{first}/{rest}"


def counts(found: Findings) -> Dict[str, int]:
    return {sev: sum(1 for s in found.values() if s == sev) for sev in SEVERITIES}


def compare(old: Optional[Findings], new: Findings) -> Dict[str, list]:
    """Sorted (cve, package) keys fixed, introduced and unchanged from old to new.

    `old=None` means there is no old image (a new one): nothing is fixed or
    unchanged and every finding is introduced.
    """
    old = old or {}
    return {"fixed": sorted(set(old) - set(new)),
            "introduced": sorted(set(new) - set(old)),
            "unchanged": sorted(set(old) & set(new))}


def describe(keys: List[Tuple[str, str]], severity: Findings,
             limit: int) -> Tuple[List[Dict[str, str]], bool]:
    """The first `limit` keys as {id, package, severity}, and whether any were cut."""
    out = [{"id": cve, "package": pkg, "severity": severity.get((cve, pkg), "?")}
           for cve, pkg in keys[:max(0, limit)]]
    return out, len(keys) > len(out)
