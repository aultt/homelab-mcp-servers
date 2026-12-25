"""Input checks for the branch, compare, commit and registry tools.

Every value here ends up in a URL path, so each is matched against a narrow pattern
before any request is built.
"""
import re

# Git ref names, deliberately narrower than Git allows: letters, digits, '.', '_', '-', '/'. No '..',
# no leading '-' or '/', no trailing '/' or '.lock', no '@{' (rejected by the charset).
_REF = re.compile(r"^(?!-)(?!/)[A-Za-z0-9._/-]{1,200}$")
_SHA = re.compile(r"^[0-9a-f]{7,64}$")
# OCI repository path components (lower-case) and tags (distribution spec).
_PACKAGE = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$")
_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")

MANIFEST_ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


def check_ref(value, what="ref"):
    if (not isinstance(value, str) or not _REF.match(value) or ".." in value
            or value.endswith("/") or value.endswith(".lock") or "//" in value):
        raise ValueError(f"{what} is not a plain branch, tag or commit name: {value!r}")
    return value


def check_prefix(value):
    """A list_branches prefix: empty, or a ref name that may end in '/' or '-'."""
    if value == "":
        return value
    trimmed = value.rstrip("/-")
    if not trimmed or len(value) - len(trimmed) > 1:
        raise ValueError(f"prefix is not a branch-name prefix: {value!r}")
    check_ref(trimmed, "prefix")
    return value


def check_commit_ref(value):
    if isinstance(value, str) and _SHA.match(value):
        return value
    return check_ref(value, "commit")


def check_package(value):
    if not isinstance(value, str) or len(value) > 200 or not _PACKAGE.match(value):
        raise ValueError(f"package is not an OCI repository name: {value!r}")
    return value


def check_tag(value):
    if not isinstance(value, str) or not _TAG.match(value):
        raise ValueError(f"tag is not an OCI tag: {value!r}")
    return value


def platform_entries(manifest):
    """Per-platform child digests of an image index, or [] for a single manifest."""
    rows = []
    for m in (manifest or {}).get("manifests") or []:
        if not isinstance(m, dict):
            continue
        platform = m.get("platform") or {}
        rows.append({"digest": m.get("digest"), "media_type": m.get("mediaType"),
                     "os": platform.get("os"), "architecture": platform.get("architecture"),
                     "variant": platform.get("variant")})
    return rows
