"""Trivy Operator CRD client (aquasecurity.github.io/v1alpha1)."""
import logging
from datetime import datetime
from heapq import nsmallest
from collections import Counter
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple
from kubernetes import client, config

import cve_compare

logger = logging.getLogger(__name__)
GROUP = "aquasecurity.github.io"
VERSION = "v1alpha1"

class TrivyClient:
    def __init__(self):
        try: config.load_incluster_config()
        except config.ConfigException: config.load_kube_config()
        self.co = client.CustomObjectsApi()
        self.apps = client.AppsV1Api()
        self.batch = client.BatchV1Api()

    # --- Inactive workloads -------------------------------------------------
    # The Trivy Operator keeps a report for every ReplicaSet a Deployment has
    # ever had, including old ones scaled to 0, and for Jobs that finished long
    # ago. Those images run nowhere, but counting them reports old CVEs as live:
    # in the cluster this was written for, 50 of 246 CRITICAL findings came
    # from scaled-to-0 ReplicaSets. Tools exclude them
    # by default and say how many they excluded.
    #
    # Fails safe: if ReplicaSets or Jobs cannot be listed (RBAC, API error),
    # nothing is excluded and the result reports inactive_filter="unavailable".

    def _paged(self, list_all, list_ns, namespace: Optional[str]):
        continuation = None
        while True:
            kwargs = {"limit": 100, "_request_timeout": (5, 30)}
            if continuation:
                kwargs["_continue"] = continuation
            resp = list_ns(namespace, **kwargs) if namespace else list_all(**kwargs)
            yield from resp.items or []
            next_token = getattr(resp.metadata, "_continue", None)
            if not next_token:
                return
            if next_token == continuation:
                raise RuntimeError("workload list repeated its continuation token")
            continuation = next_token

    def _inactive_workloads(self, namespace: Optional[str]) -> Optional[Set[Tuple[str, str, str]]]:
        """(namespace, kind, name) of ReplicaSets scaled to 0 and finished Jobs.

        Returns None when the lookup is unavailable, so callers drop nothing.
        """
        inactive: Set[Tuple[str, str, str]] = set()
        try:
            for rs in self._paged(self.apps.list_replica_set_for_all_namespaces,
                                  self.apps.list_namespaced_replica_set, namespace):
                if (rs.spec.replicas if rs.spec.replicas is not None else 1) == 0:
                    inactive.add((rs.metadata.namespace, "ReplicaSet", rs.metadata.name))
            for job in self._paged(self.batch.list_job_for_all_namespaces,
                                   self.batch.list_namespaced_job, namespace):
                status = job.status
                finished = any(c.type in ("Complete", "Failed") and c.status == "True"
                               for c in (status.conditions or []))
                if finished and not (status.active or 0):
                    inactive.add((job.metadata.namespace, "Job", job.metadata.name))
        except Exception as e:  # noqa: BLE001 - fail safe, never fail the tool
            logger.warning("inactive-workload lookup unavailable: %s", e)
            return None
        return inactive

    @staticmethod
    def _target(rep: Dict[str, Any]) -> Tuple[str, str, str]:
        m = rep.get("metadata", {})
        labels = m.get("labels", {})
        return (m.get("namespace") or "",
                labels.get("trivy-operator.resource.kind") or "",
                labels.get("trivy-operator.resource.name") or "")

    def _reports(self, plural: str, namespace: Optional[str], include_inactive: bool,
                 stats: Optional[Dict[str, Any]] = None) -> Iterator[Dict[str, Any]]:
        """Reports for workloads that can still run, unless include_inactive."""
        inactive = None if include_inactive else self._inactive_workloads(namespace)
        if stats is not None:
            stats["inactive_filter"] = ("disabled" if include_inactive
                                        else "unavailable" if inactive is None else "applied")
            stats["excluded_inactive_reports"] = 0
        for rep in self._list(plural, namespace):
            if inactive and self._target(rep) in inactive:
                if stats is not None:
                    stats["excluded_inactive_reports"] += 1
                continue
            yield rep

    def _list(self, plural: str, namespace: Optional[str] = None) -> Iterator[Dict[str, Any]]:
        continuation = None
        while True:
            kwargs = {"limit": 25, "_request_timeout": (5, 30)}
            if continuation:
                kwargs["_continue"] = continuation
            if namespace:
                response = self.co.list_namespaced_custom_object(
                    GROUP, VERSION, namespace, plural, **kwargs)
            else:
                response = self.co.list_cluster_custom_object(
                    GROUP, VERSION, plural, **kwargs)
            yield from response.get("items", [])
            next_token = response.get("metadata", {}).get("continue")
            # Do not retain a decoded page while fetching/decoding its successor.
            del response
            if not next_token:
                return
            if next_token == continuation:
                raise RuntimeError("Trivy report list repeated its continuation token")
            continuation = next_token

    def list_vulnerabilities(self, severity: Optional[str], namespace: Optional[str],
                              limit: int, offset: int = 0,
                              include_inactive: bool = False) -> Dict[str, Any]:
        offset = max(0, offset)
        by_ns: Counter = Counter()
        total = 0
        stats: Dict[str, Any] = {}

        def matching_findings():
            nonlocal total
            for rep in self._reports("vulnerabilityreports", namespace,
                                     include_inactive, stats):
                m = rep.get("metadata", {})
                rep_ns = m.get("namespace")
                workload = m.get("labels", {}).get("trivy-operator.resource.name", m.get("name"))
                workload_kind = m.get("labels", {}).get("trivy-operator.resource.kind")
                order = (rep_ns or "", m.get("name") or "")
                for v in rep.get("report", {}).get("vulnerabilities", []):
                    if severity and v.get("severity") != severity:
                        continue
                    total += 1
                    by_ns[rep_ns] += 1
                    yield order, {"namespace": rep_ns,
                                 "workload": workload,
                                 "workload_kind": workload_kind,
                                 "vuln_id": v.get("vulnerabilityID"),
                                 "severity": v.get("severity"),
                                 "package": v.get("resource"),
                                 "installed_version": v.get("installedVersion"),
                                 "fixed_version": v.get("fixedVersion"),
                                 "title": v.get("title"),
                                 "score": (v.get("score") or {})
                                 if isinstance(v.get("score"), dict) else v.get("score")}

        # Preserve report-name ordering without sorting/retaining every raw CRD.
        matches = matching_findings()
        ordered = (nsmallest(offset + limit, matches, key=lambda item: item[0])
                   if limit > 0 else sorted(matches, key=lambda item: item[0]))
        page = [finding for _, finding in ordered[offset:]]
        return {"total_matching": total,
                "returned": len(page),
                "offset": offset,
                "limit": limit,
                # True when matches exist beyond this page. Callers must not treat a
                # truncated page as full cluster coverage.
                "truncated": offset + len(page) < total,
                "by_namespace": dict(by_ns.most_common()),
                **stats,
                "findings": page}

    def vulnerability_summary(self, severity: Optional[str], namespace: Optional[str],
                              include_inactive: bool = False) -> Dict[str, Any]:
        """Counts only — full cluster coverage without paging or large context."""
        by_ns: Counter = Counter()
        by_workload: Counter = Counter()
        unique = set()
        total = fixable = 0
        stats: Dict[str, Any] = {}
        for rep in self._reports("vulnerabilityreports", namespace, include_inactive, stats):
            m = rep.get("metadata", {})
            rep_ns = m.get("namespace")
            workload = m.get("labels", {}).get("trivy-operator.resource.name", m.get("name"))
            for v in rep.get("report", {}).get("vulnerabilities", []):
                if severity and v.get("severity") != severity:
                    continue
                total += 1
                unique.add(v.get("vulnerabilityID"))
                by_ns[rep_ns] += 1
                by_workload[f"{rep_ns}/{workload}"] += 1
                if v.get("fixedVersion"):
                    fixable += 1
        return {"severity": severity or "ALL",
                "namespace": namespace or "ALL",
                "total_findings": total,
                "unique_cves": len(unique),
                "fixable_findings": fixable,
                "by_namespace": dict(by_ns.most_common()),
                **stats,
                "top_workloads": [{"workload": w, "count": c}
                                  for w, c in by_workload.most_common(20)]}

    def get_workload_vulns(self, namespace: str, workload: str) -> Dict[str, Any]:
        reports = self._list("vulnerabilityreports", namespace)
        for rep in reports:
            m = rep.get("metadata", {})
            if (m.get("labels", {}).get("trivy-operator.resource.name") == workload
                    or m.get("name") == workload):
                inactive = self._inactive_workloads(namespace)
                body = rep.get("report", {})
                # First, so the agents' result cap cannot cut them off.
                return {"report_updated_at": body.get("updateTimestamp"),
                        "image": body.get("artifact"),
                        "metadata": m,
                        # True = this workload runs nowhere (scaled-to-0 ReplicaSet
                        # or finished Job); None = could not be determined.
                        "inactive": (None if inactive is None
                                     else self._target(rep) in inactive),
                        "summary": rep.get("report", {}).get("summary", {}),
                        "vulnerabilities": rep.get("report", {}).get("vulnerabilities", [])}
        return {"error": f"no report found for {namespace}/{workload}"}

    # --- Image comparison ---------------------------------------------
    # Reads the operator's existing reports only; nothing is scanned here. An image
    # has a report while some ReplicaSet or Job references it, including old
    # ReplicaSets scaled to 0, so inactive reports are searched too: the old side
    # of an upgrade usually lives only in one. Reports expire after 168h.

    @staticmethod
    def _report_image(rep: Dict[str, Any]) -> Tuple[str, str, str]:
        body = rep.get("report", {})
        art = body.get("artifact") or {}
        server = (body.get("registry") or {}).get("server") or ""
        repo = art.get("repository") or ""
        return (cve_compare.normalize_repo(f"{server}/{repo}" if server else repo),
                art.get("tag") or "", art.get("digest") or "")

    @staticmethod
    def _ref_matches(want: Tuple[str, str, str], have: Tuple[str, str, str]) -> bool:
        repo, tag, digest = want
        if repo != have[0]:
            return False
        if digest:
            return digest == have[2]
        # The operator sometimes records `name:tag` as the tag (library/postgres).
        return tag in (have[1], have[1].rpartition(":")[2])

    def compare_images(self, old_ref: str, new_ref: str, namespace: Optional[str] = None,
                       limit: int = 50) -> Dict[str, Any]:
        """HIGH/CRITICAL findings fixed, introduced and unchanged from old_ref to new_ref."""
        wants = {}
        for side, ref in (("old", old_ref), ("new", new_ref)):
            repo, tag, digest = cve_compare.split_ref(ref or "")
            if not repo or not (tag or digest):
                return {"error": f"{side}_ref needs a repository and a tag or digest: {ref!r}"}
            wants[side] = (cve_compare.normalize_repo(repo), tag, digest)
        found: Dict[str, Dict[str, Any]] = {
            side: {"ref": ref, "matched_reports": 0, "digests": set(), "newest": None}
            for side, ref in (("old", old_ref), ("new", new_ref))}
        for rep in self._list("vulnerabilityreports", namespace):
            image = self._report_image(rep)
            for side, want in wants.items():
                if not self._ref_matches(want, image):
                    continue
                f = found[side]
                f["matched_reports"] += 1
                f["digests"].add(image[2])
                updated = rep.get("report", {}).get("updateTimestamp") or ""
                if f["newest"] is None or updated > f["newest"][0]:
                    m = rep.get("metadata", {})
                    vulns: cve_compare.Findings = {}
                    for v in rep.get("report", {}).get("vulnerabilities", []):
                        if v.get("severity") in cve_compare.SEVERITIES:
                            vulns[(v.get("vulnerabilityID") or "?",
                                   v.get("resource") or "?")] = v.get("severity")
                    f["newest"] = (updated, image, f"{m.get('namespace')}/{m.get('name')}", vulns)

        sides: Dict[str, Dict[str, Any]] = {}
        errors = []
        for side, f in found.items():
            out: Dict[str, Any] = {"ref": f["ref"], "matched_reports": f["matched_reports"]}
            if f["newest"] is None:
                errors.append(f"no VulnerabilityReport for {side}_ref; the image runs nowhere "
                              "the operator scanned in the last 168h. This tool does not scan.")
            elif len(f["digests"]) > 1:
                errors.append(f"{side}_ref matches {len(f['digests'])} digests "
                              f"({', '.join(sorted(d[:19] for d in f['digests']))}); "
                              "give the ref with @sha256:...")
            else:
                updated, (repo, tag, digest), report, vulns = f["newest"]
                out.update({"scanned_image": f"{repo}:{tag}@{digest}" if tag else f"{repo}@{digest}",
                            "report": report, "report_updated_at": updated,
                            "counts": cve_compare.counts(vulns)})
            sides[side] = out
        if errors:
            return {"error": " ".join(errors), **sides}

        old, new = found["old"]["newest"][3], found["new"]["newest"][3]
        diff = cve_compare.compare(old, new)
        severity = {**old, **new}
        result: Dict[str, Any] = {"severity": ",".join(cve_compare.SEVERITIES), **sides,
                                  "fixed_count": len(diff["fixed"]),
                                  "introduced_count": len(diff["introduced"]),
                                  "unchanged_count": len(diff["unchanged"])}
        truncated = False
        for key in ("fixed", "introduced", "unchanged"):
            result[key], cut = cve_compare.describe(diff[key], severity, limit)
            truncated = truncated or cut
        result["truncated"] = truncated
        skew = self._days_between(sides["old"]["report_updated_at"],
                                  sides["new"]["report_updated_at"])
        if skew is not None and skew >= 1:
            result["warning"] = (f"the two reports were scanned {skew:.1f} days apart: a CVE "
                                 "published in between counts as introduced, and one withdrawn "
                                 "as fixed, though the image did not change it.")
        return result

    @staticmethod
    def _days_between(a: str, b: str) -> Optional[float]:
        try:
            ta, tb = (datetime.fromisoformat(x.replace("Z", "+00:00")) for x in (a, b))
        except (TypeError, ValueError):
            return None
        return abs((ta - tb).total_seconds()) / 86400

    def list_config_audits(self, severity: Optional[str], namespace: Optional[str],
                           include_inactive: bool = False) -> List[Dict[str, Any]]:
        reports = self._reports("configauditreports", namespace, include_inactive)
        findings = []
        for rep in reports:
            m = rep.get("metadata", {})
            for c in rep.get("report", {}).get("checks", []):
                if severity and c.get("severity") != severity:
                    continue
                if c.get("success"):
                    continue
                findings.append({"namespace": m.get("namespace"),
                                 "resource": m.get("name"),
                                 "check_id": c.get("checkID"),
                                 "title": c.get("title"),
                                 "severity": c.get("severity"),
                                 "category": c.get("category"),
                                 "messages": c.get("messages", [])})
        return findings

    def list_exposed_secrets(self, namespace: Optional[str],
                             include_inactive: bool = False) -> List[Dict[str, Any]]:
        reports = self._reports("exposedsecretreports", namespace, include_inactive)
        out = []
        for rep in reports:
            m = rep.get("metadata", {})
            for s in rep.get("report", {}).get("secrets", []):
                out.append({"namespace": m.get("namespace"),
                            "resource": m.get("name"),
                            # get_workload_health takes these, not the report name.
                            "workload": m.get("labels", {}).get("trivy-operator.resource.name"),
                            "workload_kind": m.get("labels", {}).get(
                                "trivy-operator.resource.kind"),
                            "report_updated_at": rep.get("report", {}).get("updateTimestamp"),
                            "rule_id": s.get("ruleID"),
                            "category": s.get("category"),
                            "severity": s.get("severity"),
                            "title": s.get("title"),
                            "target": s.get("target"),
                            "match": (s.get("match") or "")[:60]})
        return out

    def _list_checks(self, plural: str, severity: Optional[str],
                     namespace: Optional[str]) -> List[Dict[str, Any]]:
        """Shared shape for rbac/infra assessment reports (report.checks[])."""
        findings = []
        for rep in self._list(plural, namespace):
            m = rep.get("metadata", {})
            for c in rep.get("report", {}).get("checks", []):
                if c.get("success"):
                    continue
                if severity and c.get("severity") != severity:
                    continue
                findings.append({"namespace": m.get("namespace"),
                                 "resource": m.get("name"),
                                 "resource_kind": m.get("labels", {}).get(
                                     "trivy-operator.resource.kind"),
                                 "check_id": c.get("checkID"),
                                 "title": c.get("title"),
                                 "severity": c.get("severity"),
                                 "category": c.get("category"),
                                 "messages": c.get("messages", [])})
        return findings

    def list_rbac_assessments(self, severity: Optional[str],
                              namespace: Optional[str]) -> List[Dict[str, Any]]:
        return self._list_checks("rbacassessmentreports", severity, namespace)

    def list_infra_assessments(self, severity: Optional[str],
                               namespace: Optional[str]) -> List[Dict[str, Any]]:
        return self._list_checks("infraassessmentreports", severity, namespace)

    def list_compliance_reports(self) -> List[Dict[str, Any]]:
        out = []
        for rep in self._list("clustercompliancereports", None):
            m = rep.get("metadata", {})
            status = rep.get("status", {})
            summary = status.get("summary", {})
            controls = []
            for c in status.get("summaryReport", {}).get("controlCheck", []):
                if c.get("totalFail"):
                    controls.append({"id": c.get("id"), "name": c.get("name"),
                                     "severity": c.get("severity"),
                                     "total_fail": c.get("totalFail")})
            out.append({"name": m.get("name"),
                        "pass_count": summary.get("passCount"),
                        "fail_count": summary.get("failCount"),
                        "failing_controls": controls})
        return out
