"""Kubernetes API client wrapper for read-only observability."""
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from kubernetes import client, config
from kubernetes.client.rest import ApiException

logger = logging.getLogger(__name__)

# --- ConfigMap redaction ------------------------------------------
# ConfigMaps are not marked sensitive but routinely hold credentials,
# and a tool that prints one while looking for something else has leaked it. Redaction below is
# deliberately NOT switchable — the failure mode is not expecting a secret to
# be there, so an opt-out would be used exactly when it must not be. To read a
# raw value, name it via kubectl; that friction is the point.
_REDACT_RULES = [
    ("credential-url", re.compile(r"://[^\s:/@]+:[^\s@]+@")),
    ("pem-private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.")),
    ("long-hex", re.compile(r"\b[0-9a-f]{32,}\b")),
    ("azure-secret", re.compile(r"[A-Za-z0-9]{2,6}~[A-Za-z0-9._~-]{28,}")),
    ("aws-akid", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("high-entropy", re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")),
]
# `[._-]key$`, not `\.key$`, which would miss `git.commit-signing-key`.
_KEYHINT = re.compile(
    r"(pass|passwd|password|token|secret|cred|apikey|api[-_]key|privkey"
    r"|private[-_]key|^key$|[._-]key$)", re.I)
# Booleans, counts and durations are never credentials. Without this the
# key-name rule hides values like SECRET_SCANNER_ENABLED=true, and a tool that
# redacts "true" feels broken — a broken-feeling tool stops being used, which
# puts the caller back on raw kubectl. That is the failure this tool exists to
# prevent, so the guard is load-bearing, not a nicety.
_NONSECRET = re.compile(r"^(true|false|null|none|\d+(\.\d+)?[a-zA-Z]{0,3})$", re.I)

# Published material trips the entropy rules: a CA certificate is base64 by
# construction, and kube-root-ca.crt exists in every namespace. Redacting 30
# copies of a public cert protects nothing and is what makes a redactor feel
# broken. Only exempt when no private key sits alongside the certificate.
_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----")
_CRED_URL = re.compile(r"://[^\s:/@]+:([^\s@]+)@")
# `://user:${PW}@host` in an init script is a template, not a credential.
_PLACEHOLDER = re.compile(r"^(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\{\{.+\}\}|%s|<[^>]+>)$")
# By name, not by index: reordering _REDACT_RULES must not silently repoint this.
_RULE = dict(_REDACT_RULES)


def _entropy_is_published_cert(text: str) -> bool:
    """A certificate bundle is public. A private key alongside it is not, so the
    exemption drops the moment one appears."""
    return bool(_PEM_CERT.search(text)) and not _RULE["pem-private-key"].search(text)


def _all_cred_urls_templated(text: str) -> bool:
    found = _CRED_URL.findall(text)
    return bool(found) and all(_PLACEHOLDER.match(p) for p in found)


def _classify_value(key: str, text: str) -> List[str]:
    """Return the names of every secret-shaped rule this value trips."""
    if not text or _NONSECRET.match(text.strip()):
        return []
    hits = [name for name, rx in _REDACT_RULES if rx.search(text)]
    if _entropy_is_published_cert(text):
        hits = [h for h in hits if h not in ("high-entropy", "long-hex")]
    if "credential-url" in hits and _all_cred_urls_templated(text):
        hits.remove("credential-url")
    if _KEYHINT.search(key):
        hits.append("suspicious-key-name")
    return sorted(set(hits))


def _render_value(key: str, text: str, max_chars: int) -> Dict[str, Any]:
    """Redaction and truncation are both reported as data, never as silence, so
    a caller can tell 'withheld' from 'empty'."""
    hits = _classify_value(key, text)
    out: Dict[str, Any] = {"chars": len(text), "redacted": bool(hits)}
    if hits:
        out["matched"] = hits
        out["value"] = "<redacted: %d chars, matched %s>" % (len(text), ",".join(hits))
        return out
    out["empty"] = not text
    if len(text) > max_chars:
        out["truncated"] = True
        out["returned_chars"] = max_chars
        out["value"] = text[:max_chars]
    else:
        out["value"] = text
    return out

def explain_empty_selection(pods, label_selector: str):
    """Keep a list as is, but never let an unmatched selector read as "nothing runs".

    A bare [] for a guessed label was reported as "no running pods" for a workload
    that was running.
    """
    if pods or not label_selector:
        return pods
    return {"pods": [], "label_selector": label_selector,
            "note": "No pod matched this label selector. That is NOT evidence that a "
                    "workload is not running: the label may be wrong. Retry without "
                    "label_selector and match the pod name prefix, or use "
                    "get_workload_health."}


class K8sClient:
    def __init__(self):
        try:
            config.load_incluster_config()
            logger.info("Loaded in-cluster Kubernetes config")
        except config.ConfigException:
            config.load_kube_config()
            logger.info("Loaded local kubeconfig (out-of-cluster)")
        self.core = client.CoreV1Api()
        self.apps = client.AppsV1Api()
        self.batch = client.BatchV1Api()
        self.net = client.NetworkingV1Api()
        self.custom = client.CustomObjectsApi()
        self.autoscaling = client.AutoscalingV2Api()
        self.rbac = client.RbacAuthorizationV1Api()

    @staticmethod
    def _ts(dt) -> str:
        return dt.isoformat() if dt else None

    @staticmethod
    def _trim_meta(obj: Dict[str, Any]) -> Dict[str, Any]:
        """Strip noisy managedFields + last-applied annotation from a raw CRD object."""
        meta = obj.get("metadata", {}) or {}
        meta.pop("managedFields", None)
        anns = meta.get("annotations")
        if isinstance(anns, dict):
            anns.pop("kubectl.kubernetes.io/last-applied-configuration", None)
        return obj

    def list_pods(self, namespace: str = "", label_selector: str = "",
                  status_phase: str = "") -> List[Dict[str, Any]]:
        kwargs = {"label_selector": label_selector} if label_selector else {}
        pods = (self.core.list_namespaced_pod(namespace, **kwargs).items
                if namespace else self.core.list_pod_for_all_namespaces(**kwargs).items)
        out = []
        for p in pods:
            if status_phase and p.status.phase != status_phase:
                continue
            cs = p.status.container_statuses or []
            restarts = sum(c.restart_count for c in cs)
            ready = sum(1 for c in cs if c.ready)
            out.append({
                "namespace": p.metadata.namespace, "name": p.metadata.name,
                "node": p.spec.node_name, "phase": p.status.phase,
                "containers_ready": f"{ready}/{len(cs)}",
                "restarts": restarts,
                "age_seconds": int((datetime.now(timezone.utc) - p.metadata.creation_timestamp).total_seconds())
                if p.metadata.creation_timestamp else None,
                "pod_ip": p.status.pod_ip,
            })
        return out

    def describe_pod(self, namespace: str, name: str) -> Dict[str, Any]:
        p = self.core.read_namespaced_pod(name, namespace)
        cs = []
        for c in (p.status.container_statuses or []):
            state = "unknown"
            reason = None
            if c.state.running: state = "running"
            elif c.state.waiting: state, reason = "waiting", c.state.waiting.reason
            elif c.state.terminated: state, reason = "terminated", c.state.terminated.reason
            cs.append({"name": c.name, "ready": c.ready, "restart_count": c.restart_count,
                       "state": state, "reason": reason, "image": c.image})
        conds = [{"type": c.type, "status": c.status, "reason": c.reason,
                  "last_transition": self._ts(c.last_transition_time)}
                 for c in (p.status.conditions or [])]
        # Recent events for this pod
        evts = self.core.list_namespaced_event(
            namespace, field_selector=f"involvedObject.name={name}").items
        evts_out = [{"type": e.type, "reason": e.reason, "message": e.message,
                     "count": e.count, "last": self._ts(e.last_timestamp)}
                    for e in sorted(evts, key=lambda x: x.last_timestamp or x.event_time
                                    or datetime.min.replace(tzinfo=timezone.utc),
                                    reverse=True)[:20]]
        return {"namespace": namespace, "name": name, "phase": p.status.phase,
                "node": p.spec.node_name, "pod_ip": p.status.pod_ip,
                "host_ip": p.status.host_ip, "qos_class": p.status.qos_class,
                "service_account": p.spec.service_account_name,
                "conditions": conds, "containers": cs, "events": evts_out}

    def get_pod_logs(self, namespace: str, name: str, container: str = "",
                     tail_lines: int = 200, previous: bool = False) -> Dict[str, Any]:
        kwargs = {"tail_lines": tail_lines, "previous": previous}
        if container: kwargs["container"] = container
        # With the default _preload_content=True the client returns str(bytes) — a
        # str whose CONTENT is a bytes literal, so no isinstance check can catch it
        # and empty reads as b''. Read the raw response and decode it.
        resp = self.core.read_namespaced_pod_log(name, namespace,
                                                 _preload_content=False, **kwargs)
        try:
            raw = resp.data
        finally:
            resp.release_conn()
        logs = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
        return {"namespace": namespace, "pod": name, "container": container or "(default)",
                "previous": previous, "tail_lines": tail_lines,
                "line_count": logs.count("\n") + (1 if logs and not logs.endswith("\n") else 0),
                "empty": not logs, "logs": logs}

    # Conditions where "True" is the healthy value; every other condition
    # (MemoryPressure, DiskPressure, PIDPressure, NetworkUnavailable, ...) is a
    # problem when "True".
    _HEALTHY_TRUE_CONDITIONS = frozenset({"Ready", "EtcdIsVoter"})

    @classmethod
    def _node_summary(cls, n) -> Dict[str, Any]:
        conds = {c.type: c.status for c in (n.status.conditions or [])}
        labels = n.metadata.labels or {}
        problems = sorted(t for t, s in conds.items()
                          if t not in cls._HEALTHY_TRUE_CONDITIONS and s == "True")
        roles = sorted(k.split("/", 1)[1] for k in labels
                       if k.startswith("node-role.kubernetes.io/"))
        info = n.status.node_info or client.V1NodeSystemInfo()
        return {
            "name": n.metadata.name,
            "ready": conds.get("Ready", "Unknown"),
            "problems": problems,
            "unschedulable": bool(n.spec.unschedulable),
            "zone": labels.get("topology.kubernetes.io/zone"),
            "roles": roles,
            "gpus": (n.status.allocatable or {}).get("nvidia.com/gpu", "0"),
            "kubelet_version": info.kubelet_version,
        }

    def list_nodes_summary(self) -> Dict[str, Any]:
        """Compact node inventory: one short row per node plus cluster totals.

        Sized to fit an agent tool-result budget (~150 chars/node) so a sweep
        sees every node instead of a truncated full list.
        """
        rows = [self._node_summary(n) for n in self.core.list_node().items]
        rows.sort(key=lambda r: r["name"])
        return {
            "count": len(rows),
            "ready_count": sum(1 for r in rows if r["ready"] == "True"),
            "not_ready": [r["name"] for r in rows if r["ready"] != "True"],
            "with_problems": {r["name"]: r["problems"] for r in rows if r["problems"]},
            "unschedulable": [r["name"] for r in rows if r["unschedulable"]],
            "nodes": rows,
        }

    def list_nodes(self) -> List[Dict[str, Any]]:
        out = []
        for n in self.core.list_node().items:
            conds = {c.type: c.status for c in (n.status.conditions or [])}
            taints = [{"key": t.key, "value": t.value, "effect": t.effect}
                      for t in (n.spec.taints or [])]
            addr = {a.type: a.address for a in (n.status.addresses or [])}
            out.append({
                "name": n.metadata.name,
                "ready": conds.get("Ready"),
                "conditions": conds, "taints": taints,
                "internal_ip": addr.get("InternalIP"), "hostname": addr.get("Hostname"),
                "kubelet_version": (n.status.node_info or client.V1NodeSystemInfo()).kubelet_version,
                "os_image": (n.status.node_info or client.V1NodeSystemInfo()).os_image,
                "container_runtime": (n.status.node_info or client.V1NodeSystemInfo()).container_runtime_version,
                "capacity": dict(n.status.capacity or {}),
                "allocatable": dict(n.status.allocatable or {}),
                "labels": n.metadata.labels or {},
            })
        return out

    def describe_node(self, name: str) -> Dict[str, Any]:
        n = self.core.read_node(name)
        pods = self.core.list_pod_for_all_namespaces(
            field_selector=f"spec.nodeName={name}").items
        non_term = [p for p in pods if p.status.phase not in ("Succeeded", "Failed")]
        conds = [{"type": c.type, "status": c.status, "reason": c.reason,
                  "message": c.message, "last_transition": self._ts(c.last_transition_time)}
                 for c in (n.status.conditions or [])]
        return {"name": name, "conditions": conds,
                "taints": [{"key": t.key, "value": t.value, "effect": t.effect}
                           for t in (n.spec.taints or [])],
                "labels": n.metadata.labels or {},
                "capacity": dict(n.status.capacity or {}),
                "allocatable": dict(n.status.allocatable or {}),
                "pod_count": len(non_term), "pod_capacity": (n.status.capacity or {}).get("pods")}

    def list_events(self, namespace: str = "", since_minutes: int = 30,
                    type_filter: str = "") -> List[Dict[str, Any]]:
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=since_minutes)
        evts = (self.core.list_namespaced_event(namespace).items if namespace
                else self.core.list_event_for_all_namespaces().items)
        out = []
        for e in evts:
            ts = e.last_timestamp or e.event_time or e.metadata.creation_timestamp
            if not ts or ts < cutoff:
                continue
            if type_filter and e.type != type_filter:
                continue
            out.append({"namespace": e.metadata.namespace,
                        "type": e.type, "reason": e.reason,
                        "object": f"{e.involved_object.kind}/{e.involved_object.name}",
                        "message": e.message, "count": e.count, "last": self._ts(ts)})
        return sorted(out, key=lambda x: x["last"] or "", reverse=True)

    def get_workload_health(self, namespace: str, kind: str, name: str) -> Dict[str, Any]:
        kind_lc = kind.lower()
        if kind_lc == "deployment":
            w = self.apps.read_namespaced_deployment(name, namespace)
            return {"kind": "Deployment", "namespace": namespace, "name": name,
                    "replicas": w.spec.replicas,
                    "ready": w.status.ready_replicas, "available": w.status.available_replicas,
                    "updated": w.status.updated_replicas, "unavailable": w.status.unavailable_replicas,
                    "conditions": [{"type": c.type, "status": c.status, "reason": c.reason,
                                    "message": c.message} for c in (w.status.conditions or [])]}
        if kind_lc == "statefulset":
            w = self.apps.read_namespaced_stateful_set(name, namespace)
            return {"kind": "StatefulSet", "namespace": namespace, "name": name,
                    "replicas": w.spec.replicas, "ready": w.status.ready_replicas,
                    "current": w.status.current_replicas, "updated": w.status.updated_replicas,
                    "conditions": [{"type": c.type, "status": c.status, "reason": c.reason,
                                    "message": c.message} for c in (w.status.conditions or [])]}
        if kind_lc == "daemonset":
            w = self.apps.read_namespaced_daemon_set(name, namespace)
            return {"kind": "DaemonSet", "namespace": namespace, "name": name,
                    "desired": w.status.desired_number_scheduled,
                    "current": w.status.current_number_scheduled,
                    "ready": w.status.number_ready, "available": w.status.number_available,
                    "misscheduled": w.status.number_misscheduled,
                    "updated": w.status.updated_number_scheduled}
        if kind_lc == "replicaset":
            w = self.apps.read_namespaced_replica_set(name, namespace)
            return {"kind": "ReplicaSet", "namespace": namespace, "name": name,
                    "replicas": w.spec.replicas, "ready": w.status.ready_replicas,
                    "available": w.status.available_replicas}
        raise ValueError(f"Unsupported workload kind: {kind}")

    def list_pvcs(self, namespace: str = "") -> List[Dict[str, Any]]:
        pvcs = (self.core.list_namespaced_persistent_volume_claim(namespace).items
                if namespace else self.core.list_persistent_volume_claim_for_all_namespaces().items)
        return [{"namespace": p.metadata.namespace, "name": p.metadata.name,
                 "status": p.status.phase, "volume": p.spec.volume_name,
                 "capacity": (p.status.capacity or {}).get("storage"),
                 "storage_class": p.spec.storage_class_name,
                 "access_modes": p.spec.access_modes} for p in pvcs]

    def list_pvs(self) -> List[Dict[str, Any]]:
        return [{"name": v.metadata.name, "status": v.status.phase,
                 "capacity": (v.spec.capacity or {}).get("storage"),
                 "storage_class": v.spec.storage_class_name,
                 "reclaim_policy": v.spec.persistent_volume_reclaim_policy,
                 "claim": (f"{v.spec.claim_ref.namespace}/{v.spec.claim_ref.name}"
                           if v.spec.claim_ref else None),
                 "access_modes": v.spec.access_modes,
                 "reason": v.status.reason, "message": v.status.message}
                for v in self.core.list_persistent_volume().items]

    def list_configmaps(self, namespace: str = "", label_selector: str = "",
                        limit: int = 200) -> Dict[str, Any]:
        """Inventory ConfigMaps. Returns key NAMES and value lengths, never a value."""
        kwargs = {"label_selector": label_selector} if label_selector else {}
        items = (self.core.list_namespaced_config_map(namespace, **kwargs).items
                 if namespace else
                 self.core.list_config_map_for_all_namespaces(**kwargs).items)
        items = sorted(items, key=lambda c: (c.metadata.namespace, c.metadata.name))
        rows = []
        for c in items[:limit]:
            data = c.data or {}
            binary = c.binary_data or {}
            rows.append({
                "namespace": c.metadata.namespace, "name": c.metadata.name,
                "created": self._ts(c.metadata.creation_timestamp),
                "key_count": len(data) + len(binary),
                "keys": [{"key": k, "chars": len(v or "")} for k, v in sorted(data.items())],
                "binary_keys": [{"key": k, "bytes": len(v or b"")} for k, v in sorted(binary.items())],
            })
        return {"namespace": namespace or "(all)", "label_selector": label_selector or None,
                "total_matching": len(items), "returned": len(rows), "limit": limit,
                "truncated": len(items) > len(rows), "configmaps": rows}

    def get_configmap(self, namespace: str, name: str, keys: str = "",
                      max_value_chars: int = 4000) -> Dict[str, Any]:
        """Read ConfigMap values with mandatory redaction. There is deliberately
        no parameter that returns a secret-shaped value in the clear."""
        cm = self.core.read_namespaced_config_map(name, namespace)
        data = cm.data or {}
        binary = cm.binary_data or {}
        wanted = [k.strip() for k in keys.split(",") if k.strip()]
        # Report a requested-but-absent key rather than returning {} for it, so a
        # typo cannot read as "the key exists and is empty".
        missing = [k for k in wanted if k not in data and k not in binary]
        selected = {k: v for k, v in data.items() if not wanted or k in wanted}
        rendered = {k: _render_value(k, v or "", max_value_chars)
                    for k, v in sorted(selected.items())}
        return {
            "namespace": namespace, "name": name,
            "created": self._ts(cm.metadata.creation_timestamp),
            "key_count": len(data) + len(binary),
            "requested_keys": wanted or None, "missing_keys": missing,
            "returned_keys": len(rendered),
            "redacted_count": sum(1 for v in rendered.values() if v["redacted"]),
            "data": rendered,
            # Binary values cannot be classified, so they are never returned.
            "binary_keys": [{"key": k, "bytes": len(v or b"")} for k, v in sorted(binary.items())],
        }

    def list_argocd_apps(self, namespace: str = "argocd") -> List[Dict[str, Any]]:
        try:
            apps = self.custom.list_namespaced_custom_object(
                "argoproj.io", "v1alpha1", namespace, "applications")
        except ApiException as e:
            return [{"error": f"ArgoCD CRD not available: {e.reason}"}]
        out = []
        for a in apps.get("items", []):
            status = a.get("status", {})
            health = status.get("health", {})
            sync = status.get("sync", {})
            out.append({"name": a["metadata"]["name"],
                        "sync_status": sync.get("status"),
                        "health_status": health.get("status"),
                        "health_message": health.get("message"),
                        "revision": sync.get("revision", "")[:8] if sync.get("revision") else None,
                        "destination": (a.get("spec", {}).get("destination", {}).get("namespace")),
                        "source_path": (a.get("spec", {}).get("source", {}).get("path"))})
        return out

    def list_ingresses(self, namespace: str = "") -> List[Dict[str, Any]]:
        ings = (self.net.list_namespaced_ingress(namespace).items if namespace
                else self.net.list_ingress_for_all_namespaces().items)
        out = []
        for ig in ings:
            hosts = []
            for r in (ig.spec.rules or []):
                paths = [p.path for p in (r.http.paths if r.http else [])]
                hosts.append({"host": r.host, "paths": paths})
            tls = [{"hosts": t.hosts, "secret_name": t.secret_name}
                   for t in (ig.spec.tls or [])]
            out.append({"namespace": ig.metadata.namespace, "name": ig.metadata.name,
                        "class": ig.spec.ingress_class_name,
                        "rules": hosts, "tls": tls,
                        "lb": [{"hostname": i.hostname, "ip": i.ip}
                               for i in ((ig.status.load_balancer.ingress
                                          if ig.status.load_balancer else None) or [])]})
        return out

    def list_ingress_hosts(self, namespace: str = "") -> Dict[str, Any]:
        """Compact host inventory: one row per (host, ingress), sorted by host.

        A full list_ingresses can be cut at an agent's tool-result limit, so
        a sweep would see only a sample of hosts. Each row
        says whether a TLS block on the same Ingress covers the host.
        """
        ings = (self.net.list_namespaced_ingress(namespace).items if namespace
                else self.net.list_ingress_for_all_namespaces().items)
        rows = []
        for ig in ings:
            tls_hosts = {h for t in (ig.spec.tls or []) for h in (t.hosts or [])}
            for r in (ig.spec.rules or []):
                if not r.host:
                    continue
                rows.append({"host": r.host, "namespace": ig.metadata.namespace,
                             "ingress": ig.metadata.name, "tls": r.host in tls_hosts})
        rows.sort(key=lambda x: (x["host"], x["namespace"], x["ingress"]))
        return {"count": len({x["host"] for x in rows}), "rows": len(rows),
                "without_tls": sorted({x["host"] for x in rows if not x["tls"]}),
                "hosts": rows}

    def list_certificates(self, namespace: str = "") -> List[Dict[str, Any]]:
        try:
            certs = (self.custom.list_namespaced_custom_object(
                "cert-manager.io", "v1", namespace, "certificates") if namespace
                else self.custom.list_cluster_custom_object(
                    "cert-manager.io", "v1", "certificates"))
        except ApiException as e:
            return [{"error": f"cert-manager CRD not available: {e.reason}"}]
        out = []
        for c in certs.get("items", []):
            status = c.get("status", {})
            conds = {x.get("type"): x for x in (status.get("conditions") or [])}
            ready = conds.get("Ready", {})
            out.append({"namespace": c["metadata"]["namespace"],
                        "name": c["metadata"]["name"],
                        "ready": ready.get("status"),
                        "ready_reason": ready.get("reason"),
                        "ready_message": ready.get("message"),
                        "secret": c.get("spec", {}).get("secretName"),
                        "issuer": c.get("spec", {}).get("issuerRef", {}).get("name"),
                        "dns_names": c.get("spec", {}).get("dnsNames"),
                        "not_after": status.get("notAfter"),
                        "renewal_time": status.get("renewalTime")})
        return out

    def list_external_secrets(self, namespace: str = "") -> List[Dict[str, Any]]:
        try:
            items = (self.custom.list_namespaced_custom_object(
                "external-secrets.io", "v1", namespace, "externalsecrets") if namespace
                else self.custom.list_cluster_custom_object(
                    "external-secrets.io", "v1", "externalsecrets"))
        except ApiException as e:
            return [{"error": f"external-secrets CRD not available: {e.reason}"}]
        out = []
        for es in items.get("items", []):
            spec = es.get("spec") or {}
            target = spec.get("target") or {}
            template = target.get("template") or {}
            declared_keys = sorted({entry["secretKey"] for entry in (spec.get("data") or [])
                                    if entry.get("secretKey")})
            template_keys = sorted((template.get("data") or {}).keys())
            indeterminate_key_sources = []
            if spec.get("dataFrom"):
                indeterminate_key_sources.append("spec.dataFrom")
            if template.get("templateFrom"):
                indeterminate_key_sources.append("spec.target.template.templateFrom")
            status = es.get("status", {})
            conds = {x.get("type"): x for x in (status.get("conditions") or [])}
            ready = conds.get("Ready", {})
            out.append({"namespace": es["metadata"]["namespace"],
                        "name": es["metadata"]["name"],
                        "ready": ready.get("status"),
                        "ready_reason": ready.get("reason"),
                        "ready_message": ready.get("message"),
                        "refresh_time": status.get("refreshTime"),
                        "synced_resource_version": status.get("syncedResourceVersion"),
                        "sync_called_at": status.get("syncedResourceVersion"),
                        "target_secret": target.get("name") or es["metadata"]["name"],
                        "declared_keys": declared_keys,
                        "template_keys": template_keys,
                        "declared_key_set_complete": not indeterminate_key_sources,
                        "indeterminate_key_sources": indeterminate_key_sources,
                        "key_scope": "ExternalSecret declarations, not live Secret contents",
                        "store": (spec.get("secretStoreRef") or {}).get("name")})
        return out

    def list_custom_resources(self, group: str, version: str, plural: str,
                              namespace: str = "", label_selector: str = "") -> List[Dict[str, Any]]:
        kwargs = {"label_selector": label_selector} if label_selector else {}
        try:
            if namespace:
                r = self.custom.list_namespaced_custom_object(group, version, namespace, plural, **kwargs)
            else:
                r = self.custom.list_cluster_custom_object(group, version, plural, **kwargs)
        except ApiException as e:
            return [{"error": f"{group}/{version}/{plural} not accessible: {e.reason}",
                     "status": e.status}]
        return [self._trim_meta(item) for item in r.get("items", [])]

    def get_custom_resource(self, group: str, version: str, plural: str,
                            name: str, namespace: str = "") -> Dict[str, Any]:
        try:
            if namespace:
                obj = self.custom.get_namespaced_custom_object(group, version, namespace, plural, name)
            else:
                obj = self.custom.get_cluster_custom_object(group, version, plural, name)
        except ApiException as e:
            return {"error": f"{group}/{version}/{plural}/{name} not accessible: {e.reason}",
                    "status": e.status}
        return self._trim_meta(obj)

    def list_hpas(self, namespace: str = "") -> List[Dict[str, Any]]:
        hpas = (self.autoscaling.list_namespaced_horizontal_pod_autoscaler(namespace).items
                if namespace
                else self.autoscaling.list_horizontal_pod_autoscaler_for_all_namespaces().items)
        out = []
        for h in hpas:
            spec, status = h.spec, h.status
            ref = spec.scale_target_ref
            metrics = []
            for m in (status.current_metrics or []):
                if m.resource:
                    cur = m.resource.current
                    metrics.append({"type": "Resource", "name": m.resource.name,
                                    "current": (cur.average_utilization if cur else None)})
                elif m.pods:
                    metrics.append({"type": "Pods", "name": m.pods.metric.name})
                elif m.external:
                    metrics.append({"type": "External", "name": m.external.metric.name})
            out.append({
                "namespace": h.metadata.namespace, "name": h.metadata.name,
                "target": f"{ref.kind}/{ref.name}",
                "min_replicas": spec.min_replicas, "max_replicas": spec.max_replicas,
                "current_replicas": status.current_replicas,
                "desired_replicas": status.desired_replicas,
                "current_metrics": metrics,
                "conditions": [{"type": c.type, "status": c.status, "reason": c.reason}
                               for c in (status.conditions or [])]})
        return out

    def list_network_policies(self, namespace: str = "") -> List[Dict[str, Any]]:
        nps = (self.net.list_namespaced_network_policy(namespace).items if namespace
               else self.net.list_network_policy_for_all_namespaces().items)
        out = []
        for np in nps:
            spec = np.spec
            sel = spec.pod_selector.match_labels if (spec.pod_selector and
                                                     spec.pod_selector.match_labels) else {}
            out.append({
                "namespace": np.metadata.namespace, "name": np.metadata.name,
                "pod_selector": sel or "(all pods)",
                "policy_types": spec.policy_types or [],
                "ingress_rules": len(spec.ingress or []),
                "egress_rules": len(spec.egress or [])})
        return out

    def list_rbac(self, namespace: str = "", include_cluster: bool = False) -> Dict[str, Any]:
        def _role_summary(r):
            return {"namespace": r.metadata.namespace, "name": r.metadata.name,
                    "rules": [{"apiGroups": ru.api_groups, "resources": ru.resources,
                               "verbs": ru.verbs} for ru in (r.rules or [])]}

        def _binding_summary(b):
            return {"namespace": getattr(b.metadata, "namespace", None), "name": b.metadata.name,
                    "role_ref": f"{b.role_ref.kind}/{b.role_ref.name}",
                    "subjects": [{"kind": s.kind, "name": s.name, "namespace": s.namespace}
                                 for s in (b.subjects or [])]}

        roles = (self.rbac.list_namespaced_role(namespace).items if namespace
                 else self.rbac.list_role_for_all_namespaces().items)
        rbs = (self.rbac.list_namespaced_role_binding(namespace).items if namespace
               else self.rbac.list_role_binding_for_all_namespaces().items)
        sas = (self.core.list_namespaced_service_account(namespace).items if namespace
               else self.core.list_service_account_for_all_namespaces().items)
        result = {
            "roles": [_role_summary(r) for r in roles],
            "role_bindings": [_binding_summary(b) for b in rbs],
            "service_accounts": [{"namespace": s.metadata.namespace, "name": s.metadata.name,
                                  "automount": s.automount_service_account_token} for s in sas],
        }
        if include_cluster:
            result["cluster_roles"] = [
                {"name": cr.metadata.name, "rule_count": len(cr.rules or [])}
                for cr in self.rbac.list_cluster_role().items]
            result["cluster_role_bindings"] = [
                _binding_summary(b) for b in self.rbac.list_cluster_role_binding().items]
        return result
