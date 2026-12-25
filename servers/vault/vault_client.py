"""Vault read-only metadata client (hvac; Kubernetes auth or AppRole)."""
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import hvac

logger = logging.getLogger(__name__)

# Default path of the projected ServiceAccount token (see README.md).
DEFAULT_JWT_PATH = "/var/run/secrets/vault/token"


class VaultClient:
    """Logs in with Kubernetes auth (k8s_role) or AppRole (role_id + secret_id).

    Kubernetes auth holds no long-lived credential: the kubelet rotates the
    projected token, and _login() rereads the file on every login, so a rotated
    token is picked up without a restart.
    """

    def __init__(self, url: str, role_id: Optional[str] = None, secret_id: Optional[str] = None,
                 *, k8s_role: Optional[str] = None, jwt_path: str = DEFAULT_JWT_PATH,
                 k8s_mount: str = "kubernetes"):
        if k8s_role:
            if role_id or secret_id:
                raise ValueError("give either k8s_role or role_id + secret_id, not both")
        elif not (role_id and secret_id):
            raise ValueError("k8s_role, or both role_id and secret_id, are required")
        verify_env = os.environ.get("VAULT_VERIFY_TLS", "true").lower()
        verify = verify_env not in ("false", "0", "no")
        if not verify:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self._role_id = role_id
        self._secret_id = secret_id
        self._k8s_role = k8s_role
        self._jwt_path = jwt_path
        self._k8s_mount = k8s_mount
        self.client = hvac.Client(url=url, verify=verify)
        # No login here. Logging in at import time made the pod crash-loop while
        # Vault was down or sealed, and its PodDisruptionBudget
        # then blocked node drains. The first tool call logs in instead; until Vault
        # answers, tools return an error and the pod stays up and Ready.
        self.client.token = None

    @property
    def auth_method(self) -> str:
        return "kubernetes" if self._k8s_role else "approle"

    def _login(self) -> None:
        if self._k8s_role:
            with open(self._jwt_path, encoding="utf-8") as f:
                jwt = f.read().strip()
            r = self.client.auth.kubernetes.login(role=self._k8s_role, jwt=jwt,
                                                  use_token=False, mount_point=self._k8s_mount)
        else:
            r = self.client.auth.approle.login(role_id=self._role_id, secret_id=self._secret_id,
                                               use_token=False)
        self.client.token = r["auth"]["client_token"]
        logger.info("Vault %s login OK", self.auth_method)

    def _call(self, fn, auth: bool = True):
        """Run a Vault call, logging in first if needed and once more if the token expired.

        auth=False is for sys/health and sys/seal-status, which Vault serves without a
        token, so they still answer while login is impossible (sealed Vault).

        The login token_ttl is short (1h, max 4h). hvac logs in once at startup and
        does not renew, so without this wrapper every call fails with 'invalid token'
        a few hours after each pod restart. A genuine policy denial (valid token, path
        not granted) returns only 'permission denied' and is re-raised without a retry.
        """
        if auth and not self.client.token:
            self._login()
        try:
            return fn()
        except Exception as e:
            if auth and "invalid token" in str(e).lower():
                logger.info("Vault token expired — re-authenticating and retrying")
                self._login()
                return fn()
            raise

    # sys/health encodes node role in the HTTP status, not just the body.
    _HEALTH_STATUS_ROLES = {
        200: "active",
        429: "standby",
        472: "dr_secondary",
        473: "performance_standby",
        501: "uninitialized",
        503: "sealed",
    }

    def health(self) -> Dict[str, Any]:
        # hvac returns a dict only on HTTP 200; any other status (e.g. 429 from a
        # standby, 503 when sealed) comes back as a raw requests.Response, which is
        # not JSON-serializable. Normalise both into a dict and keep the status.
        r = self._call(lambda: self.client.sys.read_health_status(method="GET"), auth=False)
        if isinstance(r, dict):
            return {**r, "http_status": 200, "node_role": "active"}
        status = getattr(r, "status_code", None)
        try:
            body = r.json()
        except Exception:
            body = {"raw": (getattr(r, "text", "") or "")[:500]}
        if not isinstance(body, dict):
            body = {"body": body}
        return {**body, "http_status": status,
                "node_role": self._HEALTH_STATUS_ROLES.get(status, "unknown")}

    def seal_status(self) -> Dict[str, Any]:
        return self._call(lambda: self.client.sys.read_seal_status(), auth=False)

    def list_secret_paths(self, mount: str, path: str) -> List[str]:
        def _do():
            try:
                r = self.client.secrets.kv.v2.list_secrets(path=path, mount_point=mount)
                return r.get("data", {}).get("keys", [])
            except Exception as e:
                # NotFound is OK — empty path
                if "404" in str(e) or "InvalidPath" in str(e):
                    return []
                raise
        return self._call(_do)

    def list_policies(self) -> List[str]:
        # Use the modern ACL-policies endpoint (sys/policies/acl, LIST) which the
        # read-only policy (policy.hcl) grants. The legacy sys/policy path is not granted.
        r = self._call(lambda: self.client.sys.list_acl_policies())
        data = r.get("data", r)
        return data.get("keys") or data.get("policies") or []

    def list_auth_methods(self) -> Dict[str, Any]:
        r = self._call(lambda: self.client.sys.list_auth_methods())
        data = r.get("data", r)
        out = {}
        for path, info in data.items():
            if isinstance(info, dict) and "type" in info:
                out[path] = {"type": info.get("type"),
                             "description": info.get("description"),
                             "accessor": info.get("accessor")}
        return out

    # AppRole role names are path segments; anything else could walk the path.
    _ROLE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
    # Lookup fields returned. Everything else is dropped, notably `metadata`
    # (free-form, operator-supplied at issue time). A lookup never returns the
    # SecretID itself.
    _SECRET_ID_FIELDS = ("creation_time", "expiration_time", "last_updated_time",
                         "secret_id_ttl", "secret_id_num_uses", "cidr_list",
                         "token_bound_cidrs")
    # Accessors are not secrets, but only the first 8 characters are returned.
    _ACCESSOR_PREFIX = 8

    def _list_keys(self, path: str) -> List[str]:
        def _do():
            try:
                r = self.client.adapter.list(f"/v1/{path}")
            except hvac.exceptions.InvalidPath:
                return []
            if not isinstance(r, dict):
                return []
            return list(r.get("data", {}).get("keys") or [])
        return self._call(_do)

    @staticmethod
    def _parse_time(value: Any) -> Optional[datetime]:
        if not isinstance(value, str) or not value or value.startswith("0001-01-01"):
            return None
        m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$", value)
        if not m:
            return None
        frac = (m.group(2) or "")[:7]  # Vault emits nanoseconds; Python takes micro
        zone = "+00:00" if m.group(3) == "Z" else m.group(3)
        return datetime.fromisoformat(m.group(1) + frac + zone)

    def list_approle_secret_ids(self, role: str = "",
                                now: Optional[datetime] = None) -> Dict[str, Any]:
        """SecretID metadata for one AppRole role, or the role names if role is empty."""
        if not role:
            return {"roles": sorted(self._list_keys("auth/approle/role"))}
        if not self._ROLE_NAME.match(role):
            return {"error": "invalid role name"}
        now = now or datetime.now(timezone.utc)
        out = []
        for accessor in self._list_keys(f"auth/approle/role/{role}/secret-id"):
            entry: Dict[str, Any] = {"accessor_prefix": accessor[:self._ACCESSOR_PREFIX]}
            try:
                r = self._call(lambda a=accessor: self.client.adapter.post(
                    f"/v1/auth/approle/role/{role}/secret-id-accessor/lookup",
                    json={"secret_id_accessor": a}))
                data = (r.get("data") or {}) if isinstance(r, dict) else {}
            except Exception as e:
                entry["error"] = str(e)[:200]
                out.append(entry)
                continue
            entry.update({k: data.get(k) for k in self._SECRET_ID_FIELDS if k in data})
            expires = self._parse_time(data.get("expiration_time"))
            if data.get("secret_id_ttl") == 0 or expires is None:
                entry["expires"] = "never"
            else:
                left = (expires - now).total_seconds()
                entry["expired"] = left <= 0
                entry["days_left"] = round(left / 86400, 2)
            out.append(entry)
        out.sort(key=lambda e: e.get("creation_time") or "")
        return {
            "role": role,
            "count": len(out),
            "secret_ids": out,
            "note": ("Vault records no last login for a SecretID with unlimited uses: "
                     "last_updated_time moves only when a num_uses SecretID is used. "
                     "For which SecretID is logging in, compare audit-log secret_id HMACs."),
        }

    def list_audit_devices(self) -> Dict[str, Any]:
        try:
            r = self._call(lambda: self.client.sys.list_enabled_audit_devices())
            return r.get("data", r)
        except Exception as e:
            return {"error": str(e)}
