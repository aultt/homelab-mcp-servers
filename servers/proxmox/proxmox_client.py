"""Direct Proxmox VE API client using proxmoxer."""
import logging, urllib3
from typing import Any, Dict, List, Optional
from proxmoxer import ProxmoxAPI

logger = logging.getLogger(__name__)

class ProxmoxClient:
    def __init__(self, host: str, port: int = 8006, token_name: str = "",
                 token_value: str = "", verify_ssl: bool = True):
        self.host, self.port = host, port
        self._proxmox: Optional[ProxmoxAPI] = None
        self._token_name, self._token_value = token_name, token_value
        self._verify_ssl = verify_ssl
        if not verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _get_api(self) -> ProxmoxAPI:
        if self._proxmox is None:
            logger.info(f"Connecting to Proxmox at {self.host}:{self.port}")
            self._proxmox = ProxmoxAPI(
                self.host, port=self.port,
                user=self._token_name.split("!")[0] if "!" in self._token_name else self._token_name,
                token_name=self._token_name.split("!")[1] if "!" in self._token_name else self._token_name,
                token_value=self._token_value, verify_ssl=self._verify_ssl, backend="https")
        return self._proxmox

    def health_check(self) -> bool:
        try:
            self._get_api().version.get()
            return True
        except Exception as e:
            logger.error(f"Health check failed: {e}")
            self._proxmox = None
            return False

    def get_cluster_status(self) -> Dict[str, Any]:
        status = self._get_api().cluster.status.get()
        nodes = [s for s in status if s.get("type") == "node"]
        cluster_info = next((s for s in status if s.get("type") == "cluster"), {})
        nodes_online = sum(1 for n in nodes if n.get("online", 0) == 1)
        return {"cluster": cluster_info.get("name"), "nodes": nodes,
                "nodes_online": nodes_online, "nodes_offline": len(nodes) - nodes_online,
                "quorum": bool(cluster_info.get("quorate", 0))}

    def get_nodes(self) -> List[Dict[str, Any]]:
        return self._get_api().nodes.get()

    def get_node_status(self, node: str) -> Dict[str, Any]:
        s = self._get_api().nodes(node).status.get()
        return {"node": node, "status": "online", "uptime": s.get("uptime"), "cpu": s.get("cpu"),
                "memory": {"used": s.get("memory", {}).get("used"), "total": s.get("memory", {}).get("total"),
                           "free": s.get("memory", {}).get("free")},
                "disk": {"used": s.get("rootfs", {}).get("used"), "total": s.get("rootfs", {}).get("total"),
                         "free": s.get("rootfs", {}).get("free")}}

    def get_vms(self) -> List[Dict[str, Any]]:
        api, all_vms = self._get_api(), []
        for node in api.nodes.get():
            try:
                vms = api.nodes(node["node"]).qemu.get()
                for vm in vms:
                    vm["node"] = node["node"]
                    all_vms.append(vm)
            except Exception as e:
                logger.warning(f"Failed to list VMs on {node['node']}: {e}")
        return all_vms

    def get_vm_status(self, vm_id: int) -> Dict[str, Any]:
        api = self._get_api()
        for node in api.nodes.get():
            try:
                s = api.nodes(node["node"]).qemu(vm_id).status.current.get()
                c = api.nodes(node["node"]).qemu(vm_id).config.get()
                return {"vmid": vm_id, "name": s.get("name", c.get("name")),
                        "node": node["node"], "status": s.get("status"),
                        "uptime": s.get("uptime"), "cpu": s.get("cpu"), "cores": c.get("cores"),
                        "memory": {"used": s.get("mem"), "total": s.get("maxmem")},
                        "disk": {"used": s.get("disk"), "total": s.get("maxdisk")},
                        "description": c.get("description")}
            except Exception:
                continue
        raise Exception(f"VM {vm_id} not found on any node")

    def get_storage(self) -> List[Dict[str, Any]]:
        return self._get_api().storage.get()

    def close(self):
        self._proxmox = None
