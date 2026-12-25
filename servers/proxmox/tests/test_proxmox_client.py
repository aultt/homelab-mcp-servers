"""Unit tests for the Proxmox client, with the API object faked."""
from unittest import mock
import unittest

import proxmox_client


class Client(unittest.TestCase):
    def test_token_id_is_split_into_user_and_token_name(self):
        with mock.patch.object(proxmox_client, "ProxmoxAPI") as api:
            proxmox_client.ProxmoxClient("pve.example.com", token_name="mcp@pve!reader",
                                         token_value="fixture")._get_api()
        kwargs = api.call_args.kwargs
        self.assertEqual((kwargs["user"], kwargs["token_name"]), ("mcp@pve", "reader"))
        self.assertTrue(kwargs["verify_ssl"])

    def test_cluster_status_counts_nodes_and_quorum(self):
        client = proxmox_client.ProxmoxClient("pve.example.com")
        client._proxmox = mock.Mock()
        client._proxmox.cluster.status.get.return_value = [
            {"type": "cluster", "name": "lab", "quorate": 1},
            {"type": "node", "name": "pve1", "online": 1},
            {"type": "node", "name": "pve2", "online": 0}]
        out = client.get_cluster_status()
        self.assertEqual((out["cluster"], out["nodes_online"], out["nodes_offline"], out["quorum"]),
                         ("lab", 1, 1, True))


if __name__ == "__main__":
    unittest.main()
