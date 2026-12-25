"""Unit tests for the UniFi server's shaping code.

The fixtures follow the shapes a UniFi OS 6 gateway answers with (legacy rest/*, v2 and
Integrations v1). Every name, address, id and secret in them is invented.
"""
import importlib.util
import json
from pathlib import Path
import unittest

IMAGE = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "tested_unifi_reads", IMAGE / "unifi_reads.py")
reads = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reads)

SECRETS = ("hunter2-pppoe", "wpa-passphrase-xyz", "radius-shared-secret", "ipsec-psk-abc")

NETWORKCONF = {"meta": {"rc": "ok"}, "data": [
    {"_id": "net-lan", "name": "Default", "purpose": "corporate", "enabled": True,
     "vlan_enabled": False, "ip_subnet": "10.10.1.1/24", "dhcpd_enabled": True,
     "dhcpd_start": "10.10.1.6", "dhcpd_stop": "10.10.1.199",
     "dhcpd_dns_enabled": True, "dhcpd_dns_1": "10.10.1.203", "dhcpd_dns_2": "10.10.1.204",
     "domain_name": "home.example", "x_radius_secret": SECRETS[2]},
    {"_id": "net-guest", "name": "Guest", "purpose": "guest", "vlan_enabled": True, "vlan": 20,
     "ip_subnet": "10.10.20.1/24", "dhcpd_enabled": True, "dhcpd_start": "10.10.20.6",
     "dhcpd_stop": "10.10.20.254", "dhcpd_dns_enabled": False,
     "network_isolation_enabled": True, "internet_access_enabled": True},
    {"_id": "net-wan", "name": "Primary (WAN1)", "purpose": "wan", "wan_type": "pppoe",
     "wan_networkgroup": "WAN", "wan_dns_preference": "manual",
     "wan_dns1": "1.1.1.1", "wan_dns2": "9.9.9.9", "x_wan_password": SECRETS[0],
     "x_ipsec_pre_shared_key": SECRETS[3]},
]}

ZONES = [
    {"_id": "z-int", "name": "Internal", "zone_key": "internal", "network_ids": ["net-lan"]},
    {"_id": "z-hot", "name": "Hotspot", "zone_key": "hotspot", "network_ids": ["net-guest"]},
    {"_id": "z-ext", "name": "External", "zone_key": "external", "network_ids": ["net-wan"]},
    {"_id": "z-gw", "name": "Gateway", "zone_key": "gateway", "network_ids": []},
]

POLICIES = [
    {"_id": "p1", "name": "Allow Public DNS", "enabled": True, "predefined": True,
     "action": "ALLOW", "index": 10, "protocol": "tcp_udp", "ip_version": "BOTH",
     "source": {"zone_id": "z-hot", "matching_target": "ANY"},
     "destination": {"zone_id": "z-ext", "matching_target": "ANY", "port": "53"},
     "schedule": {"mode": "ALWAYS"}, "connection_state_type": "ALL"},
    {"_id": "p2", "name": "Block guest to LAN", "enabled": True, "predefined": False,
     "action": "BLOCK", "index": 20000, "protocol": "all",
     "source": {"zone_id": "z-hot", "matching_target": "NETWORK", "network_ids": ["net-guest"]},
     "destination": {"zone_id": "z-int", "matching_target": "ANY"},
     "schedule": {"mode": "ALWAYS"}, "logging": True, "description": ""},
    {"_id": "p3", "name": "Allow all internal", "enabled": False, "predefined": True,
     "action": "ALLOW", "index": 5,
     "source": {"zone_id": "z-int", "matching_target": "ANY"},
     "destination": {"zone_id": "z-gw", "matching_target": "ANY"}},
]

SETTINGS = {"data": [
    {"_id": "s1", "key": "doh", "state": "custom", "server_names": ["cloudflare"],
     "custom_servers": [{"server_name": "q9", "sdns_stamp": "sdns://x"}]},
    {"_id": "s2", "key": "mgmt", "x_ssh_password": SECRETS[0]},
    {"_id": "s3", "key": "radius", "x_secret": SECRETS[2]},
    {"_id": "s4", "key": "dns_ad_block", "enabled": True, "x_api_token": SECRETS[3]},
]}

CONTENT_FILTERING = [
    {"_id": "cf1", "name": "Guest filter", "enabled": True, "network_ids": ["net-guest"],
     "client_macs": ["aa:bb:cc:dd:ee:ff"], "categories": ["ADULT", "MALWARE"],
     "safe_search": ["GOOGLE"], "block_list": ["bad.example"], "allow_list": []},
]


class Networks(unittest.TestCase):
    def test_rows(self):
        out = reads.networks(NETWORKCONF, ZONES)
        self.assertEqual(out["count"], 3)
        rows = {r["name"]: r for r in out["networks"]}
        self.assertEqual(out["networks"][0]["purpose"], "wan")  # WAN first
        guest = rows["Guest"]
        self.assertEqual((guest["vlan"], guest["subnet"], guest["zone"]),
                         (20, "10.10.20.1/24", "Hotspot"))
        self.assertEqual(guest["dhcp"]["dns_servers"], "gateway")
        self.assertTrue(guest["isolated"])
        lan = rows["Default"]
        self.assertIsNone(lan["vlan"])  # untagged
        self.assertEqual(lan["dhcp"]["dns_servers"], ["10.10.1.203", "10.10.1.204"])
        self.assertEqual(lan["dhcp"]["range"], ["10.10.1.6", "10.10.1.199"])
        self.assertEqual(rows["Primary (WAN1)"]["wan"]["dns_servers"], ["1.1.1.1", "9.9.9.9"])

    def test_without_zones(self):
        out = reads.networks(NETWORKCONF)
        self.assertTrue(all(r["zone"] is None for r in out["networks"]))

    def test_no_secret_leaves(self):
        dumped = json.dumps(reads.networks(NETWORKCONF, ZONES))
        for s in SECRETS:
            self.assertNotIn(s, dumped)


class FirewallPolicies(unittest.TestCase):
    def test_built_in_listed_and_flagged(self):
        out = reads.firewall_policies(POLICIES, ZONES, NETWORKCONF)
        self.assertEqual(out["count"], 3)
        self.assertEqual(out["built_in_count"], 2)
        self.assertEqual(out["enabled_count"], 2)
        dns = next(p for p in out["policies"] if p["name"] == "Allow Public DNS")
        self.assertTrue(dns["built_in"])
        self.assertEqual((dns["source"]["zone"], dns["destination"]["zone"]), ("Hotspot", "External"))
        self.assertEqual(dns["destination"]["port"], "53")
        block = next(p for p in out["policies"] if p["name"] == "Block guest to LAN")
        self.assertEqual(block["source"]["networks"], ["Guest"])
        self.assertIsNone(block["description"])

    def test_zone_filter_matches_either_side(self):
        out = reads.firewall_policies(POLICIES, ZONES, NETWORKCONF, zone="hotspot")
        self.assertEqual({p["id"] for p in out["policies"]}, {"p1", "p2"})
        out = reads.firewall_policies(POLICIES, ZONES, NETWORKCONF, zone="Internal")
        self.assertEqual({p["id"] for p in out["policies"]}, {"p2", "p3"})
        self.assertEqual(reads.firewall_policies(POLICIES, ZONES, zone="nope")["count"], 0)

    def test_name_filter_narrows_and_totals_stay_unfiltered(self):
        """A caller with a small result budget can read one rule family."""
        out = reads.firewall_policies(POLICIES, ZONES, NETWORKCONF, zone="Hotspot", name="public dns")
        self.assertEqual([p["name"] for p in out["policies"]], ["Allow Public DNS"])
        self.assertEqual(out["name_filter"], "public dns")
        self.assertEqual(out["count"], 1)
        # totals ignore both filters, so drift in the policy set shows on a narrow read too.
        self.assertEqual(out["totals"], {"count": 3, "built_in": 2, "disabled": 1})
        self.assertEqual(reads.firewall_policies(POLICIES, ZONES, NETWORKCONF)["totals"], out["totals"])
        self.assertEqual(reads.firewall_policies(POLICIES, ZONES, name="nope")["count"], 0)

    def test_unknown_zone_id_kept_raw(self):
        out = reads.firewall_policies(POLICIES, [])
        self.assertIn(out["policies"][0]["source"]["zone"], {"z-hot", "z-int"})

    def test_legacy_rules(self):
        rules = {"data": [
            {"_id": "r2", "name": "b", "enabled": True, "ruleset": "LAN_IN", "rule_index": 2001,
             "action": "drop", "src_networkconf_id": "net-guest", "dst_address": "10.0.0.0/8"},
            {"_id": "r1", "name": "a", "enabled": False, "ruleset": "LAN_IN", "rule_index": 2000,
             "action": "accept"},
        ]}
        out = reads.legacy_firewall_rules(rules, NETWORKCONF)
        self.assertEqual(out["model"], "legacy")
        self.assertEqual([r["id"] for r in out["rules"]], ["r1", "r2"])
        self.assertEqual(out["rules"][1]["src"], {"network": "Guest"})
        self.assertEqual(out["rules"][1]["dst"], {"dst_address": "10.0.0.0/8"})


class DnsSettings(unittest.TestCase):
    def test_all_parts(self):
        out = reads.dns_settings(SETTINGS, CONTENT_FILTERING, NETWORKCONF, ZONES)
        self.assertEqual(out["dns_shield"]["state"], "custom")
        self.assertEqual(out["dns_shield"]["servers"], ["cloudflare"])
        # Only DNS-related setting keys are returned.
        self.assertEqual([s["key"] for s in out["settings"]], ["dns_ad_block", "doh"])
        cf = out["content_filtering"][0]
        self.assertEqual((cf["networks"], cf["client_count"], cf["blocked_domains"]),
                         (["Guest"], 1, ["bad.example"]))
        guest = next(r for r in out["resolvers"] if r["network"] == "Guest")
        self.assertEqual((guest["dns_servers"], guest["zone"]), ("gateway", "Hotspot"))
        wan = next(r for r in out["resolvers"] if r["network"] == "Primary (WAN1)")
        self.assertEqual(wan["wan_dns_preference"], "manual")
        self.assertNotIn("errors", out)

    def test_secrets_redacted(self):
        dumped = json.dumps(reads.dns_settings(SETTINGS, CONTENT_FILTERING, NETWORKCONF, ZONES))
        for s in SECRETS:
            self.assertNotIn(s, dumped)
        self.assertIn(reads.REDACTED, dumped)

    def test_partial_failure_reports_errors(self):
        out = reads.dns_settings(settings=SETTINGS, errors={"content_filtering": "404"})
        self.assertEqual(out["errors"], {"content_filtering": "404"})
        self.assertNotIn("content_filtering", out)
        self.assertNotIn("resolvers", out)

    def test_no_doh_setting(self):
        self.assertIsNone(reads.dns_settings(settings={"data": []})["dns_shield"])


class Redact(unittest.TestCase):
    def test_nested_and_prefixed(self):
        value = {"x_passphrase": SECRETS[1], "wlan": [{"wpa_psk": "k", "name": "ok"}],
                 "radius": {"secret": "s", "port": 1812}, "x_empty": ""}
        out = reads.redact(value)
        self.assertEqual(out["x_passphrase"], reads.REDACTED)
        self.assertEqual(out["wlan"][0], {"wpa_psk": reads.REDACTED, "name": "ok"})
        self.assertEqual(out["radius"], {"secret": reads.REDACTED, "port": 1812})
        self.assertEqual(out["x_empty"], "")  # absent values stay visibly absent


class FallbackTests(unittest.TestCase):
    """Only a 404 from v2 firewall-policies may fall back to the legacy rule list.

    A gateway can leave firewall-policies unanswered while rest/firewallrule answers with 0
    rules, so a fallback on timeout would report "no firewall rules".
    """

    def test_only_404_falls_back(self):
        class HTTPError(Exception):
            def __init__(self, status):
                super().__init__(f"-> {status}")
                self.status = status
        self.assertTrue(reads.legacy_fallback_allowed(HTTPError(404)))
        for status in (401, 403, 500, 502, 504):
            self.assertFalse(reads.legacy_fallback_allowed(HTTPError(status)), status)
        self.assertFalse(reads.legacy_fallback_allowed(TimeoutError("read timed out")))
        self.assertFalse(reads.legacy_fallback_allowed(Exception("UniFi GET (v2) -> 404")))

    def test_client_errors_carry_the_status(self):
        try:
            import requests  # noqa: F401
        except ImportError:
            self.skipTest("requests not installed")
        from unittest import mock
        spec = importlib.util.spec_from_file_location(
            "tested_unifi_client", IMAGE / "unifi_client.py")
        client_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(client_mod)
        client = client_mod.UnifiClient("https://unifi.invalid", "fixture")
        answer = mock.Mock(ok=False, status_code=404, text="not found")
        with mock.patch.object(client.s, "get", return_value=answer):
            for call in (client.get, client.get_legacy, client.get_v2):
                with self.assertRaises(client_mod.UnifiHTTPError) as caught:
                    call("/x")
                self.assertEqual(caught.exception.status, 404)
                self.assertTrue(reads.legacy_fallback_allowed(caught.exception))


# Integrations v1 shapes. Policy shapes: zone-only, network, port, port range, IP list, matching
# list, site-to-site tunnel, named protocol, preset protocol, connection-state filter.
V1_ZONES = {"offset": 0, "limit": 200, "count": 4, "totalCount": 4, "data": [
    {"id": "z-int", "name": "Internal", "networkIds": ["n-trusted", "n-cams"],
     "metadata": {"origin": "SYSTEM_DEFINED", "configurable": True}},
    {"id": "z-hot", "name": "Hotspot", "networkIds": ["n-guest"],
     "metadata": {"origin": "SYSTEM_DEFINED", "configurable": True}},
    {"id": "z-ext", "name": "External", "networkIds": ["w-fiber"],
     "metadata": {"origin": "SYSTEM_DEFINED", "configurable": False}},
    {"id": "z-gw", "name": "Gateway", "networkIds": [], "metadata": {"origin": "SYSTEM_DEFINED"}},
]}
V1_NETWORKS = [
    {"id": "n-guest", "name": "Guest", "enabled": True, "vlanId": 20, "zoneId": "z-hot", "default": False},
    {"id": "n-trusted", "name": "Trusted", "enabled": True, "vlanId": 1, "zoneId": "z-int", "default": True},
    {"id": "n-cams", "name": "Cameras", "enabled": True, "vlanId": 40, "zoneId": "z-int", "default": False},
    {"id": "n-iot", "name": "IOT", "enabled": True, "vlanId": 70, "default": False},
]
V1_NAMES = reads.v1_name_index(V1_NETWORKS, [{"id": "w-fiber", "name": "ISP"}],
                               [{"id": "t-b", "name": "site-b", "type": "IPSEC"}],
                               [{"id": "tml-1", "name": "Blocklist"}])
V1_POLICIES = [
    {"id": "v1", "enabled": True, "name": "Allow Public DNS", "index": 30000,
     "action": {"type": "ALLOW", "allowReturnTraffic": True},
     "source": {"zoneId": "z-hot"},
     "destination": {"zoneId": "z-int", "trafficFilter": {"type": "PORT", "portFilter": {
         "type": "PORTS", "matchOpposite": False, "items": [{"type": "PORT_NUMBER", "value": 53}]}}},
     "ipProtocolScope": {"ipVersion": "IPV4", "protocolFilter": {"type": "PRESET", "preset": {"name": "TCP_UDP"}}},
     "loggingEnabled": False, "reportFlowEnabled": True,
     "metadata": {"origin": "SYSTEM_DEFINED", "configurable": True}},
    {"id": "v2", "enabled": True, "name": "Block Guest to Internal", "description": "", "index": 10000,
     "action": {"type": "BLOCK"},
     "source": {"zoneId": "z-hot", "trafficFilter": {"type": "NETWORK", "networkFilter": {
         "networkIds": ["n-guest"], "matchOpposite": False}}},
     "destination": {"zoneId": "z-int"},
     "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"}, "loggingEnabled": True,
     "metadata": {"origin": "USER_DEFINED"}},
    {"id": "v3", "enabled": True, "name": "Site B->Gateway allow return", "index": 10000,
     "description": "Created by a script",
     "action": {"type": "ALLOW", "allowReturnTraffic": False},
     "source": {"zoneId": "z-vpn", "trafficFilter": {"type": "SITE_TO_SITE_VPN_TUNNEL",
         "siteToSiteVpnTunnelFilter": {"siteToSiteVpnTunnelId": "t-b"}}},
     "destination": {"zoneId": "z-gw"}, "connectionStateFilter": ["RELATED", "ESTABLISHED"],
     "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"}, "loggingEnabled": False,
     "metadata": {"origin": "USER_DEFINED"}},
    {"id": "v4", "enabled": False, "name": "Allow ephemeral", "index": 30001,
     "action": {"type": "ALLOW"}, "source": {"zoneId": "z-ext", "trafficFilter": {
         "type": "IP_ADDRESS", "ipAddressFilter": {"type": "TRAFFIC_MATCHING_LIST",
         "matchOpposite": True, "trafficMatchingListId": "tml-1"}}},
     "destination": {"zoneId": "z-gw", "trafficFilter": {"type": "PORT", "portFilter": {
         "type": "PORTS", "matchOpposite": False,
         "items": [{"type": "PORT_NUMBER_RANGE", "start": 1024, "stop": 65535}]}}},
     "ipProtocolScope": {"ipVersion": "IPV4", "protocolFilter": {
         "type": "NAMED_PROTOCOL", "protocol": {"name": "UDP"}, "matchOpposite": False}},
     "loggingEnabled": False, "metadata": {"origin": "DERIVED"}},
    {"id": "v5", "enabled": True, "name": "Camera to NVR", "index": 10001,
     "action": {"type": "ALLOW"}, "source": {"zoneId": "z-int", "trafficFilter": {
         "type": "IP_ADDRESS", "ipAddressFilter": {"type": "IP_ADDRESSES", "matchOpposite": False,
         "items": [{"type": "IP_ADDRESS", "value": "10.10.40.5"}]}}},
     "destination": {"zoneId": "z-int", "trafficFilter": {"type": "MAC_ADDRESS",
         "macAddressFilter": {"macAddresses": ["aa:bb:cc:00:11:22"], "matchOpposite": False}}},
     "ipProtocolScope": {"ipVersion": "IPV4"}, "loggingEnabled": False,
     "metadata": {"origin": "USER_DEFINED"}},
]


class V1FirewallPolicies(unittest.TestCase):
    def setUp(self):
        self.out = reads.v1_firewall_policies(V1_POLICIES, V1_ZONES, V1_NAMES)
        self.by = {p["id"]: p for p in self.out["policies"]}

    def test_totals_and_built_in_from_origin(self):
        # SYSTEM_DEFINED and DERIVED are built in.
        self.assertEqual(self.out["totals"], {"count": 5, "built_in": 2, "disabled": 1})
        self.assertEqual(self.out["api"], "integration-v1")
        self.assertTrue(self.by["v1"]["built_in"] and self.by["v4"]["built_in"])
        self.assertEqual(self.by["v4"]["origin"], "DERIVED")
        self.assertFalse(self.by["v2"]["built_in"])

    def test_same_fields_as_v2_shape(self):
        dns = self.by["v1"]
        self.assertEqual((dns["source"]["zone"], dns["destination"]["zone"]), ("Hotspot", "Internal"))
        self.assertEqual((dns["destination"]["match"], dns["destination"]["port"]), ("PORT", "53"))
        self.assertEqual((dns["protocol"], dns["ip_version"], dns["action"]), ("tcp_udp", "IPV4", "ALLOW"))
        self.assertTrue(dns["allow_return"])
        self.assertEqual(dns["connection_state"], "ALL")
        self.assertNotIn("schedule", dns)  # v1 exposes no schedule
        block = self.by["v2"]
        self.assertEqual(block["source"]["networks"], ["Guest"])
        self.assertEqual((block["protocol"], block["ip_version"]), ("all", "BOTH"))
        self.assertIsNone(block["description"])
        self.assertNotIn("allow_return", block)

    def test_tunnel_matching_list_ranges_and_state(self):
        az = self.by["v3"]
        self.assertEqual(az["source"]["vpn_tunnel"], "site-b")
        self.assertEqual(az["source"]["zone"], "z-vpn")  # unknown zone id kept raw
        self.assertEqual(az["connection_state"], "RESPOND_ONLY")
        eph = self.by["v4"]
        self.assertEqual(eph["source"]["traffic_matching_list"], "Blocklist")
        self.assertTrue(eph["source"]["negated"])
        self.assertEqual(eph["destination"]["port"], "1024-65535")
        self.assertEqual(eph["protocol"], "udp")

    def test_unknown_filter_kept_not_dropped(self):
        cam = self.by["v5"]
        self.assertEqual(cam["source"]["ips"], ["10.10.40.5"])
        self.assertEqual(cam["destination"]["macAddressFilter"]["macAddresses"], ["aa:bb:cc:00:11:22"])

    def test_filters_and_unfiltered_totals(self):
        out = reads.v1_firewall_policies(V1_POLICIES, V1_ZONES, V1_NAMES, zone="Hotspot", name="dns")
        self.assertEqual([p["id"] for p in out["policies"]], ["v1"])
        self.assertEqual(out["totals"], self.out["totals"])
        out = reads.v1_firewall_policies(V1_POLICIES, V1_ZONES, V1_NAMES, zone="hotspot")
        self.assertEqual({p["id"] for p in out["policies"]}, {"v1", "v2"})


V1_WIFI = {"offset": 0, "limit": 200, "count": 4, "totalCount": 4, "data": [
    {"type": "STANDARD", "id": "w1", "name": "Example-Guest", "enabled": True,
     "network": {"type": "SPECIFIC", "networkId": "n-guest"},
     "securityConfiguration": {"type": "WPA2_WPA3_PERSONAL", "passphrase": SECRETS[1]},
     "broadcastingFrequenciesGHz": [5], "hotspotConfiguration": {}},
    {"type": "IOT_OPTIMIZED", "id": "w2", "name": "Example-IoT", "enabled": True,
     "network": {"type": "SPECIFIC", "networkId": "n-iot"},
     "securityConfiguration": {"type": "WPA2_PERSONAL"}},
    {"type": "STANDARD", "id": "w3", "name": "Example", "enabled": True, "network": {"type": "NATIVE"},
     "securityConfiguration": {"type": "WPA2_WPA3_PERSONAL", "pmfMode": "OPTIONAL"},
     "broadcastingFrequenciesGHz": [5, 6]},
    {"type": "STANDARD", "id": "w4", "name": "Old", "enabled": False,
     "network": {"type": "SPECIFIC", "networkId": "n-gone"},
     "securityConfiguration": {"type": "OPEN"}, "broadcastingFrequenciesGHz": [2.4],
     "hotspotConfiguration": {"type": "VOUCHER", "radiusSecret": SECRETS[2]}},
]}


class WifiBroadcasts(unittest.TestCase):
    def test_rows(self):
        out = reads.wifi_broadcasts(V1_WIFI, V1_NETWORKS)
        self.assertEqual((out["count"], out["enabled_count"]), (4, 3))
        by = {b["name"]: b for b in out["broadcasts"]}
        guest = by["Example-Guest"]
        self.assertEqual((guest["network"], guest["security"], guest["bands_ghz"], guest["hotspot"]),
                         ("Guest", "WPA2_WPA3_PERSONAL", [5], True))
        self.assertIsNone(by["Example-IoT"]["bands_ghz"])
        self.assertEqual(by["Example"]["network"], "Trusted")  # NATIVE = the default network
        self.assertEqual(by["Example"]["security_options"], {"pmfMode": "OPTIONAL"})
        self.assertEqual(by["Old"]["network"], "n-gone")  # unknown network id kept raw

    def test_no_secret_leaves(self):
        dumped = json.dumps(reads.wifi_broadcasts(V1_WIFI, V1_NETWORKS))
        for s in SECRETS:
            self.assertNotIn(s, dumped)
        self.assertIn(reads.REDACTED, dumped)


# v2 thread-networks: one Apple network, two border routers.
THREAD = [{
    "name": "ExampleHome", "controller": "APPLE", "controller_vendor_raw": None, "channel": None,
    "devices": 0, "fabrics": [], "extended_pan_id": "0011223344556677",
    "last_fresh_at": 1767225600000, "last_seen_at": 1767225600000,
    "border_routers": [
        {"name": "Router-A 00:01", "host": "Router A", "ip": "10.10.1.128",
         "mac": "02:00:00:00:00:01", "vendor": "APPLE", "vendor_name": "Apple",
         "model_name": "BorderRouter", "thread_version": "1.4.0", "domain_name": "DefaultDomain",
         "fresh": True, "first_seen_at": 1767225300000, "last_seen_at": 1767225600000,
         "fingerprint": {"dev_id": 1}, "state_bitmap": "00000001"},
        {"name": "Router-B 00:02", "ip": "10.10.1.200", "vendor_name": "Apple",
         "thread_version": "1.4.0", "fresh": False, "last_seen_at": 1767215000000},
    ]}]


class ThreadNetworks(unittest.TestCase):
    def test_rows(self):
        out = reads.thread_networks(THREAD, [])
        self.assertEqual((out["count"], out["matter_nodes"]), (1, 0))
        net = out["networks"][0]
        self.assertEqual((net["name"], net["controller"], net["devices"], net["fabrics"]),
                         ("ExampleHome", "APPLE", 0, 0))
        self.assertEqual(net["border_routers_online"], 1)
        fr = net["border_routers"][0]
        self.assertEqual((fr["ip"], fr["vendor"], fr["thread_version"], fr["online"]),
                         ("10.10.1.128", "Apple", "1.4.0", True))
        self.assertEqual(fr["last_seen"], "2026-01-01T00:00:00Z")
        self.assertNotIn("fingerprint", fr)
        self.assertFalse(net["border_routers"][1]["online"])

    def test_matter_error_is_reported_not_zero(self):
        out = reads.thread_networks(THREAD, matter_error="404")
        self.assertIsNone(out["matter_nodes"])
        self.assertEqual(out["errors"], {"matter_nodes": "404"})


# Legacy rest/setting, rest/wlanconf, rest/portconf and stat/device shapes.
SEC_NETWORKCONF = {"data": [
    {"_id": "n-trusted", "name": "Trusted", "purpose": "corporate", "enabled": True},
    {"_id": "n-iot", "name": "IOT", "purpose": "corporate", "enabled": True,
     "vlan_enabled": True, "vlan": 70},
    {"_id": "n-cam", "name": "Cameras", "purpose": "corporate", "enabled": True,
     "vlan_enabled": True, "vlan": 40},
    {"_id": "n-guest", "name": "Guest", "purpose": "guest", "enabled": True,
     "vlan_enabled": True, "vlan": 20},
    {"_id": "n-wan", "name": "Fiber", "purpose": "wan"},
]}
SEC_SETTINGS = {"data": [
    {"key": "ips", "ips_mode": "ips", "enabled_networks": ["n-trusted", "n-iot", "n-cam", "n-guest"],
     "enabled_categories": ["a", "b"], "honeypot_enabled": True, "dns_filtering": True},
    {"key": "ips_suppression", "alerts": [], "whitelist": [{"x": 1}]},
    {"key": "mgmt", "auto_upgrade_hour": 3, "debug_tools_enabled": False,
     "x_ssh_password": "ssh-root-secret", "x_ssh_keys": ["ssh-ed25519 AAAA fixture"]},
    {"key": "usg", "upnp_enabled": False, "upnp_nat_pmp_enabled": False},
    {"key": "teleport", "enabled": True, "subnet_cidr": "10.10.99.1/24"},
    {"key": "ssl_inspection", "state": "off"},
    {"key": "radius", "x_secret": SECRETS[2]},
]}
SEC_WLAN = {"data": [
    {"name": "Home", "enabled": True, "networkconf_id": "n-trusted", "security": "wpapsk",
     "wpa_mode": "wpa2", "wpa3_support": True, "wpa3_transition": True, "pmf_mode": "optional",
     "l2_isolation": False, "x_passphrase": SECRETS[1]},
    {"name": "Guest", "enabled": True, "networkconf_id": "n-guest", "security": "wpapsk",
     "pmf_mode": "optional", "l2_isolation": True, "is_guest": True, "x_passphrase": SECRETS[1]},
    {"name": "IoT", "enabled": True, "networkconf_id": "n-iot", "security": "wpapsk",
     "wpa_mode": "wpa2", "pmf_mode": "disabled"},
]}
SEC_PORTCONF = {"data": [
    {"_id": "pc-cam", "name": "Camera", "forward": "customize",
     "native_networkconf_id": "n-cam", "tagged_vlan_mgmt": "block_all", "poe_mode": "auto"},
]}
SW, GW, AP = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
SEC_DEVICES = {"data": [
    {"name": "GW", "mac": GW, "type": "udm", "model": "GATEWAY", "version": "6.0.0",
     "upgradable": False, "uplink": {"port_idx": 10},
     "port_table": [
         {"port_idx": 1, "up": False, "forward": "all", "network_name": "lan", "enable": True},
         {"port_idx": 9, "up": False, "forward": "all", "network_name": "wan2", "enable": True},
         {"port_idx": 10, "up": True, "forward": "all", "network_name": "wan", "is_uplink": True},
         {"port_idx": 11, "up": True, "forward": "all", "network_name": "lan"}]},
    {"name": "SW", "mac": SW, "type": "usw", "model": "SWITCH", "version": "7.1.0",
     "upgradable": True, "uplink": {"uplink_mac": GW, "uplink_remote_port": 11, "port_idx": 25},
     "port_overrides": [
         {"port_idx": 3, "forward": "customize", "native_networkconf_id": "n-cam",
          "tagged_vlan_mgmt": "auto", "poe_mode": "auto"},
         {"port_idx": 5, "portconf_id": "pc-cam"},
         {"port_idx": 7, "forward": "disabled"}],
     "port_table": [
         {"port_idx": 1, "up": True, "forward": "all", "port_poe": True},
         {"port_idx": 2, "up": True, "forward": "all"},
         {"port_idx": 3, "up": True, "forward": "customize", "native_networkconf_id": "n-cam",
          "tagged_vlan_mgmt": "auto", "port_poe": True},
         {"port_idx": 5, "up": True, "forward": "customize"},
         {"port_idx": 6, "up": False, "forward": "all"},
         {"port_idx": 7, "up": False, "forward": "disabled"},
         {"port_idx": 8, "up": False, "forward": "all", "enable": False},
         {"port_idx": 25, "up": True, "forward": "all"}]},
    {"name": "AP", "mac": AP, "type": "uap", "model": "AP", "version": "8.1.0",
     "upgradable": False, "uplink": {"uplink_mac": SW, "uplink_remote_port": 2, "port_idx": 1}},
]}


def _sec(**kw):
    return reads.security_settings(SEC_SETTINGS, SEC_WLAN, SEC_NETWORKCONF, SEC_PORTCONF,
                                   SEC_DEVICES, **kw)


class SecuritySettings(unittest.TestCase):
    def test_port_roles_and_effective_vlans(self):
        rows = {(r["device"], r["port"]): r for r in _sec(section="ports")["ports"]}
        self.assertEqual(rows[("GW", 10)]["role"], "wan")
        self.assertEqual(rows[("GW", 9)]["role"], "wan")
        self.assertEqual(rows[("GW", 11)]["role"], "link:SW")
        self.assertEqual(rows[("SW", 2)]["role"], "link:AP")
        self.assertEqual(rows[("SW", 25)]["role"], "uplink")
        self.assertEqual(rows[("SW", 3)], {"device": "SW", "port": 3, "up": True, "role": "access",
                                           "native": "Cameras", "tagged": "allow_all",
                                           "poe": "auto"})
        # Profile supplies native and tagged when the port_table row does not.
        self.assertEqual((rows[("SW", 5)]["native"], rows[("SW", 5)]["tagged"],
                          rows[("SW", 5)]["profile"]), ("Cameras", "block_all", "Camera"))
        self.assertEqual(rows[("SW", 1)]["native"], "Trusted")
        self.assertEqual(rows[("SW", 7)]["tagged"], "none")
        self.assertEqual(rows[("SW", 8)]["tagged"], "none")

    def test_port_findings_skip_links_wan_and_disabled(self):
        out = _sec()
        self.assertIn("GW: unused ports 1 are enabled", out["findings"])
        self.assertIn("SW: unused ports 6 are enabled", out["findings"])
        self.assertIn("SW: access ports 1, 3, 6 carry all tagged VLANs", out["findings"])
        self.assertEqual(out["ports_summary"]["unused_enabled"], {"GW": "1", "SW": "6"})
        self.assertNotIn("ports", out)
        # WAN 9/10 and the link to SW (11) are not access ports.
        self.assertEqual([f for f in out["findings"] if f.startswith("GW:")],
                         ["GW: unused ports 1 are enabled", "GW: access ports 1 carry all tagged VLANs"])

    def test_redundant_inter_switch_link_is_a_link_on_both_ends(self):
        # XG 12 <-> PM 25 is the primary link, XG 5 <-> PM 20 the standby
        # (STP alternate/discarding at the PM end). The PM's `uplink` names port_idx 25 but a
        # stale uplink_remote_port 5, so uplink data alone marked XG 12 and PM 20 as access.
        xg, pm, host = "02:00:00:00:00:10", "02:00:00:00:00:1A", "02:00:00:00:00:99"
        devices = {"data": [
            {"name": "XG", "mac": xg, "type": "usw", "uplink": {"port_idx": 11},
             "lldp_table": [
                 {"local_port_idx": 1, "chassis_id": host},
                 {"local_port_idx": 5, "chassis_id": pm.lower(), "port_id": "Port 20"},
                 {"local_port_idx": 12, "chassis_id": pm.lower(), "port_id": "Port 25"}],
             "port_table": [
                 {"port_idx": 1, "up": True, "forward": "all", "stp_state": "forwarding"},
                 {"port_idx": 5, "up": True, "forward": "all", "stp_state": "forwarding"},
                 {"port_idx": 11, "up": True, "forward": "all", "is_uplink": True},
                 {"port_idx": 12, "up": True, "forward": "all", "stp_state": "forwarding"}]},
            {"name": "PM", "mac": pm, "type": "usw",
             "uplink": {"uplink_mac": xg, "uplink_remote_port": 5, "port_idx": 25},
             "lldp_table": [
                 {"local_port_idx": 20, "chassis_id": xg.upper(), "port_id": "Port 5"},
                 {"local_port_idx": 25, "chassis_id": xg, "port_id": "Port 12"}],
             "port_table": [
                 {"port_idx": 3, "up": True, "forward": "all", "stp_state": "forwarding"},
                 {"port_idx": 20, "up": True, "forward": "all", "stp_role": "alternate",
                  "stp_state": "discarding", "stp_bridge_id": xg},
                 {"port_idx": 25, "up": True, "forward": "all", "is_uplink": True,
                  "stp_state": "forwarding"}]},
        ]}
        out = reads.security_settings(SEC_SETTINGS, SEC_WLAN, SEC_NETWORKCONF, SEC_PORTCONF,
                                      devices, section="ports")
        rows = {(r["device"], r["port"]): r for r in out["ports"]}
        self.assertEqual(rows[("XG", 5)]["role"], "link:PM")
        self.assertEqual(rows[("XG", 12)]["role"], "link:PM")
        self.assertEqual(rows[("PM", 20)]["role"], "link:XG")
        self.assertEqual(rows[("PM", 20)]["stp"], "discarding")
        self.assertEqual(rows[("PM", 25)]["role"], "uplink")
        self.assertNotIn("stp", rows[("XG", 12)])
        # A non-UniFi LLDP neighbour (a server) leaves the port an access port.
        self.assertEqual(rows[("XG", 1)]["role"], "access")
        self.assertEqual(out["ports_summary"]["access_allow_all_tagged"], {"PM": "3", "XG": "1"})
        self.assertEqual(sorted(f for f in out["findings"] if "tagged" in f),
                         ["PM: access ports 3 carry all tagged VLANs",
                          "XG: access ports 1 carry all tagged VLANs"])

    def test_stp_bridge_of_a_unifi_switch_marks_a_link_without_lldp(self):
        a, b = "02:00:00:00:00:20", "02:00:00:00:00:21"
        devices = {"data": [
            {"name": "A", "mac": a, "port_table": [
                {"port_idx": 7, "up": True, "forward": "all", "stp_state": "blocking",
                 "stp_bridge_id": b},
                {"port_idx": 8, "up": True, "forward": "all", "stp_bridge_id": a}]},
            {"name": "B", "mac": b},
        ]}
        rows = {(r["device"], r["port"]): r for r in reads.security_settings(
            SEC_SETTINGS, SEC_WLAN, SEC_NETWORKCONF, SEC_PORTCONF, devices,
            section="ports")["ports"]}
        self.assertEqual((rows[("A", 7)]["role"], rows[("A", 7)]["stp"]), ("link:B", "blocking"))
        # Its own bridge id is not a neighbour.
        self.assertEqual(rows[("A", 8)]["role"], "access")

    def test_ips_wifi_devices_and_notes(self):
        out = _sec()
        self.assertEqual(out["ips"]["mode"], "ips")
        self.assertEqual(out["ips"]["networks_not_covered"], [])
        self.assertEqual(out["ips"]["allow_list_entries"], 1)
        self.assertEqual(out["notes"], ["Teleport VPN is on (10.10.99.1/24)"])
        self.assertIn("SW has a firmware update available (7.1.0)", out["findings"])
        wifi = {w["name"]: w for w in out["wifi"]}
        self.assertTrue(wifi["Guest"]["client_isolation"])
        self.assertEqual(wifi["IoT"]["pmf"], "disabled")
        self.assertEqual(out["gateway"]["ssh"], "not exposed to an API key; check in the UI")

    def test_problem_settings_become_findings(self):
        settings = {"data": [dict(s) for s in SEC_SETTINGS["data"]]}
        settings["data"][0].update(ips_mode="ids", enabled_networks=["n-trusted"])
        settings["data"][3].update(upnp_enabled=True)
        wlan = {"data": [dict(w) for w in SEC_WLAN["data"]]}
        wlan["data"][1]["l2_isolation"] = False
        wlan["data"][2]["security"] = "open"
        out = reads.security_settings(settings, wlan, SEC_NETWORKCONF, SEC_PORTCONF, SEC_DEVICES)
        for expected in ("IPS mode is 'ids', not 'ips' (notify and block)",
                         "IPS does not cover: Cameras, Guest, IOT",
                         "UPnP/NAT-PMP is on: LAN devices can open WAN ports",
                         "SSID IoT is open (no encryption)",
                         "Guest SSID Guest has client isolation off"):
            self.assertIn(expected, out["findings"])

    def test_sections_and_no_secret_leaves(self):
        for section in reads.SECURITY_SECTIONS:
            out = _sec(section=section)
            self.assertIn(section, out)
            self.assertIn("findings", out)
        with self.assertRaises(ValueError):
            _sec(section="admins")
        blob = json.dumps(_sec()) + json.dumps(_sec(section="ports"))
        for secret in (*SECRETS, "ssh-root-secret", "ssh-ed25519 AAAA fixture"):
            self.assertNotIn(secret, blob)
        self.assertNotIn('"x_', blob)


class ClientPaging(unittest.TestCase):
    def _client(self):
        try:
            import requests  # noqa: F401
        except ImportError:
            self.skipTest("requests not installed")
        spec = importlib.util.spec_from_file_location(
            "tested_unifi_client_paging", IMAGE / "unifi_client.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.UnifiClient("https://unifi.invalid", "fixture")

    def test_get_all_reads_every_page(self):
        from unittest import mock
        client = self._client()
        pages = [{"offset": 0, "limit": 200, "count": 200, "totalCount": 310,
                  "data": [{"id": i} for i in range(200)]},
                 {"offset": 200, "limit": 200, "count": 110, "totalCount": 310,
                  "data": [{"id": i} for i in range(200, 310)]}]
        with mock.patch.object(client, "get", side_effect=pages) as get:
            out = client.get_all("/sites/s/firewall/policies")
        self.assertEqual(len(out), 310)
        self.assertEqual(get.call_args_list[1].kwargs["params"], {"limit": 200, "offset": 200})

    def test_get_all_refuses_a_short_read(self):
        from unittest import mock
        client = self._client()
        pages = [{"totalCount": 310, "data": [{"id": i} for i in range(200)]},
                 {"totalCount": 310, "data": []}]
        with mock.patch.object(client, "get", side_effect=pages):
            with self.assertRaises(ValueError):
                client.get_all("/x")

    def test_client_is_get_only(self):
        """No method sends anything but GET (the server is read-only)."""
        src = (IMAGE / "unifi_client.py").read_text()
        for verb in ("post", "put", "patch", "delete"):
            self.assertNotIn(f"self.s.{verb}(", src)
            self.assertNotIn(f"requests.{verb}(", src)


if __name__ == "__main__":
    unittest.main()
