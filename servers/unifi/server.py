"""MCP server for UniFi Network controllers via UniFi OS Integrations API.

Uses the UniFi OS Integrations API at /proxy/network/integration/v1/... with the
X-API-KEY header, and the same key on the legacy /proxy/network/api and v2
/proxy/network/v2/api surfaces for data v1 lacks. GET requests only. Used with
UniFi OS 6.0 and Network 11.1.
"""
import os, json, logging
from unifi_client import UnifiClient
import unifi_reads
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


URL = required("UNIFI_URL")
API_KEY = required("UNIFI_API_KEY")
VERIFY_TLS = os.getenv("VERIFY_TLS", "true").lower() == "true"

unifi = UnifiClient(URL, API_KEY, VERIFY_TLS)

# Loopback by default: this server does not authenticate its callers.
MCP_HOST = os.getenv("MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.getenv("MCP_PORT", "8080"))
mcp = FastMCP("UniFi", host=MCP_HOST, port=MCP_PORT,
              stateless_http=True, json_response=True,
              instructions="Read-only UniFi Network inspection: devices, clients, WAN status, sites, port forwards, "
                           "networks and VLANs, firewall policies (built-in ones included), DNS settings, Wi-Fi "
                           "broadcasts (SSIDs), Thread networks with their border routers, and security settings "
                           "(IPS, Wi-Fi PMF and client isolation, pending firmware, switch port VLANs). "
                           "Credentials such as WPA keys and RADIUS secrets are never returned.")

def _default_site_id() -> str:
    sites = unifi.get("/sites")
    items = sites.get("data", []) if isinstance(sites, dict) else sites
    if not items:
        raise Exception("No UniFi sites found")
    return items[0]["id"]

def _site_id_for(site_name: str) -> str:
    """Integrations v1 UUID of the site whose legacy NAME is site_name (first site if empty)."""
    if not site_name:
        return _default_site_id()
    sites = unifi.get("/sites")
    items = sites.get("data", []) if isinstance(sites, dict) else sites
    match = next((s for s in items if s.get("internalReference") == site_name), None)
    if not match:
        raise Exception(f"site {site_name!r} not found")
    return match["id"]

def _default_site_name() -> str:
    """Legacy-API site key: the site NAME, not the Integrations v1 UUID."""
    sites = unifi.get("/sites")
    items = sites.get("data", []) if isinstance(sites, dict) else sites
    if not items:
        raise Exception("No UniFi sites found")
    return items[0].get("internalReference") or "default"

@mcp.tool()
def list_sites() -> str:
    """List UniFi sites managed by this controller, with the Network application version.

    `network_application_version` (e.g. "11.1.61") comes from the Integrations `/info`
    endpoint; it is null with `version_error` set if that read fails.
    """
    try:
        out = unifi.get("/sites")
        out = out if isinstance(out, dict) else {"data": out}
        try:
            out["network_application_version"] = (unifi.get("/info") or {}).get("applicationVersion")
        except Exception as e:
            out["network_application_version"] = None
            out["version_error"] = str(e)
        return json.dumps(out)
    except Exception as e: return json.dumps({"error": str(e)})

@mcp.tool()
def list_devices(site_id: str = "") -> str:
    """List UniFi devices (UDM, APs, switches) with model, state, version, uptime.

    Args:
        site_id: Optional site ID; defaults to first site.
    """
    try:
        sid = site_id or _default_site_id()
        return json.dumps(unifi.get(f"/sites/{sid}/devices"))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_device(mac: str, site_id: str = "") -> str:
    """Get detailed info for a single device by MAC address.

    Args:
        mac: Device MAC (e.g. 'aa:bb:cc:dd:ee:ff')
        site_id: Optional site ID; defaults to first site.
    """
    try:
        sid = site_id or _default_site_id()
        devices = unifi.get(f"/sites/{sid}/devices")
        items = devices.get("data", []) if isinstance(devices, dict) else devices
        target = mac.lower().replace("-", ":")
        match = next((d for d in items if (d.get("macAddress","") or "").lower() == target), None)
        if not match:
            return json.dumps({"error": f"device {mac} not found"})
        return json.dumps(unifi.get(f"/sites/{sid}/devices/{match['id']}"))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_clients(site_id: str = "", limit: int = 200) -> str:
    """List active clients (connected devices) with IP, MAC, hostname.

    Args:
        site_id: Optional site ID; defaults to first site.
        limit: Max clients returned.
    """
    try:
        sid = site_id or _default_site_id()
        data = unifi.get(f"/sites/{sid}/clients", params={"limit": limit})
        return json.dumps(data)
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_wan_status(site_id: str = "") -> str:
    """Get WAN port status (link state, public IP, throughput) from the gateway device."""
    try:
        sid = site_id or _default_site_id()
        devices = unifi.get(f"/sites/{sid}/devices")
        items = devices.get("data", []) if isinstance(devices, dict) else devices
        # Find UDM Pro / Gateway (model starts with 'UDM' or has features.gateway)
        gw = next((d for d in items if "UDM" in (d.get("model","") or "") or "UGW" in (d.get("model","") or "")), None)
        if not gw:
            return json.dumps({"error": "no gateway device found"})
        full = unifi.get(f"/sites/{sid}/devices/{gw['id']}")
        keep = ["model", "name", "state", "macAddress", "ipAddress", "uplink",
                "interfaces", "wan", "wan1", "wan2"]
        summary = {k: full.get(k) for k in keep if k in full}
        return json.dumps(summary)
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_port_forwards(site_name: str = "") -> str:
    """List WAN port forward (NAT) rules.

    Each rule reports `enabled`. Treat that field as decisive: rules are
    commonly left in place but disabled, so the presence of a rule does NOT
    mean WAN forwarding is active for that port.

    Args:
        site_name: Optional site NAME (e.g. 'default'); defaults to first site.
                   This is the legacy site key, not the Integrations site UUID.
    """
    try:
        site = site_name or _default_site_name()
        data = unifi.get_legacy(f"/s/{site}/rest/portforward")
        items = data.get("data", []) if isinstance(data, dict) else (data or [])
        rules = [{
            "name": r.get("name"),
            "enabled": r.get("enabled"),
            "proto": r.get("proto"),
            "src": r.get("src"),
            "dst_port": r.get("dst_port"),
            "fwd": r.get("fwd"),
            "fwd_port": r.get("fwd_port"),
        } for r in items]
        return json.dumps({
            "count": len(rules),
            "enabled_count": sum(1 for r in rules if r.get("enabled")),
            "rules": rules,
        })
    except Exception as e:
        return json.dumps({"error": str(e)})

def _zones(site: str):
    """v2 firewall zones, or None on a controller without zone-based firewall."""
    try:
        return unifi.get_v2(f"/site/{site}/firewall/zone")
    except Exception as e:
        logger.info("firewall zones unavailable: %s", e)
        return None

@mcp.tool()
def list_networks(site_name: str = "") -> str:
    """List networks/VLANs: purpose, VLAN id, subnet, firewall zone, DHCP range and DNS servers.

    `dhcp.dns_servers` is "gateway" when the network hands out the gateway as its
    resolver, else the explicit servers clients receive. WAN rows show the WAN DNS
    servers instead. Credentials (PPPoE passwords, VPN keys) are never returned.

    Args:
        site_name: Optional site NAME (e.g. 'default'); defaults to first site.
    """
    try:
        site = site_name or _default_site_name()
        conf = unifi.get_legacy(f"/s/{site}/rest/networkconf")
        return json.dumps(unifi_reads.networks(conf, _zones(site)))
    except Exception as e:
        return json.dumps({"error": str(e)})

def _v1_names(sid: str) -> dict:
    """{id: name} for the ids a v1 policy can reference. Best effort: a list the
    controller does not answer leaves its ids raw rather than failing the read."""
    lists = []
    for path in ("networks", "wans", "vpn/site-to-site-tunnels", "vpn/servers",
                 "traffic-matching-lists"):
        try:
            lists.append(unifi.get_all(f"/sites/{sid}/{path}"))
        except Exception as e:
            logger.info("v1 %s unavailable for names: %s", path, e)
    return unifi_reads.v1_name_index(*lists)

@mcp.tool()
def list_firewall_policies(zone: str = "", name: str = "", site_name: str = "") -> str:
    """List firewall policies, including the controller's built-in ones (`built_in: true`).

    Each policy has action, enabled, source/destination zone and match, protocol and
    index. Built-in policies (e.g. a zone's "Allow Public DNS") are listed because they
    can let traffic bypass a custom block.

    Read from the official Integrations v1 API (`api: integration-v1`). v1 has no schedule
    field, so rows carry none. Only a 404 from v1 falls back to the v2 policy list, and only
    a 404 from v2 falls back to the legacy rule list (no built-ins, no zones).

    The full list is ~150 KB and one zone ~40 KB: narrow with zone AND name to check one
    rule family. `totals` counts every policy (all, built-in, disabled) whatever the filter.

    Args:
        zone: Optional zone name (e.g. 'Hotspot', 'Internal'); keeps policies whose source
              or destination is that zone.
        name: Optional case-insensitive substring of the policy name (e.g. 'DNS', 'Guest').
        site_name: Optional site NAME (e.g. 'default'); defaults to first site.
    """
    try:
        sid = _site_id_for(site_name)
        try:
            policies = unifi.get_all(f"/sites/{sid}/firewall/policies")
        except Exception as e:
            if not unifi_reads.legacy_fallback_allowed(e):
                return json.dumps({"error": f"v1 firewall policies unavailable: {e}",
                                   "fallback": "none: only a 404 falls back to v2"})
            logger.info("no v1 firewall policies (404), using v2: %s", e)
        else:
            zones = unifi.get_all(f"/sites/{sid}/firewall/zones")
            return json.dumps(unifi_reads.v1_firewall_policies(
                policies, zones, _v1_names(sid), zone, name))

        site = site_name or _default_site_name()
        conf = unifi.get_legacy(f"/s/{site}/rest/networkconf")
        try:
            policies = unifi.get_v2(f"/site/{site}/firewall-policies")
        except Exception as e:
            if not unifi_reads.legacy_fallback_allowed(e):
                # Not "this controller has no zones": say so rather than return the
                # legacy list, which is empty on a zone-based controller.
                return json.dumps({"error": f"zone-based firewall policies unavailable: {e}",
                                   "fallback": "none: only a 404 falls back to legacy rules"})
            logger.info("no zone-based policies (404), using legacy rules: %s", e)
            rules = unifi.get_legacy(f"/s/{site}/rest/firewallrule")
            out = unifi_reads.legacy_firewall_rules(rules, conf)
            if zone:
                out["zone_filter_ignored"] = "the legacy firewall model has no zones"
            if name:
                out["name_filter_ignored"] = "not applied to the legacy rule list"
            return json.dumps(out)
        out = unifi_reads.firewall_policies(policies, _zones(site), conf, zone, name)
        out["api"] = "v2"
        return json.dumps(out)
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_wifi_broadcasts(site_id: str = "") -> str:
    """List Wi-Fi broadcasts (SSIDs): enabled, network/VLAN, security type, bands (GHz), hotspot.

    Official Integrations v1 `wifi/broadcasts`. Passphrases and other credential fields are
    never returned. `bands_ghz` is null when the controller does not report bands.

    Args:
        site_id: Optional site ID; defaults to first site.
    """
    try:
        sid = site_id or _default_site_id()
        broadcasts = unifi.get_all(f"/sites/{sid}/wifi/broadcasts")
        try:
            networks = unifi.get_all(f"/sites/{sid}/networks")
        except Exception as e:
            logger.info("v1 networks unavailable for SSID names: %s", e)
            networks = []
        return json.dumps(unifi_reads.wifi_broadcasts(broadcasts, networks))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def list_thread_networks(site_name: str = "") -> str:
    """List Thread networks UniFi observes, their border routers (online, IP, Thread version)
    and the number of Matter nodes UniFi itself manages.

    UniFi only observes Thread: the network belongs to its controller (e.g. Apple Home), and
    devices commissioned there are not UniFi Matter nodes, so `devices` and `matter_nodes`
    can be 0 while the border routers are online. A border router going offline means
    Thread devices may have lost their route to the LAN.

    Args:
        site_name: Optional site NAME (e.g. 'default'); defaults to first site.
    """
    try:
        site = site_name or _default_site_name()
        networks = unifi.get_v2(f"/site/{site}/thread-networks")
        matter, matter_error = None, None
        try:
            matter = unifi.get_v2(f"/site/{site}/matter/nodes")
        except Exception as e:
            matter_error = str(e)
        return json.dumps(unifi_reads.thread_networks(networks, matter, matter_error))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_dns_settings(site_name: str = "") -> str:
    """Get DNS settings: DNS shield (encrypted DNS), content filtering and each network's resolvers.

    Each part is read separately; a part the controller does not expose is listed under
    `errors` instead of failing the whole call.

    Args:
        site_name: Optional site NAME (e.g. 'default'); defaults to first site.
    """
    try:
        site = site_name or _default_site_name()
        errors, parts = {}, {}
        for key, fetch in (
            ("settings", lambda: unifi.get_legacy(f"/s/{site}/rest/setting")),
            ("content_filtering", lambda: unifi.get_v2(f"/site/{site}/content-filtering")),
            ("networkconf", lambda: unifi.get_legacy(f"/s/{site}/rest/networkconf")),
        ):
            try:
                parts[key] = fetch()
            except Exception as e:
                errors[key] = str(e)
        return json.dumps(unifi_reads.dns_settings(zones=_zones(site), errors=errors, **parts))
    except Exception as e:
        return json.dumps({"error": str(e)})

@mcp.tool()
def get_security_settings(section: str = "", site_name: str = "") -> str:
    """Security settings for the UniFi audit, with deterministic `findings`.

    Sections: `ips` (mode, covered networks, categories, suppressions), `gateway` (UPnP,
    Teleport, SSL inspection, device auto-upgrade hour), `wifi` (per SSID: network,
    WPA2/WPA3, PMF, client isolation), `devices` (firmware `upgradable`), `ports` (every
    switch and gateway port: role access/uplink/link/wan, enabled, native network, tagged
    VLANs allow_all/block_all/custom, profile; a port whose LLDP neighbour or STP bridge is
    another UniFi device is a link, and `stp: discarding` marks a standby link). Without `section` every part but the
    per-port rows is returned (a `ports_summary` stands in for them, about 3 KB in all);
    pass section="ports" for the rows (about 8 KB).

    `findings` are plain checks: IPS not in block mode or missing a network, UPnP on, an open
    SSID, a guest SSID without client isolation, a firmware update available, unused access
    ports left enabled, access ports carrying all tagged VLANs. `notes` lists what is on but
    not wrong by itself (Teleport). Device and console SSH are not readable with an API key.

    Args:
        section: Optional: one of ips, gateway, wifi, devices, ports.
        site_name: Optional site NAME (e.g. 'default'); defaults to first site.
    """
    try:
        site = site_name or _default_site_name()
        parts = {}
        for key, path in (("settings", "rest/setting"), ("wlanconf", "rest/wlanconf"),
                          ("networkconf", "rest/networkconf"), ("portconf", "rest/portconf"),
                          ("devices", "stat/device")):
            parts[key] = unifi.get_legacy(f"/s/{site}/{path}")
        return json.dumps(unifi_reads.security_settings(section=section, **parts))
    except Exception as e:
        return json.dumps({"error": str(e)})

if __name__ == "__main__":
    logger.info(f"Starting UniFi MCP server on port {MCP_PORT} → {URL} (verify_tls={VERIFY_TLS})")
    mcp.run(transport="streamable-http")
