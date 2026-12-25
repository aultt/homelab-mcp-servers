"""Shape UniFi network, firewall, DNS, Wi-Fi and Thread reads for mcp-unifi.

Pure functions over the JSON the controller returns: no HTTP, no SDK, so the
unit tests run on a bare python3. Every function returns a slim projection,
and nothing here forwards a raw controller object, because those carry secrets
(WAN PPPoE passwords, RADIUS secrets, WPA passphrases, VPN keys).
"""
import datetime
import re

# Field names that hold credentials anywhere in a UniFi object. UniFi prefixes
# its stored secrets with x_ (x_passphrase, x_wan_password, x_ipsec_pre_shared_key,
# x_radius_secret, ...); the rest catches the unprefixed spellings.
SECRET_FIELD = re.compile(r"^x_|passphrase|password|secret|psk|private_key|pre_shared|token",
                          re.IGNORECASE)
REDACTED = "<redacted>"


def items(payload):
    """The list inside a legacy {meta, data} envelope, a v2 bare list or {data}."""
    if isinstance(payload, dict):
        payload = payload.get("data", [])
    return [i for i in (payload or []) if isinstance(i, dict)]


def redact(value):
    """Copy of value with every credential-named field replaced, at any depth."""
    if isinstance(value, dict):
        return {k: (REDACTED if SECRET_FIELD.search(str(k)) and v not in (None, "", [])
                    else redact(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def zone_index(zones):
    """{zone_id: name} and {network_id: zone name} from v2 firewall/zone."""
    by_id, by_network = {}, {}
    for z in items(zones):
        name = z.get("name") or z.get("zone_key") or z.get("_id")
        by_id[z.get("_id")] = name
        for nid in z.get("network_ids") or []:
            by_network[nid] = name
    return by_id, by_network


def _dns_servers(n, prefix):
    return [n[f"{prefix}{i}"] for i in range(1, 5) if n.get(f"{prefix}{i}")]


def networks(networkconf, zones=None):
    """One row per network: VLAN, subnet, zone, DHCP and the DNS it hands out."""
    _, zone_of_network = zone_index(zones or [])
    rows = []
    for n in items(networkconf):
        purpose = n.get("purpose")
        row = {
            "id": n.get("_id"),
            "name": n.get("name"),
            "purpose": purpose,
            "enabled": n.get("enabled", True),
            "vlan": n.get("vlan") if n.get("vlan_enabled") else None,
            "subnet": n.get("ip_subnet"),
            "zone": zone_of_network.get(n.get("_id")),
            "isolated": n.get("network_isolation_enabled"),
            "internet_access": n.get("internet_access_enabled"),
        }
        if purpose == "wan":
            row["wan"] = {
                "type": n.get("wan_type"),
                "networkgroup": n.get("wan_networkgroup"),
                "dns_preference": n.get("wan_dns_preference"),
                "dns_servers": _dns_servers(n, "wan_dns"),
            }
        else:
            dhcp_on = bool(n.get("dhcpd_enabled"))
            row["dhcp"] = {
                "enabled": dhcp_on,
                "range": [n.get("dhcpd_start"), n.get("dhcpd_stop")] if dhcp_on else None,
                # dhcpd_dns_enabled off means clients get the gateway as their resolver.
                "dns_servers": (_dns_servers(n, "dhcpd_dns_") if n.get("dhcpd_dns_enabled")
                                else "gateway"),
                "domain_name": n.get("domain_name"),
            }
        rows.append(row)
    rows.sort(key=lambda r: (r["purpose"] != "wan", r["vlan"] or 0, r["name"] or ""))
    return {"count": len(rows), "networks": rows}


def _endpoint(side, zone_names, network_names):
    side = side or {}
    out = {
        "zone": zone_names.get(side.get("zone_id"), side.get("zone_id")),
        "match": side.get("matching_target"),
    }
    if side.get("matching_target_type"):
        out["match_type"] = side["matching_target_type"]
    for key in ("ips", "client_macs", "web_domains", "app_ids", "app_category_ids",
                "region", "ip_group_id", "port_group_id"):
        if side.get(key):
            out[key] = side[key]
    if side.get("network_ids"):
        out["networks"] = [network_names.get(i, i) for i in side["network_ids"]]
    if side.get("port"):
        out["port"] = side["port"]
    if side.get("match_opposite_ips") or side.get("match_opposite_ports"):
        out["negated"] = True
    return out


def firewall_policies(policies, zones=None, networkconf=None, zone="", name=""):
    """Zone-based firewall policies, built-in ones included and flagged.

    zone filters on a source or destination zone name (case-insensitive); name keeps
    policies whose name contains it (case-insensitive). The full list is ~150 KB and one
    zone is still ~40 KB, past an agent's tool-result budget, so a caller checking one
    rule family narrows by both. `totals` always counts every policy, unfiltered, so a
    filtered reply still shows whether the policy set changed.
    """
    zone_names, _ = zone_index(zones or [])
    network_names = {n.get("_id"): n.get("name") for n in items(networkconf or [])}
    want = zone.strip().lower()
    want_name = name.strip().lower()
    rows = []
    totals = {"count": 0, "built_in": 0, "disabled": 0}
    for p in items(policies):
        totals["count"] += 1
        totals["built_in"] += 1 if p.get("predefined") else 0
        totals["disabled"] += 0 if p.get("enabled") else 1
        src = _endpoint(p.get("source"), zone_names, network_names)
        dst = _endpoint(p.get("destination"), zone_names, network_names)
        if want and want not in {str(src["zone"] or "").lower(), str(dst["zone"] or "").lower()}:
            continue
        if want_name and want_name not in str(p.get("name") or "").lower():
            continue
        rows.append({
            "id": p.get("_id"),
            "name": p.get("name"),
            "enabled": p.get("enabled"),
            "built_in": bool(p.get("predefined")),
            "action": p.get("action"),
            "index": p.get("index"),
            "protocol": p.get("protocol"),
            "ip_version": p.get("ip_version"),
            "source": src,
            "destination": dst,
            "connection_state": p.get("connection_state_type"),
            "schedule": (p.get("schedule") or {}).get("mode"),
            "logging": p.get("logging"),
            "description": p.get("description") or None,
        })
    rows.sort(key=lambda r: (str(r["source"]["zone"]), str(r["destination"]["zone"]),
                             r["index"] if isinstance(r["index"], int) else 1 << 30))
    return {
        "model": "zone-based",
        "zone_filter": zone or None,
        "name_filter": name or None,
        "totals": totals,
        "count": len(rows),
        "built_in_count": sum(1 for r in rows if r["built_in"]),
        "enabled_count": sum(1 for r in rows if r["enabled"]),
        "zones": sorted({str(n) for n in zone_names.values()}),
        "policies": rows,
    }


def legacy_firewall_rules(rules, networkconf=None):
    """Pre-zone firewall rules (rest/firewallrule), for controllers without zones."""
    network_names = {n.get("_id"): n.get("name") for n in items(networkconf or [])}
    rows = [{
        "id": r.get("_id"),
        "name": r.get("name"),
        "enabled": r.get("enabled"),
        "ruleset": r.get("ruleset"),
        "rule_index": r.get("rule_index"),
        "action": r.get("action"),
        "protocol": r.get("protocol"),
        "src": {k: r.get(k) for k in ("src_address", "src_firewallgroup_ids", "src_port")
                if r.get(k)} | ({"network": network_names.get(r["src_networkconf_id"],
                                                               r["src_networkconf_id"])}
                                if r.get("src_networkconf_id") else {}),
        "dst": {k: r.get(k) for k in ("dst_address", "dst_firewallgroup_ids", "dst_port")
                if r.get(k)} | ({"network": network_names.get(r["dst_networkconf_id"],
                                                               r["dst_networkconf_id"])}
                                if r.get("dst_networkconf_id") else {}),
        "logging": r.get("logging"),
    } for r in items(rules)]
    rows.sort(key=lambda r: (str(r["ruleset"]), r["rule_index"] or 0))
    # Legacy listings never include the controller's built-in rules.
    return {"model": "legacy", "count": len(rows),
            "note": "built-in rules are not listed on the legacy firewall model",
            "rules": rows}


# --- Integrations v1 firewall (official API; seen with Network 11.1) ---------------------
#
# Same output as firewall_policies() above so callers do not change, with these differences:
# ids are v1 ids (they differ from the v2 `_id`s); `match` is the v1 trafficFilter type
# (ANY, NETWORK, IP_ADDRESS, PORT, SITE_TO_SITE_VPN_TUNNEL, ...); built_in comes from
# metadata.origin (SYSTEM_DEFINED or DERIVED together match v2's `predefined`); and there is
# no `schedule`, because v1 does not expose one.

V1_BUILT_IN_ORIGINS = {"SYSTEM_DEFINED", "DERIVED"}
V1_IP_VERSION = {"IPV4_AND_IPV6": "BOTH"}


def v1_name_index(*lists):
    """{id: name} over any number of v1 lists (networks, WANs, VPN tunnels, matching lists)."""
    out = {}
    for lst in lists:
        for i in items(lst):
            if i.get("id"):
                out[i["id"]] = i.get("name") or i["id"]
    return out


def _v1_ports(port_filter):
    vals = []
    for p in (port_filter or {}).get("items") or []:
        if "value" in p:
            vals.append(str(p["value"]))
        elif "start" in p:
            vals.append(f"{p['start']}-{p.get('stop')}")
    return ",".join(vals) or None


def _v1_endpoint(side, zone_names, names):
    side = side or {}
    tf = side.get("trafficFilter") or {}
    out = {
        "zone": zone_names.get(side.get("zoneId"), side.get("zoneId")),
        "match": tf.get("type") or "ANY",
    }
    negated = False
    for key, value in tf.items():
        if key == "type" or not isinstance(value, dict):
            continue
        negated = negated or bool(value.get("matchOpposite"))
        if key == "networkFilter":
            out["networks"] = [names.get(i, i) for i in value.get("networkIds") or []]
        elif key == "ipAddressFilter":
            if value.get("trafficMatchingListId"):
                out["traffic_matching_list"] = names.get(value["trafficMatchingListId"],
                                                         value["trafficMatchingListId"])
            else:
                out["ips"] = [i.get("value") or f"{i.get('start')}-{i.get('stop')}"
                              for i in value.get("items") or []]
        elif key == "portFilter":
            if value.get("trafficMatchingListId"):
                out["port_matching_list"] = names.get(value["trafficMatchingListId"],
                                                      value["trafficMatchingListId"])
            else:
                out["port"] = _v1_ports(value)
        elif key == "siteToSiteVpnTunnelFilter":
            tid = value.get("siteToSiteVpnTunnelId")
            out["vpn_tunnel"] = names.get(tid, tid)
        else:
            # A filter kind this projection does not know (MAC, domain, app, region...):
            # pass it through rather than drop it, so a match is never silently widened.
            # Firewall policies carry no credentials, and redact() is applied anyway.
            out[key] = redact(value)
    if negated:
        out["negated"] = True
    return out


def _v1_protocol(scope):
    pf = (scope or {}).get("protocolFilter")
    if not pf:
        return "all"
    if pf.get("type") == "PRESET":
        proto = (pf.get("preset") or {}).get("name", "")
    elif pf.get("type") == "NAMED_PROTOCOL":
        proto = (pf.get("protocol") or {}).get("name", "")
    else:
        proto = str(pf.get("type", ""))
    proto = proto.lower()
    return f"!{proto}" if pf.get("matchOpposite") else proto


def _v1_connection_state(states):
    if not states:
        return "ALL"
    if set(states) == {"ESTABLISHED", "RELATED"}:
        return "RESPOND_ONLY"
    return "+".join(sorted(states))


def v1_firewall_policies(policies, zones=None, names=None, zone="", name=""):
    """Integrations v1 firewall/policies shaped like firewall_policies(); see the note above."""
    zone_names = v1_name_index(zones or [])
    names = names or {}
    want = zone.strip().lower()
    want_name = name.strip().lower()
    rows = []
    totals = {"count": 0, "built_in": 0, "disabled": 0}
    for p in items(policies):
        origin = (p.get("metadata") or {}).get("origin")
        built_in = origin in V1_BUILT_IN_ORIGINS
        totals["count"] += 1
        totals["built_in"] += 1 if built_in else 0
        totals["disabled"] += 0 if p.get("enabled") else 1
        src = _v1_endpoint(p.get("source"), zone_names, names)
        dst = _v1_endpoint(p.get("destination"), zone_names, names)
        if want and want not in {str(src["zone"] or "").lower(), str(dst["zone"] or "").lower()}:
            continue
        if want_name and want_name not in str(p.get("name") or "").lower():
            continue
        action = p.get("action") or {}
        scope = p.get("ipProtocolScope") or {}
        row = {
            "id": p.get("id"),
            "name": p.get("name"),
            "enabled": p.get("enabled"),
            "built_in": built_in,
            "origin": origin,
            "action": action.get("type"),
            "index": p.get("index"),
            "protocol": _v1_protocol(scope),
            "ip_version": V1_IP_VERSION.get(scope.get("ipVersion"), scope.get("ipVersion")),
            "source": src,
            "destination": dst,
            "connection_state": _v1_connection_state(p.get("connectionStateFilter")),
            "logging": p.get("loggingEnabled"),
            "description": p.get("description") or None,
        }
        if "allowReturnTraffic" in action:
            row["allow_return"] = action["allowReturnTraffic"]
        rows.append(row)
    rows.sort(key=lambda r: (str(r["source"]["zone"]), str(r["destination"]["zone"]),
                             r["index"] if isinstance(r["index"], int) else 1 << 30))
    return {
        "model": "zone-based",
        "api": "integration-v1",
        "zone_filter": zone or None,
        "name_filter": name or None,
        "totals": totals,
        "count": len(rows),
        "built_in_count": sum(1 for r in rows if r["built_in"]),
        "enabled_count": sum(1 for r in rows if r["enabled"]),
        "zones": sorted({str(n) for n in zone_names.values()}),
        "policies": rows,
    }


def wifi_broadcasts(broadcasts, networks=None):
    """One row per SSID (Integrations v1 wifi/broadcasts): network, security type, bands.

    Rows are projections; any credential-named field in the nested security or hotspot
    configuration is redacted. `bands_ghz` is null when the controller does not report it
    (e.g. an IOT_OPTIMIZED broadcast).
    """
    nets = items(networks or [])
    net_names = {n.get("id"): n.get("name") for n in nets}
    native = next((n.get("name") for n in nets if n.get("default")), None)
    rows = []
    for b in items(broadcasts):
        net = b.get("network") or {}
        if net.get("type") == "NATIVE":
            network = native or "native"
        else:
            network = net_names.get(net.get("networkId"), net.get("networkId"))
        sec = b.get("securityConfiguration") or {}
        row = {
            "name": b.get("name"),
            "type": b.get("type"),
            "enabled": b.get("enabled"),
            "network": network,
            "security": sec.get("type"),
            "bands_ghz": b.get("broadcastingFrequenciesGHz"),
            "hotspot": "hotspotConfiguration" in b,
        }
        extra_sec = {k: v for k, v in sec.items() if k != "type"}
        if extra_sec:
            row["security_options"] = redact(extra_sec)
        if b.get("hotspotConfiguration"):
            row["hotspot_options"] = redact(b["hotspotConfiguration"])
        rows.append(row)
    rows.sort(key=lambda r: str(r["name"]))
    return {"count": len(rows), "enabled_count": sum(1 for r in rows if r["enabled"]),
            "broadcasts": rows}


def _ms_iso(ms):
    if not isinstance(ms, (int, float)):
        return None
    return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def thread_networks(networks, matter_nodes=None, matter_error=None):
    """Thread networks and their border routers (v2 thread-networks), plus the Matter node count.

    UniFi only observes these: the Thread network belongs to its controller (such as Apple
    Home), and a device commissioned there is not a UniFi Matter node. `online` is the
    controller's `fresh` flag, the UI's "Online".
    """
    rows = []
    for n in items(networks):
        routers = [{
            "name": r.get("name"),
            "host": r.get("host"),
            "ip": r.get("ip"),
            "vendor": r.get("vendor_name") or r.get("vendor"),
            "model": r.get("model_name"),
            "thread_version": r.get("thread_version"),
            "domain": r.get("domain_name"),
            "online": bool(r.get("fresh")),
            "first_seen": _ms_iso(r.get("first_seen_at")),
            "last_seen": _ms_iso(r.get("last_seen_at")),
        } for r in n.get("border_routers") or [] if isinstance(r, dict)]
        rows.append({
            "name": n.get("name"),
            "controller": n.get("controller"),
            "channel": n.get("channel"),
            "devices": n.get("devices"),
            "fabrics": len(n.get("fabrics") or []),
            "extended_pan_id": n.get("extended_pan_id"),
            "last_seen": _ms_iso(n.get("last_seen_at")),
            "border_routers": routers,
            "border_routers_online": sum(1 for r in routers if r["online"]),
        })
    out = {"count": len(rows), "networks": rows}
    if matter_error:
        out["matter_nodes"] = None
        out["errors"] = {"matter_nodes": matter_error}
    else:
        out["matter_nodes"] = len(items(matter_nodes or []))
    return out


DNS_SETTING_KEY = re.compile(r"doh|dns|content_filter|ad_block", re.IGNORECASE)


def dns_settings(settings=None, content_filtering=None, networkconf=None, zones=None, errors=None):
    """Encrypted DNS (DNS shield), content filtering and the resolvers each network uses."""
    out = {}
    if settings is not None:
        rows = [redact({k: v for k, v in s.items() if k not in ("_id", "site_id")})
                for s in items(settings) if DNS_SETTING_KEY.search(str(s.get("key", "")))]
        out["settings"] = sorted(rows, key=lambda s: str(s.get("key")))
        doh = next((s for s in rows if s.get("key") == "doh"), None)
        out["dns_shield"] = ({"state": doh.get("state"),
                              "servers": doh.get("server_names") or [],
                              "custom_servers": doh.get("custom_servers") or []}
                             if doh else None)
    if content_filtering is not None:
        names = {n.get("_id"): n.get("name") for n in items(networkconf or [])}
        out["content_filtering"] = [{
            "name": p.get("name"),
            "enabled": p.get("enabled"),
            "networks": [names.get(i, i) for i in p.get("network_ids") or []],
            "client_count": len(p.get("client_macs") or []),
            "categories": p.get("categories") or [],
            "safe_search": p.get("safe_search") or [],
            "blocked_domains": p.get("block_list") or p.get("blocked_domains") or [],
            "allowed_domains": p.get("allow_list") or p.get("allowed_domains") or [],
        } for p in items(content_filtering)]
    if networkconf is not None:
        out["resolvers"] = [{
            "network": r["name"],
            "vlan": r["vlan"],
            "zone": r["zone"],
            "dns_servers": (r.get("dhcp") or {}).get("dns_servers")
                            if r["purpose"] != "wan" else r["wan"]["dns_servers"],
            **({"wan_dns_preference": r["wan"]["dns_preference"]} if r["purpose"] == "wan" else {}),
        } for r in networks(networkconf, zones)["networks"]]
    if errors:
        out["errors"] = errors
    return out


SECURITY_SECTIONS = ("ips", "gateway", "wifi", "devices", "ports")

# A port's `forward` / `tagged_vlan_mgmt` as the UI names it: what tagged VLANs a port carries.
_TAGGED = {"auto": "allow_all", "block_all": "block_all", "custom": "custom"}


def _setting(settings, key):
    return next((s for s in items(settings) if s.get("key") == key), {})


def _tagged_vlans(forward, tagged_vlan_mgmt):
    """Tagged VLANs a port carries: allow_all, block_all, custom, or none when disabled."""
    if forward == "disabled":
        return "none"
    if forward == "all":
        return "allow_all"
    if forward == "native":
        return "block_all"
    return _TAGGED.get(tagged_vlan_mgmt, tagged_vlan_mgmt)


def _ranges(nums):
    """[1,2,3,5] -> "1-3, 5" for compact port lists."""
    out, nums = [], sorted(nums)
    for n in nums:
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return ", ".join(f"{a}" if a == b else f"{a}-{b}" for a, b in out)


STP_BLOCKED = ("discarding", "blocking", "listening", "learning")


def security_settings(settings=None, wlanconf=None, networkconf=None, portconf=None,
                      devices=None, section=""):
    """Security-relevant Network settings, with deterministic findings.

    Reads legacy rest/setting (ips, ips_suppression, mgmt, usg, teleport, ssl_inspection),
    rest/wlanconf, rest/networkconf, rest/portconf and stat/device. Every value is a named
    field: no raw controller object leaves, so WPA passphrases, RADIUS secrets and x_* fields
    cannot. Device and console SSH are not readable with an API key (mgmt omits its x_ssh_*
    fields), so they are reported as not exposed.

    A port's effective setting is its port_table row (which carries overridden native and
    tagged VLANs), else its override, else its port profile, else the controller default
    (forward all on the default network). Ports that are a device's own uplink, that another
    UniFi device uplinks into, or that are WAN ports are links, not access ports. So is a port
    whose LLDP neighbour (lldp_table chassis_id) or STP designated bridge (stp_bridge_id) is
    another UniFi device: a redundant inter-switch link that spanning tree is not using as the
    uplink right now is still a link, and its row says `stp: discarding` while it stands by.
    """
    net_by_id = {n.get("_id"): n for n in items(networkconf)}
    net_name = {i: n.get("name") for i, n in net_by_id.items()}
    default_net = next((n.get("name") for n in net_by_id.values()
                        if n.get("purpose") == "corporate" and not n.get("vlan_enabled")
                        and not n.get("vlan")), None)
    findings, notes, out = [], [], {}

    ips = _setting(settings, "ips")
    supp = _setting(settings, "ips_suppression")
    lan_nets = [n for n in net_by_id.values()
                if n.get("purpose") in ("corporate", "guest") and n.get("enabled", True)]
    covered = set(ips.get("enabled_networks") or [])
    uncovered = sorted(str(n.get("name")) for n in lan_nets if n.get("_id") not in covered)
    out["ips"] = {
        "mode": ips.get("ips_mode"),
        "networks": sorted(str(net_name.get(i, i)) for i in covered),
        "networks_not_covered": uncovered,
        "enabled_categories": len(ips.get("enabled_categories") or []),
        "honeypot_enabled": ips.get("honeypot_enabled"),
        "dns_filtering": ips.get("dns_filtering"),
        "ad_blocking_enabled": ips.get("ad_blocking_enabled"),
        "endpoint_scanning": ips.get("endpoint_scanning"),
        "suppressed_alerts": len(supp.get("alerts") or []),
        "allow_list_entries": len(supp.get("whitelist") or []),
    }
    if ips.get("ips_mode") != "ips":
        findings.append(f"IPS mode is {ips.get('ips_mode')!r}, not 'ips' (notify and block)")
    if uncovered:
        findings.append("IPS does not cover: " + ", ".join(uncovered))

    mgmt, usg = _setting(settings, "mgmt"), _setting(settings, "usg")
    teleport, ssl = _setting(settings, "teleport"), _setting(settings, "ssl_inspection")
    out["gateway"] = {
        "upnp_enabled": usg.get("upnp_enabled"),
        "upnp_nat_pmp_enabled": usg.get("upnp_nat_pmp_enabled"),
        "teleport_enabled": teleport.get("enabled"),
        "teleport_subnet": teleport.get("subnet_cidr"),
        "ssl_inspection": ssl.get("state"),
        "device_auto_upgrade_hour": mgmt.get("auto_upgrade_hour"),
        "debug_tools_enabled": mgmt.get("debug_tools_enabled"),
        "ssh": "not exposed to an API key; check in the UI",
    }
    if usg.get("upnp_enabled") or usg.get("upnp_nat_pmp_enabled"):
        findings.append("UPnP/NAT-PMP is on: LAN devices can open WAN ports")
    if teleport.get("enabled"):
        notes.append(f"Teleport VPN is on ({teleport.get('subnet_cidr')})")

    wifi = []
    for w in items(wlanconf):
        row = {
            "name": w.get("name"),
            "enabled": w.get("enabled"),
            "network": net_name.get(w.get("networkconf_id"), default_net),
            "security": w.get("security"),
            "wpa_mode": w.get("wpa_mode"),
            "wpa3": bool(w.get("wpa3_support")),
            "wpa3_transition": bool(w.get("wpa3_transition")),
            "pmf": w.get("pmf_mode"),
            "client_isolation": bool(w.get("l2_isolation")),
            "guest": bool(w.get("is_guest")),
            "hidden": bool(w.get("hide_ssid")),
        }
        wifi.append(row)
        if row["enabled"] and row["security"] == "open":
            findings.append(f"SSID {row['name']} is open (no encryption)")
        if row["enabled"] and row["guest"] and not row["client_isolation"]:
            findings.append(f"Guest SSID {row['name']} has client isolation off")
    out["wifi"] = sorted(wifi, key=lambda r: str(r["name"]))

    devs = items(devices)
    profiles = {p.get("_id"): p for p in items(portconf)}
    links = {}  # (mac, port_idx) -> name of the device on the other end
    dev_name = {str(d.get("mac") or "").lower(): d.get("name") for d in devs if d.get("mac")}
    for d in devs:
        up = d.get("uplink") or {}
        if up.get("uplink_mac") and up.get("uplink_remote_port") is not None:
            links[(str(up["uplink_mac"]).lower(), up["uplink_remote_port"])] = d.get("name")
        # A device's `uplink` names only the link spanning tree uses now (and the controller
        # can leave uplink_remote_port stale), so a redundant inter-switch link would read as
        # an access port. LLDP sees every cabled neighbour: a UniFi one makes the port a link.
        mac = str(d.get("mac") or "").lower()
        for n in d.get("lldp_table") or []:
            peer = dev_name.get(str(n.get("chassis_id") or "").lower())
            if peer and n.get("local_port_idx") is not None and peer != d.get("name"):
                links.setdefault((mac, n["local_port_idx"]), peer)
    out["devices"] = sorted(({"name": d.get("name"), "model": d.get("model"),
                              "version": d.get("version"), "upgradable": bool(d.get("upgradable"))}
                             for d in devs), key=lambda r: str(r["name"]))
    for d in out["devices"]:
        if d["upgradable"]:
            findings.append(f"{d['name']} has a firmware update available ({d['version']})")

    ports, open_unused, allow_all = [], {}, {}
    for d in devs:
        table = d.get("port_table") or []
        if not table:
            continue
        overrides = {o.get("port_idx"): o for o in d.get("port_overrides") or []}
        own_uplink = (d.get("uplink") or {}).get("port_idx")
        for p in table:
            idx = p.get("port_idx")
            o = overrides.get(idx, {})
            prof = profiles.get(o.get("portconf_id") or p.get("portconf_id"), {})
            forward = p.get("forward") or o.get("forward") or prof.get("forward") or "all"
            native_id = (p.get("native_networkconf_id") or o.get("native_networkconf_id")
                         or prof.get("native_networkconf_id"))
            tagged = _tagged_vlans(forward, p.get("tagged_vlan_mgmt") or o.get("tagged_vlan_mgmt")
                                   or prof.get("tagged_vlan_mgmt"))
            if p.get("enable") is False or p.get("enabled") is False:
                forward, tagged = "disabled", "none"
            wan = str(p.get("network_name") or "").startswith("wan")
            mac = str(d.get("mac") or "").lower()
            bridge = str(p.get("stp_bridge_id") or "").lower()
            peer = links.get((mac, idx)) or (dev_name.get(bridge) if bridge != mac else None)
            role = ("wan" if wan else "uplink" if (p.get("is_uplink") or idx == own_uplink)
                    else f"link:{peer}" if peer else "access")
            row = {"device": d.get("name"), "port": idx, "up": bool(p.get("up")), "role": role,
                   "native": net_name.get(native_id, default_net) if forward != "disabled" else None,
                   "tagged": tagged, "profile": prof.get("name"),
                   # Only a blocked port says so: a standby link reads as `discarding`.
                   "stp": p.get("stp_state") if p.get("stp_state") in STP_BLOCKED else None,
                   "poe": (o.get("poe_mode") or prof.get("poe_mode") or "auto")
                   if p.get("port_poe") else None}
            # Compact rows (about 60 ports must fit an 8 KB tool result): drop empty fields;
            # `tagged: none` already says the port is disabled.
            ports.append({k: v for k, v in row.items() if v is not None})
            if role != "access" or forward == "disabled":
                continue
            if not row["up"]:
                open_unused.setdefault(d.get("name"), []).append(idx)
            if tagged == "allow_all":
                allow_all.setdefault(d.get("name"), []).append(idx)
    for name, idxs in sorted(open_unused.items()):
        findings.append(f"{name}: unused ports {_ranges(idxs)} are enabled")
    for name, idxs in sorted(allow_all.items()):
        findings.append(f"{name}: access ports {_ranges(idxs)} carry all tagged VLANs")
    out["ports"] = ports
    out["ports_summary"] = {
        "access_ports": sum(1 for r in ports if r["role"] == "access"),
        "unused_enabled": {k: _ranges(v) for k, v in sorted(open_unused.items())},
        "access_allow_all_tagged": {k: _ranges(v) for k, v in sorted(allow_all.items())},
    }

    if section:
        if section not in SECURITY_SECTIONS:
            raise ValueError(f"section must be one of {', '.join(SECURITY_SECTIONS)}")
        body = {section: out[section]}
        if section == "ports":
            body["ports_summary"] = out["ports_summary"]
    else:
        body = {k: v for k, v in out.items() if k != "ports"}
    return {"findings": findings, "notes": notes, **body}


def legacy_fallback_allowed(exc):
    """Fall back to rest/firewallrule only when the controller has no zone-based policies.

    That is a 404 from v2 firewall-policies. A timeout, a 401/403 or a 5xx means the
    controller did not answer the question, and the legacy list is empty on a
    zone-based controller, so falling back would
    report "no rules" instead of an error.
    """
    return getattr(exc, "status", None) == 404
