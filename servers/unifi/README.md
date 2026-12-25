# UniFi Network

Devices, clients, WAN state, networks, firewall policies, DNS, Wi-Fi and a security summary.
Read-only; part of [homelab-mcp-servers](../../README.md).

⚠️ The server does not check who is calling. Keep it on loopback: see
[How it works, and where it stops](../../README.md#how-it-works-and-where-it-stops).

## Tools

| Tool | What it returns |
|---|---|
| `list_sites` | List UniFi sites managed by this controller, with the Network application version |
| `list_devices` | List UniFi devices (UDM, APs, switches) with model, state, version, uptime |
| `get_device` | Get detailed info for a single device by MAC address |
| `list_clients` | List active clients (connected devices) with IP, MAC, hostname |
| `get_wan_status` | Get WAN port status (link state, public IP, throughput) from the gateway device |
| `list_port_forwards` | List WAN port forward (NAT) rules |
| `list_networks` | List networks/VLANs: purpose, VLAN id, subnet, firewall zone, DHCP range and DNS servers |
| `list_firewall_policies` | List firewall policies, including the controller's built-in ones (`built_in: true`) |
| `list_wifi_broadcasts` | List Wi-Fi broadcasts (SSIDs): enabled, network/VLAN, security type, bands (GHz), hotspot |
| `list_thread_networks` | List Thread networks UniFi observes, their border routers (online, IP, Thread version) and the number of Matter nodes UniFi itself manages |
| `get_dns_settings` | Get DNS settings: DNS shield (encrypted DNS), content filtering and each network's resolvers |
| `get_security_settings` | Security settings for the UniFi audit, with deterministic `findings` |

## Settings

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `UNIFI_URL` | yes |  | Base URL of the UniFi OS console |
| `UNIFI_API_KEY` | yes |  | API key |
| `VERIFY_TLS` | no | `true` | `false` skips certificate checks |

`MCP_HOST` (default `127.0.0.1`; `0.0.0.0` in the image), `MCP_PORT` (default `8080`) and `LOG_LEVEL` work as in every server.

## Credential

⚠️ An API key made on the console can do whatever its owner can. The server sends only `GET` requests, but the key itself is not read-only: store it like an administrator password.

## Limits

- Passphrases, RADIUS secrets and similar fields are removed from every answer that can hold them. Client names, MAC and IP addresses are returned.
- Several tools use UniFi's undocumented endpoints, which can change with a Network update.
- A private CA: set `REQUESTS_CA_BUNDLE` to its PEM file rather than turning verification off.
