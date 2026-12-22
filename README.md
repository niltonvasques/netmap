# netmap: homelab network map

Discovers your LAN with standard Linux tools and renders it as an interactive graph.
Run more scans against any node to add detail, and keep notes on each device. A
rule engine flags weak points (exposed DBs, telnet/FTP/VNC, cleartext admin UIs, SMB
signing, outdated SSH, CVEs, unknown devices, double NAT, single points of failure…).

![netmap showing a LAN map with a selected camera and its weak points](docs/screenshot.png)

```bash
./run.sh                 # http://127.0.0.1:8765
./run.sh --host 0.0.0.0  # expose to LAN (no auth! only on trusted networks)
```

Requires `nmap`, `iproute2`, `ping`. Optional: `tracepath`, `docker`, `tailscale`.

## Scans

| Scan | Tools | Notes |
|---|---|---|
| Discover | `ping` sweep + `nmap -sn` + `ip neigh` (ARP cache) + rDNS | The ping sweep fills the kernel ARP table, so hosts that drop ICMP are still found unprivileged |
| Ports: quick / standard / full / udp | `nmap -sT/-sS`, `-sV` | full = all 65535 ports and replaces the stored port list; udp needs privileges |
| OS detect | `nmap -O`, otherwise ping TTL | |
| NSE: safe / auth / vulners / vuln | `nmap --script …` | `vuln` is intrusive |
| Broadcast | mDNS/DNS-SD, UPnP, WS-Discovery (+DHCP/NetBIOS if privileged) | |
| Traceroute | `tracepath` | Run it to a public IP to draw the WAN path and detect double NAT |
| Docker | `docker ps / network inspect` | Needs your user in the `docker` group |
| Tailscale | `tailscale status --json` | |
| Zigbee | Zigbee2MQTT frontend WebSocket (`wss://host:port/api`) | Devices, LQI, battery, availability and the raw network map (real mesh links). Configure via *More scans → Zigbee2MQTT settings* |
| Tuya | Tuya Cloud OpenAPI (read-only) | Tuya gateway sub-devices; needs a platform.tuya.com Cloud project linked to your Smart Life app (*More scans → Tuya Cloud settings*) |

### Zigbee
Zigbee isn't IP, so netmap reads the mesh from Zigbee2MQTT. It connects to the same
WebSocket the frontend uses, so no MQTT credentials are needed (add `frontend.auth_token` if
you've set one). A full scan sends `bridge/request/networkmap` (raw). The coordinator then
queries every router's neighbor table, which takes 1–3 minutes. Many Tuya routers don't
answer that query, so their own links are missing; the neighbors that *do* answer still report them.
Use "Refresh device states only" for a quick LQI/battery/availability update.

Mesh findings: unauthenticated frontend, permit_join left on, weak or very weak links,
low batteries, offline devices, mains devices joined as end devices (they don't route),
and routers that are the parent of many end devices (a single point of failure).

![Zigbee mesh with LQI-colored links](docs/screenshot-zigbee.png)

### Privileges
Without root, nmap falls back to TCP-connect scans and has no OS detection, UDP or raw ARP.
To unlock those without running the web app as root:

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(readlink -f $(which nmap))
```
netmap detects the capability and passes `--privileged` to nmap.

## Modeling what scans can't see
Scans can't detect L2 topology (switches, APs, hypervisors). For each node you can set
**Role**, **Uplink** (its parent device), **Tags**, **Critical** (raise a finding when it's offline) and
**Notes**. Findings you've accepted can be ignored per host.

## Data
Everything lives in `data/inventory.json` (override with `NETMAP_DATA=/path`).
Export via *More scans → Export JSON* or `/api/report.md` (Markdown inventory + findings).
The Activity tab records changes over time: new hosts, MAC changes, ports opened/closed, hosts going offline.

## Demo data
The screenshots use a fictional network. To explore it yourself without scanning anything:

```bash
NETMAP_DATA=/tmp/netmap-demo python scripts/make_demo_data.py
NETMAP_DATA=/tmp/netmap-demo ./run.sh
```

## Layout
- `netmap/scanners.py`: tool wrappers and nmap XML parsing
- `netmap/analysis.py`: weak-point rules and device-type guessing
- `netmap/server.py`: FastAPI API and graph building
- `netmap/jobs.py`: background scan jobs (max 3 concurrent, cancellable)
- `netmap/static/`: Cytoscape.js UI
