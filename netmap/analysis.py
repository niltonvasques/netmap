"""Weak-point analysis: turns the inventory into findings and per-host risk."""
from __future__ import annotations

import ipaddress
import re

from .store import now

SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# port -> (severity, title, advice)
RISKY_PORTS = {
    21: ("high", "FTP (cleartext credentials)", "Replace with SFTP/SCP or restrict to a mgmt VLAN."),
    23: ("critical", "Telnet open", "Disable telnet; use SSH."),
    69: ("medium", "TFTP open", "TFTP has no auth; disable unless used for PXE."),
    111: ("medium", "rpcbind/portmapper exposed", "Firewall rpcbind; only needed for NFSv3."),
    135: ("medium", "MS-RPC exposed", "Restrict Windows RPC to trusted hosts."),
    139: ("medium", "NetBIOS session service", "Disable SMBv1/NetBIOS if not required."),
    161: ("medium", "SNMP exposed", "Use SNMPv3 or change default communities."),
    445: ("medium", "SMB exposed", "Ensure SMBv1 disabled and signing enabled."),
    512: ("high", "rexec open", "Legacy r-service; disable."),
    513: ("high", "rlogin open", "Legacy r-service; disable."),
    514: ("medium", "rsh/syslog open", "Check if this is legacy rsh; disable if so."),
    873: ("medium", "rsync daemon", "Make sure modules require auth."),
    1883: ("medium", "MQTT without TLS", "Enable auth + TLS (8883) on the broker."),
    1900: ("low", "UPnP/SSDP", "Disable UPnP on the router if not needed."),
    2049: ("medium", "NFS exposed", "Restrict exports to specific hosts."),
    2375: ("critical", "Docker API without TLS", "Anyone on the LAN gets root on this host. Close 2375."),
    2379: ("high", "etcd client port", "Require client cert auth."),
    3306: ("high", "MySQL/MariaDB reachable on LAN", "Bind DB to localhost/docker network."),
    3389: ("high", "RDP exposed", "Restrict RDP; require NLA; prefer VPN."),
    4243: ("critical", "Docker API (alt port)", "Close unauthenticated docker API."),
    5000: ("low", "UPnP / dev web server", "Verify what is listening on 5000."),
    5432: ("high", "PostgreSQL reachable on LAN", "Bind DB to localhost/docker network."),
    5900: ("high", "VNC exposed", "VNC is often weakly authenticated; tunnel over SSH."),
    5901: ("high", "VNC exposed", "VNC is often weakly authenticated; tunnel over SSH."),
    6000: ("high", "X11 exposed", "Disable TCP listening for X server."),
    6379: ("high", "Redis reachable on LAN", "Redis often has no auth. Bind locally / set requirepass."),
    8086: ("medium", "InfluxDB HTTP API", "Enable auth."),
    9000: ("low", "Port 9000 (Portainer/MinIO/PHP-FPM?)", "Verify service and auth."),
    9100: ("low", "Printer raw / node_exporter", "Metrics or raw printing exposed to LAN."),
    9200: ("high", "Elasticsearch HTTP", "Elasticsearch without auth leaks all data."),
    10250: ("high", "Kubelet API", "Ensure anonymous auth is disabled."),
    11211: ("high", "Memcached", "No auth; bind locally."),
    27017: ("high", "MongoDB reachable on LAN", "Enable auth; bind locally."),
}

HTTP_SERVICES = {"http", "http-proxy", "http-alt"}
ADMIN_HINTS = re.compile(r"(router|admin|login|dashboard|portainer|proxmox|unifi|openwrt|pfsense|opnsense|"
                         r"synology|qnap|truenas|grafana|jenkins|webmin|cockpit|pi-hole|home assistant)", re.I)


def _f(sev, title, detail, ip=None, port=None, category="exposure", fid=None):
    return {"severity": sev, "title": title, "detail": detail, "ip": ip, "port": port,
            "category": category, "id": fid or f"{ip}:{port}:{title}"}


def _version_tuple(v: str | None):
    if not v:
        return None
    m = re.match(r"(\d+)\.(\d+)", v)
    return (int(m.group(1)), int(m.group(2))) if m else None


def host_findings(h: dict, meta: dict) -> list[dict]:
    ip = h["ip"]
    out: list[dict] = []
    open_ports = {k: p for k, p in (h.get("ports") or {}).items() if p.get("state") == "open"}
    port_nums = {p["port"] for p in open_ports.values()}

    for key, p in open_ports.items():
        num, svc = p["port"], (p.get("service") or "")
        product, version = p.get("product") or "", p.get("version") or ""
        if num in RISKY_PORTS:
            sev, title, adv = RISKY_PORTS[num]
            out.append(_f(sev, title, f"{key} {svc} {product} {version}".strip() + f". {adv}", ip, num))
        elif svc == "telnet":
            out.append(_f("critical", "Telnet on non-standard port", key, ip, num))
        elif svc in ("vnc", "ms-wbt-server"):
            out.append(_f("high", f"{svc} remote desktop exposed", key, ip, num))
        # cleartext web admin
        if svc in HTTP_SERVICES and not p.get("tunnel"):
            title_out = (p.get("scripts") or {}).get("http-title", "")
            https_twin = any(q.get("tunnel") == "ssl" or q.get("service") in ("https", "ssl/http")
                             for q in open_ports.values())
            if ADMIN_HINTS.search(title_out + " " + product):
                out.append(_f("medium", "Admin interface over plain HTTP",
                              f"{key}: '{title_out or product}'. Credentials travel unencrypted.", ip, num))
            elif not https_twin and num not in (9100,):
                out.append(_f("low", "HTTP without HTTPS", f"{key} {product}", ip, num, "crypto"))
        # outdated software heuristics
        vt = _version_tuple(version)
        if "OpenSSH" in product and vt and vt < (8, 0):
            out.append(_f("medium", "Outdated OpenSSH", f"{product} {version} on {key}", ip, num, "patching"))
        if "dropbear" in product.lower() and vt and vt < (2020, 0):
            out.append(_f("medium", "Old Dropbear SSH", f"{product} {version}", ip, num, "patching"))
        if re.search(r"Apache httpd", product) and vt and vt < (2, 4):
            out.append(_f("medium", "Outdated Apache", f"{version}", ip, num, "patching"))
        if "Samba" in product and vt and vt < (4, 0):
            out.append(_f("high", "Old Samba (SMBv1 era)", version, ip, num, "patching"))
        # script results
        for sid, text in (p.get("scripts") or {}).items():
            if re.search(r"State: (LIKELY )?VULNERABLE", text):
                first = next((l.strip(" |_") for l in text.splitlines() if l.strip(" |_")), sid)
                out.append(_f("high", f"NSE {sid}: VULNERABLE", first[:200], ip, num, "vuln"))
            if sid == "ftp-anon" and "Anonymous FTP login allowed" in text:
                out.append(_f("high", "Anonymous FTP login", key, ip, num, "auth"))
            if sid == "http-default-accounts" and "credentials" in text.lower() and "valid" in text.lower():
                out.append(_f("critical", "Default web credentials accepted", text[:200], ip, num, "auth"))
            if sid == "ssl-cert":
                m = re.search(r"Not valid after:\s*(\d{4})-(\d{2})-(\d{2})", text)
                if m:
                    import datetime as dt
                    exp = dt.datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)))
                    days = (exp - dt.datetime.now()).days
                    if days < 0:
                        out.append(_f("medium", "Expired TLS certificate", f"{key} expired {-days} days ago",
                                      ip, num, "crypto"))
                    elif days < 21:
                        out.append(_f("low", "TLS certificate expires soon", f"{key} in {days} days",
                                      ip, num, "crypto"))
                if "self-signed" in text.lower() or re.search(r"Subject: (.*)\nIssuer: \1", text):
                    out.append(_f("info", "Self-signed certificate", key, ip, num, "crypto"))
            if sid == "vulners":
                cves = re.findall(r"(CVE-\d{4}-\d+)\s+(\d+\.\d)", text)
                hi = [c for c, s in cves if float(s) >= 7.0]
                if hi:
                    out.append(_f("high", f"{len(hi)} known CVEs (CVSS≥7)", f"{key}: " + ", ".join(hi[:6]),
                                  ip, num, "vuln"))
            if sid == "mqtt-subscribe" and "Topics and their most recent payloads" in text:
                out.append(_f("high", "MQTT allows anonymous subscribe", key, ip, num, "auth"))
            if sid == "snmp-info" and text:
                out.append(_f("high", "SNMP answers default community", key, ip, num, "auth"))

    # host-level scripts
    hs = h.get("scripts") or {}
    smb = hs.get("smb2-security-mode", "")
    if "not required" in smb:
        out.append(_f("medium", "SMB signing not required", "Allows relay attacks.", ip, 445, "auth"))
    if "smb-os-discovery" in hs and "Windows 5." in hs["smb-os-discovery"]:
        out.append(_f("critical", "End-of-life Windows", hs["smb-os-discovery"][:150], ip, None, "patching"))

    # surface size
    if len(open_ports) >= 20:
        out.append(_f("medium", "Large attack surface", f"{len(open_ports)} open ports", ip, None, "exposure"))

    # identity / hygiene
    mac = h.get("mac") or ""
    if mac and len(mac) >= 2 and int(mac.replace(":", "")[1], 16) & 0x2 and not h.get("label"):
        out.append(_f("info", "Randomized MAC", "Likely a phone/laptop with private Wi-Fi address; "
                      "label it so you can recognise it.", ip, None, "inventory"))
    if not (h.get("label") or h.get("hostnames") or h.get("vendor")) and h.get("status") == "up":
        out.append(_f("low", "Unidentified device", "No hostname, vendor or label. Find out what this is.",
                      ip, None, "inventory"))
    if h.get("mac_history"):
        last = h["mac_history"][-1]
        if now() - last.get("until", 0) < 7 * 86400:
            out.append(_f("medium", "MAC address changed recently",
                          f"was {last['mac']}, now {mac}. DHCP churn or possible ARP spoofing.", ip, None,
                          "inventory"))
    scans = h.get("scans") or {}
    if h.get("status") == "up" and not any(k.startswith("ports:") for k in scans):
        out.append(_f("info", "Not port-scanned yet", "Run a port scan to assess exposure.", ip, None, "coverage"))
    elif any(k.startswith("ports:") for k in scans):
        last = max(v for k, v in scans.items() if k.startswith("ports:"))
        if now() - last > 30 * 86400:
            out.append(_f("info", "Port data older than 30 days", "Re-scan to refresh.", ip, None, "coverage"))
    if h.get("critical") and h.get("status") == "down":
        out.append(_f("high", "Critical host is offline", "Marked as critical but not seen in last discovery.",
                      ip, None, "availability"))

    ignored = set(h.get("ignored_findings") or [])
    return [f for f in out if f["id"] not in ignored]


def network_findings(data: dict) -> list[dict]:
    meta, hosts = data["meta"], data["hosts"]
    out = []
    gw = meta.get("gateway")
    if gw:
        out.append(_f("info", "Single gateway", f"All LAN traffic leaves through {gw}. "
                      "It is a single point of failure; keep a config backup.", gw, None, "availability",
                      "net:single-gw"))
        g = hosts.get(gw) or {}
        gports = {p["port"] for p in (g.get("ports") or {}).values() if p.get("state") == "open"}
        if 53 in gports:
            out.append(_f("info", "Router serves DNS", "Router is also your DNS resolver.", gw, 53,
                          "availability", "net:gw-dns"))
    # double NAT
    for target, r in (meta.get("routes") or {}).items():
        hops = [h for h in r.get("hops", []) if h.get("ip")]
        private = []
        for hop in hops:
            try:
                if ipaddress.ip_address(hop["ip"]).is_private and hop["ip"] not in private:
                    private.append(hop["ip"])
            except ValueError:
                pass
        try:
            target_public = not ipaddress.ip_address(target).is_private
        except ValueError:
            target_public = True
        if target_public and len(private) >= 2:
            out.append(_f("medium", "Double NAT / multiple private hops",
                          f"Route to {target} crosses private hops {' → '.join(private)}. "
                          "Breaks port forwarding/UPnP; consider bridge mode.", None, None, "topology",
                          f"net:dnat:{target}"))
    # critical service concentration
    svc_hosts: dict[str, list[str]] = {}
    for ip, h in hosts.items():
        for p in (h.get("ports") or {}).values():
            if p.get("state") == "open" and p["port"] in (53, 67, 389, 88, 1812):
                svc_hosts.setdefault(str(p["port"]), []).append(ip)
    if svc_hosts.get("53") and len(set(svc_hosts["53"])) == 1:
        ip = svc_hosts["53"][0]
        out.append(_f("low", "Only one DNS server", f"DNS is only served by {ip}; if it dies, name "
                      "resolution breaks for the LAN.", ip, 53, "availability", "net:dns-spof"))
    # dependence: many hosts behind one uplink
    uplinks: dict[str, int] = {}
    for h in hosts.values():
        if h.get("uplink"):
            uplinks[h["uplink"]] = uplinks.get(h["uplink"], 0) + 1
    for up, n in uplinks.items():
        if n >= 5:
            out.append(_f("info", "Concentration point", f"{n} devices depend on {up}.", up, None,
                          "availability", f"net:conc:{up}"))
    # docker containers publishing on 0.0.0.0
    for c in (meta.get("docker") or {}).get("containers", []):
        ports = c.get("ports") or ""
        if "0.0.0.0:" in ports or ":::" in ports:
            exposed = re.findall(r"0\.0\.0\.0:(\d+)", ports)
            if any(int(p) in RISKY_PORTS for p in exposed):
                out.append(_f("high", f"Container {c['name']} publishes risky port to all interfaces",
                              ports, None, None, "exposure", f"docker:{c['name']}"))
    out += zigbee_findings(meta)
    out += tuya_findings(meta)
    return out


def zigbee_findings(meta: dict) -> list[dict]:
    zb = meta.get("zigbee")
    if not zb:
        return []
    out = []
    ip = zb.get("host_ip")

    def zf(sev, title, detail, d=None, cat="zigbee"):
        f = _f(sev, title, detail, None, None, cat,
               f"zb:{d['ieee'] if d else 'mesh'}:{title}")
        f["zb"] = d["ieee"] if d else None
        return f

    if not zb.get("authenticated"):
        out.append({**_f("high", "Zigbee2MQTT frontend has no auth token",
                         f"{zb.get('url')} accepts unauthenticated WebSocket control: anyone reaching it can "
                         "switch devices, permit joins or remove devices. Set frontend.auth_token in "
                         "configuration.yaml and make sure the port is not forwarded on the router.",
                         ip, None, "auth", "zb:noauth"), "zb": None})
    if zb.get("permit_join"):
        out.append(zf("medium", "Zigbee permit_join is enabled", "Any nearby device can join the mesh. "
                      "Disable it when not pairing."))
    devs = [d for d in zb.get("devices", []) if d["type"] != "Coordinator"]
    routers = [d for d in devs if d["type"] == "Router"]
    if devs and len(routers) < 2:
        out.append(zf("medium", "Zigbee mesh has fewer than 2 routers",
                      "Everything depends on the coordinator; add mains-powered router devices."))
    links = zb.get("links") or []
    by_ieee = {d["ieee"]: d for d in zb.get("devices", [])}
    neigh: dict[str, list] = {}
    for l in links:
        neigh.setdefault(l["a"], []).append((l["b"], l.get("lqi") or 0, l.get("parent")))
        neigh.setdefault(l["b"], []).append((l["a"], l.get("lqi") or 0, l.get("parent")))
    for d in devs:
        lqi = d.get("lqi")
        best_map = max((x[1] for x in neigh.get(d["ieee"], [])), default=None)
        vals = [v for v in (best_map, lqi) if v is not None]
        sig = max(vals) if vals else None
        if d.get("availability") == "offline":
            sig = None  # stale numbers for offline devices; reported as offline below
        if sig is not None and sig < 30:
            out.append(zf("medium", "Very weak Zigbee link", f"{d['name']}: best LQI {sig}. Expect drops; "
                          "add a router nearby.", d))
        elif sig is not None and sig < 60:
            out.append(zf("low", "Weak Zigbee link", f"{d['name']}: best LQI {sig}.", d))
        b = d.get("battery")
        if isinstance(b, (int, float)):
            if b <= 10:
                out.append(zf("medium", "Zigbee battery critical", f"{d['name']}: {b}%", d))
            elif b <= 25:
                out.append(zf("low", "Zigbee battery low", f"{d['name']}: {b}%", d))
        if d.get("availability") == "offline":
            out.append(zf("medium", "Zigbee device offline", f"{d['name']} ({d.get('model')})", d, "availability"))
        if d.get("interviewed") is False:
            out.append(zf("low", "Zigbee interview incomplete", f"{d['name']} may not expose all features.", d))
        if d.get("map_failed"):
            out.append(zf("info", "Router did not return its neighbor table",
                          f"{d['name']}: LQI request failed. Many Tuya routers don't support Mgmt_Lqi_req, "
                          "so its links are missing from the map (only its own LQI is known).", d, "coverage"))
        if links and d["type"] == "EndDevice" and d["ieee"] not in neigh:
            out.append(zf("info", "End device missing from mesh map",
                          f"{d['name']}: sleepy devices may not appear until they wake.", d))
        if d["type"] == "EndDevice" and (d.get("power") or "").lower().startswith("mains"):
            out.append(zf("info", "Mains-powered device joined as end device",
                          f"{d['name']} does not route traffic; it won't strengthen the mesh.", d))
    if links:
        children: dict[str, list[str]] = {}
        for l in links:
            for parent, child in ((l["a"], l["b"]), (l["b"], l["a"])):
                p, c = by_ieee.get(parent), by_ieee.get(child)
                if p and c and l.get("parent") and p["type"] == "Router" and c["type"] == "EndDevice":
                    children.setdefault(parent, []).append(c["name"])
        for parent, kids in children.items():
            kids = sorted(set(kids))
            if len(kids) >= 3:
                out.append(zf("info", "Zigbee router is parent for many end devices",
                              f"{by_ieee[parent]['name']} → {', '.join(kids)}. Unplugging it orphans them.",
                              by_ieee[parent], "availability"))
    return out


def tuya_findings(meta: dict) -> list[dict]:
    tu = meta.get("tuya")
    if not tu or not tu.get("devices"):
        return []
    out = []
    devs = {d["id"]: d for d in tu["devices"]}

    def tf(sev, title, detail, d=None, cat="availability", fid=None, ip=None):
        return {**_f(sev, title, detail, ip, None, cat, fid or f"tuya:{d['id'] if d else 'x'}:{title}"),
                "tuya": d["id"] if d and not d.get("lan_ip") else None}

    zigbee_kids = []
    for d in tu["devices"]:
        parent = devs.get(d.get("parent"))
        if d.get("gateway") and d.get("children"):
            kids = [k for k in tu["devices"] if k.get("parent") == d["id"]]
            zigbee_kids += kids
            out.append(tf("info", "Tuya Zigbee devices depend on the cloud",
                          f"{d['name']} manages {', '.join(k['name'] for k in kids)} through Tuya Cloud: no local "
                          "mesh/LQI visibility; automations may stop without internet. Consider moving them to "
                          "Zigbee2MQTT.", d, ip=d.get("lan_ip")))
        if d.get("online"):
            continue
        if parent and not parent.get("online"):
            continue  # reported via the parent
        if d.get("category", "").startswith("infrared_"):
            continue  # virtual IR remotes have no real online state
        sev = "high" if d.get("gateway") and d.get("children") else "medium"
        what = "Tuya gateway offline" if sev == "high" else "Tuya device offline"
        out.append(tf(sev, what, f"{d['name']} ({d.get('product') or d.get('category')})"
                      + (f" on {parent['name']}" if parent else ""), d, ip=d.get("lan_ip")))
    for d in tu["devices"]:
        if d.get("category") == "jtmspro" or "lock" in (d.get("product") or "").lower() or "fechadura" in (d.get("name") or "").lower():
            out.append(tf("info", "Smart lock depends on a cloud gateway",
                          f"{d['name']}: make sure the physical key / keypad works when the gateway or internet is down.",
                          d, "availability"))
            gw = devs.get(d.get("parent"))
            if gw and gw.get("local_key"):
                out.append(tf("high", "Door lock can be unlocked from the LAN",
                              f"{d['name']} accepts the remote-unlock command (DP 49, a static plaintext key) relayed "
                              f"locally by {gw['name']} ({gw.get('lan_ip') or '?'}:6668). Anyone with the gateway's "
                              "local key and network access to it can open the door, even with remote unlock "
                              "switched off in the app (that switch is only enforced by the cloud). Rotate the key "
                              "by re-pairing the gateway and block other networks from reaching tcp/6668 on it.",
                              d, "auth", ip=gw.get("lan_ip")))
    # Tuya devices reachable from other subnets (e.g. main LAN -> IoT VLAN)
    self_nets = set()
    for ip, h in (meta.get("_hosts") or {}).items():
        if (h.get("extra") or {}).get("is_self"):
            self_nets.add(".".join(ip.split(".")[:3]))
    tuya_ips = [ip for ip, h in (meta.get("_hosts") or {}).items()
                if any(p.get("port") == 6668 and p.get("state") == "open" for p in (h.get("ports") or {}).values())]
    remote = [ip for ip in tuya_ips if self_nets and ".".join(ip.split(".")[:3]) not in self_nets]
    if remote:
        out.append(tf("medium", "IoT devices reachable from the main LAN",
                      f"{len(remote)} Tuya devices ({', '.join(sorted(remote)[:6])}{'…' if len(remote) > 6 else ''}) "
                      "accept connections on tcp/6668 from another subnet. Restrict routing/firewall so only "
                      "trusted hosts (e.g. Home Assistant) can reach the IoT network.", None, "exposure",
                      "tuya:iot-reachable"))
    zb = meta.get("zigbee")
    if zb and zigbee_kids:
        out.append(tf("info", "Two separate Zigbee networks",
                      f"Zigbee2MQTT (channel {zb.get('channel')}) and the Tuya gateway run independent meshes: "
                      "their devices don't route for each other. Keep them on non-overlapping channels "
                      "and away from your busiest Wi-Fi channel.", None, "topology", "tuya:two-meshes"))
    return out


def analyze(data: dict) -> dict:
    per_host: dict[str, dict] = {}
    all_findings = []
    for ip, h in data["hosts"].items():
        fs = host_findings(h, data["meta"])
        all_findings += fs
        worst = max((SEV_ORDER[f["severity"]] for f in fs), default=0)
        score = sum({4: 40, 3: 15, 2: 6, 1: 2, 0: 0}[SEV_ORDER[f["severity"]]] for f in fs)
        per_host[ip] = {"worst": worst, "score": min(score, 100), "count": len(fs)}
    all_findings += network_findings({**data, "meta": {**data["meta"], "_hosts": data["hosts"]}})
    all_findings.sort(key=lambda f: -SEV_ORDER[f["severity"]])
    summary = {s: sum(1 for f in all_findings if f["severity"] == s) for s in SEV_ORDER}
    return {"findings": all_findings, "per_host": per_host, "summary": summary}


def guess_type(h: dict, gateway: str | None) -> str:
    if h.get("type"):
        return h["type"]
    if (h.get("extra") or {}).get("is_self"):
        return "this-host"
    if h["ip"] == gateway:
        return "router"
    ports = {p["port"] for p in (h.get("ports") or {}).values() if p.get("state") == "open"}
    text = " ".join([*(h.get("hostnames") or []), h.get("vendor") or "",
                     (h.get("os") or {}).get("name") or ""]).lower()
    if re.search(r"synology|qnap|truenas|nas", text) or {2049, 5000, 5001} <= ports:
        return "nas"
    if re.search(r"printer|epson|brother|canon|hp inc|hewlett|lexmark", text) or {631, 9100} & ports:
        return "printer"
    if re.search(r"hikvision|dahua|reolink|camera|axis comm", text) or 554 in ports:
        return "camera"
    if re.search(r"ubiquiti|tp-link|netgear|mikrotik|cisco|aruba|zyxel|d-link|access point|openwrt", text) or \
            re.search(r"(^|\s)(router|ap|mesh|switch|gw|gateway)[\w-]*(\.|\s|$)", " ".join(h.get("hostnames") or []).lower()):
        return "network"
    if 6668 in ports or re.search(r"espressif|tuya|shelly|sonoff|xiaomi|philips lighting|signify|tasmota|amazon|google", text):
        return "iot"
    if re.search(r"apple|samsung|oneplus|motorola|huawei|randomized|android|iphone|pixel", text):
        return "mobile"
    if re.search(r"raspberry", text):
        return "server"
    if re.search(r"sony|lg elec|roku|chromecast|nvidia|tv", text):
        return "media"
    if ports & {22, 80, 443, 3306, 5432, 8080, 9090, 8006}:
        return "server"
    if ports & {3389, 135, 445}:
        return "workstation"
    return "unknown"
