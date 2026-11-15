"""Wrappers around Linux network tools (ping, ip, nmap, tracepath, docker, tailscale).

Every scanner takes a `job` (see jobs.py) for logging/cancellation and writes results
into the shared store. Commands are always executed as argument lists (no shell).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path

from .store import now, store

NMAP = shutil.which("nmap") or "nmap"
MAX_SWEEP_HOSTS = 4096
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-]{0,252})$")


# ---------------------------------------------------------------- environment
def is_root() -> bool:
    return os.geteuid() == 0


@lru_cache(maxsize=1)
def nmap_has_caps() -> bool:
    getcap = shutil.which("getcap")
    if not getcap:
        return False
    try:
        out = subprocess.run([getcap, os.path.realpath(NMAP)], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return False
    return "cap_net_raw" in out


def privileged() -> bool:
    return is_root() or nmap_has_caps()


def nmap_base() -> list[str]:
    base = [NMAP]
    if not is_root() and nmap_has_caps():
        base.append("--privileged")
    return base


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def local_interfaces() -> list[dict]:
    """IPv4 interfaces with their networks, from `ip -j addr`."""
    try:
        out = subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True, timeout=5).stdout
        data = json.loads(out)
    except Exception:
        return []
    res = []
    for iface in data:
        for a in iface.get("addr_info", []):
            if a.get("family") != "inet":
                continue
            net = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")
            res.append({
                "name": iface["ifname"], "ip": a["local"], "cidr": str(net.network),
                "up": "UP" in iface.get("flags", []) and iface.get("operstate") != "DOWN",
                "mac": _read_mac(iface["ifname"]) or iface.get("address"),
            })
    return res


def _read_mac(ifname: str) -> str | None:
    try:
        mac = Path(f"/sys/class/net/{ifname}/address").read_text().strip().lower()
        return None if mac in ("", "00:00:00:00:00:00") else mac
    except OSError:
        return None


def default_gateway() -> str | None:
    try:
        out = subprocess.run(["ip", "-j", "route", "show", "default"], capture_output=True, text=True, timeout=5).stdout
        routes = json.loads(out)
        return routes[0].get("gateway") if routes else None
    except Exception:
        return None


def environment() -> dict:
    ifaces = local_interfaces()
    lan = [i for i in ifaces if i["up"] and not i["name"].startswith(("lo", "docker", "br-", "veth"))
           and not i["ip"].startswith("100.")]
    return {
        "root": is_root(),
        "nmap_caps": nmap_has_caps(),
        "privileged": privileged(),
        "nmap_path": os.path.realpath(NMAP),
        "interfaces": ifaces,
        "suggested_subnet": lan[0]["cidr"] if lan else None,
        "gateway": default_gateway(),
        "tools": {t: tool_available(t) for t in ["nmap", "ping", "ip", "tracepath", "docker", "tailscale", "dig"]},
    }


# ---------------------------------------------------------------- validation
def validate_target(t: str) -> str:
    t = t.strip()
    if not t or t.startswith("-"):
        raise ValueError(f"invalid target: {t!r}")
    try:
        if "/" in t:
            net = ipaddress.ip_network(t, strict=False)
            if net.num_addresses > 65536:
                raise ValueError("network too large (max /16)")
            return str(net)
        return str(ipaddress.ip_address(t))
    except ValueError as e:
        if "too large" in str(e):
            raise
    if HOSTNAME_RE.match(t):
        return t
    raise ValueError(f"invalid target: {t!r}")


def validate_ports(p: str) -> str:
    if not re.fullmatch(r"[0-9TU:,\-]{1,200}", p):
        raise ValueError("invalid port spec")
    return p


# ---------------------------------------------------------------- vendor lookup
@lru_cache(maxsize=1)
def _oui_table() -> dict[str, str]:
    table: dict[str, str] = {}
    for path in ["/usr/share/nmap/nmap-mac-prefixes", "/usr/share/ieee-data/oui.txt"]:
        p = Path(path)
        if not p.exists():
            continue
        for line in p.read_text(errors="ignore").splitlines():
            if line and not line.startswith("#") and len(line) > 7 and line[6] == " ":
                table.setdefault(line[:6].upper(), line[7:].strip())
        break
    return table


def vendor_for(mac: str | None) -> str | None:
    if not mac:
        return None
    key = mac.replace(":", "").replace("-", "").upper()[:6]
    if len(key) == 6 and int(key[1], 16) & 0x2:
        return "Randomized / locally administered MAC"
    return _oui_table().get(key)


def ttl_os_guess(ttl: int | None) -> str | None:
    if not ttl:
        return None
    if ttl <= 64:
        return "Linux/Unix/Android/iOS (TTL≤64)"
    if ttl <= 128:
        return "Windows (TTL≤128)"
    return "Network device / RTOS (TTL≤255)"


# ---------------------------------------------------------------- process runner
def run(cmd: list[str], job, timeout: int | None = None, quiet: bool = False) -> tuple[int, str]:
    """Run a command, streaming stdout lines into the job log."""
    if not quiet:
        job.log("$ " + " ".join(cmd))
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    except FileNotFoundError:
        job.log(f"command not found: {cmd[0]}")
        return 127, ""
    job.attach(proc)
    out_lines = []
    try:
        for line in proc.stdout:  # type: ignore[union-attr]
            out_lines.append(line)
            if not quiet and line.strip():
                job.log(line.rstrip())
            if job.cancelled:
                proc.kill()
                break
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        job.log("timeout, killed")
    finally:
        job.detach(proc)
    return proc.returncode or 0, "".join(out_lines)


def run_nmap(args: list[str], job) -> ET.Element | None:
    with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tf:
        xml_path = tf.name
    try:
        cmd = nmap_base() + args + ["--stats-every", "15s", "-oX", xml_path]
        code, _ = run(cmd, job)
        if job.cancelled:
            return None
        try:
            return ET.parse(xml_path).getroot()
        except ET.ParseError as e:
            job.log(f"could not parse nmap XML (exit {code}): {e}")
            return None
    finally:
        try:
            os.unlink(xml_path)
        except OSError:
            pass


# ---------------------------------------------------------------- nmap XML parsing
def _script_dict(el: ET.Element) -> dict[str, str]:
    return {s.get("id"): (s.get("output") or "").strip() for s in el.findall("script")}


def parse_nmap(root: ET.Element) -> dict:
    hosts = []
    for h in root.findall("host"):
        st = h.find("status")
        rec: dict = {"status": st.get("state") if st is not None else "unknown", "hostnames": [],
                     "ports": {}, "scripts": {}, "os": None, "mac": None, "vendor": None, "ip": None}
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                rec["ip"] = a.get("addr")
            elif a.get("addrtype") == "mac":
                rec["mac"] = a.get("addr", "").lower()
                rec["vendor"] = a.get("vendor")
        for hn in h.findall("hostnames/hostname"):
            rec["hostnames"].append(hn.get("name"))
        for p in h.findall("ports/port"):
            state = p.find("state")
            svc = p.find("service")
            key = f"{p.get('protocol')}/{p.get('portid')}"
            if p.get("portid") == "6668" and svc is not None and svc.get("name") == "irc" and not svc.get("product"):
                svc.set("name", "tuya-local")
                svc.set("product", "Tuya local protocol")
            rec["ports"][key] = {
                "port": int(p.get("portid")), "proto": p.get("protocol"),
                "state": state.get("state") if state is not None else "unknown",
                "reason": state.get("reason") if state is not None else None,
                "service": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "extrainfo": svc.get("extrainfo") if svc is not None else None,
                "tunnel": svc.get("tunnel") if svc is not None else None,
                "cpe": [c.text for c in svc.findall("cpe")] if svc is not None else [],
                "scripts": _script_dict(p),
            }
        hs = h.find("hostscript")
        if hs is not None:
            rec["scripts"] = _script_dict(hs)
        matches = h.findall("os/osmatch")
        if matches:
            best = matches[0]
            rec["os"] = {"name": best.get("name"), "accuracy": int(best.get("accuracy", 0)),
                         "alternatives": [m.get("name") for m in matches[1:4]], "source": "nmap -O"}
        dist = h.find("distance")
        if dist is not None:
            rec["distance"] = int(dist.get("value"))
        hops = h.findall("trace/hop")
        if hops:
            rec["trace"] = [{"ttl": int(x.get("ttl")), "ip": x.get("ipaddr"), "rtt": x.get("rtt"),
                             "host": x.get("host")} for x in hops]
        times = h.find("times")
        if times is not None and times.get("srtt"):
            rec["latency_ms"] = round(int(times.get("srtt")) / 1000, 2)
        if rec["ip"]:
            hosts.append(rec)
    prescripts = {}
    for s in root.findall("prescript/script"):
        prescripts[s.get("id")] = (s.get("output") or "").strip()
    return {"hosts": hosts, "prescripts": prescripts}


def merge_ports(ip: str, ports: dict, replace: bool, scan_name: str) -> None:
    with store.lock:
        h = store.host(ip)
        existing = h.setdefault("ports", {})
        ts = now()
        if replace:
            for key, p in existing.items():
                if key not in ports and p.get("state") == "open":
                    store.event("port_closed", ip, f"{ip} {key} no longer open")
            existing = {k: v for k, v in existing.items() if k in ports}
        for key, p in ports.items():
            prev = existing.get(key, {})
            if not prev and p.get("state") == "open":
                if h.get("scans"):
                    store.event("port_opened", ip, f"{ip} new open port {key} ({p.get('service')})")
            merged = {**prev, **{k: v for k, v in p.items() if v not in (None, [], {})}}
            merged["scripts"] = {**prev.get("scripts", {}), **p.get("scripts", {})}
            merged["last_seen"] = ts
            merged.setdefault("first_seen", ts)
            existing[key] = merged
        h["ports"] = existing
        h.setdefault("scans", {})[scan_name] = ts


def apply_nmap_hosts(parsed: dict, scan_name: str, replace_ports: bool = False) -> int:
    count = 0
    for rec in parsed["hosts"]:
        ip = rec["ip"]
        if rec["status"] != "up":
            continue
        count += 1
        fields = {"status": "up", "last_seen": now(), "hostnames": rec["hostnames"]}
        if rec.get("mac"):
            fields["mac"] = rec["mac"]
            fields["vendor"] = rec.get("vendor") or vendor_for(rec["mac"])
        if rec.get("os"):
            fields["os"] = rec["os"]
        if rec.get("latency_ms") is not None:
            fields["latency_ms"] = rec["latency_ms"]
        if rec.get("distance") is not None:
            fields["distance"] = rec["distance"]
        store.update_host(ip, **fields)
        if rec["ports"]:
            merge_ports(ip, rec["ports"], replace_ports, scan_name)
        else:
            store.host(ip).setdefault("scans", {})[scan_name] = now()
        if rec["scripts"]:
            h = store.host(ip)
            h["scripts"] = {**h.get("scripts", {}), **rec["scripts"]}
        if rec.get("trace"):
            routes = store.meta("routes", {}) or {}
            routes[ip] = {"ts": now(), "hops": rec["trace"]}
            store.set_meta("routes", routes)
    return count


# ---------------------------------------------------------------- discovery
def _ping(ip: str) -> dict | None:
    try:
        r = subprocess.run(["ping", "-n", "-c", "1", "-W", "1", ip], capture_output=True, text=True, timeout=3)
    except Exception:
        return None
    if r.returncode != 0:
        return None
    m_ttl = re.search(r"ttl=(\d+)", r.stdout)
    m_t = re.search(r"time=([\d.]+)", r.stdout)
    return {"ttl": int(m_ttl.group(1)) if m_ttl else None, "latency_ms": float(m_t.group(1)) if m_t else None}


def read_neighbors() -> dict[str, dict]:
    """Kernel ARP/neighbor table. Entries with a lladdr answered ARP => alive on L2."""
    res = {}
    try:
        out = subprocess.run(["ip", "-j", "-4", "neigh"], capture_output=True, text=True, timeout=5).stdout
        for n in json.loads(out):
            if n.get("lladdr") and "FAILED" not in n.get("state", []) and "INCOMPLETE" not in n.get("state", []):
                res[n["dst"]] = {"mac": n["lladdr"].lower(), "dev": n.get("dev"), "state": n.get("state", [])}
    except Exception:
        pass
    return res


def _rdns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def discover(subnet: str, job) -> None:
    net = ipaddress.ip_network(validate_target(subnet), strict=False)
    targets = [str(ip) for ip in (net.hosts() if net.num_addresses > 2 else [net.network_address])]
    if len(targets) > MAX_SWEEP_HOSTS:
        raise ValueError(f"{len(targets)} hosts is too many for a sweep (max {MAX_SWEEP_HOSTS})")
    seen: dict[str, set] = {}

    # 1) ICMP ping sweep (also primes the kernel ARP cache for every address)
    job.log(f"ICMP ping sweep of {len(targets)} addresses…")
    ping_info: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=96) as ex:
        for ip, res in zip(targets, ex.map(_ping, targets)):
            if job.cancelled:
                return
            if res:
                ping_info[ip] = res
                seen.setdefault(ip, set()).add("icmp")
    job.log(f"  {len(ping_info)} hosts answered ICMP")
    job.progress = 35

    # 2) nmap host discovery (ARP when privileged, TCP 80/443 + ICMP otherwise)
    args = ["-sn", "-T4", str(net)]
    if privileged():
        args.insert(1, "-PR")
    root = run_nmap(args, job)
    nmap_hosts = []
    if root is not None:
        parsed = parse_nmap(root)
        nmap_hosts = [h for h in parsed["hosts"] if h["status"] == "up"]
        for h in nmap_hosts:
            seen.setdefault(h["ip"], set()).add("nmap-arp" if h.get("mac") else "nmap")
    job.progress = 70

    # 3) ARP / neighbor cache (catches hosts that drop ICMP+TCP but answer ARP)
    neigh = {ip: n for ip, n in read_neighbors().items() if ipaddress.ip_address(ip) in net}
    for ip in neigh:
        seen.setdefault(ip, set()).add("arp-cache")
    job.log(f"  {len(neigh)} entries in ARP cache for {net}")

    # local addresses
    self_ips = {i["ip"]: i for i in local_interfaces()}
    for ip, iface in self_ips.items():
        if ipaddress.ip_address(ip) in net:
            seen.setdefault(ip, set()).add("self")

    if job.cancelled:
        return

    # 4) merge into store
    gw = default_gateway()
    by_nmap = {h["ip"]: h for h in nmap_hosts}
    for ip, methods in seen.items():
        fields: dict = {"status": "up", "last_seen": now(), "discovered_by": sorted(methods)}
        if ip in ping_info:
            fields["ttl"] = ping_info[ip]["ttl"]
            fields["latency_ms"] = ping_info[ip]["latency_ms"]
        nh = by_nmap.get(ip)
        if nh:
            fields["hostnames"] = nh["hostnames"]
            if nh.get("mac"):
                fields["mac"] = nh["mac"]
                fields["vendor"] = nh.get("vendor")
        if ip in neigh:
            fields["mac"] = neigh[ip]["mac"]
        if ip in self_ips:
            fields["mac"] = self_ips[ip]["mac"]
            fields["extra"] = {"is_self": True, "interface": self_ips[ip]["name"]}
        h = store.update_host(ip, **fields)
        if h.get("mac") and not h.get("vendor"):
            h["vendor"] = vendor_for(h["mac"])
        h.setdefault("scans", {})["discovery"] = now()
        if ip == gw and not h.get("type"):
            h["type"] = "router"

    # rDNS for hosts lacking names
    missing = [ip for ip in seen if not store.host(ip)["hostnames"]]
    if missing:
        job.log(f"Reverse DNS for {len(missing)} hosts…")
        with ThreadPoolExecutor(max_workers=32) as ex:
            for ip, name in zip(missing, ex.map(_rdns, missing)):
                if name:
                    store.update_host(ip, hostnames=[name])

    # hosts previously up in this subnet that disappeared
    gone = 0
    for ip, h in store.data["hosts"].items():
        try:
            in_net = ipaddress.ip_address(ip) in net
        except ValueError:
            continue
        if in_net and ip not in seen and h.get("status") == "up":
            h["status"] = "down"
            gone += 1
            store.event("host_down", ip, f"{ip} not seen in discovery")

    nets = store.meta("subnets", []) or []
    if str(net) not in nets:
        nets.append(str(net))
    store.set_meta("subnets", nets)
    store.set_meta("gateway", gw)
    store.set_meta("last_discovery", {"ts": now(), "subnet": str(net), "alive": len(seen)})
    job.log(f"Discovery done: {len(seen)} alive, {gone} went offline")


# ---------------------------------------------------------------- port / service scans
PORT_PROFILES = {
    "quick": {"args": ["-sT", "-T4", "--top-ports", "100", "--open"], "replace": False,
              "label": "Top 100 TCP ports"},
    "standard": {"args": ["-sV", "-T4", "--top-ports", "1000", "--open", "--version-light"], "replace": False,
                 "label": "Top 1000 TCP + service versions"},
    "full": {"args": ["-sV", "-T4", "-p-", "--open", "--version-light"], "replace": True,
             "label": "All 65535 TCP + versions (slow)"},
    "udp": {"args": ["-sU", "-sV", "--top-ports", "50", "--open", "--version-light"], "replace": False,
            "label": "Top 50 UDP (needs root/caps)", "privileged": True},
}


def port_scan(targets: list[str], profile: str, job, ports: str | None = None) -> None:
    prof = PORT_PROFILES[profile]
    if prof.get("privileged") and not privileged():
        raise PermissionError("this scan needs root or nmap capabilities (see README)")
    args = list(prof["args"])
    if privileged() and "-sT" in args:
        args[args.index("-sT")] = "-sS"
    if ports:
        # replace --top-ports N / -p- with explicit list
        args = [a for a in args if a not in ("-p-",)]
        if "--top-ports" in args:
            i = args.index("--top-ports")
            del args[i:i + 2]
        args += ["-p", validate_ports(ports)]
    args += ["-Pn"] + [validate_target(t) for t in targets]
    root = run_nmap(args, job)
    if root is None:
        return
    n = apply_nmap_hosts(parse_nmap(root), f"ports:{profile}", replace_ports=prof["replace"] and not ports)
    job.log(f"Port scan updated {n} hosts")


def os_scan(targets: list[str], job) -> None:
    if not privileged():
        job.log("nmap -O needs root/caps; falling back to TTL fingerprint from ping.")
        for t in targets:
            ip = validate_target(t)
            res = _ping(ip)
            if res and res["ttl"]:
                store.update_host(ip, ttl=res["ttl"], os={"name": ttl_os_guess(res["ttl"]), "accuracy": 40,
                                                         "source": "ping TTL"})
                store.host(ip)["scans"]["os"] = now()
                job.log(f"{ip}: TTL {res['ttl']} -> {ttl_os_guess(res['ttl'])}")
        return
    root = run_nmap(["-O", "--osscan-guess", "-T4", "-Pn"] + [validate_target(t) for t in targets], job)
    if root is not None:
        apply_nmap_hosts(parse_nmap(root), "os")


SCRIPT_SETS = {
    "safe": {"scripts": "default and safe", "label": "Default+safe NSE scripts (titles, certs, banners, SMB/SSH info)"},
    "vuln": {"scripts": "vuln", "label": "Vulnerability NSE scripts (intrusive!)"},
    "vulners": {"scripts": "vulners", "label": "CVE lookup by service version (vulners.com)", "needs_sv": True},
    "auth": {"scripts": "ftp-anon,http-default-accounts,ssh-auth-methods,mqtt-subscribe,snmp-info",
             "label": "Weak/anonymous auth checks"},
}


def script_scan(targets: list[str], script_set: str, job) -> None:
    spec = SCRIPT_SETS[script_set]
    for t in targets:
        if job.cancelled:
            return
        ip = validate_target(t)
        h = store.host(ip, create=False) or {}
        open_ports = sorted({p["port"] for p in h.get("ports", {}).values()
                             if p.get("state") == "open" and p.get("proto") == "tcp"})
        args = ["-sV", "--version-light", "-T4", "-Pn", "--script", spec["scripts"]]
        if open_ports:
            args += ["-p", ",".join(map(str, open_ports))]
        else:
            job.log(f"{ip}: no known open ports, scanning top 100 ports")
            args += ["--top-ports", "100", "--open"]
        root = run_nmap(args + [ip], job)
        if root is not None:
            apply_nmap_hosts(parse_nmap(root), f"scripts:{script_set}")


def broadcast_discovery(job) -> None:
    """mDNS/DNS-SD, UPnP/SSDP, WS-Discovery, NetBIOS broadcast listeners."""
    scripts = ["broadcast-dns-service-discovery", "broadcast-upnp-info", "broadcast-wsdd-discover"]
    if privileged():
        scripts += ["broadcast-dhcp-discover", "broadcast-netbios-master-browser", "broadcast-igmp-discovery"]
    root = run_nmap(["-sn", "--script", ",".join(scripts), "--script-args", "timeout=8s"], job)
    if root is None:
        return
    parsed = parse_nmap(root)
    ip_re = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
    found: dict[str, list[str]] = {}
    for sid, output in parsed["prescripts"].items():
        current_ip = None
        for line in output.splitlines():
            m = ip_re.search(line)
            stripped = line.strip(" |_")
            if m and (stripped.startswith(m.group(1)) or "Address" in line or "IPv4" in line):
                current_ip = m.group(1)
                found.setdefault(current_ip, [])
            elif current_ip and stripped:
                found[current_ip].append(f"[{sid.replace('broadcast-', '')}] {stripped}")
    for ip, lines in found.items():
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_multicast or a.is_unspecified or a.is_loopback or str(a).endswith(".255"):
            continue
        h = store.update_host(ip, status="up", last_seen=now(), discovered_by=["broadcast"])
        h["services_mdns"] = list(dict.fromkeys(lines))[:80]
        h.setdefault("scans", {})["broadcast"] = now()
        for line in lines:
            m = re.search(r"Name=([\w\-.]+)", line) or re.search(r"Server: (.+)", line)
            if m and "Name=" in line:
                store.update_host(ip, hostnames=[m.group(1)])
    store.set_meta("broadcast", {"ts": now(), "raw": parsed["prescripts"]})
    job.log(f"Broadcast discovery: info for {len(found)} hosts")


# ---------------------------------------------------------------- path discovery
def traceroute(target: str, job) -> None:
    target = validate_target(target)
    code, out = run(["tracepath", "-n", "-m", "20", target], job, timeout=120)
    hops: dict[int, dict] = {}
    for line in out.splitlines():
        m = re.match(r"\s*(\d+)\??:\s+(\S+)\s+(?:([\d.]+)ms)?", line)
        if not m or m.group(2) in ("no", "[LOCALHOST]"):
            continue
        ttl, addr = int(m.group(1)), m.group(2)
        if addr == "???":
            hops.setdefault(ttl, {"ttl": ttl, "ip": None, "rtt": None})
            continue
        if ttl not in hops or hops[ttl]["ip"] is None:
            hops[ttl] = {"ttl": ttl, "ip": addr, "rtt": m.group(3)}
    route = []
    for k in sorted(hops):
        if route and hops[k]["ip"] and route[-1]["ip"] == hops[k]["ip"]:
            continue  # tracepath repeats hops while probing PMTU
        route.append(hops[k])
    routes = store.meta("routes", {}) or {}
    routes[target] = {"ts": now(), "hops": route}
    store.set_meta("routes", routes)
    job.log(f"{len(route)} hops to {target}: " + " -> ".join(h["ip"] or "*" for h in route))


# ---------------------------------------------------------------- local inventories
def docker_inventory(job) -> None:
    if not tool_available("docker"):
        raise RuntimeError("docker CLI not installed")
    code, out = run(["docker", "ps", "--format", "{{json .}}"], job, quiet=True)
    if code != 0:
        raise PermissionError(out.strip() + "\nHint: add your user to the 'docker' group "
                              "(sudo usermod -aG docker $USER) and re-login.")
    containers = [json.loads(l) for l in out.splitlines() if l.strip().startswith("{")]
    code, out = run(["docker", "network", "ls", "--format", "{{json .}}"], job, quiet=True)
    networks = [json.loads(l) for l in out.splitlines() if l.strip().startswith("{")]
    net_detail = []
    for n in networks:
        c, o = run(["docker", "network", "inspect", n["ID"]], job, quiet=True)
        try:
            d = json.loads(o)[0]
        except Exception:
            continue
        net_detail.append({
            "id": d["Id"][:12], "name": d["Name"], "driver": d["Driver"],
            "subnets": [c.get("Subnet") for c in (d.get("IPAM", {}).get("Config") or [])],
            "containers": [{"id": cid[:12], "name": v.get("Name"), "ip": (v.get("IPv4Address") or "").split("/")[0]}
                           for cid, v in (d.get("Containers") or {}).items()],
        })
    store.set_meta("docker", {"ts": now(), "containers": [
        {"id": c.get("ID"), "name": c.get("Names"), "image": c.get("Image"), "ports": c.get("Ports"),
         "status": c.get("Status"), "networks": (c.get("Networks") or "").split(",")} for c in containers
    ], "networks": net_detail})
    job.log(f"Docker: {len(containers)} running containers, {len(net_detail)} networks")


def tailscale_inventory(job) -> None:
    code, out = run(["tailscale", "status", "--json"], job, quiet=True)
    if code != 0:
        raise RuntimeError(out.strip()[:500])
    d = json.loads(out)
    peers = []
    for p in (d.get("Peer") or {}).values():
        peers.append({"name": p.get("HostName"), "dns": p.get("DNSName"), "os": p.get("OS"),
                      "ips": p.get("TailscaleIPs", []), "online": p.get("Online"),
                      "exit_node": p.get("ExitNode"), "exit_node_option": p.get("ExitNodeOption"),
                      "subnet_routes": p.get("PrimaryRoutes") or [], "last_seen": p.get("LastSeen")})
    self_ = d.get("Self") or {}
    store.set_meta("tailscale", {"ts": now(), "backend": d.get("BackendState"),
                                 "self": {"name": self_.get("HostName"), "ips": self_.get("TailscaleIPs", [])},
                                 "peers": peers})
    job.log(f"Tailscale: backend {d.get('BackendState')}, {len(peers)} peers")
