"""FastAPI app: REST API + static UI."""
from __future__ import annotations

import argparse
import ipaddress
import json
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import scanners, tuya, zigbee
from .analysis import SEV_ORDER, analyze, guess_type
from .jobs import jobs
from .store import USER_FIELDS, now, store

STATIC = Path(__file__).parent / "static"
app = FastAPI(title="netmap")


@app.middleware("http")
async def no_cache_ui(request, call_next):
    resp = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-cache"
    return resp


# ---------------------------------------------------------------- graph building
def _host_label(h: dict) -> str:
    name = h.get("label") or (h.get("hostnames") or [None])[0]
    if name:
        name = name.split(".")[0] if not h.get("label") else name
        return f"{name}\n{h['ip']}"
    return h["ip"]


def build_graph() -> dict:
    data = store.snapshot()
    meta, hosts = data["meta"], data["hosts"]
    an = analyze(data)
    gw = meta.get("gateway")
    nodes, edges = [], []
    node_ids = set()

    def add_node(nid, **d):
        if nid in node_ids:
            return
        node_ids.add(nid)
        nodes.append({"data": {"id": nid, **d}})

    def add_edge(a, b, kind="link", label=""):
        if a in node_ids and b in node_ids and a != b:
            edges.append({"data": {"id": f"{a}->{b}:{kind}", "source": a, "target": b, "kind": kind,
                                   "label": label}})

    add_node("internet", label="Internet", type="internet", group="infra")

    # subnets
    subnets = meta.get("subnets") or []
    nets = []
    for cidr in subnets:
        try:
            nets.append(ipaddress.ip_network(cidr))
        except ValueError:
            continue
        add_node(f"lan:{cidr}", label=f"LAN\n{cidr}", type="segment", group="infra")

    self_ip = None
    for ip, h in hosts.items():
        t = guess_type(h, gw)
        if t == "this-host":
            self_ip = ip
        risk = an["per_host"].get(ip, {})
        open_ports = sorted(p["port"] for p in (h.get("ports") or {}).values() if p.get("state") == "open")
        add_node(f"host:{ip}", label=_host_label(h), type=t, ip=ip, status=h.get("status"),
                 risk=risk.get("worst", 0), score=risk.get("score", 0), findings=risk.get("count", 0),
                 ports=open_ports, nports=len(open_ports), critical=bool(h.get("critical")),
                 vendor=h.get("vendor") or "", group="host", tags=h.get("tags") or [])

    # gateway -> internet (via WAN hops if traced)
    if gw and f"host:{gw}" in node_ids:
        routes = meta.get("routes") or {}
        wan = None
        for target, r in routes.items():
            try:
                if not ipaddress.ip_address(target).is_private:
                    wan = r
                    break
            except ValueError:
                continue
        prev = f"host:{gw}"
        if wan:
            hops = [x for x in wan["hops"] if x.get("ip") and x["ip"] != gw][:4]
            for hop in hops:
                hid = f"host:{hop['ip']}" if f"host:{hop['ip']}" in node_ids else f"hop:{hop['ip']}"
                priv = ipaddress.ip_address(hop["ip"]).is_private
                add_node(hid, label=f"{'upstream router' if priv else 'ISP hop'}\n{hop['ip']}",
                         type="hop", ip=hop["ip"], group="infra", private=priv)
                add_edge(prev, hid, "wan", f"{hop.get('rtt') or ''}ms" if hop.get("rtt") else "")
                prev = hid
        add_edge(prev, "internet", "wan")

    # hosts -> segment / uplink
    for ip, h in hosts.items():
        hid = f"host:{ip}"
        up = h.get("uplink")
        if up and f"host:{up}" in node_ids:
            add_edge(f"host:{up}", hid, "uplink")
            continue
        seg = None
        try:
            a = ipaddress.ip_address(ip)
            seg = next((n for n in nets if a in n), None)
        except ValueError:
            pass
        if seg is not None:
            if ip == gw:
                continue
            add_edge(f"lan:{seg}", hid, "lan")
        elif ip != gw:
            add_edge("internet", hid, "remote")
    for n in nets:
        if gw and ipaddress.ip_address(gw) in n:
            add_edge(f"host:{gw}", f"lan:{n}", "lan")
        else:
            add_edge(f"host:{self_ip}" if self_ip else "internet", f"lan:{n}", "lan")

    # docker
    dk = meta.get("docker")
    if dk and self_ip:
        cont_by_name = {c["name"]: c for c in dk.get("containers", [])}
        for net in dk.get("networks", []):
            if net["driver"] == "null" or (net["name"] in ("host", "none")):
                continue
            nid = f"dnet:{net['name']}"
            add_node(nid, label=f"docker:{net['name']}\n{', '.join(s for s in net['subnets'] if s)}",
                     type="docker-net", group="docker")
            add_edge(f"host:{self_ip}", nid, "docker")
            for c in net["containers"]:
                cid = f"ctr:{c['name']}"
                info = cont_by_name.get(c["name"], {})
                add_node(cid, label=f"{c['name']}\n{c['ip']}", type="container", group="docker",
                         image=info.get("image", ""), cports=info.get("ports", ""), status=info.get("status", ""))
                add_edge(nid, cid, "docker")

    # tailscale
    ts = meta.get("tailscale")
    if ts and self_ip and ts.get("peers"):
        add_node("tailnet", label=f"Tailnet\n({ts.get('backend')})", type="tailnet", group="tailscale")
        add_edge(f"host:{self_ip}", "tailnet", "vpn")
        for p in ts["peers"]:
            pid = f"ts:{p['name']}"
            add_node(pid, label=f"{p['name']}\n{(p['ips'] or [''])[0]}", type="ts-peer", group="tailscale",
                     status="up" if p.get("online") else "down", os=p.get("os"),
                     routes=p.get("subnet_routes"))
            add_edge("tailnet", pid, "vpn")

    # zigbee mesh (Zigbee2MQTT)
    zb = meta.get("zigbee")
    if zb and zb.get("devices"):
        coord = next((d for d in zb["devices"] if d["type"] == "Coordinator"), None)
        coord_id = f"zb:{coord['ieee']}" if coord else "zb:coordinator"
        c = zb.get("coordinator") or {}
        add_node(coord_id, label=f"Zigbee coordinator\n{c.get('type', '')} ch{zb.get('channel') or '?'}",
                 type="zb-coordinator", group="zigbee", version=zb.get("version"), ieee=(coord or {}).get("ieee"),
                 url=zb.get("url"), permit_join=zb.get("permit_join"), pan_id=zb.get("pan_id"))
        bridge_host = f"host:{zb.get('host_ip')}"
        add_edge(bridge_host if bridge_host in node_ids else "internet", coord_id, "zigbee-bridge", "Z2M")
        risk_by_ieee = {}
        for f in an["findings"]:
            if f.get("zb"):
                risk_by_ieee[f["zb"]] = max(risk_by_ieee.get(f["zb"], 0), SEV_ORDER[f["severity"]])
        for d in zb["devices"]:
            if d["type"] == "Coordinator":
                continue
            status = "down" if d.get("availability") == "offline" or d.get("disabled") else "up"
            add_node(f"zb:{d['ieee']}", label=d["name"].removeprefix("MQTT ").strip(),
                     type="zb-router" if d["type"] == "Router" else "zb-end", group="zigbee", status=status,
                     risk=risk_by_ieee.get(d["ieee"], 0), lqi=d.get("lqi"), battery=d.get("battery"),
                     vendor=d.get("vendor") or "", model=d.get("model") or "", power=d.get("power"),
                     description=d.get("description"), ieee=d["ieee"], nwk=d.get("nwk"),
                     last_seen=d.get("last_seen"), availability=d.get("availability"))
        linked = set()
        for l in zb.get("links") or []:
            a = coord_id if coord and l["a"] == coord["ieee"] else f"zb:{l['a']}"
            b = coord_id if coord and l["b"] == coord["ieee"] else f"zb:{l['b']}"
            if a in node_ids and b in node_ids:
                edges.append({"data": {"id": f"{a}<->{b}", "source": a, "target": b, "kind": "zigbee",
                                       "label": str(l.get("lqi") if l.get("lqi") is not None else ""),
                                       "lqi": l.get("lqi") or 0, "parent": bool(l.get("parent"))}})
                linked.update((a, b))
        for d in zb["devices"]:
            nid = f"zb:{d['ieee']}"
            if nid in node_ids and nid not in linked and d["type"] != "Coordinator":
                add_edge(coord_id, nid, "zigbee-assumed", "")

    # Tuya devices (cloud): matched ones enrich LAN hosts, children hang off their parent,
    # unmatched top-level devices hang off a "Tuya Cloud" node
    tu = meta.get("tuya")
    if tu and tu.get("devices"):
        tuya_risk = {}
        for f in an["findings"]:
            if f.get("tuya"):
                tuya_risk[f["tuya"]] = max(tuya_risk.get(f["tuya"], 0), SEV_ORDER[f["severity"]])
        devs = {d["id"]: d for d in tu["devices"]}

        def tuya_node_id(d):
            if d.get("lan_ip") and f"host:{d['lan_ip']}" in node_ids:
                return f"host:{d['lan_ip']}"
            return f"tuya:{d['id']}"

        for d in tu["devices"]:
            if d.get("lan_ip") and f"host:{d['lan_ip']}" in node_ids:
                n = next(x for x in nodes if x["data"]["id"] == f"host:{d['lan_ip']}")
                n["data"]["tuya_name"] = d["name"]
                n["data"]["product"] = d.get("product")
                if not hosts[d["lan_ip"]].get("label"):
                    n["data"]["label"] = f"{d['name']}\n{d['lan_ip']}"
        need_cloud = any(not d.get("parent") and tuya_node_id(d).startswith("tuya:") for d in tu["devices"])
        if need_cloud:
            add_node("tuya-cloud", label="Tuya Cloud\n(not matched on LAN)", type="tuya-cloud", group="tuya")
            add_edge("internet", "tuya-cloud", "remote")
        for d in tu["devices"]:
            nid = tuya_node_id(d)
            if nid.startswith("host:"):
                continue
            add_node(nid, label=d.get("name") or d["id"], type="tuya-sub", group="tuya",
                     status="up" if d.get("online") else "down", category=d.get("category"),
                     product=d.get("product") or "", model=d.get("model") or "", tuya_id=d["id"],
                     risk=tuya_risk.get(d["id"], 0), gateway_name=(devs.get(d.get("parent")) or {}).get("name"))
        for d in tu["devices"]:
            nid = tuya_node_id(d)
            parent = devs.get(d.get("parent"))
            if parent:
                add_edge(tuya_node_id(parent), nid, "tuya", "")
            elif nid.startswith("tuya:"):
                add_edge("tuya-cloud", nid, "tuya", "")

    # manual links
    for l in data.get("links", []):
        add_edge(l["source"], l["target"], "manual", l.get("label", ""))

    return {"elements": {"nodes": nodes, "edges": edges}, "summary": an["summary"],
            "meta": {k: meta.get(k) for k in ("gateway", "subnets", "last_discovery")},
            "counts": {"hosts": len(hosts), "up": sum(1 for h in hosts.values() if h.get("status") == "up")}}


# ---------------------------------------------------------------- models
class ScanRequest(BaseModel):
    kind: str  # discover | ports | os | scripts | traceroute | broadcast | docker | tailscale
    targets: list[str] = []
    subnet: str | None = None
    profile: str = "quick"
    script_set: str = "safe"
    ports: str | None = None


class HostPatch(BaseModel):
    label: str | None = None
    type: str | None = None
    uplink: str | None = None
    notes: str | None = None
    tags: list[str] | None = None
    critical: bool | None = None
    ignored_findings: list[str] | None = None


class NewHost(BaseModel):
    ip: str
    label: str = ""
    type: str = ""


class Link(BaseModel):
    source: str
    target: str
    label: str = ""


# ---------------------------------------------------------------- routes
@app.get("/api/env")
def api_env():
    return scanners.environment()


@app.get("/api/profiles")
def api_profiles():
    return {"ports": {k: v["label"] for k, v in scanners.PORT_PROFILES.items()},
            "scripts": {k: v["label"] for k, v in scanners.SCRIPT_SETS.items()},
            "privileged": scanners.privileged()}


@app.get("/api/graph")
def api_graph():
    return build_graph()


@app.get("/api/hosts/{ip}")
def api_host(ip: str):
    h = store.host(ip, create=False)
    if not h:
        raise HTTPException(404)
    data = store.snapshot()
    from .analysis import host_findings
    tu = next((d for d in (data["meta"].get("tuya") or {}).get("devices", []) if d.get("lan_ip") == ip), None)
    return {**h, "tuya": tu, "guessed_type": guess_type(h, data["meta"].get("gateway")),
            "findings": host_findings(data["hosts"][ip], data["meta"]),
            "ignored": h.get("ignored_findings", [])}


@app.patch("/api/hosts/{ip}")
def api_patch_host(ip: str, patch: HostPatch):
    try:
        return store.set_user_fields(ip, {k: v for k, v in patch.model_dump().items() if v is not None})
    except KeyError:
        raise HTTPException(404)


@app.post("/api/hosts")
def api_add_host(h: NewHost):
    ip = scanners.validate_target(h.ip)
    store.host(ip)
    store.set_user_fields(ip, {"label": h.label, "type": h.type})
    return store.host(ip)


@app.delete("/api/hosts/{ip}")
def api_delete_host(ip: str):
    store.delete_host(ip)
    return {"ok": True}


@app.post("/api/links")
def api_add_link(l: Link):
    with store.lock:
        store.data["links"].append(l.model_dump())
    store.save()
    return {"ok": True}


@app.delete("/api/links")
def api_del_link(l: Link):
    with store.lock:
        store.data["links"] = [x for x in store.data["links"]
                               if not (x["source"] == l.source and x["target"] == l.target)]
    store.save()
    return {"ok": True}


@app.get("/api/findings")
def api_findings():
    return analyze(store.snapshot())


@app.get("/api/history")
def api_history():
    return list(reversed(store.data["history"][-200:]))


def _expand_targets(targets: list[str]) -> list[str]:
    out = []
    for t in targets:
        if t == "@up":
            out += [ip for ip, h in store.data["hosts"].items() if h.get("status") == "up"]
        elif t == "@all":
            out += list(store.data["hosts"])
        else:
            out.append(scanners.validate_target(t))
    out = list(dict.fromkeys(out))
    if not out:
        raise HTTPException(400, "no targets")
    return out


@app.post("/api/scan")
def api_scan(req: ScanRequest):
    k = req.kind
    try:
        if k == "discover":
            subnet = scanners.validate_target(req.subnet or scanners.environment()["suggested_subnet"] or "")
            job = jobs.submit(k, f"Discover {subnet}", lambda j: scanners.discover(subnet, j))
        elif k == "ports":
            if req.profile not in scanners.PORT_PROFILES:
                raise HTTPException(400, "unknown profile")
            if req.ports:
                scanners.validate_ports(req.ports)
            t = _expand_targets(req.targets)
            job = jobs.submit(k, f"Ports ({req.ports or req.profile}) on {_desc(t)}",
                              lambda j: scanners.port_scan(t, req.profile, j, req.ports))
        elif k == "os":
            t = _expand_targets(req.targets)
            job = jobs.submit(k, f"OS detection on {_desc(t)}", lambda j: scanners.os_scan(t, j))
        elif k == "scripts":
            if req.script_set not in scanners.SCRIPT_SETS:
                raise HTTPException(400, "unknown script set")
            t = _expand_targets(req.targets)
            job = jobs.submit(k, f"NSE {req.script_set} on {_desc(t)}",
                              lambda j: scanners.script_scan(t, req.script_set, j))
        elif k == "traceroute":
            t = _expand_targets(req.targets or ["1.1.1.1"])
            job = jobs.submit(k, f"Traceroute {_desc(t)}",
                              lambda j: [scanners.traceroute(x, j) for x in t])
        elif k == "broadcast":
            job = jobs.submit(k, "Broadcast discovery (mDNS/UPnP/WSD)", scanners.broadcast_discovery)
        elif k == "docker":
            job = jobs.submit(k, "Docker inventory", scanners.docker_inventory)
        elif k == "zigbee":
            job = jobs.submit(k, "Zigbee2MQTT mesh" + ("" if req.profile == "nomap" else " + network map"),
                              lambda j: zigbee.zigbee_scan(j, networkmap=req.profile != "nomap"))
        elif k == "tuya":
            job = jobs.submit(k, "Tuya Cloud gateways + sub-devices", tuya.tuya_scan)
        elif k == "tailscale":
            job = jobs.submit(k, "Tailscale inventory", scanners.tailscale_inventory)
        else:
            raise HTTPException(400, f"unknown scan kind {k}")
    except ValueError as e:
        raise HTTPException(400, str(e))
    return job.to_dict()


def _desc(t: list[str]) -> str:
    return t[0] if len(t) == 1 else f"{len(t)} hosts"


@app.get("/api/jobs")
def api_jobs():
    return jobs.list()


@app.get("/api/jobs/{jid}")
def api_job(jid: str):
    j = jobs.get(jid)
    if not j:
        raise HTTPException(404)
    return j.to_dict(tail=1000)


@app.post("/api/jobs/{jid}/cancel")
def api_cancel(jid: str):
    j = jobs.get(jid)
    if not j:
        raise HTTPException(404)
    j.cancel()
    return {"ok": True}


class ZigbeeConfig(BaseModel):
    url: str
    token: str | None = None


@app.get("/api/config/zigbee")
def api_get_zb():
    cfg = store.meta("zigbee_config") or {}
    return {"url": cfg.get("url", ""), "has_token": bool(cfg.get("token"))}


@app.put("/api/config/zigbee")
def api_put_zb(cfg: ZigbeeConfig):
    try:
        zigbee.ws_url(cfg.url, None)
    except ValueError as e:
        raise HTTPException(400, str(e))
    old = store.meta("zigbee_config") or {}
    token = cfg.token if cfg.token is not None else old.get("token")
    store.set_meta("zigbee_config", {"url": cfg.url.strip(), "token": token or None})
    store.save()
    return api_get_zb()


class TuyaConfig(BaseModel):
    region: str = "us"
    access_id: str
    access_secret: str | None = None
    gateway_ip: str | None = None


@app.get("/api/config/tuya")
def api_get_tuya():
    cfg = store.meta("tuya_config") or {}
    return {"region": cfg.get("region", "us"), "access_id": cfg.get("access_id", ""),
            "has_secret": bool(cfg.get("access_secret")), "gateway_ip": cfg.get("gateway_ip") or "",
            "regions": list(tuya.REGIONS)}


@app.put("/api/config/tuya")
def api_put_tuya(cfg: TuyaConfig):
    if cfg.region not in tuya.REGIONS:
        raise HTTPException(400, "unknown region")
    old = store.meta("tuya_config") or {}
    gw_ip = scanners.validate_target(cfg.gateway_ip) if cfg.gateway_ip else None
    store.set_meta("tuya_config", {"region": cfg.region, "access_id": cfg.access_id.strip(),
                                   "access_secret": (cfg.access_secret or "").strip() or old.get("access_secret"),
                                   "gateway_ip": gw_ip})
    store.save()
    return api_get_tuya()


class TuyaLink(BaseModel):
    device_id: str
    ip: str | None = None  # None/"" = unlink


@app.put("/api/tuya/link")
def api_tuya_link(link: TuyaLink):
    ip = scanners.validate_target(link.ip) if link.ip else None
    with store.lock:
        cfg = store.meta("tuya_config") or {}
        m = {k: v for k, v in (cfg.get("device_ips") or {}).items() if not (ip and v == ip)}
        m[link.device_id] = ip
        cfg["device_ips"] = m
        store.set_meta("tuya_config", cfg)
        tu = store.meta("tuya") or {}
        for d in tu.get("devices", []):
            if d.get("lan_ip") == ip and d["id"] != link.device_id:
                d["lan_ip"] = None
            if d["id"] == link.device_id:
                d["lan_ip"] = ip
    store.save()
    return {"ok": True}


@app.get("/api/tuya/devices")
def api_tuya_devices():
    return (store.meta("tuya") or {}).get("devices", [])


@app.get("/api/export.json")
def api_export():
    snap = store.snapshot()
    if (snap["meta"].get("zigbee_config") or {}).get("token"):
        snap["meta"]["zigbee_config"]["token"] = "***"
    if (snap["meta"].get("tuya_config") or {}).get("access_secret"):
        snap["meta"]["tuya_config"]["access_secret"] = "***"
    for d in (snap["meta"].get("tuya") or {}).get("devices", []):
        if d.get("local_key"):
            d["local_key"] = "***"
    return JSONResponse(snap, headers={"Content-Disposition": "attachment; filename=netmap.json"})


@app.get("/api/report.md", response_class=PlainTextResponse)
def api_report():
    data = store.snapshot()
    an = analyze(data)
    gw = data["meta"].get("gateway")
    ts = lambda t: datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M") if t else "-"
    L = [f"# Homelab inventory — {datetime.now():%Y-%m-%d %H:%M}", "",
         f"Subnets: {', '.join(data['meta'].get('subnets') or [])}  ", f"Gateway: {gw}", "",
         "## Findings", ""]
    L += ["| Severity | Host | Finding | Detail |", "|---|---|---|---|"]
    for f in an["findings"]:
        if f["severity"] != "info":
            L.append(f"| {f['severity']} | {f['ip'] or '-'} | {f['title']} | {f['detail'].replace('|', '/')} |")
    L += ["", "## Hosts", "", "| IP | Name | Type | MAC / Vendor | Open ports | Status | Last seen |",
          "|---|---|---|---|---|---|---|"]
    def key(ip):
        try:
            return (0, ipaddress.ip_address(ip))
        except ValueError:
            return (1, ip)
    for ip in sorted(data["hosts"], key=key):
        h = data["hosts"][ip]
        name = h.get("label") or ", ".join(h.get("hostnames") or []) or "?"
        ports = ", ".join(f"{p['port']}/{p.get('service') or '?'}" for p in
                          sorted((h.get("ports") or {}).values(), key=lambda p: p["port"]) if p.get("state") == "open")
        L.append(f"| {ip} | {name} | {guess_type(h, gw)} | {h.get('mac') or ''} {h.get('vendor') or ''} | "
                 f"{ports} | {h.get('status')} | {ts(h.get('last_seen'))} |")
    zb = data["meta"].get("zigbee")
    if zb:
        L += ["", f"## Zigbee mesh ({zb.get('version')}, channel {zb.get('channel')})", "",
              "| Name | Role | Vendor / model | Power | LQI | Battery | Availability |", "|---|---|---|---|---|---|---|"]
        for d in sorted(zb["devices"], key=lambda d: (d["type"] != "Coordinator", d["type"], d["name"])):
            L.append(f"| {d['name']} | {d['type']} | {d.get('vendor') or ''} {d.get('model') or ''} | "
                     f"{d.get('power') or ''} | {d.get('lqi') if d.get('lqi') is not None else ''} | "
                     f"{d.get('battery') if d.get('battery') is not None else ''} | {d.get('availability') or ''} |")
    tu = data["meta"].get("tuya")
    if tu and tu.get("devices"):
        names = {d["id"]: d["name"] for d in tu["devices"]}
        L += ["", "## Tuya devices", "", "| Name | Category | Product | Parent | LAN IP | Online |",
              "|---|---|---|---|---|---|"]
        for d in sorted(tu["devices"], key=lambda d: (names.get(d.get("parent")) or d["name"] or "", d["name"] or "")):
            L.append(f"| {d['name']} | {d.get('category') or ''} | {d.get('product') or ''} | "
                     f"{names.get(d.get('parent'), '')} | {d.get('lan_ip') or ''} | {'yes' if d.get('online') else 'NO'} |")
    for ip in sorted(data["hosts"], key=key):
        h = data["hosts"][ip]
        if h.get("notes"):
            L += ["", f"### {ip} {h.get('label') or ''}", "", h["notes"]]
    return "\n".join(L) + "\n"


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")


def main():
    ap = argparse.ArgumentParser(description="Homelab network map")
    ap.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    import uvicorn
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
