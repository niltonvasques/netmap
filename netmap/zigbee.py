"""Zigbee2MQTT connector (via the frontend WebSocket API, same protocol as MQTT topics).

Reads bridge/info, bridge/devices and retained device states, then optionally asks
Zigbee2MQTT for a raw network map (neighbor/LQI tables) to get the real mesh links.
"""
from __future__ import annotations

import asyncio
import json
import re
import socket
import time
import uuid
from urllib.parse import urlencode, urlparse, urlunparse

from .store import now, store


def ws_url(frontend_url: str, token: str | None) -> str:
    u = urlparse(frontend_url.strip())
    if u.scheme not in ("http", "https", "ws", "wss") or not u.hostname:
        raise ValueError("Zigbee2MQTT URL must look like https://host:port/")
    scheme = {"http": "ws", "https": "wss"}.get(u.scheme, u.scheme)
    path = u.path.rstrip("/")
    if not path.endswith("/api"):
        path += "/api"
    query = urlencode({"token": token}) if token else ""
    return urlunparse((scheme, u.netloc, path, "", query, ""))


def _resolve(host: str) -> str | None:
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


async def _collect(url: str, want_map: bool, job, map_timeout: int = 300) -> dict:
    import websockets

    seen: dict[str, object] = {}
    netmap = None
    lqi_failed: list[str] = []
    async with websockets.connect(url, max_size=64_000_000, open_timeout=15) as ws:
        job.log("Connected; reading retained state…")
        try:
            while True:
                m = json.loads(await asyncio.wait_for(ws.recv(), 4))
                seen[m["topic"]] = m.get("payload")
        except asyncio.TimeoutError:
            pass
        job.log(f"  {len(seen)} topics, {len(seen.get('bridge/devices') or [])} devices")
        job.progress = 30
        if want_map and not job.cancelled:
            tid = uuid.uuid4().hex[:8]
            await ws.send(json.dumps({"topic": "bridge/request/networkmap",
                                      "payload": {"type": "raw", "routes": False, "transaction": tid}}))
            job.log("Requested raw network map (coordinator queries each router's neighbor table, "
                    "can take up to 5 min)…")
            deadline = time.time() + map_timeout
            while time.time() < deadline and not job.cancelled:
                try:
                    m = json.loads(await asyncio.wait_for(ws.recv(), 5))
                except asyncio.TimeoutError:
                    continue
                topic, payload = m["topic"], m.get("payload")
                if topic == "bridge/response/networkmap":
                    if isinstance(payload, dict) and payload.get("status") == "ok":
                        netmap = payload["data"]["value"]
                    else:
                        job.log(f"networkmap error: {payload}")
                    break
                if topic == "bridge/logging" and isinstance(payload, dict):
                    msg = payload.get("message", "")
                    mm = re.search(r"Failed to execute LQI for '(.+)'", msg)
                    if mm:
                        lqi_failed.append(mm.group(1))
                        job.log(f"  no neighbor table from {mm.group(1)}")
                    elif "Network scan" in msg:
                        job.log("  " + msg)
                    continue
                seen[topic] = payload
            if netmap is None and not job.cancelled:
                job.log("No network map received (timeout); keeping device list only.")
    return {"seen": seen, "netmap": netmap, "lqi_failed": lqi_failed}


def zigbee_scan(job, networkmap: bool = True) -> None:
    cfg = store.meta("zigbee_config") or {}
    if not cfg.get("url"):
        raise RuntimeError("Zigbee2MQTT URL not configured (More scans → Zigbee2MQTT settings)")
    url = ws_url(cfg["url"], cfg.get("token"))
    job.log(f"Connecting to {ws_url(cfg['url'], None)}{' (with token)' if cfg.get('token') else ''}")
    res = asyncio.run(_collect(url, networkmap, job))
    seen, netmap = res["seen"], res["netmap"]

    info = seen.get("bridge/info") or {}
    devices = []
    for d in seen.get("bridge/devices") or []:
        name = d.get("friendly_name")
        st = seen.get(name) if isinstance(seen.get(name), dict) else {}
        avail = seen.get(f"{name}/availability")
        if isinstance(avail, dict):
            avail = avail.get("state")
        definition = d.get("definition") or {}
        devices.append({
            "ieee": d.get("ieee_address"), "name": name, "type": d.get("type"),
            "nwk": d.get("network_address"), "vendor": definition.get("vendor") or d.get("manufacturer"),
            "model": definition.get("model") or d.get("model_id"), "description": definition.get("description"),
            "power": d.get("power_source"), "interviewed": d.get("interview_completed"),
            "disabled": d.get("disabled"), "software": d.get("software_build_id"),
            "lqi": st.get("linkquality"), "battery": st.get("battery"), "last_seen": st.get("last_seen"),
            "availability": avail,
        })

    links = []
    if netmap:
        best: dict[tuple, dict] = {}
        for l in netmap.get("links", []):
            a = l.get("sourceIeeeAddr") or (l.get("source") or {}).get("ieeeAddr")
            b = l.get("targetIeeeAddr") or (l.get("target") or {}).get("ieeeAddr")
            if not a or not b or a == b:
                continue
            lqi = l.get("lqi", l.get("linkquality"))
            key = tuple(sorted((a, b)))
            rel = l.get("relationship")
            cur = best.get(key)
            entry = {"a": a, "b": b, "lqi": lqi, "depth": l.get("depth"),
                     "parent": rel in (0, 1) or (cur or {}).get("parent", False)}
            if cur is None or (lqi or 0) > (cur.get("lqi") or 0):
                best[key] = entry
            else:
                cur["parent"] = cur["parent"] or entry["parent"]
        links = list(best.values())
        failed = {n.get("ieeeAddr"): n.get("failed") for n in netmap.get("nodes", []) if n.get("failed")}
        for d in devices:
            if d["ieee"] in failed or d["name"] in res["lqi_failed"]:
                d["map_failed"] = failed.get(d["ieee"]) or ["lqi"]
    elif prev := (store.meta("zigbee") or {}):
        old = {d["ieee"]: d.get("map_failed") for d in prev.get("devices", [])}
        for d in devices:
            if old.get(d["ieee"]):
                d["map_failed"] = old[d["ieee"]]

    host = urlparse(cfg["url"]).hostname
    prev = store.meta("zigbee") or {}
    store.set_meta("zigbee", {
        "ts": now(), "url": cfg["url"], "host": host, "host_ip": _resolve(host),
        "authenticated": bool(cfg.get("token")), "version": info.get("version"),
        "coordinator": info.get("coordinator"), "channel": (info.get("network") or {}).get("channel"),
        "pan_id": (info.get("network") or {}).get("pan_id"),
        "permit_join": info.get("permit_join"), "devices": devices,
        "links": links if netmap else prev.get("links", []),
        "map_ts": now() if netmap else prev.get("map_ts"),
    })
    known = {d["ieee"] for d in prev.get("devices", [])}
    for d in devices:
        if prev and d["ieee"] not in known and d["type"] != "Coordinator":
            store.event("zigbee_new", None, f"New Zigbee device: {d['name']} ({d['vendor']} {d['model']})")
    job.log(f"Zigbee: {len(devices)} devices, {len(links)} mesh links"
            f"{'' if netmap else ' (from previous map)' if prev.get('links') else ''}")
