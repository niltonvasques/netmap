"""Tuya Cloud connector: lists Tuya gateways and their Zigbee/BLE sub-devices.

Uses the Tuya OpenAPI (platform.tuya.com cloud project linked to your Smart Life / Tuya app
account). Only read-only GET endpoints are called. Tuya gateways do not expose mesh
topology or LQI, so sub-devices are drawn as a star around their gateway.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
import unicodedata
import uuid
import urllib.error
import urllib.parse
import urllib.request

from .store import now, store

REGIONS = {
    "us": "https://openapi.tuyaus.com",
    "us-e": "https://openapi-ueaz.tuyaus.com",
    "eu": "https://openapi.tuyaeu.com",
    "eu-w": "https://openapi-weaz.tuyaeu.com",
    "cn": "https://openapi.tuyacn.com",
    "in": "https://openapi.tuyain.com",
}
GATEWAY_CATEGORIES = {"wg", "wg2", "wgsxj", "wfcon", "bywg", "alexa_yywg", "gywg", "xnwg", "zigbee_gw"}
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
ERROR_HINTS = {
    28841002: "IoT Core trial expired. platform.tuya.com → Cloud → Cloud Services → IoT Core → Extend Trial "
              "Period (free), then check the project's Service API tab lists IoT Core.",
    28841101: "API not authorized for this project. Project → Service API → add/authorize IoT Core.",
    28841105: "No permission for this API. Make sure IoT Core is authorized for the project.",
    1106: "Permission denied. Link your Smart Life/Tuya app account (Devices → Link App Account) and make sure "
          "the project's data center matches the region selected in netmap.",
    1004: "Signature invalid. Check the Access Secret.",
    1010: "Token invalid/expired. Retry the scan.",
    2009: "Access ID not found in this region. Select the region matching the project's data center.",
}


class TuyaClient:
    def __init__(self, region: str, access_id: str, access_secret: str):
        if region not in REGIONS:
            raise ValueError(f"unknown Tuya region {region!r}")
        self.base, self.id, self.secret = REGIONS[region], access_id, access_secret
        self.token: str | None = None

    def _sign(self, method: str, path_query: str, t: str, nonce: str, token: str = "") -> str:
        string_to_sign = "\n".join([method, EMPTY_SHA256, "", path_query])
        msg = self.id + token + t + nonce + string_to_sign
        return hmac.new(self.secret.encode(), msg.encode(), hashlib.sha256).hexdigest().upper()

    def get(self, path: str, params: dict | None = None, auth: bool = True) -> dict:
        params = {k: v for k, v in (params or {}).items() if v not in (None, "")}
        query = "&".join(f"{k}={params[k]}" for k in sorted(params))
        path_query = path + (f"?{query}" if query else "")
        t, nonce = str(int(time.time() * 1000)), uuid.uuid4().hex
        token = self.token if auth else ""
        headers = {"client_id": self.id, "t": t, "nonce": nonce, "sign_method": "HMAC-SHA256",
                   "sign": self._sign("GET", path_query, t, nonce, token or "")}
        if token:
            headers["access_token"] = token
        req = urllib.request.Request(self.base + path_query, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Tuya HTTP {e.code} on {path}") from e
        if not data.get("success"):
            code = data.get("code")
            hint = ERROR_HINTS.get(code, "")
            raise RuntimeError(f"Tuya API error on {path}: {code} {data.get('msg')}" + (f"\nHint: {hint}" if hint else ""))
        return data["result"]

    def login(self) -> None:
        self.token = self.get("/v1.0/token", {"grant_type": 1}, auth=False)["access_token"]

    def devices(self) -> list[dict]:
        out, last = [], None
        for _ in range(50):
            r = self.get("/v1.0/iot-01/associated-users/devices", {"size": 100, "last_row_key": last})
            out += r.get("devices", [])
            if not r.get("has_more"):
                break
            last = r.get("last_row_key")
        return out

    def sub_devices(self, device_id: str) -> list[dict]:
        return self.get(f"/v1.0/devices/{urllib.parse.quote(device_id)}/sub-devices") or []


def _is_gateway(d: dict) -> bool:
    text = f"{d.get('product_name', '')} {d.get('name', '')}".lower()
    return d.get("category") in GATEWAY_CATEGORIES or any(w in text for w in ("gateway", "hub", "bridge"))


def _norm_tokens(text: str) -> set[str]:
    text = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode().lower()
    return {t for t in re.split(r"[^a-z0-9]+", text) if t}


def _match_hosts(devs: list[dict], gateway_ip: str | None) -> dict[str, str]:
    """Map Tuya device id -> LAN IP by comparing Tuya names with hostnames/labels."""
    hosts = []
    for ip, h in store.data["hosts"].items():
        names = [*(x.split(".")[0] for x in h.get("hostnames") or []), h.get("label") or ""]
        toks = set().union(*(_norm_tokens(n) for n in names)) if names else set()
        tuya_port = any(p.get("port") == 6668 and p.get("state") == "open" for p in (h.get("ports") or {}).values())
        hosts.append((ip, toks, tuya_port, " ".join(names).lower()))
    manual = (store.meta("tuya_config") or {}).get("device_ips") or {}
    result: dict[str, str] = {k: v for k, v in manual.items() if v}
    pinned_off = {k for k, v in manual.items() if not v}  # user said "no LAN host"
    # gateway: explicit config, else the single tcp/6668 host named like a gateway
    gws = [d for d in devs if _is_gateway(d)]
    if len(gws) == 1 and gws[0]["id"] not in result and gws[0]["id"] not in pinned_off:
        ip = gateway_ip
        if not ip:
            cands = [h[0] for h in hosts if h[2] and any(w in h[3] for w in ("gateway", "zigbee", "hub"))]
            ip = cands[0] if len(cands) == 1 else None
        if ip:
            result[gws[0]["id"]] = ip
    scored = []
    for d in devs:
        if d["id"] in result or d["id"] in pinned_off or d.get("sub") and not _is_gateway(d):
            continue  # zigbee/IR children have no IP of their own
        dt = {t for t in _norm_tokens(d.get("name", "")) if not t.isdigit() or len(t) > 1}
        if not dt or not any(len(t) >= 4 for t in dt):
            continue
        for ip, ht, tuya_port, _ in hosts:
            common = dt & ht
            if not common:
                continue
            score = len(common) / len(dt) + (0.25 if tuya_port else 0)
            if score >= 1.0 or (tuya_port and score >= 0.75):
                scored.append((score, d["id"], ip))
    used_ips = set(result.values()) | set(manual.values())
    best_for_dev: dict[str, list] = {}
    for sc, did, ip in scored:
        best_for_dev.setdefault(did, []).append((sc, ip))
    for sc, did, ip in sorted(scored, reverse=True):
        if did in result or ip in used_ips:
            continue
        top = max(x[0] for x in best_for_dev[did])
        if sum(1 for x in best_for_dev[did] if x[0] == top) > 1:
            continue  # ambiguous
        result[did] = ip
        used_ips.add(ip)
    return result


def tuya_scan(job) -> None:
    cfg = store.meta("tuya_config") or {}
    if not (cfg.get("access_id") and cfg.get("access_secret")):
        raise RuntimeError("Tuya Cloud credentials not configured (More scans → Tuya Cloud settings)")
    client = TuyaClient(cfg.get("region", "us"), cfg["access_id"], cfg["access_secret"])
    job.log(f"Logging into Tuya OpenAPI ({client.base})…")
    client.login()
    devs = client.devices()
    job.log(f"  {len(devs)} devices on the linked app account")
    job.progress = 30

    # ask every device for children: Tuya flags some gateways as sub-devices themselves,
    # and IR blasters are parents of virtual remotes, so category alone is unreliable
    parent_of: dict[str, str] = {}
    for i, d in enumerate(devs):
        if job.cancelled:
            return
        try:
            for s in client.sub_devices(d["id"]):
                if s.get("id") and s["id"] != d["id"]:
                    parent_of[s["id"]] = d["id"]
        except RuntimeError:
            pass
        job.progress = 30 + int(50 * (i + 1) / max(1, len(devs)))
    lan = _match_hosts(devs, cfg.get("gateway_ip"))

    out = []
    for d in devs:
        out.append({
            "id": d["id"], "name": d.get("name"), "category": d.get("category"),
            "product": (d.get("product_name") or "").strip(), "model": d.get("model"),
            "online": d.get("online"), "sub": d.get("sub"), "node_id": d.get("node_id"),
            "gateway": _is_gateway(d), "parent": parent_of.get(d["id"]), "lan_ip": lan.get(d["id"]),
            "children": sum(1 for v in parent_of.values() if v == d["id"]),
            "local_key": d.get("local_key") or None, "uuid": d.get("uuid"),
        })
    by_id = {d["id"]: d for d in out}
    for d in out:
        if d["children"]:
            kids = [by_id[k]["name"] for k, v in parent_of.items() if v == d["id"] and k in by_id]
            job.log(f"  {d['name']} ({d['category']}) → {', '.join(kids)}")
    for d in out:
        if d["lan_ip"]:
            job.log(f"  matched {d['name']!r} ↔ {d['lan_ip']}")

    prev = store.meta("tuya") or {}
    prev_ids = {d["id"] for d in prev.get("devices", [])}
    for d in out:
        if prev.get("devices") and d["id"] not in prev_ids:
            store.event("tuya_new", d.get("lan_ip"), f"New Tuya device: {d['name']} ({d['product']})")
    store.set_meta("tuya", {"ts": now(), "region": cfg.get("region"), "devices": out})
    job.log(f"Tuya: {len(out)} devices, {len(parent_of)} child links, {len(lan)} matched to LAN hosts, "
            f"{sum(1 for d in out if not d['online'])} offline")
