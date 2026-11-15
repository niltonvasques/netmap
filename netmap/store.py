"""JSON-file inventory store. Hosts are keyed by IP address."""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

DATA_DIR = Path(os.environ.get("NETMAP_DATA", Path(__file__).resolve().parent.parent / "data"))
DB_FILE = DATA_DIR / "inventory.json"

# Fields the user owns; scans never overwrite them.
USER_FIELDS = {"label", "type", "uplink", "notes", "tags", "critical", "ignored_findings"}


def now() -> float:
    return time.time()


class Store:
    def __init__(self, path: Path = DB_FILE):
        self.path = path
        self.lock = threading.RLock()
        self.data: dict[str, Any] = {"hosts": {}, "meta": {}, "links": [], "history": []}
        self.load()

    # ---------- persistence ----------
    def load(self) -> None:
        if self.path.exists():
            with self.path.open() as f:
                loaded = json.load(f)
            self.data.update(loaded)
        for k, v in {"hosts": {}, "meta": {}, "links": [], "history": []}.items():
            self.data.setdefault(k, v)

    def save(self) -> None:
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            with tmp.open("w") as f:
                json.dump(self.data, f, indent=1, sort_keys=True)
            tmp.replace(self.path)

    # ---------- hosts ----------
    def host(self, ip: str, create: bool = True) -> dict | None:
        with self.lock:
            h = self.data["hosts"].get(ip)
            if h is None and create:
                h = {
                    "ip": ip, "mac": None, "vendor": None, "hostnames": [],
                    "status": "unknown", "first_seen": now(), "last_seen": None,
                    "ports": {}, "os": None, "ttl": None, "latency_ms": None,
                    "scripts": {}, "services_mdns": [], "scans": {}, "discovered_by": [],
                    "mac_history": [], "extra": {},
                    "label": "", "type": "", "uplink": "", "notes": "", "tags": [],
                    "critical": False, "ignored_findings": [],
                }
                self.data["hosts"][ip] = h
                self.event("new_host", ip, f"New host discovered: {ip}")
            return h

    def update_host(self, ip: str, **fields) -> dict:
        with self.lock:
            h = self.host(ip)
            for k, v in fields.items():
                if k == "mac" and v:
                    v = v.lower()
                    if h.get("mac") and h["mac"] != v:
                        h.setdefault("mac_history", []).append({"mac": h["mac"], "until": now()})
                        self.event("mac_changed", ip, f"MAC for {ip} changed {h['mac']} -> {v}")
                if k == "hostnames":
                    merged = list(dict.fromkeys([*h.get("hostnames", []), *[x for x in v if x]]))
                    h["hostnames"] = merged
                    continue
                if k == "discovered_by":
                    h["discovered_by"] = sorted(set(h.get("discovered_by", [])) | set(v))
                    continue
                if v is None and k in ("vendor", "os", "mac"):
                    continue
                h[k] = v
            return h

    def set_user_fields(self, ip: str, fields: dict) -> dict:
        with self.lock:
            h = self.host(ip, create=False)
            if h is None:
                raise KeyError(ip)
            for k, v in fields.items():
                if k in USER_FIELDS:
                    h[k] = v
            self.save()
            return h

    def delete_host(self, ip: str) -> None:
        with self.lock:
            self.data["hosts"].pop(ip, None)
            self.data["links"] = [l for l in self.data["links"] if ip not in (l["source"], l["target"])]
            self.save()

    # ---------- meta / events ----------
    def set_meta(self, key: str, value: Any) -> None:
        with self.lock:
            self.data["meta"][key] = value

    def meta(self, key: str, default=None):
        return self.data["meta"].get(key, default)

    def event(self, kind: str, ip: str | None, message: str) -> None:
        with self.lock:
            self.data["history"].append({"ts": now(), "kind": kind, "ip": ip, "message": message})
            self.data["history"] = self.data["history"][-500:]

    def snapshot(self) -> dict:
        with self.lock:
            return json.loads(json.dumps(self.data))


store = Store()
