#!/usr/bin/env python3
"""Generate a fully fictional inventory for screenshots/demos.

    NETMAP_DATA=/tmp/netmap-demo python scripts/make_demo_data.py
    NETMAP_DATA=/tmp/netmap-demo ./run.sh

Every IP, MAC, hostname, key and device below is made up.
"""
import os
import sys
import time
from pathlib import Path

if not os.environ.get("NETMAP_DATA"):
    sys.exit("set NETMAP_DATA to an empty output directory first")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from netmap.store import store  # noqa: E402

NOW = time.time()
store.data.update({"hosts": {}, "meta": {}, "links": [], "history": []})


def ports(*spec):
    out = {}
    for port, svc, prod, ver in spec:
        out[f"tcp/{port}"] = {"port": port, "proto": "tcp", "state": "open", "reason": "syn-ack",
                              "service": svc, "product": prod, "version": ver, "extrainfo": None,
                              "tunnel": None, "cpe": [], "scripts": {}}
    return out


def host(ip, mac, vendor, name, os_name=None, p=(), **kw):
    store.update_host(ip, mac=mac, vendor=vendor, hostnames=[name] if name else [], status=kw.pop("status", "up"),
                      last_seen=NOW - kw.pop("ago", 40), first_seen=NOW - 86400 * 30, latency_ms=kw.pop("lat", 1.2),
                      os={"name": os_name, "accuracy": 95, "source": "nmap"} if os_name else None,
                      ports=ports(*p), discovered_by=["discover", "ports"], **kw)


host("192.168.1.1", "02:aa:00:00:00:01", "Acme Networks", "gateway.lan", "Linux 5.x (router)",
     [(53, "domain", "dnsmasq", "2.89"), (80, "http", "lighttpd", "1.4.59"), (443, "https", None, None),
          (22, "ssh", "Dropbear sshd", "2020.81")], label="Router", critical=True, lat=0.4)
host("192.168.1.2", "02:aa:00:00:00:02", "Acme Networks", "switch-core.lan", None,
     [(80, "http", "Acme web UI", None)], label="Core switch", uplink="192.168.1.1", type="network", critical=True)
host("192.168.1.3", "02:aa:00:00:00:03", "Acme Networks", "ap-livingroom.lan", None,
     [(80, "http", "Acme web UI", None)], label="Wi-Fi AP", uplink="192.168.1.2", type="network")
host("192.168.1.10", "02:aa:00:00:00:10", "Intel", "workstation.lan", "Linux 6.x",
     [(22, "ssh", "OpenSSH", "9.7")], label="Workstation (this host)", uplink="192.168.1.2",
     extra={"is_self": True, "interface": "eth0"})
host("192.168.1.20", "02:aa:00:00:00:20", "Synology", "nas.lan", "Linux 4.4 (DSM)",
     [(22, "ssh", "OpenSSH", "8.2"), (445, "microsoft-ds", "Samba smbd", "4.x"), (2049, "nfs", None, None),
          (5000, "http", "Synology DSM", None)], label="NAS", uplink="192.168.1.2", critical=True)
host("192.168.1.30", "02:aa:00:00:00:30", "Dell", "pve1.lan", "Linux 6.x (Proxmox)",
     [(22, "ssh", "OpenSSH", "9.2p1"), (8006, "https", "Proxmox VE", None)], label="Proxmox", uplink="192.168.1.2",
     critical=True, tags=["hypervisor"])
host("192.168.1.31", "02:aa:00:00:00:31", None, "pihole.lan", "Linux 6.x",
     [(22, "ssh", "OpenSSH", "9.2p1"), (53, "domain", "dnsmasq", "2.90"), (80, "http", "lighttpd", None)],
     label="Pi-hole", uplink="192.168.1.30", tags=["dns", "vm"])
host("192.168.1.32", "02:aa:00:00:00:32", None, "db.lan", "Linux 6.x",
     [(22, "ssh", "OpenSSH", "7.4"), (5432, "postgresql", "PostgreSQL DB", "13.4"),
          (3306, "mysql", "MySQL", "5.7.33")], label="Database VM", uplink="192.168.1.30", tags=["vm"])
host("192.168.1.40", "02:aa:00:00:00:40", None, "homeassistant.lan", "Linux 6.x",
     [(8123, "http", "Home Assistant", None), (1883, "mqtt", "Mosquitto", "2.0")], label="Home Assistant",
     uplink="192.168.1.30", tags=["vm", "iot"])
host("192.168.1.50", "02:aa:00:00:00:50", "Brother", "printer.lan", None,
     [(80, "http", None, None), (631, "ipp", "CUPS", "2.4"), (9100, "jetdirect", None, None)],
     label="Printer", uplink="192.168.1.3")
host("192.168.1.60", "02:aa:00:00:00:60", "Hikvision", "cam-garage.lan", None,
     [(23, "telnet", "BusyBox telnetd", None), (80, "http", "Hikvision web", None), (554, "rtsp", None, None)],
     label="Garage camera", uplink="192.168.1.2")
host("192.168.1.61", "02:aa:00:00:00:61", "Hikvision", "cam-door.lan", None,
     [(80, "http", "Hikvision web", None), (554, "rtsp", None, None)], label="Door camera", uplink="192.168.1.2")
host("192.168.1.70", "02:aa:00:00:00:70", "LG Electronics", "tv-living.lan", None, [], label="Living room TV",
     uplink="192.168.1.3")
host("192.168.1.80", "02:aa:00:00:00:80", "Espressif", "zigbee-gw.lan", None,
     [(6668, "tuya-local", "Tuya local protocol", None)], uplink="192.168.1.3")
host("192.168.1.85", "02:aa:00:00:00:85", "Raspberry Pi", "zigbee2mqtt.lan", "Linux 6.x",
     [(22, "ssh", "OpenSSH", "9.2p1"), (8080, "http", "Zigbee2MQTT frontend", None)], label="Zigbee2MQTT",
     uplink="192.168.1.2", tags=["zigbee"])
host("192.168.1.101", "02:aa:00:00:01:01", "Apple", "alice-iphone.lan", None, [], label="Alice's iPhone", uplink="192.168.1.3")
host("192.168.1.102", "02:aa:00:00:01:02", "Samsung", "bob-galaxy.lan", None, [], uplink="192.168.1.3")
host("192.168.1.103", "02:aa:00:00:01:03", "Apple", "alice-macbook.lan", "macOS", [], label="Alice's MacBook", uplink="192.168.1.3")
host("192.168.1.150", "02:aa:00:00:01:50", None, None, None, [], uplink="192.168.1.3", ago=86400 * 2, status="down")
host("192.168.1.200", "02:aa:00:00:02:00", None, None, None, [(22, "ssh", "OpenSSH", "5.3")], uplink="192.168.1.3")

store.set_meta("gateway", "192.168.1.1")
store.set_meta("subnets", ["192.168.1.0/24"])
store.set_meta("last_discovery", {"alive": 20, "subnet": "192.168.1.0/24", "ts": NOW - 600})
store.set_meta("routes", {"1.1.1.1": {"ts": NOW - 900, "hops": [
    {"ip": "192.168.1.1", "rtt": 0.5}, {"ip": "10.0.0.1", "rtt": 2.1}, {"ip": "198.51.100.1", "rtt": 8.4}]}})
store.set_meta("docker", {"ts": NOW, "containers": [
    {"id": "a1", "name": "grafana", "image": "grafana/grafana:11", "ports": "0.0.0.0:3000->3000/tcp", "status": "Up 3 days", "networks": ["monitoring"]},
    {"id": "a2", "name": "prometheus", "image": "prom/prometheus", "ports": "9090/tcp", "status": "Up 3 days", "networks": ["monitoring"]}],
    "networks": [{"id": "n1", "name": "monitoring", "driver": "bridge", "subnets": ["172.20.0.0/16"],
                  "containers": [{"id": "a1", "name": "grafana", "ip": "172.20.0.2"},
                                 {"id": "a2", "name": "prometheus", "ip": "172.20.0.3"}]}]})

# --- Zigbee (fictional ieee addresses)
def zb(n, name, typ, model, vendor, desc, power, lqi, batt=None, avail="online"):
    return {"ieee": f"0x00124b00000000{n:02x}", "name": name, "type": typ, "nwk": 0x1000 + n, "vendor": vendor,
            "model": model, "description": desc, "power": power, "interviewed": True, "disabled": False,
            "software": None, "lqi": lqi, "battery": batt, "last_seen": "2026-12-22T18:00:00Z", "availability": avail}
devs = [
    zb(0, "Coordinator", "Coordinator", None, None, None, None, None),
    zb(1, "Hall plug", "Router", "TS011F", "Acme", "Smart plug", "Mains (single phase)", 210),
    zb(2, "Kitchen plug", "Router", "TS011F", "Acme", "Smart plug", "Mains (single phase)", 175),
    zb(3, "Bedroom lamp", "Router", "LED1", "Lumen", "Bulb", "Mains (single phase)", 130),
    zb(4, "Hall motion", "EndDevice", "PIR1", "Acme", "Motion sensor", "Battery", 190, 94),
    zb(5, "Kitchen temp", "EndDevice", "TH1", "Acme", "Temperature sensor", "Battery", 150, 61),
    zb(6, "Door contact", "EndDevice", "DC1", "Acme", "Contact sensor", "Battery", 95, 12),
    zb(7, "Bedroom temp", "EndDevice", "TH1", "Acme", "Temperature sensor", "Battery", 120, 78),
    zb(8, "Garage sensor", "EndDevice", "DC1", "Acme", "Contact sensor", "Battery", 0, 55, "offline"),
]
ie = lambda n: f"0x00124b00000000{n:02x}"
lk = lambda a, b, q, parent=False: {"a": ie(a), "b": ie(b), "lqi": q, "depth": 1, "parent": parent}
store.set_meta("zigbee", {
    "ts": NOW, "url": "https://zigbee2mqtt.lan:8080/", "host": "zigbee2mqtt.lan", "host_ip": "192.168.1.85",
    "authenticated": False, "version": "2.1.0", "coordinator": {"type": "EZSP"}, "channel": 15,
    "pan_id": 6754, "permit_join": False, "devices": devs,
    "links": [lk(1, 0, 210, True), lk(2, 0, 170, True), lk(3, 2, 130, True), lk(4, 1, 190, True),
              lk(5, 2, 150, True), lk(6, 1, 95, True), lk(7, 3, 120, True), lk(2, 1, 140)]})

# --- Tuya (fictional ids / keys)
def tu(i, name, cat, product, parent=None, ip=None, online=True, gw=False):
    return {"id": f"demo{i:04d}", "name": name, "category": cat, "product": product, "model": None, "online": online,
            "sub": parent is not None, "node_id": None, "gateway": gw, "parent": parent, "lan_ip": ip,
            "children": 0, "local_key": "0000000000000000" if gw else None, "uuid": f"uuid-demo-{i}"}
store.set_meta("tuya", {"ts": NOW, "region": "eu", "devices": [
    tu(1, "Zigbee gateway", "wg2", "Zigbee Gateway", ip="192.168.1.80", gw=True),
    tu(2, "Front door lock", "jtmspro", "Smart Lock", parent="demo0001"),
    tu(3, "Hallway curtain", "cl", "Curtain Motor", parent="demo0001"),
    tu(4, "Living room blinds", "cl", "Curtain Motor", parent="demo0001", online=False)]})

store.event("new_host", "192.168.1.200", "New host discovered: 192.168.1.200")
store.event("port_opened", "192.168.1.32", "192.168.1.32: tcp/5432 opened (postgresql)")
store.event("host_down", "192.168.1.150", "192.168.1.150 went offline")
store.save()
print("wrote", store.path)
