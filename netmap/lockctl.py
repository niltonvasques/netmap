"""lockctl — control the Zigbee lock locally through the Tuya gateway, no cloud.

Everything here is local: it speaks the Tuya LAN protocol (3.4) to the gateway at
tcp/6668 and relays commands to the lock sub-device by its Zigbee node id. The cloud
can be firewalled off and this keeps working.

Credentials (gateway id + local key, lock id + node id) are read from the netmap
inventory (data/inventory.json), so no secrets live in this file. The unlock key and
member id live in data/lockctl.json (also gitignored), created on first run.

Usage:
    lockctl status            # door, battery, bolt, last alarm
    lockctl unlock            # open the door (asks to confirm)
    lockctl unlock -y         # open without confirmation
    lockctl watch [seconds]   # stream live lock events (default 300s)
    lockctl devices           # list Tuya devices netmap knows about
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import time
from pathlib import Path

DATA_DIR = Path(os.environ.get("NETMAP_DATA") or (Path(__file__).resolve().parent.parent / "data"))
INVENTORY = DATA_DIR / "inventory.json"
LOCKCTL_CFG = DATA_DIR / "lockctl.json"
DEFAULT_CFG = {"unlock_key": "96656680", "member": 1}
VERSION = 3.4

# jtmspro door-lock datapoints worth naming
DOOR_STATE = 47       # closed_opened: "closed" / "open"
BATTERY = 10          # residual_electricity (%)
MOTOR = 57            # lock_motor_state
REVERSE = 12          # reverse_lock
ALARM = 9             # alarm_lock (last alarm reason)
DOORBELL = 14
REMOTE_RESULT = 22    # ack of a remote unlock command
REMOTE_UNLOCK = 49    # remote_no_dp_key: the unlock command we send
SETKEY = 48           # remote_no_pd_setkey (cloud-issued; informational)
UNLOCK_OK = "AAAB"    # lock's DP49 reply (bytes 00 00 01) on a successful remote unlock

DP_LABELS = {
    1: "unlock_fingerprint", 2: "unlock_password", 5: "unlock_card", 8: "open_close",
    9: "alarm_lock", 10: "battery_%", 12: "reverse_lock", 14: "doorbell",
    22: "remote_result", 23: "remote_unlock_switch", 47: "door", 48: "setkey",
    49: "remote_unlock", 57: "lock_motor_state", 71: "arming_switch", 76: "normal_open_switch",
}


def die(msg: str) -> "None":
    print(f"lockctl: {msg}", file=sys.stderr)
    sys.exit(1)


def load_inventory() -> dict:
    if not INVENTORY.exists():
        die(f"inventory not found at {INVENTORY} — run a Tuya scan in netmap first")
    try:
        return json.loads(INVENTORY.read_text())
    except (OSError, ValueError) as e:
        die(f"cannot read {INVENTORY}: {e}")


def load_config() -> dict:
    cfg = dict(DEFAULT_CFG)
    if LOCKCTL_CFG.exists():
        try:
            cfg.update(json.loads(LOCKCTL_CFG.read_text()))
        except (OSError, ValueError) as e:
            die(f"cannot read {LOCKCTL_CFG}: {e}")
    else:
        try:
            LOCKCTL_CFG.write_text(json.dumps(DEFAULT_CFG, indent=2) + "\n")
        except OSError:
            pass  # not fatal; defaults still apply
    return cfg


def tuya_devices() -> list[dict]:
    return ((load_inventory().get("meta") or {}).get("tuya") or {}).get("devices") or []


def resolve(gateway_ip: str | None, device_sel: str | None) -> tuple[dict, dict]:
    """Pick the gateway and the lock sub-device from the inventory."""
    devs = tuya_devices()
    if not devs:
        die("no Tuya devices in the inventory — run a Tuya scan in netmap first")

    gws = [d for d in devs if d.get("gateway") and d.get("lan_ip")]
    if gateway_ip:
        gws = [d for d in gws if d.get("lan_ip") == gateway_ip]
    if not gws:
        die("no Tuya gateway with a LAN IP found" + (f" at {gateway_ip}" if gateway_ip else ""))
    if len(gws) > 1:
        die("multiple gateways; pick one with --gateway-ip " + ", ".join(g["lan_ip"] for g in gws))
    gw = gws[0]
    if not gw.get("local_key"):
        die(f"gateway {gw['name']} has no local_key stored — re-run the Tuya scan")

    kids = [d for d in devs if d.get("parent") == gw["id"]]
    if device_sel:
        sel = device_sel.lower()
        kids = [d for d in kids if sel in (d.get("name") or "").lower() or d.get("id") == device_sel]
        if not kids:
            die(f"no sub-device of {gw['name']} matches {device_sel!r}")
    else:
        locks = [d for d in kids if d.get("category") == "jtmspro"]
        kids = locks or kids
    if not kids:
        die(f"gateway {gw['name']} has no sub-devices in the inventory")
    if len(kids) > 1:
        die("multiple sub-devices; pick one with --device <name|id>: "
            + ", ".join(f"{d['name']!r}" for d in kids))
    lock = kids[0]
    if not lock.get("node_id"):
        die(f"{lock['name']} has no Zigbee node_id stored — re-run the Tuya scan")
    return gw, lock


def connect(gw: dict, lock: dict):
    import tinytuya
    g = tinytuya.Device(gw["id"], address=gw["lan_ip"], local_key=gw["local_key"],
                        version=VERSION, persist=True)
    g.set_socketPersistent(True)
    child = tinytuya.Device(lock["id"], cid=lock["node_id"], parent=g)
    return g, child


def build_unlock(key: str, member: int, action: bytes = b"\x00\x01") -> str:
    body = b"\x01" + int(member).to_bytes(2, "big") + str(key).encode() + action
    return base64.b64encode(body).decode()


def dps_of(msg) -> dict:
    if not isinstance(msg, dict):
        return {}
    return msg.get("dps") or (msg.get("data") or {}).get("dps") or {}


def jsonable(obj):
    """tinytuya replies embed a Device object under 'device' — strip anything unserializable."""
    if isinstance(obj, dict):
        return {k: jsonable(v) for k, v in obj.items() if k != "device"}
    if isinstance(obj, (list, tuple)):
        return [jsonable(x) for x in obj]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return repr(obj)


def decode_lock_dp(dp: int, val) -> str:
    """Investigative decode of a base64 lock datapoint (DP48 setkey / DP49 unlock/result):
    hex, ascii, parsed unlock fields, plus guesses at embedded keys and validity timestamps."""
    if not isinstance(val, str):
        return str(val)
    try:
        raw = base64.b64decode(val, validate=True)
    except Exception:  # noqa: BLE001
        return str(val)
    asc = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
    parts = [f"hex=[{raw.hex(' ')}] len={len(raw)} ascii={asc!r}"]
    if dp == REMOTE_UNLOCK and len(raw) >= 5 and raw[0] == 1:
        member = int.from_bytes(raw[1:3], "big")
        parts.append(f"→ member={member} key={raw[3:-2].decode('ascii', 'replace')!r} action={raw[-2:].hex(' ')}")
    tss = [(i, int.from_bytes(raw[i:i + 4], "big")) for i in range(max(0, len(raw) - 3))]
    tss = [(i, v) for i, v in tss if 1_500_000_000 <= v <= 2_100_000_000]
    if tss:
        parts.append("maybe-timestamps: "
                     + "; ".join(f"@{i}={time.strftime('%Y-%m-%d %H:%M', time.localtime(v))}" for i, v in tss))
    digits = re.findall(rb"\d{4,}", raw)
    if digits:
        parts.append("digit-runs: " + ", ".join(d.decode() for d in digits))
    return "  |  ".join(parts)


def read_status(child) -> dict | None:
    """Poll the lock's datapoints. Returns the dps dict, or None if nothing came back
    (a sleepy end device that only reports on events will give None)."""
    st = child.status()
    if not isinstance(st, dict) or st.get("Error") or st.get("Err"):
        return None
    return st.get("dps") or {}


def subdev_online(g, retries: int = 3) -> tuple[list, list]:
    """Ask the gateway which Zigbee children it currently sees (response can race the
    session handshake, so retry a few times)."""
    g.status()  # warm the session so the subdev response isn't lost
    for _ in range(retries):
        try:
            data = (g.subdev_query() or {}).get("data") or {}
            if data.get("online") or data.get("offline"):
                return data.get("online") or [], data.get("offline") or []
        except Exception:  # noqa: BLE001 - best-effort
            pass
        time.sleep(1)
    return [], []


def render_dps(dps: dict, gw: dict, lock: dict) -> None:
    door = dps.get(str(DOOR_STATE))
    bat = dps.get(str(BATTERY))
    motor = dps.get(str(MOTOR))
    print(f"{lock['name']}  (via {gw['name']} {gw['lan_ip']}, local)")
    print(f"  door    : {door if door is not None else '?'}")
    print(f"  battery : {str(bat) + '%' if bat is not None else '?'}")
    print(f"  bolt    : {'engaged' if motor else 'released' if motor is not None else '?'}"
          f" (lock_motor_state={motor})")
    if str(ALARM) in dps:
        print(f"  alarm   : {dps[str(ALARM)]}")
    if str(REVERSE) in dps:
        print(f"  reverse_lock: {dps[str(REVERSE)]}")
    extra = {k: v for k, v in dps.items()
             if k not in {str(DOOR_STATE), str(BATTERY), str(MOTOR), str(ALARM), str(REVERSE)}}
    if extra:
        named = ", ".join(f"{DP_LABELS.get(int(k), k)}={v}" for k, v in sorted(extra.items(), key=lambda x: int(x[0])))
        print(f"  other   : {named}")


# ---- commands ---------------------------------------------------------------

def cmd_status(args) -> None:
    gw, lock = resolve(args.gateway_ip, args.device)
    g, child = connect(gw, lock)
    online, offline = subdev_online(g)
    mesh = lock["node_id"] in online
    dps = read_status(child)
    if not dps and args.wait:
        print(f"no cached state; listening {args.wait}s for a lock event…", file=sys.stderr)
        end, acc = time.time() + args.wait, {}
        while time.time() < end and not acc:
            acc.update(dps_of(g.receive()))
        dps = acc or dps

    if args.json:
        print(json.dumps({"gateway": gw["lan_ip"], "lock": lock["name"],
                          "mesh_online": mesh, "dps": dps or {}}, ensure_ascii=False))
        return
    if dps:
        render_dps(dps, gw, lock)
        return
    # No cached datapoints — explain why (sleepy end device + cleared cache), not a failure.
    print(f"{lock['name']}  (via {gw['name']} {gw['lan_ip']}, local)")
    if mesh:
        print("  mesh    : online (the gateway sees the lock)")
        print("  state   : no cached state yet. This lock only pushes its state on events,")
        print("            and the gateway's cache was cleared when it lost power.")
        print("            It reappears after the next unlock / keypad / door event.")
        print("            → run  ./lockctl watch  and touch the lock, or  ./lockctl status --wait 60")
    elif lock["node_id"] in offline:
        print("  mesh    : OFFLINE — the gateway cannot see the lock right now.")
        print("            Give it a minute to rejoin after the gateway reboot.")
    else:
        print("  mesh    : unknown (the gateway did not report sub-device status).")


def cmd_unlock(args) -> None:
    gw, lock = resolve(args.gateway_ip, args.device)
    cfg = load_config()
    key = args.key or cfg["unlock_key"]
    payload = build_unlock(key, cfg.get("member", 1))

    if not args.yes:
        if not sys.stdin.isatty():
            die("refusing to unlock non-interactively without -y/--yes")
        ans = input(f"Unlock {lock['name']} via {gw['name']} ({gw['lan_ip']})? type 'open' to confirm: ")
        if ans.strip().lower() != "open":
            print("aborted.")
            return

    if args.debug:
        import tinytuya
        tinytuya.set_debug(True)
    g, child = connect(gw, lock)
    online, offline = subdev_online(g)
    if lock["node_id"] in offline:
        die("lock is OFFLINE on the Zigbee mesh right now — wait for it to rejoin, then retry")

    print(f"→ sending unlock (DP{REMOTE_UNLOCK}, member={cfg.get('member', 1)}) to {lock['name']} …")
    # nowait=False so the lock's direct reply to the command is captured, not discarded
    direct = child.set_value(REMOTE_UNLOCK, payload, nowait=False)
    if args.debug and direct:
        print(f"  direct reply: {json.dumps(jsonable(direct), ensure_ascii=False)}")

    msgs, accepted, opened, result = [], False, False, None
    end = time.time() + args.timeout
    for src in (direct,) + (None,) * 10_000:  # fold in the direct reply, then poll events
        d = dps_of(src) if src is not None else dps_of(g.receive())
        if d:
            msgs.append(d)
            if d.get(str(REMOTE_UNLOCK)) == UNLOCK_OK or d.get(str(REMOTE_RESULT)) in (True, "true", 1):
                accepted, result = True, d.get(str(REMOTE_RESULT), d.get(str(REMOTE_UNLOCK)))
            if d.get(str(DOOR_STATE)) == "open":
                opened = True
        if opened or time.time() >= end:
            break

    if opened or accepted:
        print(f"✓ unlock accepted — door opening (result={result!r}). It will auto-relock.")
        return
    # Failure: show everything we captured so the cause is visible.
    print("✗ door did not open.")
    if any(str(REMOTE_RESULT) in m or str(REMOTE_UNLOCK) in m for m in msgs):
        print(f"  the lock replied but not with success → command delivered, REJECTED.")
    else:
        print(f"  no reply from the lock within {args.timeout}s → the gateway did not complete the")
        print("  unlock. For this lock that happens when the Tuya cloud is unreachable.")
    print(f"  captured dps: {msgs or 'none'}")


def cmd_watch(args) -> None:
    gw, lock = resolve(args.gateway_ip, args.device)
    g, child = connect(gw, lock)
    secs = args.seconds
    logf = open(args.log, "a") if args.log else None

    def emit(line: str) -> None:
        print(line)
        if logf:
            logf.write(line + "\n")
            logf.flush()

    emit(f"# watching {lock['name']} via {gw['name']} ({gw['lan_ip']}) for {secs}s — Ctrl-C to stop")
    dps = read_status(child)
    if dps:
        emit(f"{time.strftime('%H:%M:%S')}  baseline: door={dps.get(str(DOOR_STATE))} "
             f"battery={dps.get(str(BATTERY))}")
    else:
        online, _ = subdev_online(g)
        state = "online, no cached state" if lock["node_id"] in online else "no response"
        emit(f"{time.strftime('%H:%M:%S')}  baseline: {state} — events will appear below")
    end = time.time() + secs
    last_hb = time.time()
    try:
        while time.time() < end:
            dps = dps_of(g.receive())
            if dps:
                ts = time.strftime('%H:%M:%S')
                named = ", ".join(f"{DP_LABELS.get(int(k), k)}={v}" for k, v in dps.items())
                emit(f"{ts}  {named}")
                # decode the security-relevant payloads so a setkey/unlock is readable
                for k, v in dps.items():
                    if int(k) in (SETKEY, REMOTE_UNLOCK):
                        emit(f"{ts}    DP{k} {DP_LABELS.get(int(k), '')}: {decode_lock_dp(int(k), v)}")
            if time.time() - last_hb > 8:
                g.heartbeat(nowait=True)
                last_hb = time.time()
    except KeyboardInterrupt:
        emit("# stopped.")
    finally:
        if logf:
            logf.close()


def cmd_devices(args) -> None:
    for d in tuya_devices():
        role = "gateway" if d.get("gateway") else ("child" if d.get("parent") else "device")
        loc = d.get("lan_ip") or (f"cid {d['node_id']}" if d.get("node_id") else "-")
        on = "online" if d.get("online") else "OFFLINE"
        print(f"  {d.get('name',''):<26} {d.get('category',''):<12} {role:<8} {on:<8} {loc}")


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="lockctl", description="Control the Zigbee lock locally (no cloud).")
    p.add_argument("--gateway-ip", help="select the gateway by LAN IP (if more than one)")
    p.add_argument("--device", help="select the sub-device by name or id (default: the jtmspro lock)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("status", help="show door/battery/bolt state")
    s.add_argument("--json", action="store_true", help="raw JSON output")
    s.add_argument("--wait", type=int, default=0, metavar="SECS",
                   help="if no cached state, listen this many seconds for the next event")
    s.set_defaults(func=cmd_status)

    u = sub.add_parser("unlock", help="open the door")
    u.add_argument("-y", "--yes", action="store_true", help="skip the confirmation prompt")
    u.add_argument("--key", help="override the unlock key (default: from data/lockctl.json)")
    u.add_argument("--timeout", type=float, default=8.0, help="seconds to wait for the open event")
    u.add_argument("--debug", action="store_true", help="enable tinytuya protocol debug output")
    u.set_defaults(func=cmd_unlock)

    w = sub.add_parser("watch", help="stream live lock events (decodes DP48 setkey / DP49)")
    w.add_argument("seconds", nargs="?", type=int, default=300)
    w.add_argument("--log", metavar="FILE", help="also append events to this file")
    w.set_defaults(func=cmd_watch)

    d = sub.add_parser("devices", help="list Tuya devices from the inventory")
    d.set_defaults(func=cmd_devices)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
