#!/usr/bin/env python3
"""lgtv - control LG webOS TVs from the command line (Python stdlib only)."""
import argparse
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import unicodedata
from urllib.parse import urlparse

__version__ = "0.2.0"

SSDP_ST = "urn:lge-com:service:webos-second-screen:1"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_HANDSHAKE = 16 * 1024          # bytes of HTTP headers accepted from the TV
MAX_MESSAGE = 16 * 1024 * 1024     # largest WebSocket message accepted from the TV
MAX_DESCRIPTION = 64 * 1024        # largest SSDP device description fetched during discovery

# Permissions requested at pairing. LG's well-known signed test manifest is
# blacklisted on current firmware, so an unsigned manifest is used and the
# permissions are listed directly.
PERMISSIONS = [
    "LAUNCH", "LAUNCH_WEBAPP", "APP_TO_APP", "CLOSE", "TEST_OPEN", "TEST_PROTECTED", "TEST_SECURE",
    "CONTROL_AUDIO", "CONTROL_DISPLAY", "CONTROL_INPUT_JOYSTICK", "CONTROL_INPUT_MEDIA_RECORDING",
    "CONTROL_INPUT_MEDIA_PLAYBACK", "CONTROL_INPUT_TV", "CONTROL_INPUT_TEXT",
    "CONTROL_MOUSE_AND_KEYBOARD", "CONTROL_POWER", "CONTROL_TV_POWER", "CONTROL_TV_SCREEN",
    "CONTROL_TV_STANBY", "CONTROL_WOL", "READ_APP_STATUS", "READ_CURRENT_CHANNEL",
    "READ_INPUT_DEVICE_LIST", "READ_INSTALLED_APPS", "READ_NETWORK_STATE", "READ_RUNNING_APPS",
    "READ_TV_CHANNEL_LIST", "READ_POWER_STATE", "READ_COUNTRY_INFO", "READ_SETTINGS",
    "READ_NOTIFICATIONS", "READ_LGE_SDX", "READ_UPDATE_INFO", "READ_LGE_TV_INPUT_EVENTS",
    "READ_TV_CURRENT_TIME", "READ_TV_PROGRAM_INFO", "READ_TV_CONTENT_STATE",
    "READ_STORAGE_DEVICE_LIST", "WRITE_NOTIFICATION_TOAST", "WRITE_NOTIFICATION_ALERT",
    "WRITE_SETTINGS", "SEARCH", "UPDATE_FROM_REMOTE_APP",
]
MANIFEST = {"manifestVersion": 1, "appVersion": "1.1", "permissions": PERMISSIONS}

SIMPLE = {
    "off": ("ssap://system/turnOff", None),
    "volup": ("ssap://audio/volumeUp", None),
    "voldown": ("ssap://audio/volumeDown", None),
    "mute": ("ssap://audio/setMute", {"mute": True}),
    "unmute": ("ssap://audio/setMute", {"mute": False}),
    "home": ("ssap://system.launcher/launch", {"id": "com.webos.app.home"}),
}


class TVError(Exception):
    pass


class CertMismatch(TVError):
    pass


def clean(text):
    """Drop control characters (e.g. terminal escape sequences) from text that came off the network."""
    return "".join(ch for ch in str(text) if ch in "\n\t" or unicodedata.category(ch)[0] != "C")


def fmt_fp(fp):
    return ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)).upper()


# ---------------------------------------------------------------- config

def config_dir():
    if os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "lgtv")


def config_path():
    return os.environ.get("LGTV_CONFIG") or os.path.join(config_dir(), "config.json")


def load_config():
    try:
        with open(config_path()) as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    except (OSError, ValueError) as e:
        raise TVError(f"Can't read config {config_path()}: {e}")
    cfg.setdefault("tvs", {})
    return cfg


def save_config(cfg):
    """Write the config (it holds pairing keys) so only the owner can read it."""
    path = config_path()
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    try:
        os.unlink(tmp)  # a stale temp file could carry looser permissions
    except FileNotFoundError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)  # don't depend on umask
        with os.fdopen(fd, "w") as f:
            fd = None
            json.dump(cfg, f, indent=2)
        os.replace(tmp, path)
    except BaseException:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def resolve_tv(args, cfg):
    """Return (name, tv dict). --host / LGTV_HOST gives an ad-hoc TV (paired or not)."""
    host = args.host or os.environ.get("LGTV_HOST")
    if host:
        for name, tv in cfg["tvs"].items():
            if tv.get("host") == host:
                return name, tv
        return None, {"host": host}
    name = args.tv or os.environ.get("LGTV_TV") or cfg.get("default")
    if not name:
        if len(cfg["tvs"]) == 1:
            name = next(iter(cfg["tvs"]))
        elif not cfg["tvs"]:
            raise TVError("No TV configured. Find one with `lgtv discover`, "
                          "then run `lgtv pair <ip>`.")
        else:
            raise TVError("Several TVs configured; pick one with --tv NAME or `lgtv default NAME`.")
    if name not in cfg["tvs"]:
        raise TVError(f"Unknown TV '{name}'. Known: {', '.join(cfg['tvs']) or 'none'}")
    return name, cfg["tvs"][name]


# ---------------------------------------------------------------- websocket

class WS:
    """Minimal WebSocket client.

    TVs use self-signed certificates, so normal CA verification is impossible. Instead the
    certificate's SHA-256 fingerprint is recorded at pairing and passed back in as `pin`;
    a mismatch aborts before anything (in particular the client key) is sent.
    """

    def __init__(self, host, port, path="/", tls=True, timeout=10, pin=None):
        if any(c in str(path) for c in "\r\n "):
            raise ConnectionError("invalid WebSocket path")
        self.fingerprint = None
        raw = socket.create_connection((host, port), timeout=timeout)
        try:
            if tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE  # self-signed; authenticated by pinning below
                self.s = ctx.wrap_socket(raw, server_hostname=host)
                der = self.s.getpeercert(binary_form=True)
                self.fingerprint = hashlib.sha256(der).hexdigest() if der else None
                if pin and not (self.fingerprint and hmac.compare_digest(self.fingerprint, pin)):
                    raise CertMismatch(
                        f"The TV at {host} presented a different certificate than when it was paired.\n"
                        f"  expected {fmt_fp(pin)}\n  got      {fmt_fp(self.fingerprint or '')}\n"
                        "Someone on the network may be intercepting the connection. If you're sure "
                        "it's the same TV (e.g. after a firmware update), pair it again.")
            else:
                self.s = raw
            self._handshake(host, port, path)
        except BaseException:
            raw.close()
            raise

    def _handshake(self, host, port, path):
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
                        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n").encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            if len(resp) > MAX_HANDSHAKE:
                raise ConnectionError("WebSocket handshake response too large")
            chunk = self.s.recv(1024)
            if not chunk:
                raise ConnectionError("WebSocket handshake failed")
            resp += chunk
        head, self.buf = resp.split(b"\r\n\r\n", 1)
        lines = head.split(b"\r\n")
        if b" 101 " not in lines[0] + b" ":
            raise ConnectionError("WebSocket handshake rejected: " + clean(lines[0].decode(errors="replace")))
        expected = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest())
        accept = next((l.split(b":", 1)[1].strip() for l in lines[1:]
                       if l.lower().startswith(b"sec-websocket-accept:")), b"")
        if not hmac.compare_digest(accept, expected):
            raise ConnectionError("WebSocket handshake: bad Sec-WebSocket-Accept")

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise ConnectionError("connection closed by TV")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send(self, obj):
        data = obj.encode() if isinstance(obj, str) else json.dumps(obj).encode()
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126); hdr += struct.pack(">H", n)
        else:
            hdr.append(0x80 | 127); hdr += struct.pack(">Q", n)
        mask = os.urandom(4)
        hdr += mask
        self.s.sendall(bytes(hdr) + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self):
        msg = b""
        while True:
            b1, b2 = self._read(2)
            op, n = b1 & 0x0F, b2 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            if len(msg) + n > MAX_MESSAGE:
                raise ConnectionError("message from TV too large")
            payload = self._read(n)
            if op == 0x8:
                raise ConnectionError("TV closed the connection")
            if op in (0x9, 0xA):
                continue
            msg += payload
            if b1 & 0x80:
                return json.loads(msg)

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


# ---------------------------------------------------------------- TV session

class TV:
    def __init__(self, host, key=None, port=None, pin=None, allow_plain=False, timeout=10):
        """Connect on the saved port, else TLS port 3001. Plain port 3000 (older webOS) is only
        tried when allow_plain is set, so an attacker can't silently downgrade pairing."""
        self.host, self.key, self.ws, self._id, self.pin = host, key, None, 0, pin
        if port:
            attempts = [(port, port != 3000)]
        else:
            attempts = [(3001, True)] + ([(3000, False)] if allow_plain else [])
        errors = []
        for p, tls in attempts:
            try:
                self.ws = WS(host, p, tls=tls, timeout=timeout, pin=pin)
                self.port, self.tls = p, tls
                break
            except (OSError, ConnectionError) as e:
                errors.append(f"port {p}: {clean(e)}")
        if not self.ws:
            hint = "Is it on and on the same network? If it's off, try `lgtv wake`."
            if not port and not allow_plain:
                hint += ("\nOlder TVs (roughly pre-2018 firmware) only offer an unencrypted connection; "
                         "pair with --insecure to allow it.")
            raise TVError(f"Can't reach the TV at {host} ({'; '.join(errors)}).\n{hint}")
        if not self.tls:
            print(f"Warning: connected to {host} without encryption (port 3000); the pairing key "
                  "is visible to anyone on the network.", file=sys.stderr)
        self.fingerprint = self.ws.fingerprint

    def register(self, pairing=False, prompt_timeout=60):
        payload = {"forcePairing": False, "pairingType": "PROMPT", "manifest": MANIFEST}
        if self.key and not pairing:
            payload["client-key"] = self.key
        self.ws.send({"type": "register", "id": "register_0", "payload": payload})
        if pairing:
            print("Accept the pairing prompt on the TV screen...", file=sys.stderr)
            self.ws.s.settimeout(prompt_timeout)
        try:
            while True:
                m = self.ws.recv()
                if m.get("type") == "registered":
                    self.key = m["payload"]["client-key"]
                    self.ws.s.settimeout(10)
                    return self.key
                if m.get("type") == "error":
                    err = clean(m.get("error", "unknown error"))
                    if not pairing:
                        err += " (try re-pairing: `lgtv pair " + self.host + "`)"
                    raise TVError(f"Registration failed: {err}")
                if not pairing and m.get("payload", {}).get("pairingType") == "PROMPT":
                    raise TVError("The TV doesn't recognise this client. "
                                  f"Run `lgtv pair {self.host}` again.")
        except socket.timeout:
            raise TVError("Timed out waiting for the TV to accept pairing.")

    def request(self, uri, payload=None):
        self._id += 1
        rid = f"req_{self._id}"
        self.ws.send({"type": "request", "id": rid, "uri": uri, "payload": payload or {}})
        while True:
            m = self.ws.recv()
            if m.get("id") == rid:
                if m.get("type") == "error":
                    raise TVError(f"TV error: {clean(m.get('error'))}")
                return m.get("payload", {})

    def buttons(self, names):
        p = self.request("ssap://com.webos.service.networkinput/getPointerInputSocket")
        u = urlparse(str(p.get("socketPath", "")))
        if u.scheme not in ("ws", "wss"):
            raise TVError("TV returned an unexpected pointer socket address")
        tls = u.scheme == "wss"
        if self.tls and not tls:
            raise TVError("TV offered an unencrypted pointer socket on an encrypted session")
        # Always connect back to the TV itself; only the port and path come from the TV.
        pws = WS(self.host, u.port or (3001 if tls else 3000), u.path or "/", tls,
                 pin=self.pin or self.fingerprint)
        try:
            for n in names:
                pws.send(f"type:button\nname:{n.upper()}\n\n")
                time.sleep(0.05)
        finally:
            pws.close()
        return {"sent": [n.upper() for n in names]}

    def mac_addresses(self):
        """MACs for Wake-on-LAN. The TV reports both wired and Wi-Fi MACs but not which one
        is in use, so the address seen in the ARP table comes first and the rest follow;
        waking sends to all of them (a magic packet to an unused MAC is harmless)."""
        macs = []
        arp = arp_lookup(self.host)
        if arp:
            macs.append(arp)
        try:
            p = self.request("ssap://com.webos.service.connectionmanager/getinfo")
            for k in ("wifiInfo", "wiredInfo"):
                mac = (p.get(k) or {}).get("macAddress")
                if mac and mac.strip("0:") and normalize_mac(mac) not in macs:
                    macs.append(normalize_mac(mac))
        except (TVError, OSError, ConnectionError, ValueError):
            pass
        return macs

    def close(self):
        if self.ws:
            self.ws.close()


def arp_lookup(ip):
    mac_re = re.compile(r"([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}")
    try:
        with open("/proc/net/arp") as f:
            for line in f:
                parts = line.split()
                if parts and parts[0] == ip and parts[3] != "00:00:00:00:00:00":
                    return parts[3].lower()
    except OSError:
        pass
    try:  # macOS / BSD / Windows
        out = subprocess.run(["arp", "-a", ip] if os.name == "nt" else ["arp", "-n", ip],
                             capture_output=True, text=True, timeout=5).stdout
        m = mac_re.search(out)
        if m:
            return ":".join(x.zfill(2) for x in re.split("[:-]", m.group(0))).lower()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


# ---------------------------------------------------------------- discovery / wake

def discover(timeout=3.0):
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
           f"MX: 2\r\nST: {SSDP_ST}\r\n\r\n").encode()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(0.5)
    found = {}
    end = time.time() + timeout
    for _ in range(2):
        s.sendto(msg, ("239.255.255.250", 1900))
    while time.time() < end:
        try:
            data, (ip, _) = s.recvfrom(4096)
        except socket.timeout:
            continue
        if ip in found:
            continue
        headers = {}
        for line in data.decode(errors="ignore").split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if headers.get("st") != SSDP_ST:  # only webOS TVs, not every SSDP device
            continue
        found[ip] = headers
    s.close()
    return sorted((ip, clean(device_name(ip, h.get("location", "")))) for ip, h in found.items())


def local_subnets():
    """The /24 around this machine's primary IPv4 address, if it's a private network."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # no packet is sent; this just picks the outgoing interface
        ip = s.getsockname()[0]
    except OSError:
        return []
    finally:
        s.close()
    addr = ipaddress.ip_address(ip)
    if not addr.is_private or addr.is_loopback:
        return []
    return [ipaddress.ip_network(ip + "/24", strict=False)]


def is_lg_tv(ip, timeout=1.0):
    """True if ip accepts TLS on 3001 with a certificate issued to LG Electronics."""
    try:
        raw = socket.create_connection((str(ip), 3001), timeout=timeout)
    except OSError:
        return False
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # only identifying the device, nothing is sent
        with ctx.wrap_socket(raw, server_hostname=str(ip)) as s:
            der = s.getpeercert(binary_form=True) or b""
    except (OSError, ssl.SSLError):
        return False
    finally:
        raw.close()
    return b"LG Electronics" in der


def scan(networks=None, workers=64):
    """Fallback for when SSDP replies are blocked (e.g. a host firewall drops them):
    probe port 3001 across the local subnet and keep hosts with an LG certificate."""
    from concurrent.futures import ThreadPoolExecutor
    hosts = [h for n in (local_subnets() if networks is None else networks) for h in n.hosts()]
    with ThreadPoolExecutor(workers) as ex:
        hits = [str(h) for h, ok in zip(hosts, ex.map(is_lg_tv, hosts)) if ok]
    return sorted(hits, key=ipaddress.ip_address)


def device_name(ip, location):
    """Fetch friendlyName from an SSDP description, only over plain HTTP from the responder itself
    (no other schemes, no redirects, size-limited) so a spoofed reply can't point us elsewhere."""
    u = urlparse(location)
    if u.scheme != "http" or u.hostname != ip:
        return ""
    try:
        conn = http.client.HTTPConnection(ip, u.port or 80, timeout=2)
        conn.request("GET", u.path or "/")
        r = conn.getresponse()
        body = r.read(MAX_DESCRIPTION) if r.status == 200 else b""
        conn.close()
    except (OSError, http.client.HTTPException, ValueError):
        return ""
    m = re.search(rb"<friendlyName>(.*?)</friendlyName>", body, re.S)
    return m.group(1).decode(errors="replace").strip()[:80] if m else ""


def normalize_mac(mac):
    hexs = re.sub(r"[^0-9a-fA-F]", "", mac or "")
    if len(hexs) != 12:
        raise TVError(f"Invalid MAC address: {mac!r}")
    return ":".join(hexs[i:i + 2] for i in range(0, 12, 2)).lower()


def mac_list(value):
    """Config/CLI value (a MAC, comma-separated MACs, or a list) -> list of normalized MACs."""
    if not value:
        return []
    items = value if isinstance(value, list) else str(value).split(",")
    return [normalize_mac(m) for m in items if m.strip()]


def wake(macs, host=None, broadcast=None):
    pkts = [b"\xff" * 6 + bytes.fromhex(m.replace(":", "")) * 16 for m in mac_list(macs)]
    targets = [broadcast] if broadcast else ["255.255.255.255"]
    if host and not broadcast:
        try:  # also try the /24 directed broadcast for the TV's subnet (common home setup)
            targets.append(str(ipaddress.ip_network(host + "/24", strict=False).broadcast_address))
        except ValueError:
            pass
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    for pkt in pkts:
        for addr in targets:
            for port in (9, 7):
                try:
                    s.sendto(pkt, (addr, port))
                except OSError:
                    pass
    s.close()


# ---------------------------------------------------------------- CLI

def volume_level(v):
    try:
        n = int(v)
    except ValueError:
        n = -1
    if not 0 <= n <= 100:
        raise argparse.ArgumentTypeError(f"must be a whole number 0-100, got {v!r}")
    return n


def build_parser():
    p = argparse.ArgumentParser(prog="lgtv", description="Control LG webOS TVs over the network.")
    p.add_argument("--tv", metavar="NAME", help="TV to control (default: config default; env LGTV_TV)")
    p.add_argument("--host", metavar="IP", help="TV address, overrides --tv (env LGTV_HOST)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", metavar="command")

    def add(name, help, **kw):
        return sub.add_parser(name, help=help, description=help, **kw)

    add("discover", "find LG TVs on the local network").add_argument(
        "--timeout", type=float, default=3.0, help="seconds to listen (default 3)")
    sp = add("pair", "pair with a TV (accept the prompt on screen)")
    sp.add_argument("ip", nargs="?", help="TV address (default: the selected TV)")
    sp.add_argument("--name", help="name to save it under (default: 'tv', or the existing name)")
    sp.add_argument("--mac", help="MAC address(es) for wake, comma-separated, if detection fails")
    sp.add_argument("--insecure", action="store_true",
                    help="allow an unencrypted connection (port 3000) for older TVs")
    add("tvs", "list configured TVs")
    add("default", "set the default TV").add_argument("name")
    add("forget", "remove a TV from the config").add_argument("name")
    sp = add("wake", "turn the TV on with Wake-on-LAN (must be enabled on the TV)")
    sp.add_argument("--mac", help="MAC address(es), comma-separated (default: saved at pairing)")
    sp.add_argument("--broadcast", metavar="ADDR", help="broadcast address to send to")

    for name in SIMPLE:
        add(name, {"off": "turn the TV off", "volup": "volume up", "voldown": "volume down",
                   "mute": "mute audio", "unmute": "unmute audio",
                   "home": "go to the home screen"}[name])
    add("vol", "set the volume").add_argument("level", type=volume_level, metavar="LEVEL", help="0-100")
    add("toast", "show a notification on the TV").add_argument("text", nargs="+")
    add("apps", "list launchable apps")
    add("launch", "launch an app by id (see `apps`)").add_argument("app_id")
    add("inputs", "list inputs")
    add("input", "switch input (see `inputs`)").add_argument("input_id", help="e.g. HDMI_1")
    add("back", "press BACK")
    add("button", "press remote buttons (UP DOWN LEFT RIGHT ENTER BACK HOME MENU EXIT "
                  "PLAY PAUSE INFO RED GREEN ...)").add_argument("names", nargs="+")
    sp = add("raw", "send any ssap:// request")
    sp.add_argument("uri", help="e.g. ssap://audio/getVolume")
    sp.add_argument("payload", nargs="?", help="JSON payload")
    return p


def connect(args, cfg):
    name, tv = resolve_tv(args, cfg)
    if not tv.get("key"):
        raise TVError(f"TV at {tv['host']} isn't paired. Run `lgtv pair {tv['host']}`.")
    t = TV(tv["host"], tv["key"], tv.get("port"), pin=tv.get("cert"))
    t.register()
    if name and t.fingerprint and not tv.get("cert"):
        # Config from before pinning existed: trust this certificate from now on.
        tv["cert"] = t.fingerprint
        save_config(cfg)
        print(f"Saved the certificate fingerprint for '{name}' ({fmt_fp(t.fingerprint)[:23]}...); "
              "future connections will be checked against it.", file=sys.stderr)
    return t


def cmd_pair(args, cfg):
    host = args.ip
    if host:
        name = args.name or next((n for n, t in cfg["tvs"].items() if t.get("host") == host), None) or "tv"
    else:
        name, tv = resolve_tv(args, cfg)
        host = tv["host"]
        name = args.name or name or "tv"
    if name in cfg["tvs"] and cfg["tvs"][name].get("host") not in (host, None) and not args.name:
        raise TVError(f"A TV named '{name}' already exists at {cfg['tvs'][name]['host']}. "
                      "Use --name to pick another name.")
    t = TV(host, allow_plain=args.insecure)  # no key is sent while pairing, so no pin needed
    try:
        key = t.register(pairing=True)
        macs = mac_list(args.mac) if args.mac else t.mac_addresses()
    finally:
        t.close()
    entry = cfg["tvs"].get(name, {})
    old = entry.get("cert")
    if old and t.fingerprint and old != t.fingerprint:
        print(f"Note: the TV's certificate changed (was {fmt_fp(old)[:23]}..., now "
              f"{fmt_fp(t.fingerprint)[:23]}...). Trusting the new one.", file=sys.stderr)
    entry.update({"host": host, "key": key, "port": t.port})
    if t.fingerprint:
        entry["cert"] = t.fingerprint
    else:
        entry.pop("cert", None)
    if macs:
        entry["mac"] = macs
    cfg["tvs"][name] = entry
    cfg.setdefault("default", name)
    save_config(cfg)
    print(f"Paired '{name}' at {host}" + (f" (MAC {', '.join(macs)})" if macs else ""))
    if not macs:
        print("Couldn't detect the MAC address, so `wake` won't work until you re-pair with --mac.")


def run(args):
    cfg = load_config()
    c = args.cmd
    if c == "discover":
        tvs = discover(args.timeout)
        if not tvs:
            print("No SSDP replies (a firewall may be blocking them); scanning the local network...",
                  file=sys.stderr)
            tvs = [(ip, "LG TV (found by scan)") for ip in scan()]
        if not tvs:
            print("No TVs found. Make sure the TV is on, then pass its IP to `lgtv pair` "
                  "(find it in the TV's network settings or your router).")
        for ip, name in tvs:
            print(f"{ip:16} {name}")
        return
    if c == "pair":
        return cmd_pair(args, cfg)
    if c == "tvs":
        if not cfg["tvs"]:
            print("No TVs configured.")
        for n, t in cfg["tvs"].items():
            mark = "*" if n == cfg.get("default") else " "
            print(f"{mark} {n:15} {t.get('host', ''):16} {', '.join(mac_list(t.get('mac'))) or '(no MAC)'}")
        return
    if c in ("default", "forget"):
        if args.name not in cfg["tvs"]:
            raise TVError(f"Unknown TV '{args.name}'")
        if c == "default":
            cfg["default"] = args.name
        else:
            del cfg["tvs"][args.name]
            if cfg.get("default") == args.name:
                cfg.pop("default")
        return save_config(cfg)
    if c == "wake":
        try:
            _, tv = resolve_tv(args, cfg)
        except TVError:
            if not args.mac:
                raise
            tv = {}
        macs = mac_list(args.mac or tv.get("mac"))
        if not macs:
            raise TVError("No MAC address known for this TV. Pass --mac, or re-pair while it's on.")
        wake(macs, tv.get("host"), args.broadcast)
        print("Wake packet sent.")
        return

    t = connect(args, cfg)
    try:
        if c in SIMPLE:
            out = t.request(*SIMPLE[c])
        elif c == "vol":
            out = t.request("ssap://audio/setVolume", {"volume": args.level})
        elif c == "toast":
            out = t.request("ssap://system.notifications/createToast", {"message": " ".join(args.text)})
        elif c == "launch":
            out = t.request("ssap://system.launcher/launch", {"id": args.app_id})
        elif c == "input":
            out = t.request("ssap://tv/switchInput", {"inputId": args.input_id})
        elif c == "apps":
            for lp in t.request("ssap://com.webos.applicationManager/listLaunchPoints").get("launchPoints", []):
                print(f"{clean(lp.get('id', '')):45} {clean(lp.get('title', ''))}")
            return
        elif c == "inputs":
            for d in t.request("ssap://tv/getExternalInputList").get("devices", []):
                print(f"{clean(d.get('id', '')):12} {clean(d.get('label', ''))}")
            return
        elif c in ("button", "back"):
            out = t.buttons(args.names if c == "button" else ["BACK"])
        elif c == "raw":
            try:
                payload = json.loads(args.payload) if args.payload else None
            except ValueError as e:
                raise TVError(f"Payload isn't valid JSON: {e}")
            out = t.request(args.uri, payload)
        print(json.dumps(out, indent=2))  # ensure_ascii escapes any control characters
    finally:
        t.close()


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 1
    try:
        run(args)
    except TVError as e:
        print(f"lgtv: {e}", file=sys.stderr)
        return 1
    except (OSError, ConnectionError) as e:
        print(f"lgtv: connection problem: {clean(e)}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
