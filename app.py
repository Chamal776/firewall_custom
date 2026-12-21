#!/usr/bin/env python3
"""Local-only FirewallCentral dashboard and protected-port observer."""
import csv
import collections
import contextlib
import datetime as dt
import functools
import hashlib
import hmac
import io
import json
import os
import secrets
import re
import socket
import shutil
import sqlite3
import struct
import subprocess
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from firewallctl import read_state, command
import dns_filter
import powerctl
import report
import insights
import backup_bundle
import tempfile

BASE = Path("/opt/firewallcentral")
DB = Path("/var/lib/firewallcentral/traffic.sqlite3")
AUTH = Path("/etc/firewallcentral/auth.json")
EVE = Path("/var/log/suricata/eve.json")
DOMAINS = Path("/etc/firewallcentral/domains.json")
DNS_CONFIG = Path("/etc/dnsmasq.d/firewallcentral-block.conf")
NOTIFY = Path("/etc/firewallcentral/notifications.json")
DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
DOMAIN_PERIODS = {"today": 1, "week": 7, "month": 30,
                  "3months": 90, "6months": 180, "year": 365}
LOCK = threading.RLock()
MAC = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
pending = collections.defaultdict(lambda: [0, 0, None, None, None, None])
pending_domains = collections.defaultdict(lambda: [0, 0.0, 0.0])
pending_dns_bypass = collections.defaultdict(lambda: [0, 0.0, 0.0])
SPEEDS = {}
OUI = {}
SERVICE_STATUS = {}
CAPTURE = {"packets": 0, "drops": 0}
SESSIONS = {}
LOGIN_FAILURES = collections.deque()
AUTH_LOCK = threading.RLock()
SESSION_SECONDS = 8 * 60 * 60
FLUSH_TICK = time.monotonic()
PRUNE_TICK = time.monotonic()
SESSION_GAP_SECONDS = 300
DEVICE_TYPES = {"PC", "Desktop", "Laptop", "Router", "Phone", "Tablet", "Printer", "TV", "Camera", "Network", "Server", "IoT", "Speaker", "Watch", "Other"}


def load_oui():
    path = Path("/usr/share/ieee-data/oui.txt")
    if not path.exists():
        return
    try:
        with path.open(encoding="utf-8", errors="replace") as source:
            for line in source:
                if "(hex)" in line:
                    prefix, vendor = line.split("(hex)", 1)
                    prefix = re.sub("[^0-9A-Fa-f]", "", prefix).lower()
                    if len(prefix) == 6:
                        OUI[prefix] = vendor.strip()[:100]
    except OSError:
        pass


def manufacturer(mac, hostname=None, vendor_class=None):
    # Locally administered MACs do not identify a hardware manufacturer.
    maker = None if int(mac[1], 16) & 2 else OUI.get(mac.replace(":", "")[:6])
    if maker:
        return maker
    identity = " ".join((hostname or "", vendor_class or "")).lower()
    if re.search(r"\b(?:iphone|ipad|ipod|imac|macbook|mac\s+mini|mac\s+pro|mac\s+studio|apple[- ]?tv|homepod|apple\s+watch)\b", identity):
        return "Apple (inferred from device name)"
    return None


def infer_type(hostname, vendor_class, maker=None):
    clue = " ".join((hostname or "", vendor_class or "")).lower()
    patterns = (("Printer", ("printer", "laserjet", "officejet", "epson", "brother")),
                ("Camera", ("camera", "ipcam", "hikvision", "dahua")),
                 ("Phone", ("iphone", "ipod", "android", "pixel", "galaxy-phone", "oneplus")),
                ("Tablet", ("ipad", "tablet")),
                 ("TV", ("apple-tv", "apple tv", "appletv", "smart-tv", "bravia", "chromecast", "firetv")),
                 ("Speaker", ("homepod",)),
                 ("Watch", ("apple-watch", "apple watch")),
                ("Laptop", ("laptop", "macbook", "thinkpad")),
                ("Router", ("router", "gateway", "access-point", "unifi", "mikrotik", "openwrt")),
                ("Server", ("server", "truenas", "synology", "qnap")),
                 ("PC", ("desktop", "imac", "macmini", "mac mini", "mac pro", "mac studio", "windows", "msft", "workstation")))
    result = next((label for label, words in patterns if any(word in clue for word in words)), None)
    if result:
        return result
    # OUI can hint at a network appliance, but generic PC/phone manufacturers
    # make the rest ambiguous; leave those unknown rather than guessing.
    maker = (maker or "").lower()
    if any(word in maker for word in ("mikrotik", "ubiquiti", "netgear", "aruba networks")):
        return "Router"
    return "Unknown"


@contextlib.contextmanager
def db():
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def init_db():
    DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with db() as con:
        con.execute("PRAGMA journal_mode=WAL")
        con.executescript("""
        CREATE TABLE IF NOT EXISTS devices (
          mac TEXT PRIMARY KEY, ip TEXT, first_seen TEXT, last_seen TEXT,
          rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS daily (
          mac TEXT NOT NULL, day TEXT NOT NULL, rx INTEGER NOT NULL DEFAULT 0,
          tx INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(mac,day)
        );
        CREATE TABLE IF NOT EXISTS device_ips (
          mac TEXT NOT NULL, address TEXT NOT NULL, family TEXT NOT NULL,
          first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
          seen_count INTEGER NOT NULL DEFAULT 1,
          PRIMARY KEY(mac,address)
        );
        CREATE TABLE IF NOT EXISTS dns_activity (
          id INTEGER PRIMARY KEY,
          mac TEXT NOT NULL,
          domain TEXT NOT NULL,
          bucket_start INTEGER NOT NULL,
          first_seen REAL NOT NULL,
          last_seen REAL NOT NULL,
          query_count INTEGER NOT NULL DEFAULT 1,
          UNIQUE(mac,domain,bucket_start)
        );
        CREATE INDEX IF NOT EXISTS dns_activity_device_recent
          ON dns_activity(mac,last_seen DESC,id DESC);
        CREATE TABLE IF NOT EXISTS dns_daily (
          id INTEGER PRIMARY KEY,
          mac TEXT NOT NULL,
          domain TEXT NOT NULL,
          day TEXT NOT NULL,
          first_seen REAL NOT NULL,
          last_seen REAL NOT NULL,
          query_count INTEGER NOT NULL DEFAULT 1,
          UNIQUE(mac,domain,day)
        );
        CREATE INDEX IF NOT EXISTS dns_daily_device_day ON dns_daily(mac,day);
        CREATE INDEX IF NOT EXISTS dns_daily_device_recent ON dns_daily(mac,last_seen DESC,id DESC);
        CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS events (
          id INTEGER PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL,
          detail TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS deliveries (
          id INTEGER PRIMARY KEY, event_id INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
          next_at REAL NOT NULL, last_error TEXT
        );
        CREATE TABLE IF NOT EXISTS dns_bypass (
          mac TEXT NOT NULL, destination TEXT NOT NULL, transport TEXT NOT NULL,
          port INTEGER NOT NULL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY(mac,destination,transport,port)
        );
        """)
        columns = {row[1] for row in con.execute("PRAGMA table_info(devices)")}
        for column in ("name", "hostname", "vendor_class", "type_override", "device_group", "notes", "ipv6", "session_start"):
            if column not in columns:
                con.execute(f"ALTER TABLE devices ADD COLUMN {column} TEXT")
        for column in ("session_rx", "session_tx"):
            if column not in columns:
                con.execute(f"ALTER TABLE devices ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0")
        if "pinned" not in columns:
            con.execute("ALTER TABLE devices ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0")
        # Older versions stored either address family in the single ip field.
        con.execute("UPDATE devices SET ipv6=COALESCE(ipv6,ip),ip=NULL WHERE instr(COALESCE(ip,''),':')>0")
        # DHCP probes and older observers could save an unspecified address.
        # Preserve the MAC profile and usage; only discard unusable addresses.
        con.execute("UPDATE devices SET ip=NULL WHERE ip IN ('0.0.0.0','255.255.255.255','')")
        con.execute("UPDATE devices SET ipv6=NULL WHERE ipv6 IN ('::','') OR lower(ipv6) LIKE 'fe80:%'")
        # Seed the last known address once for existing installations. Earlier
        # versions did not keep address changes, so older IPs cannot be recovered.
        con.execute("""INSERT OR IGNORE INTO device_ips(mac,address,family,first_seen,last_seen)
            SELECT mac,ip,'IPv4',last_seen,last_seen FROM devices WHERE ip IS NOT NULL""")
        con.execute("""INSERT OR IGNORE INTO device_ips(mac,address,family,first_seen,last_seen)
            SELECT mac,ipv6,'IPv6',last_seen,last_seen FROM devices WHERE ipv6 IS NOT NULL""")
        # Backfill v1.3.6 observations once. Five-minute buckets crossing UTC
        # midnight cannot be split retroactively; assign them to their first day.
        if not con.execute("SELECT 1 FROM schema_migrations WHERE name='dns_daily_v1'").fetchone():
            con.execute("""INSERT INTO dns_daily(mac,domain,day,first_seen,last_seen,query_count)
                SELECT mac,domain,date(first_seen,'unixepoch'),MIN(first_seen),MAX(last_seen),SUM(query_count)
                FROM dns_activity GROUP BY mac,domain,date(first_seen,'unixepoch')""")
            con.execute("INSERT INTO schema_migrations(name) VALUES('dns_daily_v1')")
        prune_history(con)


def prune_history(con):
    """Keep 30 days of detailed data and 365 UTC days of DNS summaries."""
    cutoff = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=29)).isoformat()
    con.execute("DELETE FROM daily WHERE day < ?", (cutoff,))
    con.execute("DELETE FROM device_ips WHERE last_seen < ?", (cutoff,))
    # DNS activity is sampled into five-minute buckets and retained for 30 days.
    con.execute("DELETE FROM dns_activity WHERE last_seen < ?", (time.time() - 30 * 86400,))
    year_cutoff = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=364)).isoformat()
    con.execute("DELETE FROM dns_daily WHERE day < ?", (year_cutoff,))
    con.execute("DELETE FROM dns_bypass WHERE last_seen < ?", (time.time() - 30 * 86400,))
    con.execute("DELETE FROM dns_bypass WHERE rowid NOT IN "
                "(SELECT rowid FROM dns_bypass ORDER BY last_seen DESC LIMIT 10000)")
    # Avoid unbounded disk growth on unusually busy networks.
    total = con.execute("SELECT COUNT(*) FROM dns_activity").fetchone()[0]
    if total > 250000:
        con.execute("DELETE FROM dns_activity WHERE id IN "
                    "(SELECT id FROM dns_activity ORDER BY last_seen ASC LIMIT ?)",
                    (total - 250000,))


def event(kind, detail):
    with LOCK, db() as con:
        cursor = con.execute("INSERT INTO events(at,kind,detail) VALUES(?,?,?)",
                             (dt.datetime.now(dt.timezone.utc).isoformat(), kind, detail))
        try:
            config = json.loads(NOTIFY.read_text())
        except (OSError, ValueError):
            config = {}
        if config.get("enabled") and kind in config.get("kinds", []):
            con.execute("INSERT INTO deliveries(event_id,next_at) VALUES(?,?)", (cursor.lastrowid,time.time()))
        con.execute("DELETE FROM events WHERE id NOT IN "
                    "(SELECT id FROM events ORDER BY id DESC LIMIT 2000)")
        con.execute("DELETE FROM deliveries WHERE event_id NOT IN (SELECT id FROM events)")


def notification_config():
    try:
        config = json.loads(NOTIFY.read_text())
        return {"enabled": bool(config.get("enabled")), "url": config.get("url", ""),
                "kinds": config.get("kinds", [])}
    except (OSError, ValueError):
        return {"enabled": False, "url": "", "kinds": []}


class HTTPSOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        if urlparse(newurl).scheme != "https":
            raise OSError("Webhook redirect must remain HTTPS")
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def set_notification_config(data):
    if not isinstance(data.get("url", ""), str):
        raise ValueError("Invalid webhook URL")
    url = data.get("url", "").strip()
    parsed = urlparse(url)
    if url and (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password):
        raise ValueError("Use an HTTPS webhook URL without embedded credentials")
    kinds = data.get("kinds", [])
    if not isinstance(kinds, list) or any(k not in ("new device", "IDS alert", "service health") for k in kinds):
        raise ValueError("Invalid notification event types")
    config = {"enabled": bool(data.get("enabled")), "url": url, "kinds": sorted(set(kinds))}
    if config["enabled"] and (not url or not kinds):
        raise ValueError("Choose an HTTPS endpoint and at least one event type")
    target = NOTIFY.with_suffix(".tmp")
    target.write_text(json.dumps(config))
    target.chmod(0o600)
    os.replace(target, NOTIFY)
    return config


def valid_browser_origin(origin, host):
    parsed = urlparse(origin or "")
    local = parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost")
    lan = parsed.scheme == "https" and parsed.netloc == "10.5.200.200:8443"
    return (parsed.netloc == host and (local or lan) and
            parsed.path in ("", "/") and not parsed.query and not parsed.fragment)


def verify_password(username, password):
    if not isinstance(username, str) or not isinstance(password, str):
        return False
    try:
        auth = json.loads(AUTH.read_text())
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(),
                      bytes.fromhex(auth["salt"]), 350_000)
        return hmac.compare_digest(username, "admin") and hmac.compare_digest(
            digest, bytes.fromhex(auth["hash"]))
    except (ValueError, KeyError, UnicodeDecodeError, OSError, TypeError):
        return False


def create_session():
    token = secrets.token_urlsafe(32)
    with AUTH_LOCK:
        now = time.monotonic()
        for key, expires in list(SESSIONS.items()):
            if expires <= now:
                del SESSIONS[key]
        SESSIONS[token] = now + SESSION_SECONDS
    return token


def session_valid(token):
    if not token:
        return False
    with AUTH_LOCK:
        expires = SESSIONS.get(token, 0)
        return expires > time.monotonic()


def login_allowed():
    with AUTH_LOCK:
        now = time.monotonic()
        while LOGIN_FAILURES and now - LOGIN_FAILURES[0] > 60:
            LOGIN_FAILURES.popleft()
        return len(LOGIN_FAILURES) < 6


def record_login_failure():
    with AUTH_LOCK:
        LOGIN_FAILURES.append(time.monotonic())


def cpu_frequency_mhz():
    """Current clock of CPU 0, when Linux exposes it."""
    for name in ("scaling_cur_freq", "cpuinfo_cur_freq"):
        try:
            value = int((Path("/sys/devices/system/cpu/cpu0/cpufreq") / name).read_text())
            if 100000 <= value <= 10000000:
                return round(value / 1000)
        except (OSError, ValueError):
            pass
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("cpu MHz"):
                return round(float(line.split(":", 1)[1].strip()))
    except (OSError, ValueError, IndexError):
        pass
    return None


@functools.lru_cache(maxsize=1)
def hardware_identity():
    """Static hardware details, read once instead of on every live sample."""
    model = None
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith(("model name", "Hardware", "Processor")) and ":" in line:
                model = line.split(":", 1)[1].strip()[:120] or None
                if model:
                    break
    except OSError:
        pass
    speeds = []
    dmidecode = shutil.which("dmidecode")
    if dmidecode:
        try:
            info = subprocess.run([dmidecode, "--type", "17"], capture_output=True,
                                  text=True, timeout=3, check=False)
            if info.returncode == 0:
                for block in info.stdout.split("Memory Device"):
                    lines = block.splitlines()
                    if not any(re.match(r"\s*Size:\s*[1-9]", line) for line in lines):
                        continue
                    match = None
                    for label in ("Configured Memory Speed", "Configured Clock Speed", "Speed"):
                        match = next((re.search(r"^\s*" + label + r":\s*(\d+)\s*(MT/s|MHz)", line)
                                      for line in lines if re.search(r"^\s*" + label + r":", line)), None)
                        if match:
                            break
                    if match:
                        speeds.append((int(match.group(1)), match.group(2)))
        except (OSError, subprocess.TimeoutExpired):
            pass
    unique_speeds = sorted(set(speeds))
    memory_speed = " / ".join(str(speed) + " " + unit for speed, unit in unique_speeds) or None
    return {"cpu_model": model, "memory_speed": memory_speed}


def live_metrics():
    """Small, read-only kernel snapshot; no database, nft subprocess or IDS log scan."""
    readings = {}
    for name in ("enp3s0", "enp4s0"):
        base = Path("/sys/class/net") / name / "statistics"
        try:
            readings[name] = {key: int((base / key).read_text()) for key in
                              ("rx_bytes", "tx_bytes", "rx_dropped", "tx_dropped")}
        except (OSError, ValueError):
            readings[name] = {}
    try:
        ticks = [int(v) for v in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
        cpu = {"total": sum(ticks), "idle": ticks[3] + ticks[4]}
    except (OSError, ValueError, IndexError):
        cpu = None
    mem = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith(("MemTotal:", "MemAvailable:")):
                key, value = line.split(":", 1)
                mem[key] = int(value.split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    try:
        disk = shutil.disk_usage("/var/lib/firewallcentral")
        disk_data = {"used": disk.used, "total": disk.total}
    except OSError:
        disk_data = None
    return {"at": time.time(), "interfaces": readings, "cpu": cpu,
            "cpu_mhz": cpu_frequency_mhz(),
            "memory": mem, "disk": disk_data}


def deliver_notifications():
    opener = urllib.request.build_opener(HTTPSOnlyRedirect)
    while True:
        with LOCK, db() as con:
            jobs = [dict(r) for r in con.execute(
                "SELECT deliveries.id,deliveries.attempts,events.kind,events.detail,events.at "
                "FROM deliveries JOIN events ON events.id=deliveries.event_id "
                "WHERE deliveries.next_at<=? ORDER BY deliveries.id LIMIT 10", (time.time(),))]
        config = notification_config()
        for job in jobs:
            if not config["enabled"] or job["kind"] not in config["kinds"]:
                with LOCK, db() as con:
                    con.execute("DELETE FROM deliveries WHERE id=?",(job["id"],))
                continue
            payload=json.dumps({"event": job["kind"], "detail": job["detail"], "at": job["at"]}).encode()
            try:
                req=urllib.request.Request(config["url"],data=payload,
                    headers={"Content-Type":"application/json","User-Agent":"FirewallCentral/1"},method="POST")
                with opener.open(req,timeout=4) as response:
                    if response.status < 200 or response.status >= 300:
                        raise OSError("HTTP " + str(response.status))
                with LOCK, db() as con:
                    con.execute("DELETE FROM deliveries WHERE id=?",(job["id"],))
            except Exception as exc:
                attempts = job["attempts"]+1
                with LOCK, db() as con:
                    if attempts >= 8:
                        con.execute("DELETE FROM deliveries WHERE id=?",(job["id"],))
                    else:
                        con.execute("UPDATE deliveries SET attempts=?,next_at=?,last_error=? WHERE id=?",
                                    (attempts,time.time()+min(3600,2**attempts*10),str(exc)[:200],job["id"]))
                if attempts >= 8:
                    event("delivery failed", f'{job["kind"]}: {str(exc)[:120]}')
        time.sleep(5)


def monitor_health():
    previous = {}
    while True:
        current = {}
        for service in ("nftables", "dnsmasq", "firewallcentral-ids"):
            try:
                current[service] = subprocess.run(["systemctl","is-active","--quiet",service],
                                                 check=False,timeout=3).returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                current[service] = False
        for port in ("enp3s0", "enp4s0"):
            try:
                current[port] = (Path("/sys/class/net")/port/"carrier").read_text().strip() == "1"
            except OSError:
                current[port] = False
        with LOCK:
            SERVICE_STATUS.update(current)
        for name, active in current.items():
            if name in previous and previous[name] != active:
                event("service health", f"{name}: {'online' if active else 'offline'}")
        previous = current
        time.sleep(30)


def monitor_ids():
    seen = set()
    first = True
    while True:
        try:
            alerts = eve_alerts(100)
        except OSError:
            time.sleep(10)
            continue
        fresh = []
        for alert in alerts:
            key = (alert["at"],alert["signature"],alert["src"],alert["dst"])
            if key not in seen and not first:
                fresh.append(alert)
        seen = {(a["at"],a["signature"],a["src"],a["dst"]) for a in alerts}
        first = False
        for alert in reversed(fresh):
            event("IDS alert", f'{alert["signature"]}: {alert["src"]} -> {alert["dst"]}')
        time.sleep(10)


def fmt_mac(raw):
    return ":".join(f"{v:02x}" for v in raw)


def packet_info(packet, outgoing):
    if len(packet) < 14:
        return None
    dest, src = packet[:6], packet[6:12]
    ethertype = struct.unpack("!H", packet[12:14])[0]
    offset = 14
    for _ in range(2):
        if ethertype not in (0x8100, 0x88a8) or len(packet) < offset + 4:
            break
        ethertype = struct.unpack("!H", packet[offset + 2:offset + 4])[0]
        offset += 4
    mac = fmt_mac(dest if outgoing else src)
    if int(mac[:2], 16) & 1:  # Ignore group/broadcast destinations.
        return None
    ip = None
    if ethertype == 0x0800 and len(packet) >= offset + 20:
        try:
            ip = socket.inet_ntop(socket.AF_INET,
                  packet[offset + (16 if outgoing else 12):offset + (20 if outgoing else 16)])
        except OSError:
            pass
    elif ethertype == 0x0806 and len(packet) >= offset + 28:
        ip = socket.inet_ntop(socket.AF_INET,
              packet[offset + (24 if outgoing else 14):offset + (28 if outgoing else 18)])
    elif ethertype == 0x86dd and len(packet) >= offset + 40:
        ip = socket.inet_ntop(socket.AF_INET6,
              packet[offset + (24 if outgoing else 8):offset + (40 if outgoing else 24)])
    return mac, ip, len(packet), outgoing


def dns_question(packet):
    """Return a plain DNS domain requested on UDP/53 by the frame sender.

    Strictly bound work per packet; ignore fragmented packets and malformed DNS.
    """
    if len(packet) < 14 or len(packet) > 4096:
        return None
    offset = 14
    family = int.from_bytes(packet[12:14], "big")
    for _ in range(2):
        if family not in (0x8100, 0x88a8) or len(packet) < offset + 4:
            break
        family = int.from_bytes(packet[offset + 2:offset + 4], "big")
        offset += 4
    if family == 0x0800 and len(packet) >= offset + 28:
        ihl = (packet[offset] & 15) * 4
        if ihl < 20 or len(packet) < offset + ihl + 8 or packet[offset + 9] != 17:
            return None
        if int.from_bytes(packet[offset + 6:offset + 8], "big") & 0x3fff:
            return None
        udp = offset + ihl
    elif family == 0x86dd and len(packet) >= offset + 48:
        if packet[offset + 6] != 17:  # IPv6 extension headers are not decoded here.
            return None
        udp = offset + 40
    else:
        return None
    if int.from_bytes(packet[udp + 2:udp + 4], "big") != 53:
        return None
    size = int.from_bytes(packet[udp + 4:udp + 6], "big")
    if size < 25 or udp + size > len(packet):
        return None
    data = packet[udp + 8:udp + size]
    if len(data) < 17 or data[2] & 0x80 or int.from_bytes(data[4:6], "big") != 1:
        return None
    pos = 12
    labels = []
    for _ in range(40):
        if pos >= len(data):
            return None
        n = data[pos]
        pos += 1
        if n == 0:
            break
        if n > 63 or pos + n > len(data):  # Includes compressed labels.
            return None
        try:
            labels.append(data[pos:pos + n].decode("ascii"))
        except UnicodeDecodeError:
            return None
        pos += n
    else:
        return None
    if pos + 4 > len(data):
        return None
    kind, qclass = struct.unpack("!HH", data[pos:pos + 4])
    if kind not in (1, 28, 64, 65) or qclass != 1:
        return None
    domain = ".".join(labels).lower()
    if domain.endswith((".local", ".lan", ".internal", ".home.arpa", ".in-addr.arpa", ".ip6.arpa")):
        return None
    return domain if DOMAIN.fullmatch(domain) else None


def mdns_hostname(packet):
    """Read a host's own mDNS A/AAAA response; never trust advertised names for other IPs."""
    if len(packet) < 14 or len(packet) > 4096:
        return None
    offset = 14
    family = struct.unpack("!H", packet[12:14])[0]
    for _ in range(2):
        if family not in (0x8100, 0x88a8) or len(packet) < offset + 4:
            break
        family = struct.unpack("!H", packet[offset + 2:offset + 4])[0]
        offset += 4
    if family == 0x0800 and len(packet) >= offset + 20:
        ihl = (packet[offset] & 15) * 4
        if ihl < 20 or len(packet) < offset + ihl + 8 or packet[offset + 9] != 17:
            return None
        if int.from_bytes(packet[offset + 6:offset + 8], "big") & 0x3fff:
            return None
        source = packet[offset + 12:offset + 16]
        udp = offset + ihl
        record_type = 1
    elif family == 0x86dd and len(packet) >= offset + 40 + 8:
        if packet[offset + 6] != 17:
            return None
        source = packet[offset + 8:offset + 24]
        udp = offset + 40
        record_type = 28
    else:
        return None
    if packet[udp:udp + 4] != b"\x14\xe9\x14\xe9":  # UDP 5353 → 5353
        return None
    size = int.from_bytes(packet[udp + 4:udp + 6], "big")
    if size < 20 or udp + size > len(packet):
        return None
    payload = packet[udp + 8:udp + size]
    if len(payload) < 12 or not payload[2] & 0x80:  # DNS response only
        return None
    questions, answers, authority, additional = struct.unpack("!4H", payload[4:12])
    if questions + answers + authority + additional > 64:
        return None

    def name_at(start):
        labels, pos, end, seen = [], start, None, set()
        for _ in range(32):
            if pos >= len(payload):
                return None, None
            length = payload[pos]
            if length & 0xc0 == 0xc0:
                if pos + 1 >= len(payload):
                    return None, None
                target = ((length & 0x3f) << 8) | payload[pos + 1]
                if target >= len(payload) or target in seen:
                    return None, None
                seen.add(target)
                if end is None:
                    end = pos + 2
                pos = target
                continue
            if length & 0xc0:
                return None, None
            pos += 1
            if length == 0:
                return ".".join(labels), end if end is not None else pos
            if length > 63 or pos + length > len(payload):
                return None, None
            labels.append(payload[pos:pos + length].decode("utf-8", "replace"))
            pos += length
        return None, None

    pos = 12
    for _ in range(questions):
        _, pos = name_at(pos)
        if pos is None or pos + 4 > len(payload):
            return None
        pos += 4
    for _ in range(answers + authority + additional):
        hostname, pos = name_at(pos)
        if pos is None or pos + 10 > len(payload):
            return None
        kind = int.from_bytes(payload[pos:pos + 2], "big")
        length = int.from_bytes(payload[pos + 8:pos + 10], "big")
        pos += 10
        if pos + length > len(payload):
            return None
        value = payload[pos:pos + length]
        pos += length
        if kind == record_type and value == source and hostname and hostname.lower().endswith(".local"):
            clean = hostname[:-6].strip()[:100]
            if clean and all(c.isprintable() for c in clean):
                return clean
    return None


def dhcp_identity(packet):
    """Return a DHCP client hostname and vendor class, if the frame has them."""
    if len(packet) < 14:
        return None, None
    offset = 14
    ethertype = struct.unpack("!H", packet[12:14])[0]
    for _ in range(2):
        if ethertype not in (0x8100, 0x88a8) or len(packet) < offset + 4:
            break
        ethertype = struct.unpack("!H", packet[offset + 2:offset + 4])[0]
        offset += 4
    if ethertype != 0x0800 or len(packet) < offset + 20:
        return None, None
    ihl = (packet[offset] & 15) * 4
    if ihl < 20 or packet[offset + 9] != 17 or len(packet) < offset + ihl + 8 + 240:
        return None, None
    udp = offset + ihl
    sport, dport = struct.unpack("!HH", packet[udp:udp + 4])
    if (sport, dport) != (68, 67):
        return None, None
    bootp = udp + 8
    if packet[bootp + 236:bootp + 240] != b"\x63\x82\x53\x63":
        return None, None
    options = packet[bootp + 240:]
    hostname = vendor_class = None
    i = 0
    while i < len(options):
        code = options[i]
        i += 1
        if code == 255:
            break
        if code == 0:
            continue
        if i >= len(options) or i + 1 + options[i] > len(options):
            break
        length = options[i]
        value = options[i + 1:i + 1 + length]
        i += 1 + length
        if code in (12, 60):
            clean = value.decode("utf-8", errors="replace").strip()[:100]
            clean = "".join(c for c in clean if c.isprintable())
            if code == 12:
                hostname = clean or None
            else:
                vendor_class = clean or None
    return hostname, vendor_class


def flush():
    global FLUSH_TICK, PRUNE_TICK
    with LOCK:
        batch = dict(pending)
        pending.clear()
        domain_batch = dict(pending_domains)
        pending_domains.clear()
        bypass_batch = dict(pending_dns_bypass)
        pending_dns_bypass.clear()
    tick = time.monotonic()
    seconds = max(1, tick - FLUSH_TICK)
    FLUSH_TICK = tick
    if tick - PRUNE_TICK >= 3600:
        with LOCK, db() as con:
            prune_history(con)
        PRUNE_TICK = tick
    if not batch and not domain_batch and not bypass_batch:
        return
    at = dt.datetime.now(dt.timezone.utc).isoformat()
    day = at[:10]
    new = []
    returned = []
    with db() as con:
        for mac, values in batch.items():
            rx, tx, ip, hostname, vendor_class = values[:5]
            ipv6 = values[5] if len(values) > 5 else None
            exists = con.execute("SELECT last_seen,name,hostname,vendor_class,type_override,session_start FROM devices WHERE mac=?", (mac,)).fetchone()
            gap = ((dt.datetime.fromisoformat(at) - dt.datetime.fromisoformat(exists["last_seen"])).total_seconds()
                   if exists else None)
            new_session = not exists or gap > SESSION_GAP_SECONDS or not exists["session_start"]
            if not exists:
                new.append(mac)
            elif gap > 15:
                returned.append((mac, exists["name"] or hostname or exists["hostname"] or mac))
            con.execute("""
              INSERT INTO devices(mac,ip,ipv6,first_seen,last_seen,rx,tx,hostname,vendor_class,session_start,session_rx,session_tx)
              VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
              ON CONFLICT(mac) DO UPDATE SET
                ip=COALESCE(excluded.ip,devices.ip),last_seen=excluded.last_seen,
                ipv6=COALESCE(excluded.ipv6,devices.ipv6),
                rx=devices.rx+excluded.rx,tx=devices.tx+excluded.tx,
                session_start=CASE WHEN ? THEN excluded.session_start ELSE devices.session_start END,
                session_rx=CASE WHEN ? THEN excluded.session_rx ELSE devices.session_rx+excluded.session_rx END,
                session_tx=CASE WHEN ? THEN excluded.session_tx ELSE devices.session_tx+excluded.session_tx END,
                hostname=COALESCE(excluded.hostname,devices.hostname),
                vendor_class=COALESCE(excluded.vendor_class,devices.vendor_class)
            """, (mac, ip, ipv6, at, at, rx, tx, hostname, vendor_class, at, rx, tx,
                  new_session, new_session, new_session))
            con.execute("""
              INSERT INTO daily(mac,day,rx,tx) VALUES(?,?,?,?)
              ON CONFLICT(mac,day) DO UPDATE SET
                rx=daily.rx+excluded.rx,tx=daily.tx+excluded.tx
            """, (mac, day, rx, tx))
            for address, family in ((ip, "IPv4"), (ipv6, "IPv6")):
                if address:
                    con.execute("""INSERT INTO device_ips(mac,address,family,first_seen,last_seen)
                        VALUES(?,?,?,?,?) ON CONFLICT(mac,address) DO UPDATE SET
                        last_seen=excluded.last_seen,seen_count=device_ips.seen_count+1""",
                        (mac, address, family, at, at))
            with LOCK:
                SPEEDS[mac] = (rx / seconds, tx / seconds, tick)
        for (mac, domain, bucket), (count, first, last) in domain_batch.items():
            con.execute("""INSERT INTO dns_activity(mac,domain,bucket_start,first_seen,last_seen,query_count)
                VALUES(?,?,?,?,?,?) ON CONFLICT(mac,domain,bucket_start) DO UPDATE SET
                first_seen=MIN(dns_activity.first_seen,excluded.first_seen),
                last_seen=MAX(dns_activity.last_seen,excluded.last_seen),
                query_count=dns_activity.query_count+excluded.query_count""",
                (mac, domain, bucket, first, last, count))
            utc_day = dt.datetime.fromtimestamp(first, dt.timezone.utc).date().isoformat()
            con.execute("""INSERT INTO dns_daily(mac,domain,day,first_seen,last_seen,query_count)
                VALUES(?,?,?,?,?,?) ON CONFLICT(mac,domain,day) DO UPDATE SET
                first_seen=MIN(dns_daily.first_seen,excluded.first_seen),
                last_seen=MAX(dns_daily.last_seen,excluded.last_seen),
                query_count=dns_daily.query_count+excluded.query_count""",
                (mac, domain, utc_day, first, last, count))
        for (mac, destination, transport, port), (count, first, last) in bypass_batch.items():
            con.execute("""INSERT INTO dns_bypass(mac,destination,transport,port,first_seen,last_seen,attempts)
                VALUES(?,?,?,?,?,?,?) ON CONFLICT(mac,destination,transport,port) DO UPDATE SET
                last_seen=MAX(dns_bypass.last_seen,excluded.last_seen),
                attempts=dns_bypass.attempts+excluded.attempts""",
                (mac, destination, transport, port, first, last, count))
    for mac in new:
        with db() as con:
            identity = con.execute("SELECT name,hostname,vendor_class,type_override,ip,ipv6 FROM devices WHERE mac=?", (mac,)).fetchone()
        name = identity["name"] or identity["hostname"] or mac
        maker = manufacturer(mac, identity["hostname"], identity["vendor_class"])
        kind = identity["type_override"] or infer_type(identity["hostname"], identity["vendor_class"], maker)
        event("new device", f"{name} ({mac}) · {identity['ip'] or identity['ipv6'] or 'IP unknown'} · {kind} · {maker or 'manufacturer unknown'}")
    for mac, name in returned:
        event("device returned", f"{name} ({mac})")


def sniff():
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    sock.bind(("enp4s0", 0))
    last_flush = time.monotonic()
    while True:
        sock.settimeout(1)
        try:
            packet, address = sock.recvfrom(65535)
            # AF_PACKET tuple element 2 is PACKET_OUTGOING (4) for egress.
            info = packet_info(packet, address[2] == 4)  # Linux PACKET_OUTGOING
            if info:
                mac, ip, length, outgoing = info
                hostname, vendor_class = dhcp_identity(packet) if not outgoing else (None, None)
                if not outgoing and not hostname:
                    hostname = mdns_hostname(packet)
                domain = dns_question(packet) if not outgoing and ip not in (None, "0.0.0.0", "::") else None
                dns_attempt = insights.dns_destination(packet) if not outgoing and ip not in (None, "0.0.0.0", "::") else None
                with LOCK:
                    entry = pending[mac]
                    entry[0 if outgoing else 1] += length
                    if ip and ip not in ("0.0.0.0", "::") and not ip.lower().startswith("fe80:"):
                        entry[5 if ":" in ip else 2] = ip
                    if hostname:
                        entry[3] = hostname
                    if vendor_class:
                        entry[4] = vendor_class
                    if domain:
                        observed = time.time()
                        bucket = int(observed // 300) * 300
                        key = (mac, domain, bucket)
                        if key in pending_domains or len(pending_domains) < 4000:
                            record = pending_domains[key]
                            record[0] += 1
                            record[1] = record[1] or observed
                            record[2] = observed
                    if dns_attempt:
                        destination, transport, port = dns_attempt
                        key = (mac, destination, transport, port)
                        if key in pending_dns_bypass or len(pending_dns_bypass) < 2000:
                            record = pending_dns_bypass[key]
                            record[0] += 1
                            record[1] = record[1] or time.time()
                            record[2] = time.time()
        except socket.timeout:
            pass
        if time.monotonic() - last_flush >= 3:
            flush()
            try:
                packets, drops = struct.unpack("II", sock.getsockopt(263, 6, 8))
                with LOCK:
                    CAPTURE["packets"] += packets
                    CAPTURE["drops"] += drops
            except (OSError, ValueError, struct.error):
                pass
            last_flush = time.monotonic()


def eve_alerts(limit=20, max_bytes=512_000):
    if not EVE.exists():
        return []
    # Tail only a bounded amount of data from this rotating log.
    try:
        with EVE.open("rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - max_bytes))
            lines = f.read().splitlines()
    except OSError:
        return []
    alerts = []
    for line in reversed(lines):
        try:
            item = json.loads(line)
            if item.get("event_type") == "alert":
                alerts.append({
                    "at": item.get("timestamp"),
                    "src": item.get("src_ip"),
                    "dst": item.get("dest_ip"),
                    "signature": item.get("alert", {}).get("signature"),
                    "action": item.get("alert", {}).get("action")
                })
        except (ValueError, UnicodeDecodeError):
            continue
        if len(alerts) >= limit:
            break
    return alerts


def ids_snapshot():
    """Report detection coverage separately from the number of alerts."""
    active = subprocess.run(["systemctl", "is-active", "--quiet", "firewallcentral-ids"],
                            check=False).returncode == 0
    result = {"active": active, "log_exists": EVE.exists(), "log_bytes": 0,
              "last_event_at": None, "alerts": [], "error": None}
    if not result["log_exists"]:
        return result
    try:
        result["log_bytes"] = EVE.stat().st_size
        result["alerts"] = eve_alerts(100, 4_000_000)
        with EVE.open("rb") as source:
            source.seek(max(0, result["log_bytes"] - 128_000))
            for line in reversed(source.read().splitlines()):
                try:
                    item = json.loads(line)
                    if item.get("timestamp"):
                        result["last_event_at"] = item["timestamp"]
                        break
                except (ValueError, UnicodeDecodeError):
                    continue
    except OSError as exc:
        result["error"] = f"Cannot read IDS log: {exc.strerror or type(exc).__name__}"
    return result


def counters_snapshot():
    """Read policy and DoS drop counters in one nftables query per state refresh."""
    hits = {}
    dos = {"syn": 0, "udp": 0}
    try:
        result = subprocess.run(["nft", "-j", "list", "table", "bridge", "firewallcentral"],
                                capture_output=True, text=True, timeout=3, check=True)
        for entry in json.loads(result.stdout).get("nftables", []):
            rule = entry.get("rule", {})
            comment = rule.get("comment", "")
            if comment.startswith("rule:") or comment in ("aegira:dos:syn", "aegira:dos:udp"):
                counter = next((e["counter"] for e in rule.get("expr", []) if "counter" in e), {})
                if comment.startswith("rule:"):
                    hits[comment[5:]] = {"packets": counter.get("packets", 0),
                                         "bytes": counter.get("bytes", 0)}
                else:
                    dos[comment.rsplit(":", 1)[1]] = int(counter.get("packets", 0))
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired):
        pass
    return hits, dos


def rule_hits():
    return counters_snapshot()[0]


def dos_counters():
    return counters_snapshot()[1]


def logs_snapshot():
    """Retained audit history and alert records from the current IDS EVE file.

    Suricata may rotate its log. Bound the read to 16 MiB so a large EVE file
    cannot stall the dashboard or exhaust memory.
    """
    with LOCK, db() as con:
        audit = [dict(row) for row in con.execute(
            "SELECT id,at,kind,detail FROM events ORDER BY id DESC LIMIT 2000")]
    rows = [{"id": "audit-" + str(item["id"]), "at": item["at"],
             "source": "Audit", "kind": item["kind"], "detail": item["detail"]}
            for item in audit]
    ids = eve_alerts(limit=1000, max_bytes=16_000_000)
    for index, item in enumerate(ids):
        address = " → ".join(x for x in (item.get("src"), item.get("dst")) if x)
        rows.append({"id": "ids-" + str(index), "at": item.get("at") or "",
                     "source": "IDS", "kind": item.get("action") or "Alert",
                     "detail": (item.get("signature") or "Unidentified detection") +
                               (" · " + address if address else "")})
    rows.sort(key=lambda item: item["at"], reverse=True)
    return {"entries": rows, "audit_count": len(audit), "ids_count": len(ids),
            "coverage": "Audit: latest 2,000 saved events. IDS: latest 1,000 alerts within the last 16 MB of the current Suricata EVE log. Rotated logs are not included."}


def insights_snapshot():
    with LOCK, db() as con:
        bypass = [dict(row) for row in con.execute("""
            SELECT b.mac,COALESCE(d.name,d.hostname,b.mac) AS name,
                   b.destination,b.transport,b.port,b.first_seen,b.last_seen,b.attempts
            FROM dns_bypass b LEFT JOIN devices d ON d.mac=b.mac
            ORDER BY b.last_seen DESC LIMIT 100""")]
    ids = ids_snapshot()
    return {"dns_bypass": bypass, "incidents": insights.group_incidents(ids['alerts']),
            "ids_active": ids['active'], "ids_log_error": ids['error'],
            "coverage": "Direct DNS to other destinations on TCP/UDP 53 or TCP 853, seen on the protected port. Encrypted DNS on HTTPS/443 is not identified. IDS incidents cover only recent alerts in the current EVE log."}


def backup_status():
    mount = Path('/mnt/aegira-backups')
    active = os.path.ismount(mount)
    secret = Path('/etc/firewallcentral/backup-passphrase')
    armed = secret.is_file() and secret.stat().st_mode & 0o777 == 0o600
    records = sorted((mount / 'aegira').glob('Aegira-*.aegbackup'), reverse=True) if active else []
    return {'mounted': active, 'configured': armed,
            'latest': records[0].name if records else None,
            'mount': str(mount),
            'schedule': 'Daily at 02:30 in the appliance time zone once the share and passphrase are configured.'}


def safe_csv_cell(value):
    """Prevent spreadsheet formula execution on exported event text."""
    value = str(value or "")
    if value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def state():
    with LOCK, db() as con:
        devices = [dict(row) for row in con.execute(
            "SELECT * FROM devices ORDER BY last_seen DESC LIMIT 500")]
        daily = [dict(row) for row in con.execute(
            "SELECT * FROM daily WHERE day>=date('now','-29 days') "
            "ORDER BY day DESC LIMIT 15000")]
        events = [dict(row) for row in con.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT 60")]
        monthly = [dict(row) for row in con.execute(
            "SELECT mac, substr(day,1,7) AS month, SUM(rx) AS rx, SUM(tx) AS tx "
            "FROM daily WHERE day >= date('now','-29 days') "
            "GROUP BY mac, substr(day,1,7) ORDER BY month DESC LIMIT 10000")]
        deliveries = con.execute("SELECT COUNT(*) FROM deliveries").fetchone()[0]
    policy = read_state()
    now = dt.datetime.now(dt.timezone.utc)
    today = now.date().isoformat()
    totals = collections.defaultdict(lambda: [0, 0, 0, 0])
    for item in daily:
        counts = totals[item['mac']]
        counts[0] += item['rx']
        counts[1] += item['tx']
        if item['day'] == today:
            counts[2] += item['rx']
            counts[3] += item['tx']
    for d in devices:
        d['rolling_rx'], d['rolling_tx'], d['today_rx'], d['today_tx'] = totals[d['mac']]
        d["status"] = ("blocked" if d["mac"] in policy["blocked"] else
                       "IP blocked" if d["ip"] in policy["blocked_ips"] or d["ipv6"] in policy["blocked_ips"] else
                       "approved" if d["mac"] in policy["approved"] else "unknown")
        d["online"] = (now - dt.datetime.fromisoformat(d["last_seen"])).total_seconds() < 15
        d["manufacturer"] = manufacturer(d["mac"], d["hostname"], d["vendor_class"])
        d["device_type"] = d["type_override"] or infer_type(d["hostname"], d["vendor_class"], d["manufacturer"])
        d["type_source"] = "manual" if d["type_override"] else "inferred" if d["device_type"] != "Unknown" else "unknown"
        with LOCK:
            speed = SPEEDS.get(d["mac"])
        d["rx_bps"] = speed[0] if speed and time.monotonic() - speed[2] < 10 else 0
        d["tx_bps"] = speed[1] if speed and time.monotonic() - speed[2] < 10 else 0
    try:
        nft = subprocess.run(["nft", "list", "table", "bridge", "firewallcentral"],
                             capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.TimeoutExpired):
        nft = ""
    interfaces = {}
    for name in ("enp3s0", "enp4s0"):
        base = Path("/sys/class/net") / name / "statistics"
        try:
            interfaces[name] = {key: int((base / key).read_text()) for key in
                                ("rx_bytes", "tx_bytes", "rx_dropped", "tx_dropped")}
        except (OSError, ValueError):
            interfaces[name] = {}
    try:
        active_connections = int(Path("/proc/sys/net/netfilter/nf_conntrack_count").read_text())
    except (OSError, ValueError):
        active_connections = None
    mem = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith(("MemTotal:", "MemAvailable:")):
                key, value = line.split(":", 1)
                mem[key] = int(value.strip().split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    disk = shutil.disk_usage("/var/lib/firewallcentral")
    links = {}
    for name in ("enp3s0", "enp4s0"):
        base = Path("/sys/class/net") / name
        try:
            carrier = (base / "carrier").read_text().strip() == "1"
            speed = (base / "speed").read_text().strip() if carrier else None
        except OSError:
            carrier, speed = False, None
        links[name] = {"carrier": carrier, "speed_mbps": speed}
    cpu_ticks = None
    try:
        ticks = [int(v) for v in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
        cpu_ticks = {"total": sum(ticks), "idle": ticks[3] + ticks[4]}
    except (OSError, ValueError, IndexError):
        pass
    health = {"cpu_ticks": cpu_ticks, "cpu_count": os.cpu_count(),
              "cpu_mhz": cpu_frequency_mhz(), **hardware_identity(),
              "load": os.getloadavg(), "memory": mem,
              "disk_used": disk.used, "disk_total": disk.total, "links": links}
    try:
        domains = json.loads(DOMAINS.read_text())
    except (OSError, ValueError):
        domains = []
    top = sorted(devices, key=lambda d: d["rolling_rx"] + d["rolling_tx"], reverse=True)[:10]
    with LOCK:
        services = dict(SERVICE_STATUS)
        capture = dict(CAPTURE)
    hits, protection_counts = counters_snapshot()
    return {"devices": devices, "daily": daily, "monthly": monthly,
            "top": [{"mac": d["mac"], "name": d["name"] or d["hostname"] or d["mac"],
                      "total": d["rolling_rx"] + d["rolling_tx"]} for d in top], "events": events,
            "policy": policy, "alerts": eve_alerts(), "nft": nft,
            "rule_hits": hits,
            "dos_counters": protection_counts,
            "notifications": notification_config(), "pending_deliveries": deliveries,
            "services": services,
            "capture": capture,
            "domains": domains,
            "adblock": dns_filter.settings(),
            "interfaces": interfaces, "active_connections": active_connections,
            "health": health,
            "dns_active": subprocess.run(["systemctl", "is-active", "--quiet", "dnsmasq"],
                         check=False).returncode == 0,
            "generated_at": now.isoformat()}


def device_ip_history(mac):
    """Read one MAC's recent addresses without inflating the live state feed."""
    if not MAC.fullmatch(mac):
        raise ValueError("Invalid MAC")
    with LOCK, db() as con:
        return [dict(row) for row in con.execute(
            "SELECT address,family,first_seen,last_seen,seen_count FROM device_ips "
            "WHERE mac=? AND last_seen>=date('now','-29 days') "
            "ORDER BY last_seen DESC LIMIT 300", (mac,))]


def device_domain_history(mac, before=None, period="month"):
    """Page recent DNS requests or older daily summaries for one MAC."""
    if not MAC.fullmatch(mac):
        raise ValueError("Invalid MAC")
    if period not in DOMAIN_PERIODS:
        raise ValueError("Invalid history period")
    days = DOMAIN_PERIODS[period]
    start_day = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=days - 1)).isoformat()
    if days <= 30:
        sql = ("SELECT id,domain,first_seen,last_seen,query_count FROM dns_activity "
               "WHERE mac=? AND last_seen>=?")
        args = [mac, dt.datetime.fromisoformat(start_day).replace(tzinfo=dt.timezone.utc).timestamp()]
    else:
        sql = ("SELECT id,domain,day,first_seen,last_seen,query_count FROM dns_daily "
               "WHERE mac=? AND day>=?")
        args = [mac, start_day]
    if before:
        try:
            timestamp, entry_id = before.split("|", 1)
            timestamp, entry_id = float(timestamp), int(entry_id)
            if not 0 < timestamp < time.time() + 86400 or entry_id <= 0:
                raise ValueError
        except (ValueError, OverflowError):
            raise ValueError("Invalid history cursor") from None
        sql += " AND (last_seen < ? OR (last_seen = ? AND id < ?))"
        args.extend((timestamp, timestamp, entry_id))
    sql += " ORDER BY last_seen DESC,id DESC LIMIT 101"
    with LOCK, db() as con:
        rows = [dict(row) for row in con.execute(sql, args)]
        series = [dict(row) for row in con.execute(
            "SELECT day,SUM(query_count) AS requests,COUNT(*) AS domains FROM dns_daily "
            "WHERE mac=? AND day>=? GROUP BY day ORDER BY day", (mac, start_day))]
        unique = con.execute("SELECT COUNT(DISTINCT domain) FROM dns_daily "
                             "WHERE mac=? AND day>=?", (mac, start_day)).fetchone()[0]
        hours = []
        if period == "today":
            start_epoch = dt.datetime.fromisoformat(start_day).replace(tzinfo=dt.timezone.utc).timestamp()
            hours = [dict(row) for row in con.execute(
                "SELECT CAST((bucket_start-?)/3600 AS INTEGER) AS hour, "
                "SUM(query_count) AS requests FROM dns_activity "
                "WHERE mac=? AND bucket_start>=? AND bucket_start<? "
                "GROUP BY hour ORDER BY hour", (start_epoch, mac, start_epoch, start_epoch + 86400))]
    more = len(rows) > 100
    rows = rows[:100]
    cursor = f"{rows[-1]['last_seen']}|{rows[-1]['id']}" if more else None
    for row in rows:
        row.pop("id")
    return {"mac": mac, "entries": rows, "next_cursor": cursor,
            "period": period, "days": days, "start_day": start_day,
            "series": series, "hours": hours, "unique_domains": unique,
            "granularity": "five-minute observations" if days <= 30 else "UTC daily summaries",
            "retention_days": 365, "source": "observed plain DNS requests"}


def device_report_data(mac, period="year"):
    """Read a bounded, MAC-linked snapshot for a printable device report."""
    if not MAC.fullmatch(mac):
        raise ValueError("Invalid MAC")
    if period not in report.PERIODS:
        raise ValueError("Invalid report period")
    days = report.PERIODS[period][0]
    start_day = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=days - 1)).isoformat()
    with LOCK, db() as con:
        device = con.execute("SELECT * FROM devices WHERE mac=?", (mac,)).fetchone()
        if device is None:
            raise LookupError("Device not found")
        ips = [dict(row) for row in con.execute(
            "SELECT address,family,first_seen,last_seen FROM device_ips "
            "WHERE mac=? AND last_seen>=date('now','-29 days') "
            "ORDER BY last_seen DESC LIMIT 300", (mac,))]
        dns_days = [dict(row) for row in con.execute(
            "SELECT day,SUM(query_count) AS requests FROM dns_daily "
            "WHERE mac=? AND day>=? GROUP BY day ORDER BY day", (mac, start_day))]
        domain_count = con.execute(
            "SELECT COUNT(DISTINCT domain) FROM dns_daily WHERE mac=? AND day>=?",
            (mac, start_day)).fetchone()[0]
        domains = [dict(row) for row in con.execute(
            "SELECT domain,SUM(query_count) AS requests,MIN(first_seen) AS first_seen,"
            "MAX(last_seen) AS last_seen FROM dns_daily WHERE mac=? AND day>=? "
            "GROUP BY domain ORDER BY requests DESC,domain ASC LIMIT 500", (mac, start_day))]
        traffic = [dict(row) for row in con.execute(
            "SELECT day,rx+tx AS bytes FROM daily WHERE mac=? "
            "AND day>=date('now','-29 days') ORDER BY day", (mac,))]
    trend = {}
    for row in dns_days:
        date = dt.date.fromisoformat(row["day"])
        if days >= 180:
            label = date.strftime("%Y-%m")
        elif days >= 90:
            label = (date - dt.timedelta(days=date.weekday())).isoformat()
        else:
            label = date.strftime("%m-%d")
        trend[label] = trend.get(label, 0) + row["requests"]
    result = {"device": dict(device), "ips": ips, "dns_days": dns_days,
              "dns_trend": [{"label": key, "day": key, "requests": value}
                            for key, value in sorted(trend.items())],
              "domain_count": domain_count, "domains": domains, "traffic": traffic,
              "period": period,
              "generated": dt.datetime.now(dt.timezone.utc).strftime("%d %b %Y · %H:%M UTC")}
    result["manufacturer"] = manufacturer(mac, device["hostname"], device["vendor_class"]) or "Not identified"
    result["type"] = device["type_override"] or infer_type(
        device["hostname"], device["vendor_class"], result["manufacturer"])
    return result


def change_domain(action, domain):
    domain = domain.strip().lower().rstrip(".")
    if not DOMAIN.fullmatch(domain):
        raise ValueError("Enter a valid domain such as example.com")
    with dns_filter.LOCK:
        domains = json.loads(DOMAINS.read_text()) if DOMAINS.exists() else []
        domains = sorted((set(domains) | {domain}) if action == "block-domain"
                         else (set(domains) - {domain}))
        # dnsmasq 2.86+ forwards non-address record types (including HTTPS)
        # unless the blocked domain is also marked local.
        text = "# Managed by FirewallCentral\n" + "".join(
            f"address=/{name}/#\nlocal=/{name}/\n" for name in domains)
        previous = DNS_CONFIG.read_bytes() if DNS_CONFIG.exists() else None
        DNS_CONFIG.write_text(text)
        try:
            subprocess.run(["dnsmasq", "--test"], check=True, capture_output=True, timeout=5)
            subprocess.run(["systemctl", "restart", "dnsmasq"], check=True, timeout=10)
            DOMAINS.write_text(json.dumps(domains))
            DOMAINS.chmod(0o600)
        except Exception:
            if previous is None:
                DNS_CONFIG.unlink(missing_ok=True)
            else:
                DNS_CONFIG.write_bytes(previous)
            subprocess.run(["systemctl", "restart", "dnsmasq"], check=False, timeout=10)
            raise
    return domains


def update_device(mac, name, device_type, device_group="", notes=""):
    mac = mac.lower()
    if not MAC.fullmatch(mac):
        raise ValueError("Invalid MAC")
    if not isinstance(name, str) or len(name) > 64 or any(ord(c) < 32 for c in name):
        raise ValueError("Name must contain at most 64 printable characters")
    if device_type not in DEVICE_TYPES | {"Auto"}:
        raise ValueError("Choose a valid device type")
    if not isinstance(device_group, str) or len(device_group) > 32 or any(ord(c) < 32 for c in device_group):
        raise ValueError("Group must contain at most 32 printable characters")
    if not isinstance(notes, str) or len(notes) > 500 or any(ord(c) < 32 and c not in "\n\t" for c in notes):
        raise ValueError("Notes must contain at most 500 characters")
    with LOCK, db() as con:
        result = con.execute("UPDATE devices SET name=?, type_override=?, device_group=?, notes=? WHERE mac=?",
                             (name.strip() or None, None if device_type == "Auto" else device_type,
                              device_group.strip() or None, notes.strip() or None, mac))
        if result.rowcount != 1:
            raise ValueError("Device not found")
    return {"mac": mac, "name": name.strip(), "device_type": device_type,
            "device_group": device_group.strip(), "notes": notes.strip()}


def set_device_pin(mac, pinned):
    mac = str(mac).lower()
    if not MAC.fullmatch(mac):
        raise ValueError("Invalid MAC")
    if type(pinned) is not bool:
        raise ValueError("Pinned must be true or false")
    with LOCK, db() as con:
        result = con.execute("UPDATE devices SET pinned=? WHERE mac=?", (int(pinned), mac))
        if result.rowcount != 1:
            raise ValueError("Device not found")
    return {"mac": mac, "pinned": pinned}


class Handler(BaseHTTPRequestHandler):
    def authorized(self):
        try:
            cookie = SimpleCookie()
            cookie.load(self.headers.get("Cookie", "")[:4096])
            return session_valid(cookie["fc_session"].value)
        except (KeyError, ValueError):
            return False

    def response(self, status, payload, mime="application/json", headers=None, csp=None):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", csp or
                         "default-src 'self'; style-src 'self'; script-src 'self'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def gate(self):
        if self.authorized():
            return True
        if not urlparse(self.path).path.startswith("/api/"):
            self.response(303, b"", headers={"Location": "/login"})
        else:
            self.response(401, {"error": "Session expired; sign in again"})
        return False

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/login", "/login.html"):
            if self.authorized():
                self.response(303, b"", headers={"Location": "/"})
            else:
                self.response(200, (BASE / "login.html").read_bytes(), "text/html; charset=utf-8")
            return
        if path == "/app.css":
            self.response(200, (BASE / "app.css").read_bytes(), "text/css; charset=utf-8")
            return
        if path == "/manifest.webmanifest":
            self.response(200, (BASE / "manifest.webmanifest").read_bytes(), "application/manifest+json")
            return
        if path in ("/aegira-icon-192.png", "/aegira-icon-512.png"):
            self.response(200, (BASE / path.lstrip("/")).read_bytes(), "image/png")
            return
        if path == "/aegira-logo.png":
            self.response(200, (BASE / "aegira-logo.png").read_bytes(), "image/png")
            return
        if path == "/login.js":
            self.response(200, (BASE / "login.js").read_bytes(), "text/javascript; charset=utf-8")
            return
        if not self.gate():
            return
        if path == "/api/live":
            self.response(200, live_metrics())
        elif path == "/api/ids":
            self.response(200, ids_snapshot())
        elif path == "/api/insights":
            self.response(200, insights_snapshot())
        elif path == "/api/backup/status":
            self.response(200, backup_status())
        elif path == "/api/export/incidents.csv":
            out = io.StringIO()
            writer = csv.writer(out)
            writer.writerow(('Signature', 'Source', 'Destination', 'Alert Count', 'First (UTC)', 'Last (UTC)', 'Action'))
            for item in insights.group_incidents(eve_alerts(100, 4_000_000), limit=100):
                writer.writerow([safe_csv_cell(item[key]) for key in
                                 ('signature', 'source', 'destination', 'count', 'first', 'last', 'action')])
            self.response(200, out.getvalue().encode('utf-8-sig'), 'text/csv; charset=utf-8',
                          {'Content-Disposition': 'attachment; filename="aegira-incidents.csv"'})
        elif path == "/api/logs":
            self.response(200, logs_snapshot())
        elif path == "/api/export/logs.csv":
            query = parse_qs(urlparse(self.path).query)
            source = query.get("source", ["all"])[0].lower()
            search = query.get("q", [""])[0].strip().lower()[:160]
            if source not in ("all", "audit", "ids"):
                self.response(400, {"error": "Invalid log source"})
            else:
                output = io.StringIO()
                writer = csv.writer(output)
                writer.writerow(("Time (UTC)", "Source", "Event", "Details"))
                for entry in logs_snapshot()["entries"]:
                    if source != "all" and entry["source"].lower() != source:
                        continue
                    if search and search not in (entry["source"] + " " + entry["kind"] + " " + entry["detail"]).lower():
                        continue
                    writer.writerow([safe_csv_cell(entry[key]) for key in ("at", "source", "kind", "detail")])
                self.response(200, output.getvalue().encode("utf-8-sig"),
                              "text/csv; charset=utf-8", headers={"Content-Disposition":
                              'attachment; filename="aegira-logs.csv"'})
        elif path == "/api/state":
            self.response(200, state())
        elif path == "/api/device/ip-history":
            mac = parse_qs(urlparse(self.path).query).get("mac", [""])[0].lower()
            if not MAC.fullmatch(mac):
                self.response(400, {"error": "Invalid MAC"})
            else:
                self.response(200, {"mac": mac, "addresses": device_ip_history(mac)})
        elif path == "/api/device/domain-history":
            query = parse_qs(urlparse(self.path).query)
            mac = query.get("mac", [""])[0].lower()
            try:
                self.response(200, device_domain_history(
                    mac, query.get("before", [None])[0], query.get("period", ["month"])[0]))
            except ValueError as error:
                self.response(400, {"error": str(error)})
        elif path == "/api/device/report":
            query = parse_qs(urlparse(self.path).query)
            try:
                data = device_report_data(query.get("mac", [""])[0].lower(),
                                          query.get("period", ["year"])[0])
            except ValueError as error:
                self.response(400, {"error": str(error)})
            except LookupError as error:
                self.response(404, {"error": str(error)})
            else:
                nonce = secrets.token_urlsafe(24)
                content = report.render(data, nonce).encode("utf-8")
                self.response(200, content, "text/html; charset=utf-8", csp=
                              f"default-src 'none'; style-src 'unsafe-inline'; "
                              f"script-src 'nonce-{nonce}'; img-src data:; "
                              f"base-uri 'none'; form-action 'none'")
        elif path == "/api/power":
            self.response(200, powerctl.status())
        elif path in ("/api/export/events.csv", "/api/export/devices.csv"):
            columns = (["id", "at", "kind", "detail"] if path.endswith("events.csv") else
                       ["mac", "ip", "ipv6", "name", "hostname", "type_override", "device_group", "notes", "pinned", "first_seen", "last_seen", "rx", "tx"])
            table = "events" if path.endswith("events.csv") else "devices"
            stream = io.StringIO()
            writer = csv.writer(stream)
            writer.writerow(columns)
            with LOCK, db() as con:
                for row in con.execute("SELECT " + ",".join(columns) + " FROM " + table):
                    writer.writerow(tuple(row))
            self.response(200, stream.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8")
        elif path in ("/", "/index.html"):
            self.response(200, (BASE / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif path == "/app.css":
            self.response(200, (BASE / "app.css").read_bytes(), "text/css; charset=utf-8")
        elif path == "/app.js":
            self.response(200, (BASE / "app.js").read_bytes(), "text/javascript; charset=utf-8")
        else:
            self.response(404, {"error": "Not found"})

    def do_POST(self):
        origin = self.headers.get("Origin")
        # The browser may use a different local port for its SSH tunnel.
        # Require a matching Origin and Host on local tunnels or the HTTPS LAN proxy.
        if not valid_browser_origin(origin, self.headers.get("Host")):
            self.response(403, {"error": "Invalid origin"})
            return
        path = urlparse(self.path).path
        if path == "/api/login":
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 2048:
                    raise ValueError("Invalid request size")
                data = json.loads(self.rfile.read(size))
                if not login_allowed():
                    self.response(429, {"error": "Too many attempts. Try again in one minute."})
                elif verify_password(data.get("username"), data.get("password")):
                    token = create_session()
                    with AUTH_LOCK:
                        LOGIN_FAILURES.clear()
                    self.response(200, {"ok": True}, headers={"Set-Cookie":
                        f"fc_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECONDS}"})
                else:
                    record_login_failure()
                    self.response(401, {"error": "Incorrect username or password"})
            except (ValueError, KeyError, TypeError):
                self.response(400, {"error": "Invalid login request"})
            return
        if path == "/api/logout":
            if not self.gate():
                return
            try:
                cookie = SimpleCookie(); cookie.load(self.headers.get("Cookie", "")[:4096])
                with AUTH_LOCK:
                    SESSIONS.pop(cookie["fc_session"].value, None)
            except (KeyError, ValueError):
                pass
            self.response(200, {"ok": True}, headers={"Set-Cookie":
                "fc_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"})
            return
        if not self.gate():
            return
        if path in ('/api/backup/export', '/api/policy/explain'):
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 < size <= 4096:
                    raise ValueError('Invalid request size')
                data = json.loads(self.rfile.read(size))
                if path == '/api/policy/explain':
                    self.response(200, insights.explain_policy(read_state(), data['source'],
                        data['destination'], data['protocol'], data.get('port', 0),
                        data.get('direction', 'outbound'), data.get('mac')))
                else:
                    if not login_allowed():
                        self.response(429, {'error': 'Too many attempts. Try again in one minute.'})
                        return
                    if not verify_password('admin', data.get('password')):
                        record_login_failure()
                        self.response(403, {'error': 'Dashboard password is incorrect'})
                        return
                    with tempfile.TemporaryDirectory() as tmp:
                        archive = backup_bundle.create(Path(tmp) / 'aegira.aegbackup',
                                                       data['passphrase'])
                        if archive.stat().st_size > backup_bundle.MAX_EXPORT:
                            raise ValueError('Backup exceeds browser export size; use the CLI on the appliance')
                        name = 'Aegira-' + dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '.aegbackup'
                        self.response(200, archive.read_bytes(), 'application/octet-stream',
                                      {'Content-Disposition': 'attachment; filename="' + name + '"'})
                    event('backup export', 'Encrypted recovery backup downloaded')
            except (KeyError, TypeError, ValueError, OSError) as exc:
                self.response(400, {'error': str(exc)})
            return
        if path not in ("/api/policy", "/api/dns", "/api/device", "/api/notify", "/api/power"):
            self.response(404, {"error": "Not found"})
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= (2048 if path == "/api/power" else 1024):
                raise ValueError("Invalid request size")
            data = json.loads(self.rfile.read(size))
            action = data["action"]
            if path == "/api/power":
                if not login_allowed():
                    self.response(429, {"error": "Too many attempts. Try again in one minute."})
                    return
                if not verify_password("admin", data.get("password")):
                    record_login_failure()
                    self.response(403, {"error": "Dashboard password is incorrect"})
                    return
                if action in ("reboot", "poweroff"):
                    result = powerctl.immediate(action)
                elif action in ("schedule-daily", "cancel-daily"):
                    result = powerctl.daily_change(action, data.get("off"), data.get("on"),
                                                   data.get("timezone"))
                else:
                    result = powerctl.change(action, data.get("at"))
            elif path == "/api/dns":
                if action in ("block-domain", "unblock-domain"):
                    result = change_domain(action, data["domain"])
                else:
                    result = dns_filter.change(action, data.get("domain"))
            else:
              with LOCK:
                if path == "/api/device":
                    if action == "set-pin":
                        result = set_device_pin(data["mac"], data.get("pinned"))
                    elif action == "update-device":
                        result = update_device(data["mac"], data["name"], data["device_type"],
                                               data.get("device_group", ""), data.get("notes", ""))
                    else:
                        raise ValueError("Invalid device action")
                elif path == "/api/notify":
                    if action != "configure":
                        raise ValueError("Invalid notification action")
                    result = set_notification_config(data)
                else:
                    args = [action]
                    if action in ("approve", "block", "unblock"):
                        args.append(data["mac"])
                    elif action in ("block-ip", "unblock-ip"):
                        args.append(data["ip"])
                    elif action == "set-dos":
                        args.append({"enabled": data["enabled"], "profile": data["profile"]})
                    elif action == "add-rule":
                        args.append(data["rule"])
                    elif action in ("delete-rule", "toggle-rule"):
                        args.append(data["id"])
                    result = command(args)
            event("power action" if path == "/api/power" else "device pin" if action == "set-pin" else "policy change",
                  f"{action} {data.get('at', data.get('mac', data.get('ip', data.get('domain', ''))))}".strip())
            self.response(200, result)
        except (ValueError, KeyError, OSError, subprocess.CalledProcessError,
                subprocess.TimeoutExpired) as exc:
            self.response(400, {"error": str(exc)})

    def log_message(self, format, *args):
        pass


def main():
    load_oui()
    init_db()
    threading.Thread(target=sniff, daemon=True, name="packet-observer").start()
    threading.Thread(target=deliver_notifications, daemon=True, name="webhook-delivery").start()
    threading.Thread(target=monitor_health, daemon=True, name="health-monitor").start()
    threading.Thread(target=monitor_ids, daemon=True, name="ids-monitor").start()
    threading.Thread(target=dns_filter.automatic_updates, daemon=True, name="adblock-update").start()
    ThreadingHTTPServer(("127.0.0.1", 8787), Handler).serve_forever()


if __name__ == "__main__":
    main()
