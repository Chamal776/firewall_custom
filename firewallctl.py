#!/usr/bin/env python3
"""Validated, persistent nftables policy for the protected bridge port."""
import json
import ipaddress
import os
import re
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

STATE = Path("/var/lib/firewallcentral/policy.json")
NFT = Path("/etc/nftables.conf")
MAC = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
# Conservative limits protect the protected bridge port without capping bulk throughput.
DOS_PROFILES = {
    "strict": {"syn": 100, "udp": 10000},
    "balanced": {"syn": 200, "udp": 15000},
    "relaxed": {"syn": 400, "udp": 30000},
}

def valid_dos(value):
    if not isinstance(value, dict) or type(value.get("enabled")) is not bool:
        raise ValueError("Invalid DoS protection settings")
    profile = value.get("profile", "balanced")
    if not isinstance(profile, str) or profile not in DOS_PROFILES:
        raise ValueError("Invalid DoS protection profile")
    return {"enabled": value["enabled"], "profile": profile}



def valid_rule(value):
    if not isinstance(value, dict):
        raise ValueError("Invalid rule")
    rule = {"id": str(value.get("id", uuid.uuid4().hex)),
            "family": value.get("family", "ipv4"),
            "enabled": value.get("enabled", True),
            "name": value.get("name", ""),
            "direction": value.get("direction", "outbound"),
            "action": value.get("action", "drop"),
            "protocol": value.get("protocol", "tcp"),
            "source": value.get("source", "any"),
            "destination": value.get("destination", "any"),
            "port": value.get("port", "any")}
    if not re.fullmatch(r"[0-9a-f]{32}", rule["id"]):
        raise ValueError("Invalid rule ID")
    if rule["family"] not in ("ipv4", "ipv6") or type(rule["enabled"]) is not bool:
        raise ValueError("Invalid IP family or enabled flag")
    if not isinstance(rule["name"], str) or len(rule["name"]) > 64 or any(ord(c) < 32 for c in rule["name"]):
        raise ValueError("Invalid rule name")
    if rule["direction"] not in ("outbound", "inbound", "both") or rule["action"] not in ("accept", "drop"):
        raise ValueError("Invalid direction or action")
    if rule["protocol"] not in ("tcp", "udp", "icmp", "icmpv6", "any"):
        raise ValueError("Invalid protocol")
    if (rule["protocol"] == "icmp" and rule["family"] != "ipv4") or (rule["protocol"] == "icmpv6" and rule["family"] != "ipv6"):
        raise ValueError("ICMP protocol does not match selected IP family")
    for key in ("source", "destination"):
        if rule[key] != "any":
            if not isinstance(rule[key], str):
                raise ValueError("Address must be an IP or CIDR")
            network = ipaddress.ip_network(rule[key], strict=False)
            if network.version != (4 if rule["family"] == "ipv4" else 6):
                raise ValueError("Address does not match selected IP family")
            rule[key] = str(network)
    if rule["port"] != "any":
        if not isinstance(rule["port"], (str, int)) or isinstance(rule["port"], bool):
            raise ValueError("Invalid port")
        rule["port"] = int(rule["port"])
        if rule["protocol"] not in ("tcp", "udp") or not 1 <= rule["port"] <= 65535:
            raise ValueError("Ports require TCP/UDP and a value from 1 to 65535")
    return rule


def valid_mac(value):
    if not isinstance(value, str):
        raise ValueError("Invalid MAC address")
    value = value.lower()
    if not MAC.fullmatch(value):
        raise ValueError("Invalid MAC address")
    return value


def valid_ip(value):
    if not isinstance(value, str):
        raise ValueError("Invalid IP address")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError("Enter one IPv4 or IPv6 address") from exc


def read_state():
    if STATE.exists():
        data = json.loads(STATE.read_text())
    else:
        data = {"mode": "observe", "approved": [], "blocked": []}
    if data.get("mode") not in ("observe", "allowlist"):
        raise ValueError("Invalid policy mode")
    data["approved"] = sorted(set(valid_mac(x) for x in data.get("approved", [])))
    data["blocked"] = sorted(set(valid_mac(x) for x in data.get("blocked", [])))
    data["blocked_ips"] = sorted(set(valid_ip(x) for x in data.get("blocked_ips", [])),
                                 key=lambda x: (ipaddress.ip_address(x).version, int(ipaddress.ip_address(x))))
    if set(data["approved"]) & set(data["blocked"]):
        raise ValueError("MAC appears in both lists")
    data["dos"] = valid_dos(data.get("dos", {"enabled": False, "profile": "balanced"}))
    data["rules"] = [valid_rule(rule) for rule in data.get("rules", [])]
    return data


def render(data):
    custom = []
    for raw in data.get("rules", []):
        rule = valid_rule(raw)
        if not rule["enabled"]:
            continue
        ipv6 = rule["family"] == "ipv6"
        parts = ['ether type ip6' if ipv6 else 'ether type ip']
        if rule["direction"] != "both":
            parts.append('iifname "enp4s0" oifname "enp3s0"' if rule["direction"] == "outbound" else
                         'iifname "enp3s0" oifname "enp4s0"')
        if rule["source"] != "any":
            parts.append(("ip6 saddr " if ipv6 else "ip saddr ") + rule["source"])
        if rule["destination"] != "any":
            parts.append(("ip6 daddr " if ipv6 else "ip daddr ") + rule["destination"])
        if rule["protocol"] != "any":
            parts.append(("meta l4proto " if ipv6 else "ip protocol ") + ("ipv6-icmp" if rule["protocol"] == "icmpv6" else rule["protocol"]))
        if rule["port"] != "any":
            parts.append(f'{rule["protocol"]} dport {rule["port"]}')
        parts.append(f'counter {rule["action"]} comment "rule:{rule["id"]}"')
        custom.append("        " + " ".join(parts))
    custom_text = "\n".join(custom) + ("\n" if custom else "")
    approved = " elements = { " + ", ".join(data["approved"]) + " };" if data["approved"] else ""
    blocked = " elements = { " + ", ".join(data["blocked"]) + " };" if data["blocked"] else ""
    ipv4 = [x for x in data.get("blocked_ips", []) if ipaddress.ip_address(x).version == 4]
    ipv6 = [x for x in data.get("blocked_ips", []) if ipaddress.ip_address(x).version == 6]
    blocked_v4 = " elements = { " + ", ".join(ipv4) + " };" if ipv4 else ""
    blocked_v6 = " elements = { " + ", ".join(ipv6) + " };" if ipv6 else ""
    gate = (
        '    iifname "enp4s0" ether saddr != @approved_macs counter drop\n'
        if data["mode"] == "allowlist" else ""
    )
    dos = valid_dos(data.get("dos", {"enabled": False, "profile": "balanced"}))
    dos_sets = ""
    dos_rules = ""
    if dos["enabled"]:
        profile = DOS_PROFILES[dos["profile"]]
        dos_sets = (
            '    set dos_syn_by_mac { type ether_addr; flags dynamic; timeout 60s; size 8192; }\n'
            '    set dos_udp_by_mac { type ether_addr; flags dynamic; timeout 60s; size 8192; }\n'
        )
        dos_rules = (
            '        iifname "enp4s0" oifname "enp3s0" ether type { ip, ip6 } '
            'meta l4proto tcp tcp flags & (syn | ack) == syn '
            f'update @dos_syn_by_mac {{ ether saddr limit rate over {profile["syn"]}/second '
            f'burst {2 * profile["syn"]} packets }} counter drop comment "aegira:dos:syn"\n'
            '        iifname "enp4s0" oifname "enp3s0" ether type { ip, ip6 } '
            'meta l4proto udp '
            f'update @dos_udp_by_mac {{ ether saddr limit rate over {profile["udp"]}/second '
            f'burst {2 * profile["udp"]} packets }} counter drop comment "aegira:dos:udp"\n'
        )
    return f"""#!/usr/sbin/nft -f
flush ruleset

table bridge firewallcentral {{
    set approved_macs {{ type ether_addr;{approved} }}
    set blocked_macs {{ type ether_addr;{blocked} }}
    set blocked_ipv4 {{ type ipv4_addr;{blocked_v4} }}
    set blocked_ipv6 {{ type ipv6_addr;{blocked_v6} }}
{dos_sets}    chain forward {{
        type filter hook forward priority 0; policy accept;
        iifname "enp4s0" oifname "enp3s0" counter comment "Protected to upstream"
        iifname "enp3s0" oifname "enp4s0" counter comment "Upstream to protected"
        ether daddr 01:80:c2:00:00:00 accept comment "Bridge control"
        ether type {{ ip, ip6 }} ct state invalid counter drop
        iifname "enp4s0" ether saddr @blocked_macs counter drop
        iifname "enp3s0" oifname "enp4s0" ether daddr @blocked_macs counter drop
        iifname "enp4s0" ether type ip ip saddr @blocked_ipv4 counter drop
        iifname "enp3s0" oifname "enp4s0" ether type ip ip daddr @blocked_ipv4 counter drop
        iifname "enp4s0" ether type ip6 ip6 saddr @blocked_ipv6 counter drop
        iifname "enp3s0" oifname "enp4s0" ether type ip6 ip6 daddr @blocked_ipv6 counter drop
{gate}{dos_rules}{custom_text}        ether type {{ ip, ip6 }} ct state established,related counter accept
        ether type {{ ip, ip6 }} ct state new counter accept
    }}
}}
"""


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True)


def apply(data):
    if data["mode"] == "allowlist" and not data["approved"]:
        raise ValueError("Approve at least one device before enabling allowlist")
    rendered = render(data)
    NFT.parent.mkdir(parents=True, exist_ok=True)
    STATE.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", prefix="fc-nft-", suffix=".conf",
                                     dir="/etc", delete=False) as f:
        f.write(rendered)
        candidate = Path(f.name)
    old_rules = run("nft", "list", "ruleset").stdout
    old_nft = NFT.read_bytes() if NFT.exists() else None
    try:
        os.chmod(candidate, 0o600)
        run("nft", "-c", "-f", str(candidate))
        # nft -f applies the complete batch atomically.
        run("nft", "-f", str(candidate))
        os.replace(candidate, NFT)
        with tempfile.NamedTemporaryFile("w", prefix="fc-policy-",
                                         dir=str(STATE.parent), delete=False) as f:
            json.dump(data, f, indent=2)
            policy_candidate = Path(f.name)
        os.chmod(policy_candidate, 0o600)
        os.replace(policy_candidate, STATE)
    except Exception:
        if old_nft is not None:
            NFT.write_bytes(old_nft)
        # Restore the prior live rules if applying succeeded but writing failed.
        with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
            f.write("flush ruleset\n" + old_rules)
            restore = Path(f.name)
        try:
            run("nft", "-f", str(restore))
        finally:
            restore.unlink(missing_ok=True)
        raise
    finally:
        candidate.unlink(missing_ok=True)


def command(args):
    if not args:
        raise ValueError("Missing action")
    data = read_state()
    if args[0] == "set-dos":
        if len(args) != 2:
            raise ValueError("DoS protection settings required")
        data["dos"] = valid_dos(args[1])
    elif args[0] in ("block-ip", "unblock-ip"):
        if len(args) != 2:
            raise ValueError("IP address required")
        ip = valid_ip(args[1])
        data["blocked_ips"] = [x for x in data["blocked_ips"] if x != ip]
        if args[0] == "block-ip":
            if len(data["blocked_ips"]) >= 1000:
                raise ValueError("IP blocklist limit reached")
            data["blocked_ips"].append(ip)
            data["blocked_ips"].sort(key=lambda x: (ipaddress.ip_address(x).version, int(ipaddress.ip_address(x))))
    elif args[0] == "add-rule":
        if len(args) != 2 or len(data["rules"]) >= 100:
            raise ValueError("Invalid rule or 100-rule limit reached")
        data["rules"].append(valid_rule(args[1]))
    elif args[0] == "delete-rule":
        if len(args) != 2:
            raise ValueError("Rule ID required")
        before = len(data["rules"])
        data["rules"] = [r for r in data["rules"] if r["id"] != args[1]]
        if len(data["rules"]) == before:
            raise ValueError("Rule not found")
    elif args[0] == "toggle-rule":
        if len(args) != 2:
            raise ValueError("Rule ID required")
        target = next((r for r in data["rules"] if r["id"] == args[1]), None)
        if target is None:
            raise ValueError("Rule not found")
        target["enabled"] = not target["enabled"]
    elif args[0] in ("approve", "block", "unblock"):
        if len(args) != 2:
            raise ValueError("A MAC address is required")
        mac = valid_mac(args[1])
        data["approved"] = [x for x in data["approved"] if x != mac]
        data["blocked"] = [x for x in data["blocked"] if x != mac]
        if args[0] == "approve":
            data["approved"].append(mac)
        elif args[0] == "block":
            data["blocked"].append(mac)
    elif args[0] in ("observe", "allowlist"):
        if len(args) != 1:
            raise ValueError("Unexpected arguments")
        data["mode"] = args[0]
    else:
        raise ValueError("Use observe, allowlist, approve MAC, block MAC, or unblock MAC")
    data["approved"].sort()
    data["blocked"].sort()
    apply(data)
    return data


if __name__ == "__main__":
    try:
        if os.geteuid() != 0:
            raise ValueError("Run as root")
        print(json.dumps(command(sys.argv[1:]), indent=2))
    except (ValueError, subprocess.CalledProcessError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
