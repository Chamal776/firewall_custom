"""Bounded observations and read-only policy explanations for Aegira."""
import datetime as dt
import ipaddress
import socket


def dns_destination(packet):
    """Return (IP, transport, port) for direct DNS attempts from a client.

    This does not attempt to identify DNS-over-HTTPS on TCP/443.
    """
    if len(packet) < 34:
        return None
    family = int.from_bytes(packet[12:14], 'big')
    offset = 14
    for _ in range(2):
        if family not in (0x8100, 0x88a8) or len(packet) < offset + 4:
            break
        family = int.from_bytes(packet[offset + 2:offset + 4], 'big')
        offset += 4
    if family == 0x0800 and len(packet) >= offset + 20:
        ihl = (packet[offset] & 15) * 4
        if ihl < 20 or len(packet) < offset + ihl + 4 or int.from_bytes(packet[offset+6:offset+8], 'big') & 0x3fff:
            return None
        protocol = packet[offset+9]
        destination = socket.inet_ntop(socket.AF_INET, packet[offset+16:offset+20])
        transport = offset + ihl
    elif family == 0x86dd and len(packet) >= offset + 44:
        protocol = packet[offset+6]
        destination = socket.inet_ntop(socket.AF_INET6, packet[offset+24:offset+40])
        transport = offset + 40
    else:
        return None
    if protocol not in (6, 17):
        return None
    port = int.from_bytes(packet[transport+2:transport+4], 'big')
    if port not in (53, 853):
        return None
    if destination in ('10.5.200.200', '10.5.200.201'):
        return None
    return destination, ('TCP' if protocol == 6 else 'UDP'), port


def group_incidents(alerts, limit=30):
    """Group alerts by signature, endpoint pair and 15-minute UTC window."""
    groups = {}
    for alert in alerts:
        try:
            at = dt.datetime.fromisoformat(str(alert['at']).replace('Z', '+00:00'))
            if at.tzinfo is None:
                at = at.replace(tzinfo=dt.timezone.utc)
        except (ValueError, KeyError, TypeError):
            continue
        bucket = int(at.timestamp()) // 900
        key = (str(alert.get('signature') or 'Unidentified detection'),
               str(alert.get('src') or ''), str(alert.get('dst') or ''), bucket)
        item = groups.setdefault(key, {'signature': key[0], 'source': key[1],
                                      'destination': key[2], 'count': 0,
                                      'first': at.isoformat(), 'last': at.isoformat(),
                                      'action': str(alert.get('action') or 'Observed')})
        item['count'] += 1
        item['first'] = min(item['first'], at.isoformat())
        item['last'] = max(item['last'], at.isoformat())
    return sorted(groups.values(), key=lambda x: x['last'], reverse=True)[:limit]


def explain_policy(policy, source, destination, protocol, port, direction='outbound', mac=None):
    """Explain configured rules for a hypothetical NEW packet, not actual drop evidence."""
    src = ipaddress.ip_address(source)
    dst = ipaddress.ip_address(destination)
    if src.version != dst.version:
        raise ValueError('Source and destination address families differ')
    protocol = str(protocol).lower()
    direction = str(direction).lower()
    if protocol not in ('tcp', 'udp', 'icmp', 'icmpv6') or direction not in ('outbound', 'inbound'):
        raise ValueError('Choose a valid protocol and direction')
    if protocol == 'icmp' and src.version != 4 or protocol == 'icmpv6' and src.version != 6:
        raise ValueError('Protocol does not match address family')
    port = int(port) if protocol in ('tcp', 'udp') else 0
    if not 0 <= port <= 65535:
        raise ValueError('Invalid port')
    mac = str(mac or '').lower().strip()
    if mac and (len(mac) != 17 or any(c not in '0123456789abcdef:' for c in mac)):
        raise ValueError('Invalid device MAC')
    result = lambda verdict, reason, rule=None: {'verdict': verdict, 'reason': reason,
        'rule': rule, 'scope': 'Configured policy for a hypothetical new forwarded packet; not a record of an actual drop. Live DoS rate limits, DNS filtering, connection state, link failures and application behavior are separate.'}
    if direction == 'outbound' and mac and mac in policy['blocked']:
        return result('blocked', 'The source MAC is in the blocked set.')
    if direction == 'inbound' and mac and mac in policy['blocked']:
        return result('blocked', 'The destination device MAC is in the blocked set.')
    protected_ip = src if direction == 'outbound' else dst
    if str(protected_ip) in policy['blocked_ips']:
        return result('blocked', 'The protected device IP is in the blocked set.')
    if direction == 'outbound' and policy['mode'] == 'allowlist':
        if not mac:
            return result('unknown', 'Enter the source device MAC to evaluate allowlist enforcement.')
        if mac not in policy['approved']:
            return result('blocked', 'The source MAC is not approved by the allowlist.')
    for rule in policy['rules']:
        if not rule['enabled'] or rule['family'] != ('ipv4' if src.version == 4 else 'ipv6'):
            continue
        if rule['direction'] not in ('both', direction) or rule['protocol'] not in ('any', protocol):
            continue
        if rule['source'] != 'any' and src not in ipaddress.ip_network(rule['source'], strict=False):
            continue
        if rule['destination'] != 'any' and dst not in ipaddress.ip_network(rule['destination'], strict=False):
            continue
        if rule['port'] != 'any' and rule['port'] != port:
            continue
        return result('blocked' if rule['action'] == 'drop' else 'allowed',
                      'First matching custom rule: ' + (rule['name'] or rule['id']), rule['id'])
    if direction == 'inbound' and not mac and policy['blocked']:
        return result('unknown', 'No IP or custom rule matched. Enter the destination MAC to check blocked devices.')
    return result('allowed', 'No configured block matched. The bridge default is to allow new traffic.')
