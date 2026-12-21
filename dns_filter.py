"""Optional DNS ad filtering layered over FirewallCentral's manual blocks."""
import datetime as dt
import json
import os
import re
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

BASE = Path('/etc/firewallcentral')
STATE = BASE / 'adblock.json'
SOURCE = BASE / 'adblock-source.txt'
# Ubuntu's service may pass its own conf-dir option and parse every file in
# /etc/dnsmasq.d as a configuration file. Hosts data must live outside it.
HOSTS = Path('/etc/firewallcentral-adblock.hosts')
CONFIG = Path('/etc/dnsmasq.d/firewallcentral-adblock.conf')
URL = 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts'
DOMAIN = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
LOCK = threading.RLock()
MAX_BYTES = 16_000_000
MAX_DOMAINS = 300_000


def valid_domain(value):
    if not isinstance(value, str):
        raise ValueError('Enter a valid domain')
    name = value.strip().lower().rstrip('.')
    if not DOMAIN.fullmatch(name):
        raise ValueError('Enter a valid domain such as example.com')
    return name


def settings():
    try:
        data = json.loads(STATE.read_text())
    except (OSError, ValueError):
        data = {}
    return {'enabled': bool(data.get('enabled', False)),
            'allow': sorted(set(data.get('allow', []))),
            'source_count': int(data.get('source_count', 0)),
            'active_count': int(data.get('active_count', 0)),
            'last_update': data.get('last_update'),
            'last_error': data.get('last_error')}


def parse_hosts(content):
    if len(content) > MAX_BYTES:
        raise ValueError('Ad list exceeds the size limit')
    domains = set()
    for raw in content.decode('utf-8', 'replace').splitlines():
        line = raw.split('#', 1)[0].split()
        if len(line) < 2 or line[0] not in ('0.0.0.0', '127.0.0.1'):
            continue
        for value in line[1:]:
            value = value.lower()
            if DOMAIN.fullmatch(value):
                domains.add(value)
                if len(domains) > MAX_DOMAINS:
                    raise ValueError('Ad list exceeds the domain limit')
    if len(domains) < 1000:
        raise ValueError('Ad list is unexpectedly small; existing rules retained')
    return sorted(domains)


def download():
    request = urllib.request.Request(URL, headers={'User-Agent': 'FirewallCentral/0.9'})
    with urllib.request.urlopen(request, timeout=20) as response:
        if response.geturl() != URL:
            raise ValueError('Ad list redirected; existing rules retained')
        content = response.read(MAX_BYTES + 1)
    return parse_hosts(content)


def _atomic(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.tmp')
    try:
        temporary.write_bytes(data)
        temporary.chmod(mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _restore(path, previous, mode):
    if previous is None:
        path.unlink(missing_ok=True)
    else:
        _atomic(path, previous, mode)


def _excluded(domain, allow):
    labels = domain.split('.')
    return any('.'.join(labels[i:]) in allow for i in range(len(labels) - 1))


def apply(data, domains):
    """Validate and switch dnsmasq rules, rolling back all files on failure."""
    with LOCK:
        if len(data['allow']) > 1000:
            raise ValueError('Allowlist limit reached')
        source = ('\n'.join(domains) + '\n').encode()
        allowed = set(data['allow'])
        selected = [name for name in domains if not _excluded(name, allowed)] if data['enabled'] else []
        hosts = ('# FirewallCentral ad filter\n' + ''.join('0.0.0.0 ' + name + '\n' for name in selected)).encode()
        config = ('# FirewallCentral ad filter\naddn-hosts=' + str(HOSTS) + '\n').encode() if data['enabled'] else b'# FirewallCentral ad filter disabled\n'
        data['source_count'] = len(domains)
        data['active_count'] = len(selected)
        previous = {p: p.read_bytes() if p.exists() else None for p in (SOURCE, HOSTS, CONFIG, STATE)}
        try:
            _atomic(SOURCE, source)
            _atomic(HOSTS, hosts, 0o644)
            _atomic(CONFIG, config, 0o644)
            subprocess.run(['dnsmasq', '--test'], check=True, capture_output=True, timeout=15)
            subprocess.run(['systemctl', 'restart', 'dnsmasq'], check=True, capture_output=True, timeout=25)
            data['last_error'] = None
            _atomic(STATE, json.dumps(data, indent=2).encode())
        except Exception as exc:
            detail = ''
            if isinstance(exc, subprocess.CalledProcessError):
                detail = (exc.stderr or exc.stdout or b'')
                if isinstance(detail, bytes):
                    detail = detail.decode('utf-8', 'replace')
                detail = detail.strip()[-350:]
            if not detail:
                try:
                    log = subprocess.run(['journalctl', '-u', 'dnsmasq', '-n', '8',
                                          '--no-pager', '-o', 'cat'], capture_output=True,
                                         text=True, timeout=5, check=False)
                    detail = log.stdout.strip()[-350:]
                except (OSError, subprocess.TimeoutExpired):
                    pass
            for path, mode in ((SOURCE, 0o600), (HOSTS, 0o644), (CONFIG, 0o644), (STATE, 0o600)):
                _restore(path, previous[path], mode)
            subprocess.run(['systemctl', 'restart', 'dnsmasq'], check=False, capture_output=True, timeout=25)
            raise ValueError('DNS update rolled back: ' + (detail or str(exc))) from exc
        return data


def change(action, domain=None):
    with LOCK:
        data = settings()
        if action in ('allow-domain', 'unallow-domain'):
            name = valid_domain(domain)
            values = set(data['allow'])
            values.add(name) if action == 'allow-domain' else values.discard(name)
            data['allow'] = sorted(values)
        elif action == 'enable-adblock':
            data['enabled'] = True
        elif action == 'disable-adblock':
            data['enabled'] = False
        elif action != 'update-adblock':
            raise ValueError('Invalid ad blocking action')
        if action in ('enable-adblock', 'update-adblock'):
            domains = download()
            data['last_update'] = dt.datetime.now(dt.timezone.utc).isoformat()
        else:
            try:
                domains = SOURCE.read_text().splitlines()
            except OSError:
                domains = []
        if data['enabled'] and not domains:
            raise ValueError('Download an ad list before enabling')
        return apply(data, domains)


def automatic_updates():
    while True:
        time.sleep(3600)
        try:
            data = settings()
            last = dt.datetime.fromisoformat(data['last_update']).timestamp() if data['last_update'] else 0
            if data['enabled'] and time.time() - last >= 86400:
                change('update-adblock')
        except Exception as exc:
            # The last working list remains active after a download failure.
            with LOCK:
                data = settings()
                data['last_error'] = str(exc)[:200]
                _atomic(STATE, json.dumps(data, indent=2).encode())
