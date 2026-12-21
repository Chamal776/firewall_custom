#!/usr/bin/env bash
# Fresh Aegira 1.5.0 installation for the original T40 bridge topology.
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run with sudo from the server console.' >&2; exit 1; }
cd "$(dirname "$0")"
[[ ! -e /etc/systemd/system/firewallcentral.service ]] || { echo 'Existing dashboard service detected. This installer is for a fresh OS only.' >&2; exit 1; }
for f in app.py app.js app.css firewallctl.py insights.py backup_bundle.py dns_filter.py powerctl.py report.py index.html login.html login.js aegira-logo.png aegira-report-logo.png aegira-icon-192.png aegira-icon-512.png manifest.webmanifest backup-recovery.sh verify-install.sh aegira-backup-daily.sh aegira-backup.service aegira-backup.timer install-dns.sh install-ids.sh install-https.sh; do
  [[ -s $f ]] || { echo "Missing $f" >&2; exit 1; }
done
for nic in enp3s0 enp4s0 br0; do ip link show "$nic" >/dev/null || { echo "Missing interface $nic; configure the bridge at the physical console first." >&2; exit 1; }; done
ip -4 -o addr show dev br0 | grep -Fq '10.5.200.200/16' || { echo 'Management address 10.5.200.200/16 is missing on br0.' >&2; exit 1; }
ip -4 -o addr show dev br0 | grep -Fq '10.5.200.201/16' || { echo 'DNS address 10.5.200.201/16 is missing on br0.' >&2; exit 1; }
if [[ -n "${SSH_CONNECTION:-}" ]]; then
  [[ "${1:-}" == "--preconfigured-remote" ]] || { echo 'Remote install requires --preconfigured-remote after bridge checks.' >&2; exit 1; }
  [[ -n "${SSH_CLIENT:-}" ]] || { echo 'Cannot identify SSH client route. Use the physical console.' >&2; exit 1; }
  ip route get "${SSH_CLIENT%% *}" | grep -Fq ' dev br0 ' || { echo 'SSH client is not reachable via br0. Use the physical console.' >&2; exit 1; }
  echo 'Remote install on preconfigured bridge; ensure physical console access if the link changes.'
fi
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y python3 python3-cryptography nftables ieee-data curl
python3 -c 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM'
python3 -m py_compile app.py firewallctl.py insights.py backup_bundle.py dns_filter.py powerctl.py report.py
TABLES="$(nft list tables)"
[[ -z "$TABLES" || "$TABLES" == 'table bridge firewallcentral' ]] || { echo 'Another nftables configuration is present. Inspect it before installing.' >&2; exit 1; }
[[ ! -s /etc/nftables.conf || "$TABLES" == 'table bridge firewallcentral' || "$(cat /etc/nftables.conf)" == *'flush ruleset'* ]] || { echo 'Unexpected /etc/nftables.conf: inspect it before installation.' >&2; exit 1; }
install -d -m 0700 /etc/firewallcentral /var/lib/firewallcentral /root/firewallcentral-backups
install -d -m 0755 /opt/firewallcentral
install -m 0700 app.py firewallctl.py insights.py backup_bundle.py dns_filter.py powerctl.py aegira-backup-daily.sh /opt/firewallcentral/
install -m 0644 report.py index.html login.html login.js app.js app.css aegira-logo.png aegira-report-logo.png aegira-icon-192.png aegira-icon-512.png manifest.webmanifest /opt/firewallcentral/
install -m 0700 backup-recovery.sh diagnose.sh verify-install.sh /opt/firewallcentral/
install -m 0644 aegira-backup.service aegira-backup.timer /etc/systemd/system/
if [[ ! -e /var/lib/firewallcentral/policy.json ]]; then
  printf '%s\n' '{"mode":"observe","approved":[],"blocked":[]}' > /var/lib/firewallcentral/policy.json
  chmod 0600 /var/lib/firewallcentral/policy.json
fi
if [[ ! -e /etc/firewallcentral/auth.json ]]; then
python3 - <<'PY'
import getpass, hashlib, json, os
from pathlib import Path
first = getpass.getpass('New Aegira dashboard password (14+ characters): ')
second = getpass.getpass('Confirm dashboard password: ')
if len(first) < 14 or first != second:
    raise SystemExit('Passwords must match and be at least 14 characters. Retry install after checking the partial installation.')
salt = os.urandom(16)
p = Path('/etc/firewallcentral/auth.json')
p.write_text(json.dumps({'salt': salt.hex(), 'hash': hashlib.pbkdf2_hmac('sha256', first.encode(), salt, 350_000).hex()}))
p.chmod(0o600)
PY
fi
if [[ -f /etc/nftables.conf ]]; then cp -a /etc/nftables.conf "/root/firewallcentral-backups/nftables-before-aegira-$(date -u +%Y%m%dT%H%M%SZ).conf"; fi
python3 - <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, '/opt/firewallcentral')
import firewallctl
base=firewallctl.read_state()
folder=Path('/root/firewallcentral-backups')
(folder / 'aegira-initial.nft').write_text(firewallctl.render(base))

PY
nft -c -f /root/firewallcentral-backups/aegira-initial.nft
python3 /opt/firewallcentral/firewallctl.py observe
rm -f /root/firewallcentral-backups/aegira-initial.nft
cat > /etc/systemd/system/firewallcentral.service <<'UNIT'
[Unit]
Description=Aegira local dashboard and bridge observer
After=network-online.target nftables.service
Wants=network-online.target
Requires=nftables.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/firewallcentral/app.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now nftables.service
systemctl enable --now firewallcentral.service
systemctl is-active --quiet firewallcentral.service
systemctl enable aegira-backup.timer
echo 'Dashboard and bridge firewall active. Installing DNS and passive IDS.'
bash install-dns.sh
bash install-ids.sh
echo 'Installing HTTPS reverse proxy on 10.5.200.200:8443.'
bash install-https.sh
echo 'Fresh Aegira 1.5.0 installation complete. Test DNS and connectivity on one client first.'
echo 'The backup timer is enabled but requires a real network share mounted at /mnt/aegira-backups and a backup passphrase.'
echo 'DoS rate limits remain off until configured in the dashboard.'
