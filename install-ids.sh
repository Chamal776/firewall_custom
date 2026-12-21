#!/usr/bin/env bash
# Passive Suricata IDS. No inline IPS or packet blocking is enabled here.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo" >&2; exit 1; }
ip link show enp4s0 >/dev/null
if [[ -e /etc/systemd/system/firewallcentral-ids.service ]]; then
  echo "FirewallCentral IDS service already exists."
  exit 0
fi
if command -v suricata >/dev/null && systemctl is-active --quiet suricata.service; then
  echo "An existing Suricata service is active. Refusing to replace it."
  exit 1
fi
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y suricata
systemctl disable --now suricata.service 2>/dev/null || true
command -v suricata-update >/dev/null && suricata-update
suricata -T -c /etc/suricata/suricata.yaml
mkdir -p /var/log/suricata
cat > /etc/systemd/system/firewallcentral-ids.service <<'UNIT'
[Unit]
Description=FirewallCentral passive Suricata IDS
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/suricata --af-packet=enp4s0 -c /etc/suricata/suricata.yaml -l /var/log/suricata
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now firewallcentral-ids.service
systemctl --no-pager status firewallcentral-ids.service
echo "IDS active in alert-only mode; alerts appear in the dashboard from EVE JSON."
