#!/usr/bin/env bash
# Adds optional DNS filtering at the already assigned 10.5.200.201 address.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo" >&2; exit 1; }
ip -4 addr show br0 | grep -q '10.5.200.201/16'
if [[ -e /etc/dnsmasq.d/firewallcentral.conf ]]; then
  echo "FirewallCentral DNS configuration already exists."
  exit 0
fi
if command -v dnsmasq >/dev/null && systemctl is-active --quiet dnsmasq; then
  echo "Existing active dnsmasq found. Refusing to alter its configuration."
  exit 1
fi
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y dnsmasq dnsutils
mkdir -p /etc/dnsmasq.d /etc/firewallcentral
cp -a /etc/dnsmasq.conf "/root/firewallcentral-backups/dnsmasq.conf.$(date -u +%Y%m%dT%H%M%SZ)"
if ! grep -Eq '^[[:space:]]*conf-dir=' /etc/dnsmasq.conf; then
  printf '\nconf-dir=/etc/dnsmasq.d/,*.conf\n' >> /etc/dnsmasq.conf
fi
cat > /etc/dnsmasq.d/firewallcentral.conf <<'DNS'
# FirewallCentral DNS only; this is not a DHCP server.
listen-address=10.5.200.201
listen-address=10.5.200.200
bind-interfaces
no-resolv
server=208.67.222.222
server=208.67.220.220
domain-needed
bogus-priv
DNS
printf '%s\n' '# Managed by FirewallCentral' > /etc/dnsmasq.d/firewallcentral-block.conf
[[ -e /etc/firewallcentral/domains.json ]] ||
  printf '%s\n' '[]' > /etc/firewallcentral/domains.json
chmod 600 /etc/firewallcentral/domains.json
dnsmasq --test
systemctl enable dnsmasq.service
systemctl restart dnsmasq.service
dig @10.5.200.201 example.com +time=2 +tries=1
echo "DNS is listening at 10.5.200.201. Change one test client first."
