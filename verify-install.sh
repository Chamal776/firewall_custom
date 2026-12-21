#!/usr/bin/env bash
# Read-only post-install checks. No passwords or policy contents printed.
set -u
failed=0
for service in nftables firewallcentral dnsmasq firewallcentral-ids nginx; do
  if systemctl is-active --quiet "$service"; then
    echo "PASS service $service"
  else
    echo "CHECK service $service"
    failed=1
  fi
done
if nft -c -f /etc/nftables.conf; then echo 'PASS nftables syntax'; else echo 'CHECK nftables syntax'; failed=1; fi
if dnsmasq --test; then echo 'PASS dnsmasq syntax'; else echo 'CHECK dnsmasq syntax'; failed=1; fi
if curl -fsS --max-time 5 -o /dev/null http://127.0.0.1:8787/login; then echo 'PASS local login'; else echo 'CHECK local login'; failed=1; fi
if curl -ksS --max-time 5 -o /dev/null https://10.5.200.200:8443/login; then echo 'PASS HTTPS login'; else echo 'CHECK HTTPS login'; failed=1; fi
if dig @10.5.200.201 example.com +time=2 +tries=1 +short | grep -Eq '^[0-9a-fA-F:.]+$'; then echo 'PASS local DNS'; else echo 'CHECK local DNS'; failed=1; fi
for nic in enp3s0 enp4s0; do
  if [[ -r /sys/class/net/$nic/carrier && $(cat /sys/class/net/$nic/carrier) == 1 ]]; then
    echo "PASS link $nic"
  else
    echo "CHECK link $nic"
    failed=1
  fi
done
if systemctl is-enabled --quiet aegira-backup.timer; then echo 'PASS backup timer installed'; else echo 'CHECK backup timer'; failed=1; fi
if mountpoint -q /mnt/aegira-backups; then echo 'PASS network backup share mounted'; else echo 'INFO network backup share not mounted yet'; fi
exit "$failed"
