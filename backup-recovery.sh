#!/usr/bin/env bash
# Full appliance snapshot. Archive is NOT encrypted; keep it on trusted storage.
set -Eeuo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run with sudo' >&2; exit 1; }
DEST="${1:-/root/firewallcentral-backups}"
mkdir -p -- "$DEST"
chmod 0700 -- "$DEST"
STAGE="$(mktemp -d)"
trap 'rm -rf -- "$STAGE"' EXIT
copy_if_present(){
  local item="$1"
  [[ -e "$item" ]] || return 0
  mkdir -p "$STAGE$(dirname "$item")"
  cp -a -- "$item" "$STAGE$item"
}
for item in /opt/firewallcentral /etc/firewallcentral /etc/nftables.conf /etc/netplan \
  /etc/dnsmasq.conf /etc/dnsmasq.d /etc/firewallcentral-adblock.hosts \
  /etc/nginx/conf.d/aegira.conf /etc/ssl/firewallcentral /etc/systemd/system/firewallcentral.service \
  /etc/systemd/system/firewallcentral-ids.service /etc/systemd/system/firewallcentral-poweroff.timer \
  /etc/systemd/system/firewallcentral-poweroff.service /etc/systemd/system/firewallcentral-daily-off.timer \
  /etc/systemd/system/firewallcentral-daily-off.service /var/lib/firewallcentral/policy.json; do
  copy_if_present "$item"
done
for item in /etc/systemd/system/aegira-backup.service /etc/systemd/system/aegira-backup.timer; do
  copy_if_present "$item"
done
if [[ -f /var/lib/firewallcentral/traffic.sqlite3 ]]; then
  mkdir -p "$STAGE/var/lib/firewallcentral"
  python3 - "$STAGE/var/lib/firewallcentral/traffic.sqlite3" <<'PY'
import sqlite3, sys
source=sqlite3.connect('file:/var/lib/firewallcentral/traffic.sqlite3?mode=ro',uri=True)
target=sqlite3.connect(sys.argv[1])
try:source.backup(target)
finally:source.close();target.close()
PY
fi
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARCHIVE="$DEST/Aegira-recovery-backup-$STAMP.tar.gz"
tar -C "$STAGE" -czf "$ARCHIVE" .
chmod 0600 "$ARCHIVE"
sha256sum "$ARCHIVE" > "$ARCHIVE.sha256"
echo "Created: $ARCHIVE"
echo 'This tar.gz is NOT encrypted. Move it to encrypted storage off the OS drive; it contains login secrets, browsing history and a TLS private key.'
