#!/usr/bin/env bash
# Read-only status report for the T40. No interface or firewall changes.
set -uo pipefail
echo '=== FirewallCentral diagnostic ==='
date -Is
uname -a
echo '=== Interfaces and bridge ==='
ip -br address
bridge link show
ip route
echo '=== Link speed and drops ==='
for port in enp3s0 enp4s0; do
  echo "$port:"
  for key in carrier speed; do
    [[ ! -r "/sys/class/net/$port/$key" ]] || printf '%s=%s\n' "$key" "$(cat "/sys/class/net/$port/$key" 2>/dev/null)"
  done
  for key in rx_bytes tx_bytes rx_dropped tx_dropped; do
    [[ ! -r "/sys/class/net/$port/statistics/$key" ]] || printf '%s=%s\n' "$key" "$(cat "/sys/class/net/$port/statistics/$key")"
  done
done
echo '=== Service status ==='
for service in nftables firewallcentral dnsmasq firewallcentral-ids; do
  printf '%s: ' "$service"
  systemctl is-active "$service" 2>/dev/null || true
done
echo '=== Firewall syntax ==='
if [[ -f /etc/nftables.conf ]] && command -v nft >/dev/null; then
  nft -c -f /etc/nftables.conf && echo 'nftables syntax OK'
  nft list tables
fi
echo '=== Versions and capture ==='
python3 --version 2>&1
nft --version 2>&1 || true
suricata -V 2>&1 || true
echo '=== CPU and memory ==='
getconf _NPROCESSORS_ONLN
awk '/MemTotal|MemAvailable/ {print}' /proc/meminfo
echo '=== Current connections ==='
cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || true
