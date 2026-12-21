# Aegira Stable 1.5.0 - Included Features

| Area | Included | Limit |
| --- | --- | --- |
| Bridge firewall | Stateful nftables, MAC approval/block sets, IPv4/IPv6 IP blocks and ordered IP/port rules | Only traffic crossing the protected port |
| Detection | Passive Suricata IDS alerts, grouped Security Center incidents, exportable logs | No automatic IPS blocking |
| Devices | MAC-linked names, types, pins, status, current IP and IP history | Randomized/spoofed MACs change identity |
| Traffic | Live charts, device speeds, daily and 30-day observed usage, exports | Includes local bridge traffic and overhead; not ISP billing |
| DNS | dnsmasq resolver, manual site blocks, adlist, allow exceptions and browsing domain summaries | No forced-DNS or VPN rules in this stable release |
| Operations | Service health, reboot/power schedules, encrypted backup/restore, scheduled network-share backup | Share must be mounted; private history needs an off-device backup |
| Interface | Aegira logo, responsive dashboard, theme and palette selection, printable device report | XFCE kiosk and desktop shortcuts configured separately |

Initial policy mode is observe. The release is based on the authentic 1.5.0 application modules and excludes the 1.6.0 VPN and DNS enforcement update.
