# Aegira 1.5.0 Installation Guide

This release predates the 1.6.0 VPN, Cloudflare WARP and forced DNS policies. It includes DNS filtering for clients using Aegira, passive Suricata monitoring and a dashboard. The ZIP contains the application and installer. It does not contain Ubuntu, private settings or device history.

| Server Status | Start Here |
| --- | --- |
| Clean Ubuntu 26.04 server | [Prepare The Bridge](#prepare-the-bridge) |
| Existing Aegira 1.6.0 installation | [Roll Back To 1.5.0](#roll-back-to-150) |
| Already on 1.5.0 | [Verify The Installation](#verify-the-installation) |

Download the [stable application ZIP](https://github.com/Chamal776/firewall_custom/raw/refs/heads/stable/Aegira_Stable_Full_v1.5.0.zip) to Downloads. Open Windows PowerShell 5.1 and run this once. Use Windows OpenSSH with access to a sudo account. Replace `hunter` throughout if your account differs.

```powershell
$zip = Join-Path "$env:USERPROFILE\Downloads" 'Aegira_Stable_Full_v1.5.0.zip'
$folder = Join-Path $env:TEMP ("Aegira-" + [guid]::NewGuid())
Expand-Archive -LiteralPath $zip -DestinationPath $folder -ErrorAction Stop
Set-Location -LiteralPath $folder
```

Use the same PowerShell window for the following commands. The unique folder keeps files from earlier extractions out of the upload.

## Prepare The Bridge

Use the physical console. Keep the old appliance disconnected from this LAN if it owns the same addresses. Have console access throughout installation.

1. Run `ip -br link`, `ip -br addr` and `ip route`. Trace the cables before connecting both ports. Do not create a switching loop.
2. Check [the Netplan example](netplan-bridge.example.yaml). It expects upstream `enp3s0`, protected `enp4s0` and bridge `br0` with management `10.5.200.200/16` and DNS `10.5.200.201/16`. If names differ, stop and adapt all relevant scripts and application references first.
3. Merge the example with the server's Netplan configuration. Replace the gateway placeholder with the verified gateway. Remove conflicting address declarations on the member interfaces. Run `sudo netplan generate` and `sudo netplan try`. Confirm only after checking addresses, route and connectivity at the console.
4. Ensure Python 3 and OpenSSH Server are installed and SSH is running. The server needs internet access for Ubuntu packages and IDS rules. Check from Windows with `ssh hunter@10.5.200.200 'ip -br addr show br0 && ip route'`. Verify the host key at the console on first connection.

## Install On A Fresh Server

Run in the extracted folder on Windows. This installs system services and replaces the appliance firewall configuration. Use a dedicated clean host.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\push-to-firewall.ps1 -HostAddress 10.5.200.200 -Username hunter
```

Enter SSH and sudo credentials as prompted. Set a new dashboard password of at least 14 characters. The script uploads, installs and runs verification. For a console install, append `-UploadOnly` instead and run the following on Ubuntu after upload.

```bash
cd ~/aegira-stable-v1.5.0
sudo bash install-fresh.sh
sudo bash /opt/firewallcentral/verify-install.sh
```

If you see **Existing dashboard service detected**, the fresh installer stopped. Keep the service file in place. Use the rollback path only for the supported 1.6.0 update. For a partial installation, inspect the logs before retrying.

## Roll Back To 1.5.0

Use a maintenance window and keep physical console access. Save an encrypted backup off the server first. The rollback briefly stops the dashboard. It checks the five application files against the known 1.6.0 update and checks saved firewall rules against the current policy.

Run this read-only check from the extracted folder in PowerShell.

```powershell
scp .\Aegira-Rollback-1.5.0.py hunter@10.5.200.200:~/
if ($LASTEXITCODE -ne 0) { throw 'Upload failed' }
ssh -t hunter@10.5.200.200 'sudo python3 -I ~/Aegira-Rollback-1.5.0.py'
```

Continue only after **Validated 1.6.0 installation** and **Check only**. If any file or policy differs, stop and inspect the mismatch. Do not bypass validation.

```powershell
ssh -t hunter@10.5.200.200 'sudo python3 -I ~/Aegira-Rollback-1.5.0.py --apply'
```

Record the backup path under `/root/firewallcentral-backups/before-rollback-*`. The tool restores five 1.5.0 application files, keeps current device approvals, blocks and custom rules, and removes the 1.6.0 DNS and VPN settings and tagged rules. It checks the local login page before applying the live rule changes. If it fails, save the output and check services and live rules from the console before retrying.

## Verify The Installation

At the Ubuntu console or in SSH, run the checks below. Older upgraded hosts may lack the full installer verification script.

```bash
if [ -f /opt/firewallcentral/verify-install.sh ]; then
  sudo bash /opt/firewallcentral/verify-install.sh
fi
systemctl is-active firewallcentral dnsmasq nginx firewallcentral-ids nftables
sudo nft -c -f /etc/nftables.conf
sudo nft list table bridge firewallcentral | grep -E 'aegira:(vpn|dns):|vpn_allowed_macs'
dig @10.5.200.201 example.com A +short
```

Expect active services, a successful syntax check, no VPN or forced DNS matches from grep, and a DNS answer. Investigate any CHECK results. For dashboard errors, use `sudo journalctl -u firewallcentral -n 60 --no-pager`.

Open **https://10.5.200.200:8443/** and refresh with Ctrl+Shift+R. Verify the self-signed certificate against the server before trusting it. Sign in as `admin` with the dashboard password. A rollback retains the existing password.

Test browsing, DNS filtering and management access from one protected client. Fresh installs start in observe mode with DoS limits off. Approve the management device before enabling allowlist enforcement. Configure the backup share and passphrase using [Recovery Instructions](README-START-HERE.md#restore-saved-settings-and-history). The timer alone cannot create off-device backups.
