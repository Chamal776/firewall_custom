# Aegira Stable 1.5.0 - Reinstall And Recovery

This ZIP is a complete **application** release for a clean Ubuntu 26.04 server with the original transparent bridge topology. It contains the pre-VPN code from the Aegira 1.5.0 Health & Recovery release, plus the app assets, DNS and passive IDS installers, HTTPS proxy setup, backup service, tests, and Windows upload scripts. It is not an OS image, a copy of your private appliance data, or a portable setup for arbitrary NIC names.

## Required Network Setup

At the **physical console**, identify the new server's ports with `ip -br link`. The release expects upstream `enp3s0`, protected `enp4s0`, bridge `br0`, and addresses `10.5.200.200/16` and `10.5.200.201/16` on `br0`. If hardware changed, update all interface references in the source and installer before running. The installer stops if those interfaces and addresses are missing.

`netplan-bridge.example.yaml` is only an example: substitute the real gateway, reconcile other Netplan definitions, then use `sudo netplan generate` and `sudo netplan try` at the console. Verify the gateway route and which cable is upstream. Install Ubuntu's OpenSSH server and ensure Windows can connect to the management IP before using the remote script. Internet access is needed for Ubuntu packages and Suricata rules.

## One Script Upload And Install From Windows

Extract this ZIP to a folder on Windows. In PowerShell from that folder, run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\push-to-firewall.ps1 -HostAddress 10.5.200.200 -Username hunter
```

The script builds an upload ZIP from the extracted files, uses SCP to transfer it, extracts it on the server, and starts the fresh installer through an interactive SSH session. Enter the SSH, sudo, and **new dashboard password** when prompted. It runs only if the bridge and addresses are already configured and no Aegira dashboard service is installed. If any check or install fails, inspect the server console before retrying. This process can interrupt connectivity if the cables or bridge are wrong; have physical access.

To upload only and install at the console, add `-UploadOnly` to that command. Then run:

```bash
cd ~/aegira-stable-v1.5.0
sudo bash install-fresh.sh
sudo bash /opt/firewallcentral/verify-install.sh
```

If the management address is not reachable, transfer via a temporary IP or USB and use the physical console. The fresh installer checks nftables syntax, installs the dashboard, dnsmasq, passive Suricata IDS, self-signed HTTPS on port 8443, and the daily backup timer. It asks for a dashboard password of at least 14 characters. Open `https://10.5.200.200:8443/` and sign in as `admin`. Trust or replace the self-signed certificate after checking its fingerprint.

The policy starts in **observe mode**. It does **not** include the later VPN restrictions or forced-DNS enforcement. DNS filtering works for devices using Aegira at `10.5.200.201`. Approve and test one protected device before switching on an allowlist or moving the full network behind the bridge.

## Push This Code To GitHub

Create an **empty private GitHub repository** first, without a generated README, license, or .gitignore. From the same extracted folder:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\push-to-github.ps1 -RepositoryUrl https://github.com/YOUR-ACCOUNT/YOUR-REPO.git
```

Git must be installed and authenticated on your PC. The script initializes Git, adds this source, commits it, and pushes `main` to the repository. It refuses to change an existing different `origin`. Review the files before publishing publicly: this source contains internal interface names and management IPs. No real keys, credentials, policy database or traffic history are included. GitHub's normal repository upload instructions are available at https://docs.github.com/en/migrations/importing-source-code/using-the-command-line-to-import-source-code/adding-locally-hosted-code-to-github.

## Restore Saved Settings And History

An off-device encrypted `.aegbackup` from Health & Recovery or the daily share backup can restore dashboard login hash, device history, firewall rules and DNS settings. Keep its passphrase separately. At the server console after the fresh install:

```bash
sudo python3 /opt/firewallcentral/backup_bundle.py verify /path/to/Aegira-archive.aegbackup
sudo systemctl stop firewallcentral.service
sudo python3 /opt/firewallcentral/backup_bundle.py restore /path/to/Aegira-archive.aegbackup
sudo systemctl restart dnsmasq.service firewallcentral.service
sudo bash /opt/firewallcentral/verify-install.sh
```

A restored allowlist may affect network access, so keep the console open. The encrypted bundle does not restore Netplan, TLS private keys, the OS, or power schedules. Reconfigure power schedules after restore. A full snapshot from `backup-recovery.sh` includes more system configuration but is **not encrypted** and must be reviewed before restoring to different hardware.

Without an off-device backup, lost passwords, device approvals, names, custom rules, history and schedules cannot be recovered from a destroyed OS disk. The application ZIP starts with fresh settings and empty history.

The installed daily backup timer targets a real network share mounted at `/mnt/aegira-backups`, at 02:30 local appliance time. Until you mount the share and create `/etc/firewallcentral/backup-passphrase` with `0600` permissions, it refuses to save locally. Keep the passphrase away from the OS disk.

## Limits And Verification

Run `sudo bash /opt/firewallcentral/verify-install.sh` and test one client for DNS, browsing, SSH and dashboard access. Suricata is passive IDS. DNS filtering covers devices that use Aegira's resolver; the bridge can only enforce traffic crossing its protected port. Per-device usage measures observed bridge traffic, not ISP billing. The local XFCE kiosk desktop account and client-installed browser shortcuts are not installed by this server package. See `FEATURES-FULL.md`.
