# Aegira Stable 1.5.0

Complete source and fresh installer for the pre-VPN Aegira transparent firewall. Start with the **[Installation And Rollback Guide](INSTALL.md)**. Download the [stable ZIP](https://github.com/Chamal776/firewall_custom/raw/refs/heads/stable/Aegira_Stable_Full_v1.5.0.zip) for Windows deployment. The firewall bridges `enp3s0` (upstream) and `enp4s0` (protected) through `br0`. The management and DNS addresses are `10.5.200.200/16` and `10.5.200.201/16`.

This repository contains application code and sample network settings, not passwords, TLS keys, private device data, or an operating system image. The installer requires a clean Ubuntu host with the original bridge configured and verified. Changed hardware may have different NIC names; review every interface reference first.

The packaged `push-to-firewall.ps1` uploads and runs the installer on a preconfigured server. Use `-UploadOnly` if you want to finish from the physical console. `push-to-github.ps1` publishes this extracted folder to an empty repository you own. Keep the repository private unless you deliberately want to publish your network layout and source.

The service starts in observe mode. DNS filtering works for clients that use Aegira's resolver. VPN and forced-DNS restrictions from 1.6.0 are absent. Suricata is passive IDS, and the backup timer requires a mounted share and a separate passphrase.
