# wifi_auto.py — Automated WiFi Security Auditing Toolkit

A Python-based, fully automated WiFi security auditing tool for Kali Linux.
It wraps **wifite2**, **aircrack-ng**, and **hashcat** into a single
self-managing pipeline with automatic error recovery, retries, and system
state restoration.

> **Legal notice:** For use only on networks you own or have explicit
> written authorization to test. Unauthorized access to wireless networks
> is illegal in most jurisdictions.

---

## Features

- **Zero-touch operation** — one command runs the full audit cycle
- **Auto dependency resolution** — finds wordlists (including `rockyou.txt.gz`) automatically
- **Auto interface detection** — detects your wireless adapter, no manual configuration
- **Monitor mode fallbacks** — tries `iw` first, falls back to `airmon-ng check kill`
- **Process conflict handling** — kills and restores NetworkManager / wpa_supplicant
- **Multi-attack chain** — WPS Pixie Dust → PMKID → WPA handshake, per wifite's logic
- **Auto cracking** — tries hashcat (mode 22000), then aircrack-ng, on every capture
- **Retries with recovery** — up to 3 full cycles; resets interfaces between attempts
- **Crash-safe cleanup** — Ctrl+C or unexpected errors trigger service restoration
- **Full logging** — all output saved to `/var/log/wifi_auto.log`

## Requirements

- Kali Linux (or any Debian-based distro with the tools below)
- Root privileges (`sudo`)
- A wireless adapter supporting **monitor mode and packet injection**
  (e.g., Alfa AWUS036ACH / AWUS036NHA). Built-in laptop cards often do not
  support injection.

## Installation

```bash
sudo apt update
sudo apt install wifite aircrack-ng hashcat hcxdumptool hcxtools \
                 reaver bully tshark python3 -y
```

Optional but recommended (wordlist for cracking):
```bash
sudo apt install wordlists -y
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```
Usage
```bash
cd git clone https://github.com/janagamvinaykumar15/wifi_auto
chmod +x wifi_auto.py
sudo python wifi_auto.py
```
