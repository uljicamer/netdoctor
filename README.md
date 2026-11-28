# NetDoctor

[![Build](https://github.com/uljicamer/netdoctor/actions/workflows/build.yml/badge.svg)](https://github.com/uljicamer/netdoctor/actions/workflows/build.yml)
[![Latest release](https://img.shields.io/github/v/release/uljicamer/netdoctor?label=download)](https://github.com/uljicamer/netdoctor/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Local network troubleshooting tool with a web GUI. Pure Python standard library, so there's nothing to `pip install`.

## Run

Requires Python 3.9+.

```
python netdoctor.py              # Windows
python3 netdoctor.py             # Linux / macOS
```

It opens `http://127.0.0.1:8765` in your browser. Options: `--port 9000`, `--no-browser`, `--host 0.0.0.0` (exposes it to your LAN; don't do this unless you mean it).

**Admin/root:** diagnostics and Tools work as a normal user. In the Nmap tab, SYN (`-sS`), UDP (`-sU`), OS detection (`-O`) and the other raw-packet scans need elevation:
- Windows: open the terminal with "Run as administrator"
- Linux/macOS: `sudo python3 netdoctor.py`

**nmap** is only needed for the Nmap tab: https://nmap.org/download.html (Windows installer includes Npcap), `sudo apt install nmap`, or `brew install nmap`.

## Layout

The sidebar groups everything by what you're trying to do:

- **Overview → Dashboard:** the latest state of everything, plus **Run full check-up**.
- **Check-up:** **Network** (is the internet working?), **Device health** (is this PC OK?), **Security** (am I safe? This computer, plus network & router). Each shows a verdict, fixes and changes since the last run, and sidebar badges show problem counts.
- **Measure:** Speed test, Live monitor.
- **Investigate:** Wi-Fi analyzer, LAN devices, Nmap scanner, Threat intel, Diagnostic tools, Event log.
- **Manage:** Quick fixes, History & schedule, Settings (API keys, updates, data folder).

## Features

**Diagnose:** 13 checks run in order from the adapter outward: adapter/IP (DHCP/APIPA), router, internet by IP, DNS (system resolver vs. direct query to 1.1.1.1, plus hijack detection), HTTP and captive portals, HTTPS/TLS and public IP, clock skew, latency/jitter/loss (router vs. internet, to tell Wi-Fi problems from ISP ones), path MTU (PPPoE/VPN), outbound ports, IPv6, proxy, and Wi-Fi signal. You get a plain-language verdict saying where it breaks, OS-specific fixes (click a command to copy it), and an exportable text report.

**Speed:** download and upload speed, idle and busy latency, jitter, and a bufferbloat grade (A+ to F) measuring how much latency rises when the line is busy, against Cloudflare's nearest server. Past results are kept.

**Network** also checks:
- **Router security:** Telnet/FTP/SMB open on the router, UPnP, admin page over plain HTTP, and the router model.
- **DNS privacy & hijacking:** NXDOMAIN hijacking, transparent DNS interception, DoH/DoT availability, and which resolver actually sees your lookups.
- **VPN & leaks:** detects an active VPN (full or split tunnel, or mesh VPNs like Tailscale) and looks for DNS and IPv6 leaks.
- **Public IP reputation:** Spamhaus, SpamCop, DroneBL, PSBL, UCEPROTECT, Feodo Tracker, and AbuseIPDB (with an API key).

**Wi-Fi & LAN:**
- **Wi-Fi analyzer:** nearby networks with signal, channel, band and security, channel-congestion charts for 2.4 and 5 GHz, and a recommended channel for your router. Open/WEP/TKIP networks are flagged.
- **LAN inventory:** sweeps your subnet and identifies each device by MAC, manufacturer (uses nmap's vendor list when nmap is installed) and name (reverse DNS, NetBIOS, mDNS). Results are saved per network. The first scan becomes the baseline, and later scans flag **new devices**. You can label devices, forget them, or send one to the Nmap tab.

**Device:** checks this computer's health and security.
- Health: system overview with pending restarts, RAM and CPU (with the top processes), disk space, disk health via SMART (wear, temperature, errors), battery wear, devices with driver problems, crashes from the last 14 days (blue screens, WHEA hardware errors, unexpected shutdowns, disk errors, app crashes) and startup programs.
- Security: firewall, antivirus (real-time protection, definition age, detections), disk encryption (BitLocker / LUKS / FileVault), OS update age, services exposed to the network, and hardening (RDP, UAC, SMBv1, Secure Boot, Guest account, SSH config, UID-0 accounts). It also gives a security score out of 100.
- Also checks temperatures and fans (ACPI zones, Linux hwmon, NVIDIA GPUs, Mac throttling), driver age (old network/GPU/storage drivers), app updates (winget, Flatpak/Snap, Homebrew) with a one-click "update all", **remote-access tools** (AnyDesk, TeamViewer, ScreenConnect and about 25 others, installed or running, plus apps installed in the last 14 days), and **autostart/persistence** (Run keys, startup folder, scheduled tasks, services, WMI consumers, cron, systemd, LD_PRELOAD, LaunchAgents) with malware-pattern detection.
- Run it as admin for SMART wear and temperature, the full event and kernel logs, and SMBv1 detection.

**One-click fixes:** failing checks offer repair buttons that run the fix and then re-check. Click once to arm and again to confirm. All fixes are also in **Tools > Quick fixes**.
- Windows: flush DNS, renew IP, restart the adapter, reset the network stack, switch DNS to 1.1.1.1/8.8.8.8 (or revert), sync the clock, turn the firewall on, update Defender and run a quick scan, SFC, DISM, chkdsk, disable SMBv1, delete temp files, clean up old updates.
- Linux/macOS: the network, DNS, clock, firewall and package-cleanup fixes.
- Fixes that need admin show a 🔒 when NetDoctor isn't elevated.

**Monitor:** pings the router, an internet host and your DNS server every 1–30 s in the background, with a live latency graph and per-target avg/p95/jitter/loss. Every drop is logged as an incident and classified: router unreachable (local/Wi-Fi), internet outage (ISP side) or DNS failure. You can export everything as CSV, which is useful evidence for the ISP. Routers that ignore ping are probed over TCP instead.

**Support bundle** (top-right button): runs any checks that haven't run yet, then saves a single self-contained HTML report with network diagnostics, device health and security, the monitor graph and incidents, and the last nmap scan. Attach it to a ticket or send it to whoever is fixing the machine. It contains local IPs and system details, so share it only with people you trust.

**Connections:** what is this PC talking to? Lists every program's internet connections with the remote host, owner/ASN and country (via Team Cymru's free IP-to-ASN service), checked against Spamhaus, DroneBL and Feodo Tracker, plus ThreatFox and AbuseIPDB with keys. Flags programs running from temp/user-writable folders and known backdoor, IRC, Tor and mining-pool ports. **Watch** mode (1–10 min) catches short-lived connections and detects **beaconing**: a program reconnecting to the same host on a regular timer, the way malware check-ins do.

**Security** also checks:
- **Security events (7 days):** password guessing (failed logins grouped by source, flagged when it comes from the internet), RDP/SSH logins from internet addresses, new user accounts, accounts added to admin groups, **cleared event logs**, and new services installed from suspicious paths. Windows Security log (admin) or Linux sshd/auth logs.
- **Tampering:** Defender exclusions (risky paths like Temp or a whole drive), hosts-file hijacks of security/update sites, known-malicious root certificates (Superfish etc.) and HTTPS-inspection roots, proxy auto-config scripts, and browser extensions that can read every site (Chrome/Edge/Brave/Firefox).
- **Internet exposure:** what the internet sees on your public IP via Shodan InternetDB (free, no key): open ports, known CVEs, threat tags.

**Intel:** threat-intel lookups for IPs, domains, URLs and file hashes (defanged input is OK, up to 25 at a time) against VirusTotal, AbuseIPDB, ThreatFox, URLhaus, MalwareBazaar, Spamhaus DBL and DNS blocklists. Free API keys are stored locally in the data folder.

**CVE lookup:** after an nmap scan with `-sV`, one click looks up known CVEs for each detected service version in the NVD, with CVSS scores and flags for CVEs actively exploited in the wild (CISA KEV). Results are cached for 7 days and included in the HTML report.

**History:** every network/device diagnosis, nmap scan and speed test is saved automatically. Pick any two runs of the same kind to compare them: checks that got worse or better, new hosts, newly open ports, service version changes, speed deltas. After each diagnosis, a "changes since last run" summary appears under the verdict.

**Scheduled checks:** run the network and/or device checks every 15 minutes to 24 hours in the background while NetDoctor is open. When a check gets worse than the previous run, you get a desktop notification (Windows toast, macOS Notification Center, Linux notify-send) and a browser notification.

**Data folder:** settings, API keys, history, LAN inventory and caches live in `netdoctor-data/` next to the program (so a USB copy is fully portable), or `~/.netdoctor` if that isn't writable.

**Tools:** event log browser (top recurring errors grouped, with explanations of what common event IDs mean), ping, traceroute, DNS lookup (any record type, optional server), TCP port check, HTTP redirect chain with TLS certificate info, and the ARP/neighbour table. Output streams live.

**Nmap:** form-based nmap with 11 presets (ping sweep, quick, full, intense, UDP, vuln scripts, SMB, web enumeration…), a live command preview, a progress bar, a parsed results view (hosts, ports, versions, OS guess, NSE script output, risk notes on dangerous open ports), raw output, a readable HTML report, XML download, and session history.

## Security notes

- Binds to 127.0.0.1 only by default. API calls need a per-launch random token and a localhost `Host` header, so other websites in your browser can't drive it (CSRF/DNS-rebinding).
- Commands run as argument lists, never through a shell. Targets and options are validated, and nmap output-file flags are blocked.
- Only scan networks you own or are authorized to test.

## Portable / USB version

### Windows: single NetDoctor.exe, no Python needed on the target PC
1. On **your** Windows PC (with Python), double-click `build_windows.bat`. It takes about a minute.
2. Copy the generated folder `usb\NetDoctor\` to the USB stick.
3. On any PC, double-click `NetDoctor.exe`, or `Run as admin.bat` for SYN/UDP/OS scans.

**Portable nmap (optional):** download the *command-line zipfile* (`nmap-X.XX-win32.zip`) from https://nmap.org/download.html, and extract its contents into `USB:\NetDoctor\nmap\` so that `USB:\NetDoctor\nmap\nmap.exe` exists. NetDoctor uses it automatically.
- Raw-packet scans (SYN, UDP, OS detection, ARP sweeps) need **Npcap** installed on that PC. The installer `npcap-*.exe` comes inside the nmap zip and needs admin.
- Without Npcap, use scan technique **-sT TCP connect** and add `--unprivileged` in Extra arguments.

Notes: the exe isn't code-signed, so SmartScreen may say "Windows protected your PC" (click *More info > Run anyway*). Some antivirus products also flag PyInstaller executables as false positives. Build it yourself with the script, so you know exactly what's inside.

### Linux
Most distros already have Python, so just copy the whole `netdoctor` folder and run `python3 netdoctor.py`.
For a standalone binary, run `./build_linux.sh`. Build it on the oldest distro you'll use it on, because the binary won't run on systems with an older glibc than the builder's.
A portable nmap can go in `nmap/nmap` next to the binary, but on Linux it's easier to just `sudo apt install nmap`.

## Automatic builds

Every push to `main` builds `NetDoctor.exe` (Windows) and `netdoctor-linux` on GitHub Actions and publishes them as a **Release** (`build-N`). Download the latest from the repo's **Releases** page.

## Updating

Click **Update** in the top-right corner. A green dot means a newer version is available. NetDoctor shows what changed, updates itself and restarts on the same address with the same admin rights; the page reloads on its own.

| Installed as | How it updates |
|---|---|
| `git clone` | `git pull --ff-only` (uses your normal git login) |
| Downloaded source ZIP | downloads the latest code from GitHub and replaces the program files (your `netdoctor-data` is never touched) |
| `NetDoctor.exe` / `netdoctor-linux` | downloads the latest Release build and swaps the running program |

No setup needed: the repo is public. A GitHub token (Settings → Updates) is only needed if you point the updater at a private fork.

## Download

Grab the latest build from [Releases](https://github.com/uljicamer/netdoctor/releases/latest):
- **Windows:** `NetDoctor-windows.zip`. Unzip and run `NetDoctor.exe`, or `Run as admin.bat` for full results. The exe isn't code-signed, so SmartScreen may warn: More info → Run anyway.
- **Linux:** `netdoctor-linux`. Run `chmod +x netdoctor-linux && sudo ./netdoctor-linux`.
- **From source (any OS, Python 3.9+):** `git clone https://github.com/uljicamer/netdoctor && cd netdoctor && python3 netdoctor.py`

## Responsible use

NetDoctor includes network and port scanning. Only scan networks and devices you own or have explicit permission to test. Unauthorized scanning can be illegal. The authors take no responsibility for misuse.

## License

[MIT](LICENSE) © 2026 Amer Uljić
