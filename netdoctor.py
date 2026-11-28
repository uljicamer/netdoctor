#!/usr/bin/env python3
"""
NetDoctor - local network troubleshooting tool with a web GUI.

    python netdoctor.py               -> opens http://127.0.0.1:8765
    sudo python3 netdoctor.py         (Linux/macOS: needed for nmap SYN / UDP / OS scans)
    Run from an Administrator terminal on Windows for the same.

Standard library only. nmap is optional (only the Nmap tab needs it).
"""
import argparse
import base64
import ipaddress
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from email.utils import parsedate_to_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

VERSION = "1.0"
OS = platform.system()
IS_WIN, IS_MAC, IS_LINUX = OS == "Windows", OS == "Darwin", OS == "Linux"
OSKEY = "win" if IS_WIN else "mac" if IS_MAC else "linux"
FROZEN = getattr(sys, "frozen", False)  # True when packaged with PyInstaller
# APP_DIR: folder the program lives in (the USB stick). STATIC: bundled web files.
APP_DIR = os.path.dirname(os.path.abspath(sys.executable if FROZEN else __file__))
STATIC = os.path.join(getattr(sys, "_MEIPASS", APP_DIR), "static")
TOKEN = secrets.token_urlsafe(24)

JOBS = {}        # job id -> Popen
STOPPED = set()  # job ids stopped by user
NMAP_XML = {}    # job id -> xml text
CTX = {}         # shared state between checks in one diagnosis run


# --------------------------------------------------------------------------- helpers

def _oem_codec():
    if IS_WIN:
        try:
            import ctypes
            return "cp%d" % ctypes.windll.kernel32.GetOEMCP()
        except Exception:
            return "cp437"
    return "utf-8"


OEM = _oem_codec()


def decode(b):
    if not b:
        return ""
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode(OEM, errors="replace")


def popen_kw():
    return {"creationflags": subprocess.CREATE_NO_WINDOW} if IS_WIN else {}


def run(cmd, timeout=15):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL, **popen_kw())
        return p.returncode, (decode(p.stdout) + decode(p.stderr)).strip()
    except FileNotFoundError:
        return 127, "command not found: %s" % cmd[0]
    except subprocess.TimeoutExpired as e:
        return 124, decode(e.stdout or b"") + "\n[timed out]"
    except Exception as e:
        return 1, str(e)


def cmd_str(cmd):
    return subprocess.list2cmdline(cmd) if IS_WIN else " ".join(shlex.quote(c) for c in cmd)


def par(*fns):
    with ThreadPoolExecutor(max_workers=max(1, len(fns))) as ex:
        return [f.result() for f in [ex.submit(fn) for fn in fns]]


def is_admin():
    try:
        if IS_WIN:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def fmt_ms(v):
    return "n/a" if v is None else ("%.0f ms" % v if v >= 10 else "%.1f ms" % v)


def ping(host, count=4, timeout_s=2, size=None, df=False):
    if IS_WIN:
        cmd = ["ping", "-n", str(count), "-w", str(timeout_s * 1000)]
        if size: cmd += ["-l", str(size)]
        if df: cmd += ["-f"]
    elif IS_MAC:
        cmd = ["ping", "-c", str(count), "-W", str(timeout_s * 1000)]
        if size: cmd += ["-s", str(size)]
        if df: cmd += ["-D"]
    else:
        cmd = ["ping", "-c", str(count), "-W", str(timeout_s), "-i", "0.2"]
        if size: cmd += ["-s", str(size)]
        if df: cmd += ["-M", "do"]
    cmd.append(host)
    rc, out = run(cmd, timeout=count * (timeout_s + 1) + 5)
    replies = [l for l in out.splitlines() if "ttl=" in l.lower()]
    times = []
    for l in replies:
        m = re.search(r"[=<]\s*([\d.]+)\s*ms", l)
        if m:
            times.append(float(m.group(1)))
    recv = len(replies)
    res = {"sent": count, "received": recv, "loss": (count - recv) * 100.0 / count, "raw": out, "missing": rc == 127,
           "avg": None, "min": None, "max": None, "jitter": None}
    if times:
        res.update(avg=sum(times) / len(times), min=min(times), max=max(times))
        res["jitter"] = (sum(abs(a - b) for a, b in zip(times, times[1:])) / (len(times) - 1)) if len(times) > 1 else 0.0
    return res


def pstats(p):
    return {k: (round(p[k], 1) if isinstance(p[k], float) else p[k]) for k in ("sent", "received", "loss", "avg", "min", "max", "jitter")}


def tcp_connect(host, port, timeout=3, family=0):
    t0 = time.time()
    try:
        infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
        af, st, pr, _, sa = infos[0]
        s = socket.socket(af, st, pr)
        s.settimeout(timeout)
        try:
            s.connect(sa)
        finally:
            s.close()
        return "open", (time.time() - t0) * 1000
    except ConnectionRefusedError:
        return "closed", (time.time() - t0) * 1000
    except socket.timeout:
        return "filtered", None
    except socket.gaierror:
        return "dns-error", None
    except OSError as e:
        return "error: %s" % e.strerror if e.strerror else "error", None


def primary_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("1.1.1.1", 53))
        ip = s.getsockname()[0]
        return None if ip.startswith("0.") else ip
    except OSError:
        return None
    finally:
        s.close()


def ip_kind(ip):
    try:
        a = ipaddress.ip_address(ip)
        if a in ipaddress.ip_network("100.64.0.0/10"):
            return "carrier-grade NAT range"
        if a.is_loopback:
            return "loopback"
        if a.is_link_local:
            return "link-local"
        return "private" if a.is_private else "public"
    except ValueError:
        return "unknown"


def default_gateway():
    try:
        if IS_LINUX:
            rc, out = run(["ip", "-4", "route", "show", "default"])
            m = re.search(r"default via (\S+)(?:.*?\bdev (\S+))?", out)
            if m:
                return m.group(1), m.group(2)
            with open("/proc/net/route") as f:
                for line in f.readlines()[1:]:
                    p = line.split()
                    if p[1] == "00000000" and int(p[3], 16) & 2:
                        return socket.inet_ntoa(struct.pack("<L", int(p[2], 16))), p[0]
        elif IS_MAC:
            rc, out = run(["route", "-n", "get", "default"])
            g = re.search(r"gateway:\s*(\S+)", out)
            i = re.search(r"interface:\s*(\S+)", out)
            if g:
                return g.group(1), i.group(1) if i else None
        elif IS_WIN:
            rc, out = run(["route", "print", "-4", "0.0.0.0"])
            m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", out, re.M)
            if m:
                return m.group(1), None
    except Exception:
        pass
    return None, None


def win_iface_alias():
    rc, out = run(["powershell", "-NoProfile", "-Command",
                   "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
                   "Sort-Object RouteMetric | Select-Object -First 1).InterfaceAlias"], timeout=20)
    out = out.strip().splitlines()
    return out[0].strip() if rc == 0 and out else None


def _valid_ips(text):
    seen = []
    for tok in re.split(r"[\s,;]+", text):
        tok = tok.strip("()[]")
        try:
            ipaddress.ip_address(tok.split("%")[0])
        except ValueError:
            continue
        if tok not in seen:
            seen.append(tok)
    return seen


def dns_servers():
    if IS_WIN:
        rc, out = run(["powershell", "-NoProfile", "-Command",
                       "Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {$_.ServerAddresses} | "
                       "ForEach-Object { $_.ServerAddresses -join ',' }"], timeout=20)
        return _valid_ips(out)
    if IS_MAC:
        rc, out = run(["scutil", "--dns"])
        return _valid_ips(" ".join(re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", out)))
    servers = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                p = line.split()
                if len(p) >= 2 and p[0] == "nameserver":
                    servers.append(p[1])
    except OSError:
        pass
    if any(s.startswith("127.0.0.5") for s in servers) and shutil.which("resolvectl"):
        rc, out = run(["resolvectl", "dns"])
        upstream = [s for s in _valid_ips(out) if not s.startswith("127.")]
        if upstream:
            servers += upstream
    return list(dict.fromkeys(servers))


def resolve(name, timeout=5):
    box = {}

    def work():
        try:
            box["ips"] = sorted({a[4][0] for a in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)})
        except Exception as e:
            box["err"] = str(e)

    t0 = time.time()
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        return None, "timed out", None
    return box.get("ips"), box.get("err"), (time.time() - t0) * 1000


def _skip_name(d, o):
    while True:
        l = d[o]
        if l == 0:
            return o + 1
        if l & 0xC0 == 0xC0:
            return o + 2
        o += l + 1


def dns_query(server, name, timeout=3):
    """Minimal raw DNS A-record query straight to a server (bypasses the OS resolver)."""
    tid = secrets.randbelow(65536)
    pkt = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    pkt += b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\x00"
    pkt += struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = time.time()
    try:
        s.sendto(pkt, (server, 53))
        while True:
            data, _ = s.recvfrom(4096)
            if struct.unpack(">H", data[:2])[0] == tid:
                break
    finally:
        s.close()
    ms = (time.time() - t0) * 1000
    flags, qd, an = struct.unpack(">HHH", data[2:8])
    o = 12
    for _ in range(qd):
        o = _skip_name(data, o) + 4
    ips = []
    for _ in range(an):
        o = _skip_name(data, o)
        rtype, _, _, rdlen = struct.unpack(">HHIH", data[o:o + 10])
        o += 10
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(data[o:o + 4]))
        o += rdlen
    return {"rcode": flags & 0xF, "ips": ips, "ms": ms}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def http_get(url, timeout=6, follow=True, method="GET", proxy=True):
    handlers = [] if follow else [_NoRedirect()]
    if not proxy:
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, method=method, headers={"User-Agent": "NetDoctor/" + VERSION})
    t0 = time.time()
    try:
        with opener.open(req, timeout=timeout) as r:
            body = r.read(8192)
            return {"status": r.status, "headers": r.headers, "body": body, "ms": (time.time() - t0) * 1000, "url": r.geturl()}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "headers": e.headers, "body": b"", "ms": (time.time() - t0) * 1000, "url": url}


def err_reason(e):
    r = getattr(e, "reason", None)
    return str(r if r is not None else e)


# --------------------------------------------------------------------------- fixes

FIXES = {
    "adapter": {
        "all": ["Check the cable is plugged in, or that Wi-Fi is on and connected to the right network.",
                "Restart the router/modem: unplug it for 30 seconds."],
        "win": ["Renew the DHCP lease: `ipconfig /release` then `ipconfig /renew`",
                "Reset the network stack (admin terminal), then reboot: `netsh winsock reset` and `netsh int ip reset`",
                "Device Manager > Network adapters: disable/enable the adapter or update its driver.",
                "Last resort: Settings > Network & internet > Advanced network settings > Network reset."],
        "linux": ["Check link state: `ip link` / `nmcli device status`",
                  "Check Wi-Fi isn't blocked: `rfkill list` (unblock with `sudo rfkill unblock wifi`)",
                  "Restart networking: `sudo systemctl restart NetworkManager`",
                  "Bounce the connection: `nmcli connection down <name> && nmcli connection up <name>`"],
        "mac": ["Toggle Wi-Fi off/on from the menu bar.",
                "Renew DHCP: System Settings > Network > (adapter) > Details > TCP/IP > Renew DHCP Lease",
                "Or from Terminal: `sudo ipconfig set {if} DHCP`"],
    },
    "apipa": {
        "all": ["A 169.254.x.x address means the router's DHCP server never answered.",
                "Reboot the router; if other devices also fail to connect, the router's DHCP service is broken.",
                "As a temporary workaround, set a static IP in the router's subnet."],
        "win": ["Renew: `ipconfig /release` then `ipconfig /renew`"],
        "linux": ["Renew: `sudo dhclient -r {if} && sudo dhclient {if}` (or bounce the connection with nmcli)"],
        "mac": ["Renew: `sudo ipconfig set {if} DHCP`"],
    },
    "no_gateway": {
        "all": ["The adapter has an IP but no default route, which happens with a static IP config that has no gateway, or a VPN that broke routing.",
                "Switch the adapter back to automatic (DHCP) settings.",
                "Disconnect any VPN and retest."],
        "win": ["Show routes: `route print -4`"],
        "linux": ["Show routes: `ip route`  |  add one manually: `sudo ip route add default via <router-ip>`"],
        "mac": ["Show routes: `netstat -rn -f inet`"],
    },
    "gateway": {
        "all": ["Restart the router (unplug for 30 s).",
                "Try a cable instead of Wi-Fi to rule out the wireless link.",
                "Check for an IP conflict: another device may be using your address.",
                "A few routers ignore ping; if web browsing works anyway, you can ignore this."],
        "win": ["List neighbours / check the router's MAC is present: `arp -a`"],
        "linux": ["Check the neighbour table: `ip neigh`"],
        "mac": ["Check the neighbour table: `arp -an`"],
    },
    "local_loss": {
        "all": ["Packet loss to your own router is a local problem: Wi-Fi interference, a bad cable, or an overloaded router.",
                "Move closer to the router or switch to 5 GHz; try a different cable/port if wired.",
                "Reboot the router; check if a firmware update is available."],
    },
    "no_internet": {
        "all": ["The router answers, but nothing gets past it, so the problem is on the WAN side (modem, line or ISP).",
                "Check the modem/router's internet or WAN light, and log into the router to see its WAN status.",
                "Reboot the modem first, wait until it's fully up, then reboot the router.",
                "Check whether the ISP has an outage; call them if the WAN link is down.",
                "If you're on a VPN or a corporate network, disconnect and retest."],
    },
    "dns": {
        "all": ["Switch to a public DNS (1.1.1.1 / 8.8.8.8) on this device or on the router.",
                "Reboot the router, because its built-in DNS forwarder often hangs."],
        "win": ["Flush the cache: `ipconfig /flushdns`",
                "Set DNS (admin): `netsh interface ip set dns name=\"{if}\" static 1.1.1.1` then `netsh interface ip add dns name=\"{if}\" 8.8.8.8 index=2`",
                "Revert to automatic: `netsh interface ip set dns name=\"{if}\" dhcp`"],
        "linux": ["Flush the cache: `resolvectl flush-caches`",
                  "Set DNS: `nmcli connection modify <name> ipv4.dns \"1.1.1.1 8.8.8.8\" ipv4.ignore-auto-dns yes && nmcli connection up <name>`",
                  "Check resolver status: `resolvectl status`"],
        "mac": ["Flush the cache: `sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder`",
                "Set DNS: `networksetup -setdnsservers Wi-Fi 1.1.1.1 8.8.8.8` (revert: `networksetup -setdnsservers Wi-Fi empty`)"],
    },
    "dns_hijack": {
        "all": ["Public domains resolving to private IPs usually means a captive portal, a filtering DNS, or a compromised router.",
                "If you're not on a hotel/office network: change the router admin password, update its firmware, and check its DNS settings."],
    },
    "captive": {
        "all": ["You're on a network with a login/terms page (hotel, airport, café).",
                "Open http://neverssl.com in the browser to trigger the login page and accept it.",
                "Turn off any custom DNS or VPN temporarily, since they can stop the portal from appearing."],
    },
    "http_fail": {
        "all": ["Web traffic doesn't get through even though basic connectivity may work.",
                "Check firewall/antivirus/parental-control software and any configured proxy (see the Proxy check).",
                "On a corporate network, port 80 may be blocked or force-proxied."],
    },
    "tls": {
        "all": ["Certificate errors on major sites are almost always one of three things: a wrong system clock, antivirus 'HTTPS scanning', or a network intercepting TLS.",
                "Fix the clock first (see the System clock check).",
                "Temporarily disable HTTPS/web scanning in your antivirus and retest.",
                "If you're on a public/corporate network, assume interception and avoid logging into anything sensitive."],
    },
    "clock": {
        "all": ["A wrong clock breaks HTTPS, 2FA codes, Kerberos and VPN logins."],
        "win": ["Resync (admin): `w32tm /resync`  (if it fails: `net start w32time` first)",
                "Settings > Time & language > Date & time > Set time automatically: On"],
        "linux": ["Enable NTP: `sudo timedatectl set-ntp true` and check with `timedatectl`"],
        "mac": ["Resync: `sudo sntp -sS time.apple.com`",
                "System Settings > General > Date & Time > Set time automatically"],
    },
    "wifi_quality": {
        "all": ["Latency/loss already appears between you and your router, so the issue is local.",
                "Use a cable or move closer; prefer 5 GHz over 2.4 GHz.",
                "Change the Wi-Fi channel in the router (neighbours on the same channel cause jitter).",
                "Check whether someone is saturating the line (downloads, backups, streaming), since uploads especially cause bufferbloat.",
                "Reboot the router; enable SQM/QoS if the router supports it."],
    },
    "isp_quality": {
        "all": ["Your local link is clean, so the latency or loss starts past the router (modem, line or ISP).",
                "Run a traceroute (Tools tab) to 1.1.1.1 to see which hop introduces the delay.",
                "Test at different times of day; consistent evening degradation points to ISP congestion.",
                "Check modem line stats (SNR/attenuation on DSL) and contact the ISP with the traceroute results."],
    },
    "mtu": {
        "all": ["The path MTU is below 1500 (typical for PPPoE/DSL = 1492, or VPNs).",
                "This is normally harmless. If some sites hang or load half-way while others work, lower the MTU to the value found."],
        "win": ["Set MTU (admin): `netsh interface ipv4 set subinterface \"{if}\" mtu={mtu} store=persistent`"],
        "linux": ["Set MTU: `sudo ip link set dev {if} mtu {mtu}` (persistent: `nmcli connection modify <name> 802-3-ethernet.mtu {mtu}`)"],
        "mac": ["Set MTU: `sudo networksetup -setMTU {if} {mtu}`"],
    },
    "ports": {
        "all": ["Blocked outbound ports come from a local firewall, the router, or the ISP/network policy.",
                "Port 25 being blocked is normal on residential ISPs (anti-spam); mail clients should use 587/465.",
                "Check local firewall rules and any security software; on work/school networks, restrictions are intentional."],
        "win": ["Inspect firewall: `wf.msc`  or  `netsh advfirewall show allprofiles`"],
        "linux": ["Inspect firewall: `sudo nft list ruleset`  /  `sudo iptables -S`  /  `sudo ufw status`"],
        "mac": ["Inspect: System Settings > Network > Firewall; check third-party tools (Little Snitch, LuLu)."],
    },
    "ipv6_broken": {
        "all": ["You have an IPv6 address but IPv6 traffic doesn't get out. Apps try IPv6 first, which can cause slow page loads and timeouts.",
                "Reboot the router; if it persists, disable IPv6 on the router or on this adapter until the ISP fixes it."],
        "win": ["Disable on adapter (admin, PowerShell): `Disable-NetAdapterBinding -Name \"{if}\" -ComponentID ms_tcpip6`"],
        "linux": ["Disable for a connection: `nmcli connection modify <name> ipv6.method disabled && nmcli connection up <name>`"],
        "mac": ["Disable: `networksetup -setv6off Wi-Fi`"],
    },
    "proxy": {
        "all": ["A proxy is configured. If you didn't set it, malware or old VPN/corporate software may have."],
        "win": ["Settings > Network & internet > Proxy: turn off anything you don't recognise.",
                "Reset WinHTTP proxy (admin): `netsh winhttp reset proxy`"],
        "linux": ["Check/clear environment variables: `env | grep -i proxy`, and remove them from ~/.bashrc, ~/.profile or /etc/environment.",
                  "GNOME: Settings > Network > Network Proxy"],
        "mac": ["System Settings > Network > (adapter) > Details > Proxies"],
    },
    "wifi_signal": {
        "all": ["Weak signal means retransmissions, latency spikes and low throughput.",
                "Move closer, remove obstacles (concrete walls, metal, aquariums), or raise the router off the floor.",
                "Consider a mesh node/access point, or a cable for stationary devices."],
    },
    "vpn": {
        "all": ["Results reflect the VPN path, not your raw connection. Disconnect the VPN and rerun to test the underlying network."],
    },
}


def fixes(key, **extra):
    default_if = {"win": "Wi-Fi", "mac": "en0", "linux": "<interface>"}[OSKEY]
    sub = {"if": CTX.get("iface") or default_if}
    sub.update({k: str(v) for k, v in extra.items()})
    entry = FIXES.get(key, {})
    out = []
    for s in entry.get("all", []) + entry.get(OSKEY, []):
        for k, v in sub.items():
            s = s.replace("{%s}" % k, v)
        out.append(s)
    return out


# --------------------------------------------------------------------------- checks

CHECKS = []


def check(cid, name, desc, group="network"):
    def deco(fn):
        CHECKS.append({"id": cid, "name": name, "desc": desc, "fn": fn, "group": group})
        return fn
    return deco


def R(status, summary, details="", fx=None, data=None):
    return {"status": status, "summary": summary, "details": details or "", "fixes": fx or [], "data": data or {}}


def ctx_base():
    if "ip" not in CTX:
        CTX["ip"] = primary_ip()
        gw, iface = default_gateway()
        CTX["gateway"], CTX["iface"] = gw, iface


@check("interfaces", "Network adapter & IP address", "Is there an active adapter with a usable IP address?")
def chk_interfaces():
    CTX.clear()
    ip = primary_ip()
    gw, iface = default_gateway()
    if IS_WIN:
        iface = win_iface_alias() or iface
    CTX.update(ip=ip, gateway=gw, iface=iface)
    if IS_WIN:
        raw = run(["ipconfig", "/all"])[1]
    elif IS_LINUX:
        rc, raw = run(["ip", "-br", "addr"])
        if rc != 0:
            raw = run(["ifconfig", "-a"])[1]
    else:
        raw = run(["ifconfig"])[1]
    data = {"hostname": socket.gethostname(), "local_ip": ip, "gateway": gw, "interface": iface}
    if not ip:
        return R("fail", "No usable IP address and no route to any network.", raw, fixes("adapter"), data)
    if ip.startswith("169.254."):
        return R("fail", "Self-assigned address %s: DHCP failed (the router never handed out an IP)." % ip, raw, fixes("apipa"), data)
    msg = "%s on %s (%s)" % (ip, iface or "the default interface", ip_kind(ip))
    if iface and re.match(r"(tun|tap|wg|utun|ppp\d|ipsec|nordlynx|proton|mullvad|tailscale)", iface, re.I):
        return R("info", msg + ". Traffic is going through a VPN/tunnel interface.", raw, fixes("vpn"), data)
    return R("pass", msg, raw, data=data)


@check("gateway", "Router (default gateway)", "Can this device reach the router?")
def chk_gateway():
    ctx_base()
    gw = CTX.get("gateway")
    if not gw:
        CTX["gateway_ok"] = False
        return R("fail", "No default gateway: the device has no route out of the local network.", "", fixes("no_gateway"))
    p = ping(gw, 4)
    CTX["gateway_ok"] = p["received"] > 0
    d = dict(gateway=gw, **pstats(p))
    if p["received"] == 0:
        # Router may ignore ping: a TCP answer (even a refusal) proves it's alive.
        probes = par(*[(lambda port=port: (port, tcp_connect(gw, port, 2)[0])) for port in (80, 443, 53, 22)])
        alive = [pt for pt, st in probes if st in ("open", "closed")]
        raw = p["raw"] + "\n\nTCP probes: " + ", ".join("%d=%s" % x for x in probes)
        if alive:
            CTX["gateway_ok"] = True
            why = "ping isn't available here" if p["missing"] else "it ignores ping"
            return R("pass", "Router %s reachable over TCP (%s)." % (gw, why), raw, data=d)
        return R("fail", "Router %s is not answering." % gw, raw, fixes("gateway"), d)
    if p["loss"] > 0:
        return R("warn", "Router %s reachable, but %.0f%% packet loss on the local link." % (gw, p["loss"]), p["raw"], fixes("local_loss"), d)
    return R("pass", "Router %s reachable (%s avg)." % (gw, fmt_ms(p["avg"])), p["raw"], data=d)


@check("internet", "Internet connectivity (by IP)", "Can packets reach the internet without needing DNS?")
def chk_internet():
    ctx_base()
    p1, p2, t1, t2 = par(lambda: ping("1.1.1.1", 3), lambda: ping("8.8.8.8", 3),
                         lambda: tcp_connect("1.1.1.1", 443), lambda: tcp_connect("8.8.8.8", 443))
    raw = p1["raw"] + "\n\n" + p2["raw"] + "\n\nTCP 1.1.1.1:443 -> %s\nTCP 8.8.8.8:443 -> %s" % (t1[0], t2[0])
    icmp = p1["received"] > 0 or p2["received"] > 0
    tcp = t1[0] == "open" or t2[0] == "open"
    CTX["internet"] = icmp or tcp
    CTX["icmp_ok"] = icmp
    best = p1 if p1["received"] else p2
    if icmp:
        return R("pass", "Internet reachable (1.1.1.1 / 8.8.8.8, %s avg)." % fmt_ms(best["avg"]), raw, data=pstats(best))
    if tcp and p1["missing"]:
        return R("pass", "Internet reachable over TCP (ping command not available).", raw)
    if tcp:
        return R("warn", "Ping is blocked, but TCP to the internet works. A firewall is dropping ICMP; usually not a real problem.", raw)
    if CTX.get("gateway_ok") is False:
        return R("fail", "No internet. The router itself is unreachable, so fix that first.", raw, fixes("gateway"))
    return R("fail", "Router is reachable, but nothing gets past it: WAN/ISP side problem.", raw, fixes("no_internet"))


@check("dns", "DNS resolution", "Can domain names be turned into IP addresses?")
def chk_dns():
    ctx_base()
    servers = dns_servers()
    names = ["google.com", "cloudflare.com", "wikipedia.org"]
    res = par(*[(lambda n=n: resolve(n)) for n in names])

    def direct():
        try:
            return dns_query("1.1.1.1", "example.com")
        except Exception as e:
            return {"error": str(e)}

    d = direct()
    lines = ["Configured DNS servers: %s" % (", ".join(servers) or "unknown"), ""]
    ok = 0
    times = []
    private_hits = []
    for n, (ips, err, ms) in zip(names, res):
        if ips:
            ok += 1
            times.append(ms)
            lines.append("%-15s -> %s  (%s)" % (n, ", ".join(ips[:4]), fmt_ms(ms)))
            if all(ip_kind(i) in ("private", "loopback") for i in ips):
                private_hits.append(n)
        else:
            lines.append("%-15s -> FAILED: %s" % (n, err))
    direct_ok = "ips" in d and bool(d["ips"])
    lines.append("")
    lines.append("Direct query to 1.1.1.1 (bypassing your resolver): " +
                 ("OK, %s" % fmt_ms(d["ms"]) if direct_ok else "FAILED (%s)" % d.get("error", "rcode %s" % d.get("rcode"))))
    raw = "\n".join(lines)
    CTX["dns_ok"] = ok > 0
    data = {"servers": servers, "avg_ms": round(sum(times) / len(times), 1) if times else None}
    if ok == len(names):
        if private_hits:
            return R("warn", "DNS answers, but public domains resolve to private IPs (%s)." % ", ".join(private_hits), raw, fixes("dns_hijack"), data)
        avg = sum(times) / len(times)
        note = "" if direct_ok else " (external DNS is blocked; this network forces its own resolver, which is fine)"
        if avg > 300:
            return R("warn", "DNS works but is slow (%s avg)%s." % (fmt_ms(avg), note), raw, fixes("dns"), data)
        return R("pass", "DNS works (%s avg via %s)%s." % (fmt_ms(avg), ", ".join(servers[:2]) or "system resolver", note), raw, data=data)
    if ok > 0:
        return R("warn", "DNS is intermittent: %d of %d lookups failed." % (len(names) - ok, len(names)), raw, fixes("dns"), data)
    if direct_ok:
        return R("fail", "Your configured DNS server isn't answering, but public DNS (1.1.1.1) works. Switch DNS servers.", raw, fixes("dns"), data)
    if not CTX.get("internet"):
        return R("fail", "DNS fails because there's no internet connection at all (see above).", raw, data=data)
    return R("fail", "Internet works by IP, but every DNS lookup fails, including direct queries. DNS is blocked or broken.", raw, fixes("dns") + fixes("ports"), data)


@check("http", "Web access & captive portal", "Plain HTTP works and nothing intercepts it (hotel/airport login pages).")
def chk_http():
    if CTX.get("dns_ok") is False:
        return R("skip", "Skipped: DNS isn't working, so web requests can't succeed.")
    url = "http://connectivitycheck.gstatic.com/generate_204"
    try:
        r = http_get(url, follow=False)
    except Exception as e:
        return R("fail", "HTTP request failed: %s" % err_reason(e), "GET %s\n%s" % (url, e), fixes("http_fail"))
    raw = "GET %s\nHTTP %s in %s\n\n%s" % (url, r["status"], fmt_ms(r["ms"]), str(r["headers"]))
    if r["status"] == 204:
        return R("pass", "HTTP works and isn't being intercepted (%s)." % fmt_ms(r["ms"]), raw)
    loc = r["headers"].get("Location") if r["headers"] else None
    return R("warn", "Captive portal or HTTP interception detected (got HTTP %s%s instead of 204)." %
             (r["status"], (" -> " + loc) if loc else ""), raw, fixes("captive"), {"portal": loc})


@check("https", "HTTPS / TLS", "Secure connections succeed and certificates validate.")
def chk_https():
    if CTX.get("dns_ok") is False:
        return R("skip", "Skipped: DNS isn't working.")
    url = "https://www.cloudflare.com/cdn-cgi/trace"
    try:
        r = http_get(url)
    except urllib.error.URLError as e:
        rs = e.reason
        if isinstance(rs, ssl.SSLCertVerificationError):
            return R("fail", "Certificate validation failed: %s" % getattr(rs, "verify_message", rs), str(e), fixes("tls"))
        return R("fail", "HTTPS connection failed: %s" % err_reason(e), str(e), fixes("http_fail"))
    except ssl.SSLError as e:
        return R("fail", "TLS handshake failed: %s" % e, str(e), fixes("tls"))
    except Exception as e:
        return R("fail", "HTTPS request failed: %s" % e, str(e), fixes("http_fail"))
    kv = dict(l.split("=", 1) for l in decode(r["body"]).splitlines() if "=" in l)
    CTX["public_ip"] = kv.get("ip")
    data = {"public_ip": kv.get("ip"), "country": kv.get("loc"), "tls": kv.get("tls"), "colo": kv.get("colo")}
    raw = "GET %s -> HTTP %s in %s\n\n%s" % (url, r["status"], fmt_ms(r["ms"]), decode(r["body"]))
    note = ""
    if CTX.get("ip") and kv.get("ip") and CTX["ip"] == kv["ip"]:
        note = " Your device has a public IP directly (no NAT), so make sure its firewall is on."
    return R("pass", "TLS OK (%s). Public IP %s, %s.%s" % (kv.get("tls", "?"), kv.get("ip", "?"), kv.get("loc", "?"), note), raw, data=data)


@check("clock", "System clock", "A skewed clock breaks HTTPS, 2FA, logins and VPNs.")
def chk_clock():
    if CTX.get("dns_ok") is False:
        return R("skip", "Skipped: DNS isn't working.")
    try:
        t0 = time.time()
        r = http_get("http://www.google.com/generate_204", follow=False)
        rtt = time.time() - t0
        date = r["headers"].get("Date")
        server_t = parsedate_to_datetime(date).timestamp() + rtt / 2
    except Exception as e:
        return R("skip", "Couldn't get a reference time: %s" % err_reason(e))
    skew = time.time() - server_t
    raw = "Server Date header: %s\nLocal time:         %s\nSkew: %+.1f s" % (date, time.strftime("%a, %d %b %Y %H:%M:%S", time.gmtime()), skew)
    data = {"skew_s": round(skew, 1)}
    if abs(skew) <= 60:
        return R("pass", "Clock is accurate (off by %.1f s)." % abs(skew), raw, data=data)
    word = "ahead" if skew > 0 else "behind"
    st = "warn" if abs(skew) <= 300 else "fail"
    return R(st, "Clock is %s %s." % (_dur(abs(skew)), word), raw, fixes("clock"), data)


def _dur(s):
    return "%.0f s" % s if s < 120 else "%.0f min" % (s / 60) if s < 7200 else "%.1f h" % (s / 3600)


@check("latency", "Latency, jitter & packet loss", "Connection quality to the router and to the internet.")
def chk_latency():
    ctx_base()
    gw = CTX.get("gateway")
    inet, lan = par(lambda: ping("1.1.1.1", 10), (lambda: ping(gw, 10)) if gw else (lambda: None))
    raw = inet["raw"] + ("\n\n" + lan["raw"] if lan else "")
    if inet["received"] == 0:
        if inet["missing"]:
            return R("skip", "The ping command isn't available on this system.", raw)
        if CTX.get("internet"):
            return R("skip", "Ping is blocked on this network, so quality can't be measured this way.", raw)
        return R("skip", "No internet replies; see the connectivity checks above.", raw)
    data = {"internet": pstats(inet), "router": pstats(lan) if lan else None}
    problems = []
    if inet["loss"] > 0: problems.append("%.0f%% loss" % inet["loss"])
    if inet["avg"] and inet["avg"] > 100: problems.append("high latency")
    if inet["jitter"] and inet["jitter"] > 30: problems.append("high jitter")
    summ = "Internet %s avg, %s jitter, %.0f%% loss" % (fmt_ms(inet["avg"]), fmt_ms(inet["jitter"]), inet["loss"])
    if lan and lan["received"]:
        summ += "  |  Router %s avg, %s jitter, %.0f%% loss" % (fmt_ms(lan["avg"]), fmt_ms(lan["jitter"]), lan["loss"])
    if not problems:
        return R("pass", summ + ".", raw, data=data)
    lan_bad = bool(lan and (lan["loss"] > 0 or (lan["avg"] or 0) > 20 or (lan["jitter"] or 0) > 15))
    st = "fail" if inet["loss"] >= 10 or (inet["avg"] or 0) > 250 else "warn"
    where = " Problem starts on your local network." if lan_bad else " Local link is clean; problem is upstream (ISP/route)."
    return R(st, summ + "." + where, raw, fixes("wifi_quality" if lan_bad else "isp_quality"), data)


@check("mtu", "Path MTU", "Largest packet that passes without fragmentation (PPPoE/VPN issues).")
def chk_mtu():
    if not CTX.get("icmp_ok", True):
        return R("skip", "Skipped: ping doesn't reach the internet.")
    df_ok = lambda size: ping("1.1.1.1", 1, 2, size=size, df=True)["received"] > 0
    log = []
    if not df_ok(1200):
        return R("skip", "Don't-fragment pings aren't supported or are blocked here; MTU can't be probed.")
    if df_ok(1472):
        return R("pass", "Full 1500-byte MTU passes cleanly.", "1472-byte payload + 28 header = 1500: OK", data={"mtu": 1500})
    lo, hi = 1200, 1472
    while hi - lo > 1:
        mid = (lo + hi) // 2
        ok = df_ok(mid)
        log.append("payload %d -> %s" % (mid, "ok" if ok else "too big"))
        if ok: lo = mid
        else: hi = mid
    mtu = lo + 28
    return R("info", "Path MTU is %d bytes (below 1500)." % mtu, "\n".join(log), fixes("mtu", mtu=mtu), {"mtu": mtu})


PORT_TESTS = [(80, "HTTP", "1.1.1.1"), (443, "HTTPS", "1.1.1.1"), (53, "DNS over TCP", "8.8.8.8"),
              (853, "DNS over TLS", "1.1.1.1"), (22, "SSH", "github.com"), (587, "SMTP submission", "smtp.gmail.com"),
              (993, "IMAPS", "imap.gmail.com"), (25, "SMTP (server-to-server)", "gmail-smtp-in.l.google.com")]


@check("ports", "Outbound ports", "Are common outbound ports (web, mail, SSH, DNS) open?")
def chk_ports():
    if not CTX.get("internet", True):
        return R("skip", "Skipped: no internet connectivity.")
    res = par(*[(lambda p=p, h=h: tcp_connect(h, p, 4)) for p, _, h in PORT_TESTS])
    lines, blocked = [], []
    for (port, name, host), (state, ms) in zip(PORT_TESTS, res):
        lines.append("%5d %-24s %-28s %s%s" % (port, name, host, state, (" (%s)" % fmt_ms(ms)) if ms else ""))
        if state != "open":
            blocked.append((port, name))
    raw = "\n".join(lines)
    if not blocked:
        return R("pass", "All tested outbound ports are open.", raw)
    critical = [b for b in blocked if b[0] in (80, 443)]
    names = ", ".join("%d/%s" % b for b in blocked)
    if critical:
        return R("fail", "Web ports blocked: %s." % names, raw, fixes("ports"))
    if blocked == [(25, "SMTP (server-to-server)")]:
        return R("pass", "All open except 25 (normal for home ISPs; doesn't affect mail apps).", raw)
    return R("warn", "Some outbound ports are blocked: %s." % names, raw, fixes("ports"))


@check("ipv6", "IPv6", "Does IPv6 work, and is it broken in a way that slows things down?")
def chk_ipv6():
    v6 = None
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            s.connect(("2606:4700:4700::1111", 53))
            v6 = s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        pass
    if not v6 or v6.startswith("fe80"):
        return R("info", "No IPv6 connectivity. That's common and fine; everything uses IPv4.")
    state, ms = tcp_connect("2606:4700:4700::1111", 443, 4, socket.AF_INET6)
    raw = "IPv6 source address: %s\nTCP [2606:4700:4700::1111]:443 -> %s" % (v6, state)
    if state == "open":
        return R("pass", "IPv6 works (%s, %s)." % (v6, fmt_ms(ms)), raw, data={"ipv6": v6})
    return R("warn", "You have an IPv6 address (%s) but IPv6 traffic doesn't get out." % v6, raw, fixes("ipv6_broken"), {"ipv6": v6})


@check("proxy", "Proxy configuration", "Is traffic being sent through a proxy?")
def chk_proxy():
    proxies = {k: v for k, v in urllib.request.getproxies().items() if k in ("http", "https", "ftp", "all", "socks")}
    raw = "\n".join("%s = %s" % kv for kv in proxies.items()) or "No proxy configured for this user."
    if IS_WIN:
        raw += "\n\nWinHTTP:\n" + run(["netsh", "winhttp", "show", "proxy"])[1]
    if not proxies:
        return R("pass", "No proxy configured.", raw)
    return R("info", "Proxy in use: %s" % ", ".join(sorted(set(proxies.values()))), raw, fixes("proxy"), {"proxies": proxies})


@check("wifi", "Wi-Fi signal", "Signal strength of the current wireless connection.")
def chk_wifi():
    ssid = signal = None
    raw = ""
    if IS_WIN:
        rc, raw = run(["netsh", "wlan", "show", "interfaces"])
        m = re.search(r"^\s*SSID\s*:\s*(.+)$", raw, re.M)
        s = re.search(r"(\d{1,3})\s*%", raw)
        if m and s:
            ssid, signal = m.group(1).strip(), int(s.group(1))
    elif IS_LINUX and shutil.which("nmcli"):
        rc, raw = run(["nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL,FREQ", "dev", "wifi"])
        for line in raw.splitlines():
            if line.startswith("yes:") or line.startswith("da:"):
                parts = re.split(r"(?<!\\):", line)
                if len(parts) >= 3 and parts[2].isdigit():
                    ssid, signal = parts[1].replace("\\:", ":"), int(parts[2])
                break
    elif IS_MAC:
        airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
        if os.path.exists(airport):
            rc, raw = run([airport, "-I"])
            r = re.search(r"agrCtlRSSI:\s*(-?\d+)", raw)
            n = re.search(r"\bSSID:\s*(.+)", raw)
            if r:
                rssi = int(r.group(1))
                signal = max(0, min(100, 2 * (rssi + 100)))
                ssid = n.group(1).strip() if n else "?"
        else:
            return R("skip", "Wi-Fi signal readout isn't available on this macOS version (Option-click the Wi-Fi icon to see RSSI).")
    if signal is None:
        return R("info", "Not connected over Wi-Fi (or no wireless info available).", raw)
    data = {"ssid": ssid, "signal": signal}
    if signal >= 60:
        return R("pass", "Connected to \"%s\" with good signal (%d%%)." % (ssid, signal), raw, data=data)
    if signal >= 35:
        return R("warn", "Connected to \"%s\" with fair signal (%d%%)." % (ssid, signal), raw, fixes("wifi_signal"), data)
    return R("fail", "Connected to \"%s\" with weak signal (%d%%)." % (ssid, signal), raw, fixes("wifi_signal"), data)


# ---------------------------------------------------------------- network: router, DNS privacy, VPN, reputation

FIXES.update({
    "router": {"all": ["Log into the router (usually http://%s) and change the admin password from the default to a long unique one.",
                       "Update the router firmware (System / Administration / Firmware update).",
                       "Turn off UPnP unless you need it (some games and consoles do); otherwise any program on your network can open ports to the internet.",
                       "Disable Telnet, FTP and SMB/USB sharing if you don't use them; disable WPS and remote (WAN) management.",
                       "Use WPA2-AES or WPA3 for Wi-Fi, never WEP/WPA-TKIP."]},
    "dns_privacy": {"all": ["Use a resolver that doesn't hijack lookups, e.g. 1.1.1.1 (Cloudflare) or 9.9.9.9 (Quad9). There's a one-click fix for this."],
                    "win": ["Turn on DNS over HTTPS (Windows 11): Settings > Network & internet > (adapter) > DNS server assignment > Edit > Manual, set 1.1.1.1 and DNS over HTTPS: On.",
                            "Browsers: Chrome/Edge > Settings > Privacy > Use secure DNS; Firefox > Settings > Privacy > DNS over HTTPS."],
                    "linux": ["systemd-resolved: set `DNS=1.1.1.1#cloudflare-dns.com` and `DNSOverTLS=yes` in /etc/systemd/resolved.conf, then `sudo systemctl restart systemd-resolved`"],
                    "mac": ["Install a DoH profile (e.g. from 1.1.1.1 / NextDNS) or use the browser's secure DNS setting."]},
    "vpn_leaks": {"all": ["In the VPN app, turn on DNS leak protection / 'use VPN DNS only' and the kill switch.",
                          "If the VPN doesn't support IPv6, disable IPv6 on this adapter (or enable the app's IPv6 leak protection).",
                          "Confirm on https://ipleak.net or https://dnsleaktest.com (extended test) with the VPN connected."]},
    "ip_reputation": {"all": ["Being on a botnet/exploit list means a device on your network (or the previous holder of this IP) sent malicious traffic.",
                              "Scan every PC (Defender full scan / Malwarebytes), update or reset IoT devices (cameras, smart plugs, TV boxes) and change their default passwords.",
                              "Restarting the router often gets you a new public IP if your ISP uses dynamic addresses.",
                              "Check and request removal: https://check.spamhaus.org. If your ISP shares IPs (CGNAT), contact the ISP."]},
})


def ssdp_discover(timeout=2.5):
    msg = b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n'
    found = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        ip = primary_ip()
        if ip:
            try:
                s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
            except OSError:
                pass
        s.bind(("", 0))
        s.settimeout(0.3)
        for _ in range(2):
            s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            hdr = {}
            for line in decode(data).split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    hdr[k.strip().upper()] = v.strip()
            found.setdefault(addr[0], []).append(hdr)
    except OSError:
        pass
    finally:
        s.close()
    return found


def upnp_desc(url):
    try:
        t = decode(http_get(url, timeout=3, proxy=False)["body"])
        g = lambda tag: (re.search(r"<%s>([^<]+)</%s>" % (tag, tag), t) or [None, None])[1]
        return {k: g(k) for k in ("friendlyName", "manufacturer", "modelName", "modelNumber")}
    except Exception:
        return {}


def router_http(gw):
    out = {}
    host = "[%s]" % gw if ":" in gw else gw
    for scheme in ("http", "https"):
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
            req = urllib.request.Request("%s://%s/" % (scheme, host), headers={"User-Agent": "Mozilla/5.0 NetDoctor"})
            with opener.open(req, timeout=4) as r:
                body = decode(r.read(30000))
                t = re.search(r"<title[^>]*>([^<]{1,120})</title>", body, re.I)
                out[scheme] = {"status": r.status, "server": r.headers.get("Server"), "url": r.geturl(), "title": t.group(1).strip() if t else None}
        except urllib.error.HTTPError as e:
            out[scheme] = {"status": e.code, "server": e.headers.get("Server") if e.headers else None,
                           "auth": e.headers.get("WWW-Authenticate") if e.headers else None}
        except Exception as e:
            out[scheme] = {"error": err_reason(e)}
    return out


ROUTER_PORTS = [(21, "FTP"), (22, "SSH"), (23, "Telnet"), (53, "DNS"), (80, "HTTP admin"), (443, "HTTPS admin"), (445, "SMB file sharing"),
                (7547, "TR-069"), (8080, "HTTP alt"), (8291, "MikroTik Winbox"), (8443, "HTTPS alt")]


@check("router", "Router security", "Risky services on the router (Telnet/FTP/SMB), UPnP, admin page and model.", group="netsec")
def chk_router():
    ctx_base()
    gw = CTX.get("gateway")
    if not gw:
        return R("skip", "No router found.")
    ports, ssdp, web = par(lambda: par(*[(lambda p=p: (p, tcp_connect(gw, p, 1.2)[0])) for p, _ in ROUTER_PORTS]),
                           lambda: ssdp_discover(2.5), lambda: router_http(gw))
    openp = {p for p, st in ports if st == "open"}
    gw_ssdp = ssdp.get(gw, [])
    igd = any(re.search(r"InternetGatewayDevice|WANIPConnection|WANPPPConnection", h.get("ST", "") + " " + h.get("USN", ""), re.I) for h in gw_ssdp)
    loc = next((h.get("LOCATION") for h in gw_ssdp if h.get("LOCATION")), None)
    desc = upnp_desc(loc) if loc else {}
    model = " ".join(x for x in (desc.get("manufacturer"), desc.get("modelName"), desc.get("modelNumber")) if x) or desc.get("friendlyName")
    title = (web.get("https") or {}).get("title") or (web.get("http") or {}).get("title")
    bad, meh, good = [], [], []
    if 23 in openp:
        bad.append("Telnet is open (unencrypted remote login, a classic botnet entry point)")
    if 21 in openp:
        meh.append("FTP is open on the router")
    if 445 in openp:
        meh.append("router shares files over SMB")
    if 8291 in openp:
        meh.append("MikroTik Winbox is reachable")
    if gw_ssdp:
        meh.append("UPnP is on, so any program on the network can open ports to the internet" if igd else "router answers UPnP discovery")
    else:
        good.append("UPnP off")
    http_ok = "status" in (web.get("http") or {})
    https_ok = "status" in (web.get("https") or {})
    if http_ok and not https_ok:
        meh.append("admin page is only served over plain HTTP")
    lines = ["Router: %s%s" % (gw, " (%s)" % model if model else ""), "Admin page title: %s" % (title or "?"), ""]
    lines += ["%5d %-18s %s" % (p, n, dict(ports)[p]) for p, n in ROUTER_PORTS]
    lines += ["", "Web: " + json.dumps(web)]
    lines += ["", "UPnP/SSDP devices on the network: %d" % len(ssdp)] + [
        "  %-15s %s" % (ip, (hs[0].get("SERVER") or hs[0].get("ST") or "")[:100]) for ip, hs in sorted(ssdp.items())]
    data = {"model": model or title}
    who = model or title or gw
    fx = [f.replace("%s", gw) for f in fixes("router")]
    if bad:
        return R("fail", "%s: %s." % (who, "; ".join(bad + meh)), "\n".join(lines), fx, data)
    if meh:
        return R("warn", "%s: %s." % (who, "; ".join(meh)), "\n".join(lines), fx, data)
    return R("pass", "%s: no risky services found, UPnP off." % who, "\n".join(lines), data=data)


KNOWN_RESOLVERS = {"1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google", "9.9.9.9": "Quad9",
                   "149.112.112.112": "Quad9", "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS", "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard"}


def _whoami(server=None):
    """IP of the resolver that actually queries the internet for you (Akamai whoami)."""
    try:
        if server:
            return (dns_query(server, "whoami.akamai.net", timeout=3)["ips"] or [None])[0]
        ips, err, ms = resolve("whoami.akamai.net", 4)
        v4 = [i for i in ips or [] if ":" not in i]
        return v4[0] if v4 else None
    except Exception:
        return None


@check("dnsprivacy", "DNS privacy & hijacking", "NXDOMAIN hijacking, DNS interception, encrypted-DNS availability, who sees your lookups.", group="netsec")
def chk_dnsprivacy():
    if CTX.get("dns_ok") is False:
        return R("skip", "Skipped: DNS isn't working.")
    rnd = "nd-%s.com" % secrets.token_hex(10)

    def direct_nx():
        try:
            return dns_query("1.1.1.1", rnd, 3)["ips"]
        except Exception:
            return None

    def doh():
        try:
            st, j = jreq("https://cloudflare-dns.com/dns-query?name=example.com&type=A", headers={"Accept": "application/dns-json"}, timeout=5)
            return st == 200 and isinstance(j, dict) and bool(j.get("Answer"))
        except Exception:
            return False

    def dot():
        try:
            with socket.create_connection(("1.1.1.1", 853), timeout=4) as s:
                with ssl.create_default_context().wrap_socket(s, server_hostname="cloudflare-dns.com"):
                    return True
        except Exception:
            return False

    sys_nx, d_nx, doh_ok, dot_ok, eg_sys, eg_cf = par(lambda: resolve(rnd, 4)[0], direct_nx, doh, dot, _whoami, lambda: _whoami("1.1.1.1"))
    servers = dns_servers()
    eg_name = rdns(eg_sys) if eg_sys else None
    probs = []
    if sys_nx:
        probs.append("your DNS answers non-existent domains with %s (NXDOMAIN hijacking, usually ISP ad/search redirects)" % ", ".join(sys_nx[:2]))
    if d_nx:
        probs.append("queries to 1.1.1.1 return fake answers, so something on the network intercepts DNS")
    elif eg_cf and not in_cloudflare(eg_cf):
        probs.append("queries addressed to 1.1.1.1 are answered by %s instead, which means transparent DNS interception (ISP/router/firewall)" % eg_cf)
    enc = None
    if IS_LINUX and shutil.which("resolvectl"):
        st = run(["resolvectl", "status"])[1]
        enc = "+DNSOverTLS" in st
    lines = ["Configured DNS servers: %s" % (", ".join("%s%s" % (s, " (%s)" % KNOWN_RESOLVERS[s] if s in KNOWN_RESOLVERS else "") for s in servers) or "?"),
             "Your lookups reach the internet via: %s%s" % (eg_sys or "?", " (%s)" % eg_name if eg_name else ""),
             "Lookup of random non-existent domain %s: %s" % (rnd, ", ".join(sys_nx) if sys_nx else "NXDOMAIN (correct)"),
             "Same lookup sent directly to 1.1.1.1: %s" % (", ".join(d_nx) if d_nx else "NXDOMAIN (correct)" if d_nx is not None else "no answer (port 53 to 1.1.1.1 blocked?)"),
             "1.1.1.1 resolver egress: %s%s" % (eg_cf or "?", " (Cloudflare, genuine)" if eg_cf and in_cloudflare(eg_cf) else ""),
             "DNS over HTTPS (DoH) reachable: %s" % ("yes" if doh_ok else "no"),
             "DNS over TLS (DoT, port 853) reachable: %s" % ("yes" if dot_ok else "no")]
    if enc is not None:
        lines.append("systemd-resolved using DNS over TLS: %s" % ("yes" if enc else "no"))
    data = {"resolver_egress": eg_sys}
    if probs:
        msg = "; ".join(probs)
        return R("warn", msg[0].upper() + msg[1:] + ".", "\n".join(lines), fixes("dns_privacy"), data)
    encs = ", ".join(x for x, ok in (("DoH", doh_ok), ("DoT", dot_ok)) if ok) or "none"
    return R("pass", "No hijacking or interception. Lookups go out via %s%s. Encrypted DNS available: %s." % (
        eg_sys or "?", " (%s)" % eg_name if eg_name else "", encs), "\n".join(lines), fixes("dns_privacy") if not enc and (doh_ok or dot_ok) and IS_LINUX else None, data)


VPN_RE = re.compile(r"(^|[^a-z])(tun\d*|tap|wg\d*|ppp\d*|utun|ipsec|nordlynx|proton|mullvad|tailscale|zerotier|zt[0-9a-z]+|wireguard|openvpn|wintun|"
                    r"anyconnect|fortinet|forticlient|globalprotect|pangp|juniper|pulse secure|expressvpn|surfshark|cyberghost|windscribe|"
                    r"private internet access|vpn)", re.I)
MESH_RE = re.compile(r"tailscale|zerotier|^zt|hamachi|netbird", re.I)


def vpn_ifaces():
    if IS_WIN:
        j, _ = ps(r'''@(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { [pscustomobject]@{name="$($_.Name)"; desc="$($_.InterfaceDescription)"} }) | ConvertTo-Json -Compress''')
        return [(a["name"], a["desc"]) for a in aslist(j) if VPN_RE.search(a["name"] + " " + a["desc"])
                and not re.search(r"Hyper-V|VMware|VirtualBox|Loopback|Bluetooth", a["desc"], re.I)]
    if IS_LINUX:
        out = []
        for n in (os.listdir("/sys/class/net") if os.path.isdir("/sys/class/net") else []):
            if VPN_RE.search(n) and rd("/sys/class/net/%s/operstate" % n) in ("up", "unknown"):
                out.append((n, ""))
        return out
    out = []
    for blk in re.split(r"\n(?=\S)", run(["ifconfig"])[1]):
        m = re.match(r"(\w+):", blk)
        if m and re.match(r"(utun|ppp|ipsec|tun|tap|wg)", m.group(1)) and re.search(r"\binet \d", blk):
            out.append((m.group(1), ""))
    return out


def iface_for_ip(ip):
    try:
        if IS_LINUX:
            want = ipaddress.ip_address(ip).exploded.replace(":", "")
            for line in rd("/proc/net/if_inet6").splitlines():
                p = line.split()
                if p and p[0] == want:
                    return p[-1]
        elif IS_WIN:
            j, _ = ps("(Get-NetIPAddress -IPAddress %s).InterfaceAlias | ConvertTo-Json -Compress" % psq(ip))
            return j if isinstance(j, str) else (aslist(j) or [None])[0]
        else:
            for blk in re.split(r"\n(?=\S)", run(["ifconfig"])[1]):
                if re.search(r"inet6 %s(%%|\s)" % re.escape(ip), blk):
                    return blk.split(":")[0]
    except Exception:
        pass
    return None


def v6_source():
    """The IPv6 address this machine would use to reach the internet (None if no IPv6 route)."""
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            s.connect(("2606:4700:4700::1111", 53))
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        return None


def _same_net(a, b, bits=16):
    try:
        return ipaddress.ip_network("%s/%d" % (a, bits), strict=False) == ipaddress.ip_network("%s/%d" % (b, bits), strict=False)
    except ValueError:
        return False


@check("vpn", "VPN & leaks", "Is a VPN active, and do DNS or IPv6 traffic leak around it?", group="netsec")
def chk_vpn():
    ctx_base()
    vp = vpn_ifaces()
    if not vp:
        return R("info", "No VPN connected.")
    default_if = _win_alias() if IS_WIN else CTX.get("iface")
    names = ", ".join(n + (" (%s)" % d if d and d != n else "") for n, d in vp)
    full = any(n == default_if for n, _ in vp)
    kv = trace_info()
    pub, loc = kv.get("ip"), kv.get("loc")
    if not full:
        if all(MESH_RE.search(n + " " + d) for n, d in vp):
            return R("info", "Mesh VPN connected (%s). It only carries traffic to your own devices; internet traffic goes out directly." % names)
        return R("info", "VPN interface up (%s), but internet traffic doesn't go through it (split tunnel). Public IP %s (%s)." % (names, pub or "?", loc or "?"))
    eg = _whoami()
    eg_name = rdns(eg) if eg else None
    leaks, lines = [], ["VPN interfaces: %s" % names, "Default route via: %s" % default_if, "Public IP: %s (%s)" % (pub or "?", loc or "?"),
                        "DNS lookups exit via: %s%s" % (eg or "?", " (%s)" % eg_name if eg_name else "")]
    if eg and pub and not _same_net(eg, pub) and not in_cloudflare(eg) and not re.search(
            r"google|cloudflare|quad9|opendns|nextdns|adguard|mullvad|proton|nord|express|surfshark|privateinternetaccess|windscribe|cyberghost|ipvanish|vpn",
            eg_name or "", re.I):
        leaks.append("DNS lookups exit via %s%s, outside your VPN's network (possible DNS leak)" % (eg, " (%s)" % eg_name if eg_name else ""))
    v6 = v6_source()
    if v6 and not v6.startswith("fe80") and tcp_connect("2606:4700:4700::1111", 443, 3, socket.AF_INET6)[0] == "open":
        ifn = iface_for_ip(v6.split("%")[0])
        lines.append("IPv6 works via %s (%s)" % (ifn or "?", v6))
        if ifn and not any(ifn == n for n, _ in vp):
            leaks.append("IPv6 traffic goes out via %s, bypassing the VPN (IPv6 leak)" % ifn)
    else:
        lines.append("IPv6: not reachable (no IPv6 leak possible)")
    if leaks:
        return R("warn", "; ".join(leaks) + ".", "\n".join(lines), fixes("vpn_leaks"), {"public_ip": pub})
    return R("pass", "All traffic goes through the VPN (%s). Public IP %s (%s), no DNS or IPv6 leaks found." % (default_if, pub or "?", loc or "?"),
             "\n".join(lines), data={"public_ip": pub})


DNSBLS = [("zen.spamhaus.org", "Spamhaus ZEN"), ("bl.spamcop.net", "SpamCop"), ("dnsbl.dronebl.org", "DroneBL (botnets)"),
          ("psbl.surriel.com", "PSBL"), ("dnsbl-1.uceprotect.net", "UCEPROTECT L1")]


def dnsbl_lookup(ip, zone):
    ips, err, ms = resolve("%s.%s" % (".".join(reversed(ip.split("."))), zone), 4)
    return [i for i in (ips or []) if i.startswith("127.")]


def spamhaus_meaning(code):
    if code.startswith("127.255.255."):
        return "error", "Spamhaus refused the query (it blocks lookups via public DNS like 1.1.1.1/8.8.8.8), so the result is unknown"
    last = int(code.split(".")[-1])
    if last in (2, 3, 9):
        return "bad", "SBL: spam source / hijacked range"
    if 4 <= last <= 7:
        return "bad", "XBL: an infected or exploited device was seen on this IP (botnet activity)"
    if last in (10, 11):
        return "ok", "PBL: residential/dynamic IP range (normal for home internet)"
    return "bad", "listed (%s)" % code


def feodo_set():
    c = jload("feodo-cache.json")
    if c and time.time() - c.get("ts", 0) < 6 * 3600:
        return set(c["ips"])
    txt = fetch_text("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", 10)
    ips = [l.strip() for l in txt.splitlines() if l.strip() and not l.startswith("#")]
    jsave("feodo-cache.json", {"ts": time.time(), "ips": ips})
    return set(ips)


def abuseipdb_check(ip):
    key = cfg_get("abuseipdb")
    if not key:
        return None
    st, j = jreq("https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90}), headers={"Key": key})
    if st == 200 and isinstance(j, dict):
        return j.get("data") or {}
    return {"error": "HTTP %s: %s" % (st, (j.get("errors") or [{}])[0].get("detail") if isinstance(j, dict) else str(j)[:100])}


def _safe(fn):
    try:
        return fn()
    except Exception as e:
        return {"error": str(e)}


@check("ipreputation", "Public IP reputation", "Is your internet IP on spam/botnet blocklists?", group="netsec")
def chk_ipreputation():
    if CTX.get("internet") is False or CTX.get("dns_ok") is False:
        return R("skip", "Skipped: no internet or DNS.")
    ip = public_ip()
    if not ip:
        return R("skip", "Couldn't determine your public IP.")
    if ":" in ip:
        return R("info", "Your public IP is IPv6 (%s); blocklist checks here are IPv4-only." % ip)
    res = par(*[(lambda z=z: ("bl", z, dnsbl_lookup(ip, z[0]))) for z in DNSBLS],
              lambda: ("feodo", None, _safe(feodo_set)), lambda: ("abuseipdb", None, _safe(lambda: abuseipdb_check(ip))))
    bad, sev, notes, lines = [], "pass", [], ["Public IP: %s" % ip, ""]
    for kind, z, v in res:
        if kind == "bl":
            zone, label = z
            if not v:
                lines.append("%-22s not listed" % label)
                continue
            if zone == "zen.spamhaus.org":
                for code in v:
                    k, msg = spamhaus_meaning(code)
                    lines.append("%-22s %s (%s)" % (label, msg, code))
                    if k == "bad":
                        bad.append("Spamhaus " + msg.split(":")[0])
                        sev = "fail" if "XBL" in msg else "warn"
                    elif k == "ok":
                        notes.append("on the Spamhaus PBL, which is normal for home connections")
                    else:
                        notes.append("Spamhaus result unknown (it refuses public DNS resolvers)")
            else:
                lines.append("%-22s LISTED (%s)" % (label, ", ".join(v)))
                bad.append(label)
                if sev == "pass":
                    sev = "warn"
        elif kind == "feodo":
            if not isinstance(v, set):
                lines.append("%-22s unavailable (%s)" % ("Feodo Tracker", (v or {}).get("error", "no data")))
            elif ip in v:
                lines.append("%-22s LISTED as botnet C2 server" % "Feodo Tracker")
                bad.append("Feodo Tracker (botnet C2)")
                sev = "fail"
            else:
                lines.append("%-22s not listed" % "Feodo Tracker")
        elif kind == "abuseipdb":
            if v is None:
                lines.append("%-22s no API key (add one in the Intel tab for abuse reports)" % "AbuseIPDB")
            elif v.get("error"):
                lines.append("%-22s %s" % ("AbuseIPDB", v["error"]))
            else:
                sc = v.get("abuseConfidenceScore", 0)
                lines.append("%-22s confidence %s%%, %s reports, ISP %s, usage %s" % ("AbuseIPDB", sc, v.get("totalReports"), v.get("isp"), v.get("usageType")))
                if sc >= 25:
                    bad.append("AbuseIPDB %s%%" % sc)
                    sev = "fail" if sc >= 75 else ("warn" if sev == "pass" else sev)
    raw = "\n".join(lines)
    data = {"ip": ip}
    if bad:
        return R(sev, "Public IP %s is listed: %s." % (ip, ", ".join(bad)) + (" If your ISP shares IPs between customers, another customer may be the cause." if sev != "fail" else ""),
                 raw, fixes("ip_reputation"), data)
    return R("pass", "Public IP %s isn't on any spam or botnet blocklist%s." % (ip, (" (" + "; ".join(dict.fromkeys(notes)) + ")") if notes else ""), raw, data=data)


# =========================================================================== DEVICE: health + security

NEED_ADMIN = "Needs admin rights: restart NetDoctor as administrator (Windows) or with sudo (Linux/macOS) for this check."


def ps(script, timeout=45):
    """Run a PowerShell script (Windows). Returns (parsed JSON or None, raw text)."""
    pre = ("$ProgressPreference='SilentlyContinue';$ErrorActionPreference='SilentlyContinue';"
           "Remove-TypeData System.Array -ErrorAction SilentlyContinue;"
           "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;\n")
    enc = base64.b64encode((pre + script).encode("utf-16-le")).decode()
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
                           capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL, **popen_kw())
    except FileNotFoundError:
        return None, "powershell not found"
    except subprocess.TimeoutExpired:
        return None, "PowerShell query timed out"
    out = decode(p.stdout).strip().lstrip("\ufeff")
    try:
        return (_unwrap(json.loads(out)) if out else None), out
    except ValueError:
        return None, out + "\n" + decode(p.stderr)


def _unwrap(x):
    """Windows PowerShell 5.1 sometimes serializes arrays as {"value": [...], "Count": n}."""
    if isinstance(x, dict):
        if set(x) == {"value", "Count"}:
            return _unwrap(x["value"])
        return {k: _unwrap(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_unwrap(v) for v in x]
    return x


def aslist(x):
    x = _unwrap(x)
    items = [] if x is None else x if isinstance(x, list) else [x]
    return [i for i in items if i not in ({}, None, "")]  # PS 5.1 serializes "nothing" as {}


def rd(path, default=""):
    try:
        with open(path, errors="replace") as f:
            return f.read().strip()
    except OSError:
        return default


def hb(n):
    if n is None:
        return "?"
    n = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or u == "TB":
            return ("%.0f %s" if u in ("B", "KB", "MB") else "%.1f %s") % (n, u)
        n /= 1024


def hdur(s):
    if s is None:
        return "?"
    s = int(s)
    d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
    return "%d d %d h" % (d, h) if d else "%d h %d min" % (h, m) if h else "%d min" % m


def ps_aggregate(cmd):
    """[(name, bytes, count)] from `ps` rss output, grouped by process name."""
    rc, out = run(cmd)
    agg = {}
    for line in out.splitlines():
        p = line.strip().split(None, 1)
        if len(p) == 2 and p[0].isdigit():
            name = os.path.basename(p[1].strip())
            b, n = agg.get(name, (0, 0))
            agg[name] = (b + int(p[0]) * 1024, n + 1)
    return sorted(((k, v[0], v[1]) for k, v in agg.items()), key=lambda x: -x[1])[:8]


FIXES.update({
    "reboot": {"all": ["Restart the computer: updates are installed but won't take effect (and some won't finish) until you do."]},
    "uptime": {"all": ["Restart occasionally. Long uptimes pile up memory leaks, stuck drivers and half-applied updates.",
                       "Note: on Windows, 'Shut down' with Fast Startup doesn't reset uptime, only 'Restart' does."]},
    "memory": {"all": ["Close the heavy apps listed in the raw output (browsers with many tabs are the usual suspect)."],
               "win": ["Find what's using it: Task Manager (`taskmgr`) > Processes, sort by Memory; or Resource Monitor: `resmon`",
                       "If usage is always high with little open, test RAM: `mdsched.exe` and consider an upgrade."],
               "linux": ["Inspect: `top -o %MEM` or `htop`; check for a runaway process or leak.",
                         "If swap is constantly used, consider more RAM or zram (`sudo apt install zram-tools`)."],
               "mac": ["Activity Monitor > Memory tab: check Memory Pressure (yellow/red = genuinely short on RAM)."]},
    "cpu": {"all": ["Check the top processes in the raw output. Something stuck at high CPU is often a hung app, an indexer, an update or malware."],
            "win": ["Task Manager > Processes, sort by CPU; for svchost, use the Services tab to see which service.",
                    "Antimalware Service Executable spiking = Defender scan; let it finish or schedule it."],
            "linux": ["Inspect: `top` / `htop`; kill a runaway: `kill <pid>`"],
            "mac": ["Activity Monitor > CPU tab; `kernel_task` high usually means the Mac is throttling due to heat."]},
    "disk_space": {"all": ["Low free space slows everything down and breaks updates. Keep at least 10–15% free on the system drive."],
                   "win": ["Run Disk Cleanup with system files: `cleanmgr /sageset:1` then `cleanmgr /sagerun:1`",
                           "Settings > System > Storage > Temporary files / turn on Storage Sense.",
                           "Clean up old update components (admin): `Dism /Online /Cleanup-Image /StartComponentCleanup`",
                           "Find large folders with WinDirStat or WizTree."],
                   "linux": ["Clean package caches: `sudo apt autoremove --purge && sudo apt clean` (or `sudo dnf clean all`)",
                             "Shrink logs: `sudo journalctl --vacuum-size=200M`",
                             "Find space hogs: `sudo du -xh / --max-depth=2 | sort -h | tail -20` or `ncdu /`"],
                   "mac": ["System Settings > General > Storage; empty Trash; remove old iOS backups.",
                           "Local Time Machine snapshots can eat space: `tmutil listlocalsnapshots /`"]},
    "smart_fail": {"all": ["BACK UP THIS DISK NOW. A failing SMART status or uncorrectable errors means the drive can die any time.",
                           "Replace the drive; clone it first (Macrium Reflect / Clonezilla / `ddrescue`) if it's the system disk."],
                   "win": ["Check the file system (read-only scan): `chkdsk C: /scan`"],
                   "linux": ["Run an extended self-test: `sudo smartctl -t long /dev/sdX`, then read results with `sudo smartctl -a /dev/sdX`"]},
    "smart_warn": {"all": ["Keep an eye on this drive and make sure your backups are current.",
                           "High temperature: improve airflow/cooling; SSD wear near 100% means the drive is near its rated write endurance."]},
    "smart_tool": {"linux": ["Install SMART tools: `sudo apt install smartmontools` (or `sudo dnf install smartmontools`), then rerun NetDoctor with sudo."]},
    "battery": {"all": ["Batteries below ~80% of design capacity are worn; below ~60% they should be replaced.",
                        "Avoid keeping it at 100% on the charger all day; many laptops have a charge-limit setting (e.g. 80%) in the vendor app or BIOS."],
                "win": ["Detailed report: `powercfg /batteryreport /output %USERPROFILE%\\battery.html` and open that file."],
                "mac": ["System Settings > Battery > Battery Health."]},
    "devices": {"all": ["Devices with problems usually need a driver: get it from the PC/motherboard vendor's support page, not a driver-updater tool."],
                "win": ["Open Device Manager: `devmgmt.msc`, right-click the flagged device > Update driver / Uninstall device, then restart.",
                        "Settings > Windows Update > Advanced options > Optional updates > Driver updates.",
                        "Code 28 = no driver installed · 10/43 = device failed to start or reported a fault · 52 = unsigned driver · 14 = restart needed."]},
    "failed_units": {"linux": ["Inspect: `systemctl --failed`, then `journalctl -u <unit> -b` to see why.",
                               "Restart a unit: `sudo systemctl restart <unit>`; disable one you don't need: `sudo systemctl disable --now <unit>`"]},
    "bsod": {"all": ["Blue screens are usually caused by drivers, failing RAM, or overheating/overclocking."],
             "win": ["Repair system files (admin): `sfc /scannow` then `DISM /Online /Cleanup-Image /RestoreHealth`",
                     "Test RAM: `mdsched.exe`",
                     "Read the crash dumps in C:\\Windows\\Minidump with WinDbg or BlueScreenView to see which driver crashed.",
                     "Update GPU, chipset and storage drivers; disable XMP/overclocks to test."]},
    "whea": {"all": ["WHEA errors are hardware-level errors reported by the CPU (RAM, CPU, PCIe or GPU).",
                     "Disable XMP/EXPO and any overclock or undervolt, update the BIOS, check temperatures, reseat RAM.",
                     "If errors persist at stock settings, test RAM sticks one at a time (MemTest86)."]},
    "disk_errors": {"all": ["Disk/file-system errors in the log: back up now and check the disk's SMART status (Disk health check)."],
                    "win": ["Scan the file system: `chkdsk C: /scan`; reseat/replace the SATA cable if it's a desktop."],
                    "linux": ["Check `sudo smartctl -a /dev/sdX`; schedule a filesystem check on next boot."]},
    "power_loss": {"all": ["Unexpected shutdowns = power cut, PSU problem, overheating, or a hard freeze followed by a forced power-off.",
                           "If you didn't hold the power button: check temperatures, dust, the PSU/charger, and the BSOD/WHEA counts above."]},
    "app_crashes": {"all": ["Update or reinstall the apps that crash most often; check for add-ons/plugins causing it."],
                    "win": ["Details: Reliability Monitor: `perfmon /rel`"]},
    "kernel_errors": {"linux": ["Read them: `journalctl -k -p 3 -b` (this boot) or `journalctl -k -p 3 --since -14d`",
                                "I/O errors → check SMART; GPU hangs → update the GPU driver/kernel; OOM kills → more RAM or a leaking app."]},
    "startup": {"all": ["Too many startup programs slow boot and eat RAM. Disable the ones you don't need running all the time."],
                "win": ["Task Manager > Startup apps, or Settings > Apps > Startup."],
                "linux": ["Disable a service: `sudo systemctl disable --now <name>`; desktop autostarts live in ~/.config/autostart"],
                "mac": ["System Settings > General > Login Items & Extensions."]},
    "firewall": {"win": ["Turn it back on (admin): `netsh advfirewall set allprofiles state on`",
                         "Or: Windows Security > Firewall & network protection."],
                 "linux": ["Enable a firewall: `sudo ufw enable` (Ubuntu/Debian) or `sudo systemctl enable --now firewalld` (Fedora/RHEL)."],
                 "mac": ["System Settings > Network > Firewall > On (and consider Stealth Mode)."]},
    "av_off": {"win": ["Windows Security > Virus & threat protection > turn on Real-time protection.",
                       "If a third-party AV expired, uninstall it, and Defender turns itself back on."]},
    "av_sigs": {"win": ["Update definitions (admin): `\"%ProgramFiles%\\Windows Defender\\MpCmdRun.exe\" -SignatureUpdate`, or Windows Security > Protection updates."]},
    "threats": {"win": ["Review in Windows Security > Virus & threat protection > Protection history.",
                        "Run a full scan (admin PowerShell): `Start-MpScan -ScanType FullScan` and an offline scan: `Start-MpWDOScan`"]},
    "encryption": {"all": ["Without disk encryption, anyone who steals the laptop can read every file by pulling the drive."],
                   "win": ["Settings > Privacy & security > Device encryption, or Control Panel > BitLocker (Pro editions): `control /name Microsoft.BitLockerDriveEncryption`",
                           "Save the recovery key somewhere other than this PC (your Microsoft account or printed)."],
                   "linux": ["Encryption (LUKS) is normally chosen at install time; adding it later means backup + reinstall, or an in-place `cryptsetup reencrypt` (risky, back up first)."],
                   "mac": ["Turn on FileVault: System Settings > Privacy & Security > FileVault, or `sudo fdesetup enable`"]},
    "updates": {"win": ["Open Windows Update: `start ms-settings:windowsupdate`",
                        "Update all apps too: `winget upgrade --all`"],
                "linux": ["Update: `sudo apt update && sudo apt full-upgrade` (or `sudo dnf upgrade` / `sudo pacman -Syu`)",
                          "Enable automatic security updates: `sudo apt install unattended-upgrades && sudo dpkg-reconfigure unattended-upgrades`"],
                "mac": ["System Settings > General > Software Update, or `softwareupdate -ia`"]},
    "listening": {"all": ["Services listening on all interfaces are reachable from your network (and the internet if port-forwarded or on a public IP).",
                          "Stop/uninstall services you don't use, bind dev servers/databases to 127.0.0.1, and make sure the firewall blocks the rest."],
                  "win": ["Find the owning program: `netstat -abno` (admin); disable RDP if unused (see System hardening)."],
                  "linux": ["Find the owner: `sudo ss -tlnp`; stop: `sudo systemctl disable --now <service>`"],
                  "mac": ["Find the owner: `sudo lsof -nP -iTCP -sTCP:LISTEN`; System Settings > General > Sharing: turn off what you don't use."]},
    "hardening_win": {"win": ["Disable SMBv1 (admin PowerShell): `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`",
                              "Turn UAC back to default: `UserAccountControlSettings.exe`",
                              "Disable RDP if unused: Settings > System > Remote Desktop > Off. If you need it, require NLA and only expose it over a VPN.",
                              "Disable the Guest account (admin): `net user Guest /active:no` (the name may be localized, e.g. 'Gost')",
                              "Enable Secure Boot in the UEFI/BIOS setup (Boot or Security section)."]},
    "hardening_linux": {"linux": ["SSH: set `PermitRootLogin no` and `PasswordAuthentication no` (use keys) in /etc/ssh/sshd_config, then `sudo systemctl restart ssh`",
                                  "Any account other than root with UID 0 is a backdoor; investigate and remove it.",
                                  "Lock accounts with empty passwords: `sudo passwd -l <user>`"]},
    "hardening_mac": {"mac": ["Re-enable Gatekeeper: `sudo spctl --master-enable`",
                              "SIP can only be re-enabled from Recovery: boot to Recovery > Terminal > `csrutil enable`"]},
})


# ---------------------------------------------------------------- health

@check("sysinfo", "System overview", "OS, hardware, uptime and pending restarts.", group="health")
def chk_sysinfo():
    d = {}
    if IS_WIN:
        j, raw = ps(r'''
$os=Get-CimInstance Win32_OperatingSystem; $cs=Get-CimInstance Win32_ComputerSystem; $cpu=Get-CimInstance Win32_Processor | Select-Object -First 1
$cv=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$rb=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
[pscustomobject]@{os=$os.Caption; dv=$cv.DisplayVersion; build="$($os.BuildNumber).$($cv.UBR)"; up=[int64]((Get-Date)-$os.LastBootUpTime).TotalSeconds; cpu="$($cpu.Name)".Trim(); cores=$cpu.NumberOfCores; threads=$cpu.NumberOfLogicalProcessors; ram=[int64]$cs.TotalPhysicalMemory; model=("$($cs.Manufacturer) $($cs.Model)").Trim(); reboot=[bool]$rb} | ConvertTo-Json -Compress''')
        if not j:
            return R("skip", "Couldn't query system info via PowerShell.", raw)
        d = {"os": ("%s %s" % (j.get("os") or "Windows", j.get("dv") or "")).strip(), "build": j.get("build"),
             "uptime_s": j.get("up"), "cpu": j.get("cpu"), "threads": j.get("threads"), "ram": j.get("ram"),
             "model": j.get("model"), "reboot": bool(j.get("reboot"))}
    elif IS_LINUX:
        osr = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', rd("/etc/os-release"), re.M))
        cpu = re.search(r"model name\s*:\s*(.+)", rd("/proc/cpuinfo"))
        mem = re.search(r"MemTotal:\s*(\d+)", rd("/proc/meminfo"))
        try:
            up = int(float(rd("/proc/uptime", "0").split()[0]))
        except ValueError:
            up = None
        d = {"os": osr.get("PRETTY_NAME", "Linux"), "build": "kernel " + platform.release(), "uptime_s": up,
             "cpu": cpu.group(1).strip() if cpu else platform.machine(), "threads": os.cpu_count(),
             "ram": int(mem.group(1)) * 1024 if mem else None,
             "model": ("%s %s" % (rd("/sys/class/dmi/id/sys_vendor"), rd("/sys/class/dmi/id/product_name"))).strip(),
             "reboot": os.path.exists("/var/run/reboot-required")}
    else:
        bt = run(["sysctl", "-n", "kern.boottime"])[1]
        m = re.search(r"sec = (\d+)", bt)
        try:
            ram = int(run(["sysctl", "-n", "hw.memsize"])[1])
        except ValueError:
            ram = None
        d = {"os": "macOS " + run(["sw_vers", "-productVersion"])[1], "build": run(["sw_vers", "-buildVersion"])[1],
             "uptime_s": int(time.time() - int(m.group(1))) if m else None, "cpu": run(["sysctl", "-n", "machdep.cpu.brand_string"])[1],
             "threads": os.cpu_count(), "ram": ram, "model": run(["sysctl", "-n", "hw.model"])[1], "reboot": False}
    d["ram_h"], d["uptime_h"] = hb(d.get("ram")), hdur(d.get("uptime_s"))
    raw = "\n".join("%-9s %s" % (k + ":", v) for k, v in d.items() if k not in ("ram", "uptime_s"))
    summ = "%s · %s · %s RAM · up %s" % (d["os"], d.get("cpu") or "?", d["ram_h"], d["uptime_h"])
    if d.get("reboot"):
        return R("warn", "Restart pending to finish installing updates. " + summ, raw, fixes("reboot"), d)
    if (d.get("uptime_s") or 0) > 14 * 86400:
        return R("warn", "Not restarted in %s. %s" % (d["uptime_h"], summ), raw, fixes("uptime"), d)
    return R("pass", summ, raw, data=d)


@check("memory", "Memory (RAM)", "How much RAM is in use and what's using it.", group="health")
def chk_memory():
    swap = None
    if IS_WIN:
        j, raw = ps(r'''
$os=Get-CimInstance Win32_OperatingSystem; $pm=Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory
$top=Get-Process | Group-Object ProcessName | ForEach-Object { [pscustomobject]@{name=$_.Name; b=[int64](($_.Group | Measure-Object WorkingSet64 -Sum).Sum); n=$_.Count} } | Sort-Object b -Descending | Select-Object -First 8
[pscustomobject]@{total=[int64]$os.TotalVisibleMemorySize*1024; avail=[int64]$pm.AvailableBytes; commit=[int64]$pm.CommittedBytes; limit=[int64]$pm.CommitLimit; top=@($top)} | ConvertTo-Json -Compress -Depth 4''')
        if not j:
            return R("skip", "Couldn't query memory via PowerShell.", raw)
        total, avail = j["total"], j["avail"] or 0
        top = [(t["name"], t["b"], t["n"]) for t in aslist(j.get("top"))]
    elif IS_LINUX:
        mi = {k: int(v) * 1024 for k, v in re.findall(r"^(\w+):\s+(\d+)", rd("/proc/meminfo"), re.M)}
        total, avail = mi.get("MemTotal"), mi.get("MemAvailable", mi.get("MemFree", 0))
        if mi.get("SwapTotal"):
            swap = (mi["SwapTotal"] - mi.get("SwapFree", 0), mi["SwapTotal"])
        top = ps_aggregate(["ps", "-eo", "rss=,comm="])
    else:
        out = run(["vm_stat"])[1]
        psz = int((re.search(r"page size of (\d+)", out) or [0, 4096])[1])
        pages = lambda k: int((re.search(r"%s:\s+(\d+)" % k, out) or [0, 0])[1])
        avail = (pages("Pages free") + pages("Pages inactive") + pages("Pages speculative")) * psz
        try:
            total = int(run(["sysctl", "-n", "hw.memsize"])[1])
        except ValueError:
            total = None
        top = ps_aggregate(["ps", "-Ao", "rss=,comm="])
    if not total:
        return R("skip", "Couldn't read memory information.")
    used = total - avail
    pct = used * 100.0 / total
    lines = ["Used %s of %s (%.0f%%), available %s" % (hb(used), hb(total), pct, hb(avail))]
    if swap:
        lines.append("Swap used %s of %s" % (hb(swap[0]), hb(swap[1])))
    lines += ["", "Top memory users:"] + ["  %-28s %10s%s" % (n, hb(b), "  (%d processes)" % c if c > 1 else "") for n, b, c in top]
    d = {"used_pct": round(pct), "total_h": hb(total)}
    summ = "%s of %s in use (%.0f%%). Biggest: %s" % (hb(used), hb(total), pct, ", ".join("%s %s" % (n, hb(b)) for n, b, _ in top[:3]))
    if pct >= 95:
        return R("fail", "RAM is full. " + summ, "\n".join(lines), fixes("memory"), d)
    if pct >= 85:
        return R("warn", "RAM is running low. " + summ, "\n".join(lines), fixes("memory"), d)
    return R("pass", summ, "\n".join(lines), data=d)


def _linux_cpu_sample(dt=1.0):
    def stat():
        f = rd("/proc/stat").splitlines()[0].split()[1:9]
        v = [int(x) for x in f]
        return sum(v), v[3] + v[4]

    def procs():
        out = {}
        for pid in os.listdir("/proc"):
            if pid.isdigit():
                try:
                    s = rd("/proc/%s/stat" % pid)
                    comm = s[s.index("(") + 1:s.rindex(")")]
                    f = s[s.rindex(")") + 2:].split()
                    out[pid] = (comm, int(f[11]) + int(f[12]))
                except (ValueError, IndexError):
                    pass
        return out

    t0, p0 = stat(), procs()
    time.sleep(dt)
    t1, p1 = stat(), procs()
    total = t1[0] - t0[0] or 1
    load = 100.0 * (1 - (t1[1] - t0[1]) / total)
    clk, n = os.sysconf("SC_CLK_TCK"), os.cpu_count() or 1
    agg = {}
    for pid, (comm, t) in p1.items():
        if pid in p0:
            agg[comm] = agg.get(comm, 0) + (t - p0[pid][1]) * 100.0 / (clk * dt * n)
    top = sorted(agg.items(), key=lambda x: -x[1])[:8]
    return load, top


@check("cpu", "CPU load", "Is the processor busy, and with what?", group="health")
def chk_cpu():
    raw_extra = ""
    if IS_WIN:
        j, raw = ps(r'''
$t=(Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors
$null=Get-CimInstance Win32_PerfFormattedData_PerfProc_Process; Start-Sleep -Milliseconds 800
$p=Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | Where-Object { $_.Name -ne '_Total' -and $_.Name -ne 'Idle' } | Sort-Object PercentProcessorTime -Descending | Select-Object -First 8 @{n='name';e={$_.Name -replace '#\d+$',''}},@{n='pct';e={[math]::Round($_.PercentProcessorTime/$t,1)}}
$load=(Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average
[pscustomobject]@{load=$load; top=@($p)} | ConvertTo-Json -Compress -Depth 4''')
        if not j:
            return R("skip", "Couldn't query CPU load via PowerShell.", raw)
        load = float(j.get("load") or 0)
        agg = {}
        for t in aslist(j.get("top")):
            agg[t["name"]] = agg.get(t["name"], 0) + float(t["pct"] or 0)
        top = sorted(agg.items(), key=lambda x: -x[1])[:6]
    elif IS_LINUX:
        load, top = _linux_cpu_sample()
        top = top[:6]
        raw_extra = "Load average (1/5/15 min): %.2f %.2f %.2f on %d threads" % (os.getloadavg() + (os.cpu_count(),))
    else:
        rc, out = run(["ps", "-Ao", "%cpu=,comm=", "-r"])
        agg = {}
        for line in out.splitlines():
            p = line.strip().split(None, 1)
            if len(p) == 2:
                try:
                    agg[os.path.basename(p[1])] = agg.get(os.path.basename(p[1]), 0) + float(p[0].replace(",", ".")) / (os.cpu_count() or 1)
                except ValueError:
                    pass
        top = sorted(agg.items(), key=lambda x: -x[1])[:6]
        load = min(100.0, os.getloadavg()[0] * 100.0 / (os.cpu_count() or 1))
        raw_extra = "Load average (1/5/15 min): %.2f %.2f %.2f" % os.getloadavg()
    raw = "\n".join(["CPU busy: %.0f%%" % load, raw_extra, "", "Top processes (%% of total CPU):"] +
                    ["  %-30s %5.1f%%" % (n, p) for n, p in top])
    busy = ", ".join("%s %.0f%%" % (n, p) for n, p in top[:3] if p >= 1) or "nothing significant"
    d = {"load": round(load)}
    if load >= 85:
        return R("warn", "CPU is very busy (%.0f%%). Top: %s." % (load, busy), raw, fixes("cpu"), d)
    return R("pass", "CPU %.0f%% busy. Top: %s." % (load, busy), raw, data=d)


def _volumes():
    vols = []
    if IS_WIN:
        import ctypes
        import string
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        for i, L in enumerate(string.ascii_uppercase):
            if mask >> i & 1:
                root = L + ":\\"
                if ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)) in (2, 3):
                    vols.append(root)
        sysd = (os.environ.get("SystemDrive") or "C:") + "\\"
    elif IS_LINUX:
        fs_ok = {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs", "vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "jfs", "reiserfs", "bcachefs"}
        seen = set()
        for line in rd("/proc/mounts").splitlines():
            p = line.split()
            if len(p) > 2 and p[2] in fs_ok and p[0] not in seen and not re.match(r"^/(snap|run|proc|sys|var/lib/docker|var/snap)\b", p[1]):
                seen.add(p[0])
                vols.append(p[1].replace("\\040", " "))
        if "/" not in vols:
            vols.insert(0, "/")
        sysd = "/"
    else:
        vols = ["/"] + [os.path.join("/Volumes", v) for v in sorted(os.listdir("/Volumes")) if os.path.ismount(os.path.join("/Volumes", v)) and os.path.realpath(os.path.join("/Volumes", v)) != "/"] if os.path.isdir("/Volumes") else ["/"]
        sysd = "/"
    return vols, sysd


@check("disks", "Disk space", "Free space on every drive.", group="health")
def chk_disks():
    vols, sysd = _volumes()
    rows, worst, issues = [], "pass", []
    for v in vols:
        try:
            du = shutil.disk_usage(v)
        except OSError:
            continue
        if du.total < 512 * 1024 ** 2:
            continue
        pct_free = du.free * 100.0 / du.total
        is_sys = os.path.normcase(v) == os.path.normcase(sysd)
        rows.append("%-24s %10s free of %10s  (%4.1f%% free)%s" % (v, hb(du.free), hb(du.total), pct_free, "  [system]" if is_sys else ""))
        st = "pass"
        if pct_free < 5 or (is_sys and du.free < 3 * 1024 ** 3):
            st = "fail"
        elif pct_free < 12 or (is_sys and du.free < 10 * 1024 ** 3):
            st = "warn"
        if st != "pass":
            issues.append("%s %s free (%.0f%%)" % (v, hb(du.free), pct_free))
            if worst != "fail":
                worst = st
    if not rows:
        return R("skip", "No drives found.")
    sd = next((r for r in rows if "[system]" in r), rows[0])
    data = {"system_free": sd.split(" free")[0].split(None, 1)[1].strip() if " free" in sd else None}
    if issues:
        return R(worst, "Low disk space: %s." % ", ".join(issues), "\n".join(rows), fixes("disk_space"), data)
    return R("pass", "All %d drive(s) have enough free space." % len(rows), "\n".join(rows), data=data)


@check("smart", "Disk health (SMART)", "Drive self-reported health, wear, temperature and errors.", group="health")
def chk_smart():
    lines, fails, warns = [], [], []
    if IS_WIN:
        j, raw = ps(r'''
$out=@()
foreach($d in Get-PhysicalDisk){ $r=$d | Get-StorageReliabilityCounter
 $out += [pscustomobject]@{name=$d.FriendlyName; media="$($d.MediaType)"; bus="$($d.BusType)"; health="$($d.HealthStatus)"; op=(@($d.OperationalStatus) -join ','); size=[int64]$d.Size; temp=$r.Temperature; tmax=$r.TemperatureMax; wear=$r.Wear; rerr=$r.ReadErrorsUncorrected; werr=$r.WriteErrorsUncorrected; hours=$r.PowerOnHours} }
$pf=@(Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictStatus | Where-Object { $_.PredictFailure } | ForEach-Object { $_.InstanceName })
[pscustomobject]@{disks=@($out); predict=$pf} | ConvertTo-Json -Compress -Depth 4''')
        if not j:
            return R("skip", "Couldn't query disks via PowerShell.", raw)
        counters = False
        for d in aslist(j.get("disks")):
            nm = "%s (%s %s, %s)" % (d.get("name"), d.get("media"), d.get("bus"), hb(d.get("size")))
            bits = ["health=%s" % d.get("health"), "status=%s" % d.get("op")]
            for k, lab in (("temp", "temp %s°C"), ("wear", "wear %s%%"), ("hours", "%s power-on hours"), ("rerr", "uncorrected read errors %s"), ("werr", "uncorrected write errors %s")):
                if d.get(k) is not None:
                    counters = True
                    bits.append(lab % d[k])
            lines.append("%s\n    %s" % (nm, ", ".join(bits)))
            if d.get("health") not in ("Healthy", "0", None) or (d.get("rerr") or 0) > 0 or (d.get("werr") or 0) > 0:
                fails.append("%s: %s" % (d.get("name"), d.get("health")))
            elif (d.get("wear") or 0) >= 70 or (d.get("temp") or 0) >= 60:
                warns.append("%s: wear %s%%, %s°C" % (d.get("name"), d.get("wear"), d.get("temp")))
        for inst in aslist(j.get("predict")):
            fails.append("SMART predicts failure: %s" % inst)
        if not counters:
            lines.append("\n(Wear/temperature/error counters need admin rights.)")
    elif IS_LINUX:
        if not shutil.which("smartctl"):
            disks = []
            for b in sorted(os.listdir("/sys/block")) if os.path.isdir("/sys/block") else []:
                if re.match(r"(loop|ram|zram|dm-|sr|md)", b):
                    continue
                size = int(rd("/sys/block/%s/size" % b, "0") or 0) * 512
                rot = rd("/sys/block/%s/queue/rotational" % b) == "1"
                disks.append("%s  %s  %s  %s" % (b, rd("/sys/block/%s/device/model" % b) or "?", hb(size), "HDD" if rot else "SSD/NVMe"))
            return R("info", "smartmontools isn't installed, so drive health can't be read.", "\n".join(disks), fixes("smart_tool"))
        if not is_admin():
            return R("skip", NEED_ADMIN)
        rc, out = run(["smartctl", "--scan", "-j"])
        try:
            devs = json.loads(out).get("devices", [])
        except ValueError:
            devs = []
        for dv in devs:
            rc, out = run(["smartctl", "-H", "-A", "-i", "-j", "-d", dv.get("type", "auto"), dv["name"]], 30)
            try:
                s = json.loads(out)
            except ValueError:
                lines.append("%s: unreadable" % dv["name"])
                continue
            name = "%s %s" % (dv["name"], s.get("model_name") or "")
            passed = (s.get("smart_status") or {}).get("passed")
            temp = (s.get("temperature") or {}).get("current")
            hours = (s.get("power_on_time") or {}).get("hours")
            bits = ["SMART %s" % ("PASSED" if passed else "FAILED" if passed is False else "n/a")]
            if temp is not None: bits.append("%s°C" % temp)
            if hours is not None: bits.append("%s h on" % hours)
            nv = s.get("nvme_smart_health_information_log")
            if nv:
                bits.append("wear %s%%" % nv.get("percentage_used"))
                if nv.get("media_errors"): bits.append("media errors %s" % nv["media_errors"])
                if nv.get("critical_warning"): fails.append("%s: NVMe critical warning %s" % (name, nv["critical_warning"]))
                if (nv.get("percentage_used") or 0) >= 70: warns.append("%s: %s%% worn" % (name, nv.get("percentage_used")))
                if nv.get("media_errors"): warns.append("%s: %s media errors" % (name, nv["media_errors"]))
            for a in ((s.get("ata_smart_attributes") or {}).get("table") or []):
                if a.get("id") in (5, 187, 197, 198):
                    v = (a.get("raw") or {}).get("value", 0)
                    if v:
                        bits.append("%s=%s" % (a.get("name"), v))
                        (fails if a["id"] in (197, 198) else warns).append("%s: %s=%s" % (name, a.get("name"), v))
            if passed is False:
                fails.append("%s: SMART FAILED" % name)
            if temp and temp >= 60:
                warns.append("%s: %s°C" % (name, temp))
            lines.append("%s\n    %s" % (name, ", ".join(bits)))
        if not devs:
            return R("info", "No SMART-capable drives found (VMs and some USB enclosures don't expose SMART).")
    else:
        rc, out = run(["diskutil", "info", "-all"], 30)
        for blk in out.split("**********"):
            dev = re.search(r"Device Identifier:\s*(\S+)", blk)
            sm = re.search(r"SMART Status:\s*(.+)", blk)
            if dev and sm and re.match(r"^disk\d+$", dev.group(1)):
                nm = (re.search(r"Device / Media Name:\s*(.+)", blk) or [None, ""])[1]
                st = sm.group(1).strip()
                lines.append("%s %s: SMART %s" % (dev.group(1), nm, st))
                if "Fail" in st:
                    fails.append("%s: %s" % (dev.group(1), st))
        if not lines:
            return R("info", "No SMART status reported by diskutil.")
    raw = "\n".join(lines)
    if fails:
        return R("fail", "Drive problem: %s" % "; ".join(fails), raw, fixes("smart_fail"))
    if warns:
        return R("warn", "Drive needs attention: %s" % "; ".join(warns), raw, fixes("smart_warn"))
    n = len([l for l in lines if not l.startswith("\n(")])
    return R("pass", "%d drive(s) report healthy." % n, raw)


@check("battery", "Battery health", "Wear level compared to the original capacity.", group="health")
def chk_battery():
    full = design = cycles = charge = None
    raw = ""
    if IS_WIN:
        j, raw = ps(r'''
$b=Get-CimInstance Win32_Battery | Select-Object -First 1
if($b){ $f=(Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity | Select-Object -First 1).FullChargedCapacity
$d=(Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData | Select-Object -First 1).DesignedCapacity
$c=(Get-CimInstance -Namespace root\wmi -ClassName BatteryCycleCount | Select-Object -First 1).CycleCount
[pscustomobject]@{charge=$b.EstimatedChargeRemaining; full=$f; design=$d; cycles=$c} | ConvertTo-Json -Compress }''')
        if not j:
            return R("info", "No battery detected (desktop PC).")
        full, design, cycles, charge = j.get("full"), j.get("design"), j.get("cycles"), j.get("charge")
    elif IS_LINUX:
        bats = [b for b in (os.listdir("/sys/class/power_supply") if os.path.isdir("/sys/class/power_supply") else []) if rd("/sys/class/power_supply/%s/type" % b) == "Battery"]
        if not bats:
            return R("info", "No battery detected (desktop PC).")
        b = "/sys/class/power_supply/" + bats[0]
        for pre in ("energy", "charge"):
            if os.path.exists("%s/%s_full" % (b, pre)):
                full, design = int(rd("%s/%s_full" % (b, pre)) or 0), int(rd("%s/%s_full_design" % (b, pre)) or 0)
                break
        cycles = rd(b + "/cycle_count") or None
        charge = rd(b + "/capacity") or None
        raw = "\n".join("%s: %s" % (k, rd(b + "/" + k)) for k in ("status", "capacity", "cycle_count", "energy_full", "energy_full_design", "charge_full", "charge_full_design") if os.path.exists(b + "/" + k))
    else:
        rc, raw = run(["system_profiler", "SPPowerDataType"], 30)
        if "Battery Information" not in raw:
            return R("info", "No battery detected.")
        mc = re.search(r"Maximum Capacity:\s*(\d+)%", raw)
        cy = re.search(r"Cycle Count:\s*(\d+)", raw)
        cond = re.search(r"Condition:\s*(.+)", raw)
        if mc:
            full, design = int(mc.group(1)), 100
        cycles = cy.group(1) if cy else None
        if cond and cond.group(1).strip() not in ("Normal", "Good"):
            return R("warn", "Battery condition: %s." % cond.group(1).strip(), raw, fixes("battery"))
    if not full or not design:
        return R("info", "Battery present%s, but capacity data isn't available%s." % (" (%s%% charged)" % charge if charge else "", " without admin rights" if IS_WIN and not is_admin() else ""), raw)
    health = min(100.0, full * 100.0 / design)
    summ = "Battery holds %.0f%% of its original capacity%s." % (health, ", %s cycles" % cycles if cycles else "")
    d = {"health": round(health)}
    if health < 60:
        return R("fail", summ + " It's worn out and due for replacement.", raw, fixes("battery"), d)
    if health < 80:
        return R("warn", summ + " Noticeably worn.", raw, fixes("battery"), d)
    return R("pass", summ, raw, data=d)


PNP_CODES = {1: "not configured", 3: "driver corrupted", 10: "cannot start", 12: "resource conflict", 14: "restart required",
             18: "reinstall drivers", 19: "registry problem", 22: "disabled", 24: "not present / not working", 28: "no driver installed",
             31: "not working properly", 32: "driver disabled", 37: "driver failed to load", 39: "driver missing or corrupt",
             43: "stopped: device reported a problem", 48: "driver blocked", 52: "unsigned driver"}


@check("devices", "Hardware & driver problems", "Devices with missing/failed drivers, failed system services.", group="health")
def chk_devices():
    if IS_WIN:
        j, raw = ps(r'''@(Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -ne 0 -and $_.ConfigManagerErrorCode -ne 45 } | ForEach-Object { [pscustomobject]@{name="$($_.Name)"; cls="$($_.PNPClass)"; code=[int]$_.ConfigManagerErrorCode} }) | ConvertTo-Json -Compress''')
        devs = aslist(j)
        if j is None and raw and "not found" in raw:
            return R("skip", "Couldn't query devices via PowerShell.", raw)
        lines = ["%-50s %-14s code %d: %s" % (d["name"] or "(unnamed)", d["cls"], d["code"], PNP_CODES.get(d["code"], "error")) for d in devs]
        broken = [d for d in devs if d["code"] != 22]
        disabled = [d for d in devs if d["code"] == 22]
        if broken:
            return R("warn", "%d device(s) have problems: %s" % (len(broken), "; ".join("%s (%s)" % (d["name"], PNP_CODES.get(d["code"], "code %d" % d["code"])) for d in broken[:4])), "\n".join(lines), fixes("devices"))
        if disabled:
            return R("info", "No device errors; %d device(s) disabled on purpose." % len(disabled), "\n".join(lines))
        return R("pass", "All devices have working drivers.")
    if IS_LINUX:
        if not shutil.which("systemctl"):
            return R("skip", "systemd not available.")
        rc, out = run(["systemctl", "--failed", "--no-legend", "--plain"])
        if rc != 0:
            return R("skip", "systemd isn't running here, so service status is unavailable.", out)
        units = [l.split()[0] for l in out.splitlines() if l.strip() and not l.startswith("0 ")]
        rc2, usr = run(["systemctl", "--user", "--failed", "--no-legend", "--plain"])
        uunits = [l.split()[0] for l in usr.splitlines() if l.strip() and rc2 == 0]
        allu = units + ["(user) " + u for u in uunits]
        if allu:
            return R("warn", "%d failed service(s): %s" % (len(allu), ", ".join(allu[:5])), out + "\n" + usr, fixes("failed_units"))
        return R("pass", "No failed system services.", out)
    return R("info", "Device error listing isn't available on macOS; see System Information > Hardware.")


@check("crashes", "Crashes & errors (14 days)", "Blue screens, hardware errors, unexpected shutdowns, disk errors, app crashes.", group="health")
def chk_crashes():
    if IS_WIN:
        # Flat list of plain objects; -InputObject keeps it an array even when empty/single.
        # (Returning empty arrays from functions into a hashtable made PS 5.1 emit phantom {} entries.)
        j, raw = ps(r'''
$s=(Get-Date).AddDays(-14)
$all=New-Object System.Collections.ArrayList
function E($cat,$f,$n){
  foreach($e in @(Get-WinEvent -FilterHashtable $f -MaxEvents $n -ErrorAction SilentlyContinue)){
    if($e -and $e.TimeCreated){
      $p0=''; if($e.Properties -and $e.Properties.Count -gt 0){ $p0="$($e.Properties[0].Value)" }
      [void]$all.Add([pscustomobject]@{cat=$cat; t=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm'); id=[int]$e.Id; msg=("$($e.Message)" -split "`n")[0].Trim(); p0=$p0})
    }
  }
}
E 'bsod'  @{LogName='System';ProviderName='Microsoft-Windows-WER-SystemErrorReporting';StartTime=$s} 20
E 'power' @{LogName='System';Id=41,6008;StartTime=$s} 20
E 'whea'  @{LogName='System';ProviderName='Microsoft-Windows-WHEA-Logger';Level=1,2,3;StartTime=$s} 20
E 'disk'  @{LogName='System';ProviderName='disk','Ntfs','Microsoft-Windows-Ntfs','stornvme','storahci','iaStorAC','iaStorA';Level=1,2,3;StartTime=$s} 20
E 'app'   @{LogName='Application';ProviderName='Application Error','Application Hang';StartTime=$s} 200
ConvertTo-Json -InputObject @($all.ToArray()) -Compress -Depth 3''', timeout=60)
        if j is None and raw.strip() and not raw.strip().startswith("["):
            return R("skip", "Couldn't read the event logs.", raw)
        evs = [e for e in aslist(j) if isinstance(e, dict) and e.get("t")]
        bsod, power, whea, disk, app = ([e for e in evs if e.get("cat") == c] for c in ("bsod", "power", "whea", "disk", "app"))
        apps = {}
        for e in app:
            n = e.get("p0") or "?"
            apps[n] = apps.get(n, 0) + 1
        topapps = sorted(apps.items(), key=lambda x: -x[1])[:5]
        sec = lambda title, evs: ["", "%s (%d):" % (title, len(evs))] + ["  %s  [%s] %s" % (e.get("t", "?"), e.get("id", "?"), (e.get("msg") or "")[:160]) for e in evs[:10] if isinstance(e, dict)]
        lines = sec("Blue screens", bsod) + sec("Unexpected shutdowns", power) + sec("Hardware (WHEA) errors", whea) + sec("Disk/file system errors", disk)
        lines += ["", "App crashes/hangs (%d):" % len(app)] + ["  %-40s %d" % a for a in topapps]
        raw = "\n".join(lines).strip()
        fx, probs, st = [], [], "pass"
        if bsod: probs.append("%d blue screen(s)" % len(bsod)); fx += fixes("bsod"); st = "fail"
        if whea: probs.append("%d hardware error(s)" % len(whea)); fx += fixes("whea"); st = "fail"
        if disk: probs.append("%d disk error(s)" % len(disk)); fx += fixes("disk_errors"); st = "fail"
        if power: probs.append("%d unexpected shutdown(s)" % len(power)); fx += fixes("power_loss"); st = "warn" if st == "pass" else st
        if len(app) >= 10: probs.append("%d app crashes (most: %s)" % (len(app), topapps[0][0])); fx += fixes("app_crashes"); st = "warn" if st == "pass" else st
        if probs:
            return R(st, "Last 14 days: " + ", ".join(probs) + ".", raw, fx)
        return R("pass", "No blue screens, hardware errors or disk errors in the last 14 days%s." % (" (%d app crash(es))" % len(app) if app else ""), raw)
    if IS_LINUX:
        if not shutil.which("journalctl"):
            return R("skip", "journalctl not available.")
        rc, out = run(["journalctl", "-k", "-p", "3", "--since", "-14d", "--no-pager", "-q", "-o", "short-iso"], 40)
        if "no journal files" in out.lower():
            return R("skip", "No system journal available.", out)
        if "insufficient permissions" in out.lower() or (rc != 0 and not out.strip()):
            return R("skip", NEED_ADMIN, out)
        pats = {"disk I/O / filesystem": r"I/O error|blk_update_request|EXT4-fs error|BTRFS (error|critical)|XFS .*(error|corrupt)|nvme.*(timeout|reset)|ata\d+.*(failed command|exception)",
                "hardware (MCE)": r"Hardware Error|mce:|Machine Check",
                "out of memory": r"Out of memory|oom-kill|Killed process",
                "GPU hang": r"amdgpu.*(timeout|hang|ring)|i915.*(hang|GPU HANG)|NVRM: Xid|nouveau.*(fail|error)",
                "segfaults": r"segfault"}
        hits = {k: [l for l in out.splitlines() if re.search(p, l, re.I)] for k, p in pats.items()}
        lines = []
        for k, v in hits.items():
            lines += ["", "%s (%d):" % (k, len(v))] + ["  " + l[:200] for l in v[-8:]]
        total = len([l for l in out.splitlines() if l.strip()])
        raw = ("Kernel error-level messages in last 14 days: %d\n" % total) + "\n".join(lines)
        bad = {k: len(v) for k, v in hits.items() if v}
        if bad.get("disk I/O / filesystem") or bad.get("hardware (MCE)"):
            return R("fail", "Kernel reports: " + ", ".join("%d %s" % (n, k) for k, n in bad.items()) + ".", raw, fixes("disk_errors") + fixes("kernel_errors"))
        if bad:
            return R("warn", "Kernel reports: " + ", ".join("%d %s" % (n, k) for k, n in bad.items()) + ".", raw, fixes("kernel_errors"))
        return R("pass", "No disk, hardware, OOM or GPU errors in the kernel log (14 days).", raw)
    cutoff = time.time() - 14 * 86400
    panics, crashes = [], {}
    for d in ("/Library/Logs/DiagnosticReports", os.path.expanduser("~/Library/Logs/DiagnosticReports")):
        try:
            for f in os.listdir(d):
                fp = os.path.join(d, f)
                if os.path.getmtime(fp) < cutoff:
                    continue
                if f.endswith(".panic") or f.startswith("panic-") or f.startswith("Kernel"):
                    panics.append(f)
                elif f.endswith((".ips", ".crash")):
                    n = f.split("-")[0].split("_")[0]
                    crashes[n] = crashes.get(n, 0) + 1
        except OSError:
            pass
    raw = "Kernel panics: %s\nApp crashes:\n%s" % (", ".join(panics) or "none", "\n".join("  %s: %d" % c for c in sorted(crashes.items(), key=lambda x: -x[1])))
    if panics:
        return R("fail", "%d kernel panic(s) in the last 14 days." % len(panics), raw, fixes("bsod"))
    if sum(crashes.values()) >= 10:
        return R("warn", "%d app crashes in the last 14 days." % sum(crashes.values()), raw, fixes("app_crashes"))
    return R("pass", "No kernel panics in the last 14 days.", raw)


@check("startup", "Startup programs", "What launches automatically at boot/login.", group="health")
def chk_startup():
    if IS_WIN:
        j, raw = ps(r'''@(Get-CimInstance Win32_StartupCommand | ForEach-Object { [pscustomobject]@{name="$($_.Name)"; cmd="$($_.Command)"; loc="$($_.Location)"} }) | ConvertTo-Json -Compress''')
        items = ["%-35s %s" % (e["name"], e["cmd"][:120]) for e in aslist(j)]
    elif IS_LINUX:
        rc, out = run(["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend", "--no-pager"])
        items = ["service: " + l.split()[0] for l in out.splitlines() if l.strip()]
        ad = os.path.expanduser("~/.config/autostart")
        if os.path.isdir(ad):
            items += ["autostart: " + f for f in sorted(os.listdir(ad))]
    else:
        items = []
        for d in (os.path.expanduser("~/Library/LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons"):
            if os.path.isdir(d):
                items += ["%s: %s" % (d.replace(os.path.expanduser("~"), "~"), f) for f in sorted(os.listdir(d))]
    raw = "\n".join(items) or "Nothing found."
    lim = 60 if IS_LINUX else 15
    if len(items) > lim:
        return R("warn", "%d items start automatically, which is a lot and slows down boot." % len(items), raw, fixes("startup"))
    return R("info", "%d item(s) start automatically." % len(items), raw, fixes("startup") if items else None)


# ---------------------------------------------------------------- security

@check("firewall", "Firewall", "Is the firewall on for every network profile?", group="security")
def chk_firewall():
    if IS_WIN:
        j, raw = ps(r'''@(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{name="$($_.Name)"; on="$($_.Enabled)"; inb="$($_.DefaultInboundAction)"} }) | ConvertTo-Json -Compress''')
        profs = aslist(j)
        tp, _ = ps(r'''@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct | ForEach-Object { "$($_.displayName)" }) | ConvertTo-Json -Compress''')
        third = [x for x in aslist(tp) if x]
        if not profs:
            return R("skip", "Couldn't query the firewall.", raw)
        lines = ["%-8s enabled=%s inbound=%s" % (p["name"], p["on"], p["inb"]) for p in profs] + (["Third-party firewall: " + ", ".join(third)] if third else [])
        off = [p["name"] for p in profs if p["on"] != "True"]
        if off and not third:
            return R("fail", "Windows Firewall is OFF for: %s." % ", ".join(off), "\n".join(lines), fixes("firewall"))
        if off:
            return R("pass", "Managed by %s (Windows Firewall off for %s)." % (", ".join(third), ", ".join(off)), "\n".join(lines))
        return R("pass", "Windows Firewall is on for Domain, Private and Public networks.", "\n".join(lines))
    if IS_LINUX:
        active = []
        for svc in ("ufw", "firewalld", "nftables", "iptables", "netfilter-persistent"):
            if run(["systemctl", "is-active", "--quiet", svc])[0] == 0:
                active.append(svc)
        raw = "Active firewall services: %s" % (", ".join(active) or "none")
        if is_admin():
            if shutil.which("ufw"):
                raw += "\n\n" + run(["ufw", "status", "verbose"])[1]
            if shutil.which("nft"):
                rs = run(["nft", "list", "ruleset"])[1]
                raw += "\n\nnftables rules: %d lines" % len(rs.splitlines())
                if not active and len(re.findall(r"\b(drop|reject)\b", rs)) > 0:
                    active.append("nftables rules")
        if "ufw" in active and is_admin() and "Status: inactive" in raw:
            active.remove("ufw")
        if active:
            return R("pass", "Firewall active (%s)." % ", ".join(active), raw)
        return R("warn", "No active firewall found. Fine behind a home router, risky on public Wi-Fi or with a public IP.", raw, fixes("firewall"))
    rc, out = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
    stealth = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"])[1]
    raw = out + "\n" + stealth
    if "enabled" in out.lower() and "disabled" not in out.lower():
        return R("pass", "macOS firewall is on%s." % (" (stealth mode on)" if "enabled" in stealth.lower() else ""), raw)
    return R("warn", "macOS firewall is off.", raw, fixes("firewall"))


@check("antivirus", "Antivirus & malware protection", "Real-time protection, definition age and recent detections.", group="security")
def chk_antivirus():
    if IS_WIN:
        j, raw = ps(r'''
$av=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { [pscustomobject]@{name="$($_.displayName)"; state=[int64]$_.productState} })
$mp=Get-MpComputerStatus; $d=$null
if($mp){ $d=[pscustomobject]@{rtp=[bool]$mp.RealTimeProtectionEnabled; am=[bool]$mp.AntivirusEnabled; sigage=[int64]$mp.AntivirusSignatureAge; qsage=[int64]$mp.QuickScanAge; tamper=[bool]$mp.IsTamperProtected; mode="$($mp.AMRunningMode)"} }
$thr=@(Get-MpThreat | Select-Object -First 10 | ForEach-Object { [pscustomobject]@{name="$($_.ThreatName)"; active=[bool]$_.IsActive} })
[pscustomobject]@{av=$av; mp=$d; threats=$thr} | ConvertTo-Json -Compress -Depth 4''')
        if not j:
            return R("skip", "Couldn't query Windows Security.", raw)
        avs = aslist(j.get("av"))
        lines = []
        on = []
        for a in avs:
            st = int(a.get("state") or 0)
            enabled = bool((st >> 8) & 0x10)
            current = (st & 0xFF) == 0
            lines.append("%-35s %s, definitions %s" % (a["name"], "ON" if enabled else "off", "up to date" if current else "OUT OF DATE"))
            if enabled:
                on.append((a["name"], current))
        mp = j.get("mp")
        if mp:
            lines.append("\nDefender: mode=%s real-time=%s tamper-protection=%s definitions %s days old, last quick scan %s days ago" % (
                mp["mode"], mp["rtp"], mp["tamper"], mp["sigage"], mp["qsage"] if mp["qsage"] < 100000 else "never"))
        thr = aslist(j.get("threats"))
        if thr:
            lines.append("\nDetections: " + ", ".join("%s%s" % (t["name"], " (ACTIVE)" if t["active"] else "") for t in thr))
        raw = "\n".join(lines)
        if any(t["active"] for t in thr):
            return R("fail", "Active threat detected: %s." % ", ".join(t["name"] for t in thr if t["active"]), raw, fixes("threats"))
        if not on and not (mp and mp.get("rtp")):
            return R("fail", "No antivirus has real-time protection turned on.", raw, fixes("av_off"))
        if any(not c for _, c in on) or (mp and mp.get("rtp") and mp.get("sigage", 0) > 7):
            return R("warn", "Protection is on but definitions are out of date.", raw, fixes("av_sigs"))
        names = ", ".join(n for n, _ in on) or "Microsoft Defender"
        extra = " Past detections: %s." % ", ".join(t["name"] for t in thr[:3]) if thr else ""
        return R("pass", "%s active with current definitions.%s" % (names, extra), raw, fixes("threats") if thr else None)
    if IS_LINUX:
        clam = shutil.which("clamscan") or shutil.which("clamdscan")
        return R("info", "No standard AV on Linux%s. Keeping packages updated and not running untrusted code matter more." % (" (ClamAV installed)" if clam else ""))
    gk = run(["spctl", "--status"])[1]
    sip = run(["csrutil", "status"])[1]
    raw = "Gatekeeper: %s\nSIP: %s\n(XProtect malware scanning is built in and updates automatically.)" % (gk, sip)
    probs = []
    if "enabled" not in gk:
        probs.append("Gatekeeper is off")
    if "enabled" not in sip.lower():
        probs.append("System Integrity Protection is off")
    if probs:
        return R("fail", "; ".join(probs) + ".", raw, fixes("hardening_mac"))
    return R("pass", "Gatekeeper, SIP and XProtect are on.", raw)


BL = {1: "On", 2: "Off", 3: "Encrypting", 4: "Decrypting", 5: "Suspended", 6: "On (locked)"}


@check("encryption", "Disk encryption", "BitLocker / Device Encryption, LUKS or FileVault.", group="security")
def chk_encryption():
    if IS_WIN:
        j, raw = ps(r'''
$sh=New-Object -ComObject Shell.Application
@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { [pscustomobject]@{drive=$_.DeviceID; bl=$sh.NameSpace($_.DeviceID+'\').Self.ExtendedProperty('System.Volume.BitLockerProtection')} }) | ConvertTo-Json -Compress''')
        vols = aslist(j)
        if not vols:
            return R("skip", "Couldn't query BitLocker status.", raw)
        lines = ["%s  %s" % (v["drive"], BL.get(v.get("bl"), "not supported / unknown")) for v in vols]
        sysd = (os.environ.get("SystemDrive") or "C:").upper()
        sv = next((v for v in vols if v["drive"].upper() == sysd), vols[0])
        state = BL.get(sv.get("bl"))
        if state in ("On", "On (locked)", "Encrypting"):
            return R("pass", "System drive %s is encrypted (%s)." % (sv["drive"], state), "\n".join(lines))
        if state == "Suspended":
            return R("warn", "BitLocker on %s is suspended, so the drive isn't protected right now." % sv["drive"], "\n".join(lines), fixes("encryption"))
        return R("warn", "System drive %s is not encrypted." % sv["drive"], "\n".join(lines), fixes("encryption"))
    if IS_LINUX:
        src = run(["findmnt", "-no", "SOURCE", "/"])[1].strip()
        chain = run(["lsblk", "-s", "-no", "NAME,TYPE,FSTYPE", src])[1] if src.startswith("/dev") else ""
        raw = "Root filesystem: %s\n%s" % (src, chain)
        if re.search(r"\bcrypt\b|crypto_LUKS", chain):
            return R("pass", "Root filesystem is on an encrypted (LUKS) volume.", raw)
        if not chain:
            return R("info", "Couldn't determine encryption for %s." % (src or "/"), raw)
        return R("warn", "Root filesystem is not encrypted.", raw, fixes("encryption"))
    out = run(["fdesetup", "status"])[1]
    if "On" in out:
        return R("pass", "FileVault is on.", out)
    return R("warn", "FileVault is off: the disk isn't encrypted.", out, fixes("encryption"))


@check("updates", "OS updates", "Are security updates being installed?", group="security")
def chk_updates():
    if IS_WIN:
        j, raw = ps(r'''
$h=@(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 5 | ForEach-Object { [pscustomobject]@{kb=$_.HotFixID; date=$_.InstalledOn.ToString('yyyy-MM-dd'); days=[int]((Get-Date)-$_.InstalledOn).TotalDays} })
$rb=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
[pscustomobject]@{hot=$h; reboot=[bool]$rb} | ConvertTo-Json -Compress -Depth 3''')
        hot = aslist((j or {}).get("hot"))
        if not hot:
            return R("skip", "Couldn't read update history.", raw)
        lines = ["%s  %s" % (h["date"], h["kb"]) for h in hot]
        days = hot[0]["days"]
        reb = (j or {}).get("reboot")
        fx = fixes("updates") + (fixes("reboot") if reb else [])
        tail = " A restart is pending to finish installing." if reb else ""
        if days > 75:
            return R("fail", "Last update installed %d days ago. This PC is missing security patches.%s" % (days, tail), "\n".join(lines), fx)
        if days > 40 or reb:
            return R("warn", "Last update installed %d days ago.%s" % (days, tail), "\n".join(lines), fx)
        return R("pass", "Up to date: last update installed %d days ago (%s)." % (days, hot[0]["kb"]), "\n".join(lines))
    if IS_LINUX:
        reb = os.path.exists("/var/run/reboot-required")
        if shutil.which("apt"):
            rc, out = run(["apt", "list", "--upgradable"], 60)
            pk = [l for l in out.splitlines() if "/" in l and "upgradable" in l]
            secn = len([l for l in pk if "-security" in l])
            try:
                age = (time.time() - os.path.getmtime("/var/lib/apt/lists")) / 86400
            except OSError:
                age = None
            raw = "\n".join(pk[:60]) + ("\n\nPackage lists last refreshed %.0f days ago." % age if age is not None else "")
            stale = " (package lists are %.0f days old, so run apt update)" % age if age and age > 7 else ""
            if secn:
                return R("fail", "%d security update(s) pending (%d total)%s." % (secn, len(pk), stale), raw, fixes("updates"))
            if len(pk) > 0 or stale or reb:
                bits = (["%d update(s) pending" % len(pk)] if pk else ["No known pending updates"]) + ([stale.strip(" ()")] if stale else []) + (["restart required"] if reb else [])
                return R("warn", ", but ".join(bits[:2]) + (", " + bits[2] if len(bits) > 2 else "") + ".", raw, fixes("updates") + (fixes("reboot") if reb else []))
            return R("pass", "All packages up to date.", raw)
        if shutil.which("dnf"):
            rc, out = run(["dnf", "check-update", "-q", "--cacheonly"], 90)
            pk = [l for l in out.splitlines() if l.strip() and not l.startswith(("Last metadata", "Obsoleting"))]
            if rc == 100 and pk:
                return R("warn", "%d update(s) pending." % len(pk), "\n".join(pk[:60]), fixes("updates"))
            return R("pass", "No pending updates in the local cache.", out)
        if shutil.which("checkupdates"):
            rc, out = run(["checkupdates"], 90)
            pk = [l for l in out.splitlines() if l.strip()]
            if pk:
                return R("warn", "%d update(s) pending." % len(pk), out, fixes("updates"))
            return R("pass", "All packages up to date.", out)
        return R("info", "Unknown package manager. Check updates manually.")
    rc, out = run(["softwareupdate", "-l"], 120)
    if "No new software available" in out:
        return R("pass", "macOS is up to date.", out)
    items = re.findall(r"\* Label: (.+)", out)
    if items:
        return R("warn", "%d update(s) available: %s" % (len(items), ", ".join(items[:3])), out, fixes("updates"))
    return R("info", "Couldn't determine update status.", out)


RISKY_PORTS = {21: "FTP", 23: "Telnet", 69: "TFTP", 512: "rexec", 513: "rlogin", 514: "rsh", 1433: "MS SQL", 2375: "Docker API (unencrypted!)",
               3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5555: "Android ADB", 5800: "VNC (web)", 5900: "VNC", 6379: "Redis",
               9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB", 1883: "MQTT", 8080: "HTTP alt / proxy", 873: "rsync"}
WIN_NORMAL = {135, 139, 445, 5040, 7680, 5357, 2869}


def _listeners():
    out = []
    if IS_WIN:
        j, raw = ps(r'''
$p=@{}; Get-Process | ForEach-Object { $p[[int]$_.Id]=$_.ProcessName }
@(Get-NetTCPConnection -State Listen | ForEach-Object { [pscustomobject]@{addr="$($_.LocalAddress)"; port=[int]$_.LocalPort; proc=$p[[int]$_.OwningProcess]} }) | ConvertTo-Json -Compress''')
        for e in aslist(j):
            out.append((e["addr"], e["port"], e.get("proc") or "?"))
    elif IS_LINUX and not shutil.which("ss"):
        for fn, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
            for line in rd(fn).splitlines()[1:]:
                p = line.split()
                if len(p) > 3 and p[3] == "0A":
                    hexip, hexport = p[1].split(":")
                    raw = bytes.fromhex(hexip)
                    if v6:
                        ip = str(ipaddress.IPv6Address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))))
                    else:
                        ip = socket.inet_ntoa(raw[::-1])
                    out.append((ip, int(hexport, 16), "?"))
    elif IS_LINUX:
        rc, txt = run(["ss", "-tlnpH"])
        if rc != 0:
            rc, txt = run(["ss", "-tlnp"])
        for line in txt.splitlines():
            p = line.split()
            if len(p) >= 4 and p[0] == "LISTEN":
                addr, _, port = p[3].rpartition(":")
                m = re.search(r'\(\("([^"]+)"', line)
                if port.isdigit():
                    out.append((addr.strip("[]").split("%")[0], int(port), m.group(1) if m else "?"))
    else:
        rc, txt = run(["netstat", "-anv", "-p", "tcp"])
        for line in txt.splitlines():
            p = line.split()
            if len(p) >= 6 and "LISTEN" in line and p[0].startswith("tcp"):
                addr, _, port = p[3].rpartition(".")
                if port.isdigit():
                    out.append((addr, int(port), "?"))
    return sorted(set(out), key=lambda x: (x[1], x[0]))


def _exposed(addr):
    a = addr.strip("[]").split("%")[0]
    if a in ("0.0.0.0", "::", "*", ""):
        return True
    try:
        return not ipaddress.ip_address(a).is_loopback
    except ValueError:
        return True


@check("listening", "Exposed services", "Programs accepting network connections from other devices.", group="security")
def chk_listening():
    ls = _listeners()
    if not ls:
        return R("skip", "Couldn't list listening ports.")
    exposed = [l for l in ls if _exposed(l[0])]
    lines = ["%-6s %-40s %-24s %s" % ("PORT", "ADDRESS", "PROGRAM", "")] + [
        "%-6d %-40s %-24s %s" % (p, a, pr, ("EXPOSED  " if _exposed(a) else "local    ") + RISKY_PORTS.get(p, "")) for a, p, pr in ls]
    raw = "\n".join(lines) + ("" if is_admin() or IS_WIN else "\n\n(Process names for other users' services need admin.)")
    risky = sorted({(p, pr) for a, p, pr in exposed if p in RISKY_PORTS and not (IS_WIN and p in WIN_NORMAL)})
    interesting = sorted({p for a, p, pr in exposed if not (IS_WIN and (p in WIN_NORMAL or p >= 49152))})
    if risky:
        return R("warn", "Risky services reachable from the network: %s." % ", ".join("%d %s (%s)" % (p, RISKY_PORTS[p], pr) for p, pr in risky),
                 raw, fixes("listening"))
    if interesting:
        return R("info", "%d port(s) open to the network: %s. Nothing high-risk." % (len(interesting), ", ".join(map(str, interesting[:12]))), raw, fixes("listening"))
    return R("pass", "No services exposed to the network beyond OS defaults.", raw)


@check("hardening", "System hardening", "Remote access, UAC/SSH settings, Secure Boot, risky accounts.", group="security")
def chk_hardening():
    bad, meh, good = [], [], []
    if IS_WIN:
        j, raw = ps(r'''
$ts=(Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
$nla=(Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication
$uac=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$sb=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State').UEFISecureBootEnabled
$f=Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol
if($f){ $smb1="$($f.State)" } else { $drv=Get-CimInstance Win32_SystemDriver -Filter "Name='mrxsmb10'"; $smb1=$(if($drv -and $drv.StartMode -ne 'Disabled'){'Enabled'}else{'Disabled'}) }
$u=@(Get-LocalUser | Where-Object { $_.SID.Value -match '-50[01]$' } | ForEach-Object { [pscustomobject]@{name=$_.Name; sid=$_.SID.Value; on=[bool]$_.Enabled} })
$adm=@(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { "$($_.Name)" })
[pscustomobject]@{rdp=($ts -eq 0); nla=$nla; uac=$uac.EnableLUA; prompt=$uac.ConsentPromptBehaviorAdmin; sb=$sb; smb1=$smb1; users=$u; admins=$adm} | ConvertTo-Json -Compress -Depth 3''')
        if not j:
            return R("skip", "Couldn't read security settings.", raw)
        if j.get("rdp"):
            (bad if j.get("nla") == 0 else meh).append("Remote Desktop is enabled%s" % (" WITHOUT Network Level Authentication" if j.get("nla") == 0 else ""))
        else:
            good.append("Remote Desktop off")
        if j.get("uac") == 0:
            bad.append("UAC is disabled")
        elif j.get("prompt") == 0:
            meh.append("UAC set to never notify")
        else:
            good.append("UAC on")
        if j.get("sb") == 1:
            good.append("Secure Boot on")
        elif j.get("sb") == 0:
            meh.append("Secure Boot is off")
        if j.get("smb1") == "Enabled":
            bad.append("SMBv1 is enabled (WannaCry-era protocol)")
        else:
            good.append("SMBv1 off")
        for u in aslist(j.get("users")):
            if u["on"]:
                meh.append("built-in %s account '%s' is enabled" % ("Guest" if u["sid"].endswith("-501") else "Administrator", u["name"]))
        admins = aslist(j.get("admins"))
        raw = "Admins: %s\n%s" % (", ".join(admins) or "?", json.dumps(j, indent=1))
        fx = fixes("hardening_win")
    elif IS_LINUX:
        lines = []
        uid0 = [l.split(":")[0] for l in rd("/etc/passwd").splitlines() if l.count(":") >= 3 and l.split(":")[2] == "0" and l.split(":")[0] != "root"]
        if uid0:
            bad.append("accounts with root UID: %s" % ", ".join(uid0))
        if is_admin():
            empty = [l.split(":")[0] for l in rd("/etc/shadow").splitlines() if l.count(":") > 1 and l.split(":")[1] == ""]
            if empty:
                bad.append("accounts with NO password: %s" % ", ".join(empty))
        ssh_on = any(run(["systemctl", "is-active", "--quiet", s])[0] == 0 for s in ("ssh", "sshd"))
        if ssh_on:
            cfg = {}
            files = ["/etc/ssh/sshd_config"] + sorted(os.path.join("/etc/ssh/sshd_config.d", f) for f in (os.listdir("/etc/ssh/sshd_config.d") if os.path.isdir("/etc/ssh/sshd_config.d") else []) if f.endswith(".conf"))
            text = "\n".join(rd(f) for f in sorted(files[1:]) + files[:1])
            for line in text.splitlines():
                p = line.split()
                if len(p) >= 2 and not p[0].startswith("#") and p[0].lower() not in cfg:
                    cfg[p[0].lower()] = p[1].lower()
            if cfg.get("permitrootlogin") == "yes":
                bad.append("SSH allows root login with password")
            if cfg.get("passwordauthentication", "yes") == "yes":
                meh.append("SSH server running with password login enabled")
            else:
                good.append("SSH key-only")
            lines.append("sshd: %s" % cfg)
        else:
            good.append("no SSH server running")
        sb = run(["mokutil", "--sb-state"])[1] if shutil.which("mokutil") else ""
        if "enabled" in sb.lower():
            good.append("Secure Boot on")
        elif "disabled" in sb.lower():
            meh.append("Secure Boot is off")
        sudoers = re.search(r"^(sudo|wheel):[^:]*:\d+:(.*)$", rd("/etc/group"), re.M)
        lines.append("Admin (sudo/wheel) users: %s" % (sudoers.group(2) if sudoers else "?"))
        raw = "\n".join(lines)
        fx = fixes("hardening_linux")
    else:
        auto = run(["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticallyInstallMacOSUpdates"])[1]
        if auto.strip() == "0":
            meh.append("automatic macOS updates are off")
        lst = _listeners()
        if any(p == 22 for a, p, _ in lst):
            meh.append("Remote Login (SSH) is on")
        if any(p == 5900 for a, p, _ in lst):
            meh.append("Screen Sharing (VNC) is on")
        raw = "Auto-install macOS updates: %s" % (auto or "default")
        fx = fixes("hardening_mac") + fixes("listening")
    raw = "Good: %s\nWarnings: %s\nProblems: %s\n\n%s" % (", ".join(good) or "-", ", ".join(meh) or "-", ", ".join(bad) or "-", raw)
    if bad:
        return R("fail", "; ".join(bad + meh) + ".", raw, fx)
    if meh:
        return R("warn", "; ".join(meh) + ".", raw, fx)
    return R("pass", "No risky settings found (%s)." % ", ".join(good), raw)


# ---------------------------------------------------------------- device: temps, drivers, apps, remote tools, persistence

FIXES.update({
    "temps": {"all": ["Clean dust out of the vents and fans (compressed air), and make sure air can get in, so not on a bed or carpet for laptops.",
                      "Check the fans actually spin; replace thermal paste on older machines (3+ years).",
                      "Close whatever is using the CPU (see the CPU check); for laptops, a cooling pad helps."],
              "win": ["Exact per-core temperatures and fan speeds: HWiNFO or LibreHardwareMonitor (free)."]},
    "drivers": {"win": ["Get current drivers from the PC/motherboard/laptop maker's support page (or Intel/AMD/NVIDIA directly for GPU, Wi-Fi and chipset).",
                        "Settings > Windows Update > Advanced options > Optional updates > Driver updates.",
                        "Avoid third-party 'driver updater' tools; they're a common source of adware."],
                "linux": ["Drivers come with the kernel: install updates and reboot (`sudo apt full-upgrade`), or install a newer HWE kernel on LTS releases."]},
    "appupdates": {"win": ["Update everything at once: `winget upgrade --all` (there's a one-click fix). Some installers will show their own prompts."],
                   "linux": ["Flatpak: `flatpak update`; Snap: `sudo snap refresh`"],
                   "mac": ["Homebrew: `brew upgrade`; App Store: open App Store > Updates."]},
    "remotetools": {"all": ["Remote-access tools are legitimate, but they're also the #1 tool of tech-support scammers and are often left behind after a scam call.",
                            "If you (or your IT) didn't install one on purpose, uninstall it and change passwords for email and banking from a different device.",
                            "If you keep one: set a strong unattended-access password with 2FA, and disable unattended access if you don't need it."],
                    "win": ["Uninstall: Settings > Apps > Installed apps. Portable versions (not installed) run from Downloads/Desktop, so delete the file and end the process in Task Manager."]},
    "persistence": {"all": ["Review each flagged entry: do you recognise the program? Search the file name and path online.",
                            "High-severity entries (encoded PowerShell, scripts from Temp/Public, WMI consumers, LD_PRELOAD) are common malware patterns, so investigate before rebooting."],
                    "win": ["Remove an entry with Sysinternals Autoruns (free, from Microsoft), which shows and disables every autostart location.",
                            "Run a full scan plus Microsoft Defender Offline scan (admin PowerShell: `Start-MpWDOScan`)."],
                    "linux": ["Inspect: `systemctl cat <unit>`, `crontab -l`, `sudo cat /etc/ld.so.preload`; remove what you don't recognise."],
                    "mac": ["Inspect plists in ~/Library/LaunchAgents and /Library/Launch*: `launchctl list`; remove with `launchctl bootout` then delete the plist."]},
})


@check("temps", "Temperatures & fans", "CPU/GPU/drive temperatures and fan speeds where the OS exposes them.", group="health")
def chk_temps():
    sens = []  # (kind, name, °C)
    fans = []
    if IS_WIN:
        j, raw = ps(r'''
$z=@(Get-CimInstance Win32_PerfFormattedData_Counters_ThermalZoneInformation | ForEach-Object { [pscustomobject]@{name="$($_.Name)"; c=[math]::Round($_.Temperature - 273.15,1)} })
$a=@(Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature | ForEach-Object { [pscustomobject]@{name="$($_.InstanceName)"; c=[math]::Round($_.CurrentTemperature/10 - 273.15,1)} })
[pscustomobject]@{zones=$z; acpi=$a} | ConvertTo-Json -Compress -Depth 3''')
        for z in aslist((j or {}).get("zones")) + aslist((j or {}).get("acpi")):
            c = z.get("c")
            if isinstance(c, (int, float)) and 5 < c < 125:
                sens.append(("ACPI", "Thermal zone %s" % re.sub(r"^\\_TZ\.|_0$", "", z.get("name") or "").strip("\\"), c))
    elif IS_LINUX:
        base = "/sys/class/hwmon"
        for h in sorted(os.listdir(base)) if os.path.isdir(base) else []:
            hp = os.path.join(base, h)
            name = rd(hp + "/name")
            kind = ("CPU" if name in ("coretemp", "k10temp", "zenpower", "cpu_thermal", "soc_thermal") else "GPU" if name in ("amdgpu", "nouveau", "radeon", "i915")
                    else "Drive" if name in ("nvme", "drivetemp") else "Board")
            for f in sorted(os.listdir(hp)):
                m = re.match(r"temp(\d+)_input$", f)
                if m:
                    try:
                        c = int(rd(os.path.join(hp, f)) or 0) / 1000.0
                    except ValueError:
                        continue
                    if 5 < c < 125:
                        sens.append((kind, "%s %s" % (name, rd("%s/temp%s_label" % (hp, m.group(1))) or "#" + m.group(1)), round(c, 1)))
                m = re.match(r"fan(\d+)_input$", f)
                if m:
                    try:
                        fans.append(("%s fan %s" % (name, rd("%s/fan%s_label" % (hp, m.group(1))) or m.group(1)), int(rd(os.path.join(hp, f)) or 0)))
                    except ValueError:
                        pass
        raw = ""
    else:
        raw = run(["pmset", "-g", "therm"])[1]
        lim = re.search(r"CPU_Speed_Limit\s*=\s*(\d+)", raw)
        if lim and int(lim.group(1)) < 100:
            return R("warn", "The Mac is thermally throttling (CPU limited to %s%% speed)." % lim.group(1), raw, fixes("temps"))
        if "warning level" in raw.lower() and "no thermal warning" not in raw.lower():
            return R("warn", "macOS reports a thermal warning.", raw, fixes("temps"))
    if shutil.which("nvidia-smi"):
        rc, out = run(["nvidia-smi", "--query-gpu=name,temperature.gpu,fan.speed", "--format=csv,noheader,nounits"])
        for line in out.splitlines():
            p = [x.strip() for x in line.split(",")]
            if len(p) >= 2 and p[1].isdigit():
                sens.append(("GPU", p[0], float(p[1])))
                if len(p) > 2 and p[2].isdigit():
                    fans.append((p[0] + " fan", "%s%%" % p[2]))
    if IS_MAC and not sens:
        return R("pass", "No thermal throttling reported.", raw)
    if not sens:
        return R("info", "This system doesn't expose temperature sensors to Windows without extra tools (normal on many PCs)." if IS_WIN
                 else "No temperature sensors found (VMs and some hardware don't expose them).", raw, fixes("temps") if IS_WIN else None)
    lines = ["%-6s %-40s %5.1f °C" % s for s in sorted(sens, key=lambda x: -x[2])] + ([""] + ["%-46s %s" % (n, "%s RPM" % v if isinstance(v, int) else v) for n, v in fans] if fans else [])
    if IS_WIN:
        lines.append("\n(ACPI thermal zones are motherboard estimates, not exact CPU core temperatures.)")
    hot = max(sens, key=lambda s: s[2])
    limits = {"CPU": (85, 95), "GPU": (85, 92), "Drive": (65, 75), "Board": (80, 90), "ACPI": (80, 90)}
    w, f = limits.get(hot[0], (85, 95))
    stuck = [n for n, v in fans if v == 0]
    data = {"max_c": hot[2]}
    summ = "Hottest: %s %.0f °C" % (hot[1], hot[2])
    if hot[2] >= f:
        return R("fail", summ + ". That's dangerously hot and will throttle or shut down.", "\n".join(lines), fixes("temps"), data)
    if hot[2] >= w:
        return R("warn", summ + ". Running hot.", "\n".join(lines), fixes("temps"), data)
    if stuck and hot[2] >= 60:
        return R("warn", summ + ", and a fan reports 0 RPM (%s)." % ", ".join(stuck), "\n".join(lines), fixes("temps"), data)
    return R("pass", summ + ", which is normal." + (" Fans: %s." % ", ".join("%s %s" % (n.split()[-1], v) for n, v in fans[:3]) if fans else ""), "\n".join(lines), data=data)


@check("drivers", "Driver age", "Very old network, graphics and storage drivers.", group="health")
def chk_drivers():
    if IS_WIN:
        j, raw = ps(r'''@(Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceClass -in @('NET','DISPLAY','SCSIADAPTER','HDC','BLUETOOTH','MEDIA') -and $_.DriverDate } | ForEach-Object { [pscustomobject]@{name="$($_.DeviceName)"; cls="$($_.DeviceClass)"; ver="$($_.DriverVersion)"; date=$_.DriverDate.ToString('yyyy-MM-dd'); prov="$($_.DriverProviderName)"} }) | ConvertTo-Json -Compress''', timeout=60)
        drv = aslist(j)
        if not drv:
            return R("skip", "Couldn't list drivers.", raw)
        now = time.time()
        rows, old = [], []
        for d in drv:
            try:
                age = (now - time.mktime(time.strptime(d["date"], "%Y-%m-%d"))) / 86400 / 365.25
            except (ValueError, KeyError):
                continue
            inbox = (d.get("prov") or "").lower().startswith("microsoft")
            rows.append("%-6s %-48s %-18s %s  %-12s %s" % (d["cls"], (d["name"] or "?")[:48], d["ver"], d["date"], "(%.1f y)" % age, d.get("prov") or ""))
            limit = 3 if d["cls"] in ("NET", "DISPLAY", "SCSIADAPTER", "HDC") else 5
            if not inbox and age > limit and not re.search(r"virtual|miniport|hyper-v|vmware|tap-windows|wintun|wireguard", d["name"] or "", re.I):
                old.append((d["name"], age, d["cls"]))
        raw = "\n".join(sorted(rows))
        if old:
            old.sort(key=lambda x: -x[1])
            return R("warn", "%d outdated driver(s): %s." % (len(old), "; ".join("%s (%.0f years old)" % (n, a) for n, a, _ in old[:3])), raw, fixes("drivers"))
        return R("pass", "Network, graphics and storage drivers are reasonably current (%d checked)." % len(rows), raw)
    if IS_LINUX:
        v = run(["uname", "-v"])[1]
        m = re.search(r"(\w{3})\s+(\w{3})\s+(\d+)\s+[\d:]+\s+\w+\s+(\d{4})", v)
        raw = "Kernel %s\n%s" % (platform.release(), v)
        if m:
            try:
                built = time.mktime(time.strptime("%s %s %s" % (m.group(2), m.group(3), m.group(4)), "%b %d %Y"))
                age = (time.time() - built) / 86400
                if age > 400:
                    return R("warn", "The kernel (which includes the drivers) was built %d days ago." % age, raw, fixes("drivers"))
                return R("pass", "Kernel %s built %d days ago." % (platform.release(), age), raw)
            except ValueError:
                pass
        return R("info", "Kernel %s. Drivers ship with the kernel." % platform.release(), raw)
    return R("info", "On macOS, drivers are updated together with macOS.")


def _winget_table(out):
    lines = [l.split("\r")[-1].rstrip() for l in out.splitlines()]
    dash = next((i for i, l in enumerate(lines) if re.fullmatch(r"-{10,}", l.strip())), None)
    if dash is None or dash == 0:
        return []
    hdr = lines[dash - 1]
    starts = [m.start() for m in re.finditer(r"\S+", hdr)]
    rows = []
    for l in lines[dash + 1:]:
        if not l.strip() or re.match(r"^\d+ ", l.strip()) and len(l.split()) < 6 and not l.startswith(" "):
            break
        cols = [l[a:b].strip() for a, b in zip(starts, starts[1:] + [None])]
        if len(cols) >= 4 and cols[1]:
            rows.append(cols)
    return rows


@check("appupdates", "App updates", "Installed apps with newer versions available.", group="health")
def chk_appupdates():
    if IS_WIN:
        if not shutil.which("winget"):
            return R("info", "winget isn't available, so app updates can't be checked (install 'App Installer' from the Microsoft Store).")
        rc, out = run(["winget", "upgrade", "--include-unknown", "--accept-source-agreements", "--disable-interactivity"], 120)
        rows = _winget_table(out)
        if not rows:
            if re.search(r"-{10,}", out) or rc == 0:
                return R("pass", "All apps installed via winget-supported installers are up to date.", out[-1500:])
            return R("skip", "Couldn't read winget output.", out[-1500:])
        raw = "\n".join("%-45s %-20s -> %s" % (r[0][:45], r[2], r[3]) for r in rows)
        return R("warn" if len(rows) >= 5 else "info", "%d app update(s) available: %s%s." % (len(rows), ", ".join(r[0] for r in rows[:4]), "…" if len(rows) > 4 else ""), raw, fixes("appupdates"))
    if IS_LINUX:
        items = []
        if shutil.which("flatpak"):
            items += ["flatpak: " + l for l in run(["flatpak", "remote-ls", "--updates", "--columns=application"], 60)[1].splitlines() if l.strip()]
        if shutil.which("snap"):
            items += ["snap: " + l.split()[0] for l in run(["snap", "refresh", "--list"], 60)[1].splitlines()[1:] if l.strip() and not l.startswith("All snaps")]
        if not items:
            return R("pass", "No Flatpak/Snap updates pending (system packages are covered by the OS updates check).")
        return R("info", "%d Flatpak/Snap update(s) available." % len(items), "\n".join(items), fixes("appupdates"))
    if shutil.which("brew"):
        out = run(["brew", "outdated"], 90)[1]
        items = [l for l in out.splitlines() if l.strip()]
        if items:
            return R("info", "%d Homebrew package(s) outdated." % len(items), out, fixes("appupdates"))
        return R("pass", "Homebrew packages are up to date.")
    return R("info", "Check App Store > Updates for app updates.")


REMOTE_TOOLS = [("AnyDesk", r"anydesk"), ("TeamViewer", r"teamviewer"), ("RustDesk", r"rustdesk"), ("UltraViewer", r"ultraviewer"),
                ("ScreenConnect / ConnectWise", r"screenconnect|connectwise control"), ("Splashtop", r"splashtop"), ("LogMeIn", r"logmein"),
                ("GoTo Resolve / GoToAssist", r"gotoassist|goto ?resolve"), ("Supremo", r"supremo"), ("Ammyy Admin", r"ammyy"), ("AeroAdmin", r"aeroadmin"),
                ("RemotePC", r"remotepc"), ("Zoho Assist", r"zoho ?assist|zohomeeting"), ("Chrome Remote Desktop", r"chrome remote desktop|remoting_host"),
                ("DWService", r"dwagent|dwservice"), ("Radmin", r"radmin"), ("VNC server", r"realvnc|tightvnc|ultravnc|tigervnc|winvnc|vncserver|x11vnc|vino-server"),
                ("Atera", r"atera"), ("NinjaOne", r"ninjarmm|ninjaone"), ("Action1", r"action1"), ("MeshCentral", r"meshagent|meshcentral"),
                ("NetSupport", r"netsupport|client32\.exe"), ("Remote Utilities", r"remote utilities|rutserv|rfusclient"), ("SimpleHelp", r"simplehelp|simple-help"),
                ("Parsec", r"parsec"), ("Kaseya", r"kaseya|agentmon"), ("N-able / Take Control", r"n-able|n-central|basupsrvc"), ("Tactical RMM", r"tacticalrmm|tacticalagent"),
                ("GNOME Remote Desktop", r"gnome-remote-desktop")]


@check("remotetools", "Remote-access tools", "AnyDesk, TeamViewer, ScreenConnect & co. (scammers' favourites), installed or running.", group="security")
def chk_remotetools():
    inst, procs, svcs, recent = [], [], [], []
    if IS_WIN:
        j, raw = ps(r'''
$p='HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
$apps=@(Get-ItemProperty $p -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object { [pscustomobject]@{n="$($_.DisplayName)"; v="$($_.DisplayVersion)"; d="$($_.InstallDate)"} })
$procs=@(Get-Process | ForEach-Object { "$($_.ProcessName)" } | Sort-Object -Unique)
$svcs=@(Get-CimInstance Win32_Service | ForEach-Object { "$($_.Name)|$($_.DisplayName)|$($_.State)" })
[pscustomobject]@{apps=$apps; procs=$procs; svcs=$svcs} | ConvertTo-Json -Compress -Depth 3''', timeout=60)
        if not j:
            return R("skip", "Couldn't list installed software.", raw)
        apps = aslist(j.get("apps"))
        inst = ["%s %s" % (a["n"], a.get("v") or "") for a in apps]
        procs = aslist(j.get("procs"))
        svcs = aslist(j.get("svcs"))
        cutoff = time.strftime("%Y%m%d", time.localtime(time.time() - 14 * 86400))
        recent = sorted({"%s (%s)" % (a["n"], a["d"]) for a in apps if re.fullmatch(r"\d{8}", a.get("d") or "") and a["d"] >= cutoff})
    else:
        procs = [l.strip() for l in run(["ps", "-eo", "comm="] if IS_LINUX else ["ps", "-Aco", "comm="])[1].splitlines() if l.strip()]
        if IS_MAC and os.path.isdir("/Applications"):
            inst = os.listdir("/Applications")
        for b in ("anydesk", "teamviewer", "rustdesk", "x11vnc", "dwagent", "meshagent"):
            if shutil.which(b):
                inst.append(b)
    found = []
    for name, rx in REMOTE_TOOLS:
        r = re.compile(rx, re.I)
        i = [x for x in inst if r.search(x)]
        p = [x for x in procs if r.search(x)]
        s = [x.split("|")[1] + " (" + x.split("|")[2] + ")" for x in svcs if r.search(x)]
        if i or p or s:
            found.append((name, bool(p or any("(Running)" in x for x in s)), i, p, s))
    lines = []
    for name, running, i, p, s in found:
        lines.append("%s%s" % (name, "  [RUNNING]" if running else ""))
        lines += ["   installed: " + x for x in i[:3]] + ["   process:   " + x for x in p[:3]] + ["   service:   " + x for x in s[:3]]
    if recent:
        lines += ["", "Installed in the last 14 days:"] + ["   " + x for x in recent[:30]]
    raw = "\n".join(lines) or "None found."
    if found:
        names = ", ".join(n + (" (running)" if r else "") for n, r, *_ in found)
        return R("warn", "Remote-access software found: %s. Fine if you use it, but a red flag if you don't remember installing it." % names, raw, fixes("remotetools"))
    return R("pass", "No remote-access tools installed or running." + (" %d app(s) installed in the last 14 days (see raw output)." % len(recent) if recent else ""), raw)


SUS_PATH = re.compile(r"\\(AppData\\Local\\Temp|Windows\\Temp|Users\\Public|Downloads)\\|\\AppData\\Roaming\\[^\\]+\.(exe|dll|vbs|js|ps1|bat|cmd)\b|\\Temp\\[^\\]+\.(exe|dll|vbs|js|ps1|bat|cmd)\b", re.I)
MED_RX = re.compile(r"-w(indowstyle)?\s+h(idden)?\b|-ExecutionPolicy\s+Bypass.*-File\s+\S*\\(Temp|AppData|Users\\Public)\\", re.I)
HIGH_RX = re.compile(r"-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|FromBase64String|DownloadString|DownloadFile|Invoke-WebRequest|\biwr\b|\biex\b|Invoke-Expression|"
                     r"mshta(\.exe)?\s+(http|javascript|vbscript)|rundll32(\.exe)?\s+javascript|regsvr32.*/i:http|certutil.*-urlcache|"
                     r"bitsadmin.*/transfer|(wscript|cscript)(\.exe)?\s+.*\\(Temp|Public|AppData)\\|curl\s.*\|\s*(ba)?sh|wget\s.*\|\s*(ba)?sh|base64\s+-d|/dev/tcp/|nc\s+-e", re.I)


@check("persistence", "Autostart & persistence", "Malware-style autostart entries: Run keys, startup folder, scheduled tasks, services, WMI, cron, LaunchAgents.", group="security")
def chk_persistence():
    entries = []  # (source, name, cmd)
    if IS_WIN:
        j, raw = ps(r'''
$out=New-Object System.Collections.ArrayList
function Add($src,$name,$cmd){ [void]$out.Add([pscustomobject]@{src="$src"; name="$name"; cmd="$cmd"}) }
foreach($k in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'){
  $p=Get-ItemProperty $k -ErrorAction SilentlyContinue
  if($p){ $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { Add ('Registry '+$k) $_.Name $_.Value } } }
foreach($d in "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup","$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"){
  Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { Add 'Startup folder' $_.Name $_.FullName } }
Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } | ForEach-Object { $t=$_; foreach($a in @($t.Actions)){ if($a.Execute){ Add 'Scheduled task' ($t.TaskPath+$t.TaskName) ("$($a.Execute) $($a.Arguments)") } } }
Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.PathName -and $_.StartMode -ne 'Disabled' -and $_.PathName -notmatch '(?i)\\Windows\\(system32|SysWOW64|Microsoft\.NET|servicing|WinSxS)\\' } | ForEach-Object { Add 'Service' $_.Name $_.PathName }
Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue | ForEach-Object { Add 'WMI consumer' $_.Name $_.CommandLineTemplate }
Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer -ErrorAction SilentlyContinue | ForEach-Object { Add 'WMI script consumer' $_.Name ("$($_.ScriptFileName) " + ("$($_.ScriptText)" -replace '\s+',' ')) }
ConvertTo-Json -InputObject @($out.ToArray()) -Compress''', timeout=90)
        entries = [(e["src"], e["name"], e["cmd"]) for e in aslist(j)]
        if j is None and not entries:
            return R("skip", "Couldn't enumerate autostart locations.", raw)
    elif IS_LINUX:
        pre = rd("/etc/ld.so.preload")
        if pre:
            entries.append(("/etc/ld.so.preload", "LD_PRELOAD", pre))
        crons = [rd("/etc/crontab")] + [rd(os.path.join("/etc/cron.d", f)) for f in (os.listdir("/etc/cron.d") if os.path.isdir("/etc/cron.d") else [])]
        crons.append(run(["crontab", "-l"])[1] if shutil.which("crontab") else "")
        for c in crons:
            for l in c.splitlines():
                if l.strip() and not l.lstrip().startswith("#") and not re.match(r"^\s*\w+=", l):
                    entries.append(("cron", l.split()[5] if len(l.split()) > 5 else "", l.strip()))
        home = os.path.expanduser("~")
        for d in ("/etc/systemd/system", os.path.join(home, ".config/systemd/user")):
            for f in (os.listdir(d) if os.path.isdir(d) else []):
                if f.endswith(".service") and os.path.isfile(os.path.join(d, f)):
                    m = re.search(r"^ExecStart=(.+)$", rd(os.path.join(d, f)), re.M)
                    if m:
                        entries.append(("systemd " + d.replace(home, "~"), f, m.group(1)))
        for f in (".bashrc", ".profile", ".bash_profile", ".zshrc"):
            for l in rd(os.path.join(home, f)).splitlines():
                if HIGH_RX.search(l):
                    entries.append(("~/" + f, "shell startup", l.strip()))
        ad = os.path.join(home, ".config/autostart")
        for f in (os.listdir(ad) if os.path.isdir(ad) else []):
            m = re.search(r"^Exec=(.+)$", rd(os.path.join(ad, f)), re.M)
            entries.append(("autostart", f, m.group(1) if m else ""))
        ak = rd(os.path.join(home, ".ssh/authorized_keys"))
        if ak:
            entries.append(("ssh authorized_keys", "%d key(s)" % len([l for l in ak.splitlines() if l.strip() and not l.startswith("#")]), "~/.ssh/authorized_keys"))
    else:
        import plistlib
        for d in (os.path.expanduser("~/Library/LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons"):
            for f in (os.listdir(d) if os.path.isdir(d) else []):
                if f.startswith("com.apple."):
                    continue
                try:
                    with open(os.path.join(d, f), "rb") as fh:
                        pl = plistlib.load(fh)
                    cmd = " ".join(pl.get("ProgramArguments") or [pl.get("Program") or ""])
                except Exception:
                    cmd = "(unreadable plist)"
                entries.append((d.replace(os.path.expanduser("~"), "~"), f, cmd))
    findings = []
    for src, name, cmd in entries:
        sev, why = None, ""
        if HIGH_RX.search(cmd or ""):
            sev, why = "high", "obfuscated/download-and-run command"
        elif src.startswith("WMI") and not re.search(r"BVTConsumer|SCM Event Log Consumer", name or ""):
            sev, why = "high", "WMI event consumer (rarely legitimate)"
        elif src == "/etc/ld.so.preload":
            sev, why = "high", "library injected into every process"
        elif IS_WIN and SUS_PATH.search(cmd or ""):
            sev, why = "medium", "runs from a temp/public/user-writable folder"
        elif MED_RX.search(cmd or ""):
            sev, why = "medium", "starts a hidden script window"
        elif not IS_WIN and re.search(r"(^|\s)(/tmp/|/var/tmp/|/dev/shm/|/Users/Shared/)|/\.[^/\s]+/", cmd or ""):
            sev, why = "medium", "runs from a temporary or hidden folder"
        if sev:
            findings.append((sev, src, name, cmd, why))
    lines = ["%d autostart entries checked." % len(entries), ""]
    if findings:
        lines += ["FLAGGED:"] + ["  [%s] %s: %s\n         %s\n         (%s)" % (sv.upper(), sr, nm, (cm or "")[:300], wy) for sv, sr, nm, cm, wy in findings] + [""]
    lines += ["All entries:"] + ["  %-28s %-40s %s" % (sr[:28], (nm or "")[:40], (cm or "")[:200]) for sr, nm, cm in entries]
    raw = "\n".join(lines)
    high = [f for f in findings if f[0] == "high"]
    if high:
        return R("fail", "%d high-risk autostart entr%s: %s." % (len(high), "y" if len(high) == 1 else "ies", "; ".join("%s (%s)" % (f[2], f[4]) for f in high[:3])), raw, fixes("persistence"))
    if findings:
        return R("warn", "%d autostart entr%s worth reviewing: %s." % (len(findings), "y" if len(findings) == 1 else "ies", "; ".join("%s (%s)" % (f[2], f[4]) for f in findings[:3])), raw, fixes("persistence"))
    return R("pass", "No suspicious autostart entries among %d checked." % len(entries), raw)


# --------------------------------------------------------------------------- event log browser (Tools)

EVENT_NOTES = {
    ("microsoft-windows-kernel-power", 41): "Unexpected shutdown/reboot (power loss, crash or forced power-off). Check BSOD/WHEA events around the same time.",
    ("eventlog", 6008): "The previous shutdown was unexpected.",
    ("microsoft-windows-wer-systemerrorreporting", 1001): "Blue screen (bugcheck). The message has the stop code; minidumps are in C:\\Windows\\Minidump.",
    ("microsoft-windows-whea-logger", 17): "Corrected hardware error (often PCIe link/ASPM). Harmless if rare; update chipset drivers/BIOS if frequent.",
    ("microsoft-windows-whea-logger", 18): "FATAL hardware error (CPU/RAM). Disable overclocks/XMP, test RAM, check temperatures.",
    ("microsoft-windows-whea-logger", 19): "Corrected hardware error (CPU/cache). Usually instability: XMP/undervolt/overclock.",
    ("microsoft-windows-whea-logger", 47): "Corrected memory error: RAM instability or failing module.",
    ("disk", 7): "Bad block on a disk: the drive is failing. Back up now.",
    ("disk", 51): "Error during paging operation: disk/cable/controller problem.",
    ("disk", 153): "Disk I/O retried: early sign of a failing drive or bad cable.",
    ("disk", 157): "Disk was surprise-removed (USB drive unplugged, or a drive dropping out).",
    ("ntfs", 55): "File-system corruption found. Run chkdsk.",
    ("microsoft-windows-ntfs", 55): "File-system corruption found. Run chkdsk.",
    ("ntfs", 98): "Volume needs repair. Run chkdsk.",
    ("microsoft-windows-ntfs", 98): "Volume needs repair. Run chkdsk.",
    ("volmgr", 161): "Crash dump couldn't be written (often pagefile too small or disabled).",
    ("service control manager", 7000): "A service failed to start.",
    ("service control manager", 7001): "A service didn't start because a service it depends on failed.",
    ("service control manager", 7009): "A service took too long to start (timeout). Usually harmless after a slow boot.",
    ("service control manager", 7011): "A service didn't respond in time.",
    ("service control manager", 7023): "A service stopped with an error.",
    ("service control manager", 7031): "A service crashed and was restarted.",
    ("service control manager", 7034): "A service terminated unexpectedly.",
    ("microsoft-windows-distributedcom", 10016): "DCOM permission warning. Harmless noise and safe to ignore (Microsoft says so).",
    ("microsoft-windows-distributedcom", 10010): "A DCOM server didn't register in time. Usually harmless.",
    ("application error", 1000): "An application crashed. The message shows which program and module.",
    ("application hang", 1002): "An application froze and was closed.",
    (".net runtime", 1026): "A .NET application crashed with an unhandled exception.",
    ("microsoft-windows-dns-client", 1014): "DNS lookup timed out. If frequent: DNS server problems (see the Network tab).",
    ("tcpip", 4199): "IP address conflict: another device uses the same IP!",
    ("microsoft-windows-tcpip", 4199): "IP address conflict: another device uses the same IP!",
    ("schannel", 36887): "A TLS connection was rejected by the remote side. Usually harmless.",
    ("schannel", 36874): "A TLS client offered no supported protocol. Usually harmless.",
    ("microsoft-windows-windowsupdateclient", 20): "A Windows update failed to install.",
    ("microsoft-windows-time-service", 129): "Time sync couldn't reach a time server.",
    ("microsoft-windows-time-service", 134): "Time sync DNS resolution failed.",
    ("display", 4101): "The display driver stopped responding and recovered (GPU driver crash/TDR).",
    ("nvlddmkm", 13): "NVIDIA driver error: update/clean-reinstall the GPU driver, check GPU temps/overclock.",
    ("nvlddmkm", 14): "NVIDIA driver error: update/clean-reinstall the GPU driver.",
    ("nvlddmkm", 153): "NVIDIA GPU reset after a hang: driver, overclock, power or overheating.",
    ("amdkmdag", 4101): "AMD GPU driver recovered from a hang.",
    ("netwtw10", 5002): "Intel Wi-Fi driver error: update the Wi-Fi driver from Intel.",
    ("netwtw14", 5002): "Intel Wi-Fi driver error: update the Wi-Fi driver from Intel.",
    ("e1dexpress", 27): "Intel Ethernet link down: cable, port or switch problem.",
    ("e2fexpress", 27): "Intel Ethernet link down: cable, port or switch problem.",
    ("microsoft-windows-kernel-pnp", 219): "A driver failed to load for a device.",
}


def eventlog_events(days, job):
    days = max(1, min(int(days or 7), 60))
    yield {"type": "start", "job": job, "cmd": "Top recurring errors in the last %d day(s)" % days}
    if IS_WIN:
        j, raw = ps(r'''
$s=(Get-Date).AddDays(-%d)
$ev=@(Get-WinEvent -FilterHashtable @{LogName='System','Application';Level=1,2;StartTime=$s} -MaxEvents 4000 -ErrorAction SilentlyContinue)
$g=@($ev | Group-Object ProviderName,Id | Sort-Object Count -Descending | Select-Object -First 40 | ForEach-Object { $e=$_.Group[0]; [pscustomobject]@{prov="$($e.ProviderName)"; id=[int]$e.Id; n=$_.Count; last=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm'); lvl="$($e.LevelDisplayName)"; log="$($e.LogName)"; msg=("$($e.Message)" -split "`n")[0].Trim()} })
ConvertTo-Json -InputObject $g -Compress -Depth 3''' % days, timeout=120)
        groups = aslist(j)
        if j is None:
            yield {"type": "line", "text": "Couldn't read the event logs.\n" + (raw or "")[:500]}
            yield {"type": "end", "code": 1}
            return
        total = sum(g["n"] for g in groups)
        yield {"type": "line", "text": "%d error/critical events in %d groups (System + Application)\n" % (total, len(groups))}
        for g in groups:
            note = EVENT_NOTES.get(((g.get("prov") or "").lower(), g.get("id")))
            yield {"type": "line", "text": "%5d×  %-48s id %-5s last %s  [%s, %s]" % (g["n"], (g.get("prov") or "")[:48], g.get("id"), g.get("last"), g.get("lvl"), g.get("log"))}
            yield {"type": "line", "text": "        " + (g.get("msg") or "")[:220]}
            if note:
                yield {"type": "line", "text": "        → " + note}
            yield {"type": "line", "text": ""}
        if not groups:
            yield {"type": "line", "text": "No errors. Clean log."}
    elif IS_LINUX and shutil.which("journalctl"):
        rc, out = run(["journalctl", "-p", "3", "--since", "-%dd" % days, "-o", "json", "--no-pager", "-q", "-n", "5000"], 90)
        groups = {}
        for line in out.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            src = e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or "?"
            msg = e.get("MESSAGE")
            if isinstance(msg, list):
                msg = bytes(msg).decode("utf-8", "replace")
            key = (src, re.sub(r"\d+", "#", (msg or "")[:60]))
            g = groups.setdefault(key, {"n": 0, "msg": msg, "last": 0, "src": src})
            g["n"] += 1
            g["last"] = max(g["last"], int(e.get("__REALTIME_TIMESTAMP", 0)) // 1000000)
        if not groups and ("permission" in out.lower() or rc != 0):
            yield {"type": "line", "text": "Can't read the system journal: " + NEED_ADMIN}
        top = sorted(groups.values(), key=lambda g: -g["n"])[:40]
        yield {"type": "line", "text": "%d error events in %d groups\n" % (sum(g["n"] for g in groups.values()), len(groups))}
        for g in top:
            yield {"type": "line", "text": "%5d×  %-30s last %s\n        %s\n" % (g["n"], g["src"][:30], time.strftime("%Y-%m-%d %H:%M", time.localtime(g["last"])), (g["msg"] or "")[:220])}
    else:
        yield {"type": "line", "text": "On macOS, use Console.app (Log Reports and Crash Reports) to browse errors."}
    yield {"type": "end", "code": 0}


# ---------------------------------------------------------------- security events, tampering, internet exposure

FIXES.update({
    "secevents": {"all": ["Many failed logins from one address = someone guessing passwords. If it comes from the internet, stop exposing that service (RDP/SSH) directly; use a VPN.",
                          "Unknown new accounts or new admins: check who created them (raw output shows 'by'), remove what you don't recognise, and change passwords.",
                          "A cleared security log is a classic attacker clean-up step. Treat the machine as possibly compromised."],
                  "win": ["Lock out password guessing (admin): `net accounts /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30`",
                          "Review local users and admins: `lusrmgr.msc` (Pro) or `net user` and `net localgroup Administrators`",
                          "Remove a user: `net user <name> /delete`"],
                  "linux": ["Install fail2ban to block SSH password guessing: `sudo apt install fail2ban`",
                            "Prefer SSH keys: set `PasswordAuthentication no` in /etc/ssh/sshd_config",
                            "Review users: `getent passwd | awk -F: '$3>=1000'` and sudoers: `getent group sudo`"]},
    "tampering": {"all": ["Malware commonly adds antivirus exclusions, edits the hosts file to block security sites, or installs a root certificate to read HTTPS traffic."],
                  "win": ["Review/remove Defender exclusions: Windows Security > Virus & threat protection > Manage settings > Exclusions, or (admin PowerShell) `Remove-MpPreference -ExclusionPath '<path>'`",
                          "Edit the hosts file (as admin): `notepad C:\\Windows\\System32\\drivers\\etc\\hosts`",
                          "Inspect root certificates: `certlm.msc` (computer) and `certmgr.msc` (user) > Trusted Root Certification Authorities",
                          "Remove a proxy auto-config script: Settings > Network & internet > Proxy > Use setup script: Off"],
                  "linux": ["Edit hosts: `sudoedit /etc/hosts`; custom CAs live in /usr/local/share/ca-certificates (then `sudo update-ca-certificates`)"],
                  "mac": ["Edit hosts: `sudo nano /etc/hosts`; certificates: Keychain Access > System > Certificates"]},
    "exposure": {"all": ["Everything listed here can be reached by anyone on the internet. Shodan scans the whole internet regularly, so attackers see the same list.",
                         "Close it on the router: remove port-forwards you don't need, turn off UPnP, disable remote management.",
                         "Services that must stay reachable (e.g. a VPN) should be up to date. Listed CVEs mean the version Shodan saw is known to be vulnerable."]},
})

ADMIN_SID = "S-1-5-32-544"


def cap(s):
    return s[:1].upper() + s[1:]


@check("secevents", "Security events (7 days)", "Failed logins / password guessing, remote logins, new users and admins, cleared logs, new services.", group="security")
def chk_secevents():
    if IS_WIN:
        if not is_admin():
            return R("skip", "Reading the Windows Security log needs admin rights. Restart NetDoctor as administrator for this check.")
        j, raw = ps(r'''
$out=New-Object System.Collections.ArrayList
function D($e){ $x=[xml]$e.ToXml(); $d=@{}; foreach($f in $x.Event.EventData.Data){ $d[$f.Name]="$($f.'#text')" }; $d }
function Add($e,$d){ [void]$out.Add([pscustomobject]@{id=[int]$e.Id; t=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm'); user=$d['TargetUserName']; dom=$d['TargetDomainName']; ip=$d['IpAddress']; ltype=$d['LogonType']; by=$d['SubjectUserName']; tsid=$d['TargetSid']; msid=$d['MemberSid']; svc=$d['ServiceName']; img=$d['ImagePath']; task=$d['TaskName']}) }
$w='TimeCreated[timediff(@SystemTime) <= 604800000]'
foreach($e in @(Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4625 and $w]]" -MaxEvents 3000 -ErrorAction SilentlyContinue)){ Add $e (D $e) }
foreach($e in @(Get-WinEvent -LogName Security -FilterXPath "*[System[EventID=4624 and $w]] and *[EventData[Data[@Name='LogonType']='10']]" -MaxEvents 300 -ErrorAction SilentlyContinue)){ Add $e (D $e) }
foreach($e in @(Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4720 or EventID=4732 or EventID=4728 or EventID=4756 or EventID=1102 or EventID=4698) and $w]]" -MaxEvents 300 -ErrorAction SilentlyContinue)){ Add $e (D $e) }
foreach($e in @(Get-WinEvent -LogName System -FilterXPath "*[System[(EventID=7045 or EventID=104) and $w]]" -MaxEvents 200 -ErrorAction SilentlyContinue)){ Add $e (D $e) }
ConvertTo-Json -InputObject @($out.ToArray()) -Compress''', timeout=120)
        ev = [e for e in aslist(j) if isinstance(e, dict)]
        if j is None and raw and not raw.strip().startswith("["):
            return R("skip", "Couldn't read the event logs.", raw)
        fails = [e for e in ev if e["id"] == 4625]
        rdp = [e for e in ev if e["id"] == 4624]
        users = [e for e in ev if e["id"] == 4720]
        admins = [e for e in ev if e["id"] in (4732, 4728, 4756) and (e.get("tsid") == ADMIN_SID or re.search(r"admin", e.get("user") or "", re.I))]
        cleared = [e for e in ev if e["id"] in (1102, 104)]
        svcs = [e for e in ev if e["id"] == 7045]
        tasks = [e for e in ev if e["id"] == 4698]
    elif IS_LINUX:
        if shutil.which("journalctl"):
            rc, out = run(["journalctl", "--since", "-7d", "--no-pager", "-q", "-o", "short-iso", "-t", "sshd", "-t", "sshd-session", "-t", "useradd",
                           "-t", "usermod", "-t", "gpasswd", "-t", "sudo", "-t", "groupadd"], 60)
        else:
            out, rc = rd("/var/log/auth.log"), 0
        if not out.strip() and not is_admin():
            return R("skip", NEED_ADMIN)
        ev = []
        for l in out.splitlines():
            t = l[:16].replace("T", " ")
            m = re.search(r"Failed password for (?:invalid user )?(\S+) from (\S+)", l)
            if m:
                ev.append({"id": 4625, "t": t, "user": m.group(1), "ip": m.group(2)})
                continue
            m = re.search(r"Accepted \w+ for (\S+) from (\S+)", l)
            if m:
                ev.append({"id": 4624, "t": t, "user": m.group(1), "ip": m.group(2)})
                continue
            m = re.search(r"new user: name=([^,\s]+)", l)
            if m:
                ev.append({"id": 4720, "t": t, "user": m.group(1)})
                continue
            m = re.search(r"add '([^']+)' to (?:shadow )?group '(sudo|wheel|admin)'|user (\S+) added by \S+ to group (sudo|wheel|admin)", l)
            if m:
                ev.append({"id": 4732, "t": t, "user": m.group(1) or m.group(3)})
        fails = [e for e in ev if e["id"] == 4625]
        rdp = [e for e in ev if e["id"] == 4624]
        users = [e for e in ev if e["id"] == 4720]
        admins = [e for e in ev if e["id"] == 4732]
        cleared, svcs, tasks = [], [], []
    else:
        return R("info", "Security-event review isn't available on macOS here; use Console.app.")
    def pub(ip):
        try:
            return ipaddress.ip_address(ip).is_global
        except ValueError:
            return False
    by_ip = {}
    for e in fails:
        k = e.get("ip") or "-"
        by_ip[k] = by_ip.get(k, 0) + 1
    top = sorted(by_ip.items(), key=lambda x: -x[1])[:8]
    remote_ok = [e for e in rdp if pub(e.get("ip"))]
    sus_svcs = [e for e in svcs if SUS_PATH.search(e.get("img") or "") or HIGH_RX.search(e.get("img") or "")]
    lines = ["Failed logins: %d" % len(fails)] + ["   %5d× from %s" % (n, ip) for ip, n in top]
    lines += ["", "%s logins: %d" % ("Remote Desktop" if IS_WIN else "SSH", len(rdp))] + ["   %s  %s from %s" % (e["t"], e.get("user"), e.get("ip")) for e in rdp[:15]]
    lines += ["", "New user accounts: %d" % len(users)] + ["   %s  %s (by %s)" % (e["t"], e.get("user"), e.get("by") or "?") for e in users]
    lines += ["", "Added to admin groups: %d" % len(admins)] + ["   %s  %s → %s (by %s)" % (e["t"], e.get("msid") or e.get("user"), e.get("user") if IS_WIN else "sudo", e.get("by") or "?") for e in admins]
    if IS_WIN:
        lines += ["", "Event logs cleared: %d" % len(cleared)] + ["   %s  by %s" % (e["t"], e.get("by") or "?") for e in cleared]
        lines += ["", "New services installed: %d" % len(svcs)] + ["   %s  %s: %s" % (e["t"], e.get("svc"), (e.get("img") or "")[:150]) for e in svcs[:20]]
        if tasks:
            lines += ["", "Scheduled tasks created: %d" % len(tasks)] + ["   %s  %s (by %s)" % (e["t"], e.get("task"), e.get("by")) for e in tasks[:15]]
    raw = "\n".join(lines)
    bad, meh = [], []
    if cleared:
        bad.append("event log was cleared %d time(s)" % len(cleared))
    if sus_svcs:
        bad.append("new service(s) running from suspicious locations: %s" % ", ".join(e.get("svc") or "?" for e in sus_svcs[:3]))
    brute = [(ip, n) for ip, n in top if n >= 20]
    if brute:
        ext = [x for x in brute if pub(x[0])]
        (bad if ext else meh).append("password guessing: %s" % ", ".join("%d failed logins from %s" % (n, ip) for ip, n in brute[:3]) + (" (from the internet)" if ext else ""))
    elif len(fails) >= 50:
        meh.append("%d failed logins" % len(fails))
    if remote_ok:
        meh.append("%d %s login(s) from internet addresses (%s)" % (len(remote_ok), "RDP" if IS_WIN else "SSH", ", ".join(sorted({e["ip"] for e in remote_ok})[:3])))
    if admins:
        meh.append("%d account(s) added to an admin group" % len(admins))
    if users:
        meh.append("%d new user account(s): %s" % (len(users), ", ".join(e.get("user") or "?" for e in users[:3])))
    if bad:
        return R("fail", cap("; ".join(bad + meh)) + ".", raw, fixes("secevents"))
    if meh:
        return R("warn", cap("; ".join(meh)) + ".", raw, fixes("secevents"))
    return R("pass", "Nothing suspicious in 7 days: %d failed login(s), no new users or admins%s." % (len(fails), ", no cleared logs" if IS_WIN else ""), raw)


MITM_BAD = re.compile(r"Superfish|eDellRoot|DSDTestProvider|Komodia|PrivDog|WebSafety", re.I)
MITM_INSPECT = re.compile(r"Avast|AVG|Kaspersky|ESET|Bitdefender|Fortinet|FortiGate|Sophos|Zscaler|Netskope|Fiddler|Charles Proxy|mitmproxy|PortSwigger|Burp|"
                          r"Cisco Umbrella|Palo Alto|Blue Coat|Forcepoint|Check Point|Cloudflare for Teams|Cloudflare Gateway|Norton|McAfee|Trend Micro|"
                          r"Dr\.Web|Adguard|Kaspersky Anti-Virus Personal Root", re.I)
HOSTS_SENSITIVE = re.compile(r"microsoft|windowsupdate|msftncsi|google|gstatic|apple|icloud|facebook|paypal|bank|defender|smartscreen|avast|avg\.|"
                             r"kaspersky|eset|bitdefender|malwarebytes|norton|mcafee|sophos|virustotal|clamav|github|steam|epicgames", re.I)
BROAD_HOSTS = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}


def _browser_exts():
    home = os.path.expanduser("~")
    if IS_WIN:
        la = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))
        roots = [("Chrome", os.path.join(la, "Google", "Chrome", "User Data")), ("Edge", os.path.join(la, "Microsoft", "Edge", "User Data")),
                 ("Brave", os.path.join(la, "BraveSoftware", "Brave-Browser", "User Data"))]
        ff = os.path.join(os.environ.get("APPDATA", ""), "Mozilla", "Firefox", "Profiles")
    elif IS_MAC:
        sup = os.path.join(home, "Library", "Application Support")
        roots = [("Chrome", os.path.join(sup, "Google", "Chrome")), ("Edge", os.path.join(sup, "Microsoft Edge")), ("Brave", os.path.join(sup, "BraveSoftware", "Brave-Browser"))]
        ff = os.path.join(sup, "Firefox", "Profiles")
    else:
        if os.environ.get("SUDO_USER"):
            home = os.path.join("/home", os.environ["SUDO_USER"])
        roots = [("Chrome", os.path.join(home, ".config", "google-chrome")), ("Chromium", os.path.join(home, ".config", "chromium")),
                 ("Edge", os.path.join(home, ".config", "microsoft-edge")), ("Brave", os.path.join(home, ".config", "BraveSoftware", "Brave-Browser"))]
        ff = os.path.join(home, ".mozilla", "firefox")
    out = []
    for browser, root in roots:
        if not os.path.isdir(root):
            continue
        for prof in os.listdir(root):
            ed = os.path.join(root, prof, "Extensions")
            if not (prof == "Default" or prof.startswith("Profile")) or not os.path.isdir(ed):
                continue
            for eid in os.listdir(ed):
                vers = sorted(os.listdir(os.path.join(ed, eid))) if os.path.isdir(os.path.join(ed, eid)) else []
                if not vers:
                    continue
                vd = os.path.join(ed, eid, vers[-1])
                try:
                    with open(os.path.join(vd, "manifest.json"), encoding="utf-8-sig") as f:
                        mf = json.load(f)
                except (OSError, ValueError):
                    continue
                name = mf.get("name", eid)
                if name.startswith("__MSG_"):
                    key = name[6:-2]
                    for loc in ("en", "en_US", mf.get("default_locale") or "en"):
                        try:
                            with open(os.path.join(vd, "_locales", loc, "messages.json"), encoding="utf-8-sig") as f:
                                msgs = json.load(f)
                            hit = next((v.get("message") for k, v in msgs.items() if k.lower() == key.lower()), None)
                            if hit:
                                name = hit
                                break
                        except (OSError, ValueError):
                            continue
                perms = set(map(str, mf.get("permissions", []) + mf.get("host_permissions", []) + sum((c.get("matches", []) for c in mf.get("content_scripts", []) if isinstance(c, dict)), [])))
                broad = bool(perms & BROAD_HOSTS)
                out.append({"browser": browser, "profile": prof, "id": eid, "name": name, "version": mf.get("version"), "broad": broad,
                            "sensitive": sorted(perms & {"webRequest", "webRequestBlocking", "cookies", "debugger", "proxy", "nativeMessaging", "management", "history"})})
    if os.path.isdir(ff):
        for prof in os.listdir(ff):
            try:
                with open(os.path.join(ff, prof, "extensions.json"), encoding="utf-8") as f:
                    data = json.load(f)
            except (OSError, ValueError):
                continue
            for a in data.get("addons", []):
                if a.get("location") == "app-profile" and a.get("type") == "extension":
                    perms = set((a.get("userPermissions") or {}).get("origins", []) + (a.get("userPermissions") or {}).get("permissions", []))
                    out.append({"browser": "Firefox", "profile": prof, "id": a.get("id"), "name": (a.get("defaultLocale") or {}).get("name") or a.get("id"),
                                "version": a.get("version"), "broad": bool(perms & BROAD_HOSTS), "sensitive": sorted(perms & {"webRequest", "cookies", "proxy", "nativeMessaging", "management"}),
                                "disabled": not a.get("active", True)})
    return out


@check("tampering", "Tampering", "Antivirus exclusions, hosts-file hijacks, HTTPS-intercepting root certificates, proxy scripts, browser extensions.", group="security")
def chk_tampering():
    bad, meh, info, lines = [], [], [], []
    hosts_lines, roots, excl, pac = [], [], None, ""
    if IS_WIN:
        j, raw = ps(r'''
$mp=Get-MpPreference -ErrorAction SilentlyContinue
$ex=[pscustomobject]@{paths=@($mp.ExclusionPath | Where-Object {$_}); procs=@($mp.ExclusionProcess | Where-Object {$_}); exts=@($mp.ExclusionExtension | Where-Object {$_})}
$roots=@(Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{subj="$($_.Subject)"; nb=$_.NotBefore.ToString('yyyy-MM-dd'); thumb="$($_.Thumbprint)"} })
$pac=(Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue).AutoConfigURL
[pscustomobject]@{ex=$ex; roots=$roots; pac="$pac"} | ConvertTo-Json -Compress -Depth 4''', timeout=60)
        j = j or {}
        excl = j.get("ex") or {}
        roots = [r.get("subj", "") for r in aslist(j.get("roots"))]
        pac = j.get("pac") or ""
        hosts_path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
    else:
        hosts_path = "/etc/hosts"
        if IS_LINUX:
            for d in ("/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source/anchors"):
                for root, _, files in (os.walk(d) if os.path.isdir(d) else []):
                    roots += [os.path.join(root, f) for f in files]
        else:
            out = run(["security", "find-certificate", "-a", "/Library/Keychains/System.keychain"])[1]
            roots = re.findall(r'"labl"<blob>="([^"]+)"', out)
    for l in rd(hosts_path).splitlines():
        s_ = l.split("#")[0].strip()
        if not s_:
            continue
        p = s_.split()
        if len(p) >= 2 and not all(h in ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "broadcasthost", socket.gethostname(),
                                         "ip6-allnodes", "ip6-allrouters", "ip6-localnet", "ip6-mcastprefix") or h.startswith(socket.gethostname()) for h in p[1:]):
            hosts_lines.append(s_)
    hijack = [h for h in hosts_lines if HOSTS_SENSITIVE.search(h)]
    if hijack:
        (bad if any(re.search(r"defender|smartscreen|update|avast|avg\.|kaspersky|eset|bitdefender|malwarebytes|norton|mcafee|sophos|virustotal", h, re.I) for h in hijack) else meh).append(
            "hosts file redirects/blocks %d well-known domain(s)" % len(hijack))
    elif hosts_lines:
        info.append("%d custom hosts-file entr%s" % (len(hosts_lines), "y" if len(hosts_lines) == 1 else "ies"))
    if IS_WIN:
        paths = [x for x in aslist(excl.get("paths"))]
        if any("N/A" in str(x) for x in paths + aslist(excl.get("procs"))):
            info.append("Defender exclusions not readable without admin")
            paths = []
        allx = paths + aslist(excl.get("procs")) + ["*" + x if not str(x).startswith(".") else "*" + x for x in aslist(excl.get("exts"))]
        allx = [x for x in allx if x and "N/A" not in str(x)]
        risky = [x for x in allx if re.search(r"^[A-Za-z]:\\?$|\\Users\\?$|\\(Temp|AppData|Downloads|Desktop|Public)(\\|$)|^\*\.(exe|dll|ps1|bat|vbs|js|scr)$", str(x), re.I)]
        if risky:
            bad.append("Defender skips risky locations: %s" % ", ".join(map(str, risky[:3])))
        elif allx:
            meh.append("Defender has %d exclusion(s): %s" % (len(allx), ", ".join(map(str, allx[:3]))))
        if pac:
            meh.append("a proxy auto-config script is set (%s)" % pac)
    badroots = [r for r in roots if MITM_BAD.search(r)]
    inspect = sorted({MITM_INSPECT.search(r).group(0) for r in roots if MITM_INSPECT.search(r)})
    if badroots:
        bad.append("known-malicious root certificate installed: %s" % ", ".join(badroots[:2]))
    if inspect:
        info.append("HTTPS inspection certificate from %s (normal if that's your antivirus or company)" % ", ".join(inspect))
    if not IS_WIN and roots:
        info.append("%d custom root certificate(s)" % len(roots) if IS_LINUX else "%d certificate(s) in the System keychain" % len(roots))
    exts = []
    try:
        exts = _browser_exts()
    except Exception as e:
        lines.append("Browser extensions: couldn't read (%s)" % e)
    powerful = [e for e in exts if e["broad"] and e["sensitive"] and not e.get("disabled")]
    if exts:
        info.append("%d browser extension(s), %d can read and change every site" % (len(exts), len(powerful)))
    lines += ["Hosts file entries:"] + (["   " + h for h in hosts_lines] or ["   none"])
    if IS_WIN:
        lines += ["", "Defender exclusions: %s" % (json.dumps(excl) if excl else "none")]
        lines += ["Proxy auto-config: %s" % (pac or "none")]
    lines += ["", "Root certificates of note: %s" % (", ".join(badroots + inspect) or "none")]
    lines += ["", "Browser extensions (%d):" % len(exts)] + ["   %-8s %-12s %-40s %s%s%s" % (e["browser"], e["profile"][:12], (e["name"] or "")[:40], e.get("version") or "",
                                                                                           "  [ALL SITES: %s]" % ",".join(e["sensitive"]) if e in powerful else "", "  (disabled)" if e.get("disabled") else "")
                                                         for e in sorted(exts, key=lambda x: (x not in powerful, x["browser"], x["name"] or ""))]
    raw = "\n".join(lines)
    tail = (" Also: " + "; ".join(info) + ".") if info else ""
    if bad:
        return R("fail", cap("; ".join(bad + meh)) + "." + tail, raw, fixes("tampering"))
    if meh:
        return R("warn", cap("; ".join(meh)) + "." + tail, raw, fixes("tampering"))
    return R("pass", "No signs of tampering." + tail, raw)


EXPOSURE_RISKY = {21, 23, 25, 110, 135, 139, 143, 445, 1433, 1900, 2375, 3306, 3389, 5432, 5555, 5800, 5900, 6379, 7547, 8080, 8443, 9200, 11211, 27017}


@check("exposure", "Internet exposure", "What the internet sees on your public IP: open ports and known vulnerabilities (Shodan InternetDB).", group="netsec")
def chk_exposure():
    if CTX.get("internet") is False:
        return R("skip", "Skipped: no internet connection.")
    try:
        kv = dict(l.split("=", 1) for l in fetch_text("https://1.1.1.1/cdn-cgi/trace", 6).splitlines() if "=" in l)
        ip = kv.get("ip")
    except Exception:
        ip = public_ip()
    if not ip or ":" in ip:
        return R("skip", "Couldn't determine a public IPv4 address.")
    try:
        st, j = jreq("https://internetdb.shodan.io/" + ip, timeout=12)
    except Exception as e:
        return R("skip", "Shodan InternetDB unreachable: %s" % err_reason(e))
    link = "https://www.shodan.io/host/" + ip
    if st == 404:
        return R("pass", "Shodan sees nothing open on your public IP %s, so nothing is reachable from the internet." % ip,
                 "InternetDB: no information for %s (no open ports seen in its scans)." % ip, data={"ip": ip})
    if st != 200 or not isinstance(j, dict):
        return R("skip", "InternetDB returned HTTP %s." % st)
    ports, vulns, tags, hosts, cpes = j.get("ports") or [], j.get("vulns") or [], j.get("tags") or [], j.get("hostnames") or [], j.get("cpes") or []
    raw = "\n".join(["Public IP: %s   (%s)" % (ip, link), "Open ports seen from the internet: %s" % (", ".join(map(str, ports)) or "none"),
                     "Software: %s" % (", ".join(cpes) or "-"), "Known vulnerabilities: %s" % (", ".join(vulns[:40]) or "none"),
                     "Tags: %s" % (", ".join(tags) or "-"), "Hostnames: %s" % (", ".join(hosts[:10]) or "-"),
                     "", "Note: Shodan rescans every few days, so recent changes may not show yet. If your ISP shares one IP between customers (CGNAT), this may not be your device."])
    data = {"ip": ip, "ports": ports}
    if re.search(r"compromised|malware|c2|botnet", " ".join(tags), re.I):
        return R("fail", "Shodan tags your IP %s as %s." % (ip, ", ".join(tags)), raw, fixes("exposure") + fixes("ip_reputation"), data)
    if vulns:
        return R("fail", "Reachable from the internet with %d known vulnerabilit%s (%s) on port(s) %s." % (
            len(vulns), "y" if len(vulns) == 1 else "ies", ", ".join(vulns[:3]), ", ".join(map(str, ports))), raw, fixes("exposure"), data)
    risky = [p for p in ports if p in EXPOSURE_RISKY]
    if risky:
        return R("warn", "Risky service(s) reachable from the internet on %s: port(s) %s." % (ip, ", ".join(map(str, risky))), raw, fixes("exposure"), data)
    if ports:
        return R("info", "Port(s) %s on %s are reachable from the internet. Fine if you host something on purpose (VPN, server)." % (", ".join(map(str, ports)), ip), raw, fixes("exposure"), data)
    return R("pass", "Shodan sees nothing open on %s." % ip, raw, data=data)


CHECK_MAP = {c["id"]: c for c in CHECKS}


def run_check(cid):
    c = CHECK_MAP[cid]
    t0 = time.time()
    try:
        r = c["fn"]()
    except Exception as e:
        import traceback
        r = R("fail", "Check crashed: %s" % e, traceback.format_exc())
    r.update(id=cid, name=c["name"], ms=int((time.time() - t0) * 1000))
    return r


# --------------------------------------------------------------------------- one-click fixes

def PSE(script):
    """PowerShell via -EncodedCommand (no quoting problems)."""
    enc = base64.b64encode(("$ProgressPreference='SilentlyContinue';" + script).encode("utf-16-le")).decode()
    return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc]


def psq(s):
    return "'" + (s or "").replace("'", "''") + "'"


def _win_alias():
    a = CTX.get("win_alias") or win_iface_alias()
    CTX["win_alias"] = a
    return a


def _nm_conn():
    ctx_base()
    rc, out = run(["nmcli", "-t", "-f", "NAME,DEVICE", "connection", "show", "--active"])
    if rc != 0:
        return None
    conns = []
    for l in out.splitlines():
        parts = re.split(r"(?<!\\):", l)
        if len(parts) >= 2:
            conns.append((parts[0].replace("\\:", ":"), parts[1]))
    for n, d in conns:
        if d and d == CTX.get("iface"):
            return n
    for n, d in conns:
        if d and d != "lo":
            return n
    return None


def _mac_service():
    ctx_base()
    iface = CTX.get("iface") or "en0"
    out = run(["networksetup", "-listnetworkserviceorder"])[1]
    m = re.search(r"\(\d+\)\s*([^\n]+)\n\(Hardware Port: [^,]+, Device: %s\)" % re.escape(iface), out)
    return m.group(1).strip() if m else "Wi-Fi"


class FixError(Exception):
    pass


def _need(v, what):
    if not v:
        raise FixError("Couldn't determine the %s." % what)
    return v


def _steps_linux_clean():
    if shutil.which("apt-get"):
        s = [["apt-get", "autoremove", "-y", "--purge"], ["apt-get", "clean"]]
    elif shutil.which("dnf"):
        s = [["dnf", "autoremove", "-y"], ["dnf", "clean", "all"]]
    else:
        s = []
    if shutil.which("journalctl"):
        s.append(["journalctl", "--vacuum-size=200M"])
    return s


WIN_CLEAN_TEMP = r'''
$c=(Get-Date).AddDays(-1); $tot=0; $n=0
foreach($d in @($env:TEMP, "$env:SystemRoot\Temp")){
  Get-ChildItem -LiteralPath $d -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $c } | ForEach-Object {
    $s=$_.Length; try { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop; $tot+=$s; $n++ } catch {} } }
"Deleted {0} temporary files older than 1 day, freed {1:N0} MB." -f $n, ($tot/1MB)
'''

# Each fix: label, desc, per-OS steps (callable -> list of argv lists), admin per OS, flags.
FIX_ACTIONS = {
    "flush_dns": {
        "label": "Flush DNS cache", "desc": "Clears cached DNS answers (fixes stale/wrong lookups).",
        "win": lambda: [["ipconfig", "/flushdns"]],
        "linux": lambda: [["resolvectl", "flush-caches"] if shutil.which("resolvectl") else ["systemd-resolve", "--flush-caches"]],
        "mac": lambda: [["dscacheutil", "-flushcache"], ["killall", "-HUP", "mDNSResponder"]],
        "admin": {"linux", "mac"},
    },
    "renew_dhcp": {
        "label": "Renew IP address (DHCP)", "desc": "Releases and re-requests the IP address from the router. Connection drops for a few seconds.",
        "win": lambda: [["ipconfig", "/release"], ["ipconfig", "/renew"]],
        "linux": lambda: [["nmcli", "connection", "up", "id", _need(_nm_conn(), "active connection")]],
        "mac": lambda: [["ipconfig", "set", _need(CTX.get("iface") or "en0", "interface"), "DHCP"]],
        "admin": {"mac"},
    },
    "restart_adapter": {
        "label": "Restart network adapter", "desc": "Turns the active adapter off and on again.",
        "win": lambda: [PSE("Restart-NetAdapter -Name %s -Confirm:$false; 'Adapter restarted.'" % psq(_need(_win_alias(), "adapter name")))],
        "linux": lambda: (lambda i: [["nmcli", "device", "disconnect", i], ["nmcli", "device", "connect", i]])(_need((ctx_base(), CTX.get("iface"))[1], "interface")),
        "admin": {"win"},
    },
    "reset_stack": {
        "label": "Reset network stack", "desc": "Resets Winsock and TCP/IP settings to defaults. Requires a restart afterwards.",
        "win": lambda: [["netsh", "winsock", "reset"], ["netsh", "int", "ip", "reset"]],
        "admin": {"win"}, "warn": "Removes custom TCP/IP settings (static IPs, some VPN/LSP hooks). Restart the PC afterwards.",
    },
    "dns_public": {
        "label": "Switch DNS to 1.1.1.1 / 8.8.8.8", "desc": "Uses Cloudflare and Google DNS instead of the router's.",
        "win": lambda: [PSE("Set-DnsClientServerAddress -InterfaceAlias %s -ServerAddresses 1.1.1.1,8.8.8.8; Clear-DnsClientCache; 'DNS set to 1.1.1.1, 8.8.8.8'" % psq(_need(_win_alias(), "adapter name")))],
        "linux": lambda: (lambda c: [["nmcli", "connection", "modify", c, "ipv4.dns", "1.1.1.1 8.8.8.8", "ipv4.ignore-auto-dns", "yes"], ["nmcli", "connection", "up", "id", c]])(_need(_nm_conn(), "active connection")),
        "mac": lambda: [["networksetup", "-setdnsservers", _mac_service(), "1.1.1.1", "8.8.8.8"]],
        "admin": {"win", "mac"},
    },
    "dns_auto": {
        "label": "Revert DNS to automatic", "desc": "Goes back to the DNS servers the router hands out.",
        "win": lambda: [PSE("Set-DnsClientServerAddress -InterfaceAlias %s -ResetServerAddresses; Clear-DnsClientCache; 'DNS reset to automatic'" % psq(_need(_win_alias(), "adapter name")))],
        "linux": lambda: (lambda c: [["nmcli", "connection", "modify", c, "ipv4.dns", "", "ipv4.ignore-auto-dns", "no"], ["nmcli", "connection", "up", "id", c]])(_need(_nm_conn(), "active connection")),
        "mac": lambda: [["networksetup", "-setdnsservers", _mac_service(), "empty"]],
        "admin": {"win", "mac"},
    },
    "sync_clock": {
        "label": "Sync system clock", "desc": "Forces a time sync with the internet time servers.",
        "win": lambda: [PSE("Start-Service w32time -ErrorAction SilentlyContinue; w32tm /resync /force")],
        "linux": lambda: [["timedatectl", "set-ntp", "true"]] + ([["systemctl", "restart", "systemd-timesyncd"]] if os.path.exists("/lib/systemd/systemd-timesyncd") or os.path.exists("/usr/lib/systemd/systemd-timesyncd") else []),
        "mac": lambda: [["sntp", "-sS", "time.apple.com"]],
        "admin": {"win", "linux", "mac"},
    },
    "firewall_on": {
        "label": "Turn firewall on", "desc": "Enables the system firewall for all network profiles.",
        "win": lambda: [["netsh", "advfirewall", "set", "allprofiles", "state", "on"]],
        "linux": lambda: [["ufw", "--force", "enable"]] if shutil.which("ufw") else [["systemctl", "enable", "--now", "firewalld"]],
        "mac": lambda: [["/usr/libexec/ApplicationFirewall/socketfilterfw", "--setglobalstate", "on"]],
        "admin": {"win", "linux", "mac"},
    },
    "defender_update": {
        "label": "Update Defender definitions", "desc": "Downloads the latest Microsoft Defender malware definitions.",
        "win": lambda: [PSE("Update-MpSignature; $s=Get-MpComputerStatus; 'Definitions: ' + $s.AntivirusSignatureVersion + ' (' + $s.AntivirusSignatureLastUpdated + ')'")],
        "admin": {"win"},
    },
    "defender_scan": {
        "label": "Defender quick scan", "desc": "Runs a Microsoft Defender quick scan (a few minutes).",
        "win": lambda: [PSE("Start-MpScan -ScanType QuickScan; 'Quick scan finished.'; $t=@(Get-MpThreat); if($t.Count){ $t | Select-Object ThreatName,IsActive | Format-Table -AutoSize | Out-String } else { 'No threats found.' }")],
        "admin": {"win"}, "long": True,
    },
    "sfc": {
        "label": "Repair system files (SFC)", "desc": "sfc /scannow: checks and repairs protected Windows files (10–20 min).",
        "win": lambda: [["sfc", "/scannow"]], "admin": {"win"}, "long": True, "utf16": True,
    },
    "dism": {
        "label": "Repair Windows image (DISM)", "desc": "DISM RestoreHealth: repairs the component store SFC repairs from (10–30 min, needs internet).",
        "win": lambda: [["DISM", "/Online", "/Cleanup-Image", "/RestoreHealth"]], "admin": {"win"}, "long": True,
    },
    "chkdsk": {
        "label": "Scan system drive (chkdsk)", "desc": "Online file-system scan of the system drive. Read-only, no reboot.",
        "win": lambda: [["chkdsk", os.environ.get("SystemDrive") or "C:", "/scan"]], "admin": {"win"}, "long": True,
    },
    "smb1_off": {
        "label": "Disable SMBv1", "desc": "Removes the obsolete SMBv1 protocol (WannaCry/EternalBlue).",
        "win": lambda: [PSE("Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart | Out-String; 'SMBv1 disabled. Restart to complete.'")],
        "admin": {"win"}, "warn": "Very old NAS boxes/printers that only speak SMBv1 will stop working with this PC.",
    },
    "clean_temp": {
        "label": "Delete temp files", "desc": "Deletes temporary files older than 1 day from the user and Windows temp folders.",
        "win": lambda: [PSE(WIN_CLEAN_TEMP)], "admin": set(),
    },
    "component_cleanup": {
        "label": "Clean up old Windows updates", "desc": "DISM StartComponentCleanup: removes superseded update files (can free several GB).",
        "win": lambda: [["Dism", "/Online", "/Cleanup-Image", "/StartComponentCleanup"]], "admin": {"win"}, "long": True,
    },
    "clean_linux": {
        "label": "Clean package cache & logs", "desc": "Removes unused packages, clears the package cache and trims the journal to 200 MB.",
        "linux": _steps_linux_clean, "admin": {"linux"},
    },
    "apt_update": {
        "label": "Refresh package lists", "desc": "apt update / dnf makecache: fetches the latest list of available updates.",
        "linux": lambda: [["apt-get", "update"]] if shutil.which("apt-get") else [["dnf", "makecache"]], "admin": {"linux"},
    },
    "winget_all": {
        "label": "Update all apps (winget)", "desc": "winget upgrade --all: updates every app that has a newer version. Some installers show their own prompts.",
        "win": lambda: [["winget", "upgrade", "--all", "--include-unknown", "--accept-source-agreements", "--accept-package-agreements", "--silent", "--disable-interactivity"]],
        "admin": set(), "long": True,
    },
    "open_wu": {"label": "Open Windows Update", "desc": "Opens the Windows Update settings page.", "win": lambda: [["cmd", "/c", "start", "", "ms-settings:windowsupdate"]], "admin": set()},
    "open_devmgr": {"label": "Open Device Manager", "desc": "Opens Device Manager to fix flagged devices.", "win": lambda: [["cmd", "/c", "start", "", "devmgmt.msc"]], "admin": set()},
    "open_startup": {"label": "Open Startup apps", "desc": "Opens the startup apps settings page.", "win": lambda: [["cmd", "/c", "start", "", "ms-settings:startupapps"]], "admin": set()},
}


_has = lambda *tools: (lambda: any(shutil.which(t) for t in tools))
FIX_AVAIL = {  # linux-only availability checks: hide fixes whose tools aren't installed
    "flush_dns": _has("resolvectl", "systemd-resolve"),
    "renew_dhcp": _has("nmcli"), "restart_adapter": _has("nmcli"), "dns_public": _has("nmcli"), "dns_auto": _has("nmcli"),
    "sync_clock": _has("timedatectl"), "firewall_on": _has("ufw", "firewall-cmd"),
    "clean_linux": _has("apt-get", "dnf", "journalctl"), "apt_update": _has("apt-get", "dnf"),
}


def fixes_available():
    out = []
    for fid, f in FIX_ACTIONS.items():
        if OSKEY == "linux" and fid in FIX_AVAIL and not FIX_AVAIL[fid]():
            continue
        if OSKEY in f:
            out.append({"id": fid, "label": f["label"], "desc": f["desc"], "admin": OSKEY in f.get("admin", set()),
                        "long": bool(f.get("long")), "warn": f.get("warn")})
    return out


def _chunk_lines(p, utf16=False):
    """Yield (text, is_cr) from a process, splitting on \\r and \\n (progress bars), handling UTF-16 output (sfc)."""
    import codecs
    dec = codecs.getincrementaldecoder("utf-16-le" if utf16 else "utf-8")(errors="replace")
    buf = ""
    fallback = False
    while True:
        chunk = p.stdout.read1(4096) if hasattr(p.stdout, "read1") else p.stdout.read(4096)
        if not chunk:
            break
        if not utf16 and not fallback:
            try:
                chunk.decode("utf-8")
            except UnicodeDecodeError:
                fallback = True
                dec = codecs.getincrementaldecoder(OEM)(errors="replace")
        buf += dec.decode(chunk).replace("\x00", "").replace("﻿", "")
        while True:
            m = re.search(r"\r\n|\r|\n", buf)
            if not m:
                break
            line, sep = buf[:m.start()], m.group()
            buf = buf[m.end():]
            yield line, sep == "\r"
    buf += dec.decode(b"", final=True)
    if buf.strip():
        yield buf, False


def fix_events(fid, job):
    f = FIX_ACTIONS.get(fid)
    if not f or OSKEY not in f or (OSKEY == "linux" and fid in FIX_AVAIL and not FIX_AVAIL[fid]()):
        raise ValueError("This fix isn't available on this system.")
    if OSKEY in f.get("admin", set()) and not is_admin():
        raise ValueError("'%s' needs admin rights. Restart NetDoctor as administrator (or with sudo)." % f["label"])
    try:
        steps = f[OSKEY]()
    except FixError as e:
        raise ValueError(str(e))
    yield {"type": "start", "job": job, "cmd": f["label"]}
    code = 0
    for cmd in steps:
        if job in STOPPED:
            break
        shown = "powershell (script)" if "-EncodedCommand" in cmd else cmd_str(cmd)
        yield {"type": "line", "text": "$ " + shown, "sys": True}
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, **popen_kw())
        except FileNotFoundError:
            yield {"type": "line", "text": "%s: not found on this system." % cmd[0]}
            code = 127
            continue
        JOBS[job] = p
        try:
            last = None
            for text, cr in _chunk_lines(p, f.get("utf16", False)):
                if not text.strip() or text == last:
                    continue
                last = text
                yield {"type": "line", "text": text, "cr": cr}
            p.wait()
            code = p.returncode or code
            if p.returncode:
                yield {"type": "line", "text": "[exit code %s]" % p.returncode, "sys": True}
        finally:
            if p.poll() is None:
                p.kill()
            JOBS.pop(job, None)
    yield {"type": "end", "code": code, "stopped": job in STOPPED}


# --------------------------------------------------------------------------- continuous monitor

class Monitor:
    """Background sampler: router, internet host and DNS latency every N seconds, with outage incidents."""
    MAX = 20000

    def __init__(self):
        self.lock = threading.Lock()
        self.thread = None
        self.stop_evt = threading.Event()
        self.samples, self.incidents, self.dropped = [], [], 0
        self.cfg, self.started, self.stopped_at, self._open = {}, None, None, None

    @property
    def running(self):
        return bool(self.thread and self.thread.is_alive())

    # -- probes
    def _icmp(self, host):
        p = ping(host, 1, 1)
        if p.get("missing"):
            return "missing"
        return p["avg"] if p["received"] else None

    def _tcp(self, host):
        for port in (443, 80, 53):
            st, ms = tcp_connect(host, port, 1.5)
            if st in ("open", "closed"):
                return ms
        return None

    def _probe(self, host, mode):
        if not host:
            return None
        if mode == "icmp":
            r = self._icmp(host)
            return None if r == "missing" else r
        return self._tcp(host)

    def _pick_mode(self, host):
        if not host:
            return None
        for _ in range(2):
            r = self._icmp(host)
            if r not in (None, "missing"):
                return "icmp"
        for _ in range(2):
            if self._tcp(host) is not None:
                return "tcp"
        return "icmp" if self._icmp(host) != "missing" else "tcp"

    def _dns(self):
        name, srv = self.cfg["dns_name"], self.cfg.get("dns_server")
        if srv:
            try:
                r = dns_query(srv, name, timeout=2)
                return r["ms"] if r["rcode"] == 0 else None
            except Exception:
                return None
        ips, err, ms = resolve(name, timeout=2)
        return ms if ips else None

    # -- control
    def start(self, interval, target, dns_name):
        self.stop()
        ctx_base()
        gw = CTX.get("gateway")
        servers = [s for s in dns_servers() if ":" not in s]
        with self.lock:
            self.samples, self.incidents, self.dropped, self._open = [], [], 0, None
            self.cfg = {"interval": interval, "target": target, "dns_name": dns_name, "gateway": gw,
                        "dns_server": servers[0] if servers else None}
            self.started, self.stopped_at = time.time(), None
        self.cfg["gw_mode"], self.cfg["target_mode"] = par(lambda: self._pick_mode(gw), lambda: self._pick_mode(target))
        self.stop_evt = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self):
        if self.running:
            self.stop_evt.set()
            self.thread.join(timeout=10)
            self.stopped_at = time.time()
            with self.lock:
                self._close_incident()

    def _close_incident(self):
        if self._open:
            self.incidents.append(self._open)
            self._open = None
            if len(self.incidents) > 1000:
                self.incidents = self.incidents[-1000:]

    def _loop(self):
        c = self.cfg
        while not self.stop_evt.is_set():
            t0 = time.time()
            gw, inet, dns = par(lambda: self._probe(c["gateway"], c["gw_mode"]),
                                lambda: self._probe(c["target"], c["target_mode"]),
                                self._dns)
            kind = None
            if c["gateway"] and gw is None:
                kind = "local"
            elif inet is None:
                kind = "internet"
            elif dns is None:
                kind = "dns"
            r = lambda v: None if v is None else round(v, 1)
            with self.lock:
                self.samples.append([round(t0, 1), r(gw), r(inet), r(dns)])
                if len(self.samples) > self.MAX:
                    self.samples = self.samples[1000:]
                    self.dropped += 1000
                if kind:
                    if self._open and self._open["kind"] == kind and t0 - self._open["end"] <= c["interval"] * 2.5:
                        self._open["end"], self._open["n"] = t0, self._open["n"] + 1
                    else:
                        self._close_incident()
                        self._open = {"kind": kind, "start": t0, "end": t0, "n": 1}
                else:
                    self._close_incident()
            self.stop_evt.wait(max(0.2, c["interval"] - (time.time() - t0)))

    def data(self, since=0):
        with self.lock:
            start = max(0, since - self.dropped)
            inc = list(self.incidents) + ([dict(self._open, ongoing=True)] if self._open else [])
            return {"running": self.running, "cfg": self.cfg, "started": self.started, "stopped": self.stopped_at,
                    "total": self.dropped + len(self.samples), "from": self.dropped + start,
                    "samples": self.samples[start:], "incidents": inc, "now": time.time()}


MONITOR = Monitor()


# --------------------------------------------------------------------------- storage & web helpers

_DATA_DIR = None


def data_dir():
    """Writable folder for settings/history: next to the program (portable/USB), else ~/.netdoctor."""
    global _DATA_DIR
    if _DATA_DIR:
        return _DATA_DIR
    for d in (os.path.join(APP_DIR, "netdoctor-data"), os.path.join(os.path.expanduser("~"), ".netdoctor"),
              os.path.join(tempfile.gettempdir(), "netdoctor-data")):
        try:
            os.makedirs(d, exist_ok=True)
            t = os.path.join(d, ".write-test")
            open(t, "w").close()
            os.remove(t)
            _DATA_DIR = d
            return d
        except OSError:
            continue
    raise OSError("No writable folder for NetDoctor data")


DATA_LOCK = threading.Lock()


def jload(name, default=None):
    try:
        with open(os.path.join(data_dir(), name), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def jsave(name, obj):
    p = os.path.join(data_dir(), name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with DATA_LOCK:
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f)
        os.replace(tmp, p)


def cfg_get(k):
    return (jload("config.json", {}) or {}).get(k)


def cfg_set(k, v):
    c = jload("config.json", {}) or {}
    if v:
        c[k] = v
    else:
        c.pop(k, None)
    jsave("config.json", c)


def jreq(url, method="GET", headers=None, data=None, form=None, timeout=15):
    """HTTP request returning (status, parsed JSON or text)."""
    h = {"User-Agent": "NetDoctor/" + VERSION, "Accept": "application/json"}
    h.update(headers or {})
    body = None
    if form is not None:
        body = urllib.parse.urlencode(form).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    elif data is not None:
        body = json.dumps(data).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw, status = r.read(5_000_000), r.status
    except urllib.error.HTTPError as e:
        raw, status = (e.read() or b""), e.code
    txt = raw.decode("utf-8", "replace")
    try:
        return status, json.loads(txt)
    except ValueError:
        return status, txt


def fetch_text(url, timeout=12, limit=5_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": "NetDoctor/" + VERSION})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(limit).decode("utf-8", "replace")


def trace_info():
    """Public IP / country / Cloudflare colo via cdn-cgi/trace (cached per run)."""
    if CTX.get("trace"):
        return CTX["trace"]
    try:
        kv = dict(l.split("=", 1) for l in fetch_text("https://www.cloudflare.com/cdn-cgi/trace", 6).splitlines() if "=" in l)
    except Exception:
        kv = {}
    CTX["trace"] = kv
    if kv.get("ip"):
        CTX["public_ip"] = kv["ip"]
    return kv


def public_ip():
    return CTX.get("public_ip") or trace_info().get("ip")


def rdns(ip, timeout=2):
    box = {}

    def w():
        try:
            box["n"] = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass

    t = threading.Thread(target=w, daemon=True)
    t.start()
    t.join(timeout)
    return box.get("n")


CLOUDFLARE_NETS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")]


def in_cloudflare(ip):
    try:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in CLOUDFLARE_NETS)
    except ValueError:
        return False


# --------------------------------------------------------------------------- speed test (Cloudflare)

SPEED_HOST = "speed.cloudflare.com"
_UP_BLOCK = os.urandom(65536)


def _speed_meta():
    try:
        st, j = jreq("https://speed.cloudflare.com/meta", timeout=6)
        if st == 200 and isinstance(j, dict) and j.get("clientIp"):
            return {"isp": j.get("asOrganization"), "ip": j.get("clientIp"), "colo": j.get("colo"),
                    "city": j.get("city"), "country": j.get("country")}
    except Exception:
        pass
    kv = trace_info()
    return {"ip": kv.get("ip"), "colo": kv.get("colo"), "country": kv.get("loc")}


def _lat_sampler(stop, out):
    while not stop.is_set():
        st, ms = tcp_connect("1.1.1.1", 443, 2)
        if ms is not None and st in ("open", "closed"):
            out.append(ms)
        stop.wait(0.25)


def _dl_worker(stop, counter, lock, errors):
    import http.client
    conn = None
    while not stop.is_set():
        try:
            if conn is None:
                conn = http.client.HTTPSConnection(SPEED_HOST, timeout=10)
            conn.request("GET", "/__down?bytes=25000000", headers={"User-Agent": "NetDoctor/" + VERSION})
            r = conn.getresponse()
            if r.status != 200:
                errors.append("download HTTP %d" % r.status)
                r.read()
                stop.wait(1)
                continue
            while not stop.is_set():
                b = r.read(65536)
                if not b:
                    break
                with lock:
                    counter[0] += len(b)
        except Exception as e:
            errors.append(str(e))
            conn = None
            stop.wait(0.5)
    try:
        if conn:
            conn.close()
    except Exception:
        pass


def _ul_worker(stop, counter, lock, errors):
    import http.client
    size = 10_000_000
    while not stop.is_set():
        conn = None
        try:
            conn = http.client.HTTPSConnection(SPEED_HOST, timeout=15)
            conn.putrequest("POST", "/__up")
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Content-Length", str(size))
            conn.putheader("User-Agent", "NetDoctor/" + VERSION)
            conn.endheaders()
            sent = 0
            while sent < size and not stop.is_set():
                n = min(65536, size - sent)
                conn.send(_UP_BLOCK[:n])
                sent += n
                with lock:
                    counter[0] += n
            if not stop.is_set():
                conn.getresponse().read()
        except Exception as e:
            errors.append(str(e))
            stop.wait(0.5)
        finally:
            try:
                if conn:
                    conn.close()
            except Exception:
                pass


def _speed_phase(kind, seconds, streams, job):
    stop, lock, counter, errors, lat = threading.Event(), threading.Lock(), [0], [], []
    worker = _dl_worker if kind == "download" else _ul_worker
    ths = [threading.Thread(target=worker, args=(stop, counter, lock, errors), daemon=True) for _ in range(streams)]
    lt = threading.Thread(target=_lat_sampler, args=(stop, lat), daemon=True)
    t0 = time.time()
    for t in ths:
        t.start()
    lt.start()
    hist = []
    try:
        while time.time() - t0 < seconds and job not in STOPPED:
            time.sleep(0.5)
            now = time.time()
            with lock:
                b = counter[0]
            hist.append((now, b))
            old = next((h for h in hist if h[0] >= now - 2.0), hist[0])
            mbps = (b - old[1]) * 8 / 1e6 / (now - old[0]) if now > old[0] and old is not hist[-1] else 0
            yield {"type": "sample", "phase": kind, "mbps": round(mbps, 1), "t": round(now - t0, 1),
                   "lat": round(lat[-1], 1) if lat else None}
    finally:
        stop.set()
    mbps = 0.0
    if len(hist) >= 4:
        i = max(1, len(hist) // 4)
        (ta, ba), (tb, bb) = hist[i], hist[-1]
        mbps = (bb - ba) * 8 / 1e6 / max(0.001, tb - ta)
    for t in ths:
        t.join(1)
    return mbps, lat, errors


def _median(a):
    a = sorted(x for x in a if x is not None)
    return a[len(a) // 2] if a else None


def bloat_grade(increase):
    if increase is None:
        return "?"
    for lim, g in ((5, "A+"), (30, "A"), (60, "B"), (200, "C"), (400, "D")):
        if increase < lim:
            return g
    return "F"


def speed_events(job):
    yield {"type": "start", "job": job, "cmd": "Speed test (Cloudflare)"}
    meta = _speed_meta()
    yield {"type": "meta", **meta}
    yield {"type": "phase", "phase": "latency"}
    idle = []
    for _ in range(12):
        if job in STOPPED:
            break
        st, ms = tcp_connect("1.1.1.1", 443, 2)
        ok = ms is not None and st in ("open", "closed")
        if ok:
            idle.append(ms)
        yield {"type": "sample", "phase": "latency", "ms": round(ms, 1) if ok else None}
        time.sleep(0.15)
    if not idle:
        yield {"type": "error", "error": "Can't reach the test server (Cloudflare). Check your internet connection."}
        yield {"type": "end", "code": 1}
        return
    yield {"type": "phase", "phase": "download"}
    down, lat_d, err_d = yield from _speed_phase("download", 10, 6, job)
    up, lat_u, err_u = 0.0, [], []
    if job not in STOPPED:
        yield {"type": "phase", "phase": "upload"}
        up, lat_u, err_u = yield from _speed_phase("upload", 10, 4, job)
    idle_med = _median(idle)
    jitter = sum(abs(a - b) for a, b in zip(idle, idle[1:])) / (len(idle) - 1) if len(idle) > 1 else 0
    ld, lu = _median(lat_d), _median(lat_u)
    worst = max([x for x in (ld, lu) if x is not None], default=None)
    inc = max(0.0, worst - idle_med) if worst is not None else None
    res = {"ts": time.time(), "down": round(down, 1), "up": round(up, 1), "idle_ms": round(idle_med, 1), "jitter_ms": round(jitter, 1),
           "loaded_down_ms": round(ld, 1) if ld else None, "loaded_up_ms": round(lu, 1) if lu else None,
           "bloat_ms": round(inc, 1) if inc is not None else None, "grade": bloat_grade(inc), **{k: meta.get(k) for k in ("isp", "colo", "city", "country")},
           "errors": sorted(set(err_d + err_u))[:5] if (down == 0 or up == 0) else []}
    if job not in STOPPED and (down or up):
        hist = jload("speedtests.json", []) or []
        hist.append(res)
        jsave("speedtests.json", hist[-200:])
    yield {"type": "result", **res}
    yield {"type": "end", "code": 0, "stopped": job in STOPPED}


# --------------------------------------------------------------------------- Wi-Fi analyzer

def _band(ch=None, freq=None, band=None):
    if band:
        m = re.search(r"([\d.]+)\s*GHz", band)
        if m:
            b = float(m.group(1))
            return "6 GHz" if b >= 5.9 else "5 GHz" if b >= 4.9 else "2.4 GHz"
    if freq:
        f = float(freq)
        return "6 GHz" if f >= 5925 else "5 GHz" if f >= 4900 else "2.4 GHz"
    if ch:
        return "2.4 GHz" if ch <= 14 else "5 GHz"
    return "?"


def _wifi_win():
    nets, err = [], None
    rc, out = run(["netsh", "wlan", "show", "networks", "mode=bssid"], 20)
    if not re.search(r"BSSID", out):
        err = out.strip()[:300] or "netsh returned nothing"
        if re.search(r"location|lokacij|lokalizacij", out, re.I):
            err = ("Windows only allows Wi-Fi scanning with Location turned on: Settings > Privacy & security > Location > "
                   "turn on Location services and 'Let desktop apps access your location', then scan again.")
        return nets, err
    ssid = auth = cur = None
    for line in out.splitlines():
        m = re.match(r"^SSID \d+\s*:\s*(.*)$", line)
        if m:
            ssid, auth, cur = m.group(1).strip(), None, None
            continue
        m = re.match(r"^\s+BSSID \d+\s*:\s*([0-9a-fA-F:]{17})", line)
        if m:
            cur = {"ssid": ssid or "", "bssid": m.group(1).lower(), "security": auth}
            nets.append(cur)
            continue
        m = re.match(r"^\s+[^:]+?\s*:\s*(.+)$", line)
        if not m:
            continue
        v = m.group(1).strip()
        if cur is None:
            if auth is None and re.search(r"WPA|WEP|Open|Otvoren|OWE|SAE", v, re.I):
                auth = v
            continue
        if "signal" not in cur and re.fullmatch(r"\d{1,3}\s*%", v):
            cur["signal"] = int(v.rstrip("% "))
        elif "band_raw" not in cur and re.fullmatch(r"[\d.,]+\s*GHz", v):
            cur["band_raw"] = v.replace(",", ".")
        elif "radio" not in cur and v.startswith("802.11"):
            cur["radio"] = v
        elif "channel" not in cur and "signal" in cur and re.fullmatch(r"\d{1,3}", v):
            cur["channel"] = int(v)
    rc, inf = run(["netsh", "wlan", "show", "interfaces"])
    b = re.search(r"BSSID\s*:\s*([0-9a-fA-F:]{17})", inf)
    conn = b.group(1).lower() if b else None
    for n_ in nets:
        n_["connected"] = n_["bssid"] == conn
    return nets, err


def _wifi_linux():
    if not shutil.which("nmcli"):
        return [], "Wi-Fi scanning needs NetworkManager (nmcli)."
    rc, out = run(["nmcli", "-t", "-f", "IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "auto"], 30)
    nets = []
    for line in out.splitlines():
        p = [x.replace("\\:", ":") for x in re.split(r"(?<!\\):", line)]
        if len(p) >= 7 and re.fullmatch(r"[0-9A-Fa-f:]{17}", p[2]):
            fq = re.match(r"(\d+)", p[4])
            nets.append({"connected": p[0].strip() == "*", "ssid": p[1], "bssid": p[2].lower(), "channel": int(p[3]) if p[3].isdigit() else None,
                         "freq": int(fq.group(1)) if fq else None, "signal": int(p[5]) if p[5].isdigit() else None, "security": p[6] or "Open"})
    return nets, (None if nets else (out.strip()[:300] or "No Wi-Fi networks found (no wireless adapter?)."))


def _wifi_mac():
    rc, out = run(["system_profiler", "SPAirPortDataType"], 40)
    nets, sect, cur = [], None, None
    for line in out.splitlines():
        s = line.strip()
        if not s:
            continue
        indent = len(line) - len(line.lstrip())
        if s.startswith("Current Network Information:"):
            sect, cur = "cur", None
            continue
        if s.startswith("Other Local Wi-Fi Networks:"):
            sect, cur = "other", None
            continue
        if indent <= 10:
            sect, cur = None, None
            continue
        if sect and indent == 12 and s.endswith(":"):
            cur = {"ssid": s[:-1], "connected": sect == "cur"}
            nets.append(cur)
            continue
        if cur is not None and sect and ":" in s:
            k, v = [x.strip() for x in s.split(":", 1)]
            if k == "Channel":
                m = re.match(r"(\d+)(?:\s*\(([\d.]+)GHz)?", v)
                if m:
                    cur["channel"] = int(m.group(1))
                    if m.group(2):
                        cur["band_raw"] = m.group(2) + " GHz"
            elif k == "Security":
                cur["security"] = v
            elif k == "PHY Mode":
                cur["radio"] = v
            elif k.startswith("Signal"):
                m = re.match(r"(-?\d+)", v)
                if m:
                    cur["signal"] = max(0, min(100, 2 * (int(m.group(1)) + 100)))
    for n_ in nets:
        n_.setdefault("bssid", "")
    err = None if nets else "No Wi-Fi networks reported by macOS."
    if any(n_["ssid"] in ("<redacted>", "") for n_ in nets):
        err = "macOS hides network names unless Location access is granted to the terminal/app running NetDoctor."
    return nets, err


BLOCKS5 = [(36, 48), (52, 64), (100, 112), (116, 128), (132, 144), (149, 161), (165, 177)]


def wifi_scan():
    nets, err = (_wifi_win if IS_WIN else _wifi_linux if IS_LINUX else _wifi_mac)()
    for n_ in nets:
        n_["band"] = _band(n_.get("channel"), n_.get("freq"), n_.get("band_raw"))
        n_["signal"] = n_.get("signal") or 0
        n_["dbm"] = round(n_["signal"] / 2 - 100)
        sec = (n_.get("security") or "").upper()
        n_["weak"] = (not sec or sec in ("NONE", "--") or "OPEN" in sec or "OTVOREN" in sec or "WEP" in sec or "TKIP" in sec) and "OWE" not in sec
    nets.sort(key=lambda x: -x["signal"])
    conn = next((n_ for n_ in nets if n_.get("connected")), None)
    own_ssid = conn["ssid"] if conn else None
    others = [n_ for n_ in nets if n_["ssid"] != own_ssid or not own_ssid]

    def load24(c):
        return sum(o["signal"] / 100.0 * max(0.0, 1 - abs(c - o["channel"]) / 5.0) for o in others if o["band"] == "2.4 GHz" and o.get("channel"))

    def block(c):
        return next((b for b in BLOCKS5 if b[0] <= c <= b[1]), None)

    def load5(c):
        return sum(o["signal"] / 100.0 * (1.0 if o.get("channel") == c else 0.5 if o.get("channel") and block(o["channel"]) == block(c) else 0)
                   for o in others if o["band"] == "5 GHz")

    c24 = {c: round(load24(c), 2) for c in (1, 6, 11)}
    c5 = {c: round(load5(c), 2) for c in (36, 40, 44, 48, 149, 153, 157, 161)}
    # prefer UNII-1 (36-48): 149-161 aren't permitted for Wi-Fi in every country (e.g. parts of Europe)
    rec = {"2.4 GHz": min(c24, key=c24.get), "5 GHz": min(c5, key=lambda c: c5[c] + (0.6 if c >= 149 else 0))}
    cur = None
    if conn and conn.get("channel"):
        ch = conn["channel"]
        load = load24(ch) if conn["band"] == "2.4 GHz" else load5(ch) if conn["band"] == "5 GHz" else None
        best = c24[rec["2.4 GHz"]] if conn["band"] == "2.4 GHz" else c5[rec["5 GHz"]] if conn["band"] == "5 GHz" else None
        cur = {"ssid": own_ssid, "channel": ch, "band": conn["band"], "load": round(load, 2) if load is not None else None,
               "best": rec.get(conn["band"]), "best_load": best, "signal": conn["signal"]}
    usage = {}
    for n_ in nets:
        if n_.get("channel"):
            u = usage.setdefault(n_["band"], {}).setdefault(str(n_["channel"]), {"n": 0, "max": 0, "own": False})
            u["n"] += 1
            u["max"] = max(u["max"], n_["signal"])
            u["own"] = u["own"] or (own_ssid is not None and n_["ssid"] == own_ssid)
    return {"networks": nets, "error": err, "connected": cur, "recommend": rec, "load24": c24, "load5": c5, "usage": usage}


# --------------------------------------------------------------------------- LAN device inventory

def norm_mac(m):
    parts = re.split(r"[:-]", m.strip())
    return ":".join(p.zfill(2) for p in parts).lower() if len(parts) == 6 else None


def _mac_ok(m):
    return m and m not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") and not m.startswith(("01:00:5e", "33:33"))


def arp_table():
    out = {}
    if IS_LINUX:
        for line in rd("/proc/net/arp").splitlines()[1:]:
            p = line.split()
            if len(p) >= 4 and p[2] != "0x0":
                out[p[0]] = norm_mac(p[3])
    elif IS_WIN:
        for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\s+((?:[0-9a-f]{2}-){5}[0-9a-f]{2})", run(["arp", "-a"])[1], re.I):
            out[m.group(1)] = norm_mac(m.group(2))
    else:
        for m in re.finditer(r"\((\d+\.\d+\.\d+\.\d+)\) at ((?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2})", run(["arp", "-an"])[1], re.I):
            out[m.group(1)] = norm_mac(m.group(2))
    return {ip: mac for ip, mac in out.items() if _mac_ok(mac)}


def local_cidr():
    ip = primary_ip()
    if not ip:
        return None, None
    prefix = None
    try:
        if IS_WIN:
            j, _ = ps("(Get-NetIPAddress -IPAddress %s -ErrorAction SilentlyContinue | Select-Object -First 1).PrefixLength | ConvertTo-Json" % psq(ip))
            prefix = int(j) if isinstance(j, (int, float)) else None
        elif IS_LINUX:
            m = re.search(r"inet %s/(\d+)" % re.escape(ip), run(["ip", "-o", "-4", "addr", "show"])[1])
            prefix = int(m.group(1)) if m else None
        else:
            m = re.search(r"inet %s netmask 0x([0-9a-f]{8})" % re.escape(ip), run(["ifconfig"])[1])
            prefix = bin(int(m.group(1), 16)).count("1") if m else None
    except (ValueError, TypeError):
        prefix = None
    prefix = max(prefix or 24, 22)  # never sweep more than 1024 addresses
    return str(ipaddress.ip_network("%s/%d" % (ip, prefix), strict=False)), ip


def own_mac():
    try:
        if IS_LINUX:
            ctx_base()
            return norm_mac(rd("/sys/class/net/%s/address" % CTX.get("iface"))) if CTX.get("iface") else None
        if IS_WIN:
            j, _ = ps("(Get-NetAdapter -Name %s).MacAddress | ConvertTo-Json" % psq(_win_alias() or ""))
            return norm_mac(j) if isinstance(j, str) else None
        ctx_base()
        m = re.search(r"ether ([0-9a-f:]{17})", run(["ifconfig", CTX.get("iface") or "en0"])[1])
        return m.group(1) if m else None
    except Exception:
        return None


_OUI = None


def oui_db():
    global _OUI
    if _OUI is not None:
        return _OUI
    _OUI = {}
    cands = [os.path.join(APP_DIR, "nmap", "nmap-mac-prefixes"), "/usr/share/nmap/nmap-mac-prefixes", "/usr/local/share/nmap/nmap-mac-prefixes",
             "/opt/homebrew/share/nmap/nmap-mac-prefixes", r"C:\Program Files (x86)\Nmap\nmap-mac-prefixes", r"C:\Program Files\Nmap\nmap-mac-prefixes"]
    nm = nmap_path()
    if nm:
        cands.insert(0, os.path.join(os.path.dirname(os.path.realpath(nm)), "nmap-mac-prefixes"))
        cands.insert(1, os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(nm))), "share", "nmap", "nmap-mac-prefixes"))
    for c in cands:
        try:
            with open(c, encoding="utf-8", errors="replace") as f:
                for line in f:
                    p = line.strip().split(None, 1)
                    if len(p) == 2 and not p[0].startswith("#"):
                        _OUI[p[0].upper()] = p[1]
            if _OUI:
                break
        except OSError:
            continue
    return _OUI


def mac_vendor(mac):
    if not mac:
        return None
    if int(mac[:2], 16) & 2:
        return "Private (randomized) MAC"
    h = mac.replace(":", "").upper()
    db = oui_db()
    for n in (9, 7, 6):
        if h[:n] in db:
            return db[h[:n]]
    return None


def _read_name(d, o):
    labels, end, hops = [], None, 0
    while o < len(d):
        l = d[o]
        if l == 0:
            o += 1
            break
        if l & 0xC0 == 0xC0:
            if end is None:
                end = o + 2
            o = ((l & 0x3F) << 8) | d[o + 1]
            hops += 1
            if hops > 15:
                break
            continue
        labels.append(d[o + 1:o + 1 + l].decode("utf-8", "replace"))
        o += 1 + l
    return ".".join(labels), (end if end is not None else o)


def netbios_name(ip, timeout=0.8):
    q = struct.pack(">HHHHHH", secrets.randbelow(65536), 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\x00" + struct.pack(">HH", 0x21, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, (ip, 137))
        d, _ = s.recvfrom(2048)
        n = d[56]
        for i in range(n):
            e = d[57 + 18 * i:57 + 18 * (i + 1)]
            if len(e) == 18 and e[15] == 0 and not struct.unpack(">H", e[16:18])[0] & 0x8000:
                return e[:15].decode("ascii", "replace").strip()
    except (OSError, IndexError, struct.error):
        pass
    finally:
        s.close()
    return None


def mdns_name(ip, timeout=0.8):
    qn = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    q = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in qn.split(".")) + b"\x00" + struct.pack(">HH", 12, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, (ip, 5353))
        d, _ = s.recvfrom(4096)
        qd, an = struct.unpack(">HH", d[4:8])
        o = 12
        for _ in range(qd):
            o = _skip_name(d, o) + 4
        for _ in range(an):
            o = _skip_name(d, o)
            t, _c, _ttl, ln = struct.unpack(">HHIH", d[o:o + 10])
            o += 10
            if t == 12:
                name, _ = _read_name(d, o)
                return re.sub(r"\.local\.?$", "", name)
            o += ln
    except (OSError, IndexError, struct.error):
        pass
    finally:
        s.close()
    return None


def _alive(ip):
    p = ping(ip, 1, 1)
    if p.get("missing"):
        return any(tcp_connect(ip, port, 0.4)[0] in ("open", "closed") for port in (80, 443, 445, 22, 62078))
    return p["received"] > 0


def lan_events(job):
    net, myip = local_cidr()
    if not net:
        raise ValueError("No network connection: can't determine the local subnet.")
    ctx_base()
    gw = CTX.get("gateway")
    hosts = [str(h) for h in ipaddress.ip_network(net).hosts() if str(h) != myip]
    yield {"type": "start", "job": job, "cmd": "LAN scan of %s" % net}
    yield {"type": "progress", "done": 0, "total": len(hosts), "stage": "Finding devices"}
    alive = set()
    from concurrent.futures import as_completed
    with ThreadPoolExecutor(max_workers=64) as ex:
        futs = {ex.submit(_alive, h): h for h in hosts}
        for i, f in enumerate(as_completed(futs), 1):
            if job in STOPPED:
                for x in futs:
                    x.cancel()
                break
            try:
                if f.result():
                    alive.add(futs[f])
            except Exception:
                pass
            if i % 16 == 0 or i == len(hosts):
                yield {"type": "progress", "done": i, "total": len(hosts), "found": len(alive), "stage": "Finding devices"}
    if job in STOPPED:
        yield {"type": "end", "code": 0, "stopped": True}
        return
    arp = arp_table()
    netobj = ipaddress.ip_network(net)
    ips = sorted({ip for ip in alive} | {ip for ip in arp if ipaddress.ip_address(ip) in netobj}, key=lambda x: ipaddress.ip_address(x))
    yield {"type": "progress", "done": 0, "total": len(ips), "stage": "Identifying devices"}

    def ident(ip):
        names = []
        n1, n2, n3 = par(lambda: rdns(ip, 1.5), lambda: netbios_name(ip), lambda: mdns_name(ip))
        for n in (n2, n3, n1):
            if n and n not in names and n != ip:
                names.append(n)
        return ip, names

    found = {}
    with ThreadPoolExecutor(max_workers=32) as ex:
        for i, (ip, names) in enumerate(ex.map(ident, ips), 1):
            found[ip] = names
            if i % 8 == 0 or i == len(ips):
                yield {"type": "progress", "done": i, "total": len(ips), "stage": "Identifying devices"}
    me = own_mac()
    devices = [{"ip": ip, "mac": arp.get(ip), "names": found.get(ip, [])} for ip in ips]
    devices.append({"ip": myip, "mac": me, "names": [socket.gethostname()], "self": True})
    for d in devices:
        d["vendor"] = mac_vendor(d["mac"])
        d["router"] = d["ip"] == gw
    inv = jload("lan-inventory.json", {}) or {}
    netid = arp.get(gw) or net
    N = inv.setdefault(netid, {"subnet": net, "devices": {}, "scans": 0})
    first = N["scans"] == 0
    now = time.time()
    for d in devices:
        key = d["mac"] or "ip-" + d["ip"]
        rec = N["devices"].get(key)
        if rec is None:
            rec = N["devices"][key] = {"first_seen": now, "label": ""}
        rec.update({"ip": d["ip"], "mac": d["mac"], "vendor": d["vendor"], "last_seen": now, "self": bool(d.get("self")), "router": d["router"]})
        if d["names"]:
            rec["names"] = d["names"]
    N.update(scans=N["scans"] + 1, last_scan=now, subnet=net)
    jsave("lan-inventory.json", inv)
    yield {"type": "result", **lan_view(netid, inv, first)}
    yield {"type": "end", "code": 0}


def lan_view(netid=None, inv=None, first=False):
    inv = inv if inv is not None else (jload("lan-inventory.json", {}) or {})
    if netid is None:
        ctx_base()
        gw = CTX.get("gateway")
        netid = arp_table().get(gw) if gw else None
        if netid not in inv:
            net, _ = local_cidr()
            netid = net if net in inv else next(iter(sorted(inv, key=lambda k: -inv[k].get("last_scan", 0))), None)
    N = inv.get(netid)
    if not N:
        return {"netid": None, "devices": []}
    ls = N.get("last_scan", 0)
    devs = []
    for key, r in N["devices"].items():
        devs.append(dict(r, key=key, online=r.get("last_seen") == ls, new=(not first and N["scans"] > 1 and r.get("first_seen") == ls)))
    devs.sort(key=lambda r: (not r["online"], ipaddress.ip_address(r["ip"]) if r.get("ip") else ipaddress.ip_address("0.0.0.0")))
    return {"netid": netid, "subnet": N.get("subnet"), "last_scan": ls, "scans": N["scans"], "first_scan": first or N["scans"] == 1,
            "devices": devs, "has_vendors": bool(oui_db())}


def lan_update(netid, key, label=None, forget=False):
    inv = jload("lan-inventory.json", {}) or {}
    N = inv.get(netid)
    if not N or key not in N["devices"]:
        raise ValueError("Unknown device.")
    if forget:
        del N["devices"][key]
    else:
        N["devices"][key]["label"] = (label or "").strip()[:60]
    jsave("lan-inventory.json", inv)
    return lan_view(netid, inv)


# --------------------------------------------------------------------------- threat intel: IOC checker + CVE lookup

API_KEYS = {"virustotal": "VirusTotal", "abuseipdb": "AbuseIPDB", "abusech": "abuse.ch (ThreatFox, URLhaus, MalwareBazaar)", "nvd": "NVD (CVE lookups, optional)",
            "github": "GitHub token (only for updates from a private fork)"}


class RateLimit:
    def __init__(self, n, per):
        self.n, self.per, self.calls, self.lock = n, per, [], threading.Lock()

    def wait(self, max_wait=70):
        t_end = time.time() + max_wait
        while True:
            with self.lock:
                now = time.time()
                self.calls = [t for t in self.calls if now - t < self.per]
                if len(self.calls) < self.n:
                    self.calls.append(now)
                    return True
                delay = self.per - (now - self.calls[0]) + 0.1
            if time.time() + delay > t_end:
                return False
            time.sleep(delay)


VT_RATE = RateLimit(4, 60)        # VirusTotal free tier: 4 requests/minute
NVD_RATE = RateLimit(5, 30)       # NVD without key: 5 requests / 30 s
NVD_RATE_KEY = RateLimit(45, 30)


def refang(s):
    s = s.strip().strip("<>\"'`,;")
    s = re.sub(r"^hxxp", "http", s, flags=re.I)
    s = re.sub(r"^fxp", "ftp", s, flags=re.I)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."), ("[:]", ":"), ("[://]", "://"), ("[/]", "/"), ("[@]", "@")):
        s = s.replace(a, b)
    return s


def ioc_type(v):
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    for n_, t in ((32, "md5"), (40, "sha1"), (64, "sha256")):
        if re.fullmatch(r"[a-fA-F0-9]{%d}" % n_, v):
            return t
    if re.match(r"^[a-z][a-z0-9+.-]*://\S+$", v, re.I):
        return "url"
    if re.fullmatch(r"(?=.{4,253}$)([a-z0-9_-]{1,63}\.)+[a-z]{2,63}\.?", v, re.I):
        return "domain"
    return None


def _src(name, status, summary, link=None, details=None):
    return {"source": name, "status": status, "summary": summary, "link": link, "details": details or []}


def vt_url_id(u):
    return base64.urlsafe_b64encode(u.encode()).decode().strip("=")


def src_virustotal(v, t):
    gui = {"ip": "ip-address/" + v, "domain": "domain/" + v, "url": "url/" + vt_url_id(v)}.get(t, "file/" + v.lower())
    link = "https://www.virustotal.com/gui/" + gui
    key = cfg_get("virustotal")
    if not key:
        return _src("VirusTotal", "skipped", "Add a free API key in Settings to check 70+ antivirus engines.", link)
    path = {"ip": "ip_addresses/" + v, "domain": "domains/" + v, "url": "urls/" + vt_url_id(v)}.get(t, "files/" + v)
    if not VT_RATE.wait():
        return _src("VirusTotal", "error", "Rate limit (free key: 4 lookups/minute). Try again in a minute.", link)
    st, j = jreq("https://www.virustotal.com/api/v3/" + path, headers={"x-apikey": key}, timeout=20)
    if st == 404:
        return _src("VirusTotal", "unknown", "Not in VirusTotal's database.", link)
    if st in (401, 403):
        return _src("VirusTotal", "error", "API key rejected.", link)
    if st == 429:
        return _src("VirusTotal", "error", "Rate limit or daily quota reached.", link)
    if st != 200 or not isinstance(j, dict):
        return _src("VirusTotal", "error", "HTTP %s" % st, link)
    a = (j.get("data") or {}).get("attributes") or {}
    s = a.get("last_analysis_stats") or {}
    mal, sus = s.get("malicious", 0), s.get("suspicious", 0)
    total = sum(v_ for v_ in s.values() if isinstance(v_, int))
    det = []
    lbl = (a.get("popular_threat_classification") or {}).get("suggested_threat_label")
    if lbl:
        det.append("Threat label: %s" % lbl)
    if a.get("meaningful_name"):
        det.append("File name: %s (%s)" % (a["meaningful_name"], a.get("type_description") or "?"))
    if t == "ip":
        det.append("Owner: %s (AS%s), country %s" % (a.get("as_owner"), a.get("asn"), a.get("country")))
    if t == "domain":
        if a.get("creation_date"):
            age = (time.time() - a["creation_date"]) / 86400
            det.append("Registered %d days ago%s (registrar %s)" % (age, ", VERY NEW" if age < 30 else "", a.get("registrar")))
        cats = sorted(set((a.get("categories") or {}).values()))
        if cats:
            det.append("Categories: " + ", ".join(cats[:5]))
    if a.get("tags"):
        det.append("Tags: " + ", ".join(a["tags"][:8]))
    if "reputation" in a:
        det.append("Community reputation: %s" % a["reputation"])
    status = "malicious" if mal >= 3 else "suspicious" if (mal or sus) else "clean"
    return _src("VirusTotal", status, "%d/%d engines flag it as malicious%s." % (mal, total, ", %d suspicious" % sus if sus else ""), link, det)


def src_abuseipdb(v, t):
    link = "https://www.abuseipdb.com/check/" + v
    if not cfg_get("abuseipdb"):
        return _src("AbuseIPDB", "skipped", "Add a free API key in Settings for abuse reports.", link)
    d = abuseipdb_check(v)
    if not d or d.get("error"):
        return _src("AbuseIPDB", "error", (d or {}).get("error", "no data"), link)
    sc, rep = d.get("abuseConfidenceScore", 0), d.get("totalReports", 0)
    status = "malicious" if sc >= 75 else "suspicious" if sc >= 25 else "info" if rep else "clean"
    det = ["ISP %s (%s), %s, country %s" % (d.get("isp"), d.get("domain"), d.get("usageType"), d.get("countryCode"))]
    if d.get("isTor"):
        det.append("Tor exit node")
    if d.get("lastReportedAt"):
        det.append("Last reported %s" % d["lastReportedAt"][:10])
    return _src("AbuseIPDB", status, "Abuse confidence %s%%, %s report(s) from %s user(s) in 90 days." % (sc, rep, d.get("numDistinctUsers", 0)), link, det)


def _abusech(url, form=None, data=None):
    st, j = jreq(url, method="POST", headers={"Auth-Key": cfg_get("abusech")}, form=form, data=data, timeout=20)
    if st in (401, 403):
        raise ValueError("abuse.ch Auth-Key rejected")
    if not isinstance(j, dict):
        raise ValueError("HTTP %s" % st)
    return j


def src_threatfox(v, t):
    link = "https://threatfox.abuse.ch/browse.php?search=ioc%3A" + urllib.parse.quote(v)
    if not cfg_get("abusech"):
        return _src("ThreatFox", "skipped", "Add a free abuse.ch Auth-Key in Settings.", link)
    try:
        q = {"query": "search_hash", "hash": v} if t in ("md5", "sha1", "sha256") else {"query": "search_ioc", "search_term": v, "exact_match": True}
        j = _abusech("https://threatfox-api.abuse.ch/api/v1/", data=q)
    except Exception as e:
        return _src("ThreatFox", "error", str(e), link)
    rows = j.get("data") if j.get("query_status") == "ok" and isinstance(j.get("data"), list) else []
    if not rows:
        return _src("ThreatFox", "clean", "Not listed as an indicator of compromise.", link)
    mw = sorted({r.get("malware_printable") or "?" for r in rows})
    det = ["%s: %s, %s (confidence %s%%, first seen %s)" % (r.get("ioc"), r.get("malware_printable"), r.get("threat_type_desc"), r.get("confidence_level"), (r.get("first_seen") or "")[:10]) for r in rows[:5]]
    return _src("ThreatFox", "malicious", "Listed as IOC for: %s." % ", ".join(mw[:4]), link, det)


def src_urlhaus(v, t):
    link = "https://urlhaus.abuse.ch/browse.php?search=" + urllib.parse.quote(v)
    if not cfg_get("abusech"):
        return _src("URLhaus", "skipped", "Add a free abuse.ch Auth-Key in Settings.", link)
    try:
        if t == "url":
            j = _abusech("https://urlhaus-api.abuse.ch/v1/url/", form={"url": v})
        elif t in ("md5", "sha256"):
            j = _abusech("https://urlhaus-api.abuse.ch/v1/payload/", form={("md5_hash" if t == "md5" else "sha256_hash"): v})
        else:
            j = _abusech("https://urlhaus-api.abuse.ch/v1/host/", form={"host": v})
    except Exception as e:
        return _src("URLhaus", "error", str(e), link)
    if j.get("query_status") != "ok":
        return _src("URLhaus", "clean", "Not known for distributing malware.", link)
    if t == "url":
        online = j.get("url_status") == "online"
        return _src("URLhaus", "malicious" if online else "suspicious", "Malware URL (%s), status %s%s." % (
            j.get("threat"), j.get("url_status"), ", tags: " + ", ".join(j.get("tags") or []) if j.get("tags") else ""), link)
    if t in ("md5", "sha256"):
        return _src("URLhaus", "malicious", "Known malware payload: %s, %s, seen on %s URL(s)." % (j.get("file_type"), j.get("signature") or "unknown family", j.get("url_count")), link)
    urls = j.get("urls") or []
    online = [u for u in urls if u.get("url_status") == "online"]
    det = ["%s [%s] %s" % (u.get("url"), u.get("url_status"), u.get("threat")) for u in urls[:5]]
    return _src("URLhaus", "malicious" if online else "suspicious", "Hosted %s malware URL(s), %d still online." % (j.get("url_count") or len(urls), len(online)), link, det)


def src_bazaar(v, t):
    link = "https://bazaar.abuse.ch/browse.php?search=" + urllib.parse.quote(("sha256:" if t == "sha256" else t + ":") + v)
    if not cfg_get("abusech"):
        return _src("MalwareBazaar", "skipped", "Add a free abuse.ch Auth-Key in Settings.", link)
    try:
        j = _abusech("https://mb-api.abuse.ch/api/v1/", form={"query": "get_info", "hash": v})
    except Exception as e:
        return _src("MalwareBazaar", "error", str(e), link)
    if j.get("query_status") != "ok" or not j.get("data"):
        return _src("MalwareBazaar", "unknown", "Sample not in MalwareBazaar.", link)
    d = j["data"][0]
    link = "https://bazaar.abuse.ch/sample/%s/" % d.get("sha256_hash")
    return _src("MalwareBazaar", "malicious", "Known malware: %s (%s, %s), first seen %s." % (
        d.get("signature") or "unknown family", d.get("file_name"), d.get("file_type"), (d.get("first_seen") or "")[:10]), link,
        ["Tags: " + ", ".join(d.get("tags") or [])] if d.get("tags") else [])


def src_dnsbl(v, t):
    if ":" in v:
        return _src("DNS blocklists", "skipped", "IPv4 only.")
    if not ipaddress.ip_address(v).is_global:
        return _src("DNS blocklists", "info", "Private/reserved address, not routable on the internet.")
    hits, notes = [], []
    for (zone, label), codes in zip(DNSBLS, par(*[(lambda z=z: dnsbl_lookup(v, z[0])) for z in DNSBLS])):
        if not codes:
            continue
        if zone == "zen.spamhaus.org":
            for c in codes:
                k, msg = spamhaus_meaning(c)
                (hits if k == "bad" else notes).append("Spamhaus: " + msg)
        else:
            hits.append(label)
    try:
        if v in feodo_set():
            hits.append("Feodo Tracker: botnet C2 server")
    except Exception:
        pass
    if hits:
        bad = any(re.search(r"XBL|DroneBL|Feodo|SBL", h) for h in hits)
        return _src("DNS blocklists", "malicious" if bad else "suspicious", "Listed: " + "; ".join(hits), "https://check.spamhaus.org/", notes)
    return _src("DNS blocklists", "clean", "Not on Spamhaus, SpamCop, DroneBL, PSBL, UCEPROTECT or Feodo." + (" " + "; ".join(notes) if notes else ""), "https://check.spamhaus.org/")


DBL_CODES = {2: "spam domain", 4: "phishing domain", 5: "malware domain", 6: "botnet C&C domain", 102: "abused legit spam", 103: "abused legit redirector",
             104: "abused legit phish", 105: "abused legit malware", 106: "abused legit botnet C&C"}


def src_domaininfo(v, t):
    host = urlparse(v).hostname if t == "url" else v
    if not host or ioc_type(host) != "domain":
        return _src("Spamhaus DBL", "skipped", "Not a domain.")
    ips, err, ms = resolve(host + ".dbl.spamhaus.org", 4)
    codes = [i for i in ips or [] if i.startswith("127.")]
    res_ips, _, _ = resolve(host, 4)
    det = ["Resolves to: " + (", ".join(res_ips[:6]) if res_ips else "nothing (NXDOMAIN or blocked)")]
    if any(c.startswith("127.255.255.") for c in codes):
        return _src("Spamhaus DBL", "unknown", "Spamhaus refused the query (it blocks public DNS resolvers like 1.1.1.1/8.8.8.8).", None, det)
    listed = [DBL_CODES.get(int(c.split(".")[-1]), c) for c in codes if c.startswith("127.0.1.")]
    if listed:
        return _src("Spamhaus DBL", "malicious", "Listed on Spamhaus DBL: %s." % ", ".join(listed), "https://check.spamhaus.org/", det)
    return _src("Spamhaus DBL", "clean", "Not on the Spamhaus domain blocklist.", None, det)


IOC_SOURCES = {
    "ip": [src_virustotal, src_abuseipdb, src_threatfox, src_urlhaus, src_dnsbl],
    "domain": [src_virustotal, src_threatfox, src_urlhaus, src_domaininfo],
    "url": [src_virustotal, src_urlhaus, src_threatfox, src_domaininfo],
    "md5": [src_virustotal, src_bazaar, src_threatfox, src_urlhaus],
    "sha1": [src_virustotal, src_bazaar, src_threatfox],
    "sha256": [src_virustotal, src_bazaar, src_threatfox, src_urlhaus],
}


def ioc_events(text, job):
    raw = [x for x in re.split(r"[\s,;]+", text or "") if x.strip()]
    vals = list(dict.fromkeys(refang(x) for x in raw if refang(x)))[:25]
    if not vals:
        raise ValueError("Paste one or more IPs, domains, URLs or file hashes.")
    yield {"type": "start", "job": job, "cmd": "IOC lookup (%d)" % len(vals)}
    from concurrent.futures import as_completed
    for v in vals:
        if job in STOPPED:
            break
        t = ioc_type(v)
        if t == "domain":
            v = v.rstrip(".").lower()
        yield {"type": "ioc", "value": v, "kind": t}
        if not t:
            yield {"type": "source", "value": v, **_src("Input", "error", "Not recognised as an IP, domain, URL or MD5/SHA1/SHA256 hash.")}
            continue
        with ThreadPoolExecutor(max_workers=6) as ex:
            futs = [ex.submit(fn, v, t) for fn in IOC_SOURCES[t]]
            for f in as_completed(futs):
                try:
                    r = f.result()
                except Exception as e:
                    r = _src("Lookup", "error", str(e))
                yield {"type": "source", "value": v, **r}
    yield {"type": "end", "code": 0}


def cpe23(c):
    if not c:
        return None
    if c.startswith("cpe:2.3:"):
        parts = c.split(":")[2:]
    elif c.startswith("cpe:/"):
        parts = c[5:].split(":")
    else:
        return None
    if len(parts) < 4 or not parts[3] or parts[3] in ("*", "-"):
        return None
    return "cpe:2.3:%s" % ":".join(p.lower() for p in parts[:4])


def _cve_parse(j):
    out = []
    for item in (j.get("vulnerabilities") or []) if isinstance(j, dict) else []:
        c = item.get("cve") or {}
        m = c.get("metrics") or {}
        score = sev = None
        for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if m.get(k):
                cd = m[k][0].get("cvssData") or {}
                score, sev = cd.get("baseScore"), cd.get("baseSeverity") or m[k][0].get("baseSeverity")
                break
        desc = next((d.get("value") for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
        out.append({"id": c.get("id"), "score": score, "sev": sev, "kev": bool(c.get("cisaExploitAdd")),
                    "published": (c.get("published") or "")[:10], "desc": desc[:300]})
    out.sort(key=lambda x: (x["kev"], x["score"] or 0), reverse=True)
    return out


def nvd_query(cpe):
    cache = jload("cve-cache.json", {}) or {}
    hit = cache.get(cpe)
    if hit and time.time() - hit.get("ts", 0) < 7 * 86400:
        return hit["res"]
    key = cfg_get("nvd")
    hdr = {"apiKey": key} if key else {}
    rl = NVD_RATE_KEY if key else NVD_RATE
    full = cpe + ":*" * 7
    res = None
    for params in ({"cpeName": full, "resultsPerPage": 500}, {"virtualMatchString": cpe, "resultsPerPage": 500}):
        if not rl.wait(120):
            raise ValueError("NVD rate limit; try again shortly (an NVD API key raises the limit).")
        st, j = jreq("https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(params), headers=hdr, timeout=40)
        if st == 200 and isinstance(j, dict) and j.get("totalResults"):
            cves = _cve_parse(j)
            res = {"cpe": cpe, "total": j.get("totalResults", len(cves)), "cves": cves[:40], "max": max([c["score"] or 0 for c in cves], default=0),
                   "kev": sum(c["kev"] for c in cves)}
            break
        if st == 403 or st == 429:
            raise ValueError("NVD refused the request (rate limit). Try again in 30 s or add an NVD API key.")
    if res is None:
        res = {"cpe": cpe, "total": 0, "cves": [], "max": 0, "kev": 0}
    cache[cpe] = {"ts": time.time(), "res": res}
    jsave("cve-cache.json", cache)
    return res


def cve_events(cpes, job):
    cl = list(dict.fromkeys(c for c in (cpe23(x) for x in cpes or []) if c))[:30]
    if not cl:
        raise ValueError("No service versions to look up. Run nmap with service detection (-sV).")
    yield {"type": "start", "job": job, "cmd": "CVE lookup for %d service version(s)" % len(cl)}
    for i, c in enumerate(cl, 1):
        if job in STOPPED:
            break
        yield {"type": "progress", "i": i, "n": len(cl), "cpe": c}
        try:
            yield {"type": "cve", **nvd_query(c)}
        except Exception as e:
            yield {"type": "cve", "cpe": c, "error": str(e), "total": None, "cves": []}
    yield {"type": "end", "code": 0}


def settings_view():
    return {"keys": {k: bool(cfg_get(k)) for k in API_KEYS}, "names": API_KEYS, "data_dir": data_dir()}


# --------------------------------------------------------------------------- history & scheduled checks

HIST_KINDS = ("network", "health", "security", "device", "nmap", "speed")
HIST_MAX = 300
STATUS_RANK = {"pass": 0, "info": 0, "skip": 0, "warn": 1, "fail": 2}
CHECK_LOCK = threading.RLock()


def _hist_path(*p):
    d = os.path.join(data_dir(), "history")
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, *p)


def _hist_index():
    return jload(os.path.join("history", "index.json"), []) or []


def _hist_stats(kind, payload):
    if kind in ("network", "health", "security", "device"):
        c = {}
        for r in (payload or {}).values():
            c[r.get("status")] = c.get(r.get("status"), 0) + 1
        return c
    if kind == "nmap":
        hs = [h for h in ((payload or {}).get("result") or {}).get("hosts", []) if h.get("state") == "up"]
        return {"up": len(hs), "open": sum(1 for h in hs for p in h.get("ports", []) if p.get("state") == "open"), "cmd": (payload or {}).get("cmd")}
    if kind == "speed":
        return {k: (payload or {}).get(k) for k in ("down", "up", "idle_ms", "grade")}
    return {}


def hist_save(kind, payload, label=None, scheduled=False):
    if kind not in HIST_KINDS:
        raise ValueError("Unknown history kind.")
    ts = time.time()
    hid = "%s-%s-%s" % (kind, time.strftime("%Y%m%d-%H%M%S", time.localtime(ts)), secrets.token_hex(2))
    entry = {"id": hid, "kind": kind, "ts": ts, "host": socket.gethostname(), "label": (label or "")[:80], "scheduled": scheduled, "payload": payload}
    jsave(os.path.join("history", hid + ".json"), entry)
    with DATA_LOCK:
        idx = _hist_index()
        idx.append({k: entry[k] for k in ("id", "kind", "ts", "label", "scheduled")} | {"stats": _hist_stats(kind, payload)})
        same = [e for e in idx if e["kind"] == kind]
        drop = {e["id"] for e in sorted(same, key=lambda e: e["ts"])[:-HIST_MAX]} if len(same) > HIST_MAX else set()
        for d in drop:
            try:
                os.remove(_hist_path(d + ".json"))
            except OSError:
                pass
        idx = [e for e in idx if e["id"] not in drop]
    jsave(os.path.join("history", "index.json"), idx)
    return {"id": hid, "ts": ts}


def hist_list(kind=None):
    idx = _hist_index()
    return sorted([e for e in idx if not kind or e["kind"] == kind], key=lambda e: -e["ts"])


def _hist_id(hid):
    if not re.fullmatch(r"[\w-]{5,80}", hid or ""):
        raise ValueError("Bad id.")
    return hid


def hist_get(hid):
    e = jload(os.path.join("history", _hist_id(hid) + ".json"))
    if not e:
        raise ValueError("Not found.")
    return e


def hist_delete(hid):
    hid = _hist_id(hid)
    try:
        os.remove(_hist_path(hid + ".json"))
    except OSError:
        pass
    with DATA_LOCK:
        idx = [e for e in _hist_index() if e["id"] != hid]
    jsave(os.path.join("history", "index.json"), idx)
    return {"ok": True}


def slim_result(r):
    return {"status": r.get("status"), "summary": r.get("summary"), "data": r.get("data") or {},
            "fixes": r.get("fixes") or [], "details": (r.get("details") or "")[:3000]}


def desktop_notify(title, body):
    try:
        if IS_WIN:
            ps(r'''
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
$t=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$x=$t.GetElementsByTagName('text'); $null=$x.Item(0).AppendChild($t.CreateTextNode(%s)); $null=$x.Item(1).AppendChild($t.CreateTextNode(%s))
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe').Show((New-Object Windows.UI.Notifications.ToastNotification $t))
''' % (psq(title), psq(body[:250])), timeout=20)
        elif IS_MAC:
            q = lambda s: '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
            run(["osascript", "-e", "display notification %s with title %s" % (q(body[:250]), q(title))])
        elif shutil.which("notify-send"):
            user = os.environ.get("SUDO_USER")
            if user and os.geteuid() == 0:
                import pwd
                uid = pwd.getpwnam(user).pw_uid
                run(["sudo", "-u", user, "env", "DISPLAY=:0", "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus" % uid, "notify-send", "-a", "NetDoctor", title, body[:250]])
            else:
                run(["notify-send", "-a", "NetDoctor", title, body[:250]])
    except Exception:
        pass


SCHED_DEFAULT = {"enabled": False, "interval_min": 60, "suites": ["network"], "notify_desktop": True}
SUITE_GROUPS = {"network": ["network"], "health": ["health"], "security": ["security", "netsec"]}


def _norm_suites(suites):
    out = []
    for x in suites or []:
        for y in (["health", "security"] if x == "device" else [x]):   # older configs used "device"
            if y in SUITE_GROUPS and y not in out:
                out.append(y)
    return out


class Scheduler:
    def __init__(self):
        self.lock = threading.Lock()
        self.events, self.ev_id, self.last = [], 0, []
        self.next_run, self.running, self.thread = None, False, None
        self.wake = threading.Event()

    def cfg(self):
        c = dict(SCHED_DEFAULT)
        c.update(jload("schedule.json", {}) or {})
        c["suites"] = _norm_suites(c.get("suites")) or ["network"]
        return c

    def configure(self, upd):
        c = self.cfg()
        if "enabled" in upd:
            c["enabled"] = bool(upd["enabled"])
        if "interval_min" in upd:
            v = int(upd["interval_min"])
            if not 5 <= v <= 1440:
                raise ValueError("Interval must be between 5 minutes and 24 hours.")
            c["interval_min"] = v
        if "suites" in upd:
            s = _norm_suites(upd["suites"])
            if not s:
                raise ValueError("Pick at least one: network, device health or security.")
            c["suites"] = s
        if "notify_desktop" in upd:
            c["notify_desktop"] = bool(upd["notify_desktop"])
        jsave("schedule.json", c)
        self.next_run = time.time() + c["interval_min"] * 60 if c["enabled"] else None
        self.ensure()
        self.wake.set()
        return self.view()

    def ensure(self):
        if not (self.thread and self.thread.is_alive()):
            self.thread = threading.Thread(target=self._loop, daemon=True)
            self.thread.start()

    def _loop(self):
        while True:
            try:
                c = self.cfg()
                if c["enabled"]:
                    if self.next_run is None:
                        self.next_run = time.time() + c["interval_min"] * 60
                    if time.time() >= self.next_run:
                        self.run_now()
                        self.next_run = time.time() + c["interval_min"] * 60
                else:
                    self.next_run = None
            except Exception:
                pass
            self.wake.wait(15)
            self.wake.clear()

    def run_now(self, suites=None):
        if self.running:
            return
        self.running = True
        try:
            for suite in _norm_suites(suites) or self.cfg()["suites"]:
                groups = SUITE_GROUPS[suite]
                prev = next(iter(hist_list(suite)), None)
                prev_p = (hist_get(prev["id"]).get("payload") or {}) if prev else None
                res = {}
                with CHECK_LOCK:
                    for c in CHECKS:
                        if c["group"] in groups:
                            res[c["id"]] = slim_result(run_check(c["id"]))
                hist_save(suite, res, scheduled=True)
                worse = []
                for cid, r in res.items():
                    old = (prev_p or {}).get(cid, {}).get("status") if prev_p is not None else "pass"
                    if STATUS_RANK.get(r["status"], 0) > STATUS_RANK.get(old, 0):
                        worse.append({"id": cid, "name": CHECK_MAP[cid]["name"], "old": old, "new": r["status"], "summary": r["summary"]})
                counts = _hist_stats(suite, res)
                with self.lock:
                    self.last = ([{"ts": time.time(), "suite": suite, "counts": counts, "worse": worse}] + self.last)[:20]
                if worse:
                    title = "NetDoctor: %d new %s problem%s" % (len(worse), {"health": "device health"}.get(suite, suite), "s" if len(worse) > 1 else "")
                    body = "; ".join("%s: %s" % (w["name"], w["summary"][:80]) for w in worse[:3])
                    with self.lock:
                        self.ev_id += 1
                        self.events = (self.events + [{"id": self.ev_id, "ts": time.time(), "title": title, "body": body, "suite": suite}])[-50:]
                    if self.cfg().get("notify_desktop"):
                        desktop_notify(title, body)
        finally:
            self.running = False

    def view(self, since=0):
        with self.lock:
            return {"cfg": self.cfg(), "next_run": self.next_run, "running": self.running, "last": self.last,
                    "events": [e for e in self.events if e["id"] > since], "ev_id": self.ev_id}


SCHED = Scheduler()


# --------------------------------------------------------------------------- self-update

DEFAULT_REPO = "uljicamer/netdoctor"
RUN_ARGS = {}   # set in main(): port/host, used to restart on the same port


def build_info():
    try:
        with open(os.path.join(getattr(sys, "_MEIPASS", APP_DIR), "build_info.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def update_repo():
    return cfg_get("update_repo") or build_info().get("repo") or DEFAULT_REPO


def update_mode():
    if FROZEN:
        return "exe"
    if os.path.isdir(os.path.join(APP_DIR, ".git")) and shutil.which("git"):
        return "git"
    return "source"


def _git(*args, timeout=60):
    return run(["git", "-C", APP_DIR] + list(args), timeout)


def current_version():
    m = update_mode()
    if m == "exe":
        b = build_info()
        return {"build": b.get("build"), "sha": b.get("sha")}
    if m == "git":
        rc, sha = _git("rev-parse", "HEAD")
        return {"sha": sha.strip() if rc == 0 else None}
    try:
        with open(os.path.join(APP_DIR, ".netdoctor-version")) as f:
            return {"sha": f.read().strip() or None}
    except OSError:
        return {"sha": None}


class _StripAuthRedirect(urllib.request.HTTPRedirectHandler):
    """GitHub asset downloads redirect to S3, which rejects a second auth header."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urlparse(newurl).hostname != urlparse(req.full_url).hostname:
            for d in (new.headers, new.unredirected_hdrs):
                d.pop("Authorization", None)
        return new


def gh_req(path, accept="application/vnd.github+json", raw=False, timeout=30):
    url = path if path.startswith("http") else "https://api.github.com" + path
    h = {"Accept": accept, "User-Agent": "NetDoctor/" + VERSION, "X-GitHub-Api-Version": "2022-11-28"}
    tok = cfg_get("github")
    if tok:
        h["Authorization"] = "Bearer " + tok
    opener = urllib.request.build_opener(_StripAuthRedirect())
    try:
        with opener.open(urllib.request.Request(url, headers=h), timeout=timeout) as r:
            status, data = r.status, r.read(200_000_000)
    except urllib.error.HTTPError as e:
        status, data = e.code, e.read() or b""
    if raw:
        return status, data
    try:
        return status, json.loads(data.decode("utf-8", "replace"))
    except ValueError:
        return status, data.decode("utf-8", "replace")


def _gh_err(status, what):
    if status in (401, 403):
        return "GitHub refused access (token missing, expired or without access to %s)." % what
    if status == 404:
        return ("Couldn't find %s. Check the repository name in Settings → Updates; if it's a private repo, "
                "add a GitHub token there (fine-grained, Contents: Read-only)." % what)
    return "GitHub API error HTTP %s." % status


_UPD_CACHE = {}


def check_update(force=False):
    if not force and _UPD_CACHE.get("ts", 0) > time.time() - 3600:
        return _UPD_CACHE["res"]
    m, cur, repo = update_mode(), current_version(), update_repo()
    res = {"mode": m, "repo": repo, "current": cur, "available": False, "changes": [], "error": None}
    try:
        if m == "git":
            rc, out = _git("fetch", "--quiet", "origin", timeout=90)
            if rc != 0:
                raise ValueError("git fetch failed: " + out.strip()[:300])
            rc, behind = _git("rev-list", "--count", "HEAD..@{u}")
            if rc != 0:
                raise ValueError("This checkout has no upstream branch: " + behind.strip()[:200])
            n = int(behind.strip() or 0)
            res["latest"] = {"sha": _git("rev-parse", "@{u}")[1].strip()}
            res["available"] = n > 0
            res["changes"] = [l for l in _git("log", "--format=%h %s", "HEAD..@{u}")[1].splitlines() if l.strip()][:50]
            dirty = [l for l in _git("status", "--porcelain", "--untracked-files=no")[1].splitlines() if l.strip()]
            if dirty:
                res["warning"] = "You have local changes to tracked files, so git can't fast-forward until they're committed or reverted: " + ", ".join(l[3:] for l in dirty[:5])
        elif m == "source":
            st, j = gh_req("/repos/%s/commits/HEAD" % repo)
            if st != 200 or not isinstance(j, dict):
                raise ValueError(_gh_err(st, repo))
            latest = j["sha"]
            res["latest"] = {"sha": latest, "message": (j.get("commit") or {}).get("message", "").splitlines()[0]}
            res["available"] = latest != cur.get("sha")
            if cur.get("sha") and res["available"]:
                st, c = gh_req("/repos/%s/compare/%s...%s" % (repo, cur["sha"], latest))
                if st == 200 and isinstance(c, dict):
                    res["changes"] = ["%s %s" % (x["sha"][:7], x["commit"]["message"].splitlines()[0]) for x in c.get("commits", [])][::-1][:50]
            elif not cur.get("sha"):
                res["changes"] = ["(Version of these files is unknown: updating once records it.)"]
        else:
            st, j = gh_req("/repos/%s/releases/latest" % repo)
            if st != 200 or not isinstance(j, dict):
                raise ValueError(_gh_err(st, repo) if st != 404 or not cfg_get("github") else "No releases published in %s yet." % repo)
            want = "NetDoctor-windows.zip" if IS_WIN else "netdoctor-linux" if IS_LINUX else None
            asset = next((a for a in j.get("assets", []) if a.get("name") == want), None)
            m_ = re.search(r"(\d+)$", j.get("tag_name") or "")
            latest_build = int(m_.group(1)) if m_ else None
            res["latest"] = {"build": latest_build, "tag": j.get("tag_name"), "sha": j.get("target_commitish"), "published": j.get("published_at")}
            res["available"] = bool(asset) and latest_build is not None and latest_build > int(cur.get("build") or 0)
            if not asset:
                res["error"] = "The latest release has no %s build." % (want or "build for this OS")
            sha_new = j.get("target_commitish")
            if res["available"] and cur.get("sha") and sha_new and re.fullmatch(r"[0-9a-f]{40}", sha_new):
                st, c = gh_req("/repos/%s/compare/%s...%s" % (repo, cur["sha"], sha_new))
                if st == 200 and isinstance(c, dict):
                    res["changes"] = ["%s %s" % (x["sha"][:7], x["commit"]["message"].splitlines()[0]) for x in c.get("commits", [])][::-1][:50]
            if not res["changes"] and j.get("body"):
                res["changes"] = [l.strip("* -") for l in j["body"].splitlines() if l.strip()][:20]
            res["asset"] = asset and {"url": asset["url"], "name": asset["name"], "size": asset.get("size")}
    except ValueError as e:
        res["error"] = str(e)
    except Exception as e:
        res["error"] = "Update check failed: %s" % e
    _UPD_CACHE.update(ts=time.time(), res=res)
    return res


def restart_self(delay=1.0):
    """Restart NetDoctor on the same port (same privileges), after the current response is flushed."""
    args = ["--port", str(RUN_ARGS.get("port", 8765)), "--no-browser", "--wait-port"]
    if RUN_ARGS.get("host") and RUN_ARGS["host"] != "127.0.0.1":
        args += ["--host", RUN_ARGS["host"]]
    cmd = [sys.executable] + ([] if FROZEN else [os.path.join(APP_DIR, "netdoctor.py")]) + args

    def go():
        MONITOR.stop_evt.set()
        for p in list(JOBS.values()):
            try:
                p.kill()
            except Exception:
                pass
        if IS_WIN:
            subprocess.Popen(cmd, cwd=APP_DIR, creationflags=subprocess.CREATE_NEW_CONSOLE, close_fds=True)
            os._exit(0)
        else:
            os.execv(cmd[0], cmd)   # same PID, same terminal; Ctrl+C keeps working

    threading.Timer(delay, go).start()


def _replace_running_binary(new_bytes):
    exe = sys.executable
    new, old = exe + ".new", exe + ".old"
    with open(new, "wb") as f:
        f.write(new_bytes)
    if not IS_WIN:
        os.chmod(new, 0o755)
    try:
        if os.path.exists(old):
            os.remove(old)
    except OSError:
        pass
    os.replace(exe, old)        # renaming a running .exe is allowed on Windows; on Linux it's just an inode
    try:
        os.replace(new, exe)
    except OSError:
        os.replace(old, exe)    # roll back
        raise


def update_events(job):
    info = check_update(force=True)
    yield {"type": "start", "job": job, "cmd": "Update (%s)" % info["mode"]}
    if info.get("error") and not info.get("available"):
        raise ValueError(info["error"])
    if not info["available"]:
        yield {"type": "line", "text": "Already up to date."}
        yield {"type": "end", "code": 0}
        return
    m = info["mode"]
    if m == "git":
        yield {"type": "line", "text": "$ git pull --ff-only"}
        rc, out = _git("pull", "--ff-only", timeout=180)
        for l in out.splitlines():
            yield {"type": "line", "text": l}
        if rc != 0:
            raise ValueError("git pull failed. Fix the issue above (usually local changes) and try again.")
    elif m == "source":
        sha = info["latest"]["sha"]
        yield {"type": "line", "text": "Downloading %s @ %s…" % (info["repo"], sha[:7])}
        st, data = gh_req("/repos/%s/zipball/%s" % (info["repo"], sha), accept="application/vnd.github+json", raw=True, timeout=120)
        if st != 200:
            raise ValueError(_gh_err(st, info["repo"]))
        import io
        import zipfile
        z = zipfile.ZipFile(io.BytesIO(data))
        root = z.namelist()[0].split("/")[0] + "/"
        n = 0
        for name in z.namelist():
            rel = name[len(root):]
            if not rel or name.endswith("/") or rel.startswith(("netdoctor-data/", ".git/")):
                continue
            dest = os.path.normpath(os.path.join(APP_DIR, rel))
            if not dest.startswith(APP_DIR + os.sep):
                continue
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as f:
                f.write(z.read(name))
            n += 1
        with open(os.path.join(APP_DIR, ".netdoctor-version"), "w") as f:
            f.write(sha)
        yield {"type": "line", "text": "Updated %d files." % n}
    else:
        a = info["asset"]
        yield {"type": "line", "text": "Downloading %s (build %s, %.1f MB)…" % (a["name"], info["latest"]["build"], (a.get("size") or 0) / 1e6)}
        st, data = gh_req(a["url"], accept="application/octet-stream", raw=True, timeout=300)
        if st != 200 or len(data) < 100_000:
            raise ValueError(_gh_err(st, info["repo"]) if st != 200 else "Download looks incomplete.")
        if a["name"].endswith(".zip"):
            import io
            import zipfile
            z = zipfile.ZipFile(io.BytesIO(data))
            member = next((x for x in z.namelist() if x.lower().endswith("netdoctor.exe")), None)
            if not member:
                raise ValueError("NetDoctor.exe not found in the release zip.")
            data = z.read(member)
        yield {"type": "line", "text": "Replacing %s…" % os.path.basename(sys.executable)}
        _replace_running_binary(data)
    _UPD_CACHE.clear()
    yield {"type": "line", "text": "Restarting NetDoctor…"}
    yield {"type": "restart"}
    yield {"type": "end", "code": 0}
    restart_self()


def cleanup_old_binary():
    if FROZEN:
        try:
            os.remove(sys.executable + ".old")
        except OSError:
            pass


# --------------------------------------------------------------------------- connections: what is this PC talking to?

def dns_txt(name, server=None, timeout=3):
    """Raw DNS TXT query (used for Team Cymru IP-to-ASN lookups)."""
    server = server or next((s for s in dns_servers() if ":" not in s and not s.startswith("127.")), "1.1.1.1")
    tid = secrets.randbelow(65536)
    pkt = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\x00" + struct.pack(">HH", 16, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (server, 53))
        while True:
            d, _ = s.recvfrom(4096)
            if struct.unpack(">H", d[:2])[0] == tid:
                break
    except OSError:
        return []
    finally:
        s.close()
    qd, an = struct.unpack(">HH", d[4:8])
    o, out = 12, []
    try:
        for _ in range(qd):
            o = _skip_name(d, o) + 4
        for _ in range(an):
            o = _skip_name(d, o)
            t, _c, _ttl, ln = struct.unpack(">HHIH", d[o:o + 10])
            o += 10
            if t == 16:
                rd_, i, parts = d[o:o + ln], 0, []
                while i < len(rd_):
                    parts.append(rd_[i + 1:i + 1 + rd_[i]].decode("utf-8", "replace"))
                    i += 1 + rd_[i]
                out.append("".join(parts))
            o += ln
    except (IndexError, struct.error):
        pass
    return out


_ASN_CACHE = {}


def ip_owner(ip):
    """(asn, country, as_name) via Team Cymru's free DNS service."""
    if ip in _ASN_CACHE:
        return _ASN_CACHE[ip]
    res = (None, None, None)
    try:
        a = ipaddress.ip_address(ip)
        if a.version == 4:
            q = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
        else:
            q = ".".join(reversed(a.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"
        txt = dns_txt(q)
        if txt:
            f = [x.strip() for x in txt[0].split("|")]
            asn = f[0].split()[0] if f and f[0] else None
            name = None
            if asn:
                t2 = dns_txt("AS%s.asn.cymru.com" % asn)
                if t2:
                    name = t2[0].split("|")[-1].strip()
                    name = re.sub(r",\s*[A-Z]{2}$", "", name)
            res = (asn, f[2] if len(f) > 2 else None, name)
    except Exception:
        pass
    _ASN_CACHE[ip] = res
    return res


SUS_PORTS = {4444: "Metasploit default", 1337: "common backdoor/C2", 31337: "classic backdoor", 6666: "IRC (botnets)", 6667: "IRC (botnets)",
             6697: "IRC over TLS", 9001: "Tor relay", 9030: "Tor directory", 9050: "Tor SOCKS", 1080: "SOCKS proxy", 3333: "crypto-mining pool",
             14444: "crypto-mining pool", 14433: "crypto-mining pool", 5555: "ADB / mining pool", 7777: "mining pool / backdoor", 2222: "alt SSH / C2"}


def _conn_rows():
    rows = []
    if IS_WIN:
        j, raw = ps(r'''
$p=@{}; Get-Process | ForEach-Object { $p[[int]$_.Id]=@("$($_.ProcessName)", "$($_.Path)") }
@(Get-NetTCPConnection -State Established,SynSent -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -notin '127.0.0.1','::1','0.0.0.0','::' } | ForEach-Object { $x=$p[[int]$_.OwningProcess]; [pscustomobject]@{pid=[int]$_.OwningProcess; proc=$(if($x){$x[0]}else{''}); path=$(if($x){$x[1]}else{''}); lport=[int]$_.LocalPort; raddr="$($_.RemoteAddress)"; rport=[int]$_.RemotePort; state="$($_.State)"} }) | ConvertTo-Json -Compress''', timeout=30)
        for r in aslist(j):
            rows.append({"pid": r.get("pid"), "proc": r.get("proc") or "?", "path": r.get("path") or "", "lport": r.get("lport"),
                         "raddr": r.get("raddr"), "rport": r.get("rport"), "state": r.get("state")})
    elif IS_LINUX and shutil.which("ss"):
        rc, out = run(["ss", "-tnpH", "state", "established"])
        for line in out.splitlines():
            p = line.split()
            if len(p) < 4:
                continue
            l, r = p[2], p[3]
            raddr, _, rport = r.rpartition(":")
            lport = l.rpartition(":")[2]
            m = re.search(r'\(\("([^"]+)",pid=(\d+)', line)
            pid = int(m.group(2)) if m else None
            path = ""
            if pid:
                try:
                    path = os.readlink("/proc/%d/exe" % pid)
                except OSError:
                    pass
            raddr = raddr.strip("[]").split("%")[0]
            if raddr.startswith("::ffff:"):
                raddr = raddr[7:]
            if rport.isdigit() and not ipaddress.ip_address(raddr).is_loopback:
                rows.append({"pid": pid, "proc": m.group(1) if m else "?", "path": path, "lport": int(lport) if lport.isdigit() else 0,
                             "raddr": raddr, "rport": int(rport), "state": "Established"})
    elif IS_MAC or (IS_LINUX and shutil.which("lsof")):
        rc, out = run(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED"])
        for line in out.splitlines()[1:]:
            p = line.split()
            m = re.search(r"([\d.:\[\]a-fA-F]+):(\d+)->([\d.:\[\]a-fA-F]+):(\d+)", line)
            if len(p) > 2 and m:
                raddr = m.group(3).strip("[]")
                if not ipaddress.ip_address(raddr).is_loopback:
                    rows.append({"pid": int(p[1]), "proc": p[0].replace("\\x20", " "), "path": "", "lport": int(m.group(2)),
                                 "raddr": raddr, "rport": int(m.group(4)), "state": "Established"})
    return rows


def _ip_intel(ip, feodo):
    a = ipaddress.ip_address(ip)
    if not a.is_global:
        return {"ip": ip, "scope": "local", "flags": [], "verdict": "local"}
    host, (asn, cc, asname) = par(lambda: rdns(ip, 1.5), lambda: ip_owner(ip))
    flags, verdict = [], "clean"
    if a.version == 4:
        zen = dnsbl_lookup(ip, "zen.spamhaus.org")
        for c in zen:
            k, msg = spamhaus_meaning(c)
            if k == "bad":
                flags.append("Spamhaus " + msg.split(":")[0])
                verdict = "malicious"
        if dnsbl_lookup(ip, "dnsbl.dronebl.org"):
            flags.append("DroneBL: botnet/abuse")
            verdict = "malicious"
        if feodo and ip in feodo:
            flags.append("Feodo Tracker: botnet C2 server")
            verdict = "malicious"
    if cfg_get("abusech"):
        try:
            j = _abusech("https://threatfox-api.abuse.ch/api/v1/", data={"query": "search_ioc", "search_term": ip})
            rows = j.get("data") if j.get("query_status") == "ok" and isinstance(j.get("data"), list) else []
            if rows:
                flags.append("ThreatFox: %s" % ", ".join(sorted({r.get("malware_printable") or "?" for r in rows})[:3]))
                verdict = "malicious"
        except Exception:
            pass
    if cfg_get("abuseipdb"):
        try:
            d = abuseipdb_check(ip) or {}
            sc = d.get("abuseConfidenceScore")
            if sc is not None and sc >= 25:
                flags.append("AbuseIPDB %s%% abuse confidence" % sc)
                verdict = "malicious" if sc >= 75 else ("suspicious" if verdict == "clean" else verdict)
        except Exception:
            pass
    return {"ip": ip, "scope": "internet", "host": host, "asn": asn, "cc": cc, "org": asname, "flags": flags, "verdict": verdict}


def _row_flags(r):
    f = []
    if r["rport"] in SUS_PORTS:
        f.append("port %d: %s" % (r["rport"], SUS_PORTS[r["rport"]]))
    p = r.get("path") or ""
    if p and ((IS_WIN and SUS_PATH.search(p)) or (not IS_WIN and re.match(r"^(/tmp/|/var/tmp/|/dev/shm/)", p))):
        f.append("program runs from a temporary/user-writable folder")
    if p.endswith(" (deleted)"):
        f.append("program file was deleted after starting")
    return f


def _beacons(seen, min_n=4):
    """Regular reconnects to the same host by the same process look like malware check-ins."""
    out = {}
    for key, times in seen.items():
        ts = sorted(times)
        if len(ts) < min_n:
            continue
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        mean = sum(gaps) / len(gaps)
        if mean < 8:
            continue
        sd = (sum((g - mean) ** 2 for g in gaps) / len(gaps)) ** 0.5
        if sd / mean < 0.25:
            out[key] = round(mean)
    return out


def conns_events(watch_s, job):
    watch_s = max(0, min(int(watch_s or 0), 600))
    yield {"type": "start", "job": job, "cmd": "Connections" + (" (watching %d s)" % watch_s if watch_s else "")}
    try:
        feodo = feodo_set()
    except Exception:
        feodo = set()
    known, intel_done, seen = {}, set(), {}
    t0 = time.time()
    ex = ThreadPoolExecutor(max_workers=16)
    futs = {}
    try:
        while True:
            now = time.time()
            rows = _conn_rows()
            new = []
            for r in rows:
                key = "%s|%s|%s|%s" % (r["pid"], r["raddr"], r["rport"], r["lport"])
                if key not in known:
                    r.update(key=key, first=round(now - t0, 1), flags=_row_flags(r))
                    known[key] = r
                    new.append(r)
                    seen.setdefault("%s|%s|%s" % (r["proc"], r["raddr"], r["rport"]), []).append(now)
                known[key]["last"] = round(now - t0, 1)
            active = {"%s|%s|%s|%s" % (r["pid"], r["raddr"], r["rport"], r["lport"]) for r in rows}
            yield {"type": "conns", "rows": new, "active": sorted(active), "elapsed": round(now - t0)}
            for r in new:
                ip = r["raddr"]
                if ip not in intel_done:
                    intel_done.add(ip)
                    futs[ex.submit(_ip_intel, ip, feodo)] = ip
            for f in [f for f in futs if f.done()]:
                ip = futs.pop(f)
                try:
                    yield {"type": "intel", **f.result()}
                except Exception as e:
                    yield {"type": "intel", "ip": ip, "error": str(e), "flags": [], "verdict": "unknown"}
            if job in STOPPED or now - t0 >= watch_s:
                break
            b = _beacons(seen)
            if b:
                yield {"type": "beacons", "items": [{"key": k, "every": v} for k, v in b.items()]}
            time.sleep(5)
        for f in list(futs):
            ip = futs.pop(f)
            try:
                yield {"type": "intel", **f.result(timeout=30)}
            except Exception as e:
                yield {"type": "intel", "ip": ip, "error": str(e), "flags": [], "verdict": "unknown"}
        b = _beacons(seen)
        if b:
            yield {"type": "beacons", "items": [{"key": k, "every": v} for k, v in b.items()]}
    finally:
        ex.shutdown(wait=False)
    yield {"type": "end", "code": 0, "stopped": job in STOPPED}


# --------------------------------------------------------------------------- tools

HOST_RE = re.compile(r"^[A-Za-z0-9.\-:_%\[\]]{1,253}$")


def clean_host(h):
    h = (h or "").strip()
    if not h or h.startswith("-") or not HOST_RE.match(h):
        raise ValueError("Invalid host: use a hostname or IP address.")
    return h.strip("[]")


def proc_events(cmd, job, on_line=None):
    yield {"type": "start", "job": job, "cmd": cmd_str(cmd)}
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, **popen_kw())
    except FileNotFoundError:
        yield {"type": "line", "text": "%s: command not found on this system." % cmd[0]}
        yield {"type": "end", "code": 127}
        return
    JOBS[job] = p
    try:
        for raw in iter(p.stdout.readline, b""):
            text = decode(raw).rstrip("\r\n")
            yield {"type": "line", "text": text}
            if on_line:
                ev = on_line(text)
                if ev:
                    yield ev
        p.wait()
        yield {"type": "end", "code": p.returncode, "stopped": job in STOPPED}
    finally:
        if p.poll() is None:
            p.kill()
        JOBS.pop(job, None)


def parse_ports(spec, limit=2048):
    out = []
    for part in re.split(r"[,\s]+", spec.strip()):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            a, b = int(a), int(b)
            if a > b: a, b = b, a
            out.extend(range(a, b + 1))
        else:
            out.append(int(part))
    out = sorted({p for p in out if 1 <= p <= 65535})
    if not out:
        raise ValueError("No valid ports.")
    if len(out) > limit:
        raise ValueError("Too many ports (max %d). Use the Nmap tab for big scans." % limit)
    return out


def port_events(host, spec, timeout, job):
    ports = parse_ports(spec)
    yield {"type": "start", "job": job, "cmd": "tcp-connect %s ports %s (timeout %ss)" % (host, spec, timeout)}
    try:
        ip = socket.getaddrinfo(host, None)[0][4][0]
    except socket.gaierror as e:
        yield {"type": "line", "text": "Can't resolve %s: %s" % (host, e)}
        yield {"type": "end", "code": 1}
        return
    yield {"type": "line", "text": "Target %s (%s), %d ports\n" % (host, ip, len(ports))}
    counts = {}
    with ThreadPoolExecutor(max_workers=min(100, len(ports))) as ex:
        futs = [(p, ex.submit(tcp_connect, ip, p, timeout)) for p in ports]
        for p, f in futs:
            if job in STOPPED:
                break
            state, ms = f.result()
            counts[state] = counts.get(state, 0) + 1
            if state == "open" or len(ports) <= 32:
                yield {"type": "line", "text": "%5d/tcp  %-9s %s" % (p, state, fmt_ms(ms) if ms else "")}
    yield {"type": "line", "text": "\n" + ", ".join("%d %s" % (v, k) for k, v in sorted(counts.items()))}
    yield {"type": "end", "code": 0, "stopped": job in STOPPED}


def http_events(url, job):
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    u = urlparse(url)
    if not u.hostname:
        raise ValueError("Invalid URL.")
    yield {"type": "start", "job": job, "cmd": "HTTP check " + url}
    seen = 0
    while seen < 10 and job not in STOPPED:
        seen += 1
        try:
            r = http_get(url, follow=False, timeout=10)
        except Exception as e:
            yield {"type": "line", "text": "%s\n  ERROR: %s" % (url, err_reason(e))}
            break
        yield {"type": "line", "text": "%s\n  HTTP %s  (%s)" % (url, r["status"], fmt_ms(r["ms"]))}
        for h in ("Server", "Content-Type", "Location", "Strict-Transport-Security", "Cache-Control", "Via", "CF-Ray"):
            if r["headers"] and r["headers"].get(h):
                yield {"type": "line", "text": "  %s: %s" % (h, r["headers"].get(h))}
        loc = r["headers"].get("Location") if r["headers"] else None
        if r["status"] in (301, 302, 303, 307, 308) and loc:
            url = urllib.request.urljoin(url, loc)
            yield {"type": "line", "text": "  -> redirect"}
            continue
        break
    u = urlparse(url)
    if u.scheme == "https":
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((u.hostname, u.port or 443), timeout=8) as s:
                with ctx.wrap_socket(s, server_hostname=u.hostname) as ss:
                    cert = ss.getpeercert()
                    subj = dict(x[0] for x in cert.get("subject", ()))
                    iss = dict(x[0] for x in cert.get("issuer", ()))
                    days = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
                    yield {"type": "line", "text": "\nTLS %s, %s\n  Subject: %s\n  Issuer:  %s\n  Expires: %s (%d days)" % (
                        ss.version(), ss.cipher()[0], subj.get("commonName"), iss.get("organizationName") or iss.get("commonName"),
                        cert["notAfter"], days)}
        except Exception as e:
            yield {"type": "line", "text": "\nTLS: %s" % e}
    yield {"type": "end", "code": 0}


def tool_events(body, job):
    tool = body.get("tool")
    o = body.get("opts") or {}
    if tool == "arp":
        cmd = ["arp", "-a"] if IS_WIN else (["ip", "neigh"] if IS_LINUX and shutil.which("ip") else ["arp", "-an"])
        return proc_events(cmd, job)
    if tool == "http":
        return http_events((body.get("target") or "").strip(), job)
    if tool == "eventlog":
        return eventlog_events(o.get("days") or 7, job)
    host = clean_host(body.get("target"))
    if tool == "ping":
        n = max(1, min(int(o.get("count") or 4), 100))
        cmd = ["ping", "-n" if IS_WIN else "-c", str(n), host]
    elif tool == "traceroute":
        hops = str(max(1, min(int(o.get("hops") or 30), 64)))
        if IS_WIN:
            cmd = ["tracert", "-d", "-w", "1500", "-h", hops, host]
        elif shutil.which("traceroute"):
            cmd = ["traceroute", "-n", "-w", "2", "-q", "2", "-m", hops, host]
        else:
            cmd = ["tracepath", "-n", "-m", hops, host]
    elif tool == "dns":
        rtype = (o.get("type") or "A").upper()
        if rtype not in ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "PTR", "SRV", "CAA", "ANY"):
            raise ValueError("Unsupported record type.")
        server = (o.get("server") or "").strip()
        if server:
            server = clean_host(server)
        if not IS_WIN and shutil.which("dig"):
            cmd = ["dig"] + (["@" + server] if server else []) + (["-x", host] if rtype == "PTR" else [host, rtype]) + ["+noall", "+answer", "+stats"]
        else:
            cmd = ["nslookup", "-type=" + rtype, host] + ([server] if server else [])
    elif tool == "port":
        return port_events(host, o.get("ports") or "22,80,443", float(o.get("timeout") or 2), job)
    else:
        raise ValueError("Unknown tool.")
    return proc_events(cmd, job)


# --------------------------------------------------------------------------- nmap

def nmap_path():
    # Portable nmap next to the program (e.g. USB:\NetDoctor\nmap\nmap.exe) wins over an installed one.
    for c in (os.path.join(APP_DIR, "nmap", "nmap.exe" if IS_WIN else "nmap"),):
        if os.path.isfile(c):
            return c
    p = shutil.which("nmap")
    if not p and IS_WIN:
        for c in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"):
            if os.path.exists(c):
                return c
    return p


def nmap_version():
    p = nmap_path()
    if not p:
        return None
    rc, out = run([p, "--version"], 10)
    m = re.search(r"Nmap version (\S+)", out)
    return m.group(1) if m else "unknown"


SCAN_TYPES = {"": None, "sS": "-sS", "sT": "-sT", "sA": "-sA", "sF": "-sF", "sN": "-sN", "sX": "-sX", "sW": "-sW", "sn": "-sn"}
FLAG_MAP = [("sV", "-sV"), ("sC", "-sC"), ("O", "-O"), ("Pn", "-Pn"), ("n", "-n"), ("open", "--open"),
            ("reason", "--reason"), ("traceroute", "--traceroute"), ("v", "-v"), ("6", "-6")]
ROOT_ONLY = {"-sS", "-sA", "-sF", "-sN", "-sX", "-sW", "-sU", "-O"}
TARGET_RE = re.compile(r"^[A-Za-z0-9.:/\-_,*\[\]]+$")
BLOCKED_ARG = re.compile(r"^(-o[NXGSA]|--append-output|--resume|--stylesheet|--datadir|--servicedb|--versiondb)", re.I)


def build_nmap(o):
    args, notes = [], []
    st = SCAN_TYPES.get(o.get("scan_type") or "", "INVALID")
    if st == "INVALID":
        raise ValueError("Invalid scan type.")
    flags = o.get("flags") or {}
    sweep = st == "-sn"
    if st:
        args.append(st)
    if o.get("udp"):
        if sweep: notes.append("UDP ignored for a host-discovery-only scan.")
        else: args.append("-sU")
    if not sweep:
        pm = o.get("port_mode") or "default"
        if pm == "fast":
            args.append("-F")
        elif pm == "top":
            n = int(o.get("top_ports") or 100)
            args += ["--top-ports", str(max(1, min(n, 65535)))]
        elif pm == "all":
            args.append("-p-")
        elif pm == "custom":
            ports = re.sub(r"\s+", "", o.get("ports") or "")
            if not ports or not re.match(r"^[0-9TUSCUtus:,\-]+$", ports):
                raise ValueError("Custom ports: use e.g. 22,80,443 or 1-1024 or U:53,T:80.")
            args += ["-p", ports]
    t = int(o.get("timing", 3))
    if t != 3:
        args.append("-T%d" % max(0, min(t, 5)))
    for key, flag in FLAG_MAP:
        if flags.get(key):
            if sweep and key in ("sV", "sC", "O", "open"):
                notes.append("%s ignored: host discovery (-sn) scans no ports." % flag)
                continue
            args.append(flag)
    scripts = (o.get("scripts") or "").strip()
    if scripts:
        if sweep:
            notes.append("Note: with -sn only host scripts run.")
        if not re.match(r"^[A-Za-z0-9_,\-.*()\s]+$", scripts):
            raise ValueError("Scripts: use names/categories like vuln, default,safe, http-*.")
        args.append("--script=" + scripts)
    sargs = (o.get("script_args") or "").strip()
    if sargs:
        if "\n" in sargs:
            raise ValueError("Script args must be one line.")
        args.append("--script-args=" + sargs)
    extra = (o.get("extra") or "").strip()
    if extra:
        try:
            toks = shlex.split(extra, posix=not IS_WIN)
        except ValueError as e:
            raise ValueError("Extra args: %s" % e)
        for tk in toks:
            if BLOCKED_ARG.match(tk):
                raise ValueError("%s isn't allowed here (NetDoctor manages output files)." % tk)
        args += toks
    targets = (o.get("target") or "").split()
    if not targets:
        raise ValueError("Enter a target (IP, hostname, CIDR like 192.168.1.0/24, or range 10.0.0.1-50).")
    for tg in targets:
        if tg.startswith("-") or not TARGET_RE.match(tg):
            raise ValueError("Invalid target: %s" % tg)
    args += targets
    needs_root = sorted(set(a for a in args if a in ROOT_ONLY))
    if not st and not is_admin():
        notes.append("Not running as admin/root, so nmap will use a TCP connect scan (-sT) by default.")
    return args, notes, needs_root


def parse_nmap_xml(text):
    root = ET.fromstring(text)
    hosts = []
    for h in root.findall("host"):
        st = h.find("status")
        addrs = {}
        vendor = None
        for a in h.findall("address"):
            addrs[a.get("addrtype")] = a.get("addr")
            if a.get("addrtype") == "mac":
                vendor = a.get("vendor")
        ports = []
        for p in h.findall("ports/port"):
            s = p.find("state")
            svc = p.find("service")
            ver = ""
            if svc is not None:
                ver = " ".join(x for x in (svc.get("product"), svc.get("version"), svc.get("extrainfo")) if x)
            ports.append({
                "port": int(p.get("portid")), "proto": p.get("protocol"),
                "state": s.get("state") if s is not None else "?",
                "reason": s.get("reason") if s is not None else "",
                "service": (svc.get("name") if svc is not None else "") or "",
                "tunnel": svc.get("tunnel") if svc is not None else None,
                "version": ver,
                "cpe": [c.text for c in svc.findall("cpe") if c.text] if svc is not None else [],
                "scripts": [{"id": sc.get("id"), "output": sc.get("output")} for sc in p.findall("script")],
            })
        extraports = [{"state": e.get("state"), "count": int(e.get("count", 0))} for e in h.findall("ports/extraports")]
        osm = [{"name": m.get("name"), "accuracy": m.get("accuracy")} for m in h.findall("os/osmatch")][:3]
        hops = [{"ttl": x.get("ttl"), "ip": x.get("ipaddr"), "rtt": x.get("rtt"), "host": x.get("host")} for x in h.findall("trace/hop")]
        hosts.append({
            "state": st.get("state") if st is not None else "?",
            "reason": st.get("reason") if st is not None else "",
            "ip": addrs.get("ipv4") or addrs.get("ipv6"), "mac": addrs.get("mac"), "vendor": vendor,
            "hostnames": [n.get("name") for n in h.findall("hostnames/hostname")],
            "ports": ports, "extraports": extraports, "os": osm, "trace": hops,
            "hostscripts": [{"id": sc.get("id"), "output": sc.get("output")} for sc in h.findall("hostscript/script")],
        })
    fin = root.find("runstats/finished")
    hs = root.find("runstats/hosts")
    return {
        "hosts": hosts,
        "args": root.get("args"),
        "elapsed": fin.get("elapsed") if fin is not None else None,
        "summary": fin.get("summary") if fin is not None else None,
        "up": int(hs.get("up", 0)) if hs is not None else None,
        "total": int(hs.get("total", 0)) if hs is not None else None,
    }


PROG_RE = re.compile(r"About ([\d.]+)% done(?:; ETC: (\S+) \(([^)]+) remaining\))?")


def nmap_events(o, job):
    nm = nmap_path()
    if not nm:
        raise ValueError("nmap is not installed (see the install note on the Nmap tab).")
    args, notes, _ = build_nmap(o)
    fd, xml_path = tempfile.mkstemp(prefix="netdoctor_", suffix=".xml")
    os.close(fd)
    # --no-stylesheet: otherwise nmap links a local nmap.xsl that browsers block -> XML opens as a blank page
    cmd = [nm, "--stats-every", "3s", "--no-stylesheet", "-oX", xml_path] + args

    def on_line(text):
        m = PROG_RE.search(text)
        if m:
            return {"type": "progress", "pct": float(m.group(1)), "remaining": m.group(3)}
        return None

    try:
        for ev in proc_events(cmd, job, on_line):
            if ev["type"] == "start":
                ev["cmd"] = cmd_str(["nmap"] + args)
                ev["notes"] = notes
            if ev["type"] == "end":
                try:
                    with open(xml_path, encoding="utf-8", errors="replace") as f:
                        text = f.read()
                    if text.strip():
                        NMAP_XML[job] = text
                        while len(NMAP_XML) > 20:
                            NMAP_XML.pop(next(iter(NMAP_XML)))
                        try:
                            yield {"type": "result", **parse_nmap_xml(text)}
                        except ET.ParseError:
                            yield {"type": "line", "text": "[NetDoctor] Scan was interrupted; XML output is incomplete."}
                except OSError:
                    pass
            yield ev
    finally:
        try:
            os.remove(xml_path)
        except OSError:
            pass


# --------------------------------------------------------------------------- http server

CTYPES = {".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
          ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon"}


def local_subnet():
    ip = CTX.get("ip") or primary_ip()
    if not ip:
        return None
    return str(ipaddress.ip_network(ip + "/24", strict=False))


class Handler(BaseHTTPRequestHandler):
    server_version = "NetDoctor/" + VERSION
    allowed_hosts = set()

    def log_message(self, *a):
        pass

    # -- plumbing
    def _host_ok(self):
        return not self.allowed_hosts or (self.headers.get("Host") or "") in self.allowed_hosts

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1_000_000:
            raise ValueError("Body too large")
        raw = self.rfile.read(n) if n else b""
        return json.loads(raw or b"{}")

    def _stream(self, gen):
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            for ev in gen:
                self.wfile.write((json.dumps(ev) + "\n").encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        except Exception as e:
            try:
                self.wfile.write((json.dumps({"type": "error", "error": str(e)}) + "\n").encode())
            except Exception:
                pass
        finally:
            gen.close()

    def _auth(self):
        if not self._host_ok():
            self._json({"error": "bad host"}, 403)
            return False
        if self.path.startswith("/api/") and not secrets.compare_digest(self.headers.get("X-NetDoctor-Token") or "", TOKEN):
            self._json({"error": "bad token: reload the page"}, 403)
            return False
        return True

    # -- routes
    def do_GET(self):
        if not self._auth():
            return
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            return self._static("index.html", inject=True)
        if path.startswith("/static/"):
            return self._static(path[len("/static/"):])
        if path == "/api/info":
            return self._json({
                "os": "%s %s" % (OS if not IS_MAC else "macOS", platform.release()), "oskey": OSKEY,
                "hostname": socket.gethostname(), "python": platform.python_version(),
                "admin": is_admin(), "nmap": nmap_version(), "subnet": local_subnet(), "version": VERSION,
            })
        if path == "/api/monitor/data":
            from urllib.parse import parse_qs
            q = parse_qs(urlparse(self.path).query)
            try:
                since = int((q.get("since") or ["0"])[0])
            except ValueError:
                since = 0
            return self._json(MONITOR.data(since))
        if path in ("/api/history", "/api/history/get", "/api/schedule"):
            from urllib.parse import parse_qs
            q = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
            try:
                if path == "/api/history":
                    return self._json(hist_list(q.get("kind")))
                if path == "/api/history/get":
                    return self._json(hist_get(q.get("id", "")))
                return self._json(SCHED.view(int(q.get("since") or 0)))
            except ValueError as e:
                return self._json({"error": str(e)}, 400)
        if path == "/api/update/info":
            return self._json({"mode": update_mode(), "current": current_version(), "repo": update_repo(), "version": VERSION,
                               "has_token": bool(cfg_get("github")), "cached": _UPD_CACHE.get("res")})
        if path == "/api/settings":
            return self._json(settings_view())
        if path == "/api/lan/inventory":
            return self._json(lan_view())
        if path == "/api/speed/history":
            return self._json(jload("speedtests.json", []) or [])
        if path == "/api/fixes":
            return self._json(fixes_available())
        if path == "/api/checks":
            return self._json([{k: c[k] for k in ("id", "name", "desc", "group")} for c in CHECKS])
        m = re.match(r"^/api/nmap/xml/([\w-]+)$", path)
        if m:
            x = NMAP_XML.get(m.group(1))
            if not x:
                return self._json({"error": "not found"}, 404)
            body = x.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Disposition", 'attachment; filename="nmap-%s.xml"' % time.strftime("%Y%m%d-%H%M%S"))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self._json({"error": "not found"}, 404)

    def do_POST(self):
        if not self._auth():
            return
        path = urlparse(self.path).path
        try:
            body = self._body()
            m = re.match(r"^/api/check/(\w+)$", path)
            if m:
                if m.group(1) not in CHECK_MAP:
                    return self._json({"error": "unknown check"}, 404)
                with CHECK_LOCK:
                    return self._json(run_check(m.group(1)))
            if path == "/api/tool":
                job = uuid.uuid4().hex[:12]
                return self._stream(tool_events(body, job))
            if path == "/api/nmap/build":
                args, notes, nr = build_nmap(body)
                return self._json({"cmd": cmd_str(["nmap"] + args), "notes": notes, "needs_root": nr,
                                   "admin": is_admin(), "missing": not nmap_path()})
            if path == "/api/nmap/scan":
                build_nmap(body)
                job = uuid.uuid4().hex[:12]
                return self._stream(nmap_events(body, job))
            if path == "/api/monitor/start":
                interval = float(body.get("interval") or 2)
                if not 1 <= interval <= 60:
                    raise ValueError("Interval must be 1–60 seconds.")
                target = clean_host(body.get("target") or "1.1.1.1")
                name = (body.get("dns_name") or "google.com").strip()
                if not re.match(r"^[A-Za-z0-9.-]{1,253}$", name) or "." not in name:
                    raise ValueError("DNS test name must be a domain like google.com.")
                MONITOR.start(interval, target, name)
                return self._json(MONITOR.data(0) | {"samples": []})
            if path == "/api/monitor/stop":
                MONITOR.stop()
                return self._json({"ok": True})
            if path == "/api/history/save":
                return self._json(hist_save(str(body.get("kind")), body.get("payload"), body.get("label")))
            if path == "/api/history/delete":
                return self._json(hist_delete(str(body.get("id"))))
            if path == "/api/schedule":
                return self._json(SCHED.configure(body))
            if path == "/api/schedule/run":
                if SCHED.running:
                    raise ValueError("A scheduled run is already in progress.")
                threading.Thread(target=SCHED.run_now, args=(body.get("suites") or None,), daemon=True).start()
                return self._json({"ok": True})
            if path == "/api/update/check":
                return self._json(check_update(force=bool(body.get("force"))))
            if path == "/api/update/apply":
                job = uuid.uuid4().hex[:12]
                return self._stream(update_events(job))
            if path == "/api/update/config":
                repo = (body.get("repo") or "").strip()
                if repo and not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
                    raise ValueError("Repo must look like owner/name.")
                if "repo" in body:
                    cfg_set("update_repo", repo)
                if isinstance(body.get("token"), str):
                    cfg_set("github", body["token"].strip())
                _UPD_CACHE.clear()
                return self._json({"ok": True, "repo": update_repo(), "has_token": bool(cfg_get("github"))})
            if path == "/api/settings":
                for k, v in (body.get("keys") or {}).items():
                    if k in API_KEYS and isinstance(v, str) and len(v) < 300:
                        cfg_set(k, v.strip())
                return self._json(settings_view())
            if path == "/api/ioc":
                job = uuid.uuid4().hex[:12]
                return self._stream(ioc_events(str(body.get("text") or ""), job))
            if path == "/api/cve":
                job = uuid.uuid4().hex[:12]
                return self._stream(cve_events(body.get("cpes") or [], job))
            if path == "/api/conns":
                job = uuid.uuid4().hex[:12]
                return self._stream(conns_events(body.get("watch") or 0, job))
            if path == "/api/wifi/scan":
                return self._json(wifi_scan())
            if path == "/api/lan/scan":
                job = uuid.uuid4().hex[:12]
                return self._stream(lan_events(job))
            if path == "/api/lan/update":
                return self._json(lan_update(str(body.get("netid")), str(body.get("key")), body.get("label"), bool(body.get("forget"))))
            if path == "/api/speed":
                job = uuid.uuid4().hex[:12]
                return self._stream(speed_events(job))
            if path == "/api/fix":
                job = uuid.uuid4().hex[:12]
                return self._stream(fix_events(str(body.get("id")), job))
            if path == "/api/stop":
                job = str(body.get("job") or "")
                p = JOBS.get(job)
                if job:
                    STOPPED.add(job)  # also stops in-process jobs (speed test, port check, LAN scan)
                if p:
                    try:
                        p.terminate()
                    except Exception:
                        pass
                return self._json({"ok": bool(p)})
            return self._json({"error": "not found"}, 404)
        except ValueError as e:
            return self._json({"error": str(e)}, 400)

    def _static(self, rel, inject=False):
        full = os.path.normpath(os.path.join(STATIC, rel))
        if not full.startswith(STATIC + os.sep) or not os.path.isfile(full):
            return self._json({"error": "not found"}, 404)
        with open(full, "rb") as f:
            data = f.read()
        if inject:
            data = data.replace(b"__TOKEN__", TOKEN.encode())
        self.send_response(200)
        self.send_header("Content-Type", CTYPES.get(os.path.splitext(full)[1], "application/octet-stream"))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)


def main():
    ap = argparse.ArgumentParser(description="NetDoctor: network troubleshooting web GUI")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1, local only)")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--wait-port", action="store_true", help=argparse.SUPPRESS)  # used by self-update restart
    a = ap.parse_args()
    cleanup_old_binary()

    srv = None
    if a.wait_port:   # restarting after an update: wait for the old process to release the port
        t_end = time.time() + 20
        while time.time() < t_end and srv is None:
            try:
                srv = ThreadingHTTPServer((a.host, a.port), Handler)
            except OSError:
                time.sleep(0.3)
    for port in range(a.port, a.port + 20):
        if srv:
            break
        try:
            srv = ThreadingHTTPServer((a.host, port), Handler)
            break
        except OSError:
            continue
    if not srv:
        sys.exit("No free port found near %d" % a.port)
    srv.daemon_threads = True
    port = srv.server_address[1]
    RUN_ARGS.update(port=port, host=a.host)
    if a.host in ("127.0.0.1", "localhost", "::1"):
        Handler.allowed_hosts = {"127.0.0.1:%d" % port, "localhost:%d" % port, "[::1]:%d" % port}
    else:
        print("WARNING: bound to %s. Anyone who can reach this port can run scans from this machine." % a.host)
    url = "http://127.0.0.1:%d/" % port
    print("NetDoctor %s on %s  |  %s %s  |  admin: %s  |  nmap: %s" % (
        VERSION, url, OS, platform.release(), "yes" if is_admin() else "no", nmap_version() or "not found"))
    print("Ctrl+C to quit.")
    SCHED.ensure()
    if not a.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nBye.")
    finally:
        MONITOR.stop_evt.set()
        for p in list(JOBS.values()):
            try:
                p.kill()
            except Exception:
                pass


if __name__ == "__main__":
    try:
        main()
    except SystemExit as e:
        if FROZEN and e.code not in (0, None):
            print(e.code if isinstance(e.code, str) else "")
            input("Press Enter to close...")
        raise
