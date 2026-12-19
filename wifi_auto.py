#!/usr/bin/env python3
"""
wifi_auto.py — Automated WiFi security auditing for Kali Linux
Wraps wifite2 + aircrack-ng/hcxdumptool with automatic error recovery,
retries, and system state restoration. Run as root.
"""

import os
import sys
import time
import shutil
import subprocess
import logging
import glob
import re

# ---------------------------------------------------------------------------
# CONFIG
# ---------------------------------------------------------------------------
WIFI_INTERFACE      = None          # None = auto-detect
WORDLIST_CANDIDATES = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/rockyou.txt.gz",
    "/usr/share/wifite/wordlists/common.txt",
]
WORDLIST            = None          # resolved at runtime
LOG_FILE            = "/var/log/wifi_auto.log"
MAX_ATTEMPTS        = 3             # full-cycle retries
RETRY_DELAY         = 15            # seconds between retries
TARGET_TIMEOUT      = None          # None = wifite default

# ---------------------------------------------------------------------------
# LOGGING
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("wifi_auto")


# ---------------------------------------------------------------------------
# HELPERS
# ---------------------------------------------------------------------------
def run(cmd, shell=False, timeout=600, check=False, quiet=False):
    """Run a command, return (returncode, stdout). Never raises on failure."""
    try:
        r = subprocess.run(
            cmd, shell=shell, timeout=timeout,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if not quiet and r.stdout.strip():
            log.debug(f"$ {' '.join(cmd) if isinstance(cmd, list) else cmd}\n{r.stdout.strip()}")
        if check and r.returncode != 0:
            raise RuntimeError(f"Command failed ({r.returncode}): {cmd}")
        return r.returncode, (r.stdout or "")
    except subprocess.TimeoutExpired:
        log.warning(f"Timeout: {cmd}")
        return 124, ""
    except FileNotFoundError:
        log.warning(f"Binary not found: {cmd}")
        return 127, ""
    except Exception as e:
        log.warning(f"Error running {cmd}: {e}")
        return 1, ""


def require_root():
    if os.geteuid() != 0:
        log.error("Must run as root: sudo python3 wifi_auto.py")
        sys.exit(1)


def resolve_wordlist():
    global WORDLIST
    for p in WORDLIST_CANDIDATES:
        if os.path.exists(p):
            if p.endswith(".gz"):
                out = "/tmp/rockyou.txt"
                rc, _ = run(["gunzip", "-kf", p], quiet=True)
                if rc == 0 and os.path.exists(out):
                    WORDLIST = out
                    return
                run(f"zcat {p} > {out}", shell=True, timeout=120)
                if os.path.exists(out):
                    WORDLIST = out
                    return
            WORDLIST = p
            return
    log.warning("No wordlist found — cracking will be skipped (handshakes still captured).")
    WORDLIST = None


def find_wireless_iface():
    """Auto-detect a wireless interface, prefer one already in monitor mode."""
    rc, out = run(["iw", "dev"], quiet=True)
    mon, managed = None, None
    current = None
    for line in out.splitlines():
        m = re.search(r"Interface\s+(\S+)", line)
        if m:
            current = m.group(1)
        if current:
            if "type monitor" in line:
                mon = current
            elif "type managed" in line or "type AP" in line:
                managed = managed or current
    if mon:
        log.info(f"Using monitor-mode interface: {mon}")
        return mon
    if managed:
        log.info(f"Using managed interface: {managed}")
        return managed
    return None


def iface_supports_monitor(iface):
    rc, out = run(["iw", "list"], quiet=True)
    phys = re.split(r"\nWiphy|\n\s*wlan\d", out)
    return "monitor" in out  # coarse but reliable enough on Kali


def kill_conflicts():
    """Kill processes that interfere with monitor mode; remember state."""
    procs = ["wpa_action", "wpa_supplicant", "wpa_cli", "dhclient",
             "NetworkManager", "network-manager", "avahi-autoipd",
             "avahi-daemon", "wlassistant", "wifihunter"]
    for p in procs:
        run(["pkill", "-f", p], quiet=True)
    time.sleep(2)


def restore_services():
    log.info("Restoring network services...")
    if shutil.which("service"):
        run(["service", "network-manager", "start"], quiet=True)
        run(["service", "NetworkManager", "start"], quiet=True)
    run(["systemctl", "restart", "NetworkManager"], quiet=True)
    run(["systemctl", "restart", "wpa_supplicant"], quiet=True)


def set_monitor_mode(iface):
    """Bring iface into monitor mode with multiple fallback methods."""
    run(["ip", "link", "set", iface, "down"], quiet=True)
    rc, _ = run(["iw", "dev", iface, "set", "monitor", "none"], quiet=True)
    if rc != 0:
        log.info("iw monitor failed, falling back to airmon-ng...")
        run(["airmon-ng", "check", "kill"], quiet=True)
        rc, out = run(["airmon-ng", "start", iface], quiet=True)
        if rc == 0:
            new = find_wireless_iface()
            if new:
                return new
    run(["ip", "link", "set", iface, "up"], quiet=True)
    rc, out = run(["iw", "dev", iface, "info"], quiet=True)
    if "monitor" in out:
        log.info(f"{iface} is in monitor mode.")
        return iface
    return None


def set_managed_mode(iface):
    run(["ip", "link", "set", iface, "down"], quiet=True)
    run(["iw", "dev", iface, "set", "type", "managed"], quiet=True)
    run(["ip", "link", "set", iface, "up"], quiet=True)


def find_handshakes():
    """Locate handshake/PMKID capture files wifite left behind."""
    results = []
    for base in [os.getcwd(), "/root", "/tmp", os.path.join(os.getcwd(), "hs")]:
        for pat in ["*.cap", "*.pcap", "*.pcapng", "*handshake*", "*.22000"]:
            results += glob.glob(os.path.join(base, pat))
    return sorted(set(results))


def crack_handshake(cap_file):
    """Try hashcat (mode 22000) then aircrack-ng against a capture."""
    if not WORDLIST:
        log.warning("No wordlist — skipping crack phase.")
        return None
    hc22000 = cap_file.rsplit(".", 1)[0] + ".22000"
    if os.path.exists(hc22000):
        target = hc22000
    else:
        # Let aircrack try directly; convert via wifite artifacts if present
        target = cap_file
    if shutil.which("hashcat") and target.endswith(".22000"):
        log.info(f"hashcat cracking {target} ...")
        run(["hashcat", "-m", "22000", target, WORDLIST,
             "--force", "--quiet", "-o", target + ".cracked"], timeout=7200)
        if os.path.exists(target + ".cracked"):
            with open(target + ".cracked") as f:
                for line in f:
                    if ":" in line:
                        log.info(f"CRACKED: {line.strip()}")
                        return line.strip()
    if shutil.which("aircrack-ng"):
        log.info(f"aircrack-ng cracking {cap_file} ...")
        rc, out = run(["aircrack-ng", "-w", WORDLIST, "-b", "*", cap_file],
                      timeout=7200)
        m = re.search(r"KEY FOUND!\s*\[\s*(.+?)\s*\]", out)
        if m:
            log.info(f"CRACKED: {m.group(1)}")
            return m.group(1)
    return None


def build_wifite_cmd(iface):
    cmd = ["wifite"]
    if shutil.which("wifite") is None:
        # fall back to running from source checkout
        for alt in ["/usr/local/bin/wifite", "/opt/wifite2/wifite.py",
                    os.path.expanduser("~/wifite2/wifite.py")]:
            if os.path.exists(alt):
                cmd = ["python3", alt]
                break
        else:
            return None
    cmd += ["--kill", "--no-pause", "-v"]
    if iface:
        cmd += ["-i", iface]
    if WORDLIST:
        cmd += ["--dict", WORDLIST]
    if TARGET_TIMEOUT:
        cmd += ["--timeout", str(TARGET_TIMEOUT)]
    return cmd


def run_wifite(cmd):
    log.info(f"Launching: {' '.join(cmd)}")
    log.info("Wifite runs interactively to show targets; choose targets when prompted.")
    try:
        return subprocess.call(cmd)
    except KeyboardInterrupt:
        log.info("Interrupted by user.")
        return 130
    except Exception as e:
        log.error(f"wifite failed: {e}")
        return 1


# ---------------------------------------------------------------------------
# MAIN CYCLE
# ---------------------------------------------------------------------------
def attempt_cycle(attempt):
    log.info(f"=== Attempt {attempt}/{MAX_ATTEMPTS} ===")

    iface = WIFI_INTERFACE or find_wireless_iface()
    if not iface:
        log.error("No wireless interface found. Is your adapter plugged in?")
        return False

    if not iface_supports_monitor(iface):
        log.warning(f"{iface} may not support monitor mode — trying anyway.")

    kill_conflicts()
    mon_iface = set_monitor_mode(iface)
    if not mon_iface:
        log.error("Failed to enter monitor mode. Retrying after reset...")
        set_managed_mode(iface)
        return False

    cmd = build_wifite_cmd(mon_iface)
    if not cmd:
        log.error("wifite not found. Install: sudo apt install wifite")
        return False

    rc = run_wifite(cmd)

    # Post-run: try to crack anything captured
    caps = find_handshakes()
    log.info(f"Capture files found: {caps or 'none'}")
    cracked = False
    for cap in caps:
        if crack_handshake(cap):
            cracked = True

    # Restore managed mode so your system networking works again
    set_managed_mode(mon_iface)
    restore_services()

    if cracked:
        log.info("Success: at least one network cracked.")
        return True
    if rc == 0:
        log.info("Wifite completed (no crack this cycle).")
        return True
    log.warning(f"wifite exited with code {rc}.")
    return False


def main():
    require_root()
    resolve_wordlist()
    log.info(f"Wordlist: {WORDLIST}")

    ok = False
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            ok = attempt_cycle(attempt)
        except Exception as e:
            log.error(f"Unexpected error in cycle {attempt}: {e}", exc_info=True)
            ok = False
        if ok:
            break
        if attempt < MAX_ATTEMPTS:
            log.info(f"Retrying in {RETRY_DELAY}s...")
            time.sleep(RETRY_DELAY)
            restore_services()

    log.info("=== Done. Full log: %s ===", LOG_FILE)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted — restoring network services...")
        restore_services()
        sys.exit(130)
