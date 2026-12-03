#!/usr/bin/env python3
"""
privesc.py — linux privilege escalation enumerator (local enumeration)
SUID/SGID, sudo rules, cron, capabilities, PATH, writable files, kernel hints
Usage:
  python3 privesc.py                     # full sweep
  python3 privesc.py --json out.json     # save findings
Run on the target box. Root not required; more readable with it.
"""

import argparse
import json
import os
import pwd
import re
import subprocess
import sys
import time

FINDINGS = []


def report(level, title, detail=""):
    FINDINGS.append({"level": level, "title": title, "detail": detail})
    mark = {"high": "[!!]", "med": "[!] ", "low": "[*] ", "info": "[i] "}[level]
    print(f"{mark} {title}")
    if detail:
        print(f"      {detail}"[:600])


def sh(cmd, timeout=30):
    """Run a command, return stdout or '' on failure."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                           timeout=timeout)
        return r.stdout
    except subprocess.TimeoutExpired:
        return ""


def check_suid():
    """SUID/SGID files + flag known GTFOBin primitives."""
    out = sh("find / -xdev -type f \\( -perm -4000 -o -perm -2000 \\) 2>/dev/null")
    files = out.split()
    if not files:
        return
    print(f"[*] {len(files)} suid/sgid files")
    gtfo = {"bash", "sh", "python", "python3", "perl", "ruby", "php", "node",
            "env", "find", "awk", "sed", "tar", "cp", "mv", "chmod", "chown",
            "less", "more", "vim", "vi", "nmap", "tcpdump", "systemctl",
            "mount", "umount", "man", "at", "screen", "tmux", "docker",
            "pip", "pip3", "gcc", "script", "socat", "openssl", "wget",
            "curl", "dd", "tee", "head", "tail", "cut", "gdb", "strace"}
    for f in files:
        base = os.path.basename(f)
        if base in gtfo:
            report("high", f"suid gtfobin: {f}",
                   f"GTFOBin primitive — see gtfobins.github.io/gtfobins/{base}/")
    if "/usr/bin/sudo" in files or "/usr/bin/su" in files:
        report("info", "standard suid present (sudo/su) — baseline")


def check_sudo():
    """sudo -l as current user; flag NOPASSWD and wildcard entries."""
    out = sh("sudo -n -l 2>/dev/null")
    if not out or "may run" not in out.lower():
        report("info", "sudo -l not readable without password (or not allowed)")
        return
    report("high", "sudo rules readable:", out.strip()[:500])
    if "nopasswd" in out.lower():
        report("high", "NOPASSWD sudo entry — direct privesc path")
    if re.search(r"\(\s*ALL.*\)\s+.*\*", out):
        report("high", "wildcard in sudo rule — GTFOBins escape likely")


def check_cron():
    """Cron jobs: writable files, user crontabs, system dirs."""
    out = sh("cat /etc/crontab 2>/dev/null; ls -la /etc/cron.d 2>/dev/null; "
             "crontab -l 2>/dev/null")
    if out.strip():
        print("[*] cron content found:")
        print("    " + out.strip()[:400].replace("\n", "\n    "))
    # writable cron files executed by root
    out = sh("find /etc/cron* /var/spool/cron -type f -writable 2>/dev/null")
    if out.strip():
        report("high", "writable cron files:", out.strip()[:300])
    out = sh("find / -xdev -type f -writable -user root "
             "-newer /etc/hostname 2>/dev/null | head -50")
    if out.strip():
        report("med", "writable root-owned files (possible exec paths):",
               out.strip()[:300])


def check_path():
    """PATH entries writable by current user — command hijack."""
    for d in os.environ.get("PATH", "").split(":"):
        if os.access(d, os.W_OK):
            report("high", f"PATH entry writable: {d}",
                   "drop a trojaned binary with the name of a root-executed cmd")


def check_caps():
    """File capabilities — cap_setuid etc = instant privesc."""
    out = sh("getcap -r / 2>/dev/null")
    for line in out.splitlines():
        if not line.strip():
            continue
        if "cap_setuid" in line or "cap_sys_admin" in line or \
           "cap_dac_override" in line:
            report("high", f"dangerous capability: {line.strip()}")
        else:
            report("info", f"cap: {line.strip()}")


def check_writable_passwd():
    """Writable /etc/passwd or /etc/shadow."""
    for f in ("/etc/passwd", "/etc/shadow", "/etc/sudoers"):
        if os.access(f, os.W_OK):
            report("high", f"{f} WRITABLE",
                   "append root user line: echo 'root2::0:0:root2:/root:/bin/bash' >> /etc/passwd")


def check_kernel():
    """Kernel + distro + exploit suggestions by version."""
    ver = sh("uname -r").strip()
    dist = sh("cat /etc/os-release 2>/dev/null | head -2").strip()
    print(f"[*] kernel {ver}")
    print(f"[*] {dist}")
    known = {
        "2.6": ["dirtycow", "rds", "reiserfs"],
        "3.": ["dirtypipe needs 5.8+", "overlayfs", "dirtycow variants"],
        "4.": ["dirty cow variants", "CVE-2016-5195+", "bpf"],
        "5.": ["dirty pipe (5.8-5.16)", "CVE-2022-0847",
               "CVE-2022-2588", "nftables uaf"],
        "6.": ["CVE-2024-1086 nf_tables uaf", "CVE-2024-0193",
               "perf_event privesc"],
    }
    hits = [v for k, v in known.items() if ver.startswith(k)]
    if hits:
        report("med", f"kernel {ver} exploit families:", "; ".join(hits[0]))


def check_groups():
    """Group memberships that mean privesc."""
    try:
        me = pwd.getpwuid(os.getuid()).pw_name
        out = sh(f"id {me}")
        print(f"[*] {out.strip()}")
        interesting = {"docker": "docker socket = root shell: "
                       "docker run -v /:/host -it alpine chroot /host",
                       "lxd": "lxd group = root via container mount",
                       "sudo": "sudo group member",
                       "wheel": "wheel member — sudo if configured",
                       "disk": "disk group = raw device read/write",
                       "shadow": "shadow group = read /etc/shadow",
                       "adm": "adm group = read logs, sudo hints"}
        for g, hint in interesting.items():
            if g in out:
                report("high", f"member of '{g}' group", hint)
    except KeyError:
        pass


def check_stale_services():
    """Root processes with readable/writable proc entries — ptrace class."""
    out = sh("ps aux | grep -E 'root.*python|root.*node|root.*service' | head")
    if out.strip():
        report("low", "root-run interpreters (watch for writable scripts):")
        print("    " + out.strip()[:300].replace("\n", "\n    "))
    out = sh("cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null")
    if out.strip() == "0":
        report("med", "ptrace_scope=0 — inject into any same-uid process")


def check_ssh_keys():
    """Readable private keys — lateral movement + root persistence."""
    out = sh("find / -xdev -name id_rsa -o -name id_ed25519 -type f "
             "2>/dev/null | head -20")
    for k in out.split():
        if os.access(k, os.R_OK):
            report("high", f"readable ssh key: {k}",
                   "copy off-box; try on other hosts")


def check_env_leaks():
    """Passwords in history, env, config files."""
    hist = sh("cat ~/.bash_history 2>/dev/null | grep -iE "
              "'pass|token|secret|key' | head")
    if hist.strip():
        report("med", "secrets in bash history:", hist.strip()[:300])
    out = sh("grep -rE 'password|passwd|secret' /etc --include='*.conf' "
             "--include='*.ini' 2>/dev/null | grep -v '#' | head")
    if out.strip():
        report("low", "plaintext creds candidates in /etc:", out.strip()[:300])


def main():
    ap = argparse.ArgumentParser(description="linux privesc enumerator")
    ap.add_argument("--json", default=None)
    args = ap.parse_args()

    t0 = time.time()
    print("=" * 60)
    print(" privesc sweep — " + time.ctime())
    print("=" * 60)
    check_kernel()
    check_groups()
    check_sudo()
    check_suid()
    check_caps()
    check_cron()
    check_path()
    check_writable_passwd()
    check_stale_services()
    check_ssh_keys()
    check_env_leaks()

    highs = sum(1 for f in FINDINGS if f["level"] == "high")
    print("=" * 60)
    print(f" done in {time.time()-t0:.1f}s — "
          f"{highs} high / {len(FINDINGS)} findings")
    if args.json:
        with open(args.json, "w") as f:
            json.dump(FINDINGS, f, indent=2)
        print(f"[*] saved -> {args.json}")
    # exit code = number of high findings, scriptable
    sys.exit(0 if highs else 1)


if __name__ == "__main__":
    main()
