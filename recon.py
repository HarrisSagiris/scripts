#!/usr/bin/env python3
"""
recon.py — network recon toolkit for Kali
ARP scan / ping sweep / port scanner / service fingerprint
Usage:
  python3 recon.py arp 192.168.1.0/24
  python3 recon.py ping 192.168.1.0/24
  python3 recon.py ports 192.168.1.37 --ports 1-1024 --threads 200
  python3 recon.py full 192.168.1.0/24
"""

import argparse
import concurrent.futures
import json
import os
import socket
import struct
import sys
import time

try:
    from scapy.all import ARP, Ether, srp, conf
    conf.verb = 0
    HAVE_SCAPY = True
except ImportError:
    HAVE_SCAPY = False

# well-known ports worth checking first; rest filled by --ports
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993,
    995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 8888,
    9090, 9200, 27017, 11211, 161, 512, 513, 514, 1099, 5984, 8000, 8181,
]

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 443: "https", 445: "smb", 465: "smtps",
    587: "submission", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle", 2049: "nfs", 3306: "mysql", 3389: "rdp", 5432: "pgsql",
    5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
    9200: "elasticsearch", 27017: "mongodb", 11211: "memcached",
}


def parse_ports(spec):
    """'80,443,1000-2000' -> sorted list of ints."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo, hi = int(lo), int(hi)
            if lo > hi or hi > 65535 or lo < 1:
                raise ValueError(f"bad port range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            p = int(part)
            if not (1 <= p <= 65535):
                raise ValueError(f"bad port: {p}")
            ports.add(p)
    return sorted(ports)


def arp_scan(cidr, timeout=2):
    """Who-has sweep on L2. Returns [{ip, mac, oui_hint}]. Empty without scapy."""
    if not HAVE_SCAPY:
        print("[!] scapy missing: pip3 install scapy", file=sys.stderr)
        return []
    ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr),
                 timeout=timeout, iface=None)
    hosts = []
    for sent, recv in ans:
        hosts.append({"ip": recv[ARP].psrc, "mac": recv[Ether].src})
    # dedupe keep first
    seen, out = set(), []
    for h in hosts:
        if h["ip"] not in seen:
            seen.add(h["ip"])
            out.append(h)
    return out


def _ping_one(ip, timeout=1):
    """ICMP echo via raw datagram socket — no root ping binary dependency."""
    pid = os.getpid() & 0xFFFF
    ident = pid
    seq = 1
    # ICMP echo request, type 8 code 0, checksum computed over header+payload
    payload = b"ollieping" * 2
    header = struct.pack("BBHHH", 8, 0, 0, ident, seq)
    checksum = 0
    data = header + payload
    s = sum(struct.unpack("H" * (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    checksum = (~s) & 0xFFFF
    pkt = struct.pack("BBHHH", 8, 0, checksum, ident, seq) + payload
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_RAW,
                           socket.IPPROTO_ICMP) as sock:
            sock.settimeout(timeout)
            t0 = time.time()
            sock.sendto(pkt, (ip, 0))
            resp, _ = sock.recvfrom(1024)
            # type 0 = echo reply
            if resp[20] == 0 and struct.unpack("H", resp[24:26])[0] == ident:
                return (time.time() - t0) * 1000
    except (socket.timeout, OSError):
        return None
    return None


def ping_sweep(cidr, timeout=1):
    """Threaded ICMP sweep across a /24-style range."""
    try:
        import ipaddress
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        print(f"[!] bad cidr: {e}", file=sys.stderr)
        return []
    ips = [str(h) for h in net.hosts()]
    alive = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=128) as pool:
        futures = {pool.submit(_ping_one, ip, timeout): ip for ip in ips}
        for fut in concurrent.futures.as_completed(futures):
            ip = futures[fut]
            ms = fut.result()
            if ms is not None:
                alive.append({"ip": ip, "rtt_ms": round(ms, 2)})
    alive.sort(key=lambda x: socket.inet_aton(x["ip"]))
    return alive


def grab_banner(ip, port, timeout=2):
    """Best-effort banner: connect, wait for server-first line, else send probe."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                banner = s.recv(256)
                if banner:
                    return banner.decode(errors="replace").strip()
            except socket.timeout:
                pass
            probes = {80: b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
                      8080: b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
                      21: None, 22: None, 25: None}
            probe = probes.get(port, b"\r\n")
            if probe:
                s.sendall(probe)
                banner = s.recv(256)
                return banner.decode(errors="replace").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return None


def port_scan(ip, ports, threads=200, timeout=2, banner=True):
    """Connect-scan with banner grab on open ports. Returns {ip: {port: info}}."""
    def check(port):
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return port, grab_banner(ip, port, timeout) if banner else None
        except OSError:
            return None
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(check, p) for p in ports]
        for fut in concurrent.futures.as_completed(futures):
            r = fut.result()
            if r is None:
                continue
            port, banner_txt = r
            results[port] = {
                "service": SERVICE_NAMES.get(port, "unknown"),
                "banner": banner_txt,
            }
    return results


def ttl_guess(ip, timeout=2):
    """OS hint from initial TTL on a TCP SYN connect attempt."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        s.settimeout(timeout)
        socket.create_connection((ip, 80), timeout=timeout)
        pkt, _ = s.recvfrom(1024)
        ttl = pkt[8]
        if ttl <= 64:
            guess = "linux/unix-ish (TTL<=64)"
        elif ttl <= 128:
            guess = "windows-ish (TTL<=128)"
        else:
            guess = "network device / unusual stack"
        return {"ttl": ttl, "os_hint": guess}
    except OSError:
        return None


def main():
    ap = argparse.ArgumentParser(description="network recon toolkit")
    ap.add_argument("mode", choices=["arp", "ping", "ports", "full"])
    ap.add_argument("target", help="IP or CIDR")
    ap.add_argument("--ports", default=",".join(map(str, TOP_PORTS)))
    ap.add_argument("--threads", type=int, default=200)
    ap.add_argument("--timeout", type=float, default=2)
    ap.add_argument("--json", default=None, help="write results to file")
    args = ap.parse_args()

    out = {"target": args.target, "mode": args.mode, "time": time.ctime()}

    if args.mode == "arp":
        out["hosts"] = arp_scan(args.target)
        for h in out["hosts"]:
            print(f"{h['ip']:>15}  {h['mac']}")

    elif args.mode == "ping":
        out["hosts"] = ping_sweep(args.target, args.timeout)
        for h in out["hosts"]:
            print(f"{h['ip']:>15}  {h['rtt_ms']}ms")

    elif args.mode == "ports":
        ports = parse_ports(args.ports)
        out["ports"] = port_scan(args.target, ports, args.threads, args.timeout)
        for port, info in sorted(out["ports"].items()):
            line = f"{args.target}:{port:<6} open  {info['service']}"
            if info["banner"]:
                line += f"  | {info['banner'][:60]}"
            print(line)

    elif args.mode == "full":
        print(f"[*] arp sweep {args.target} ...")
        out["hosts"] = arp_scan(args.target)
        for h in out["hosts"]:
            print(f"    {h['ip']:>15}  {h['mac']}")
        ports = parse_ports(args.ports)
        for h in out["hosts"]:
            ip = h["ip"]
            print(f"[*] scanning {ip} ({len(ports)} ports) ...")
            res = port_scan(ip, ports, args.threads, args.timeout)
            out.setdefault("scan", {})[ip] = res
            for port, info in sorted(res.items()):
                line = f"    {ip}:{port:<6} open  {info['service']}"
                if info["banner"]:
                    line += f"  | {info['banner'][:60]}"
                print(line)

    if args.json:
        with open(args.json, "w") as f:
            json.dump(out, f, indent=2)
        print(f"[*] saved -> {args.json}")


if __name__ == "__main__":
    main()
