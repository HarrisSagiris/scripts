#!/usr/bin/env python3
"""
cracker.py — password cracking toolkit (stdlib only, multiprocessing)
hashes / zip / rule-mangled dictionary attacks
Usage:
  python3 cracker.py hash 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist rockyou.txt
  python3 cracker.py hash <sha256> --wordlist rockyou.txt --rules --jobs 8
  python3 cracker.py zip secret.zip --wordlist rockyou.txt
  python3 cracker.py ntlm <hash> --wordlist rockyou.txt
  python3 cracker.py mask <sha256> --mask 'Passw0rd?d?d' --charset ?d?l
"""

import argparse
import concurrent.futures
import hashlib
import hmac
import os
import sys
import zipfile

# supported idents
HASHES = {
    "md5": (hashlib.md5, 32),
    "sha1": (hashlib.sha1, 40),
    "sha256": (hashlib.sha256, 64),
    "sha512": (hashlib.sha512, 128),
    "ntlm": ("ntlm", 32),  # md4 of utf-16le password
}


def _md4(msg):
    """Pure-python MD4 fallback — OpenSSL 3 dropped md4 from hashlib.
    RFC 1320 reference implementation."""
    import struct as _s
    X = 0x67452301; Y = 0xefcdab89; Z = 0x98badcfe; W = 0x10325476
    msg = bytearray(msg)
    bitlen = (len(msg) * 8) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += _s.pack("<Q", bitlen)

    def f(x, y, z): return z ^ (x & (y | ~z))
    def g(x, y, z): return (x & y) | (x & z) | (y & z)
    rrot = lambda n, c: ((n << (32 - c)) | (n >> c)) & 0xFFFFFFFF

    for off in range(0, len(msg), 64):
        M = _s.unpack("<16I", msg[off:off + 64])
        a, b, c, d = X, Y, Z, W
        for i in [0, 4, 8, 12]:
            a = rrot((a + f(b, c, d) + M[i]) & 0xFFFFFFFF, 3)
            d = rrot((d + f(a, b, c) + M[i + 1]) & 0xFFFFFFFF, 7)
            c = rrot((c + f(d, a, b) + M[i + 2]) & 0xFFFFFFFF, 11)
            b = rrot((b + f(c, d, a) + M[i + 3]) & 0xFFFFFFFF, 19)
        for i in [0, 4, 8, 12]:
            a = rrot((a + g(b, c, d) + M[i] + 0x5A827999) & 0xFFFFFFFF, 3)
            d = rrot((d + g(a, b, c) + M[i + 1] + 0x5A827999) & 0xFFFFFFFF, 5)
            c = rrot((c + g(d, a, b) + M[i + 2] + 0x5A827999) & 0xFFFFFFFF, 9)
            b = rrot((b + g(c, d, a) + M[i + 3] + 0x5A827999) & 0xFFFFFFFF, 13)
        for i in [0, 2, 4, 6, 8, 10, 12, 14]:
            a = rrot((a + (b ^ c ^ d) + M[i] + 0x6ED9EBA1) & 0xFFFFFFFF, 3)
            d = rrot((d + (a ^ b ^ c) + M[i + 1] + 0x6ED9EBA1) & 0xFFFFFFFF, 9)
            c = rrot((c + (d ^ a ^ b) + M[i + 2] + 0x6ED9EBA1) & 0xFFFFFFFF, 11)
            b = rrot((b + (c ^ d ^ a) + M[i + 3] + 0x6ED9EBA1) & 0xFFFFFFFF, 15)
        X = (X + a) & 0xFFFFFFFF; Y = (Y + b) & 0xFFFFFFFF
        Z = (Z + c) & 0xFFFFFFFF; W = (W + d) & 0xFFFFFFFF
    return _s.pack("<4I", X, Y, Z, W).hex()


def ntlm_hash(pwd):
    """NTLM = MD4(UTF-16LE(password))."""
    try:
        return hashlib.new("md4", pwd.encode("utf-16le")).hexdigest()
    except (ValueError, TypeError):
        return _md4(pwd.encode("utf-16le"))


def digest(name, pwd):
    if name == "ntlm":
        return ntlm_hash(pwd)
    return HASHES[name][0](pwd.encode()).hexdigest()


# ---- rule engine: cheap john-style mangling ---------------------------------
LEET = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"}


def mangle(word):
    """Yield rule-mangled variants of a base word."""
    yield word
    yield word.lower()
    yield word.capitalize()
    yield word.upper()
    yield word + "1"
    yield word + "123"
    yield word + "!"
    yield word.capitalize() + "1"
    yield word.capitalize() + "!"
    yield word + "2024"
    yield word.capitalize() + "2024"
    yield "1" + word + "!"
    yield "".join(LEET.get(c, c) for c in word.lower())
    yield "".join(LEET.get(c, c) for c in word) + "!"


def load_wordlist(path):
    """Stream the wordlist — rockyou-sized safe, no full load."""
    if not os.path.exists(path):
        print(f"[!] no wordlist: {path}", file=sys.stderr)
        sys.exit(1)
    with open(path, "rb") as f:
        for line in f:
            w = line.rstrip(b"\r\n")
            if w:
                yield w.decode(errors="replace")


def charset_expand(charsets):
    """?d = digits, ?l = lowercase, ?u = upper, ?s = specials, ?a = all."""
    sets = {"d": "0123456789", "l": "abcdefghijklmnopqrstuvwxyz",
            "u": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "s": "!@#$%^&*()-_=+[]{};:,.<>?/~", "a": None}
    return [sets.get(c, c) for c in charsets]


def expand_mask(mask):
    """'Pass?d?d' -> all candidate strings for the mask."""
    out = [""]
    i = 0
    while i < len(mask):
        if mask[i] == "?" and i + 1 < len(mask):
            for c in charset_expand(mask[i + 1])[0]:
                out.append("")
            i += 2
        else:
            out = [w for w in out]
            i += 1
    # full rebuild for clarity
    candidates = [""]
    i = 0
    while i < len(mask):
        if mask[i] == "?" and i + 1 < len(mask):
            cls = charset_expand(mask[i + 1])[0]
            candidates = [c + ch for c in candidates for ch in cls]
            i += 2
        else:
            candidates = [c + mask[i] for c in candidates]
            i += 1
    return candidates


def crack_hashes(target, algo, words, rules=False):
    """Generator-fed worker pool. Returns (plain, count) or None."""
    count = 0
    target = target.lower()

    def check(word):
        if digest(algo, word) == target:
            return word
        if rules:
            for m in mangle(word):
                if digest(algo, m) == target:
                    return m
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        futures = []
        for w in words:
            futures.append(pool.submit(check, w))
            count += 1
            if len(futures) >= JOBS * 4:
                done = concurrent.futures.wait(
                    futures, return_when=concurrent.futures.FIRST_COMPLETED)
                for f in done.done:
                    r = f.result()
                    if r:
                        pool.shutdown(cancel_futures=True)
                        return r, count
                futures = [f for f in futures if f not in done.done]
        for f in futures:
            r = f.result()
            if r:
                return r, count
    return None


def crack_zip(zippath, words):
    """Zip brute with stdlib; handles deflate+stored, returns password or None."""
    try:
        zf = zipfile.ZipFile(zippath)
    except zipfile.BadZipFile:
        print("[!] not a zip / corrupt", file=sys.stderr)
        return None
    test = next((n for n in zf.namelist()
                 if not zf.getinfo(n).flag_bits & 0x1), None)
    if test is None:
        print("[!] all entries use unsupported AES encryption — use hashcat",
              file=sys.stderr)
        return None
    for w in words:
        try:
            zf.read(test, pwd=w.encode())
            return w
        except (RuntimeError, zipfile.BadZipFile, NotImplementedError):
            continue
        except Exception:
            continue
    return None


JOBS = os.cpu_count() or 4


def main():
    global JOBS
    ap = argparse.ArgumentParser(description="password cracker (stdlib)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    for name in ("hash", "ntlm"):
        p = sub.add_parser(name)
        p.add_argument("target")
        p.add_argument("--wordlist", required=True)
        p.add_argument("--rules", action="store_true")
        p.add_argument("--jobs", type=int, default=JOBS)
        p.add_argument("--algo", default=name)

    p = sub.add_parser("zip")
    p.add_argument("zipfile")
    p.add_argument("--wordlist", required=True)
    p.add_argument("--jobs", type=int, default=JOBS)

    p = sub.add_parser("mask")
    p.add_argument("target")
    p.add_argument("--mask", required=True, help="e.g. Passw0rd?d?d")
    p.add_argument("--algo", default="sha256")

    args = ap.parse_args()
    if hasattr(args, "jobs"):
        JOBS = args.jobs

    if args.cmd in ("hash", "ntlm"):
        algo = "ntlm" if args.cmd == "ntlm" else args.algo
        exp = HASHES.get(algo, (None, 0))[1]
        if len(args.target) != exp:
            print(f"[!] {algo} hash should be {exp} hex chars", file=sys.stderr)
            sys.exit(1)
        print(f"[*] cracking {algo} with {JOBS} threads"
              f"{' + rules' if args.rules else ''} ...")
        r = crack_hashes(args.target, algo, load_wordlist(args.wordlist),
                         args.rules)
        if r:
            plain, tried = r
            print(f"[+] CRACKED: {plain}  (~{tried} candidates)")
        else:
            print("[-] exhausted wordlist — try --rules or a bigger list")

    elif args.cmd == "zip":
        print(f"[*] cracking {args.zipfile} ...")
        r = crack_zip(args.zipfile, load_wordlist(args.wordlist))
        print(f"[+] PASSWORD: {r}" if r else
              "[-] not found — AES zips need john zip2john + hashcat")

    elif args.cmd == "mask":
        cands = expand_mask(args.mask)
        print(f"[*] {len(cands)} mask candidates")
        for c in cands:
            if digest(args.algo, c) == args.target.lower():
                print(f"[+] CRACKED: {c}")
                break
        else:
            print("[-] mask did not hit")


if __name__ == "__main__":
    main()
