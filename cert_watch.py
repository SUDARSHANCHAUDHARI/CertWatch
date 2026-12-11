#!/usr/bin/env python3
"""
cert_watch.py — CertWatch (SudarshanTechLabs)   [partly verifiable]

Lists iOS code-signing identities and provisioning profiles with expiry, flagging what's
expiring soon — so a build never fails the morning of a release. Stdlib only;
shells out to security and openssl, both shipped with macOS.

Usage:
  python3 cert_watch.py [--days 30]     # warn on profiles/certs expiring within N days
  python3 cert_watch.py --about
"""
import re
import sys
import plistlib
import argparse
import subprocess
from pathlib import Path
from datetime import datetime, timezone

PROFILES = Path.home() / "Library" / "MobileDevice" / "Provisioning Profiles"
W, B, DIM, G, Y, R = "\033[0m", "\033[1m", "\033[90m", "\033[32m", "\033[33m", "\033[31m"
ABOUT = ("\n  CertWatch v1.0\n  Author:  Sudarshan Chaudhari\n  Company: SudarshanTechLabs\n"
         "  © 2026 SudarshanTechLabs. All rights reserved.\n  sunny.sudarshan@gmail.com\n")


def clean(s) -> str:
    # names come from keychain/profile files; drop control chars so they can't inject terminal escapes
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", str(s))


def parse_identities(out: str) -> list:
    # no -v: expired identities are listed too; valid ones appear twice, so dedupe by SHA-1
    seen = {}
    for sha1, name in re.findall(r'\d+\)\s+([0-9A-F]{40})\s+"([^"]+)"', out):
        seen.setdefault(sha1, name)
    return [(name, sha1) for sha1, name in seen.items()]


def parse_enddate(out: str):
    # openssl x509 -enddate prints e.g. "notAfter=Feb 24 07:13:20 2036 GMT"
    m = re.search(r"notAfter=(.+?)\s*$", out, re.M)
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1), "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def identities() -> list:
    r = subprocess.run(["security", "find-identity", "-p", "codesigning"],
                       capture_output=True, text=True)
    return parse_identities(r.stdout)


def cert_expiry(name: str, sha1: str):
    r = subprocess.run(["security", "find-certificate", "-a", "-Z", "-p", "-c", name],
                       capture_output=True, text=True)
    # several certs can share a name; pick the PEM that follows this identity's SHA-1
    m = re.search(rf"SHA-1 hash: {sha1}\s+(-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----)",
                  r.stdout, re.S)
    if not m:
        return None
    o = subprocess.run(["openssl", "x509", "-noout", "-enddate"],
                       input=m.group(1), capture_output=True, text=True)
    return parse_enddate(o.stdout)


def status(exp, now, warn_days):
    days = (exp - now).days
    col = R if days < 0 else Y if days <= warn_days else G
    return col, "EXPIRED" if days < 0 else f"{days}d left"


def profile_expiry(path: Path):
    # .mobileprovision is CMS-wrapped; extract the plist between <?xml and </plist>
    try:
        data = path.read_bytes()
    except OSError:
        return None, None
    s = data.find(b"<?xml")
    e = data.find(b"</plist>")
    if s == -1 or e == -1:
        return None, None
    try:
        pl = plistlib.loads(data[s:e + 8])
    except Exception:
        return None, None
    if not isinstance(pl, dict) or not isinstance(pl.get("ExpirationDate"), datetime):
        return None, None
    exp = pl["ExpirationDate"]
    name = pl.get("Name")
    # plistlib returns naive datetimes that are UTC; make them aware to compare with now
    return (name if isinstance(name, str) else None), exp.replace(tzinfo=timezone.utc)


def main():
    if "--about" in sys.argv:
        print(ABOUT); return
    ap = argparse.ArgumentParser(description="CertWatch — signing identity & profile expiry")
    ap.add_argument("--days", type=int, default=30)
    a = ap.parse_args()
    now = datetime.now(timezone.utc)

    ids = identities()
    print(f"\n{B}  Code-signing identities ({len(ids)}){W}")
    for name, sha1 in ids:
        exp = cert_expiry(name, sha1)
        if exp is None:
            print(f"  {DIM}{'unknown':>10}{W}  {clean(name)}")
            continue
        col, tag = status(exp, now, a.days)
        print(f"  {col}{tag:>10}{W}  {clean(name)}")

    print(f"\n{B}  Provisioning profiles{W}")
    if not PROFILES.exists():
        print(f"  {DIM}none at {PROFILES}{W}\n"); return
    rows = []
    for p in PROFILES.glob("*.mobileprovision"):
        name, exp = profile_expiry(p)
        if exp:
            rows.append((exp, name or p.name))
    for exp, name in sorted(rows):
        col, tag = status(exp, now, a.days)
        print(f"  {col}{tag:>10}{W}  {clean(name)}")
    if not rows:
        print(f"  {DIM}no profiles found{W}")
    print()


if __name__ == "__main__":
    main()
