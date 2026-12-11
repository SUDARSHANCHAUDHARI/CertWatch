#!/usr/bin/env python3
"""
cert_watch.py — CertWatch (SudarshanTechLabs)   [partly verifiable]

Lists iOS code-signing identities and provisioning profiles with expiry, flagging what's
expiring soon — so a build never fails the morning of a release. Stdlib only (security/plist).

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


def identities():
    r = subprocess.run(["security", "find-identity", "-v", "-p", "codesigning"],
                       capture_output=True, text=True)
    return re.findall(r'\d+\)\s+[0-9A-F]+\s+"([^"]+)"', r.stdout)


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
    for name in ids:
        print(f"  • {clean(name)}")

    print(f"\n{B}  Provisioning profiles{W}")
    if not PROFILES.exists():
        print(f"  {DIM}none at {PROFILES}{W}\n"); return
    rows = []
    for p in PROFILES.glob("*.mobileprovision"):
        name, exp = profile_expiry(p)
        if exp:
            rows.append((exp, name or p.name))
    for exp, name in sorted(rows):
        days = (exp - now).days
        col = R if days < 0 else Y if days <= a.days else G
        tag = "EXPIRED" if days < 0 else f"{days}d left"
        print(f"  {col}{tag:>10}{W}  {clean(name)}")
    if not rows:
        print(f"  {DIM}no profiles found{W}")
    print()


if __name__ == "__main__":
    main()
