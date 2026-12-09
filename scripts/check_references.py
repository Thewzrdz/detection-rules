#!/usr/bin/env python3
"""Check that every URL under `references` in the rules resolves (HTTP 200).

Needs network access; not part of CI. Usage: python scripts/check_references.py
"""
import sys
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
UA = {"User-Agent": "Mozilla/5.0 (detection-rules reference check)"}
ALLOWED_SCHEMES = {"https"}


def is_allowed_url(url):
    """Only https URLs are fetched. file:, ftp: and other schemes are refused."""
    parts = urllib.parse.urlsplit(url)
    return parts.scheme in ALLOWED_SCHEMES and bool(parts.netloc)


def main():
    urls = {}
    for p in sorted((ROOT / "rules").rglob("*.yml")):
        for u in yaml.safe_load(p.read_text(encoding="utf-8")).get("references", []):
            urls.setdefault(u, []).append(p.stem)
    bad = 0
    for u in sorted(urls):
        if not is_allowed_url(u):
            print("FAIL " + u + " (not an https URL; not fetched)")
            bad += 1
            continue
        try:
            # The scheme is checked by is_allowed_url above, so file: and custom schemes never reach urlopen.
            r = urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=60)  # nosec B310
            ok = r.status == 200
            note = "" if r.geturl() == u else f" (redirects to {r.geturl()})"
        except Exception as exc:
            ok, note = False, f" ({exc})"
        print(("OK   " if ok else "FAIL ") + u + note)
        bad += 0 if ok else 1
    print(f"{len(urls) - bad}/{len(urls)} references resolve")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
