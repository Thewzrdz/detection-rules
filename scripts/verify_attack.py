#!/usr/bin/env python3
"""Check every ATT&CK tag used by the rules against attack.mitre.org.

For each technique ID found in rule tags it fetches the technique page and
checks that:
  * the page exists and is not a redirect to a different ID (a moved or
    deprecated ID is reported),
  * the technique name and tactics are read from the page,
  * every attack.<tactic> tag on the rule is a tactic of at least one technique
    tagged on that rule.

With --write it also (re)writes data/attack_techniques.json, which
scripts/gen_docs.py uses so that the README table does not need the network.
This script needs network access and is not part of CI.

Usage: python scripts/verify_attack.py [--write]
"""
import json
import re
import sys
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data" / "attack_techniques.json"
UA = {"User-Agent": "Mozilla/5.0 (detection-rules verify script)"}


def fetch(path):
    req = urllib.request.Request("https://attack.mitre.org" + path, headers=UA)
    # The scheme and host are fixed above; only the path comes from rule tags.
    return urllib.request.urlopen(req, timeout=60).read().decode("utf-8")  # nosec B310


def slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def parse_page(tid):
    path = "/techniques/" + tid.replace(".", "/") + "/"
    html = fetch(path)
    redirect = re.search(r'http-equiv="refresh"[^>]*url=([^"]+)"', html)
    if redirect:
        return {"error": f"{tid} redirects to {redirect.group(1)}; the ID has moved"}
    title = re.search(r"<title>(.*?)</title>", html, re.S).group(1)
    head = title.split(", ")[0].strip()
    parent, _, sub = head.partition(": ")
    name = sub or parent
    tactics = list(dict.fromkeys(slug(t) for t in re.findall(r'tactics/TA\d+">([^<]+)', html)))
    version = re.search(r"ATT&amp;CK content v([0-9.]+)", html)
    return {
        "name": name,
        "parent": parent if sub else None,
        "tactics": tactics,
        "attack_version": version.group(1) if version else None,
    }


def rule_tags():
    out = {}
    for p in sorted((ROOT / "rules").rglob("*.yml")):
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        out[p.stem] = doc.get("tags", [])
    return out


def main():
    write = "--write" in sys.argv
    tags = rule_tags()
    ids = sorted({t.split(".", 1)[1].upper() for ts in tags.values() for t in ts if re.match(r"attack\.t\d{4}", t)})
    info, bad = {}, 0
    for tid in ids:
        res = parse_page(tid)
        if "error" in res:
            print("FAIL", res["error"])
            bad += 1
            continue
        info[tid] = res
        print(f"OK   {tid} {res['parent'] + ': ' if res['parent'] else ''}{res['name']} tactics={res['tactics']}")
    for rule, ts in tags.items():
        tactics = {t[len("attack."):] for t in ts if re.match(r"attack\.[a-z-]+$", t)}
        techs = [t.split(".", 1)[1].upper() for t in ts if re.match(r"attack\.t\d{4}", t)]
        allowed = set()
        for t in techs:
            allowed |= set(info.get(t, {}).get("tactics", []))
        for tac in tactics - allowed:
            print(f"FAIL {rule}: tactic tag {tac} is not a tactic of {techs}")
            bad += 1
    if write and not bad:
        versions = {v["attack_version"] for v in info.values()}
        DATA.parent.mkdir(exist_ok=True)
        DATA.write_text(
            json.dumps({"attack_version": sorted(v for v in versions if v)[-1], "techniques": info},
                       indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {DATA.relative_to(ROOT)}")
    print("ATT&CK check:", "FAILED" if bad else "all IDs and tactics verified")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
