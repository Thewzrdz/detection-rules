#!/usr/bin/env python3
"""Evaluate every Sigma rule against its synthetic test logs.

Engine: pySigma with the pySigma-backend-sqlite backend. Each rule is converted
to a SQL query by pySigma. The test events are loaded into an in-memory SQLite
table named "logs" and the query is run on it. There is no Sigma matching code
in this repository.

Layout expected:
    rules/<area>/<name>.yml
    tests/<name>/positive.json   list of events, every event must match
    tests/<name>/negative.json   list of events, no event may match

Notes on semantics:
  * Columns are TEXT with COLLATE NOCASE, so "=" is case-insensitive like Sigma
    string matching. LIKE is case-insensitive for ASCII in SQLite.
  * The logsource of a rule is not evaluated. The test events are assumed to come
    from the logsource the rule names.
  * Fields that are absent from an event are NULL.

Usage: python scripts/run_tests.py [rule_name ...]
Exit code 0 only if every rule passes.
"""
import json
import sqlite3
import sys
from pathlib import Path

from sigma.backends.sqlite import sqlite as sqlite_backend
from sigma.collection import SigmaCollection

ROOT = Path(__file__).resolve().parent.parent


def load_events(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or not data:
        raise ValueError(f"{path}: must be a non-empty JSON list of events")
    for ev in data:
        if not isinstance(ev, dict):
            raise ValueError(f"{path}: every event must be a JSON object")
        for key, val in ev.items():
            if isinstance(val, (dict, list)):
                raise ValueError(f"{path}: field {key} is nested; events must be flat")
    return data


def quote_ident(name):
    """Quote an SQLite identifier. Event keys come from test files, so a double quote is doubled."""
    return '"' + str(name).replace('"', '""') + '"'


def evaluate(rule_path, pos, neg):
    """Return (queries, matched_indexes) for the combined event list."""
    collection = SigmaCollection.from_yaml(rule_path.read_text(encoding="utf-8"))
    queries = sqlite_backend.sqliteBackend().convert(collection)
    if len(queries) != 1:
        raise ValueError(f"expected 1 query, got {len(queries)}")
    events = pos + neg
    columns = sorted({k for ev in events for k in ev})
    con = sqlite3.connect(":memory:")
    # Identifiers are quoted with quote_ident and every value is a bound parameter.
    cols = ", ".join(f"{quote_ident(c)} TEXT COLLATE NOCASE" for c in columns)
    con.execute(f"CREATE TABLE logs (_idx INTEGER, {cols})")
    names = ", ".join(quote_ident(c) for c in columns)
    marks = ", ".join("?" for _ in columns)
    insert = f"INSERT INTO logs (_idx, {names}) VALUES (?, {marks})"  # nosec B608
    for i, ev in enumerate(events):
        vals = [None if ev.get(c) is None else str(ev[c]) for c in columns]
        con.execute(insert, [i] + vals)
    rows = con.execute(queries[0]).fetchall()
    matched = {r[0] for r in rows}
    con.close()
    return queries[0], matched


def main(argv):
    wanted = set(argv)
    rule_files = sorted((ROOT / "rules").rglob("*.yml"))
    names = {p.stem for p in rule_files}
    failures = 0
    passed = 0
    for tdir in sorted((ROOT / "tests").iterdir()):
        if tdir.is_dir() and tdir.name not in names:
            print(f"FAIL  {tdir.name}: test folder without a rule")
            failures += 1
    for rule_path in rule_files:
        name = rule_path.stem
        if wanted and name not in wanted:
            continue
        try:
            pos = load_events(ROOT / "tests" / name / "positive.json")
            neg = load_events(ROOT / "tests" / name / "negative.json")
            query, matched = evaluate(rule_path, pos, neg)
        except Exception as exc:  # report and continue with the next rule
            print(f"FAIL  {name}: {exc}")
            failures += 1
            continue
        missed = [i for i in range(len(pos)) if i not in matched]
        false_hits = [i - len(pos) for i in matched if i >= len(pos)]
        if missed or false_hits:
            failures += 1
            print(f"FAIL  {name}: positive events not matched={missed}, negative events matched={false_hits}")
            print(f"      query: {query}")
        else:
            passed += 1
            print(f"PASS  {name}: positive matched {len(pos)}/{len(pos)}, negative matched 0/{len(neg)}")
    print(f"\n{passed} passed, {failures} failed, {passed + failures} checked")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
