#!/usr/bin/env python3
"""Write one stored attestation record (a format-3 frame) to stdout, for
`vci verify`. usage: record.py REPO BACKEND   (git-meta and sqlite)."""
import json
import sqlite3
import sys

repo, backend = sys.argv[1], sys.argv[2]
if backend == "git-meta":
    db = sqlite3.connect(f"file:{repo}/.git/git-meta.sqlite?mode=ro", uri=True)
    row = db.execute(
        "select value from metadata where key like 'vci:attestation:%' order by key limit 1"
    ).fetchone()
    sys.stdout.write(json.loads(row[0]))
elif backend == "sqlite":
    db = sqlite3.connect(f"file:{repo}/.git/vci-bench.sqlite?mode=ro", uri=True)
    row = db.execute("select value, encoding from attestations order by key limit 1").fetchone()
    if row[1] != 0:
        sys.exit("encoded record")
    sys.stdout.buffer.write(row[0])
else:
    sys.exit(f"no record extraction for {backend}")
