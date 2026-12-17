#!/usr/bin/env python3
"""Compare two sets of bench.sh result files.

    compare.py before.json after.json [--md]
    compare.py before-1.json,before-2.json after-1.json,after-2.json [--md]

A side given as a comma-separated list pools the samples of its files; run
the two binaries in alternating rounds (before, after, after, before, ...) so
that drift of the machine is shared between them.
"""
import json
import statistics
import sys


def load(arg):
    docs = [json.load(open(p)) for p in arg.split(",")]
    pooled = {}
    for d in docs:
        for r in d["results"]:
            pooled.setdefault((r["backend"], r["workload"]), []).extend(r["samples"])
    results = [
        {
            "backend": k[0],
            "workload": k[1],
            "median_ms": statistics.median(v),
            "min_ms": min(v),
        }
        for k, v in pooled.items()
    ]
    return {"label": docs[0]["label"], "results": results}


a, b = (load(p) for p in sys.argv[1:3])
md = "--md" in sys.argv
ia = {(r["backend"], r["workload"]): r for r in a["results"]}
ib = {(r["backend"], r["workload"]): r for r in b["results"]}
keys = sorted(set(ia) | set(ib))
hdr = ["backend", "workload", a["label"] + " median ms", b["label"] + " median ms", "change", a["label"] + " min", b["label"] + " min"]
rows = []
for k in keys:
    x, y = ia.get(k), ib.get(k)
    if not x or not y:
        continue
    d = (y["median_ms"] - x["median_ms"]) / x["median_ms"] * 100 if x["median_ms"] else 0
    rows.append([k[0], k[1], f"{x['median_ms']:.0f}", f"{y['median_ms']:.0f}", f"{d:+.0f}%", f"{x['min_ms']:.0f}", f"{y['min_ms']:.0f}"])
if md:
    print("| " + " | ".join(hdr) + " |")
    print("|" + "|".join(["---", "---", "---:", "---:", "---:", "---:", "---:"]) + "|")
    for r in rows:
        print("| " + " | ".join(r) + " |")
else:
    w = [max(len(str(r[i])) for r in [hdr] + rows) for i in range(len(hdr))]
    for r in [hdr] + rows:
        print("  ".join(str(c).ljust(w[i]) for i, c in enumerate(r)))
