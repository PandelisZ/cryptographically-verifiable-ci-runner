#!/usr/bin/env python3
"""Aggregate OTLP/JSON spans exported by otelcol-contrib's file exporter.

    analyze.py traces.ndjson [--service PREFIX] [--top N] [--format md|json]

Spans are grouped by name plus the attributes that say which operation it
was (`op`, `kind`, `subcommand`, `adapter`, `project`). For each group:

  count   how many spans
  total   sum of durations (thread-seconds: parallel spans add up)
  self    sum over spans of (duration minus the union of its children's
          intervals, clipped to the span): wall time spent in the span
          itself, not in anything below it
  max     longest single span

`vci.step` events (the VCI_TIMING lines, carried as span events) are listed
as `step:<label>` rows with numbers in the label replaced by `#`; their
total is the sum of the reported seconds, self is not defined.
"""
import argparse
import json
import re
import sys
from collections import defaultdict

KEYS = ("op", "kind", "subcommand", "adapter", "project")


def attr_map(attrs):
    out = {}
    for a in attrs or []:
        v = a.get("value", {})
        for k in ("stringValue", "intValue", "doubleValue", "boolValue"):
            if k in v:
                out[a["key"]] = v[k]
                break
    return out


def load(path, service):
    spans = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                doc = json.loads(line)
            except json.JSONDecodeError:
                continue
            for rs in doc.get("resourceSpans", []):
                res = attr_map(rs.get("resource", {}).get("attributes"))
                svc = str(res.get("service.name", ""))
                if service and not svc.startswith(service):
                    continue
                for ss in rs.get("scopeSpans", []):
                    for sp in ss.get("spans", []):
                        sp["_svc"] = svc
                        spans.append(sp)
    return spans


def union_len(intervals, lo, hi):
    iv = sorted((max(a, lo), min(b, hi)) for a, b in intervals if b > lo and a < hi)
    total, cur_a, cur_b = 0, None, None
    for a, b in iv:
        if cur_b is None or a > cur_b:
            if cur_b is not None:
                total += cur_b - cur_a
            cur_a, cur_b = a, b
        else:
            cur_b = max(cur_b, b)
    if cur_b is not None:
        total += cur_b - cur_a
    return total


def norm_step(label):
    label = re.sub(r"[0-9a-f]{12,64}", "<id>", label)
    label = re.sub(r"\d+(\.\d+)?", "#", label)
    return re.sub(r"\s+", " ", label)[:90]


def analyze(spans):
    by_id = {}
    children = defaultdict(list)
    for sp in spans:
        sp["_a"] = int(sp["startTimeUnixNano"])
        sp["_b"] = int(sp["endTimeUnixNano"])
        sp["_attrs"] = attr_map(sp.get("attributes"))
        by_id[(sp["traceId"], sp["spanId"])] = sp
    for sp in spans:
        pid = sp.get("parentSpanId")
        if pid:
            children[(sp["traceId"], pid)].append(sp)
    groups = defaultdict(lambda: {"count": 0, "total": 0, "self": 0, "max": 0, "bytes": 0})
    steps = defaultdict(lambda: {"count": 0, "total": 0.0, "max": 0.0})
    roots = defaultdict(int)
    for sp in spans:
        dur = sp["_b"] - sp["_a"]
        kids = children.get((sp["traceId"], sp["spanId"]), [])
        self_ns = dur - union_len([(k["_a"], k["_b"]) for k in kids], sp["_a"], sp["_b"])
        attrs = sp["_attrs"]
        key = sp["name"]
        extra = [f"{k}={attrs[k]}" for k in KEYS if k in attrs]
        if extra:
            key += " [" + ",".join(extra) + "]"
        g = groups[key]
        g["count"] += 1
        g["total"] += dur
        g["self"] += max(self_ns, 0)
        g["max"] = max(g["max"], dur)
        if isinstance(attrs.get("bytes"), (int, str)):
            try:
                g["bytes"] += int(attrs["bytes"])
            except ValueError:
                pass
        if not sp.get("parentSpanId"):
            roots[sp["name"]] += dur
        for ev in sp.get("events", []):
            ea = attr_map(ev.get("attributes"))
            if "step" in ea and "secs" in ea:
                s = steps["step:" + norm_step(str(ea["step"]))]
                s["count"] += 1
                s["total"] += float(ea["secs"])
                s["max"] = max(s["max"], float(ea["secs"]))
    return groups, steps, roots


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--service", default="")
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--format", default="md", choices=["md", "json"])
    ap.add_argument("--sort", default="self", choices=["self", "total"])
    a = ap.parse_args()
    spans = load(a.file, a.service)
    if not spans:
        print("no spans", file=sys.stderr)
        return 1
    groups, steps, roots = analyze(spans)
    wall = max((v for v in roots.values()), default=0)
    rows = []
    for k, g in groups.items():
        rows.append(
            {
                "span": k,
                "count": g["count"],
                "total_ms": g["total"] / 1e6,
                "self_ms": g["self"] / 1e6,
                "avg_ms": g["total"] / g["count"] / 1e6,
                "max_ms": g["max"] / 1e6,
                "bytes": g["bytes"],
            }
        )
    rows.sort(key=lambda r: -r[a.sort + "_ms"])
    srows = [
        {"span": k, "count": s["count"], "total_ms": s["total"] * 1e3, "max_ms": s["max"] * 1e3}
        for k, s in steps.items()
    ]
    srows.sort(key=lambda r: -r["total_ms"])
    if a.format == "json":
        json.dump({"spans": rows, "steps": srows, "roots_ms": {k: v / 1e6 for k, v in roots.items()}}, sys.stdout, indent=1)
        return 0
    print(f"spans: {len(spans)}; root spans (ms): " + ", ".join(f"{k}={v/1e6:.1f}" for k, v in sorted(roots.items())))
    print()
    print(f"| span | count | self ms | total ms | avg ms | max ms |")
    print("|---|---:|---:|---:|---:|---:|")
    for r in rows[: a.top]:
        print(f"| `{r['span']}` | {r['count']} | {r['self_ms']:.2f} | {r['total_ms']:.2f} | {r['avg_ms']:.3f} | {r['max_ms']:.2f} |")
    if srows:
        print()
        print("| VCI_TIMING step (event) | count | total ms | max ms |")
        print("|---|---:|---:|---:|")
        for r in srows[: a.top]:
            print(f"| `{r['span']}` | {r['count']} | {r['total_ms']:.1f} | {r['max_ms']:.1f} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
