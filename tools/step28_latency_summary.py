#!/usr/bin/env python3
"""Step-28 (A6): request times through the engine against the no-WAF control.

Reads the runner outputs of tools/run_step28_latency.sh:
  <base>/<target>-w<workers>-r<round>-<dataset>/{responses.jsonl,run.json}
with target one of control, inprocess, worker, inprocess-pl2.

Prints, per dataset and load level:
  - per target the p50, p90, p99 and maximum of the request time (ms), per
    round and pooled over the rounds, with the load averages of each run;
  - the added latency as the difference of the pooled percentiles (target
    minus control);
  - the added latency per request: the same sample id in the same round,
    time through the target minus time through the control; p50, p90, p99
    of those differences, apart for the requests the target forwarded, the
    requests a rule blocked, and the requests the engine refused without a
    rule decision (for example 503 overload).
Percentiles are nearest-rank. Nothing is dropped: requests without a time
(client errors) are counted and listed.
"""
import collections
import json
import math
import os
import re
import sys

NAME = re.compile(r"^(control|inprocess-pl2|inprocess|worker)-w(\d+)-r(\d+)-(.+)$")
TARGETS = ("control", "inprocess", "worker", "inprocess-pl2")


def percentile(values, p):
    """Nearest-rank percentile of a non-empty list."""
    s = sorted(values)
    k = max(1, math.ceil(p / 100.0 * len(s)))
    return s[k - 1]


def stats(values):
    if not values:
        return "n=0"
    return (f"n={len(values)} p50 {percentile(values, 50):.1f} p90 {percentile(values, 90):.1f} "
            f"p99 {percentile(values, 99):.1f} max {max(values):.1f}")


def read_jsonl(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def load(base):
    runs = {}
    for name in sorted(os.listdir(base)):
        m = NAME.match(name)
        if not m or not os.path.exists(os.path.join(base, name, "responses.jsonl")):
            continue
        target, workers, rnd, dataset = m.group(1), int(m.group(2)), int(m.group(3)), m.group(4)
        rows = read_jsonl(os.path.join(base, name, "responses.jsonl"))
        meta = json.load(open(os.path.join(base, name, "run.json"), encoding="utf-8"))
        runs[(dataset, workers, target, rnd)] = (rows, meta)
    return runs


def load_avg(meta):
    for key_a, key_b in (("load_avg_start", "load_avg_end"), ("loadavg_start", "loadavg_end")):
        if key_a in meta:
            return f"load {meta[key_a]} -> {meta[key_b]}"
    return "load not recorded"


def report(base):
    runs = load(base)
    out = []
    for dataset, workers in sorted({(k[0], k[1]) for k in runs}):
        out.append(f"== {dataset}, {workers} request(s) at a time")
        pooled = {}
        for target in TARGETS:
            rounds = sorted(k[3] for k in runs if k[:3] == (dataset, workers, target))
            if not rounds:
                continue
            everything = []
            for rnd in rounds:
                rows, meta = runs[(dataset, workers, target, rnd)]
                times = [r["elapsed_ms"] for r in rows if r.get("elapsed_ms") is not None and r.get("status") is not None]
                errors = [r["id"] for r in rows if r.get("status") is None]
                statuses = dict(sorted(collections.Counter(r.get("status") for r in rows).items(), key=lambda kv: str(kv[0])))
                out.append(f"   {target:13s} round {rnd}: {stats(times)}; statuses {statuses}; errors {len(errors)}"
                           + (f" ({', '.join(errors[:5])})" if errors else "") + f"; {load_avg(meta)}")
                everything += times
            pooled[target] = everything
            answers = collections.Counter()
            for rnd in rounds:
                for r in runs[(dataset, workers, target, rnd)][0]:
                    answers[f"{r.get('status')} {r.get('engine_decision') or 'forwarded'}"] += 1
            out.append(f"   {target:13s} pooled ({len(rounds)} rounds): {stats(everything)}; answers "
                       + ", ".join(f"{k}: {v}" for k, v in sorted(answers.items())))
        if "control" not in pooled:
            continue
        out.append("   added latency, difference of the pooled percentiles (target minus control), ms:")
        for target in TARGETS[1:]:
            if target in pooled and pooled[target]:
                d = [percentile(pooled[target], p) - percentile(pooled["control"], p) for p in (50, 90, 99)]
                out.append(f"      {target:13s} p50 {d[0]:+.1f}  p90 {d[1]:+.1f}  p99 {d[2]:+.1f}")
        out.append("   added latency per request (same sample id, same round: target minus control), ms:")
        for target in TARGETS[1:]:
            fwd, blk, ref, other = [], [], [], 0
            refusals = collections.Counter()
            for rnd in sorted(k[3] for k in runs if k[:3] == (dataset, workers, target)):
                if (dataset, workers, "control", rnd) not in runs:
                    continue
                ctl = {r["id"]: r for r in runs[(dataset, workers, "control", rnd)][0]}
                for r in runs[(dataset, workers, target, rnd)][0]:
                    c = ctl.get(r["id"])
                    if not c or r.get("elapsed_ms") is None or c.get("elapsed_ms") is None:
                        other += 1
                        continue
                    diff = r["elapsed_ms"] - c["elapsed_ms"]
                    if r.get("engine_decision") == "block":
                        blk.append(diff)
                    elif r.get("engine_decision"):
                        ref.append(diff)
                        refusals[f"{r.get('status')} {r['engine_decision']}"] += 1
                    else:
                        fwd.append(diff)
            if fwd or blk or ref:
                out.append(f"      {target:13s} forwarded by the engine: {stats(fwd)}")
                out.append(f"      {target:13s} blocked by a rule: {stats(blk)}")
                out.append(f"      {target:13s} refused by the engine without a rule decision: {stats(ref)}"
                           + ("; " + ", ".join(f"{k}: {v}" for k, v in sorted(refusals.items())) if refusals else ""))
                out.append(f"      {target:13s} pairs without two times: {other}")
    return out


def main(argv):
    print("\n".join(report(argv[1])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
