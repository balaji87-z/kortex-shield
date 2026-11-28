#!/usr/bin/env python3
"""Step-28 (A7): per-request table of a kill run.

  select OUT_PART1 OUT_PART2
      writes the 40 requests of the run: 20 body-bearing attacks of
      attacks-ct-v0 that the step-27 engine blocks and 20 body-bearing
      requests of benign-hard-v0 that it passes (worker mode, PL1; the first
      20 of each in manifest order), interleaved attack, benign, ...; the
      first 10 go to OUT_PART1, the other 30 to OUT_PART2.
  table MANIFEST1 RESPONSES1 MANIFEST2 RESPONSES2 EVENTS
      one line per request in the order sent: label, status, kortex
      decision, the decisions of its events; then counts.

Chosen requests: counts, never rates (rule 35).
"""
import collections
import json
import sys

REF = "docs/logs/runs/s27-own"


def read_jsonl(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def pick(dataset, outcome, n):
    wanted = {r["id"] for r in read_jsonl(f"{REF}/{dataset}-worker-pl1/outcomes.jsonl") if r["outcome"] == outcome}
    rows = [r for r in read_jsonl(f"data/{dataset}/manifest.jsonl") if r.get("body") and r["id"] in wanted]
    return rows[:n]


def select(out1, out2):
    attacks, benign = pick("attacks-ct-v0", "waf_block", 20), pick("benign-hard-v0", "waf_pass", 20)
    mixed = [r for pair in zip(attacks, benign) for r in pair]
    for path, rows in ((out1, mixed[:10]), (out2, mixed[10:])):
        with open(path, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
    print(f"selected {len(attacks)} attacks and {len(benign)} benign requests, all with a body; "
          f"{len(mixed[:10])} before the kill, {len(mixed[10:])} after")


def table(m1, r1, m2, r2, events_path):
    events = collections.defaultdict(list)
    for ev in read_jsonl(events_path):
        events[ev.get("sample_id")].append(ev["decision"])
    lines, counts = [], collections.Counter()
    n = 0
    for part, (mpath, rpath) in enumerate(((m1, r1), (m2, r2)), start=1):
        responses = {r["id"]: r for r in read_jsonl(rpath)}
        for row in read_jsonl(mpath):
            n += 1
            resp = responses.get(row["id"], {})
            decision = resp.get("engine_decision") or ("forwarded" if resp.get("status") == 200 else "none")
            evs = ",".join(events.get(row["id"], [])) or "none"
            when = "before the kill" if part == 1 else "after the kill"
            lines.append(f"   {n:2d} {when:15s} {row['label']:6s} {row['id']:40s} status {resp.get('status')} "
                         f"decision {decision:14s} events {evs}")
            counts[(when, row["label"], f"{resp.get('status')} {decision}")] += 1
    lines.append("   counts:")
    for (when, label, what), c in sorted(counts.items()):
        lines.append(f"      {when}, {label}: {what}: {c}")
    return lines


def main(argv):
    if len(argv) == 4 and argv[1] == "select":
        select(argv[2], argv[3])
        return 0
    if len(argv) == 7 and argv[1] == "table":
        print("\n".join(table(*argv[2:])))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
