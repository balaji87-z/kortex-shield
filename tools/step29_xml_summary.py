#!/usr/bin/env python3
"""Step-29: what XML attribute inspection changes, per sample.

Usage: step29_xml_summary.py xml <durable-dir> [<a> <b>]
           the two XML datasets, switch value <a> against <b> (default off on):
           blocked per carrier or stratum, the samples that differ and the
           rule ids only one side has; in-process against worker; per run
           the rule ids in 20% or more of its audit entries (rule 18)
       step29_xml_summary.py pairs <name-a> <name-b> <dir-a>/<run> <dir-b>/<run> ...
           any runs of the same dataset, pair by pair: status, worst-case
           set and rule-id set per sample id (rule 32)

Reads outcomes.jsonl of each run and the annotations of the two datasets.
Prints ids, statuses, outcomes and rule ids only. The XML datasets are
chosen cases: counts, never a rate (rule 35).
"""
import collections
import gzip
import json
import os
import sys

XML_DATASETS = ("attacks-xmlattr-v0", "benign-hard-xml-v0")
PASS_OUTCOMES = ("waf_pass",)
# rule ids that say nothing about which rule matched: CRS bookkeeping and the
# blocking evaluation rules
NOISE = ("900", "901", "949", "980")


def read(path):
    if not os.path.exists(path):
        path += ".gz"
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def detection_rules(ids):
    return sorted({i for i in ids or [] if not i.startswith(NOISE) and len(i) == 6})


def by_id(rows):
    return {r["id"]: r for r in rows}


def diff(a, b):
    """(ids, status diffs, worst-case-set diffs, rule-id-set diffs) of two outcomes lists."""
    da, db = by_id(a), by_id(b)
    ids = sorted(set(da) | set(db))
    flagged = lambda d, i: (d[i]["outcome"] not in PASS_OUTCOMES) if i in d else True
    status = [i for i in ids if da.get(i, {}).get("status") != db.get(i, {}).get("status")]
    worst = [i for i in ids if flagged(da, i) != flagged(db, i)]
    rules = [i for i in ids if sorted(da.get(i, {}).get("rule_ids") or []) != sorted(db.get(i, {}).get("rule_ids") or [])]
    return ids, status, worst, rules


def diff_lines(a, b, name_a, name_b, limit=80):
    da, db = by_id(a), by_id(b)
    ids, status, worst, rules = diff(a, b)
    out = [f"    {name_a} against {name_b}: {len(ids)} sample ids; status differs in {len(status)}; "
           f"worst-case set differs in {len(worst)}; rule-id set differs in {len(rules)}"]
    changed = sorted(set(status) | set(worst) | set(rules))
    for i in changed[:limit]:
        ra, rb = da.get(i, {}), db.get(i, {})
        sa, sb = set(ra.get("rule_ids") or []), set(rb.get("rule_ids") or [])
        out.append(f"      {i}: status {ra.get('status')} / {rb.get('status')}; outcome {ra.get('outcome')} / "
                   f"{rb.get('outcome')}; rule ids only {name_a} {detection_rules(sa - sb)}, only {name_b} "
                   f"{detection_rules(sb - sa)}")
    if len(changed) > limit:
        out.append(f"      ... and {len(changed) - limit} more ids (all in the run files)")
    return out


def blocked_by_group(outcomes, group_of):
    """{group: (blocked, not passed, requests)}; a sample without a row counts as not passed."""
    rows = by_id(outcomes)
    tot, blk, flg = collections.Counter(), collections.Counter(), collections.Counter()
    for sid, g in group_of.items():
        tot[g] += 1
        o = rows.get(sid, {}).get("outcome", "error")
        blk[g] += o == "waf_block"
        flg[g] += o not in PASS_OUTCOMES
    return {g: (blk[g], flg[g], tot[g]) for g in sorted(tot)}


def rule18(index):
    """Rule 18: rule ids in 20% or more of a run's audit entries, without the
    bookkeeping and blocking-evaluation rules (NOISE), which every entry of a
    blocking run has."""
    hits = collections.Counter(r for e in index for r in detection_rules(e.get("rule_ids") or []))
    common = [(r, c) for r, c in sorted(hits.items(), key=lambda kv: (-kv[1], kv[0])) if c >= 0.2 * len(index)]
    return (f"    rule 18: {len(index)} audit entries; rule ids in >=20% of them: "
            + (", ".join(f"{r}={c}" for r, c in common) or "none"))


def xml_report(base, a="off", b="on"):
    out = []
    for ds in XML_DATASETS:
        ann = read(f"data/{ds}/annotations.jsonl")
        frozen = {json.loads(l)["id"] for l in open(f"data/{ds}/manifest.jsonl") if l.strip()}
        key = "carrier" if ds.startswith("attacks") else "stratum"
        group_of = {x["id"]: x[key] for x in ann if x["id"] in frozen}
        family_of = {x["id"]: f"{x[key]} {x['family']}" for x in ann if x["id"] in frozen} if key == "carrier" else None
        out.append(f"\n== {ds}: {len(frozen)} requests, by {key}: "
                   + ", ".join(f"{g} {n}" for g, n in sorted(collections.Counter(group_of.values()).items())))
        for pl in (1, 2):
            runs = {}
            for mode in ("inprocess", "worker"):
                for sw in (a, b):
                    name = f"{ds}-{mode}-pl{pl}-xmlattr-{sw}"
                    if not os.path.isdir(f"{base}/{name}"):
                        out.append(f"{name}: NOT MEASURED (no run files)")
                        continue
                    runs[(mode, sw)] = read(f"{base}/{name}/outcomes.jsonl")
                    oc = collections.Counter(r["outcome"] for r in runs[(mode, sw)])
                    groups = blocked_by_group(runs[(mode, sw)], group_of)
                    out.append(f"{name}: outcomes " + ", ".join(f"{k} {v}" for k, v in sorted(oc.items()))
                               + "; blocked (waf_block) of requests: "
                               + ", ".join(f"{g} {x[0]}/{x[2]}" for g, x in groups.items())
                               + "; not passed: " + ", ".join(f"{g} {x[1]}/{x[2]}" for g, x in groups.items()))
                    out.append(rule18(read(f"{base}/{name}/audit.index.jsonl")))
                    if family_of:
                        fam = blocked_by_group(runs[(mode, sw)], family_of)
                        out.append("    per carrier and family, blocked of requests: "
                                   + ", ".join(f"{g} {x[0]}/{x[2]}" for g, x in fam.items()))
            for mode in ("inprocess", "worker"):
                if (mode, a) in runs and (mode, b) in runs:
                    out.append(f"  PL{pl} {mode}: switch {a} against {b}")
                    out.extend(diff_lines(runs[(mode, a)], runs[(mode, b)], a, b))
            for sw in (a, b):
                if ("inprocess", sw) in runs and ("worker", sw) in runs:
                    out.append(f"  PL{pl} switch {sw}: in-process against worker")
                    out.extend(diff_lines(runs[("inprocess", sw)], runs[("worker", sw)], "in-process", "worker"))
    return out


def pairs_report(name_a, name_b, paths):
    out, total, s, w, r = [], 0, 0, 0, 0
    for pa, pb in zip(paths[0::2], paths[1::2]):
        a, b = read(f"{pa}/outcomes.jsonl"), read(f"{pb}/outcomes.jsonl")
        ids, status, worst, rules = diff(a, b)
        total, s, w, r = total + len(ids), s + len(status), w + len(worst), r + len(rules)
        out.append(f"{os.path.basename(pb.rstrip('/'))}")
        out.extend(diff_lines(a, b, name_a, name_b))
    out.append(f"== all pairs: {total} sample ids; status differs in {s}; worst-case set differs in {w}; "
               f"rule-id set differs in {r}")
    return out


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) >= 2 and argv[0] == "xml":
        print("\n".join(xml_report(argv[1], *argv[2:4])))
        return 0
    if len(argv) >= 5 and argv[0] == "pairs" and len(argv[3:]) % 2 == 0:
        print("\n".join(pairs_report(argv[1], argv[2], argv[3:])))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
