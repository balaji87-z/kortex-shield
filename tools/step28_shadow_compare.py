#!/usr/bin/env python3
"""Step-28 (A5): shadow verdicts against blocking decisions, per sample id.

Two runs of the same manifest on the same engine: one in blocking mode (On),
one in shadow mode (DetectionOnly). For each run the engine's events file
gives the verdicts: `block` events in blocking mode, `would_block` events in
shadow mode, each with a status and the matched rule ids.

  verdicts EVENTS OUT    write {id, decision, status, rules} lines (ids only)
  compare BLOCK_DIR SHADOW_DIR
                         BLOCK_DIR and SHADOW_DIR hold responses.jsonl and
                         verdicts.jsonl; prints per-sample differences

A5 holds on a manifest when: the set of samples with a would_block event
equals the set blocked in blocking mode, with the same status and the same
rule-id set; every other sample is answered alike in both runs; and no
sample of the shadow run is answered by a block.
"""
import json
import sys


def read_jsonl(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def verdicts_of(events_path):
    out = []
    for ev in read_jsonl(events_path):
        if ev.get("decision") in ("block", "would_block"):
            reason = ev.get("reason") or ""
            rules = sorted(set(reason[len("rules="):].split(","))) if reason.startswith("rules=") else []
            out.append({"id": ev.get("sample_id"), "decision": ev["decision"], "status": ev.get("status"),
                        "rules": [r for r in rules if r]})
    return out


def load(run_dir):
    responses = {r["id"]: r for r in read_jsonl(f"{run_dir}/responses.jsonl")}
    verdicts = {}
    for v in read_jsonl(f"{run_dir}/verdicts.jsonl"):
        verdicts.setdefault(v["id"], []).append(v)
    return responses, verdicts


def compare(block_dir, shadow_dir):
    b_resp, b_ver = load(block_dir)
    s_resp, s_ver = load(shadow_dir)
    ids = sorted(set(b_resp) | set(s_resp))
    blocked = {i for i in ids if any(v["decision"] == "block" for v in b_ver.get(i, []))}
    would = {i for i in ids if any(v["decision"] == "would_block" for v in s_ver.get(i, []))}
    lines = [f"samples: {len(ids)} (blocking run {len(b_resp)}, shadow run {len(s_resp)})",
             f"blocked in blocking mode: {len(blocked)}; would_block events in shadow mode: {len(would)} samples"]
    only_b, only_s = sorted(blocked - would), sorted(would - blocked)
    lines.append(f"blocked but no would_block event: {len(only_b)}" + (": " + ", ".join(only_b) if only_b else ""))
    lines.append(f"would_block event but not blocked: {len(only_s)}" + (": " + ", ".join(only_s) if only_s else ""))
    multi = sorted(i for i in would if len(s_ver[i]) != 1)
    lines.append(f"samples with more than one would_block event: {len(multi)}" + (": " + ", ".join(multi) if multi else ""))
    status_diff, rule_diff = [], []
    for i in sorted(blocked & would):
        b = next(v for v in b_ver[i] if v["decision"] == "block")
        s = next(v for v in s_ver[i] if v["decision"] == "would_block")
        if b["status"] != s["status"]:
            status_diff.append(f"{i}: blocked with {b['status']}, would_block says {s['status']}")
        if set(b["rules"]) != set(s["rules"]):
            only_block = sorted(set(b["rules"]) - set(s["rules"]))
            only_shadow = sorted(set(s["rules"]) - set(b["rules"]))
            rule_diff.append(f"{i}: only in the block event {only_block}, only in the would_block event {only_shadow}")
    lines.append(f"status of the verdict differs: {len(status_diff)}")
    lines += ["  " + x for x in status_diff]
    lines.append(f"rule-id set of the verdict differs: {len(rule_diff)}")
    lines += ["  " + x for x in rule_diff[:20]]
    if len(rule_diff) > 20:
        lines.append(f"  ... {len(rule_diff) - 20} more")
    enforced = sorted(i for i in ids if (s_resp.get(i) or {}).get("engine_decision") == "block")
    lines.append(f"shadow run: samples answered by a block: {len(enforced)}" + (": " + ", ".join(enforced) if enforced else ""))
    not_forwarded = sorted(i for i in would if (s_resp.get(i) or {}).get("status") != 200)
    lines.append(f"shadow run: would_block samples not answered 200 by the backend: {len(not_forwarded)}"
                 + (": " + ", ".join(not_forwarded) if not_forwarded else ""))
    other = []
    for i in ids:
        if i in blocked or i in would:
            continue
        bs, ss = (b_resp.get(i) or {}).get("status"), (s_resp.get(i) or {}).get("status")
        bd, sd = (b_resp.get(i) or {}).get("engine_decision"), (s_resp.get(i) or {}).get("engine_decision")
        if (bs, bd) != (ss, sd):
            other.append(f"{i}: blocking run {bs} {bd}, shadow run {ss} {sd}")
    lines.append(f"other samples answered differently in the two runs: {len(other)}")
    lines += ["  " + x for x in other]
    ok = not (only_b or only_s or multi or status_diff or rule_diff or enforced or not_forwarded or other)
    lines.append("A5 on this manifest: " + ("holds" if ok else "DOES NOT HOLD"))
    return lines, ok


def main(argv):
    if len(argv) == 4 and argv[1] == "verdicts":
        rows = verdicts_of(argv[2])
        with open(argv[3], "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
        print(f"{argv[3]}: {len(rows)} verdict events")
        return 0
    if len(argv) == 4 and argv[1] == "compare":
        lines, ok = compare(argv[2], argv[3])
        print("\n".join(lines))
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
