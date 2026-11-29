#!/usr/bin/env python3
"""Step-29 A4: is there an audit record for every decision of a run?

Usage: step29_audit_coverage.py --responses responses.jsonl[.gz]
           --events kortex-events.jsonl --audit-log audit.log [--name RUN]

Per request the runner sent and got an answer for (responses.jsonl):
  - exactly one decision record in the events file (decision one of pass,
    block, framing, limit, content-encoding, timeout, overload,
    engine-failure, fail_open, admin), found by sample id
  - the record agrees with the answer: the decision named in the answer's
    kortex marker and its status, or pass / fail_open for an answer without
    a marker (forwarded), or pass plus a backend-error event for the
    engine's own 502; a refusal of a HEAD request has no body and so no
    marker: there the record's status must be the answer's status
  - the record names the request: tx_id (24 hex digits), client, method
  - for a block: a Coraza audit entry for the same sample id whose
    transaction id is the record's tx_id and which names at least one rule
Requests the client never sent (a client error, no status) have no answer
and are counted apart. Decision records without a sample id (the run
script's own requests) are counted, not checked.

Prints one line of counts, then the sample ids of every problem (ids only;
nothing of a request is printed). Exit status 1 when a check fails.
"""
import argparse
import collections
import gzip
import json
import os
import re
import sys

DECISIONS = ("pass", "block", "framing", "limit", "content-encoding", "timeout", "overload",
             "engine-failure", "fail_open", "admin")
FORWARDED = ("pass", "fail_open")
TX_ID = re.compile(r"^[0-9a-f]{24}$")
RULE_ID = re.compile(r'\[id "(\d+)"\]')


def read_jsonl(path):
    if not os.path.exists(path) and os.path.exists(path + ".gz"):
        path += ".gz"
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", encoding="utf-8", errors="replace") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def read_events(path):
    """(events, lines that are not valid JSON)."""
    events, bad = [], 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                bad += 1
    return events, bad


def read_audit(path):
    """{sample id: [(transaction id, number of rule ids)]} from a Coraza JSON audit log."""
    out = collections.defaultdict(list)
    if not path or not os.path.exists(path):
        return out
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.startswith('{"transaction"'):
                continue
            doc = json.loads(line)
            tx = doc.get("transaction") or {}
            headers = (tx.get("request") or {}).get("headers") or {}
            sid = None
            for k, v in headers.items():
                if k.lower() == "x-kortex-sample-id":
                    sid = v[0] if isinstance(v, list) and v else v
            rules = set()
            for m in doc.get("messages") or []:
                rules.update(RULE_ID.findall(m.get("error_message") or ""))
            out[sid].append((tx.get("id"), len(rules)))
    return out


def expected(row):
    """(decisions the record may have, status the record must have or None)."""
    marker, status = row.get("engine_decision"), row.get("status")
    if marker is None:
        return FORWARDED, None            # an answer of the backend
    if marker == "backend-error":
        return FORWARDED, None
    return (marker,), status


def coverage(responses, events, audit):
    by_id = collections.defaultdict(list)
    unnamed = 0
    for ev in events:
        if ev.get("decision") in DECISIONS:
            if ev.get("sample_id"):
                by_id[ev["sample_id"]].append(ev)
            else:
                unnamed += 1
    notes = collections.defaultdict(list)
    backend_error = {ev.get("sample_id") for ev in events if ev.get("decision") == "backend-error"}
    c = collections.Counter()
    for row in responses:
        sid = row["id"]
        if row.get("status") is None:
            c["never_sent"] += 1
            continue
        c["answered"] += 1
        recs = by_id.get(sid, [])
        if len(recs) == 0:
            c["none"] += 1
            notes["no decision record"].append(sid)
            continue
        if len(recs) > 1:
            c["many"] += 1
            notes["more than one decision record"].append(sid)
            continue
        c["one"] += 1
        rec = recs[0]
        want, want_status = expected(row)
        ok = rec.get("decision") in want and (want_status is None or rec.get("status") == want_status)
        if row.get("engine_decision") == "backend-error" and sid not in backend_error:
            ok = False
        if (not ok and row.get("engine_decision") is None and rec.get("method") == "HEAD"
                and rec.get("decision") not in FORWARDED and rec.get("status") == row.get("status")):
            # the answer to HEAD has no body, so the client cannot see the marker
            ok = True
            c["head_by_status"] += 1
        if not ok:
            c["disagree"] += 1
            notes["record disagrees with the answer"].append(sid)
        if not (TX_ID.match(rec.get("tx_id") or "") and rec.get("client") and rec.get("method")):
            c["unnamed_request"] += 1
            notes["record without tx_id, client or method"].append(sid)
        if rec.get("decision") == "block":
            c["blocks"] += 1
            entries = audit.get(sid, [])
            if any(tx == rec.get("tx_id") and n >= 1 for tx, n in entries):
                c["blocks_with_entry"] += 1
            else:
                notes["block without an audit entry of the same id that names a rule"].append(sid)
    c["unnamed_records"] = unnamed
    return c, notes


def report(name, c, notes, bad_lines):
    line = (f"{name}: requests answered {c['answered']}; with exactly 1 decision record {c['one']}; with none "
            f"{c['none']}; with more than one {c['many']}; record disagrees with the answer {c['disagree']}; "
            f"answers to HEAD without a marker, record agrees by status {c['head_by_status']}; "
            f"record without tx_id, client or method {c['unnamed_request']}; blocks {c['blocks']}, with an audit "
            f"entry of the same id naming a rule {c['blocks_with_entry']}; never sent by the client "
            f"{c['never_sent']}; decision records without a sample id {c['unnamed_records']}; event lines that "
            f"are not valid JSON {bad_lines}")
    out = [line]
    for what, ids in sorted(notes.items()):
        out.append(f"    {what}: {len(ids)}: " + ", ".join(ids[:20]) + (" ..." if len(ids) > 20 else ""))
    failed = bool(notes) or bad_lines > 0 or c["one"] != c["answered"]
    return out, failed


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--responses", required=True)
    ap.add_argument("--events", required=True)
    ap.add_argument("--audit-log", default="")
    ap.add_argument("--name", default="")
    args = ap.parse_args(argv)
    events, bad = read_events(args.events)
    c, notes = coverage(read_jsonl(args.responses), events, read_audit(args.audit_log))
    out, failed = report(args.name or os.path.basename(os.path.dirname(os.path.abspath(args.responses))), c, notes, bad)
    print("\n".join(out))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
