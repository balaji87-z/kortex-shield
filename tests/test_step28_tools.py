"""Tests for the step-28 tools (hand-written inputs)."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write_run(d, responses, verdicts):
    d.mkdir()
    (d / "responses.jsonl").write_text("".join(json.dumps(r) + "\n" for r in responses))
    (d / "verdicts.jsonl").write_text("".join(json.dumps(v) + "\n" for v in verdicts))
    return str(d)


def test_verdicts_are_read_from_block_and_would_block_events(tmp_path):
    c = load("step28_shadow_compare")
    ev = tmp_path / "events.jsonl"
    ev.write_text(
        '{"sample_id":"","decision":"mode","status":0,"reason":"rule_engine=On previous=none"}\n'
        '{"sample_id":"a","decision":"block","status":403,"reason":"rules=949110,941100,941100"}\n'
        '{"sample_id":"b","decision":"pass","status":0,"reason":"forwarding"}\n'
        '{"sample_id":"c","decision":"would_block","status":400,"reason":"rules="}\n')
    assert c.verdicts_of(str(ev)) == [
        {"id": "a", "decision": "block", "status": 403, "rules": ["941100", "949110"]},
        {"id": "c", "decision": "would_block", "status": 400, "rules": []},
    ]


def test_compare_holds_when_shadow_verdicts_equal_the_blocks(tmp_path):
    c = load("step28_shadow_compare")
    b = write_run(tmp_path / "b",
                  [{"id": "a", "status": 403, "engine_decision": "block"}, {"id": "p", "status": 200, "engine_decision": None}],
                  [{"id": "a", "decision": "block", "status": 403, "rules": ["941100", "949110"]}])
    s = write_run(tmp_path / "s",
                  [{"id": "a", "status": 200, "engine_decision": None}, {"id": "p", "status": 200, "engine_decision": None}],
                  [{"id": "a", "decision": "would_block", "status": 403, "rules": ["949110", "941100"]}])
    lines, ok = c.compare(b, s)
    assert ok and lines[-1] == "A5 on this manifest: holds"


def test_compare_lists_every_kind_of_difference(tmp_path):
    c = load("step28_shadow_compare")
    b = write_run(tmp_path / "b",
                  [{"id": "a", "status": 403, "engine_decision": "block"}, {"id": "m", "status": 403, "engine_decision": "block"},
                   {"id": "p", "status": 200, "engine_decision": None}, {"id": "q", "status": 413, "engine_decision": "limit"}],
                  [{"id": "a", "decision": "block", "status": 403, "rules": ["1"]},
                   {"id": "m", "decision": "block", "status": 403, "rules": ["1"]}])
    s = write_run(tmp_path / "s",
                  [{"id": "a", "status": 200, "engine_decision": None}, {"id": "m", "status": 200, "engine_decision": None},
                   {"id": "p", "status": 200, "engine_decision": None}, {"id": "q", "status": 200, "engine_decision": None}],
                  [{"id": "a", "decision": "would_block", "status": 400, "rules": ["2"]},
                   {"id": "p", "decision": "would_block", "status": 403, "rules": ["1"]}])
    lines, ok = c.compare(b, s)
    text = "\n".join(lines)
    assert not ok
    assert "blocked but no would_block event: 1: m" in text
    assert "would_block event but not blocked: 1: p" in text
    assert "a: blocked with 403, would_block says 400" in text
    assert "a: only in the block event ['1'], only in the would_block event ['2']" in text
    assert "q: blocking run 413 limit, shadow run 200 None" in text
    assert lines[-1] == "A5 on this manifest: DOES NOT HOLD"


def test_failmode_table_counts_by_phase_label_and_answer(tmp_path):
    t = load("step28_failmode_table")
    m1, m2 = tmp_path / "m1.jsonl", tmp_path / "m2.jsonl"
    r1, r2 = tmp_path / "r1.jsonl", tmp_path / "r2.jsonl"
    ev = tmp_path / "events.jsonl"
    m1.write_text(json.dumps({"id": "a1", "label": "attack"}) + "\n")
    m2.write_text(json.dumps({"id": "b1", "label": "benign"}) + "\n" + json.dumps({"id": "a2", "label": "attack"}) + "\n")
    r1.write_text(json.dumps({"id": "a1", "status": 403, "engine_decision": "block"}) + "\n")
    r2.write_text(json.dumps({"id": "b1", "status": 503, "engine_decision": "engine-failure"}) + "\n"
                  + json.dumps({"id": "a2", "status": 200, "engine_decision": None}) + "\n")
    ev.write_text('{"sample_id":"a1","decision":"block"}\n{"sample_id":"b1","decision":"engine-failure"}\n'
                  '{"sample_id":"a2","decision":"fail_open"}\n')
    out = "\n".join(t.table(str(m1), str(r1), str(m2), str(r2), str(ev)))
    assert "before the kill attack a1" in out and "decision block" in out
    assert "status 503 decision engine-failure events engine-failure" in out
    assert "status 200 decision forwarded      events fail_open" in out
    assert "after the kill, attack: 200 forwarded: 1" in out


def test_latency_percentiles_are_nearest_rank():
    s = load("step28_latency_summary")
    v = list(range(1, 101))
    assert s.percentile(v, 50) == 50 and s.percentile(v, 99) == 99 and s.percentile(v, 100) == 100
    assert s.percentile([5.0], 99) == 5.0
    assert s.percentile([3, 1, 2], 50) == 2


def test_latency_report_pairs_requests_by_id_and_round(tmp_path):
    s = load("step28_latency_summary")

    def run(name, rows):
        d = tmp_path / name
        d.mkdir()
        (d / "responses.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
        (d / "run.json").write_text(json.dumps({"load_avg_start": [1, 1, 1], "load_avg_end": [2, 1, 1]}))

    run("control-w1-r1-ds", [{"id": "a", "status": 200, "elapsed_ms": 1.0, "engine_decision": None},
                             {"id": "b", "status": 200, "elapsed_ms": 2.0, "engine_decision": None}])
    run("inprocess-w1-r1-ds", [{"id": "a", "status": 200, "elapsed_ms": 1.5, "engine_decision": None},
                               {"id": "b", "status": 403, "elapsed_ms": 1.0, "engine_decision": "block"}])
    run("worker-w1-r1-ds", [{"id": "a", "status": 503, "elapsed_ms": 1.25, "engine_decision": "overload"},
                            {"id": "b", "status": 403, "elapsed_ms": 1.0, "engine_decision": "block"}])
    text = "\n".join(s.report(str(tmp_path)))
    assert "== ds, 1 request(s) at a time" in text
    assert "inprocess     forwarded by the engine: n=1 p50 0.5" in text
    assert "inprocess     blocked by a rule: n=1 p50 -1.0" in text
    assert "inprocess     refused by the engine without a rule decision: n=0" in text
    assert "inprocess     p50 +0.0  p90 -0.5  p99 -0.5" in text
    assert "answers 200 forwarded: 1, 403 block: 1" in text
    assert "worker        forwarded by the engine: n=0" in text
    assert "worker        refused by the engine without a rule decision: n=1 p50 0.2" in text
    assert "503 overload: 1" in text
