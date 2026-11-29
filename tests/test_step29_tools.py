"""Step-29 tools: the XML attribute datasets."""
import importlib.util
import json
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------- build_xml_attr_v0 ----------

@pytest.mark.parametrize("payload", [
    "' or '1'='1", '"><script>alert(1)</script>', "a & b < c > d", "tab\there", "line\nbreak", "cr\rhere",
    "../../etc/passwd", "; cat /etc/passwd #", "caf\u00e9 \u4e2d\u6587", "",
])
def test_attack_documents_give_the_payload_back_in_both_carriers(payload):
    b = load("build_xml_attr_v0")
    for carrier in ("attr", "text"):
        doc = b.attack_document(payload, carrier)
        assert b.parsed_payload(doc, carrier) == payload


def test_attr_carrier_has_the_payload_only_in_the_attribute():
    b = load("build_xml_attr_v0")
    import xml.etree.ElementTree as ET
    item = ET.fromstring(b.attack_document("<script>x</script>", "attr").encode()).find("item")
    assert item.get("note") == "<script>x</script>" and item.text == "widget"
    item = ET.fromstring(b.attack_document("<script>x</script>", "text").encode()).find("item")
    assert item.get("note") is None and item.text == "<script>x</script>"


def test_build_attacks_two_requests_per_payload_and_excludes_what_xml_forbids(tmp_path):
    b = load("build_xml_attr_v0")
    rows = [
        {"id": "actv0-query-sqli-aaaaaaaa", "family": "sqli", "source": "S:1", "query": "q=%27%20or%201%3D1"},
        {"id": "actv0-json-sqli-aaaaaaaa", "family": "sqli", "source": "S:1", "query": ""},
        {"id": "actv0-query-xss-bbbbbbbb", "family": "xss", "source": "S:2", "query": "q=a%00b"},
    ]
    m = tmp_path / "manifest.jsonl"
    m.write_text("".join(json.dumps(r) + "\n" for r in rows))
    cand, ann, excl = b.build_attacks(m)
    assert [c["id"] for c in cand] == ["axa0-attr-sqli-aaaaaaaa", "axa0-text-sqli-aaaaaaaa"]
    assert all(c["method"] == "POST" and c["path"] == "/" and c["content_type"] == "application/xml" for c in cand)
    assert ann[0] == {"id": "axa0-attr-sqli-aaaaaaaa", "family": "sqli", "carrier": "attr", "payload": "' or 1=1"}
    assert excl == [{"family": "xss", "hash": "bbbbbbbb", "source": "S:2",
                     "reason": "character U+0000 is not allowed in XML 1.0"}]


def test_build_benign_reads_stratum_format_and_content_type(tmp_path):
    b = load("build_xml_attr_v0")
    src = tmp_path / "sources"
    src.mkdir()
    (src / "ordinary-01-soap12-call.xml").write_text('<a b="1"><c d="2" e="3"/></a>')
    (src / "ordinary-02-xmlrpc-call.xml").write_text('<a b="1"/>')
    (src / "codelike-01-xslt-test.xml").write_text('<a xmlns:x="urn:x" x:b="1"/>')
    cand, ann = b.build_benign(src, "abc123")
    assert [c["id"] for c in cand] == ["hbx0-codelike-01-xslt-test", "hbx0-ordinary-01-soap12-call",
                                       "hbx0-ordinary-02-xmlrpc-call"]
    assert [c["content_type"] for c in cand] == ["application/xml", "application/soap+xml", "text/xml"]
    assert all(c["label"] == "benign" and c["family"] == "benign"
               and c["source"] == "hand-authored-benign-xml@abc123" for c in cand)
    assert [(a["stratum"], a["format"], a["attributes"]) for a in ann] == [
        ("code-like", "xslt-test", 1), ("ordinary", "soap12-call", 3), ("ordinary", "xmlrpc-call", 1)]
    (src / "ordinary-03-bare.xml").write_text("<a/>")
    with pytest.raises(SystemExit):
        b.build_benign(src, "abc123")


def test_freeze_quarantines_what_the_rules_did_not_judge_as_xml_and_refuses_a_second_freeze(tmp_path):
    b = load("build_xml_attr_v0")
    out = tmp_path / "ds"
    out.mkdir()
    cands = [{"id": i, "source": "s", "body": "<a/>"} for i in ("k1", "k2", "q1", "q2")]
    (out / "candidates.jsonl").write_text("".join(json.dumps(c) + "\n" for c in cands))
    reach = [{"id": "k1", "outcome": "waf_pass", "rule_ids": []},
             {"id": "k2", "outcome": "waf_would_block", "rule_ids": ["941100", "949110"]},
             {"id": "q1", "outcome": "waf_fail_closed_400", "rule_ids": []},
             {"id": "q2", "outcome": "waf_would_block", "rule_ids": ["200002", "949110"]}]
    r = tmp_path / "reach.jsonl"
    r.write_text("".join(json.dumps(x) + "\n" for x in reach))
    res = b.freeze(out, r)
    assert (res["candidates"], res["kept"], res["quarantined"]) == (4, 2, 2)
    assert [json.loads(l)["id"] for l in (out / "manifest.jsonl").read_text().splitlines()] == ["k1", "k2"]
    assert [json.loads(l) for l in (out / "quarantine.jsonl").read_text().splitlines()] == [
        {"id": "q1", "source": "s", "reason": "waf_fail_closed_400"},
        {"id": "q2", "source": "s", "reason": "body-parse rule 200002"}]
    assert (out / "MANIFEST.sha256").read_text().split()[0] == res["sha256"]
    with pytest.raises(SystemExit):
        b.freeze(out, r)
    r.write_text(json.dumps(reach[0]) + "\n")
    out2 = tmp_path / "ds2"
    out2.mkdir()
    (out2 / "candidates.jsonl").write_text((out / "candidates.jsonl").read_text())
    with pytest.raises(SystemExit):
        b.freeze(out2, r)          # a candidate without a reach outcome stops the freeze


def test_the_committed_benign_sources_parse_and_have_the_planned_counts():
    b = load("build_xml_attr_v0")
    cand, ann = b.build_benign(ROOT / "data" / "benign-hard-xml-v0" / "sources", "x")
    import collections
    assert collections.Counter(a["stratum"] for a in ann) == {"ordinary": 40, "code-like": 16}
    assert {c["content_type"] for c in cand} <= set(b.XML_TYPES)


# ---------- step29_xml_summary ----------

def _o(i, status, outcome, rules):
    return {"id": i, "status": status, "outcome": outcome, "rule_ids": rules}


def test_xml_summary_diff_and_detection_rules():
    s = load("step29_xml_summary")
    off = [_o("a", 200, "waf_pass", []), _o("b", 403, "waf_block", ["901181", "941100", "949110"]),
           _o("c", 200, "waf_pass", [])]
    on = [_o("a", 403, "waf_block", ["900510", "941100", "949110", "980170"]),
          _o("b", 403, "waf_block", ["941100", "941160", "949110"])]
    ids, status, worst, rules = s.diff(off, on)
    assert (ids, status, worst, rules) == (["a", "b", "c"], ["a", "c"], ["a", "c"], ["a", "b"])
    assert s.detection_rules(["900510", "901181", "941100", "949110", "980170", "200002"]) == ["200002", "941100"]
    lines = s.diff_lines(off, on, "off", "on")
    assert lines[0] == ("    off against on: 3 sample ids; status differs in 2; worst-case set differs in 2; "
                        "rule-id set differs in 2")
    assert "      a: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['941100']" in lines
    assert "      b: status 403 / 403; outcome waf_block / waf_block; rule ids only off [], only on ['941160']" in lines
    assert any(l.startswith("      c: status 200 / None") for l in lines)      # a missing row is listed, not dropped


def test_xml_summary_blocked_by_group_counts_a_missing_row_as_not_passed():
    s = load("step29_xml_summary")
    groups = {"a": "attr", "b": "attr", "c": "text", "d": "text"}
    rows = [_o("a", 403, "waf_block", []), _o("b", 200, "waf_pass", []), _o("c", 400, "waf_deny_status", [])]
    assert s.blocked_by_group(rows, groups) == {"attr": (1, 1, 2), "text": (0, 2, 2)}


def test_xml_summary_pairs_report_totals(tmp_path):
    s = load("step29_xml_summary")
    for name, rows in (("a/run1", [_o("x", 200, "waf_pass", [])]), ("b/run1", [_o("x", 403, "waf_block", ["941100"])]),
                       ("a/run2", [_o("y", 200, "waf_pass", [])]), ("b/run2", [_o("y", 200, "waf_pass", [])])):
        d = tmp_path / name
        d.mkdir(parents=True)
        (d / "outcomes.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    out = s.pairs_report("off", "on", [str(tmp_path / "a/run1"), str(tmp_path / "b/run1"),
                                       str(tmp_path / "a/run2"), str(tmp_path / "b/run2")])
    assert out[-1] == "== all pairs: 2 sample ids; status differs in 1; worst-case set differs in 1; rule-id set differs in 1"


# ---------- step29_audit_coverage ----------

def _resp(i, status, marker=None):
    return {"id": i, "status": status, "engine_decision": marker, "error": None if status is not None else "x"}


def _ev(i, decision, status, tx="0123456789abcdef01234567", client="127.0.0.1:5", method="GET"):
    return {"sample_id": i, "decision": decision, "status": status, "tx_id": tx, "client": client, "method": method}


def test_coverage_clean_run():
    a = load("step29_audit_coverage")
    responses = [_resp("p", 200), _resp("b", 403, "block"), _resp("f", 400, "framing"), _resp("never", None),
                 _resp("be", 502, "backend-error"), _resp("fo", 200)]
    events = [_ev("p", "pass", 0), _ev("p", "would_reject", 0), _ev("b", "block", 403), _ev("f", "framing", 400),
              _ev("be", "pass", 0), _ev("be", "backend-error", 502), _ev("fo", "fail_open", 0),
              _ev("", "pass", 0), _ev("", "admin", 200), _ev("", "mode", 0)]
    audit = {"b": [("0123456789abcdef01234567", 2)]}
    c, notes = a.coverage(responses, events, audit)
    assert notes == {}
    assert (c["answered"], c["one"], c["none"], c["many"], c["disagree"]) == (5, 5, 0, 0, 0)
    assert (c["blocks"], c["blocks_with_entry"], c["never_sent"], c["unnamed_records"]) == (1, 1, 1, 2)
    out, failed = a.report("run", c, notes, 0)
    assert not failed and out[0].startswith("run: requests answered 5; with exactly 1 decision record 5; with none 0;")


def test_coverage_names_every_kind_of_gap():
    a = load("step29_audit_coverage")
    responses = [_resp("none", 200), _resp("two", 200), _resp("wrong", 403, "block"), _resp("status", 503, "timeout"),
                 _resp("anon", 200), _resp("noaudit", 403, "block"), _resp("otherid", 403, "block"),
                 _resp("be", 502, "backend-error")]
    events = [_ev("two", "pass", 0), _ev("two", "pass", 0), _ev("wrong", "pass", 0), _ev("status", "timeout", 500),
              _ev("anon", "pass", 0, tx=""), _ev("noaudit", "block", 403), _ev("otherid", "block", 403),
              _ev("be", "pass", 0)]
    audit = {"otherid": [("ffffffffffffffffffffffff", 3)], "noaudit": [("0123456789abcdef01234567", 0)]}
    c, notes = a.coverage(responses, events, audit)
    assert notes["no decision record"] == ["none"]
    assert notes["more than one decision record"] == ["two"]
    assert notes["record disagrees with the answer"] == ["wrong", "status", "be"]
    assert notes["record without tx_id, client or method"] == ["anon"]
    assert notes["block without an audit entry of the same id that names a rule"] == ["noaudit", "otherid"]
    out, failed = a.report("run", c, notes, 1)
    assert failed and out[0].endswith("event lines that are not valid JSON 1")


def test_coverage_reads_events_and_audit_files(tmp_path):
    a = load("step29_audit_coverage")
    ev = tmp_path / "events.jsonl"
    ev.write_text(json.dumps(_ev("x", "block", 403)) + "\n" + '{"sample_id":"\\x80"}' + "\n\n")
    events, bad = a.read_events(str(ev))
    assert len(events) == 1 and bad == 1
    au = tmp_path / "audit.log"
    entry = {"transaction": {"id": "0123456789abcdef01234567",
                             "request": {"headers": {"x-kortex-sample-id": ["x"]}}},
             "messages": [{"error_message": '[file "f"] [id "941100"] [msg "m"]'},
                          {"error_message": '[id "949110"]'}]}
    au.write_text("noise line\n" + json.dumps(entry) + "\n")
    assert dict(a.read_audit(str(au))) == {"x": [("0123456789abcdef01234567", 2)]}
    resp = tmp_path / "responses.jsonl"
    resp.write_text(json.dumps(_resp("x", 403, "block")) + "\n")
    assert a.main(["--responses", str(resp), "--events", str(ev), "--audit-log", str(au), "--name", "t"]) == 1
    ev.write_text(json.dumps(_ev("x", "block", 403)) + "\n")
    assert a.main(["--responses", str(resp), "--events", str(ev), "--audit-log", str(au), "--name", "t"]) == 0


def test_xml_summary_rule18_lists_rule_ids_in_a_fifth_of_the_audit_entries():
    s = load("step29_xml_summary")
    index = [{"rule_ids": ["941130", "949110"]}, {"rule_ids": ["941130", "942100", "949110"]},
             {"rule_ids": ["942100"]}, {"rule_ids": ["932130"]}, {"rule_ids": ["941130"]},
             {"rule_ids": ["930100"]}]
    line = s.rule18(index)
    assert "6 audit entries" in line
    assert "941130=3" in line and "942100=2" in line
    assert "949110" not in line        # the blocking evaluation rule says nothing
    assert "932130" not in line        # 1 of 6 is under 20%
    assert s.rule18([]).endswith("0 audit entries; rule ids in >=20% of them: none")


def test_coverage_head_answer_has_no_body_so_it_is_compared_by_status():
    a = load("step29_audit_coverage")
    # a refused HEAD request: 403 without a body, so the client sees no marker
    responses = [_resp("head-block", 403), _resp("head-wrong", 403), _resp("get-block", 403), _resp("head-pass", 200)]
    events = [_ev("head-block", "block", 403, method="HEAD"), _ev("head-wrong", "block", 400, method="HEAD"),
              _ev("get-block", "block", 403, method="GET"), _ev("head-pass", "pass", 0, method="HEAD")]
    audit = {k: [("0123456789abcdef01234567", 1)] for k in ("head-block", "head-wrong", "get-block")}
    c, notes = a.coverage(responses, events, audit)
    # a GET answer has a body: 403 without the marker and a block record do not agree
    assert notes["record disagrees with the answer"] == ["head-wrong", "get-block"]
    assert c["head_by_status"] == 1
    out, _ = a.report("run", c, notes, 0)
    assert "answers to HEAD without a marker, record agrees by status 1" in out[0]
