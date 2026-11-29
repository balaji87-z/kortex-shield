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
