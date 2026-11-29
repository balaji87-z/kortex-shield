#!/usr/bin/env python3
"""Step-29: build attacks-xmlattr-v0 and benign-hard-xml-v0.

Plan, written and committed before the build: docs/plan-step29-a3-a4.md.

  build  --source-commit SHA   write candidates.jsonl and annotations.jsonl of
                               both datasets (and excluded.jsonl for attacks)
  freeze DATASET REACH_OUTCOMES   after the reach check: manifest.jsonl,
                               quarantine.jsonl, MANIFEST.sha256

attacks-xmlattr-v0: the 40 payloads of attacks-ct-v0, each written into one
fixed XML document twice: as an attribute value (carrier "attr") and as
element text (carrier "text", the control). benign-hard-xml-v0: one request
per hand-written document under data/benign-hard-xml-v0/sources/.

Every request is POST / with a content type for which rule 200000 of
the engine's configuration turns the XML body processor on. Each document is parsed with xml.etree at build
time: an attack document must give the payload back unchanged, a benign one
must have an attribute. The build is deterministic. A frozen dataset is
never rebuilt (rule 10).
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import unquote

ATTACKS = "attacks-xmlattr-v0"
BENIGN = "benign-hard-xml-v0"
XML_TYPES = ("application/xml", "text/xml", "application/soap+xml")
# reach check: outcomes that mean "the rules judged the request"
JUDGED = ("waf_pass", "waf_would_block")
# the engine's body-parse rules: a request that meets one was not read as XML
PARSE_RULES = {"200002", "200003", "200007"}
# characters XML 1.0 allows (https://www.w3.org/TR/xml/#charsets)
_FORBIDDEN = re.compile("[^\u0009\u000a\u000d\u0020-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def xml_escape(value: str, attribute: bool) -> str:
    """Write a string as XML character data or as an attribute value. In an
    attribute, tab, LF and CR are written as character references, because a
    parser turns the raw characters into spaces there; CR is one everywhere,
    because a parser turns a raw CR into LF."""
    out = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    out = out.replace("\r", "&#13;")
    if attribute:
        out = out.replace('"', "&quot;").replace("\t", "&#9;").replace("\n", "&#10;")
    return out


def attack_document(payload: str, carrier: str) -> str:
    head = '<?xml version="1.0" encoding="UTF-8"?>\n'
    if carrier == "attr":
        return head + f'<order id="1001"><item sku="A-1" note="{xml_escape(payload, True)}">widget</item></order>\n'
    if carrier == "text":
        return head + f'<order id="1001"><item sku="A-1">{xml_escape(payload, False)}</item></order>\n'
    raise ValueError(carrier)


def parsed_payload(document: str, carrier: str) -> str:
    item = ET.fromstring(document.encode("utf-8")).find("item")
    return item.get("note") if carrier == "attr" else (item.text or "")


def ct_payloads(manifest: Path) -> list[dict]:
    """The payloads of attacks-ct-v0, read from its query-carrier samples."""
    out = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if not row["id"].startswith("actv0-query-"):
            continue
        assert row["query"].startswith("q="), row["id"]
        out.append({"family": row["family"], "hash": row["id"].rsplit("-", 1)[1], "source": row["source"],
                    "payload": unquote(row["query"][2:])})
    return out


def build_attacks(ct_manifest: Path) -> tuple[list[dict], list[dict], list[dict]]:
    """(candidates, annotations, excluded)."""
    candidates, annotations, excluded = [], [], []
    for p in ct_payloads(ct_manifest):
        bad = _FORBIDDEN.search(p["payload"])
        if bad:
            excluded.append({"family": p["family"], "hash": p["hash"], "source": p["source"],
                             "reason": f"character U+{ord(bad.group()):04X} is not allowed in XML 1.0"})
            continue
        for carrier in ("attr", "text"):
            doc = attack_document(p["payload"], carrier)
            got = parsed_payload(doc, carrier)
            if got != p["payload"]:
                raise SystemExit(f"{p['family']}-{p['hash']} {carrier}: the parsed value differs from the payload")
            sid = f"axa0-{carrier}-{p['family']}-{p['hash']}"
            candidates.append({"id": sid, "label": "attack", "family": p["family"], "source": p["source"],
                               "method": "POST", "path": "/", "query": "", "body": doc,
                               "content_type": "application/xml"})
            annotations.append({"id": sid, "family": p["family"], "carrier": carrier, "payload": p["payload"]})
    return candidates, annotations, excluded


def content_type_for(name: str) -> str:
    fmt = name.split("-", 2)[2]
    if fmt.startswith("soap12"):
        return "application/soap+xml"
    if fmt.startswith(("soap11", "xmlrpc", "wsdl")):
        return "text/xml"
    return "application/xml"


def attribute_count(document: str) -> int:
    """Attributes of all elements; namespace declarations are not attributes
    for the parser and are not counted."""
    return sum(len(e.attrib) for e in ET.fromstring(document.encode("utf-8")).iter())


def build_benign(sources: Path, source_commit: str) -> tuple[list[dict], list[dict]]:
    candidates, annotations = [], []
    for path in sorted(sources.glob("*.xml")):
        name = path.stem                      # <stratum>-<nn>-<format>
        stratum = {"ordinary": "ordinary", "codelike": "code-like"}[name.split("-", 1)[0]]
        doc = path.read_text(encoding="utf-8")
        n = attribute_count(doc)
        if n < 1:
            raise SystemExit(f"{path}: no attribute")
        ctype = content_type_for(name)
        assert ctype in XML_TYPES
        sid = f"hbx0-{name}"
        candidates.append({"id": sid, "label": "benign", "family": "benign",
                           "source": f"hand-authored-benign-xml@{source_commit}", "method": "POST", "path": "/",
                           "query": "", "body": doc, "content_type": ctype})
        annotations.append({"id": sid, "stratum": stratum, "format": name.split("-", 2)[2], "content_type": ctype,
                            "attributes": n, "bytes": len(doc.encode("utf-8"))})
    return candidates, annotations


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")


def refuse_if_frozen(out: Path) -> None:
    if (out / "MANIFEST.sha256").exists():
        raise SystemExit(f"{out}/MANIFEST.sha256 exists: the dataset is frozen (rule 10)")


def build(data: Path, source_commit: str) -> dict:
    a, b = data / ATTACKS, data / BENIGN
    refuse_if_frozen(a)
    refuse_if_frozen(b)
    cand, ann, excl = build_attacks(data / "attacks-ct-v0" / "manifest.jsonl")
    write_jsonl(a / "candidates.jsonl", cand)
    write_jsonl(a / "annotations.jsonl", ann)
    write_jsonl(a / "excluded.jsonl", excl)
    bcand, bann = build_benign(b / "sources", source_commit)
    write_jsonl(b / "candidates.jsonl", bcand)
    write_jsonl(b / "annotations.jsonl", bann)
    return {
        ATTACKS: {"candidates": len(cand), "excluded_payloads": len(excl),
                  "payloads": len({(x["family"], x["payload"]) for x in ann}),
                  "by_carrier": dict(sorted(collections.Counter(x["carrier"] for x in ann).items())),
                  "by_family": dict(sorted(collections.Counter(x["family"] for x in ann).items()))},
        BENIGN: {"candidates": len(bcand),
                 "by_stratum": dict(sorted(collections.Counter(x["stratum"] for x in bann).items())),
                 "by_content_type": dict(sorted(collections.Counter(x["content_type"] for x in bann).items()))},
    }


def freeze(out: Path, reach_outcomes: Path) -> dict:
    """Keep every candidate the rules judged as XML in the reach check; the
    others go to quarantine.jsonl with the reason. Never filters on
    would-block against pass."""
    refuse_if_frozen(out)
    candidates = [json.loads(l) for l in (out / "candidates.jsonl").read_text(encoding="utf-8").splitlines() if l]
    reach = {}
    for line in Path(reach_outcomes).read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            reach[row["id"]] = row
    missing = [c["id"] for c in candidates if c["id"] not in reach]
    if missing:
        raise SystemExit(f"{len(missing)} candidate(s) have no reach-check outcome, e.g. {missing[:3]}")

    def reason(cid: str) -> str | None:
        row = reach[cid]
        if row["outcome"] not in JUDGED:
            return row["outcome"]
        hit = sorted(PARSE_RULES & set(row.get("rule_ids") or []))
        return "body-parse rule " + ",".join(hit) if hit else None

    kept = [c for c in candidates if reason(c["id"]) is None]
    quarantine = [{"id": c["id"], "source": c["source"], "reason": reason(c["id"])}
                  for c in candidates if reason(c["id"]) is not None]
    write_jsonl(out / "manifest.jsonl", kept)
    write_jsonl(out / "quarantine.jsonl", quarantine)
    sha = hashlib.sha256((out / "manifest.jsonl").read_bytes()).hexdigest()
    (out / "MANIFEST.sha256").write_text(f"{sha}  manifest.jsonl\n", encoding="utf-8")
    return {"candidates": len(candidates), "kept": len(kept), "quarantined": len(quarantine),
            "reach_outcomes": dict(sorted(collections.Counter(r["outcome"] for r in reach.values()).items())),
            "sha256": sha}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--source-commit", required=True, help="commit that holds the hand-written documents")
    b.add_argument("--data", default="data")
    f = sub.add_parser("freeze")
    f.add_argument("dataset", choices=[ATTACKS, BENIGN])
    f.add_argument("reach_outcomes")
    f.add_argument("--data", default="data")
    args = ap.parse_args(argv)
    if args.cmd == "build":
        print(json.dumps(build(Path(args.data), args.source_commit), indent=1))
    else:
        print(json.dumps(freeze(Path(args.data) / args.dataset, Path(args.reach_outcomes)), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
