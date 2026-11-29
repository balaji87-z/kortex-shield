# data/attacks-xmlattr-v0: attack payloads in an XML attribute value and in element text

**This dataset is FROZEN.** SHA-256 of `manifest.jsonl` is recorded in
`MANIFEST.sha256`
(3dcc81093a403e2a4f43d256d576d667672948a928fe6c8c8180716c252ded3c). No sample
may be added, removed or edited; a change creates a new version folder. The
freeze happened BEFORE any blocking-mode run on this data. Plan, written and
committed before the build: docs/plan-step29-a3-a4.md.

## Label meaning (standing rule 11)

"attack" means **"listed under this family in this source"**, NOT "verified
exploitable". The dataset measures whether a WAF flags the string in that
place of an XML document, nothing else.

## What it is

The 40 payloads of attacks-ct-v0 (10 per family: sqli, xss, path-traversal,
command-injection; SecLists, `source` field as in attacks-ct-v0), each
written into one fixed document twice:

- carrier `attr`: `<order id="1001"><item sku="A-1" note="PAYLOAD">widget</item></order>`
- carrier `text` (the control): `<order id="1001"><item sku="A-1">PAYLOAD</item></order>`

80 requests, 40 distinct payloads, `POST /`, `Content-Type: application/xml`.
The XML special characters of a payload are written as entities, so an XML
parser gives the payload back unchanged; the builder checks that with
Python's `xml.etree` for every document. No payload had a character XML 1.0
forbids (`excluded.jsonl` is empty).

No new external data. attacks-ct-v0 was IN-SAMPLE for the REQUEST_BODY target
choice of step 18; this dataset was used in step 29 to decide the default of
XML attribute inspection and is IN-SAMPLE for that choice.

## Reach check and freeze

Every candidate once on the engine (b77adb3), in-process, DetectionOnly, PL1,
`KORTEX_XML_ATTR_INSPECT=on` (docs/logs/step29-xml-reach.txt): 80 of 80
judged by the rules (72 would-block, 8 pass), 0 with a body-parse rule,
0 quarantined.

## Files

`manifest.jsonl`, `MANIFEST.sha256`, `candidates.jsonl` (pre-freeze, the same
80), `annotations.jsonl` (family, carrier and payload per id),
`excluded.jsonl` and `quarantine.jsonl` (both empty). Built by
`tools/build_xml_attr_v0.py`.
