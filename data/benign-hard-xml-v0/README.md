# data/benign-hard-xml-v0: hand-written benign XML documents with attributes

**This dataset is FROZEN.** SHA-256 of `manifest.jsonl` is recorded in
`MANIFEST.sha256`
(9249173990e70d4ec072cd7f8e85cfa2a49200ee812ac6ad4ea0935780d0761b). No sample
may be added, removed or edited; a change creates a new version folder. The
freeze happened BEFORE any blocking-mode run on this data. Plan, written and
committed before the build: docs/plan-step29-a3-a4.md.

## What it is, and what it is not

Label benign. 56 XML documents written by hand for step 29
(`hand-authored-benign-xml@bc8d455b3d7d65c40aeab99a3d6c81845951d83e`, the
commit that holds them under `sources/`), one request each: `POST /` with
`application/xml` (51), `text/xml` (4) or `application/soap+xml` (1), the
content types for which the engine parses a body as XML. No external data,
no personal data.

Two strata, fixed in the plan before the build:

- `ordinary` (40): documents in the shape of common XML formats (SOAP,
  SAML, XML-RPC, WebDAV, CalDAV, CardDAV, Atom, RSS, sitemap, SVG, XHTML,
  MathML, KML, GPX, OPML, XLIFF, DocBook, plist, Maven, Ant, Spring,
  Android, XSD, WSDL, XSLT, RELAX NG, NuSpec, .csproj, log4j2, logback,
  web.xml, TEI, JUnit, CycloneDX, an invoice) with the attributes those
  formats carry.
- `code-like` (16): documents whose attribute values are legitimate but
  look like code (XPath, SQL, shell commands, event handlers, CSS, a
  `javascript:void(0)` link, `../` paths, regular expressions, template
  expressions).

**These are constructed inputs, not recorded traffic.** They sit on the
"hard benign" side of standing rule 14 and are never merged with natural
traffic. Results are counts of chosen cases, never a rate (rule 35): the
`code-like` stratum overstates what natural XML traffic would show, and the
`ordinary` stratum covers only the formats listed. The dataset was used in
step 29 to decide the default of XML attribute inspection and is IN-SAMPLE
for that choice.

## Reach check and freeze

Every candidate once on the engine (b77adb3), in-process, DetectionOnly, PL1,
`KORTEX_XML_ATTR_INSPECT=on` (docs/logs/step29-xml-reach.txt): 53 of 56
judged by the rules as XML. **3 are quarantined** (`quarantine.jsonl`, reason
"body-parse rule 200002"): `ordinary-05-xmlrpc-call`, `ordinary-11-rss-item`
and `ordinary-21-docbook`. Each is well-formed (Python's `xml.etree` parses
it) and each has a non-empty element named `param` or `link`; the engine's
XML reader reports "XML syntax error ... unexpected end element" for them
(reports/step-29.md). They are kept in `candidates.jsonl` and are not in the
frozen manifest: 53 requests, 37 `ordinary` and 16 `code-like`.

## Files

`manifest.jsonl` (53), `MANIFEST.sha256`, `candidates.jsonl` (56),
`quarantine.jsonl` (3), `annotations.jsonl` (stratum, format, content type,
attribute count and size per id), `sources/` (the 56 documents). Built by
`tools/build_xml_attr_v0.py`.
