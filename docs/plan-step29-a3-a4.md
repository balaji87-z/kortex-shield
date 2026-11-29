# Step-29 plan: A3 (XML attribute inspection by default?) and A4 (an audit record for every decision), written BEFORE code and runs

The brief is the instructor's choice of "Step 29: A3 (XML attribute switch,
measure benign cost) and A4 (PCI audit-log check)". Engine at the start:
b77adb3 (step 28). No engine code under `engine/` is changed before its
failing test is committed (rules 37, 40); no setting is run before it is
written in docs/baseline-config.md (rule 17); the two new datasets are
described here before they are built (rule 22).

## Part 1. A3: the one bypass and the cost of closing it

Where A3 stands (step 27): 1 of 62 hand-written body cases gets its canary
past the engine, `xml-attr`, a payload in an XML attribute value. CRS
v4.25.2 does not inspect attribute values unless `tx.crs_xml_attr_inspect`
is set. The engine has the switch `KORTEX_XML_ATTR_INSPECT` (default off);
with it on the count is 0. What turning it on costs on benign traffic was
NOT MEASURED.

### T1. What the existing datasets can say

Counted from the manifests before any run (content types and counts only):

| dataset | requests | Content-Type contains `xml` | of those, an element with an attribute |
|---|---|---|---|
| attacks-v0, attacks-ct-v0, encoding-diff-v0, attacks-v1 | 4,236 | 0 | 0 |
| benign-browse-v1, benign-hard-v0 | 954 | 0 | 0 |
| benign-wcp-v0 | 20,000 | 9 | 2 |
| benign-wcp-v1 | 10,000 | 3 | 0 |

So the existing datasets hold 12 XML requests in 35,190 and cannot measure
the switch. They are still run with it on, as the check that it changes
nothing else. Two small datasets are built for the measurement itself.

### T2. Two new datasets (preregistration, rule 22)

Both are sent as `POST /` with one of the three content types for which
rule 200000 of the engine's configuration (mirrored from the connector
image's coraza.conf) turns the XML body processor on (`application/xml`,
`text/xml`, `application/soap+xml`); under any other type the body is not
parsed as XML and the switch cannot act.

**attacks-xmlattr-v0** (label attack: "listed under this family in the
public source", not "verified exploitable", rule 11).
- Source: the 40 payloads of attacks-ct-v0 (10 per family: sqli, xss,
  path-traversal, command-injection; SecLists, as recorded there). No new
  external data.
- Procedure: each payload is written into one fixed XML document twice:
  as the value of an attribute (`attr`) and as the text of an element
  (`text`, the control: inspected with or without the switch). The five
  XML special characters are written as entities. 2 x 40 = 80 requests,
  40 distinct payloads.
- A payload that cannot be written in XML 1.0 (a character XML forbids)
  goes to `excluded.jsonl` with the reason (rule 12). At build time each
  document is parsed with Python's `xml.etree` and the attribute value or
  element text must equal the payload, or the build stops.
- attacks-ct-v0 is IN-SAMPLE for the REQUEST_BODY target choice of step 18;
  that choice does not act on XML bodies (the raw body variable is set by
  the urlencoded processor only), which the run shows by rule ids.

**benign-hard-xml-v0** (label benign; constructed inputs, so on the "hard
benign" side of rule 14 and never merged with natural traffic).
- Source: hand-written for this step, `hand-authored@<git commit>`. No
  external data, no personal data.
- Two strata, fixed here: `ordinary`, 40 documents in the shape of common
  XML formats (SOAP 1.1 and 1.2 calls, a WS-Security header, a SAML
  request, XML-RPC, WebDAV PROPFIND and PROPPATCH, CalDAV and CardDAV
  reports, an Atom entry, an RSS item, a sitemap, two SVG images, an XHTML
  fragment, MathML, KML, GPX, OPML, XLIFF, DocBook, a plist, a Maven POM,
  an Ant build, Spring beans, an Android layout and manifest, XSD, WSDL,
  XSLT, RELAX NG, NuSpec, a .csproj, log4j2 and logback configuration,
  web.xml, TEI, a JUnit report, a CycloneDX SBOM, an invoice) with the
  attributes those formats carry; `code-like`, 16 documents whose
  attribute values are legitimate but look like code (XPath tests in XSLT
  and in an extraction file, SQL statements in a mapper file and a report
  definition, shell commands in a build file and a job list, inline event
  handlers in XHTML and SVG, CSS in `style`, a `javascript:void(0)` link,
  file paths with `../`, regular expressions in a schema and in rewrite
  rules, template expressions of JSP, AngularJS and an e-mail template).
  The documents are in `data/benign-hard-xml-v0/sources/` and are
  committed with this plan, before any run.
- 56 requests. A document is one request. Chosen cases: every result is
  a count, never a rate of traffic (rule 35). It overstates what natural
  XML traffic would show for `code-like` and may understate it for
  formats that are not in the list.
- Each document must parse with Python's `xml.etree` and must have at
  least one attribute other than a namespace declaration, or the build
  stops.

Both: builder `tools/build_xml_attr_v0.py`, deterministic; manifest,
`MANIFEST.sha256`, README and annotations (carrier or stratum and format
per id) committed; frozen when the hash is written, before any blocking
run (rule 10). Reach check before freezing: every request once on the
engine in DetectionOnly at PL1 with the switch on; a request the engine
refuses for a reason other than a rule (400 body-parse rule 200002,
framing, limit) is quarantined with the reason, not dropped.

### T3. Runs (engine b77adb3, the switch set by environment)

| what | off | on |
|---|---|---|
| attacks-xmlattr-v0, benign-hard-xml-v0: PL1, PL2, in-process, worker | run now | run now |
| own five datasets, attacks-v1: PL1, PL2, in-process | step-28 runs (same engine code) | run now |
| benign-wcp-v0, benign-wcp-v1: PL1, PL2, in-process | step-28 runs | run now |
| parsing differential, 158 cases | step-28 run | run now |
| CRS regression suite | not run: its setup sets the variable already (rule 900511), so the switch cannot change it | |

Compared per sample id (rule 32): status, worst-case set, rule-id set.
Reported: for the attack set, blocked of 40 per carrier, off and on; for
the benign set, blocked per stratum, off and on, and the rule ids of every
new block; for the other datasets, the list of samples that differ (the
expectation, written before the run: only XML requests can differ).
Each run prints its effective config (rule 29), which shows
`xml_attr_inspect`.

### T4. The default (criterion fixed here, before the runs)

`KORTEX_XML_ATTR_INSPECT` becomes on by default if all three hold:

1. no benign-labelled request of benign-browse-v1, benign-hard-v0,
   benign-wcp-v0 or benign-wcp-v1 has another status with the switch on,
   at PL1 and at PL2;
2. no attack request of any attack dataset goes from blocked to not
   blocked;
3. on benign-hard-xml-v0, stratum `ordinary`, at PL1, no request is
   blocked with the switch on that passes with it off.

New blocks in the `code-like` stratum and at PL2 are reported and do not
decide. If one condition fails the default stays off and the numbers go
to the instructor. If the default changes: docs/baseline-config.md first,
then a failing test (default on; `KORTEX_XML_ATTR_INSPECT=off` turns it
off), then the change. Test E66's "off" half then sets the variable to
`off` explicitly; its assertions stay.

The datasets that decide are in-sample for this choice (rules 19, 45), and
benign-hard-xml-v0 was written by the person who knows the rules. No
natural XML traffic with attributes is available here (2 requests in
30,000), so the cost on such traffic stays UNVERIFIED whatever the result.

## Part 2. A4: PCI DSS 6.4.2

The requirement, as quoted by a secondary source read on 2026-11-28
(https://www.datadoghq.com/blog/pci-dss-compliance/, table row 6.4.2; the
standard itself was not read): "For public-facing web applications, an
automated technical solution is deployed that continually detects and
prevents web-based attacks, with at least the following: Is installed in
front of public-facing web applications and is configured to detect and
prevent web-based attacks. Actively running and up to date as applicable.
Generating audit logs. Configured to either block web-based attacks or
generate an alert that is immediately investigated."

A4's pass condition in docs/acceptance.md: "Audit logs present for every
decision; block mode and alert mode both work".

### T5. What a record is, and what is checked

Definitions fixed here:

- A decision is what the engine did with one request: `pass`, `block`,
  `framing`, `limit`, `content-encoding`, `timeout`, `overload`,
  `engine-failure`, `fail_open`, and whatever T6 adds. Events that
  annotate a request without deciding it (`would_block`, `would_reject`,
  `worker-killed`, `abandoned-body-processing-finished`, `mode`) are not
  decisions.
- The record of a decision is one line of kortex-events.jsonl. For a
  `block` there is in addition the Coraza audit entry with the rules.
- "Present for every decision" is checked two ways: (a) Go tests, one
  request per kind of answer the engine can give, in-process and worker
  mode: exactly one decision event; (b) on every dataset run of the final
  engine, per request sent: exactly one decision event whose decision and
  status agree with the answer the client got, and for every block an
  audit entry with at least one rule id. Counts of requests with 0, 1 and
  more than 1 decision events are reported for every run.

Read from the code before any test was written, to be confirmed or
refuted by failing tests (rule 40), not yet facts:

1. The engine's own `502` answers ("backend unreachable", "bad upstream
   request") carry no kortex marker and no event of their own.
2. The admin paths answer (200, or 403 to a non-loopback client) without
   a marker and without an event.
3. An event names the request only by `X-Kortex-Sample-Id`, a header of
   the test harness. Without it an event has no client address, no
   method, no path and no id, so it cannot be tied to a request or to the
   Coraza audit entry of the same request.
4. In worker mode the worker is not told the client address, so the
   Coraza audit entry of a block records 127.0.0.1 port 0 as the client.

### T6. Engine changes this may lead to (each test first)

- Every answer the engine writes itself has a marker and one decision
  event: `502 kortex-decision=backend-error`; admin answers get an `admin`
  event (reason: which path, allowed or refused).
- An event carries what identifies the request: `tx_id` (made by the
  engine per request and given to Coraza as the transaction id, so an
  event and an audit entry of one request share it, in both modes),
  `client` (the peer address), `method`, `host` and `path`. The path is
  the target up to the first `?`, capped at 256 bytes. The query, the
  headers and the body are not written to events: they are where
  credentials and personal data travel. Events of the gate (before any
  parser) carry `tx_id` and `client`, and method and path only as far as
  the raw request line gives them.
- The worker is given the client address.
- kortex_eval is not changed (rule 5). The runner already reads the
  marker; an unknown decision keeps today's classification.

Expected effect on dataset runs, written before them: no status and no
rule-id change in any dataset (no dataset run meets a 502 or an admin
path); events lines get longer.

### T7. Block mode and alert mode

Block mode: the dataset runs. Alert mode: the step-28 shadow runs repeated
on the final engine (each dataset once blocking, once DetectionOnly; the
`would_block` event of DetectionOnly must equal the block, per sample).
What "an alert that is immediately investigated" needs beyond a log line
(delivery to a person, a process) is outside the engine and is stated as
not built, not as passing.

### T8. What happens when the record cannot be written (DIAGNOSTIC)

One run with the events file made unwritable: what the engine answers and
whether anything is recorded. Reported with a question; no change planned.

### Not in this plan

Log integrity, retention, time synchronisation and review (PCI DSS
requirement 10); alert delivery; "installed in front" and "actively
running and up to date" as properties of a deployment (the repository
holds a product, not a deployment; what the tests can show is that a
refused request never reaches the backend); the connector and ModSecurity
images with the new datasets; latency of the longer events.

## T9. After the engine changes

Everything measured before, on the final engine, against the step-28 runs
per sample: own five datasets, attacks-v1, wcp v0 and v1 (in-process and
worker), the CRS suite, the parsing differential; the two new datasets;
Go suites (with the fixture) and pytest. Report reports/step-29.md,
baseline docs/baseline-v2.4.md, acceptance rows A3 and A4.

## Addendum, written after the runs (what differed from the plan)

- T2: 3 of the 56 hand-written documents were quarantined by the reach
  check (well-formed XML that the engine's XML reader refuses), so
  benign-hard-xml-v0 is frozen with 53 documents, 37 `ordinary` and 16
  `code-like`.
- T3: the runs with the switch on were made in-process and in worker
  mode, not in-process only.
- T4: condition 3 failed (4 of 37), so the default did not change and
  none of the steps listed for a changed default were taken.
- T5: the per-request check counts apart the requests the client never
  sent, and compares the answer to a refused HEAD request by status (it
  has no body, so no marker); the tool was corrected for the second case
  after its first pass.
- T9: the final runs were started side by side (docs/baseline-config.md,
  step 29), at the instructor's request for a shorter run.
- Not planned and done: a DIAGNOSTIC of the XML decoder settings outside
  the engine, and a reading of which rules inspect attribute values with
  the switch off. Details and every deviation: reports/step-29.md.
