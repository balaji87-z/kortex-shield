# Baseline v2.4 (step-29, 2026-11-28)

Host and tools are those of baseline v2.3 (macOS 27.0 arm64, Apple M6 12
cores, go1.27.4, Python 3.15.2, pytest 9.2.0; Docker client 29.10.1,
server 29.5.2 linux/arm64 under colima, used by the CRS-suite rerun and
the Node backend only). The engine changed in this step: what an event
records, and two new decisions (E74 to E77). Engine binary of the final
runs: sha256 86dbb4fc...b9e07af, built from 18b0d59; coraza v3.8.1 with
the step-23 patch, CRS 4.25.2. The A3 measurement used the engine code
of step 28 (binary d6c92ec8...522bed76). kortex_eval is unchanged. Raw
outputs and deviations: reports/step-29.md.

## What changed in the engine

| change | tests | setting |
|---|---|---|
| Every line of the events file is written by a JSON encoder and names its request: `tx_id` (made by the engine, given to Coraza as the transaction id in both modes), `client`, `method`, `host`, `path` (no query; at most 256 bytes) | E75, E76, E77 | none |
| The engine's own 502 is answered `502 kortex-decision=backend-error` and has a `backend-error` record | E74 | none |
| Every request to `/__kortex/config` or `/__kortex/stats` has an `admin` record; the refusal to a client that is not on loopback is `403 kortex-decision=admin` | E74 | none |
| In worker mode the worker is given the client address, so a block's Coraza audit entry names the real client (before: 127.0.0.1 port 0) | E75 | none |

The default configuration of baseline v2.3 is unchanged. No answer to a
dataset request changed. The events file of a run has more lines (the
`admin` records of the run script's own reads) and longer lines.

## A3: XML attribute inspection, cost measured, default unchanged

Status: failing on the default configuration, 1 bypass in 62 body cases,
as in step 27; 0 in 62 with `KORTEX_XML_ATTR_INSPECT=on`.

Two datasets were preregistered and frozen for the measurement
(docs/plan-step29-a3-a4.md): attacks-xmlattr-v0 (80 requests, 40 distinct
payloads of attacks-ct-v0, each in an attribute value and in element
text) and benign-hard-xml-v0 (56 hand-written documents, 53 frozen, 3
quarantined). Both are chosen cases: counts, never a rate (rule 35).
"Attack" means "listed under this family in the public source", not
"verified exploitable".

Blocked (`waf_block`; no other outcome than block and pass occurred, so
best case and worst case are the same), in-process and worker identical:

| dataset, group | PL1 off | PL1 on | PL2 off | PL2 on |
|---|---|---|---|---|
| attacks-xmlattr-v0, attribute value (40 requests, 40 payloads) | 3 | 36 | 3 | 39 |
| attacks-xmlattr-v0, element text (40 requests, the same payloads) | 36 | 36 | 39 | 39 |
| benign-hard-xml-v0, `ordinary` (37 documents) | 1 | 5 | 5 | 10 |
| benign-hard-xml-v0, `code-like` (16 documents) | 1 | 14 | 1 | 14 |

Every block on the benign set is a potential false positive. The four
`ordinary` documents newly blocked at PL1 with the switch on: a sitemap
(941130), an SVG chart (942100), an XHTML fragment (941130), a log4j2
configuration (932370).

With the switch on, against the step-28 runs (off), per sample: own five
datasets 10,080 sample ids, attacks-v1 10,680, wcp v0 and v1 120,000: 0
status, worst-case-set and rule-id-set differences. Parsing differential:
1 of 158 answers changes (`xml-attr`, forwarded to 403).

The criterion written before the runs had three conditions; the third
(no `ordinary` document newly blocked at PL1) fails with 4 of 37, so the
default stays off. The deciding datasets are in-sample for this choice.
The cost on natural XML traffic is UNVERIFIED: the natural datasets hold
2 XML requests with an attribute in 30,000.

Found on the way, not changed:

- With the switch off, CRS 4.25.2's PHP rules still read attribute values
  (933100, 933130, 933135, 933160 matched inside `REQUEST_XML://@*`): the
  3 attribute attacks blocked with the switch off and both benign
  documents blocked with it off. HYPOTHESIS for the cause: rule 901181
  removes the target by tag `attack-php`, the rules carry
  `attack-injection-php`.
- Three well-formed documents (XML-RPC with `<param>`, RSS and DocBook
  with `<link>`) are refused with 400 by body-parse rule 200002, switch
  on or off. PROVEN outside the engine: Go's XML decoder with the two
  settings Coraza's XML body processor uses (`Strict=false`,
  `AutoClose=xml.HTMLAutoClose`) reports "unexpected end element" for
  them and reads them when the elements are renamed; the engine's audit
  log has the same error text. Not run through the engine with renamed
  elements.

## A4: an audit record for every decision

Status: passing as written, with three limits for the instructor to
judge (below). The requirement text was taken from a secondary source;
the standard itself was not read.

- Tests (failing first, then passing): E74, one request per kind of
  answer the engine can give (21 cases, in-process and worker): exactly
  one decision record with the decision and status of the answer, and a
  kortex marker on every non-2xx answer the engine writes; E75, a record
  names its request and shares its id and client with the Coraza audit
  entry (6 cases); E76, every line is valid JSON whatever bytes the
  request carries (10 cases); E77, no query, header or body data in a
  record (6 cases, guard).
- Dataset runs of the final engine, per request sent: 88 runs, 161,860 requests answered: 161,860 have exactly one decision record that agrees with the answer, 0 have none, 0 have more than one; every record has `tx_id`, client and method; 56,208 blocks, each with a Coraza audit entry of the same id that names a rule; 0 lines that are not valid JSON. 124 more requests were never sent by the client (its library refuses the URL or a header) and have no record. Two of the answers (one HEAD request blocked at PL2, in-process and worker) carry no marker because an answer to HEAD has no body; there the record agrees by status.
- Block mode: the dataset runs. Alert mode: 20 of 20 pairs of runs
  (blocking against `DetectionOnly`), 6,430 blocks and 6,430 `would_block`
  records on the same sample ids with the same status and rule ids.

Limits:

1. An alert is a line in a file. Nothing delivers it to a person; "an
   alert that is immediately investigated" needs a process outside the
   engine. Not built.
2. When the events file cannot be written the engine keeps answering and
   reports the failure on stderr only (DIAGNOSTIC: 3 requests answered
   200, 403, 400, no events file, 1 Coraza audit entry). Records of
   passes and gate refusals are then lost.
3. Not covered: integrity, retention and review of the log (PCI DSS
   requirement 10), "installed in front" and "up to date" as properties
   of a deployment, the CRS-suite runs in the per-request check.

## Everything measured before, on the step-29 engine

Per sample id against the step-28 runs (in-process and worker, PL1 and
PL2):

| run | requests or tests | status diffs | worst-case-set diffs | rule-id-set diffs |
|---|---|---|---|---|
| attacks-v0 | 1,054 | 0 | 0 | 0 |
| attacks-ct-v0 | 320 | 0 | 0 | 0 |
| encoding-diff-v0 | 192 | 0 | 0 | 0 |
| benign-browse-v1 | 774 | 0 | 0 | 0 |
| benign-hard-v0 | 180 | 0 | 0 | 0 |
| benign-wcp-v0 | 20,000 | 0 | 0 | 0 |
| benign-wcp-v1 | 10,000 | 0 | 0 | 0 |
| attacks-v1 | 2,670 | 0 | 0 | 0 |
| CRS v4.25.2 suite (go-ftw 2.1.0, DetectionOnly, PL4) | 4,987 | 0 tests with a different result | | 0 with a different logged rule-id set |
| parsing differential | 158 cases | 0 answers changed (Python and Go backends), classes unchanged for all three | | |

So the numbers of baselines v2.0 to v2.3 stand: wcp worst case 2,284 /
8,967 of 20,000 (v0, PL1 / PL2) and 1,133 / 4,480 of 10,000 (v1),
benign-labelled traffic, every block a potential false positive;
attacks-v1 2,214 of 2,670 blocked at PL1 (82.92%) and 2,444 at PL2
(91.54%), best case equal to worst case; A1 failing at 4,862 of 4,987
(97.49%); A3 failing on the default configuration, 1 of 62 body cases.

## Acceptance bars after this step

| bar | status |
|---|---|
| A1 rule-engine compatibility | failing: 4,862 of 4,987 (step 25) |
| A2 efficacy at independent-test scale | in progress: the 1,600-attack bar is met in size (step 26); the benign side is met in count by wcp only, reported apart; no targets set |
| A3 parser fidelity | failing on the default configuration: 1 of 62; 0 of 62 with the XML attribute switch on, which newly blocks 4 of 37 ordinary hand-written XML documents at PL1 (this step) |
| A4 PCI DSS 6.4.2 | passing as written, with limits: an alert is a log line, no delivery; records are lost if the events file cannot be written (this step) |
| A5 safe rollout | passing as written; the switch is a restart (step 28) |
| A6 latency | baseline measured, no target (step 28) |
| A7 failure behaviour | partly passing: holds for the inspecting part, not for the whole process (step 28) |
