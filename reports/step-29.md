# Step-29 report

Host and versions (rule 43: the host of steps 25 to 28, no image is new;
restated). macOS 27.0 (26A425), Darwin 27.0.0 arm64, Apple M6 12 cores;
go1.27.4 darwin/arm64; Python 3.15.2, pytest 9.2.0. Docker client 29.10.1,
server 29.5.2 linux/arm64 (colima), used only by the CRS-suite rerun
(go-ftw 2.1.0) and the Node backend of the parsing differential
(`node@sha256:fb4cd12c...09372293`, as in step 27). Engine: changed in this
step. The A3 measurement (T1 to T4) uses the engine code of step 28
(binary sha256 d6c92ec8...522bed76, built in this checkout from 3ea4911,
engine/ as in b77adb3); the A4 runs and the final runs (T5 to T9) use the
binary sha256 86dbb4fc...b9e07af built from 18b0d59; coraza v3.8.1 with
the step-23 patch, CRS 4.25.2. Rule 29: every run log carries the
effective configuration read from the running engine; examples below.
The host is shared, and in this step the final runs were started side by
side to shorten the wait (1-minute load 3.5 to 19.6 in the run logs).
Network: none.

The step-29 brief is the instructor's "Go ahead with step 29: A3 (XML
attribute switch, measure benign cost) and A4 (PCI audit-log check)".
Plan, config note and the hand-written documents were committed before
any run (docs/plan-step29-a3-a4.md, bc8d455); the design note and the
failing tests before the engine change (4e0e1e7). Steps 25 to 28 were
pushed before this step (origin/main b77adb3). Nothing of this step is
pushed.

- Summary: A3 stays failing on the default configuration: turning XML attribute inspection on closes the one bypass (0 of 62) and blocks 36 of 40 attribute-borne attacks instead of 3, but newly blocks 4 of 37 ordinary hand-written XML documents at PL1, so by the criterion written before the runs the default stays off.
  A4 passes as written after four fixes made test first: every answer of the engine now has exactly one audit record that names its request (161,860 of 161,860 answered requests in 88 dataset runs); block mode and alert mode both work (20 of 20 pairs). An alert is a log line, nothing delivers it; if the events file cannot be written the records are lost.
  Four new tests (E74 to E77); all datasets, attacks-v1, the CRS suite and the parsing differential unchanged per sample. Two findings not changed: the XML reader refuses well-formed XML with a `<param>` or `<link>` element, and the CRS PHP rules read attribute values with the switch off.

- Task table:

| task | status | evidence |
|---|---|---|
| T0 plan, config note, the 56 XML documents, builder and its tests, before any run | done | docs/plan-step29-a3-a4.md, docs/baseline-config.md (step 29), data/benign-hard-xml-v0/sources/, tools/build_xml_attr_v0.py; commit bc8d455 |
| T1 what the existing datasets can say | done: 12 XML requests in 35,190, 2 with an attribute; they cannot measure the switch | docs/plan-step29-a3-a4.md, T1 |
| T2 two datasets built, reach-checked, frozen | done: attacks-xmlattr-v0 80 requests (40 payloads), 0 quarantined; benign-hard-xml-v0 53 frozen of 56, **3 quarantined: well-formed XML the engine refuses with 400** | data/attacks-xmlattr-v0/, data/benign-hard-xml-v0/, docs/logs/step29-xml-reach.txt, step29-xml-quarantined-DIAGNOSTIC.txt, step29-DIAGNOSTIC-xml-autoclose.txt; commit 3ea4911 |
| T3 runs with the switch off and on | done: attribute attacks blocked 3 of 40 off, 36 on (PL1); ordinary documents 1 of 37 off, 5 on; existing datasets 0 differences in 140,760 sample ids; parsing differential 1 of 158 changes | docs/logs/step29-xml.txt, step29-xml-summary.txt, step29-xmlattr-on-*.txt, step29-xmlattr-on-vs-step28.txt, step29-xmlattr-off-php-rules.txt; docs/logs/runs/s29-xml/, s29-xmlattr-on-*/; commit 23411e7 |
| T4 the default | done: condition 3 fails (4 of 37), **the default stays off, A3 stays failing by default** | docs/baseline-config.md (step 29), this report |
| T5 what a record is; tests E74 to E77 failing first; coverage on dataset runs | done: E74 5 of 21, E75 6 of 6, E76 6 of 10 fail before; 43 of 43 cases pass after; 161,860 of 161,860 answered requests in 88 dataset runs | engine/step29_test.go, docs/logs/step29-e74-e76-failing.log, step29-e74-e76-passing.log, step29-audit-coverage.txt; commits 4e0e1e7, 18b0d59 |
| T6 engine changes | done | engine/events.go, proxy.go, admin.go, worker.go, listener.go; docs/engine-design.md ("Step-29 additions"); commit 18b0d59 |
| T7 block mode and alert mode | done: 20 of 20 pairs of runs hold; **alert delivery is not built** | docs/logs/step29-shadow.txt, docs/logs/runs/s29-shadow/ |
| T8 DIAGNOSTIC: events file not writable | done: answers unchanged, no record, stderr only | docs/logs/step29-unwritable-events-DIAGNOSTIC.txt |
| T9 everything measured before, on the final engine | done: 0 status, worst-case-set and rule-id-set differences per sample on seven datasets and attacks-v1; 0 of 4,987 CRS tests differ; 0 of 158 parsing cases change; the two XML datasets as in their first runs | docs/logs/step29-own-vs-step28.txt, step29-parity-vs-step28.txt, step29-attacks-v1-vs-step28.txt, step29-ftw-vs-step28.txt, step29-parsing-diff-vs-step28.txt, step29-xml-final-vs-first.txt; docs/logs/runs/s29-own/, s29-parity/, s29-attacks-v1/, s29-ftw/, s29-parsing-diff/, s29-xml-final/ |
| Docs and report | done | docs/baseline-v2.4.md, docs/acceptance.md (A3, A4, E74 to E77), docs/engine-evidence.md, docs/block-discriminator.md |
| Final suites | done: Go 91 PASS / 0 FAIL / 7 SKIP; Go with the fixture 96 PASS / 0 FAIL / 2 SKIP; pytest 309 passed, 4 skipped | docs/logs/step29-go-test.log, step29-go-test-with-fixture.log, step29-pytest.log |

- Raw evidence:


## T0 to T2. Plan, the two XML datasets, reach check

- Plan, config note, the 56 hand-written documents and the builder were
  committed before any run (bc8d455). The existing datasets cannot measure
  the switch: 12 XML requests in 35,190, 2 of them with an attribute
  (docs/plan-step29-a3-a4.md, T1; counted from the manifests).
- `data/attacks-xmlattr-v0`: 80 requests, 40 distinct payloads (the 40 of
  attacks-ct-v0, 10 per family) x 2 carriers (`attr`: attribute value,
  `text`: element text, the control). 0 excluded, 0 quarantined. Manifest
  sha256 3dcc8109...252ded3c. Label "attack" means "listed under this
  family in the public source", not "verified exploitable" (rule 11).
- `data/benign-hard-xml-v0`: 56 hand-written documents; 53 frozen (37
  `ordinary`, 16 `code-like`; 53 distinct documents, all `POST /`, one
  endpoint), 3 quarantined (`data/benign-hard-xml-v0/quarantined.jsonl`).
  Manifest sha256 92491739...80d0761b. Hard benign inputs, never merged
  with natural traffic (rule 14); every result is a count (rule 35).
- Reach check (DetectionOnly, PL1, switch on), before the freeze:

```
# Step-29: reach check of the candidates of attacks-xmlattr-v0 and benign-hard-xml-v0 (before the freeze): engine in-process, DetectionOnly, PL1, KORTEX_XML_ATTR_INSPECT=on
== git bc8d455b3d7d65c40aeab99a3d6c81845951d83e, tracked paths changed under engine/: 0
== candidates data/attacks-xmlattr-v0/candidates.jsonl sha256 3dcc81093a403e2a4f43d256d576d667672948a928fe6c8c8180716c252ded3c, 80 requests
== candidates data/benign-hard-xml-v0/candidates.jsonl sha256 386a75281d37a240e01731403f4b9bf2dad5218e4dbaed3acc7113013e0d7f18, 56 requests
== engine binary sha256 d6c92ec8d9a85c89b18bf1e2ab3ae6134f2e794caa17f4600450975c522bed76 built from bc8d455b3d7d65c40aeab99a3d6c81845951d83e with go version go1.27.4 darwin/arm64
crs_audit: 72 audit entr(ies) -> out/s29-xml-attacks-xmlattr-v0-reach-detection-pl1/audit.jsonl
waf_pass: 8
waf_would_block: 72
== reach outcomes: {'waf_pass': 8, 'waf_would_block': 72}; with a body-parse rule (200002, 200003, 200007): 0; statuses {200: 80}
crs_audit: 22 audit entr(ies) -> out/s29-xml-benign-hard-xml-v0-reach-detection-pl1/audit.jsonl
waf_pass: 37
waf_would_block: 19
== reach outcomes: {'waf_pass': 37, 'waf_would_block': 19}; with a body-parse rule (200002, 200003, 200007): 3; statuses {200: 56}
S29-XML-REACH-DONE
```

Rule 29 for the reach runs (one line of two, trimmed at 700 characters):

```
== attacks-xmlattr-v0-reach-detection-pl1 rule29 2026-11-29T04:15:52Z load: load averages: 4.00 4.49 4.38: {"backend_url":"http://127.0.0.1:13004","rule_engine":"DetectionOnly","blocking_paranoia":1,"detection_paranoia":1,"max_body_bytes":13107200,"max_inspected_bytes":131072,"engine_time_budget_ms":2000,"rules_dir":"/Users/ivan/work/kortex-shield-work/engine/crs","listen_addr":"127.0.0.1:8097","events_file":"/Users/ivan/work/kortex-shield-work/out/s22-s29-attacks-xmlattr-v0-reach-detection-pl1.events.jsonl","audit_log":"/Users/ivan/work/kortex-shield-work/out/s22-s29-attacks-xmlattr-v0-reach-detection-pl1.audit.log","allowed_methods":"GET HEAD POST OPTIONS","max_inflight_body":8,"max_inflig [...]
```

### The three quarantined documents: well-formed XML the engine refuses

Three `ordinary` documents (an XML-RPC call, an RSS item, a DocBook
article) are answered `400 kortex-decision=block` by body-parse rule
200002, in both modes (DIAGNOSTIC run of the quarantined candidates,
docs/logs/step29-xml-quarantined-DIAGNOSTIC.txt, last lines per mode):

```
== 3 quarantined candidates: hbx0-ordinary-05-xmlrpc-call, hbx0-ordinary-11-rss-item, hbx0-ordinary-21-docbook
waf_deny_status: 3
   hbx0-ordinary-05-xmlrpc-call: status 400, engine decision block, outcome waf_deny_status, rule ids ['200002']
   hbx0-ordinary-11-rss-item: status 400, engine decision block, outcome waf_deny_status, rule ids ['200002']
   hbx0-ordinary-21-docbook: status 400, engine decision block, outcome waf_deny_status, rule ids ['200002']
waf_deny_status: 3
   hbx0-ordinary-05-xmlrpc-call: status 400, engine decision block, outcome waf_deny_status, rule ids ['200002']
   hbx0-ordinary-11-rss-item: status 400, engine decision block, outcome waf_deny_status, rule ids ['200002']
   hbx0-ordinary-21-docbook: status 400, engine decision block, outcome waf_deny_status, rule ids ['200002']
```

They parse with Python's `xml.etree` (the builder checks it). DIAGNOSTIC
outside the engine, the decoder with Coraza's three settings
(docs/logs/step29-DIAGNOSTIC-xml-autoclose.txt, the program is in the log):

```
$ go run . data/benign-hard-xml-v0/sources/ordinary-05-xmlrpc-call.xml data/benign-hard-xml-v0/sources/ordinary-11-rss-item.xml data/benign-hard-xml-v0/sources/ordinary-21-docbook.xml data/benign-hard-xml-v0/sources/ordinary-01-so [...]
xml.HTMLAutoClose holds param: true, link: true, params: false, value: false
data/benign-hard-xml-v0/sources/ordinary-05-xmlrpc-call.xml
  Coraza's settings, document as it is:                 ERROR XML syntax error on line 5: unexpected end element </param>
  Coraza's settings, <param>/<link> renamed (4 places): read to the end
  decoder defaults (Strict, no AutoClose), as it is:    read to the end
data/benign-hard-xml-v0/sources/ordinary-11-rss-item.xml
  Coraza's settings, document as it is:                 ERROR XML syntax error on line 5: unexpected end element </link>
  Coraza's settings, <param>/<link> renamed (4 places): read to the end
  decoder defaults (Strict, no AutoClose), as it is:    read to the end
data/benign-hard-xml-v0/sources/ordinary-21-docbook.xml
  Coraza's settings, document as it is:                 ERROR XML syntax error on line 6: unexpected end element </link>
  Coraza's settings, <param>/<link> renamed (2 places): read to the end
  decoder defaults (Strict, no AutoClose), as it is:    read to the end
data/benign-hard-xml-v0/sources/ordinary-01-soap11-call.xml
  Coraza's settings, document as it is:                 read to the end
  Coraza's settings, <param>/<link> renamed (0 places): read to the end
  decoder defaults (Strict, no AutoClose), as it is:    read to the end
   1 XML syntax error on line 5: unexpected end element \u003c/link\u003e\
   1 XML syntax error on line 5: unexpected end element \u003c/param\u003e\
   1 XML syntax error on line 6: unexpected end element \u003c/link\u003e\
   1 XML syntax error on line 5: unexpected end element \u003c/link\u003e\
   1 XML syntax error on line 5: unexpected end element \u003c/param\u003e\
   1 XML syntax error on line 6: unexpected end element \u003c/link\u003e\
```

- PROVEN (experiment: this program; with the elements renamed the same
  decoder reads all three to the end, and with Go's default settings it
  reads the originals to the end): Go's `encoding/xml` with
  `Strict=false` and `AutoClose=xml.HTMLAutoClose` reports "unexpected end
  element" for a well-formed document that has a non-empty `<param>` or
  `<link>` element. Both names are in Go's list of HTML elements that
  close themselves.
- HYPOTHESIS, strongly supported: this is why the engine refuses them.
  Coraza's XML body processor sets exactly these fields
  (`engine/third_party/coraza-v3.8.1-kortex/internal/bodyprocessors/xml.go`,
  lines 37 to 39), and the error text in the engine's audit log is the
  same, to the line number (last three lines above). The engine itself
  was not run with the renamed documents: NOT MEASURED.
- What it means: RSS and Atom (`<link>`), XML-RPC (`<param>`), DocBook,
  and any XML with a non-empty element named like a void HTML element
  (Go's list, `encoding/xml` of go1.27.4: `basefont br area link img
  param hr input col frame isindex base meta`; only `param` and `link`
  were tested) are refused with 400 at PL1, with the XML attribute switch on
  or off. Not changed in this step (question 2).

## T3. Runs: the switch off and on

Engine code b77adb3 (binary d6c92ec8...522bed76), the switch set in the
environment of the run. `xml_attr_inspect` in every run's rule-29 line:

```
# step-29 A3: KORTEX_XML_ATTR_INSPECT=on (this step's runs) against the step-28 runs (switch off), same engine code (engine/ of b77adb3), per sample id (rule 32)
# 2026-11-29T04:48:39Z git 4e0e1e7293aaa1f11a8e14cb37d57c06374a1a5e
# engine binaries: step 28 0ed01b5918a670148d46ab101cd8d60e40cdb67693eb8f87c981c9d24c793a75, this step d6c92ec8d9a85c89b18bf1e2ab3ae6134f2e794caa17f4600450975c522bed76
# effective config of a run of each side (rule 29), field xml_attr_inspect:
#   step 28: "xml_attr_inspect":false
#   this step: "xml_attr_inspect":true; runs with it: own 20 of 20, attacks-v1 4 of 4, wcp 8 of 8

```

### The two XML datasets (counts, rule 35; blocked = `waf_block`; no other outcome than block and pass occurs, so best case = worst case)

`.venv/bin/python tools/step29_xml_summary.py xml docs/logs/runs/s29-xml`
(docs/logs/step29-xml-summary.txt; per-run lines, then rule 18):

```
== attacks-xmlattr-v0: 80 requests, by carrier: attr 40, text 40
attacks-xmlattr-v0-inprocess-pl1-xmlattr-off: outcomes waf_block 39, waf_pass 41; blocked (waf_block) of requests: attr 3/40, text 36/40; not passed: attr 3/40, text 36/40
    rule 18: 39 audit entries; rule ids in >=20% of them: 941390=11, 930120=10, 941120=10, 930100=9, 941100=9, 942100=9, 941160=8
    per carrier and family, blocked of requests: attr command-injection 3/10, attr path-traversal 0/10, attr sqli 0/10, attr xss 0/10, text command-injection 7/10, text path-traversal 10/10, text sqli 9/10, text xss 10/10
attacks-xmlattr-v0-inprocess-pl1-xmlattr-on: outcomes waf_block 72, waf_pass 8; blocked (waf_block) of requests: attr 36/40, text 36/40; not passed: attr 36/40, text 36/40
    rule 18: 72 audit entries; rule ids in >=20% of them: 941390=22, 930120=20, 941120=20, 930100=18, 941100=18, 942100=18, 941160=16
    per carrier and family, blocked of requests: attr command-injection 7/10, attr path-traversal 10/10, attr sqli 9/10, attr xss 10/10, text command-injection 7/10, text path-traversal 10/10, text sqli 9/10, text xss 10/10
attacks-xmlattr-v0-worker-pl1-xmlattr-off: outcomes waf_block 39, waf_pass 41; blocked (waf_block) of requests: attr 3/40, text 36/40; not passed: attr 3/40, text 36/40
    rule 18: 39 audit entries; rule ids in >=20% of them: 941390=11, 930120=10, 941120=10, 930100=9, 941100=9, 942100=9, 941160=8
    per carrier and family, blocked of requests: attr command-injection 3/10, attr path-traversal 0/10, attr sqli 0/10, attr xss 0/10, text command-injection 7/10, text path-traversal 10/10, text sqli 9/10, text xss 10/10
attacks-xmlattr-v0-worker-pl1-xmlattr-on: outcomes waf_block 72, waf_pass 8; blocked (waf_block) of requests: attr 36/40, text 36/40; not passed: attr 36/40, text 36/40
    rule 18: 72 audit entries; rule ids in >=20% of them: 941390=22, 930120=20, 941120=20, 930100=18, 941100=18, 942100=18, 941160=16
    per carrier and family, blocked of requests: attr command-injection 7/10, attr path-traversal 10/10, attr sqli 9/10, attr xss 10/10, text command-injection 7/10, text path-traversal 10/10, text sqli 9/10, text xss 10/10
attacks-xmlattr-v0-inprocess-pl2-xmlattr-off: outcomes waf_block 42, waf_pass 38; blocked (waf_block) of requests: attr 3/40, text 39/40; not passed: attr 3/40, text 39/40
    rule 18: 42 audit entries; rule ids in >=20% of them: 942520=16, 942370=13, 941390=11, 930120=10, 932240=10, 941120=10, 941320=10, 930100=9, 941100=9, 942100=9, 942430=9
    per carrier and family, blocked of requests: attr command-injection 3/10, attr path-traversal 0/10, attr sqli 0/10, attr xss 0/10, text command-injection 9/10, text path-traversal 10/10, text sqli 10/10, text xss 10/10
attacks-xmlattr-v0-inprocess-pl2-xmlattr-on: outcomes waf_block 78, waf_pass 2; blocked (waf_block) of requests: attr 39/40, text 39/40; not passed: attr 39/40, text 39/40
    rule 18: 78 audit entries; rule ids in >=20% of them: 942520=32, 942370=26, 941390=22, 930120=20, 932240=20, 941120=20, 941320=20, 930100=18, 941100=18, 942100=18, 942430=18, 941160=16, 942180=16
    per carrier and family, blocked of requests: attr command-injection 9/10, attr path-traversal 10/10, attr sqli 10/10, attr xss 10/10, text command-injection 9/10, text path-traversal 10/10, text sqli 10/10, text xss 10/10
attacks-xmlattr-v0-worker-pl2-xmlattr-off: outcomes waf_block 42, waf_pass 38; blocked (waf_block) of requests: attr 3/40, text 39/40; not passed: attr 3/40, text 39/40
    rule 18: 42 audit entries; rule ids in >=20% of them: 942520=16, 942370=13, 941390=11, 930120=10, 932240=10, 941120=10, 941320=10, 930100=9, 941100=9, 942100=9, 942430=9
    per carrier and family, blocked of requests: attr command-injection 3/10, attr path-traversal 0/10, attr sqli 0/10, attr xss 0/10, text command-injection 9/10, text path-traversal 10/10, text sqli 10/10, text xss 10/10
attacks-xmlattr-v0-worker-pl2-xmlattr-on: outcomes waf_block 78, waf_pass 2; blocked (waf_block) of requests: attr 39/40, text 39/40; not passed: attr 39/40, text 39/40
    rule 18: 78 audit entries; rule ids in >=20% of them: 942520=32, 942370=26, 941390=22, 930120=20, 932240=20, 941120=20, 941320=20, 930100=18, 941100=18, 942100=18, 942430=18, 941160=16, 942180=16
    per carrier and family, blocked of requests: attr command-injection 9/10, attr path-traversal 10/10, attr sqli 10/10, attr xss 10/10, text command-injection 9/10, text path-traversal 10/10, text sqli 10/10, text xss 10/10
== benign-hard-xml-v0: 53 requests, by stratum: code-like 16, ordinary 37
benign-hard-xml-v0-inprocess-pl1-xmlattr-off: outcomes waf_block 2, waf_pass 51; blocked (waf_block) of requests: code-like 1/16, ordinary 1/37; not passed: code-like 1/16, ordinary 1/37
    rule 18: 2 audit entries; rule ids in >=20% of them: 933135=2
benign-hard-xml-v0-inprocess-pl1-xmlattr-on: outcomes waf_block 19, waf_pass 34; blocked (waf_block) of requests: code-like 14/16, ordinary 5/37; not passed: code-like 14/16, ordinary 5/37
    rule 18: 19 audit entries; rule ids in >=20% of them: 941130=7, 942100=6, 932130=5
benign-hard-xml-v0-worker-pl1-xmlattr-off: outcomes waf_block 2, waf_pass 51; blocked (waf_block) of requests: code-like 1/16, ordinary 1/37; not passed: code-like 1/16, ordinary 1/37
    rule 18: 2 audit entries; rule ids in >=20% of them: 933135=2
benign-hard-xml-v0-worker-pl1-xmlattr-on: outcomes waf_block 19, waf_pass 34; blocked (waf_block) of requests: code-like 14/16, ordinary 5/37; not passed: code-like 14/16, ordinary 5/37
    rule 18: 19 audit entries; rule ids in >=20% of them: 941130=7, 942100=6, 932130=5
benign-hard-xml-v0-inprocess-pl2-xmlattr-off: outcomes waf_block 6, waf_pass 47; blocked (waf_block) of requests: code-like 1/16, ordinary 5/37; not passed: code-like 1/16, ordinary 5/37
    rule 18: 6 audit entries; rule ids in >=20% of them: 933135=2, 942200=2
benign-hard-xml-v0-inprocess-pl2-xmlattr-on: outcomes waf_block 24, waf_pass 29; blocked (waf_block) of requests: code-like 14/16, ordinary 10/37; not passed: code-like 14/16, ordinary 10/37
    rule 18: 24 audit entries; rule ids in >=20% of them: 942200=8, 941130=7, 932200=6, 942100=6, 932130=5, 942120=5, 942131=5, 942150=5, 942410=5, 942430=5, 942520=5
benign-hard-xml-v0-worker-pl2-xmlattr-off: outcomes waf_block 6, waf_pass 47; blocked (waf_block) of requests: code-like 1/16, ordinary 5/37; not passed: code-like 1/16, ordinary 5/37
    rule 18: 6 audit entries; rule ids in >=20% of them: 933135=2, 942200=2
benign-hard-xml-v0-worker-pl2-xmlattr-on: outcomes waf_block 24, waf_pass 29; blocked (waf_block) of requests: code-like 14/16, ordinary 10/37; not passed: code-like 14/16, ordinary 10/37
    rule 18: 24 audit entries; rule ids in >=20% of them: 942200=8, 941130=7, 932200=6, 942100=6, 932130=5, 942120=5, 942131=5, 942150=5, 942410=5, 942430=5, 942520=5
```

| dataset, group | PL1 off | PL1 on | PL2 off | PL2 on |
|---|---|---|---|---|
| attacks-xmlattr-v0, `attr` (40 requests, 40 payloads) | 3 | 36 | 3 | 39 |
| attacks-xmlattr-v0, `text` (40 requests, the same 40 payloads) | 36 | 36 | 39 | 39 |
| benign-hard-xml-v0, `ordinary` (37 documents) | 1 | 5 | 5 | 10 |
| benign-hard-xml-v0, `code-like` (16 documents) | 1 | 14 | 1 | 14 |

In-process and worker mode give the same numbers in all 16 pairs of runs
(0 status, worst-case-set and rule-id-set differences):

```
  PL1 switch off: in-process against worker
    in-process against worker: 80 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
  PL1 switch on: in-process against worker
    in-process against worker: 80 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
  PL2 switch off: in-process against worker
    in-process against worker: 80 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
  PL2 switch on: in-process against worker
    in-process against worker: 80 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
  PL1 switch off: in-process against worker
    in-process against worker: 53 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
  PL1 switch on: in-process against worker
    in-process against worker: 53 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
  PL2 switch off: in-process against worker
    in-process against worker: 53 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
  PL2 switch on: in-process against worker
    in-process against worker: 53 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
```

Per sample, PL1, in-process, switch off against on. Attack set (33 of 80
change, all from 200 to 403, all in carrier `attr`; first five lines):

```
  PL1 inprocess: switch off against on
    off against on: 80 sample ids; status differs in 33; worst-case set differs in 33; rule-id set differs in 34
      axa0-attr-command-injection-05bbe7a8: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['932235', '932260']
      axa0-attr-command-injection-1b8cf3ce: status 403 / 403; outcome waf_block / waf_block; rule ids only off [], only on ['934100', '941390']
      axa0-attr-command-injection-77c3ff65: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['932235', '932260', '932380']
      axa0-attr-command-injection-cfb6b9f0: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['932235', '932260']
      axa0-attr-command-injection-dc2932d5: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['932125', '932380']
```

Benign set, PL1, in-process, every sample that differs:

```
  PL1 inprocess: switch off against on
    off against on: 53 sample ids; status differs in 17; worst-case set differs in 17; rule-id set differs in 19
      hbx0-codelike-01-xslt-xpath-test: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['942100', '942151']
      hbx0-codelike-02-mybatis-mapper-sql: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['942100']
      hbx0-codelike-03-ant-exec-shell: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['932125', '932160', '932230', '932235', '932250']
      hbx0-codelike-04-xhtml-onclick: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['941130']
      hbx0-codelike-06-xhtml-style-css: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['941130']
      hbx0-codelike-07-xhtml-javascript-void: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['941130', '941170', '941210']
      hbx0-codelike-08-config-relative-paths: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['930100', '930110']
      hbx0-codelike-09-xsd-regex-pattern: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['932130', '932280']
      hbx0-codelike-10-jsp-el-template: status 403 / 403; outcome waf_block / waf_block; rule ids only off [], only on ['932130']
      hbx0-codelike-11-angular-template: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['941130', '942100']
      hbx0-codelike-12-sqlquery-report-def: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['942100', '942230']
      hbx0-codelike-13-cron-shell-jobs: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['930120', '932130', '932235', '932260', '942100']
      hbx0-codelike-14-xpath-queries: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['932130']
      hbx0-codelike-15-html-email-template: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['941130']
      hbx0-ordinary-12-sitemap: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['941130']
      hbx0-ordinary-14-svg-chart: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['942100']
      hbx0-ordinary-15-xhtml-fragment: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['941130']
      hbx0-ordinary-24-ant-build: status 403 / 403; outcome waf_block / waf_block; rule ids only off [], only on ['932130']
      hbx0-ordinary-34-log4j2-config: status 200 / 403; outcome waf_pass / waf_block; rule ids only off [], only on ['932370']
```

- The four `ordinary` documents newly blocked at PL1 (potential false
  positives, rule 46): `ordinary-12-sitemap` (941130), `ordinary-14-svg-chart`
  (942100), `ordinary-15-xhtml-fragment` (941130), `ordinary-34-log4j2-config`
  (932370). At PL2 a fifth, `ordinary-19-opml-outline` (932236).
- Rule 18: no rule id is in most audit entries of a run; the ids at 20%
  or more are the family rules of the 10 payloads per family (attack set)
  and 941130, 942100, 932130 on the benign set with the switch on. The
  benign set with the switch off has 2 audit entries, both 933135.
- Rule 16 (a result that is the same under two conditions): the `text`
  carrier is the same off and on, as planned (element text is inspected
  either way); the `attr` carrier differs, which shows the switch acts.

### With the switch off, the PHP rules still read attribute values

The 3 `attr` attacks blocked with the switch off, and both benign
documents blocked with it off, were matched in an attribute value
(docs/logs/step29-xmlattr-off-php-rules.txt):

```
== 1. rule ids and variables of the matches inside attribute values, switch off (payload text replaced by <payload>)
# command, with <audit log> the file named on each $ line:
#   grep -o 'id \\"9[0-9]*\\"\] [^d]*\[msg[^]]*\] \[data \\"Matched Data: .\{0,200\} found within [A-Z_]*:[^:]*' <audit log> | grep 'REQUEST_XML://@' | sed 's/Matched Data: .* found within/Matched Data: <payload> found within/; s/\\"/"/g; s/\[rev ""\] //' | sort | uniq -c
$ <audit log> = out/s22-s29-attacks-xmlattr-v0-inprocess-pl1-xmlattr-off.audit.log
   1 id "933100"] [msg "PHP Injection Attack: PHP Open Tag Found"] [data "Matched Data: <payload> found within REQUEST_XML://@*
   1 id "933130"] [msg "PHP Injection Attack: Variables Found"] [data "Matched Data: <payload> found within REQUEST_XML://@*
   3 id "933160"] [msg "PHP Injection Attack: High-Risk PHP Function Call Found"] [data "Matched Data: <payload> found within REQUEST_XML://@*
$ <audit log> = out/s22-s29-benign-hard-xml-v0-inprocess-pl1-xmlattr-off.audit.log
   2 id "933135"] [msg "PHP Injection Attack: Variable Access Found"] [data "Matched Data: <payload> found within REQUEST_XML://@*

== 2. rule 901181 removes the attribute target by these tags when the switch is off
    ctl:ruleRemoveTargetByTag=attack-protocol;XML://@*,\
    ctl:ruleRemoveTargetByTag=attack-lfi;XML://@*,\
    ctl:ruleRemoveTargetByTag=attack-rfi;XML://@*,\
    ctl:ruleRemoveTargetByTag=attack-rce;XML://@*,\
    ctl:ruleRemoveTargetByTag=attack-php;XML://@*,\
    ctl:ruleRemoveTargetByTag=attack-generic;XML://@*,\
    ctl:ruleRemoveTargetByTag=attack-xss;XML://@*,\
    ctl:ruleRemoveTargetByTag=attack-sqli;XML://@*,\
    ctl:ruleRemoveTargetByTag=attack-fixation;XML://@*,\
REQUEST-933-APPLICATION-ATTACK-PHP.conf:  21 tag:'attack-injection-php';
REQUEST-934-APPLICATION-ATTACK-GENERIC.conf:  7 tag:'attack-injection-generic'; 6 tag:'attack-rce'; 4 tag:'attack-ssrf'; 1 tag:'attack-ssti';
REQUEST-933-APPLICATION-ATTACK-PHP.conf: SecRule lines with XML://@*: 18
REQUEST-934-APPLICATION-ATTACK-GENERIC.conf: SecRule lines with XML://@*: 11
```

- Measured: with `tx.crs_xml_attr_inspect=0`, rules 933100, 933130,
  933135 and 933160 matched inside `REQUEST_XML://@*`.
- HYPOTHESIS (read from the rule files, no experiment): rule 901181
  removes the attribute target by the tags `attack-php` and
  `attack-generic`, but the 21 rules of REQUEST-933 are tagged
  `attack-injection-php` and those of REQUEST-934 `attack-injection-generic`,
  `attack-ssrf`, `attack-ssti` or `attack-rce`, so for the PHP rules (and
  part of the generic ones) the removal finds nothing. If so, "off" in CRS
  4.25.2 switches the attribute target off for the rules tagged protocol,
  lfi, rfi, rce, xss, sqli and fixation, and leaves it on for PHP.
  Whether a later CRS version changed this is UNVERIFIED (not looked up).

### Every other dataset with the switch on, against the step-28 runs (off)

`bash out/step29/a3-compare.sh` (the commands are in the log,
docs/logs/step29-xmlattr-on-vs-step28.txt); totals per group of runs:

```
== own five datasets, PL1 and PL2, in-process and worker
== all pairs: 10080 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
== attacks-v1, PL1 and PL2, in-process and worker
== all pairs: 10680 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
== benign-wcp-v0 and benign-wcp-v1, PL1 and PL2, in-process and worker
== all pairs: 120000 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
```

The parsing differential with the switch on (158 cases per PL):

```
== parsing differential, 158 cases, step-28 run (off) against the run with the switch on
# PL1: .venv/bin/python tools/step24_parsing_compare.py --status docs/logs/runs/s28-parsing-diff/pl1/results.jsonl docs/logs/runs/s29-xmlattr-on-parsing-diff/pl1/results.jsonl
== cases in both runs: 158; in one run only: 0
== engine in front of the python backend: answer changed in 1 of 158 cases, unchanged in 157
   1 x  forwarded  ->  403 kortex-decision=block
   xml-attr: forwarded  ->  403 kortex-decision=block, event
== disagreement classes against the python backend changed in 1 of 158 cases: xml-attr
== engine in front of the go backend: answer changed in 1 of 158 cases, unchanged in 157
   1 x  forwarded  ->  403 kortex-decision=block
   xml-attr: forwarded  ->  403 kortex-decision=block, event
== disagreement classes against the go backend changed in 1 of 158 cases: xml-attr
== before: refused with no kortex marker: 0
== after: refused with no kortex marker: 0
[PL2: the same 1 of 158, lines trimmed]
# .venv/bin/python tools/step27_diff_classes.py docs/logs/runs/s29-xmlattr-on-parsing-diff/pl1/results.jsonl docs/logs/runs/s29-xmlattr-on-parsing-diff/pl2/results.jsonl
== docs/logs/runs/s29-xmlattr-on-parsing-diff/pl1/results.jsonl: 158 cases
   go: canary-in-file-part 1, engine-refuses-backend-accepts 94
   node: engine-forwards-backend-refuses 9, engine-refuses-backend-accepts 92, view-differs 1
   python: canary-in-file-part 1, engine-refuses-backend-accepts 123, view-differs 4
   rows in a class other than engine-refuses-backend-accepts:
   two requests in one write (second-request-served means more than one answer or a pass event for the second):
   second-request-served: 0 cases
== docs/logs/runs/s29-xmlattr-on-parsing-diff/pl2/results.jsonl: 158 cases
   go: canary-in-file-part 1, engine-refuses-backend-accepts 94
   node: engine-forwards-backend-refuses 9, engine-refuses-backend-accepts 92, view-differs 1
   python: canary-in-file-part 1, engine-refuses-backend-accepts 123, view-differs 4
   rows in a class other than engine-refuses-backend-accepts:
   two requests in one write (second-request-served means more than one answer or a pass event for the second):
```

So with the switch on: 0 of 62 body cases bring their canary past the
engine (step 28, off: 1, `xml-attr`), and 140,760 sample ids of the
existing datasets (10,080 + 10,680 + 120,000) keep status, worst-case set
and rule-id set. The expectation written before the runs ("only XML
requests can differ") held: nothing differed.

## T4. The default: stays off

| condition (fixed in the plan before the runs) | result |
|---|---|
| 1. no benign-labelled request of benign-browse-v1, benign-hard-v0, benign-wcp-v0, benign-wcp-v1 changes status with the switch on, PL1 and PL2 | holds: 0 differences in 3,816 + 120,000 sample ids (benign-browse-v1 774 and benign-hard-v0 180, 4 runs each; wcp v0 20,000 and v1 10,000, 4 runs each) |
| 2. no attack request goes from blocked to not blocked | holds: 0 status differences on attacks-v0, attacks-ct-v0, encoding-diff-v0, attacks-v1; on attacks-xmlattr-v0 every change is 200 to 403 |
| 3. benign-hard-xml-v0, `ordinary`, PL1: no request blocked with the switch on that passes with it off | **fails: 4 of 37** |

`KORTEX_XML_ATTR_INSPECT` keeps its default `off`; no engine change for
A3. A3 therefore stays failing on the default configuration (1 of 62),
and passes (0 of 62) for a site that turns the switch on. The datasets
that decided are in-sample for this choice (rules 19, 45), and
benign-hard-xml-v0 was written by the author of the test. The cost on
natural XML traffic is UNVERIFIED: the natural datasets hold 2 XML
requests with an attribute in 30,000.

## T5, T6. A4: an audit record for every decision

The requirement (PCI DSS 6.4.2) is quoted in the plan from a secondary
source; the standard itself was not read (UNVERIFIED item 1). Definitions
of "decision" and "record" were fixed in the plan before any test.

Four things were read from the code as suspicions and each was confirmed
by a failing test committed before the change (4e0e1e7; rule 40):

```
# step-29 A4: E74, E75, E76 before the engine changes (E77 is a guard), at 3ea49115834adc1b77b532fe9a974d8558bbfea9 plus engine/step29_test.go, 2026-11-29T04:21:40Z, go version go1.27.4 darwin/arm64
$ cd engine && go test -count=1 -run 'TestE74|TestE75|TestE76|TestE77' -v .
--- FAIL: TestE74EveryAnswerHasOneDecisionRecord (1.54s)
    --- FAIL: TestE74EveryAnswerHasOneDecisionRecord/backend-unreachable (0.01s)
    --- FAIL: TestE74EveryAnswerHasOneDecisionRecord/admin-config (0.01s)
    --- FAIL: TestE74EveryAnswerHasOneDecisionRecord/admin-stats (0.01s)
    --- FAIL: TestE74EveryAnswerHasOneDecisionRecord/worker:_backend-unreachable (0.16s)
    --- FAIL: TestE74EveryAnswerHasOneDecisionRecord/admin-refused (0.03s)
--- FAIL: TestE75RecordIdentifiesTheRequest (0.39s)
    --- FAIL: TestE75RecordIdentifiesTheRequest/in-process/block (0.02s)
    --- FAIL: TestE75RecordIdentifiesTheRequest/in-process/pass (0.02s)
    --- FAIL: TestE75RecordIdentifiesTheRequest/worker/block (0.17s)
    --- FAIL: TestE75RecordIdentifiesTheRequest/worker/pass (0.16s)
    --- FAIL: TestE75RecordIdentifiesTheRequest/gate/framing (0.02s)
    --- FAIL: TestE75RecordIdentifiesTheRequest/gate/long-path-is-cut (0.01s)
--- FAIL: TestE76EveryRecordIsValidJSON (0.88s)
    --- FAIL: TestE76EveryRecordIsValidJSON/in-process/sample_id_with_bytes_above_0x7f,_forwarded (0.01s)
    --- FAIL: TestE76EveryRecordIsValidJSON/in-process/sample_id_with_bytes_above_0x7f,_blocked (0.01s)
    --- FAIL: TestE76EveryRecordIsValidJSON/in-process/sample_id_with_a_control_byte,_refused_by_the_gate (0.01s)
    --- FAIL: TestE76EveryRecordIsValidJSON/worker/sample_id_with_bytes_above_0x7f,_forwarded (0.16s)
    --- FAIL: TestE76EveryRecordIsValidJSON/worker/sample_id_with_bytes_above_0x7f,_blocked (0.16s)
    --- FAIL: TestE76EveryRecordIsValidJSON/worker/sample_id_with_a_control_byte,_refused_by_the_gate (0.16s)
--- PASS: TestE77RecordsHoldNoQueryHeaderOrBodyData (0.57s)
FAIL
FAIL	kortexshield/engine	3.680s
FAIL
```

What the failures said (lines of the same log):

```
    step29_test.go:205: E74: body: want "502 kortex-decision=backend-error" in it, got "backend unreachable"
    step29_test.go:207: E74: want exactly 1 backend-error event, got 0
    step29_test.go:205: E74: body: want "502 kortex-decision=backend-error" in it, got "backend unreachable"
    step29_test.go:207: E74: want exactly 1 backend-error event, got 0
    step29_test.go:302: E75: tx_id: want 24 hex digits, got <nil>
    step29_test.go:302: E75: host: want "localhost", got <nil>
    step29_test.go:302: E75: path: want "/shop/cart", got <nil>
    step29_test.go:302: E75: client: want "127.0.0.1:52272", got <nil>
    step29_test.go:302: E75: method: want "POST", got <nil>
    step29_test.go:308: E75: the audit entry's transaction id duRyMrRsgPoMxZzIQGv is not the record's tx_id <nil>
    step29_test.go:308: E75: the audit entry's transaction id huBnErfnosKTxNcyvyd is not the record's tx_id <nil>
    step29_test.go:311: E75: the audit entry's client: want 127.0.0.1:52284, got 127.0.0.1:0
    step29_test.go:378: E76: 1 line(s) of the events file are not valid JSON (status 200)
    step29_test.go:378: E76: 1 line(s) of the events file are not valid JSON (status 403)
```

| what was wrong (classification BUG, rule 39; each PROVEN by its failing test) | test | before | after |
|---|---|---|---|
| The engine's own 502 (backend unreachable, bad upstream request) had no kortex marker and no record of its own; requests to the admin paths wrote no record; the admin refusal had no marker | E74, 21 cases | 5 fail | 21 pass |
| A record named its request only by the test harness's header, so on real traffic it could not be tied to a request or to the Coraza audit entry; in worker mode the audit entry of a block named 127.0.0.1 port 0 as the client | E75, 6 cases | 6 fail | 6 pass |
| A record was written with Go's `%q`, which is not JSON: bytes above 0x7f or a control byte in the harness header gave a line that does not parse | E76, 10 cases | 6 fail | 10 pass |
| Guard: a token in the query, an Authorization header, a cookie and a body field appear nowhere in the events file | E77, 6 cases | 6 pass | 6 pass |

After the change (18b0d59):

```
# step-29 A4: E74 to E77 with the engine changes, at 23411e76fb9b72fde5f1fbdf48a4461256e04f55 plus the working tree (engine/events.go, proxy.go, admin.go, worker.go, listener.go), 2026-11-29T04:51:39Z, go version go1.27.4 darwin/arm64
$ cd engine && go test -count=1 -run 'TestE74|TestE75|TestE76|TestE77' -v .
--- PASS: TestE74EveryAnswerHasOneDecisionRecord (1.59s)
--- PASS: TestE75RecordIdentifiesTheRequest (0.42s)
--- PASS: TestE76EveryRecordIsValidJSON (0.97s)
--- PASS: TestE77RecordsHoldNoQueryHeaderOrBodyData (0.59s)
PASS
ok  	kortexshield/engine	3.844s
--- PASS lines: 40; --- FAIL lines: 0
ok  	kortexshield/engine	37.621s
```

What changed in the engine (docs/engine-design.md, "Step-29 additions",
written before the code):

- Every record is one JSON object written by a JSON encoder, with five
  new fields after the six old ones: `tx_id` (24 hex digits, made by the
  engine and given to Coraza as the transaction id, in-process and through
  the worker job), `client` (peer address and port), `method`, `host`,
  `path` (the target up to the first `?`, at most 256 bytes). The query,
  other headers and the body are never written (E77).
- New answer `502 kortex-decision=backend-error` with a `backend-error`
  record; new decision `admin` for `/__kortex/config` and `/__kortex/stats`
  (200, or `403 kortex-decision=admin` to a client that is not on
  loopback).
- The worker is given the client address, so its audit entry names the
  real client.
- kortex_eval is unchanged (rule 5): a 502 or 403 with a marker it does
  not know is classified as the same status without a marker was.

Four records of the final run `benign-hard-v0-inprocess-pl1` (a
hand-written dataset), cut at 420 characters: the `mode` record of the
start, an `admin` record (the run script reading the configuration), a
forwarded request and a blocked one:

```
{"ts":"2026-11-29T04:55:05.092678Z","sample_id":"","decision":"mode","status":0,"elapsed_ms":0.011,"reason":"rule_engine=On blocking_paranoia=1 detection_paranoia=1 fail_mode=closed previous=none","tx_id":"","client":"","method":"","host":"","path":""}
{"ts":"2026-11-29T04:55:05.577323Z","sample_id":"","decision":"admin","status":200,"elapsed_ms":0.01,"reason":"config","tx_id":"d7517eb20801b2965a4dc5ba","client":"127.0.0.1:63674","method":"GET","host":"127.0.0.1:8097","path":"/__kortex/config"}
{"ts":"2026-11-29T04:55:05.820909Z","sample_id":"hardben-efa26c15-q","decision":"pass","status":0,"elapsed_ms":1.511,"reason":"forwarding","tx_id":"2a78f0494ea8f924bf08ad0b","client":"127.0.0.1:63720","method":"GET","host":"localhost:8097","path":"/rest/products/search"}
{"ts":"2026-11-29T04:55:05.840777Z","sample_id":"hardben-1cf6dcc9-q","decision":"block","status":403,"elapsed_ms":1.245,"reason":"rules=900000,900001,900110,900990,900200,901111,901115,901130,901140,901141,901142,901143,901162,901168,901163,901164,901165,901171,901510,901167,901169,901170,901180,901200,901340,901400,911013,913013,920013,921013,930013,931013,932013,933013,934013,941010,941013,942013,943013,944013,9490 [...]
```

## T5 (b). Records on the dataset runs of the final engine

`bash tools/run_step29_coverage.sh <durable-dir>=<out-prefix> ...` reads,
for every run, the answers the client got (`responses.jsonl`), the
engine's events file and its raw Coraza audit log (under `out/`,
gitignored: the audit log quotes requests). Per request: exactly one
decision record, whose decision and status agree with the answer; the
record has `tx_id`, `client` and `method`; for a block, an audit entry
with the same id that names a rule. Totals
(docs/logs/step29-audit-coverage.txt; one line per run is in the log):

```
# step-29 A4: audit-record coverage of the dataset runs of the final engine (18b0d59), per request sent
# 2026-11-29T05:08:41Z git 18b0d59bf6877dbbec2fd28faff7c81961e7b8cb
$ bash tools/run_step29_coverage.sh docs/logs/runs/s29-own=out/s22-s29- docs/logs/runs/s29-attacks-v1=out/s22-s26- docs/logs/runs/s29-xml-final=out/s22-s29- docs/logs/runs/s29-shadow=out/s22-s29- docs/logs/runs/s29-parity=out/s22-s29-
# totals over the lines of the log (summed by a throw-away script; the per-run lines are the evidence)
docs/logs/runs/s29-own: 20 runs; requests answered 10040; exactly 1 decision record 10040; none 0; more than one 0; record disagrees 0; HEAD answers agreed by status 0; record without tx_id, client or method 0; blocks 6430, with an audit entry of the same id naming a rule 6430; never sent 40; invalid lines 0
docs/logs/runs/s29-attacks-v1: 4 runs; requests answered 10680; exactly 1 decision record 10680; none 0; more than one 0; record disagrees 0; HEAD answers agreed by status 0; record without tx_id, client or method 0; blocks 9316, with an audit entry of the same id naming a rule 9316; never sent 0; invalid lines 0
docs/logs/runs/s29-xml-final: 16 runs; requests answered 1064; exactly 1 decision record 1064; none 0; more than one 0; record disagrees 0; HEAD answers agreed by status 0; record without tx_id, client or method 0; blocks 564, with an audit entry of the same id naming a rule 564; never sent 0; invalid lines 0
docs/logs/runs/s29-shadow: 40 runs; requests answered 20080; exactly 1 decision record 20080; none 0; more than one 0; record disagrees 0; HEAD answers agreed by status 0; record without tx_id, client or method 0; blocks 6430, with an audit entry of the same id naming a rule 6430; never sent 80; invalid lines 0
docs/logs/runs/s29-parity: 8 runs; requests answered 119996; exactly 1 decision record 119996; none 0; more than one 0; record disagrees 0; HEAD answers agreed by status 2; record without tx_id, client or method 0; blocks 33468, with an audit entry of the same id naming a rule 33468; never sent 4; invalid lines 0
all: 88 runs; requests answered 161860; exactly 1 decision record 161860; none 0; more than one 0; record disagrees 0; HEAD answers agreed by status 2; record without tx_id, client or method 0; blocks 56208, with an audit entry of the same id naming a rule 56208; never sent by the client 124; decision records without a sample id 264; invalid lines 0
```

Two lines of one run each, as the tool prints them:

```
benign-hard-v0-worker-pl2: requests answered 180; with exactly 1 decision record 180; with none 0; with more than one 0; record disagrees with the answer 0; answers to HEAD without a marker, record agrees by status 0; record without tx_id, client or method 0; blocks 78, with an audit entry of the same id naming a rule 78; never sent by the client 0; decision records without a sample id 3; event lines that are not valid JSON 0
benign-wcp-v0-worker-pl2: requests answered 19999; with exactly 1 decision record 19999; with none 0; with more than one 0; record disagrees with the answer 0; answers to HEAD without a marker, record agrees by status 1; record without tx_id, client or method 0; blocks 8919, with an audit entry of the same id naming a rule 8919; never sent by the client 1; decision records without a sample id 3; event lines that are not valid JSON 0
```

- 88 runs, 161,860 requests answered; every one has exactly one decision
  record that agrees with the answer and names the request; 56,208
  blocks, each with an audit entry of the same id that names a rule.
- 124 requests have no answer: the client library refuses to send them
  (encoding-diff-v0: a URL with control characters, 10 per run; wcp-v0: a
  header it cannot encode, 1 per run). No event line carries their
  sample id (docs/logs/step29-never-sent.txt):

```
  40 requests without an answer: runs s29-own, dataset encoding-diff-v0, client error class http_error (InvalidURL)
   4 requests without an answer: runs s29-parity, dataset benign-wcp-v0, client error class encoding (UnicodeEncodeError)
  80 requests without an answer: runs s29-shadow, dataset encoding-diff-v0, client error class http_error (InvalidURL)
requests without an answer: 124; event lines of any kind that carry their sample id: 0 lines for 124 requests
```

- The first pass of the check reported one request, `wcp-67cb71cd0c38`,
  in the two wcp-v0 PL2 runs as "record disagrees with the answer": a
  HEAD request blocked at PL2. Its record is `block`, status 403, and the
  answer is 403; an answer to HEAD has no body, so the client sees no
  marker, and the tool took a marker-less answer for a forwarded one. The
  tool was corrected test first (such an answer is compared by status and
  counted apart: 2) and the check run again; the log is the second pass.
  kortex_eval classifies this request `inconsistent`, as it did in step
  28 (worst case, PL2: `inconsistent=1` in both steps' logs).
- "decision records without a sample id" are the requests the run script
  itself makes: the readiness probe and the reads of `/__kortex/config` and
  `/__kortex/stats` (the new `admin` records).
- The CRS-suite runs are not in this check: go-ftw keeps no per-request
  answer file to compare with. NOT MEASURED for those runs.
- A dataset run meets neither a 502 nor an overload, so those kinds of
  answer are covered by the tests E74 only.

## T7. Block mode and alert mode

Block mode: the dataset runs above. Alert mode: the step-28 shadow runs
repeated on the final engine, every own dataset once blocking and once
`DetectionOnly`, in-process and worker, PL1 and PL2
(docs/logs/step29-shadow.txt; first pair and the total):

```
== compare attacks-v0 inprocess PL1 (blocking run against shadow run):
# .venv/bin/python tools/step28_shadow_compare.py compare docs/logs/runs/s29-shadow/attacks-v0-inprocess-pl1-blocking docs/logs/runs/s29-shadow/attacks-v0-inprocess-pl1-shadow
samples: 1054 (blocking run 1054, shadow run 1054)
blocked in blocking mode: 954; would_block events in shadow mode: 954 samples
blocked but no would_block event: 0
would_block event but not blocked: 0
samples with more than one would_block event: 0
status of the verdict differs: 0
rule-id set of the verdict differs: 0
shadow run: samples answered by a block: 0
shadow run: would_block samples not answered 200 by the backend: 0
other samples answered differently in the two runs: 0
A5 on this manifest: holds
== A5 holds on 20 of 20 pairs of runs
```

Over the 20 pairs: 6,430 requests blocked in blocking mode, 6,430
`would_block` records in shadow mode on the same sample ids, with the
same status and rule ids; 0 requests refused in shadow mode. These are
the numbers of step 28.

What is not built: delivery of an alert to a person. An "alert" here is
a line in the events file (`would_block` in shadow mode, `block` in
blocking mode) and the Coraza audit entry. The requirement's "an alert
that is immediately investigated" needs a process outside the engine.

## T8. DIAGNOSTIC: the events file cannot be written

`bash tools/run_step29_unwritable_events.sh`, the events file in a
directory without write permission
(docs/logs/step29-unwritable-events-DIAGNOSTIC.txt):

```
# Step-29 DIAGNOSTIC: the engine with an events file it cannot write
== 2026-11-29T05:00:27Z, macOS 27.0 Darwin 27.0.0 arm64, go version go1.27.4 darwin/arm64
== git 18b0d59bf6877dbbec2fd28faff7c81961e7b8cb, tracked paths changed under engine/: 0
== engine binary sha256 86dbb4fc19a20aef410ebd809554f3daa100b9c0a0bfc006933d2edddb9e07af built from 18b0d59bf6877dbbec2fd28faff7c81961e7b8cb with go version go1.27.4 darwin/arm64
== events file: /Users/ivan/work/kortex-shield-work/out/s29-readonly-dir/kortex-events.jsonl; directory mode: dr-xr-xr-x
== forwarded request: status 200, body: <!DOCTYPE html><html><head><title>kortex stub</title></head
== attack in the query: status 403, body: 403 kortex-decision=block rules=900000,900001,900110,900990,
== Transfer-Encoding with Content-Length: status 400, body: 400 kortex-decision=framing
== events file exists: no
== engine stderr, lines about events: 5; first: kortex-engine: events open failed: open <repo>/out/s29-readonly-dir/kortex-events.jsonl: permission denied
== Coraza audit log entries (another file, writable): 1
S29-UNWRITABLE-DONE
```

The engine answers as usual (200, 403, 400), writes no record, and says
so on stderr only. The Coraza audit log, a different file, still got the
block. So a full disk or a wrong permission loses the records of passes
and of gate refusals without any answer changing. No change made
(question 5).

## T9. Everything measured before, on the final engine (18b0d59, binary 86dbb4fc...9e07af), against the step-28 runs

The expectation written before the runs: no status and no rule-id
change. It held everywhere.

| what | compared with step 28, per sample | log |
|---|---|---|
| own five datasets, PL1 and PL2, in-process and worker (20 runs, 10,080 sample ids) | 0 status, 0 worst-case-set, 0 rule-id-set differences | docs/logs/step29-own-datasets.txt, step29-own-vs-step28.txt, step29-own-summary.txt |
| attacks-v1 (4 runs, 10,680 sample ids): blocked 2,214 of 2,670 at PL1, 2,444 of 2,670 at PL2 | 0, 0, 0 | step29-attacks-v1-engine.txt, step29-attacks-v1-vs-step28.txt |
| benign-wcp-v0 and v1, PL1 and PL2, in-process and worker (8 runs, 120,000 sample ids) | 0, 0, 0; in-process against worker 0 status and 0 worst-case-set differences in 4 of 4 pairs | step29-parity-pl1.txt, step29-parity-pl2.txt, step29-parity-vs-step28.txt |
| CRS v4.25.2 suite, in-process and worker (4,987 tests each; 4,862 pass, 125 fail) | 0 of 4,987 with a different result, 0 with a different logged rule-id set | s29-ftw.txt, step29-ftw-vs-step28.txt |
| parsing differential, 158 cases, PL1 and PL2, three backends | 0 of 158 answers changed; 1 of 62 body cases still brings its canary through (`xml-attr`, default configuration) | step29-parsing-diff.txt, step29-parsing-diff-vs-step28.txt |
| the two XML datasets, default and switch on (16 runs, 1,064 sample ids) | 0, 0, 0 against the runs on the step-28 engine code | step29-xml-final.txt, step29-xml-final-vs-first.txt |

```
docs/logs/step29-own-vs-step28.txt: 'status diffs:' lines 20, of them 'status diffs: 0' 20; 'worst-case set diffs:' lines 20, of them with 0 20; == total samples with a different rule-id set: 0
docs/logs/step29-attacks-v1-vs-step28.txt: 'status diffs:' lines 4, of them 'status diffs: 0' 4; 'worst-case set diffs:' lines 4, of them with 0 4; == total samples with a different rule-id set: 0
$ .venv/bin/python tools/step25_ftw_summary.py diff docs/logs/runs/s28-ftw/engine-strict docs/logs/runs/s29-ftw/engine-strict
== engine-strict against engine-strict: 4987 test ids in the union, 0 with a different result, 0 with the same result and a different logged rule-id set
$ .venv/bin/python tools/step25_ftw_summary.py diff docs/logs/runs/s28-ftw/engine-worker docs/logs/runs/s29-ftw/engine-worker
== engine-worker against engine-worker: 4987 test ids in the union, 0 with a different result, 0 with the same result and a different logged rule-id set
== engine in front of the python backend: answer changed in 0 of 158 cases, unchanged in 158
== engine in front of the go backend: answer changed in 0 of 158 cases, unchanged in 158
== before: refused with no kortex marker: 0
== after: refused with no kortex marker: 0
== engine in front of the python backend: answer changed in 0 of 158 cases, unchanged in 158
== engine in front of the go backend: answer changed in 0 of 158 cases, unchanged in 158
== before: refused with no kortex marker: 0
== after: refused with no kortex marker: 0
# effective config, field xml_attr_inspect, final runs named xmlattr-default: 8 of 8 false; named xmlattr-on: 8 of 8 true
== switch off (step-28 engine code) against default (step-29 engine)
== all pairs: 532 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
== switch on (step-28 engine code) against on (step-29 engine)
== all pairs: 532 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
```

The wcp runs, per sample against step 28 and in-process against worker
(docs/logs/step29-parity-vs-step28.txt):

```
# step-29: the wcp runs of the final engine (docs/logs/step29-parity-pl1.txt, step29-parity-pl2.txt), summarised once after both calls had finished
# 2026-11-29T05:08:32Z git 18b0d59bf6877dbbec2fd28faff7c81961e7b8cb
# engine binary of the runs: 86dbb4fc19a20aef410ebd809554f3daa100b9c0a0bfc006933d2edddb9e07af 
$ .venv/bin/python tools/step22_t3_summary.py docs/logs/runs/s29-parity

== rate table (benign-labelled external traffic; every block is a potential false positive)
benign-wcp-v0 PL1 inprocess: n=20000 waf_block=2184 waf_deny_status=52 inconsistent=0 error=1 waf_fail_closed_413=28 waf_fail_closed_415=19 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=17716 ot [...]
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 2184/20000 = 10.92%; worst case (all flagged) 2284/20000 = 11.42%
    rule 18: 2236 audit entries; rule ids in >=20% of them: 949110=2184, 932370=466
benign-wcp-v0 PL1 worker: n=20000 waf_block=2184 waf_deny_status=52 inconsistent=0 error=1 waf_fail_closed_413=28 waf_fail_closed_415=19 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=17716 other [...]
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 2184/20000 = 10.92%; worst case (all flagged) 2284/20000 = 11.42%
    rule 18: 2236 audit entries; rule ids in >=20% of them: 949110=2184, 932370=466
benign-wcp-v0 PL1 rule-id sets, in-process vs worker: 0 ids differ of 20000
benign-wcp-v0 PL2 inprocess: n=20000 waf_block=8866 waf_deny_status=52 inconsistent=1 error=1 waf_fail_closed_413=28 waf_fail_closed_415=19 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=11033 ot [...]
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 8866/20000 = 44.33%; worst case (all flagged) 8967/20000 = 44.84%
    rule 18: 8919 audit entries; rule ids in >=20% of them: 949110=8867, 931130=5853, 942430=4987, 942200=4269, 942370=3239, 942340=3087, 942330=1913, 932200=1834
benign-wcp-v0 PL2 worker: n=20000 waf_block=8866 waf_deny_status=52 inconsistent=1 error=1 waf_fail_closed_413=28 waf_fail_closed_415=19 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=11033 other [...]
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 8866/20000 = 44.33%; worst case (all flagged) 8967/20000 = 44.84%
    rule 18: 8919 audit entries; rule ids in >=20% of them: 949110=8867, 931130=5853, 942430=4987, 942200=4269, 942370=3239, 942340=3087, 942330=1913, 932200=1834
benign-wcp-v0 PL2 rule-id sets, in-process vs worker: 0 ids differ of 20000
benign-wcp-v1 PL1 inprocess: n=10000 waf_block=1091 waf_deny_status=25 inconsistent=0 error=0 waf_fail_closed_413=17 waf_fail_closed_415=0 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=8867 othe [...]
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 1091/10000 = 10.91%; worst case (all flagged) 1133/10000 = 11.33%
    rule 18: 1116 audit entries; rule ids in >=20% of them: 949110=1091
benign-wcp-v1 PL1 worker: n=10000 waf_block=1091 waf_deny_status=25 inconsistent=0 error=0 waf_fail_closed_413=17 waf_fail_closed_415=0 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=8867 other=0
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 1091/10000 = 10.91%; worst case (all flagged) 1133/10000 = 11.33%
    rule 18: 1116 audit entries; rule ids in >=20% of them: 949110=1091
benign-wcp-v1 PL1 rule-id sets, in-process vs worker: 0 ids differ of 10000
benign-wcp-v1 PL2 inprocess: n=10000 waf_block=4438 waf_deny_status=25 inconsistent=0 error=0 waf_fail_closed_413=17 waf_fail_closed_415=0 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=5520 othe [...]
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 4438/10000 = 44.38%; worst case (all flagged) 4480/10000 = 44.80%
    rule 18: 4463 audit entries; rule ids in >=20% of them: 949110=4438, 931130=2931, 942430=2466, 942200=2073, 942370=1558, 942340=1456, 942330=930, 932200=905
benign-wcp-v1 PL2 worker: n=10000 waf_block=4438 waf_deny_status=25 inconsistent=0 error=0 waf_fail_closed_413=17 waf_fail_closed_415=0 waf_fail_closed_400=0 waf_fail_closed_503_timeout=0 waf_fail_closed_503_overload=0 waf_pass=5520 other=0
    FP rate best case (errors, deny_status, inconsistent, fail-closed answers not flagged) 4438/10000 = 44.38%; worst case (all flagged) 4480/10000 = 44.80%
    rule 18: 4463 audit entries; rule ids in >=20% of them: 949110=4438, 931130=2931, 942430=2466, 942200=2073, 942370=1558, 942340=1456, 942330=930, 932200=905
benign-wcp-v1 PL2 rule-id sets, in-process vs worker: 0 ids differ of 10000
$ .venv/bin/python tools/step23_parity_vs_c2.py docs/logs/runs/s28-parity docs/logs/runs/s29-parity step-28 step-29

== step-28 (docs/logs/runs/s28-parity, in-process) against step-29 (docs/logs/runs/s29-parity, in-process), per sample
benign-wcp-v0 PL1: 20000 ids; status diffs 0; outcome diffs 0; rule-id set diffs 0
benign-wcp-v0 PL2: 20000 ids; status diffs 0; outcome diffs 0; rule-id set diffs 0
benign-wcp-v1 PL1: 10000 ids; status diffs 0; outcome diffs 0; rule-id set diffs 0
benign-wcp-v1 PL2: 10000 ids; status diffs 0; outcome diffs 0; rule-id set diffs 0
# in-process against worker, per sample (from the two run logs):
== diff benign-wcp-v0 PL1 (a=inprocess b=worker):
status diffs: 0
== diff benign-wcp-v1 PL1 (a=inprocess b=worker):
status diffs: 0
== diff benign-wcp-v0 PL2 (a=inprocess b=worker):
status diffs: 0
== diff benign-wcp-v1 PL2 (a=inprocess b=worker):
status diffs: 0
worst-case set diffs: 0 (only-a 0 only-b 0)
worst-case set diffs: 0 (only-a 0 only-b 0)
worst-case set diffs: 0 (only-a 0 only-b 0)
worst-case set diffs: 0 (only-a 0 only-b 0)
# per sample, status, worst-case set and rule-id set, step-28 runs against step-29 runs, all 8 runs:
benign-wcp-v0-inprocess-pl1
    step-28 against step-29: 20000 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
benign-wcp-v0-worker-pl1
    step-28 against step-29: 20000 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
benign-wcp-v1-inprocess-pl1
    step-28 against step-29: 10000 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
benign-wcp-v1-worker-pl1
    step-28 against step-29: 10000 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
benign-wcp-v0-inprocess-pl2
    step-28 against step-29: 20000 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
benign-wcp-v0-worker-pl2
    step-28 against step-29: 20000 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
benign-wcp-v1-inprocess-pl2
    step-28 against step-29: 10000 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
benign-wcp-v1-worker-pl2
    step-28 against step-29: 10000 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
== all pairs: 120000 sample ids; status differs in 0; worst-case set differs in 0; rule-id set differs in 0
```

Rule 29, one of the 8 wcp runs (trimmed at 900 characters); every run log
has one such line per run:

```
== benign-wcp-v0-worker-pl1 rule29 2026-11-29T04:55:38Z load: load averages: 15.30 9.51 7.18: {"backend_url":"http://127.0.0.1:13005","rule_engine":"On","blocking_paranoia":1,"detection_paranoia":1,"max_body_bytes":13107200,"max_inspected_bytes":131072,"engine_time_budget_ms":2000,"rules_dir":"/Users/ivan/work/kortex-shield-work/engine/crs","listen_addr":"127.0.0.1:8198","events_file":"/Users/ivan/work/kortex-shield-work/out/s22-s29-benign-wcp-v0-worker-pl1.events.jsonl","audit_log":"/Users/ivan/work/kortex-shield-work/out/s22-s29-benign-wcp-v0-worker-pl1.audit.log","allowed_methods":"GET HEAD POST OPTIONS","max_inflight_body":8,"max_inflight_body_large":2,"body_lane_threshold":65536,"worker_mode":true,"client_max_inflight":0,"client_max_inflight_small":4,"client_max_inflight_large":1,"request_body_target_updates":165,"error_log":"","crs_test_setup":false,"head_timeout_ms":30000,"max_pen [...]
```

Rates on the natural benign datasets and the hard benign set are those of
baseline v2.3, unchanged per sample; they are not restated here as new
measurements. Natural and hard benign are never merged (rule 14).

## Final suites

```
# step-29: the Go suite on the step-29 engine, 23411e76fb9b72fde5f1fbdf48a4461256e04f55 plus the working tree (the A4 engine changes, committed next), finished 2026-11-29T04:51:23Z, go version go1.27.4 darwin/arm64
$ cd engine && go test -count=1 -v -timeout 900s ./...
--- PASS lines: 91; --- FAIL lines: 0; --- SKIP lines: 7; ok   kortexshield/engine 97.367s
== 2026-11-29T04:52:15Z git 18b0d59bf6877dbbec2fd28faff7c81961e7b8cb, tracked paths changed under engine/: 0; go version go1.27.4 darwin/arm64 load at start: load averages: 5.71 5.73 5.67 (the final dataset runs of this step were running at the same time)
$ KORTEX_TEST_WCP_BODY=<fixture> go test -count=1 -v -timeout 900s ./...
--- PASS lines: 96; --- FAIL lines: 0; --- SKIP lines: 2; ok   kortexshield/engine 380.109s
== 2026-11-29T05:12:49Z git 18b0d59bf6877dbbec2fd28faff7c81961e7b8cb, tracked paths changed under tools/ and tests/: 5 (tools/step29_xml_summary.py, tools/step29_audit_coverage.py, tools/step25_ftw_summary.py and their tests, committed with this log); Python 3.15.2
$ .venv/bin/python -m pytest -q
309 passed, 4 skipped in 62.18s (0:01:02)
```

The 7 skips of the Go suite are the 5 tests that need the recorded wcp
body (not in the repository, rule 25) and the 2 DIAGNOSTIC tests of step
28; with the fixture only the 2 DIAGNOSTIC tests skip. The counts are of
the `--- PASS`, `--- FAIL` and `--- SKIP` lines of the two logs.


- Deviations from instructions:

1. The plan's T3 table lists the runs with the switch on for the own
   datasets, attacks-v1 and wcp as "in-process". They were run in-process
   and in worker mode (the run scripts do both); more runs, same
   comparison.
2. The final runs (T9) were started side by side instead of one after
   another, at the instructor's request for a shorter run: one call for
   everything but wcp, and one call per paranoia level for the wcp runs
   on their own ports (engine 8197/8198 and 8297/8298, stubs 13005 and
   13006). Written in docs/baseline-config.md before the runs. Each run
   still had its own engine start, its own log capture and one runner
   worker (rule 13). The Go suite with the fixture ran at the same time.
   The 1-minute load reached 19.6; no answer and no rule id differs from
   step 28, and no timing of these runs is used.
3. Because of (2) the wcp run log is two files
   (docs/logs/step29-parity-pl1.txt, step29-parity-pl2.txt), and the
   summary at the end of the PL1 call ran while the PL2 runs were not
   finished: its tail shows two Python tracebacks ("No such file ...
   pl2/outcomes.jsonl.gz"). The log is left as written; the summary was
   run again after both calls (docs/logs/step29-parity-vs-step28.txt).
4. Two things were examined that the plan did not list, because the runs
   raised them: why three well-formed documents are refused (a
   stand-alone DIAGNOSTIC program, not an engine run) and which rules read
   attribute values with the switch off (read from the audit log and the
   rule files). Neither changed the engine or a dataset.
5. A rule-18 line (rule ids in 20% or more of a run's audit entries) was
   added to `tools/step29_xml_summary.py` after the A3 runs were
   committed, test first, and the summary was regenerated. The tool
   leaves out the CRS bookkeeping and blocking-evaluation rules (900, 901,
   949, 980), which every entry of a blocking run has.
6. The record check was run twice. The first pass failed on 2 of 88 runs
   for one HEAD request (T5 (b) above); `tools/step29_audit_coverage.py`
   was corrected test first and the check repeated. Only the second pass
   is in docs/logs/step29-audit-coverage.txt; the first is described here
   and not kept.
7. The pre-push scan stopped the first commit of the final runs: the
   durable copy of the CRS-suite events (`events-nonpass.jsonl`, written
   by `tools/step25_ftw_summary.py compact`) copied whole event lines,
   and since this step an event carries the request path, so the copy
   held request targets of the test suite, one of them shaped like an
   e-mail address (scan: `email=1` in each of the two files; the value
   was not printed or read). The tool was corrected test first to keep
   only `ts`, `sample_id`, `decision`, `status`, `elapsed_ms`, `reason`
   and `tx_id`; the two files were written again from the same events
   (same counts, 4,559 lines each, the comparison with step 28 unchanged)
   and the commit was made again. Nothing was pushed in between. No
   durable file of this step holds `path`, `host` or `client` (searched
   under docs/logs/runs/s29-*, compressed files included).
8. The Go suite log docs/logs/step29-go-test.log was recorded on the
   working tree just before the fix was committed (18b0d59 has exactly
   that engine code); the suite with the fixture ran on the commit.
9. The plan said the builder stops when a document cannot be read by
   Python's `xml.etree`. None did. The three documents the engine refuses
   were quarantined by the reach check, as the plan says, not dropped
   (rule 12): `data/benign-hard-xml-v0/quarantined.jsonl`.
10. Rule 13 (container force-recreated before each run): there is no
   container; the engine process is started fresh for every run, as in
   steps 22 to 28.
11. The PCI DSS requirement was read from a secondary source
   (https://www.datadoghq.com/blog/pci-dss-compliance/, 2026-11-28), not
   from the standard, and the acceptance row names a BDO summary that was
   not read either.

- UNVERIFIED items:

1. The wording of PCI DSS 6.4.2: taken from a secondary source. The
   standard was not read, so whether "generating audit logs" asks for
   more than a record per decision is not known.
2. The cost of XML attribute inspection on natural traffic: the natural
   datasets hold 2 XML requests with an attribute in 30,000.
   benign-hard-xml-v0 is 53 documents written by the author of the test.
3. That the engine refuses the three quarantined documents because of the
   decoder settings: shown for the decoder outside the engine, same error
   text in the engine's audit log, but the engine was not run with the
   renamed documents.
4. Which other element names are affected: only `param` and `link` were
   tested. The list is Go's `xml.HTMLAutoClose`.
5. Why the PHP rules read attribute values with the switch off: read from
   the rule files (a tag that the removal rule does not name), no
   experiment. Whether a later CRS version differs was not looked up.
6. Whether the connector and ModSecurity reference images refuse the same
   three documents or block the same benign XML: not run on the two new
   datasets.
7. Records under failure: a 502, an overload and an engine failure are
   covered by one test request each (E74), not by a dataset run.
8. Record coverage of the CRS-suite runs: not checked per request.
9. The added cost of the longer records and of the `admin` records on
   latency: not measured (A6 baseline is from step 28).

- Questions for instructor:

1. **XML attribute inspection (A3).** Default kept: off. On closes the
   bypass and blocks 36 of 40 attribute-borne attacks instead of 3 (PL1),
   and newly blocks 4 of 37 ordinary hand-written documents (a sitemap, an
   SVG chart, an XHTML fragment, a log4j2 configuration) and 13 of 16
   code-like ones. Options: keep it off and leave A3 failing by default;
   turn it on by default and accept those blocks; or keep it a per-site
   switch and state A3 as "passes when on". Which one?
2. **Well-formed XML refused with 400.** RSS (`<link>`), XML-RPC
   (`<param>`) and DocBook documents are refused by the XML reader inside
   Coraza, switch on or off. It can be fixed in the vendored Coraza copy
   (strict decoding, no HTML auto-close), test first, and reported
   upstream. It changes which XML bodies reach the rules, so it needs the
   datasets re-run. Do it in the next step?
3. **PHP rules and attributes with the switch off.** If the tag mismatch
   is the cause, this is a CRS matter: report it upstream, and leave the
   rules as they are (no rule-specific change is allowed by rule 17)?
4. **Alerts (A4).** An alert is a log line. Should the engine deliver it
   (a webhook, syslog), or is delivery the deployment's job and A4 stays
   "passing as written"?
5. **Events file not writable.** Today the engine keeps serving and the
   records are lost. Options: keep (availability first), refuse requests
   while records cannot be written (audit first), or make it a setting
   like the fail mode. Which?
6. **kortex_eval outcomes for the new answers.** `502
   kortex-decision=backend-error` and `403 kortex-decision=admin` are
   classified by status as before, because kortex_eval may not change
   (rule 5). Add outcomes for them, together with the step-28 question on
   `engine-failure` and `fail_open`?
7. **The PCI text.** Should the standard itself be obtained and A4 read
   against it, including requirement 10 (integrity, retention, review of
   logs), which this step leaves out?
8. **Natural XML traffic.** No dataset here has it. Is there a source
   (API traffic with SOAP or feeds) that may be used to measure question
   1 on real requests?
9. Still open from step 28: the mode switch without a restart, the fail
   mode default and what fail-open covers, the death of the whole engine
   process, the latency target, the per-client limit in worker mode,
   shadow mode on the large datasets.

