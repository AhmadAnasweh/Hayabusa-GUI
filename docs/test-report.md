# Test report (2026-11-23, build VM: VMware guest, Windows 10 Enterprise LTSC 2021)

Tool 1.0.0 · Hayabusa 4.4.0 (zip SHA-256 `ec267006…fbf339`, exe `b73e41ca…bf403`) · rules `58f8f145…`
· dist\1.exe SHA-256 in `dist/SHA256SUMS.txt`. Rerun everything with `tests\run-all.ps1`.

## Data sets

| Data set | Source / commit | EVTX files | Used for |
|---|---|---|---|
| hayabusa-sample-evtx | Yamato-Security, `0845333e` | 599 | parity, technique-level P/R (EVTX-to-MITRE-Attack subset: 284 files, 271 labelled) |
| EVTX-ATTACK-SAMPLES | sbousseaden, `4ceed2f4` | 278 | parity, tactic-level P/R (261 labelled), GUI test case |
| EVTX_full_APT_attack_steps | subset of the above, 5 hosts, one lab | 11 | multi-host parity and linking |
| OTRF Security-Datasets | — | 0 | not usable: JSON only, no EVTX |
| Splunk BOTS | — | 0 | not usable: Splunk-indexed, no raw EVTX |

## Detection parity (acceptance)

| Data set | Hayabusa lines | Tool rows | Missing / added | Alert→event unresolved (record + µs time + EID) | Lost vs vanilla | Unexplained extra | Rule parse errors | Pass |
|---|---|---|---|---|---|---|---|---|
| hayabusa-sample-evtx | 40,653 | 40,653 | 0 / 0 | 0 | 0 | 0 | 0 | ✔ |
| EVTX-ATTACK-SAMPLES | 5,439 | 5,439 | 0 / 0 | 0 | 0 | 0 | 0 | ✔ |
| APT attack steps | 1,115 | 1,115 | 0 / 0 | 0 | 0 | 0 | 0 | ✔ |

**Detections the tool shows that Hayabusa did not produce: 0.** Vanilla Hayabusa with the same flags produced
32,521 / 5,390 / 1,081 lines. Every extra row comes from documented rule changes: `generate: true`, soc-tool
correlation rules, and Hayabusa's aggregate rows. The correlation group-by field check passed on every case.
Unit tests: 13/13 pass, including the cross-host link and clock-skew scenarios.

## Precision / recall (file-level ground truth; per-label tables and every FP/FN in `tests/detection/results/`)

| Data set | Threshold | Files | Any detection | Micro P | Micro R | Macro P | Macro R | FN (cause) | FP (cause) |
|---|---|---|---|---|---|---|---|---|---|
| EVTX-ATTACK-SAMPLES (tactic) | ≥ low | 261 | 222 | 26.7% | 50.6% | 28.3% | 43.7% | 129 (rule 129) | 363 (label 235, rule 128) |
| | ≥ medium | 261 | 211 | 28.3% | 46.4% | 28.9% | 40.3% | 140 (rule) | 306 (label 188, rule 118) |
| EVTX-to-MITRE-Attack (technique) | ≥ low | 271 | 181 | 18.4% | 30.6% | 52.4% | 29.3% | 188 (rule 188) | 368 (label 191, rule 177) |
| | ≥ medium | 271 | 154 | 19.5% | 24.7% | 51.3% | 22.0% | 204 (rule) | 276 (label 120, rule 156) |

Every FN and FP is classified in the CSVs with a reason:
* **Display:** 0, proven by parity.
* **Linking:** not applicable, since these are single-file detections.
* **Rule:** misses at threshold low break down as no rule fired (52), only informational detections (38),
  detections mapped to another technique (96), or parent-technique only (2). Example: "AD Privileged Users or
  Groups Reconnaissance" is tagged T1087 while the dataset label is T1069.
* **Label:** the labelled behaviour was also detected, and the extra detection is other real activity in the
  sample (the ground truth has a single label per file).

The classification is automatic and was spot-checked by hand; samples are listed above in the session record.

## GUI test (Playwright, `frontend/e2e/gui.spec.ts`; screenshots `tests/gui/screenshots/{browser,desktop}`)

Final run: **browser 10/10 tests, 39/39 checks; 1.exe (WebView2 via CDP) 10/10 tests, 39/39 checks**, with no
JavaScript errors, on the final binary (1.exe SHA-256 `CD90B248D669B1132FABB843EEB1209F1F791D1A794EC86BE1F7FED9AE12C661`).
The checks compare the screen against the case database: counts, rule ID, timestamps against `SystemTime`,
link conditions against the evidence events, process command lines, severity colours in both themes, the
UTC/local toggle, export provenance, and HTML self-containment. Every browser screenshot was viewed, plus the
desktop screenshots that differ (edge drill-down, native window capture). All views pass.

### Defects found and fixed

| # | Defect | Fix |
|---|---|---|
| 1 | `generate:` injection made 2 correlation rules invalid; Hayabusa skipped them silently | indentation fix + unit test + parse-error count enforced |
| 2 | Alerts joined on the header record number, not EventRecordID | join on (file, EventRecordID, SystemTime) via `erid_map` |
| 3 | Merged EVTX repeat EventRecordIDs → duplicate keys, possible wrong event | uid from header number; stricter verification |
| 4 | Raw-event time came from the record header (10 ms off) | use SystemTime; GUI check added |
| 5 | Process tree took 1.4 s (OR join, unindexed temp table) | 87 ms |
| 6 | "Only processes with detections" showed everything (informational per-process rules) | count low and above |
| 7 | Clicking overlapping timeline markers opened an arbitrary one | tooltip "N overlap" + list all |
| 8 | Opening the detail panel reset the timeline zoom | `untrack` |
| 9 | Shortcuts ignored while a checkbox had focus | only text inputs suppress shortcuts |
| 10 | Detail panel crashed when switching detection → raw event | data keyed to the detail it was loaded for |
| 11 | Search: tab switch rendered stale rows (duplicate keys) | clear rows on switch |
| 12 | Search: concurrent runs shared one offset → empty page ("1 detection, nothing matches") | per-run offset + sequence guard |
| 13 | PDF export: Edge exits before the file is written | wait for a stable file |
| 14 | Long paths/hashes overflowed the panel; stale tooltip after click | wrap; hide on click |
| 15 | Top users listed NT AUTHORITY\SYSTEM, machine accounts; "1h" label | filters; "1 host" |
| 16 | Graph showed IPv6 loopback (expanded form), broadcast addresses | parsed-IP filter, UDP .255 skipped |
| 17 | Lateral-movement card empty (tactics are abbreviated `LatMov`) | mapping |
| 18 | Search opened from another view could apply the global time range on top of the drill-down | explicit "drilled" flag |
| 19 | "Offline" chip unreadable in the light theme | theme success colour |

Several test-script defects (selectors, races, PowerShell 5.1 stderr) were also fixed. They are in the git
history of this session, not in the product.

## Defender

* Exclusion added: `E:\soc-tool` only. Remove it with `Remove-MpPreference -ExclusionPath 'E:\soc-tool'`.
* 2 detections, both data content: Hayabusa JSONL quoting attack strings, `Trojan:PowerShell/Splitfuse.C`.
  SHA-256 and details are in `docs/defender-log.md`.
* No clean executable was flagged.

## Not done / open

* No 10 GB data set was available, so scale beyond 133 MB of EVTX is unmeasured.
* No public data set had cross-host 4648/4624 pairs, so clock skew was verified with synthetic unit tests only.
* JSON log input (Mordor) is not supported.
