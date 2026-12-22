# Hayabusa GUI 2 — test report (release 2.1.0)

## 2.1.0

**Final full run on the 2.1.0 release build, zero failures:**

| Run | Passed | Failed | Skipped (by design) |
|---|---|---|---|
| UI specs in **Chrome** (15 specs) | **85** | 0 | 0 |
| UI specs in **Edge** (15 specs) | **82** | 0 | 3 (persistence: one instance, run once in Chrome) |
| Launcher spec (Chrome + Edge) | **10** | 0 | 10 (browser-independent tests run once; the opt-in real-default-browser test) |
| Unit tests (`soc-core`, `soc-server`) | **55** | 0 | 1 (pre-existing ignored) |

`Hayabusa-GUI.exe` SHA-256 `397fe2cb…b7c4c86e`. The real Chrome and Edge programs were used; to run two halves at a time
the UI specs ran without visible windows (headless), only `copy-image` and `launcher` with visible ones (the Windows
clipboard and the default browser need them). The performance and soak tests of 2.0.1 (§6) were not repeated; the new
queries were timed on two real cases of 97,000 and 650,000 detections: the Alerts page answers in 7 s and 19 s right
after a cold start, including opening the case from a hard disk; copying a column of 97,000 values takes 0.2 s once open.

What 2.1 added, and the specs that check it with a real mouse and keyboard in both browsers:

| Item | Spec | What is checked |
|---|---|---|
| Editing many timeline entries | `timeline-editing.spec` (7) | a box pulled over entries selects exactly those; Delete, the Delete button, Undo in the toast; one Ctrl+Z restores marks and free-text entries exactly; Ctrl+click; the Select tool, Shift + drag from on top of an entry, Ctrl+A, scrolling while pulling the box; a selection dragged elsewhere (pins), Alt+↑ / ↓ (pins vanish back at the own time), dropped on another phase in Boxes and Kill chain (what is dragged stays on top); dropped below the last entry of a box; keys stay with a text field |
| Keyboard layouts | `timeline-editing.spec` | Ctrl+Z / Ctrl+Y / T as an Arabic layout sends them (`ئ`, `غ`, `ف` with the key's place); undo with the focus on a list or a check box |
| Notes, Reset | `timeline-editing.spec` | notes on entries and phase boxes in the graphic of every template, undo / redo, after a reload; Reset with and without clearing the marks, Escape cancels, undo restores everything |
| Templates | `timeline-editing.spec`, `copy-image.spec` | all 8 show every entry, no entry overlaps another or leaves the picture, each copies as PNG; the light / dark button (24 px at most, top right corner) |
| Threat names | `v21-details.spec` | real Defender events of the public sample logs; synthetic 1116 (Details) and 1117 (event field only), in the alert list, Search, Alerts, details panel and all 8 templates; switched off and on |
| Two export versions | `v21-details.spec` | *My timeline* has the notes and none of the alert data; *Full details* has all of it, in Word, HTML, Markdown, CSV and on the clipboard; redacted: no host, account, SID, IP or client folder in any format |
| List under the timelines | `v21-details.spec`, `timeline-interaction.spec` | also on a device's page; count and order equal the index for the range, one host, one square, the minimum severity; end of the list reachable; marks and opens; divider and switch survive a reload; Custom Sigma lists only its own |
| Search columns | `v21-details.spec` | every value of all results on the clipboard (more than the rows loaded), unique, with counts that add up, an event field from the field list, the time column; double-click fits long and short columns, nothing cut; titles exactly over their data |
| Antivirus | `v21-details.spec` | a blocked answer (simulated 499) is asked for once, not again on the next visits; Try again asks again |

Unit tests added: atomic batches and their undo, reset, threat names, column values (`cargo test -p soc-core`).

Bugs found and fixed for 2.1 (numbering continues §7):

| # | Bug | Root cause | Fix |
|---|---|---|---|
| 42 | **Ctrl+Z, Ctrl+Y and every page key did nothing with an Arabic keyboard layout** | the handler compared the typed character; that layout sends `ئ` for the Z key | the key's place on the keyboard decides when the character is not Latin |
| 43 | Ctrl+Z did nothing after a drop-down list had been used | lists were treated like text fields | only text fields keep their own undo |
| 44 | Search: column titles up to 60 px beside their data | the app-wide `.row` gap (8 px) applied to the rows but not to the header | no gap in the rows; the test compares every title with its column |
| 45 | "group repeats" hid the note of a repeated detection | entries with different notes were merged | only entries with the same note are merged |
| 46 | Detection timeline: where squares of several severities lie on top of each other, a click, the tooltip and "Add all" took only the lowest one; "Add all" on the Custom Sigma timeline also took built-in detections of that period | each severity was a square of its own; the request had no rule source | the squares of one place act together, with the count per severity in the tooltip; the request has the timeline's rules and severities |
| 47 | Pages asked again for what the antivirus had blocked, raising its alert each time | no memory of blocked requests | held for 5 minutes or until Try again |
| 48 | Escape did not close the export dialog after a button had been used | the disabled button dropped the focus | the dialog listens on the window |
| 49 | Entries dragged over a later phase box disappeared behind it | drawing order | what is dragged is drawn on top |
| 50 | Export pressed while the timeline was still loading gave a full-details report with 0 events | the details were fetched once, when the dialog opened | fetched for whatever is on the timeline; the buttons wait until everything is there |
| 51 | On a device's page the timeline with its list collapsed to a strip | the page has no fixed height to divide | there the lane keeps its height and the list gets 400 px |
| 52 | Real Defender events of the sample logs showed no threat name on Alerts and in the marker tooltip | rules without a short detail line write `Threat Name`, not `Threat` | both names are read everywhere; checked on the real events |
| 53 | A fitted `Details` column still cut long command lines | a limit of 4,000 px | 12,000 px (about 1,800 characters) |
| 54 | After the one-click fix of a mistyped query, Enter could insert a suggested value instead of searching | a value lookup still on its way (or started by the focus) opened the list; found as one failure in Edge, also possible in 2.0.1 | the fix cancels lookups and puts the cursor in the bar without the list |
| 55 | **"Create case and analyse…" created the case but lost the chosen evidence and never started the analysis** (since 2.0) | the form disappears when the case opens, and the evidence with it | the evidence is handed to the page of the new case; found while recording the demo, now a spec of its own |
| 56 | Hayabusa Timeline in a narrow window: an empty strip on the right | grid shares below 1 (`.27fr`) give away only part of the space once the list is at its minimum width | shares above 1 |
| 57 | The new threat names could make the Alerts page wait for minutes on a large case | for every antivirus group the query read every detection of the host (found as a request timeout while three test runs shared the disk) | the (host, rule) index, and only Defender events are looked at |

Numbers 48 to 53 and 57 were found in new 2.1 code before its release.

The report of 2.0.1 follows unchanged.

---

# Hayabusa GUI 2.0 — test report (release 2.0.1)

Hayabusa GUI 2.0.1 (desktop app → local web app; 2.0.0 + two fixes found while preparing the release) · Hayabusa 4.4.0 (exe SHA-256 `b73e41ca…bf403`) · rules
`58f8f145…` · test machine: Windows 10 Pro 22H2 x64, 12 logical CPUs, the project on a SATA hard disk (HGST
HTS721010A9E630), Google Chrome and Microsoft Edge (current stable), Playwright 1.65.1, headed, real mouse and keyboard.
Re-run everything: `powershell -ExecutionPolicy Bypass -File tests\e2e\run.ps1` (UI, both browsers) and
`... -Spec launcher -NoMainInstance`; unit tests: `cargo test -p soc-core -p soc-server`.

## Result

**Final full run on the 2.0.1 release build (commit `a345906`), zero failures:**

| Run | Passed | Failed | Skipped (by design) |
|---|---|---|---|
| UI specs in **Chrome** (13 specs) | **68** | 0 | 0 |
| UI specs in **Edge** (13 specs) | **65** | 0 | 3 (persistence: one instance, run once in Chrome) |
| Launcher spec (Chrome + Edge) | **10** | 0 | 10 (browser-independent tests run once; the opt-in real-default-browser test, which passed when enabled) |
| Unit tests (`soc-core`, `soc-server`) | **50** | 0 | 1 (pre-existing ignored) |
| Data correctness on the analyst's two real collections (private) | **2** | 0 | – |
| Performance (569k synthetic + 649k real) | **8** | 0 | – |

* **41 bugs** found by these tests and reviews and fixed (§7), each re-tested with its related specs; the loop ended with the full
  clean run above. Several were serious: Quit never ending the process with a tab open, Copy image blocked by a stale
  policy, the Detection timeline's wheel and inner drags, an endless effect loop on every field click, imported cases
  crashing the Cases page, the Hayabusa Timeline freezing on an out-of-order pin, and two importer bugs that lost or
  shifted data.
* **What the GUI shows equals Hayabusa's own output**: the public sample case and both real collections (counts,
  levels, computers, tactics, time span, 50 random detections each), and an independent Hayabusa run on the same EVTX.
* **Performance budgets met** on 569,142 and 649,258 detections: feedback at first paint, UI shell 1.7 s / 0.4 s on a
  first visit (0.13 s later), typical searches p95 < 0.4 s, 60 fps scrolling and brushing, no memory growth in a
  30-minute soak.
* **Security**: 131 requests on 14 pages, none by the app to another host (28 came from a script Kaspersky injected into
  the page, see §8); the API refuses missing tokens, foreign origins and pages of other sites; the CSP stops injected
  scripts; secrets, search terms and case paths stay out of the log.
* Measured in passing: a time-range change reaches another tab in 0.6 s; a loading indicator appears 0.12 s after a
  slow search starts.


## 1. What was built (step 0: architecture before and after)

**Before (1.1.0).** A Tauri 2 desktop window (WebView2) around the Rust core `soc-core` (Hayabusa runner, SQLite case
database, Tantivy index of raw events, graph / timeline / summary queries); the Svelte 5 UI talked to the core through
one IPC command. Pages opened in tabs with their own state; the Detection ("Hayabusa") timeline was a canvas.

**After (2.0.0).** `Hayabusa-GUI.exe` is a launcher: single instance (named mutex per data folder + `instance.json` +
a control endpoint for hand-over), a notification-area icon (open / quit), elevation hand-over, the embedded web UI
and the embedded, hash-checked Hayabusa bundle. It starts an axum server on 127.0.0.1 (random or fixed port) and opens
the default browser on a one-time sign-in URL. The same core now also has:

* a per-case **detections index** (Tantivy; KQL + Lucene parser with error positions and did-you-mean; virtual
  scrolling, histograms, field statistics, value autocomplete, surrounding events, CSV / JSONL export). Why Tantivy and
  not SQLite FTS5 or DuckDB: [architecture](../docs/architecture.md#technology-choices);
* the **investigation store** (marks: phase, verdict, note, on-timeline, label, pin, tie, group; free-text entries;
  exact undo; JSON export / import);
* the **global store** on the server (global settings in `ui-state.json`, per-case state in the case database,
  "Save as default" baseline), pushed to every window over a fetch-streamed event channel;
* **Hayabusa results import** (CSV / JSON / JSONL, any profile and timestamp style).

The tab bar is gone; the left sidebar is the only navigation. New / rebuilt pages: Search (Kibana Discover), Hayabusa
Timeline (alert list + dynamic timeline builder), Detection timeline (rebuilt), marking menu on every page, "Open in new
window" for every page and panel.

## 2. The broken time selection of the old timeline: root cause

Reproduced in headed Chrome on the old 1.1.0 build with the public sample case (`work/repro/repro-timeline.cjs`;
screenshots `screenshots/old-1.1.0-timeline/`) and on a real case (private screenshot, not published):

| Symptom | Root cause (old `TimelineView.svelte`) | Fix (2.0) |
|---|---|---|
| Dragging does not select a range | A plain drag **panned** the view; selecting needed **Shift**, announced only by a small grey hint (`old-03-plain-drag.png`, `old-04-shift-drag.png`) | Drag selects; Shift + drag / middle button pan |
| A drag that leaves the chart is lost or sticks | `mousedown`/`mousemove`/`mouseup` on the `<canvas>` without pointer capture; `mouseleave` cancelled only pans, so the `mouseup` outside the canvas never arrived (`old-05-leave-drag.png`) | Pointer events with `setPointerCapture`, `lostpointercapture` and Escape cancel |
| Hover does nothing | The hit test only answered within 8 px of a marker centre (d² < 64); no crosshair or time readout anywhere else (`old-02-hover.png`) | Crosshair + time label everywhere, tolerant hit radius |
| Tooltip off screen / squeezed | Tooltip placed at cursor + 14 px, never clamped: at the right edge it was cut off or squeezed to 106 × 257 px (seen on the real case) | Clamped to the window, min width |
| Lanes cut off | The canvas was taller than its non-scrolling container (`.tl { overflow: hidden }` in a flex pane): with 58 lanes ~40 % of the hosts were unreachable (sample case: canvas 1,464 px in an 869 px pane) | The lane area scrolls (wheel), the axis stays on top |
| "Not all alerts" | Backend `LIMIT 200` lanes; default minimum severity *low* hid every informational detection (17,951 of 40,653 shown, `old-01-timeline.png`) | Lane cap 5,000, all levels by default |

Verified with the real mouse by `timeline-interaction.spec.ts` (drag-select, release above the chart, over the host
names and outside the browser window, resize both edges, move, hover tooltips at the right and bottom edges, clicks,
presets, start / end inputs, zoom buttons, keys, wheel, Ctrl+wheel, reset, seconds-wide and far-zoomed-out selections,
Shift / middle-button pan, Escape) and at browser zoom 50 %–200 % (`robustness.spec.ts`).

## 3. Test matrix

Every item ran in headed **Chrome and Edge** with real mouse and keyboard input (Playwright), against the release
launcher on fresh copies of the public cases; every spec also fails on any uncaught exception in the page.

| # | Item | Spec (tests) | What is checked |
|---|---|---|---|
| 1 | Launcher | `launcher.spec` (10) | first start (Hayabusa extracted and verified, `instance.json`), sockets on 127.0.0.1 only, sign-in code single-use, cookie HttpOnly + SameSite=Strict, 401 without / with a wrong token, 421 on a foreign Host, 401 on a foreign Origin, preflight refused, CSP, control endpoint secret, single-use downloads, secrets never in the log; second start hand-over (and two at once); Quit with two open tabs; `app.quit`; the browser opening by itself (Chrome / Edge, and the real default browser once); closing the browser keeps the instance healthy; tray icon registered, click opens a signed-in tab, its quit path ends the process; idle exit; a crashed instance does not block the next start; fixed / taken ports |
| 2 | Data correctness | `data-correctness.spec` (3 + private) | total, every level, every computer, every tactic, first / last instant equal to the raw Hayabusa JSONL; 50 random detections looked up in Search, expanded and compared field by field (RuleTitle, Level, Computer, Channel, EventID, RecordID, tactics, every Details value, the instant to the µs); an **independent Hayabusa CSV run** on the same EVTX equals the GUI, and imported as its own case gives the same numbers; the analyst's two real collections (private) |
| 3 | Timeline interaction | `timeline-interaction.spec` (8) | all lanes / levels, wheel scrolls to the last host, drag-select (also released above the chart, over the host names and outside the window), resize both edges, move, cursors, crosshair, tooltips inside the window at the right and bottom edges, clicks (square → its detections, marker → detail, right-click → marking), presets, typed start / end (and wrong input), zoom buttons, keys, wheel on the axis, Ctrl+wheel, reset, seconds-wide and far zoomed-out selections, Shift / middle-button pan, Escape |
| 4 | Global sync | `sync.spec` (4) | range, query, filter pills and marks changed in one tab appear in another tab and on every page; theme too; a second browser session follows |
| 5 | Search | `search.spec` (8) | KQL and Lucene (valid, nested, wildcard, range, phrase, tactic full names) with counts equal to the index and to the known level counts; invalid queries with position and one-click fix; zero-hit hints; autocomplete of fields, operators and values; field list top values; pills include / exclude / disable / pin (followed by the Hayabusa Timeline list) / edit / remove; add-filter dialog (is one of, between); histogram hover / drag; columns add / remove / reorder / resize / sort; Table / JSON rows; copy a value (Clipboard API, secure context); surrounding events; history; saved searches; presets; highlighting; CSV / JSONL export (record counts) |
| 6 | Marking | `marking.spec` (6) | the required flow (Search → Hayabusa Timeline, coloured, chronological, no extra step); un-marking everywhere, undo / redo; all 13 phases and 4 verdicts; a custom phase with its own colour; suggestions offered but never applied without a click; notes; pivots (same computer, ±5 minutes, same rule); surrounding events; marking from the alert list, the Detection timeline, the Attack summary and Alerts |
| 7 | Dynamic timeline | `dynamic-timeline.spec` (3) | later → earlier → middle → remove the earliest: order, time span and phase-box order in all three layouts; free-text entries with and without time, edited later; pinning by drag (and a new earliest event after it), unpin; same-second order by drag; drag from the alert list onto the graphic; marks from another window live |
| 8 | Persistence | `persistence.spec` (3) | theme, time zone, query, pill, column, mark, free-text entry, layout, image width, time range and last page after Quit and a new start; Save as default → change → Default returns exactly (marks kept); a tab closed within the sync delay keeps its change; tabs closed abruptly leave valid state files |
| 9 | Copy image | `copy-image.spec` (2) | 3 layouts × light / dark × redact on / off × UTC / local = **24 pictures**: PNG on the page clipboard, exactly 2× the graphic, not blank, the same size on the **Windows clipboard** (saved to `screenshots/chrome/copy-image/`), redaction removes hosts / IPs / users; Save PNG / SVG, Markdown, Word; investigation JSON export → clear → import restores every mark |
| 10 | Multi-window | `sync.spec` | a page detached into its own window stays in sync both ways and keeps its size; the two halves of the Hayabusa Timeline detached separately; Ctrl+click opens a window |
| 11 | Edge cases | `edge-cases.spec` (12) | empty file, header only, one alert, 3,000 at the same second (500 at the same µs), very long titles / 20,000-character command lines, Arabic / Hebrew / CJK / emoji, missing fields, malformed and truncated files, time-zone offsets and both DST switches, duplicates, 26 years |
| 12 | Performance | `performance.spec` | see §6 |
| 13 | Robustness | `robustness.spec` (6) | server killed → "not running", restarted → "no longer signed in", new tab works; API 500 and a dropped connection → readable message, page keeps working; 60 rapid page switches, 15 rapid searches, a mark storm → consistent; 800×600 and 1024×700 without sideways overflow; browser zoom 50 / 75 / 125 / 150 / 200 % (drag-select still exact); Hayabusa missing → clear message |
| 14 | Usability | `usability.spec` (4) | page keys, `/`, `?`, Esc, T, U; Tab through 30 controls, each with a visible focus ring; results and right-click menu with the keyboard only (submenu in and out); empty states; a loading indicator within 300 ms for a slow answer |
| 15 | Security | `security.spec` (4) + `launcher.spec` | every request of every page goes to this instance on 127.0.0.1 (an antivirus-injected script is reported separately), the token is in no URL or storage, the cookie is not readable by scripts; API refuses missing / wrong tokens and a page of another origin in the same browser; an injected inline script does not run (CSP); search terms, tokens and case paths never reach the log |


## 4. Scenarios (start to finish, as an analyst)

Five investigations from the first lead to the exported timeline (`scenarios.spec`, Chrome and Edge, screenshots in
`screenshots/<browser>/scenarios/`):

1. **MSEDGEWIN10** — the host's high / critical detections → HTML Help child process (Initial Access), script
   execution, bitsadmin download (C2), sticky-key backdoor (Persistence) → pivot ±5 minutes on the computer → hive dump
   (Credential Access) → Impacket (Lateral Movement); verdict, note; Hayabusa Timeline vertical and boxes (in attack
   order), Copy image, Word document.
2. **IE10Win7** — found from its lane on the Detection timeline (square → Search) → Cobalt Strike service
   (Persistence), getsystem (Privilege Escalation), Mimikatz ×20 marked in one go with "Mark all results", log cleared
   (Defense Evasion); group repeats (20 → 1 entry), redacted horizontal picture for the client, Copy image.
3. **FS03** — keyword `"lsass"` across the case, field statistics → Kirbi ticket, overpass-the-hash, comsvcs LSASS dump,
   log cleared, shadow copies deleted (Impact); verdicts; boxes in attack order (Credential Access first), SVG.
4. **FS03VULN** — worked entirely from the Hayabusa Timeline's alert list (computer + level filters, KQL box) →
   CrackMapExec, admin share, SecretDump, hidden admin account; a free-text firewall entry placed first by its time;
   Markdown export.
5. **A colleague's Hayabusa CSV** imported as a new case (Cases page) → 7 detections marked with the suggested phases
   → boxes from Initial Access to Exfiltration, Copy image. (This scenario found bug 37.)


## 5. Data correctness

| Check | Data | Result |
|---|---|---|
| Totals, every level, every computer (70), every tactic (15), first / last instant | public sample case vs its raw Hayabusa JSONL (40,653 lines) | **equal** (Chrome and Edge) |
| 50 random detections (fixed seed) looked up in Search, expanded, compared field by field: RuleTitle, Level, Computer, Channel, EventID, RecordID, tactics, every Details value, the instant to the microsecond | public sample case | **50 / 50 equal** (Chrome and Edge) |
| A fresh run of the pinned Hayabusa (`dfir-timeline`, default CSV profile, local time with offsets) on the downloaded hayabusa-sample-evtx with the case's own rule set and options (`-m informational -A`), 42 s | 599 EVTX → 40,653 rows: crit 44 · high 5,698 · med 6,007 · low 6,202 · info 22,702 | **equal** to the GUI (totals, levels, all 70 computers); the CSV imported as its own case gives the same numbers |
| Totals, levels, computers, tactics, first / last instant + 50 random rows | real collection B (the analyst's 649,258-detection case, 1.0 GB JSONL; private) | **equal** |
| the same | real collection A (the analyst's 182 MB JSONL case; private) | **equal** |
| Timestamps / time zones | edge cases (offsets −04:30 … +09:00, EU spring-forward, US fall-back, 26 years) | exact UTC instants, shown in UTC and local time |
| Unicode / RTL | Arabic, Hebrew, CJK, emoji in titles, hosts, details | rendered and searchable |
| Duplicates / dropped rows | duplicate lines, malformed / truncated / shifted records | duplicates kept and counted; broken records skipped and listed with their line numbers; nothing silently dropped or garbled |

Real collections are named A / B only; their numbers, screenshots (`screenshots/private/`, git-ignored) and contents
stay on the analyst's machine.


## 6. Performance (500k+ detections)

Measured in headed Chrome on the test machine (hard disk), `performance.spec`; raw numbers in
`work/e2e-perf/perf-results*.json` (not committed for the private case).

| | Synthetic (public data) | Real collection B (private) |
|---|---|---|
| Detections | 569,142 (hayabusa-sample-evtx ×14, time-shifted, 952 host lanes) | 649,258 (745 EVTX files) |
| Import of the Hayabusa JSONL (1,151 MB) + detections index | 195 s | index built on first open (already analysed case) |
| Launcher start → sign-in URL | 167 ms | 170 ms |
| **Initial feedback** (first paint: boot screen), first visit | 1,344 ms | 76 ms |
| **UI shell** visible, first visit / later visits | **1,725 ms** / 134 ms | **375 ms** / 146 ms |
| Case ready / first results on screen | 1,799 / 2,066 ms | 392 / 846 ms |
| **Search**, 10 typical queries: in the UI p50 / p95 (server p50 / p95) | 99 / **398 ms** (20 / 101 ms) | 190 / **265 ms** (9 / 139 ms) |
| **Scrolling** the results (60 wheel steps + jump to the middle): frame p50 / p95 / max | 13 / 13 / 27 ms; rows after the jump 14 ms | 13 / 14 / 27 ms; 34 ms |
| **Histogram brush** drag: frame p50 / p95 / max | 13 / 13 / 27 ms | 13 / 14 / 27 ms |
| **Detection-timeline brush** drag: frame p50 / p95 / max | **13 / 14 / 40 ms** (before bug 39 was fixed: 13 / 213 / 214 ms) | **13 / 27 / 67 ms** (before: 13 / 27 / 80 ms) |
| **Soak** (search, scroll, mark, switch pages in a loop): JS heap / server memory | 30 min, 730 rounds: heap 77–104 MB, 58 MB at the end; server 935 MB peak → 108 MB at the end (no growth) | 5 min, 117 rounds: heap 47–75 MB; server 967 → 972 MB (flat) |

Budgets: initial feedback < 3 s ✔ · search < 1 s ✔ (p95 well below) · smooth scrolling and brushing ✔ (frames at the
display's 60 Hz, p95 ≤ 50 ms) · no memory blow-up ✔. A frame of ~13 ms is the 60 Hz display refresh.


## 7. Bugs found and fixed

Every bug was fixed, re-tested and its related tests re-run (regression). Root causes in the code:

| # | Bug | Root cause | Fix | Found by |
|---|---|---|---|---|
| 1 | `\and` was not a literal word in KQL | the lexer kept the backslash | keyword escape rule | unit test |
| 2 | Ranges on event fields failed | Tantivy ranges on JSON fields need fast fields | numeric `_fn` FAST JSON field | unit test |
| 3 | A truncated last CSV record was kept | the csv crate yields an unterminated quote at EOF | skip a short record at EOF without newline | unit test |
| 4 | dd-mm vs mm-dd dates ambiguous | decided per record | decided per file (`day_first_of`), warning when ambiguous | unit test |
| 5 | Byte offsets of CSV records wrong | reader position / CRLF | record position, CR/LF skipped | unit test |
| 6 | Level sorted ascending by default | generic default | Timestamp and Level sort descending first | browser |
| 7 | Zero-hit hint missed `dc01` for `dc011` | only the whole-value dictionary was scanned | also the words dictionary | unit test |
| 8 | Server panicked at start | axum route conflict `/api/{*rest}` vs `/api/{method}` | method fallback on the route | first start |
| 9 | Index build failed on every case | the default merge policy merged in the background, the explicit merge then failed | NoMergePolicy + one explicit merge | browser |
| 10 | ~1,700 failing calls in a loop | a failed index build was retried on every request, each failure event refreshed every page | failure sticks until `discover.rebuild` | browser (network log) |
| 11 | Results header labels misaligned (9.6 px tall) | header cells used class `col`; the global `.col{flex-direction:column}` applied | renamed `colh` | screenshot review |
| 12 | Level badge overlapped the host in the alert list | global `.sev{min-width:54px}` | class `lvl` | screenshot review |
| 13 | Timeline preview text too small | 1,100 px export scaled into the panel | default width 880, preview scale ≥ 0.85 | screenshot review |
| 14 | `$state(null)` typed as `never` | TypeScript narrowing of an initialised `let` | `$state<T \| null>(null)` | svelte-check |
| 15 | Linker error: multiple manifests | MinGW adds a default manifest | custom manifest removed from `app.rc` | build |
| 16 | **Quit never ended the process while a tab was open** (UI Quit, tray, idle exit) | the live-update stream `/api/_events` never ended, axum's graceful shutdown waited for it forever (probe: still running 12 s after `app.quit` answered 200) | the stream ends on shutdown; connections still busy 5 s later are closed | probe, `launcher.spec` |
| 17 | **Copy image / Save PNG of the timeline would fail** | a Tauri-era `<meta http-equiv="Content-Security-Policy">` (img-src without `blob:`) in `index.html` was enforced on top of the server's header | meta removed; the launcher spec asserts one policy | code review + `launcher.spec` |
| 18 | `build.ps1` could kill the analyst's old 1.1.0 app; failed when the dist exe was still locked | the stop filter matched the whole repository; delete right after stop | only `dist\`, wait for exit, retry | build |
| 19 | **The wheel never scrolled the host lanes** of the Detection timeline (68 hosts: the lower ones unreachable by wheel) | `wheel` always `preventDefault` + zoom | wheel scrolls; axis / Ctrl / pinch zoom | `timeline-interaction.spec` |
| 20 | **A drag inside the current selection moved it instead of selecting** (after zooming to a range, narrowing down was impossible) | any drag inside the selection started "move" | lanes: new selection; axis band: move | `timeline-interaction.spec` |
| 21 | Impossible typed times (`2019-13-45 99:99`) were accepted | `Date.UTC` rolls over month 13 / day 45 / hour 99 | components validated, clear message | `timeline-interaction.spec` |
| 22 | Markers under the sticky axis strip reacted to hover / click | the hit test ignored the strip that covers scrolled lanes | no hits inside the strip | code review + spec |
| 23 | Escape did not cancel a drag | `pointerdown`'s `preventDefault` kept the canvas from getting focus | focus on pointer down | spec |
| 24 | Left arrow in a submenu focused the wrong item | dead code computed the parent item and dropped it | focus the item that opened the submenu | code review + `usability.spec` |
| 25 | Computer / rule filters of the Hayabusa Timeline listed only 100 values | `discover.values` capped at 100 | 5,000 | code review |
| 26 | The last change was lost when a tab closed within 200 ms | pending sync patches were not sent on unload | flush on `pagehide` (keepalive) | `persistence.spec` |
| 27 | A restarted server left old tabs half working | no handling of 401 | "This tab is no longer signed in" / "Hayabusa GUI is not running" screens | `robustness.spec` |
| 28 | **Clicking a field in Search ran an endless effect loop** (up to Svelte's limit, each run a `field_stats` request) | the effect read `open` and wrote it | `untrack`; every spec now fails on uncaught page errors | `robustness.spec` (page errors) |
| 29 | **JSON Lines import lost good lines after a broken line** when more lines were broken than good | the format guess fell back to "pretty JSON", which stops at the first error | a line that is a whole object means JSON Lines | `edge-cases.spec` + unit test |
| 30 | An expanded row with a 20,000-character value made the results table 1,000,541 px wide | the details row took its max-content width in a `min-width:max-content` table | details pinned to the visible width (`contain: inline-size`), values wrap | `edge-cases.spec` |
| 31 | Operators were not offered after a complete term (`Level:crit a…`) | the completion context treated the word only as a field prefix | "after a term" context adds and / or / not | `search.spec` |
| 32 | **Imported cases crashed the Cases page** | `JSON.parse` of the run arguments, which are plain text for imports | safe parsing of backend text fields | `edge-cases.spec` (page errors) |
| 33 | A missing / empty Hayabusa folder (`SOC_HAYABUSA_DIR`) was not detected at start | the folder was trusted without the check the embedded bundle gets | verified at start, "Hayabusa unavailable", reason shown on the open-case page | `robustness.spec` |
| 34 | **Pinning an entry out of time order froze the Hayabusa Timeline** | the same day header key appeared twice; Svelte's keyed list threw | header keys include the entry that opens the day | `dynamic-timeline.spec` (trace: request and answer correct, graphic stuck) |
| 35 | Expanded rows stayed expanded in a new search with the same hit count | the table reset only when the total changed | reset on every new request | `data-correctness.spec` |
| 36 | Results files could not be typed / pasted in the compact path picker of "Import Hayabusa results" | compact mode hid the path field | the field is always there (wraps) | `scenarios.spec` |
| 37 | **A CSV record with a column missing in the middle was imported with shifted values** (MitreTactics holding the technique IDs, MitreTags the rule file) | short records were kept on the assumption that only trailing columns were missing | a record whose column count differs from the header is skipped and reported with its line (unit test) | `scenarios.spec` (no phase suggestion for an imported row) |
| 38 | The UI shell needed 3.3 s on a cold first visit (569k case) and showed nothing until then | nothing in `index.html` before the 1.1 MB bundle had loaded and run | a static boot screen paints at once; the graph library (~450 KB) loads with the first graph: bundle 1,138 → 578 KB, shell 1.7 s | `performance.spec` |
| 39 | **Dragging the Detection-timeline brush stuttered** on many hosts (213 ms frames, 952 lanes) | every frame looked up each marker's lane with `lanes.indexOf` (952 lanes × ~100,000 squares), sorted all squares again, drew the lanes scrolled out of view and built the test hook's marker list | lane indexes / levels and sorted markers computed once per data change, only lanes in view drawn, marker list only in test mode: p95 213 → 14 ms | `performance.spec` (measured, fixed, measured again) |
| 40 | A red "no_case: open or create a case first" toast appeared right after **Close case** | a page still mounted asked for data once more and showed the backend's code as an error | `toast()` ignores the no-case error (the Cases page is already shown); scenario 5 asserts no error toast | screenshot review for the website (fixed in 2.0.1) |
| 41 | Pressing Escape and then Enter quickly in the query bar could insert a suggested value instead of searching | the value lookup for autocomplete answered after Escape and reopened the list | completion requests are numbered; Escape, Enter and new typing make older answers stale | `search.spec` (a search request that never came, once in the final runs; fixed in 2.0.1) |


## 8. Environment findings (not app bugs)

* **Kaspersky Premium web protection** inspects the browser's traffic to 127.0.0.1 and replaced several API answers
  that contain detection data (Mimikatz / Cobalt Strike strings, encoded PowerShell) with its own block page
  (HTTP 499 "Request has been forbidden by antivirus"). On 2026-12-21 this broke the Search answer for `Level:crit` in
  the middle of a run. The app reports it ("⚠ Antivirus blocked N answers") and never retries or disguises data. Per the
  test rules nothing was worked around; the owner of the machine switched Kaspersky's protection off for the test runs.
  Recommendation for analysts: exclude Hayabusa GUI / `http://127.0.0.1` from web traffic scanning.
* **Hard disk.** The project lives on a 94 % full SATA hard disk with on-access scanning: a full release build takes
  ~60 min (staging 5,059 rule files alone 12 min), incremental builds 4–15 min. This affects build and import times
  below, not the app's response times in the browser.
* **No Microsoft Word on the test machine.** Copy image was verified on the Windows clipboard (CF_DIB / PNG, the data
  Word pastes) and by looking at the pictures, not inside Word.
* **Long paths.** Expanding the hayabusa-sample-evtx archive with PowerShell's `Expand-Archive` fails on file names
  beyond 260 characters; a long-path aware extraction was used (not an antivirus event).

## 9. Known limitations

See [docs/known-limitations.md](../docs/known-limitations.md#the-local-web-app-20) (drag-and-drop of evidence,
imported results have no raw events, pop-up blockers, one sign-in per start, 200,000 detections per marking action …).

## 10. Downloads

| What | Source | Version | Size | Folder |
|---|---|---|---|---|
| hayabusa-sample-evtx | https://github.com/Yamato-Security/hayabusa-sample-evtx/archive/0845333ecb4afcf64c55c6e10946383f168f308c.zip | commit `0845333ecb4a` | 8.6 MB zip (SHA-256 `29556dbf…a191ef`), 599 EVTX, 134 MB | `testdata/downloads/hayabusa-sample-evtx` |

Nothing else was downloaded in this round (no YARA: YARA matches bytes in files or memory, it does not apply to event
logs, and malware-signature rule sets add antivirus risk for no test value; SigmaHQ's Windows rules are already part of
the pinned hayabusa-rules set). The npm registry was contacted once to remove the Tauri packages. Everything was
written, extracted and run inside the project folder.

## 11. Recommendations (implemented / skipped)

**Implemented (low risk, tested):**
* **Undo / redo** of every mark and timeline change (Ctrl+Z / Ctrl+Y, ↶ ↷ in the header): exact restore of the
  previous state, up to 50 steps (bulk marks keep up to 10,000 previous states).
* **Keyboard**: a key per page (1–0, I, Y, V, N, E), `/` to search, `?` for the list, T / U for theme and time zone,
  arrows / Enter / Space / menu key in the results, full keyboard navigation of the right-click menu.
* **JSON export / import of the investigation** (marks, notes, labels, pins, free-text entries), matched by Hayabusa's
  own identity of a detection (EVTX file, record ID, timestamp, rule ID), so it moves to another case of the same evidence.
* **Markdown and Word export** of the timeline (Word: the picture plus a table of the entries), PNG and SVG.
* **ATT&CK-based suggestions**: up to three phases from the detection's MitreTactics at the top of the menu, never
  applied without a click (tested).
* **Evidence link** from every timeline entry: the entry menu opens the detection with its rule, the raw event and
  Hayabusa's own output line (checked against its SHA-256), and the surrounding events on the Search page.
* **Group repeats** (same rule, host and phase in a row become one entry with a count), **redaction** with stable
  pseudonyms for hosts, IPs and users in the picture and every export, filters **pinned across pages**.
* **Clear failure states**: "This tab is no longer signed in", "Hayabusa GUI is not running", "Antivirus blocked N
  answers", "Hayabusa is not available" with the reason.

**Skipped, and why:**
* **Multi-host colour coding** in the Hayabusa Timeline: colour already carries the phase (13 phases plus custom ones,
  validated for contrast and colour-vision deficiency); a second colour scheme for hosts would make both unreadable. The
  host is printed on every entry, the Detection timeline has one lane per host, and the alert list filters by computer.
* **Pasting into Microsoft Word through COM**: Word is not installed on the test machine (the Windows clipboard check
  covers the data Word receives).
* **YARA rule sets**: not applicable to event logs (see Downloads).

