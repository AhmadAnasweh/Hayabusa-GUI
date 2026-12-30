# Hayabusa GUI architecture

## Principle

Hayabusa is the only detection engine. Hayabusa GUI runs it, reads its output verbatim, parses the same EVTX files
(parsing only) so analysts can see raw events, and links and displays what Hayabusa found. No component
decides whether an event is malicious. Relationships the tool infers itself are stored separately, drawn in
a different style and always labelled **analyst-view link**.

## Components

```
 Hayabusa-GUI.exe (launcher: single instance, notification-area icon, embedded web UI + Hayabusa bundle)
   └─ soc_server (axum, 127.0.0.1 only, session token)                      default browser (Chrome, Edge, …)
        ├─ GET  /auth?code=…   one-time sign-in → HttpOnly cookie ◀──────── opened by the launcher / tray icon
        ├─ GET  / , /assets/*  the Svelte 5 web UI (embedded, no CDN)  ──▶  frontend (Svelte 5, TypeScript)
        ├─ POST /api/<method>  X-HG-Token header  ──▶  soc-core dispatcher ◀── fetch from every tab / window
        ├─ GET  /api/_events   live-update stream (changes from other windows, index ready, analysis done)
        ├─ GET  /dl/<id>       single-use download of an export
        └─ POST /__control/*   launcher-only (secret header): hand-over, quit
 soc-server.exe: the same server without the launcher (CLI: serve / ingest / import / call) for scripts and tests

soc-core
  ingest     enumerate .evtx → SHA-256 (read-only) → run Hayabusa ║ parse records → index → post-process
  hayabusa   verified binary (SHA-256 pinned), per-case rule set, dfir-timeline -t jsonl, verbatim load
  extract    field mapping by event ID → entities, edges, key events, processes, network connections
  store      SQLite case database (alerts, entities, edges, links, processes, annotations, offsets). Two connections: `db`
             for the data pages (one query at a time), `own` for marks, timeline and settings, which never wait
  search     Tantivy index of raw events (the "Raw events" data view)
  discover   Tantivy "detections index" of every Hayabusa detection: KQL / Lucene (kql.rs), virtual scrolling,
             histogram, field statistics, autocomplete values, surrounding events, CSV / JSONL export
  inv        the investigation: marks (phase, verdict, note, on-timeline, label, pin, tie, group), custom
             (manual) events, exact undo, JSON export / import
  uistate    the global store on disk: global settings (ui-state.json), per-case state (case DB), defaults
  import     Hayabusa CSV / JSON / JSONL results (any profile) as a case
  links      alert↔event ties, process ancestry, correlation candidates, analyst-view links, clock skew
  narrative  template sentences + dashboard cards for a time range
  graph      graph / timeline / process-tree queries
  export     HTML, PDF (Edge), DOCX, CSV, JSON, IOC list, Sigma
  ioc        IOC list → Sigma rules for Hayabusa
  sigma      Sigma → Hayabusa logsource conversion (Rust port of sigma-to-hayabusa-converter; parity-tested
             against the Python tool on all SigmaHQ Windows rules: 4,824/4,824 identical)
  net        endpoint connection table (logon, RDP, SMB, NTLM, Kerberos, Sysmon 3, Security 5156) and the
             topology / device / connection-detail queries
  anomaly    built-in baseline rules (BA-001…014), stored apart from detections
  live       wevtutil export of local logs into the case (admin)
  api        one dispatcher for both transports
```

### Ingest pipeline

1. **Enumerate and hash.** Folders are searched recursively for `.evtx`. Every file is opened with
   `File::open` (read-only) and hashed (SHA-256) before anything else touches it. A file that cannot be opened (an antivirus, another
   program) is left out and recorded with the reason; only when none can be opened the analysis ends.
2. **Rule set.** The pinned rules (hayabusa-rules `58f8f145…`) plus soc-tool's correlation rules, custom
   Sigma folders and IOC-generated rules are copied into `case/rules/` and every rule file is hashed. One
   configuration change is applied to the copy: `generate: true` on correlation rules, so the detections
   that make up a correlation are emitted by Hayabusa itself (listed in `case/rules/soc-tool-modified-rules.txt`).
   A rule file that cannot be read or written is tried again for a moment (`hayabusa::Retry`), then left out and listed in
   `case/rules/soc-tool-blocked-rules.txt` and `case.json` (`hayabusa.blocked_rules`).
3. **Hayabusa** (`dfir-timeline -t jsonl -w -O -b -A -m <level> -p soc-tool`) runs as a subprocess,
   once per input root, while the tool parses records with the **same EVTX parser revision Hayabusa
   uses** (hayabusa-evtx `152eb1b`). The UI stays responsive; progress is polled.
4. **Alerts** are loaded line by line from Hayabusa's JSONL. `raw_line` keeps each line byte-for-byte and
   `raw_sha256` its hash. Each alert is tied to its event by (input file, `EventRecordID`, `SystemTime`),
   the identity Hayabusa reports.
5. **Post-processing:** detection-backed edges, process ancestry (Sysmon GUIDs; 4688 by PID+time),
   correlation candidates, analyst-view links and clock-skew estimates, then the `conns` table.
6. **Baseline rules** over `conns`, `key_events`, `processes` and `alerts` (robust median/MAD per host-day,
   learning windows for first-time rules). A host with fewer than 8 active days is compared hour by hour (`anomaly::Clock`; at least 12
   active hours). Results go to `anomalies`, never to `alerts`; old findings are replaced in one transaction, one calculation at a
   time (`Case.anomaly_lock`). `anomaly_summary.version` tells an older case that its findings are out of date: they are calculated
   again in the background when it is opened.

### What is in the case, and the repair

`files.state` says whether the raw events of a log file are in the case: `pending` (recorded, not read), `done` (its events are in the
database **and** the index is committed), `failed` (with `files.error`), or nothing in cases of older versions, where the index is
counted instead (`KnownFile::complete`). Only a `done` file with the same SHA-256 is skipped by the next analysis. Up to 2.1 a
recorded file counted as read, so an analysis that had stopped early was never made up for.

`ingest::health` turns this into the numbers the UI shows (`status.case.health`: files, unread, missing, failed, unfinished, blocked rules, last
error). `ingest.start {events_only: true}` (`soc-server ingest --events-only`) is the repair: it checks the SHA-256 of every unread file, reads
its events, ties the detections to them (`relink_alerts`), then runs links, connections and baseline rules. Hayabusa does not run, and
detections, marks and the timeline are not touched. `meta.finish_pending` is set between reading and the last steps, so a program that is
closed in between finishes them the next time.

**No detections is not "nothing found".** `meta.detections_pending` holds a reason from the start of an analysis until every detection of Hayabusa is
loaded; it becomes `0` only when Hayabusa ended with code 0. Whatever ends the run before (the program is closed, Hayabusa is stopped or
gives up), `health.no_detections` says so above every page and offers to analyse the evidence again; `events_only` does not clear it. Cases of
older versions do not have the entry: there it is a case with evidence files, without a detection, in which Hayabusa never ran to its end.

**A second analysis of the same evidence** adds nothing twice. A detection is known by file, record, time, rule and computer; a
correlation has no record and is known by title, time, computer and values (`detection_key`), because Hayabusa gives the rule behind a
correlation a new random ID in every run. `hayabusa_runs.duplicates` keeps the count, and `verify.parity` takes it into account.

**One process, two records.** Sysmon 1 and Security 4688 of the same start (host, PID, image, within 3 seconds) are paired in
`links::pair_processes` (`processes.twin`); the process tree and the details show them as one.

### Rule sources

Before every analysis the analyst chooses extra rule sources: own folders (default `rules\custom` beside the exe),
community packs (`rules\packs\<name>\PACK.json`) and IOC lists. Each source is converted into
`case\rules\soc-tool-custom\NN-<kind>-<name>`; pack rules whose id or original Sigma id is already in the pinned set
are dropped; the analyst's rules are never dropped (a clashing id is re-derived). `rule_sources` maps every added
rule id to its source, and each alert row carries `source` / `source_name`, which drive the Hayabusa timeline (pinned
rules), the Custom Sigma timeline and the Alerts page.

### Progress

The pipeline is a list of weighted steps. A step's weight is its expected duration for this input
(seconds per GB × input size + fixed cost), learnt from earlier runs on the same machine
(`%APPDATA%\soc-tool\progress-calibration.json`). Parse progress counts records against the record total read from
each file's chunk headers; Hayabusa's scan phase is tracked through its process I/O counters, and its
post-processing phase (sorting/writing the timeline) and the index commit advance on elapsed time against their
expected duration. The ETA corrects the calibration by the speed observed so far.

### Child processes

Every child process (Hayabusa, wevtutil, Edge for PDF, reg) is started with `CREATE_NO_WINDOW`. Elevation is read
from the process token (no `whoami` child).

### Event identity

Each raw event's uid is (file id, EVTX record header number), unique within a file. Hayabusa reports
`<EventRecordID>`, which normally equals the header number, but differs in exported/re-saved logs and can
repeat inside merged files (EVTX-ATTACK-SAMPLES contains such files). Those records are recorded in
`erid_map` and alerts are joined on (file, EventRecordID, SystemTime). The acceptance test
`verify.event_links` checks that every alert resolves to an event with the same record ID, the same
microsecond timestamp and the same event ID.

### Live updates

Every change is published on the event bus (`events.rs`) with a running number and streamed to the browser (`GET /api/_events`, read with
`fetch`). Two things are easy to get wrong here:

* **One stream per browser, not per window.** A browser keeps only six connections to one address open, and a stream occupies one for good:
  with one per window, the sixth window left every page at "loading". The window that holds the Web Lock `hg-events` has the stream and
  passes the events on (BroadcastChannel); when it closes, the next one takes over (`api.ts::connectEvents`).
* **Nothing may be missed.** A window connects first and loads its state afterwards; what arrives before is kept. `ui.get` carries the number of
  the last change it contains, and every (re)connection starts with a `hello` that carries the current number: a window that knows less
  loads its state again (`state.svelte.ts::resync`). The keep-alive comes after 1.1 and 2.2 seconds, then every 15: programs that inspect web
  traffic pass the beginning of an answer on only when more follows about a second later.

* **A change belongs to a case.** Every change names the case it was made in (`_case`, added by `api.ts::signed`), and `api.rs::dispatch` refuses it when
  that is no longer the open one: another window may have opened another case in the meantime, and alert 17 is another alert there. The page on
  the screen starts afresh with the case (`onCaseChanged`), so that no row of the case before is left to be marked.
* **Changes keep their order.** They are sent one after the other (`inOrder`), and an undo waits for the change it was pressed for (`step`): a mark can
  take seconds while an analysis writes, and Ctrl+Z took back the one before it.

### Who waits for whom

A case has two SQLite connections. `Case.db` serves the data pages, one query at a time. `Case.own` serves the analyst's work: marks, the
timeline, view settings, and the marks every search needs (`AppState::marks_for`). An analysis writes on connections of its own. In the browser
the big queries (`api.ts::HEAVY`) are sent two at a time, the page opened last first, so that they never take up all six connections.

**Several writers.** Every change starts with `store::begin` (`BEGIN IMMEDIATE`). SQLite refuses a transaction that has read and asks for the write lock
later when another connection wrote in between, at once and whatever the timeout: a mark made while the links were built ended the whole
analysis with "database is locked". Long work gives the lock back every few seconds and lets the analyst's changes go first
(`Case::give_way`): loading 334,000 detections in one transaction would refuse every mark made meanwhile. Files are read before a change is opened, not
inside it. And `Case.own` never folds SQLite's journal back (`tidy_journal` does it in the background): by default the next commit pays for it, which
after an analysis meant seven seconds for one mark on a hard disk.

**Answers out of order.** With the page opened last served first, and questions asked again on every zoom or filter, the answer to an older question
often arrives after the newer one. Every loader counts its questions (`const my = ++seq`) and drops an answer that is not the latest; the timeline
compares the revision of the investigation.

**The same question again** (something changed in another window, `app.dataVersion`) leaves a page as it is: the lists keep their place and the row
clicked last, the detection timeline its zoom, the graphs their layout. Only another question starts at the top.

**An older case** gets its baseline findings brought up to date after it has been read into Windows' file cache (`Case::after_warm_up`). Started at once
this fought the first page for a hard disk: 22 instead of 14 seconds for its first timeline.

### Settings on disk

`uistate.rs` keeps the last known state in memory and reads `ui-state.json` again only when another program changed it. A file that cannot be
read for a second is an error, never "no settings"; a damaged one is copied to `ui-state.damaged.json`. Changes are one step under a lock, written
to a temporary file of their own and renamed. The browser never sends back factory settings it fell back to, and sends a change that
could not be saved again later.

### Selecting hundreds of thousands

"Select all" selects every result of the search behind a list (`discover.ids`), up to a million. That is why `shared.selection` and `inv.marks` are plain
values (`$state.raw`) that are always replaced and never changed in place: with a reactive wrapper around each of 200,000 ids every click stopped the page for a
third of a second and every movement of the mouse over the chart for 0.15 s; now 334,000 are selected in 0.03 s. Every list and
chart uses the one set `selected()`. `inv.mark` takes as many (`inv::MAX_IDS`) and returns the state of each one before the change, so that one Ctrl+Z
takes all of it back.

### The keys of a detection timeline

The list below the chart decides what is next. `RangeList` listens on the window: with details open, ↓ and ↑ move through its rows and open them,
unless `forPage` says that the key belongs somewhere else (a text field, a menu, or the details once the mouse was pressed in them). A detection that was
opened on the chart is looked up with `discover.place` (its row in the list). While a key is held down only the mark moves; the details are read where it stops.
`DetailDrawer` keeps the detail before on the screen until the next one is there (at most 0.2 s), so that stepping does not flicker.

### The web UI

| Where | What |
|---|---|
| `lib/state.svelte.ts` | the one store: `prefs` (global), `shared` (per case), `inv` (marks), `app` (this window); sync, undo, navigation, start-up |
| `lib/api.ts` | every request: token, page cache, big queries in turn, blocked answers, the event stream |
| `lib/marking.ts` | the right-click menu of a detection, the menus for many, **A** / **Shift+A**, the small note |
| `lib/pull.svelte.ts` | selecting in every list: by pulling, a stretch with Shift, and `selectAllOf` (every id of the search behind the list) |
| `lib/keys.ts` | keys on any keyboard layout; `forPage`: whether a key is meant for the list or chart of the page, or for the details, a menu, a text field |
| `lib/keydata.ts` | which fields of an event say what happened (`KeyData`, `KeyLine`, the lists) |
| `lib/timeline.ts`, `lib/report.ts` | the timeline templates as pure layout, and the two export versions |
| `lib/themes.ts` | the themes as sets of CSS variables; components use only the variables |
| `lib/guides.ts` | the 37 guides of the help, their topics and the pages they belong to; also the source of `docs/how-it-works.md` |
| `views/*` | one file per page; `components/Page.svelte` keeps a page mounted (hidden) after its first visit |
| `components/NoAnswer.svelte` | stands where an answer did not come; a page clears what belonged to another question |
| `components/EventsNotice.svelte` | the yellow bar of a case without its detections, or whose events were not read |
| `components/PageHint.svelte`, `StartWay.svelte`, `Guide.svelte`, `HowTo.svelte` | the moving pictures: on top of each page until it is closed there, on the start page, in the help card and its gallery, in dialogs |
| `components/Preparing.svelte` | in the place of a list whose first answer is still on its way (the index of a case is built the first time it is opened) |

What the analyst says about a **detection** (phase, verdict, note, place on the timeline) is in `inv_marks`; tags and notes on **events, entities, links and
processes** are in `annotations`. Whoever lists or exports "annotations" has to read both: `inv::annotations` does.

## Technology choices

| Area | Choice | Why | Alternatives considered |
|---|---|---|---|
| Shell (2.0) | **Local web app**: a launcher starts an axum server on 127.0.0.1 and opens the default browser | Any number of real browser windows (detached pages and panels), the analyst's own browser (zoom, find, printing), the Clipboard API (localhost is a secure context), no WebView2 runtime; still a single 32 MB executable | Tauri 2 / WebView2 (1.x: one window, no multi-window sync), Electron (≥120 MB) |
| Detections index | **Tantivy** (per case, `case/discover/<build>/`) | Kibana Discover needs field:value / wildcard / range / phrase queries, top-N field statistics, histograms and sorted virtual scrolling over 650k+ rows in < 1 s: an inverted index with fast (columnar) fields does all of it in one place; the same engine already indexes the raw events | SQLite FTS5 (no per-field ranges / aggregations, slow sorting of large results), DuckDB (fast scans, weak full-text, no word positions; +30 MB) |
| Live sync | one global store (server side: `ui-state.json` + the case DB) + a fetch-streamed event channel | every window (tabs, detached pages, a second browser) sees changes at once; state survives restarts | BroadcastChannel only (same browser profile, lost on restart), WebSocket (more code, same effect) |
| Hayabusa packaging | **Embedded zip** (exe + rules + config + licenses), extracted once to `%LOCALAPPDATA%\soc-tool\hayabusa-4.4.0-<hash>` and checked against the pinned SHA-256 before every run | Single executable, tamper-evident, reproducible | Folder next to Hayabusa GUI; live-response build with encoded rules (fewer AV hits, but rule files can't be hashed or shown) |
| Raw-event parsing | **hayabusa-evtx** crate, same git revision as Hayabusa 4.4.0 | Records parse exactly as Hayabusa sees them; streaming, no temporary JSON | `hayabusa search -r ".*"` dump (2–4× input size on disk, slower) |
| Raw-event store | **Tantivy** full-text index | Lucene query syntax suits a Kibana-style bar; JSON field indexing gives `Field:value` on any event field; fast fields give time histograms and sorting; compressed doc store holds the raw event JSON. Handles tens of millions of documents. | SQLite FTS5 (slower and larger at this scale), DuckDB (weak full-text, +30 MB) |
| Case store | **SQLite** (bundled, WAL) | Relational joins for graph edges, links, process trees, annotations; one portable file; safe concurrent readers | DuckDB (column store, better for scans, not needed for these queries) |
| Frontend | **Svelte 5 + Vite + TypeScript** | Small runtime, fine-grained reactivity for large tables | React (larger bundle) |
| Graph | **Cytoscape.js + fcose** | Built-in A* path finding, compound styling, drag/zoom, layouts; enough for thousands of elements (server aggregates edges and caps by strongest detections) | Sigma.js/WebGL (scales further, weaker styling and algorithms), vis-network |
| Timeline | **Canvas** with d3-scale/d3-time-format | DOM timelines stall past ~10k items; canvas draws swimlanes, brush and density strip; server switches to binned squares when there are too many markers | vis-timeline |
| PDF | Microsoft Edge headless print of the HTML report | Same content and styling as the HTML report, no PDF library | WebView2 PrintToPdf (desktop only), a Rust PDF layout crate |
| DOCX | docx-rs | Pure Rust | — |

Sizes: frontend JS 0.72 MB (0.24 MB gzip) plus 0.56 MB for the graph library, loaded when a graph is drawn; Hayabusa GUI 41 MB, of it
11 MB the Hayabusa bundle and 9 MB the moving pictures of the help.

## Scale

* Parsing is parallel per file (rayon) and per chunk inside large files. A single writer thread owns SQLite;
  Tantivy is written from the parser threads with periodic commits. Measured: 599 files (133 MB EVTX) →
  47,699 events and 40,653 Hayabusa detections in 38 s on this 8-vCPU VM, Hayabusa included.
* Raw JSON is kept only in Tantivy's compressed doc store; SQLite holds typed subsets (key events,
  processes, network connections, edges). For >10 GB of EVTX, plan on roughly 0.5–1× the EVTX size for the
  case folder.
* Views query on demand and cap results (graph edges, timeline markers fall back to bins, summary sentences).
* **Page cache (frontend).** The data pages are answered one at a time (see *Who waits for whom*), so switching quickly between
  pages used to queue the same large queries behind each other. The frontend keeps the last 64 answers keyed by case folder, data version, method and parameters, shows
  them at once, and joins an identical request that is already on its way. Any call that is not on the read-only
  list (`api.ts`) clears the cache; the data version changes when a case is opened, an analysis finishes, offsets
  or annotations change. While an analysis runs nothing is cached.
* **Alerts table layout.** One row per Hayabusa output line, small columns first. The exact output line is not
  copied into the database: `raw_off` / `raw_len` point at it in Hayabusa's output file (kept in the case's
  `hayabusa` folder) and `raw_sha256` proves it unchanged when it is read back (`alert.raw`, **Show line**).
  The event fields (Hayabusa's AllFieldInfo) live in `alert_fields`, read through the `alert_all_fields` view by
  the detail panel, cross-host links and the attack summary. Measured on a real 745-file case (745 files, 649,258
  detections): database 3.48 GB → 1.88 GB; loading the detections 150 s → 112 s; building links 140 s → 66 s;
  every API answer identical (`work/tests/compare_cases.py`, 58 calls on both layouts). Cases from older builds
  keep their layout (line and fields inside the alerts rows); the view and `alert.raw` read both.
* **Search index text analysis.** New cases index words up to 256 characters (`soc_text`: Tantivy's default
  analysis with a higher length limit), so SHA-1 and SHA-256 hashes are searchable; older indexes keep
  Tantivy's default, which drops words of 40+ characters.
* **Warm-up and memory-mapping.** Opening a case starts one background job at background CPU and disk priority:
  it folds a large leftover journal back, then reads the database file once from start to end so the pages'
  first queries find it in Windows' file cache (skipped when the file is larger than half the free memory,
  stopped when the case closes or an analysis starts). SQLite reads through a memory map on local drives.
* **Indicator search** (`pivot`). Mentions come from the search index (exact user / ip / host fields, or the
  value as a phrase over the event and detection text), counted per host and over time with index
  aggregations; the rules from the detections' ids grouped in SQL; roles from `conns`, `host_ips` and
  `processes`.
* **Database journal.** An analysis writes gigabytes through SQLite's write-ahead log; while they stay there every
  page read first looks through the log's index. The log is folded back and truncated at the end of every analysis
  (finalize step), in the background when a case is opened with a log over 64 MB left behind, and on exit (the
  window closing closes the case). `journal_size_limit` keeps a reset log at most 64 MB.

## Offline and security

* No network access at runtime except a threat-intelligence lookup the analyst starts. `update-rules` is never
  called; the header shows **Local · offline**. The web UI loads nothing from other hosts (checked by the e2e security
  tests on every page).
* **Local web server security (2.0).** The server binds to 127.0.0.1 only (a random free port, or a fixed one from
  `--port` / `launcher.json`, with a fallback when it is taken). Every start makes a new 256-bit session token. The
  launcher opens the browser on a one-time sign-in URL (`/auth?code=…`, 2 minutes, single use) that sets an HttpOnly,
  SameSite=Strict cookie for the page; the page then receives the token in its HTML and sends it in the `X-HG-Token`
  header with every API call. Requests with a foreign `Host` header (DNS rebinding) get 421, a foreign `Origin` 401,
  CORS preflights 403; no CORS headers are ever sent. The page's CSP allows only its own origin (`default-src 'self'`,
  no inline scripts, no frames). Downloads are single-use links that need the cookie. The launcher's control endpoint
  (hand-over to a second start, quit) needs a secret from `instance.json` and refuses browsers. The log keeps method
  names and timings only; paths in warnings are replaced by `<path>`. A restarted server invalidates old tabs: they
  show "This tab is no longer signed in" and never sign themselves in again.
* EVTX content is treated as data: never executed, never written to disk outside the case folder, HTML
  exports escape every value.
* Live collection exports with `wevtutil epl` into the case and analyses the copies.

## Provenance

Every case records the Hayabusa version and executable hash, release-zip hash, rules commit, rule-set hash,
rule options, custom/IOC rule sources, each Hayabusa run's exact arguments, exit code, output hash and
rule-parse-error count, and each input file's SHA-256. Every export embeds this block.
