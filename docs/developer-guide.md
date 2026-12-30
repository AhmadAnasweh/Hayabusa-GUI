# Developer guide

## Layout

```
Cargo.toml                 workspace
crates/core/               soc-core: everything except the window (see docs/architecture.md)
crates/server/             soc-server: HTTP on 127.0.0.1 + headless CLI (ingest, call, ioc-gen)
crates/app/                Tauri 2 shell → soc-app.exe, renamed to dist/Hayabusa GUI
frontend/                  Svelte 5 + Vite + TypeScript; e2e/ holds the Playwright GUI test
rules/soc-tool/            soc-tool's Sigma correlation rules (run by Hayabusa)
vendor/hayabusa/           pinned Hayabusa 4.4.0 (fetched and verified by scripts/fetch-hayabusa.ps1)
scripts/                   setup-toolchain, fetch-hayabusa, build, env
tests/detection/           parity + precision/recall scripts and results
tests/gui/                 GUI test runner, screenshots, results
docs/                      architecture, user guide, this guide, limitations, test report, findings, Defender log
work/                      datasets, cases, scratch runs (not shipped)
```

## Toolchain

`scripts/setup-toolchain.ps1` installs MinGit, Node LTS, Rust (MSVC) and VC++ Build Tools, verifying each
download's SHA-256 or Authenticode signature. Then dot-source `scripts/env.ps1` in each shell.

## Build

```
powershell -ExecutionPolicy Bypass -File scripts\build.ps1
```
The script:
1. stages vendor/hayabusa (fetched and verified if missing);
2. zips it into target/hayabusa-bundle.zip, which crates/app/build.rs embeds along with its SHA-256;
3. runs svelte-check and the vite build;
4. runs the core unit tests and the release builds;
5. writes dist/ with Hayabusa GUI, soc-server.exe, the licenses, the documents and SHA256SUMS.txt.

`-SkipBundle` reuses the zipped Hayabusa bundle (packing 5,000 rule files is slow on a hard disk). `-Out dist\next` builds somewhere else: the
script stops a Hayabusa GUI that runs from the folder it writes to, and that may be the one an analyst is working with. A running
exe can be renamed but not overwritten, so a new one can be put in place beside it.

Dev loop: `soc-server serve --static frontend\dist --case <case>` plus `npm run dev` in frontend/ (Vite
proxies /api to 127.0.0.1:8765).

## Tests

* `tests\e2e\run.ps1`: the end-to-end tests of the web app (Playwright, real mouse and keyboard, Chrome and Edge)
  against `dist\Hayabusa-GUI.exe`; `-Spec`, `-Project`, `-Grep`, `-Headless` narrow it down. `tests\e2e\run-parallel.ps1`
  runs two halves at once, each with its own instance (the clipboard specs must stay in one half). While working on the
  UI, `$env:HG_LAUNCHER='target\debug\soc-app.exe'` tests a debug build (`cargo build -p soc-app`, about 20 s).
  The specs of 2.2 (`v22-timeline`, `v22-app`) run on a made-up case without attack strings (`tests/e2e/lib/demo-case.cjs`);
  `$env:HG_ONLY_DEMO='1'` leaves out copying the large sample cases for them.
* `node tests\unit\themes.test.mjs`: the contrast of every text colour of every theme (`frontend/src/lib/themes.ts`).
* `cargo test -p soc-core`: unit tests (row parsing, rule-config injection, IOC rule rendering, field
  extraction, cross-host links and skew).
* `tests\run-all.ps1`: the full cycle. Build, ingest every dataset, `tests/detection/verify-parity.ps1`
  (tool vs Hayabusa vs vanilla Hayabusa), `tests/detection/precision.mjs` (precision/recall), then
  `tests/gui/run-gui-tests.ps1` (Playwright with screenshots, browser and Hayabusa GUI via WebView2 CDP).
* Desktop GUI run only: `tests\gui\run-gui-tests.ps1 -Case <case> -Mode desktop`. It starts Hayabusa GUI with
  `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222` and drives the same spec.
* **One GUI script against a separate test instance** (safe while the analyst's own Hayabusa GUI is open: own
  WebView2 profile and debug port, API trace, the analyst's Recent list and progress calibration put back
  afterwards): `tests\gui\run-gui-test.ps1 -Port 9400 -Shots <dir> -Script e2e\<script>.mjs [-Case <case>]
  -TestArgs @(...)`. Scripts in `frontend\e2e`: `app-nav.mjs` (fast page switching), `topo-window.mjs`
  (topology time window), `new-case.mjs` (New case form, SSD advice, guards, a real analysis), `pivot.mjs`
  (Indicator search; expectations in `tests\gui\expect\*.json`).
* **Synthetic data with known answers**: `tests\synthetic\plant_evtx.py plan.json <out>` copies real sample
  logs and replaces strings by planted values of the same length (fake IP, user, file, SHA-256, host names),
  recomputing the chunk checksums, and writes `ground-truth.json` (every record holding each planted value).
  `plan.json` builds the FAKELAB set from EVTX-ATTACK-SAMPLES; `tests\gui\expect\expect-fakelab.json` holds the
  answers Indicator search must give, alone or mixed into the NextronSystems evtx-baseline logs.
* **Database layout regression**: `tests\regression\compare_cases.py <soc-server.exe> <caseA> <caseB>` calls
  58 API methods on two cases of the same evidence (for example built by two versions) and reports any
  difference besides paths and timings.

### Which tests, when

| You changed | Run |
|---|---|
| Rust in `soc-core` | `cargo test -p soc-core --lib`, then the specs of the page |
| the web UI | `npx svelte-check` and `npx vite build` in `frontend/`, **then `cargo build -p soc-app`** (the launcher embeds the UI), then the specs of the page |
| a theme | `node tests\unit\themes.test.mjs`, then `-Spec v22-app -Grep Themes` |
| what stands on top of an alert (`keydata.ts`) | `node --test tests\unit\keydata.test.mjs`, then look at real events: every label must say what the value is |
| a list, a loader, the lanes of a timeline | `-Spec review` (late answers, exact lanes, Shift + click, keeping its place) |
| the keys, the selection, "Select all" | `-Spec v22-lists`; for large numbers `node work/check28/big.cjs <exe> verdict timeline` (334,000 made-up detections) |
| the help, the hints on the pages, a film | `-Spec v22-guides`, and `-Spec v22-app -Grep Help` |
| what the analyst marks, exports of the case | `-Spec v22-fixes`, `cargo test -p soc-core export` (every format must have phase, verdict and note) |
| a timeline template | `timeline-editing`, `v22-timeline` (no text outside its card, none over another, at full and half width), `copy-image` |
| before a release | everything, on the release build, in both browsers |

* The specs work on one of two cases. The public sample logs (40,653 detections) hold real attack commands. The made-up case
  (`tests/e2e/lib/demo-case.cjs`, 343 detections, an attack in twelve steps on five computers) holds none. `$env:HG_DATA='demo'` runs the behaviour
  specs (marking, search, timeline-editing, persistence, robustness, usability, sync) on the second one.
* **An antivirus that reads web traffic makes specs on the sample logs fail** ("no answer", status 499 in the trace), whatever the app does. That is
  not a bug to fix and not a block to get around: run them with its web protection paused by the owner of the computer, or use `HG_DATA=demo`.
* At most two runs at a time on 16 GB of memory (`-Slot a`, `-Slot b`: each with its own instance and cases). Runs that use the clipboard
  (search, marking, copy-image, scenarios, timeline-editing, v21-details) belong in the same one.
* A failed test leaves a picture and a trace in `work\e2e-output-<slot>`. Look at the picture even when the message seems clear.

## The demo GIF

`node scripts\demo\record.cjs` drives the real application on the public sample logs and saves one picture per frame;
`python scripts\demo\make_gif.py` (Pillow) turns them into `docs\media\hayabusa-gui.gif`. Record it again when the
pages it shows change.

## The moving pictures of the help

`frontend/public/assets/guide/<id>.gif`, one for each guide in `frontend/src/lib/guides.ts` (37), and `<id>.webp`, one still of it for people who switched
animations off. In this order:

1. `npx vite build` in `frontend/` (the films show what is in `frontend/dist`) and a server (`cargo build -p soc-server`, or `HG_SERVER=dist\soc-server.exe`);
2. `node scripts\demo\guides.cjs [id ...]` films them in the real application on the made-up demo case, three minutes for all with three workers
   (`HG_WORKERS`). A film that fails is named at the end. Never film a real case; folders of the computer that records are replaced in every picture, and a film
   stops when one is left;
3. `python scripts\demo\make_guides.py [id ...]` makes the GIFs and stills (Pillow). Only what changed from picture to picture is written, one palette for the
   whole film: about 230 KB each;
4. **look at them**: `python scripts\demo\gifsheet.py out.png <id>:4 ...` puts four pictures of each on one sheet. A film can run through and still show nothing (the card
   that opens below the edge of the picture, a menu behind a window);
5. `node scripts\demo\make_docs.mjs` writes [how-it-works.md](how-it-works.md) from the same guides;
6. `npx vite build` again, then the launcher.

Where they are shown: the hint on top of each page (`PageHint.svelte`, `hintFor` says which one, `prefs.hints` where it was closed), the start page
(`StartWay.svelte`), the help card and its gallery (`Guide.svelte`), empty pages, and **Show me how** (`<HowTo id="..." />`) in dialogs. The specs run with the hints
switched off (`fixtures.ts`), so that pages have their usual size; `v22-guides.spec` switches them on.

## A release

1. The version in `Cargo.toml` and `frontend/package.json`, the changes in `CHANGELOG.md`.
2. `scripts\build.ps1 -Out dist\next` (unit tests, release build), then the full end-to-end suite on that build (`$env:HG_LAUNCHER='dist\next\Hayabusa-GUI.exe'`), in both
   browsers, and [the report](../reports/TEST_REPORT.md).
3. `python scripts\shrink-screenshots.py`: new screenshots with 256 colours, 60 % smaller. `python scripts\demo\check_links.py`: every link in the documents.
4. The two programs from `dist\next` to `dist`, `scripts\dist-docs.ps1` (the documents beside the program, with links that work there; `build.ps1` does it, too), and
   `scripts\release-zip.ps1`, which prints the SHA-256 of the zip and of the program.

## Adding things

* **A page or a list that asks the server**: handle the answer that does not come. `catch (e) { failed = failure(e); }`, clear what belonged to the
  question before, and put `<NoAnswer {failed} onretry={load} />` in its place. A method that can take seconds on a large case goes into `HEAVY`
  in `api.ts`; one that only reads goes into `READ_ONLY` there and in `crates/server/src/lib.rs`. **Drop an answer that is not the latest**
  (`const my = ++seq; … if (my !== seq) return;`), and leave the page where it is when the same question is answered again.
* **A list of detections**: `pullRows({...})` and `selectStretch` from `lib/pull.svelte.ts` (pulling, Shift + click; rows that were never loaded come from
  `idsBetween`), the row under the mouse as an index with an effect that sets `app.hover` (**A** acts on it, also when the list changes below the mouse),
  `<AddButton {row} />`, and `alertMenu` on the right click. "Select all" is `selectAllOf` with the search behind the list, never the loaded rows. A list that
  can be moved through with the keys calls `byKeys()` (or **A** adds what lies under the resting mouse) and takes the focus from the clicked row, which goes away
  when the list scrolls. A double click opens the details everywhere. A part of what was meant must
  never pass for all of it: `notSelected(e)`.
* **A lane or a square of a detection timeline** is asked for with `requestFor`: a computer by name, everything else (users, "(no user)", correlations over
  several computers) by the ids of `timeline.ids`, which uses the same SQL as the chart.
* **Something the analyst writes** (marks, timeline, view settings): through `Case.own`. The data pages use `Case.db`.
* **Anything that changes the case database** begins with `store::begin`. Work that writes for longer than a few seconds commits in between and calls
  `Case::give_way`.
* **Reading a file that others may hold** (evidence, rules, settings): try again for a moment on the Windows errors 5, 32 and 33, then report it by name.
  One file must not end the work on all others, and an unreadable file is never an empty one.
* **A theme**: an entry in `frontend/src/lib/themes.ts` (its colours; `themes.test.mjs` says which text would be hard to read).
* **A guide**: an entry in `guides.ts` (its topic, and the pages it belongs to: the first guide of a page is its hint) and a film of the same id in
  `scripts/demo/guides.cjs`.
* **A button that makes something** (a case, an event, a file): the second click of a double click must not make another one. A flag that is set before the first
  `await`, and the button disabled while it runs.
* **A time range** may have only a start or only an end: ask `hasRange()`, write it with `rangeText()`.
* **A new timeline template**: a layout function in `frontend/src/lib/timeline.ts` (entries in, positioned shapes out)
  and its line in `TEMPLATES`; give every entry item a `hit` box. `timeline-editing.spec` checks all templates.
* **A new API method**: add it to `crates/core/src/api.rs::dispatch`. Both transports get it automatically.
* **A new entity or edge from an event ID**: `crates/core/src/extract.rs::extract`. Keep it to field
  mapping; never decide maliciousness there.
* **A new analyst-view link type**: `crates/core/src/links.rs::rebuild_links`. Every link must store its
  condition string, the fields used, a confidence level, the evidence uids and the clock-dependency flag. Add a
  case to `links::tests`.
* **A new cross-host detection**: write a Sigma correlation rule in `rules/soc-tool/`. In Hayabusa 4.4.0:
  * `aliases` is ignored;
  * a `group-by` field missing from the events puts everything in one group;
  * rules need `author` and `date`.

  Only group by fields that exist with the same name in every referenced rule (docs/hayabusa-findings.md).
* **A new Hayabusa version**: update the constants in `crates/core/src/lib.rs` and `hayabusa.rs`
  (version, zip and exe SHA-256, rules commit), plus `scripts/fetch-hayabusa.ps1`. Then run `tests\run-all.ps1`.
  Parity must pass before release.

## Invariants (enforced by tests)

1. Every Hayabusa output line is one alert row. No row is added or changed (`raw_sha256`).
2. Every non-correlation alert resolves to an indexed raw event with the same record ID, microsecond timestamp
   and event ID.
3. Compared with vanilla Hayabusa (same flags, pristine rules), no rule loses detections. Every extra
   detection is explained by a documented rule-configuration change.
4. Hayabusa reports zero rule-parse errors.
5. The GUI test's checks all pass, and no JavaScript error occurs during the walkthrough.
6. A log file counts as read only when its events are in the database and the index is committed.
7. The same evidence analysed twice adds no detection twice (`verify.parity` passes).
8. A settings file that cannot be read is never written over.
9. What the analyst added by hand is marked as such in every full export.
10. A case in which Hayabusa did not run to its end says so on every page, until it has.
11. An older answer never replaces a newer one, and a number in a menu is the number of detections the menu acts on.
