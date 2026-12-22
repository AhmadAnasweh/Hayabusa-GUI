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
5. writes dist/ with Hayabusa GUI, soc-server.exe, the licenses and SHA256SUMS.txt.

Dev loop: `soc-server serve --static frontend\dist --case <case>` plus `npm run dev` in frontend/ (Vite
proxies /api to 127.0.0.1:8765).

## Tests

* `tests\e2e\run.ps1`: the end-to-end tests of the web app (Playwright, real mouse and keyboard, Chrome and Edge)
  against `dist\Hayabusa-GUI.exe`; `-Spec`, `-Project`, `-Grep`, `-Headless` narrow it down. `tests\e2e\run-parallel.ps1`
  runs two halves at once, each with its own instance (the clipboard specs must stay in one half). While working on the
  UI, `$env:HG_LAUNCHER='target\debug\soc-app.exe'` tests a debug build (`cargo build -p soc-app`, about 20 s).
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

## The demo GIF

`node scripts\demo\record.cjs` drives the real application on the public sample logs and saves one picture per frame;
`python scripts\demo\make_gif.py` (Pillow) turns them into `docs\media\hayabusa-gui.gif`. Record it again when the
pages it shows change.

## Adding things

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
