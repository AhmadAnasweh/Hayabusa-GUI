# Hayabusa GUI 2 — test report (2.2.0)

## 2.2.0, the released build (2026-12-31)

**Complete run on the release build** (`Hayabusa-GUI.exe` SHA-256 `b100245a…0abba39a`), the real Chrome and Edge, real mouse and keyboard: **434 passed, 0 failed**. 251 on made-up data, 165 on the public sample logs with real attack commands, 14 for starting, quitting and copying pictures, 4 for speed and endurance. What is skipped in one row is tested in
another: closing and restarting the program once and not per browser, raw events with real log files. The 72 unit tests of the program and the 6 of the interface passed, too.

| What | Chrome | Edge |
|---|---|---|
| what this build corrects, and the moving pictures (made-up case) | 19 passed | 19 passed |
| arrow keys, selection, "Select all" (made-up case) | 15 passed | 15 passed |
| everything else that is new since 2.1 (made-up case) | 55 passed | 55 passed |
| marking, search, timeline editing (made-up case) | 21 passed, 1 skipped | 21 passed, 1 skipped |
| persistence, robustness, usability, sync (made-up case) | 17 passed | 14 passed, 3 skipped |
| timeline editing, details, marking, search, scenarios (public sample logs) | 37 passed | 37 passed |
| timelines, edge cases, data correctness, security and more (public sample logs) | 47 passed | 44 passed, 3 skipped |
| copying the timeline as a picture (visible window) | 2 passed | 2 passed |
| start, single instance, quit, crash, two copies | 10 passed, 10 skipped | |
| speed and 30 minutes of endurance, 569,142 detections | 4 passed | |

**Speed and endurance** (569,142 detections). The first results are on the screen after 1.1 s. A search takes 49 ms for the person at the screen (at most 122); the build before: 48
(at most 122). Right after an hour of other tests, with the case no longer in Windows' file cache: 133 (at most 670). Scrolling and dragging: 95 of 100 frames within 14 ms. In 30 minutes with 829 rounds of searching, scrolling, marking and changing pages, while other tests ran beside it, the page did not keep growing (between 17 and
99 MB). The working set of the program rose to 824 MB and fell back to 110: it also counts pages of the case files that Windows maps in and takes back when it needs the memory. What the program itself
keeps was measured separately, in 146 of these rounds: between 23 and 39 MB, without growing (`work/check30/mem.cjs`).

**From 2.0.1 and 2.1.0 to this build.** A case and the settings made with each of the two published versions were opened here (`work/check30/upgrade.cjs`): marks with phase, verdict, note and title, an entry added by
hand, notes on the phase boxes (since 2.1), a saved view, the notes of the case, a tagged process, an escalated alert, the light theme, a saved search and an own phase. All of it is there, also on the
Annotations page and in the export, and every page opens.

**The antivirus.** During this run Windows Defender was active; Kaspersky was registered as switched off, but its web protection still put its scripts into the pages. No answer was blocked and
nothing was put into quarantine, also not with the real attack commands of the sample logs.

**What had to be repeated.** Up to three parts ran at the same time on one hard disk. One test read a mark right after the click, while the disk needed 1.6 s to save it: the test waits for it
now. Another one waited 20 s in vain for the list of devices while the next part copied its cases (searches that take 7 ms took 2,300 in that minute). Both parts were repeated in full and passed.

**The pictures** of this run are in `reports/screenshots/`, stored with 256 colours to keep the repository small. In a part of them small coloured dots, such as those of the severities in the
legend, have shifted in hue by that; the program shows them right (`scripts/shrink-screenshots.py` keeps them now).

**What it is about.** The three builds before were never published. For the release the program was to be full of moving pictures, and it was to be checked once more. The
check read what no test covers and tried every suspicion on the installed third build first; only what went wrong there counts. Then 1,241 random clicks, drags and
keys on all pages of the release build, in both browsers (`work/check30/monkey.cjs`: no exception, nothing left over after Ctrl+Z), and every new page and all 37 films were looked at.
(Scripts in `work/` are single checks and not part of the repository.)

| # | What was wrong | Since | Root cause | Fix |
|---|---|---|---|---|
| 103 | **Phase, verdict and note of a detection were in no export of the case**: HTML, PDF, Word, CSV and JSON had an empty column | 2.0 | the marks had moved to a table of their own, the exports went on reading the old one; no test looked for a mark in an export | read from the marks; a unit test exports all formats and looks for them in each |
| 104 | **The Annotations page said "Nothing tagged yet"** while the number beside it in the sidebar counted the marked detections | 2.0 | the same | lists marks and tags together, one kind at a time, and follows every change |
| 105 | The IOC list left out processes tagged as suspicious in the process tree | 1.x | it asked only for tags given in the entity graph | both, and the hashes from whichever of the two records of a process has them |
| 106 | **A case called "Incident #4471" could not be exported as PDF**: two minutes, then an error | 1.x | in the address of a file everything after # is a place inside the page | the address is encoded |
| 107 | A double click on "Add to the timeline", or Enter pressed again while the case was busy, saved a custom event twice | 2.0 | nothing remembered that it was being saved | once, and the button says so |
| 108 | An alert that was escalated or acknowledged on the Alerts page had no status on the page of its device, and the other way round | 2.0 | each page had its own copy of the groups | one place for what was changed since the data was read |
| 109 | **After a query with a mistake in it the rows further down never came** ("loading…"), on Search and in the alert list of the Hayabusa Timeline | 2.0 | the list before stayed, but its further rows were asked for with the wrong query | with the query behind the rows on the screen |
| 110 | A double click on "Create case" ended in an error message although the case had been made | 2.0 | made twice | once; the same for opening, importing and starting an analysis |
| 111 | A time range with only a start or only an end: "Whole case (no range selected)" on the summary with 110 of 343 detections, no way to switch it off in the exports, not offered in the topology, the indicator search and the raw events | 2.0 | seven places asked only for the start | one question for all (`hasRange`) |
| 112 | The first time a case was opened, its lists were empty without a word, and the number in the header jumped (29 %, 100 %, 29 %) | 2.0 | a percentage taken for a number of detections | the lists say what is being prepared and how far it is |
| 113 | **Visits of a web server were called "successful logons"** by the starting points of the indicator search and in the list of the threat intelligence, which looks addresses up in that order; the page of a device marked every visitor | 1.x | #65 had been corrected in two of five places | in all; one definition |
| 114 | **Network topology: the line from a computer to grouped internet addresses opened with 0 events** (the line itself said 96) | 1.x | an address counted as "with successful contact" only when connections came from it | in both directions, with the filters of the drawing; a unit test compares every line with its panel |
| 115 | "Raw events" on the Search page opened a list of detections | 2.0 | the old search page inside the new one began with its first tab | it opens the events |
| 116 | A blocked or failed answer left the data of the question before in its place: raw events, the lists of the indicator search, the panel of a connection | 2.0 | #74 had been corrected on nine pages, and these are parts of pages | cleared, with the reason and *Try again* |
| 117 | Raw events: "searching…" for ever after a mistyped time | 1.x | the search on its way was given up before the time was read | read first |
| 118 | Network topology: "@internet-ok" as the title of a column and in the panel | 1.x | the internal name of the group | its readable one |
| 119 | "Load 10 older" pressed twice could show the shorter list; "Last 24 hours" could count back from the end of the case opened before | 2.0 | late answers, as #82 | the latest question counts |

New: `v22-fixes.spec` (13 tests; the first eight were run on the third build first and all failed there), `v22-guides.spec` (6 tests: every page has its film until it is closed
there, in every window; room for the page at four window sizes; gallery, dialogs, animations switched off, contrast), one test of the raw events in `search.spec` (the view had
none), four unit tests of `soc-core`.

---

## 2.2.0, third build (2026-12-28, evening)

**Complete run on the release build** (`Hayabusa-GUI.exe` SHA-256 `ab02a6b0…fe26f237`), the real Chrome and Edge, real mouse and keyboard: **394 passed, 0 failed**. 213 on made-up data, 163 on
the public sample logs with real attack commands, 14 for starting, quitting and copying pictures, 4 for speed and endurance. Skipped are repetitions only: closing and restarting the program is tested once and not per browser.

| What | Chrome | Edge |
|---|---|---|
| the three requests: arrow keys, selection, "Select all" (made-up case) | 15 passed | 15 passed |
| everything else that is new since 2.1 (made-up case) | 55 passed | 55 passed |
| marking, search, timeline editing (made-up case) | 21 passed | 21 passed |
| persistence, robustness, usability, sync (made-up case) | 17 passed | 14 passed, 3 skipped |
| timeline editing, details, marking, search, scenarios (public sample logs) | 36 passed | 36 passed |
| timelines, edge cases, data correctness, security and more (public sample logs) | 47 passed | 44 passed, 3 skipped |
| copying the timeline as a picture (visible window) | 2 passed | 2 passed |
| start, single instance, quit, crash, two copies | 10 passed, 10 skipped | |
| speed and 30 minutes of endurance, 569,142 detections | 4 passed | |

**Speed and endurance** (2026-12-29, web protection paused; first complete run since 2.0). The page is drawn after 0.9 s and shows its first results after 1.0 s. A search takes
48 ms for the person at the screen (at most 122), measured by the page's own clock; 2.1.0, the second build and this one are equally fast (39, 42 and 41 ms, `work/check28/search_speed.cjs`). Scrolling
and dragging: 95 of 100 frames within 14 ms. In 30 minutes with 733 rounds of searching, scrolling, marking and changing pages neither the page (between 47 and 98 MB) nor the program (between 99
and 113 MB) kept growing. Up to now this test had measured the steps in which the test tool looks (0.1, 0.25, 0.5 s) instead of the search: 900 ms for one of 41. The slow values of 2026-12-26
came at least partly from that, and not only from the antivirus.

**With and without the antivirus.** The run of 2026-12-28 had Kaspersky active: of the 163 tests on the sample logs 62 failed, 60 of them because an answer was blocked (the recorded traffic of
each shows it, and the page said so in its place), two because of mistakes in the tests (one counted the marks while the seventh was still being saved, one answered a request that was already
closed; both corrected). On 2026-12-29 the owner of the computer paused the web protection, and all 163 were run again on the same program: 162 passed at once; one in Edge was blocked when the
protection came back by itself after a quarter of an hour, and passed when it was repeated. The numbers were compared without a browser, too: 40,653 of 40,653 detections, every severity equal to
Hayabusa's raw file, every line once, every detection with its event.

**What it is about.** Three requests of the user: go through the events of a detection timeline with the arrow keys, let go of the selection on the Search page
once something is on the timeline, and "Select all" that takes all. Each became a test in the way a user meets it (`v22-lists.spec`), and the first 12 of these tests all failed on the
second build before anything was changed.

| # | What was wrong | Root cause | Fix |
|---|---|---|---|
| 95 | On a detection timeline **↓ and ↑ moved an outline, the details stayed** on the first event, and after about 20 rows the keys did nothing at all; after a click on the chart they never did anything (since 2.1) | the keys only moved the mark; the row that had been clicked, and with it the keyboard focus, leaves the page when the list scrolls | the keys open the next event wherever the last click was, unless it was in the details; the server finds the row of an event that was opened on the chart |
| 96 | The arrow keys of the alert list on the Hayabusa Timeline stopped after some rows (since 2.0) | the same focus | the list takes the focus |
| 97 | **A** pressed after the arrow keys added another alert than the one on the screen: the one under the resting mouse (since 2.2) | A asked for the row under the mouse first | after the keys the selected one counts, until the mouse moves |
| 98 | An event opened on the chart, the mouse moved into its details, **A**: the event that had been clicked in the list before went onto the timeline (since 2.2) | a click on the chart opened an event without selecting it | the event that is open is the selected one |
| 99 | **"Select all" was a part**: the box in the header of the Search results took the rows on the screen (31 of 343), the lists of the timelines 5,000, Search 200,000 | limits from the first version; the box was made for what is visible | all of them, up to a million |
| 100 | Ctrl+A on the Search page marked the text of the page | nobody handled it there | it selects every result |
| 101 | On the Search page alerts stayed selected after they had been put on the timeline; and it said "1 selected" when an event had only been clicked on a timeline before, with nothing highlighted | meant for the next step, but in the way there; a click on another page counts as a selection everywhere | nothing stays selected after adding; a single event clicked on another page is no selection on Search |
| 102 | The question before thousands go onto the timeline promised that Ctrl+Z takes them off again; it took off the first 10,000 | a limit of the undo | all of them |

**All, at the size of a large case.** 334,000 made-up detections, Chrome on the hard disk (`work/check28/big.cjs`), the second build beside the third:

| Step | second build | third build |
|---|---|---|
| Search: Select all | 200,000 selected, the page stood still for 0.35 s | **334,000** selected, 0.04 s |
| one of them taken away with its check box | 0.34 s | 0.06 s |
| the mouse over the chart, each movement | 0.15 s | 0.06 s |
| Detection timeline: Select all | 5,000 selected | **334,000** selected |
| a verdict on all of them | refused ("at most 200,000") | 8 s, the page stood still for 0.25 s at most |
| one Ctrl+Z | the first 10,000 | all 334,000 in 7 s |
| all of them onto the timeline (asked first) | refused | 8 s, nothing stays selected |

New: `v22-lists.spec` (15 tests, both browsers), one more check in the unit tests of the search index (the place of a detection in every order).

---

## 2.2.0, second build (2026-12-28)

**Full run on the release build** (`Hayabusa-GUI.exe` SHA-256 `312a1dc6…b66aa51a`), the real Chrome and Edge, real mouse and keyboard, with the antivirus' web
protection paused by the owner of the computer, so that nothing was blocked: **287 passed, 0 failed**.

| Browser | What | Result |
|---|---|---|
| Chrome | timeline editing, details, marking, search, scenarios (public sample logs) | 36 passed |
| Chrome | timelines, edge cases, sync, usability, data correctness, persistence, robustness, security (public sample logs) | 47 passed |
| Chrome | everything new in 2.2 and what the review found (made-up case) | 55 passed |
| Edge | as above | 36 passed |
| Edge | as above | 44 passed, 3 skipped |
| Edge | as above | 55 passed |
| Chrome, visible window | copying the timeline as a picture | 2 passed |
| Edge, visible window | copying the timeline as a picture | 2 passed |
| both | start, single instance, quit, crash, two copies | 10 passed, 10 skipped |

Skipped are repetitions only: closing and restarting the program is tested once and not per browser. Not repeated for this build: `performance.spec`
(569,000 synthetic detections, 30 minutes).

Before that: 67 unit tests of `soc-core`, 1 of `soc-server`, 5 of the labels, 682 colour pairs of the themes, type check of 153 files: all pass.

**What the review of the first build found.** The first build had passed every test there was, except the ones an antivirus had blocked. With the web protection
paused by the owner of the computer, one of those failed for a reason of its own (#89). Then all changes since 2.1 were read, and every suspicion became
a test that had to fail on the first build before it counted (`review.spec`: 0 of the first 15 passed there; 0 of the 6 that were added for #91 to #94 on the build before their fix):

| # | Bug | Root cause | Fix |
|---|---|---|---|
| 75 | **"Save note" in the details of an alert saved nothing** (since 2.0) | leaving the field put the saved text back, and the click on the button leaves the field; no test had used that field | a text typed since is never replaced |
| 76 | What was being typed in the details was lost when something changed in another window | the panel cleared itself and read everything again | the same detail stays and takes over only what is new |
| 77 | The details of a process or connection never showed their annotation, and saving again overwrote it | the server did not send it | it does |
| 78 | A note on a connection could stand on another connection after the next analysis | connections are numbered anew every time | the note follows the hosts, account and evidence |
| 79 | **A case in which Hayabusa had been stopped looked like logs without findings**, and "Read the events now" took the last hint away | nothing remembered that the detections had not arrived; a Hayabusa that ends with an error was a line in the log | the case keeps the reason until Hayabusa has run through, says it on every page and offers to analyse again |
| 80 | A mark at the wrong moment ended the whole analysis ("database is locked") | SQLite refuses a transaction that has read and wants to write after another connection wrote | every change takes the write lock when it begins |
| 81 | Marks waited until all detections were loaded, and were refused on large cases | one transaction for all of them; and the next change had to fold back the journal | a commit every 2.5 s, the analyst goes first, the journal is folded back in the background |
| 82 | **An older answer replaced a newer one**: 192 detections drawn where there were 48, the processes of another computer, an alert missing on the timeline | since 2.2 the page opened last is answered first; seven pages did not check whether an answer was still wanted | they do |
| 83 | "Add all 2 to the timeline" on *Cross-host correlations* added all 5 of the period; 31 of 39 user lanes of the sample logs counted something else than the chart (since 2.1) | these lanes are no value of a field; the request left the lane out, or searched for the name anywhere in the event | asked for by their ids, with the query of the chart |
| 84 | Shift + click selected 400 of 3,000 rows, silently (since 2.0) | only rows that had been loaded | all of them; a part that cannot be read is said, and nothing is selected |
| 85 | **A** added an alert that was no longer on the screen | the row under the mouse was remembered when the mouse entered it | looked up when the list changes |
| 86 | On top of an alert the file an antivirus found was called "Service runs", a stolen file "Registry key"; 14,263 of 14,274 failed logons did not say why | fields with the same name mean different things in different events; Hayabusa writes the reason in words | the event decides; checked over all 40,653 detections of the sample logs |
| 87 | A change in another window threw every list back to its top and the timeline out of its zoom (since 2.0) | every answer counted as a new list | the same question again leaves the page where it is |
| 88 | The process tree jumped back to the process it was opened with | opened again with every answer | once |
| 89 | The first page of an older case took 22 s on a hard disk, 14 s in 2.1 | its baseline rules were calculated at the same moment | afterwards; and the database is read in one go first: 5 s with opening the case, 17 s before |
| 90 | Two selections of the same size could show each other's detections | the search cache compared the first 64 | all of them |
| 91 | **Ctrl+Z pressed right after a change took back the change before it**, or found nothing; a step the server refused was lost; "Undo" in an older message took back the newest change | the step was known only after the answer; it was taken off the list before it was done | changes keep their order, an undo waits for the change it means, a refused step stays, a message loses its button |
| 92 | The status of an alert, case notes, "Save as default", closing a case and four more actions failed without a word | nobody caught the error | they say so, and whatever is forgotten is caught in one place |
| 93 | The report named the target of a note by its number ("alert 123") | the readable name was only in the app | one query for both |
| 94 | **A mark could land in another case**: on its way while a second window opened that case, or made on a row of the case before that was still on the page | a change did not say which case it was made for; the page on the screen kept its rows until the new answer came | every change names its case and the server refuses it when that is no longer the open one; the page starts afresh with the case |

Killed in the middle of loading (14,512 of 26,290 detections in the database), the case says that detections are missing; analysed again it has 26,290, none
twice.

New: `review.spec` (21 tests, both browsers), `keydata.test.mjs` (labels), five unit tests in `soc-core`.

---

## 2.2.0, first build (2026-12-26)

**Full run on the 2.2.0 release build** (`Hayabusa-GUI.exe` SHA-256 `d8a2cfa7…41c3fcc5`), the real Chrome and Edge, real mouse and keyboard:

| Run | Chrome | Edge |
|---|---|---|
| New in 2.2 (`v22-timeline`, `v22-app`), on a made-up case | **34 of 34** | **34 of 34** |
| Behaviour of everything from before (editing, marking, search, persistence, robustness, usability, sync), on the same case | **38 of 38** | **35 of 35** (3 run once, in Chrome) |
| On the public sample logs (timelines, edge cases, sync, security, details, scenarios, data) | 43 of 49, 6 without an answer | 42 of 49, 7 without an answer |
| Copy image, with the real Windows clipboard | **2 of 2** | **2 of 2** |
| Launcher | **10 of 10** (browser-independent tests run once) | |
| Unit tests (`soc-core`, `soc-server`), themes | **63 of 63** (1 ignored as before), 682 colour pairs without a problem | |

**"Without an answer":** the antivirus of the test computer reads web traffic and replaces answers that hold real attack commands (status 499
in the recorded traffic). It was paused for 50 minutes that morning. Every one of these tests passed then in Chrome, and six of the
seven in Edge, on builds of the same day; they could not be repeated on the final build. What they compare was asked from the final program without a browser: 40,653 detections, the same number at every
level as in Hayabusa's own file, every line once, every detection with its event.

The behaviour specs can run on either case since 2.2 (`HG_DATA=demo`, `tests/e2e/lib/data.ts`), so that an antivirus does not decide
what can be tested. Speed on 569,142 detections equals 2.1.0 (timeline 1.6 s, search 0.1 s, asked from both programs in turns); the
browser measurements of 2.0.1 (§6) were not repeated under the traffic inspection.

What 2.2 added, and what checks it with a real mouse and keyboard:

| Item | Spec | What is checked |
|---|---|---|
| Cases whose events were never read | `v22-app.spec` | the state 2.1 left behind (detections, no events) is said on every page; one click reads the events without running Hayabusa again; events, processes and connections as in a fresh analysis, every detection finds its event; the same folder analysed once more adds nothing twice |
| Blocked files | `v22-app.spec`, unit test | a rule file that cannot be opened is left out and named; a log file held locked by another program too, and is read when the folder is analysed again; a log that changed since the analysis is not mixed into it |
| What an alert says | `v22-app.spec`, `v22-timeline.spec` | command, program and user on top and largest, the rule and its files last and closed; also in an opened row of Search and on the Alerts cards; "Show in process tree" selects the process between its parents and children |
| Selecting many | `v22-timeline.spec` | hold and pull in the alert list, the lists under both detection timelines and Search; up, down, with Ctrl, Escape, over rows not loaded yet (342 rows); the box over the markers of both detection timelines (Ctrl + drag, Select events); right-click with and without a phase; A and Shift+A (also with an Arabic layout), the +, pulled onto the timeline; the time range as a whole |
| Double click | `v22-timeline.spec` | shows the details in the list and on the graphic, adds nothing |
| Small note | `v22-timeline.spec` | at most 24 px high, bottom centre, gone within 4 s, Undo |
| Custom events | `v22-timeline.spec` | every field, wrong input, their place in time, editing, undo; "added manually" in the full HTML, CSV and Markdown export; from a detection timeline at the time under the mouse |
| Half a window | `v22-timeline.spec` | no movement at 12 window / split sizes and at 9 heights around the point where a scroll bar comes and goes; every button visible and free at 4 sizes; all 8 templates and every option with the mouse at full and half width: no entry over another, no text outside its card or over another text |
| Themes | `v22-app.spec`, `themes.test.mjs` | 11 themes on 7 pages: contrast of every visible text (WCAG AA), applied at once in a second window, kept after a reload; T, "Same as Windows", keyboard |
| Help | `v22-app.spec` | 19 moving pictures load and move; the guide of the page first; the page stays usable beside it; F1; the first-start tour |
| Answers that do not come | `v22-app.spec` | the request of each of nine pages blocked in turn: nothing of the answer before stays, the reason stands in its place, the timeline says that it is saved, *Try again* brings the answer |
| Large cases | `cargo test`, `work` scripts | marks, timeline and settings answer while a page holds the shared database connection |
| Many windows | `v22-app.spec` | ten at once load; closing the one that holds the live connection loses nothing |

The flicker was measured before and after with a separate script: the 2.1 page moved by itself at 17 of 68 window sizes around a
fitting graphic (up to 53 size changes in 0.7 s) and at 3 of 37 sizes in normal use; 2.2 at none.

Bugs found and fixed for 2.2 (numbering continues the 2.1 table):

| # | Bug | Root cause | Fix |
|---|---|---|---|
| 58 | **Process tree, devices, topology and anomaly pages empty; "raw event not found"** | one rule file blocked by an antivirus ended the first analysis before it read an event; the second skipped every log file as "already in the case" | blocked files are skipped and named; a log file counts as read only when its events are in the case; one-click repair |
| 59 | **The Hayabusa Timeline flickered in half a window** | the graphic was scaled by the width beside the scroll bar, which came and went with it; and the page redrew every 3 seconds because an unchanged status counted as a change | scaled by the outer width; only changes count |
| 60 | **Settings, saved searches and history could be lost** (since 2.0) | a settings file that could not be read for a moment counted as empty, and the next change was written back without the rest; two windows saving at once lost one change | retried, then an error instead of "empty"; one change at a time; tested with a file held by another program |
| 61 | With six or more windows every page hung at "loading" (since 2.0) | a browser opens at most 6 connections to one address, and each window kept one for live changes | one window holds the connection for all |
| 62 | A change made while a window was loading was missed; a page picked meanwhile was replaced by the last one | the live connection was opened last; the last page was opened after everything else | connected first; the server's change numbers show what was missed |
| 63 | Analysing a folder twice listed every detection twice | detections were only added | compared with what is there (rules behind a correlation get a new random ID from Hayabusa in every run) |
| 64 | Anomaly dashboard empty for collections of a few days | the baseline needed 6 to 8 active days | hour by hour for such hosts |
| 65 | Devices and anomalies called visitors of a web server "logged on" | Sysmon network events carry a user name | only logon events count |
| 66 | The menu closed on the diagonal way to its phases | every entry crossed closed the submenu | it stays while the mouse heads for it |
| 67 | An entry dropped a little below the last one of a kill-chain column, or between two boxes, did not move | only the exact area counted | the nearest box or column |
| 68 | A process that Sysmon and the Security log both recorded stood in the tree twice | two records | one line |
| 69 | One log file that could not be opened (held by an antivirus or another program) ended the whole analysis | the first error stopped the hashing step | the file is left out and named with the reason; found by asking what else can fail like #58 |
| 70 | Marks (◆) of a list on another page shone through the page in front | "visible" inside a hidden page | inherited; found by eye in a test's picture |
| 71 | Two calculations of the baseline rules at the same time (an old case brought up to date while its evidence is read) listed every finding twice | old findings were deleted at the start and new ones written at the end | one step, one at a time; found by comparing two copies of a real case |
| 72 | An export could do nothing at all on a busy computer | the temporary link of a download was withdrawn after 4 seconds, before a browser with a slow disk and an antivirus had begun | two minutes; found as one failed download in a parallel run |
| 73 | On a large case, marking and the timeline waited behind the pages that were still loading (since 2.0) | one database connection for everything, and at most six requests open in a browser | the analyst's work has its own connection; big queries go two at a time, the page opened last first. On a real case of 334,000 detections and 1.06 million events, "A" right after a walk through ten pages: 0.16 s instead of 1.5 to 2 s |
| 74 | **A search that the antivirus blocked showed the results of the search before it** ("Level:crit", 6,202 low ones); a blocked timeline looked empty | the message was a note that went away; the page kept what it had | every page clears what belongs to another question and says in its place why there is no answer, with *Try again* |

---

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

