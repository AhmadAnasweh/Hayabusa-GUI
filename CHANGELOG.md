# Changelog

What changed for the person who uses Hayabusa GUI. The numbered bugs with their causes are in
[reports/TEST_REPORT.md](reports/TEST_REPORT.md); how things work inside is in [docs/architecture.md](docs/architecture.md).

## 2.2.0 (2026-12-31)

### Moving pictures everywhere
* **Every page explains itself.** On top of it a short moving picture shows what can be done there, with the steps beside it, until you press **Got it**. *Not on any
  page* switches all of them off, the settings bring them back.
* **37 films** instead of a manual: **F1**, **? Help** or **Show me how**. The card stays beside your work while you follow it; larger (⤢) it is a gallery of all of them,
  by what they are about, with a search ("What do you want to do?").
* The start page shows the way from a folder of logs to the report in five pictures. Empty pages and the dialogs (rules, export, custom event) have **Show me how**.
* Somebody who switched the animations of Windows off sees still pictures on the pages.
* All of them with their steps: [docs/how-it-works.md](docs/how-it-works.md).

### Cases that were half empty
* **An analysis no longer stops at one blocked file.** An antivirus that would not let anybody open a single rule file ended the whole
  analysis before it had read an event, and the next one skipped every log as "already in the case": detections, but no process
  tree, no devices, no network topology, no anomalies, and "the raw event for this detection was not found". Rule files and log
  files that cannot be opened are now left out and named on the case page; everything else is analysed.
* **Read the events now**: such a case says so in a yellow bar above every page, and one click completes it. Hayabusa does not run again;
  marks and the timeline stay.
* **A case without detections never looks like clean logs.** When the analysis or Hayabusa itself was stopped (an antivirus ended it, the program
  was closed), every page says that detections are missing and why, and **Analyse again…** completes the case.
* The same folder analysed twice no longer lists every detection twice.

### Alerts
* The details begin with **what happened**: the command, the program, the user, highlighted; why a logon failed. The rule, its ID and its files are at the
  bottom. The same in an opened row of Search and on the cards of the Alerts page.
* **Show in process tree** leads from an alert to its process, between its parents and children. A process that Sysmon and the Security log
  both recorded is one line.
* **↓ and ↑ go through the events of a detection timeline** with their details open, also when the first one was opened on the chart. Hold the key to run through many.
  After a click **in the details** the arrows scroll the details; a click anywhere else brings them back.

### Onto the timeline
* **Hold the mouse and pull over the rows** to select many detections, in every list. On the Detection timeline and the Custom Sigma timeline
  pull a box over the markers (Ctrl + drag, or **Select events**).
* **Right-click** adds them, with a phase or without one. Also **A** and **Shift+A** for what is under the mouse, the small **+** of a row, or pull
  the rows onto the graphic.
* **"Select all" means all**, not the rows on the screen or the first 5,000, and **Ctrl+A** does it on the Search page, too. Hayabusa GUI asks before
  more than 2,000 detections go onto the timeline, and one **Ctrl+Z** takes back all of them.
* On the Search page nothing stays selected once something was put on the timeline.
* **Changed:** a double click shows the details. It no longer adds anything.
* A very small note at the bottom says what was added, with **Undo**.
* **Custom events** (**+ Custom event** or **C**): a mail, a call, an entry of the firewall, with time, computer, user, command, address, severity and
  source. The full export says that they were added manually and are not from the log files.
* The timeline works in **half a window**: no flicker, every button reachable, *Two sides* and *Table* adapt. **fit to window** draws it as wide
  as its panel; copied pictures keep their own width.

### Reports and annotations
* **Phase, verdict and note of a detection are in every export of the case** (HTML, PDF, Word, CSV, JSON). Since 2.0 they were missing in all of them, without a word.
* **The Annotations page lists them**, newest first, together with the tags of processes, events and connections; one kind at a time, with the menu of the right
  mouse button. Since 2.0 it said "Nothing tagged yet" while the number in the sidebar counted them.
* The IOC list has the hashes of processes that were tagged as suspicious in the process tree.
* A case with a # in its name ("Incident #4471") can be exported as PDF. Before, it tried for two minutes and gave up.
* The list of annotations and the reports name what a note belongs to ("process: C:\Temp\a.exe @ FS01" instead of its number).

### Look
* **Eleven themes**: Windows 11 dark and light, Glow, Captured motion, Flow, Sunrise, the two looks of before, Carbon, and two high-contrast
  ones. **Same as Windows** follows the system, **T** switches light and dark. New installations start with Windows 11 dark.

### With an antivirus that reads web traffic
* A blocked answer says so **in its place**, with **Try again**. Before, the results of the previous search stayed under the new query, and a blocked
  timeline looked empty.

### Faster and safer
* Adding to the timeline, the lists and the settings no longer wait for pages that are still calculating. On a case with a million events
  "A" takes 0.16 seconds in that situation instead of 1.5 to 2.
* **Faster on a hard disk**: opening a case of 40,000 detections and its first page takes 5 seconds.
* **Settings, saved searches and history can no longer get lost.** A settings file that could not be read for a moment counted as empty, and
  the next change overwrote the rest (since 2.0).
* Any number of windows can be open. The sixth one used to leave every page at "loading" (since 2.0).
* An export on a busy computer could do nothing at all.
* The first time a case is opened, the lists say that its detections are being prepared, and how far that is. The number in the header no longer jumps.
* The anomaly dashboard works for collections of a few days (compared hour by hour).

### Corrected
* **"Save note" in the details of an alert saved nothing** (since 2.0): the text vanished with the click. What you are typing stays when something changes in another
  window. The details of a process or a connection show the note that is already there. A note on a connection stays on that connection after another analysis.
* **A mark made while an analysis was running** could end the whole analysis ("database is locked"), or had to wait until all detections were loaded.
* **Late answers.** Zooming or changing a filter quickly could leave the answer to an older question on the page.
* **The menu of a lane** of the detection timelines counted and added more than the lane holds, when it was a user, "(no user)" or "Cross-host
  correlations": everything of that period.
* **Shift + click** over a long list selected only the rows that had been loaded (400 of 3,000), without a word.
* **Ctrl+Z pressed right after a change** takes back that change, not the one before it. An undo that could not be done stays, to be tried again.
* **Two windows, two cases**: a mark, a note or an analysis that was on its way when another window opened another case could land in that one. It is
  refused now, with the name of the case it belongs to.
* **What could not be done says so**: the status of an alert, case notes, "Save as default" and closing a case failed without a word.
* **Double clicks**: a custom event was saved twice, and "Create case" ended in an error message although the case was there.
* **The status of an alert** (acknowledged, escalated) was not the same on the Alerts page and on the page of its device.
* **After a query with a mistake in it** the list before stayed, but its further rows said "loading…" for ever. The same in the alert list of the Hayabusa Timeline.
* **A time range with only a start or only an end** counted as "Whole case" on the summary, could not be switched off in the exports, and was not offered in the network topology.
* **Network topology**: the lines from a computer to grouped internet addresses opened with 0 events, and the matrix called such a group "@internet-ok". The panel of a
  connection never shows the numbers of the one that was clicked before.
* **"Raw events" on the Search page** opened a second list of detections. It opens the events; when an answer does not come, nothing of the search before stays under
  the new query, and a mistyped time no longer leaves it at "searching…". The same for the lists of the indicator search.
* **Visits of a web server are no logons**: the Devices page, the anomaly rules, the indicator search and the threat intel list counted them as "successful logons".
* A change in another window no longer throws the lists back to their top, or the detection timeline out of its zoom.

### Coming from 2.1
Cases, marks and settings open unchanged. Open each case once: if the yellow bar appears, press **Read the events now** (the evidence must be where
it was). A case without any detections stopped even earlier: there the bar offers **Analyse again…**.

## 2.1.0 (2026-12-22)
* Edit many timeline entries at once (pull a box, move, delete, `Alt+↑/↓`), notes on entries and phase boxes, **Reset**.
* Eight timeline templates; two export versions, *My timeline* and *Full details*.
* The exact threat name of Microsoft Defender detections; the detections of the selected range listed under both detection timelines.
* Search: copy a whole column, fit a column to its data.
* Fixed: "Create case and analyse…" forgot the evidence; keyboard shortcuts with an Arabic or other non-Latin layout.

## 2.0.1 (2026-12-21)
* No stray error after closing a case; a quick Escape + Enter in the query bar searches.

## 2.0.0 (2026-12-21)
* A local web app: the program opens in your browser and stays on this computer (127.0.0.1).
* Search like Kibana Discover (KQL and Lucene), marking on every page, the Hayabusa Timeline that builds itself from the marks, any number of windows
  in sync, import of Hayabusa results.

## 1.1.0 (2026-11-29)
* The last version with a window of its own. Optional threat intelligence (VirusTotal, AbuseIPDB).
