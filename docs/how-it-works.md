# How it works, in moving pictures

The 37 pictures of the help that is built into Hayabusa GUI (**F1**, **? Help**, **Show me how**), with their steps. They show the real program on a made-up
case; no real investigation data is in them. Made by `scripts/demo/guides.cjs` and `make_guides.py`; this page by `make_docs.mjs`.

* **[Start](#start)**: [Analyse event logs](#analyse-event-logs) · [Open results of Hayabusa you already have](#open-results-of-hayabusa-you-already-have) · [Use your own Sigma rules](#use-your-own-sigma-rules)
* **[Read the alerts](#read-the-alerts)**: [Read an alert](#read-an-alert) · [Work through the alerts](#work-through-the-alerts) · [Say what an alert is](#say-what-an-alert-is)
* **[Search](#search)**: [Search like in Kibana](#search-like-in-kibana) · [Filter with clicks](#filter-with-clicks) · [Arrange the results](#arrange-the-results) · [Keep a search](#keep-a-search) · [Look around an alert](#look-around-an-alert)
* **[Put it on the timeline](#put-it-on-the-timeline)**: [Put an alert on the timeline](#put-an-alert-on-the-timeline) · [Select many alerts at once](#select-many-alerts-at-once) · [Take everything a search found](#take-everything-a-search-found) · [Pick events on a detection timeline](#pick-events-on-a-detection-timeline) · [Add something that is not in the logs](#add-something-that-is-not-in-the-logs)
* **[Build the timeline](#build-the-timeline)**: [Arrange the timeline](#arrange-the-timeline) · [Change how the timeline looks](#change-how-the-timeline-looks) · [Write on the timeline](#write-on-the-timeline) · [Hide names before you share it](#hide-names-before-you-share-it) · [Put the timeline into a report](#put-the-timeline-into-a-report)
* **[Choose the time](#choose-the-time)**: [Look at one period](#look-at-one-period) · [Go through events one by one](#go-through-events-one-by-one) · [Set the time exactly](#set-the-time-exactly)
* **[Look around the case](#look-around-the-case)**: [See the whole attack on one page](#see-the-whole-attack-on-one-page) · [Find out what started what](#find-out-what-started-what) · [See the computers and who talked to whom](#see-the-computers-and-who-talked-to-whom) · [Read the connections hour by hour](#read-the-connections-hour-by-hour) · [Find what is unusual](#find-what-is-unusual) · [Follow an address, a user or a file](#follow-an-address-a-user-or-a-file) · [Check addresses online](#check-addresses-online)
* **[Write it down](#write-it-down)**: [Tag something and write a note](#tag-something-and-write-a-note) · [Export the case](#export-the-case)
* **[Make it yours](#make-it-yours)**: [Change the look](#change-the-look) · [Work with several windows](#work-with-several-windows) · [Your own phases and colours](#your-own-phases-and-colours) · [Save your setup](#save-your-setup)

## Start

### Analyse event logs

From a folder with .evtx files to a case.

![Analyse event logs](../frontend/public/assets/guide/new-case.gif)

1. Give the case a name and choose where it is kept.
2. Add the folder with the .evtx files. Subfolders are searched too, and the files are only read.
3. Press "Create case and analyse", and choose extra Sigma rules if you want.
4. When the bar is full, every page of the case is ready: "Open the alerts".

### Open results of Hayabusa you already have

A CSV or JSON timeline, for example of a colleague.

![Open results of Hayabusa you already have](../frontend/public/assets/guide/import.gif)

1. Under "Import Hayabusa results" give the case a name and choose where it is kept.
2. Add the file that csv-timeline or json-timeline has written, with any profile.
3. Press "Import as a new case". Searching, marking, the timeline and the exports work with it.
4. What needs the log files themselves (process tree, devices, network topology) stays empty.

### Use your own Sigma rules

They run beside the 5,000 that are built in.

![Use your own Sigma rules](../frontend/public/assets/guide/own-rules.gif)

1. Press "Start analysis": the question which rules shall run comes first.
2. Choose "Yes, run my rules" and add the folder with your .yml files. It says at once how many of them can be used.
3. Community packs are ticked on or off below.
4. What your rules find is on the Alerts page and on the Custom Sigma timeline.

## Read the alerts

### Read an alert

The command, the user and the process come first.

![Read an alert](../frontend/public/assets/guide/read-alert.gif)

1. Click an alert (on the Hayabusa Timeline: double-click it).
2. On top: what was run, by which program and which user. The words the rule looks for are highlighted.
3. "Show in process tree" and "±5 min" show what happened around it.
4. The rule, its file and the evidence hashes are at the bottom.

### Work through the alerts

Acknowledge, escalate, false positive.

![Work through the alerts](../frontend/public/assets/guide/triage.gif)

1. A card stands for one rule on one computer. "Show events" opens what is behind it.
2. "Acknowledge" and "False positive" take the card off the open ones; "Escalate" marks it and keeps it there.
3. "Status" at the top shows again what was put away.
4. "Mark all …" puts every event of the card on the timeline at once.

### Say what an alert is

Malicious, suspicious, benign, false positive.

![Say what an alert is](../frontend/public/assets/guide/verdict.gif)

1. Right-click an alert, on any page, and choose "Verdict".
2. "Add note…" in the same menu keeps the reason.
3. The sign of the verdict stands in every list, and it can be searched for: Verdict:malicious.
4. The Annotations page lists them all, and they are in every export.

## Search

### Search like in Kibana

Every field of every detection.

![Search like in Kibana](../frontend/public/assets/guide/search.gif)

1. Type a query, for example Level:crit or EventID:4624 and LogonType:10. Fields and values are suggested while you type.
2. Click a field on the left for its most frequent values; ⊕ and ⊖ filter for them.
3. Open a row with ▸ for all of its fields.
4. The three dots of a column copy all of its values.

### Filter with clicks

Without typing a query.

![Filter with clicks](../frontend/public/assets/guide/filters.gif)

1. Click a field on the left for its most frequent values. ⊕ shows only that value, ⊖ hides it.
2. Every filter stands under the query. Click it to turn it round, to switch it off for a moment or to pin it.
3. A pinned filter also counts for the alert list of the Hayabusa Timeline.

### Arrange the results

The columns you need, and their values on the clipboard.

![Arrange the results](../frontend/public/assets/guide/columns.gif)

1. The + beside a field on the left makes it a column.
2. Double-click the line right of a title: the column becomes as wide as its data. Drag a title to move it.
3. The three dots of a column: "Copy the data" copies the values of all results, each one once, or with counts for Excel.

### Keep a search

Saved searches, and your last queries.

![Keep a search](../frontend/public/assets/guide/saved-searches.gif)

1. ★ beside the query, then "Save the current search…". The query, the filters and the columns are kept.
2. A click on its name brings it back, in every case.
3. ⟲ lists your last queries.

### Look around an alert

What happened just before and after it.

![Look around an alert](../frontend/public/assets/guide/pivot.gif)

1. Right-click an alert and choose "Pivot".
2. "±5 minutes" shows everything around it, on all computers or on the same one. Or go on with the same user or the same rule.
3. "Surrounding events" in the same menu lists the ten before it and the ten after it.
4. ✕ beside the time at the top goes back to the whole case.

## Put it on the timeline

### Put an alert on the timeline

With an attack phase, or without one.

![Put an alert on the timeline](../frontend/public/assets/guide/add-to-timeline.gif)

1. Right-click an alert, on any page.
2. "Add to timeline" adds it as it is. "Add to timeline with a phase" also says which step of the attack it was.
3. Faster: point at the alert and press A, or Shift+A to choose a phase. The small + on the row does the same.
4. Wrong one? Ctrl+Z.

### Select many alerts at once

Hold the mouse and pull.

![Select many alerts at once](../frontend/public/assets/guide/select-many.gif)

1. Show only what you want, for example critical and high.
2. Hold the mouse button on an alert and pull over the others. The list scrolls on at its edge.
3. Right-click one of them: everything you do counts for all. Or drag them onto the timeline.
4. Ctrl+click adds single alerts. "Select all" (Ctrl+A) takes the whole list, also what is further down; on the Search page the box in the header does the same.

### Take everything a search found

All results at once.

![Take everything a search found](../frontend/public/assets/guide/select-all.gif)

1. Search or filter until only what you want is left.
2. The box in the header of the table, or Ctrl+A, selects every result, also those further down.
3. Right-click one of them: what you choose counts for all.
4. One Ctrl+Z takes all of it back.

### Pick events on a detection timeline

Pull a box over them, then right-click.

![Pick events on a detection timeline](../frontend/public/assets/guide/select-events.gif)

1. Press "Select events", or hold Ctrl.
2. Pull a box over the events you want.
3. Right-click them: onto the Hayabusa Timeline, with or without a phase.

### Add something that is not in the logs

A phishing mail, a call, a line of the firewall.

![Add something that is not in the logs](../frontend/public/assets/guide/custom-event.gif)

1. Press "+ Custom event" (or C).
2. Write what happened and when. Computer, user, command and where you know it from are optional.
3. It takes its place in time between the alerts.
4. The full-details export says that it was added manually.

## Build the timeline

### Arrange the timeline

Move, delete, take notes, change the look.

![Arrange the timeline](../frontend/public/assets/guide/edit-timeline.gif)

1. Pull a box over entries, then Delete them or drag them to another place.
2. Double-click an entry for its details; right-click it for a note, a label or another phase.
3. Pick one of eight templates.
4. Every change can be undone with Ctrl+Z.

### Change how the timeline looks

Eight templates, light and dark.

![Change how the timeline looks](../frontend/public/assets/guide/templates.gif)

1. The small pictures above the timeline are the templates. One click changes it, nothing is lost.
2. "By host" shows how the attack moved from computer to computer; "Table" and "Story" are made for reports.
3. ☀ and ☾ switch the colours of the picture.

### Write on the timeline

Notes on events and on phases.

![Write on the timeline](../frontend/public/assets/guide/notes.gif)

1. Click an entry, then "Note…" in the bar at the bottom.
2. In Boxes and Kill chain a phase can have a note, too: click its title.
3. F2 gives an entry another title. The rule behind it stays.
4. Notes are in the copied picture and in both exports.

### Hide names before you share it

Computers, users and addresses.

![Hide names before you share it](../frontend/public/assets/guide/redact.gif)

1. Open "Options" above the timeline and tick "redact".
2. Computers, users, IP addresses and account numbers get stand-ins. The same name always gets the same one, so the story can still be followed.
3. The copied picture and every export of the timeline are masked in the same way.
4. Names that only you wrote, in a title or a note, are not known to the program: read them once more.

### Put the timeline into a report

As an image, or with everything about every alert.

![Put the timeline into a report](../frontend/public/assets/guide/export.gif)

1. "Copy image", then Ctrl+V in Word.
2. "Export…" offers two versions: your timeline, or full details of every alert.
3. "redact" hides computer names, addresses and users first.

## Choose the time

### Look at one period

One time range for every page.

![Look at one period](../frontend/public/assets/guide/time-range.gif)

1. Pull over the detection timeline: that period is selected, on every page.
2. The list below holds exactly its detections.
3. Click one for its details, then go through them with ↓ and ↑. After a click in the details the arrows scroll the details.
4. Drag the edges to change it. "Reset" goes back to the whole case.

### Go through events one by one

With the arrow keys, while the details stay open.

![Go through events one by one](../frontend/public/assets/guide/arrow-keys.gif)

1. Click an event, in the list or on the chart: its details open.
2. ↓ and ↑ go to the next and the previous one. Hold the key to run through many.
3. A puts the one you are looking at on the timeline.
4. After a click in the details the arrows scroll the details; a click on the list brings them back.

### Set the time exactly

One time range for all pages.

![Set the time exactly](../frontend/public/assets/guide/time-picker.gif)

1. Click the time at the top of the window.
2. Choose "Last 24 hours" and the like (counted back from the last event of the case), or type a start and an end.
3. ‹ and › go to the period before and after it, ⊖ makes it longer.
4. ✕ goes back to the whole case.

## Look around the case

### See the whole attack on one page

The attack summary.

![See the whole attack on one page](../frontend/public/assets/guide/summary.gif)

1. The cards count what was found in the case, or in the selected time range.
2. Click a row for its detections. Right-click it to put all of them on the timeline.
3. "What happened" tells the story in sentences. "sources" opens the events behind a sentence.

### Find out what started what

The process tree.

![Find out what started what](../frontend/public/assets/guide/process-tree.gif)

1. In the details of an alert, press "Show in process tree".
2. The process is shown with everything above and below it.
3. Click any process for its command line, detections and connections.
4. Untick "only processes with detections" to see everything that ran.

### See the computers and who talked to whom

Devices and the network topology.

![See the computers and who talked to whom](../frontend/public/assets/guide/devices.gif)

1. Devices: every computer of the case, the most serious one first. Click one for its own page.
2. Network topology: who connected to whom, over which protocol.
3. Click a line for the logons behind it.

### Read the connections hour by hour

The time window of the network topology.

![Read the connections hour by hour](../frontend/public/assets/guide/hour-by-hour.gif)

1. Drag over the strip above the drawing: only the connections of that time are drawn.
2. "next ▶" goes on to the next period that has connections.
3. Click a line for the accounts and events behind it.
4. "whole case" shows everything again.

### Find what is unusual

The anomaly dashboard.

![Find what is unusual](../frontend/public/assets/guide/anomaly.gif)

1. Every computer is compared with its own normal days.
2. Click a rule to see only its findings.
3. Click a finding for the numbers and the events behind it.

### Follow an address, a user or a file

The indicator search.

![Follow an address, a user or a file](../frontend/public/assets/guide/indicator.gif)

1. Type an address, a user name, a file name or a hash.
2. Every computer it appears on lights up, with when and how often.
3. Right-click any value in the app and choose "Indicator search" to get here with it.

### Check addresses online

VirusTotal and AbuseIPDB, only when you want it.

![Check addresses online](../frontend/public/assets/guide/threat-intel.gif)

1. Enter your own key of VirusTotal or AbuseIPDB (both have a free plan). It is stored encrypted for your Windows account.
2. Press "Start lookup". Only the public addresses of the case are sent, nothing else.
3. Malicious addresses are then marked on every page.

## Write it down

### Tag something and write a note

Suspicious, benign, needs review.

![Tag something and write a note](../frontend/public/assets/guide/annotate.gif)

1. Open anything: a process, an event, a connection.
2. At the bottom of its details choose a tag, write a note and press "Save annotation".
3. The Annotations page lists all of them. They are saved in the case and go into the exports.

### Export the case

HTML, PDF, Word, CSV, JSON.

![Export the case](../frontend/public/assets/guide/report.gif)

1. Choose from which severity on, and whether only for the selected time range.
2. Press a format. The file goes into the exports folder of the case.
3. Every export names the Hayabusa version, the rules and the SHA-256 of every log file.
4. For the attack timeline alone use "Export…" on the Hayabusa Timeline.

## Make it yours

### Change the look

Eleven themes, light and dark.

![Change the look](../frontend/public/assets/guide/themes.gif)

1. Press "Themes" at the top.
2. Click a theme: it applies at once, in every window.
3. T switches between light and dark. "Same as Windows" follows your Windows setting.

### Work with several windows

Everything stays in step.

![Work with several windows](../frontend/public/assets/guide/windows.gif)

1. Ctrl+click a page in the sidebar, or press ⧉: the page opens in a window of its own, for a second screen.
2. What you mark in one window is in the others at once. So are the time range and the filters.
3. The alert list and the graphic of the Hayabusa Timeline can each have their own window, too.

### Your own phases and colours

The steps of the attack, as you name them.

![Your own phases and colours](../frontend/public/assets/guide/phases.gif)

1. Open the settings: ⚙ at the top, in a small window behind ⋯.
2. Change a colour, a name or the order, or add a phase.
3. "Save phases": every mark and the timeline take the new colours.

### Save your setup

And come back to it with one click.

![Save your setup](../frontend/public/assets/guide/defaults.gif)

1. Arrange the theme, the columns, the filters and the template as you like to work.
2. "Save as default" at the top (in a small window behind ⋯) keeps all of that.
3. "Default" brings it back, whatever was changed since. Marks and notes are never touched.
