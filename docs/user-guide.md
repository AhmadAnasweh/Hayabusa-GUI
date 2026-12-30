# Hayabusa GUI user guide

Hayabusa GUI runs **Hayabusa** over Windows event logs and helps you investigate what it found: a timeline, a network
graph, a process tree, a Kibana-style search and an attack summary. Hayabusa is the only detection engine. Every
alert in the tool is a Hayabusa detection, shown with its Sigma rule, rule ID and version, matched fields,
severity and ATT&CK mapping.

**In a hurry?** [How it works, in moving pictures](how-it-works.md) shows every task in a few seconds.

## Requirements

* Windows 10 or 11, x64.
* A current browser: Google Chrome or Microsoft Edge (tested), any Chromium browser or Firefox. Hayabusa GUI opens
  the computer's default browser; set `HAYABUSA_GUI_BROWSER` to the path of another browser to use that one.
* Disk space for the case folder: plan on 0.5–1× the size of the EVTX you load.
* No installer. Copy Hayabusa GUI anywhere and run it. It makes no network connection unless you start a
  threat-intelligence lookup (see *Threat intel*).

## With an antivirus

Hayabusa's rules and its output quote real attack strings (Mimikatz command lines, PowerShell droppers), and evidence of an
attack looks like an attack. An antivirus is right to notice that. Hayabusa GUI never disguises its data and never gets around a
block; it tells you what is missing. An antivirus can step in at three places:

| What it does | What you see | What helps |
|---|---|---|
| does not let anybody open single **rule files** (`%LOCALAPPDATA%\soc-tool\hayabusa-…`) | the case page: **What could not be read**, "2 of 5,000 detection rules did not run". All other rules ran | allow these files in the antivirus, then analyse again |
| holds or quarantines **log files** or files of the case | the case page names each file with the reason; the rest is analysed | keep cases and evidence in a folder that is not scanned in real time, as your organisation's policy allows |
| reads **web traffic**, also between your browser and Hayabusa GUI on this computer, and replaces an answer (seen with Kaspersky) | a yellow message in the place of the answer, "Your antivirus blocked this answer", and **⚠ Antivirus blocked N answers** in the header | **Try again** when the antivirus is paused, or mark `Hayabusa-GUI.exe` as trusted for traffic to 127.0.0.1 |

A blocked answer changes nothing in the case. Nothing of an earlier answer is left standing in its place, and a timeline that cannot be
drawn is still saved. Hayabusa GUI does not ask for the same answer again for five minutes, so that the antivirus does not raise the same
alert over and over; **Try again** asks at once. An analysis virtual machine avoids all of this and is the usual practice in incident
response.

## Start

1. Run **Hayabusa GUI** (double-click `Hayabusa-GUI.exe`). It starts in the background and opens your browser on
   `http://127.0.0.1:<port>`, signed in. **The very first start takes longer**, with nothing to see: Hayabusa and its 5,000
   rules are unpacked once (some seconds on an SSD, up to a minute on a hard disk). A short tour with moving pictures appears the first time. Starting it again opens another
   signed-in tab; its icon in the notification area opens one too (right-click it to quit).
2. **Case** page → **New case**:
   1. **Case name**, for example `Example incident`. The case folder is named after it (`Example incident.case`;
      characters Windows does not allow in folder names become `-`).
   2. **Save the case in**: the folder that will hold the case folder, for example `D:\cases` (typed or
      **Browse…**; remembered for next time). The full case folder is shown under the field. Do not save the case
      inside the evidence folder: Hayabusa searches evidence folders with all their subfolders, so the form and
      the analysis both refuse that.
      **Use an SSD or NVMe drive.** The form shows what kind of drive the location is on. A hard disk, USB, network
      or removable drive gets a warning with this computer's faster drives and their free space (one click moves
      the case there), and a warning appears when the drive has less free space than 1–2× the chosen evidence.
      An analysis writes gigabytes of database and index, and every page reads them back in small scattered
      pieces, which a hard disk does many times slower. Keep cases in a folder your antivirus does not scan.
   3. **Evidence** (optional here): **Add evidence folder…** or **Add .evtx files…** (browse, or type / paste a path).
   
   **Create case** creates the empty case (add evidence on the next screen); with evidence chosen the button is
   **Create case and analyse…** and goes straight on to the rules prompt and the analysis.
   Or **Open case folder…** to reopen an existing one. Nothing is read again when you reopen it.
3. **Add evidence**, in any combination:
   * **Add folder…**: every `.evtx` in it and its subfolders.
   * **Add .evtx files…**: individual files.
   * Type or paste a path into the field next to the buttons (a browser page cannot see where a dragged file comes
     from, so dropping files onto the page is not offered).
   * **Collect live logs from this machine**: exports this computer's logs with `wevtutil` into the case and
     analyses the copies. It needs administrator rights; Hayabusa GUI offers to restart elevated.
4. Optional, under **Detection options**:
   * **Custom Sigma rule folder**: your own rules. Hayabusa runs them alongside the bundled rules.
   * **IOC list**: a text file, one IOC per line (IP, CIDR, domain, MD5/SHA1/SHA256, or `type,value,comment`).
     Each list is turned into Sigma rules that Hayabusa runs, so IOC hits look like every other detection.
   * **Minimum rule level**: keep *informational* (the default) if you want the graph and cross-host links.
     Those rules record logons and process starts.
   * **Host name from**: the event's Computer field (default) or the first folder name under the input (use
     this when logs were collected into one folder per endpoint and Computer names are generic).
5. **Start analysis.** Files are hashed (SHA-256), Hayabusa runs, and raw events are indexed in parallel.
   The progress bar shows files, bytes, events and detections. You can keep using the tool.

![Analyse event logs](../frontend/public/assets/guide/new-case.gif)

Original EVTX files are only ever opened for reading.

**Already ran Hayabusa?** **Import Hayabusa results** on the Cases page loads its `csv-timeline` or `json-timeline`
output (any profile, JSON Lines or JSON) as a new case: name, folder, the results file(s), **Import as a new case**.
Search, marking and the Hayabusa Timeline work on it; pages that need the raw EVTX (topology, process tree, raw events)
stay empty. Broken or truncated lines are skipped and listed with their line numbers; duplicate lines are kept (the case
mirrors the file) and counted.

![Open results of Hayabusa you already have](../frontend/public/assets/guide/import.gif)

**Quit** (header, or the icon's menu) closes the case cleanly and stops Hayabusa GUI; your marks, timeline and view
settings are kept and come back on the next start. Closing the last browser tab leaves it running for 30 minutes, then
it ends by itself.

**Lost?** Every page has a hint on top with a short moving picture of what can be done there and its steps. **Got it** closes it on that page for good, *not on
any page* closes all of them; **⚙ Settings** brings them back. Press **F1**, **? Help** at the top or **Show me how** in the sidebar at any time: a card opens beside
your work with the picture for the page you are on, and stays open while you follow it (⇆ puts it on the other side, ⤢ makes it larger). **‹ All** lists all 37, by what
they are about, with a search ("What do you want to do?"); made larger, the list is a gallery. Dialogs and empty pages have **Show me how**, too. The pictures are
part of the program; nothing is loaded from the internet. With the animations of Windows switched off, the pictures on the pages stand still.

When the bar is full, **Open the alerts** leads to the first page to look at.

**When something could not be read.** The case page says so under **What could not be read**: log files that are damaged or that
something on the computer (an antivirus, another program) holds, and rule files that it did not let Hayabusa GUI open. The
analysis goes on without them. Once a log file is free, analyse its folder again: what is in the case already is not read twice,
and no detection is listed twice.

**"The events behind these detections were never read".** An analysis that stopped too early (up to version 2.1 one blocked rule file was
enough) left the detections without their events: the process tree, devices, network topology, anomaly dashboard and raw events are
empty, and the details of an alert cannot find its event. A yellow bar above every page says so. **Read the events now** reads them:
Hayabusa does not run again, and marks and the timeline stay. The evidence must still be where it was, unchanged (its SHA-256 is
checked). A million events take a few minutes.

**"This case has no detections, and that does not mean that the logs are clean".** The analysis, or Hayabusa itself, was stopped before
Hayabusa had finished: the program was closed, an antivirus ended `hayabusa.exe`, the memory ran out. The bar gives the reason, also when only a
part of the detections is there (*Detections are missing in this case*). Reading the events would not help, Hayabusa has to run again:
**Analyse again…** starts the analysis of the same evidence, with the choice of rules as always. What is in the case already stays, and nothing is
listed twice. The bar goes away when Hayabusa has run to its end.

## One store, many windows

There is one state for the whole application, kept by Hayabusa GUI itself: the time range, the Search query and
filters, the selection, your marks and notes, the timeline and every page's settings. Change the time range on the
Detection timeline and every page shows that range; mark a detection on the Search page and the Hayabusa Timeline,
the Alerts page and every other window show it at once.

![Work with several windows](../frontend/public/assets/guide/windows.gif)

* The left sidebar is the navigation; each page keeps its scroll position and detail panel while you visit others.
* **⧉** in the header (or **Ctrl+click** / middle click a page in the sidebar) opens the page in its **own browser
  window**; the Hayabusa Timeline also detaches its alert list and its graphic separately (**⧉** above each half). All
  windows stay in sync and remember their size and position. If nothing opens, allow pop-ups for this page.
* Everything is saved as you go and comes back after **Quit** and the next start.
* **Default** (header) returns to the settings you saved with **Save as default** (time range, query, filters,
  columns, layouts, theme, phase colours); marks and notes are never touched. Without saved defaults it returns to the
  factory settings.
* **Ctrl+Z** / **Ctrl+Y** undo and redo marks and timeline changes (also with the ↶ ↷ buttons).
* If Hayabusa GUI was restarted, older tabs say *This tab is no longer signed in*: start Hayabusa GUI again (or use its
  icon) for a new tab. A tab never signs itself in again, so that other programs and web sites cannot reach your data.

Every page fits the window: long lists (alerts, results, events, the process tree) scroll inside their own box,
and the page itself does not grow past the window.

**In half a window** (or on a small screen) the sidebar shows only its pictures (point at one for its name), what does not fit into the
header is behind **⋯**, and the details of an alert lie over the page instead of beside it (**Esc** or **✕** closes them). Below about 860 pixels
the two halves of the Hayabusa Timeline stand one above the other.

On a large case the page you opened last is calculated first. Marks, the timeline, the lists and the settings never wait for the others.

## Marking detections (every page)

Right-click a detection anywhere (Search results, Alerts, Attack summary, the Detection timeline, the Hayabusa
Timeline and its alert list, Indicator search …). With several detections selected (Ctrl+click, Shift+click, or
**Select all**) the menu acts on all of them.

![Put an alert on the timeline](../frontend/public/assets/guide/add-to-timeline.gif)

* **Add to timeline** puts it on the Hayabusa Timeline as it is, without a phase. **Remove from timeline** takes it off.
* **Suggested from MitreTactics**: up to three phases that match the detection's tactics. Nothing is applied until you
  click one.
* **Add to timeline with a phase** (**Change phase** when it is on the timeline already): Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential
  Access, Discovery, Lateral Movement, Collection, C2, Exfiltration, Impact, Post-Exploitation, or **Custom phase…**.
  Each phase has a colour (change them in **⚙ Settings**). Clearing the phase takes the detection off the timeline again
  (unless you added it to the timeline yourself).
* **Verdict**: Malicious, Suspicious, Benign, False positive. **Add note…**.
* **Pivot**: the same computer, the same user, ±5 minutes around it (all hosts, or the same computer), the same rule,
  all on the Search page. **Surrounding events**: the detections just before and after it.
* **Open details**, **Copy** (rule title, computer, the detection as JSON).

**Select many at once: hold the mouse button and pull over the rows.** This works in the alert list of the Hayabusa Timeline,
in the lists below the detection timelines and on the Search page (there, inside one row the mouse still selects text). On the detection
timelines themselves pull a box over the markers with **Ctrl** held (see *Detection timeline*). The
list scrolls on when you reach its edge. Ctrl+pull adds to the selection, Esc during a pull puts the old one back. Then right-click one
of them: the menu acts on all.

![Select many alerts at once](../frontend/public/assets/guide/select-many.gif)

**Select all** (Ctrl+A) takes the whole list, also everything further down that was never on the screen. On the Search page the box in the
header of the table and **Select all … results** do the same for every result of the search; pressed once more, the box lets go of all. When more than
2,000 detections would go onto the timeline, Hayabusa GUI asks first: it is made for the steps of an attack.

**On the Search page nothing stays selected** once something was put on the timeline, whichever way, and an event that you only clicked on another page
does not count as selected there. In the lists of the timelines the
selection stays, because the next step there is often a phase or a note for the same detections (**Esc** clears it).

**Without the menu**: point at a detection and press **A** (add to the timeline) or **Shift+A** (choose a phase), on any
keyboard layout. Or press the small **+** at the end of a row (right-click it for the phases; ◆ means it is on the timeline).
A very small note at the bottom of the window says what was added, with **Undo**.

**Antivirus detections** (Microsoft Defender events) show the exact **threat name**, for example
`Exploit:Script/IISNemes.A!gen`, next to the rule title in every list, in the details panel and on the Hayabusa Timeline.
The **threat names** check box above the timeline switches this off and on everywhere.

Marked detections show their phase colour (a bar at the left of the row and a badge before the rule title) and their
verdict on every page.

## Views

The keyboard shortcut is shown in brackets.

### Choosing rules before an analysis

Pressing **Start analysis** always asks which rules run besides Hayabusa's built-in set:

![Use your own Sigma rules](../frontend/public/assets/guide/own-rules.gif)

* **Your own Sigma rules**: answer *Yes* and add folders. Files in `rules\custom` next to the executable are
  offered automatically. Plain SigmaHQ-style rules (`logsource: category: process_creation`, `service: security`, …)
  are converted for Sysmon and for built-in Windows logs (Security 4688/5156/4657 …) exactly like the bundled rules;
  rules that are already in Hayabusa form are used as they are. Each folder is checked on the spot and shows how
  many rules are usable. Missing `author`/`date`/`id` are filled in (Hayabusa refuses rules without them).
* **Community packs** (in `rules\packs`): pack rules that duplicate a built-in rule are skipped.
* **Baseline rules** (on by default), see *Anomaly dashboard*.

YARA does not apply to EVTX (it matches bytes in files and memory); Sigma is the format for event logs.

### Alerts [2]

A SIEM-style channel. One card per rule and host: severity, what was detected, the host, the EVTX file(s), first
and last time, and **which rule caught it** (your rules, a pack, an IOC list, a baseline rule, or Hayabusa
high/critical). The command line, program, user or address of the newest event stands on the card. Expand a card for its events; mark it Acknowledged, Escalated or False positive. High/critical
groups from your rules, packs and baselines are announced at the top.

![Read an alert](../frontend/public/assets/guide/read-alert.gif)

![Work through the alerts](../frontend/public/assets/guide/triage.gif)

### Custom Sigma timeline [7]

The timeline of detections from your rules, packs and IOC lists only (the Detection timeline [6] shows the
built-in rules).

### Devices [8]

Every endpoint as a computer on a network map: the internet cloud feeds the case network, host-to-host connections
are arcs coloured by protocol, a computer's screen shows its most serious finding. Click a computer for its own
page: KPIs, activity per day, alerts, Hayabusa and custom timelines, inbound/outbound connections (each opens the
*when and what* panel), anomalies, accounts and evidence files.

![See the computers and who talked to whom](../frontend/public/assets/guide/devices.gif)

### Network topology [9]

Four drawings of the same endpoint connections, all with protocol filters, outcome filter, detection filter, a time
window and grouping of internet sources (any address with a successful logon is always drawn on its own):

![Read the connections hour by hour](../frontend/public/assets/guide/hour-by-hour.gif)

* **Zones**: internet left, case endpoints centre, internal subnets and other hosts right.
* **Attack flow**: left to right by first contact: internet sources → entry hosts → hosts reached from them.
* **Host-centric**: one host in the centre, sources left, destinations right, busiest closest.
* **Matrix**: source × destination grid; readable with any number of connections.

Line colour = main protocol, width = number of events, dashed = only failed attempts. Click a line for the
connection panel: protocols, successful/failed, first/last seen, events per day, accounts and the first events.
**Entity graph** keeps the detailed host/IP/user/session/process graph.

**Time window.** Every drawing shows the connections inside one time window (the whole case at first):

* **Activity strip**: connections per period over the whole case with the current filters, successful above the
  line and failed below (square-root heights, so a few successful logons stay visible beside a brute-force
  burst). The mouse wheel zooms; when zoomed in far enough every bar is one hour. **Drag** across the strip to select
  a window (snapped to whole hours); **click** a bar to select its period (its hour when zoomed in). Hover a bar for
  its counts.
* **From / To**: type any date and time (`YYYY-MM-DD HH:MM`, seconds optional) and press Enter. Times are in the
  zone chosen at the top (UTC or Local); typed times are used exactly, without snapping. A red field means the time
  could not be read or ends before it starts; Esc puts the previous value back.
* **1 h / 6 h / 24 h** set the window length from its current start. **◀ previous / next ▶** move a window of the
  same length to the previous or next period that has connections, skipping empty hours, so an attack can be
  read hour by hour.
* **zoom to window**, **zoom out** and **whole case** control the strip; the window stays when you visit
  other pages and come back. **Use the timeline selection** uses the range selected on the Hayabusa timeline
  instead.

### Indicator search [I]

Type an IP address, user, file name, hash, host name or any text (**Auto** works out which; the list next to the
field forces a type). The page shows where it appears in the case:

![Follow an address, a user or a file](../frontend/public/assets/guide/indicator.gif)

* **Map**: the value in the centre and every case host around it. Hosts where it appears are lit (screen colour
  = highest detection among those mentions) on the inner ring, with the number of events and detections on the
  line; the other case hosts stay dimmed on the outer ring. Hover a host for its role, click it to narrow every
  list below to that host.
* **Role on each host**, from the connection and process tables: the host that has an address, logons from or to
  it (successful and failed, per protocol), logons with a user, processes started as a user, process starts of a
  file or of a hash.
* **First and last seen**, and an **activity strip** (events above the line, detections below; one bar per hour,
  day or week depending on the span). Click a bar to list only that period.
* **Rules that detected activity involving it**: every rule whose detections mention the value, with level,
  source (Hayabusa, your rules, packs), count, hosts and first/last time. Click a rule to list its detections.
* **Related**: users, addresses, programs, parents and hashes seen together with it. Click one to search for it.
* **Events / Detections** that mention it, in time order; click a row for its details. **Open in Search**
  continues in the Search page.

Exact fields (users, addresses, hosts) and any text inside events and detections (command lines, paths,
registry values, hashes) are searched. It is a lookup over the case, not a detection.

The lists (events, detections, rules, related values) share one box at the bottom that scrolls on its own, so
the map and the strip stay in view. Indicator search has its own **From / To** time range (or uses the global
time range). For an IP address that the threat-intel lookup checked, a card shows its **verdict**,
country and the VirusTotal / AbuseIPDB numbers. Right-click a value in the lists to include or exclude it on the
Search page.

### Anomaly dashboard [Y]

Built-in baseline rules compare each host, account and host pair with its own history (robust median/MAD per day;
first-time rules use a learning window of the first quarter of each host's active days). A host whose logs cover fewer than
8 days is compared hour by hour instead, and its chart says so; below 12 active hours there is nothing to compare with. The
dashboard shows each
rule's findings, per-host daily volume charts with the median and threshold, and the list of findings with the
numbers that triggered them. These are statistics, not Hayabusa detections.

![Find what is unusual](../frontend/public/assets/guide/anomaly.gif)

### Attack summary [3]
For the selected time range (or the whole case):
![See the whole attack on one page](../frontend/public/assets/guide/summary.gif)

* **Cards**: event and detection counts by severity, top detections, top hosts, top users, top source IPs,
  lateral-movement detections and analyst-view links. Click any row to open the matching detections.
* **What happened**: dated sentences built from templates and real event fields, for example
  *"2020-09-02 11:47:48 UTC: 04246W-WIN10 logged on to 01566S-WIN16-IR over the network (logon type 3) from
  172.16.66.142 as 3B\a-jbrown. Source: Security 4624, record 2171290."* Each sentence has a **sources**
  button that opens the exact events or detections it came from. No language model is used.

### Hayabusa Timeline [5]

The attack timeline of your investigation, for the report. **Left half**: every detection in the time range (all
levels), filterable by level, computer, tactic and rule, with a search box (KQL). **Double-click** a row for its details.
**Add** with a right-click, **A**, the **+** of the row, or by pulling rows over to the graphic; many at once as described
under *Marking detections*. **Right half**: the timeline graphic, built from what is
marked or added. It arranges itself: an earlier event marked later moves to its place, the time span grows, phase
boxes re-order by their first event, and every change animates. You never sort anything by hand.

![Arrange the timeline](../frontend/public/assets/guide/edit-timeline.gif)

![Change how the timeline looks](../frontend/public/assets/guide/templates.gif)

* **Templates** (the row of small pictures): **Vertical** (dots on a line, time on the left, label on the right),
  **Horizontal** (cards above and below a line), **Boxes** (one box per phase, in the order they happened), **Two
  sides** (events left and right of a line), **Kill chain** (phases as arrows in kill-chain order, events below),
  **By host** (one row per computer, arrows where the attack moves on), **Table** (a report table) and **Story**
  (numbered cards with room for notes). Vertical, Horizontal and By host can be spaced **Even** or **By time**.
* **Select several entries**: hold the mouse on an empty place and pull a box over them, or hold Shift (or switch on
  **⬚ Select**) to start anywhere, also on an entry. Ctrl+click adds or takes away one, Shift+click selects up to there,
  Ctrl+A selects all. The bar at the bottom, the right-click menu and the keys act on all of them:
  **Delete** takes them off the timeline (custom events are deleted), **Phase ▾** moves them to a phase, **Note…**
  writes a note, **↑ ↓** (Alt+↑ / Alt+↓) moves them one place earlier or later.
* **Move**: drag an entry, or one of the selected ones to move them all together. In Boxes and Kill chain, dropping them
  on another phase changes their phase. Elsewhere they are **pinned** where you drop them (they keep that place instead
  of their time; dropped back at their own time, or with right-click → *Unpin*, the pin goes away). Among entries of the
  same second the order changes without a pin.
* **Ctrl+Z / Ctrl+Y** undo and redo every change, each as one step, on any keyboard layout.
* **Notes**: right-click → **Add note…** on an entry; in Boxes and Kill chain also on a phase box (click its header, then
  **Note…**, or double-click it). Line breaks are kept.
* **Custom events**: **+ Custom event** (or **C**) adds something the logs do not hold: a phishing mail, a call, an entry of
  the firewall. What happened and when; computer, user, command, address, severity, phase, a note and where it is known from
  are optional. Also from a right-click on an empty place, or on a detection timeline at the time under the mouse. It takes
  its place in time and carries **✎ Custom event** (**mark custom events** switches that off on the picture). The
  full-details export always says that it was added manually and is not from the log files. Double-click it to edit it.
* **Entries**: double-click for the details; right-click to rename (F2), change the phase or verdict, open the evidence or
  the surrounding events. **group repeats** collapses repeated detections (same rule, host and phase in a row) into one entry.
* **fit to window** draws the timeline in the width of its panel, also in half a window. Copied and exported pictures keep the
  **image width** you set. In a narrow panel the settings fold away behind **Options ▾**.
* **Reset** empties the whole timeline after a short question. The detections keep their phases, verdicts and notes unless
  you tick *also clear*. Ctrl+Z brings everything back.
* **☀ / ☾** at the top right: the colours of the timeline picture; one press switches, the next switches back.
* **Export**: **Copy image** puts a PNG (2× for sharp printing) on the clipboard: paste it into Word with Ctrl+V.
  **Export…** offers two versions side by side:
  * **My timeline**: what you built: times, phases, titles and notes, without alert data. Image, Word (image + table),
    PNG, SVG, Markdown.
  * **Full details**: the same timeline and notes, then everything about every alert: rule, threat name, severity,
    computer, channel, event and record ID, ATT&CK, Hayabusa's details, all event fields, and the evidence (log file,
    rule file, SHA-256 of Hayabusa's line). Custom events are marked as added manually (CSV: column *Origin*). Copy, Word,
    HTML, CSV, Markdown.

  Both use the chosen template, UTC / local time, hostnames, title and **redact** (hostnames, IP addresses, user names and
  account SIDs become stable pseudonyms in the image and every export; the log file is given without its folders).
  **Investigation file** saves marks, notes and entries as JSON to load into another case of the same evidence.

### Detection timeline [6]
One row per host (or per user). Markers are detections, coloured by severity (all levels by default). Grey diamonds
are notable events that are not detections (service installs, log clears, account changes, explicit credentials).
Dashed purple lines between rows are analyst-view links. The strip at the top shows raw event density and the axis.
![Look at one period](../frontend/public/assets/guide/time-range.gif)

![Go through events one by one](../frontend/public/assets/guide/arrow-keys.gif)

* **Drag** across the lanes to select a time range, also inside the current one to narrow it down. Drag the
  selection's **edges** to resize it, its band in the **axis strip** to move it. The view zooms to the selection; the
  range applies to every page. **Last 1h / 24h / 7d / All**, **Start / End** (typed, in the shown time zone) and
  **Reset** do the same.
* **Select events**: hold **Ctrl** and pull a box over the markers you want (or press **⬚ Select events** first). Right-click
  the box: **Add to timeline**, with or without a phase. The list below shows the same events. To take a whole period,
  select the range and right-click an empty place in it: **Add all … to the timeline**. The Custom Sigma timeline does the same.
* **Wheel** scrolls the host lanes (every host is reachable; the axis stays on top). **Wheel on the axis** or
  **Ctrl+wheel** zooms (also a touchpad pinch); **＋ / －** and the keys **+ - ← →** zoom and pan; **Shift+drag** or the
  middle button pans. **Esc** cancels a drag.
* When too many markers fit in one pixel they are shown as squares that count every detection of their period; zoom in
  for single markers. Hover anything for details (a crosshair shows the time under the mouse); click to open;
  right-click to mark.
* **The list below** holds the detections of the selected range (of the visible period when no range is selected), with
  the timeline's rules and minimum severity. Click a **square**, a **host name** or overlapping markers to list only
  those (**✕** goes back). Click a column title to sort, right-click it to copy its values; click a row for its
  details, right-click it to mark; **Open in Search** continues there. Drag the divider to give the list more room, or
  switch it off with **list below**. The **Custom Sigma timeline** [7] has the same list for its own detections.
* **↓ and ↑ go through the events**: with the details of a detection open, they open the one below or above it in the list, also when you had
  opened it on the chart. Hold the key to run through many; the details open where you stop. Once you click somewhere **in the details**, the arrows
  scroll the details instead; a click on the list, the chart or anywhere else on the page brings them back. **A** adds the event you are looking at.

### Entity graph (Network topology → Entity graph)
Nodes: ▢ host · ◇ IP address · ◯ user · ⬡ logon session · ▭ process. A node's border colour is the highest
detection severity it is involved in.
* **Solid coloured edge**: a Hayabusa detection fired on the event behind it.
* **Grey edge**: an observed event with no detection.
* **Dashed purple edge "analyst-view"**: a relationship this tool inferred (see below).

Hover an edge for its time range, users, IPs and event IDs. Click an edge to open the events behind it, or a
node for details. Use **Path between two nodes** and click two nodes to highlight how they connect. Filter by
type, severity and time range. **Hide system accounts** removes SYSTEM, LOCAL SERVICE and machine accounts.

### Process tree [0]
Pick a host. Processes are linked by Sysmon ProcessGuid/ParentProcessGuid, or by PID and time for
Security 4688. Each row shows the full command line, user and start time, a badge with the number of
detections (severity low and above), and a network badge. **Only processes with detections** keeps those
processes plus their parent chain; the list next to it sets how severe a detection must be. Click a process for its
detections, network connections, children and events. **Show in process tree** in the details of any detection leads here,
to the process behind it. A process that both Sysmon and the Security log recorded is one line.

![Find out what started what](../frontend/public/assets/guide/process-tree.gif)

### Search [4] (press **/** to type a query)
A Kibana Discover over every Hayabusa detection of the case (**Hayabusa detections**), and over the raw events
(**Raw events**, one click away).
![Search like in Kibana](../frontend/public/assets/guide/search.gif)

![Filter with clicks](../frontend/public/assets/guide/filters.gif)

* **Query bar**: KQL (default) or Lucene (toggle). `Level:crit`, `EventID:4624 and LogonType:10`,
  `MitreTactics:*Lateral*` (Hayabusa's tactic abbreviations and the full names both match), `"psexec"`,
  `EventID >= 4624 and EventID <= 4634`, `(Level:crit or Level:high) and not Computer:DC01`; Lucene:
  `Level:critical AND EventID:[4600 TO 4700] -Computer:dc01`. Every Hayabusa column and every event field
  (`TargetUserName:`, `CommandLine:` …) is a field; your marks too (`Phase:`, `Verdict:`, `Note:`, `OnTimeline:true`).
  The query is coloured as you type; **autocomplete** offers field names, operators and the real values of the case
  with their counts (↑ ↓, Enter / Tab, Esc). Mistakes are underlined with a message and often a one-click
  **Use …** fix ("did you mean"); a search with no hits suggests close values. **⟲** history, **★** saved searches
  (query, filters and columns), and one-click presets under the bar.
* **Filter pills**: **+ Add filter** (field, operator *is / is not / is one of / exists / is between / contains /
  custom KQL*, value with suggestions, optional label). Click a pill to edit, include / exclude, temporarily disable,
  **pin across pages** (the Hayabusa Timeline's alert list then follows it too) or delete it; **☰** changes all.
* **Histogram**: detections over time, stacked by level. Hover a bar for its counts, click it to zoom to its period,
  drag across bars to select a range (the global time range).
* **Fields** (left): selected, popular and available fields with type icons; click one for its top 5 values with
  percentages and **⊕ / ⊖** to filter for / against a value, **Add as column**, **Filter: exists**.
* **Results**: virtual (scrolls through hundreds of thousands of rows). Click a column header to sort, drag headers
  to reorder, drag the line right of a column to resize it or **double-click it to make the column as wide as its data**.
  ⋮ (or right-click) has more: **Copy the data** copies the values of that column from *every* result, not only the rows on
  screen: all of them in order, each value once, or each value with its count (tab-separated, for Excel); fit, move,
  remove. For a field that is not a column, open it in the field list and use **Copy values…**. **▸** (or Enter on a
  row) expands it: **Table** of every field with ⊕ ⊖ ▦ ∃ ⧉ (filter for / against, column, exists, copy), **JSON**,
  **Surrounding events**, **Open details**. Matches are highlighted. **Export ▾**: CSV (the shown columns, Hayabusa
  style) or JSON Lines (every field) of the whole result.
* Right-click a result for the marking menu (see *Marking detections*), with *Filter for / out* of the value under the
  mouse first. Arrow keys, Enter, Space (select), Ctrl+A (select every result) and the menu key work on the results too.

The details of a detection (the panel on the right, everywhere) begin with **what happened**:
* the command line or script, largest; then the program, what started it, the user, addresses, files. The words the rule
  looks for are highlighted, every value can be copied, and a right-click on it searches for it;
* **Show in process tree**, **±5 min**, your marks;
* **All data of the event** and **Why it fired**: each field named in the rule's detection block with this event's value.
  This is evidence for the analyst. Hayabusa made the match; the tool does not re-run the rule;
* the raw event; for correlation rules, the candidate contributing detections.

**About the alert**, closed at the bottom, holds the rest: which rule source detected it, rule ID, version (the rule's modified
date plus the SHA-256 of the exact rule file) and file, ATT&CK, the rule as run, the source record, and **Show line**:
Hayabusa's own output line, read back from the output file in the case's `hayabusa` folder and checked against the SHA-256
recorded when it was loaded.

### Threat intel [V]

Optional and **off by default**: the tool makes no network connection until you start a lookup here or tick
*Threat intelligence* in the dialog before an analysis.

![Check addresses online](../frontend/public/assets/guide/threat-intel.gif)

* **API keys**: your own VirusTotal and/or AbuseIPDB key (*API keys & settings*). **Test** checks a key without
  sending case data; **Save** stores it encrypted with Windows DPAPI for your Windows account
  (`%APPDATA%\soc-tool\threat-intel.json`). Keys are never written into a case or an export.
* **What is sent**: only **public** IP addresses of the case, one per HTTPS request, to the services you tick.
  Private, loopback, link-local, carrier-grade NAT, multicast and documentation addresses are never sent.
  *Requests per minute* follows your plan (VirusTotal public API: 4 per minute and 500 per day; AbuseIPDB free:
  1,000 checks per day). **Stop** stops after the current request; **Continue** later checks the rest.
* **Verdicts** (this tool's reading of the answers): **malicious** when VirusTotal has 3 or more engines saying
  malicious, or AbuseIPDB confidence is 75 % or more, or the address is in a **high-risk country**;
  **suspicious** for 1–2 VirusTotal engines (or 2+ suspicious) or AbuseIPDB 25–74 %; **clean** when checked
  and none of these; **not checked** otherwise. The *why* column gives the reason.
* **High-risk countries**: by default Netherlands, Russia, Ukraine, China, Singapore, Thailand, Vietnam and
  Iran (NL, RU, UA, CN, SG, TH, VN, IR). Add or remove countries (two-letter codes); verdicts change at once,
  without new requests.
* The table lists every address with its verdict, country, VirusTotal engines, AbuseIPDB confidence,
  owner / ISP, connections in and out, successful logons and hosts. Click an address for an Indicator search
  (Ctrl+click: in a new window); right-click it for more. The verdict also shows in Indicator search and on the
  Network topology (malicious addresses are marked in red with their country).

**First-seen rules** (built-in, run after every lookup when *enabled*):
* **BA-015** (per device): an internet address, or a **country**, connected to a device for the first time
  within the window (default **1 day**): nothing from it to that device in the N days before.
* **BA-016** (whole case): the same for the case as a whole (the first device it reached is named).
* Inbound connections and logons always count; outbound connections count when the address is malicious or in
  a high-risk country. A device needs N days of logs before the connection, otherwise there is nothing to
  compare with and no alert is made (the first N days of every log are the baseline).
* Severity: **high** for a high-risk country or a malicious address, **medium** for a new country or a
  suspicious address, **low** for a new address otherwise. The alerts appear on **Alerts** and the
  **Anomaly dashboard** as baseline anomalies (category *Threat intel*). Change the window (e.g. 2 days: nothing
  from it in the 2 days before) and press *Re-run the rules now*; no request is sent.

### Annotations [N]
Everything you said about the case in one list, what was changed last first: the **phase, verdict and note** of detections (right-click a detection on any page),
and the tags (**suspicious**, **benign**, **needs review**) and notes of events, entities, connections and processes (bottom of their details). **Show** picks one
kind. A click opens the item, a right-click on a detection changes its marks, and **Marked detections in Search** shows them with all their columns
(`Phase:* or Verdict:* or Note:*`). Everything is saved in the case and is in every export. The list holds the newest 1,000.

![Say what an alert is](../frontend/public/assets/guide/verdict.gif)

### Export [E]
Choose **HTML report** (one read-only file that opens anywhere), **PDF** (printed by Microsoft Edge), **Word**,
**CSV timeline**, **JSON timeline**, **IOC list** or **Sigma rules from findings**. Exports go to the case's
`exports` folder. Every export records the Hayabusa version and executable hash, the rules commit and rule-set
hash, and the SHA-256 of every input file. The phase, verdict and note of a detection stand beside it (CSV: `analyst_phase`, `analyst_tag`, `analyst_note`,
`on_timeline`), and the reports have a list of all annotations. The IOC list has the addresses and processes that you tagged as **suspicious**. For the attack
timeline alone use **Export…** on the Hayabusa Timeline.

![Export the case](../frontend/public/assets/guide/report.gif)

## Analyst-view links (read this)

Some relationships between endpoints cannot be expressed as a Sigma rule in Hayabusa 4.4.0. The tool infers
these by joining event fields, and labels them **analyst-view link**. They are never detections and never
proof. Every link shows:
* the exact condition, for example *"Security 4624 on PC2: IpAddress = 10.0.0.5 AND 10.0.0.5 is an address of
  PC1 (from Sysmon 3 SourceIp)"*;
* the evidence events;
* a confidence level;
* whether it depends on clocks agreeing between hosts.

| Link | Condition | Confidence |
|---|---|---|
| logon from host | 4624/4625 type 3 or 10 on B whose IpAddress belongs to A (A's own Sysmon 3 / 5156 events) and/or whose WorkstationName is A | high if both, medium if one |
| explicit credentials then logon | 4648 on A naming B as TargetServerName, and a type-3 4624 on B by the same account within 120 s | high; clock-dependent |
| connection to host | Sysmon 3 on A connecting to an address that belongs to B | medium |
| Kerberos ticket for host | 4769 on a DC for B's service, requested from A's address | medium |

Cross-host **detections** come from Sigma correlation rules run by Hayabusa (bundled plus soc-tool's three
rules: explicit credentials followed by network logon with the same account; one account logging on to three
or more hosts; failed logons from one address on three or more hosts).

## Clock skew

Timestamps are stored exactly as recorded, in UTC. **Case → Hosts and clocks** lists:
* skew estimates (median difference between paired 4648/4624 events of the same account);
* flagged host pairs;
* recorded system time changes (4616, Kernel-General 1).

Enter an offset in seconds for a host and press **Set**. Links are recomputed. Links that pair events across
hosts by time are marked as clock-dependent until both hosts have an offset.

## Time zone and theme

**UTC / Local** in the header [U] switches every timestamp between UTC and this computer's time zone. Stored
data is always UTC.

![Change the look](../frontend/public/assets/guide/themes.gif)

**Themes** at the top opens the gallery: Windows 11 dark (the default), Windows 11 light, Glow, Captured motion, Flow and
Sunrise after the themes of Windows 11, Hayabusa dark and light (the look up to 2.1), Carbon, and the high-contrast themes Night sky
and Desert. A click applies a theme at once, in every window. **Same as Windows** follows the Windows setting. **T** switches
between the light and the dark form of the current one. Every theme keeps text at the contrast the accessibility
guidelines ask for (WCAG AA). Severity colours are the same everywhere: critical (pink-red), high (orange), medium (amber),
low (blue), informational (grey).

## Keyboard shortcuts

`1` Cases · `2` Alerts · `3` Attack summary · `4` Search · `5` Hayabusa Timeline · `6` Detection timeline ·
`7` Custom Sigma timeline · `8` Devices · `9` Network topology · `0` Process tree · `I` Indicator search ·
`Y` Anomaly dashboard · `V` Threat intel · `N` Annotations · `E` Export · `/` type a search · `T` theme ·
`U` time zone · `F1` help · `A` add the detection under the mouse (or the selected ones) to the timeline, `Shift`+`A` with a
phase · `Ctrl`+`A` select the whole list or every result of the search · `↓` / `↑` on a detection timeline: details of the next / previous
event · `Ctrl`+`Z` / `Ctrl`+`Y` undo / redo · on the Hayabusa Timeline `C` custom event, `Delete` remove the selected entries,
`Ctrl`+`A` select all, `Alt`+`↑` / `↓` move them, `F2` rename · `Esc` close the menu, dialog or panel, then clear the selection ·
`Ctrl`+click a page: open it in a new window · right-click a detection: mark it · `?` list of shortcuts.
