# Hayabusa GUI user guide

Hayabusa GUI runs **Hayabusa** over Windows event logs and helps you investigate what it found: a timeline, a network
graph, a process tree, a Kibana-style search and an attack summary. Hayabusa is the only detection engine. Every
alert in the tool is a Hayabusa detection, shown with its Sigma rule, rule ID and version, matched fields,
severity and ATT&CK mapping.

## Requirements

* Windows 10 or 11, x64.
* Microsoft Edge WebView2 Runtime (Evergreen). It is present on Windows 11 and on Windows 10 with current Edge.
  If it is missing, Hayabusa GUI says so at start; install the standalone Evergreen runtime from Microsoft.
* Disk space for the case folder: plan on 0.5–1× the size of the EVTX you load.
* No installer. Copy Hayabusa GUI anywhere and run it. It makes no network connection unless you start a
  threat-intelligence lookup (see *Threat intel*).

**Antivirus.** Hayabusa's rules and its output quote real attack strings (Mimikatz command lines, PowerShell
droppers). Microsoft Defender may quarantine files in the case folder or in
`%LOCALAPPDATA%\soc-tool\hayabusa-…`. On an analysis workstation, keep cases in a folder excluded from
real-time scanning, as your organisation's policy allows.

## Start

1. Run **Hayabusa GUI**. A six-step guide appears the first time (reopen it with **Guide** in the header).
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
   3. **Evidence** (optional here): **Add evidence folder…**, **Add .evtx files…** or drag them onto the window.
   
   **Create case** creates the empty case (add evidence on the next screen); with evidence chosen the button is
   **Create case and analyse…** and goes straight on to the rules prompt and the analysis.
   Or **Open case folder…** to reopen an existing one. Nothing is re-parsed when you reopen.
3. **Add evidence**, in any combination:
   * **Add folder…**: every `.evtx` in it and its subfolders.
   * **Add .evtx files…**: individual files.
   * Drag files or folders onto the window.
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

Original EVTX files are only ever opened for reading.

## Tabs: several pages open at once

Every page opens in a **tab** above the page, like a browser. A tab keeps everything as you left it: the query,
filters, time range, results, scroll position and its own detail panel. Switch tabs and come back; nothing is
reloaded or lost.

* Click a page on the left: you go to its tab (or it opens one).
* **Ctrl+click** or **middle click** a page on the left, or **＋** at the end of the tab bar: the page opens in a
  **new tab**. Open as many Search or Indicator search tabs as you need, each with its own query and time range.
* Drill-downs from any page ("Show in search", "Open evidence events", "Indicator search for this value") open a
  new tab, so the page you came from stays as it was.
* Close a tab with **✕**, a **middle click** or **Ctrl+W**; **Ctrl+Tab** / **Ctrl+Shift+Tab** switch tabs.
  Right-click a tab to duplicate it, move it or close the others; drag a tab to reorder.
* The tabs of a case are remembered: open the case again and they are back (with their queries; the data is
  read again). At most 16 tabs; the one used longest ago makes room.

Every page fits the window: long lists (alerts, results, events, the process tree) scroll inside their own box,
and the page itself does not grow past the window.

## Views

The keyboard shortcut is shown in brackets.

### Choosing rules before an analysis

Pressing **Start analysis** always asks which rules run besides Hayabusa's built-in set:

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
high/critical). Expand a card for its events; mark it Acknowledged, Escalated or False positive. High/critical
groups from your rules, packs and baselines are announced at the top.

### Custom Sigma timeline [5]

The timeline of detections from your rules, packs and IOC lists only (the Hayabusa timeline [4] shows the
built-in rules).

### Devices [6]

Every endpoint as a computer on a network map: the internet cloud feeds the case network, host-to-host connections
are arcs coloured by protocol, a computer's screen shows its most serious finding. Click a computer for its own
page: KPIs, activity per day, alerts, Hayabusa and custom timelines, inbound/outbound connections (each opens the
*when and what* panel), anomalies, accounts and evidence files.

### Network topology [7]

Four drawings of the same endpoint connections, all with protocol filters, outcome filter, detection filter, a time
window and grouping of internet sources (any address with a successful logon is always drawn on its own):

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
the map and the strip stay in view. Each Indicator search tab has its own **From / To** time range (or uses the
timeline selection). For an IP address that the threat-intel lookup checked, a card shows its **verdict**,
country and the VirusTotal / AbuseIPDB numbers. Right-click a value in the lists to include or exclude it in a
Search tab.

### Anomaly dashboard [8]

Built-in baseline rules compare each host, account and host pair with its own history (robust median/MAD per day;
first-time rules use a learning window of the first quarter of each host's active days). The dashboard shows each
rule's findings, per-host daily volume charts with the median and threshold, and the list of findings with the
numbers that triggered them. These are statistics, not Hayabusa detections.

### Attack summary [3]
For the selected time range (or the whole case):
* **Cards**: event and detection counts by severity, top detections, top hosts, top users, top source IPs,
  lateral-movement detections and analyst-view links. Click any row to open the matching detections.
* **What happened**: dated sentences built from templates and real event fields, for example
  *"2020-09-02 11:47:48 UTC: 04246W-WIN10 logged on to 01566S-WIN16-IR over the network (logon type 3) from
  172.16.66.142 as 3B\a-jbrown. Source: Security 4624, record 2171290."* Each sentence has a **sources**
  button that opens the exact events or detections it came from. No language model is used.

### Hayabusa timeline [4]
One row per host (or per user). Markers are detections, coloured by severity. Grey diamonds are notable
events that are not detections (service installs, log clears, account changes, explicit credentials).
Dashed purple lines between rows are analyst-view links. The strip at the top shows raw event density.
* Scroll to zoom, drag to pan. When too many markers fit in one pixel they are shown as squares; zoom in to
  see single markers. Hover anything for details; click to open it.
* **Shift + drag** selects a time range. The range appears in the header and drives the summary, the graph
  (when "selected range only" is ticked), search and exports.

### Entity graph (Network topology → Entity graph)
Nodes: ▢ host · ◇ IP address · ◯ user · ⬡ logon session · ▭ process. A node's border colour is the highest
detection severity it is involved in.
* **Solid coloured edge**: a Hayabusa detection fired on the event behind it.
* **Grey edge**: an observed event with no detection.
* **Dashed purple edge "analyst-view"**: a relationship this tool inferred (see below).

Hover an edge for its time range, users, IPs and event IDs. Click an edge to open the events behind it, or a
node for details. Use **Path between two nodes** and click two nodes to highlight how they connect. Filter by
type, severity and time range. **Hide system accounts** removes SYSTEM, LOCAL SERVICE and machine accounts.

### Process tree [9]
Pick a host. Processes are linked by Sysmon ProcessGuid/ParentProcessGuid, or by PID and time for
Security 4688. Each row shows the full command line, user and start time, a badge with the number of
detections (severity low and above), and a network badge. **Only processes with detections** keeps those
processes plus their parent chain. Click a process for its detections, network connections, children and
events.

### Search [0] (press **/** to type a query)
* **Detections** tab first; **Raw events** one click away.
* The **query bar** takes free text and `Field:value` in any combination: `mimikatz`,
  `administrator EventID:4625`, `EventID:4624 AND LogonType:3`, `host:DC01 AND level:high`,
  `(EventID:4624 OR EventID:4625) AND NOT TargetUserName:guest`. Field names work in any letter case
  (`image:` = `Image:`). Windows paths and values with backslashes work as typed (`C:\Windows\Temp\x.exe`,
  `User:"NT AUTHORITY\SYSTEM"`). `-enc` searches the text "-enc" (a command-line switch); `NOT x` or
  `-Field:value` excludes. When the tool had to adjust what you typed, the line *searched as* shows the exact
  query.
* **No syntax needed:** **＋ Add filter** opens a form: pick a **field** (the fields of this case, those found in
  the current results first), an **operator** (*is, is not, contains, does not contain, is one of, is none of,
  exists, does not exist, is between*) and a **value** (the most common values in the results are offered).
  *Is* matches the whole words of the value, *contains* also inside words (`mimi` finds `mimikatz.exe`).
* **Filters** show as pills under the query: click one to edit it, **±** to switch include / exclude, **●** to
  switch it off without removing it, **✕** to remove it. Filters and the query are combined with AND.
* **Right-click any value** in the results (host, Event ID, channel, any event field in the *Event data*
  column) or in the detail panel: *Include*, *Exclude*, *Contains*, *Does not contain*, search it in a new tab,
  Indicator search for it, copy it.
* **Histogram**: when the hits happened. Drag across the bars to search only that period; click one bar for
  its bin.
* **Fields** (left): every field of the results with how often it is present; click one for its most common
  values with **＋** / **－**, or *Add as column* (raw events).
* Use the From/To boxes (in the displayed time zone), **Whole case**, **Timeline selection**, the host box and
  the severity filter. Each Search tab has its own time range.
* Click a row for details; the detail panel opens inside the tab. In the raw event, hover a value and press
  **＋** or **－** (or right-click it) to filter for it or exclude it.

The detection panel shows:
* the rule title, rule ID and version (the rule's modified date plus the SHA-256 of the exact rule file);
* severity, ATT&CK tactics and techniques, and the rule file;
* **Matched fields**: each field named in the rule's detection block with this event's value. This is
  evidence for the analyst. Hayabusa made the match; the tool does not re-run the rule.
* the fields Hayabusa reported, the rule YAML as run, the source record, and the raw event;
* for correlation rules, the candidate contributing detections;
* **Show line** (next to *Hayabusa output*): Hayabusa's own output line for the detection, read back from the
  output file kept in the case's `hayabusa` folder and checked against the SHA-256 recorded when it was loaded
  (✓ SHA-256 matches, or a warning when the file was changed afterwards).

### Threat intel [V]

Optional and **off by default**: the tool makes no network connection until you start a lookup here or tick
*Threat intelligence* in the dialog before an analysis.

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
  (Ctrl+click: new tab); right-click it for more. The verdict also shows in Indicator search and on the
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
Tag any detection, event, entity, link or process as **suspicious**, **benign** or **needs review**, and add a
note (bottom of every detail panel). Everything is saved in the case and included in exports.

### Export [E]
Choose **HTML report** (one read-only file that opens anywhere), **PDF** (printed by Microsoft Edge), **Word**,
**CSV timeline**, **JSON timeline**, **IOC list** or **Sigma rules from findings**. Exports go to the case's
`exports` folder. Every export records the Hayabusa version and executable hash, the rules commit and rule-set
hash, and the SHA-256 of every input file.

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
data is always UTC. **Dark / Light** [T] switches theme; the light theme is meant for printing and
presentations. Severity colours are the same everywhere: critical (pink-red), high (orange), medium (amber),
low (blue), informational (grey).

## Keyboard shortcuts

`1`–`9`, `0` views · `I` indicator search · `V` threat intel · `/` search · `T` theme · `U` time zone ·
`Shift`+drag select range on the timeline · `Esc` close panel or menu · `Ctrl`+click a page: new tab ·
`Ctrl`+`W` close tab · `Ctrl`+`Tab` next tab · right-click a value: include / exclude · `?` list of shortcuts.
