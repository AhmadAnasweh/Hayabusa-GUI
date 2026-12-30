# Known limitations (v2.2.0, Hayabusa 4.4.0, rules 58f8f145)

## What Hayabusa cannot detect (or detects under different labels)

* **Coverage depends on what was logged.** Without Sysmon, process-creation detections rely on
  Security 4688 (often without command lines). Without the relevant audit policies (logon, object access,
  directory-service changes), whole technique families leave no events. Missed detections caused this way are
  classified as *data* or *rule* in tests/detection/results.
* **Measured against public ground truth** (file-level labels, details in docs/test-report.md):

  | Dataset (labels) | Recall (low+) | Precision (low+) |
  |---|---|---|
  | EVTX-ATTACK-SAMPLES (tactic) | ~51% | ~27% |
  | EVTX-to-MITRE-Attack (technique) | ~31% | ~18% |

  Low precision mostly reflects single-label ground truth: samples contain other real activity. Many misses
  are detections Hayabusa mapped to a different ATT&CK technique than the dataset label.
* **Informational rules are records, not alerts.** Thousands of informational detections (logons, process
  starts) are expected; filter by severity.
* **Correlation limits in Hayabusa 4.4.0** (verified in the VM, docs/hayabusa-findings.md):
  * Sigma correlation `aliases` is ignored. Cross-host correlations can only group by a field with the same
    name in every referenced rule.
  * A `group-by` field that is missing from the events groups everything together.
  * Correlation rows carry no record ID. The tool lists *candidate* contributing detections (same rule
    references, time window and group-by values), labelled as candidates.
  * For rules referenced by temporal correlations, Hayabusa also emits per-group aggregate rows (count plus the
    group-by value, no record) under a rule ID it generates at random on each run. The tool shows them as
    correlation rows and resolves the rule by file and title.
  * Sigma correlations cannot require "different Computer". soc-tool's "explicit credentials then network
    logon" rule can therefore also fire when both events are on the same host. Check the Computer of each
    contributing detection.
* **Rule configuration change.** The case copy of each correlation rule gets `generate: true`, so referenced
  rules emit their own detections. Detection counts are therefore higher than a vanilla Hayabusa run with the
  same flags. Every extra row is explained by verify-parity.ps1, and no vanilla detection is lost.
* **ATT&CK naming.** Hayabusa maps `attack.defense-evasion` to the *Stealth* tactic, and writes tactics as
  abbreviations; the tool shows full names.

## What the tool cannot link

* **IP → host attribution** needs the host's own events showing its address: Sysmon 3 (SourceIp of
  connections it initiated) or Security 5156. Without them, a network logon from 10.0.0.5 cannot be
  attributed to a host. It still appears as an IP node, and WorkstationName is used when present.
* IP ownership is treated as static for the whole case. DHCP reassignment and VPN/NAT are not modelled.
  Addresses claimed by more than one host are ignored for linking.
* WorkstationName can be spoofed (e.g. by attack tools) and is only a NetBIOS name. Links based on it alone
  are *medium* confidence.
* Explicit-credential pairing (4648 → 4624) uses a 120 s window and requires the same account name.
* Kerberos links need the service name to match a host in the case (`HOST$`).
* No network, firewall, proxy, EDR or Linux telemetry is linked; only Windows event logs.
* **Host names are matched by short name** (first DNS label, upper case). Loading unrelated datasets into
  one case can link different machines that share a name (e.g. `PC01` in two unrelated samples). Use one case
  per incident.
* The process tree links Security 4688 children to parents by PID and time. PID reuse can link a child to the
  wrong parent. Processes that started before logging appear under a placeholder parent.

## Clock skew

* Skew is estimated only from 4648 → 4624 pairs for the same account across two hosts; at least 3 pairs are
  needed to flag a host pair. Skew larger than 15 minutes cannot be estimated.
* Offsets are one constant per host. Drift, and clock changes during the case (4616 / Kernel-General 1), are
  listed but not applied automatically.
* Offsets are applied to link pairing and, optionally, to timeline display. Stored timestamps, search time
  filters and exports always use the recorded time.
* **Unresolved in the test data.** None of the public datasets contains cross-host 4648/4624 pairs, so no
  skew was estimated or flagged on real data. The skew logic is verified by unit tests with synthetic
  events (45 s and 300 s skew, with and without correction).

## Platform and scale

* Needs a current browser (Chrome and Edge are tested). PDF export requires Microsoft Edge.
* Measured data volumes: 133 MB of EVTX (599 files, 47,699 events) in 38 s; 1.25 GB (204 files, 1.06 million events, 334,000 detections):
  reading the events took 3.4 minutes from a hard disk; 650,000 detections in one case. The design targets more than 10 GB
  (streaming parse, on-disk index, capped queries); that scale is not measured.
* The whole-case summary considers at most 50,000 detections. The graph draws at most the selected number of
  edges, strongest detections first. Timeline markers switch to aggregated squares above 6,000 detections in
  view.
* Input is EVTX only. Hayabusa can read JSON logs (`-J`), but the tool's raw-event parser cannot; OTRF
  Security-Datasets (JSON) and Splunk BOTS (Splunk-indexed) were not usable for that reason.
* Live collection needs administrator rights. Events written during the `wevtutil` export may be missing
  from the copy.
* **The very first start** shows nothing while Hayabusa and its 5,000 rule files are unpacked: some seconds on an SSD, up to a minute on a hard disk
  with an antivirus. The browser opens when that is done; later starts take a second.
* Hayabusa GUI is not Authenticode-signed, so SmartScreen may warn on first run. Hayabusa's own executable is not
  signed by its publisher either; the tool verifies it by SHA-256.
* Antivirus may quarantine Hayabusa rule files and case files, because they quote attack strings.
* Cases are single-user. There is no concurrent editing.
* The narrative is template-based. The optional language-model rewrite mentioned in the brief is not
  implemented in v1.

## Added with Hayabusa GUI (rule sources, baselines, topology)

* **YARA does not apply to EVTX.** YARA matches bytes in files or memory; event-log detection uses Sigma.
* **SigmaHQ is already in the pinned rules.** hayabusa-rules `58f8f145` contains the full current SigmaHQ Windows set
  (all 4,824 converted rules match the latest SigmaHQ by id), so extra coverage comes from community packs and your
  own rules. Pack rules that duplicate a built-in rule are skipped.
* **Not every Sigma rule converts.** Rules with custom categories (`category: rdp`), old multi-document syntax,
  `near`/aggregation-pipe conditions, invalid YAML, or fields that exist in neither Sysmon nor the built-in event
  are reported on the rules prompt / in `case\rules\soc-tool-rule-sources.json` and are not run.
  Packs shipped (measured on a real 745-file case): mdecrevoisier 275 rules from 335 files (83 files not usable), mbabinski 335 from
  211 files (23 duplicates skipped), joesecurity 200 from 119 files (7 with invalid YAML), tsale 39 (51 duplicates).
* **Baselines need history.** Hosts with fewer than 8 active days are compared hour by hour; with fewer than 12 active hours
  there is no baseline. First-time
  rules (new contacts, new accounts, rare processes, new services) only fire after each host's learning window (the
  first quarter of its active days, 3–14 days), so activity inside that window is never "new".
* **"Network logon" is not "SMB".** A type-3 logon can be SMB, RPC, WinRM or RDP with NLA (internet RDP brute force
  appears as type-3 failures). Connections are labelled SMB only from share access (5140/5145) or port 445 in
  Sysmon 3 / Security 5156. Cases without those events (like the 745-file case measured) show no SMB edges.
* **Host addresses** come from Sysmon 3 / 5156 local addresses and from evidence folders named after an IP (the
  folder's dominant host). Addresses shared by several hosts are not mapped to any of them.
* **First visit of a page on a large case** still runs its query (Network topology and Devices about 0.4–0.7 s on a case of 650,000
  detections, much more from a hard disk while the database is not in memory). On a hard disk a database of up to 1 GB is read in one go when the
  case is opened (40,000 detections: 5 seconds together with the first page); a larger one follows in the background, and its first pages take their
  time. Keep large cases on an SSD. Later visits come from the page cache. Filter
  changes (time window, protocols, outcome) are new queries. The data pages are answered one after the other, the page opened
  last first; marks, the timeline, the lists and the settings do not wait for them (2.2).
* **Indicator search matches whole values and words.** An address, user, host or hash must be typed in full; a
  phrase matches the words in order (`mimikatz.exe` finds `C:\Tools\mimikatz.exe`). Part of a word or hash
  (`DEADBEEF` of a longer hash) is not found; use Search with a wildcard for that. The rules list is built from
  the first 200,000 detections that mention the value.
* **Cases from older builds keep the larger layout** (each Hayabusa line and the event fields inside the alerts
  rows). They open and work as before; analysing the evidence again into a new case gives the smaller layout.
  Their search index also leaves out words of 40 or more characters (Tantivy's default text analysis), so a
  SHA-1 or SHA-256 hash is found there only in the process records, not in the text of every event; Indicator
  search says so when it happens. New cases keep words up to 256 characters.
* **The activity strip uses UTC hours.** In a local zone with a half-hour offset (e.g. UTC+05:30) its hourly bars
  are half an hour off the local hour boundaries; typed From / To times are exact in any zone.

## Threat intel (1.1)

* Verdicts are this tool's reading of VirusTotal / AbuseIPDB answers plus the high-risk country list; a
  country is where the address is registered, not who used it (VPNs, cloud hosting). An address in a
  high-risk country is marked malicious by design, even when both services call it clean: review it.
* The VirusTotal public API allows 4 lookups a minute and 500 a day: a case with 1,000 public addresses takes
  more than one day with a free key. Addresses are checked most relevant first (logons from them, then inbound
  connections); **Continue** checks the rest later.
* Only addresses seen in connections and events are checked (not domains or hashes).
* The first-seen rules work on the connections the tool built (logons, RDP, shares, NTLM/Kerberos, Sysmon 3,
  Security 5156). An address that only appears in other events is in the table but cannot trigger them.
* Documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are not public and never sent; the
  synthetic demo case uses them with a local stand-in for the two services (`tests/intel/mock_ti.py`).

## The local web app (2.0)

* **Antivirus web scanning.** Products that inspect web traffic (seen with Kaspersky Premium's web protection) also
  scan the browser's connection to 127.0.0.1 and may replace an answer that contains detection data (Mimikatz command
  lines, encoded PowerShell) with their own block page (HTTP 499). Hayabusa GUI says so in the header (**⚠ Antivirus
  blocked N answers**), does not repeat the blocked request for five minutes (or until **Try again**), and never disguises
  the data; the place of the answer says that it was blocked and shows nothing of an earlier one (2.2). In a long list a block of 100 rows
  is missing when one of them is blocked. The fix is on the antivirus side (trust the program for 127.0.0.1), which
  is the administrator's decision; Hayabusa GUI cannot and does not try to get around it.
* **Antivirus and rule files.** An antivirus can also refuse to let anybody open single rule files (seen with Kaspersky and two
  WMI rules). These rules do not run; the case page names them. Everything else runs. Hayabusa GUI does not get around it: allow
  the files in the antivirus if you want the rules.
* **The same evidence from another place is new evidence.** A log file is known by its path. Added again from another folder or under another drive
  letter, its events and detections are in the case twice. For "Analyse again…" give the drive the letter it had.
* **Analysing more logs into a case** counts correlations again: "6 logons" over more files is another detection than the "4 logons"
  of the first analysis, and both are listed.
* **Horizontal, Kill chain and By host** grow with the number of events and scroll sideways; "fit to window" fits the other five
  templates.
* **Marks made while an analysis runs** wait for its current step, usually well under a second. A single step on a very large case can take longer than
  twenty seconds; the mark is then not saved, and a message says so.
* **Selecting on the detection timeline** goes up to 5,000 single detections; a larger box is handled as "all detections of this
  period and these hosts".
* **No drag-and-drop of evidence.** A browser page does not learn where a dropped file lives, and the analysis must
  read the original file in place (read-only, hashed). Paths are typed / pasted or chosen with the built-in browser
  of folders.
* **Imported Hayabusa results** have no raw events: the Raw events view, topology, devices, process tree and
  analyst-view links stay empty for such a case; Search, marking, the Hayabusa Timeline and exports work.
* **Pop-up blockers.** "Open in new window" uses `window.open` from a click; a browser set to block all pop-ups
  shows a notice and the page stays where it is. Window positions are restored as far as the browser allows (browsers
  may keep a window inside the screen or ignore the position on some window managers).
* **One sign-in per start.** The sign-in link the launcher opens works once and for two minutes. Tabs of an earlier
  start cannot sign in again (by design); start Hayabusa GUI again or click its notification-area icon for a new tab.
* **Copy image** needs a browser with the asynchronous Clipboard API for images (Chrome / Edge 76+, Firefox 127+,
  Safari 13.1+). The test machine had no Microsoft Word: pasting was verified through the Windows clipboard (the PNG
  that Word receives) and the saved pictures, not inside Word itself.
* **Copy the data** of a column reads up to 200,000 results for event fields (Hayabusa's own columns: every result) and
  copies up to 64 MB; the message says when only a part was read. The menu is on the detections view; the raw events view
  has its own table without it.
* **Threat names** come from Microsoft Defender's events (`Threat` in Hayabusa's details, `Threat Name` in the event).
  Other antivirus products write other fields; those stay visible in the details.
* **Full details exports** of very large timelines (thousands of entries) make very large Word files; the CSV is the
  better choice there.
* **Filter lists of the Hayabusa Timeline** offer up to 5,000 computers, tactics and rules (most frequent first);
  type any other value in the alert list's search box (`RuleTitle:"…"`).
* **At most 1,000,000 detections per action** ("Select all", "Mark all results…", marking an Alerts group). With hundreds of thousands a mark
  takes some seconds, and so does Ctrl+Z, which takes back all of them. The Hayabusa Timeline itself is made for the steps of an attack: Hayabusa GUI
  asks before it puts more than 2,000 detections on it.
* **Browser zoom** is supported from 50 % to 200 % (tested). The sidebar collapses to its keys below 1,000 px of
  window width.
* **The Annotations page lists the newest 1,000** marks and tags, the reports the newest 2,000. The CSV and JSON timelines have the marks of every detection; the
  Search page finds all of them (`Phase:* or Verdict:* or Note:*`).
* **The moving pictures** play as long as a hint is open. **Got it** closes it; with the animations of Windows switched off they stand still.
