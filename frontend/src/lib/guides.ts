// "How do I ...?": every guide is a short moving picture (public/assets/guide/<id>.gif, recorded from the real app on
// a made-up case by scripts/demo/guides.cjs) and the steps in words. The same list makes docs/how-it-works.md and the
// pictures of the web manual (scripts/demo/make_docs.mjs).
import type { View } from './state.svelte';

/** what the guides are about, in the order of an investigation */
export const TOPICS = ['Start', 'Read the alerts', 'Search', 'Put it on the timeline', 'Build the timeline', 'Choose the time', 'Look around the case', 'Write it down', 'Make it yours'] as const;
export type Topic = (typeof TOPICS)[number];
export interface Guide {
  id: string;
  topic: Topic;
  title: string;
  /** what it is for, one line */
  about: string;
  steps: string[];
  /** pages it belongs to (the first guide of a page opens with it) */
  pages: View[];
  /** words for the search box */
  words?: string;
}

export const GUIDES: Guide[] = [
  { id: 'new-case', topic: 'Start', title: 'Analyse event logs', about: 'From a folder with .evtx files to a case', pages: ['case'], words: 'start evtx folder kape velociraptor analysis rules sigma',
    steps: ['Give the case a name and choose where it is kept.', 'Add the folder with the .evtx files. Subfolders are searched too, and the files are only read.', 'Press "Create case and analyse", and choose extra Sigma rules if you want.', 'When the bar is full, every page of the case is ready: "Open the alerts".'] },
  { id: 'import', topic: 'Start', title: 'Open results of Hayabusa you already have', about: 'A CSV or JSON timeline, for example of a colleague', pages: ['case'], words: 'import csv json jsonl results colleague existing hayabusa output file',
    steps: ['Under "Import Hayabusa results" give the case a name and choose where it is kept.', 'Add the file that csv-timeline or json-timeline has written, with any profile.', 'Press "Import as a new case". Searching, marking, the timeline and the exports work with it.', 'What needs the log files themselves (process tree, devices, network topology) stays empty.'] },
  { id: 'own-rules', topic: 'Start', title: 'Use your own Sigma rules', about: 'They run beside the 5,000 that are built in', pages: ['custom', 'case'], words: 'sigma rule custom yml yaml folder pack community own detection',
    steps: ['Press "Start analysis": the question which rules shall run comes first.', 'Choose "Yes, run my rules" and add the folder with your .yml files. It says at once how many of them can be used.', 'Community packs are ticked on or off below.', 'What your rules find is on the Alerts page and on the Custom Sigma timeline.'] },
  { id: 'read-alert', topic: 'Read the alerts', title: 'Read an alert', about: 'The command, the user and the process come first', pages: ['alerts'], words: 'details command line user process evidence why fired rule',
    steps: ['Click an alert (on the Hayabusa Timeline: double-click it).', 'On top: what was run, by which program and which user. The words the rule looks for are highlighted.', '"Show in process tree" and "±5 min" show what happened around it.', 'The rule, its file and the evidence hashes are at the bottom.'] },
  { id: 'triage', topic: 'Read the alerts', title: 'Work through the alerts', about: 'Acknowledge, escalate, false positive', pages: ['alerts'], words: 'triage acknowledge escalate false positive status queue open done review',
    steps: ['A card stands for one rule on one computer. "Show events" opens what is behind it.', '"Acknowledge" and "False positive" take the card off the open ones; "Escalate" marks it and keeps it there.', '"Status" at the top shows again what was put away.', '"Mark all …" puts every event of the card on the timeline at once.'] },
  { id: 'verdict', topic: 'Read the alerts', title: 'Say what an alert is', about: 'Malicious, suspicious, benign, false positive', pages: ['alerts', 'annotations', 'search'], words: 'verdict malicious suspicious benign false positive note mark comment why',
    steps: ['Right-click an alert, on any page, and choose "Verdict".', '"Add note…" in the same menu keeps the reason.', 'The sign of the verdict stands in every list, and it can be searched for: Verdict:malicious.', 'The Annotations page lists them all, and they are in every export.'] },
  { id: 'search', topic: 'Search', title: 'Search like in Kibana', about: 'Every field of every detection', pages: ['search'], words: 'kql lucene query filter columns field value discover',
    steps: ['Type a query, for example Level:crit or EventID:4624 and LogonType:10. Fields and values are suggested while you type.', 'Click a field on the left for its most frequent values; ⊕ and ⊖ filter for them.', 'Open a row with ▸ for all of its fields.', 'The three dots of a column copy all of its values.'] },
  { id: 'filters', topic: 'Search', title: 'Filter with clicks', about: 'Without typing a query', pages: ['search'], words: 'filter pill include exclude pin disable negate field value plus minus',
    steps: ['Click a field on the left for its most frequent values. ⊕ shows only that value, ⊖ hides it.', 'Every filter stands under the query. Click it to turn it round, to switch it off for a moment or to pin it.', 'A pinned filter also counts for the alert list of the Hayabusa Timeline.'] },
  { id: 'columns', topic: 'Search', title: 'Arrange the results', about: 'The columns you need, and their values on the clipboard', pages: ['search'], words: 'column add remove width fit copy values clipboard sort excel unique drag',
    steps: ['The + beside a field on the left makes it a column.', 'Double-click the line right of a title: the column becomes as wide as its data. Drag a title to move it.', 'The three dots of a column: "Copy the data" copies the values of all results, each one once, or with counts for Excel.'] },
  { id: 'saved-searches', topic: 'Search', title: 'Keep a search', about: 'Saved searches, and your last queries', pages: ['search'], words: 'save saved search history recent query star again',
    steps: ['★ beside the query, then "Save the current search…". The query, the filters and the columns are kept.', 'A click on its name brings it back, in every case.', '⟲ lists your last queries.'] },
  { id: 'pivot', topic: 'Search', title: 'Look around an alert', about: 'What happened just before and after it', pages: ['search', 'alerts', 'investigation'], words: 'pivot surrounding events same user computer five minutes context before after',
    steps: ['Right-click an alert and choose "Pivot".', '"±5 minutes" shows everything around it, on all computers or on the same one. Or go on with the same user or the same rule.', '"Surrounding events" in the same menu lists the ten before it and the ten after it.', '✕ beside the time at the top goes back to the whole case.'] },
  { id: 'add-to-timeline', topic: 'Put it on the timeline', title: 'Put an alert on the timeline', about: 'With an attack phase, or without one', pages: ['investigation'], words: 'add right click hotkey a phase category mark plus',
    steps: ['Right-click an alert, on any page.', '"Add to timeline" adds it as it is. "Add to timeline with a phase" also says which step of the attack it was.', 'Faster: point at the alert and press A, or Shift+A to choose a phase. The small + on the row does the same.', 'Wrong one? Ctrl+Z.'] },
  { id: 'select-many', topic: 'Put it on the timeline', title: 'Select many alerts at once', about: 'Hold the mouse and pull', pages: ['investigation'], words: 'hold drag select multiple critical high filter all',
    steps: ['Show only what you want, for example critical and high.', 'Hold the mouse button on an alert and pull over the others. The list scrolls on at its edge.', 'Right-click one of them: everything you do counts for all. Or drag them onto the timeline.', 'Ctrl+click adds single alerts. "Select all" (Ctrl+A) takes the whole list, also what is further down; on the Search page the box in the header does the same.'] },
  { id: 'select-all', topic: 'Put it on the timeline', title: 'Take everything a search found', about: 'All results at once', pages: ['search'], words: 'select all ctrl a mark all results everything bulk undo',
    steps: ['Search or filter until only what you want is left.', 'The box in the header of the table, or Ctrl+A, selects every result, also those further down.', 'Right-click one of them: what you choose counts for all.', 'One Ctrl+Z takes all of it back.'] },
  { id: 'select-events', topic: 'Put it on the timeline', title: 'Pick events on a detection timeline', about: 'Pull a box over them, then right-click', pages: ['custom', 'timeline'], words: 'box select ctrl drag events canvas markers add timeline',
    steps: ['Press "Select events", or hold Ctrl.', 'Pull a box over the events you want.', 'Right-click them: onto the Hayabusa Timeline, with or without a phase.'] },
  { id: 'custom-event', topic: 'Put it on the timeline', title: 'Add something that is not in the logs', about: 'A phishing mail, a call, a line of the firewall', pages: ['investigation'], words: 'custom manual event entry phishing firewall note',
    steps: ['Press "+ Custom event" (or C).', 'Write what happened and when. Computer, user, command and where you know it from are optional.', 'It takes its place in time between the alerts.', 'The full-details export says that it was added manually.'] },
  { id: 'edit-timeline', topic: 'Build the timeline', title: 'Arrange the timeline', about: 'Move, delete, take notes, change the look', pages: ['investigation'], words: 'move delete note template vertical boxes kill chain undo pin',
    steps: ['Pull a box over entries, then Delete them or drag them to another place.', 'Double-click an entry for its details; right-click it for a note, a label or another phase.', 'Pick one of eight templates.', 'Every change can be undone with Ctrl+Z.'] },
  { id: 'templates', topic: 'Build the timeline', title: 'Change how the timeline looks', about: 'Eight templates, light and dark', pages: ['investigation'], words: 'template layout vertical horizontal boxes kill chain host table story cards light dark width',
    steps: ['The small pictures above the timeline are the templates. One click changes it, nothing is lost.', '"By host" shows how the attack moved from computer to computer; "Table" and "Story" are made for reports.', '☀ and ☾ switch the colours of the picture.'] },
  { id: 'notes', topic: 'Build the timeline', title: 'Write on the timeline', about: 'Notes on events and on phases', pages: ['investigation'], words: 'note comment box phase label rename title write',
    steps: ['Click an entry, then "Note…" in the bar at the bottom.', 'In Boxes and Kill chain a phase can have a note, too: click its title.', 'F2 gives an entry another title. The rule behind it stays.', 'Notes are in the copied picture and in both exports.'] },
  { id: 'redact', topic: 'Build the timeline', title: 'Hide names before you share it', about: 'Computers, users and addresses', pages: ['investigation', 'export'], words: 'redact mask anonymise hide hostname user ip client privacy share',
    steps: ['Open "Options" above the timeline and tick "redact".', 'Computers, users, IP addresses and account numbers get stand-ins. The same name always gets the same one, so the story can still be followed.', 'The copied picture and every export of the timeline are masked in the same way.', 'Names that only you wrote, in a title or a note, are not known to the program: read them once more.'] },
  { id: 'export', topic: 'Build the timeline', title: 'Put the timeline into a report', about: 'As an image, or with everything about every alert', pages: ['investigation'], words: 'export copy image word html csv redact png svg report',
    steps: ['"Copy image", then Ctrl+V in Word.', '"Export…" offers two versions: your timeline, or full details of every alert.', '"redact" hides computer names, addresses and users first.'] },
  { id: 'time-range', topic: 'Choose the time', title: 'Look at one period', about: 'One time range for every page', pages: ['timeline', 'custom'], words: 'drag range zoom period detection timeline list arrow keys next previous event',
    steps: ['Pull over the detection timeline: that period is selected, on every page.', 'The list below holds exactly its detections.', 'Click one for its details, then go through them with ↓ and ↑. After a click in the details the arrows scroll the details.', 'Drag the edges to change it. "Reset" goes back to the whole case.'] },
  { id: 'arrow-keys', topic: 'Choose the time', title: 'Go through events one by one', about: 'With the arrow keys, while the details stay open', pages: ['timeline', 'custom'], words: 'arrow keys next previous event details keyboard up down',
    steps: ['Click an event, in the list or on the chart: its details open.', '↓ and ↑ go to the next and the previous one. Hold the key to run through many.', 'A puts the one you are looking at on the timeline.', 'After a click in the details the arrows scroll the details; a click on the list brings them back.'] },
  { id: 'time-picker', topic: 'Choose the time', title: 'Set the time exactly', about: 'One time range for all pages', pages: ['timeline', 'summary'], words: 'time picker range absolute last hours days start end previous next period',
    steps: ['Click the time at the top of the window.', 'Choose "Last 24 hours" and the like (counted back from the last event of the case), or type a start and an end.', '‹ and › go to the period before and after it, ⊖ makes it longer.', '✕ goes back to the whole case.'] },
  { id: 'summary', topic: 'Look around the case', title: 'See the whole attack on one page', about: 'The attack summary', pages: ['summary'], words: 'summary overview top hosts users narrative what happened report',
    steps: ['The cards count what was found in the case, or in the selected time range.', 'Click a row for its detections. Right-click it to put all of them on the timeline.', '"What happened" tells the story in sentences. "sources" opens the events behind a sentence.'] },
  { id: 'process-tree', topic: 'Look around the case', title: 'Find out what started what', about: 'The process tree', pages: ['process'], words: 'process tree parent child command sysmon 4688',
    steps: ['In the details of an alert, press "Show in process tree".', 'The process is shown with everything above and below it.', 'Click any process for its command line, detections and connections.', 'Untick "only processes with detections" to see everything that ran.'] },
  { id: 'devices', topic: 'Look around the case', title: 'See the computers and who talked to whom', about: 'Devices and the network topology', pages: ['graph', 'devices'], words: 'network map topology host connections rdp smb lateral movement',
    steps: ['Devices: every computer of the case, the most serious one first. Click one for its own page.', 'Network topology: who connected to whom, over which protocol.', 'Click a line for the logons behind it.'] },
  { id: 'hour-by-hour', topic: 'Look around the case', title: 'Read the connections hour by hour', about: 'The time window of the network topology', pages: ['graph'], words: 'topology time window hour next previous strip connections brute force network',
    steps: ['Drag over the strip above the drawing: only the connections of that time are drawn.', '"next ▶" goes on to the next period that has connections.', 'Click a line for the accounts and events behind it.', '"whole case" shows everything again.'] },
  { id: 'anomaly', topic: 'Look around the case', title: 'Find what is unusual', about: 'The anomaly dashboard', pages: ['anomaly'], words: 'baseline spike first time unusual failed logons',
    steps: ['Every computer is compared with its own normal days.', 'Click a rule to see only its findings.', 'Click a finding for the numbers and the events behind it.'] },
  { id: 'indicator', topic: 'Look around the case', title: 'Follow an address, a user or a file', about: 'The indicator search', pages: ['pivot'], words: 'ioc ip hash user indicator pivot threat intel',
    steps: ['Type an address, a user name, a file name or a hash.', 'Every computer it appears on lights up, with when and how often.', 'Right-click any value in the app and choose "Indicator search" to get here with it.'] },
  { id: 'threat-intel', topic: 'Look around the case', title: 'Check addresses online', about: 'VirusTotal and AbuseIPDB, only when you want it', pages: ['intel'], words: 'threat intelligence virustotal abuseipdb api key malicious ip reputation',
    steps: ['Enter your own key of VirusTotal or AbuseIPDB (both have a free plan). It is stored encrypted for your Windows account.', 'Press "Start lookup". Only the public addresses of the case are sent, nothing else.', 'Malicious addresses are then marked on every page.'] },
  { id: 'annotate', topic: 'Write it down', title: 'Tag something and write a note', about: 'Suspicious, benign, needs review', pages: ['annotations'], words: 'annotation tag note comment review suspicious benign',
    steps: ['Open anything: a process, an event, a connection.', 'At the bottom of its details choose a tag, write a note and press "Save annotation".', 'The Annotations page lists all of them. They are saved in the case and go into the exports.'] },
  { id: 'report', topic: 'Write it down', title: 'Export the case', about: 'HTML, PDF, Word, CSV, JSON', pages: ['export'], words: 'export report html pdf word docx csv json ioc sigma hash',
    steps: ['Choose from which severity on, and whether only for the selected time range.', 'Press a format. The file goes into the exports folder of the case.', 'Every export names the Hayabusa version, the rules and the SHA-256 of every log file.', 'For the attack timeline alone use "Export…" on the Hayabusa Timeline.'] },
  { id: 'themes', topic: 'Make it yours', title: 'Change the look', about: 'Eleven themes, light and dark', pages: [], words: 'theme dark light windows 11 colours contrast glow sunrise',
    steps: ['Press "Themes" at the top.', 'Click a theme: it applies at once, in every window.', 'T switches between light and dark. "Same as Windows" follows your Windows setting.'] },
  { id: 'windows', topic: 'Make it yours', title: 'Work with several windows', about: 'Everything stays in step', pages: ['investigation'], words: 'window second screen monitor detach popup sync multi new',
    steps: ['Ctrl+click a page in the sidebar, or press ⧉: the page opens in a window of its own, for a second screen.', 'What you mark in one window is in the others at once. So are the time range and the filters.', 'The alert list and the graphic of the Hayabusa Timeline can each have their own window, too.'] },
  { id: 'phases', topic: 'Make it yours', title: 'Your own phases and colours', about: 'The steps of the attack, as you name them', pages: [], words: 'phase colour color settings custom kill chain order rename',
    steps: ['Open the settings: ⚙ at the top, in a small window behind ⋯.', 'Change a colour, a name or the order, or add a phase.', '"Save phases": every mark and the timeline take the new colours.'] },
  { id: 'defaults', topic: 'Make it yours', title: 'Save your setup', about: 'And come back to it with one click', pages: [], words: 'default settings save reset columns theme filters factory setup',
    steps: ['Arrange the theme, the columns, the filters and the template as you like to work.', '"Save as default" at the top (in a small window behind ⋯) keeps all of that.', '"Default" brings it back, whatever was changed since. Marks and notes are never touched.'] },
];
export const guideById = (id: string | null | undefined) => GUIDES.find((g) => g.id === id);
export const guidesFor = (v: View) => GUIDES.filter((g) => g.pages.includes(v)).sort((a, b) => a.pages.indexOf(v) - b.pages.indexOf(v));
/** The guide that a page offers by itself, until it is closed there. Where an empty page explains the first step already, the next one. */
export const hintFor = (v: View): Guide | undefined => (v === 'investigation' ? guideById('select-many') : v === 'annotations' ? guideById('verdict') : guidesFor(v)[0]);
/** From the logs to the report, on the start page. */
export const WAY = ['new-case', 'read-alert', 'add-to-timeline', 'edit-timeline', 'export'];
export const guideSrc = (id: string) => `/assets/guide/${id}.gif`;
/** One picture of the film, for somebody who switched animations off in Windows. */
export const guideStill = (id: string) => `/assets/guide/${id}.webp`;
