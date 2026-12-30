// The two versions of a timeline export. "My timeline" is what the graphic shows: times, phases, titles, notes.
// "Full details" is the same timeline plus everything Hayabusa reported about each detection: the rule, the threat
// name, computer, event, ATT&CK, every event field and where the evidence is. Both follow the timeline's options
// (time zone, hostnames, redaction).
import { fmtTs, verdictOf, tacticName, sevFor } from './format';
import { makeRedactor, sortEntries, CUSTOM, CUSTOM_LONG } from './timeline';
import type { Entry, Opts } from './timeline';

export interface Fact { k: string; v: string }
export interface Section {
  n: number;
  time: string;
  title: string;
  threat: string;
  phase: string;
  host: string;
  verdict: string;
  note: string;
  /** ×N of a grouped entry */
  count: number;
  /** a custom event: added manually by the analyst, not from the logs, no detection behind it */
  manual: boolean;
  /** the detection: rule, severity, computer, event ... */
  facts: Fact[];
  /** Hayabusa's Details (what the rule author chose to show) */
  details: Fact[];
  /** every other field of the event */
  fields: Fact[];
  evidence: Fact[];
}

const HOST_FIELD = /^(computer|computername|workstation|workstationname|srchost|srccomp|tgthost|hostname|sourcehostname|destinationhostname)$/i;
const USER_FIELD = /(user|username|accountname|subjectusername|targetusername|tgtuser|srcuser|detection user|samaccountname)$/i;
const NOT_NAME = /^(-|n\/a|system|local service|network service|anonymous logon|null|localhost|administrators|users|\d[\d.]*|[0-9a-f:]+)$/i;

const text = (v: unknown): string => (v === null || v === undefined ? '' : Array.isArray(v) ? v.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v));
const pairs = (o: unknown): [string, string][] => Object.entries((o ?? {}) as Record<string, unknown>).map(([k, v]) => [k, text(v)] as [string, string]).filter(([, v]) => v !== '' && v !== '-' && v !== 'n/a');

/** Everything about every entry, in timeline order. `rows`: the full detections by id (discover.get_many). */
export function sections(input: Entry[], rows: Map<number, any>, o: Opts): Section[] {
  const es = sortEntries(input);
  const hosts: string[] = [], users: string[] = [];
  if (o.redact) {
    for (const r of rows.values()) {
      for (const [k, v] of [...pairs(r.Details), ...pairs(r.AllFieldInfo), ['Computer', text(r.Computer)] as [string, string]]) {
        const t = v.trim();
        if (NOT_NAME.test(t) || t.length < 2 || /[\s\\/]/.test(t.replace(/^[^\\]*\\/, ''))) continue;
        if (HOST_FIELD.test(k)) hosts.push(t);
        else if (USER_FIELD.test(k)) (t.endsWith('$') ? hosts : users).push(t.endsWith('$') ? t.slice(0, -1).replace(/^.*\\/, '') : t);
      }
    }
  }
  const red = o.redact ? makeRedactor(input, { hosts, users }) : (s: string) => s;
  const facts = (list: [string, string][]): Fact[] => list.filter(([, v]) => v).map(([k, v]) => ({ k, v: red(v) }));
  return es.map((e, i) => {
    const r = e.kind === 'alert' ? rows.get(e.id) : undefined;
    const det = pairs(r?.Details);
    const seen = new Map(det);
    const rule = e.ruleTitle ?? '';
    return {
      n: i + 1,
      time: e.ts === null ? '' : fmtTs(e.ts, o.tz),
      title: red(e.title),
      threat: e.threat ?? '',
      phase: e.phase ?? '',
      host: o.hosts ? red(e.host) : '',
      verdict: verdictOf(e.verdict)?.label ?? '',
      note: e.note ? red(e.note) : '',
      count: e.count ?? 1,
      manual: e.kind === 'manual',
      facts: r ? facts([
        ['Rule', rule !== e.title ? rule : ''],
        ['Threat name', e.threat ?? ''],
        ['Severity', text(r.Level)],
        ['Time', e.count && e.count > 1 && e.tsEnd ? `${fmtTs(e.ts, o.tz)}  →  ${fmtTs(e.tsEnd, o.tz)}  (${e.count} detections; the details are those of the first)` : fmtTs(e.ts, o.tz)],
        ['Computer', o.hosts ? text(r.Computer) : ''],
        ['Channel', text(r.Channel)],
        ['Provider', text(r.Provider)],
        ['Event ID', text(r.EventID)],
        ['Record ID', text(r.RecordID)],
        ['ATT&CK tactics', ((r.MitreTactics ?? []) as string[]).map(tacticName).join(', ')],
        ['ATT&CK techniques', text(r.MitreTags)],
        ['Other tags', text(r.OtherTags)],
      ]) : e.kind === 'manual' ? facts([
        ['Origin', CUSTOM_LONG],
        ['Known from', e.fields?.source ?? ''],
        ['Severity', e.fields?.level ? `${sevFor(e.fields.level, 'light').name} (set by the analyst)` : ''],
        ['Time', e.ts === null ? '' : fmtTs(e.ts, o.tz)],
        ['Computer', o.hosts ? e.host : ''],
        ['User', e.fields?.user ?? ''],
        ['Command / process', e.fields?.command ?? ''],
        ['IP address', e.fields?.ip ?? ''],
        ['Added to the timeline', e.created ? fmtTs(Date.parse(e.created) * 1000, o.tz, false) : ''],
      ]) : [],
      details: facts(det.filter(([k]) => o.hosts || !HOST_FIELD.test(k))),
      fields: facts(pairs(r?.AllFieldInfo).filter(([k, v]) => seen.get(k) !== v && (o.hosts || !HOST_FIELD.test(k)))),
      evidence: r ? facts([
        // the folder names of a case can name the client: a redacted report has the file only
        ['Event log file', o.redact ? text(r.EvtxFile).split(/[\\/]/).pop() ?? '' : text(r.EvtxFile)],
        ['Rule file', text(r.RuleFile)],
        ['Rule ID', text(r.RuleID)],
        ['Rule source', [text(r.Source), text(r.SourceName)].filter(Boolean).join(': ')],
        ['SHA-256 of the Hayabusa line', e.sha ?? ''],
      ]) : [],
    };
  });
}

const esc = (s: string) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]!).replace(/\r?\n/g, '<br>');
const zone = (o: Opts) => (o.tz === 'utc' ? 'UTC' : 'local time');

const TABLE = 'border-collapse:collapse;font-family:Segoe UI,Arial,sans-serif;font-size:9.5pt;width:100%';
const TH = 'background:#eef2f7;border:1px solid #c9d1dc;padding:4px 7px;text-align:left;vertical-align:top';
const TD = 'border:1px solid #c9d1dc;padding:4px 7px;vertical-align:top;word-break:break-word';

const OWN = 'color:#0b57a4;font-size:8.5pt';
/** The short table of both versions: what happened when, with the analyst's notes. `full`: custom events always say so. */
function shortTable(ss: Section[], o: Opts, full: boolean): string {
  const withHost = o.hosts && ss.some((s) => s.host), withNote = o.notes && ss.some((s) => s.note), withVerdict = ss.some((s) => s.verdict);
  const head = ['#', `Time (${zone(o)})`, 'Phase', 'Event', ...(withHost ? ['Host'] : []), ...(withVerdict ? ['Verdict'] : []), ...(withNote ? ['Note'] : [])];
  const row = (s: Section) => [String(s.n), esc(s.time.replace(/\.\d{3} UTC$/, '')), esc(s.phase), `<b>${esc(s.title)}</b>${s.count > 1 ? ` ×${s.count}` : ''}${o.threats && s.threat ? `<br><span style="color:#b4123a">${esc(s.threat)}</span>` : ''}${s.manual && (full || o.custom) ? `<br><span style="${OWN}">✎ ${CUSTOM}, added manually</span>` : ''}`, ...(withHost ? [esc(s.host)] : []), ...(withVerdict ? [esc(s.verdict)] : []), ...(withNote ? [esc(s.note)] : [])];
  return `<table style="${TABLE}"><tr>${head.map((h) => `<th style="${TH}">${esc(h)}</th>`).join('')}</tr>${ss.map((s) => `<tr>${row(s).map((c) => `<td style="${TD}">${c}</td>`).join('')}</tr>`).join('')}</table>`;
}
const factTable = (title: string, f: Fact[]) => (f.length ? `<tr><th colspan="2" style="${TH}">${title}</th></tr>${f.map((x) => `<tr><td style="${TD};width:27%;color:#3d4a5c">${esc(x.k)}</td><td style="${TD};font-family:Consolas,monospace">${esc(x.v)}</td></tr>`).join('')}` : '');
function sectionHtml(s: Section): string {
  const sub = [s.time || 'no time', s.phase, s.host, s.verdict].filter(Boolean).map(esc).join(' · ');
  return `<h3 style="font-size:12.5pt;margin:20px 0 2px">${s.n}. ${esc(s.title)}${s.count > 1 ? ` ×${s.count}` : ''}</h3><p style="margin:0 0 6px;color:#3d4a5c">${sub}</p>${s.threat ? `<p style="margin:0 0 6px"><b>Threat:</b> <span style="color:#b4123a;font-weight:600">${esc(s.threat)}</span></p>` : ''}${s.note ? `<p style="margin:0 0 8px;padding:6px 10px;background:#fff8e1;border-left:4px solid #e0a21a"><b>Note:</b> ${esc(s.note)}</p>` : ''}${s.manual ? `<p style="margin:0 0 8px;padding:6px 10px;background:#e8f1fb;border-left:4px solid #0b57a4"><b>✎ ${CUSTOM}, added manually.</b> This part of the timeline was written by the analyst. It is not from the log files, and no detection is behind it.</p><table style="${TABLE}">${factTable(CUSTOM, s.facts.filter((x) => x.k !== 'Origin'))}</table>` : `<table style="${TABLE}">${factTable('Detection', s.facts)}${factTable('Details', s.details)}${factTable('Event fields', s.fields)}${factTable('Evidence', s.evidence)}</table>`}`;
}
/** Notes written on phase boxes. */
function boxNotes(o: Opts, red: (s: string) => string): string {
  const b = Object.entries(o.boxNotes ?? {}).filter(([, v]) => v);
  return o.notes && b.length ? `<h2 style="font-size:13pt">Notes per phase</h2>${b.map(([k, v]) => `<p style="margin:0 0 6px"><b>${esc(k)}:</b> ${esc(red(v))}</p>`).join('')}` : '';
}

/** A report as an HTML document (browsers and Word open it). `image`: data URL of the graphic. */
export function reportHtml(kind: 'mine' | 'full', ss: Section[], o: Opts, image: string, imgWidth: number, entries: Entry[]): string {
  const red = o.redact ? makeRedactor(entries) : (s: string) => s;
  const full = kind === 'full';
  const body = [
    `<h1 style="font-size:17pt;margin:0 0 4px">${esc(o.title || 'Attack timeline')}</h1>`,
    `<p style="color:#64707f;margin:0 0 12px">${[o.subtitle ?? '', `${ss.length} event${ss.length === 1 ? '' : 's'}`, `times in ${zone(o)}`, o.redact ? 'hostnames, IP addresses and user names redacted' : ''].filter(Boolean).map(esc).join(' · ')}</p>`,
    image ? `<p><img src="${image}" width="${Math.min(Math.round(imgWidth), 640)}" alt="Attack timeline"></p>` : '',
    full ? '<h2 style="font-size:14pt">Overview</h2>' : '',
    shortTable(ss, o, full),
    full && ss.some((s) => s.manual) ? `<p style="color:#64707f;margin:8px 0 0">✎ ${ss.filter((s) => s.manual).length} of the ${ss.length} events ${ss.filter((s) => s.manual).length === 1 ? 'is a custom event' : 'are custom events'}: added manually by the analyst, not found in the log files.</p>` : '',
    boxNotes(o, red),
    full ? `<h2 style="font-size:14pt;margin-top:26px">Full details of every event</h2>${ss.map(sectionHtml).join('')}` : '',
    `<p style="color:#64707f;font-size:8pt;margin-top:18px">Generated by Hayabusa GUI ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC. Detections by Hayabusa (Yamato Security).</p>`,
  ].join('');
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${esc(o.title || 'Attack timeline')}</title></head><body style="font-family:Segoe UI,Arial,sans-serif;font-size:10.5pt;color:#191919;max-width:1000px;margin:24px auto;padding:0 16px">${body}</body></html>`;
}

/** Full details as Markdown. */
export function fullMarkdown(ss: Section[], o: Opts): string {
  const cell = (s: string) => s.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
  const tbl = (h: string, f: Fact[]) => (f.length ? [`**${h}**`, '', '| Field | Value |', '|---|---|', ...f.map((x) => `| ${cell(x.k)} | ${cell(x.v)} |`), ''] : []);
  const out = [`# ${o.title || 'Attack timeline'}: full details`, '', `Times in ${zone(o)}.${o.redact ? ' Hostnames, IP addresses and user names are redacted.' : ''}`, ''];
  for (const s of ss) {
    out.push(`## ${s.n}. ${s.title}${s.count > 1 ? ` ×${s.count}` : ''}`, '', [s.time || 'no time', s.phase, s.host, s.verdict].filter(Boolean).join(' · '), '');
    if (s.threat) out.push(`Threat: \`${s.threat}\``, '');
    if (s.note) out.push(...s.note.split(/\r?\n/).map((l) => `> ${l}`), '');
    if (s.manual) out.push(`**✎ ${CUSTOM}, added manually.** Written by the analyst: not from the log files, no detection behind it.`, '', ...tbl(CUSTOM, s.facts.filter((x) => x.k !== 'Origin')));
    else out.push(...tbl('Detection', s.facts), ...tbl('Details', s.details), ...tbl('Event fields', s.fields), ...tbl('Evidence', s.evidence));
  }
  return out.join('\n') + '\n';
}

/** Full details as CSV, one row per entry (opens in Excel). */
export function fullCsv(ss: Section[], o: Opts): string {
  const F = ['Rule', 'Severity', 'Computer', 'Channel', 'Provider', 'Event ID', 'Record ID', 'ATT&CK tactics', 'ATT&CK techniques'];
  const E = ['Event log file', 'Rule file', 'Rule ID', 'SHA-256 of the Hayabusa line'];
  const get = (f: Fact[], k: string) => f.find((x) => x.k === k)?.v ?? '';
  const join = (f: Fact[]) => f.map((x) => `${x.k}: ${x.v}`).join(' ¦ ');
  // a value from a log must not run as a formula when the file is opened in Excel
  const cell = (s: string) => `"${(/^[=+@\t]|^-\D/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`;
  const head = ['#', `Time (${zone(o)})`, 'Phase', 'Event', 'Origin', 'Threat name', 'Host', 'Verdict', 'Note', ...F, 'Details', 'Event fields', ...E];
  const rows = ss.map((s) => [String(s.n), s.time, s.phase, s.title + (s.count > 1 ? ` ×${s.count}` : ''), s.manual ? 'Custom event (added manually, not from the logs)' : 'Log files (Hayabusa detection)', s.threat, s.host, s.verdict, s.note, get(s.facts, 'Rule') || (s.manual ? '' : s.title), ...F.slice(1).map((k) => get(s.facts, k)), s.manual ? join(s.facts.filter((x) => ['Known from', 'User', 'Command / process', 'IP address', 'Added to the timeline'].includes(x.k))) : join(s.details), join(s.fields), ...E.map((k) => get(s.evidence, k))]);
  return '\ufeff' + [head, ...rows].map((r) => r.map(cell).join(',')).join('\r\n') + '\r\n';
}

/** Full details as text for the clipboard (chat, tickets). */
export function fullText(ss: Section[]): string {
  const block = (h: string, f: Fact[]) => (f.length ? [`  ${h}`, ...f.map((x) => `    ${x.k}: ${x.v}`)] : []);
  return ss.flatMap((s) => [`${s.n}. ${s.time || 'no time'}  ${s.title}`, ...[s.phase && `  Phase: ${s.phase}`, s.threat && `  Threat: ${s.threat}`, s.verdict && `  Verdict: ${s.verdict}`, s.note && `  Note: ${s.note}`].filter(Boolean) as string[], ...block(s.manual ? CUSTOM : 'Detection', s.facts), ...block('Details', s.details), ...block('Event fields', s.fields), ...block('Evidence', s.evidence), '']).join('\r\n');
}
