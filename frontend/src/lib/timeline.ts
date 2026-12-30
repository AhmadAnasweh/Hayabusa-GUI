// The Hayabusa Timeline graphic: entries (marked detections and free-text entries), their order, the templates
// (vertical, horizontal, boxes per phase, two-sided, kill chain, hosts, table, cards), redaction and export. Layout is a pure function from entries and options
// to positioned shapes, so the interactive preview, SVG, PNG and the clipboard image are drawn from the same data.
import { fmtTs, parseJsonArr, phaseColor, inkOn, verdictOf, sevFor } from './format';
import type { Phase, Tz } from './format';

export interface Entry {
  key: string;
  kind: 'alert' | 'manual';
  id: number;
  ts: number | null;
  title: string;
  ruleTitle?: string;
  host: string;
  phase: string | null;
  verdict: string | null;
  note: string | null;
  pin: number | null;
  tie: number | null;
  grp: string | null;
  label: string | null;
  level?: number;
  tactics?: string[];
  users?: string[];
  ips?: string[];
  channel?: string;
  eventId?: number;
  recordId?: number;
  evtx?: string;
  uid?: number;
  /** malware name of an antivirus detection (Exploit:Script/IISNemes.A!gen) */
  threat?: string | null;
  /** SHA-256 of Hayabusa's output line (evidence) */
  sha?: string;
  count?: number;
  ids?: number[];
  tsEnd?: number;
  /** a custom event: what the analyst wrote down besides title, host, phase and note */
  fields?: CustomFields;
  /** when the custom event was added */
  created?: string;
}
export interface CustomFields { level?: number; user?: string; command?: string; ip?: string; source?: string }
/** How a custom event is named wherever it could be taken for something from the logs. */
export const CUSTOM = 'Custom event';
export const CUSTOM_LONG = 'Custom event: added manually by the analyst. It is not from the log files, and no detection is behind it.';

export function entriesFrom(t: { alerts: any[]; manual: any[] }): Entry[] {
  const out: Entry[] = [];
  for (const a of t.alerts ?? []) {
    out.push({
      key: `a${a.alert_id}`, kind: 'alert', id: a.alert_id, ts: a.ts, title: a.label || a.rule_title, ruleTitle: a.rule_title, host: a.host ?? '', phase: a.phase, verdict: a.verdict,
      note: a.note, pin: a.pin, tie: a.tie, grp: a.grp, label: a.label, level: a.level_num, tactics: parseJsonArr(a.mitre_tactics), users: parseJsonArr(a.users), ips: parseJsonArr(a.ips),
      channel: a.channel, eventId: a.event_id, recordId: a.record_id, evtx: a.evtx_file, uid: a.uid, threat: a.threat ?? null, sha: a.raw_sha256,
    });
  }
  for (const m of t.manual ?? []) {
    out.push({ key: `m${m.id}`, kind: 'manual', id: m.id, ts: m.ts, title: m.title, host: m.host ?? '', phase: m.phase, verdict: null, note: m.note, pin: m.pin, tie: m.tie, grp: m.grp, label: null, fields: m.fields ?? undefined, created: m.created, level: m.fields?.level, users: m.fields?.user ? [m.fields.user] : undefined });
  }
  return out;
}

/** Position used for ordering: a pinned entry keeps its manual place, the others their time; undated last. */
export const sortKey = (e: Entry) => e.pin ?? e.ts ?? Number.MAX_SAFE_INTEGER;

export function sortEntries(es: Entry[]): Entry[] {
  return [...es].sort((a, b) => sortKey(a) - sortKey(b) || (a.tie ?? 0) - (b.tie ?? 0) || (a.kind === b.kind ? a.id - b.id : a.kind === 'manual' ? -1 : 1));
}

/** Consecutive entries with the same title, threat, host, phase and note become one entry "×N" (with the time span). */
export function groupEntries(es: Entry[]): Entry[] {
  const out: Entry[] = [];
  for (const e of es) {
    const p = out[out.length - 1];
    if (p && p.kind === 'alert' && e.kind === 'alert' && p.title === e.title && p.host === e.host && p.phase === e.phase && (p.threat ?? '') === (e.threat ?? '') && (p.note ?? '') === (e.note ?? '') && p.pin === null && e.pin === null) {
      p.count = (p.count ?? 1) + 1;
      p.ids = [...(p.ids ?? [p.id]), e.id];
      p.tsEnd = e.ts ?? p.tsEnd;
      continue;
    }
    out.push({ ...e });
  }
  return out;
}

/**
 * What to store so that the `moving` entries stand together before the entry `before` (null = at the end), in their
 * present order. An entry whose own time fits its new place needs no pin (moving it back home unpins it); entries at
 * the same time are told apart by `tie`. Returns only the entries whose pin or tie changes.
 */
export function placeEntries(sorted: Entry[], moving: Set<string>, before: string | null): { entry: Entry; pin: number | null; tie: number | null }[] {
  const mov = sorted.filter((e) => moving.has(e.key));
  const others = sorted.filter((e) => !moving.has(e.key));
  if (!mov.length) return [];
  let at = before === null ? others.length : others.findIndex((e) => e.key === before);
  if (at < 0) at = others.length;
  const prev = others[at - 1], next = others[at];
  if (!prev && !next) return [];
  const lo = prev ? sortKey(prev) : -Infinity, hi = next ? sortKey(next) : Infinity;
  const own = mov.map((e) => e.ts ?? Number.MAX_SAFE_INTEGER);
  const fits = own.every((k, i) => k >= lo && k <= hi && (i === 0 || k >= own[i - 1]));
  let keys: number[];
  if (fits) keys = own;
  // last, or last before the entries without a time: just after the one before (a later event found later still goes behind)
  else if (prev && hi >= Number.MAX_SAFE_INTEGER) keys = mov.map((_, i) => (lo >= Number.MAX_SAFE_INTEGER - mov.length ? lo : lo + 1 + i));
  else if (!prev) keys = mov.map((_, i) => hi - mov.length + i);
  else if (hi - lo > mov.length + 1) keys = mov.map((_, i) => Math.round(lo + ((hi - lo) * (i + 1)) / (mov.length + 1)));
  else keys = mov.map(() => lo);
  const pinOf = new Map(mov.map((e, i) => [e.key, keys[i] === (e.ts ?? Number.MAX_SAFE_INTEGER) ? null : keys[i]]));
  const keyOf = (e: Entry) => (moving.has(e.key) ? keys[mov.indexOf(e)] : sortKey(e));
  const order = [...others.slice(0, at), ...mov, ...others.slice(at)];
  const out: { entry: Entry; pin: number | null; tie: number | null }[] = [];
  const touched = new Set(keys);
  const rank = new Map<number, number>();
  const size = new Map<number, number>();
  for (const e of order) size.set(keyOf(e), (size.get(keyOf(e)) ?? 0) + 1);
  for (const e of order) {
    const k = keyOf(e);
    if (!touched.has(k)) continue;
    const r = (rank.get(k) ?? 0) + 1;
    rank.set(k, r);
    const tie = size.get(k)! > 1 ? r : null;
    const pin = moving.has(e.key) ? pinOf.get(e.key)! : e.pin;
    if (pin !== e.pin || tie !== e.tie) out.push({ entry: e, pin, tie });
  }
  return out;
}

// ---------------------------------------------------------------- redaction

/**
 * Hostnames, IP addresses, user names and account SIDs replaced by stable pseudonyms (HOST-01, IP-1, USER-1, SID-1).
 * `extra`: names found in the event fields of a full-details export, on top of the entries' own.
 */
export function makeRedactor(es: Entry[], extra: { hosts?: string[]; users?: string[] } = {}): (s: string) => string {
  const hosts = new Map<string, string>();
  const users = new Map<string, string>();
  const ips = new Map<string, string>();
  const sids = new Map<string, string>();
  const known = new Set<string>();
  const hostNames = [...es.map((e) => e.host), ...(extra.hosts ?? []).map((h) => h.split('.')[0])].filter((h) => h && h.length > 1 && !known.has(h.toLowerCase()) && known.add(h.toLowerCase()));
  hostNames.forEach((h, i) => hosts.set(h.toLowerCase(), `HOST-${String(i + 1).padStart(2, '0')}`));
  for (const u of [...es.flatMap((e) => e.users ?? []), ...(extra.users ?? [])]) {
    const name = (u.includes('\\') ? u.split('\\').pop()! : u).trim();
    if (name && name !== '-' && !users.has(name.toLowerCase())) users.set(name.toLowerCase(), `USER-${users.size + 1}`);
  }
  const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const hostRe = hostNames.length ? new RegExp(`\\b(${hostNames.sort((a, b) => b.length - a.length).map(esc).join('|')})(\\.[\\w.-]+)?\\b`, 'gi') : null;
  const userList = [...users.keys()].filter((u) => u.length >= 3);
  const userRe = userList.length ? new RegExp(`\\b(${userList.sort((a, b) => b.length - a.length).map(esc).join('|')})\\b`, 'gi') : null;
  const ip = (v: string) => {
    if (!ips.has(v)) ips.set(v, `IP-${ips.size + 1}`);
    return ips.get(v)!;
  };
  return (s: string) => {
    if (!s) return s;
    let t = s;
    t = t.replace(/\bS-1-5-21-\d+-\d+-\d+-\d+\b/g, (m) => {
      if (!sids.has(m)) sids.set(m, `SID-${sids.size + 1}`);
      return sids.get(m)!;
    });
    t = t.replace(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g, (m) => ip(m));
    t = t.replace(/\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b/gi, (m) => (m.split(':').length >= 3 ? ip(m.toLowerCase()) : m));
    t = t.replace(/\b[\w.+-]+@[\w-]+\.[\w.-]+\b/g, () => 'USER-EMAIL');
    t = t.replace(/\b([A-Za-z][\w-]{0,15})\\([\w.$-]+)/g, (_m, _d, u) => {
      const k = String(u).toLowerCase();
      if (!users.has(k)) users.set(k, `USER-${users.size + 1}`);
      return `DOMAIN\\${users.get(k)}`;
    });
    if (hostRe) t = t.replace(hostRe, (m, h) => hosts.get(String(h).toLowerCase()) ?? m);
    if (userRe) t = t.replace(userRe, (m) => users.get(m.toLowerCase()) ?? m);
    return t;
  };
}

// ---------------------------------------------------------------- text

let ctx2d: CanvasRenderingContext2D | null = null;
export const FONT = '"Segoe UI", "Helvetica Neue", Arial, sans-serif';
export const MONO = '"Cascadia Mono", Consolas, "Courier New", monospace';
function measure(text: string, size: number, weight = 400, family = FONT): number {
  if (!ctx2d) ctx2d = document.createElement('canvas').getContext('2d');
  if (!ctx2d) return text.length * size * 0.55;
  ctx2d.font = `${weight} ${size}px ${family}`;
  return ctx2d.measureText(text).width;
}
/** `wrap` that keeps the line breaks of a note. */
export function wrapText(text: string, width: number, size: number, weight = 400, maxLines = 99): string[] {
  const out: string[] = [];
  const paras = String(text ?? '').split(/\r?\n/).filter((x) => x.trim());
  for (let i = 0; i < paras.length && out.length < maxLines; i++) {
    out.push(...wrap(paras[i], width, size, weight, maxLines - out.length));
    if (out.length >= maxLines && i < paras.length - 1 && !out[out.length - 1].endsWith('…')) out[out.length - 1] += ' …';
  }
  return out;
}
/** Word-wrap to `width`; the last allowed line ends with … when text remains. */
export function wrap(text: string, width: number, size: number, weight = 400, maxLines = 99, firstLineWidth?: number): string[] {
  const words = String(text ?? '').replace(/\s+/g, ' ').trim().split(' ');
  const lines: string[] = [];
  let cur = '';
  const lim = () => (lines.length === 0 && firstLineWidth !== undefined ? firstLineWidth : width);
  for (let i = 0; i < words.length; i++) {
    let w = words[i];
    const next = cur ? `${cur} ${w}` : w;
    if (measure(next, size, weight) <= lim()) {
      cur = next;
      continue;
    }
    if (cur) {
      lines.push(cur);
      cur = '';
    }
    // a single word longer than the line (paths, hashes): cut it
    while (measure(w, size, weight) > lim() && w.length > 4) {
      let k = w.length - 1;
      while (k > 1 && measure(w.slice(0, k), size, weight) > lim()) k--;
      lines.push(w.slice(0, k));
      w = w.slice(k);
      if (lines.length >= maxLines) break;
    }
    cur = w;
    if (lines.length >= maxLines) break;
  }
  if (cur && lines.length < maxLines) lines.push(cur);
  if (lines.length > maxLines) lines.length = maxLines;
  const used = lines.join(' ').replace(/\s/g, '').length;
  if (lines.length && used < String(text ?? '').replace(/\s/g, '').length) {
    let l = lines[lines.length - 1];
    while (l.length > 1 && measure(l + '…', size, weight) > (lines.length === 1 && firstLineWidth !== undefined ? firstLineWidth : width)) l = l.slice(0, -1);
    lines[lines.length - 1] = l + '…';
  }
  return lines.length ? lines : [''];
}

// ---------------------------------------------------------------- layout

export type TemplateId = 'vertical' | 'horizontal' | 'boxes' | 'zigzag' | 'killchain' | 'hosts' | 'table' | 'cards';
/** The templates, in the order of the picker. `icon` draws a 34 x 22 thumbnail. */
export const TEMPLATES: { id: TemplateId; label: string; help: string; time?: boolean; icon: string }[] = [
  { id: 'vertical', label: 'Vertical', time: true, help: 'One line from top to bottom: time on the left, event on the right', icon: 'M9 2v18M7 5h4M7 11h4M7 17h4M14 5h16M14 11h12M14 17h14' },
  { id: 'horizontal', label: 'Horizontal', time: true, help: 'One line from left to right, cards above and below it', icon: 'M2 11h30M8 11v-3M17 11v3M26 11v-3M4 2h8v6h-8zM13 14h8v6h-8zM22 2h8v6h-8z' },
  { id: 'boxes', label: 'Boxes', help: 'One box per attack phase, in the order the phases happened', icon: 'M2 3h9v16h-9zM13 3h9v16h-9zM24 3h8v16h-8zM2 7h9M13 7h9M24 7h8' },
  { id: 'zigzag', label: 'Two sides', help: 'Line in the middle, events left and right of it: compact, good for a report page', icon: 'M17 2v18M3 3h11v5h-11zM20 7h11v5h-11zM3 13h11v5h-11z' },
  { id: 'killchain', label: 'Kill chain', help: 'Phases as arrows in kill-chain order, the events under each phase', icon: 'M2 3h8l2 3-2 3h-8l2-3zM13 3h8l2 3-2 3h-8l2-3zM24 3h6l2 3-2 3h-6l2-3zM3 12h7M3 16h6M14 12h7M25 12h6M25 16h5' },
  { id: 'hosts', label: 'By host', time: true, help: 'One row per computer; dashed arrows show how the attack moved from host to host', icon: 'M2 7.5h30M2 14.5h30M4 2h7v4h-7zM14 9h7v4h-7zM24 16h7v4h-7zM11 4l6 5M21 11l6 5' },
  { id: 'table', label: 'Table', help: 'A report table: number, time, phase, event, host and note', icon: 'M2 3h30v16h-30zM2 7h30M2 11h30M2 15h30M8 3v16M22 3v16' },
  { id: 'cards', label: 'Story', help: 'Numbered cards in reading order with room for your notes', icon: 'M2 2h9v8h-9zM13 2h9v8h-9zM24 2h8v8h-8zM2 12h9v8h-9zM13 12h9v8h-9zM24 12h8v8h-8z' },
];

export interface Opts {
  layout: TemplateId;
  scale: 'ordinal' | 'time';
  theme: 'light' | 'dark';
  width: number;
  hosts: boolean;
  tz: Tz;
  redact: boolean;
  title: string;
  notes: boolean;
  /** custom events say that they are */
  custom: boolean;
  /** show the malware name of antivirus detections */
  threats: boolean;
  /** notes of the phase boxes, by phase name */
  boxNotes?: Record<string, string>;
  subtitle?: string;
}
export interface Palette { bg: string; fg: string; fg2: string; mut: string; line: string; card: string; cardLine: string; accent: string; threat: string }
export const PALETTES: Record<'light' | 'dark', Palette> = {
  light: { bg: '#ffffff', fg: '#191919', fg2: '#3d4a5c', mut: '#64707f', line: '#c9d1dc', card: '#f6f8fa', cardLine: '#d8dee4', accent: '#1565c0', threat: '#b4123a' },
  dark: { bg: '#11161d', fg: '#e8edf3', fg2: '#b6c0cc', mut: '#8b96a5', line: '#38424f', card: '#19212b', cardLine: '#2e3946', accent: '#4aa3ff', threat: '#ff8aa5' },
};

export type Shape =
  | { t: 'text'; x: number; y: number; text: string; size: number; weight?: number; fill: string; anchor?: 'start' | 'middle' | 'end'; italic?: boolean; mono?: boolean }
  | { t: 'rect'; x: number; y: number; w: number; h: number; rx?: number; fill: string; stroke?: string; sw?: number }
  | { t: 'circle'; cx: number; cy: number; r: number; fill: string; stroke?: string; sw?: number }
  | { t: 'line'; x1: number; y1: number; x2: number; y2: number; stroke: string; sw?: number; dash?: string }
  | { t: 'path'; d: string; fill: string; stroke?: string; sw?: number };

export interface Item {
  key: string;
  x: number;
  y: number;
  w: number;
  h: number;
  shapes: Shape[];
  /** an entry (interactive) or decoration */
  entry?: Entry;
  /** the part of an entry that reacts to the mouse (its content): a drag from the empty space beside it selects */
  hit?: Rect;
  /** a phase box or column: the phase it stands for */
  phase?: string;
}
export interface Rect { x: number; y: number; w: number; h: number }
export const NO_PHASE = '(no phase)';
export interface Layout { width: number; height: number; items: Item[]; bg: string }

const fmtDate = (us: number, tz: Tz) => {
  const d = new Date(us / 1000);
  const opts: Intl.DateTimeFormatOptions = { weekday: 'short', year: 'numeric', month: 'short', day: 'numeric', timeZone: tz === 'utc' ? 'UTC' : undefined };
  return d.toLocaleDateString('en-GB', opts);
};
const dayKey = (us: number, tz: Tz) => fmtTs(us, tz, false).slice(0, 10);
const timeOf = (us: number, tz: Tz) => fmtTs(us, tz, false).slice(11, 19);
function gapText(us: number): string {
  const m = Math.round(us / 60e6);
  if (m < 60) return `${m} min later`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} h later`;
  const d = Math.round(h / 24);
  if (d < 60) return `${d} days later`;
  return `${Math.round(d / 30)} months later`;
}

function badge(x: number, y: number, text: string, color: string): { shapes: Shape[]; w: number } {
  const size = 10.5;
  const w = Math.ceil(measure(text, size, 700)) + 12;
  return { shapes: [{ t: 'rect', x, y: y - 12, w, h: 17, rx: 3, fill: color }, { t: 'text', x: x + 6, y: y, text, size, weight: 700, fill: inkOn(color) }], w };
}

function header(o: Opts, p: Palette, count: number, span: string, items: Item[], W: number): number {
  let y = 22;
  const shapes: Shape[] = [];
  if (o.title) {
    shapes.push({ t: 'text', x: 24, y: y + 8, text: o.title, size: 19, weight: 700, fill: p.fg });
    y += 24;
  }
  const sub = [o.subtitle, `${count} event${count === 1 ? '' : 's'}`, span, o.tz === 'utc' ? 'times in UTC' : `times in local time (UTC${fmtTs(Date.now() * 1000, 'local', false).slice(-6)})`, o.redact ? 'hostnames, IPs and users redacted' : ''].filter(Boolean).join('  ·  ');
  shapes.push({ t: 'text', x: 24, y: y + 6, text: sub, size: 11.5, fill: p.mut });
  y += 22;
  items.push({ key: 'hdr', x: 0, y: 0, w: W, h: y, shapes });
  return y + 10;
}

function legendItem(phases: Phase[], used: string[], o: Opts, p: Palette, y: number, W: number): Item | null {
  if (!used.length) return null;
  const shapes: Shape[] = [];
  let x = 24, yy = 0;
  for (const name of used) {
    const c = phaseColor(name, phases, o.theme);
    const w = measure(name, 11, 400) + 26;
    if (x + w > W - 24) { x = 24; yy += 18; }
    shapes.push({ t: 'circle', cx: x + 5, cy: yy + 6, r: 5, fill: c });
    shapes.push({ t: 'text', x: x + 14, y: yy + 10, text: name, size: 11, fill: p.fg2 });
    x += w;
  }
  return { key: 'legend', x: 0, y, w: W, h: yy + 18, shapes };
}

export function layout(input: Entry[], o: Opts, phases: Phase[]): Layout {
  const p = PALETTES[o.theme];
  const red = o.redact ? makeRedactor(input) : (s: string) => s;
  const es = sortEntries(input).map((e) => ({ ...e, title: red(e.title), host: red(e.host), note: e.note ? red(e.note) : e.note, threat: o.threats ? e.threat : null,
    fields: e.fields ? { ...e.fields, ...(e.fields.user ? { user: red(e.fields.user) } : {}), ...(e.fields.command ? { command: red(e.fields.command) } : {}), ...(e.fields.ip ? { ip: red(e.fields.ip) } : {}), ...(e.fields.source ? { source: red(e.fields.source) } : {}) } : undefined }));
  o = { ...o, boxNotes: o.notes ? Object.fromEntries(Object.entries(o.boxNotes ?? {}).map(([k, v]) => [k, red(v)])) : {} };
  const W = Math.max(520, Math.round(o.width));
  const items: Item[] = [];
  const dated = es.filter((e) => e.ts !== null);
  const span = dated.length ? `${fmtTs(dated[0].ts!, o.tz, false).slice(0, 16)} → ${fmtTs(dated[dated.length - 1].ts!, o.tz, false).slice(0, 16)}` : '';
  let top = header(o, p, es.length, span, items, W);
  const usedPhases = phases.map((x) => x.name).filter((n) => es.some((e) => e.phase === n));
  if (es.some((e) => e.phase && !usedPhases.includes(e.phase))) for (const e of es) if (e.phase && !usedPhases.includes(e.phase)) usedPhases.push(e.phase);
  if (!es.length) {
    items.push({ key: 'empty', x: 0, y: top, w: W, h: 80, shapes: [
      { t: 'text', x: W / 2, y: 32, text: 'Nothing on the timeline yet', size: 14, fill: p.mut, anchor: 'middle' },
      // only where it fits: half a window has less room than the sentence needs
      ...(W >= 560 ? [{ t: 'text' as const, x: W / 2, y: 54, text: 'Right-click an alert and choose "Add to timeline", or add a custom event.', size: 13, fill: p.mut, anchor: 'middle' as const }] : []),
    ] });
    return { width: W, height: top + 100, items, bg: p.bg };
  }
  if (o.layout === 'horizontal') return horizontal(es, o, p, phases, W, top, items, usedPhases);
  if (o.layout === 'boxes') return boxes(es, o, p, phases, W, top, items);
  if (o.layout === 'killchain') return killchain(es, o, p, phases, W, top, items);
  if (o.layout === 'table') return table(es, o, p, phases, W, top, items);
  if (o.layout === 'cards') return cards(es, o, p, phases, W, top, items);
  if (o.layout === 'zigzag') return zigzag(es, o, p, phases, W, top, items);
  if (o.layout === 'hosts') return hostLanes(es, o, p, phases, W, top, items, usedPhases);
  const lg = legendItem(phases, usedPhases, o, p, top, W);
  if (lg) {
    items.push(lg);
    top += lg.h + 10;
  }
  return vertical(es, o, p, phases, W, top, items);
}

function entryText(e: Entry, o: Opts) {
  const parts: string[] = [];
  if (o.hosts && e.host) parts.push(e.host);
  if (e.kind === 'alert' && e.eventId) parts.push(`${e.channel ? e.channel.replace(/^Microsoft-Windows-/, '') + ' ' : ''}${e.eventId}`);
  if (e.verdict) parts.push(verdictOf(e.verdict)?.label ?? e.verdict);
  if (e.fields?.user) parts.push(e.fields.user);
  if (e.fields?.ip) parts.push(e.fields.ip);
  return parts.join('  ·  ');
}
/** The line that tells a custom event from one of the logs. */
const customLine = (e: Entry, o: Opts) => (e.kind === 'manual' && o.custom ? `✎ ${CUSTOM}${e.fields?.source ? ` · ${e.fields.source}` : ''}` : '');

const titleOf = (e: Entry) => (e.count && e.count > 1 ? `${e.title} ×${e.count}` : e.title);

/** The box around shapes (what reacts to the mouse), with a small margin. */
function extent(shapes: Shape[]): Rect {
  let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
  const add = (a: number, b: number, c: number, d: number) => { x0 = Math.min(x0, a); y0 = Math.min(y0, b); x1 = Math.max(x1, c); y1 = Math.max(y1, d); };
  for (const s of shapes) {
    if (s.t === 'text') {
      const w = measure(s.text, s.size, s.weight ?? 400, s.mono ? MONO : FONT);
      const x = s.anchor === 'end' ? s.x - w : s.anchor === 'middle' ? s.x - w / 2 : s.x;
      add(x, s.y - s.size, x + w, s.y + 3);
    } else if (s.t === 'rect') add(s.x, s.y, s.x + s.w, s.y + s.h);
    else if (s.t === 'circle') add(s.cx - s.r, s.cy - s.r, s.cx + s.r, s.cy + s.r);
  }
  return x1 < x0 ? { x: 0, y: 0, w: 0, h: 0 } : { x: x0 - 4, y: y0 - 3, w: x1 - x0 + 8, h: y1 - y0 + 6 };
}

/** Title, threat, host line and note of an entry as text lines inside a card of `w` pixels, from (x, y) down. */
function cardText(e: Entry, o: Opts, p: Palette, x: number, y: number, w: number, lim: { title: number; note: number; size?: number; meta?: string | null }): { shapes: Shape[]; y: number } {
  const size = lim.size ?? 12.5;
  const shapes: Shape[] = [];
  const put = (lines: string[], step: number, s: Partial<Extract<Shape, { t: 'text' }>> & { size: number; fill: string }) => {
    for (const l of lines) {
      y += step;
      shapes.push({ t: 'text', x, y, text: l, ...s });
    }
  };
  put(wrap(titleOf(e), w, size, 600, lim.title), Math.round(size * 1.28), { size, weight: 600, fill: p.fg });
  if (e.threat) put(wrap(e.threat, w, size - 1.5, 600, 2), Math.round(size * 1.2), { size: size - 1.5, weight: 600, fill: p.threat });
  const own = customLine(e, o);
  if (own) put(wrap(own, w, size - 1.5, 600, 1), Math.round(size * 1.2), { size: size - 1.5, weight: 600, fill: p.accent });
  if (e.fields?.command) put(wrap(e.fields.command, w * 0.86, size - 2, 400, 2), Math.round(size * 1.15), { size: size - 2, fill: p.fg2, mono: true });
  const meta = lim.meta === undefined ? [o.hosts ? e.host : '', e.fields?.user, e.fields?.ip].filter(Boolean).join(' · ') : lim.meta;
  if (meta) put(wrap(meta, w, size - 1.5, 400, 1), Math.round(size * 1.2), { size: size - 1.5, fill: p.fg2 });
  if (o.notes && e.note) put(wrapText(e.note, w, size - 1.5, 400, lim.note), Math.round(size * 1.15), { size: size - 1.5, fill: p.fg2, italic: true });
  return { shapes, y };
}

function vertical(es: Entry[], o: Opts, p: Palette, phases: Phase[], W: number, top: number, items: Item[]): Layout {
  const PAD = 24, TIMEW = 128;
  const lineX = PAD + TIMEW + 26;
  const textX = lineX + 22;
  const textW = W - textX - PAD;
  let y = top + 8;
  const spanAll = (es[es.length - 1].ts ?? 0) - (es.find((e) => e.ts !== null)?.ts ?? 0);
  let prevDay = '';
  let prevTs: number | null = null;
  const t0 = es.find((e) => e.ts !== null)?.ts ?? 0;
  const pxPerUs = o.scale === 'time' && spanAll > 0 ? Math.max(es.length * 46, 600) / spanAll : 0;
  const lineTop = y;
  for (const e of es) {
    // date header when the day changes
    if (e.ts !== null && o.scale === 'ordinal') {
      const dk = dayKey(e.ts, o.tz);
      if (prevTs !== null && e.ts - prevTs > Math.max(3600e6 * 6, spanAll * 0.08)) {
        items.push({ key: `gap:${e.key}`, x: 0, y, w: W, h: 22, shapes: [
          { t: 'line', x1: lineX, y1: 0, x2: lineX, y2: 22, stroke: p.bg, sw: 4 },
          { t: 'line', x1: lineX, y1: 2, x2: lineX, y2: 20, stroke: p.line, sw: 2, dash: '2 4' },
          { t: 'text', x: textX, y: 15, text: `⋯  ${gapText(e.ts - prevTs)}`, size: 11, fill: p.mut, italic: true },
        ] });
        y += 24;
      }
      if (dk !== prevDay) {
        // keyed by the entry that opens the day block: a pinned entry out of time order makes the same day appear twice
        // (19 Sep, 27 Aug pinned, 19 Sep), and two items with one key stopped the graphic from updating at all
        items.push({ key: `day:${dk}:${e.key}`, x: 0, y, w: W, h: 26, shapes: [
          { t: 'text', x: PAD + TIMEW, y: 17, text: fmtDate(e.ts, o.tz), size: 12, weight: 700, fill: p.fg, anchor: 'end' },
          { t: 'rect', x: lineX - 5, y: 9, w: 10, h: 3, fill: p.line },
        ] });
        y += 28;
        prevDay = dk;
      }
    }
    if (o.scale === 'time' && e.ts !== null) y = Math.max(y, top + 8 + (e.ts - t0) * pxPerUs);
    const pc = phaseColor(e.phase, phases, o.theme);
    const shapes: Shape[] = [];
    let bx = 0;
    if (e.phase) {
      const b = badge(textX, 15, e.phase, pc);
      shapes.push(...b.shapes);
      bx = b.w + 8;
    }
    const titleText = e.count && e.count > 1 ? `${e.title}  ×${e.count}` : e.title;
    const tl = wrap(titleText, textW, 13.5, 600, 3, textW - bx);
    tl.forEach((l, i) => shapes.push({ t: 'text', x: textX + (i === 0 ? bx : 0), y: 15 + i * 18, text: l, size: 13.5, weight: 600, fill: p.fg }));
    let yy = 15 + (tl.length - 1) * 18;
    if (e.threat) for (const l of wrap(e.threat, textW, 12, 600, 2)) {
      yy += 17;
      shapes.push({ t: 'text', x: textX, y: yy, text: l, size: 12, weight: 600, fill: p.threat });
    }
    const own = customLine(e, o);
    if (own) {
      yy += 17;
      shapes.push({ t: 'text', x: textX, y: yy, text: wrap(own, textW, 11.5, 600, 1)[0], size: 11.5, weight: 600, fill: p.accent });
    }
    if (e.fields?.command) for (const l of wrap(e.fields.command, textW * 0.86, 11, 400, 2)) {
      yy += 16;
      shapes.push({ t: 'text', x: textX, y: yy, text: l, size: 11, fill: p.fg2, mono: true });
    }
    const meta = entryText(e, o);
    if (meta) {
      yy += 17;
      shapes.push({ t: 'text', x: textX, y: yy, text: meta, size: 11.5, fill: p.fg2 });
    }
    if (o.notes && e.note) {
      wrapText(e.note, textW, 11.5, 400, 8).forEach((l) => {
        yy += 15;
        shapes.push({ t: 'text', x: textX, y: yy, text: l, size: 11.5, fill: p.fg2, italic: true });
      });
    }
    const h = Math.max(30, yy + 12);
    // time (left), dot on the line
    if (e.ts !== null) {
      const ttext = o.scale === 'time' ? fmtTs(e.ts, o.tz, false).slice(5, 16) : e.count && e.count > 1 && e.tsEnd ? `${timeOf(e.ts, o.tz)}–${timeOf(e.tsEnd, o.tz).slice(0, 5)}` : timeOf(e.ts, o.tz);
      shapes.push({ t: 'text', x: PAD + TIMEW, y: 15, text: ttext, size: 12, fill: p.fg2, anchor: 'end', mono: true });
    } else shapes.push({ t: 'text', x: PAD + TIMEW, y: 15, text: 'no time', size: 11, fill: p.mut, anchor: 'end', italic: true });
    if (e.pin !== null) shapes.push({ t: 'text', x: PAD + TIMEW - (e.ts !== null ? measure(timeOf(e.ts, o.tz), 12, 400, MONO) + 8 : 50), y: 15, text: '⚲', size: 12, fill: p.accent, anchor: 'end' });
    shapes.push({ t: 'circle', cx: lineX, cy: 11, r: 8, fill: p.bg });
    shapes.push({ t: 'circle', cx: lineX, cy: 11, r: 6.5, fill: e.phase ? pc : p.bg, stroke: e.phase ? p.bg : p.mut, sw: e.phase ? 2 : 1.5 });
    if (e.level && e.level >= 4 && !e.phase) shapes.push({ t: 'circle', cx: lineX, cy: 11, r: 3, fill: sevFor(e.level, o.theme).color });
    items.push({ key: e.key, x: 0, y, w: W, h, shapes, entry: e, hit: extent(shapes) });
    y += h + 8;
    if (e.ts !== null) prevTs = e.tsEnd ?? e.ts;
  }
  // the vertical line behind the dots
  items.unshift({ key: 'axis', x: 0, y: lineTop, w: 6, h: y - lineTop, shapes: [{ t: 'line', x1: lineX, y1: 0, x2: lineX, y2: Math.max(10, y - lineTop - 12), stroke: p.line, sw: 2 }] });
  return { width: W, height: y + 16, items, bg: p.bg };
}

function horizontal(es: Entry[], o: Opts, p: Palette, phases: Phase[], W0: number, top: number, items: Item[], used: string[]): Layout {
  const PAD = 28, CARD = 196, SLOT = 112;
  const text = es.map((e) => cardText(e, o, p, 12, 17, CARD - 18, { title: 4, note: 4, meta: entryText(e, o) }));
  const cardH = (i: number) => text[i].y + 11;
  const maxH = Math.max(...es.map((_, i) => cardH(i)));
  const span = (es[es.length - 1].ts ?? 0) - (es[0].ts ?? 0);
  const n = es.length;
  let xs: number[] = es.map((_, i) => PAD + CARD / 2 + i * SLOT);
  if (o.scale === 'time' && span > 0) {
    const width = Math.max(W0 - 2 * PAD - CARD, (n - 1) * SLOT);
    xs = es.map((e) => PAD + CARD / 2 + (((e.ts ?? es[0].ts ?? 0) - (es[0].ts ?? 0)) / span) * width);
    for (let i = 1; i < n; i++) xs[i] = Math.max(xs[i], xs[i - 1] + SLOT);
  }
  const W = Math.max(W0, Math.ceil(xs[n - 1] + CARD / 2 + PAD));
  const lg = legendItem(phases, used, o, p, top, W);
  if (lg) {
    items.push(lg);
    top += lg.h + 10;
  }
  const axisY = top + maxH + 40;
  items.push({ key: 'axis', x: 0, y: axisY, w: W, h: 4, shapes: [{ t: 'line', x1: PAD, y1: 0, x2: W - PAD, y2: 0, stroke: p.line, sw: 2 }] });
  es.forEach((e, i) => {
    const up = i % 2 === 0;
    const h = cardH(i);
    const cx = xs[i];
    const pc = phaseColor(e.phase, phases, o.theme);
    const cy0 = up ? axisY - 30 - h : axisY + 30;
    const shapes: Shape[] = [];
    // connector, dot, card (positions relative to the item origin at (cx - CARD/2, cy0))
    const ox = cx - CARD / 2;
    const connY1 = up ? h : 0;
    const connY2 = up ? axisY - cy0 : axisY - cy0;
    shapes.push({ t: 'line', x1: CARD / 2, y1: connY1, x2: CARD / 2, y2: connY2, stroke: e.phase ? pc : p.line, sw: 2 });
    shapes.push({ t: 'circle', cx: CARD / 2, cy: connY2, r: 7, fill: e.phase ? pc : p.bg, stroke: e.phase ? p.bg : p.mut, sw: 2 });
    shapes.push({ t: 'rect', x: 0, y: 0, w: CARD, h, rx: 6, fill: p.card, stroke: e.phase ? pc : p.cardLine, sw: e.phase ? 1.5 : 1 });
    shapes.push({ t: 'rect', x: 0, y: 0, w: 5, h, rx: 2, fill: e.phase ? pc : p.cardLine });
    shapes.push({ t: 'text', x: 12, y: 17, text: e.ts !== null ? fmtTs(e.ts, o.tz, false).slice(0, 19) : 'no time', size: 11, fill: p.fg2, mono: true });
    shapes.push(...text[i].shapes);
    items.push({ key: e.key, x: ox, y: cy0, w: CARD, h, shapes, entry: e, hit: { x: 0, y: 0, w: CARD, h } });
  });
  return { width: W, height: axisY + maxH + 54, items, bg: p.bg };
}

/** Entries grouped by phase, each group in the order of the timeline. */
function byPhase(es: Entry[]): Map<string, Entry[]> {
  const groups = new Map<string, Entry[]>();
  for (const e of es) {
    const k = e.phase ?? NO_PHASE;
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k)!.push(e);
  }
  return groups;
}
const MAX_IN_BOX = 14;

function boxes(es: Entry[], o: Opts, p: Palette, phases: Phase[], W: number, top: number, items: Item[]): Layout {
  const PAD = 24, GAP = 34;
  // boxes in the order of their earliest event; entries inside in time order
  const ordered = [...byPhase(es).entries()].sort((a, b) => sortKey(a[1][0]) - sortKey(b[1][0]));
  const cols = Math.max(1, Math.min(ordered.length, Math.floor((W - 2 * PAD + GAP) / (300 + GAP))));
  const cardW = (W - 2 * PAD - (cols - 1) * GAP) / cols;
  const cards = ordered.map(([name, list], idx) => {
    const pc = phaseColor(name === NO_PHASE ? null : name, phases, o.theme);
    const first = list.find((e) => e.ts !== null)?.ts ?? null;
    const note = o.boxNotes?.[name] ? wrapText(o.boxNotes[name], cardW - 24, 11.5, 400, 6) : [];
    let y = 60 + (note.length ? note.length * 15 + 8 : 0);
    const rows = list.slice(0, MAX_IN_BOX).map((e) => {
      const time = e.ts === null ? 'no time' : first !== null && dayKey(e.ts, o.tz) === dayKey(first, o.tz) ? timeOf(e.ts, o.tz) : fmtTs(e.ts, o.tz, false).slice(5, 16);
      const t = cardText(e, o, p, 24, 11, cardW - 36, { title: 2, note: 4, size: 12 });
      const shapes: Shape[] = [
        { t: 'circle', cx: 14, cy: 7, r: 3, fill: pc },
        { t: 'text', x: 24, y: 11, text: `${time}${e.verdict ? `  ·  ${verdictOf(e.verdict)?.label ?? e.verdict}` : ''}`, size: 10.5, fill: p.mut, mono: true },
        ...t.shapes,
      ];
      const r = { e, y, h: t.y + 4, shapes };
      y += r.h + 6;
      return r;
    });
    if (list.length > MAX_IN_BOX) y += 18;
    return { name, list, pc, first, note, rows, h: y + 4, idx };
  });
  let y = top + 4;
  for (let r = 0; r < cards.length; r += cols) {
    const row = cards.slice(r, r + cols);
    const rh = Math.max(...row.map((c) => c.h));
    row.forEach((c, j) => {
      const x = PAD + j * (cardW + GAP);
      const ink = inkOn(c.pc);
      const lastE = [...c.list].reverse().find((e) => e.ts !== null);
      const lastTs = lastE ? lastE.tsEnd ?? lastE.ts : null;
      const shapes: Shape[] = [
        { t: 'rect', x: 0, y: 0, w: cardW, h: rh, rx: 8, fill: p.card, stroke: p.cardLine, sw: 1 },
        { t: 'path', d: `M0,8 a8,8 0 0 1 8,-8 h${cardW - 16} a8,8 0 0 1 8,8 v28 h${-cardW} z`, fill: c.pc },
        { t: 'text', x: 12, y: 23, text: `${c.idx + 1}  ${c.name}`, size: 14, weight: 700, fill: ink },
        { t: 'text', x: cardW - 12, y: 23, text: `${c.list.length} event${c.list.length === 1 ? '' : 's'}`, size: 11, fill: ink, anchor: 'end' },
      ];
      if (c.first) shapes.push({ t: 'text', x: 12, y: 51, text: `${fmtTs(c.first, o.tz, false).slice(0, 16)}${lastTs && lastTs !== c.first ? `  →  ${fmtTs(lastTs, o.tz, false).slice(dayKey(c.first, o.tz) === dayKey(lastTs, o.tz) ? 11 : 0, 16)}` : ''}`, size: 11, fill: p.fg2, mono: true });
      c.note.forEach((l, i) => shapes.push({ t: 'text', x: 12, y: 69 + i * 15, text: l, size: 11.5, fill: p.fg, italic: true }));
      if (c.list.length > MAX_IN_BOX) shapes.push({ t: 'text', x: 24, y: c.h - 10, text: `+ ${c.list.length - MAX_IN_BOX} more`, size: 11, fill: p.mut, italic: true });
      items.push({ key: `box:${c.name}`, x, y, w: cardW, h: rh, shapes, phase: c.name });
      // arrow to the next box in the same row
      if (j < row.length - 1) {
        items.push({ key: `arrow:${c.name}`, x: x + cardW + 6, y: y + 18, w: GAP - 12, h: 12, shapes: [{ t: 'line', x1: 0, y1: 0, x2: GAP - 18, y2: 0, stroke: p.mut, sw: 2 }, { t: 'path', d: `M${GAP - 20},-5 L${GAP - 12},0 L${GAP - 20},5 z`, fill: p.mut }] });
      }
      for (const rr of c.rows) items.push({ key: rr.e.key, x, y: y + rr.y, w: cardW, h: rr.h, shapes: rr.shapes, entry: rr.e, hit: extent(rr.shapes) });
    });
    y += rh + 26;
  }
  return { width: W, height: y + 6, items, bg: p.bg };
}

/** Phases as arrows in kill-chain order (the order of the phase list), the events of each phase under its arrow. */
function killchain(es: Entry[], o: Opts, p: Palette, phases: Phase[], W0: number, top: number, items: Item[]): Layout {
  const PAD = 24, GAP = 6, HEAD = 46, TIP = 13;
  const groups = byPhase(es);
  const rank = (n: string) => { const i = phases.findIndex((x) => x.name === n); return n === NO_PHASE ? 999 : i < 0 ? 900 : i; };
  const cols = [...groups.entries()].sort((a, b) => rank(a[0]) - rank(b[0]));
  const colW = Math.max(168, Math.min(360, (W0 - 2 * PAD - (cols.length - 1) * GAP) / cols.length));
  const W = Math.max(W0, Math.ceil(2 * PAD + cols.length * colW + (cols.length - 1) * GAP));
  const colTop = top + 4;
  const built = cols.map(([name, list], j) => {
    const x = PAD + j * (colW + GAP);
    const pc = phaseColor(name === NO_PHASE ? null : name, phases, o.theme);
    const ink = inkOn(pc);
    const tail = j === 0 ? 0 : TIP;
    const shapes: Shape[] = [
      { t: 'path', d: `M0,0 h${colW - TIP} l${TIP},${HEAD / 2} l${-TIP},${HEAD / 2} h${-(colW - TIP)} l${tail},${-HEAD / 2} z`, fill: pc },
      { t: 'text', x: (colW + tail - TIP) / 2 + 2, y: 21, text: wrap(name, colW - 2 * TIP - 14, 12.5, 700, 1)[0], size: 12.5, weight: 700, fill: ink, anchor: 'middle' },
      { t: 'text', x: (colW + tail - TIP) / 2 + 2, y: 36, text: `${list.length} event${list.length === 1 ? '' : 's'}`, size: 10.5, fill: ink, anchor: 'middle' },
    ];
    let y = HEAD + 10;
    const note = o.boxNotes?.[name];
    if (note) {
      wrapText(note, colW - 12, 11.5, 400, 8).forEach((l) => {
        y += 15;
        shapes.push({ t: 'text', x: 4, y: y - 3, text: l, size: 11.5, fill: p.fg, italic: true });
      });
      y += 6;
    }
    const rows = list.slice(0, MAX_IN_BOX).map((e) => {
      const t = cardText(e, o, p, 10, 18, colW - 24, { title: 4, note: 5, size: 12 });
      const h = t.y + 9;
      const r: Item = {
        key: e.key, x, y: colTop + y, w: colW - 6, h, entry: e, hit: { x: 0, y: 0, w: colW - 6, h },
        shapes: [
          { t: 'rect', x: 0, y: 0, w: colW - 6, h, rx: 5, fill: p.card, stroke: p.cardLine, sw: 1 },
          { t: 'rect', x: 0, y: 0, w: 4, h, rx: 2, fill: pc },
          { t: 'text', x: 10, y: 17, text: e.ts !== null ? fmtTs(e.ts, o.tz, false).slice(0, 19) : 'no time', size: 10.5, fill: p.mut, mono: true },
          ...t.shapes,
        ],
      };
      y += h + 7;
      return r;
    });
    if (list.length > MAX_IN_BOX) {
      y += 16;
      shapes.push({ t: 'text', x: 10, y: y - 4, text: `+ ${list.length - MAX_IN_BOX} more`, size: 11, fill: p.mut, italic: true });
    }
    return { name, x, shapes, rows, h: y };
  });
  const h = Math.max(...built.map((b) => b.h));
  // the column is as tall as the tallest one, so an entry can be dropped anywhere under a phase
  for (const b of built) items.push({ key: `box:${b.name}`, x: b.x, y: colTop, w: colW, h, shapes: b.shapes, phase: b.name });
  for (const b of built) items.push(...b.rows);
  return { width: W, height: colTop + h + 18, items, bg: p.bg };
}

/** A line in the middle with the events left and right of it. */
function zigzag(es: Entry[], o: Opts, p: Palette, phases: Phase[], W: number, top: number, items: Item[]): Layout {
  const PAD = 24, ARM = 30, STEP = 46;
  const mid = Math.round(W / 2);
  const cardW = mid - PAD - ARM;
  const bottom = [top + 6, top + 6];
  let prevY = top + 6 - STEP;
  const lineTop = top;
  const out: Item[] = [];
  es.forEach((e, i) => {
    const side = i % 2;
    const pc = phaseColor(e.phase, phases, o.theme);
    const x = side ? mid + ARM : PAD;
    const y = Math.max(prevY + STEP, bottom[side]);
    const when = e.ts !== null ? fmtTs(e.ts, o.tz, false).slice(0, 19) : 'no time';
    const b = e.phase ? badge(14, 20, e.phase, pc) : null;
    // the time beside the phase, or on a line of its own where the card is too narrow for both (half a window)
    const under = !!b && 14 + b.w + 8 + measure(when, 11, 400, MONO) > cardW - 10;
    const t = cardText(e, o, p, 14, (e.phase ? 24 : 19) + (under ? 16 : 0), cardW - 26, { title: 3, note: 6, size: 13, meta: entryText(e, o) });
    const h = t.y + 11;
    const shapes: Shape[] = [
      // the arm to the line, the dot on it, the card
      { t: 'line', x1: side ? 0 : cardW, y1: 18, x2: side ? -ARM : cardW + ARM, y2: 18, stroke: e.phase ? pc : p.line, sw: 2 },
      { t: 'circle', cx: side ? -ARM : cardW + ARM, cy: 18, r: 7, fill: e.phase ? pc : p.bg, stroke: e.phase ? p.bg : p.mut, sw: 2 },
      { t: 'rect', x: 0, y: 0, w: cardW, h, rx: 7, fill: p.card, stroke: p.cardLine, sw: 1 },
      { t: 'rect', x: 0, y: 0, w: 5, h, rx: 2, fill: e.phase ? pc : p.cardLine },
    ];
    if (b) shapes.push(...b.shapes);
    shapes.push({ t: 'text', x: b && !under ? 14 + b.w + 8 : 14, y: under ? 37 : 19, text: when, size: 11, fill: p.fg2, mono: true });
    shapes.push(...t.shapes);
    out.push({ key: e.key, x, y, w: cardW, h, shapes, entry: e, hit: { x: 0, y: 0, w: cardW, h } });
    bottom[side] = y + h + 14;
    prevY = y;
  });
  const end = Math.max(...bottom);
  items.push({ key: 'axis', x: 0, y: lineTop, w: 6, h: end - lineTop, shapes: [{ t: 'line', x1: mid, y1: 0, x2: mid, y2: end - lineTop - 8, stroke: p.line, sw: 2 }] }, ...out);
  return { width: W, height: end + 10, items, bg: p.bg };
}

/** One row per computer; the events in time order from left to right, with an arrow where the attack changes host. */
function hostLanes(es: Entry[], o: Opts, p: Palette, phases: Phase[], W0: number, top: number, items: Item[], used: string[]): Layout {
  const PAD = 20, LABEL = 128, CARD = 178, STEP = 64, VPAD = 12;
  const hosts: string[] = [];
  for (const e of es) if (!hosts.includes(e.host)) hosts.push(e.host);
  const x0 = PAD + LABEL + 14;
  const lastIn = new Map<string, number>();
  const span = (es[es.length - 1].ts ?? 0) - (es[0].ts ?? 0);
  const room = Math.max(W0 - x0 - CARD - PAD, 0);
  const xs: number[] = [];
  es.forEach((e, i) => {
    const byTime = o.scale === 'time' && span > 0 && e.ts !== null ? x0 + ((e.ts - (es[0].ts ?? 0)) / span) * room : x0;
    const x = Math.max(byTime, i ? xs[i - 1] + STEP : x0, (lastIn.get(e.host) ?? -Infinity) + CARD + 12);
    xs.push(x);
    lastIn.set(e.host, x);
  });
  const W = Math.max(W0, Math.ceil(xs[xs.length - 1] + CARD + PAD));
  const lg = legendItem(phases, used, o, p, top, W);
  if (lg) {
    items.push(lg);
    top += lg.h + 10;
  }
  const text = es.map((e) => cardText(e, o, p, 12, 17, CARD - 20, { title: 3, note: 3, size: 12, meta: e.eventId ? `${e.channel ? e.channel.replace(/^Microsoft-Windows-/, '') + ' ' : ''}${e.eventId}` : '' }));
  const laneY = new Map<string, { y: number; h: number }>();
  let y = top;
  hosts.forEach((h, i) => {
    const lh = Math.max(56, ...es.map((e, k) => (e.host === h ? text[k].y + 9 : 0))) + 2 * VPAD;
    laneY.set(h, { y, h: lh });
    const n = es.filter((e) => e.host === h).length;
    const name = h ? (o.hosts ? h : `Host ${i + 1}`) : '(no host)';
    const shapes: Shape[] = [
      { t: 'rect', x: PAD - 8, y: 0, w: W - 2 * PAD + 16, h: lh, fill: i % 2 ? p.bg : p.card },
      { t: 'line', x1: PAD - 8, y1: lh, x2: W - PAD + 8, y2: lh, stroke: p.cardLine, sw: 1 },
    ];
    wrap(name, LABEL, 12.5, 700, 3).forEach((l, k) => shapes.push({ t: 'text', x: PAD, y: 24 + k * 16, text: l, size: 12.5, weight: 700, fill: p.fg }));
    shapes.push({ t: 'text', x: PAD, y: lh - 12, text: `${n} event${n === 1 ? '' : 's'}`, size: 10.5, fill: p.mut });
    items.push({ key: `lane:${h}`, x: 0, y, w: W, h: lh, shapes });
    y += lh;
  });
  // movement between hosts, under the cards
  for (let i = 1; i < es.length; i++) {
    const a = es[i - 1], b = es[i];
    if (a.host === b.host || !a.host || !b.host) continue;
    const down = laneY.get(b.host)!.y > laneY.get(a.host)!.y;
    const x1 = xs[i - 1] + 26, y1 = laneY.get(a.host)!.y + VPAD + (down ? text[i - 1].y + 9 : 0);
    const x2 = xs[i] + 14, y2 = laneY.get(b.host)!.y + VPAD + (down ? 0 : text[i].y + 9);
    const d = down ? 1 : -1;
    items.push({ key: `move:${b.key}`, x: 0, y: 0, w: 1, h: 1, shapes: [
      { t: 'line', x1, y1, x2, y2: y2 - 6 * d, stroke: p.accent, sw: 1.5, dash: '5 4' },
      { t: 'path', d: `M${x2 - 4.5},${y2 - 8 * d} L${x2 + 4.5},${y2 - 8 * d} L${x2},${y2} z`, fill: p.accent },
    ] });
  }
  es.forEach((e, i) => {
    const pc = phaseColor(e.phase, phases, o.theme);
    const h = text[i].y + 9;
    items.push({
      key: e.key, x: xs[i], y: laneY.get(e.host)!.y + VPAD, w: CARD, h, entry: e, hit: { x: 0, y: 0, w: CARD, h },
      shapes: [
        { t: 'rect', x: 0, y: 0, w: CARD, h, rx: 6, fill: p.bg, stroke: e.phase ? pc : p.cardLine, sw: e.phase ? 1.5 : 1 },
        { t: 'rect', x: 0, y: 0, w: 5, h, rx: 2, fill: e.phase ? pc : p.cardLine },
        { t: 'text', x: 12, y: 16, text: e.ts !== null ? fmtTs(e.ts, o.tz, false).slice(0, 19) : 'no time', size: 10.5, fill: p.mut, mono: true },
        ...text[i].shapes,
      ],
    });
  });
  return { width: W, height: y + 16, items, bg: p.bg };
}

/** A report table. */
function table(es: Entry[], o: Opts, p: Palette, phases: Phase[], W: number, top: number, items: Item[]): Layout {
  const PAD = 24, C = 8;
  const inner = W - 2 * PAD;
  const hasNote = o.notes && es.some((e) => e.note), hasHost = o.hosts && es.some((e) => e.host), withPhase = es.some((e) => e.phase);
  const wNo = 30, wPhase = withPhase ? 142 : 0;
  // too narrow for a column each (half a window, a small image): computer and note stand under the event, the date over the time
  const tight = inner - wNo - 142 - wPhase - (hasHost ? Math.min(130, inner * 0.16) : 0) < (hasNote ? 330 : 170);
  const withNote = hasNote && !tight, withHost = hasHost && !tight;
  const wTime = tight ? 88 : 142, wHost = withHost ? Math.min(130, inner * 0.16) : 0;
  const rest = inner - wNo - wTime - wPhase - wHost;
  const wNote = withNote ? Math.round(rest * 0.44) : 0;
  const wEvent = rest - wNote;
  const xs = { no: PAD, time: PAD + wNo, phase: PAD + wNo + wTime, event: PAD + wNo + wTime + wPhase, host: PAD + wNo + wTime + wPhase + wEvent, note: PAD + wNo + wTime + wPhase + wEvent + wHost };
  const head = (x: number, text: string): Shape => ({ t: 'text', x: x + C, y: 18, text, size: 11.5, weight: 700, fill: p.fg });
  const hs: Shape[] = [{ t: 'rect', x: PAD, y: 0, w: inner, h: 27, fill: p.cardLine }, head(xs.no, '#'), head(xs.time, 'Time'), head(xs.event, 'Event')];
  if (withPhase) hs.push(head(xs.phase, 'Phase'));
  if (withHost) hs.push(head(xs.host, 'Host'));
  if (withNote) hs.push(head(xs.note, 'Note'));
  let y = top + 4;
  items.push({ key: 'thead', x: 0, y, w: W, h: 27, shapes: hs });
  y += 27;
  es.forEach((e, i) => {
    const pc = phaseColor(e.phase, phases, o.theme);
    const text: Shape[] = [
      { t: 'text', x: xs.no + C, y: 18, text: String(i + 1), size: 11, fill: p.mut },
    ];
    const when = e.ts !== null ? fmtTs(e.ts, o.tz, false).slice(0, 19) : 'no time';
    (tight && e.ts !== null ? [when.slice(0, 10), when.slice(11)] : [when]).forEach((l, k) => text.push({ t: 'text', x: xs.time + C, y: 18 + k * 15, text: l, size: 11, fill: p.fg2, mono: true }));
    if (e.phase) {
      const fit = wrap(e.phase, wPhase - 2 * C - 12, 10.5, 700, 1)[0];
      text.push(...badge(xs.phase + C, 18, fit, pc).shapes);
    }
    const verdict = e.verdict ? verdictOf(e.verdict)?.label ?? e.verdict : null;
    const ev = cardText(tight ? e : { ...e, note: null }, o, p, xs.event + C, 3, wEvent - 2 * C, { title: 4, note: 8, size: 12, meta: tight ? [o.hosts ? e.host : '', verdict].filter(Boolean).join(' · ') : verdict });
    text.push(...ev.shapes);
    let h = Math.max(ev.y, tight ? 33 : 0);
    if (withHost && e.host) wrap(e.host, wHost - 2 * C, 11.5, 400, 3).forEach((l, k) => { text.push({ t: 'text', x: xs.host + C, y: 18 + k * 15, text: l, size: 11.5, fill: p.fg2 }); h = Math.max(h, 18 + k * 15); });
    if (withNote && e.note) wrapText(e.note, wNote - 2 * C, 11.5, 400, 8).forEach((l, k) => { text.push({ t: 'text', x: xs.note + C, y: 18 + k * 15, text: l, size: 11.5, fill: p.fg }); h = Math.max(h, 18 + k * 15); });
    h = Math.max(28, h + 10);
    const line: Shape[] = [{ t: 'rect', x: PAD, y: 0, w: inner, h, fill: i % 2 ? p.card : p.bg }, { t: 'rect', x: PAD, y: 0, w: 4, h, fill: e.phase ? pc : p.cardLine }, { t: 'line', x1: PAD, y1: h, x2: W - PAD, y2: h, stroke: p.cardLine, sw: 1 }];
    items.push({ key: e.key, x: 0, y, w: W, h, shapes: [...line, ...text], entry: e, hit: { ...extent(text.filter((x) => x.t === 'text' && x.x < xs.event + wEvent)), y: 2, h: h - 4 } });
    y += h;
  });
  return { width: W, height: y + 20, items, bg: p.bg };
}

/** Numbered cards in reading order, with room for notes. */
function cards(es: Entry[], o: Opts, p: Palette, phases: Phase[], W: number, top: number, items: Item[]): Layout {
  const PAD = 24, GAP = 22;
  const cols = Math.max(1, Math.min(es.length, Math.floor((W - 2 * PAD + GAP) / (236 + GAP))));
  const cardW = (W - 2 * PAD - (cols - 1) * GAP) / cols;
  const text = es.map((e) => cardText(e, o, p, 14, 58, cardW - 28, { title: 4, note: 9, size: 13, meta: entryText(e, o) }));
  let y = top + 6;
  for (let r = 0; r < es.length; r += cols) {
    const n = Math.min(cols, es.length - r);
    const h = Math.max(...text.slice(r, r + n).map((t) => t.y)) + 14;
    for (let j = 0; j < n; j++) {
      const e = es[r + j];
      const pc = phaseColor(e.phase, phases, o.theme);
      const ink = inkOn(pc);
      const x = PAD + j * (cardW + GAP);
      const shapes: Shape[] = [
        { t: 'rect', x: 0, y: 0, w: cardW, h, rx: 9, fill: p.card, stroke: p.cardLine, sw: 1 },
        { t: 'path', d: `M0,9 a9,9 0 0 1 9,-9 h${cardW - 18} a9,9 0 0 1 9,9 v23 h${-cardW} z`, fill: pc },
        { t: 'circle', cx: 20, cy: 16, r: 10, fill: ink },
        { t: 'text', x: 20, y: 20, text: String(r + j + 1), size: 11, weight: 700, fill: pc, anchor: 'middle' },
        { t: 'text', x: 38, y: 21, text: wrap(e.phase ?? 'No phase', cardW - 50, 12.5, 700, 1)[0], size: 12.5, weight: 700, fill: ink },
        { t: 'text', x: 14, y: 52, text: e.ts !== null ? fmtTs(e.ts, o.tz, false).slice(0, 19) : 'no time', size: 11, fill: p.fg2, mono: true },
        ...text[r + j].shapes,
      ];
      items.push({ key: e.key, x, y, w: cardW, h, shapes, entry: e, hit: { x: 0, y: 0, w: cardW, h } });
      if (j < n - 1) items.push({ key: `arrow:${e.key}`, x: x + cardW + 4, y: y + 16, w: 14, h: 10, shapes: [{ t: 'path', d: 'M1,-5 L13,0 L1,5 z', fill: p.mut }] });
    }
    y += h + 20;
  }
  return { width: W, height: y + 4, items, bg: p.bg };
}

// ---------------------------------------------------------------- mouse: what is where

const overlaps = (a: Rect, b: Rect) => a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y;
const hitOf = (it: Item): Rect => { const h = it.hit ?? { x: 0, y: 0, w: it.w, h: it.h }; return { x: it.x + h.x, y: it.y + h.y, w: h.w, h: h.h }; };
/** Keys of the entries a selection rectangle touches. */
export function entriesIn(l: Layout, r: Rect): string[] {
  return l.items.filter((it) => it.entry && overlaps(hitOf(it), r)).map((it) => it.key);
}
/**
 * Where entries dropped at (x, y) go: before which entry (null = after the last one), and in the templates with phase
 * columns which phase (`after`: its last entry shown, when they are dropped below it). `line` marks the place.
 */
export function dropTarget(l: Layout, kind: TemplateId, moving: Set<string>, x: number, y: number): { before: string | null; phase?: string; after?: string; line?: Rect } | null {
  let items = l.items.filter((it) => it.entry && !moving.has(it.key));
  let phase: string | undefined;
  if (kind === 'boxes' || kind === 'killchain') {
    // the nearest one: an entry is let go between two boxes or below the last entry of a column as often as inside
    const dist = (it: Item) => Math.max(it.x - x, x - it.x - it.w, 0) + (kind === 'killchain' && y > it.y ? 0 : Math.max(it.y - y, y - it.y - it.h, 0));
    const box = l.items.filter((it) => it.phase).reduce<Item | null>((m, it) => (dist(it) < (m ? dist(m) : 30) ? it : m), null);
    if (!box) return null;
    phase = box.phase;
    items = items.filter((it) => (it.entry!.phase ?? NO_PHASE) === phase);
    const i = items.findIndex((it) => y < it.y + it.h / 2);
    const next = items[i], last = items[items.length - 1];
    return { phase, before: next?.key ?? null, after: next ? undefined : last?.key, line: { x: box.x + 6, y: (next ? next.y : last ? last.y + last.h + 3 : box.y + 50) - 3, w: box.w - 12, h: 2 } };
  }
  if (kind === 'horizontal' || kind === 'hosts') {
    const sorted = [...items].sort((a, b) => a.x - b.x);
    const next = sorted.find((it) => x < it.x + it.w / 2), last = sorted[sorted.length - 1];
    if (!last) return null;
    const lx = next ? next.x + (kind === 'hosts' ? -4 : next.w / 2 - 56) : last.x + last.w + 4;
    return { before: next?.key ?? null, line: { x: lx, y: Math.min(...items.map((i) => i.y)), w: 2, h: Math.max(...items.map((i) => i.y + i.h)) - Math.min(...items.map((i) => i.y)) } };
  }
  if (kind === 'cards') {
    const next = items.find((it) => y < it.y || (y < it.y + it.h + 10 && x < it.x + it.w / 2)), last = items[items.length - 1];
    if (!last) return null;
    return { before: next?.key ?? null, line: next ? { x: next.x - 12, y: next.y, w: 2, h: next.h } : { x: last.x + last.w + 8, y: last.y, w: 2, h: last.h } };
  }
  const at = (it: Item) => (kind === 'zigzag' ? it.y + 18 : it.y + it.h / 2);
  const next = items.find((it) => y < at(it)), last = items[items.length - 1];
  if (!last) return null;
  return { before: next?.key ?? null, line: { x: 20, y: next ? next.y - 5 : last.y + last.h + 3, w: l.width - 40, h: 2 } };
}

// ---------------------------------------------------------------- export

const xmlEsc = (s: string) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' })[c]!);
export function shapeSvg(s: Shape): string {
  switch (s.t) {
    case 'text':
      return `<text x="${s.x.toFixed(1)}" y="${s.y.toFixed(1)}" font-size="${s.size}" font-weight="${s.weight ?? 400}" fill="${s.fill}"${s.anchor && s.anchor !== 'start' ? ` text-anchor="${s.anchor}"` : ''}${s.italic ? ' font-style="italic"' : ''}${s.mono ? ` font-family='${MONO}'` : ''}>${xmlEsc(s.text)}</text>`;
    case 'rect':
      return `<rect x="${s.x.toFixed(1)}" y="${s.y.toFixed(1)}" width="${s.w.toFixed(1)}" height="${s.h.toFixed(1)}"${s.rx ? ` rx="${s.rx}"` : ''} fill="${s.fill}"${s.stroke ? ` stroke="${s.stroke}" stroke-width="${s.sw ?? 1}"` : ''}/>`;
    case 'circle':
      return `<circle cx="${s.cx.toFixed(1)}" cy="${s.cy.toFixed(1)}" r="${s.r}" fill="${s.fill}"${s.stroke ? ` stroke="${s.stroke}" stroke-width="${s.sw ?? 1}"` : ''}/>`;
    case 'line':
      return `<line x1="${s.x1.toFixed(1)}" y1="${s.y1.toFixed(1)}" x2="${s.x2.toFixed(1)}" y2="${s.y2.toFixed(1)}" stroke="${s.stroke}" stroke-width="${s.sw ?? 1}"${s.dash ? ` stroke-dasharray="${s.dash}"` : ''} stroke-linecap="round"/>`;
    case 'path':
      return `<path d="${s.d}" fill="${s.fill}"${s.stroke ? ` stroke="${s.stroke}" stroke-width="${s.sw ?? 1}"` : ''}/>`;
  }
}
export function toSvg(l: Layout): string {
  const body = l.items.map((it) => `<g transform="translate(${it.x.toFixed(1)},${it.y.toFixed(1)})">${it.shapes.map(shapeSvg).join('')}</g>`).join('');
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${l.width}" height="${Math.ceil(l.height)}" viewBox="0 0 ${l.width} ${Math.ceil(l.height)}" font-family='${FONT}'><rect width="100%" height="100%" fill="${l.bg}"/>${body}</svg>`;
}
/** PNG of the SVG at `scale` × (sharp when pasted into Word and printed). */
export function svgToPng(svg: string, width: number, height: number, scale = 2): Promise<Blob> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const url = URL.createObjectURL(new Blob([svg], { type: 'image/svg+xml;charset=utf-8' }));
    img.onload = () => {
      const c = document.createElement('canvas');
      c.width = Math.ceil(width * scale);
      c.height = Math.ceil(height * scale);
      const g = c.getContext('2d')!;
      g.scale(scale, scale);
      g.drawImage(img, 0, 0, width, height);
      URL.revokeObjectURL(url);
      c.toBlob((b) => (b ? resolve(b) : reject(new Error('PNG encoding failed'))), 'image/png');
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error('could not render the timeline image'));
    };
    img.src = url;
  });
}
export function saveBlob(blob: Blob, name: string) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Not sooner: on a busy computer (a slow disk, an antivirus that looks at every download) the browser may take many seconds
  // to begin, and a link that is gone by then means that nothing happens at all.
  setTimeout(() => URL.revokeObjectURL(a.href), 120_000);
}

/** The timeline as a Markdown table (for reports and tickets). */
export function toMarkdown(input: Entry[], o: Opts): string {
  const own = (e: Entry) => (e.kind === 'manual' && o.custom ? ` _(${CUSTOM.toLowerCase()}, added manually)_` : '');
  const red = o.redact ? makeRedactor(input) : (s: string) => s;
  const cell = (s: string) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
  const lines = [`# ${o.title || 'Attack timeline'}`, '', `Times in ${o.tz === 'utc' ? 'UTC' : 'local time'}.${o.redact ? ' Hostnames, IP addresses and user names are redacted.' : ''}`, '', '| # | Time | Phase | Event | Host | Verdict | Note |', '|---|---|---|---|---|---|---|'];
  sortEntries(input).forEach((e, i) => {
    lines.push(`| ${i + 1} | ${e.ts !== null ? fmtTs(e.ts, o.tz, false) : ''} | ${cell(e.phase ?? '')} | ${cell(red(titleOf(e)) + (o.threats && e.threat ? ` (${e.threat})` : ''))}${own(e)} | ${cell(o.hosts ? red(e.host) : '')} | ${cell(verdictOf(e.verdict)?.label ?? '')} | ${cell(o.notes && e.note ? red(e.note) : '')} |`);
  });
  return lines.join('\n') + '\n';
}
