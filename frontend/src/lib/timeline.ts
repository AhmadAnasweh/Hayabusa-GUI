// The Hayabusa Timeline graphic: entries (marked detections and free-text entries), their order, three layouts
// (vertical, horizontal, boxes per phase), redaction and export. Layout is a pure function from entries and options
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
  count?: number;
  ids?: number[];
  tsEnd?: number;
}

export function entriesFrom(t: { alerts: any[]; manual: any[] }): Entry[] {
  const out: Entry[] = [];
  for (const a of t.alerts ?? []) {
    out.push({
      key: `a${a.alert_id}`, kind: 'alert', id: a.alert_id, ts: a.ts, title: a.label || a.rule_title, ruleTitle: a.rule_title, host: a.host ?? '', phase: a.phase, verdict: a.verdict,
      note: a.note, pin: a.pin, tie: a.tie, grp: a.grp, label: a.label, level: a.level_num, tactics: parseJsonArr(a.mitre_tactics), users: parseJsonArr(a.users), ips: parseJsonArr(a.ips),
      channel: a.channel, eventId: a.event_id, recordId: a.record_id, evtx: a.evtx_file, uid: a.uid,
    });
  }
  for (const m of t.manual ?? []) {
    out.push({ key: `m${m.id}`, kind: 'manual', id: m.id, ts: m.ts, title: m.title, host: m.host ?? '', phase: m.phase, verdict: null, note: m.note, pin: m.pin, tie: m.tie, grp: m.grp, label: null });
  }
  return out;
}

/** Position used for ordering: a pinned entry keeps its manual place, the others their time; undated last. */
export const sortKey = (e: Entry) => e.pin ?? e.ts ?? Number.MAX_SAFE_INTEGER;

export function sortEntries(es: Entry[]): Entry[] {
  return [...es].sort((a, b) => sortKey(a) - sortKey(b) || (a.tie ?? 0) - (b.tie ?? 0) || (a.kind === b.kind ? a.id - b.id : a.kind === 'manual' ? -1 : 1));
}

/** Consecutive entries with the same title, host and phase become one entry "×N" (with the time span). */
export function groupEntries(es: Entry[]): Entry[] {
  const out: Entry[] = [];
  for (const e of es) {
    const p = out[out.length - 1];
    if (p && p.kind === 'alert' && e.kind === 'alert' && p.title === e.title && p.host === e.host && p.phase === e.phase && p.pin === null && e.pin === null) {
      p.count = (p.count ?? 1) + 1;
      p.ids = [...(p.ids ?? [p.id]), e.id];
      p.tsEnd = e.ts ?? p.tsEnd;
      continue;
    }
    out.push({ ...e });
  }
  return out;
}

// ---------------------------------------------------------------- redaction

/** Hostnames, IP addresses and user names replaced by stable pseudonyms (HOST-01, IP-1, USER-1). */
export function makeRedactor(es: Entry[]): (s: string) => string {
  const hosts = new Map<string, string>();
  const users = new Map<string, string>();
  const ips = new Map<string, string>();
  const hostNames = [...new Set(es.map((e) => e.host).filter(Boolean))];
  hostNames.forEach((h, i) => hosts.set(h.toLowerCase(), `HOST-${String(i + 1).padStart(2, '0')}`));
  for (const e of es) for (const u of e.users ?? []) {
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

export interface Opts {
  layout: 'vertical' | 'horizontal' | 'boxes';
  scale: 'ordinal' | 'time';
  theme: 'light' | 'dark';
  width: number;
  hosts: boolean;
  tz: Tz;
  redact: boolean;
  title: string;
  notes: boolean;
  subtitle?: string;
}
export interface Palette { bg: string; fg: string; fg2: string; mut: string; line: string; card: string; cardLine: string; accent: string }
export const PALETTES: Record<'light' | 'dark', Palette> = {
  light: { bg: '#ffffff', fg: '#191919', fg2: '#3d4a5c', mut: '#64707f', line: '#c9d1dc', card: '#f6f8fa', cardLine: '#d8dee4', accent: '#1565c0' },
  dark: { bg: '#11161d', fg: '#e8edf3', fg2: '#b6c0cc', mut: '#8b96a5', line: '#38424f', card: '#19212b', cardLine: '#2e3946', accent: '#4aa3ff' },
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
}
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
  const es = sortEntries(input).map((e) => ({ ...e, title: red(e.title), host: red(e.host), note: e.note ? red(e.note) : e.note }));
  const W = Math.max(520, Math.round(o.width));
  const items: Item[] = [];
  const dated = es.filter((e) => e.ts !== null);
  const span = dated.length ? `${fmtTs(dated[0].ts!, o.tz, false).slice(0, 16)} → ${fmtTs(dated[dated.length - 1].ts!, o.tz, false).slice(0, 16)}` : '';
  let top = header(o, p, es.length, span, items, W);
  const usedPhases = phases.map((x) => x.name).filter((n) => es.some((e) => e.phase === n));
  if (es.some((e) => e.phase && !usedPhases.includes(e.phase))) for (const e of es) if (e.phase && !usedPhases.includes(e.phase)) usedPhases.push(e.phase);
  if (!es.length) {
    items.push({ key: 'empty', x: 0, y: top, w: W, h: 80, shapes: [{ t: 'text', x: W / 2, y: 40, text: 'Nothing on the timeline yet. Right-click a detection and mark a phase, or add an entry.', size: 13, fill: p.mut, anchor: 'middle' }] });
    return { width: W, height: top + 100, items, bg: p.bg };
  }
  if (o.layout === 'horizontal') return horizontal(es, o, p, phases, W, top, items, usedPhases);
  if (o.layout === 'boxes') return boxes(es, o, p, phases, W, top, items);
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
  return parts.join('  ·  ');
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
    const meta = entryText(e, o);
    if (meta) {
      yy += 17;
      shapes.push({ t: 'text', x: textX, y: yy, text: meta, size: 11.5, fill: p.fg2 });
    }
    if (o.notes && e.note) {
      const nl = wrap(e.note, textW, 11.5, 400, 3);
      nl.forEach((l) => {
        yy += 15;
        shapes.push({ t: 'text', x: textX, y: yy, text: l, size: 11.5, fill: p.mut, italic: true });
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
    items.push({ key: e.key, x: 0, y, w: W, h, shapes, entry: e });
    y += h + 8;
    if (e.ts !== null) prevTs = e.tsEnd ?? e.ts;
  }
  // the vertical line behind the dots
  items.unshift({ key: 'axis', x: 0, y: lineTop, w: 6, h: y - lineTop, shapes: [{ t: 'line', x1: lineX, y1: 0, x2: lineX, y2: Math.max(10, y - lineTop - 12), stroke: p.line, sw: 2 }] });
  return { width: W, height: y + 16, items, bg: p.bg };
}

function horizontal(es: Entry[], o: Opts, p: Palette, phases: Phase[], W0: number, top: number, items: Item[], used: string[]): Layout {
  const PAD = 28, CARD = 196, SLOT = 112;
  const lines = es.map((e) => wrap(e.count && e.count > 1 ? `${e.title} ×${e.count}` : e.title, CARD - 16, 12.5, 600, 4));
  const cardH = (i: number) => 26 + lines[i].length * 16 + (entryText(es[i], o) ? 16 : 0) + (o.notes && es[i].note ? 30 : 0) + 10;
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
    let yy = 17;
    lines[i].forEach((l) => {
      yy += 16;
      shapes.push({ t: 'text', x: 12, y: yy, text: l, size: 12.5, weight: 600, fill: p.fg });
    });
    const meta = entryText(e, o);
    if (meta) {
      yy += 16;
      shapes.push({ t: 'text', x: 12, y: yy, text: wrap(meta, CARD - 18, 11, 400, 1)[0], size: 11, fill: p.fg2 });
    }
    if (o.notes && e.note) {
      const nl = wrap(e.note, CARD - 18, 11, 400, 2);
      nl.forEach((l) => {
        yy += 14;
        shapes.push({ t: 'text', x: 12, y: yy, text: l, size: 11, fill: p.mut, italic: true });
      });
    }
    items.push({ key: e.key, x: ox, y: cy0, w: CARD, h, shapes, entry: e });
  });
  return { width: W, height: axisY + maxH + 54, items, bg: p.bg };
}

function boxes(es: Entry[], o: Opts, p: Palette, phases: Phase[], W: number, top: number, items: Item[]): Layout {
  const PAD = 24, GAP = 34;
  const groups = new Map<string, Entry[]>();
  for (const e of es) {
    const k = e.phase ?? '(no phase)';
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k)!.push(e);
  }
  // boxes in the order of their earliest event; entries inside in time order
  const ordered = [...groups.entries()].sort((a, b) => sortKey(a[1][0]) - sortKey(b[1][0]));
  const cols = Math.max(1, Math.min(ordered.length, Math.floor((W - 2 * PAD + GAP) / (300 + GAP))));
  const cardW = (W - 2 * PAD - (cols - 1) * GAP) / cols;
  const MAX = 14;
  const cards = ordered.map(([name, list], idx) => {
    const pc = name === '(no phase)' ? phaseColor(null, phases, o.theme) : phaseColor(name, phases, o.theme);
    const rowsH: { lines: string[]; e: Entry }[] = list.slice(0, MAX).map((e) => ({ e, lines: wrap(e.count && e.count > 1 ? `${e.title} ×${e.count}` : e.title, cardW - 24, 12, 500, 2) }));
    let h = 52;
    for (const r of rowsH) h += 15 + r.lines.length * 15 + (o.hosts && r.e.host ? 14 : 0) + 6;
    if (list.length > MAX) h += 20;
    return { name, list, pc, rowsH, h: h + 6, idx };
  });
  let y = top + 4;
  for (let r = 0; r < cards.length; r += cols) {
    const row = cards.slice(r, r + cols);
    const rh = Math.max(...row.map((c) => c.h));
    row.forEach((c, j) => {
      const x = PAD + j * (cardW + GAP);
      const shapes: Shape[] = [];
      shapes.push({ t: 'rect', x: 0, y: 0, w: cardW, h: rh, rx: 8, fill: p.card, stroke: p.cardLine, sw: 1 });
      shapes.push({ t: 'path', d: `M0,8 a8,8 0 0 1 8,-8 h${cardW - 16} a8,8 0 0 1 8,8 v28 h${-cardW} z`, fill: c.pc });
      const ink = inkOn(c.pc);
      shapes.push({ t: 'text', x: 12, y: 23, text: `${c.idx + 1}  ${c.name}`, size: 14, weight: 700, fill: ink });
      const first = c.list.find((e) => e.ts !== null)?.ts;
      const lastE = [...c.list].reverse().find((e) => e.ts !== null);
      const lastTs = lastE ? lastE.tsEnd ?? lastE.ts : null;
      shapes.push({ t: 'text', x: cardW - 12, y: 23, text: `${c.list.length} event${c.list.length === 1 ? '' : 's'}`, size: 11, fill: ink, anchor: 'end' });
      if (first) shapes.push({ t: 'text', x: 12, y: 51, text: `${fmtTs(first, o.tz, false).slice(0, 16)}${lastTs && lastTs !== first ? `  →  ${fmtTs(lastTs, o.tz, false).slice(dayKey(first, o.tz) === dayKey(lastTs, o.tz) ? 11 : 0, 16)}` : ''}`, size: 11, fill: p.fg2, mono: true });
      let yy = 58;
      for (const rr of c.rowsH) {
        yy += 15;
        shapes.push({ t: 'circle', cx: 14, cy: yy - 4, r: 3, fill: c.pc });
        shapes.push({ t: 'text', x: 24, y: yy, text: rr.e.ts !== null ? (dayKey(rr.e.ts, o.tz) === (first ? dayKey(first, o.tz) : '') ? timeOf(rr.e.ts, o.tz) : fmtTs(rr.e.ts, o.tz, false).slice(5, 16)) : 'no time', size: 10.5, fill: p.mut, mono: true });
        rr.lines.forEach((l) => {
          yy += 15;
          shapes.push({ t: 'text', x: 24, y: yy, text: l, size: 12, weight: 500, fill: p.fg });
        });
        if (o.hosts && rr.e.host) {
          yy += 14;
          shapes.push({ t: 'text', x: 24, y: yy, text: rr.e.host, size: 10.5, fill: p.fg2 });
        }
        yy += 6;
      }
      if (c.list.length > MAX) shapes.push({ t: 'text', x: 24, y: yy + 16, text: `+ ${c.list.length - MAX} more`, size: 11, fill: p.mut, italic: true });
      items.push({ key: `box:${c.name}`, x, y, w: cardW, h: rh, shapes, entry: c.list[0] ? { ...c.list[0], key: `box:${c.name}` } : undefined });
      // arrow to the next box in the same row
      if (j < row.length - 1) {
        const ax = x + cardW + 6, ay = y + 18;
        items.push({ key: `arrow:${c.name}`, x: ax, y: ay, w: GAP - 12, h: 12, shapes: [{ t: 'line', x1: 0, y1: 0, x2: GAP - 18, y2: 0, stroke: p.mut, sw: 2 }, { t: 'path', d: `M${GAP - 20},-5 L${GAP - 12},0 L${GAP - 20},5 z`, fill: p.mut }] });
      }
    });
    y += rh + 26;
  }
  return { width: W, height: y + 6, items, bg: p.bg };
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
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
}

/** The timeline as a Markdown table (for reports and tickets). */
export function toMarkdown(input: Entry[], o: Opts): string {
  const red = o.redact ? makeRedactor(input) : (s: string) => s;
  const cell = (s: string) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
  const lines = [`# ${o.title || 'Attack timeline'}`, '', `Times in ${o.tz === 'utc' ? 'UTC' : 'local time'}.${o.redact ? ' Hostnames, IP addresses and user names are redacted.' : ''}`, '', '| # | Time | Phase | Event | Host | Verdict | Note |', '|---|---|---|---|---|---|---|'];
  sortEntries(input).forEach((e, i) => {
    lines.push(`| ${i + 1} | ${e.ts !== null ? fmtTs(e.ts, o.tz, false) : ''} | ${cell(e.phase ?? '')} | ${cell(red(e.count && e.count > 1 ? `${e.title} ×${e.count}` : e.title))} | ${cell(o.hosts ? red(e.host) : '')} | ${cell(verdictOf(e.verdict)?.label ?? '')} | ${cell(o.notes && e.note ? red(e.note) : '')} |`);
  });
  return lines.join('\n') + '\n';
}
