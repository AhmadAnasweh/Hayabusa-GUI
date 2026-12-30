import { untrack, getContext } from 'svelte';
import type { Tz, Phase } from './format';
import { DEFAULT_PHASES, setSevTheme, tzOffsetMin } from './format';
import { call, cachedCall, cachePeek, connectEvents, invalidate, ORIGIN, net, session, shownCase, callOnUnload, avBlocks, BLOCKED_MSG } from './api';
import type { ServerEvent } from './api';
import type { TemplateId } from './timeline';
import { resolveTheme, themeById, DEFAULT_THEME } from './themes';

// ======================================================================= pages

export type View =
  | 'case' | 'alerts' | 'summary' | 'search' | 'investigation' | 'timeline' | 'custom' | 'devices' | 'graph'
  | 'pivot' | 'anomaly' | 'process' | 'intel' | 'annotations' | 'export';
export type Detail =
  | { type: 'alert'; id: number }
  | { type: 'event'; uid: number }
  | { type: 'entity'; id: number }
  | { type: 'link'; ids: number[] }
  | { type: 'process'; pkey: string }
  | { type: 'anomaly'; id: number }
  | null;

export interface Drill {
  label: string;
  tab: 'alerts' | 'events';
  alertIds?: number[];
  uids?: number[];
  query?: string;
  from?: number | null;
  to?: number | null;
  host?: string;
}

/** One structured search filter of the raw-event search (field / is / contains / exists / one of / between). */
export interface SearchFilter {
  field: string;
  op: string;
  value: string;
  values?: string[];
  negate: boolean;
  disabled?: boolean;
}

/** One filter pill of the Search page (Kibana's filter bar). `pinned` pills apply on every page. */
export interface Pill {
  field: string;
  /** is | is_one_of | exists | between | contains | query */
  op: string;
  value: string;
  values?: string[];
  negate: boolean;
  disabled?: boolean;
  pinned?: boolean;
  label?: string;
}

/**
 * Each page has one slot: its parameters (from a link or a drill-down), its detail panel and messages for it.
 * Pages stay mounted once opened (they keep scroll position and results); opening a page with new
 * parameters starts it afresh (`version`).
 */
export interface Tab {
  id: number;
  view: View;
  title: string;
  params: Record<string, any>;
  detail: Detail;
  inbox: { filter?: SearchFilter }[];
  mounted: boolean;
  version: number;
  used: number;
}

export interface MenuItem {
  label: string;
  hint?: string;
  action?: () => void;
  disabled?: boolean;
  separator?: boolean;
  /** a submenu */
  children?: MenuItem[];
  /** a colour swatch before the label (phases) */
  swatch?: string;
  checked?: boolean;
  /** a non-clickable heading */
  header?: boolean;
  danger?: boolean;
}

export const VIEWS: { id: View; label: string; key: string; help: string; group?: string }[] = [
  { id: 'case', label: 'Cases', key: '1', help: 'Open or create a case, add evidence or Hayabusa results, see hosts, clock skew and provenance' },
  { id: 'alerts', label: 'Alerts', key: '2', help: 'SIEM-style alert channel: your Sigma rules, community packs, baseline anomalies and Hayabusa high/critical detections' },
  { id: 'summary', label: 'Attack summary', key: '3', help: 'Narrative and dashboard for the selected time range' },
  { id: 'search', label: 'Search', key: '4', help: 'Kibana Discover-style search over every Hayabusa detection (KQL or Lucene), and over raw events' },
  { id: 'investigation', label: 'Hayabusa Timeline', key: '5', help: 'Build the attack timeline: alerts on the left, the timeline graphic of what you marked on the right' },
  { id: 'timeline', label: 'Detection timeline', key: '6', help: 'Every detection per host over time: drag to select a time range, wheel on the axis or Ctrl+wheel to zoom' },
  { id: 'custom', label: 'Custom Sigma timeline', key: '7', help: 'Timeline of detections from your own Sigma rules, community packs and IOC lists' },
  { id: 'devices', label: 'Devices', key: '8', help: 'Every endpoint as a computer on a network map; click one for its alerts, timeline and connections' },
  { id: 'graph', label: 'Network topology', key: '9', help: 'Who connected to whom: zones, attack flow, host-centric and matrix views' },
  { id: 'process', label: 'Process tree', key: '0', help: 'Parent/child processes with command lines, alerts and connections' },
  { id: 'pivot', label: 'Indicator search', key: 'i', help: 'Every mention of an IP, user, file name, hash or any text: which hosts light up, when, and which rules detected it' },
  { id: 'anomaly', label: 'Anomaly dashboard', key: 'y', help: 'Built-in baseline rules: connection spikes, first-time contacts, unusual logons and processes' },
  { id: 'intel', label: 'Threat intel', key: 'v', help: 'Public IP addresses of the case checked against VirusTotal and/or AbuseIPDB (optional, your API key, user-triggered)' },
  { id: 'annotations', label: 'Annotations', key: 'n', help: 'Everything you marked: phases, verdicts and notes on detections, tags on other items' },
  { id: 'export', label: 'Export', key: 'e', help: 'HTML, PDF, DOCX, CSV/JSON timelines, IOC lists and Sigma rules' },
];
export const viewLabel = (v: View) => VIEWS.find((x) => x.id === v)?.label ?? v;

// ======================================================================= the store

/** Settings of the whole application (all cases), kept by the server: survive restarts, shared by windows. */
export const prefs = $state({
  /** the base of the chosen theme: which severity, phase and protocol colours apply (set by applyTheme) */
  theme: 'dark' as 'dark' | 'light',
  /** the chosen theme (lib/themes.ts), or "auto": Windows 11 light / dark as Windows is set */
  themeId: DEFAULT_THEME,
  tz: 'utc' as Tz,
  phases: DEFAULT_PHASES.map((p) => ({ ...p })) as Phase[],
  /** query history of the Search page, newest first */
  history: [] as { q: string; lang: string; at: string }[],
  savedSearches: [] as { name: string; query: string; lang: string; filters: Pill[]; columns?: string[]; range?: { from: number | null; to: number | null } | null }[],
  /** how often each field was used (popular fields) */
  popular: {} as Record<string, number>,
  /** default columns of the Search results */
  columns: ['Level', 'Computer', 'RuleTitle', 'EventID', 'MitreTactics', 'Details'] as string[],
  exportOpts: { theme: 'light' as 'light' | 'dark', width: 880, hosts: true, tz: 'utc' as Tz, redact: false, title: 'Attack timeline', notes: true, custom: true },
  /** the timeline graphic on screen uses the width of its panel (images keep the width set for them) */
  fitTimeline: true,
  /** the "How to" button in the corner of every page */
  guideButton: true,
  /** the hint with a moving picture on top of every page: the pages on which it was closed, or none at all */
  hints: { off: false, closed: [] as string[] },
  /** show the malware name of antivirus detections next to the rule title (every list, the timeline graphic) */
  threats: true,
  windows: {} as Record<string, { x: number; y: number; w: number; h: number }>,
  lastCase: '',
  onboarded: false,
});

// The selection and the marks are plain values that are always replaced, never changed in place. "Select all" can mean hundreds of
// thousands of detections: with a reactive wrapper around every one of 200,000, each click stopped the page for a third of a second
// and each movement of the mouse over the chart for 0.15 s.
let selection = $state.raw<number[]>([]);
/** the page on which it was made */
let selectedOn = '';
let marks = $state.raw<Record<number, MarkRow>>({});
const _selected = $derived(new Set(selection));
/** The selected detections as a set: the same one for every list and chart that shows them. */
export const selected = () => _selected;

/** State of the open case, kept by the server in the case: time range, search, selection, page settings. */
export const shared = $state({
  range: { from: null as number | null, to: null as number | null, preset: '' },
  search: {
    query: '',
    lang: 'kql' as 'kql' | 'lucene',
    filters: [] as Pill[],
    sortField: 'Timestamp',
    sortDir: 'desc' as 'asc' | 'desc',
    columns: null as string[] | null,
    widths: {} as Record<string, number>,
    /** a drill-down: only these detections */
    ids: null as number[] | null,
    idsLabel: '',
    dataView: 'alerts' as 'alerts' | 'events',
  },
  /** selected detections (any page) */
  get selection(): number[] { return selection; },
  set selection(ids: number[]) { selection = ids; selectedOn = app.view; },
  inv: {
    layout: 'vertical' as TemplateId,
    scale: 'ordinal' as 'ordinal' | 'time',
    split: 0.42,
    list: { levels: [] as number[], computer: '', tactic: '', rule: '', q: '', onlyMarked: false },
    group: false,
  },
  /** small per-page settings (min severity of the detection timeline, ...) */
  pages: {} as Record<string, any>,
  lastView: 'search' as View,
});

/** The investigation of the open case (marks and free-text timeline entries), from the server. */
export interface MarkRow { alert_id: number; phase: string | null; verdict: string | null; note: string | null; on_timeline: number; label: string | null; pin: number | null; tie: number | null; grp: string | null }
export const inv = $state({
  rev: 0,
  get marks(): Record<number, MarkRow> { return marks; },
  set marks(m: Record<number, MarkRow>) { marks = m; },
  manual: [] as any[],
  /** notes of the phase boxes on the timeline */
  boxes: {} as Record<string, string>,
  loaded: false,
});

export const app = $state({
  view: 'case' as View,
  status: null as any,
  toast: null as { kind: 'info' | 'error' | 'ok'; text: string; action?: { label: string; run: () => void } } | null,
  /** the very small message at the bottom centre: "Added to the timeline" */
  note: null as null | { text: string; undo?: () => void; n: number },
  /** goes up when the colours changed (canvases and graphs read them from the page when they draw) */
  themeRev: 0,
  /** the themes gallery is open */
  themes: false,
  /** the help panel: the guide it shows ("" = the list), null = closed */
  guide: null as string | null,
  /** ... opened in its larger form, from the start page (its list is a gallery then); smaller again when it is closed */
  guideBig: false,
  /** detections being pulled over the timeline (they are added where the mouse is let go) */
  carry: null as null | { n: number; x: number; y: number; over: boolean },
  /** the detection under the mouse, on any page (for the A key) */
  hover: null as null | { id: number; row: any },
  onboarding: false,
  /** this tab's sign-in is no longer valid (Hayabusa GUI was restarted) */
  sessionEnded: false,
  /** when the connection to the server was lost (ms), 0 while connected */
  offlineSince: 0,
  shortcuts: false,
  settings: false,
  dataVersion: 0,
  online: true,
  /** this window shows one detached page / panel (Open in new window) */
  detached: null as null | { view: View; panel: string },
  /** Indicator search: recent values */
  pivot: { q: '', kind: 'auto', history: [] as string[] },
  menu: null as { x: number; y: number; title?: string; items: MenuItem[] } | null,
  dialog: null as null | { title: string; text?: string; value?: string; placeholder?: string; multiline?: boolean; ok: string; color?: boolean; resolve: (v: string | null) => void },
  /** the detections index of the case is being built */
  indexing: null as null | { done: number; total: number; phase: string },
  /** evidence chosen in the New case form: the page of the case that was just created goes on with it */
  startWith: null as null | string[],
  /** answers an antivirus blocked (Kaspersky web protection scans 127.0.0.1 traffic) */
  avBlocked: 0,
  undo: [] as { label: string; undo: () => Promise<void>; redo: () => Promise<void> }[],
  redo: [] as { label: string; undo: () => Promise<void>; redo: () => Promise<void> }[],
  uiLoaded: false,
});

// compatibility for pages written before the global store
export const tzNow = () => prefs.tz;

// ======================================================================= theme, time zone, toasts

const windowsDark = typeof matchMedia === 'function' ? matchMedia('(prefers-color-scheme: dark)') : null;
/** The theme on screen now ("auto" resolved). */
export const currentTheme = () => resolveTheme(prefs.themeId, windowsDark?.matches ?? true);
let applied = '';
export function applyTheme() {
  const t = currentTheme();
  if (prefs.theme !== t.base) prefs.theme = t.base;
  if (applied === t.id) return;
  applied = t.id;
  const el = document.documentElement;
  el.dataset.theme = t.base;
  el.dataset.skin = t.id;
  for (const [k, v] of Object.entries(t.vars)) el.style.setProperty(k, v);
  setSevTheme(t.base);
  untrack(() => app.themeRev++);
}
windowsDark?.addEventListener('change', () => prefs.themeId === 'auto' && applyTheme());
export function setTheme(id: string) {
  if (id !== 'auto' && !themeById(id)) return;
  prefs.themeId = id;
  applyTheme();
}
/** T: the light or dark partner of the theme on screen. */
export function flipTheme() {
  setTheme(currentTheme().pair);
}
export function setTz(t: Tz) {
  prefs.tz = t;
}
let toastTimer: ReturnType<typeof setTimeout> | undefined;
export function toast(text: string, kind: 'info' | 'error' | 'ok' = 'info', action?: { label: string; run: () => void }) {
  // a page still mounted after "Close case" may ask for data once more: "no case open" is not an error to show
  if (kind === 'error' && /^(Error: )?no_case\b/.test(text)) return;
  app.toast = { text: text.replace(/^Error: /, ''), kind, action };
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (app.toast = null), kind === 'error' ? 9000 : action ? 7000 : 4000);
}

let noteN = 0;
let noteTimer: ReturnType<typeof setTimeout> | undefined;
/** The very small message at the bottom centre (something went on or off the timeline). Gone after two seconds. */
export function tinyNote(text: string, undo?: () => void) {
  app.note = { text, undo, n: ++noteN };
  clearTimeout(noteTimer);
  noteTimer = setTimeout(() => (app.note = null), 2200);
}

const _caseDir = $derived(app.status?.case?.dir ?? '');
/** The folder of the open case. Effects that depend on it run when another case opens, not at every status poll. */
export const caseDir = () => _caseDir;
const _health = $derived(app.status?.case?.health ?? null);
/** Whether the raw events of the case were read (see the notice on the pages that need them). */
export const caseHealth = () => _health;
/** What to press for them, in the notice above the page. */
export const readHint = () => (_health?.no_detections ? 'Press "Analyse again…" above.' : 'Press "Read the events now" above.');

let lastStatus = '';
export async function refreshStatus() {
  try {
    const wasRunning = !!app.status?.progress?.running;
    const wasIntel = !!app.status?.intel?.running;
    const prevCase = app.status?.case?.dir ?? '';
    const next = await call('status');
    // the same answer as last time is not a change: a new object here made every page that looks at the status run its
    // effects again, and the timeline reloaded and redrew itself every 3 seconds
    const s = JSON.stringify(next);
    if (s !== lastStatus || !app.status) {
      lastStatus = s;
      app.status = next;
      shownCase.dir = next.case?.dir ?? '';
    }
    app.online = true;
    // an analysis (or a threat-intel lookup, which writes alerts) just finished: every page reloads its data
    if ((wasRunning && !app.status?.progress?.running) || (wasIntel && !app.status?.intel?.running)) app.dataVersion++;
    const d = app.status?.discover;
    app.indexing = d && !d.ready && d.state?.running ? { done: d.state.done, total: d.state.total, phase: d.state.phase } : null;
    const dir = app.status?.case?.dir ?? '';
    if (dir !== prevCase) await onCaseChanged(dir, prevCase);
  } catch (e) {
    app.online = false;
  }
}

// ======================================================================= page data

// Page data through the cache in api.ts. The key holds the open case and the data version; while an
// analysis runs the data changes underneath, so answers are then always fetched (and not kept).
function cacheKey(method: string, params: unknown): { key: string; live: boolean } {
  return untrack(() => ({
    key: `${app.status?.case?.dir ?? ''}|${app.dataVersion}|${method}|${JSON.stringify(params ?? null)}`,
    live: !!app.status?.progress?.running,
  }));
}
/** Page data: from the cache when this exact request was answered before, else from the backend. */
export function load<T = any>(method: string, params: unknown = null): Promise<T> {
  const { key, live } = cacheKey(method, params);
  return cachedCall<T>(key, method, params, !live);
}
/** The cached answer, synchronously, so a page can show it without a loading state. Read-only. */
export function peek<T = any>(method: string, params: unknown = null): T | undefined {
  const { key, live } = cacheKey(method, params);
  return live ? undefined : cachePeek<T>(key);
}

/**
 * The status (acknowledged, escalated, false positive) that was given to alert groups in this window since the data was loaded. The Alerts
 * page and the alerts of a device show the same groups, and each has its own copy of them; when the data is read again it is in there.
 */
let triages = $state.raw<{ of: number; by: Record<string, string | null> }>({ of: -1, by: {} });
export const triaged = {
  get: (key: string, loaded: string | null | undefined): string | null => (triages.of === app.dataVersion && key in triages.by ? triages.by[key] : loaded ?? null),
  set: (key: string, status: string | null) => (triages = { of: app.dataVersion, by: { ...(triages.of === app.dataVersion ? triages.by : {}), [key]: status } }),
};

/** Wait for the detections index (built in the background after an analysis or when an old case opens). */
export async function discover<T = any>(method: string, params: unknown = null): Promise<T> {
  for (;;) {
    try {
      const r = await call<T>(method, params);
      app.indexing = null;
      return r;
    } catch (e: any) {
      if (e?.code !== 'indexing') throw e;
      const m = /\((\d+)% of (\d+)/.exec(String(e.message));
      // the message says how many percent of how many: taken for a number of detections, the header jumped between 0 % and the real value
      app.indexing = { done: m ? Math.round((Number(m[1]) / 100) * Number(m[2])) : 0, total: m ? Number(m[2]) : 0, phase: 'building' };
      await new Promise((r) => setTimeout(r, 700));
    }
  }
}

// ======================================================================= pages (slots instead of tabs)

let nextTabId = 1;
function mkSlot(v: View): Tab {
  return { id: nextTabId++, view: v, title: viewLabel(v), params: {}, detail: null, inbox: [], mounted: false, version: 0, used: 0 };
}
export const slots: Record<string, Tab> = $state(Object.fromEntries(VIEWS.map((v) => [v.id, mkSlot(v.id)])));

/** The page being rendered (set by the page's container). */
export function useTab(): Tab | undefined {
  return getContext<Tab | undefined>('soc-tab');
}
export function activeTab(): Tab | undefined {
  return slots[app.view];
}

/**
 * Show a page. With parameters (a link from another page) the page starts afresh with them. `newTab` (Ctrl+click,
 * middle click, "Open in new window") opens the page in a separate browser window.
 */
export function go(view: View, params?: Record<string, any>, opts: { newTab?: boolean; title?: string; background?: boolean } = {}): Tab | undefined {
  if (view !== 'case' && !app.status?.case) {
    toast('Open or create a case first');
    return;
  }
  if (opts.newTab) {
    if (params && Object.keys(params).length) {
      // the new window reads the parameters from the shared store when it starts
      pendingParams[view] = params;
      call('ui.set', { scope: 'global', patch: { pendingParams: { view, params } } }).catch(() => {});
    }
    openWindow(view);
    return;
  }
  const s = slots[view];
  if (params && Object.keys(params).length) {
    s.params = params;
    s.version++;
    s.detail = null;
  }
  // An event that was only clicked on another page is no selection here: Search said "1 selected", and nobody had selected anything on it
  if (view === 'search' && app.view !== 'search' && selectedOn !== 'search' && selection.length === 1) shared.selection = [];
  s.mounted = true;
  s.used = Date.now();
  app.view = view;
  // back on a timeline where the details of an event are open: it is the selected one again
  if ((view === 'timeline' || view === 'custom') && !selection.length && s.detail?.type === 'alert') shared.selection = [s.detail.id];
  if (opts.title) s.title = opts.title;
  if (!app.detached) {
    shared.lastView = view;
    if (location.hash !== `#/${view}`) history.replaceState(null, '', `#/${view}`);
  }
  return s;
}
const pendingParams: Record<string, any> = {};

/** A drill-down from any page: the detections behind it, on the Search page. */
export function drill(d: Drill, newWindow = false) {
  if (d.tab === 'events') {
    // raw events: the event search keeps its own Lucene query
    shared.search.dataView = 'events';
    go('search', { drill: d }, { newTab: newWindow });
    return;
  }
  shared.search.dataView = 'alerts';
  shared.search.ids = d.alertIds?.length ? d.alertIds : null;
  shared.search.idsLabel = d.alertIds?.length ? d.label : '';
  shared.search.query = convertOldQuery(d.query ?? '');
  shared.search.lang = 'kql';
  const pills: Pill[] = shared.search.filters.filter((p) => p.pinned);
  if (d.host) pills.push({ field: 'Host', op: 'is', value: d.host, negate: false });
  shared.search.filters = pills;
  if (d.from !== undefined || d.to !== undefined) setRange(d.from ?? null, d.to ?? null);
  go('search', undefined, { newTab: newWindow });
}

/** Queries written by older pages (host:"X" level:4 rule_id:"..." user:"..." ip:"...") in KQL of the Search page. */
export function convertOldQuery(q: string): string {
  return q
    .replace(/\bhost:/g, 'Host:')
    .replace(/\brule_id:/g, 'RuleID:')
    .replace(/\blevel:(\d)/g, 'Level:$1')
    .replace(/\brule:/g, 'RuleTitle:')
    .replace(/\b(user|ip):("[^"]*"|\S+)/g, '$2');
}

/** Include / exclude a value: a filter pill on the Search page. */
export function addFilter(f: SearchFilter, newWindow = false) {
  const op = f.op === 'one_of' ? 'is_one_of' : f.op;
  const p: Pill = { field: f.field, op, value: f.value, values: f.values, negate: f.negate };
  const t = activeTab();
  if (t && t.view === 'search' && shared.search.dataView === 'events' && !newWindow) {
    t.inbox.push({ filter: f });
    return;
  }
  shared.search.dataView = 'alerts';
  shared.search.filters = [...shared.search.filters.filter((x) => !(x.field === p.field && x.op === p.op && x.value === p.value)), p];
  bumpPopular(p.field);
  if (app.view !== 'search') go('search', undefined, { newTab: newWindow });
}

export function bumpPopular(field: string) {
  prefs.popular = { ...prefs.popular, [field]: (prefs.popular[field] ?? 0) + 1 };
}

export function openDetail(d: Detail) {
  const t = activeTab();
  if (t) t.detail = d;
}
export function showMenu(e: MouseEvent, items: MenuItem[], title?: string) {
  e.preventDefault();
  e.stopPropagation();
  app.menu = { x: e.clientX, y: e.clientY, items, title };
}

/** The global time range (µs, UTC). null = whole case. */
export function setRange(from: number | null, to: number | null, preset = '') {
  if (from !== null && to !== null && to < from) [from, to] = [to, from];
  shared.range = { from: from === null ? null : Math.floor(from), to: to === null ? null : Math.ceil(to), preset };
}

/** Whether a time range is set: it may have only a start, or only an end ("start → 2026-11-06"). */
export const hasRange = () => shared.range.from !== null || shared.range.to !== null;

/** The standard right-click menu for one field value (tables, detail panel, lists). */
export function valueMenu(e: MouseEvent, field: string, value: unknown, opts: { kind?: 'alerts' | 'events'; extra?: MenuItem[] } = {}) {
  const v = String(value ?? '');
  if (!v || !field) return;
  const short = v.length > 48 ? v.slice(0, 47) + '…' : v;
  const f = (op: string, negate: boolean): SearchFilter => ({ field, op, value: v, negate });
  const items: MenuItem[] = [
    ...(opts.extra ?? []),
    ...(opts.extra?.length ? [{ separator: true, label: '' }] : []),
    { label: `Filter for: ${field} is "${short}"`, hint: 'Search', action: () => addFilter(f('is', false)) },
    { label: `Filter out: ${field} is not "${short}"`, hint: 'Search', action: () => addFilter(f('is', true)) },
    { label: `Contains "${short}"`, action: () => addFilter(f('contains', false)) },
    { label: `Does not contain "${short}"`, action: () => addFilter(f('contains', true)) },
    { separator: true, label: '' },
    { label: `Search ${field} = "${short}" in a new window`, action: () => addFilter(f('is', false), true) },
    { label: 'Indicator search for this value', action: () => go('pivot', { q: v, kind: 'auto' }, { title: `Indicator: ${short}` }) },
    { separator: true, label: '' },
    { label: 'Copy value', action: () => copyText(v) },
    { label: `Copy ${field}:"value"`, action: () => copyText(`${field}:"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`) },
  ];
  void opts.kind;
  showMenu(e, items, `${field}`);
}
export async function copyText(s: string) {
  try {
    await navigator.clipboard.writeText(s);
    toast('Copied', 'ok');
  } catch {
    toast('Could not copy to the clipboard', 'error');
  }
}
/**
 * Copy text that still has to be fetched. The browser allows a copy only right after a click: the clipboard item is
 * made at once and its text follows. `make` returns the text and what to say afterwards; an empty text copies nothing.
 */
export async function copyLater(make: () => Promise<{ text: string; done: string }>) {
  let done = '';
  const EMPTY = 'nothing to copy';
  try {
    const blob = make().then((r) => {
      if (!r.text) throw new Error(r.done || EMPTY);
      done = r.done;
      return new Blob([r.text], { type: 'text/plain' });
    });
    blob.catch(() => {}); // reported below
    await navigator.clipboard.write([new ClipboardItem({ 'text/plain': blob })]).catch(async (e) => {
      await blob; // the reason, when fetching the text was what failed
      throw e;
    });
    toast(done, 'ok');
  } catch (e: any) {
    toast(`Not copied: ${String(e?.message ?? e)}`, 'error');
  }
}
/** Copy a whole column of a search result: every value in the order shown, or each distinct value once. */
export function copyColumn(request: any, field: string, mode: 'all' | 'unique' | 'counts') {
  return copyLater(async () => {
    const r = await discover('discover.column', { ...request, field, unique: mode !== 'all', tz: prefs.tz });
    const n = (x: number) => x.toLocaleString('en-US');
    // one value per line: a line break inside a value would make two of it
    const one = (v: string) => v.replace(/\r?\n/g, ' ');
    const lines: string[] = mode === 'all' ? r.values.map(one) : r.values.map((v: any) => (mode === 'counts' ? `${one(v.value)}\t${v.count}` : one(v.value)));
    const without = r.examined - r.with_value;
    const partial = r.examined < r.total ? ` Only the first ${n(r.examined)} of ${n(r.total)} results were read: narrow the search for the rest.` : '';
    return {
      text: lines.join('\r\n'),
      done: lines.length ? `Copied ${n(lines.length)} ${mode === 'all' ? '' : 'different '}value${lines.length === 1 ? '' : 's'} of ${field}${without ? ` (${n(without)} results have none)` : ''}.${partial}` : `no result has a value in ${field}`,
    };
  });
}
/** The menu entries that copy a column of a search result (column menu, field list). */
export function copyColumnItems(request: any, field: string, total: number | null): MenuItem[] {
  return [
    { label: `Copy all values of ${field}`, hint: total === null ? '' : `${total.toLocaleString('en-US')} results`, action: () => copyColumn(request, field, 'all') },
    { label: 'Copy unique values', hint: 'each value once', action: () => copyColumn(request, field, 'unique') },
    { label: 'Copy unique values with counts', hint: 'for Excel', action: () => copyColumn(request, field, 'counts') },
  ];
}

export const caseOpen = () => !!app.status?.case;

// ======================================================================= dialogs

/** A small text dialog (notes, custom phase names). Resolves to the text, or null when cancelled. */
export function ask(title: string, opts: { text?: string; value?: string; placeholder?: string; multiline?: boolean; ok?: string } = {}): Promise<string | null> {
  return new Promise((resolve) => {
    app.dialog = { title, text: opts.text, value: opts.value ?? '', placeholder: opts.placeholder, multiline: opts.multiline, ok: opts.ok ?? 'OK', resolve };
  });
}

// ======================================================================= undo / redo of investigation changes

// A mark can take seconds while an analysis writes. So changes reach the case in the order in which they were made, and an undo
// pressed while one is still on its way means that one (it used to take back the change before it, or to find nothing).
let line: Promise<unknown> = Promise.resolve();
function inOrder<T>(f: () => Promise<T>): Promise<T> {
  const p = line.then(f);
  line = p.catch(() => {});
  return p;
}
const onTheWay = new Set<Promise<unknown>>();
function change<T>(f: () => Promise<T>): Promise<T> {
  const p = f();
  onTheWay.add(p);
  void p.catch(() => {}).finally(() => onTheWay.delete(p));
  return p;
}
/** Run an investigation change and keep how to undo it (Ctrl+Z / Ctrl+Y). */
export const invChange = (label: string, method: string, params: any): Promise<any> => change(() => changeNow(label, method, params));
async function changeNow(label: string, method: string, params: any): Promise<any> {
  const dir = app.status?.case?.dir;
  const r = await inOrder(() => call(method, { ...params, _case: dir }));
  await loadInv();
  if (app.status?.case?.dir !== dir) return r; // another case is open by now: its steps are its own
  const before = r.before;
  if (method === 'inv.reset' || method === 'inv.box_note') {
    pushFlip(label, r, dir);
  } else if (method === 'inv.manual_delete') {
    const state = before;
    const id = params.id;
    pushUndo(label, async () => { await call('inv.restore', { manual: [{ id, state }], _case: dir }); }, async () => { await call('inv.manual_delete', { id, _case: dir }); });
  } else if (method === 'inv.manual_set') {
    const id = r.id;
    let redoState: any = null;
    pushUndo(
      label,
      async () => {
        const u = await call('inv.restore', { manual: [{ id, state: before ?? null }], _case: dir });
        redoState = u.manual_before?.[0]?.state ?? null;
      },
      async () => { await call('inv.restore', { manual: [{ id, state: redoState }], _case: dir }); },
    );
  } else if (Array.isArray(before)) {
    let items = before;
    pushUndo(
      label,
      async () => {
        const u = await call('inv.restore', { items, _case: dir });
        items = u.before;
      },
      async () => {
        const u = await call('inv.restore', { items, _case: dir });
        items = u.before;
      },
    );
    if (r.changed > before.length) toast(`Changed ${r.changed} detections; only the first ${before.length} can be undone`, 'info');
  }
  return r;
}
/** Several investigation changes as one (all or none) and one undo step: moving or deleting many entries together. */
export async function invBatch(label: string, calls: { method: string; params: any }[]): Promise<void> {
  if (!calls.length) return;
  await change(async () => {
    const dir = app.status?.case?.dir;
    const r = await inOrder(() => call('inv.batch', { calls, _case: dir }));
    await loadInv();
    if (app.status?.case?.dir === dir) pushFlip(label, r, dir);
  });
}
/** An undo step that puts back the states an answer carries; what that replaces is the redo. */
function pushFlip(label: string, r: any, dir: string | undefined) {
  let back = { items: r.before ?? [], manual: r.manual_before ?? [], boxes: r.boxes_before ?? [] };
  const flip = async () => {
    const u = await call('inv.restore', { ...back, _case: dir });
    back = { items: u.before, manual: u.manual_before, boxes: u.boxes_before };
  };
  pushUndo(label, flip, flip);
}
/** "Undo" in a message means the change that the message is about: it goes when that is no longer the last one. */
function withdrawUndo() {
  if (app.toast?.action?.label === 'Undo') app.toast = null;
  if (app.note?.undo) app.note = null;
}
function pushUndo(label: string, undo: () => Promise<void>, redo: () => Promise<void>) {
  withdrawUndo();
  app.undo = [...app.undo.slice(-49), { label, undo, redo }];
  app.redo = [];
}
let steps: Promise<unknown> = Promise.resolve();
/** One step back or forward. Pressed quickly, the steps follow one another; one that was refused stays, to be tried again. */
function step(from: 'undo' | 'redo'): Promise<void> {
  const made = [...onTheWay];
  const p = steps.then(async () => {
    await Promise.allSettled(made);
    const u = app[from][app[from].length - 1];
    if (!u) return toast(`Nothing to ${from}`);
    const dir = app.status?.case?.dir;
    app[from] = app[from].slice(0, -1);
    withdrawUndo();
    try {
      await inOrder(u[from]);
    } catch (e) {
      if (app.status?.case?.dir === dir) app[from] = [...app[from], u];
      return toast(String(e), 'error');
    }
    await loadInv();
    if (app.status?.case?.dir !== dir) return;
    const to = from === 'undo' ? 'redo' : 'undo';
    app[to] = [...app[to], u];
    toast(`${from === 'undo' ? 'Undone' : 'Redone'}: ${u.label}`, 'ok');
  });
  steps = p.catch(() => {});
  return p;
}
export const undo = () => step('undo');
export const redo = () => step('redo');

// ======================================================================= investigation data

let invLoading: Promise<void> | null = null;
let invAgain = false;
export function loadInv(): Promise<void> {
  if (!app.status?.case) {
    inv.marks = {};
    inv.manual = [];
    inv.boxes = {};
    inv.loaded = false;
    return Promise.resolve();
  }
  // One is on its way. It may have been read before the change that asks now (A pressed on two alerts quickly), so the marks are
  // read once more after it; everybody waits for that.
  invAgain = true;
  if (invLoading) return invLoading;
  invLoading = (async () => {
    try {
      while (invAgain) {
        invAgain = false;
        const r = await call('inv.list');
        const m: Record<number, MarkRow> = {};
        for (const x of r.marks) m[x.alert_id] = x;
        inv.marks = m;
        inv.manual = r.manual;
        inv.boxes = Object.fromEntries((r.boxes ?? []).map((b: any) => [b.phase, b.note]));
        inv.rev = r.rev;
        inv.loaded = true;
      }
    } catch (e) {
      toast(String(e), 'error');
    } finally {
      invLoading = null;
    }
  })();
  return invLoading;
}

// ======================================================================= sync with the server and other windows

type Scope = 'global' | 'case';
const lastSent: Record<Scope, Record<string, string>> = { global: {}, case: {} };
const timers: Record<Scope, ReturnType<typeof setTimeout> | undefined> = { global: undefined, case: undefined };
const pending: Record<Scope, Record<string, unknown>> = { global: {}, case: {} };
/** keys of `prefs` that live in this window only */
const LOCAL_ONLY = new Set<string>([]);

function flush(scope: Scope, tries = 0) {
  const patch = pending[scope];
  pending[scope] = {};
  if (!Object.keys(patch).length) return;
  if (scope === 'case' && !app.status?.case) return;
  const dir = app.status?.case?.dir;
  call('ui.set', { scope, patch }).catch((e) => {
    // Not saved: again a little later (what was changed meanwhile counts). Not when an antivirus blocked it, which would only
    // raise its alert once more, and never into another case.
    if (e?.code === 'blocked' || session.ended || tries >= 5 || (scope === 'case' && app.status?.case?.dir !== dir)) return;
    pending[scope] = { ...patch, ...pending[scope] };
    clearTimeout(timers[scope]);
    timers[scope] = setTimeout(() => flush(scope, tries + 1), 2000);
  });
}

function watch(scope: Scope, obj: Record<string, any>) {
  $effect.root(() => {
    $effect(() => {
      const snap: Record<string, string> = {};
      for (const k of Object.keys(obj)) snap[k] = JSON.stringify(obj[k]);
      untrack(() => {
        if (!app.uiLoaded) return;
        for (const [k, v] of Object.entries(snap)) {
          if (LOCAL_ONLY.has(k) || lastSent[scope][k] === v) continue;
          lastSent[scope][k] = v;
          pending[scope][k] = JSON.parse(v);
        }
        clearTimeout(timers[scope]);
        timers[scope] = setTimeout(() => flush(scope), 200);
      });
    });
  });
}

/** Stored settings over the factory ones: what an older version (or another program) left out has its default. */
function withDefaults(def: any, v: any): any {
  const plain = (x: any) => x !== null && typeof x === 'object' && !Array.isArray(x);
  if (!plain(def) || !plain(v)) return v;
  return { ...structuredClone(def), ...Object.fromEntries(Object.entries(v).map(([k, x]) => [k, x === null && def[k] !== null && k in def ? structuredClone(def[k]) : withDefaults(def[k], x)])) };
}
function applyPatch(scope: Scope, obj: Record<string, any>, patch: Record<string, any>, factory: Record<string, any>) {
  for (const [k, v] of Object.entries(patch ?? {})) {
    if (!(k in factory)) continue;
    const val = v === null || v === undefined ? structuredClone(factory[k]) : withDefaults(factory[k], v);
    lastSent[scope][k] = JSON.stringify(val);
    obj[k] = val;
  }
}

const FACTORY_PREFS = structuredClone($state.snapshot(prefs));
const FACTORY_SHARED = structuredClone($state.snapshot(shared));
/** Settings that "Default" resets (data such as history, saved searches and window positions stays). */
const DEFAULT_GLOBAL_KEYS = ['theme', 'themeId', 'tz', 'phases', 'columns', 'exportOpts', 'threats', 'fitTimeline', 'guideButton'];
const DEFAULT_CASE_KEYS = ['range', 'search', 'selection', 'inv', 'pages'];

/** Load both scopes from the server (start, case change, reconnect). The answer: the number of the last change in them. */
async function loadUi(caseOnly = false): Promise<number> {
  const r = await call('ui.get');
  const seq = Number(r.seq ?? 0);
  inUi.case = seq;
  if (!caseOnly) inUi.global = seq;
  if (!caseOnly) {
    const g: Record<string, any> = { ...structuredClone(FACTORY_PREFS), ...(r.global ?? {}) };
    // settings from before there were themes: the look that was chosen then
    if (!r.global?.themeId && r.global?.theme) g.themeId = r.global.theme === 'light' ? 'classic-light' : 'classic-dark';
    g.exportOpts = { ...structuredClone(FACTORY_PREFS.exportOpts), ...(g.exportOpts ?? {}) };
    applyPatch('global', prefs, g, FACTORY_PREFS);
    applyTheme();
  }
  const c: Record<string, any> = { ...structuredClone(FACTORY_SHARED), ...(r.case ?? {}) };
  // a search state written by an older version may lack newer keys
  c.search = { ...structuredClone(FACTORY_SHARED.search), ...(c.search ?? {}) };
  c.inv = { ...structuredClone(FACTORY_SHARED.inv), ...(c.inv ?? {}) };
  c.inv.list = { ...structuredClone(FACTORY_SHARED.inv.list), ...(c.inv.list ?? {}) };
  applyPatch('case', shared, c, FACTORY_SHARED);
  app.uiLoaded = true;
  return seq;
}

/** "Save as default": the current settings become the baseline that "Default" returns to. */
export async function saveAsDefault() {
  const snap = (keys: string[], o: any) => Object.fromEntries(keys.map((k) => [k, $state.snapshot(o[k])]));
  try {
    await call('ui.save_default', { global: snap(DEFAULT_GLOBAL_KEYS, prefs), case: snap(DEFAULT_CASE_KEYS, shared) });
  } catch (e) {
    return toast(String(e), 'error');
  }
  toast('Saved as default: "Default" returns to these settings', 'ok');
}
/** "Default": back to the last saved defaults (factory settings when none were saved). Marks are kept. */
export async function resetToDefault() {
  let r: any;
  try {
    r = await call('ui.get');
  } catch (e) {
    return toast(String(e), 'error');
  }
  const d = r.defaults;
  const g = d?.global ?? {};
  const c = d?.case ?? {};
  if (!g.themeId && g.theme) g.themeId = g.theme === 'light' ? 'classic-light' : 'classic-dark';
  for (const k of DEFAULT_GLOBAL_KEYS) (prefs as any)[k] = structuredClone(g[k] ?? (FACTORY_PREFS as any)[k]);
  for (const k of DEFAULT_CASE_KEYS) (shared as any)[k] = structuredClone(c[k] ?? (FACTORY_SHARED as any)[k]);
  applyTheme();
  toast(d ? `Back to the defaults saved ${String(d.saved ?? '').slice(0, 16).replace('T', ' ')}. Your marks and notes are kept.` : 'No saved defaults yet: back to the factory settings. Your marks and notes are kept.', 'ok');
}

async function onCaseChanged(dir: string, before: string) {
  // what was on its way belongs to the case before
  clearTimeout(timers.case);
  pending.case = {};
  invalidate();
  app.undo = [];
  app.redo = [];
  for (const s of Object.values(slots)) {
    s.detail = null;
    s.mounted = s.view === app.view;
    // The page on screen starts afresh at once, too: its rows are of the case before, and a key pressed now would count for the
    // new one. (Not the page on which cases are opened.)
    if (before && s.view !== 'case') {
      s.params = {};
      s.version++;
    }
  }
  if (dir) {
    prefs.lastCase = dir;
    // unreadable: the factory view of this case, not the filters of the one before
    await loadUi(true).catch(() => applyPatch('case', shared, structuredClone(FACTORY_SHARED), FACTORY_SHARED));
    await loadInv();
  } else {
    inv.marks = {};
    inv.manual = [];
    inv.boxes = {};
    inv.loaded = false;
  }
  app.dataVersion++;
}

// The server numbers its changes. `known`: the last one that this window has seen or loaded; `inUi`: the last one that is in
// the settings it loaded (an older one that arrives late must not bring back what was there before).
let known = 0;
const inUi: Record<Scope, number> = { global: 0, case: 0 };
async function resync() {
  invalidate();
  const n = await loadUi().catch(() => 0);
  await refreshStatus();
  await loadInv();
  known = Math.max(known, n);
  app.dataVersion++;
}
let invTimer: ReturnType<typeof setTimeout> | undefined;
function onEvent(e: ServerEvent) {
  const mine = e.origin === ORIGIN;
  if (e.type === 'hello' && Number(e.seq ?? 0) > known) resync(); // something happened while this window was not connected
  known = Math.max(known, Number(e.seq ?? 0));
  switch (e.type) {
    case 'ui':
      if (!mine && Number(e.seq ?? Infinity) > inUi[e.scope as Scope]) {
        if (e.scope === 'global') {
          applyPatch('global', prefs, e.patch, FACTORY_PREFS);
          applyTheme();
          const pp = e.patch?.pendingParams;
          if (pp && app.detached && pp.view === app.view) go(pp.view, pp.params);
        } else applyPatch('case', shared, e.patch, FACTORY_SHARED);
      }
      break;
    case 'ui.defaults':
      break;
    case 'inv':
      if (!mine || e.method === 'inv.mark_query') {
        clearTimeout(invTimer);
        invTimer = setTimeout(() => loadInv(), 60);
      }
      break;
    case 'changed':
      if (!mine) {
        invalidate();
        app.dataVersion++;
      }
      break;
    case 'case':
    case 'analysis':
      refreshStatus();
      break;
    case 'discover.index':
      app.indexing = null;
      invalidate();
      app.dataVersion++;
      refreshStatus();
      break;
    case 'quit':
      app.online = false;
      break;
  }
}

/** Start: load state, connect the event stream, reopen the last case. */
export async function startApp() {
  net.listeners.add((v) => {
    app.online = v;
    app.offlineSince = v ? 0 : app.offlineSince || Date.now();
  });
  session.listeners.add(() => (app.sessionEnded = true));
  avBlocks.listeners.add(() => {
    app.avBlocked = avBlocks.count;
    if (avBlocks.count === 1) toast(BLOCKED_MSG.replace(/^blocked: /, ''), 'error');
  });
  // which page / panel this window shows: #/search, #/investigation?w=builder
  const h = /^#\/(\w+)(?:\?w=([\w-]+))?/.exec(location.hash);
  if (h && VIEWS.some((v) => v.id === h[1])) {
    app.view = h[1] as View;
    if (h[2]) app.detached = { view: h[1] as View, panel: h[2] };
  }
  window.addEventListener('hashchange', () => {
    const m = /^#\/(\w+)/.exec(location.hash);
    if (m && VIEWS.some((v) => v.id === m[1]) && m[1] !== app.view && app.status?.case) go(m[1] as View);
  });
  watch('global', prefs);
  watch('case', shared);
  // the tab closes (or reloads) within the 200 ms sync delay: send what is pending, or the last change is lost
  window.addEventListener('pagehide', () => {
    for (const scope of ['global', 'case'] as Scope[]) {
      clearTimeout(timers[scope]);
      const patch = pending[scope];
      pending[scope] = {};
      if (!Object.keys(patch).length || (scope === 'case' && !app.status?.case)) continue;
      callOnUnload('ui.set', { scope, patch });
    }
  });
  // Listen first, load afterwards: a change made while this window starts would be missed otherwise. What arrives before the
  // state is there waits for it.
  let early: ServerEvent[] | null = [];
  connectEvents((e) => { if (early) early.push(e); else onEvent(e); });
  let loaded = false;
  for (let i = 0; i < 4 && !loaded; i++) {
    if (i) await new Promise((r) => setTimeout(r, 400));
    try {
      known = await loadUi();
      loaded = true;
    } catch {
      /* the server is busy, or an antivirus blocked the answer: once more */
    }
  }
  if (!loaded) {
    // go on with the factory settings, but count them as known: only what is changed from here on is saved, or the first
    // change would write them over everything that is stored
    for (const [scope, obj] of [['global', prefs], ['case', shared]] as const) for (const k of Object.keys(obj)) lastSent[scope][k] = JSON.stringify((obj as any)[k]);
    app.uiLoaded = true;
    toast('Your settings could not be read. They are kept; this window uses the factory settings for now.', 'error');
  }
  applyTheme();
  app.onboarding = loaded && !prefs.onboarded && !app.detached;
  await refreshStatus();
  // the case that was open last time, again
  if (!app.status?.case && prefs.lastCase && (app.status?.recent ?? []).some((d: string) => d.toLowerCase() === prefs.lastCase.toLowerCase())) {
    try {
      await call('case.open', { dir: prefs.lastCase });
      await refreshStatus();
      toast(`Reopened the last case: ${app.status?.case?.manifest?.name ?? prefs.lastCase}`, 'ok');
    } catch {
      /* moved or deleted: the Cases page shows the list */
    }
  }
  if (app.status?.case) {
    // the page of the address, or one that was picked while everything was loading; else the page of last time
    const now = /^#\/(\w+)/.exec(location.hash)?.[1];
    if (now && VIEWS.some((v) => v.id === now)) go(now as View);
    else go(shared.lastView && shared.lastView !== 'case' ? shared.lastView : 'search');
  } else go('case');
  const waiting = early;
  early = null;
  waiting.forEach(onEvent);
  if (app.detached) trackWindowGeometry(`${app.detached.view}-${app.detached.panel}`);
}

// ======================================================================= windows

/** Open a page (or one panel of it) in its own browser window; position and size are remembered. */
export function openWindow(view: View, panel = 'page') {
  const name = `${view}-${panel}`;
  const g = prefs.windows[name] ?? { x: window.screenX + 60, y: window.screenY + 60, w: Math.min(1400, screen.availWidth - 120), h: Math.min(900, screen.availHeight - 120) };
  const w = window.open(`/#/${view}?w=${panel}`, `hg-${name}`, `popup=yes,left=${g.x},top=${g.y},width=${g.w},height=${g.h}`);
  if (!w) toast('The browser blocked the new window: allow pop-ups for this page (address bar icon) and try again', 'error');
  else w.focus();
}

function trackWindowGeometry(name: string) {
  let last = '';
  const save = (unload = false) => {
    const g = { x: window.screenX, y: window.screenY, w: window.outerWidth, h: window.outerHeight };
    const s = JSON.stringify(g);
    if (s === last) return;
    last = s;
    const windows = { ...$state.snapshot(prefs.windows), [name]: g };
    if (unload) callOnUnload('ui.set', { scope: 'global', patch: { windows } });
    else prefs.windows = windows;
  };
  setInterval(() => save(), 2500);
  window.addEventListener('beforeunload', () => save(true));
}

/** Detached panels and pages keep the store; this marks the whole view as "shown in this window". */
export function isDetached(panel?: string) {
  return !!app.detached && (!panel || app.detached.panel === panel);
}

export function tzOffset() {
  return tzOffsetMin(prefs.tz);
}
