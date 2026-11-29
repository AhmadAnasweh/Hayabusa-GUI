import { untrack, getContext } from 'svelte';
import type { Tz } from './format';
import { call, cachedCall, cachePeek } from './api';

export type View = 'case' | 'alerts' | 'summary' | 'timeline' | 'custom' | 'devices' | 'graph' | 'pivot' | 'anomaly' | 'process' | 'search' | 'intel' | 'annotations' | 'export';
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

/** One structured search filter (filter builder, right-click include / exclude). */
export interface SearchFilter {
  field: string;
  /** is | contains | exists | one_of | between */
  op: string;
  value: string;
  values?: string[];
  negate: boolean;
  disabled?: boolean;
}

/**
 * One open page. Tabs stay mounted in the background, so a page keeps its query, scroll position and
 * results while the analyst works in another tab. `params` is what a page restores from (saved per case,
 * so the tabs come back when the case is opened again); `detail` is the tab's own detail panel.
 */
export interface Tab {
  id: number;
  view: View;
  title: string;
  params: Record<string, any>;
  detail: Detail;
  /** messages for the page in this tab (e.g. "add this filter") */
  inbox: { filter?: SearchFilter }[];
  mounted: boolean;
  used: number;
}

export interface MenuItem {
  label: string;
  hint?: string;
  action?: () => void;
  disabled?: boolean;
  separator?: boolean;
}

export const VIEWS: { id: View; label: string; key: string; help: string }[] = [
  { id: 'case', label: 'Case', key: '1', help: 'Open or create a case, add evidence and rules, see hosts, clock skew and provenance' },
  { id: 'alerts', label: 'Alerts', key: '2', help: 'SIEM-style alert channel: your Sigma rules, community packs, baseline anomalies and Hayabusa high/critical detections' },
  { id: 'summary', label: 'Attack summary', key: '3', help: 'Narrative and dashboard for the selected time range' },
  { id: 'timeline', label: 'Hayabusa timeline', key: '4', help: 'Detections of the built-in Hayabusa rules per host over time; drag with Shift to select a range' },
  { id: 'custom', label: 'Custom Sigma timeline', key: '5', help: 'Timeline of detections from your own Sigma rules, community packs and IOC lists' },
  { id: 'devices', label: 'Devices', key: '6', help: 'Every endpoint as a computer on a network map; click one for its alerts, timeline and connections' },
  { id: 'graph', label: 'Network topology', key: '7', help: 'Who connected to whom: zones, attack flow, host-centric and matrix views' },
  { id: 'pivot', label: 'Indicator search', key: 'i', help: 'Every mention of an IP, user, file name, hash or any text: which hosts light up, when, and which rules detected it' },
  { id: 'anomaly', label: 'Anomaly dashboard', key: '8', help: 'Built-in baseline rules: connection spikes, first-time contacts, unusual logons and processes' },
  { id: 'process', label: 'Process tree', key: '9', help: 'Parent/child processes with command lines, alerts and connections' },
  { id: 'search', label: 'Search', key: '0', help: 'Kibana-style search over detections and raw events' },
  { id: 'intel', label: 'Threat intel', key: 'v', help: 'Every public IP address of the case checked against VirusTotal and/or AbuseIPDB (optional, needs your API key)' },
  { id: 'annotations', label: 'Annotations', key: 'n', help: 'Everything you tagged suspicious, benign or needs review' },
  { id: 'export', label: 'Export', key: 'e', help: 'HTML, PDF, DOCX, CSV/JSON timelines, IOC lists and Sigma rules' },
];

const saved = (k: string, d: string) => (typeof localStorage !== 'undefined' ? localStorage.getItem(k) ?? d : d);

export const app = $state({
  view: 'case' as View,
  theme: saved('soc.theme', 'dark') as 'dark' | 'light',
  tz: saved('soc.tz', 'utc') as Tz,
  status: null as any,
  range: { from: null as number | null, to: null as number | null },
  toast: null as { kind: 'info' | 'error' | 'ok'; text: string } | null,
  onboarding: saved('soc.onboarded', '') !== '1',
  shortcuts: false,
  dataVersion: 0,
  /** Indicator search: the recent values (each Indicator search tab keeps its own value) */
  pivot: { q: '', kind: 'auto', history: [] as string[] },
  /** open pages (tabs) of the open case and the one in front */
  tabs: [] as Tab[],
  active: 0,
  /** right-click menu */
  menu: null as { x: number; y: number; title?: string; items: MenuItem[] } | null,
});

export function setTheme(t: 'dark' | 'light') {
  app.theme = t;
  localStorage.setItem('soc.theme', t);
  document.documentElement.dataset.theme = t;
}
export function setTz(t: Tz) {
  app.tz = t;
  localStorage.setItem('soc.tz', t);
}
let toastTimer: ReturnType<typeof setTimeout> | undefined;
export function toast(text: string, kind: 'info' | 'error' | 'ok' = 'info') {
  app.toast = { text, kind };
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (app.toast = null), kind === 'error' ? 9000 : 4000);
}
export async function refreshStatus() {
  try {
    const wasRunning = !!app.status?.progress?.running;
    const wasIntel = !!app.status?.intel?.running;
    app.status = await call('status');
    // an analysis (or a threat-intel lookup, which writes alerts) just finished: every page reloads its data
    if ((wasRunning && !app.status?.progress?.running) || (wasIntel && !app.status?.intel?.running)) app.dataVersion++;
  } catch (e) {
    toast(String(e), 'error');
  }
}

// Page data through the cache in api.ts. The key holds the open case and the data version; while an
// analysis runs the data changes underneath, so answers are then always fetched (and not kept).
function cacheKey(method: string, params: unknown): { key: string; live: boolean } {
  // read without subscribing: a page's effect must not re-run on every status poll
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
// ---------- tabs

const MAX_TABS = 16;
let nextTabId = 1;
export const viewLabel = (v: View) => VIEWS.find((x) => x.id === v)?.label ?? v;

/** The tab whose page is being rendered (set by TabPane); undefined outside a tab (Case page with no case). */
export function useTab(): Tab | undefined {
  return getContext<Tab | undefined>('soc-tab');
}
export function activeTab(): Tab | undefined {
  return app.tabs.find((t) => t.id === app.active);
}
export function activate(id: number) {
  const t = app.tabs.find((x) => x.id === id);
  if (!t) return;
  t.mounted = true;
  t.used = Date.now();
  app.active = id;
  app.view = t.view;
}
export function openTab(view: View, params: Record<string, any> = {}, title = '', background = false): Tab {
  const t: Tab = { id: nextTabId++, view, title: title || viewLabel(view), params, detail: null, inbox: [], mounted: background, used: Date.now() };
  // a new tab opens next to the one in front, like a browser
  const at = app.tabs.findIndex((x) => x.id === app.active);
  app.tabs.splice(at < 0 ? app.tabs.length : at + 1, 0, t);
  if (app.tabs.length > MAX_TABS) {
    // the tab used longest ago makes room (never the one in front)
    const old = [...app.tabs].filter((x) => x.id !== app.active && x.id !== t.id).sort((a, b) => a.used - b.used)[0];
    if (old) {
      app.tabs.splice(app.tabs.findIndex((x) => x.id === old.id), 1);
      toast(`At most ${MAX_TABS} tabs: closed "${old.title}", the one used longest ago`);
    }
  }
  if (!background) activate(t.id);
  else toast(`Opened in a new tab: ${t.title}`);
  return app.tabs.find((x) => x.id === t.id)!;
}
export function closeTab(id: number) {
  const i = app.tabs.findIndex((x) => x.id === id);
  if (i < 0) return;
  app.tabs.splice(i, 1);
  if (app.active === id) {
    const next = [...app.tabs].sort((a, b) => b.used - a.used)[0];
    if (next) activate(next.id);
    else openTab('case');
  }
}
export function closeOtherTabs(id: number) {
  app.tabs = app.tabs.filter((x) => x.id === id);
  activate(id);
}
export function duplicateTab(id: number) {
  const t = app.tabs.find((x) => x.id === id);
  if (!t) return;
  activate(t.id);
  openTab(t.view, JSON.parse(JSON.stringify(t.params ?? {})), t.title);
}
export function moveTab(id: number, to: number) {
  const i = app.tabs.findIndex((x) => x.id === id);
  if (i < 0 || to < 0 || to >= app.tabs.length || i === to) return;
  const [t] = app.tabs.splice(i, 1);
  app.tabs.splice(to, 0, t);
}

/**
 * Show a page. Plain navigation goes to the tab of that page used last (or opens one); `newTab` always
 * opens another (Ctrl+click, middle click, "Open in new tab"). A device or an indicator goes to the tab
 * already showing it, else to a new tab, so the page it was opened from stays as it was.
 */
export function go(view: View, params?: Record<string, any>, opts: { newTab?: boolean; title?: string; background?: boolean } = {}): Tab | undefined {
  if (view !== 'case' && !app.status?.case) {
    toast('Open or create a case first');
    return;
  }
  if (opts.newTab) return openTab(view, params ?? {}, opts.title, opts.background);
  if (params && view === 'devices' && params.device) {
    const t = app.tabs.find((x) => x.view === 'devices' && x.params.device === params.device);
    if (t) {
      activate(t.id);
      return t;
    }
    return openTab(view, params, opts.title);
  }
  if (params && view === 'pivot' && params.q) {
    const t = app.tabs.find((x) => x.view === 'pivot' && x.params.q === params.q);
    if (t) {
      activate(t.id);
      return t;
    }
    return openTab(view, params, opts.title);
  }
  if (params && Object.keys(params).length) return openTab(view, params, opts.title);
  const last = app.tabs.filter((x) => x.view === view).sort((a, b) => b.used - a.used)[0];
  if (last) {
    activate(last.id);
    return last;
  }
  return openTab(view, {}, opts.title);
}

/** A drill-down from any page: the detections / events behind it, in a new Search tab. */
export function drill(d: Drill, background = false) {
  go('search', { drill: d }, { newTab: true, title: `Search: ${d.label}`, background });
}
/** Include / exclude a value. In a Search tab it narrows that search; elsewhere it opens a new one. */
export function addFilter(f: SearchFilter, newTab = false) {
  const t = activeTab();
  if (t && t.view === 'search' && !newTab) {
    t.inbox.push({ filter: f });
    return;
  }
  const what = f.op === 'exists' ? 'exists' : f.op === 'contains' ? `contains ${f.value}` : f.value;
  go('search', { filters: [f] }, { newTab: true, title: `Search: ${f.negate ? 'NOT ' : ''}${f.field} ${what}` });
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

/** The standard right-click menu for one field value (results tables, detail panel, lists). */
export function valueMenu(e: MouseEvent, field: string, value: unknown, opts: { kind?: 'alerts' | 'events' } = {}) {
  const v = String(value ?? '');
  if (!v || !field) return;
  const short = v.length > 48 ? v.slice(0, 47) + '…' : v;
  const inSearch = activeTab()?.view === 'search';
  const f = (op: string, negate: boolean): SearchFilter => ({ field, op, value: v, negate });
  const items: MenuItem[] = [
    { label: `Include: ${field} is "${short}"`, hint: inSearch ? 'this search' : 'new Search tab', action: () => addFilter(f('is', false)) },
    { label: `Exclude: ${field} is not "${short}"`, hint: inSearch ? 'this search' : 'new Search tab', action: () => addFilter(f('is', true)) },
    { label: `Contains "${short}"`, action: () => addFilter(f('contains', false)) },
    { label: `Does not contain "${short}"`, action: () => addFilter(f('contains', true)) },
    { separator: true, label: '' },
    { label: `Search ${field} = "${short}" in a new tab`, action: () => addFilter(f('is', false), true) },
    { label: 'Indicator search for this value', hint: 'new tab', action: () => go('pivot', { q: v, kind: 'auto' }, { title: `Indicator: ${short}` }) },
    { separator: true, label: '' },
    { label: 'Copy value', action: () => copyText(v) },
    { label: `Copy ${field}:"value"`, action: () => copyText(`${field}:"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`) },
  ];
  void opts;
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

// tabs are saved per case (what each tab shows, not its data)
const tabsKey = (dir: string) => `soc.tabs:${dir.toLowerCase()}`;
export function saveTabs(dir: string) {
  if (!dir) return;
  try {
    const v = { active: app.tabs.findIndex((x) => x.id === app.active), tabs: app.tabs.map((t) => ({ view: t.view, title: t.title, params: t.params })) };
    localStorage.setItem(tabsKey(dir), JSON.stringify(v));
  } catch {
    /* storage full or unavailable: the tabs are just not remembered */
  }
}
export function restoreTabs(dir: string) {
  app.tabs = [];
  let saved: any = null;
  try {
    saved = JSON.parse(localStorage.getItem(tabsKey(dir)) ?? 'null');
  } catch {
    saved = null;
  }
  const ok = (v: string) => VIEWS.some((x) => x.id === v);
  const list = (saved?.tabs ?? []).filter((t: any) => t && ok(t.view));
  if (!list.length) {
    openTab('case');
    return;
  }
  for (const t of list) app.tabs.push({ id: nextTabId++, view: t.view, title: t.title || viewLabel(t.view), params: t.params ?? {}, detail: null, inbox: [], mounted: false, used: 0 });
  const a = app.tabs[Math.min(Math.max(0, saved.active ?? 0), app.tabs.length - 1)];
  activate(a.id);
}

export const caseOpen = () => !!app.status?.case;
