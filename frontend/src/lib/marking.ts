// Marking detections, the same way on every page: the right-click menu of an alert (Search, Alerts, Attack
// summary, Detection timeline, Hayabusa Timeline, Indicator search, ...). Marks are stored in the case and
// shown everywhere at once; every change can be undone.
import { app, prefs, shared, inv, invChange, toast, ask, showMenu, go, openDetail, setRange, copyText, undo, discover } from './state.svelte';
import type { MenuItem, Pill } from './state.svelte';
import { suggestPhases, phaseColor, VERDICTS, parseJsonArr, DEFAULT_PHASES } from './format';
import type { Phase } from './format';

/** What the menu needs to know about a detection, from any page's row shape. */
export interface AlertRef {
  id: number;
  ts?: number;
  title?: string;
  host?: string;
  tactics?: unknown;
  user?: string;
  ruleTitle?: string;
}

const NOT_USER = /^(-|n\/a|system|local service|network service|anonymous logon|)$/i;
function userOf(row: any): string | undefined {
  const af = row?.AllFieldInfo ?? row?.Details ?? {};
  for (const k of ['TargetUserName', 'SubjectUserName', 'User', 'AccountName', 'TgtUser', 'SrcUser']) {
    const v = af?.[k];
    if (typeof v === 'string' && !NOT_USER.test(v.trim()) && !v.endsWith('$')) return v.includes('\\') ? v.split('\\').pop() : v;
  }
  for (const u of parseJsonArr(row?.users)) {
    if (u && !NOT_USER.test(u) && !u.endsWith('$')) return u.includes('\\') ? u.split('\\').pop() : u;
  }
  return undefined;
}

export function alertRef(row: any): AlertRef {
  return {
    id: Number(row.id ?? row.alert_id ?? row.sample_id),
    ts: row.ts ?? row.first_ts,
    title: row.RuleTitle ?? row.rule_title ?? row.label ?? row.title,
    ruleTitle: row.RuleTitle ?? row.rule_title,
    host: row.Host ?? row.host,
    tactics: row.MitreTactics ?? row.mitre_tactics,
    user: userOf(row),
  };
}

/** The detections a menu acts on: the selection when the clicked one is part of it, else just that one. */
export function targetIds(id: number): number[] {
  const sel = shared.selection;
  return sel.length > 1 && sel.includes(id) ? [...sel] : [id];
}

export async function mark(ids: number[], change: { phase?: string | null; verdict?: string | null; note?: string | null; timeline?: 'add' | 'remove' }, label: string) {
  if (!ids.length) return;
  try {
    await invChange(label, 'inv.mark', { ids, ...change });
    toast(label, 'ok', { label: 'Undo', run: () => undo() });
  } catch (e) {
    toast(String(e), 'error');
  }
}

/** Mark every detection a search finds (an Alerts page group, "all results"). */
export async function markQuery(request: any, change: Record<string, any>, label: string) {
  try {
    const r = await invChange(label, 'inv.mark_query', { request, ...change });
    toast(`${label} (${r.changed} detections)`, 'ok', { label: 'Undo', run: () => undo() });
  } catch (e) {
    toast(String(e), 'error');
  }
}

const EXTRA_COLORS = ['#e8590c', '#1098ad', '#9c36b5', '#2b8a3e', '#c2255c', '#5f3dc4', '#e67700', '#0b7285'];
export async function addCustomPhase(): Promise<string | null> {
  const name = (await ask('New phase', { text: 'Name of the phase (it is added to the phase list; colours can be changed in Settings).', placeholder: 'e.g. Ransomware staging' }))?.trim();
  if (!name) return null;
  if (!prefs.phases.some((p) => p.name.toLowerCase() === name.toLowerCase())) {
    const used = new Set(prefs.phases.map((p) => p.color));
    const color = EXTRA_COLORS.find((c) => !used.has(c)) ?? '#7d8899';
    prefs.phases = [...prefs.phases, { name, color, dark: color, custom: true }];
  }
  return prefs.phases.find((p) => p.name.toLowerCase() === name.toLowerCase())!.name;
}

function phaseItems(ids: number[], current: string | null | undefined, phases: Phase[], what: string): MenuItem[] {
  const items: MenuItem[] = phases.map((p) => ({
    label: p.name,
    swatch: phaseColor(p.name, phases, prefs.theme),
    checked: current === p.name,
    action: () => mark(ids, { phase: p.name }, `${what} marked as ${p.name}`),
  }));
  items.push({ separator: true, label: '' });
  items.push({ label: 'Custom phase…', action: async () => { const n = await addCustomPhase(); if (n) await mark(ids, { phase: n }, `${what} marked as ${n}`); } });
  items.push({ label: 'Clear phase', disabled: !current && ids.length === 1, action: () => mark(ids, { phase: null }, `Phase cleared on ${what}`) });
  return items;
}

/** Pivots from one detection: same computer, same user, ±5 minutes, same rule (on the Search page). */
function pivotItems(a: AlertRef): MenuItem[] {
  const keepPinned = () => shared.search.filters.filter((p) => p.pinned);
  const goSearch = (filters: Pill[], query = '') => {
    shared.search.dataView = 'alerts';
    shared.search.ids = null;
    shared.search.idsLabel = '';
    shared.search.filters = [...keepPinned(), ...filters];
    shared.search.query = query;
    shared.search.lang = 'kql';
    go('search');
  };
  return [
    { label: `Same computer${a.host ? `: ${a.host}` : ''}`, disabled: !a.host, action: () => goSearch([{ field: 'Host', op: 'is', value: a.host!, negate: false }]) },
    { label: `Same user${a.user ? `: ${a.user}` : ''}`, disabled: !a.user, action: () => goSearch([{ field: 'user', op: 'query', value: `"${a.user!.replace(/"/g, '\\"')}"`, negate: false, label: `user ${a.user}` }]) },
    {
      label: '±5 minutes around it (all hosts)',
      disabled: !a.ts,
      action: () => {
        setRange(a.ts! - 300_000_000, a.ts! + 300_000_000, '');
        goSearch([]);
      },
    },
    {
      label: '±5 minutes on the same computer',
      disabled: !a.ts || !a.host,
      action: () => {
        setRange(a.ts! - 300_000_000, a.ts! + 300_000_000, '');
        goSearch([{ field: 'Host', op: 'is', value: a.host!, negate: false }]);
      },
    },
    { label: `Same rule${a.ruleTitle ? `: ${a.ruleTitle.slice(0, 40)}` : ''}`, disabled: !a.ruleTitle, action: () => goSearch([{ field: 'RuleTitle', op: 'is', value: a.ruleTitle!, negate: false }]) },
  ];
}

/**
 * The right-click menu of a detection. `extra` items go first (e.g. "Filter for this value" from a cell).
 */
export function alertMenu(e: MouseEvent, row: any, opts: { extra?: MenuItem[]; onOpen?: () => void } = {}) {
  const a = alertRef(row);
  if (!Number.isFinite(a.id)) return;
  const ids = targetIds(a.id);
  const many = ids.length > 1;
  const what = many ? `${ids.length} detections` : 'Detection';
  const m = inv.marks[a.id];
  const phases = prefs.phases.length ? prefs.phases : DEFAULT_PHASES;
  const sugg = suggestPhases(a.tactics, phases);
  const items: MenuItem[] = [...(opts.extra ?? [])];
  if (opts.extra?.length) items.push({ separator: true, label: '' });
  if (sugg.length) {
    items.push({ header: true, label: `Suggested from MitreTactics (${parseJsonArr(a.tactics).join(', ')})` });
    for (const s of sugg.slice(0, 3)) items.push({ label: `Mark as ${s}`, swatch: phaseColor(s, phases, prefs.theme), checked: m?.phase === s, action: () => mark(ids, { phase: s }, `${what} marked as ${s}`) });
    items.push({ separator: true, label: '' });
  }
  items.push({ label: 'Mark as phase', children: phaseItems(ids, m?.phase, phases, what) });
  items.push({
    label: 'Verdict',
    children: [
      ...VERDICTS.map((v) => ({ label: `${v.icon}  ${v.label}`, checked: m?.verdict === v.id, action: () => mark(ids, { verdict: v.id }, `${what}: ${v.label}`) })),
      { separator: true, label: '' },
      { label: 'Clear verdict', action: () => mark(ids, { verdict: null }, `Verdict cleared on ${what}`) },
    ],
  });
  const onTl = !!m && m.on_timeline > 0;
  if (onTl && !many) items.push({ label: 'Remove from timeline', action: () => mark(ids, { timeline: 'remove' }, `${what} removed from the timeline`) });
  else items.push({ label: many ? 'Add to timeline' : 'Add to timeline', hint: 'Hayabusa Timeline', action: () => mark(ids, { timeline: 'add' }, `${what} added to the timeline`) });
  if (many) items.push({ label: 'Remove from timeline', action: () => mark(ids, { timeline: 'remove' }, `${what} removed from the timeline`) });
  items.push({
    label: m?.note ? 'Edit note…' : 'Add note…',
    action: async () => {
      const n = await ask(many ? `Note on ${ids.length} detections` : 'Note', { value: m?.note ?? '', multiline: true, placeholder: 'What this detection means for the investigation' });
      if (n !== null) await mark(ids, { note: n }, n.trim() ? `Note saved on ${what}` : `Note removed from ${what}`);
    },
  });
  items.push({ separator: true, label: '' });
  items.push({ label: 'Pivot', children: pivotItems(a) });
  items.push({ label: 'Surrounding events', hint: 'Search', action: () => { shared.search.dataView = 'alerts'; go('search', { surrounding: a.id }); } });
  items.push({ label: 'Open details', action: () => (opts.onOpen ? opts.onOpen() : openDetail({ type: 'alert', id: a.id })) });
  items.push({
    label: 'Copy',
    children: [
      { label: 'Rule title', disabled: !a.title, action: () => copyText(a.title ?? '') },
      { label: 'Computer', disabled: !a.host, action: () => copyText(a.host ?? '') },
      {
        label: 'Detection as JSON',
        action: async () => {
          try {
            const d = await discover('discover.get', { id: a.id });
            copyText(JSON.stringify(d, null, 2));
          } catch (err) {
            toast(String(err), 'error');
          }
        },
      },
    ],
  });
  if (shared.selection.length > 0) {
    items.push({ separator: true, label: '' });
    items.push({ label: `Clear selection (${shared.selection.length})`, action: () => (shared.selection = []) });
  }
  showMenu(e, items, many ? `${ids.length} selected detections` : a.title);
}

/** Right-click menu of a group of detections (one rule on one host, Alerts page): marks apply to all of them. */
export function groupMenu(e: MouseEvent, g: { rule_id: string; host?: string | null; source: string; rule_title: string; n: number; mitre_tags?: unknown; sample_id?: number; tactics?: unknown }, extra: MenuItem[] = []) {
  const request = {
    query: '',
    lang: 'kql',
    filters: [
      { field: 'RuleID', op: 'is', value: g.rule_id, negate: false },
      ...(g.host ? [{ field: 'Host', op: 'is', value: g.host, negate: false }] : []),
      ...(g.source ? [{ field: 'Source', op: 'is', value: g.source, negate: false }] : []),
    ],
  };
  const what = `${g.n} detection${g.n === 1 ? '' : 's'} of "${g.rule_title.slice(0, 50)}"`;
  const phases = prefs.phases;
  const sugg = suggestPhases(g.tactics, phases);
  const items: MenuItem[] = [...extra];
  if (extra.length) items.push({ separator: true, label: '' });
  if (sugg.length) {
    items.push({ header: true, label: 'Suggested from MitreTactics' });
    for (const s of sugg.slice(0, 3)) items.push({ label: `Mark all as ${s}`, swatch: phaseColor(s, phases, prefs.theme), action: () => markQuery(request, { phase: s }, `${what} marked as ${s}`) });
    items.push({ separator: true, label: '' });
  }
  items.push({
    label: 'Mark all as phase',
    children: [
      ...phases.map((p) => ({ label: p.name, swatch: phaseColor(p.name, phases, prefs.theme), action: () => markQuery(request, { phase: p.name }, `${what} marked as ${p.name}`) })),
      { separator: true, label: '' },
      { label: 'Custom phase…', action: async () => { const n = await addCustomPhase(); if (n) await markQuery(request, { phase: n }, `${what} marked as ${n}`); } },
      { label: 'Clear phase', action: () => markQuery(request, { phase: null }, `Phase cleared on ${what}`) },
    ],
  });
  items.push({
    label: 'Verdict for all',
    children: [...VERDICTS.map((v) => ({ label: `${v.icon}  ${v.label}`, action: () => markQuery(request, { verdict: v.id }, `${what}: ${v.label}`) })), { separator: true, label: '' }, { label: 'Clear verdict', action: () => markQuery(request, { verdict: null }, `Verdict cleared on ${what}`) }],
  });
  items.push({ label: 'Add all to timeline', action: () => markQuery(request, { timeline: 'add' }, `${what} added to the timeline`) });
  items.push({ label: 'Remove all from timeline', action: () => markQuery(request, { timeline: 'remove' }, `${what} removed from the timeline`) });
  items.push({ separator: true, label: '' });
  items.push({
    label: 'Show them on the Search page',
    action: () => {
      shared.search.dataView = 'alerts';
      shared.search.ids = null;
      shared.search.query = '';
      shared.search.filters = [...shared.search.filters.filter((p) => p.pinned), ...(request.filters as Pill[])];
      go('search');
    },
  });
  if (g.sample_id) items.push({ label: 'Open one of them', action: () => openDetail({ type: 'alert', id: g.sample_id! }) });
  showMenu(e, items, what);
}

/** Small marks shown next to a detection on every page: the phase colour and the verdict. */
export function markOf(id: number) {
  return inv.marks[id];
}
void app;
