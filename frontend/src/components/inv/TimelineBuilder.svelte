<script lang="ts">
  // Right half of the Hayabusa Timeline page: the timeline graphic, built live from what is marked or added. It
  // re-orders itself: an earlier event marked later moves to its place, the axis extends, phase boxes re-order by
  // their earliest event, and every change animates.
  //  * Mouse: a drag from an empty place (or Shift + drag, or the Select tool) draws a box and selects every entry it
  //    touches; a drag on an entry moves it, with everything selected when it is part of the selection. Dropped at
  //    another time the entries are pinned there; dropped on another phase box they change phase.
  //  * Keyboard: Delete, Ctrl+A, Alt+Up / Down, Escape; Ctrl+Z / Ctrl+Y undo and redo each of these as one step.
  import { untrack } from 'svelte';
  import { fade } from 'svelte/transition';
  import { app, prefs, shared, inv, toast, ask, showMenu, openDetail, go, invChange, invBatch, openWindow, undo } from '../../lib/state.svelte';
  import type { MenuItem } from '../../lib/state.svelte';
  import { call } from '../../lib/api';
  import { keyOf, isTyping } from '../../lib/keys';
  import { fmtTs, parseTs, phaseColor, VERDICTS, verdictOf } from '../../lib/format';
  import { entriesFrom, sortEntries, groupEntries, layout, toSvg, svgToPng, shapeSvg, placeEntries, entriesIn, dropTarget, FONT, TEMPLATES, NO_PHASE } from '../../lib/timeline';
  import type { Entry, Opts, Item, Rect } from '../../lib/timeline';
  import { mark, addCustomPhase } from '../../lib/marking';
  import ExportDialog from './ExportDialog.svelte';

  let raw: { alerts: any[]; manual: any[]; boxes?: { phase: string; note: string }[] } = $state({ alerts: [], manual: [] });
  let loading = $state(false);
  let loaded = $state(false);
  let root: HTMLDivElement | undefined = $state();
  let box: HTMLDivElement | undefined = $state();
  let svgEl: SVGSVGElement | undefined = $state();
  let panelW = $state(800);
  /** selected entries (keys) and, instead of entries, a selected phase box */
  let sel = $state<string[]>([]);
  let selBox = $state<string | null>(null);
  /** the Select tool: every drag selects, also one that starts on an entry */
  let selectTool = $state(false);
  let exporting = $state(false);
  let resetting = $state(false);
  let resetMarks = $state(false);
  let dropOver = $state(false);
  let tip = $state<{ x: number; y: number; e: Entry } | null>(null);
  let adding = $state<null | { id?: number; ts: string; title: string; host: string; phase: string; note: string }>(null);

  async function loadTimeline() {
    if (!app.status?.case) return;
    loading = true;
    try {
      raw = await call('inv.timeline');
      loaded = true;
    } catch (e) {
      toast(String(e), 'error');
    }
    loading = false;
  }
  $effect(() => {
    void inv.rev; void app.dataVersion; void app.status?.case?.dir; void Object.keys(inv.marks).length;
    untrack(loadTimeline);
  });
  $effect(() => {
    const el = box;
    if (!el) return;
    const ro = new ResizeObserver(() => (panelW = el.clientWidth));
    ro.observe(el);
    panelW = el.clientWidth;
    return () => ro.disconnect();
  });

  const opts = $derived<Opts>({
    layout: shared.inv.layout,
    scale: shared.inv.scale,
    theme: prefs.exportOpts.theme,
    width: prefs.exportOpts.width,
    hosts: prefs.exportOpts.hosts,
    tz: prefs.exportOpts.tz,
    redact: prefs.exportOpts.redact,
    title: prefs.exportOpts.title,
    notes: prefs.exportOpts.notes,
    threats: prefs.threats,
    boxNotes: Object.fromEntries((raw.boxes ?? []).map((b) => [b.phase, b.note])),
    subtitle: app.status?.case?.manifest?.name ? (prefs.exportOpts.redact ? 'Case (redacted)' : `Case: ${app.status.case.manifest.name}`) : '',
  });
  const entries = $derived.by(() => {
    const es = sortEntries(entriesFrom(raw));
    return shared.inv.group ? groupEntries(es) : es;
  });
  const lay = $derived(layout(entries, opts, prefs.phases));
  const scale = $derived(Math.max(0.85, Math.min(1, (panelW - 2) / lay.width)));

  const template = $derived(TEMPLATES.find((t) => t.id === shared.inv.layout) ?? TEMPLATES[0]);
  const byKey = $derived(new Map(entries.map((e) => [e.key, e])));
  const selSet = $derived(new Set(sel));
  const selected = $derived(entries.filter((e) => selSet.has(e.key)));
  const phaseColumns = $derived(shared.inv.layout === 'boxes' || shared.inv.layout === 'killchain');

  // ---------- changes of one or many entries, always one undo step
  const plural = (n: number) => `${n} ${n === 1 ? 'entry' : 'entries'}`;
  const change = (e: Entry, p: Record<string, any>) => (e.kind === 'alert' ? { method: 'inv.mark', params: { ids: e.ids ?? [e.id], ...p } } : { method: 'inv.manual_set', params: { id: e.id, ...p } });
  async function apply(label: string, calls: { method: string; params: any }[], say = label) {
    if (!calls.length) return;
    try {
      await invBatch(label, calls);
      toast(say, 'ok', { label: 'Undo', run: () => undo() });
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  function removeEntries(es: Entry[]) {
    if (!es.length) return;
    const n = es.reduce((a, e) => a + (e.ids?.length ?? 1), 0);
    const ids = es.filter((e) => e.kind === 'alert').flatMap((e) => e.ids ?? [e.id]);
    const calls = [...(ids.length ? [{ method: 'inv.mark', params: { ids, timeline: 'remove' } }] : []), ...es.filter((e) => e.kind === 'manual').map((e) => ({ method: 'inv.manual_delete', params: { id: e.id } }))];
    sel = [];
    return apply(n === 1 ? 'Removed from the timeline' : `Removed ${plural(n)} from the timeline`, calls);
  }
  /** Clearing the phase takes a detection off the timeline when only the phase had put it there; `keep`: it stays. */
  function setPhase(es: Entry[], phase: string | null, keep = false) {
    const calls = es.map((e) => (e.kind === 'alert' ? change(e, { phase, ...(phase === null && keep ? { timeline: 'add' } : {}) }) : change(e, { phase: phase ?? '' })));
    return apply(phase ? `${es.length === 1 ? 'Entry' : plural(es.length)} moved to ${phase}` : 'Phase cleared', calls);
  }
  async function editNote(es: Entry[]) {
    if (!es.length) return;
    const same = es.every((e) => (e.note ?? '') === (es[0].note ?? ''));
    const v = await ask(es.length === 1 ? 'Note' : `Note on ${plural(es.length)}`, { value: same ? es[0].note ?? '' : '', multiline: true, placeholder: 'What this means for the investigation', text: same ? undefined : 'These entries have different notes: this one replaces them all.' });
    if (v === null) return;
    if (v.trim()) prefs.exportOpts.notes = true; // a note just written is meant to be seen
    await apply(v.trim() ? 'Note saved' : 'Note removed', es.map((e) => change(e, { note: v })));
  }
  async function editBoxNote(phase: string) {
    const v = await ask(`Note on the box "${phase}"`, { value: opts.boxNotes?.[phase] ?? '', multiline: true, placeholder: 'What happened in this phase' });
    if (v === null) return;
    if (v.trim()) prefs.exportOpts.notes = true;
    try {
      await invChange(v.trim() ? 'Box note saved' : 'Box note removed', 'inv.box_note', { phase, note: v });
      toast(v.trim() ? 'Note saved on the box' : 'Note removed from the box', 'ok', { label: 'Undo', run: () => undo() });
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  /** Put entries before `before` (null = last): pinned there, or back at their own time when that is where it is. */
  async function place(keys: Set<string>, before: string | null) {
    const es = entries.filter((e) => keys.has(e.key));
    if (es.some((e) => (e.count ?? 1) > 1)) return toast('Grouped entries cannot be moved: turn off "group repeats" first');
    const plan = placeEntries(entries, keys, before);
    const order = (list: Entry[]) => list.map((e) => e.key).join();
    const after = sortEntries(entries.map((e) => { const c = plan.find((x) => x.entry.key === e.key); return c ? { ...e, pin: c.pin, tie: c.tie } : e; }));
    if (!plan.length || (order(after) === order(entries) && plan.every((x) => x.pin === x.entry.pin))) return;
    const pinned = plan.filter((x) => keys.has(x.entry.key) && x.pin !== null).length;
    const what = es.length === 1 ? `"${es[0].title.slice(0, 40)}"` : plural(es.length);
    await apply(`${what} moved`, plan.map((x) => change(x.entry, { pin: x.pin, tie: x.tie })),
      pinned ? (es.length === 1 ? 'Pinned: this entry keeps its place instead of its time (right-click it to unpin)' : `Pinned: ${plural(es.length)} keep their new place instead of their time`) : `${what} moved`);
  }
  /** The first entry after `key` in the timeline that is not being moved (null: none). */
  const following = (key: string, moving: Set<string>) => entries.slice(entries.findIndex((e) => e.key === key) + 1).find((e) => !moving.has(e.key))?.key ?? null;
  /** One place earlier (-1) or later (+1), the selected entries together. */
  function nudge(dir: -1 | 1) {
    if (!selected.length) return;
    const phases = new Set(selected.map((e) => e.phase));
    const scope = phaseColumns && phases.size === 1 ? entries.filter((e) => e.phase === selected[0].phase) : entries;
    if (dir < 0) {
      const at = scope.indexOf(selected[0]);
      const prev = scope.slice(0, at).reverse().find((e) => !selSet.has(e.key));
      if (prev) return place(selSet, prev.key);
    } else {
      const at = scope.indexOf(selected[selected.length - 1]);
      const next = scope.slice(at + 1).find((e) => !selSet.has(e.key));
      if (next) return place(selSet, following(next.key, selSet));
    }
  }
  const unpin = (es: Entry[]) => apply(es.length === 1 ? 'Unpinned' : `Unpinned ${plural(es.length)}`, es.filter((e) => e.pin !== null).map((e) => change(e, { pin: null, tie: null })));
  async function doReset() {
    resetting = false;
    sel = [];
    selBox = null;
    try {
      await invChange('Timeline reset', 'inv.reset', { clear_marks: resetMarks });
      toast(resetMarks ? 'Timeline reset. Phases, verdicts and notes of its detections are cleared too.' : 'Timeline reset. The detections keep their phases, verdicts and notes.', 'ok', { label: 'Undo', run: () => undo() });
    } catch (e) {
      toast(String(e), 'error');
    }
    resetMarks = false;
  }

  // ---------- mouse: select with a box, move
  type Drag = { mode: 'press' | 'move' | 'select'; key: string | null; x0: number; y0: number; x: number; y: number; base: string[]; add: boolean; keys: Set<string>; cx: number; cy: number };
  let drag = $state.raw<Drag | null>(null);
  const at = (e: { clientX: number; clientY: number }) => {
    const r = svgEl!.getBoundingClientRect();
    return { x: (e.clientX - r.left) / scale, y: (e.clientY - r.top) / scale };
  };
  /** the entry or phase box under the mouse */
  const itemAt = (e: Event): Item | null => {
    const k = (e.target as Element | null)?.closest?.('g.it')?.getAttribute('data-key');
    return k ? lay.items.find((it) => it.key === k) ?? null : null;
  };
  const marquee = $derived<Rect | null>(drag?.mode === 'select' ? { x: Math.min(drag.x0, drag.x), y: Math.min(drag.y0, drag.y), w: Math.abs(drag.x - drag.x0), h: Math.abs(drag.y - drag.y0) } : null);
  const target = $derived(drag?.mode === 'move' ? dropTarget(lay, shared.inv.layout, drag.keys, drag.x, drag.y) : null);
  const shift = $derived.by(() => {
    if (drag?.mode !== 'move') return { x: 0, y: 0 };
    const l = shared.inv.layout;
    return { x: l === 'vertical' || l === 'table' ? 0 : drag.x - drag.x0, y: l === 'horizontal' ? 0 : drag.y - drag.y0 };
  });

  function down(e: PointerEvent) {
    if (e.button !== 0 || !box || !svgEl) return;
    const r = box.getBoundingClientRect();
    if (e.clientX - r.left > box.clientWidth + box.clientLeft || e.clientY - r.top > box.clientHeight + box.clientTop) return; // the scroll bars
    if ((e.target as Element).closest('.selbar')) return;
    e.preventDefault(); // no text selection
    box.focus({ preventScroll: true }); // leaves the text field that had the keyboard: Delete and Ctrl+Z are for the timeline now
    box.setPointerCapture(e.pointerId);
    tip = null;
    const p = at(e);
    const it = itemAt(e);
    const add = e.ctrlKey || e.metaKey;
    const key = it?.entry && !selectTool && !e.shiftKey ? it.key : null;
    drag = { mode: 'press', key, x0: p.x, y0: p.y, x: p.x, y: p.y, base: add || e.shiftKey ? [...sel] : [], add, keys: new Set(), cx: e.clientX, cy: e.clientY };
  }
  function track(clientX: number, clientY: number) {
    if (!drag) return;
    const p = at({ clientX, clientY });
    let { mode, keys } = drag;
    if (mode === 'press' && Math.hypot(clientX - drag.cx, clientY - drag.cy) > 5) {
      if (drag.key && !drag.add) {
        mode = 'move';
        // an entry of the selection takes the others with it; another one moves alone
        if (!selSet.has(drag.key)) sel = [drag.key];
        keys = new Set(selSet.has(drag.key) ? sel : [drag.key]);
      } else mode = 'select';
      selBox = null;
      scrollLoop();
    }
    drag = { ...drag, mode, keys, x: p.x, y: p.y };
    if (mode === 'select') {
      const hit = entriesIn(lay, marquee!);
      sel = [...new Set([...drag.base, ...hit])];
    }
  }
  let mouse = { x: 0, y: 0 };
  function move(e: PointerEvent) {
    mouse = { x: e.clientX, y: e.clientY };
    if (drag) return track(e.clientX, e.clientY);
    const it = itemAt(e);
    tip = it?.entry ? { x: e.clientX, y: e.clientY, e: it.entry } : null;
  }
  /** While dragging near an edge the timeline scrolls on, also with the mouse held still. */
  function scrollLoop() {
    const step = () => {
      if (!drag || drag.mode === 'press' || !box) return;
      const r = box.getBoundingClientRect();
      const pull = (a: number, lo: number, hi: number) => (a < lo + 28 ? -Math.min(18, (lo + 28 - a) / 2) : a > hi - 28 ? Math.min(18, (a - hi + 28) / 2) : 0);
      const dx = pull(mouse.x, r.left, r.right), dy = pull(mouse.y, r.top, r.bottom);
      if (dx || dy) {
        const { scrollLeft, scrollTop } = box;
        box.scrollBy(dx, dy);
        if (box.scrollLeft !== scrollLeft || box.scrollTop !== scrollTop) track(mouse.x, mouse.y);
      }
      requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }
  async function up(e: PointerEvent) {
    const d = drag;
    if (!d) return;
    const t = target;
    drag = null;
    if (d.mode === 'select') return;
    if (d.mode === 'move') {
      if (!t) return;
      const es = entries.filter((x) => d.keys.has(x.key));
      const elsewhere = t.phase === undefined ? [] : es.filter((x) => (x.phase ?? NO_PHASE) !== t.phase);
      // another phase box: the phase changes, the time does not
      if (elsewhere.length) return setPhase(elsewhere, t.phase === NO_PHASE ? null : t.phase!, true);
      // below the last entry of a phase box: right after that entry, not at the end of the whole timeline
      if (t.phase !== undefined && t.before === null) return t.after ? place(d.keys, following(t.after, d.keys)) : undefined;
      return place(d.keys, t.before);
    }
    // a click
    const it = document.elementFromPoint(e.clientX, e.clientY)?.closest('g.it')?.getAttribute('data-key') ?? null;
    const en = it ? byKey.get(it) : undefined;
    selBox = null;
    if (!en) {
      if (!d.add && !e.shiftKey) sel = [];
      if (it?.startsWith('box:') && !e.shiftKey && !d.add) selBox = it.slice(4);
    } else if (e.shiftKey && sel.length) {
      const order = entries.map((x) => x.key);
      const [a, b] = [order.indexOf(sel[sel.length - 1]), order.indexOf(en.key)].sort((x, y) => x - y);
      sel = [...new Set([...sel, ...order.slice(Math.max(0, a), b + 1)])];
    } else if (d.add || selectTool) sel = selSet.has(en.key) ? sel.filter((k) => k !== en.key) : [...sel, en.key];
    else sel = [en.key];
  }

  // ---------- keyboard
  // the keys belong to the half of the page that was used last (Delete must not act on what is selected over there)
  let active = $state(!!app.detached);
  $effect(() => {
    const press = (e: PointerEvent) => {
      const t = e.target as Element | null;
      if (root?.contains(t)) active = true;
      else if (t?.closest?.('.pane')) active = false;
    };
    window.addEventListener('pointerdown', press, true);
    // before the app's own shortcuts, which leave a key alone once it is used here
    window.addEventListener('keydown', keys, true);
    return () => {
      window.removeEventListener('pointerdown', press, true);
      window.removeEventListener('keydown', keys, true);
    };
  });
  function keys(e: KeyboardEvent) {
    if (app.view !== 'investigation' || app.menu || app.dialog || adding || exporting || document.querySelector('.modal')) return;
    const k = keyOf(e);
    const used = () => { e.preventDefault(); e.stopPropagation(); };
    if (k === 'Escape') {
      if (drag) { if (drag.mode === 'select') sel = drag.base; drag = null; used(); }
      else if (resetting) { resetting = false; used(); }
      else if (active && (sel.length || selBox)) { sel = []; selBox = null; used(); }
      return;
    }
    if (isTyping(e) || (e.target as HTMLElement)?.tagName === 'SELECT') return;
    // an entry reached with Tab counts as selected
    const focus = (document.activeElement as Element | null)?.closest?.('g.it')?.getAttribute('data-key');
    if (!active && !(focus && root?.contains(document.activeElement))) return;
    const es = selected.length ? selected : focus && byKey.has(focus) ? [byKey.get(focus)!] : [];
    if ((k === 'Delete' || k === 'Backspace') && es.length && !e.ctrlKey && !e.altKey) { used(); removeEntries(es); }
    else if (k.toLowerCase() === 'a' && (e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey) { used(); selBox = null; sel = entries.map((x) => x.key); }
    else if (e.altKey && (k === 'ArrowUp' || k === 'ArrowDown') && selected.length) { used(); nudge(k === 'ArrowUp' ? -1 : 1); }
    else if (k === 'F2' && es.length === 1) { used(); rename(es[0]); }
  }

  // ---------- menus
  async function rename(en: Entry) {
    const v = await ask(en.kind === 'alert' ? 'Label on the timeline' : 'Entry title', { value: en.kind === 'alert' ? en.label ?? en.title : en.title, text: en.kind === 'alert' ? `Rule: ${en.ruleTitle}. Leave empty to show the rule title.` : undefined });
    if (v === null) return;
    if (en.kind === 'alert') await invChange('Label changed', 'inv.mark', { ids: en.ids ?? [en.id], label: v.trim() || null });
    else if (v.trim()) await invChange('Title changed', 'inv.manual_set', { id: en.id, title: v.trim() });
  }
  const phaseItems = (es: Entry[]): MenuItem[] => [
    ...prefs.phases.map((p) => ({ label: p.name, swatch: phaseColor(p.name, prefs.phases, prefs.theme), checked: es.every((e) => e.phase === p.name), action: () => void setPhase(es, p.name) })),
    { separator: true, label: '' },
    { label: 'Custom phase…', action: async () => { const n = await addCustomPhase(); if (n) await setPhase(es, n); } },
    { label: 'No phase', action: () => void setPhase(es, null) },
  ];
  const verdictItems = (es: Entry[]): MenuItem[] => {
    const ids = es.filter((e) => e.kind === 'alert').flatMap((e) => e.ids ?? [e.id]);
    return [...VERDICTS.map((v) => ({ label: `${v.icon}  ${v.label}`, checked: es.every((e) => e.verdict === v.id), action: () => void mark(ids, { verdict: v.id }, v.label) })), { separator: true, label: '' }, { label: 'Clear verdict', action: () => void mark(ids, { verdict: null }, 'Verdict cleared') }];
  };
  function menuAt(e: MouseEvent) {
    const it = itemAt(e);
    if (it?.phase) return boxMenu(e, it.phase);
    if (it?.entry) return entryMenu(e, it.entry);
    if (!entries.length) return;
    showMenu(e, [
      { label: 'Select all entries', hint: 'Ctrl+A', action: () => (sel = entries.map((x) => x.key)) },
      { label: 'Add an entry…', action: newManual },
      { separator: true, label: '' },
      { label: 'Reset the timeline…', danger: true, action: () => (resetting = true) },
    ], 'Timeline');
  }
  function entryMenu(e: MouseEvent, en: Entry) {
    if (selected.length > 1 && selSet.has(en.key)) return manyMenu(e, selected);
    sel = [en.key];
    selBox = null;
    const items: MenuItem[] = [
      { label: en.kind === 'alert' ? 'Edit label…' : 'Edit title…', hint: 'F2', action: () => rename(en) },
      { label: en.note ? 'Edit note…' : 'Add note…', action: () => editNote([en]) },
      { label: 'Phase', children: phaseItems([en]) },
    ];
    if (en.kind === 'alert') items.push({ label: 'Verdict', children: verdictItems([en]) });
    if (en.kind === 'manual') items.push({ label: 'Edit time, host…', action: () => editManual(en) });
    items.push({ label: 'Move one place earlier', hint: 'Alt+↑', action: () => nudge(-1) }, { label: 'Move one place later', hint: 'Alt+↓', action: () => nudge(1) });
    if (en.pin !== null) items.push({ label: 'Unpin (back to its time)', action: () => void unpin([en]) });
    items.push({ separator: true, label: '' });
    if (en.kind === 'alert') {
      items.push({ label: 'Evidence: rule, raw event, Hayabusa line', hint: en.evtx ? `${en.evtx.split(/[\\/]/).pop()} #${en.recordId ?? '—'}` : '', action: () => openDetail({ type: 'alert', id: en.id }) });
      items.push({ label: 'Surrounding events on the Search page', action: () => { shared.search.dataView = 'alerts'; go('search', { surrounding: en.id }); } });
      items.push({ separator: true, label: '' });
      items.push({ label: 'Remove from timeline', danger: true, hint: en.phase ? 'Delete · keeps the phase mark' : 'Delete', action: () => void removeEntries([en]) });
    } else items.push({ label: 'Delete entry', danger: true, hint: 'Delete', action: () => void removeEntries([en]) });
    showMenu(e, items, en.title);
  }
  function manyMenu(e: MouseEvent, es: Entry[]) {
    const items: MenuItem[] = [
      { label: `Remove ${plural(es.length)} from the timeline`, danger: true, hint: 'Delete', action: () => void removeEntries(es) },
      { separator: true, label: '' },
      { label: 'Move all to phase', children: phaseItems(es) },
      { label: 'Note on all of them…', action: () => editNote(es) },
    ];
    if (es.some((x) => x.kind === 'alert')) items.push({ label: 'Verdict for all', children: verdictItems(es) });
    items.push({ label: 'Move one place earlier', hint: 'Alt+↑', action: () => nudge(-1) }, { label: 'Move one place later', hint: 'Alt+↓', action: () => nudge(1) });
    if (es.some((x) => x.pin !== null)) items.push({ label: 'Unpin all (back to their time)', action: () => void unpin(es) });
    items.push({ separator: true, label: '' }, { label: 'Clear the selection', hint: 'Esc', action: () => (sel = []) });
    showMenu(e, items, `${plural(es.length)} selected`);
  }
  const inBox = (phase: string) => entries.filter((x) => (x.phase ?? NO_PHASE) === phase);
  function boxMenu(e: MouseEvent, phase: string) {
    const list = inBox(phase);
    selBox = phase;
    sel = [];
    showMenu(e, [
      { label: opts.boxNotes?.[phase] ? 'Edit the note on this box…' : 'Add a note on this box…', action: () => editBoxNote(phase) },
      { label: `Select its ${plural(list.length)}`, action: () => { sel = list.map((x) => x.key); selBox = null; } },
      { label: 'Move all of them to phase', children: phaseItems(list) },
      { separator: true, label: '' },
      { label: 'Entries', children: list.slice(0, 30).map((x) => ({ label: `${x.ts !== null ? fmtTs(x.ts, prefs.exportOpts.tz, false).slice(5, 16) : '—'}  ${x.title}`, action: () => (x.kind === 'alert' ? openDetail({ type: 'alert', id: x.id }) : editManual(x)) })) },
      { separator: true, label: '' },
      { label: `Remove its ${plural(list.length)} from the timeline`, danger: true, action: () => void removeEntries(list) },
    ], phase);
  }

  // ---------- manual entries
  function newManual() {
    const last = entries.filter((e) => e.ts !== null).pop();
    adding = { ts: last ? fmtTs(last.ts!, prefs.tz, false).slice(0, 19) : '', title: '', host: '', phase: '', note: '' };
  }
  function editManual(en: Entry) {
    adding = { id: en.id, ts: en.ts !== null ? fmtTs(en.ts, prefs.tz, false).slice(0, 19) : '', title: en.title, host: en.host, phase: en.phase ?? '', note: en.note ?? '' };
  }
  async function saveManual() {
    if (!adding) return;
    if (!adding.title.trim()) return toast('A timeline entry needs a title', 'error');
    const ts = adding.ts.trim() ? parseTs(adding.ts, prefs.tz) : null;
    if (adding.ts.trim() && ts === null) return toast('Write the time as YYYY-MM-DD HH:MM[:SS]', 'error');
    const p: any = { ts, title: adding.title.trim(), host: adding.host.trim() || null, phase: adding.phase || '', note: adding.note };
    if (adding.id !== undefined) p.id = adding.id;
    try {
      await invChange(adding.id !== undefined ? 'Entry changed' : 'Entry added', 'inv.manual_set', p);
      adding = null;
    } catch (e) {
      toast(String(e), 'error');
    }
  }

  // ---------- drop from the alert list
  async function drop(e: DragEvent) {
    e.preventDefault();
    dropOver = false;
    const d = e.dataTransfer?.getData('application/x-hg-alerts');
    if (!d) return;
    const ids: number[] = JSON.parse(d);
    await mark(ids, { timeline: 'add' }, `${ids.length} detection(s) added to the timeline`);
  }

  // ---------- export
  async function copyImage() {
    try {
      const png = svgToPng(toSvg(lay), lay.width, lay.height, 2);
      await navigator.clipboard.write([new ClipboardItem({ 'image/png': png })]);
      const b = await png;
      toast(`Timeline image copied (${lay.width * 2}×${Math.ceil(lay.height) * 2} px, ${Math.round(b.size / 1024)} KB): paste it into Word with Ctrl+V`, 'ok');
    } catch (e) {
      toast(`Could not copy the image: ${e}. Use Export, "PNG" instead.`, 'error');
    }
  }

  const tipPos = $derived(tip ? { left: Math.min(tip.x + 14, window.innerWidth - 380), top: Math.min(tip.y + 14, window.innerHeight - 190) } : null);
  const counts = $derived({ alerts: raw.alerts.length, manual: raw.manual.length });
</script>

<div class="tb" bind:this={root}>
  <div class="hd">
    <h3>Timeline</h3>
    <span class="mut small" data-testid="tl-count">{counts.alerts} detection{counts.alerts === 1 ? '' : 's'}{counts.manual ? ` + ${counts.manual} note${counts.manual === 1 ? '' : 's'}` : ''}{loading ? ' · updating' : ''}</span>
    <div class="spacer"></div>
    <button class="btn small" onclick={newManual} title="Add a free-text entry (phishing mail received, user interview, ...)">+ Entry</button>
    <button class="btn small primary" onclick={copyImage} title="Copy the timeline as an image (PNG): paste it into Word with Ctrl+V" data-testid="copy-image">Copy image</button>
    <button class="btn small" onclick={() => (exporting = true)} title="Two versions: your timeline with your notes, or the full details of every alert" data-testid="tl-export">Export…</button>
    <div class="anchor">
      <button class="btn small" onclick={() => (resetting = !resetting)} disabled={!entries.length && !(raw.boxes ?? []).length} title="Empty the timeline and start again (can be undone)" aria-expanded={resetting} data-testid="tl-reset">Reset</button>
      {#if resetting}
        <div class="rbox small" role="dialog" aria-label="Reset the timeline" data-testid="tl-reset-box">
          <b>Reset the whole timeline?</b>
          <span class="mut">{counts.alerts} detection{counts.alerts === 1 ? '' : 's'} and {counts.manual} free-text entr{counts.manual === 1 ? 'y' : 'ies'} come off it. Ctrl+Z brings them back.</span>
          <label class="inline"><input type="checkbox" bind:checked={resetMarks} /> also clear their phases, verdicts and notes</label>
          <div class="row"><div class="spacer"></div><button class="btn small" onclick={() => (resetting = false)}>Cancel</button><button class="btn small danger" onclick={doReset} data-testid="tl-reset-ok">Reset</button></div>
        </div>
      {/if}
    </div>
    {#if !app.detached}<button class="btn small ghost" onclick={() => openWindow('investigation', 'builder')} title="Open the timeline in a separate window" aria-label="Open the timeline in a new window">⧉</button>{/if}
    <button class="thm" onclick={() => (prefs.exportOpts.theme = prefs.exportOpts.theme === 'light' ? 'dark' : 'light')} title="Timeline colours: {prefs.exportOpts.theme} (click for {prefs.exportOpts.theme === 'light' ? 'dark' : 'light'})" aria-label="Timeline colours: {prefs.exportOpts.theme}. Switch to {prefs.exportOpts.theme === 'light' ? 'dark' : 'light'}" data-testid="tl-theme" data-theme-now={prefs.exportOpts.theme}>{prefs.exportOpts.theme === 'light' ? '☀' : '☾'}</button>
  </div>
  <div class="tpl" role="group" aria-label="Template">
    {#each TEMPLATES as t (t.id)}
      <button class:on={shared.inv.layout === t.id} onclick={() => (shared.inv.layout = t.id)} title={t.help} aria-pressed={shared.inv.layout === t.id} data-testid="layout-{t.id}">
        <svg width="34" height="22" viewBox="0 0 34 22" aria-hidden="true"><path d={t.icon} fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round" stroke-linecap="round" /></svg>
        <span>{t.label}</span>
      </button>
    {/each}
  </div>
  <div class="opts small" role="toolbar" aria-label="Timeline options">
    <button class="btn small" class:primary={selectTool} aria-pressed={selectTool} onclick={() => (selectTool = !selectTool)} title="Select tool: hold the mouse and pull a box over entries, wherever you start. Without it, start from an empty place or hold Shift." data-testid="tl-select-tool">⬚ Select</button>
    {#if template.time}
      <div class="seg" role="group" aria-label="Spacing">
        <button class:on={shared.inv.scale === 'ordinal'} onclick={() => (shared.inv.scale = 'ordinal')} title="One after the other, with gap markers">Even</button>
        <button class:on={shared.inv.scale === 'time'} onclick={() => (shared.inv.scale = 'time')} title="Spaced in proportion to time">By time</button>
      </div>
    {/if}
    <div class="seg" role="group" aria-label="Time zone of the timeline">
      <button class:on={prefs.exportOpts.tz === 'utc'} onclick={() => (prefs.exportOpts.tz = 'utc')}>UTC</button>
      <button class:on={prefs.exportOpts.tz === 'local'} onclick={() => (prefs.exportOpts.tz = 'local')}>Local</button>
    </div>
    <label class="inline" title="Width of the image in pixels (exported at 2× for sharpness)">Width <input type="number" min="520" max="4000" step="20" bind:value={prefs.exportOpts.width} class="w" /></label>
    <label class="inline"><input type="checkbox" bind:checked={prefs.exportOpts.hosts} /> hostnames</label>
    <label class="inline"><input type="checkbox" bind:checked={prefs.exportOpts.notes} /> notes</label>
    <label class="inline" title="Antivirus detections: show the exact threat name (e.g. Exploit:Script/IISNemes.A!gen) under the rule title, here and in the lists"><input type="checkbox" bind:checked={prefs.threats} data-testid="tl-threats" /> threat names</label>
    <label class="inline" title="Mask hostnames, IP addresses and user names (stable pseudonyms) in the graphic and every export"><input type="checkbox" bind:checked={prefs.exportOpts.redact} data-testid="redact" /> redact</label>
    <label class="inline" title="Collapse repeated detections (same rule, host and phase in a row) into one entry"><input type="checkbox" bind:checked={shared.inv.group} /> group repeats</label>
    <label class="inline">Title <input type="text" bind:value={prefs.exportOpts.title} class="ttl" /></label>
  </div>
  <div class="cwrap">
    <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
    <div class="canvas" class:over={dropOver} class:tool={selectTool} class:busy={!!drag && drag.mode !== 'press'} bind:this={box} role="region" tabindex="-1" aria-label="Timeline graphic. Drop detections here to add them."
      ondragover={(e) => { if (e.dataTransfer?.types.includes('application/x-hg-alerts')) { e.preventDefault(); dropOver = true; } }}
      ondragleave={() => (dropOver = false)} ondrop={drop}
      onpointerdown={down} onpointermove={move} onpointerup={up} onpointercancel={() => (drag = null)} onpointerleave={() => (tip = null)}
      ondblclick={(e) => { const it = itemAt({ target: document.elementFromPoint(e.clientX, e.clientY) } as unknown as Event); if (it?.phase) editBoxNote(it.phase); else if (it?.entry) rename(it.entry); }}
      oncontextmenu={(e) => { e.preventDefault(); drag = null; menuAt(e); }}>
      <svg class="g" bind:this={svgEl} width={lay.width * scale} height={lay.height * scale} viewBox="0 0 {lay.width} {Math.ceil(lay.height)}" font-family={FONT} role="img" aria-label="Attack timeline with {entries.length} entries" data-testid="timeline-svg" style="background:{lay.bg}">
        {#each lay.items as it (it.key)}
          {@const dragging = drag?.mode === 'move' && drag.keys.has(it.key)}
          <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_static_element_interactions -->
          <g class="it" class:entry={!!it.entry} class:sel={!!it.entry && selSet.has(it.key)} class:selbox={!!it.phase && (selBox === it.phase || (!!target?.phase && target.phase === it.phase))} class:dragging
            style="transform: translate({it.x}px, {it.y}px)"
            data-key={it.key}
            in:fade={{ duration: 260 }}
            role={it.entry ? 'button' : undefined} tabindex={it.entry ? 0 : undefined} aria-pressed={it.entry ? selSet.has(it.key) : undefined}
            aria-label={it.entry ? `${it.entry.ts !== null ? fmtTs(it.entry.ts, prefs.exportOpts.tz, false) : ''} ${it.entry.phase ?? ''} ${it.entry.title}${it.entry.threat ? ` ${it.entry.threat}` : ''}` : undefined}
            onkeydown={(e) => {
              if (!it.entry) return;
              if (e.key === ' ') { sel = selSet.has(it.key) ? sel.filter((k) => k !== it.key) : [...sel, it.key]; e.preventDefault(); }
              else if (e.key === 'Enter' || e.key === 'ContextMenu') { const r = (e.currentTarget as Element).getBoundingClientRect(); entryMenu(new MouseEvent('contextmenu', { clientX: r.left + 40, clientY: r.top + 10 }), byKey.get(it.key) ?? it.entry); e.preventDefault(); }
            }}>
            {#if it.phase}<rect class="boxhit" width={it.w} height={it.h} rx="8" fill="transparent" />{/if}
            {@html it.shapes.map(shapeSvg).join('')}
            {#if it.hit}<rect class="hit" x={it.hit.x} y={it.hit.y} width={it.hit.w} height={it.hit.h} rx="4" fill="transparent" />{/if}
          </g>
        {/each}
        {#if drag?.mode === 'move'}
          <!-- what is being dragged, above everything else (the entries themselves stay behind, faded, until the drop) -->
          <g class="ghosts" transform="translate({shift.x},{shift.y})" data-testid="tl-ghosts">
            {#each lay.items.filter((it) => drag!.keys.has(it.key)) as it (it.key)}
              <g transform="translate({it.x},{it.y})">
                {#if it.hit}<rect class="card" x={it.hit.x} y={it.hit.y} width={it.hit.w} height={it.hit.h} rx="4" fill={lay.bg} />{/if}
                {@html it.shapes.map(shapeSvg).join('')}
              </g>
            {/each}
          </g>
        {/if}
        {#if target?.line}<rect class="dropline" x={target.line.x} y={target.line.y} width={target.line.w} height={target.line.h} rx="1" />{/if}
        {#if marquee}<rect class="marquee" x={marquee.x} y={marquee.y} width={marquee.w} height={marquee.h} data-testid="tl-marquee" />{/if}
      </svg>
      <div class="pad"></div>
    </div>
    {#if selected.length || selBox}
      <div class="selbar small" role="toolbar" aria-label="Selected entries" data-testid="tl-selbar" transition:fade={{ duration: 120 }}>
        {#if selected.length}
          <b>{selected.length} selected</b>
          <button class="btn small danger" onclick={() => removeEntries(selected)} title="Take them off the timeline [Delete]" data-testid="tl-delete">Delete</button>
          <button class="btn small" onclick={(e) => showMenu(e, phaseItems(selected), `Move ${plural(selected.length)} to phase`)} title="Move them to an attack phase">Phase ▾</button>
          <button class="btn small" onclick={() => editNote(selected)} title={selected.length === 1 ? 'Write a note on this entry' : 'One note on all of them'}>Note…</button>
          <button class="btn small" onclick={() => nudge(-1)} title="Move them one place earlier [Alt+↑]" aria-label="Move earlier">↑</button>
          <button class="btn small" onclick={() => nudge(1)} title="Move them one place later [Alt+↓]" aria-label="Move later">↓</button>
        {:else if selBox}
          <b>{selBox}</b>
          <button class="btn small" onclick={() => editBoxNote(selBox!)}>{opts.boxNotes?.[selBox] ? 'Edit note…' : 'Note…'}</button>
          <button class="btn small" onclick={() => { sel = inBox(selBox!).map((x) => x.key); selBox = null; }}>Select its entries</button>
        {/if}
        <button class="btn small ghost" onclick={() => { sel = []; selBox = null; }} title="Clear the selection [Esc]" aria-label="Clear the selection">✕</button>
      </div>
    {/if}
  </div>
  <div class="mut small foot">Pull a box over entries to select them, then Delete or drag them · right-click: note, phase, pin · double-click: rename · Ctrl+Z: undo</div>
</div>

{#if exporting}<ExportDialog {entries} {opts} {lay} loading={loading || !loaded} onclose={() => (exporting = false)} />{/if}

{#if tip && tipPos}
  {@const e = tip.e}
  <div class="tooltip" style="left:{tipPos.left}px;top:{tipPos.top}px;max-width:370px">
    <b>{e.title}</b>{#if e.count && e.count > 1} ×{e.count}{/if}<br />
    {#if e.threat}<span class="thr">{e.threat}</span><br />{/if}
    {e.ts !== null ? fmtTs(e.ts, prefs.tz) : 'no time'}{#if e.pin !== null} · pinned{/if}<br />
    {#if e.phase}<span style="color:{phaseColor(e.phase, prefs.phases, prefs.theme)}">●</span> {e.phase}<br />{/if}
    {#if e.host}{e.host}<br />{/if}
    {#if e.kind === 'alert'}<span class="mut">{e.ruleTitle !== e.title ? `rule: ${e.ruleTitle} · ` : ''}{e.channel ?? ''} {e.eventId ?? ''}{e.evtx ? ` · ${e.evtx.split(/[\\/]/).pop()} #${e.recordId ?? '—'}` : ''}</span><br />{/if}
    {#if e.verdict}{verdictOf(e.verdict)?.icon} {verdictOf(e.verdict)?.label}<br />{/if}
    {#if e.note}<i>{e.note}</i><br />{/if}
    <span class="mut small">right-click for options · drag to move</span>
  </div>
{/if}

{#if adding}
  <div class="modal-bg" role="presentation" onclick={() => (adding = null)}>
    <div class="modal" role="dialog" aria-modal="true" aria-label={adding.id !== undefined ? 'Edit timeline entry' : 'Add timeline entry'} tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={(e) => { if (e.key === 'Enter' && e.ctrlKey) saveManual(); }}>
      <h2>{adding.id !== undefined ? 'Edit timeline entry' : 'Add timeline entry'}</h2>
      <div class="mg">
        <label>Time ({prefs.tz === 'utc' ? 'UTC' : 'local'}, optional) <input class="mono" bind:value={adding.ts} placeholder="YYYY-MM-DD HH:MM:SS" /></label>
        <label>Phase <select bind:value={adding.phase}><option value="">(no phase)</option>{#each prefs.phases as p}<option value={p.name}>{p.name}</option>{/each}</select></label>
        <label class="wide">Title <input bind:value={adding.title} placeholder="e.g. Phishing mail with invoice.docm opened by the user" /></label>
        <label>Host <input bind:value={adding.host} /></label>
        <label class="wide">Note <textarea rows="3" bind:value={adding.note}></textarea></label>
      </div>
      <div class="row" style="margin-top:10px"><div class="spacer"></div><button class="btn" onclick={() => (adding = null)}>Cancel</button><button class="btn primary" onclick={saveManual}>{adding.id !== undefined ? 'Save' : 'Add'}</button></div>
    </div>
  </div>
{/if}

<style>
  .tb { display: flex; flex-direction: column; gap: 6px; min-height: 0; min-width: 0; height: 100%; }
  .hd { display: flex; gap: 6px; align-items: center; }
  .opts { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .seg { display: inline-flex; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; }
  .seg button { background: var(--panel2); border: 0; padding: 2px 8px; cursor: pointer; font-size: 12px; }
  .seg button + button { border-left: 1px solid var(--line2); }
  .seg button.on { background: var(--accent); color: var(--accent-fg); font-weight: 600; }
  /* small on purpose: one press switches the colours, the next switches back */
  .thm { width: 20px; height: 20px; padding: 0; line-height: 18px; font-size: 12px; border-radius: 50%; border: 1px solid var(--line2); background: var(--panel2); color: var(--fg2); cursor: pointer; flex: none; }
  .thm:hover { background: var(--hover); color: var(--fg); }
  .tpl { display: flex; gap: 4px; flex-wrap: wrap; }
  .tpl button { display: grid; justify-items: center; gap: 1px; padding: 4px 6px 2px; min-width: 58px; background: var(--panel2); border: 1px solid var(--line2); border-radius: var(--radius); cursor: pointer; font-size: 11px; color: var(--fg2); }
  .tpl button:hover { background: var(--hover); }
  .tpl button.on { border-color: var(--accent); color: var(--accent); background: var(--sel); font-weight: 600; }
  .anchor { position: relative; display: inline-flex; }
  .rbox { position: absolute; right: 0; top: calc(100% + 5px); z-index: 30; width: 270px; display: grid; gap: 7px; padding: 10px; background: var(--panel); border: 1px solid var(--line2); border-radius: 8px; box-shadow: 0 10px 26px rgba(0,0,0,.35); }
  .w { width: 72px; }
  .ttl { width: 160px; }
  .cwrap { flex: 1; min-height: 0; position: relative; display: flex; }
  .canvas { flex: 1; min-width: 0; overflow: auto; border: 1px solid var(--line); border-radius: var(--radius); background: var(--bg2); padding: 0; outline: none; user-select: none; }
  .canvas.over { outline: 2px dashed var(--accent); outline-offset: -4px; }
  .pad { height: 46px; }
  svg.g { display: block; margin: 0 auto; box-shadow: 0 1px 6px rgba(0,0,0,.18); }
  .it { transition: transform .45s cubic-bezier(.2,.8,.2,1); }
  .it.dragging { opacity: .3; }
  .ghosts { pointer-events: none; opacity: .92; }
  .ghosts .card { stroke: var(--accent); stroke-width: 1.8; }
  /* only an entry's content reacts to the mouse; the empty space around it starts a selection */
  .it :global(*) { pointer-events: none; }
  .it .hit, .it .boxhit { pointer-events: all; }
  .it .hit { cursor: grab; }
  .canvas.tool, .canvas.tool .hit, .canvas.tool .boxhit { cursor: crosshair; }
  .canvas.busy .hit { cursor: grabbing; }
  .it.entry:hover .hit { stroke: var(--accent); stroke-opacity: .45; stroke-width: 1; }
  .it.sel .hit { stroke: var(--accent); stroke-opacity: 1; stroke-width: 1.8; fill: color-mix(in srgb, var(--accent) 14%, transparent); }
  .it.selbox .boxhit { stroke: var(--accent); stroke-width: 2.5; }
  .it:focus-visible { outline: none; }
  .it:focus-visible .hit { stroke: var(--focus); stroke-opacity: 1; stroke-width: 2; }
  .marquee { fill: color-mix(in srgb, var(--accent) 16%, transparent); stroke: var(--accent); stroke-width: 1; stroke-dasharray: 4 3; pointer-events: none; }
  .dropline { fill: var(--accent); pointer-events: none; }
  .selbar { position: absolute; left: 50%; bottom: 12px; transform: translateX(-50%); display: flex; gap: 5px; align-items: center; padding: 5px 6px 5px 10px; background: var(--panel); border: 1px solid var(--accent); border-radius: 8px; box-shadow: 0 6px 18px rgba(0,0,0,.35); white-space: nowrap; z-index: 5; }
  .thr { color: var(--bad); font-weight: 600; }
  .foot { padding: 0 2px; }
  .mg { display: grid; grid-template-columns: 1fr 1fr; gap: 8px 10px; margin-top: 8px; }
  .mg label { display: grid; gap: 3px; font-size: 12px; color: var(--fg2); }
  .mg .wide { grid-column: 1 / -1; }
  .mg input, .mg select, .mg textarea { width: 100%; }
</style>
