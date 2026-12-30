<script lang="ts">
  // The detections under a detection timeline: exactly those of the selected time range (or of the visible period when
  // none is selected), of the timeline's rules, hosts and severity; narrowed to one square, host or group of
  // overlapping markers when the analyst clicks one. Virtual list; the same menu and selection as everywhere.
  // With the details of a detection open, the down and up arrows go to the next and the previous one, wherever on the page the last
  // click was (a row, a marker on the chart), unless it was in the details: there they scroll.
  import { untrack } from 'svelte';
  import { app, prefs, shared, selected, inv, discover, tzOffset, openDetail, copyColumnItems, showMenu, caseDir, useTab } from '../lib/state.svelte';
  import type { Pill, Detail } from '../lib/state.svelte';
  import { alertMenu, byKeys } from '../lib/marking';
  import { pullRows, idsBetween, selectAllOf, selectStretch } from '../lib/pull.svelte';
  import { keyOf, forPage } from '../lib/keys';
  import AddButton from './AddButton.svelte';
  import { fmtTs, fmtNum, sev, phaseColor, inkOn, verdictOf, threatName, SEV } from '../lib/format';
  import { cellText } from '../lib/discover';
  import { brief } from '../lib/keydata';
  import NoAnswer from './NoAnswer.svelte';
  import Preparing from './Preparing.svelte';
  import { call, failure } from '../lib/api';
  import type { Failure } from '../lib/api';

  /** `lane`: a lane of the timeline that is no value of a field (a user, "(no user)", correlations over several computers) */
  export interface Focus { label: string; from?: number; to?: number; host?: string; hosts?: string[]; lane?: { mode: string; name: string }; level?: number; ids?: number[] }
  interface Props {
    sources: string;
    hosts: string[];
    minLevel: number;
    /** the visible period (used when no range is selected) */
    view: { from: number; to: number };
    focus: Focus | null;
    onclear: () => void;
    onsearch: (r: { filters: Pill[]; query: string; from: number | null; to: number | null; ids: number[] | null }) => void;
  }
  let { sources, hosts, minLevel, view, focus, onclear, onsearch }: Props = $props();
  const tab = useTab()!;

  const ROW = 28, BLOCK = 200;
  let total: number | null = $state(null);
  let rows: Record<number, any> = $state({});
  let blocks = new Set<number>();
  let err = $state('');
  /** no answer: nothing of the list before is left standing */
  let failed = $state<Failure | null>(null);
  let gone = $state.raw(new Set<number>());
  let loading = $state(false);
  let sortField = $state('');
  let sortDir = $state<'asc' | 'desc'>('asc');
  let scroller: HTMLDivElement | undefined = $state();
  let scrollTop = $state(0);
  let viewH = $state(240);
  let cursor = $state(-1);
  let lastClick = -1;
  /** the row under the mouse */
  let over = $state(-1);

  const ranged = $derived(shared.range.from !== null || shared.range.to !== null);
  const filters = $derived.by(() => {
    const f: Pill[] = [];
    const src = sources === 'builtin' ? ['hayabusa', 'soc-tool'] : sources === 'custom' ? ['pack', 'custom', 'ioc'] : [];
    if (src.length) f.push({ field: 'Source', op: 'is_one_of', value: '', values: src, negate: false });
    if (hosts.length) f.push({ field: 'Host', op: 'is_one_of', value: '', values: [...hosts], negate: false });
    if (focus?.host) f.push({ field: 'Host', op: 'is', value: focus.host, negate: false });
    if (focus?.hosts) f.push({ field: 'Host', op: 'is_one_of', value: '', values: [...focus.hosts], negate: false });
    if (focus?.level) f.push({ field: 'Level', op: 'is', value: SEV[focus.level].name, negate: false });
    else if (minLevel > 1) f.push({ field: 'Level', op: 'is_one_of', value: '', values: [1, 2, 3, 4, 5].filter((n) => n >= minLevel).map((n) => SEV[n].name), negate: false });
    return f;
  });
  const request = $derived({
    query: '',
    lang: 'kql',
    filters,
    from_ts: focus?.from ?? (ranged ? shared.range.from : Math.floor(view.from)),
    to_ts: focus?.to ?? (ranged ? shared.range.to : Math.ceil(view.to)),
    ids: focus?.ids ?? null,
    sort_field: sortField,
    sort_dir: sortDir,
    tz_offset_min: tzOffset(),
  });

  let seq = 0;
  /** the request the rows on screen belong to */
  let asked: any = $state.raw(null);
  async function run() {
    if (!caseDir()) return;
    const my = ++seq;
    loading = true;
    failed = null;
    try {
      const req: any = $state.snapshot(request);
      const lane = focus?.lane;
      if (lane) req.ids = (await call('timeline.ids', { from_ts: req.from_ts, to_ts: req.to_ts, min_level: minLevel, lane: lane.mode, lanes: [lane.name], sources, hosts: [...hosts] })).ids;
      if (my !== seq) return;
      const r = await discover('discover.search', { ...req, offset: 0, limit: BLOCK });
      if (my !== seq) return;
      // the same question again (a change in another window) leaves the list where it is
      const same = !!asked && JSON.stringify(asked) === JSON.stringify(req);
      asked = req;
      err = r.error?.message ?? '';
      total = r.total ?? 0;
      const map: Record<number, any> = {};
      if (same) for (const i of visible) if (rows[i] && i < total!) map[i] = rows[i]; // until they are read again, below
      r.rows.forEach((x: any, i: number) => (map[i] = x));
      rows = map;
      blocks = new Set([0]);
      gone = new Set();
      if (same) need(first, last);
      else {
        cursor = lastClick = -1;
        going = null;
        if (scroller) scroller.scrollTop = 0;
        scrollTop = 0;
      }
    } catch (e: any) {
      if (my === seq) {
        asked = null;
        failed = failure(e);
        err = '';
        total = null;
        rows = {};
        blocks = new Set();
      }
    }
    if (my === seq) loading = false;
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  $effect(() => {
    void JSON.stringify(request); void app.dataVersion; void focus?.lane?.mode; void focus?.lane?.name;
    // zooming changes the visible period many times a second
    clearTimeout(timer);
    timer = setTimeout(() => untrack(run), 180);
    return () => clearTimeout(timer);
  });
  function need(from: number, to: number) {
    for (let k = Math.floor(from / BLOCK); k <= Math.floor(Math.max(from, to - 1) / BLOCK); k++) {
      if (blocks.has(k)) continue;
      blocks.add(k);
      const my = seq;
      discover('discover.search', { ...asked, offset: k * BLOCK, limit: BLOCK })
        .then((r) => {
          if (my !== seq || r.error) return;
          const map = { ...rows };
          r.rows.forEach((x: any, i: number) => (map[k * BLOCK + i] = x));
          rows = map;
        })
        .catch(() => { blocks.delete(k); if (my === seq) gone = new Set([...gone, k]); });
    }
  }
  const first = $derived(Math.max(0, Math.floor(scrollTop / ROW) - 6));
  const last = $derived(Math.min(total ?? 0, Math.ceil((scrollTop + viewH) / ROW) + 8));
  const visible = $derived(Array.from({ length: Math.max(0, last - first) }, (_, k) => first + k));
  $effect(() => {
    if ((total ?? 0) > 0) need(first, last);
  });
  $effect(() => {
    const el = scroller;
    if (!el) return;
    const ro = new ResizeObserver(() => (viewH = el.clientHeight));
    ro.observe(el);
    return () => ro.disconnect();
  });

  const picked = $derived(selected());
  const stretch = { idAt: (i: number) => rows[i]?.id, idsIn: (a: number, b: number) => idsBetween(asked, a, b) };
  // hold the mouse and pull over rows: they are selected
  const pull = pullRows({ el: () => scroller, row: ROW, total: () => total ?? 0, ...stretch });
  function selectAll() {
    const of = asked;
    if (total && of) void selectAllOf(of, total, () => of === asked);
  }
  // what is under the mouse changes without the mouse too: another period, another window
  $effect(() => {
    if (over < 0) return;
    const r = rows[over];
    untrack(() => (app.hover = r ? { id: r.id, row: r } : null));
  });
  function click(i: number, e: MouseEvent) {
    const r = rows[i];
    if (!r || pull.pulled()) return;
    cursor = i;
    going = null;
    if (e.shiftKey && lastClick >= 0) void selectStretch(stretch, lastClick, i);
    else if (e.ctrlKey || e.metaKey) shared.selection = picked.has(r.id) ? shared.selection.filter((x) => x !== r.id) : [...shared.selection, r.id];
    else {
      shared.selection = [r.id];
      openDetail({ type: 'alert', id: r.id });
    }
    lastClick = i;
  }
  function key(e: KeyboardEvent) {
    if (e.key === 'Enter' && rows[cursor]) {
      openDetail({ type: 'alert', id: rows[cursor].id });
      e.preventDefault();
    }
  }

  // ---------- the arrow keys
  /** the row they have reached whose details are still to be opened, and what was open before: it may not be loaded yet, and while a key
   *  is held down the rows run by and the details open where it stops */
  let going = $state.raw<{ i: number; from: Detail } | null>(null);
  let held = $state(false);
  let rest: ReturnType<typeof setTimeout> | undefined;
  $effect(() => {
    const g = going, r = g && !held ? rows[g.i] : undefined;
    if (!g || !r) return;
    untrack(() => {
      going = null;
      if (tab.detail !== g.from) return; // something else was opened in the meantime, or the details were closed
      shared.selection = [r.id];
      if (g.from) openDetail({ type: 'alert', id: r.id });
    });
  });
  function moveTo(i: number, repeat: boolean) {
    i = Math.max(0, Math.min((total ?? 1) - 1, i));
    byKeys();
    // the row that was clicked goes away when the list scrolls, and the keyboard would go with it
    if (scroller?.contains(document.activeElement)) scroller.focus({ preventScroll: true });
    cursor = lastClick = i;
    const r = rows[i];
    if (r) shared.selection = [r.id];
    if (scroller) {
      const y = i * ROW, top = scroller.scrollTop;
      if (y < top - viewH || y > top + 2 * viewH) scroller.scrollTop = y - viewH / 2; // far away: into the middle
      else if (y < top + ROW) scroller.scrollTop = y - ROW; // one more row stays in sight in either direction
      else if (y + 2 * ROW > top + viewH) scroller.scrollTop = y + 2 * ROW - viewH;
    }
    const open = tab.detail;
    going = r && (!open || (open.type === 'alert' && open.id === r.id)) ? null : { i, from: open };
    clearTimeout(rest);
    held = repeat;
    if (repeat) rest = setTimeout(() => (held = false), 90);
  }
  /** steps pressed while the server looks for the place of the open detection */
  let steps = 0;
  let looking = false;
  async function step(d: 1 | -1, repeat: boolean) {
    if (!total) return;
    const open = tab.detail, on = going?.from === open ? going : null;
    if (!on && open?.type === 'alert' && rows[cursor]?.id !== open.id) {
      // opened on the chart, or from the details of another one: the list goes on from there
      steps += d;
      if (looking) return;
      const of = asked, here = Object.keys(rows).find((k) => rows[+k]?.id === open.id);
      let at: number | null = here === undefined ? null : +here;
      if (at === null) {
        looking = true;
        at = await discover('discover.place', { ...of, id: open.id }).then((r) => r.place, () => null);
        looking = false;
      }
      const n = steps;
      steps = 0;
      if (of === asked && tab.detail === open) moveTo((at ?? cursor) + n, repeat);
    } else moveTo((on ? on.i : cursor) + d, repeat);
  }
  function pageKey(e: KeyboardEvent) {
    if (app.view !== tab.view || !forPage(e)) return;
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && keyOf(e).toLowerCase() === 'a') selectAll();
    else if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && !e.ctrlKey && !e.metaKey && !e.shiftKey && !e.altKey && (tab.detail || scroller?.contains(e.target as Node))) void step(e.key === 'ArrowDown' ? 1 : -1, e.repeat);
    else return;
    e.preventDefault();
  }
  function sort(f: string) {
    if (sortField === f) sortDir = sortDir === 'asc' ? 'desc' : 'asc';
    else {
      sortField = f;
      sortDir = f === 'Level' ? 'desc' : 'asc';
    }
  }
  const COLS: [string, string, string][] = [['', 'Time', 'Timestamp'], ['Level', 'Level', 'Level'], ['Host', 'Host', 'Host'], ['RuleTitle', 'Detection', 'RuleTitle'], ['EventID', 'Event', 'EventID']];
  const period = $derived(ranged || focus?.from !== undefined ? `${request.from_ts !== null ? fmtTs(request.from_ts, prefs.tz, false).slice(0, 19) : 'start'} → ${request.to_ts !== null ? fmtTs(request.to_ts, prefs.tz, false).slice(0, 19) : 'end'}` : '');
</script>

<svelte:window onkeydown={pageKey} />

<section class="rl" aria-label="Detections of the selected period">
  <div class="hd small">
    <b data-testid="range-count">{failed ? 'No answer' : total === null ? '…' : `${fmtNum(total)} detection${total === 1 ? '' : 's'}`}</b>
    <span class="mut">{focus ? '' : ranged ? 'in the selected range' : 'in view (select a range on the timeline to narrow it down)'}{period ? ` · ${period}` : ''}{loading ? ' · loading' : ''}</span>
    {#if focus}<span class="chip" data-testid="range-focus">Only: <b>{focus.label}</b> <button onclick={onclear} title="Back to the whole range" aria-label="Show the whole range again">✕</button></span>{/if}
    <div class="spacer"></div>
    {#if shared.selection.length}<span class="mut" data-testid="range-selected">{fmtNum(shared.selection.length)} selected: right-click them, or press A</span>{/if}
    <button class="btn small ghost" disabled={!total} onclick={selectAll} title="Select every detection of this list, also those further down [Ctrl+A]" data-testid="range-all">Select all</button>
    <button class="btn small ghost" disabled={!total} onclick={() => onsearch({ filters, query: request.query, from: request.from_ts, to: request.to_ts, ids: asked?.ids ?? null })} title="The same detections on the Search page (more columns, query, export)">Open in Search</button>
  </div>
  {#if err}<div class="banner err small">{err}</div>{/if}
  {#if failed}<NoAnswer {failed} onretry={run} />{/if}
  <div class="gr th" role="row">
    {#each COLS as [f, label, field]}
      <button onclick={() => sort(f)} oncontextmenu={(e) => showMenu(e, copyColumnItems(asked, field, total), field)} title="Sort by {label.toLowerCase()} (right-click: copy the values)">{label}{#if sortField === f}<span class="sa">{sortDir === 'asc' ? '▲' : '▼'}</span>{/if}</button>
    {/each}
    <span>Details</span><span></span>
  </div>
  <div class="list" class:at={cursor >= 0} bind:this={scroller} onscroll={() => (scrollTop = scroller?.scrollTop ?? 0)} onmouseleave={() => { over = -1; app.hover = null; }} role="listbox" aria-label="Detections" aria-multiselectable="true" tabindex="0" onkeydown={key} data-testid="range-list">
    <div style="height:{(total ?? 0) * ROW}px;position:relative">
      {#each visible as i (i)}
        {@const r = rows[i]}
        {@const m = r ? inv.marks[r.id] : undefined}
        {@const pc = m?.phase ? phaseColor(m.phase, prefs.phases, prefs.theme) : ''}
        <!-- svelte-ignore a11y_click_events_have_key_events -->
        <div class="gr it" class:sel={r && picked.has(r.id)} class:cur={cursor === i} style="top:{i * ROW}px;{pc ? `box-shadow: inset 4px 0 0 ${pc}` : ''}" role="option" aria-selected={r ? picked.has(r.id) : false} tabindex="-1" data-id={r?.id}
          onpointerdown={(e) => pull.down(e, i)} onmouseenter={() => (over = i)}
          onclick={(e) => click(i, e)} oncontextmenu={(e) => { if (!r) return; cursor = i; if (!picked.has(r.id)) shared.selection = [r.id]; alertMenu(e, r); }}>
          {#if r}
            {@const threat = prefs.threats ? threatName(r.Details, r.AllFieldInfo) : ''}
            {@const what = brief(r.Details, r.AllFieldInfo)}
            {@const det = what ? `${what}  ¦  ${cellText(r.Details)}` : cellText(r.Details)}
            <span class="mono t">{fmtTs(r.ts, prefs.tz)}</span>
            <span class="lvl" style="background:{sev(r.LevelNum).color};color:{sev(r.LevelNum).text}">{sev(r.LevelNum).short}</span>
            <span class="mono c" title={r.Computer}>{r.Host}</span>
            <span class="c" title="{r.RuleTitle}{threat ? ` · ${threat}` : ''}">{#if m?.phase}<span class="pb" style="background:{pc};color:{inkOn(pc)}">{m.phase}</span>{/if}{r.RuleTitle}{#if threat}<span class="thr">{threat}</span>{/if}</span>
            <span class="mono c" title={r.Channel}>{r.EventID ?? ''}</span>
            <span class="mono c mut" title={det.slice(0, 600)}>{#if what}<span class="wh">{what.slice(0, 300)}</span>{:else}{det.slice(0, 400)}{/if}</span>
            <span class="mk">{#if m?.verdict}<span title={verdictOf(m.verdict)?.label}>{verdictOf(m.verdict)?.icon}</span>{/if}<AddButton row={r} /></span>
          {:else}<span class="mut small">{gone.has(Math.floor(i / BLOCK)) ? 'no answer (blocked by the antivirus, or an error)' : 'loading…'}</span>{/if}
        </div>
      {/each}
    </div>
    {#if total === 0 && !loading}<div class="empty">No detections in this period.</div>{:else if total === null && !failed && !err}<Preparing />{/if}
  </div>
</section>

<style>
  .rl { display: flex; flex-direction: column; gap: 4px; min-height: 0; min-width: 0; height: 100%; }
  .hd { display: flex; gap: 2px 8px; align-items: center; min-height: 22px; flex-wrap: wrap; }
  .gr { display: grid; grid-template-columns: 196px 46px minmax(80px, 150px) minmax(160px, 1.3fr) 58px minmax(120px, 2fr) 42px; gap: 8px; align-items: center; padding: 0 8px 0 10px; font-size: 12px; }
  .th { background: var(--panel2); border: 1px solid var(--line); border-radius: var(--radius) var(--radius) 0 0; font-weight: 600; color: var(--fg2); height: 26px; margin-bottom: -5px; }
  .th button { background: none; border: 0; padding: 0; font: inherit; color: inherit; text-align: left; cursor: pointer; white-space: nowrap; }
  .sa { color: var(--accent); font-size: 10px; margin-left: 4px; }
  .list { flex: 1; min-height: 0; overflow: auto; border: 1px solid var(--line); border-radius: 0 0 var(--radius) var(--radius); background: var(--panel); outline: none; }
  .list:focus-visible:not(.at) { box-shadow: 0 0 0 2px var(--focus); } /* else the marked row shows where the keys are */
  .it { position: absolute; left: 0; right: 0; height: 28px; border-bottom: 1px solid var(--line); cursor: default; user-select: none; }
  .it:hover { background: var(--hover); }
  .it.sel { background: var(--sel); }
  .it.cur { outline: 1px solid var(--accent); outline-offset: -1px; }
  .t { color: var(--fg2); font-size: 11.5px; white-space: nowrap; }
  .c { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
  .wh { color: var(--fg); }
  .lvl { text-align: center; border-radius: 3px; font-size: 10px; font-weight: 700; line-height: 16px; }
  .pb { font-size: 10px; font-weight: 700; border-radius: 3px; padding: 1px 5px; margin-right: 5px; }
  .thr { color: var(--bad); font-weight: 600; margin-left: 6px; }
  .mk { display: flex; justify-content: flex-end; align-items: center; gap: 4px; font-weight: 700; }
</style>
