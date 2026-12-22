<script lang="ts">
  // The detections under a detection timeline: exactly those of the selected time range (or of the visible period when
  // none is selected), of the timeline's rules, hosts and severity; narrowed to one square, host or group of
  // overlapping markers when the analyst clicks one. Virtual list; the same menu and selection as everywhere.
  import { untrack } from 'svelte';
  import { app, prefs, shared, inv, discover, tzOffset, openDetail, copyColumnItems, showMenu } from '../lib/state.svelte';
  import type { Pill } from '../lib/state.svelte';
  import { alertMenu } from '../lib/marking';
  import { fmtTs, fmtNum, sev, phaseColor, inkOn, verdictOf, threatName, SEV } from '../lib/format';
  import { cellText } from '../lib/discover';

  export interface Focus { label: string; from?: number; to?: number; host?: string; user?: string; level?: number; ids?: number[] }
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

  const ROW = 28, BLOCK = 200;
  let total: number | null = $state(null);
  let rows: Record<number, any> = $state({});
  let blocks = new Set<number>();
  let err = $state('');
  let loading = $state(false);
  let sortField = $state('');
  let sortDir = $state<'asc' | 'desc'>('asc');
  let scroller: HTMLDivElement | undefined = $state();
  let scrollTop = $state(0);
  let viewH = $state(240);
  let cursor = $state(-1);
  let lastClick = -1;

  const ranged = $derived(shared.range.from !== null || shared.range.to !== null);
  const filters = $derived.by(() => {
    const f: Pill[] = [];
    const src = sources === 'builtin' ? ['hayabusa', 'soc-tool'] : sources === 'custom' ? ['pack', 'custom', 'ioc'] : [];
    if (src.length) f.push({ field: 'Source', op: 'is_one_of', value: '', values: src, negate: false });
    if (hosts.length) f.push({ field: 'Host', op: 'is_one_of', value: '', values: [...hosts], negate: false });
    if (focus?.host) f.push({ field: 'Host', op: 'is', value: focus.host, negate: false });
    if (focus?.level) f.push({ field: 'Level', op: 'is', value: SEV[focus.level].name, negate: false });
    else if (minLevel > 1) f.push({ field: 'Level', op: 'is_one_of', value: '', values: [1, 2, 3, 4, 5].filter((n) => n >= minLevel).map((n) => SEV[n].name), negate: false });
    return f;
  });
  const request = $derived({
    query: focus?.user ? `"${focus.user.replace(/(["\\])/g, '\\$1')}"` : '',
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
  async function run() {
    if (!app.status?.case) return;
    const my = ++seq;
    loading = true;
    try {
      const r = await discover('discover.search', { ...$state.snapshot(request), offset: 0, limit: BLOCK });
      if (my !== seq) return;
      err = r.error?.message ?? '';
      total = r.total ?? 0;
      rows = Object.fromEntries(r.rows.map((x: any, i: number) => [i, x]));
      blocks = new Set([0]);
      cursor = -1;
      lastClick = -1;
      if (scroller) scroller.scrollTop = 0;
      scrollTop = 0;
    } catch (e: any) {
      if (my === seq) err = String(e?.message ?? e).replace(/^blocked: /, '');
    }
    if (my === seq) loading = false;
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  $effect(() => {
    void JSON.stringify(request); void app.dataVersion;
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
      discover('discover.search', { ...$state.snapshot(request), offset: k * BLOCK, limit: BLOCK })
        .then((r) => {
          if (my !== seq || r.error) return;
          const map = { ...rows };
          r.rows.forEach((x: any, i: number) => (map[k * BLOCK + i] = x));
          rows = map;
        })
        .catch(() => blocks.delete(k));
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

  const picked = $derived(new Set(shared.selection));
  function click(i: number, e: MouseEvent) {
    const r = rows[i];
    if (!r) return;
    cursor = i;
    if (e.shiftKey && lastClick >= 0) {
      const ids = new Set(shared.selection);
      for (let k = Math.min(lastClick, i); k <= Math.max(lastClick, i); k++) if (rows[k]) ids.add(rows[k].id);
      shared.selection = [...ids];
    } else if (e.ctrlKey || e.metaKey) shared.selection = picked.has(r.id) ? shared.selection.filter((x) => x !== r.id) : [...shared.selection, r.id];
    else {
      shared.selection = [r.id];
      openDetail({ type: 'alert', id: r.id });
    }
    lastClick = i;
  }
  function key(e: KeyboardEvent) {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      cursor = Math.max(0, Math.min((total ?? 1) - 1, cursor + (e.key === 'ArrowDown' ? 1 : -1)));
      const y = cursor * ROW;
      if (scroller && (y < scroller.scrollTop || y + ROW > scroller.scrollTop + viewH)) scroller.scrollTop = Math.max(0, y - viewH / 2);
      e.preventDefault();
    } else if (e.key === 'Enter' && rows[cursor]) {
      openDetail({ type: 'alert', id: rows[cursor].id });
      e.preventDefault();
    }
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

<section class="rl" aria-label="Detections of the selected period">
  <div class="hd small">
    <b data-testid="range-count">{total === null ? '…' : `${fmtNum(total)} detection${total === 1 ? '' : 's'}`}</b>
    <span class="mut">{focus ? '' : ranged ? 'in the selected range' : 'in view (select a range on the timeline to narrow it down)'}{period ? ` · ${period}` : ''}{loading ? ' · loading' : ''}</span>
    {#if focus}<span class="chip" data-testid="range-focus">Only: <b>{focus.label}</b> <button onclick={onclear} title="Back to the whole range" aria-label="Show the whole range again">✕</button></span>{/if}
    <div class="spacer"></div>
    <button class="btn small ghost" disabled={!total} onclick={() => onsearch({ filters, query: request.query, from: request.from_ts, to: request.to_ts, ids: request.ids })} title="The same detections on the Search page (more columns, query, export)">Open in Search</button>
  </div>
  {#if err}<div class="banner err small">{err}</div>{/if}
  <div class="gr th" role="row">
    {#each COLS as [f, label, field]}
      <button onclick={() => sort(f)} oncontextmenu={(e) => showMenu(e, copyColumnItems($state.snapshot(request), field, total), field)} title="Sort by {label.toLowerCase()} (right-click: copy the values)">{label}{#if sortField === f}<span class="sa">{sortDir === 'asc' ? '▲' : '▼'}</span>{/if}</button>
    {/each}
    <span>Details</span><span></span>
  </div>
  <div class="list" bind:this={scroller} onscroll={() => (scrollTop = scroller?.scrollTop ?? 0)} role="listbox" aria-label="Detections" aria-multiselectable="true" tabindex="0" onkeydown={key} data-testid="range-list">
    <div style="height:{(total ?? 0) * ROW}px;position:relative">
      {#each visible as i (i)}
        {@const r = rows[i]}
        {@const m = r ? inv.marks[r.id] : undefined}
        {@const pc = m?.phase ? phaseColor(m.phase, prefs.phases, prefs.theme) : ''}
        <!-- svelte-ignore a11y_click_events_have_key_events -->
        <div class="gr it" class:sel={r && picked.has(r.id)} class:cur={cursor === i} style="top:{i * ROW}px;{pc ? `box-shadow: inset 4px 0 0 ${pc}` : ''}" role="option" aria-selected={r ? picked.has(r.id) : false} tabindex="-1" data-id={r?.id}
          onclick={(e) => click(i, e)} oncontextmenu={(e) => { if (!r) return; cursor = i; if (!picked.has(r.id)) shared.selection = [r.id]; alertMenu(e, r); }}>
          {#if r}
            {@const threat = prefs.threats ? threatName(r.Details, r.AllFieldInfo) : ''}
            {@const det = cellText(r.Details)}
            <span class="mono t">{fmtTs(r.ts, prefs.tz)}</span>
            <span class="lvl" style="background:{sev(r.LevelNum).color};color:{sev(r.LevelNum).text}">{sev(r.LevelNum).short}</span>
            <span class="mono c" title={r.Computer}>{r.Host}</span>
            <span class="c" title="{r.RuleTitle}{threat ? ` · ${threat}` : ''}">{#if m?.phase}<span class="pb" style="background:{pc};color:{inkOn(pc)}">{m.phase}</span>{/if}{r.RuleTitle}{#if threat}<span class="thr">{threat}</span>{/if}</span>
            <span class="mono c" title={r.Channel}>{r.EventID ?? ''}</span>
            <span class="mono c mut" title={det.slice(0, 600)}>{det.slice(0, 400)}</span>
            <span class="mk">{#if m?.verdict}<span title={verdictOf(m.verdict)?.label}>{verdictOf(m.verdict)?.icon}</span>{/if}{#if m?.on_timeline}<span class="on" title="On the Hayabusa Timeline">◆</span>{/if}</span>
          {:else}<span class="mut small">loading…</span>{/if}
        </div>
      {/each}
    </div>
    {#if total === 0 && !loading}<div class="empty">No detections in this period.</div>{/if}
  </div>
</section>

<style>
  .rl { display: flex; flex-direction: column; gap: 4px; min-height: 0; min-width: 0; height: 100%; }
  .hd { display: flex; gap: 8px; align-items: center; min-height: 22px; }
  .gr { display: grid; grid-template-columns: 196px 46px minmax(80px, 150px) minmax(160px, 1.3fr) 58px minmax(120px, 2fr) 34px; gap: 8px; align-items: center; padding: 0 8px 0 10px; font-size: 12px; }
  .th { background: var(--panel2); border: 1px solid var(--line); border-radius: var(--radius) var(--radius) 0 0; font-weight: 600; color: var(--fg2); height: 26px; margin-bottom: -5px; }
  .th button { background: none; border: 0; padding: 0; font: inherit; color: inherit; text-align: left; cursor: pointer; white-space: nowrap; }
  .sa { color: var(--accent); font-size: 10px; margin-left: 4px; }
  .list { flex: 1; min-height: 0; overflow: auto; border: 1px solid var(--line); border-radius: 0 0 var(--radius) var(--radius); background: var(--panel); outline: none; }
  .list:focus-visible { box-shadow: 0 0 0 2px var(--focus); }
  .it { position: absolute; left: 0; right: 0; height: 28px; border-bottom: 1px solid var(--line); cursor: default; user-select: none; }
  .it:hover { background: var(--hover); }
  .it.sel { background: var(--sel); }
  .it.cur { outline: 1px solid var(--accent); outline-offset: -1px; }
  .t { color: var(--fg2); font-size: 11.5px; white-space: nowrap; }
  .c { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
  .lvl { text-align: center; border-radius: 3px; font-size: 10px; font-weight: 700; line-height: 16px; }
  .pb { font-size: 10px; font-weight: 700; border-radius: 3px; padding: 1px 5px; margin-right: 5px; }
  .thr { color: var(--bad); font-weight: 600; margin-left: 6px; }
  .mk { text-align: right; font-weight: 700; }
  .on { color: var(--accent); font-size: 10px; margin-left: 3px; }
</style>
