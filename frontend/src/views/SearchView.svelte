<script lang="ts">
  // Search page: a Kibana Discover over every Hayabusa detection of the case (and, as a second data view, over the
  // raw events). Query bar (KQL / Lucene), filter pills, the global time range, a histogram, the field list and a
  // virtual results table. Everything here is in the shared store: other pages and windows follow it.
  import { untrack } from 'svelte';
  import { app, prefs, shared, inv, toast, useTab, setRange, discover, tzOffset, showMenu, bumpPopular, caseDir, load as loadData } from '../lib/state.svelte';
  import { download } from '../lib/api';
  import { fmtNum, fmtTs } from '../lib/format';
  import { highlighter } from '../lib/discover';
  import type { Field } from '../lib/discover';
  import { alertMenu, markQuery } from '../lib/marking';
  import { selectAllOf } from '../lib/pull.svelte';
  import QueryBar from '../components/discover/QueryBar.svelte';
  import FilterBar from '../components/discover/FilterBar.svelte';
  import FieldList from '../components/discover/FieldList.svelte';
  import Histogram from '../components/discover/Histogram.svelte';
  import ResultsTable from '../components/discover/ResultsTable.svelte';
  import RawSearch from './RawSearch.svelte';
  import NoAnswer from '../components/NoAnswer.svelte';
  import Preparing from '../components/Preparing.svelte';
  import { failure } from '../lib/api';
  import type { Failure } from '../lib/api';

  const tab = useTab()!;
  const BLOCK = 200;

  let fields: Field[] = $state([]);
  let total: number | null = $state(null);
  let rows: Record<number, any> = $state({});
  let hist: any = $state(null);
  let hl = $state(highlighter([]));
  let error: any = $state(null);
  let hints: any[] = $state([]);
  let took = $state(0);
  let loading = $state(false);
  let sidebar = $state(true);
  let blocks = new Set<number>();

  // a link from another page: surrounding events of one detection
  let surrounding = $state<{ id: number; before: number; after: number; sameHost: boolean } | null>(untrack(() => (tab.params.surrounding ? { id: tab.params.surrounding, before: 10, after: 10, sameHost: false } : null)));
  let sur: any = $state(null);

  const columns = $derived(shared.search.columns ?? prefs.columns);
  const request = $derived({
    query: shared.search.query,
    lang: shared.search.lang,
    filters: shared.search.filters.filter((p) => !p.disabled).map((p) => ({ field: p.field, op: p.op, value: p.value, values: p.values ?? [], negate: p.negate, disabled: false })),
    from_ts: shared.range.from,
    to_ts: shared.range.to,
    ids: shared.search.ids,
    sort_field: shared.search.sortField === 'Timestamp' ? '' : shared.search.sortField,
    sort_dir: shared.search.sortDir,
    tz_offset_min: tzOffset(),
  });

  async function loadFields() {
    try {
      fields = await discover('discover.fields');
    } catch (e) {
      if (String(e).includes('no_case')) return;
      toast(String(e), 'error');
    }
  }
  $effect(() => {
    void app.dataVersion; void caseDir();
    if (shared.search.dataView === 'alerts') untrack(loadFields);
  });

  /** the search has no answer: nothing of the one before is left standing under it */
  let failed = $state<Failure | null>(null);
  /** blocks of rows that did not come */
  let gone = $state.raw(new Set<number>());
  let seq = 0;
  /** the question behind the rows on screen: the same one again (a change in another window) leaves the table where it is */
  let shown = $state('');
  /** the rows the table shows */
  let seen: [number, number] = [0, 0];
  async function run() {
    const my = ++seq;
    loading = true;
    failed = null;
    const req = $state.snapshot(request), key = JSON.stringify(req);
    try {
      const r = await discover('discover.search', { ...req, offset: 0, limit: BLOCK, histogram: true, bins: 90 });
      if (my !== seq) return;
      took = r.took_ms;
      if (r.error) {
        error = r.error;
        hints = [];
        loading = false;
        return;
      }
      error = null;
      hints = r.hints ?? [];
      total = r.total;
      const map: Record<number, any> = {};
      const same = key === shown;
      shown = key;
      if (same) for (let i = seen[0]; i < Math.min(seen[1], r.total); i++) if (rows[i]) map[i] = rows[i]; // until they are read again, below
      r.rows.forEach((row: any, i: number) => (map[i] = row));
      rows = map;
      blocks = new Set([0]);
      gone = new Set();
      if (same) need(...seen);
      hist = r.histogram;
      hl = highlighter(r.highlight ?? []);
    } catch (e) {
      if (my === seq) {
        shown = '';
        failed = failure(e);
        error = null;
        hints = [];
        total = null;
        rows = {};
        blocks = new Set();
        hist = null;
        took = 0;
      }
    }
    if (my === seq) loading = false;
  }
  $effect(() => {
    void JSON.stringify(request); void app.dataVersion;
    if (shared.search.dataView !== 'alerts' || surrounding) return;
    untrack(run);
  });

  /** the search whose results are on screen; the one in the query bar may have a mistake in it, or still be on its way */
  const asked = $derived(shown ? JSON.parse(shown) : null);
  function need(from: number, to: number) {
    seen = [from, to];
    if (!asked) return;
    const a = Math.floor(from / BLOCK), b = Math.floor(Math.max(from, to - 1) / BLOCK);
    for (let k = a; k <= b; k++) {
      if (blocks.has(k)) continue;
      blocks.add(k);
      const my = seq;
      discover('discover.search', { ...asked, offset: k * BLOCK, limit: BLOCK, histogram: false })
        .then((r) => {
          if (my !== seq || r.error) return;
          const map = { ...rows };
          r.rows.forEach((row: any, i: number) => (map[k * BLOCK + i] = row));
          rows = map;
        })
        .catch(() => { blocks.delete(k); if (my === seq) gone = new Set([...gone, k]); });
    }
  }

  function submit(q: string) {
    if (q === shared.search.query) run();
    else shared.search.query = q;
  }
  function sort(f: string) {
    if (shared.search.sortField === f) shared.search.sortDir = shared.search.sortDir === 'asc' ? 'desc' : 'asc';
    else {
      shared.search.sortField = f;
      shared.search.sortDir = f === 'Timestamp' || f === 'Level' ? 'desc' : 'asc';
    }
  }
  function setColumns(cols: string[]) {
    shared.search.columns = cols;
  }
  function toggleColumn(f: string) {
    setColumns(columns.includes(f) ? columns.filter((c) => c !== f) : [...columns, f]);
    bumpPopular(f);
  }
  function filter(field: string, value: string, negate: boolean) {
    shared.search.filters = [...shared.search.filters.filter((p) => !(p.field === field && p.op === 'is' && p.value === value)), { field, op: 'is', value, negate }];
    bumpPopular(field);
  }
  function exists(field: string) {
    shared.search.filters = [...shared.search.filters, { field, op: 'exists', value: '', negate: false }];
  }

  // ---------- surrounding events
  let surSeq = 0;
  let surOf = 0;
  let surFailed = $state<Failure | null>(null);
  async function loadSurrounding() {
    if (!surrounding) return;
    const my = ++surSeq; // pressed twice, the shorter list may arrive last
    if (surrounding.id !== surOf) sur = null; // the neighbours of another detection
    surOf = surrounding.id;
    surFailed = null;
    try {
      const r = await discover('discover.surrounding', { id: surrounding.id, before: surrounding.before, after: surrounding.after, same_host: surrounding.sameHost });
      if (my === surSeq) sur = r;
    } catch (e) {
      if (my === surSeq) surFailed = failure(e);
    }
  }
  $effect(() => {
    void surrounding?.before; void surrounding?.after; void surrounding?.sameHost; void surrounding?.id;
    if (surrounding) untrack(loadSurrounding);
  });
  const surRows = $derived(Object.fromEntries(((sur?.rows ?? []) as any[]).map((r, i) => [i, r])));

  // ---------- selection, export
  /** what "select all" selected, and of which search: as long as nothing was taken away from it, everything is selected */
  let whole = $state.raw<{ of: string; ids: number[] } | null>(null);
  const all = $derived(!!whole && whole.of === shown && whole.ids === shared.selection && whole.ids.length === total);
  async function selectAll() {
    const of = shown;
    if (!total || !of) return;
    const ids = await selectAllOf(JSON.parse(of), total, () => of === shown);
    if (!ids) return;
    whole = { of, ids };
    if (ids.length === total) toast(`Selected all ${fmtNum(ids.length)} results. Right-click any of them (or use "Mark selected") to mark them all.`, 'ok');
  }
  function markSelected(e: MouseEvent) {
    const id = shared.selection[0];
    const row = Object.values(rows).find((r: any) => r?.id === id) ?? { id };
    alertMenu(e, row);
  }
  function markAll(e: MouseEvent) {
    const req = asked, n = total ?? 0;
    if (!req) return;
    showMenu(e, [
      { header: true, label: `All ${fmtNum(n)} results of this search` },
      { label: 'Add all to timeline', action: () => markQuery(req, { timeline: 'add' }, 'Search results added to the timeline', n) },
      ...prefs.phases.slice(0, 13).map((p) => ({ label: `Mark all as ${p.name}`, action: () => markQuery(req, { phase: p.name }, `Search results marked as ${p.name}`, n) })),
    ], 'Mark all results');
  }
  async function exportAs(format: 'csv' | 'jsonl') {
    try {
      toast(`Exporting ${fmtNum(total ?? 0)} detections…`);
      const r = await discover('discover.export', { request: asked, format, columns: $state.snapshot(columns), tz: prefs.tz });
      if (r.download) download(r.download);
      toast(`Exported ${fmtNum(r.rows)} detections to ${r.path}`, 'ok');
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  function exportMenu(e: MouseEvent) {
    showMenu(e, [
      { label: 'CSV (the columns shown, Hayabusa style)', action: () => exportAs('csv') },
      { label: 'JSON Lines (every field)', action: () => exportAs('jsonl') },
    ], `Export ${fmtNum(total ?? 0)} results`);
  }
  const anchor = $derived(sur?.rows?.[sur?.anchor]);
  const nMarks = $derived(Object.keys(inv.marks).length);
</script>

<div class="sv">
  <div class="top">
    <div class="row dv">
      <div class="seg" role="tablist" aria-label="Data view">
        <button role="tab" aria-selected={shared.search.dataView === 'alerts'} class:on={shared.search.dataView === 'alerts'} onclick={() => (shared.search.dataView = 'alerts')}>Hayabusa detections</button>
        <button role="tab" aria-selected={shared.search.dataView === 'events'} class:on={shared.search.dataView === 'events'} onclick={() => (shared.search.dataView = 'events')}>Raw events</button>
      </div>
      {#if shared.search.dataView === 'alerts'}
        <span class="mut small">KQL or Lucene over every column of Hayabusa's timeline and every event field. Right-click a result to mark it.</span>
      {/if}
    </div>
  </div>

  {#if shared.search.dataView === 'events'}
    <div class="raw"><RawSearch /></div>
  {:else if surrounding}
    <div class="surr">
      <div class="row bar">
        <button class="btn small" onclick={() => { surrounding = null; sur = null; tab.params = {}; }}>← Back to the search</button>
        <h2>Surrounding events</h2>
        {#if anchor}<span class="mut">of <b>{anchor.RuleTitle}</b> on {anchor.Host} at {fmtTs(anchor.ts, prefs.tz)}</span>{/if}
        <div class="spacer"></div>
        <label class="inline small"><input type="checkbox" bind:checked={surrounding.sameHost} /> same computer only</label>
        <button class="btn small" onclick={() => (surrounding!.after += 10)}>Load 10 newer</button>
        <button class="btn small" onclick={() => (surrounding!.before += 10)}>Load 10 older</button>
      </div>
      {#if sur}
        <ResultsTable total={sur.rows.length} rows={surRows} need={() => {}} {columns} {fields} hl={highlighter([])} onsort={() => {}} oncolumns={setColumns} onfilter={filter} onexists={exists} onsurrounding={(id) => (surrounding = { id, before: 10, after: 10, sameHost: surrounding?.sameHost ?? false })} anchorId={surrounding.id} />
      {:else if !surFailed}<div class="empty">Loading…</div>{/if}
      {#if surFailed}<NoAnswer failed={surFailed} onretry={loadSurrounding} note={sur ? 'What is listed is the state before.' : ''} />{/if}
    </div>
  {:else}
    <div class="qwrap">
      <QueryBar {fields} onsubmit={submit} />
      <FilterBar {fields} />
      {#if shared.search.ids}
        <div class="banner small">Showing only the {fmtNum(shared.search.ids.length)} detections of: <b>{shared.search.idsLabel || 'a drill-down'}</b> <button class="btn small" onclick={() => { shared.search.ids = null; shared.search.idsLabel = ''; }}>Show all detections</button></div>
      {/if}
      {#if error}
        <div class="banner err small" role="alert">⚠ {error.message}{#if error.suggestion} <button class="btn small" onclick={() => (shared.search.query = error.suggestion)}>Use <span class="mono">{error.suggestion}</span></button>{/if}</div>
      {/if}
      {#each hints as h}
        <div class="banner small">ⓘ {h.message} {#if h.suggestion}<button class="btn small" onclick={() => (shared.search.query = h.suggestion)}>Use <span class="mono">{h.suggestion}</span></button>{/if}</div>
      {/each}
    </div>
    <div class="histw"><Histogram {hist} {total} {loading} none={!!failed} onrange={(a, b) => setRange(a, b)} /></div>
    <div class="tools row">
      <button class="btn small ghost" onclick={() => (sidebar = !sidebar)} aria-pressed={sidebar} title="Show or hide the field list">{sidebar ? '◧ Hide fields' : '◨ Fields'}</button>
      {#if shared.selection.length}
        <span class="chip selchip">{fmtNum(shared.selection.length)} selected</span>
        <button class="btn small primary" onclick={markSelected}>Mark selected…</button>
        <button class="btn small ghost" onclick={() => (shared.selection = [])}>Clear selection</button>
      {/if}
      {#if total && !all}<button class="btn small ghost" onclick={selectAll} title="Select every result of this search, also those further down, to mark them together [Ctrl+A]" data-testid="search-all">Select all {fmtNum(total)} results</button>{/if}
      {#if total}<button class="btn small ghost" onclick={markAll} title="Mark or add every result of this search">Mark all results…</button>{/if}
      <div class="spacer"></div>
      <span class="mut small">{took ? `${took} ms` : ''}{nMarks ? ` · ${fmtNum(nMarks)} marked in the case` : ''}</span>
      <button class="btn small" onclick={() => setColumns([...prefs.columns])} title="Back to the default columns">Reset columns</button>
      <button class="btn small" onclick={exportMenu} disabled={!total} data-testid="export-btn">Export ▾</button>
    </div>
    <div class="main" class:nofields={!sidebar}>
      {#if sidebar}<FieldList {fields} {columns} request={request} ontoggle={toggleColumn} {total} />{/if}
      {#if failed}<NoAnswer {failed} onretry={run} />{:else if total === null && !error}<Preparing />{:else}
      <ResultsTable total={total ?? 0} missing={(i) => gone.has(Math.floor(i / BLOCK))} {rows} {need} {columns} {fields} {hl} onsort={sort} oncolumns={setColumns} onfilter={filter} onexists={exists} onsurrounding={(id) => { surrounding = { id, before: 10, after: 10, sameHost: false }; }} {loading} resetKey={shown} request={asked} onall={selectAll} {all} />
      {/if}
    </div>
  {/if}
</div>

<style>
  .sv { display: flex; flex-direction: column; gap: 6px; min-height: 0; min-width: 0; }
  .top .dv { gap: 10px; }
  .seg { display: inline-flex; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; }
  .seg button { background: var(--panel2); border: 0; padding: 3px 11px; cursor: pointer; font-size: 12px; }
  .seg button + button { border-left: 1px solid var(--line2); }
  .seg button.on { background: var(--accent); color: var(--accent-fg); font-weight: 600; }
  .qwrap { display: grid; gap: 5px; }
  .histw { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: 4px 8px 2px; }
  .tools { gap: 6px; }
  .selchip { background: var(--sel); font-weight: 600; }
  .main { flex: 1; min-height: 0; display: grid; grid-template-columns: 250px minmax(0, 1fr); gap: 8px; }
  .main.nofields { grid-template-columns: minmax(0, 1fr); }
  .main > :global(*) { min-height: 0; }
  .raw { flex: 1; min-height: 0; display: flex; flex-direction: column; }
  .raw > :global(*) { flex: 1; min-height: 0; }
  .surr { flex: 1; min-height: 0; display: flex; flex-direction: column; gap: 8px; }
  .surr > :global(.rt) { flex: 1; }
  .bar { gap: 10px; }
</style>
