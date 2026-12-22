<script lang="ts">
  // Left half of the Hayabusa Timeline page: every detection (all levels) in the global time range, filterable
  // by level, computer, tactic and rule, with a search box (KQL). Virtual list. Right-click marks; double-click or
  // drag onto the timeline adds; marked detections show their phase colour.
  import { untrack } from 'svelte';
  import { app, prefs, shared, inv, discover, tzOffset, openWindow, toast } from '../../lib/state.svelte';
  import { alertMenu, mark } from '../../lib/marking';
  import { fmtTs, fmtNum, sev, phaseColor, inkOn, verdictOf, threatName, SEV } from '../../lib/format';

  const ROW = 32;
  const BLOCK = 200;
  const L = shared.inv.list;
  let total: number | null = $state(null);
  let rows: Record<number, any> = $state({});
  let blocks = new Set<number>();
  let err = $state('');
  let loading = $state(false);
  let hosts: string[] = $state([]);
  let tactics: string[] = $state([]);
  let rules: string[] = $state([]);
  let order = $state<'asc' | 'desc'>('asc');
  let scroller: HTMLDivElement | undefined = $state();
  let scrollTop = $state(0);
  let viewH = $state(500);
  let lastClick = -1;
  let qDraft = $state(untrack(() => shared.inv.list.q));

  const request = $derived.by(() => {
    const filters: any[] = shared.search.filters.filter((p) => p.pinned && !p.disabled).map((p) => ({ field: p.field, op: p.op, value: p.value, values: p.values ?? [], negate: p.negate }));
    const l = shared.inv.list;
    if (l.levels.length && l.levels.length < 5) filters.push({ field: 'Level', op: 'is_one_of', values: l.levels.map((n) => SEV[n].name), value: '', negate: false });
    if (l.computer) filters.push({ field: 'Host', op: 'is', value: l.computer, negate: false });
    if (l.tactic) filters.push({ field: 'MitreTactics', op: 'is', value: l.tactic, negate: false });
    if (l.rule) filters.push({ field: 'RuleTitle', op: 'is', value: l.rule, negate: false });
    if (l.onlyMarked) filters.push({ field: 'query', op: 'query', value: 'Phase:* or Verdict:* or OnTimeline:true or Note:*', negate: false });
    return { query: l.q, lang: 'kql', filters, from_ts: shared.range.from, to_ts: shared.range.to, sort_field: '', sort_dir: order, tz_offset_min: tzOffset() };
  });

  async function loadOptions() {
    try {
      const [h, t, r] = await Promise.all([
        discover('discover.values', { field: 'Host', prefix: '', limit: 5000 }),
        discover('discover.values', { field: 'MitreTactics', prefix: '', limit: 5000 }),
        discover('discover.values', { field: 'RuleTitle', prefix: '', limit: 5000 }),
      ]);
      hosts = h.values.map((v: any) => v.value);
      tactics = t.values.map((v: any) => v.value);
      rules = r.values.map((v: any) => v.value);
    } catch {
      /* index building: options come later */
    }
  }
  $effect(() => {
    void app.dataVersion; void app.status?.case?.dir;
    untrack(loadOptions);
  });

  let seq = 0;
  async function run() {
    const my = ++seq;
    loading = true;
    try {
      const r = await discover('discover.search', { ...$state.snapshot(request), offset: 0, limit: BLOCK });
      if (my !== seq) return;
      if (r.error) {
        err = r.error.message;
        loading = false;
        return;
      }
      err = '';
      total = r.total;
      const map: Record<number, any> = {};
      r.rows.forEach((x: any, i: number) => (map[i] = x));
      rows = map;
      blocks = new Set([0]);
      if (scroller) scroller.scrollTop = 0;
      scrollTop = 0;
    } catch (e) {
      if (my === seq) err = String(e);
    }
    if (my === seq) loading = false;
  }
  $effect(() => {
    void JSON.stringify(request); void app.dataVersion;
    untrack(run);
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

  const selected = $derived(new Set(shared.selection));
  function click(i: number, e: MouseEvent) {
    const r = rows[i];
    if (!r) return;
    if (e.shiftKey && lastClick >= 0) {
      const ids = new Set(shared.selection);
      for (let k = Math.min(lastClick, i); k <= Math.max(lastClick, i); k++) if (rows[k]) ids.add(rows[k].id);
      shared.selection = [...ids];
    } else if (e.ctrlKey || e.metaKey) {
      shared.selection = selected.has(r.id) ? shared.selection.filter((x) => x !== r.id) : [...shared.selection, r.id];
    } else {
      shared.selection = [r.id];
    }
    lastClick = i;
  }
  function toggleLevel(n: number) {
    const l = shared.inv.list.levels;
    shared.inv.list.levels = l.includes(n) ? l.filter((x) => x !== n) : [...l, n].sort();
  }
  function dragStart(e: DragEvent, i: number) {
    const r = rows[i];
    if (!r || !e.dataTransfer) return;
    const ids = selected.has(r.id) && shared.selection.length > 1 ? shared.selection : [r.id];
    e.dataTransfer.setData('application/x-hg-alerts', JSON.stringify(ids));
    e.dataTransfer.setData('text/plain', `${ids.length} detection(s)`);
    e.dataTransfer.effectAllowed = 'copy';
  }
  /** Delete: the selected detections leave the timeline. */
  function keys(e: KeyboardEvent) {
    if (e.key !== 'Delete') return;
    const ids = shared.selection.filter((id) => (inv.marks[id]?.on_timeline ?? 0) > 0);
    if (!ids.length) return;
    e.preventDefault();
    mark(ids, { timeline: 'remove' }, ids.length === 1 ? 'Removed from the timeline' : `Removed ${ids.length} detections from the timeline`);
  }
  async function addSelected() {
    if (!shared.selection.length) return toast('Select detections first (click, Ctrl+click, Shift+click)');
    await mark([...shared.selection], { timeline: 'add' }, `${shared.selection.length} detection(s) added to the timeline`);
  }
  void L;
</script>

<div class="al">
  <div class="hd">
    <h3>Alerts</h3>
    <span class="mut small" data-testid="list-count">{total === null ? '…' : `${fmtNum(total)} in range`}{loading ? ' · loading' : ''}</span>
    <div class="spacer"></div>
    <button class="btn small ghost" onclick={() => (order = order === 'asc' ? 'desc' : 'asc')} title="Order by time">{order === 'asc' ? 'Oldest first ▲' : 'Newest first ▼'}</button>
    {#if !app.detached}<button class="btn small ghost" onclick={() => openWindow('investigation', 'list')} title="Open the alert list in a separate window" aria-label="Open the alert list in a new window">⧉</button>{/if}
  </div>
  <div class="flt">
    <input type="search" class="q" placeholder="Search (KQL), e.g. EventID:4624 or mimikatz" bind:value={qDraft} onkeydown={(e) => { if (e.key === 'Enter') shared.inv.list.q = qDraft; }} onblur={() => (shared.inv.list.q = qDraft)} aria-label="Search the alert list" />
    <div class="lv" role="group" aria-label="Levels">
      {#each [5, 4, 3, 2, 1] as n}
        <button class="lvb" class:on={!shared.inv.list.levels.length || shared.inv.list.levels.includes(n)} style="--c:{SEV[n].color}" onclick={() => toggleLevel(n)} aria-pressed={!shared.inv.list.levels.length || shared.inv.list.levels.includes(n)} title="Show {SEV[n].name}">{SEV[n].short}</button>
      {/each}
    </div>
    <select bind:value={shared.inv.list.computer} aria-label="Computer"><option value="">All computers</option>{#each hosts as h}<option value={h}>{h}</option>{/each}</select>
    <select bind:value={shared.inv.list.tactic} aria-label="Tactic"><option value="">All tactics</option>{#each tactics as t}<option value={t}>{t}</option>{/each}</select>
    <select bind:value={shared.inv.list.rule} aria-label="Rule" class="rule"><option value="">All rules</option>{#each rules as r}<option value={r}>{r}</option>{/each}</select>
    <label class="inline small"><input type="checkbox" bind:checked={shared.inv.list.onlyMarked} /> only marked</label>
  </div>
  {#if shared.selection.length}
    <div class="selbar small"><b>{shared.selection.length}</b> selected <button class="btn small primary" onclick={addSelected}>Add to timeline</button><button class="btn small ghost" onclick={() => (shared.selection = [])}>Clear</button><span class="mut">· right-click for phases and verdicts</span></div>
  {/if}
  {#if err}<div class="banner err small">{err}</div>{/if}
  <div class="list" bind:this={scroller} onscroll={() => (scrollTop = scroller?.scrollTop ?? 0)} role="listbox" aria-label="Detections" aria-multiselectable="true" tabindex="0" onkeydown={keys}>
    <div style="height:{(total ?? 0) * ROW}px;position:relative">
      {#each visible as i (i)}
        {@const r = rows[i]}
        {@const m = r ? inv.marks[r.id] : undefined}
        {@const pc = m?.phase ? phaseColor(m.phase, prefs.phases, prefs.theme) : ''}
        <!-- svelte-ignore a11y_click_events_have_key_events -->
        <div class="it" class:sel={r && selected.has(r.id)} style="top:{i * ROW}px;{pc ? `box-shadow: inset 4px 0 0 ${pc}` : ''}" role="option" aria-selected={r ? selected.has(r.id) : false} tabindex="-1"
          draggable={!!r} ondragstart={(e) => dragStart(e, i)}
          onclick={(e) => click(i, e)} ondblclick={() => r && mark([r.id], { timeline: 'add' }, 'Detection added to the timeline')}
          oncontextmenu={(e) => { if (!r) return; if (!selected.has(r.id)) shared.selection = [r.id]; alertMenu(e, r); }}>
          {#if r}
            <span class="t mono">{fmtTs(r.ts, prefs.tz, false).slice(5, 19)}</span>
            <span class="lvl" style="background:{sev(r.LevelNum).color};color:{sev(r.LevelNum).text}">{sev(r.LevelNum).short}</span>
            <span class="h mono" title={r.Computer}>{r.Host}</span>
            {@const threat = prefs.threats ? threatName(r.Details, r.AllFieldInfo) : ''}
            <span class="ti" title="{r.RuleTitle}{threat ? ` · ${threat}` : ''}">{#if m?.phase}<span class="pb" style="background:{pc};color:{inkOn(pc)}">{m.phase}</span>{/if}{#if threat}<span class="thr">{threat}</span> {/if}{r.RuleTitle}</span>
            <span class="mk">{#if m?.verdict}<span title={verdictOf(m.verdict)?.label}>{verdictOf(m.verdict)?.icon}</span>{/if}{#if m?.on_timeline}<span class="on" title="On the timeline">◆</span>{/if}</span>
          {:else}<span class="mut small">loading…</span>{/if}
        </div>
      {/each}
    </div>
    {#if total === 0}<div class="empty">No detections with these filters in the time range.</div>{/if}
  </div>
  <div class="mut small foot">Click to select · Ctrl/Shift+click for more · double-click or drag onto the timeline to add · right-click to mark</div>
</div>

<style>
  .al { display: flex; flex-direction: column; gap: 6px; min-height: 0; min-width: 0; height: 100%; }
  .hd { display: flex; gap: 8px; align-items: center; }
  .flt { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
  .q { flex: 1 1 220px; min-width: 160px; }
  .rule { max-width: 220px; }
  .lv { display: inline-flex; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; }
  .lvb { border: 0; background: var(--panel2); padding: 2px 7px; font-size: 11px; cursor: pointer; color: var(--mut); border-left: 3px solid transparent; }
  .lvb.on { color: var(--fg); border-left-color: var(--c); font-weight: 600; }
  .selbar { display: flex; gap: 6px; align-items: center; background: var(--sel); padding: 3px 8px; border-radius: var(--radius); }
  .list { flex: 1; min-height: 0; overflow: auto; border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel); outline: none; }
  .list:focus-visible { box-shadow: 0 0 0 2px var(--focus); }
  .it { position: absolute; left: 0; right: 0; height: 32px; display: grid; grid-template-columns: 104px 40px minmax(60px, 120px) minmax(0, 1fr) 30px; gap: 6px; align-items: center; padding: 0 8px 0 10px; border-bottom: 1px solid var(--line); font-size: 12px; cursor: default; user-select: none; }
  .it:hover { background: var(--hover); }
  .it.sel { background: var(--sel); }
  .t { color: var(--fg2); font-size: 11px; }
  .lvl { text-align: center; border-radius: 3px; font-size: 10px; font-weight: 700; line-height: 16px; min-width: 0; }
  .h { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 11px; color: var(--fg2); }
  .ti { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .pb { font-size: 10px; font-weight: 700; border-radius: 3px; padding: 1px 5px; margin-right: 5px; }
  .thr { color: var(--bad); font-weight: 600; }
  .mk { text-align: right; font-weight: 700; }
  .on { color: var(--accent); font-size: 10px; margin-left: 3px; }
  .foot { padding: 0 2px; }
</style>
