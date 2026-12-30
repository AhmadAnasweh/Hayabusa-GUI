<script lang="ts">
  // Left half of the Hayabusa Timeline page: every detection (all levels) in the global time range, filterable
  // by level, computer, tactic and rule, with a search box (KQL). Virtual list. Hold the mouse and pull over rows to
  // select them; right-click, A, the + of a row or a drag onto the timeline adds them; a double click opens the details.
  import { untrack, tick } from 'svelte';
  import { app, prefs, shared, selected as selectedIds, inv, discover, tzOffset, openWindow, tinyNote, openDetail, caseDir } from '../../lib/state.svelte';
  import { alertMenu, mark, phaseMenu, byKeys } from '../../lib/marking';
  import { pullRows, idsBetween, selectAllOf, selectStretch } from '../../lib/pull.svelte';
  import AddButton from '../AddButton.svelte';
  import { fmtTs, fmtNum, sev, phaseColor, inkOn, verdictOf, threatName, SEV } from '../../lib/format';
  import { keyOf } from '../../lib/keys';
  import { brief } from '../../lib/keydata';
  import NoAnswer from '../NoAnswer.svelte';
  import Preparing from '../Preparing.svelte';
  import { failure } from '../../lib/api';
  import type { Failure } from '../../lib/api';

  /** in a narrow list a row has two lines: the rule and what was run stay readable */
  let listW = $state(700);
  const two = $derived(listW < 620);
  const ROW = $derived(two ? 48 : 32);
  const BLOCK = 200;
  const L = shared.inv.list;
  let total: number | null = $state(null);
  let rows: Record<number, any> = $state({});
  let blocks = new Set<number>();
  let err = $state('');
  /** no answer: nothing of the list before is left standing */
  let failed = $state<Failure | null>(null);
  let gone = $state.raw(new Set<number>());
  let loading = $state(false);
  let hosts: string[] = $state([]);
  let tactics: string[] = $state([]);
  let rules: string[] = $state([]);
  let order = $state<'asc' | 'desc'>('asc');
  let scroller: HTMLDivElement | undefined = $state();
  let scrollTop = $state(0);
  let viewH = $state(500);
  let lastClick = -1;
  let cursor = $state(-1);
  /** the row under the mouse */
  let over = $state(-1);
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
    void app.dataVersion; void caseDir();
    untrack(loadOptions);
  });

  let seq = 0;
  /** the question behind the rows on screen: the same one again (a change in another window) leaves the list where it is */
  let shown = '';
  async function run() {
    const my = ++seq;
    loading = true;
    failed = null;
    try {
      const req = $state.snapshot(request), key = JSON.stringify(req);
      const r = await discover('discover.search', { ...req, offset: 0, limit: BLOCK });
      if (my !== seq) return;
      if (r.error) {
        err = r.error.message;
        loading = false;
        return;
      }
      err = '';
      total = r.total;
      const map: Record<number, any> = {};
      const same = key === shown;
      shown = key;
      if (same) for (const i of visible) if (rows[i] && i < total!) map[i] = rows[i]; // until they are read again, below
      r.rows.forEach((x: any, i: number) => (map[i] = x));
      rows = map;
      blocks = new Set([0]);
      gone = new Set();
      if (same) need(first, last);
      else {
        cursor = -1; // a place in the list before
        lastClick = -1;
        if (scroller) scroller.scrollTop = 0;
        scrollTop = 0;
      }
    } catch (e) {
      if (my === seq) {
        shown = '';
        failed = failure(e);
        err = '';
        total = null;
        rows = {};
        blocks = new Set();
      }
    }
    if (my === seq) loading = false;
  }
  $effect(() => {
    void JSON.stringify(request); void app.dataVersion;
    untrack(run);
  });
  function need(from: number, to: number) {
    if (!shown) return;
    for (let k = Math.floor(from / BLOCK); k <= Math.floor(Math.max(from, to - 1) / BLOCK); k++) {
      if (blocks.has(k)) continue;
      blocks.add(k);
      const my = seq;
      discover('discover.search', { ...JSON.parse(shown), offset: k * BLOCK, limit: BLOCK })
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
    const ro = new ResizeObserver(() => {
      viewH = el.clientHeight;
      if (Math.abs(el.clientWidth - listW) < 1) return;
      // the row on top stays on top when the rows change their height
      const at = el.scrollTop / ROW;
      const before = ROW;
      listW = el.clientWidth;
      if (ROW !== before) void tick().then(() => { el.scrollTop = at * ROW; });
    });
    ro.observe(el);
    return () => ro.disconnect();
  });

  const selected = $derived(selectedIds());
  const stretch = { idAt: (i: number) => rows[i]?.id, idsIn: (a: number, b: number) => idsBetween(JSON.parse(shown), a, b) };
  const pull = pullRows({ el: () => scroller, row: () => ROW, total: () => total ?? 0, ...stretch });
  function selectAll() {
    const of = shown;
    if (total && of) void selectAllOf(JSON.parse(of), total, () => of === shown);
  }
  // what is under the mouse changes without the mouse too: another filter, another window
  $effect(() => {
    if (over < 0) return;
    const r = rows[over];
    untrack(() => (app.hover = r ? { id: r.id, row: r } : null));
  });
  function click(i: number, e: MouseEvent) {
    const r = rows[i];
    if (!r || pull.pulled()) return;
    cursor = i;
    if (e.shiftKey && lastClick >= 0) {
      void selectStretch(stretch, lastClick, i);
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
  /** Arrows move, Enter opens the details, Ctrl+A selects all; Delete: the selected detections leave the timeline. */
  function keys(e: KeyboardEvent) {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      byKeys();
      scroller?.focus({ preventScroll: true }); // the row that was clicked goes away when the list scrolls, and the keyboard with it
      cursor = Math.max(0, Math.min((total ?? 1) - 1, cursor + (e.key === 'ArrowDown' ? 1 : -1)));
      if (rows[cursor]) shared.selection = [rows[cursor].id];
      lastClick = cursor;
      const y = cursor * ROW;
      if (scroller && (y < scroller.scrollTop || y + ROW > scroller.scrollTop + viewH)) scroller.scrollTop = Math.max(0, y - viewH / 2);
      e.preventDefault();
      return;
    }
    if (e.key === 'Enter' && rows[cursor]) {
      openDetail({ type: 'alert', id: rows[cursor].id });
      e.preventDefault();
      return;
    }
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && keyOf(e).toLowerCase() === 'a') {
      void selectAll();
      e.preventDefault();
      return;
    }
    if (e.key !== 'Delete') return;
    const ids = shared.selection.filter((id) => (inv.marks[id]?.on_timeline ?? 0) > 0);
    if (!ids.length) return;
    e.preventDefault();
    mark(ids, { timeline: 'remove' }, ids.length === 1 ? 'Removed from the timeline' : `Removed ${ids.length} detections from the timeline`);
  }
  async function addSelected() {
    if (!shared.selection.length) return tinyNote('Select alerts first');
    await mark([...shared.selection], { timeline: 'add' }, `${shared.selection.length} detection(s) added to the timeline`);
  }
  void L;
</script>

<div class="al">
  <div class="hd">
    <h3>Alerts</h3>
    <span class="mut small" data-testid="list-count">{failed ? 'no answer' : total === null ? '…' : `${fmtNum(total)} in range`}</span>
    <div class="spacer"></div>
    <button class="btn small ghost" disabled={!total} onclick={selectAll} title="Select every alert of this list, also those further down [Ctrl+A]" data-testid="list-all">Select all</button>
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
  <!-- always there: when it came and went with the selection it pushed the list down under the mouse, a double click
       opened another alert and a pull lost its first row -->
  <div class="selbar small" class:none={!shared.selection.length} data-testid="list-selbar">
    {#if shared.selection.length}
      <b>{fmtNum(shared.selection.length)}</b> selected <button class="btn small primary" onclick={addSelected} title="Onto the timeline without a phase [A]">Add to timeline</button><button class="btn small" onclick={(e) => phaseMenu(e, [...shared.selection])} title="Onto the timeline with an attack phase [Shift+A]">With a phase ▾</button><button class="btn small ghost" onclick={() => (shared.selection = [])} title="Clear the selection [Esc]">Clear</button>
    {:else}<span class="mut">Hold the mouse and pull over alerts to select them</span>{/if}
  </div>
  {#if err}<div class="banner err small">{err}</div>{/if}
  {#if failed}<NoAnswer {failed} onretry={run} />{/if}
  <div class="list" class:at={cursor >= 0} class:dim={loading && total !== null} bind:this={scroller} onscroll={() => (scrollTop = scroller?.scrollTop ?? 0)} onmouseleave={() => { over = -1; app.hover = null; }} role="listbox" aria-label="Detections" aria-multiselectable="true" tabindex="0" onkeydown={keys}>
    <div style="height:{(total ?? 0) * ROW}px;position:relative">
      {#each visible as i (i)}
        {@const r = rows[i]}
        {@const m = r ? inv.marks[r.id] : undefined}
        {@const pc = m?.phase ? phaseColor(m.phase, prefs.phases, prefs.theme) : ''}
        <!-- svelte-ignore a11y_click_events_have_key_events -->
        <div class="it" class:two class:sel={r && selected.has(r.id)} class:cur={cursor === i} data-id={r?.id} style="top:{i * ROW}px;{pc ? `box-shadow: inset 4px 0 0 ${pc}` : ''}" role="option" aria-selected={r ? selected.has(r.id) : false} tabindex="-1"
          draggable={!!r && shared.selection.length > 1 && selected.has(r.id)} ondragstart={(e) => dragStart(e, i)}
          onpointerdown={(e) => pull.down(e, i)} onmouseenter={() => (over = i)}
          onclick={(e) => click(i, e)} ondblclick={() => r && openDetail({ type: 'alert', id: r.id })}
          oncontextmenu={(e) => { if (!r) return; if (!selected.has(r.id)) shared.selection = [r.id]; alertMenu(e, r); }}>
          {#if r}
            <span class="t mono">{fmtTs(r.ts, prefs.tz, false).slice(5, 19)}</span>
            <span class="lvl" style="background:{sev(r.LevelNum).color};color:{sev(r.LevelNum).text}">{sev(r.LevelNum).short}</span>
            <span class="h mono" title={r.Computer}>{r.Host}</span>
            {@const threat = prefs.threats ? threatName(r.Details, r.AllFieldInfo) : ''}
            {@const what = brief(r.Details, r.AllFieldInfo)}
            <span class="ti" title="{m?.phase ? `${m.phase} · ` : ''}{r.RuleTitle}{threat ? ` · ${threat}` : ''}{what ? `\n${what.slice(0, 700)}` : ''}">{#if m?.phase && !two}<span class="pb" style="background:{pc};color:{inkOn(pc)}">{m.phase}</span>{/if}{#if threat}<span class="thr">{threat}</span> {/if}{r.RuleTitle}{#if what}<span class="wh mono">{what.slice(0, 260)}</span>{/if}</span>
            <span class="mk">{#if m?.verdict}<span title={verdictOf(m.verdict)?.label}>{verdictOf(m.verdict)?.icon}</span>{/if}<AddButton row={r} /></span>
          {:else}<span class="mut small">{gone.has(Math.floor(i / BLOCK)) ? 'no answer (blocked by the antivirus, or an error)' : 'loading…'}</span>{/if}
        </div>
      {/each}
    </div>
    {#if total === 0}<div class="empty">No detections with these filters in the time range.</div>{:else if total === null && !failed && !err}<Preparing />{/if}
  </div>
  <div class="mut small foot">Right-click or <b>A</b>: add to the timeline (<b>Shift+A</b>: with a phase) · double-click: details</div>
</div>

<style>
  .al { display: flex; flex-direction: column; gap: 6px; min-height: 0; min-width: 0; height: 100%; }
  .hd { display: flex; gap: 4px 8px; align-items: center; flex-wrap: wrap; }
  .flt { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
  .q { flex: 1 1 220px; min-width: 160px; }
  .rule { max-width: 220px; }
  .lv { display: inline-flex; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; }
  .lvb { border: 0; background: var(--panel2); padding: 2px 7px; font-size: 11px; cursor: pointer; color: var(--mut); border-left: 3px solid transparent; }
  .lvb.on { color: var(--fg); border-left-color: var(--c); font-weight: 600; }
  .selbar { display: flex; flex-wrap: wrap; gap: 4px 6px; align-items: center; background: var(--sel); padding: 3px 8px; border-radius: var(--radius); height: 30px; overflow: hidden; }
  .selbar.none { background: none; border: 1px dashed var(--line); }
  .list { flex: 1; min-height: 0; overflow: auto; border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel); outline: none; }
  .list:focus-visible:not(.at) { box-shadow: 0 0 0 2px var(--focus); } /* else the marked row shows where the keys are */
  .list.dim { opacity: .75; transition: opacity .2s .35s; }
  .it.cur { outline: 1px solid color-mix(in srgb, var(--accent) 60%, transparent); outline-offset: -1px; }
  .it { position: absolute; left: 0; right: 0; height: 32px; display: grid; grid-template-columns: 104px 40px minmax(60px, 120px) minmax(0, 1fr) 40px; gap: 6px; align-items: center; padding: 0 8px 0 10px; border-bottom: 1px solid var(--line); font-size: 12px; cursor: default; user-select: none; }
  .it:hover { background: var(--hover); }
  .it.sel { background: var(--sel); }
  /* two lines: when, how bad, where; then what */
  .it.two { height: 48px; grid-template-columns: 104px 40px minmax(0, 1fr) 40px; grid-template-rows: 20px 20px; row-gap: 0; align-content: center; }
  .it.two .ti { grid-column: 1 / -1; grid-row: 2; }
  .wh { color: var(--mut); font-size: 11px; margin-left: 9px; }
  .t { color: var(--fg2); font-size: 11px; }
  .lvl { text-align: center; border-radius: 3px; font-size: 10px; font-weight: 700; line-height: 16px; min-width: 0; }
  .h { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 11px; color: var(--fg2); }
  .ti { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .pb { font-size: 10px; font-weight: 700; border-radius: 3px; padding: 1px 5px; margin-right: 5px; }
  .thr { color: var(--bad); font-weight: 600; }
  .mk { display: flex; justify-content: flex-end; align-items: center; gap: 4px; font-weight: 700; }
  .foot { padding: 0 2px; }
</style>
