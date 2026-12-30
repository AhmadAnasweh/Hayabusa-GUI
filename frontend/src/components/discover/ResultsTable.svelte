<script lang="ts">
  // Results table of the Search page. Virtual: only the rows on screen exist, so it scrolls through 650,000
  // results as smoothly as through 50 (rows come from the server in blocks as you scroll). Columns can be sorted,
  // dragged to reorder, resized and removed; rows expand inline (Table / JSON); right-click marks detections.
  import { tick, untrack } from 'svelte';
  import { app, prefs, shared, selected as selectedIds, inv, showMenu, openDetail, copyColumnItems, useTab } from '../../lib/state.svelte';
  import type { MenuItem } from '../../lib/state.svelte';
  import { alertMenu, byKeys } from '../../lib/marking';
  import { keyOf, forPage } from '../../lib/keys';
  import { pullRows, idsBetween, selectStretch } from '../../lib/pull.svelte';
  import AddButton from '../AddButton.svelte';
  import { fmtTs, sev, phaseColor, verdictOf, fmtNum, inkOn, threatName } from '../../lib/format';
  import { fieldValue, cellText } from '../../lib/discover';
  import type { Field } from '../../lib/discover';
  import DocView from './DocView.svelte';
  import HowTo from '../HowTo.svelte';

  interface Props {
    total: number;
    rows: Record<number, any>;
    need: (from: number, to: number) => void;
    columns: string[];
    fields: Field[];
    hl: (field: string, text: string) => { t: string; hit: boolean }[];
    onsort: (field: string) => void;
    oncolumns: (cols: string[]) => void;
    onfilter: (f: string, v: string, negate: boolean) => void;
    onexists: (f: string) => void;
    onsurrounding: (id: number) => void;
    anchorId?: number | null;
    loading?: boolean;
    /** rows whose answer did not come */
    missing?: (i: number) => boolean;
    /** changes with the search request: expanded rows and the cursor belong to one result */
    resetKey?: string;
    /** the search behind the rows: "copy all values" of a column reads every result, not only the loaded rows */
    request?: any;
    /** selects every result of the search, also those that were never loaded; without it the rows are all there is */
    onall?: () => void;
    /** every result is selected */
    all?: boolean;
  }
  let { total, rows, need, columns, fields, hl, onsort, oncolumns, onfilter, onexists, onsurrounding, anchorId = null, loading = false, missing = () => false, resetKey = '', request = null, onall, all = false }: Props = $props();
  const tab = useTab()!;

  const ROW = 30;
  const HEAD = 31;
  const DEFAULT_W: Record<string, number> = { Level: 92, Computer: 170, Host: 150, RuleTitle: 320, EventID: 76, RecordID: 90, MitreTactics: 160, MitreTags: 150, Details: 460, Channel: 170, Phase: 140, Verdict: 110, Note: 220 };
  const width = (c: string) => shared.search.widths[c] ?? DEFAULT_W[c] ?? 180;
  const gridCols = $derived(`34px 22px 40px 196px ${columns.map((c) => `${width(c)}px`).join(' ')} minmax(40px, 1fr)`);
  const sortable = (c: string) => c === 'Timestamp' || fields.find((f) => f.name === c)?.sortable;

  let scroller: HTMLDivElement | undefined = $state();
  let scrollTop = $state(0);
  let viewH = $state(600);
  /** visible width of the table: an expanded row's details stay inside it however long a value is */
  let viewW = $state(1000);
  let expanded = $state<Record<number, number>>({}); // row index -> measured height of its detail
  let cursor = $state(-1);
  let lastClick = -1;
  /** the row under the mouse */
  let over = $state(-1);
  // what is under the mouse changes without the mouse too: another search, another window
  $effect(() => {
    if (over < 0) return;
    const r = rows[over];
    untrack(() => (app.hover = r ? { id: r.id, row: r } : null));
  });

  // Another search begins at the top (also with the same number of hits: its row 0 is another detection). The same one with more or
  // fewer hits, because something was marked, stays where it is; its rows close, they may have moved.
  const resultKey = $derived(resetKey || String(total));
  $effect(() => {
    void resultKey; void total;
    expanded = {};
  });
  $effect(() => {
    void resultKey;
    cursor = -1;
    lastClick = -1;
    if (scroller) scroller.scrollTop = 0;
    scrollTop = 0;
  });

  const extraBefore = (i: number) => {
    let s = 0;
    for (const [k, h] of Object.entries(expanded)) if (Number(k) < i) s += h;
    return s;
  };
  const totalH = $derived(total * ROW + Object.values(expanded).reduce((a, b) => a + b, 0) + 4);
  function indexAt(y: number): number {
    const ex = Object.entries(expanded).map(([k, h]) => [Number(k), h]).sort((a, b) => a[0] - b[0]);
    let extra = 0;
    for (const [k, h] of ex) {
      if (y < (k + 1) * ROW + extra) break;
      if (y < (k + 1) * ROW + extra + h) return k;
      extra += h;
    }
    return Math.max(0, Math.floor((y - extra) / ROW));
  }
  const first = $derived(Math.max(0, indexAt(scrollTop) - 8));
  const last = $derived(Math.min(total, indexAt(scrollTop + viewH) + 12));
  const visible = $derived(Array.from({ length: Math.max(0, last - first) }, (_, k) => first + k));
  $effect(() => {
    if (total > 0) need(first, last);
  });

  function onScroll() {
    if (scroller) scrollTop = scroller.scrollTop;
  }
  $effect(() => {
    const el = scroller;
    if (!el) return;
    const ro = new ResizeObserver(() => {
      viewH = el.clientHeight;
      viewW = el.clientWidth;
    });
    ro.observe(el);
    viewH = el.clientHeight;
    viewW = el.clientWidth;
    return () => ro.disconnect();
  });

  function toggleExpand(i: number) {
    if (expanded[i] !== undefined) {
      const e = { ...expanded };
      delete e[i];
      expanded = e;
    } else {
      expanded = { ...expanded, [i]: 260 };
    }
  }
  function measure(node: HTMLElement, i: number) {
    const ro = new ResizeObserver(() => {
      const h = node.offsetHeight;
      if (expanded[i] !== undefined && Math.abs(expanded[i] - h) > 1) expanded = { ...expanded, [i]: h };
    });
    ro.observe(node);
    return { destroy: () => ro.disconnect() };
  }

  // ---------- selection
  const selected = $derived(selectedIds());
  function toggleSel(i: number, e: MouseEvent | KeyboardEvent) {
    const r = rows[i];
    if (!r) return;
    if ('shiftKey' in e && e.shiftKey && lastClick >= 0) {
      void selectStretch(stretch, lastClick, i);
    } else {
      shared.selection = selected.has(r.id) ? shared.selection.filter((x) => x !== r.id) : [...shared.selection, r.id];
    }
    lastClick = i;
  }
  // hold the mouse and pull over rows: they are selected (inside one row it selects text, as always)
  const stretch = { idAt: (i: number) => rows[i]?.id, idsIn: async (a: number, b: number) => (request ? idsBetween($state.snapshot(request), a, b) : []) };
  const pull = pullRows({ el: () => scroller, row: ROW, top: HEAD, text: true, total: () => total, ...stretch, at: (y) => indexAt(y - scroller!.getBoundingClientRect().top + scroller!.scrollTop - HEAD) });
  function rowClick(i: number, e: MouseEvent) {
    if (pull.pulled()) return;
    cursor = i;
    if (e.ctrlKey || e.metaKey || e.shiftKey) {
      toggleSel(i, e);
      e.preventDefault();
    }
  }
  // the check box in the header is "all": every result, not the rows on the screen
  const isSel = (i: number) => !!rows[i] && selected.has(rows[i].id);
  const every = $derived(total > 0 && (all || (total <= 1000 && selected.size >= total && Array.from({ length: total }, (_, i) => i).every(isSel))));
  const some = $derived(!every && visible.some(isSel));
  function selectAll() {
    if (onall) onall();
    else shared.selection = Object.values(rows).filter(Boolean).map((r) => r.id);
  }
  function headBox(e: Event) {
    // the box shows what is selected, not what was pressed: the list of a large search takes a moment, and may not come
    const box = e.currentTarget as HTMLInputElement;
    if (every) shared.selection = [];
    else selectAll();
    box.checked = every;
    box.indeterminate = some;
  }
  function pageKey(e: KeyboardEvent) {
    if (app.view !== tab.view || !total || !(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey || keyOf(e).toLowerCase() !== 'a' || !forPage(e)) return;
    selectAll();
    e.preventDefault();
  }

  // ---------- columns: sort, drag to reorder, resize, remove
  let dragCol: string | null = null;
  let dropAt = $state<string | null>(null);
  function dropOn(target: string) {
    if (!dragCol || dragCol === target) return;
    const cols = columns.filter((c) => c !== dragCol);
    cols.splice(cols.indexOf(target), 0, dragCol);
    oncolumns(cols);
    dragCol = null;
    dropAt = null;
  }
  let resizing: { col: string; x0: number; w0: number } | null = null;
  function resizeDown(e: PointerEvent, col: string) {
    e.stopPropagation();
    e.preventDefault();
    (e.currentTarget as Element).setPointerCapture(e.pointerId);
    resizing = { col, x0: e.clientX, w0: width(col) };
  }
  function resizeMove(e: PointerEvent) {
    if (!resizing) return;
    const w = Math.max(50, Math.min(MAX_W, resizing.w0 + e.clientX - resizing.x0));
    shared.search.widths = { ...shared.search.widths, [resizing.col]: Math.round(w) };
  }
  function resizeUp() {
    resizing = null;
  }
  // ---------- width from the content (double-click on the line right of a column)
  // about 1,800 characters: long command lines too; what is longer still is in the expanded row
  const MAX_W = 12_000;
  let ctx: CanvasRenderingContext2D | null = null;
  /** The width at which the longest loaded value of the column (and its title) is readable in full. */
  function fitWidth(c: string): number {
    ctx ??= document.createElement('canvas').getContext('2d');
    if (!ctx || !scroller) return width(c);
    const css = getComputedStyle(scroller);
    const ui = css.fontFamily, mono = css.getPropertyValue('--mono') || 'monospace';
    ctx.font = `600 12px ${ui}`;
    let w = ctx.measureText(c).width + 44; // title, sort arrow, ⋮
    const plain = c === 'RuleTitle' || c === 'Level' || c === 'Phase';
    for (const r of Object.values(rows)) {
      if (!r) continue;
      const text = cell(r, c).slice(0, 3000);
      ctx.font = `${c === 'Level' ? '600 11px' : '12px'} ${plain ? ui : mono}`;
      let t = ctx.measureText(text).width + (c === 'Level' ? 14 : 0);
      if (c === 'RuleTitle') {
        const threat = prefs.threats ? threatName(r.Details, r.AllFieldInfo) : '';
        ctx.font = `600 12px ${ui}`;
        if (threat) t += ctx.measureText(threat).width + 8;
        const ph = inv.marks[r.id]?.phase;
        if (ph) t += ctx.measureText(ph).width + 16;
      }
      w = Math.max(w, t + 16);
    }
    return Math.round(Math.min(MAX_W, Math.max(50, w)));
  }
  function fit(cols: string[]) {
    resizing = null;
    shared.search.widths = { ...shared.search.widths, ...Object.fromEntries(cols.map((c) => [c, fitWidth(c)])) };
  }
  const copyItems = (c: string): MenuItem[] => (request ? [{ label: 'Copy the data', children: copyColumnItems($state.snapshot(request), c, total) }, { separator: true, label: '' }] : []);
  function timeMenu(e: MouseEvent) {
    showMenu(e, [
      ...copyItems('Timestamp'),
      { label: 'Newest first', checked: shared.search.sortField === 'Timestamp' && shared.search.sortDir === 'desc', action: () => { shared.search.sortField = 'Timestamp'; shared.search.sortDir = 'desc'; } },
      { label: 'Oldest first', checked: shared.search.sortField === 'Timestamp' && shared.search.sortDir === 'asc', action: () => { shared.search.sortField = 'Timestamp'; shared.search.sortDir = 'asc'; } },
    ], 'Timestamp');
  }
  function colMenu(e: MouseEvent, c: string) {
    const i = columns.indexOf(c);
    const items: MenuItem[] = [
      ...copyItems(c),
      ...(sortable(c) ? [{ label: 'Sort ascending', action: () => { shared.search.sortField = c; shared.search.sortDir = 'asc'; } }, { label: 'Sort descending', action: () => { shared.search.sortField = c; shared.search.sortDir = 'desc'; } }, { separator: true, label: '' }] : []),
      { label: 'Move left', disabled: i <= 0, action: () => { const cs = [...columns]; [cs[i - 1], cs[i]] = [cs[i], cs[i - 1]]; oncolumns(cs); } },
      { label: 'Move right', disabled: i < 0 || i >= columns.length - 1, action: () => { const cs = [...columns]; [cs[i + 1], cs[i]] = [cs[i], cs[i + 1]]; oncolumns(cs); } },
      { label: 'Fit the width to the data', hint: 'double-click the line', action: () => fit([c]) },
      { label: 'Fit all columns', action: () => fit(columns) },
      { label: 'Reset width', action: () => { const w = { ...shared.search.widths }; delete w[c]; shared.search.widths = w; } },
      { separator: true, label: '' },
      { label: 'Remove column', danger: true, action: () => oncolumns(columns.filter((x) => x !== c)) },
    ];
    showMenu(e, items, c);
  }

  // ---------- rows
  function menu(e: MouseEvent, i: number, col?: string) {
    const r = rows[i];
    if (!r) return;
    cursor = i;
    const extra: MenuItem[] = [];
    if (col) {
      const v = cellText(fieldValue(r, col));
      if (v && v.length < 2000) {
        extra.push({ label: `Filter for ${col}: ${v.length > 40 ? v.slice(0, 39) + '…' : v}`, action: () => onfilter(col, v, false) });
        extra.push({ label: `Filter out ${col}: ${v.length > 40 ? v.slice(0, 39) + '…' : v}`, action: () => onfilter(col, v, true) });
      }
    }
    alertMenu(e, r, { extra, onOpen: () => openDetail({ type: 'alert', id: r.id }) });
  }
  async function keys(e: KeyboardEvent) {
    if ((e.target as HTMLElement).closest('.doc input, .doc textarea')) return;
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      byKeys();
      cursor = Math.max(0, Math.min(total - 1, cursor + (e.key === 'ArrowDown' ? 1 : -1)));
      e.preventDefault();
      await tick();
      const top = cursor * ROW + extraBefore(cursor);
      if (scroller && (top < scroller.scrollTop || top + ROW > scroller.scrollTop + viewH - 32)) scroller.scrollTop = Math.max(0, top - viewH / 2);
    } else if (e.key === 'Enter' && cursor >= 0) {
      toggleExpand(cursor);
      e.preventDefault();
    } else if (e.key === ' ' && cursor >= 0) {
      byKeys();
      toggleSel(cursor, e);
      e.preventDefault();
    } else if ((e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) && cursor >= 0) {
      const el = scroller?.querySelector<HTMLElement>(`[data-row="${cursor}"]`);
      const r = el?.getBoundingClientRect();
      if (r) menu(new MouseEvent('contextmenu', { clientX: r.left + 120, clientY: r.top + 20 }), cursor);
      e.preventDefault();
    }
  }

  function cell(r: any, c: string) {
    return cellText(fieldValue(r, c));
  }
</script>

<svelte:window onkeydown={pageKey} />

<div class="rt" role="grid" aria-rowcount={total} aria-label="Search results" tabindex="0" onkeydown={keys}>
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="scroll" bind:this={scroller} onmouseleave={() => { over = -1; app.hover = null; }} onscroll={onScroll}>
    <div class="hdr" style="grid-template-columns:{gridCols}" role="row">
      <div class="hc ck" role="columnheader">
        <input type="checkbox" aria-label="Select all results" title={every ? 'Select nothing' : `Select all ${fmtNum(total)} results, also those further down [Ctrl+A]`} disabled={!total} checked={every} indeterminate={some} onchange={headBox} />
      </div>
      <div class="hc" role="columnheader" aria-label="Expand"></div>
      <div class="hc" role="columnheader" title="Your marks: phase colour and verdict">★</div>
      <div class="hc" role="columnheader" tabindex="-1" oncontextmenu={timeMenu}><button class="lab" onclick={() => onsort('Timestamp')} title="Sort by time">
        Timestamp <span class="tz">{prefs.tz === 'utc' ? 'UTC' : 'local'}</span>{#if shared.search.sortField === 'Timestamp'}<span class="sa">{shared.search.sortDir === 'asc' ? '▲' : '▼'}</span>{/if}
      </button><button class="cm" aria-label="Column Timestamp options" title="Column options" onclick={timeMenu}>⋮</button></div>
      {#each columns as c (c)}
        <!-- svelte-ignore a11y_interactive_supports_focus -->
        <div class="hc colh" class:drop={dropAt === c} role="columnheader" draggable="true" aria-sort={shared.search.sortField === c ? (shared.search.sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
          ondragstart={(e) => { dragCol = c; e.dataTransfer?.setData('text/plain', c); }}
          ondragover={(e) => { e.preventDefault(); dropAt = c; }}
          ondragleave={() => { if (dropAt === c) dropAt = null; }}
          ondrop={(e) => { e.preventDefault(); dropOn(c); }}
          oncontextmenu={(e) => colMenu(e, c)}>
          <button class="lab" onclick={() => (sortable(c) ? onsort(c) : null)} title={sortable(c) ? `Sort by ${c} (drag to move, right-click for more)` : `${c} (drag to move, right-click for more)`}>
            {c}{#if shared.search.sortField === c}<span class="sa">{shared.search.sortDir === 'asc' ? '▲' : '▼'}</span>{/if}
          </button>
          <button class="cm" aria-label="Column {c} options" title="Column options" onclick={(e) => colMenu(e, c)}>⋮</button>
          <span class="rz" role="separator" aria-orientation="vertical" aria-label="Resize column {c}" title="Drag to resize · double-click: as wide as the data" ondblclick={(e) => { e.stopPropagation(); fit([c]); }} onpointerdown={(e) => resizeDown(e, c)} onpointermove={resizeMove} onpointerup={resizeUp} onpointercancel={resizeUp}></span>
        </div>
      {/each}
      <div class="hc"></div>
    </div>
    <div class="body" style="height:{totalH}px">
      <div style="height:{first * ROW + extraBefore(first)}px"></div>
      {#each visible as i (i)}
        {@const r = rows[i]}
        {@const m = r ? inv.marks[r.id] : undefined}
        {@const pc = m?.phase ? phaseColor(m.phase, prefs.phases, prefs.theme) : ''}
        <!-- svelte-ignore a11y_interactive_supports_focus, a11y_click_events_have_key_events -->
        <div class="row" class:sel={r && selected.has(r.id)} class:cur={cursor === i} class:anchor={r && anchorId === r.id} class:exp={expanded[i] !== undefined}
          style="grid-template-columns:{gridCols};{pc ? `box-shadow: inset 4px 0 0 ${pc}` : ''}" role="row" aria-rowindex={i + 1} data-row={i}
          onpointerdown={(e) => pull.down(e, i)} onmouseenter={() => (over = i)}
          onclick={(e) => rowClick(i, e)} ondblclick={() => toggleExpand(i)} oncontextmenu={(e) => menu(e, i)}>
          {#if r}
            <div class="c ck"><input type="checkbox" aria-label="Select row {i + 1}" checked={selected.has(r.id)} onclick={(e) => { e.stopPropagation(); toggleSel(i, e); }} /></div>
            <div class="c"><button class="ex" aria-label={expanded[i] !== undefined ? 'Collapse' : 'Expand'} aria-expanded={expanded[i] !== undefined} onclick={(e) => { e.stopPropagation(); toggleExpand(i); }}>{expanded[i] !== undefined ? '▾' : '▸'}</button></div>
            <div class="c mk" title="{m?.phase ?? ''}{m?.verdict ? ` · ${verdictOf(m.verdict)?.label}` : ''}{m?.note ? ` · note: ${m.note}` : ''}{m?.on_timeline ? ' · on the timeline' : ''}">
              {#if m?.verdict}<span class="vd v-{m.verdict.replace(' ', '-')}">{verdictOf(m.verdict)?.icon}</span>{/if}<AddButton row={r} />
            </div>
            <div class="c ts mono" title={r.Timestamp}>{fmtTs(r.ts, prefs.tz)}</div>
            {#each columns as c (c)}
              {@const text = cell(r, c)}
              <!-- svelte-ignore a11y_no_static_element_interactions -->
              <div class="c" oncontextmenu={(e) => { e.stopPropagation(); menu(e, i, c); }} title={text.length > 60 ? text.slice(0, 600) : text}>
                {#if c === 'Level'}
                  <span class="sev" style="background:{sev(r.LevelNum).color};color:{sev(r.LevelNum).text}">{r.Level}</span>
                {:else if c === 'RuleTitle'}
                  {#if m?.phase}<span class="pb" style="background:{pc};color:{inkOn(pc)}">{m.phase}</span>{/if}
                  {#each hl(c, text) as p}{#if p.hit}<mark>{p.t}</mark>{:else}{p.t}{/if}{/each}{#if prefs.threats}{@const threat = threatName(r.Details, r.AllFieldInfo)}{#if threat}<span class="thr" title="Threat name reported by the antivirus">{threat}</span>{/if}{/if}
                {:else if c === 'Phase' && text}
                  <span class="pb" style="background:{pc};color:{inkOn(pc)}">{text}</span>
                {:else}
                  <span class="mono t">{#each hl(c, text) as p}{#if p.hit}<mark>{p.t}</mark>{:else}{p.t}{/if}{/each}</span>
                {/if}
              </div>
            {/each}
            <div class="c"></div>
          {:else}
            <div class="c loading" style="grid-column: 1 / -1">{missing(i) ? `row ${fmtNum(i + 1)}: no answer (blocked by the antivirus, or an error)` : `loading row ${fmtNum(i + 1)}…`}</div>
          {/if}
        </div>
        {#if r && expanded[i] !== undefined}
          <div use:measure={i} class="docw" style="width:{viewW}px">
            <DocView row={r} {columns} {hl} ontoggle={(f) => oncolumns(columns.includes(f) ? columns.filter((x) => x !== f) : [...columns, f])} {onfilter} {onexists} {onsurrounding} ondetail={(id) => openDetail({ type: 'alert', id })} />
          </div>
        {/if}
      {/each}
    </div>
    {#if total === 0 && !loading}<div class="empty">No detections match. Change the query, the filters or the time range. <HowTo id="search" label="How to search" /></div>{/if}
  </div>
</div>

<style>
  .rt { position: relative; min-height: 0; display: flex; flex-direction: column; border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel); outline: none; }
  .rt:focus-visible { box-shadow: 0 0 0 2px var(--focus); }
  .scroll { overflow: auto; flex: 1; min-height: 0; position: relative; }
  .hdr { display: grid; position: sticky; top: 0; z-index: 3; background: var(--panel2); border-bottom: 1px solid var(--line2); min-width: max-content; }
  .hc { position: relative; display: flex; align-items: center; gap: 3px; padding: 0 6px; height: 30px; font-size: 12px; font-weight: 600; color: var(--fg2); border: 0; background: none; text-align: left; white-space: nowrap; min-width: 0; }
  .hc.colh { cursor: grab; border-left: 1px solid var(--line); }
  .hc.drop { box-shadow: inset 3px 0 0 var(--accent); }
  .lab { background: none; border: 0; padding: 0; cursor: pointer; font: inherit; color: inherit; overflow: hidden; text-overflow: ellipsis; display: flex; gap: 4px; align-items: center; justify-content: flex-start; flex: 1; min-width: 0; align-self: stretch; height: 30px; line-height: 30px; white-space: nowrap; }
  .tz { font-weight: 400; color: var(--mut); font-size: 11px; }
  .sa { color: var(--accent); font-size: 10px; }
  .cm { background: none; border: 0; cursor: pointer; color: var(--mut); padding: 0 4px; opacity: .55; font-weight: 700; }
  .hc:hover .cm, .cm:focus-visible, .cm:hover { opacity: 1; color: var(--fg); }
  .rz { position: absolute; right: -5px; top: 0; bottom: 0; width: 10px; cursor: col-resize; z-index: 2; touch-action: none; }
  .rz:hover { background: color-mix(in srgb, var(--accent) 40%, transparent); }
  .body { position: relative; min-width: max-content; }
  /* gap 0: the app-wide .row has 8 px, which moved every column 8 px further away from its title */
  .row { display: grid; gap: 0; height: 30px; align-items: center; border-bottom: 1px solid var(--line); font-size: 12px; cursor: default; }
  .row:hover { background: var(--hover); }
  .row.sel { background: var(--sel); }
  .row.cur { outline: 1px solid var(--accent); outline-offset: -1px; }
  .row.anchor { background: color-mix(in srgb, var(--amber-bg) 30%, transparent); }
  .row.exp { background: var(--panel2); }
  .c { padding: 0 6px; overflow: hidden; white-space: nowrap; text-overflow: ellipsis; min-width: 0; }
  .c.ck { padding-left: 10px; }
  .ts { color: var(--fg2); }
  .t { font-size: 12px; }
  .ex { background: none; border: 0; cursor: pointer; color: var(--fg2); font-size: 12px; padding: 2px 4px; }
  .mk { display: flex; justify-content: flex-end; align-items: center; gap: 2px; padding: 0 4px 0 0; }
  .vd { font-weight: 800; font-size: 12px; }
  .v-malicious { color: var(--bad); }
  .v-suspicious { color: var(--amber); }
  .v-benign { color: var(--good); }
  .v-false-positive { color: var(--mut); }
  .sev { display: inline-block; min-width: 58px; text-align: center; padding: 0 5px; border-radius: 3px; font-size: 11px; font-weight: 600; line-height: 18px; }
  .pb { font-size: 10px; font-weight: 700; border-radius: 3px; padding: 1px 5px; margin-right: 5px; }
  .thr { color: var(--bad); font-weight: 600; margin-left: 7px; }
  .loading { color: var(--mut); font-style: italic; }
  /* the details of an expanded row: as wide as the visible table, pinned while the columns scroll sideways, and
     never widened by a long value (a 20,000-character command line wraps instead of making the table 1,000,000 px wide) */
  .docw { position: sticky; left: 0; contain: inline-size; box-sizing: border-box; }
  mark { background: color-mix(in srgb, var(--amber-bg) 55%, transparent); color: inherit; border-radius: 2px; padding: 0 1px; }
</style>
