<script lang="ts">
  // Right half of the Hayabusa Timeline page: the timeline graphic, built live from what is marked or added. It
  // re-orders itself: an earlier event marked later moves to its place, the axis extends, phase boxes re-order by
  // their earliest event, and every change animates. Manual order is possible (drag within equal times, or pin).
  import { untrack, tick } from 'svelte';
  import { fade } from 'svelte/transition';
  import { app, prefs, shared, inv, toast, ask, showMenu, openDetail, go, invChange, invBatch, openWindow, undo, redo } from '../../lib/state.svelte';
  import type { MenuItem } from '../../lib/state.svelte';
  import { call } from '../../lib/api';
  import { fmtTs, parseTs, phaseColor, VERDICTS, verdictOf, fmtNum } from '../../lib/format';
  import { entriesFrom, sortEntries, groupEntries, layout, toSvg, svgToPng, saveBlob, toMarkdown, sortKey, shapeSvg, FONT } from '../../lib/timeline';
  import type { Entry, Opts, Item } from '../../lib/timeline';
  import { mark, addCustomPhase } from '../../lib/marking';

  let raw: { alerts: any[]; manual: any[] } = $state({ alerts: [], manual: [] });
  let loading = $state(false);
  let box: HTMLDivElement | undefined = $state();
  let panelW = $state(800);
  let selKey = $state<string | null>(null);
  let dropOver = $state(false);
  let tip = $state<{ x: number; y: number; e: Entry } | null>(null);
  let adding = $state<null | { id?: number; ts: string; title: string; host: string; phase: string; note: string }>(null);
  let fileInput: HTMLInputElement | undefined = $state();

  async function loadTimeline() {
    if (!app.status?.case) return;
    loading = true;
    try {
      raw = await call('inv.timeline');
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
    subtitle: app.status?.case?.manifest?.name ? (prefs.exportOpts.redact ? 'Case (redacted)' : `Case: ${app.status.case.manifest.name}`) : '',
  });
  const entries = $derived.by(() => {
    const es = sortEntries(entriesFrom(raw));
    return shared.inv.group ? groupEntries(es) : es;
  });
  const lay = $derived(layout(entries, opts, prefs.phases));
  const scale = $derived(Math.max(0.85, Math.min(1, (panelW - 2) / lay.width)));

  // ---------- drag to reorder (vertical / horizontal layouts)
  let drag: { key: string; startX: number; startY: number; dx: number; dy: number; active: boolean; pointer: number } | null = $state(null);
  const entryItems = $derived(lay.items.filter((it) => it.entry && !it.key.startsWith('box:')));
  function down(e: PointerEvent, it: Item) {
    if (e.button !== 0 || !it.entry || opts.layout === 'boxes') return;
    (e.currentTarget as Element).setPointerCapture(e.pointerId);
    drag = { key: it.key, startX: e.clientX, startY: e.clientY, dx: 0, dy: 0, active: false, pointer: e.pointerId };
  }
  function move(e: PointerEvent, it: Item) {
    if (drag && drag.key === it.key) {
      drag.dx = (e.clientX - drag.startX) / scale;
      drag.dy = (e.clientY - drag.startY) / scale;
      if (!drag.active && Math.hypot(drag.dx, drag.dy) > 5) drag.active = true;
      tip = null;
      return;
    }
    if (!drag && it.entry) tip = { x: e.clientX, y: e.clientY, e: it.entry };
  }
  async function up(e: PointerEvent, it: Item) {
    const d = drag;
    drag = null;
    if (!d || d.key !== it.key) return;
    if (!d.active) {
      selKey = it.key;
      return;
    }
    const en = it.entry!;
    if (en.count && en.count > 1) return toast('Grouped entries cannot be moved: turn off "Group repeats" first');
    // where it was dropped, in layout order
    const vertical = opts.layout === 'vertical';
    const pos = vertical ? it.y + it.h / 2 + d.dy : it.x + it.w / 2 + d.dx;
    const others = entryItems.filter((x) => x.key !== it.key);
    let idx = others.findIndex((x) => pos < (vertical ? x.y + x.h / 2 : x.x + x.w / 2));
    if (idx < 0) idx = others.length;
    const prev = others[idx - 1]?.entry, next = others[idx]?.entry;
    const k = sortKey(en);
    const calls: { method: string; params: any }[] = [];
    const set = (x: Entry, p: Record<string, any>) => calls.push(x.kind === 'alert' ? { method: 'inv.mark', params: { ids: [x.id], ...p } } : { method: 'inv.manual_set', params: { id: x.id, ...p } });
    if ((prev && sortKey(prev) === k) || (next && sortKey(next) === k)) {
      // same time: change the order among them
      const group = [...others.filter((x) => sortKey(x.entry!) === k).map((x) => x.entry!)];
      const at = group.findIndex((x) => x === next);
      group.splice(at < 0 ? group.length : at, 0, en);
      group.forEach((x, i) => set(x, { tie: i + 1 }));
      await invBatch('Order changed among entries at the same time', calls);
    } else {
      let pin: number;
      if (prev && next) pin = sortKey(prev) === sortKey(next) ? sortKey(prev) : (sortKey(prev) + sortKey(next)) / 2;
      else if (prev) pin = sortKey(prev) + 1;
      else if (next) pin = sortKey(next) - 1;
      else return;
      set(en, { pin: Math.round(pin) });
      await invBatch(`"${en.title.slice(0, 40)}" pinned at a new place`, calls);
      toast('Pinned: this entry keeps its place instead of its time (right-click it to unpin)', 'ok', { label: 'Undo', run: () => undo() });
    }
  }

  // ---------- entry menu
  function phaseOf(en: Entry, phase: string | null) {
    if (en.kind === 'alert') return mark(en.ids ?? [en.id], { phase }, phase ? `Marked as ${phase}` : 'Phase cleared');
    return invChange(phase ? `Entry moved to ${phase}` : 'Phase cleared', 'inv.manual_set', { id: en.id, phase: phase ?? '' });
  }
  async function rename(en: Entry) {
    const v = await ask(en.kind === 'alert' ? 'Label on the timeline' : 'Entry title', { value: en.kind === 'alert' ? en.label ?? en.title : en.title, text: en.kind === 'alert' ? `Rule: ${en.ruleTitle}. Leave empty to show the rule title.` : undefined });
    if (v === null) return;
    if (en.kind === 'alert') await invChange('Label changed', 'inv.mark', { ids: [en.id], label: v.trim() || null });
    else if (v.trim()) await invChange('Title changed', 'inv.manual_set', { id: en.id, title: v.trim() });
  }
  async function note(en: Entry) {
    const v = await ask('Note', { value: en.note ?? '', multiline: true });
    if (v === null) return;
    if (en.kind === 'alert') await mark(en.ids ?? [en.id], { note: v }, 'Note saved');
    else await invChange('Note saved', 'inv.manual_set', { id: en.id, note: v });
  }
  function entryMenu(e: MouseEvent, it: Item) {
    const en = it.entry;
    if (!en) return;
    if (it.key.startsWith('box:')) return boxMenu(e, it);
    selKey = it.key;
    const items: MenuItem[] = [
      { label: en.kind === 'alert' ? 'Edit label…' : 'Edit title…', action: () => rename(en) },
      { label: 'Phase', children: [...prefs.phases.map((p) => ({ label: p.name, swatch: phaseColor(p.name, prefs.phases, prefs.theme), checked: en.phase === p.name, action: () => phaseOf(en, p.name) })), { separator: true, label: '' }, { label: 'Custom phase…', action: async () => { const n = await addCustomPhase(); if (n) await phaseOf(en, n); } }, { label: 'No phase', action: () => phaseOf(en, null) }] },
    ];
    if (en.kind === 'alert') items.push({ label: 'Verdict', children: [...VERDICTS.map((v) => ({ label: `${v.icon}  ${v.label}`, checked: en.verdict === v.id, action: () => mark(en.ids ?? [en.id], { verdict: v.id }, v.label) })), { separator: true, label: '' }, { label: 'Clear verdict', action: () => mark(en.ids ?? [en.id], { verdict: null }, 'Verdict cleared') }] });
    items.push({ label: en.note ? 'Edit note…' : 'Add note…', action: () => note(en) });
    if (en.kind === 'manual') items.push({ label: 'Edit time, host…', action: () => editManual(en) });
    if (en.pin !== null) items.push({ label: 'Unpin (back to its time)', action: () => (en.kind === 'alert' ? invChange('Unpinned', 'inv.mark', { ids: [en.id], pin: null }) : invChange('Unpinned', 'inv.manual_set', { id: en.id, pin: null })) });
    items.push({ separator: true, label: '' });
    if (en.kind === 'alert') {
      items.push({ label: 'Evidence: rule, raw event, Hayabusa line', hint: en.evtx ? `${en.evtx.split(/[\\/]/).pop()} #${en.recordId ?? '—'}` : '', action: () => openDetail({ type: 'alert', id: en.id }) });
      items.push({ label: 'Surrounding events on the Search page', action: () => { shared.search.dataView = 'alerts'; go('search', { surrounding: en.id }); } });
      items.push({ separator: true, label: '' });
      items.push({ label: 'Remove from timeline', danger: true, hint: en.phase ? 'keeps the phase mark' : '', action: () => mark(en.ids ?? [en.id], { timeline: 'remove' }, 'Removed from the timeline') });
    } else {
      items.push({ label: 'Delete entry', danger: true, action: () => invChange('Entry deleted', 'inv.manual_delete', { id: en.id }) });
    }
    showMenu(e, items, en.title);
  }
  function boxMenu(e: MouseEvent, it: Item) {
    const name = it.key.slice(4);
    const list = entries.filter((x) => (x.phase ?? '(no phase)') === name);
    showMenu(e, [
      { header: true, label: `${list.length} entries` },
      ...list.slice(0, 20).map((x) => ({ label: `${x.ts !== null ? fmtTs(x.ts, prefs.exportOpts.tz, false).slice(5, 16) : '—'}  ${x.title}`, action: () => (x.kind === 'alert' ? openDetail({ type: 'alert', id: x.id }) : editManual(x)) })),
    ], name);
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
  const fileBase = () => `timeline-${(prefs.exportOpts.redact ? 'redacted' : (app.status?.case?.manifest?.name ?? 'case')).replace(/[^\w.-]+/g, '_')}-${new Date().toISOString().slice(0, 10)}`;
  function svgText() {
    return toSvg(lay);
  }
  async function copyImage() {
    const svg = svgText();
    try {
      const png = svgToPng(svg, lay.width, lay.height, 2);
      await navigator.clipboard.write([new ClipboardItem({ 'image/png': png })]);
      const b = await png;
      toast(`Timeline image copied (${lay.width * 2}×${Math.ceil(lay.height) * 2} px, ${Math.round(b.size / 1024)} KB): paste it into Word with Ctrl+V`, 'ok');
    } catch (e) {
      toast(`Could not copy the image: ${e}. Use "Save PNG" instead.`, 'error');
    }
  }
  async function savePng() {
    saveBlob(await svgToPng(svgText(), lay.width, lay.height, 2), `${fileBase()}.png`);
  }
  function saveSvg() {
    saveBlob(new Blob([svgText()], { type: 'image/svg+xml' }), `${fileBase()}.svg`);
  }
  function saveMd() {
    const md = toMarkdown(entries, opts);
    saveBlob(new Blob([md], { type: 'text/markdown' }), `${fileBase()}.md`);
  }
  async function saveWord() {
    // an HTML document Word opens directly: the image and the table of events
    const png = await svgToPng(svgText(), lay.width, lay.height, 2);
    const b64 = await new Promise<string>((res) => { const r = new FileReader(); r.onload = () => res(String(r.result)); r.readAsDataURL(png); });
    const md = toMarkdown(entries, opts).split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('|---')).map((l) => l.split('|').slice(1, -1).map((c) => c.trim()));
    const esc = (s: string) => s.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[c]!);
    const table = `<table border="1" cellspacing="0" cellpadding="4" style="border-collapse:collapse;font-family:Segoe UI,Arial;font-size:10pt">${md.map((r, i) => `<tr>${r.map((c) => (i === 0 ? `<th style="background:#eef2f7">${esc(c)}</th>` : `<td>${esc(c.replace(/\\\|/g, '|'))}</td>`)).join('')}</tr>`).join('')}</table>`;
    const html = `<html><head><meta charset="utf-8"><title>${esc(opts.title)}</title></head><body style="font-family:Segoe UI,Arial"><h1 style="font-size:16pt">${esc(opts.title || 'Attack timeline')}</h1><p><img src="${b64}" width="${Math.min(lay.width, 640)}"></p>${table}<p style="color:#666;font-size:8pt">Generated by Hayabusa GUI ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC. Times in ${opts.tz === 'utc' ? 'UTC' : 'local time'}.</p></body></html>`;
    saveBlob(new Blob(['\ufeff', html], { type: 'application/msword' }), `${fileBase()}.doc`);
  }
  async function exportJson() {
    try {
      const v = await call('inv.export');
      saveBlob(new Blob([JSON.stringify(v, null, 2)], { type: 'application/json' }), `${fileBase().replace('timeline-', 'investigation-')}.json`);
    } catch (e) {
      toast(String(e), 'error');
    }
  }
  async function importJson(f: File) {
    try {
      const data = JSON.parse(await f.text());
      const r = await invChange('Investigation imported', 'inv.import', { data });
      toast(`Imported: ${r.matched} marks matched this case's detections, ${r.unmatched} did not, ${r.manual_added} free-text entries added`, 'ok');
    } catch (e) {
      toast(`Import failed: ${e}`, 'error');
    }
  }
  function exportMenu(e: MouseEvent) {
    showMenu(e, [
      { label: 'Copy image (PNG) to the clipboard', hint: 'paste into Word', action: copyImage },
      { label: 'Save PNG', action: savePng },
      { label: 'Save SVG', action: saveSvg },
      { label: 'Save as Word document (.doc)', action: saveWord },
      { label: 'Save as Markdown table', action: saveMd },
      { separator: true, label: '' },
      { label: 'Export investigation (JSON)', action: exportJson },
      { label: 'Import investigation (JSON)…', action: () => fileInput?.click() },
    ], 'Export the timeline');
  }

  const tipPos = $derived(tip ? { left: Math.min(tip.x + 14, window.innerWidth - 380), top: Math.min(tip.y + 14, window.innerHeight - 190) } : null);
  const counts = $derived({ alerts: raw.alerts.length, manual: raw.manual.length });
  void tick; void fade; void shapeSvg; void FONT; void fmtNum; void verdictOf; void redo;
</script>

<div class="tb">
  <div class="hd">
    <h3>Timeline</h3>
    <span class="mut small" data-testid="tl-count">{counts.alerts} detection{counts.alerts === 1 ? '' : 's'}{counts.manual ? ` + ${counts.manual} note${counts.manual === 1 ? '' : 's'}` : ''}{loading ? ' · updating' : ''}</span>
    <div class="spacer"></div>
    <button class="btn small" onclick={newManual} title="Add a free-text entry (phishing mail received, user interview, ...)">+ Entry</button>
    <button class="btn small primary" onclick={copyImage} title="Copy the timeline as an image (PNG): paste it into Word with Ctrl+V" data-testid="copy-image">Copy image</button>
    <button class="btn small" onclick={exportMenu} title="Save PNG, SVG, Word, Markdown; export / import the investigation">Export ▾</button>
    {#if !app.detached}<button class="btn small ghost" onclick={() => openWindow('investigation', 'builder')} title="Open the timeline in a separate window" aria-label="Open the timeline in a new window">⧉</button>{/if}
  </div>
  <div class="opts small" role="toolbar" aria-label="Timeline options">
    <div class="seg" role="group" aria-label="Layout">
      {#each [['vertical', 'Vertical'], ['horizontal', 'Horizontal'], ['boxes', 'Boxes']] as [v, l]}
        <button class:on={shared.inv.layout === v} onclick={() => (shared.inv.layout = v as any)} data-testid="layout-{v}">{l}</button>
      {/each}
    </div>
    {#if shared.inv.layout !== 'boxes'}
      <div class="seg" role="group" aria-label="Spacing">
        <button class:on={shared.inv.scale === 'ordinal'} onclick={() => (shared.inv.scale = 'ordinal')} title="One after the other, with gap markers">Even</button>
        <button class:on={shared.inv.scale === 'time'} onclick={() => (shared.inv.scale = 'time')} title="Spaced in proportion to time">By time</button>
      </div>
    {/if}
    <div class="seg" role="group" aria-label="Image theme">
      <button class:on={prefs.exportOpts.theme === 'light'} onclick={() => (prefs.exportOpts.theme = 'light')}>Light</button>
      <button class:on={prefs.exportOpts.theme === 'dark'} onclick={() => (prefs.exportOpts.theme = 'dark')}>Dark</button>
    </div>
    <div class="seg" role="group" aria-label="Time zone of the timeline">
      <button class:on={prefs.exportOpts.tz === 'utc'} onclick={() => (prefs.exportOpts.tz = 'utc')}>UTC</button>
      <button class:on={prefs.exportOpts.tz === 'local'} onclick={() => (prefs.exportOpts.tz = 'local')}>Local</button>
    </div>
    <label class="inline" title="Width of the image in pixels (exported at 2× for sharpness)">Width <input type="number" min="520" max="4000" step="20" bind:value={prefs.exportOpts.width} class="w" /></label>
    <label class="inline"><input type="checkbox" bind:checked={prefs.exportOpts.hosts} /> hostnames</label>
    <label class="inline"><input type="checkbox" bind:checked={prefs.exportOpts.notes} /> notes</label>
    <label class="inline" title="Mask hostnames, IP addresses and user names (stable pseudonyms) in the graphic and every export"><input type="checkbox" bind:checked={prefs.exportOpts.redact} data-testid="redact" /> redact</label>
    <label class="inline" title="Collapse repeated detections (same rule, host and phase in a row) into one entry"><input type="checkbox" bind:checked={shared.inv.group} /> group repeats</label>
    <label class="inline">Title <input type="text" bind:value={prefs.exportOpts.title} class="ttl" /></label>
  </div>
  <div class="canvas" class:over={dropOver} bind:this={box} role="region" aria-label="Timeline graphic. Drop detections here to add them."
    ondragover={(e) => { if (e.dataTransfer?.types.includes('application/x-hg-alerts')) { e.preventDefault(); dropOver = true; } }}
    ondragleave={() => (dropOver = false)} ondrop={drop}>
    <svg class="g" width={lay.width * scale} height={lay.height * scale} viewBox="0 0 {lay.width} {Math.ceil(lay.height)}" font-family={FONT} role="img" aria-label="Attack timeline with {entries.length} entries" data-testid="timeline-svg" style="background:{lay.bg}">
      {#each lay.items as it (it.key)}
        {@const dragging = drag?.active && drag.key === it.key}
        <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_static_element_interactions -->
        <g class="it" class:entry={!!it.entry} class:sel={selKey === it.key} class:dragging
          style="transform: translate({it.x + (dragging ? (opts.layout === 'horizontal' ? drag!.dx : 0) : 0)}px, {it.y + (dragging ? (opts.layout === 'vertical' ? drag!.dy : 0) : 0)}px)"
          data-key={it.key}
          in:fade={{ duration: 260 }}
          onpointerdown={(e) => down(e, it)} onpointermove={(e) => move(e, it)} onpointerup={(e) => up(e, it)} onpointerleave={() => (tip = null)}
          ondblclick={() => it.entry && !it.key.startsWith('box:') && rename(it.entry)}
          oncontextmenu={(e) => entryMenu(e, it)} role={it.entry ? 'button' : undefined} tabindex={it.entry ? 0 : undefined} aria-label={it.entry ? `${it.entry.ts !== null ? fmtTs(it.entry.ts, prefs.exportOpts.tz, false) : ''} ${it.entry.phase ?? ''} ${it.entry.title}` : undefined}
          onkeydown={(e) => { if ((e.key === 'Enter' || e.key === 'ContextMenu') && it.entry) { const r = (e.currentTarget as Element).getBoundingClientRect(); entryMenu(new MouseEvent('contextmenu', { clientX: r.left + 40, clientY: r.top + 10 }), it); e.preventDefault(); } }}>
          {#if it.entry}<rect class="hit" x={-4} y={-4} width={it.w + 8} height={it.h + 4} fill="transparent" />{/if}
          {@html it.shapes.map(shapeSvg).join('')}
        </g>
      {/each}
    </svg>
  </div>
  <div class="mut small foot">Right-click an entry to rename, change phase, pin or remove · drag an entry to change its place (same time: order; elsewhere: pin) · double-click to rename · Ctrl+Z undo</div>
</div>

<input type="file" accept=".json,application/json" bind:this={fileInput} style="display:none" onchange={(e) => { const f = (e.currentTarget as HTMLInputElement).files?.[0]; if (f) importJson(f); (e.currentTarget as HTMLInputElement).value = ''; }} />

{#if tip && tipPos}
  {@const e = tip.e}
  <div class="tooltip" style="left:{tipPos.left}px;top:{tipPos.top}px;max-width:370px">
    <b>{e.title}</b>{#if e.count && e.count > 1} ×{e.count}{/if}<br />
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
  .w { width: 72px; }
  .ttl { width: 160px; }
  .canvas { flex: 1; min-height: 0; overflow: auto; border: 1px solid var(--line); border-radius: var(--radius); background: var(--bg2); padding: 0; }
  .canvas.over { outline: 2px dashed var(--accent); outline-offset: -4px; }
  svg.g { display: block; margin: 0 auto; box-shadow: 0 1px 6px rgba(0,0,0,.18); }
  .it { transition: transform .45s cubic-bezier(.2,.8,.2,1); }
  .it.dragging { transition: none; opacity: .85; }
  .it.entry { cursor: grab; }
  .it.entry:hover :global(text) { text-decoration: none; }
  .it.sel .hit { stroke: var(--accent); stroke-width: 1.5; stroke-dasharray: 4 3; }
  .it:focus-visible { outline: none; }
  .it:focus-visible .hit { stroke: var(--focus); stroke-width: 2; }
  .foot { padding: 0 2px; }
  .mg { display: grid; grid-template-columns: 1fr 1fr; gap: 8px 10px; margin-top: 8px; }
  .mg label { display: grid; gap: 3px; font-size: 12px; color: var(--fg2); }
  .mg .wide { grid-column: 1 / -1; }
  .mg input, .mg select, .mg textarea { width: 100%; }
</style>
