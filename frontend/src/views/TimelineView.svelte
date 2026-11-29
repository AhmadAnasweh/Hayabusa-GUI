<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { scaleUtc, scaleTime } from 'd3-scale';
  import { utcFormat, timeFormat } from 'd3-time-format';
  import { call } from '../lib/api';
  import { app, drill, openDetail, toast, go } from '../lib/state.svelte';
  import { SEV, LINK_COLOR, fmtTs, fmtDur, sev, parseJsonArr, sourceLabel } from '../lib/format';

  interface Props {
    /** 'builtin' = pinned Hayabusa rules, 'custom' = packs / own rules / IOC, '' = all */
    sources?: string;
    hosts?: string[];
    title?: string;
    note?: string;
  }
  let { sources = 'builtin', hosts = [], title = 'Hayabusa timeline', note = '' }: Props = $props();
  let wrap: HTMLDivElement;
  let canvas: HTMLCanvasElement;
  let width = $state(1000);
  let minLevel = $state(2);
  let laneMode = $state<'host' | 'user'>('host');
  let showKey = $state(true);
  let showLinks = $state(true);
  let applyOffsets = $state(true);
  let data: any = $state(null);
  let lanes: string[] = $state([]);
  let lo = $state(0);
  let hi = $state(1);
  let fullLo = 0;
  let fullHi = 1;
  let tip: { x: number; y: number; html: string } | null = $state(null);
  let brush: { a: number; b: number } | null = $state(null);
  let loading = $state(false);

  const LEFT = 150, AXIS = 28, DENS = 34, LANE = 24;
  const height = $derived(AXIS + DENS + Math.max(1, lanes.length) * LANE + 10);
  const dark = $derived(app.theme === 'dark');

  async function fetchRange(from: number | null, to: number | null) {
    loading = true;
    try {
      const d = await call('timeline', { from_ts: from, to_ts: to, min_level: minLevel, lane: laneMode, max_items: 6000, bins: Math.floor(width / 3), sources, hosts });
      data = d;
      if (from === null) {
        const pad = Math.max(1e6, (d.to_ts - d.from_ts) * 0.02);
        fullLo = lo = d.from_ts - pad;
        fullHi = hi = d.to_ts + pad;
        lanes = d.lanes.map((l: any) => l.lane);
      } else {
        for (const l of d.lanes) if (!lanes.includes(l.lane)) lanes = [...lanes, l.lane];
      }
    } catch (e) {
      toast(String(e), 'error');
    }
    loading = false;
  }

  let refetchTimer: ReturnType<typeof setTimeout> | undefined;
  function scheduleRefetch() {
    clearTimeout(refetchTimer);
    refetchTimer = setTimeout(() => fetchRange(Math.floor(lo), Math.ceil(hi)), 250);
  }

  $effect(() => {
    void minLevel; void laneMode; void app.dataVersion; void sources; void hosts.join(',');
    // untrack: the fetch reads the canvas width; a resize (e.g. the detail panel opening) must not reset the zoom
    untrack(() => {
      lanes = [];
      fetchRange(null, null);
    });
  });

  onMount(() => {
    const ro = new ResizeObserver(() => (width = wrap.clientWidth));
    ro.observe(wrap);
    width = wrap.clientWidth;
    return () => ro.disconnect();
  });

  const x = (ts: number) => LEFT + ((ts - lo) / (hi - lo)) * (width - LEFT - 12);
  const tsAt = (px: number) => lo + ((px - LEFT) / (width - LEFT - 12)) * (hi - lo);
  const laneY = (l: string) => AXIS + DENS + Math.max(0, lanes.indexOf(l)) * LANE + LANE / 2;
  const off = (host: string) => (applyOffsets && data?.offsets?.[host]) || 0;

  type Hit = { x: number; y: number; kind: string; ref: any };
  let hits: Hit[] = [];

  $effect(() => {
    // redraw whenever any input changes
    void width; void height; void data; void lanes; void lo; void hi; void brush; void showKey; void showLinks; void applyOffsets; void dark; void app.tz;
    draw();
  });

  function draw() {
    if (!canvas || !data) return;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    canvas.style.width = width + 'px';
    canvas.style.height = height + 'px';
    const g = canvas.getContext('2d')!;
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    const css = getComputedStyle(document.documentElement);
    const fg = css.getPropertyValue('--fg2').trim(), line = css.getPropertyValue('--line').trim(), mut = css.getPropertyValue('--mut').trim(), panel = css.getPropertyValue('--panel').trim();
    g.fillStyle = panel;
    g.fillRect(0, 0, width, height);
    hits = [];
    // axis
    const sc = (app.tz === 'utc' ? scaleUtc() : scaleTime()).domain([new Date(lo / 1000), new Date(hi / 1000)]).range([LEFT, width - 12]);
    const ticks = sc.ticks(Math.max(2, Math.floor((width - LEFT) / 150)));
    const span = (hi - lo) / 1e6;
    // label format by visible span, short enough that ticks never overlap
    const fmt = span < 120 ? '%H:%M:%S.%L' : span < 86400 * 2 ? '%m-%d %H:%M:%S' : span < 86400 * 60 ? '%Y-%m-%d %H:%M' : span < 86400 * 800 ? '%Y-%m-%d' : '%Y-%m';
    const f = app.tz === 'utc' ? utcFormat(fmt) : timeFormat(fmt);
    g.font = '11px Segoe UI, sans-serif';
    g.textBaseline = 'middle';
    for (const t of ticks) {
      const px = sc(t);
      g.strokeStyle = line;
      g.beginPath(); g.moveTo(px, AXIS - 4); g.lineTo(px, height); g.stroke();
      g.fillStyle = fg;
      g.textAlign = 'center';
      g.fillText(f(t), px, 12);
    }
    g.textAlign = 'left';
    g.fillStyle = mut;
    g.fillText(app.tz === 'utc' ? 'UTC' : 'local time', 6, 12);
    // density strip (raw events)
    const dens: [number, number][] = data.density ?? [];
    const maxD = Math.max(1, ...dens.map((d) => d[1]));
    const bw = dens.length > 1 ? Math.max(1, x(dens[1][0]) - x(dens[0][0])) : 2;
    g.fillStyle = dark ? '#3d5a80' : '#9fb7d6';
    for (const [t, n] of dens) {
      const h = (Math.log1p(n) / Math.log1p(maxD)) * (DENS - 8);
      g.fillRect(x(t), AXIS + DENS - 4 - h, Math.max(1, bw - 1), h);
    }
    g.fillStyle = mut;
    g.fillText('raw events', 6, AXIS + DENS / 2);
    // lanes
    lanes.forEach((l, i) => {
      const y = AXIS + DENS + i * LANE;
      g.strokeStyle = line;
      g.beginPath(); g.moveTo(0, y + LANE); g.lineTo(width, y + LANE); g.stroke();
      const lv = data.lanes.find((x: any) => x.lane === l)?.level ?? 0;
      g.fillStyle = sev(lv).color;
      g.fillRect(0, y + 3, 3, LANE - 6);
      g.fillStyle = fg;
      g.fillText(l.length > 22 ? l.slice(0, 21) + '…' : l, 8, y + LANE / 2);
      if (applyOffsets && data.offsets?.[l]) { g.fillStyle = '#ffd58a'; g.fillText('⏱', LEFT - 16, y + LANE / 2); }
    });
    // key events (context, not detections)
    if (showKey && laneMode === 'host') {
      g.fillStyle = mut;
      for (const k of data.key_events ?? []) {
        if (!lanes.includes(k.host)) continue;
        const px = x(k.ts + off(k.host)), py = laneY(k.host) + 7;
        g.beginPath(); g.moveTo(px, py - 3); g.lineTo(px + 3, py); g.lineTo(px, py + 3); g.lineTo(px - 3, py); g.closePath(); g.fill();
        hits.push({ x: px, y: py, kind: 'key', ref: k });
      }
    }
    // detections
    if (data.mode === 'items') {
      const items = [...data.items].sort((a: any, b: any) => a.level - b.level);
      for (const it of items) {
        const px = x(it.ts + off(it.host)), py = laneY(it.lane);
        if (px < LEFT - 4 || px > width) continue;
        const r = 2.5 + Math.max(0, it.level - 1) * 0.9;
        g.fillStyle = sev(it.level).color;
        g.beginPath(); g.arc(px, py - 2, r, 0, Math.PI * 2); g.fill();
        if (it.is_correlation) { g.strokeStyle = fg; g.lineWidth = 1; g.stroke(); }
        hits.push({ x: px, y: py - 2, kind: 'alert', ref: it });
      }
    } else {
      const w = data.bin_width;
      const rows = [...data.bins].sort((a: any, b: any) => a.level - b.level);
      for (const b of rows) {
        const t = data.from_ts + b.bin * w + w / 2;
        const px = x(t), py = laneY(b.lane);
        const r = Math.min(LANE / 2 - 2, 2 + Math.log2(1 + b.n));
        g.fillStyle = sev(b.level).color;
        g.globalAlpha = 0.85;
        g.fillRect(px - r, py - 2 - r, r * 2, r * 2);
        g.globalAlpha = 1;
        hits.push({ x: px, y: py - 2, kind: 'bin', ref: { ...b, t0: data.from_ts + b.bin * w, t1: data.from_ts + (b.bin + 1) * w } });
      }
    }
    // analyst-view links between lanes
    if (showLinks && laneMode === 'host') {
      g.setLineDash([4, 3]);
      g.strokeStyle = LINK_COLOR;
      g.lineWidth = 1.5;
      for (const l of data.links ?? []) {
        if (!lanes.includes(l.src_host) || !lanes.includes(l.dst_host)) continue;
        const px = x(l.ts + off(l.src_host)), y1 = laneY(l.src_host), y2 = laneY(l.dst_host);
        g.beginPath(); g.moveTo(px, y1); g.lineTo(px, y2); g.stroke();
        g.fillStyle = LINK_COLOR;
        const dir = y2 > y1 ? 1 : -1;
        g.beginPath(); g.moveTo(px, y2); g.lineTo(px - 3, y2 - 5 * dir); g.lineTo(px + 3, y2 - 5 * dir); g.closePath(); g.fill();
        hits.push({ x: px, y: (y1 + y2) / 2, kind: 'link', ref: l });
      }
      g.setLineDash([]);
      g.lineWidth = 1;
    }
    // brush / selection
    const sel = brush ?? (app.range.from !== null ? { a: x(app.range.from!), b: x(app.range.to!) } : null);
    if (sel) {
      g.fillStyle = dark ? 'rgba(74,163,255,0.18)' : 'rgba(21,101,192,0.15)';
      g.fillRect(Math.min(sel.a, sel.b), AXIS, Math.abs(sel.b - sel.a), height - AXIS);
      g.strokeStyle = '#4aa3ff';
      g.strokeRect(Math.min(sel.a, sel.b), AXIS, Math.abs(sel.b - sel.a), height - AXIS);
    }
    // test hook: marker positions for the GUI test (read-only)
    (window as any).__socTimeline = { hits: hits.map((h) => ({ x: h.x, y: h.y, kind: h.kind, id: h.ref.id ?? h.ref.uid })), lanes: [...lanes], mode: data.mode };
  }

  // interaction: wheel zoom, drag pan, shift+drag brush
  let drag: { x0: number; lo0: number; hi0: number; shift: boolean; moved: boolean } | null = null;
  function wheel(e: WheelEvent) {
    e.preventDefault();
    const rect = canvas.getBoundingClientRect();
    const px = e.clientX - rect.left;
    if (px < LEFT) return;
    const t = tsAt(px);
    const k = e.deltaY < 0 ? 0.8 : 1.25;
    let nlo = t - (t - lo) * k, nhi = t + (hi - t) * k;
    if (nhi - nlo < 1000) return; // 1 ms minimum span
    lo = nlo; hi = nhi;
    scheduleRefetch();
  }
  function down(e: MouseEvent) {
    const rect = canvas.getBoundingClientRect();
    drag = { x0: e.clientX - rect.left, lo0: lo, hi0: hi, shift: e.shiftKey, moved: false };
    if (e.shiftKey) brush = { a: drag.x0, b: drag.x0 };
  }
  function move(e: MouseEvent) {
    const rect = canvas.getBoundingClientRect();
    const px = e.clientX - rect.left, py = e.clientY - rect.top;
    if (drag) {
      if (Math.abs(px - drag.x0) > 3) drag.moved = true;
      if (drag.shift) brush = { a: drag.x0, b: px };
      else {
        const dt = ((px - drag.x0) / (width - LEFT - 12)) * (drag.hi0 - drag.lo0);
        lo = drag.lo0 - dt; hi = drag.hi0 - dt;
      }
      tip = null;
      return;
    }
    let best: Hit | null = null, bd = 64;
    for (const h of hits) {
      const d = (h.x - px) ** 2 + (h.y - py) ** 2;
      if (d < bd) { bd = d; best = h; }
    }
    canvas.style.cursor = best ? 'pointer' : px > LEFT ? 'grab' : 'default';
    if (!best) { tip = null; return; }
    const r = best.ref;
    let html = '';
    const stack = best.kind === 'alert' ? overlapping(best) : [];
    if (stack.length > 1) html = `<b>${stack.length} detections overlap here</b><br>${fmtTs(Math.min(...stack.map((h) => h.ref.ts)), app.tz)} → ${fmtTs(Math.max(...stack.map((h) => h.ref.ts)), app.tz)}<br>highest: ${sev(Math.max(...stack.map((h) => h.ref.level))).name}<br>${[...new Set(stack.map((h) => esc(h.ref.rule_title)))].slice(0, 4).join('<br>')}<br><i>click: list them · scroll to zoom in</i>`;
    else if (best.kind === 'alert') html = `<b>${esc(r.rule_title)}</b><br>${r.source && r.source !== 'hayabusa' ? `caught by: ${esc(sourceLabel(r.source, r.source_name))}<br>` : ''}${sev(r.level).name} · ${esc(r.host)}<br>${fmtTs(r.ts, app.tz)}<br>${esc(r.channel)} ${r.event_id}${r.is_correlation ? ' · correlation' : ''}<br><span class="mut">${parseJsonArr(r.mitre_tags).join(' ')}</span><br><i>click: open detection</i>`;
    else if (best.kind === 'bin') html = `<b>${r.n} detection(s)</b> (${sev(r.level).name}) on ${esc(r.lane)}<br>${fmtTs(r.t0, app.tz, false)} → ${fmtTs(r.t1, app.tz, false)}<br>e.g. ${esc(r.sample)}<br><i>click: list them · zoom in for single markers</i>`;
    else if (best.kind === 'link') html = `<span style="color:${LINK_COLOR}">analyst-view link</span> (${r.confidence})<br><b>${esc(r.label)}</b><br>${fmtTs(r.ts, app.tz)}${r.skew_dependent ? '<br>⚠ depends on uncorrected clocks' : ''}<br><i>click: show condition and evidence</i>`;
    else html = `<b>${esc(r.kind.replace(/_/g, ' '))}</b> (event, no detection implied)<br>${esc(r.host)} · ${r.event_id}<br>${fmtTs(r.ts, app.tz)}<br>${esc(r.user ?? '')} ${esc(r.ip ?? '')}`;
    tip = { x: e.clientX + 14, y: e.clientY + 10, html };
  }
  function up(e: MouseEvent) {
    if (!drag) return;
    const d = drag;
    drag = null;
    if (d.shift && brush && Math.abs(brush.b - brush.a) > 4) {
      const a = tsAt(Math.min(brush.a, brush.b)), b = tsAt(Math.max(brush.a, brush.b));
      app.range = { from: Math.floor(a), to: Math.ceil(b) };
      brush = null;
      toast(`Selected ${fmtTs(a, app.tz, false)} → ${fmtTs(b, app.tz, false)} (${fmtDur(b - a)}). Open Attack summary to see what happened in it.`, 'info');
      return;
    }
    brush = null;
    tip = null; // the layout may change after a click (detail panel); do not leave a stale tooltip
    if (d.moved) { scheduleRefetch(); return; }
    // click
    const rect = canvas.getBoundingClientRect();
    const px = e.clientX - rect.left, py = e.clientY - rect.top;
    let best: Hit | null = null, bd = 64;
    for (const h of hits) {
      const dd = (h.x - px) ** 2 + (h.y - py) ** 2;
      if (dd < bd) { bd = dd; best = h; }
    }
    if (!best) return;
    const r = best.ref;
    const stack = best.kind === 'alert' ? overlapping(best) : [];
    if (stack.length > 1) drill({ label: `${stack.length} overlapping detections on the timeline`, tab: 'alerts', alertIds: stack.map((h) => h.ref.id) });
    else if (best.kind === 'alert') openDetail({ type: 'alert', id: r.id });
    else if (best.kind === 'link') openDetail({ type: 'link', ids: [r.id] });
    else if (best.kind === 'key') openDetail({ type: 'event', uid: r.uid });
    else if (best.kind === 'bin') drill({ label: `${r.n} detections on ${r.lane}`, tab: 'alerts', query: laneMode === 'host' ? `host:"${r.lane}"` : `user:"${r.lane}"`, from: Math.floor(r.t0), to: Math.ceil(r.t1) });
  }
  /** Alert markers drawn within 4 px of the given one (they cannot be told apart by clicking). */
  function overlapping(h: Hit): Hit[] {
    return hits.filter((o) => o.kind === 'alert' && Math.abs(o.x - h.x) <= 4 && Math.abs(o.y - h.y) <= 4);
  }
  function esc(s: string) { return String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]!); }
  function reset() { lo = fullLo; hi = fullHi; scheduleRefetch(); }
  function zoomSel() { if (app.range.from === null) return; lo = app.range.from; hi = app.range.to!; scheduleRefetch(); }
</script>

<div class="col">
  <div class="row toolbar">
    <h2>{title}</h2>
    <label class="inline" title="Hide detections below this severity">Min severity
      <select bind:value={minLevel}>{#each [1, 2, 3, 4, 5] as n}<option value={n}>{SEV[n].name}</option>{/each}</select></label>
    <label class="inline" title="One row per endpoint or per user">Rows
      <select bind:value={laneMode}><option value="host">per host</option><option value="user">per user</option></select></label>
    <label class="inline" title="Grey diamonds: service installs, log clears, account changes, explicit credentials (events, not detections)"><input type="checkbox" bind:checked={showKey} /> key events</label>
    <label class="inline" title="Dashed purple: relationships between hosts inferred by this tool (analyst-view links)"><input type="checkbox" bind:checked={showLinks} /> analyst-view links</label>
    <label class="inline" title="Shift markers by the per-host clock offsets set on the Case page"><input type="checkbox" bind:checked={applyOffsets} /> apply clock offsets</label>
    <div class="spacer"></div>
    {#if loading}<span class="mut small">loading…</span>{/if}
    <button class="btn small" onclick={reset} title="Show the whole case">Reset zoom</button>
    <button class="btn small" disabled={app.range.from === null} onclick={zoomSel} title="Zoom to the selected range">Zoom to selection</button>
    <button class="btn small primary" disabled={app.range.from === null} onclick={() => go('summary')} title="What happened in the selected range">Summarise selection</button>
    <button class="btn small" disabled={app.range.from === null} onclick={() => drill({ label: 'Selected time range', tab: 'alerts', from: app.range.from, to: app.range.to })}>Search selection</button>
  </div>
  {#if note}<div class="small" style="color:var(--fg2)">{note}</div>{/if}
  <div class="mut small">Scroll to zoom · drag to pan · <b>Shift + drag</b> to select a time range · click a marker to open it. {#if data}{data.total.toLocaleString()} detections in view ({data.mode === 'items' ? 'individual markers' : 'aggregated squares; zoom in for markers'}).{/if}</div>
  <div class="tl" bind:this={wrap}>
    <canvas bind:this={canvas} onwheel={wheel} onmousedown={down} onmousemove={move} onmouseup={up} onmouseleave={() => { tip = null; if (drag && !drag.shift) drag = null; }} aria-label="Timeline of detections per {laneMode}. Use the search view for a keyboard-accessible list."></canvas>
  </div>
  {#if data && lanes.length === 0}<div class="empty">{sources === 'custom' ? 'No detections from your Sigma rules, community packs or IOC lists at this severity. Add rule folders or packs on the Case page before the analysis.' : 'No detections at this severity.'}</div>{/if}
</div>
{#if tip}<div class="tooltip" style="left:{tip.x}px;top:{tip.y}px">{@html tip.html}</div>{/if}

<style>
  .toolbar { gap: 12px; }
  .tl { border: 1px solid var(--line); border-radius: var(--radius); overflow: hidden; user-select: none; }
  canvas { display: block; }
</style>
