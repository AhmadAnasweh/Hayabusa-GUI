<script lang="ts">
  // Detection timeline: every detection per host (or user) over time on a canvas.
  //  * drag across the lanes selects a time range (the global one: every page follows it), also inside the current
  //    selection (narrowing down step by step); drag the selection's edges to resize it, drag it by its band in the
  //    axis strip to move it; the view zooms to the selection so all of it is on screen;
  //  * Shift + drag (or the middle button) pans; the wheel scrolls the lanes, and zooms over the time axis, with Ctrl
  //    (touchpad pinch) or when every lane fits; + / - / arrow keys zoom and pan too;
  //  * hover shows a crosshair with the time under the cursor and the detections under it;
  //  * Ctrl + drag (or the Select tool) pulls a box over events and selects them; a right click on them, or anywhere in
  //    the selected range, puts them on the Hayabusa Timeline, with or without a phase;
  //  * the list below holds the detections of the selected range; a click on a square, a host name or overlapping
  //    markers narrows it to those;
  //  * every lane is reachable (the lane area scrolls; the axis stays on top); all levels are shown by default.
  // Pointer events are captured: a drag that leaves the chart still ends where the mouse is released.
  import { onMount, untrack } from 'svelte';
  import { scaleUtc, scaleTime } from 'd3-scale';
  import { utcFormat, timeFormat } from 'd3-time-format';
  import { call } from '../lib/api';
  import { app, prefs, shared, selected, inv, drill, openDetail, toast, go, setRange, showMenu, discover, caseDir } from '../lib/state.svelte';
  import type { Pill } from '../lib/state.svelte';
  import { SEV, LINK_COLOR, fmtTs, fmtDur, sev, parseJsonArr, sourceLabel, parseTs, phaseColor, fmtNum } from '../lib/format';
  import { alertMenu, queryItems, selectionMenu } from '../lib/marking';
  import HowTo from '../components/HowTo.svelte';
  import RangeList from '../components/RangeList.svelte';
  import type { Focus } from '../components/RangeList.svelte';
  import NoAnswer from '../components/NoAnswer.svelte';
  import { failure } from '../lib/api';
  import type { Failure } from '../lib/api';

  interface Props {
    /** 'builtin' = pinned Hayabusa rules, 'custom' = packs / own rules / IOC, '' = all */
    sources?: string;
    hosts?: string[];
    title?: string;
    note?: string;
  }
  let { sources = 'builtin', hosts = [], title = 'Detection timeline', note = '' }: Props = $props();
  const pageKey = untrack(() => `tl-${sources}`);
  const pageCfg = untrack(() => shared.pages[pageKey] ?? {});
  let wrap: HTMLDivElement | undefined = $state();
  let canvas: HTMLCanvasElement | undefined = $state();
  let width = $state(1000);
  let viewH = $state(500);
  let scrollY = $state(0);
  let minLevel = $state<number>(pageCfg.minLevel ?? 1);
  let laneMode = $state<'host' | 'user'>(pageCfg.laneMode ?? 'host');
  let showKey = $state(pageCfg.showKey ?? true);
  let showLinks = $state(pageCfg.showLinks ?? true);
  let applyOffsets = $state(pageCfg.applyOffsets ?? true);
  // the detections below the timeline: shown, how much of the height they get, and what a click narrowed them to
  let showList = $state<boolean>(pageCfg.showList ?? true);
  let listShare = $state<number>(pageCfg.listShare ?? 0.42);
  let focus = $state<Focus | null>(null);
  /** on a device's page: one lane, and the page itself scrolls (no height to divide) */
  const embedded = $derived(hosts.length > 0);
  let split: HTMLDivElement | undefined = $state();
  let splitting = $state(false);
  function splitMove(e: PointerEvent) {
    if (!splitting || !split) return;
    const r = split.getBoundingClientRect();
    listShare = Math.round(Math.min(0.8, Math.max(0.15, (r.bottom - e.clientY) / r.height)) * 1000) / 1000;
  }
  $effect(() => {
    const v = { minLevel, laneMode, showKey, showLinks, applyOffsets, showList, listShare };
    untrack(() => {
      if (JSON.stringify(shared.pages[pageKey] ?? {}) !== JSON.stringify(v)) shared.pages = { ...shared.pages, [pageKey]: v };
    });
  });
  let data: any = $state(null);
  let lanes: string[] = $state([]);
  let lo = $state(0);
  let hi = $state(1);
  let dataLo = $state(0);
  let dataHi = $state(1);
  let tip = $state<{ x: number; y: number; html: string } | null>(null);
  let hoverPx = $state<number | null>(null);
  let loading = $state(false);
  let fromText = $state('');
  let toText = $state('');

  const LEFT = 150, AXIS = 30, DENS = 34, LANE = 24, RIGHT = 14;
  const height = $derived(AXIS + DENS + Math.max(1, lanes.length) * LANE + 12);
  const dark = $derived(prefs.theme === 'dark');
  const plotW = $derived(Math.max(50, width - LEFT - RIGHT));
  const x = (ts: number) => LEFT + ((ts - lo) / (hi - lo)) * plotW;
  const tsAt = (px: number) => lo + ((px - LEFT) / plotW) * (hi - lo);
  // computed once per data change, not per frame: a lookup in an array of ~1,000 lanes for each of ~100,000 markers
  // made every frame of a brush drag take ~200 ms
  const laneIdx = $derived(new Map(lanes.map((l, i) => [l, i])));
  const laneLevel = $derived(new Map<string, number>(((data?.lanes ?? []) as any[]).map((x) => [x.lane, x.level])));
  const sortedItems = $derived(data?.mode === 'items' ? [...data.items].sort((a: any, b: any) => a.level - b.level) : []);
  const sortedBins = $derived(data && data.mode !== 'items' ? [...data.bins].sort((a: any, b: any) => a.level - b.level) : []);
  const laneY = (l: string) => AXIS + DENS + (laneIdx.get(l) ?? 0) * LANE + LANE / 2;
  const off = (host: string) => (applyOffsets && data?.offsets?.[host]) || 0;

  let failed = $state<Failure | null>(null);
  let asked: [number | null, number | null] = [null, null];
  /** go up with every question: zooming on asks again while the view before is still loading, and its answer may come last */
  let seq = 0, inits = 0;
  /** True when it was answered. */
  async function fetchView(from: number | null, to: number | null): Promise<boolean> {
    const my = ++seq, init = inits;
    asked = [from, to];
    loading = true;
    try {
      const d = await call('timeline', { from_ts: from, to_ts: to, min_level: minLevel, lane: laneMode, max_items: 20000, bins: Math.max(100, Math.floor(plotW / 3)), sources, hosts });
      if (from === null && init === inits) {
        // the ends of the whole case, whatever part of it was asked for meanwhile
        dataLo = d.data_min ?? d.from_ts;
        dataHi = d.data_max ?? d.to_ts;
      }
      if (my !== seq) return true;
      data = d;
      failed = null;
      // lanes: every lane that has detections in the view, in severity order; earlier lanes stay
      const next = d.lanes.map((l: any) => l.lane);
      lanes = from === null ? next : [...lanes.filter((l) => next.includes(l)), ...next.filter((l: string) => !lanes.includes(l))];
    } catch (e) {
      if (my !== seq) return false;
      failed = failure(e);
    }
    loading = false;
    return !failed;
  }

  /** the view `fitView` made, and of what: while the analyst has not zoomed or moved since, it follows the data */
  let fitted: [number, number, string] = [NaN, NaN, ''];
  const subject = () => `${caseDir()}|${sources}|${hosts.join()}`;
  /** The view shows the selected range (with a margin so its edges can be dragged), or the whole case. */
  function fitView() {
    const r = shared.range;
    if (r.from !== null || r.to !== null) {
      const a = r.from ?? dataLo, b = r.to ?? dataHi;
      const pad = Math.max(1e6, (b - a) * 0.06);
      lo = a - pad;
      hi = b + pad;
    } else {
      const pad = Math.max(1e6, (dataHi - dataLo) * 0.02);
      lo = dataLo - pad;
      hi = dataHi + pad;
    }
    fitted = [lo, hi, subject()];
    fetchView(Math.floor(lo), Math.ceil(hi));
  }

  // data span first (whole case), then the view of the current range
  async function init() {
    const my = ++inits;
    if (!(await fetchView(null, null)) || my !== inits) return;
    // zoomed in, and then another severity or a change in another window: the view stays
    if (fitted[2] === subject() && (lo !== fitted[0] || hi !== fitted[1])) fetchView(Math.floor(lo), Math.ceil(hi));
    else fitView();
  }
  $effect(() => {
    void minLevel; void laneMode; void app.dataVersion; void sources; void hosts.join(',');
    untrack(init);
  });
  // the global range changed (here or on another page / window): follow it
  let lastRange = '';
  $effect(() => {
    const k = `${shared.range.from}|${shared.range.to}`;
    untrack(() => {
      if (k === lastRange) return;
      lastRange = k;
      focus = null; // a click on a square belonged to the period before
      fromText = shared.range.from !== null ? fmtTs(shared.range.from, prefs.tz, false).replace(/ (UTC|[+-]\d\d:\d\d)$/, '') : '';
      toText = shared.range.to !== null ? fmtTs(shared.range.to, prefs.tz, false).replace(/ (UTC|[+-]\d\d:\d\d)$/, '') : '';
      if (data) fitView();
    });
  });

  let refetchTimer: ReturnType<typeof setTimeout> | undefined;
  function scheduleRefetch() {
    clearTimeout(refetchTimer);
    refetchTimer = setTimeout(() => fetchView(Math.floor(lo), Math.ceil(hi)), 220);
  }

  onMount(() => {
    const el = wrap!;
    const ro = new ResizeObserver(() => {
      width = el.clientWidth;
      viewH = el.clientHeight;
    });
    ro.observe(el);
    width = el.clientWidth;
    viewH = el.clientHeight;
    return () => ro.disconnect();
  });

  type Hit = { x: number; y: number; r: number; kind: string; ref: any };
  let hits: Hit[] = [];
  /** the Select tool: every drag selects events instead of a time range */
  let selectTool = $state(false);
  /** the box being pulled over events, in px */
  let box = $state<{ x0: number; y0: number; x1: number; y1: number } | null>(null);
  /** what the last box holds: its place on the chart, and the detections (`request` when there are too many to list) */
  let picked = $state.raw<{ from: number; to: number; lanes: string[]; n: number; ids: number[] | null; request: any } | null>(null);
  $effect(() => {
    if (!shared.selection.length) untrack(() => { if (picked?.ids) picked = null; });
  });
  // brush (selection being drawn / moved / resized), in px
  let brush = $state<{ a: number; b: number } | null>(null);
  const sel = $derived.by(() => {
    if (brush) return { a: Math.min(brush.a, brush.b), b: Math.max(brush.a, brush.b) };
    if (shared.range.from === null && shared.range.to === null) return null;
    return { a: x(shared.range.from ?? dataLo), b: x(shared.range.to ?? dataHi) };
  });

  $effect(() => {
    void width; void height; void data; void lanes; void lo; void hi; void sel; void showKey; void showLinks; void applyOffsets; void dark; void prefs.tz; void scrollY; void hoverPx; void inv.rev; void Object.keys(inv.marks).length; void app.themeRev; void box; void picked; void shared.selection.length;
    draw();
  });

  function draw() {
    if (!canvas || !data) return;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    canvas.style.width = width + 'px';
    canvas.style.height = height + 'px';
    const g = canvas.getContext('2d')!;
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    const css = getComputedStyle(document.documentElement);
    const fg = css.getPropertyValue('--fg2').trim(), line = css.getPropertyValue('--line').trim(), mut = css.getPropertyValue('--mut').trim(), panel = css.getPropertyValue('--panel').trim(), panel2 = css.getPropertyValue('--panel2').trim(), accent = css.getPropertyValue('--accent').trim();
    const tint = (a: number) => { const n = parseInt(accent.slice(1), 16); return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`; };
    const chosen = selected();
    g.fillStyle = panel;
    g.fillRect(0, 0, width, height);
    hits = [];
    // only lanes in (or next to) the visible part are drawn and hit-tested: with ~1,000 hosts a frame drew every
    // lane's markers, and a brush drag stuttered (213 ms frames on 569k detections)
    const vTop = scrollY + AXIS + DENS - LANE, vBot = scrollY + viewH + LANE;
    const onScreen = (py: number) => py >= vTop && py <= vBot;
    g.font = '11px Segoe UI, sans-serif';
    g.textBaseline = 'middle';
    // lanes
    lanes.forEach((l, i) => {
      const y = AXIS + DENS + i * LANE;
      if (y + LANE < scrollY + AXIS + DENS - LANE || y > scrollY + viewH + LANE) return;
      g.strokeStyle = line;
      g.beginPath(); g.moveTo(0, y + LANE); g.lineTo(width, y + LANE); g.stroke();
      const lv = laneLevel.get(l) ?? 0;
      g.fillStyle = sev(lv).color;
      g.fillRect(0, y + 3, 3, LANE - 6);
      g.fillStyle = fg;
      g.textAlign = 'left';
      g.fillText(l.length > 22 ? l.slice(0, 21) + '…' : l, 8, y + LANE / 2);
      if (applyOffsets && data.offsets?.[l]) { g.fillStyle = '#d28e05'; g.fillText('⏱', LEFT - 16, y + LANE / 2); }
    });
    // key events (context, not detections)
    if (showKey && laneMode === 'host') {
      g.fillStyle = mut;
      for (const k of data.key_events ?? []) {
        if (!laneIdx.has(k.host)) continue;
        const px = x(k.ts + off(k.host)), py = laneY(k.host) + 7;
        if (px < LEFT - 4 || px > width || !onScreen(py)) continue;
        g.beginPath(); g.moveTo(px, py - 3); g.lineTo(px + 3, py); g.lineTo(px, py + 3); g.lineTo(px - 3, py); g.closePath(); g.fill();
        hits.push({ x: px, y: py, r: 5, kind: 'key', ref: k });
      }
    }
    // detections: individual markers, or aggregated squares that count every detection of their bin
    if (data.mode === 'items') {
      const items = sortedItems;
      for (const it of items) {
        const px = x(it.ts + off(it.host)), py = laneY(it.lane) - 2;
        if (px < LEFT - 4 || px > width || !onScreen(py)) continue;
        const r = 2.5 + Math.max(0, it.level - 1) * 0.9;
        const m = inv.marks[it.id];
        if (m?.phase) {
          g.strokeStyle = phaseColor(m.phase, prefs.phases, prefs.theme);
          g.lineWidth = 2.5;
          g.beginPath(); g.arc(px, py, r + 3, 0, Math.PI * 2); g.stroke();
          g.lineWidth = 1;
        }
        if (chosen.has(it.id)) {
          g.strokeStyle = accent;
          g.lineWidth = 2;
          g.beginPath(); g.arc(px, py, r + (m?.phase ? 5.5 : 2.5), 0, Math.PI * 2); g.stroke();
          g.lineWidth = 1;
        }
        g.fillStyle = sev(it.level).color;
        g.beginPath(); g.arc(px, py, r, 0, Math.PI * 2); g.fill();
        if (it.is_correlation) { g.strokeStyle = fg; g.lineWidth = 1; g.stroke(); }
        hits.push({ x: px, y: py, r: Math.max(6, r + 3), kind: 'alert', ref: it });
      }
    } else {
      const w = data.bin_width;
      const rows = sortedBins;
      for (const b of rows) {
        const t = data.from_ts + b.bin * w + w / 2;
        const px = x(t), py = laneY(b.lane) - 2;
        if (px < LEFT - 12 || px > width + 12 || !onScreen(py)) continue;
        const r = Math.min(LANE / 2 - 2, 2 + Math.log2(1 + b.n));
        g.fillStyle = sev(b.level).color;
        g.globalAlpha = 0.88;
        g.fillRect(px - r, py - r, r * 2, r * 2);
        g.globalAlpha = 1;
        hits.push({ x: px, y: py, r: Math.max(6, r + 2), kind: 'bin', ref: { ...b, t0: data.from_ts + b.bin * w, t1: data.from_ts + (b.bin + 1) * w } });
      }
    }
    // analyst-view links between lanes
    if (showLinks && laneMode === 'host') {
      g.setLineDash([4, 3]);
      g.strokeStyle = LINK_COLOR;
      g.lineWidth = 1.5;
      for (const l of data.links ?? []) {
        if (!laneIdx.has(l.src_host) || !laneIdx.has(l.dst_host)) continue;
        const px = x(l.ts + off(l.src_host)), y1 = laneY(l.src_host), y2 = laneY(l.dst_host);
        if (px < LEFT || px > width) continue;
        g.beginPath(); g.moveTo(px, y1); g.lineTo(px, y2); g.stroke();
        g.fillStyle = LINK_COLOR;
        const dir = y2 > y1 ? 1 : -1;
        g.beginPath(); g.moveTo(px, y2); g.lineTo(px - 3, y2 - 5 * dir); g.lineTo(px + 3, y2 - 5 * dir); g.closePath(); g.fill();
        hits.push({ x: px, y: (y1 + y2) / 2, r: 6, kind: 'link', ref: l });
      }
      g.setLineDash([]);
      g.lineWidth = 1;
    }
    // selection (global range) with its handles
    if (sel) {
      const a = Math.max(LEFT, sel.a), b = Math.min(width - RIGHT, sel.b);
      g.fillStyle = tint(dark ? 0.16 : 0.13);
      g.fillRect(a, 0, Math.max(1, b - a), height);
      g.strokeStyle = accent;
      g.lineWidth = 2;
      for (const e of [sel.a, sel.b]) {
        if (e < LEFT || e > width - RIGHT) continue;
        g.beginPath(); g.moveTo(e, 0); g.lineTo(e, height); g.stroke();
      }
      g.lineWidth = 1;
    }
    // the box over events: being pulled, or what it selected
    const bx = box ? { x0: Math.min(box.x0, box.x1), x1: Math.max(box.x0, box.x1), y0: Math.min(box.y0, box.y1), y1: Math.max(box.y0, box.y1) } : pickedRect();
    if (bx) {
      g.fillStyle = tint(0.14);
      g.fillRect(bx.x0, bx.y0, bx.x1 - bx.x0, bx.y1 - bx.y0);
      g.strokeStyle = accent;
      g.lineWidth = 1.5;
      if (box) g.setLineDash([5, 3]);
      g.strokeRect(bx.x0, bx.y0, bx.x1 - bx.x0, bx.y1 - bx.y0);
      g.setLineDash([]);
      g.lineWidth = 1;
    }
    // crosshair
    if (hoverPx !== null && !dragState) {
      g.strokeStyle = mut;
      g.setLineDash([2, 3]);
      g.beginPath(); g.moveTo(hoverPx, scrollY + AXIS); g.lineTo(hoverPx, height); g.stroke();
      g.setLineDash([]);
    }
    // axis + density strip on top of the visible area (they stay while the lanes scroll)
    const top = scrollY;
    g.fillStyle = panel;
    g.fillRect(0, top, width, AXIS + DENS);
    g.strokeStyle = line;
    g.beginPath(); g.moveTo(0, top + AXIS + DENS); g.lineTo(width, top + AXIS + DENS); g.stroke();
    const sc = (prefs.tz === 'utc' ? scaleUtc() : scaleTime()).domain([new Date(lo / 1000), new Date(hi / 1000)]).range([LEFT, LEFT + plotW]);
    const ticks = sc.ticks(Math.max(2, Math.floor(plotW / 150)));
    const span = (hi - lo) / 1e6;
    const fmt = span < 120 ? '%H:%M:%S.%L' : span < 86400 * 2 ? '%m-%d %H:%M:%S' : span < 86400 * 60 ? '%Y-%m-%d %H:%M' : span < 86400 * 800 ? '%Y-%m-%d' : '%Y-%m';
    const f = prefs.tz === 'utc' ? utcFormat(fmt) : timeFormat(fmt);
    for (const t of ticks) {
      const px = sc(t);
      g.strokeStyle = line;
      g.beginPath(); g.moveTo(px, top + AXIS - 6); g.lineTo(px, top + AXIS); g.stroke();
      g.fillStyle = fg;
      g.textAlign = 'center';
      g.fillText(f(t), px, top + 13);
    }
    g.textAlign = 'left';
    g.fillStyle = mut;
    g.fillText(prefs.tz === 'utc' ? 'UTC' : 'local time', 6, top + 13);
    const dens: [number, number][] = data.density ?? [];
    const maxD = Math.max(1, ...dens.map((d) => d[1]));
    const bw = dens.length > 1 ? Math.max(1, x(dens[1][0]) - x(dens[0][0])) : 2;
    g.fillStyle = tint(dark ? 0.42 : 0.38);
    for (const [t, n] of dens) {
      const h = (Math.log1p(n) / Math.log1p(maxD)) * (DENS - 8);
      const px = x(t);
      if (px < LEFT - bw || px > width) continue;
      g.fillRect(px, top + AXIS + DENS - 4 - h, Math.max(1, bw - 1), h);
    }
    g.fillStyle = mut;
    g.fillText('raw events', 6, top + AXIS + DENS / 2);
    if (sel) {
      const a = Math.max(LEFT, sel.a), b = Math.min(width - RIGHT, sel.b);
      g.fillStyle = tint(dark ? 0.16 : 0.13);
      g.fillRect(a, top, Math.max(1, b - a), AXIS + DENS);
      // handles
      g.fillStyle = accent;
      for (const e of [sel.a, sel.b]) if (e >= LEFT && e <= width - RIGHT) g.fillRect(e - 3, top + AXIS - 4, 6, DENS);
    }
    if (hoverPx !== null) {
      const label = fmtTs(tsAt(hoverPx), prefs.tz, span < 600);
      const tw = g.measureText(label).width + 10;
      const lx = Math.min(Math.max(hoverPx - tw / 2, LEFT), width - tw - 2);
      g.fillStyle = panel2;
      g.fillRect(lx, top + 2, tw, 18);
      g.fillStyle = fg;
      g.fillText(label, lx + 5, top + 11);
    }
    // test hook: marker positions for the GUI test (read-only)
    (window as any).__socTimeline = {
      // the marker list only for the GUI tests (they set window.__hgTest): building it every frame costs time
      hits: (window as any).__hgTest ? hits.map((h) => ({ x: h.x, y: h.y, kind: h.kind, id: h.ref.id ?? h.ref.uid, ts: h.ref.ts, lane: h.ref.lane, n: h.ref.n, t0: h.ref.t0, t1: h.ref.t1 })) : [],
      lanes: [...lanes], mode: data.mode, lo, hi, dataLo, dataHi, scrollY, viewH, plotLeft: LEFT, plotW, axisH: AXIS + DENS, laneH: LANE,
      total: data.total, hover: hoverPx, sel: sel ? { a: sel.a, b: sel.b } : null, picked: picked ? { n: picked.n, ids: picked.ids?.length ?? null, ...pickedRect() } : null,
    };
  }

  // ---------- pointer
  type DS = { mode: 'new' | 'move' | 'a' | 'b' | 'pan' | 'box'; x0: number; y0: number; lo0: number; hi0: number; a0: number; b0: number; moved: boolean };
  let dragState: DS | null = null;
  const pt = (e: PointerEvent | MouseEvent) => {
    const r = canvas!.getBoundingClientRect();
    return { px: e.clientX - r.left, py: e.clientY - r.top };
  };
  /** in the axis + density strip at the top of the visible area (it covers lanes scrolled under it) */
  const inStrip = (py: number) => py - scrollY < AXIS + DENS;
  function hitAt(px: number, py: number): Hit | null {
    if (inStrip(py)) return null;
    let best: Hit | null = null;
    let bd = Infinity;
    for (const h of hits) {
      const d = Math.hypot(h.x - px, h.y - py);
      if (d <= h.r && d < bd) { bd = d; best = h; }
    }
    return best;
  }
  function down(e: PointerEvent) {
    if (!canvas || (e.button !== 0 && e.button !== 1)) return;
    canvas.setPointerCapture(e.pointerId);
    // keyboard focus for Escape (cancel the drag) and the zoom / pan keys; pointerdown's preventDefault stops the default
    canvas.focus({ preventScroll: true });
    const { px, py } = pt(e);
    const s = sel;
    let mode: DS['mode'] = 'new';
    if (e.shiftKey || e.button === 1) mode = 'pan';
    else if ((selectTool || e.ctrlKey || e.metaKey) && !inStrip(py)) mode = 'box';
    else if (s && Math.abs(px - s.a) <= 7) mode = 'a';
    else if (s && Math.abs(px - s.b) <= 7) mode = 'b';
    else if (s && px > s.a && px < s.b && inStrip(py)) mode = 'move';
    dragState = { mode, x0: px, y0: py, lo0: lo, hi0: hi, a0: s?.a ?? px, b0: s?.b ?? px, moved: false };
    tip = null;
    e.preventDefault();
  }
  function move(e: PointerEvent) {
    if (!canvas) return;
    const { px, py } = pt(e);
    const d = dragState;
    if (d) {
      if (Math.abs(px - d.x0) > 3 || (d.mode === 'box' && Math.abs(py - d.y0) > 3)) d.moved = true;
      if (!d.moved) return;
      const cx = Math.min(Math.max(px, LEFT), LEFT + plotW);
      if (d.mode === 'box') {
        const cy = Math.min(Math.max(py, scrollY + AXIS + DENS), scrollY + viewH);
        box = { x0: Math.max(d.x0, LEFT), y0: d.y0, x1: cx, y1: cy };
        hoverPx = null;
        // pulled past the upper or lower edge: the lanes scroll on
        if (wrap && (py > scrollY + viewH - 12 || py < scrollY + AXIS + DENS + 12)) wrap.scrollTop += py > scrollY + viewH - 12 ? 14 : -14;
        return;
      }
      if (d.mode === 'pan') {
        const dt = ((px - d.x0) / plotW) * (d.hi0 - d.lo0);
        lo = d.lo0 - dt;
        hi = d.hi0 - dt;
      } else if (d.mode === 'new') brush = { a: Math.min(Math.max(d.x0, LEFT), LEFT + plotW), b: cx };
      else if (d.mode === 'a') brush = { a: cx, b: d.b0 };
      else if (d.mode === 'b') brush = { a: d.a0, b: cx };
      else if (d.mode === 'move') {
        const dx = px - d.x0;
        brush = { a: d.a0 + dx, b: d.b0 + dx };
      }
      hoverPx = cx;
      return;
    }
    hoverPx = px >= LEFT && px <= LEFT + plotW ? px : null;
    const s = sel;
    const h = hitAt(px, py);
    app.hover = h?.kind === 'alert' ? { id: h.ref.id, row: h.ref } : null;
    canvas.style.cursor = h ? 'pointer' : selectTool && px > LEFT && !inStrip(py) ? 'cell' : s && (Math.abs(px - s.a) <= 7 || Math.abs(px - s.b) <= 7) ? 'ew-resize' : s && px > s.a && px < s.b && inStrip(py) ? 'grab' : px > LEFT ? 'crosshair' : laneAt(px, py) ? 'pointer' : 'default';
    if (!h) {
      tip = null;
      return;
    }
    tip = { x: e.clientX, y: e.clientY, html: tipHtml(h) };
  }
  function up(e: PointerEvent) {
    const d = dragState;
    dragState = null;
    if (!d) return;
    const { px, py } = pt(e);
    if (d.mode === 'pan') {
      if (d.moved) scheduleRefetch();
      return;
    }
    if (d.mode === 'box') {
      const b = box;
      box = null;
      if (d.moved && b) return void pick(b);
      // a click with Ctrl: the marker under the mouse joins or leaves the selection
      const h = hitAt(px, py);
      if (h?.kind === 'alert') shared.selection = shared.selection.includes(h.ref.id) ? shared.selection.filter((x) => x !== h.ref.id) : [...shared.selection, h.ref.id];
      else if (h) click(px, py, e);
      else clearPicked();
      return;
    }
    if (d.moved && brush) {
      if (picked) clearPicked(); // a period is selected now, no longer the events of a box
      const a = tsAt(Math.min(brush.a, brush.b)), b = tsAt(Math.max(brush.a, brush.b));
      brush = null;
      if (Math.abs(x(b) - x(a)) >= 3) {
        setRange(a, b, '');
        toast(`Time range: ${fmtTs(a, prefs.tz, false)} → ${fmtTs(b, prefs.tz, false)} (${fmtDur(b - a)}). Every page now shows this range.`, 'info');
      }
      return;
    }
    brush = null;
    if (!d.moved) click(px, py, e);
  }
  function cancel() {
    // the pointer was lost (window switch): a selection being drawn is dropped, a pan keeps its place
    if (dragState?.mode === 'pan') scheduleRefetch();
    dragState = null;
    brush = null;
    box = null;
  }
  // ---------- events selected with a box
  const SRC: Record<string, string[]> = { builtin: ['hayabusa', 'soc-tool'], custom: ['pack', 'custom', 'ioc'] };
  // A computer is a value of a field. A user's lane (the first user of each event), the one without a user and correlations over
  // several computers are not: their detections are asked for by id, or the menu of a lane would add everything of its period.
  const byName = (l: string) => laneMode === 'host' && l !== 'Cross-host correlations';
  type Asked = { request: { query: string; lang: string; filters: Pill[]; from_ts: number; to_ts: number; ids: number[] | null }; /** the computers it names */ named: string[] | null; /** how many, when that is known already */ n: number | null };
  /** the detections of these lanes in a period, with the timeline's rules and severities */
  async function requestFor(ls: string[], from: number, to: number): Promise<Asked> {
    const all = ls.length === lanes.length && !hosts.length;
    const named = !all && ls.every(byName) ? [...ls] : null;
    const request: Asked['request'] = {
      query: '',
      lang: 'kql',
      ids: null,
      filters: [
        ...(named ? [{ field: 'Host', op: 'is_one_of', value: '', values: named, negate: false }] : []),
        ...(SRC[sources] ? [{ field: 'Source', op: 'is_one_of', value: '', values: SRC[sources], negate: false }] : []),
        ...(minLevel > 1 ? [{ field: 'Level', op: 'is_one_of', value: '', values: [1, 2, 3, 4, 5].filter((n) => n >= minLevel).map((n) => SEV[n].name), negate: false }] : []),
      ] as Pill[],
      from_ts: Math.floor(from),
      to_ts: Math.ceil(to),
    };
    if (all || named) return { request, named, n: null };
    const r = await call('timeline.ids', { from_ts: request.from_ts, to_ts: request.to_ts, min_level: minLevel, lane: laneMode, lanes: ls, sources, hosts });
    return { request: { ...request, ids: r.ids }, named, n: r.total };
  }
  const howMany = async (a: Asked): Promise<number> => a.n ?? (await discover('discover.search', { ...a.request, offset: 0, limit: 1 })).total;
  const MANY = 5000;
  /** go up with every box and every menu: the count of the one before may come last */
  let picks = 0, menus = 0;
  async function pick(b: { x0: number; y0: number; x1: number; y1: number }) {
    const [x0, x1] = [Math.min(b.x0, b.x1), Math.max(b.x0, b.x1)], [y0, y1] = [Math.min(b.y0, b.y1), Math.max(b.y0, b.y1)];
    const ls = lanes.filter((l) => laneY(l) + LANE / 2 - 5 > y0 && laneY(l) - LANE / 2 + 5 < y1);
    if (!ls.length) return clearPicked();
    const [from, to] = [tsAt(x0), tsAt(x1)];
    let ids: number[] | null = null, n = 0;
    const my = ++picks;
    const single = data.mode === 'items';
    if (single) {
      // exactly the markers in the box (a host with a corrected clock is drawn at its corrected time)
      const on = new Set(ls);
      ids = sortedItems.filter((it: any) => { const t = it.ts + off(it.host); return on.has(it.lane) && t >= from && t <= to; }).sort((p: any, q: any) => p.ts - q.ts).map((it: any) => it.id);
      n = ids!.length;
    }
    let a: Asked;
    try {
      a = await requestFor(ls, from, to);
      if (!single) {
        n = await howMany(a);
        if (n <= MANY) ids = a.request.ids ?? (await discover('discover.ids', { ...a.request, cap: MANY })).ids;
      }
    } catch (e) {
      return toast(String(e), 'error');
    }
    if (my !== picks) return;
    const { request } = a;
    if (!n) return clearPicked();
    if (ids && ids.length > MANY) ids = null;
    picked = { from, to, lanes: ls, n, ids, request };
    shared.selection = ids ?? [];
    setFocus({ label: `${fmtNum(n)} selected`, ...(ids ? { ids } : { from: request.from_ts, to: request.to_ts, ...(request.ids ? { ids: request.ids } : a.named ? { hosts: a.named } : {}) }) });
  }
  function clearPicked() {
    picks++;
    picked = null;
    shared.selection = [];
    if (focus?.label.endsWith(' selected')) focus = null;
  }
  function pickedRect() {
    if (!picked || !lanes.length) return null;
    const ys = picked.lanes.filter((l) => laneIdx.has(l)).map(laneY);
    if (!ys.length) return null;
    const a = Math.max(LEFT, x(picked.from)), b = Math.min(LEFT + plotW, x(picked.to));
    return b > a ? { x0: a, x1: b, y0: Math.min(...ys) - LANE / 2 + 1, y1: Math.max(...ys) + LANE / 2 - 1 } : null;
  }
  const at = (e: MouseEvent) => ({ clientX: e.clientX, clientY: e.clientY });
  function pickedMenu(e: MouseEvent) {
    if (!picked) return;
    const extra = [{ label: 'Show them on the Search page', action: () => toSearch({ filters: picked!.request.filters, query: picked!.request.query, from: picked!.request.from_ts, to: picked!.request.to_ts, ids: picked!.ids ?? picked!.request.ids }) }];
    if (picked.ids) return selectionMenu(at(e), [...picked.ids], extra);
    showMenu(e, [...queryItems(picked.request, picked.n, `${fmtNum(picked.n)} detections`), { separator: true, label: '' }, ...extra, { label: 'Clear selection', hint: 'Esc', action: clearPicked }], `${fmtNum(picked.n)} detections selected`);
  }
  /** A right click on an empty place: everything in the selected range, or what can be done here. */
  async function emptyMenu(e: MouseEvent, px: number, py: number) {
    const p = at(e);
    const l = laneAt(px, py);
    const ranged = shared.range.from !== null || shared.range.to !== null;
    const inside = ranged && sel && px >= sel.a && px <= sel.b;
    const tools = [
      { label: 'Select events with a box', hint: 'Ctrl + drag', checked: selectTool, action: () => (selectTool = !selectTool) },
      { label: 'Zoom in here', hint: 'Ctrl + wheel', action: () => zoomAt(Math.max(px, LEFT), 0.4) },
      { label: 'The whole case', disabled: !ranged, action: resetView },
      { label: 'Add a custom event at this time…', disabled: px < LEFT, action: () => go('investigation', { addEvent: Math.round(tsAt(px) / 1e6) * 1e6 }) },
    ];
    const show = (items: any[], title: string) => showMenu(new MouseEvent('contextmenu', { ...p, cancelable: true }), items, title);
    if (!inside && !l) return show(tools, title);
    const my = menus;
    let n = 0, a: Asked;
    try {
      a = await requestFor(l ? [l] : lanes, shared.range.from ?? dataLo, shared.range.to ?? dataHi + 1);
      n = await howMany(a);
    } catch (err) {
      return toast(String(err), 'error');
    }
    if (my !== menus) return; // a menu was opened somewhere else meanwhile
    const { request } = a;
    const what = `${fmtNum(n)} detection${n === 1 ? '' : 's'}`;
    show([...queryItems(request, n, what), { separator: true, label: '' }, { label: 'Show them on the Search page', disabled: !n, action: () => toSearch({ filters: request.filters, query: request.query, from: request.from_ts, to: request.to_ts, ids: request.ids }, `${what}${l ? ` on ${l}` : ''}`) }, ...tools], `${what} ${l ? `on ${l}` : 'in the selected range'}`);
  }
  function click(px: number, py: number, e: PointerEvent) {
    const h = hitAt(px, py);
    if (!h) {
      // a host (or user) name: its detections; an empty place: the whole range again
      const l = laneAt(px, py);
      if (picked) clearPicked();
      setFocus(l ? { label: l, ...laneFilter(l) } : null);
      return;
    }
    const r = h.ref;
    const stack = h.kind === 'alert' ? hits.filter((o) => o.kind === 'alert' && Math.abs(o.x - h.x) <= 4 && Math.abs(o.y - h.y) <= 4) : [];
    if (stack.length > 1) setFocus({ label: `${stack.length} overlapping detections`, ids: stack.map((s) => s.ref.id) });
    else if (h.kind === 'alert') {
      // as a click on its row does: the details, the ring, the list and A mean the same event
      shared.selection = [r.id];
      openDetail({ type: 'alert', id: r.id });
    }
    else if (h.kind === 'link') openDetail({ type: 'link', ids: [r.id] });
    else if (h.kind === 'key') openDetail({ type: 'event', uid: r.uid });
    else if (h.kind === 'bin') setFocus({ label: `${fmtNum(square(r).n)} on ${r.lane}`, from: Math.floor(r.t0), to: Math.ceil(r.t1) - 1, ...laneFilter(r.lane) });
    void e;
  }
  /** A square on the chart: one per severity, on top of each other. Together they are what the analyst sees there. */
  function square(r: any): { n: number; levels: { level: number; n: number }[] } {
    const levels = sortedBins.filter((b: any) => b.bin === r.bin && b.lane === r.lane).map((b: any) => ({ level: b.level, n: b.n })).reverse();
    return { n: levels.reduce((a: number, b: any) => a + b.n, 0), levels };
  }
  /** the lane whose name is at this place (left of the chart) */
  function laneAt(px: number, py: number): string | null {
    if (px >= LEFT - 4 || inStrip(py)) return null;
    return lanes[Math.floor((py - AXIS - DENS) / LANE)] ?? null;
  }
  const laneFilter = (l: string) => (byName(l) ? { host: l } : { lane: { mode: laneMode, name: l } });
  function setFocus(f: Focus | null) {
    focus = f;
    if (f) showList = true;
  }
  /** What a square or the list shows, on the Search page. */
  function toSearch(r: { filters: Pill[]; query: string; from: number | null; to: number | null; ids: number[] | null }, label = focus?.label ?? '') {
    shared.search.dataView = 'alerts';
    shared.search.ids = r.ids;
    shared.search.idsLabel = r.ids ? label : '';
    shared.search.query = r.query;
    shared.search.lang = 'kql';
    shared.search.filters = [...shared.search.filters.filter((p) => p.pinned), ...r.filters];
    if (!r.ids) setRange(r.from, r.to);
    go('search');
  }
  async function context(e: MouseEvent) {
    const my = ++menus;
    const { px, py } = pt(e);
    const h = hitAt(px, py);
    const pr = pickedRect();
    // on the selected events, or in the box that selected them
    if (picked && pr && px >= pr.x0 && px <= pr.x1 && py >= pr.y0 && py <= pr.y1 && (h?.kind !== 'alert' || !picked.ids || picked.ids.includes(h.ref.id))) return pickedMenu(e);
    if (!h) return void emptyMenu(e, px, py);
    if (h.kind === 'alert') {
      alertMenu(e, { id: h.ref.id, ts: h.ref.ts, rule_title: h.ref.rule_title, host: h.ref.host, mitre_tactics: h.ref.mitre_tactics });
    } else if (h.kind === 'bin') {
      const r = h.ref;
      const sq = square(r);
      const p = at(e);
      let request: Asked['request'];
      try {
        // exactly what the square counts: its period and lane, the timeline's rules and severities
        request = (await requestFor([r.lane], r.t0, Math.ceil(r.t1) - 1)).request;
      } catch (err) {
        return toast(String(err), 'error');
      }
      if (my !== menus) return;
      showMenu(new MouseEvent('contextmenu', { ...p, cancelable: true }), [
        ...queryItems(request, sq.n, `${sq.n} detections`),
        { separator: true, label: '' },
        { label: `List these ${fmtNum(sq.n)} detections below`, action: () => click(px, py, e as PointerEvent) },
        { label: 'Show them on the Search page', action: () => toSearch({ filters: request.filters, query: request.query, from: request.from_ts, to: request.to_ts, ids: request.ids }, `${fmtNum(sq.n)} on ${r.lane}`) },
        { label: 'Select this period as the time range', action: () => setRange(r.t0, r.t1) },
      ], `${fmtNum(sq.n)} detections on ${r.lane}`);
    }
  }
  function tipHtml(best: Hit): string {
    const r = best.ref;
    const stack = best.kind === 'alert' ? hits.filter((o) => o.kind === 'alert' && Math.abs(o.x - best.x) <= 4 && Math.abs(o.y - best.y) <= 4) : [];
    if (stack.length > 1) return `<b>${stack.length} detections overlap here</b><br>${fmtTs(Math.min(...stack.map((h) => h.ref.ts)), prefs.tz)} → ${fmtTs(Math.max(...stack.map((h) => h.ref.ts)), prefs.tz)}<br>highest: ${sev(Math.max(...stack.map((h) => h.ref.level))).name}<br>${[...new Set(stack.map((h) => esc(h.ref.rule_title)))].slice(0, 4).join('<br>')}<br><i>click: list them below · wheel: zoom in</i>`;
    if (best.kind === 'alert') {
      const m = inv.marks[r.id];
      return `<b>${esc(r.rule_title)}</b><br>${prefs.threats && r.threat ? `<b style="color:var(--bad)">${esc(r.threat)}</b><br>` : ''}${r.source && r.source !== 'hayabusa' ? `caught by: ${esc(sourceLabel(r.source, r.source_name))}<br>` : ''}${sev(r.level).name} · ${esc(r.host)}<br>${fmtTs(r.ts, prefs.tz)}<br>${esc(r.channel)} ${r.event_id}${r.is_correlation ? ' · correlation' : ''}<br><span class="mut">${esc(parseJsonArr(r.mitre_tactics).join(' '))} ${esc(parseJsonArr(r.mitre_tags).join(' '))}</span>${m?.phase ? `<br>marked: <b>${esc(m.phase)}</b>` : ''}<br><i>click: details · right-click or A: add to the timeline</i>`;
    }
    if (best.kind === 'bin') return `<b>${fmtNum(square(r).n)} detection${square(r).n === 1 ? '' : 's'}</b> on ${esc(r.lane)}: ${square(r).levels.map((l) => `${fmtNum(l.n)} ${sev(l.level).name}`).join(', ')}<br>${fmtTs(r.t0, prefs.tz, false)} → ${fmtTs(r.t1, prefs.tz, false)}<br>e.g. ${esc(r.sample)}<br><i>click: list them below · right-click: mark them · wheel: zoom in for single markers</i>`;
    if (best.kind === 'link') return `<span style="color:${LINK_COLOR}">analyst-view link</span> (${r.confidence})<br><b>${esc(r.label)}</b><br>${fmtTs(r.ts, prefs.tz)}${r.skew_dependent ? '<br>⚠ depends on uncorrected clocks' : ''}<br><i>click: show condition and evidence</i>`;
    return `<b>${esc(r.kind.replace(/_/g, ' '))}</b> (event, no detection implied)<br>${esc(r.host)} · ${r.event_id}<br>${fmtTs(r.ts, prefs.tz)}<br>${esc(r.user ?? '')} ${esc(r.ip ?? '')}`;
  }
  function esc(s: string) { return String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]!); }
  function zoomAt(px: number, k: number) {
    const t = tsAt(px);
    const nlo = t - (t - lo) * k, nhi = t + (hi - t) * k;
    if (nhi - nlo < 1000) return;
    lo = nlo;
    hi = nhi;
    scheduleRefetch();
  }
  function wheel(e: WheelEvent) {
    const { px, py } = pt(e);
    const scrolls = !!wrap && wrap.scrollHeight > wrap.clientHeight + 1;
    // over the lanes the wheel scrolls them (every host stays reachable); the browser does that itself
    if (scrolls && !e.ctrlKey && !e.metaKey && !inStrip(py)) return;
    e.preventDefault();
    zoomAt(Math.max(px, LEFT), e.deltaY < 0 ? 0.8 : 1.25);
  }
  function keys(e: KeyboardEvent) {
    const mid = LEFT + plotW / 2;
    if (e.key === '+' || e.key === '=') { zoomAt(mid, 0.7); e.preventDefault(); }
    else if (e.key === '-') { zoomAt(mid, 1.4); e.preventDefault(); }
    else if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
      const dt = (hi - lo) * 0.15 * (e.key === 'ArrowLeft' ? -1 : 1);
      lo += dt; hi += dt;
      scheduleRefetch();
      e.preventDefault();
    } else if (e.key === 'Escape' && dragState) { cancel(); e.stopPropagation(); }
    else if (e.key === 'Escape' && (picked || selectTool)) { clearPicked(); selectTool = false; e.stopPropagation(); }
  }
  $effect(() => {
    const el = canvas;
    if (!el) return;
    el.addEventListener('wheel', wheel, { passive: false });
    return () => el.removeEventListener('wheel', wheel);
  });
  function preset(len: number | null) {
    if (len === null) return setRange(null, null);
    setRange(dataHi + 1 - len, dataHi + 1, '');
  }
  function applyTyped() {
    const a = fromText.trim() ? parseTs(fromText, prefs.tz) : null;
    const b = toText.trim() ? parseTs(toText, prefs.tz) : null;
    if ((fromText.trim() && a === null) || (toText.trim() && b === null)) return toast('Write times as YYYY-MM-DD HH:MM[:SS]', 'error');
    if (a !== null && b !== null && b <= a) return toast('The end must be after the start', 'error');
    setRange(a, b === null ? null : b + 999_999, '');
  }
  function resetView() {
    setRange(null, null);
    fitView();
  }
  const tipPos = $derived(tip ? { left: Math.min(tip.x + 14, window.innerWidth - 470), top: tip.y + 220 > window.innerHeight ? Math.max(4, tip.y - 200) : tip.y + 12 } : null);
</script>

<div class="col tlv">
  <div class="row toolbar">
    <h2>{title}</h2>
    <label class="inline" title="Hide detections below this severity">Min severity
      <select bind:value={minLevel}>{#each [1, 2, 3, 4, 5] as n}<option value={n}>{SEV[n].name}{n === 1 ? ' (all)' : ''}</option>{/each}</select></label>
    <label class="inline" title="One row per endpoint or per user">Rows
      <select bind:value={laneMode}><option value="host">per host</option><option value="user">per user</option></select></label>
    <label class="inline" title="Grey diamonds: service installs, log clears, account changes, explicit credentials (events, not detections)"><input type="checkbox" bind:checked={showKey} /> key events</label>
    <label class="inline" title="Dashed purple: relationships between hosts inferred by this tool (analyst-view links)"><input type="checkbox" bind:checked={showLinks} /> links</label>
    <label class="inline" title="Shift markers by the per-host clock offsets set on the Cases page"><input type="checkbox" bind:checked={applyOffsets} /> clock offsets</label>
    <label class="inline" title="List the detections of the selected range under the timeline"><input type="checkbox" bind:checked={showList} data-testid="tl-show-list" /> list below</label>
    <button class="btn small" class:primary={selectTool} aria-pressed={selectTool} onclick={() => { selectTool = !selectTool; canvas?.focus({ preventScroll: true }); }} title="Hold the mouse and pull a box over events, then right-click them: onto the timeline with or without a phase. Without this tool: Ctrl + drag." data-testid="tl-box-tool">⬚ Select events</button>
    <div class="spacer"></div>
    <span class="mut small ld" class:show={loading}>loading…</span>
    <button class="btn small" onclick={() => zoomAt(LEFT + plotW / 2, 0.6)} title="Zoom in [+]" aria-label="Zoom in">＋</button>
    <button class="btn small" onclick={() => zoomAt(LEFT + plotW / 2, 1.6)} title="Zoom out [-]" aria-label="Zoom out">－</button>
    <button class="btn small" onclick={resetView} title="Whole case, no time range">Reset</button>
    <button class="btn small primary" disabled={shared.range.from === null && shared.range.to === null} onclick={() => go('summary')} title="What happened in the selected range">Summarise</button>
    <button class="btn small" disabled={shared.range.from === null && shared.range.to === null} onclick={() => drill({ label: 'Selected time range', tab: 'alerts', from: shared.range.from, to: shared.range.to })}>Search range</button>
  </div>
  <div class="row toolbar small">
    <span class="mut">Range</span>
    <div class="seg" role="group" aria-label="Presets">
      {#each [[3600e6, 'Last 1h'], [86400e6, 'Last 24h'], [7 * 86400e6, 'Last 7d']] as [len, l]}<button onclick={() => preset(len as number)} title="The last {String(l).slice(5)} of the data (up to the last detection)">{l}</button>{/each}
      <button onclick={() => preset(null)} title="The whole case">All</button>
    </div>
    <label class="inline">Start <input class="mono t" bind:value={fromText} placeholder="YYYY-MM-DD HH:MM:SS" onkeydown={(e) => e.key === 'Enter' && applyTyped()} aria-label="Range start" /></label>
    <label class="inline">End <input class="mono t" bind:value={toText} placeholder="YYYY-MM-DD HH:MM:SS" onkeydown={(e) => e.key === 'Enter' && applyTyped()} aria-label="Range end" /></label>
    <button class="btn small" onclick={applyTyped}>Apply</button>
    <span class="mut">({prefs.tz === 'utc' ? 'UTC' : 'local time'})</span>
    <div class="spacer"></div>
    <span class="mut">Drag: select a time range · <b>Ctrl+drag: select events</b> · right-click: add to the timeline · Shift+drag: pan · Ctrl+wheel: zoom</span>
  </div>
  {#if note}<div class="small" style="color:var(--fg2)">{note}</div>{/if}
  {#if failed}<NoAnswer {failed} onretry={() => (asked[0] === null ? init() : fetchView(...asked))} note={data ? 'What is drawn is the view before.' : ''} />{/if}
  <div class="mut small status" data-testid="tl-status">
    {#if failed}{:else if data}{fmtNum(data.total)} detection{data.total === 1 ? '' : 's'} in view on {lanes.length} {laneMode === 'host' ? 'host' : 'user'}{lanes.length === 1 ? '' : 's'}, all shown{data.mode === 'items' ? ' as individual markers' : ' (aggregated: each square counts every detection of its period; zoom in for single markers)'}.{#if minLevel > 1}{' '}Below {SEV[minLevel].name} is hidden.{/if}{/if}
  </div>
  <div class="stack" bind:this={split} style={embedded ? `grid-template-rows: auto${showList ? ' 8px 400px' : ''}` : showList ? `grid-template-rows: minmax(110px, ${1 - listShare}fr) 8px minmax(110px, ${listShare}fr)` : 'grid-template-rows: minmax(0, 1fr)'}>
    <div class="tl" bind:this={wrap} onscroll={() => (scrollY = wrap?.scrollTop ?? 0)}>
      <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
      <canvas bind:this={canvas} tabindex="0" onpointerdown={down} onpointermove={move} onpointerup={up} onpointercancel={cancel} onlostpointercapture={() => { if (dragState) cancel(); }}
        onpointerleave={() => { if (!dragState) { tip = null; hoverPx = null; app.hover = null; } }} oncontextmenu={(e) => { e.preventDefault(); context(e); }} onkeydown={keys}
        aria-label="Timeline of detections per {laneMode}. Drag to select a time range; the Search page lists the same detections with the keyboard."></canvas>
    </div>
    {#if showList && data}
      <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
      <div class="bar" class:on={splitting} class:fixed={embedded} role="separator" aria-orientation="horizontal" aria-label="Resize the list" tabindex="0"
        onpointerdown={(e) => { (e.currentTarget as Element).setPointerCapture(e.pointerId); splitting = true; }} onpointermove={splitMove} onpointerup={(e) => { splitting = false; (e.currentTarget as HTMLElement).blur(); /* moved with the mouse: the arrow keys stay with the detections */ }} onpointercancel={() => (splitting = false)}
        onkeydown={(e) => { const d = e.key === 'ArrowUp' ? 0.03 : e.key === 'ArrowDown' ? -0.03 : 0; if (d) { listShare = Math.min(0.8, Math.max(0.15, listShare + d)); e.preventDefault(); } }}></div>
      <RangeList {sources} {hosts} {minLevel} view={{ from: lo, to: hi }} {focus} onclear={() => (focus = null)} onsearch={toSearch} />
    {/if}
  </div>
  {#if data && lanes.length === 0}<div class="empty">{sources === 'custom' ? 'No detections from your Sigma rules, community packs or IOC lists at this severity. Add rule folders or packs on the Cases page before the analysis.' : 'No detections at this severity in this period.'}{#if sources === 'custom'} <HowTo id="own-rules" />{/if}</div>{/if}
</div>
{#if tip && tipPos}<div class="tooltip" style="left:{tipPos.left}px;top:{tipPos.top}px">{@html tip.html}</div>{/if}

<style>
  .tlv { min-height: 0; }
  .toolbar { gap: 10px; }
  .seg { display: inline-flex; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; }
  .seg button { background: var(--panel2); border: 0; padding: 2px 9px; cursor: pointer; font-size: 12px; }
  .seg button + button { border-left: 1px solid var(--line2); }
  .seg button:hover { background: var(--hover); }
  .t { width: 160px; }
  .stack { flex: 1; min-height: 0; display: grid; grid-template-columns: minmax(0, 1fr); }
  .bar { cursor: row-resize; position: relative; touch-action: none; }
  .bar::after { content: ''; position: absolute; top: 3px; left: 0; right: 0; height: 2px; background: var(--line); border-radius: 1px; }
  .bar.fixed { visibility: hidden; }
  .bar:hover::after, .bar.on::after, .bar:focus-visible::after { background: var(--accent); }
  .tl { min-height: 0; border: 1px solid var(--line); border-radius: var(--radius); overflow-y: auto; overflow-x: hidden; user-select: none; }
  canvas { display: block; touch-action: none; outline: none; }
  canvas:focus-visible { box-shadow: inset 0 0 0 2px var(--focus); }
  .status { min-height: 18px; }
  /* keeps its place, so the toolbar does not move with every reload */
  .ld { visibility: hidden; }
  .ld.show { visibility: inherit; transition: visibility 0s .3s; }
</style>
