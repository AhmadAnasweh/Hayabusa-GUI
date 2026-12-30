<script lang="ts">
  // Histogram of the search result (Kibana Discover): detections per interval, stacked by level. Hover a bar for
  // its counts; click a bar to zoom to its interval; drag across bars to select a time range. The range is the
  // global one: every page follows it.
  import { scaleUtc, scaleTime } from 'd3-scale';
  import { utcFormat, timeFormat } from 'd3-time-format';
  import { prefs } from '../../lib/state.svelte';
  import { SEV, fmtTs, fmtNum } from '../../lib/format';

  interface Props {
    hist: any;
    total: number | null;
    loading?: boolean;
    /** there was no answer */
    none?: boolean;
    onrange: (from: number, to: number) => void;
  }
  let { hist, total, loading = false, none = false, onrange }: Props = $props();
  let box: HTMLDivElement | undefined = $state();
  let width = $state(900);
  const H = 96, PLOT = 74, LEFT = 44, RIGHT = 8;
  $effect(() => {
    const el = box;
    if (!el) return;
    const ro = new ResizeObserver(() => (width = el.clientWidth));
    ro.observe(el);
    width = el.clientWidth;
    return () => ro.disconnect();
  });

  const lo = $derived(hist?.lo ?? 0);
  const hi = $derived(Math.max(hist?.hi ?? 1, lo + 1));
  const w = $derived(hist?.interval_us ?? 1);
  const plotW = $derived(Math.max(50, width - LEFT - RIGHT));
  const x = (t: number) => LEFT + ((t - lo) / (hi - lo)) * plotW;
  const tAt = (px: number) => lo + ((Math.min(Math.max(px, LEFT), LEFT + plotW) - LEFT) / plotW) * (hi - lo);
  const maxN = $derived(Math.max(1, ...((hist?.buckets ?? []) as any[]).map((b) => b[1])));
  const ORDER = [1, 2, 3, 4, 5];

  /** bars: one stacked column per bucket (2 px surface gap between segments when there is room) */
  const bars = $derived.by(() => {
    const out: { t: number; x: number; bw: number; n: number; segs: { y: number; h: number; c: string }[]; lv: number[] }[] = [];
    for (const b of (hist?.buckets ?? []) as any[]) {
      const [t, n, lv] = b;
      const x0 = x(Math.max(t, lo));
      const x1 = x(Math.min(t + w, hi));
      const slot = Math.max(1, x1 - x0);
      const bw = Math.max(1, slot - (slot >= 5 ? 2 : slot >= 3 ? 1 : 0));
      const total = (n / maxN) * PLOT;
      const segs: { y: number; h: number; c: string }[] = [];
      let y = PLOT;
      const parts = ORDER.map((l) => lv[l] ?? 0).concat([lv[0] ?? 0]);
      const levels = [...ORDER, 0];
      const visible = parts.filter((p) => p > 0).length;
      const gap = total > visible * 4 ? 2 : 0;
      for (let i = 0; i < parts.length; i++) {
        if (!parts[i]) continue;
        let h = (parts[i] / n) * total;
        h = Math.max(h, 1);
        const hh = Math.max(1, h - (gap && i < parts.length ? gap : 0));
        segs.push({ y: y - hh, h: hh, c: SEV[levels[i]].color });
        y -= h;
      }
      out.push({ t, x: x0 + (slot - bw) / 2, bw, n, segs, lv });
    }
    return out;
  });

  const ticks = $derived.by(() => {
    if (!hist) return [];
    const sc = (prefs.tz === 'utc' ? scaleUtc() : scaleTime()).domain([new Date(lo / 1000), new Date(hi / 1000)]).range([LEFT, LEFT + plotW]);
    const span = (hi - lo) / 1e6;
    const fmt = span < 120 ? '%H:%M:%S' : span < 86400 * 2 ? '%m-%d %H:%M' : span < 86400 * 400 ? '%Y-%m-%d' : '%Y-%m';
    const f = prefs.tz === 'utc' ? utcFormat(fmt) : timeFormat(fmt);
    return sc.ticks(Math.max(2, Math.floor(plotW / 120))).map((d) => ({ x: sc(d), label: f(d) }));
  });

  // pointer: drag selects, click zooms to the bar's interval
  let drag = $state<{ a: number; b: number; x0: number } | null>(null);
  let tip = $state<{ x: number; y: number; bar: (typeof bars)[number] } | null>(null);
  let hoverX = $state<number | null>(null);
  let svg: SVGSVGElement | undefined = $state();
  const px = (e: PointerEvent) => e.clientX - (svg?.getBoundingClientRect().left ?? 0);
  function down(e: PointerEvent) {
    if (e.button !== 0 || !hist) return;
    (e.currentTarget as Element).setPointerCapture(e.pointerId);
    const p = px(e);
    drag = { a: tAt(p), b: tAt(p), x0: e.clientX };
    tip = null;
  }
  function move(e: PointerEvent) {
    const p = px(e);
    hoverX = p >= LEFT && p <= LEFT + plotW ? p : null;
    if (drag) {
      drag.b = tAt(p);
      return;
    }
    const b = bars.find((bb) => p >= bb.x - 1.5 && p <= bb.x + bb.bw + 1.5);
    tip = b ? { x: e.clientX, y: e.clientY, bar: b } : null;
  }
  function up(e: PointerEvent) {
    if (!drag) return;
    const d = drag;
    drag = null;
    if (Math.abs(e.clientX - d.x0) > 4) onrange(Math.min(d.a, d.b), Math.max(d.a, d.b));
    else {
      const b = bars.find((bb) => px(e) >= bb.x - 1.5 && px(e) <= bb.x + bb.bw + 1.5);
      if (b) onrange(b.t, b.t + w - 1);
    }
  }
  function cancel() {
    drag = null;
    tip = null;
    hoverX = null;
  }
  const tipPos = $derived.by(() => {
    if (!tip) return null;
    const W = 230, Hh = 150;
    return { left: Math.min(tip.x + 14, window.innerWidth - W - 8), top: tip.y + Hh + 20 > window.innerHeight ? tip.y - Hh - 10 : tip.y + 16 };
  });
  const showTs = (us: number) => fmtTs(us, prefs.tz, false);
</script>

<div class="hist" bind:this={box}>
  <div class="hh">
    <span class="tot" data-testid="hit-count">{#if none}no answer{:else if total === null}…{:else}<b>{fmtNum(total)}</b> hit{total === 1 ? '' : 's'}{/if}</span>
    {#if hist?.interval}<span class="mut small">Interval: auto ({hist.interval})</span>{/if}
    {#if loading}<span class="mut small">updating…</span>{/if}
    <div class="spacer"></div>
    <span class="lg small" aria-label="Levels">{#each [5, 4, 3, 2, 1] as l}<span><i style="background:{SEV[l].color}"></i>{SEV[l].name}</span>{/each}</span>
  </div>
  <svg bind:this={svg} {width} height={H} role="img" aria-label="Detections over time, stacked by level. Drag to select a time range; click a bar to zoom to it." style="touch-action:none">
    <line x1={LEFT} x2={LEFT + plotW} y1={PLOT + 0.5} y2={PLOT + 0.5} stroke="var(--line2)" />
    <text x={LEFT - 6} y={10} text-anchor="end" class="ax">{fmtNum(maxN)}</text>
    <text x={LEFT - 6} y={PLOT} text-anchor="end" class="ax">0</text>
    {#each ticks as t}
      <line x1={t.x} x2={t.x} y1={PLOT} y2={PLOT + 4} stroke="var(--line2)" />
      <text x={t.x} y={PLOT + 16} text-anchor="middle" class="ax">{t.label}</text>
    {/each}
    {#each bars as b (b.t)}
      <g class:dim={!!tip && tip.bar !== b}>
        {#each b.segs as s}<rect x={b.x} y={s.y} width={b.bw} height={s.h} fill={s.c} rx={b.bw >= 8 ? 2 : 0} />{/each}
      </g>
    {/each}
    {#if hoverX !== null && !drag}<line x1={hoverX} x2={hoverX} y1="0" y2={PLOT} stroke="var(--fg2)" stroke-dasharray="2 3" pointer-events="none" />{/if}
    {#if drag}
      {@const a = x(Math.min(drag.a, drag.b))}{@const bb = x(Math.max(drag.a, drag.b))}
      <rect x={a} y="0" width={Math.max(1, bb - a)} height={PLOT} fill="var(--accent)" opacity="0.2" stroke="var(--accent)" stroke-dasharray="4 3" />
    {/if}
    <rect x={LEFT} y="0" width={plotW} height={H} fill="transparent" class="hit" onpointerdown={down} onpointermove={move} onpointerup={up} onpointercancel={cancel} onpointerleave={() => { if (!drag) { tip = null; hoverX = null; } }} role="presentation" />
  </svg>
  {#if !hist?.buckets?.length && total === 0}<div class="mut small empty-h">No detections in this time range for this search.</div>{/if}
</div>
{#if tip && tipPos}
  <div class="tooltip" style="left:{tipPos.left}px;top:{tipPos.top}px;width:230px">
    <div class="mut">{showTs(tip.bar.t)}<br />→ {showTs(tip.bar.t + w)}</div>
    <div><b>{fmtNum(tip.bar.n)}</b> detection{tip.bar.n === 1 ? '' : 's'}</div>
    {#each [5, 4, 3, 2, 1] as l}{#if tip.bar.lv[l]}<div class="tl"><i style="background:{SEV[l].color}"></i>{SEV[l].name}<span>{fmtNum(tip.bar.lv[l])}</span></div>{/if}{/each}
    <div class="mut small">click: zoom to this interval · drag: select a range</div>
  </div>
{/if}

<style>
  .hist { display: grid; gap: 2px; min-width: 0; }
  .hh { display: flex; gap: 10px; align-items: baseline; }
  .tot { font-size: 14px; }
  .lg { display: inline-flex; gap: 9px; color: var(--fg2); }
  .lg i, .tl i { display: inline-block; width: 9px; height: 9px; border-radius: 2px; margin-right: 4px; vertical-align: -1px; }
  svg { display: block; }
  .ax { font-size: 10px; fill: var(--mut); }
  .hit { cursor: crosshair; }
  g.dim { opacity: 0.55; }
  .tl { display: flex; align-items: center; gap: 2px; }
  .tl span { margin-left: auto; font-variant-numeric: tabular-nums; }
  .empty-h { padding: 2px 44px; }
</style>
