<script lang="ts">
  // When the hits of a search happened: one bar per time bin. Drag across bars to search only that period,
  // click one bar for its bin. Like the histogram above Kibana's Discover.
  import { app, prefs } from '../lib/state.svelte';
  import { fmtTs, fmtNum, fmtDur } from '../lib/format';

  interface Props {
    data: { lo: number | null; hi: number | null; width: number; bins: [number, number][] } | null;
    loading?: boolean;
    onrange: (from: number, to: number) => void;
  }
  let { data, loading = false, onrange }: Props = $props();

  let box: HTMLDivElement | undefined = $state();
  let W = $state(800);
  const H = 74;
  $effect(() => {
    if (!box) return;
    const ro = new ResizeObserver(() => box && (W = Math.max(200, box.clientWidth)));
    ro.observe(box);
    return () => ro.disconnect();
  });

  const max = $derived(Math.max(1, ...(data?.bins ?? []).map((b) => b[1])));
  const x = (t: number) => (data && data.lo !== null && data.hi !== null ? ((t - data.lo) / Math.max(1, data.hi - data.lo)) * W : 0);
  const t = (px: number) => (data && data.lo !== null && data.hi !== null ? data.lo + (px / W) * (data.hi - data.lo) : 0);
  const bw = $derived(data && data.lo !== null ? Math.max(1, (data.width / Math.max(1, data.hi! - data.lo)) * W - 1) : 1);

  let drag: { a: number; b: number } | null = $state(null);
  let tip: { x: number; y: number; text: string } | null = $state(null);
  function down(e: PointerEvent) {
    if (!data?.bins.length) return;
    const r = (e.currentTarget as SVGElement).getBoundingClientRect();
    drag = { a: e.clientX - r.left, b: e.clientX - r.left };
    (e.currentTarget as SVGElement).setPointerCapture(e.pointerId);
  }
  function move(e: PointerEvent) {
    const r = (e.currentTarget as SVGElement).getBoundingClientRect();
    const px = Math.max(0, Math.min(W, e.clientX - r.left));
    if (drag) drag = { ...drag, b: px };
    if (data?.bins.length) {
      const tt = t(px);
      const bin = data.bins.find(([k]) => tt >= k && tt < k + data.width);
      tip = { x: e.clientX + 12, y: e.clientY + 12, text: `${fmtTs(bin ? bin[0] : tt, prefs.tz, false)} · ${fmtNum(bin ? bin[1] : 0)} hit(s)${drag ? '' : ' · drag to choose a period'}` };
    }
  }
  function up() {
    if (!drag || !data) return;
    const a = Math.min(drag.a, drag.b);
    const b = Math.max(drag.a, drag.b);
    drag = null;
    if (b - a < 4) {
      // a click: that one bin
      const tt = t(a);
      const bin = data.bins.find(([k]) => tt >= k && tt < k + data.width);
      if (bin) onrange(bin[0], bin[0] + data.width - 1);
      return;
    }
    onrange(Math.floor(t(a)), Math.ceil(t(b)));
  }
</script>

<div class="hist" bind:this={box} class:stale={loading}>
  {#if data && data.lo !== null && data.bins.length}
    <svg width={W} height={H + 16} role="img" aria-label="Hits over time" onpointerdown={down} onpointermove={move} onpointerup={up} onpointerleave={() => (tip = null)}>
      {#each data.bins as [k, n] (k)}
        {@const h = Math.max(2, (Math.sqrt(n) / Math.sqrt(max)) * (H - 4))}
        <rect x={x(k)} y={H - h} width={bw} height={h} rx={bw > 6 ? 2 : 0} class="bar" />
      {/each}
      {#if drag}<rect x={Math.min(drag.a, drag.b)} y="0" width={Math.abs(drag.b - drag.a)} height={H} class="sel" />{/if}
      <line x1="0" x2={W} y1={H + 0.5} y2={H + 0.5} class="axis" />
      <text x="2" y={H + 13} class="lbl">{fmtTs(data.lo, prefs.tz, false)}</text>
      <text x={W - 2} y={H + 13} class="lbl" text-anchor="end">{fmtTs(data.hi, prefs.tz, false)}</text>
      <text x={W / 2} y={H + 13} class="lbl" text-anchor="middle">one bar = {fmtDur(data.width)} · height ∝ √hits · drag to choose a period</text>
    </svg>
  {:else if !loading}
    <div class="mut small empty">No hits to draw.</div>
  {/if}
</div>
{#if tip}<div class="tooltip" style="left:{tip.x}px;top:{tip.y}px">{tip.text}</div>{/if}

<style>
  .hist { min-height: 90px; border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel); padding: 4px 6px 0; overflow: hidden; }
  .hist.stale { opacity: .55; }
  svg { display: block; cursor: crosshair; user-select: none; }
  .bar { fill: var(--accent); opacity: .85; }
  .sel { fill: var(--accent); opacity: .18; }
  .axis { stroke: var(--line2); }
  .lbl { font-size: 10px; fill: var(--mut); }
  .empty { padding: 30px 10px; text-align: center; }
</style>
