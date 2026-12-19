<script lang="ts">
  // Time window of the network topology. An activity strip (connections per hour; wheel to zoom down to
  // single hours) to drag a window on, snapped to whole hours, and From / To fields to type exact times.
  // Times are shown and typed in the display zone (UTC / local); the window itself is UTC microseconds.
  import { app, prefs } from '../lib/state.svelte';
  import { fmtTs, fmtNum, parseTs } from '../lib/format';

  type Hour = [number, number, number, number]; // hour start (UTC µs), connections, successful, failed
  interface Props {
    /** hours with connections, ascending (net.topology `hours`) */
    hours: Hour[];
    /** first and last connection of the case (µs) */
    lo: number;
    hi: number;
    /** the window; null = from the start / to the end of the case */
    from: number | null;
    to: number | null;
    /** the strip's zoom; null = whole case */
    viewLo: number | null;
    viewHi: number | null;
  }
  let { hours, lo, hi, from = $bindable(), to = $bindable(), viewLo = $bindable(), viewHi = $bindable() }: Props = $props();

  const H = 3_600_000_000;
  const PAD = 8;
  const BH = 52; // bar area height: successful above the centre line, failed below
  const MID = BH / 2;
  const HALF = MID - 2;
  // bin sizes in hours; the strip uses the smallest that leaves every bin at least 4 px wide
  const UNITS = [1, 2, 3, 6, 12, 24, 48, 168, 720, 2160, 8760];

  const offMs = (ms: number) => (prefs.tz === 'utc' ? 0 : -new Date(ms).getTimezoneOffset() * 60_000);
  /** Start of the `unitH`-hour block (days for 24 h and more) that holds `us`, in the display zone. */
  function floorTo(us: number, unitH: number): number {
    const ms = Math.floor(us / 1000);
    const o = offMs(ms);
    const u = unitH * 3_600_000;
    return (Math.floor((ms + o) / u) * u - o) * 1000;
  }
  const floorHour = (us: number) => floorTo(us, 1);
  const ceilHour = (us: number) => (floorHour(us) === us ? us : floorHour(us) + H);

  const caseLo = $derived(floorHour(lo));
  const caseHi = $derived(floorHour(hi) + H);
  const dom = $derived.by((): [number, number] => {
    let a = Math.max(caseLo, viewLo ?? caseLo);
    let b = Math.min(caseHi, viewHi ?? caseHi);
    if (b - a < H) [a, b] = [caseLo, caseHi];
    return [a, b];
  });

  let width = $state(900);
  let box: HTMLDivElement | undefined = $state();
  let svg: SVGSVGElement | undefined = $state();
  $effect(() => {
    const el = box;
    if (!el) return;
    const ro = new ResizeObserver(() => (width = el.clientWidth));
    ro.observe(el);
    width = el.clientWidth;
    return () => ro.disconnect();
  });
  const svgW = $derived(Math.max(120, width - 2)); // the 1 px border on both sides
  const plotW = $derived(svgW - 2 * PAD);
  const x = (us: number) => PAD + ((us - dom[0]) / (dom[1] - dom[0])) * plotW;
  const tsAtPx = (px: number) => dom[0] + ((Math.min(Math.max(px, PAD), PAD + plotW) - PAD) / plotW) * (dom[1] - dom[0]);

  const unit = $derived.by(() => {
    const spanH = (dom[1] - dom[0]) / H;
    const maxBins = Math.max(12, plotW / 4);
    return UNITS.find((u) => spanH / u <= maxBins) ?? UNITS[UNITS.length - 1];
  });

  const bins = $derived.by(() => {
    const m = new Map<number, { t: number; n: number; ok: number; fail: number }>();
    for (const [t, n, ok, fail] of hours) {
      if (t + H <= dom[0] || t >= dom[1]) continue;
      const b = floorTo(t, unit);
      const e = m.get(b) ?? { t: b, n: 0, ok: 0, fail: 0 };
      e.n += n;
      e.ok += ok;
      e.fail += fail;
      m.set(b, e);
    }
    return [...m.values()].sort((a, b) => a.t - b.t);
  });

  const dark = $derived(prefs.theme === 'dark');
  const OK_C = $derived(dark ? '#3987e5' : '#1565c0');
  const FAIL_C = '#e34948';

  /** Column growing up from `base`: rounded top (the data end), square foot on the baseline. */
  function colUp(x0: number, base: number, w: number, h: number, r: number): string {
    const y = base - h;
    r = Math.min(r, w / 2, h);
    if (r <= 0.5) return `M${x0},${base}V${y}H${x0 + w}V${base}Z`;
    return `M${x0},${base}V${y + r}Q${x0},${y} ${x0 + r},${y}H${x0 + w - r}Q${x0 + w},${y} ${x0 + w},${y + r}V${base}Z`;
  }
  /** Column growing down from `base`, rounded at the bottom. */
  function colDown(x0: number, base: number, w: number, h: number, r: number): string {
    const y = base + h;
    r = Math.min(r, w / 2, h);
    if (r <= 0.5) return `M${x0},${base}V${y}H${x0 + w}V${base}Z`;
    return `M${x0},${base}V${y - r}Q${x0},${y} ${x0 + r},${y}H${x0 + w - r}Q${x0 + w},${y} ${x0 + w},${y - r}V${base}Z`;
  }

  // Mirrored: successful connections above the centre line, failed below, both on one square-root scale,
  // so a handful of successful logons stays visible next to thousands of brute-force attempts.
  const bars = $derived.by(() => {
    const mx = Math.max(1, ...bins.map((b) => Math.max(b.ok, b.fail)));
    const hOf = (n: number) => (n > 0 ? Math.max(2, Math.sqrt(n / mx) * HALF) : 0);
    return bins.map((b) => {
      const x0 = x(Math.max(b.t, dom[0]));
      const x1 = x(Math.min(b.t + unit * H, dom[1]));
      const slot = Math.max(1, x1 - x0);
      const gap = slot >= 6 ? 2 : slot >= 3 ? 1 : 0;
      const bw = Math.max(1, Math.min(24, slot - gap));
      const bx = x0 + (slot - bw) / 2;
      const r = bw >= 8 ? 4 : bw >= 4 ? 1.5 : 0;
      const okPath = b.ok > 0 ? colUp(bx, MID - 1, bw, hOf(b.ok), r) : '';
      const failPath = b.fail > 0 ? colDown(bx, MID + 1, bw, hOf(b.fail), r) : '';
      return { ...b, x0, slot, failPath, okPath };
    });
  });

  // axis: tick step from the same unit list, roughly one label per 110 px
  const ticks = $derived.by(() => {
    const spanH = (dom[1] - dom[0]) / H;
    const step = UNITS.find((u) => spanH / u <= Math.max(2, plotW / 110)) ?? 8760;
    const out: { x: number; label: string; strong: boolean }[] = [];
    let t = floorTo(dom[0], step);
    if (t < dom[0]) t += step * H;
    for (let i = 0; t <= dom[1] && i < 60; i++, t = floorTo(t + step * H + H / 2, step)) {
      const s = fmtTs(t, prefs.tz, false); // YYYY-MM-DD HH:MM:SS …
      const midnight = s.slice(11, 16) === '00:00';
      // hour ticks: the date at midnight and on the first tick, so the day is always on screen
      const label = step >= 720 ? s.slice(0, 7) : step >= 24 ? s.slice(0, 10) : midnight ? s.slice(5, 10) : i === 0 ? s.slice(5, 16) : s.slice(11, 16);
      out.push({ x: x(t), label, strong: step < 24 && midnight });
    }
    return out;
  });

  // ---------- window
  const hasWin = $derived(from !== null || to !== null);
  const selA = $derived(from ?? caseLo);
  const selB = $derived(to ?? caseHi);
  const inWindow = $derived(hours.reduce((a, [t, n, ok]) => (t >= selA && t < selB ? { n: a.n + n, ok: a.ok + ok } : a), { n: 0, ok: 0 }));

  function setWindow(a: number, b: number) {
    if (b <= a) b = a + H;
    if (a <= caseLo && b >= caseHi) {
      from = null;
      to = null;
    } else {
      from = a;
      to = b;
    }
    keepVisible(a, b);
  }
  /** Scroll the strip's zoom so the window is in view (zooming out only if the window is wider). */
  function keepVisible(a: number, b: number) {
    if (a >= dom[0] && b <= dom[1]) return;
    const w = dom[1] - dom[0];
    if (b - a > w) return setView(a - (b - a) * 0.1, b + (b - a) * 0.1);
    const m = (a + b) / 2;
    setView(m - w / 2, m + w / 2);
  }
  function setView(a: number, b: number) {
    if (b - a < 6 * H) {
      const m = (a + b) / 2;
      [a, b] = [m - 3 * H, m + 3 * H];
    }
    if (a < caseLo) [a, b] = [caseLo, Math.min(caseHi, b + (caseLo - a))];
    if (b > caseHi) [a, b] = [Math.max(caseLo, a - (b - caseHi)), caseHi];
    if (a <= caseLo && b >= caseHi) {
      viewLo = null;
      viewHi = null;
    } else {
      viewLo = a;
      viewHi = b;
    }
  }
  const zoomAround = (c: number, k: number) => setView(c - (c - dom[0]) * k, c + (dom[1] - c) * k);
  function zoomToWindow() {
    const pad = Math.max(2 * H, (selB - selA) * 0.25);
    setView(selA - pad, selB + pad);
  }
  function wholeCase() {
    from = null;
    to = null;
    viewLo = null;
    viewHi = null;
  }
  /** A window of `len` starting at the current start (or at the first connection in view). */
  function preset(len: number) {
    const first = hours.find(([t]) => t >= dom[0])?.[0] ?? dom[0];
    const a = floorHour(from ?? first);
    setWindow(a, a + len);
  }
  const len = $derived(from !== null && to !== null ? to - from : null);
  const nextHour = $derived.by(() => {
    const end = to;
    return end === null ? undefined : hours.find(([t]) => t >= end);
  });
  const prevHour = $derived.by(() => {
    if (from === null) return undefined;
    let p: Hour | undefined;
    for (const h of hours) {
      if (h[0] < from) p = h;
      else break;
    }
    return p;
  });
  /** Same length, at the next / previous period that has connections (empty hours are skipped). */
  function step(dir: 1 | -1) {
    if (len === null || from === null || to === null) return;
    if (dir > 0 && nextHour) {
      const a = Math.max(to, floorHour(nextHour[0]));
      setWindow(a, a + len);
    } else if (dir < 0 && prevHour) {
      const b = Math.min(from, floorHour(prevHour[0]) + H);
      setWindow(b - len, b);
    }
  }

  function durText(us: number): string {
    const m = Math.round(us / 60e6);
    const d = Math.floor(m / 1440), h = Math.floor((m % 1440) / 60), mi = m % 60;
    return [d ? `${d} day${d > 1 ? 's' : ''}` : '', h ? `${h} h` : '', mi ? `${mi} min` : ''].filter(Boolean).join(' ') || 'under a minute';
  }

  // ---------- typed times
  const show = (us: number) => fmtTs(us, prefs.tz, false).slice(0, 16);
  const zone = $derived(prefs.tz === 'utc' ? 'UTC' : `local, UTC${fmtTs(Date.now() * 1000, 'local', false).slice(-6)}`);
  let fromText = $state('');
  let toText = $state('');
  let fromBad = $state(false);
  let toBad = $state(false);
  $effect(() => {
    fromText = show(from ?? caseLo);
    fromBad = false;
  });
  $effect(() => {
    toText = show(to ?? caseHi);
    toBad = false;
  });
  function commit(which: 'from' | 'to') {
    const text = which === 'from' ? fromText : toText;
    if (text === show(which === 'from' ? from ?? caseLo : to ?? caseHi)) return;
    const v = parseTs(text, prefs.tz);
    const a = which === 'from' ? v : from ?? caseLo;
    const b = which === 'to' ? v : to ?? caseHi;
    const bad = v === null || a === null || b === null || b <= a;
    if (which === 'from') fromBad = bad;
    else toBad = bad;
    if (bad) return;
    // typed times are taken as typed (minutes and seconds included): no snapping
    if (a! <= caseLo && b! >= caseHi) {
      from = null;
      to = null;
    } else {
      from = a!;
      to = b!;
    }
    keepVisible(a!, b!);
  }
  function key(e: KeyboardEvent, which: 'from' | 'to') {
    if (e.key === 'Enter') commit(which);
    else if (e.key === 'Escape') {
      if (which === 'from') [fromText, fromBad] = [show(from ?? caseLo), false];
      else [toText, toBad] = [show(to ?? caseHi), false];
    }
  }

  // ---------- pointer: drag selects, a click takes the bar's period, the wheel zooms
  let drag: { a: number; b: number; px: number } | null = $state(null);
  let tip: { x: number; y: number; head: string; value: string; sub: string } | null = $state(null);
  const pxOf = (e: MouseEvent) => e.clientX - (svg?.getBoundingClientRect().left ?? 0);
  function down(e: PointerEvent) {
    if (e.button !== 0) return;
    (e.currentTarget as Element).setPointerCapture(e.pointerId);
    const t = tsAtPx(pxOf(e));
    drag = { a: t, b: t, px: e.clientX };
    tip = null;
  }
  function move(e: PointerEvent) {
    const px = pxOf(e);
    if (drag) {
      drag.b = tsAtPx(px);
      return;
    }
    const b = bars.find((x) => px >= x.x0 - 1 && px <= x.x0 + x.slot + 1);
    const t0 = b ? b.t : floorTo(tsAtPx(px), unit);
    const range = `${show(t0)} → ${unit < 24 ? show(t0 + unit * H).slice(11) : show(t0 + unit * H)}`;
    tip = b
      ? { x: e.clientX + 14, y: e.clientY + 12, value: `${fmtNum(b.n)} connections`, sub: `${fmtNum(b.ok)} successful · ${fmtNum(b.fail)} failed`, head: range }
      : { x: e.clientX + 14, y: e.clientY + 12, value: 'no connections', sub: '', head: range };
  }
  function up(e: PointerEvent) {
    if (!drag) return;
    const d = drag;
    drag = null;
    if (Math.abs(e.clientX - d.px) > 3) {
      const a = Math.min(d.a, d.b);
      const b = Math.max(d.a, d.b);
      setWindow(floorHour(a), ceilHour(b));
    } else {
      const t0 = floorTo(d.a, unit);
      setWindow(t0, t0 + unit * H);
    }
  }
  $effect(() => {
    const el = svg;
    if (!el) return;
    const wheel = (e: WheelEvent) => {
      e.preventDefault();
      zoomAround(tsAtPx(pxOf(e)), e.deltaY < 0 ? 0.6 : 1 / 0.6);
    };
    el.addEventListener('wheel', wheel, { passive: false });
    return () => el.removeEventListener('wheel', wheel);
  });
  const dragA = $derived.by(() => (drag ? floorHour(Math.min(drag.a, drag.b)) : 0));
  const dragB = $derived.by(() => (drag ? ceilHour(Math.max(drag.a, drag.b)) : 0));
  const clampX = (v: number) => Math.min(Math.max(v, PAD), PAD + plotW);
</script>

<div class="tw" bind:this={box}>
  <div class="row fields small">
    <span class="mut">Time window</span>
    <label class="inline">From <input class="mono t" class:bad={fromBad} bind:value={fromText} onchange={() => commit('from')} onkeydown={(e) => key(e, 'from')} placeholder="YYYY-MM-DD HH:MM" title="Type a date and time (YYYY-MM-DD HH:MM, seconds optional), then Enter" aria-label="Window start" /></label>
    <label class="inline">To <input class="mono t" class:bad={toBad} bind:value={toText} onchange={() => commit('to')} onkeydown={(e) => key(e, 'to')} placeholder="YYYY-MM-DD HH:MM" title="Type a date and time (YYYY-MM-DD HH:MM, seconds optional), then Enter" aria-label="Window end" /></label>
    <span class="mut">{zone}</span>
    <span class="sep"></span>
    <div class="seg" role="group" aria-label="Window length">
      {#each [[H, '1 h'], [6 * H, '6 h'], [24 * H, '24 h']] as [l, name]}
        <button class:on={len === l} onclick={() => preset(l as number)} title="A {name} window from the current start">{name}</button>
      {/each}
    </div>
    <button class="btn small" disabled={!prevHour || len === null} onclick={() => step(-1)} title="Previous period of the same length that has connections (skips empty hours)">◀ previous</button>
    <button class="btn small" disabled={!nextHour || len === null} onclick={() => step(1)} title="Next period of the same length that has connections (skips empty hours)">next ▶</button>
    <span class="sep"></span>
    <button class="btn small ghost" disabled={!hasWin} onclick={zoomToWindow} title="Zoom the strip to the selected window">zoom to window</button>
    <button class="btn small ghost" disabled={viewLo === null && viewHi === null} onclick={() => zoomAround((dom[0] + dom[1]) / 2, 4)}>zoom out</button>
    <button class="btn small ghost" disabled={!hasWin && viewLo === null && viewHi === null} onclick={wholeCase}>whole case</button>
  </div>
  <svg bind:this={svg} width={svgW} height={BH + 18} role="img" aria-label="Connections per {unit < 24 ? `${unit} hour` : `${unit / 24} day`} period from {show(dom[0])} to {show(dom[1])}; the selected window is shaded">
    <line x1={PAD} x2={PAD + plotW} y1={MID} y2={MID} stroke="var(--line2)" />
    <line x1={PAD} x2={PAD + plotW} y1={BH + 0.5} y2={BH + 0.5} stroke="var(--line)" />
    {#each ticks as t}
      <line x1={t.x} x2={t.x} y1={BH} y2={BH + 4} stroke="var(--line2)" />
      <text x={t.x} y={BH + 15} font-size="10" text-anchor={t.x < PAD + 40 ? 'start' : t.x > svgW - PAD - 40 ? 'end' : 'middle'} fill={t.strong ? 'var(--fg2)' : 'var(--mut)'} font-weight={t.strong ? 600 : 400}>{t.label}</text>
    {/each}
    {#each bars as b (b.t)}
      {#if b.failPath}<path d={b.failPath} fill={FAIL_C} />{/if}
      {#if b.okPath}<path d={b.okPath} fill={OK_C} />{/if}
    {/each}
    {#if hasWin && selB > dom[0] && selA < dom[1]}
      <rect x={clampX(x(selA))} y="0" width={Math.max(2, clampX(x(selB)) - clampX(x(selA)))} height={BH} fill="var(--accent)" opacity="0.16" />
      {#if selA >= dom[0]}<line x1={x(selA)} x2={x(selA)} y1="0" y2={BH} stroke="var(--accent)" stroke-width="2" />{/if}
      {#if selB <= dom[1]}<line x1={x(selB)} x2={x(selB)} y1="0" y2={BH} stroke="var(--accent)" stroke-width="2" />{/if}
    {/if}
    {#if drag}
      <rect x={clampX(x(dragA))} y="0" width={Math.max(2, clampX(x(dragB)) - clampX(x(dragA)))} height={BH} fill="var(--accent)" opacity="0.22" stroke="var(--accent)" stroke-dasharray="4 3" />
    {/if}
    <rect class="hit" x="0" y="0" width={svgW} height={BH + 18} fill="transparent" role="presentation"
      onpointerdown={down} onpointermove={move} onpointerup={up} onpointerleave={() => (tip = null)} />
  </svg>
  <div class="row foot small">
    <span><span class="sw" style="background:{OK_C}"></span>successful (above the line)</span>
    <span><span class="sw" style="background:{FAIL_C}"></span>failed (below)</span>
    <span class="mut">bars: {unit < 24 ? `${unit} h` : unit < 168 ? `${unit / 24} day` : unit < 720 ? `${unit / 168} week` : unit < 8760 ? `${unit / 720} month` : 'year'} · height ∝ √count · drag to select (whole hours), click a bar for its period, wheel to zoom</span>
    <div class="spacer"></div>
    <span>
      {#if hasWin}Showing <b>{durText(selB - selA)}</b> · {fmtNum(inWindow.n)} connections{#if inWindow.ok}{` (${fmtNum(inWindow.ok)} successful)`}{/if}{:else}Showing the whole case{/if}
    </span>
  </div>
</div>
{#if tip}
  <div class="tooltip" style="left:{tip.x}px;top:{tip.y}px">
    <div><b class="v">{tip.value}</b></div>
    {#if tip.sub}<div>{tip.sub}</div>{/if}
    <div class="mut">{tip.head}</div>
  </div>
{/if}

<style>
  .tw { display: grid; gap: 2px; min-width: 0; }
  .fields { gap: 8px; flex-wrap: wrap; align-items: center; }
  .t { width: 142px; }
  .t.bad { border-color: #e34948; outline: 1px solid #e34948; }
  .sep { width: 1px; height: 18px; background: var(--line2); }
  .seg { display: inline-flex; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; }
  .seg button { background: var(--panel2); border: 0; padding: 2px 9px; cursor: pointer; font-size: 12px; }
  .seg button.on { background: var(--accent); color: var(--accent-fg); font-weight: 600; }
  svg { display: block; background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); }
  .hit { cursor: crosshair; touch-action: none; }
  .foot { gap: 12px; color: var(--fg2); }
  .sw { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 5px; vertical-align: -1px; }
  .v { font-size: 13px; }
</style>
