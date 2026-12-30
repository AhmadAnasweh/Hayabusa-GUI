<script lang="ts">
  // The global time range, like Kibana's time picker: quick select (last N units), commonly used ranges, absolute
  // start / end, recently used. Presets count back from the end of the case's data by default (the evidence is
  // historical), or from now. Every page filters by this one range.
  import { tick } from 'svelte';
  import { app, prefs, shared, setRange, load, caseDir } from '../lib/state.svelte';
  import { fmtTs, parseTs, fmtDur } from '../lib/format';

  let { compact = false }: { compact?: boolean } = $props();
  let open = $state(false);
  let btn: HTMLButtonElement | undefined = $state();
  let pop: HTMLDivElement | undefined = $state();
  let popPos = $state({ x: 0, y: 0 });
  let n = $state(24);
  let unit = $state('h');
  let anchor = $state<'data' | 'now'>('data');
  let fromText = $state('');
  let toText = $state('');
  let err = $state('');
  let bounds = $state<{ lo: number | null; hi: number | null }>({ lo: null, hi: null });
  let recent = $state<{ from: number | null; to: number | null; label: string }[]>([]);

  const U: Record<string, [number, string]> = { s: [1e6, 'seconds'], m: [60e6, 'minutes'], h: [3600e6, 'hours'], d: [86400e6, 'days'], w: [604800e6, 'weeks'], M: [2592000e6, 'months'], y: [31536000e6, 'years'] };
  const COMMON: [string, number, string][] = [
    ['Last 15 minutes', 15, 'm'], ['Last 1 hour', 1, 'h'], ['Last 24 hours', 24, 'h'], ['Last 7 days', 7, 'd'], ['Last 30 days', 30, 'd'], ['Last 90 days', 90, 'd'], ['Last 1 year', 1, 'y'],
  ];

  async function loadBounds() {
    const dir = caseDir();
    if (!dir) return;
    try {
      const ov = await load('case.overview');
      if (dir !== caseDir()) return; // "Last 24 hours" counts back from the end of this case, not of the one before
      bounds = { lo: ov?.counts?.first_alert ?? ov?.counts?.first_event ?? null, hi: ov?.counts?.last_alert ?? ov?.counts?.last_event ?? null };
    } catch {
      /* no case */
    }
  }
  $effect(() => {
    void caseDir(); void app.dataVersion;
    loadBounds();
  });

  const show = (us: number) => fmtTs(us, prefs.tz, false).replace(/ (UTC|[+-]\d\d:\d\d)$/, '');
  const label = $derived.by(() => {
    const r = shared.range;
    if (r.preset) return r.preset;
    if (r.from === null && r.to === null) return 'Whole case';
    return `${r.from !== null ? show(r.from) : 'start'} → ${r.to !== null ? show(r.to) : 'end'}`;
  });

  async function toggle() {
    open = !open;
    if (!open) return;
    fromText = shared.range.from !== null ? show(shared.range.from) : bounds.lo !== null ? show(bounds.lo) : '';
    toText = shared.range.to !== null ? show(shared.range.to) : bounds.hi !== null ? show(bounds.hi) : '';
    err = '';
    await tick();
    if (btn && pop) {
      const r = btn.getBoundingClientRect();
      const w = pop.offsetWidth;
      popPos = { x: Math.max(6, Math.min(r.left, window.innerWidth - w - 8)), y: r.bottom + 6 };
    }
  }
  function remember(from: number | null, to: number | null, lbl: string) {
    recent = [{ from, to, label: lbl }, ...recent.filter((x) => x.label !== lbl)].slice(0, 6);
  }
  function last(count: number, u: string) {
    const [len, name] = U[u];
    const end = anchor === 'data' ? bounds.hi ?? Date.now() * 1000 : Date.now() * 1000;
    // the last moment of the data is inside the range
    const to = anchor === 'data' ? end + 1 : end;
    const lbl = `Last ${count} ${count === 1 ? name.replace(/s$/, '') : name}${anchor === 'data' ? ' of data' : ''}`;
    setRange(to - count * len, to, lbl);
    remember(to - count * len, to, lbl);
    open = false;
  }
  function whole() {
    setRange(null, null, '');
    remember(null, null, 'Whole case');
    open = false;
  }
  function applyAbs() {
    const a = fromText.trim() ? parseTs(fromText, prefs.tz) : null;
    const b = toText.trim() ? parseTs(toText, prefs.tz) : null;
    if ((fromText.trim() && a === null) || (toText.trim() && b === null)) {
      err = 'Write dates as YYYY-MM-DD HH:MM[:SS] (time zone: ' + (prefs.tz === 'utc' ? 'UTC' : 'local') + ')';
      return;
    }
    if (a !== null && b !== null && b <= a) {
      err = 'The end must be after the start';
      return;
    }
    // a typed end minute or second includes that whole minute / second
    const end = b === null ? null : /:\d\d:\d\d/.test(toText) ? b + 999_999 : b + 59_999_999;
    setRange(a, end, '');
    remember(a, end, `${fromText} → ${toText}`);
    open = false;
  }
  function shift(dir: 1 | -1) {
    const r = shared.range;
    const lo = r.from ?? bounds.lo, hi = r.to ?? bounds.hi;
    if (lo === null || hi === null) return;
    const len = hi - lo;
    setRange(lo + dir * len, hi + dir * len, '');
  }
  function zoomOut() {
    const r = shared.range;
    if (r.from === null && r.to === null) return;
    const lo = r.from ?? bounds.lo ?? 0, hi = r.to ?? bounds.hi ?? 0;
    const len = hi - lo;
    const a = lo - len / 2, b = hi + len / 2;
    if (bounds.lo !== null && bounds.hi !== null && a <= bounds.lo && b >= bounds.hi) setRange(null, null, '');
    else setRange(a, b, '');
  }
  function outside(e: MouseEvent) {
    if (!open) return;
    const t = e.target as Node;
    if (pop?.contains(t) || btn?.contains(t)) return;
    open = false;
  }
  const len = $derived(shared.range.from !== null && shared.range.to !== null ? shared.range.to - shared.range.from : null);
</script>

<svelte:window onmousedown={outside} onkeydown={(e) => { if (open && e.key === 'Escape') { open = false; e.stopPropagation(); } }} />

<div class="tp" class:compact>
  <button class="nav" title="Previous period of the same length" aria-label="Previous period" disabled={len === null} onclick={() => shift(-1)}>‹</button>
  <button class="main" class:set={shared.range.from !== null || shared.range.to !== null} bind:this={btn} onclick={toggle} aria-haspopup="dialog" aria-expanded={open} data-testid="timepicker" title="Time range of every page (click to change){len !== null ? ` · ${fmtDur(len)}` : ''}">
    <span class="ico" aria-hidden="true">🕒</span><span class="lbl">{label}</span>
  </button>
  <button class="nav" title="Next period of the same length" aria-label="Next period" disabled={len === null} onclick={() => shift(1)}>›</button>
  <button class="nav" title="Zoom out (twice as long)" aria-label="Zoom out the time range" disabled={shared.range.from === null && shared.range.to === null} onclick={zoomOut}>⊖</button>
  {#if shared.range.from !== null || shared.range.to !== null}
    <button class="nav" title="Whole case (clear the time range)" aria-label="Clear time range" onclick={whole}>✕</button>
  {/if}
</div>

{#if open}
  <div class="pop" bind:this={pop} style="left:{popPos.x}px;top:{popPos.y}px" role="dialog" aria-label="Time range">
    <div class="sec">
      <div class="h">Quick select</div>
      <div class="row">
        <span>Last</span>
        <input type="number" min="1" bind:value={n} class="num" aria-label="Number" />
        <select bind:value={unit} aria-label="Unit">{#each Object.entries(U) as [k, v]}<option value={k}>{v[1]}</option>{/each}</select>
        <select bind:value={anchor} aria-label="Counted back from" title="Presets count back from the last detection of the case (historical evidence) or from now">
          <option value="data">of the data (from the last detection)</option>
          <option value="now">from now</option>
        </select>
        <button class="btn small primary" onclick={() => last(Math.max(1, Number(n) || 1), unit)}>Apply</button>
      </div>
    </div>
    <div class="sec">
      <div class="h">Commonly used <span class="mut">{anchor === 'data' && bounds.hi !== null ? `(counted back from ${show(bounds.hi)})` : '(counted back from now)'}</span></div>
      <div class="grid">
        {#each COMMON as [l, c, u]}<button class="link" onclick={() => last(c, u)}>{l}</button>{/each}
        <button class="link" onclick={whole}><b>Whole case (all)</b></button>
      </div>
    </div>
    <div class="sec">
      <div class="h">Absolute <span class="mut">({prefs.tz === 'utc' ? 'UTC' : 'local time'})</span></div>
      <div class="row">
        <label class="inline">Start <input class="mono t" bind:value={fromText} placeholder="YYYY-MM-DD HH:MM:SS" onkeydown={(e) => e.key === 'Enter' && applyAbs()} aria-label="Start" /></label>
        <label class="inline">End <input class="mono t" bind:value={toText} placeholder="YYYY-MM-DD HH:MM:SS" onkeydown={(e) => e.key === 'Enter' && applyAbs()} aria-label="End" /></label>
        <button class="btn small primary" onclick={applyAbs}>Apply</button>
      </div>
      {#if err}<div class="err small">{err}</div>{/if}
      {#if bounds.lo !== null}<div class="mut small">Data: {show(bounds.lo)} → {show(bounds.hi ?? bounds.lo)}</div>{/if}
    </div>
    {#if recent.length}
      <div class="sec">
        <div class="h">Recently used</div>
        <div class="grid">{#each recent as r}<button class="link" onclick={() => { setRange(r.from, r.to, r.label.startsWith('Last') ? r.label : ''); open = false; }}>{r.label}</button>{/each}</div>
      </div>
    {/if}
  </div>
{/if}

<style>
  .tp { display: inline-flex; align-items: stretch; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; background: var(--panel2); max-width: 520px; }
  .tp button { background: none; border: 0; cursor: pointer; padding: 2px 7px; font-size: 12px; color: var(--fg2); }
  .tp button:hover:not(:disabled) { background: var(--hover); color: var(--fg); }
  .tp button:disabled { opacity: .35; cursor: default; }
  .tp .main { display: inline-flex; gap: 6px; align-items: center; border-left: 1px solid var(--line2); border-right: 1px solid var(--line2); min-width: 0; color: var(--fg); }
  .tp .main.set { background: var(--sel); font-weight: 600; }
  .tp .lbl { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 360px; }
  .tp.compact .lbl { max-width: 220px; }
  .nav { font-size: 14px !important; line-height: 1; }
  .pop { position: fixed; z-index: 2500; width: 520px; max-width: calc(100vw - 16px); background: var(--panel); border: 1px solid var(--line2); border-radius: 8px; box-shadow: 0 14px 34px rgba(0,0,0,.4); padding: 6px 12px 10px; }
  .sec { padding: 8px 0; border-bottom: 1px solid var(--line); }
  .sec:last-child { border-bottom: 0; }
  .h { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .04em; color: var(--fg2); margin-bottom: 6px; }
  .h .mut { text-transform: none; letter-spacing: 0; font-weight: 400; }
  .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 2px 10px; }
  .link { background: none; border: 0; color: var(--accent); cursor: pointer; text-align: left; padding: 2px 0; font-size: 13px; }
  .link:hover { text-decoration: underline; }
  .num { width: 64px; }
  .t { width: 170px; }
  .err { color: var(--err-fg); background: var(--err-bg); padding: 3px 6px; border-radius: 4px; margin-top: 4px; }
</style>
