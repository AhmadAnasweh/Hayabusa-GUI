<script lang="ts">
  // Devices: every endpoint of the case as a computer on a network map. Click one for its own page:
  // alerts, Hayabusa and custom-rule timelines, connections, anomalies, accounts and evidence files.
  import { onMount } from 'svelte';
  import { app, toast, load as loadData, peek, go, useTab, prefs } from '../lib/state.svelte';
  import { SEV, fmtNum, fmtDay, fmtCompact, protoColor, sev } from '../lib/format';
  import { pcSvg, cloudSvg } from '../lib/icons';
  import DeviceDetail from '../components/DeviceDetail.svelte';
  import NoAnswer from '../components/NoAnswer.svelte';
  import { failure } from '../lib/api';
  import type { Failure } from '../lib/api';

  const tab = useTab();
  let data: any = $state(null);
  let width = $state(1100);
  let wrap: HTMLDivElement | undefined = $state();
  let hover: string | null = $state(null);
  let tip: { x: number; y: number; html: string } | null = $state(null);
  let sort = $state<'risk' | 'name' | 'activity'>('risk');

  let failed = $state<Failure | null>(null);
  async function load() {
    failed = null;
    const hit = peek('devices.list');
    if (hit) { data = hit; return; }
    try {
      data = await loadData('devices.list');
    } catch (e) {
      failed = failure(e);
    }
  }
  $effect(() => { void app.dataVersion; load(); });
  onMount(() => {
    if (!wrap) return;
    const ro = new ResizeObserver(() => wrap && (width = wrap.clientWidth));
    ro.observe(wrap);
    width = wrap.clientWidth;
    return () => ro.disconnect();
  });

  const CARD_W = 224, CARD_H = 228, GAP = 24, TOP = 210;
  const devices = $derived.by(() => {
    const ds: any[] = [...(data?.devices ?? [])];
    if (sort === 'risk') ds.sort((a, b) => b.risk - a.risk || sum(b.hayabusa, 3) + sum(b.custom, 2) - (sum(a.hayabusa, 3) + sum(a.custom, 2)) || a.host.localeCompare(b.host));
    else if (sort === 'activity') ds.sort((a, b) => b.events - a.events);
    else ds.sort((a, b) => a.host.localeCompare(b.host));
    return ds;
  });
  const cols = $derived(Math.max(1, Math.floor((width - 20) / (CARD_W + GAP))));
  const rowsN = $derived(Math.ceil(devices.length / cols));
  const totalW = $derived(cols * (CARD_W + GAP) - GAP);
  const x0 = $derived(Math.max(10, (width - totalW) / 2));
  const posOf = $derived(new Map(devices.map((d, i) => [d.host, { x: x0 + (i % cols) * (CARD_W + GAP), y: TOP + Math.floor(i / cols) * (CARD_H + 60) }])));
  const height = $derived(TOP + rowsN * (CARD_H + 60) + 10);
  const ext = $derived(new Map<string, any>(((data?.external ?? []) as any[]).map((e) => [e.dst, e])));
  const extTotal = $derived(((data?.external ?? []) as any[]).reduce((a, e) => ({ n: a.n + e.n, ok: a.ok + e.ok, fail: a.fail + e.fail, logons: a.logons + (e.logons ?? 0) }), { n: 0, ok: 0, fail: 0, logons: 0 }));
  const peers = $derived(((data?.peers ?? []) as any[]).filter((p) => posOf.has(p.src) && posOf.has(p.dst)));
  const sum = (v: number[] | undefined, from: number) => (v ?? []).slice(from).reduce((a, b) => a + b, 0);
  const dark = $derived(prefs.theme === 'dark');
  /** a colour of the theme (icons are pictures: they cannot use the variables) */
  const css = (v: string) => (void app.themeRev, getComputedStyle(document.documentElement).getPropertyValue(v).trim());
  const BUS_Y = 150;

  function pcUri(d: any) {
    const lv = d.risk;
    const screen = lv >= 3 ? sev(lv).color : dark ? '#2f6db5' : '#5b9be0';
    return 'data:image/svg+xml;utf8,' + encodeURIComponent(pcSvg(css('--bg2'), screen, lv >= 3 ? sev(lv).color : css('--line2'), css('--mut')));
  }
  const cloudUri = $derived('data:image/svg+xml;utf8,' + encodeURIComponent(cloudSvg(css('--panel2'), extTotal.logons > 0 ? SEV[4].color : css('--mut'))));
  function arc(a: { x: number; y: number }, b: { x: number; y: number }, i: number) {
    const ax = a.x + CARD_W / 2, bx = b.x + CARD_W / 2;
    const ay = a.y, by = b.y;
    const lift = 38 + (i % 4) * 14;
    const my = Math.min(ay, by) - lift;
    return `M ${ax} ${ay} C ${ax} ${my}, ${bx} ${my}, ${bx} ${by}`;
  }
  function mainProto(p: any) {
    return String(p.protos ?? '').split(',')[0];
  }
  function extLine(d: any) {
    const e = ext.get(d.host);
    if (!e) return null;
    const p = posOf.get(d.host)!;
    return { e, x: p.x + CARD_W / 2, y: p.y };
  }
  const maxExt = $derived(Math.max(1, ...((data?.external ?? []) as any[]).map((e) => e.n)));
</script>

{#if tab?.params.device}
  <DeviceDetail host={tab.params.device} onback={() => { tab.params.device = null; tab.title = 'Devices'; }} />
{:else}
  <div class="col">
    <div class="row">
      <h2 class="grow">Devices</h2>
      <label class="inline small">Order <select bind:value={sort}><option value="risk">most serious first</option><option value="name">name</option><option value="activity">most events</option></select></label>
      <span class="mut small">{devices.length} endpoint{devices.length === 1 ? '' : 's'} with logs in this case · click a computer to open it</span>
    </div>
    {#if failed}<NoAnswer {failed} onretry={load} note={data ? 'What is drawn is the state before.' : ''} />
    {:else if !data}<div class="mut small" role="status">Loading devices…</div>{/if}
    <div class="map" bind:this={wrap} style="height:{height}px">
      <svg class="wires" width={width} height={height} aria-hidden="true">
        <!-- internet cloud to the backbone, one feed per host that received internet traffic -->
        {#each devices as d}
          {@const l = extLine(d)}
          {#if l}
            <path d="M {width / 2} 104 C {width / 2} {BUS_Y - 20}, {l.x} {BUS_Y - 40}, {l.x} {BUS_Y}" fill="none"
              stroke={l.e.logons > 0 ? SEV[4].color : l.e.ok > 0 ? 'var(--accent)' : 'var(--mut)'} stroke-width={1 + 5 * Math.log1p(l.e.n) / Math.log1p(maxExt)}
              stroke-dasharray={l.e.ok > 0 ? '' : '6 5'} opacity={hover && hover !== d.host ? 0.15 : 0.75} />
          {/if}
        {/each}
        <rect x={x0 - 10} y={BUS_Y} width={totalW + 20} height="10" rx="5" fill="var(--line2)" />
        <text x={x0} y={BUS_Y - 7} font-size="11" fill="var(--mut)">case network · {devices.length} endpoints</text>
        {#each devices as d}
          {@const p = posOf.get(d.host)!}
          <line x1={p.x + CARD_W / 2} y1={BUS_Y + 10} x2={p.x + CARD_W / 2} y2={p.y} stroke="var(--line2)" stroke-width="3" />
        {/each}
        {#each peers as pr, i}
          <path d={arc(posOf.get(pr.src)!, posOf.get(pr.dst)!, i)} fill="none" stroke={protoColor(mainProto(pr), prefs.theme)} stroke-width="2.5"
            stroke-dasharray={pr.ok > 0 ? '' : '6 5'} opacity={hover && hover !== pr.src && hover !== pr.dst ? 0.1 : 0.9} marker-end="url(#arr)" />
        {/each}
        <defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0 L10 5 L0 10 z" fill="context-stroke" /></marker></defs>
      </svg>
      <div class="cloud" style="left:{width / 2 - 58}px" role="img" aria-label="Internet: {extTotal.n} connections" title="Connections and logon attempts from internet addresses (not drawn per address here; see Network topology)">
        <img src={cloudUri} alt="" />
      </div>
      <div class="cloudcap small" style="left:{width / 2 + 70}px">
        <b>Internet</b><br />{fmtNum(extTotal.n)} connections in<br /><span class:bad={extTotal.fail > 0}>{fmtNum(extTotal.fail)} failed logons</span> · <span class:okhot={extTotal.logons > 0}>{fmtNum(extTotal.logons)} successful logons</span>
      </div>
      {#each devices as d (d.host)}
        {@const p = posOf.get(d.host)!}
        {@const e = ext.get(d.host)}
        <button class="pc" class:hot={d.risk >= 4} style="left:{p.x}px;top:{p.y}px;width:{CARD_W}px;--sevc:{d.risk >= 3 ? sev(d.risk).color : 'var(--line2)'}"
          onclick={(e) => { if (e.ctrlKey) go('devices', { device: d.host }, { newTab: true, title: `Device: ${d.host}` }); else if (tab) { tab.params.device = d.host; tab.title = `Device: ${d.host}`; } }} onmouseenter={() => (hover = d.host)} onmouseleave={() => { hover = null; tip = null; }}
          title="Open {d.host}">
          <img class="icon" src={pcUri(d)} alt="" />
          <div class="name mono" title={d.host}>{d.host}</div>
          <div class="ips mono" title={d.ips.join(', ')}>{d.ips.slice(0, 2).join(' · ') || 'no address seen'}</div>
          <div class="badges" title="Hayabusa detections: critical / high / medium">
            {#each [5, 4, 3] as l}
              <span class="b" class:zero={!d.hayabusa[l]} style={d.hayabusa[l] ? `background:${SEV[l].color};color:${SEV[l].text}` : ''} title="{fmtNum(d.hayabusa[l])} Hayabusa {SEV[l].name}">{SEV[l].short} {fmtCompact(d.hayabusa[l])}</span>
            {/each}
          </div>
          <div class="badges">
            <span class="b custom" class:zero={!sum(d.custom, 1)} title="Hits from your Sigma rules / community packs / IOC lists">◈ {fmtCompact(sum(d.custom, 1))} custom hits</span>
            <span class="b anom" class:zero={!sum(d.anomalies, 1)} title="Baseline anomalies">◆ {fmtCompact(sum(d.anomalies, 1))} anomalies</span>
          </div>
          <div class="stats small">
            <span title="Events indexed">{fmtCompact(d.events)} events</span>
            <span title="Inbound connections / logon attempts ({fmtNum(d.conn_in_fail)} failed)">⬇ {fmtCompact(d.conn_in)} in{#if d.conn_in_fail} <span class="bad">({fmtCompact(d.conn_in_fail)} failed)</span>{/if}</span>
          </div>
          {#if e}<div class="stats small" title="From internet addresses"><span>🌐 {fmtCompact(e.sources)} internet src{#if e.logons > 0} · <span class="okhot">{fmtCompact(e.logons)} logons ok</span>{/if}</span></div>{/if}
          <div class="span small mut">{fmtDay(d.first_ts, prefs.tz)} → {fmtDay(d.last_ts, prefs.tz)}</div>
        </button>
      {/each}
    </div>
    <div class="legend small">
      <span>Screen colour and glow = most serious finding on the computer</span>
      <span><span class="ln" style="border-color:{SEV[4].color}"></span>internet logons that succeeded</span>
      <span><span class="ln" style="border-color:var(--accent)"></span>other internet connections</span>
      <span><span class="ln dash"></span>internet attempts that all failed</span>
      <span>Arcs = host-to-host connections, colour = protocol:</span>
      {#each ['RDP', 'SMB', 'Network logon', 'NTLM', 'Kerberos'] as pn}<span><span class="sw" style="background:{protoColor(pn, prefs.theme)}"></span>{pn}</span>{/each}
      <span><span class="b custom">◈</span> your rules / packs</span>
      <span><span class="b anom">◆</span> baseline anomalies</span>
    </div>
  </div>
{/if}
{#if tip}<div class="tooltip" style="left:{tip.x}px;top:{tip.y}px">{@html tip.html}</div>{/if}

<style>
  .map { position: relative; border: 1px solid var(--line); border-radius: 10px; background:
    radial-gradient(circle at 50% 0%, color-mix(in srgb, var(--accent) 9%, transparent), transparent 55%), var(--panel); overflow: hidden; }
  .wires { position: absolute; inset: 0; pointer-events: none; }
  .cloud { position: absolute; top: 10px; width: 116px; }
  .cloud img { width: 116px; height: 78px; display: block; }
  .cloudcap { position: absolute; top: 18px; color: var(--fg2); line-height: 1.35; background: color-mix(in srgb, var(--panel) 80%, transparent); padding: 2px 8px; border-radius: 6px; }
  .pc { position: absolute; display: flex; flex-direction: column; align-items: center; gap: 3px; padding: 10px 8px 8px; height: 228px;
    background: var(--panel2); border: 1px solid var(--sevc); border-radius: 12px; cursor: pointer; color: var(--fg);
    box-shadow: 0 2px 10px rgba(0,0,0,.18); transition: transform .12s, box-shadow .12s; }
  .pc:hover { transform: translateY(-3px); box-shadow: 0 8px 22px rgba(0,0,0,.3), 0 0 0 2px var(--sevc); }
  .pc.hot { box-shadow: 0 0 18px color-mix(in srgb, var(--sevc) 55%, transparent); animation: pulse 2.4s ease-in-out infinite; }
  @keyframes pulse { 50% { box-shadow: 0 0 4px color-mix(in srgb, var(--sevc) 30%, transparent); } }
  @media (prefers-reduced-motion: reduce) { .pc.hot { animation: none; } .pc { transition: none; } }
  .pc > * { flex-shrink: 0; }
  .icon { width: 62px; height: 54px; }
  .name { font-weight: 700; font-size: 13px; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .ips { font-size: 11px; color: var(--fg2); max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .badges { display: flex; gap: 4px; flex-wrap: nowrap; justify-content: center; }
  .b { font-size: 11px; font-weight: 700; border-radius: 9px; padding: 0 7px; line-height: 18px; white-space: nowrap; }
  .b.zero { background: transparent !important; color: var(--mut) !important; border: 1px solid var(--line2); font-weight: 400; }
  .b.custom { background: #6250d6; color: #fff; }
  .b.anom { background: var(--amber-bg); color: #1a1a1a; }
  .stats { display: flex; gap: 8px; flex-wrap: nowrap; justify-content: center; color: var(--fg2); white-space: nowrap; }
  .span { margin-top: auto; }
  .bad { color: var(--bad); }
  :global([data-theme="light"]) .bad { color: #b4233f; }
  .okhot { color: #ffb36b; font-weight: 700; }
  :global([data-theme="light"]) .okhot { color: #b54708; }
  .legend { display: flex; flex-wrap: wrap; gap: 4px 14px; color: var(--fg2); align-items: center; }
  .sw { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 4px; vertical-align: -1px; }
  .ln { display: inline-block; width: 22px; border-top: 3px solid var(--fg2); margin-right: 4px; vertical-align: 3px; }
  .ln.dash { border-top-style: dashed; }
</style>
