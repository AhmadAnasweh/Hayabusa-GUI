<script lang="ts">
  // Built-in baseline rules: what is unusual for each host compared with its own history, day by day, or hour by hour when
  // its logs cover only a few days.
  import { call } from '../lib/api';
  import { app, openDetail, toast, load as loadData, peek, prefs, caseHealth, readHint, setRange, go } from '../lib/state.svelte';
  import { SEV, fmtTs, fmtNum, fmtDay, sev } from '../lib/format';
  import Sev from '../components/Sev.svelte';
  import NoAnswer from '../components/NoAnswer.svelte';
  import { failure } from '../lib/api';
  import type { Failure } from '../lib/api';

  let d: any = $state(null);
  let ruleF = $state('');
  let hostF = $state('');
  let minLevel = $state(0);
  let metric = $state<'inbound' | 'failed' | 'outbound' | 'processes'>('inbound');
  let tip: { x: number; y: number; text: string } | null = $state(null);
  let busy = $state(false);

  let failed = $state<Failure | null>(null);
  async function load() {
    failed = null;
    const hit = peek('anomaly.dashboard');
    if (hit) { d = hit; return; }
    try {
      d = await loadData('anomaly.dashboard');
    } catch (e) {
      failed = failure(e);
    }
  }
  $effect(() => { void app.dataVersion; load(); });
  async function rerun() {
    busy = true;
    try {
      await call('anomaly.rerun');
      await load();
      app.dataVersion++;
      toast('Baseline rules recomputed', 'ok');
    } catch (e) {
      toast(String(e), 'error');
    }
    busy = false;
  }
  const counts = $derived(new Map<string, any>(((d?.by_rule ?? []) as any[]).map((r) => [r.rule_id, r])));
  const list = $derived(((d?.list ?? []) as any[]).filter((a) => (!ruleF || a.rule_id === ruleF) && (!hostF || a.host === hostF) && a.level_num >= minLevel));
  const total = $derived(((d?.by_rule ?? []) as any[]).reduce((s, r) => s + r.n, 0));
  const high = $derived(((d?.by_host ?? []) as any[]).reduce((s, r) => s + (r.high ?? 0), 0));
  const hostsAff = $derived(((d?.by_host ?? []) as any[]).filter((h) => h.host).length);
  // flagged periods per host for the chart markers (a finding can cover several hours in a row)
  const flagged = $derived.by(() => {
    const m = new Map<string, { rule: string; from: number; to: number }[]>();
    for (const a of (d?.list ?? []) as any[]) {
      if (!a.host) continue;
      if (!m.has(a.host)) m.set(a.host, []);
      m.get(a.host)!.push({ rule: a.rule_id, from: a.ts, to: a.last_ts ?? a.ts });
    }
    return m;
  });
  const METRIC_RULE: Record<string, string[]> = { inbound: ['BA-001', 'BA-003'], failed: ['BA-002'], outbound: ['BA-004', 'BA-005'], processes: ['BA-011'] };
  const series = $derived(((d?.volume ?? []) as any[]).filter((v) => (v[metric] as any[]).some((p) => p[1] > 0)));
  const W = 420, H = 110;
  function chart(v: any) {
    const pts: [number, number][] = v[metric];
    const vals = pts.map((p) => p[1]);
    const sorted = [...vals].sort((a, b) => a - b);
    const med = sorted.length ? sorted[Math.floor(sorted.length / 2)] : 0;
    const mad = [...vals.map((x) => Math.abs(x - med))].sort((a, b) => a - b)[Math.floor(vals.length / 2)] ?? 0;
    const sigma = Math.max(1.4826 * mad, Math.sqrt(med), 1);
    const thr = med + 5 * sigma;
    const max = Math.max(1, thr * 1.1, ...vals);
    const u: number = v.unit ?? 864e8;
    const lo = pts[0]?.[0] ?? 0, hi = (pts[pts.length - 1]?.[0] ?? 1) + u;
    const x = (t: number) => ((t - lo) / Math.max(1, hi - lo)) * W;
    // log scale: brute-force days are 100x the median; on a linear axis every other day is a flat line
    const y = (n: number) => H - (Math.log1p(Math.max(0, n)) / Math.log1p(max)) * (H - 6);
    const bw = Math.max(1.5, (W * u) / Math.max(u, hi - lo) - 1);
    const hourly = u < 864e8;
    const name = (t: number) => (hourly ? fmtTs(t, prefs.tz, false).slice(0, 16) : fmtDay(t, prefs.tz));
    return { pts, med, thr, max, x, y, bw, lo, hi, u, hourly, name };
  }
  const RULE_FOR = (id: string) => (d?.rules as any[] | undefined)?.find((r) => r.id === id);
</script>

<div class="col">
  <div class="row">
    <h2 class="grow">Anomaly dashboard</h2>
    <button class="btn small" disabled={busy} onclick={rerun} title="Recompute every baseline rule on this case">{busy ? 'Recomputing…' : 'Recompute'}</button>
  </div>
  <p class="mut small" style="margin:0">Built-in baseline rules compare every host, account and host pair with its own history (median and MAD per day, and a learning window: the first quarter of the days it was active). A host with only a few days of logs is compared hour by hour. Findings are statistics computed by Hayabusa GUI, not Hayabusa detections; each one shows the numbers that triggered it.</p>

  {#if failed}<NoAnswer {failed} onretry={load} note={d ? 'What is shown is the state before.' : ''} />{/if}
  {#if !d}{#if !failed}<div class="mut small" role="status">Loading baseline findings…</div>{/if}{:else}
  <div class="tiles">
    <div class="tile"><span class="big">{fmtNum(total)}</span><span class="lbl">findings</span></div>
    <div class="tile"><span class="big" style="color:{high ? `color-mix(in srgb, ${SEV[4].color} 70%, var(--fg))` : 'inherit'}">{fmtNum(high)}</span><span class="lbl">high or critical</span></div>
    <div class="tile"><span class="big">{hostsAff}</span><span class="lbl">hosts affected</span></div>
    <div class="tile"><span class="big">{(d?.by_rule ?? []).length}<span class="mut" style="font-size:14px"> / {(d?.rules ?? []).length}</span></span><span class="lbl">rules with findings</span></div>
  </div>
  {/if}
  {#if d?.summary?.hosts_by_hour?.length}
    <div class="small note" data-testid="by-hour">Short logs: {d.summary.hosts_by_hour.slice(0, 12).join(', ')}{d.summary.hosts_by_hour.length > 12 ? ` and ${d.summary.hosts_by_hour.length - 12} more` : ''} {d.summary.hosts_by_hour.length === 1 ? 'is' : 'are'} compared hour by hour, because the logs cover only a few days.</div>
  {/if}
  {#if d?.summary?.hosts_without_baseline?.length}
    <div class="small note">Too little history for a baseline (less than 12 active hours): {d.summary.hosts_without_baseline.slice(0, 20).join(', ')}{d.summary.hosts_without_baseline.length > 20 ? ` and ${d.summary.hosts_without_baseline.length - 20} more` : ''}. Volume and first-time rules skip {d.summary.hosts_without_baseline.length === 1 ? 'this host' : 'these hosts'}.</div>
  {/if}

  <div class="rules">
    {#each d?.rules ?? [] as r}
      {@const c = counts.get(r.id)}
      <button class="rule" class:act={ruleF === r.id} class:none={!c} style="--sevc:{c ? sev(c.level).color : 'var(--line2)'}" onclick={() => (ruleF = ruleF === r.id ? '' : r.id)} title={r.description}>
        <span class="rid mono">{r.id}</span>
        <span class="rt">{r.title}</span>
        <span class="rc"><b>{fmtNum(c?.n ?? 0)}</b>{#if c} · {c.hosts} host{c.hosts === 1 ? '' : 's'}{/if}</span>
        <span class="cat mut">{r.category}</span>
      </button>
    {/each}
  </div>

  <div class="panel">
    <div class="row">
      <h3 class="grow">Volume per host against its own baseline</h3>
      <div class="seg" role="group" aria-label="Metric">
        {#each [['inbound', 'Inbound connections'], ['failed', 'Failed logons'], ['outbound', 'Outbound'], ['processes', 'Process starts']] as [k, l]}
          <button class:on={metric === k} onclick={() => (metric = k as any)}>{l}</button>
        {/each}
      </div>
    </div>
    <div class="mut small">Bars: count per active day or hour (log scale; orange = above the threshold). Solid line: the host's median. Dashed line: the spike threshold (median + 5 robust σ). ▲ marks what a baseline rule flagged. Shaded: learning window. Click a bar to look at that period on the Detection timeline.</div>
    <div class="multiples">
      {#each series as v (v.host)}
        {@const c = chart(v)}
        {@const fl = (flagged.get(v.host) ?? []).filter((x) => METRIC_RULE[metric]?.includes(x.rule))}
        <div class="mult">
          <div class="row small"><b class="mono grow">{v.host}</b><span class="mut">median {fmtNum(Math.round(c.med))} per {c.hourly ? 'hour' : 'day'}</span></div>
          <svg width="100%" viewBox="0 0 {W} {H + 16}" role="img" aria-label="{metric} per day for {v.host}" onmouseleave={() => (tip = null)}>
            {#each c.pts as p}
              {@const over = p[1] > c.thr && p[1] >= 2 * Math.max(1, c.med)}
              <rect x={c.x(p[0])} y={c.y(p[1])} width={c.bw} height={Math.max(0.5, H - c.y(p[1]))} rx="1" fill={over ? SEV[4].color : 'var(--accent)'} opacity={over ? 1 : 0.75} />
              <rect class="hitbar" x={c.x(p[0]) - 1} y="0" width={c.bw + 2} height={H} fill="transparent" role="presentation" onclick={() => { setRange(p[0], p[0] + c.u - 1); go('timeline'); }} onmousemove={(e) => (tip = { x: Math.min(e.clientX + 12, window.innerWidth - 330), y: e.clientY + 10, text: `${v.host} ${c.name(p[0])}: ${fmtNum(p[1])} (${c.med ? (p[1] / c.med).toFixed(1) + '× median' : 'median 0'}) · click: show this ${c.hourly ? 'hour' : 'day'}` })} />
              {#if over && fl.some((x) => p[0] + c.u > x.from && p[0] <= x.to)}<text x={c.x(p[0]) + c.bw / 2} y={Math.max(9, c.y(p[1]) - 2)} font-size="9" text-anchor="middle" fill={SEV[4].color}>▲</text>{/if}
            {/each}
            <line x1="0" x2={W} y1={c.y(c.med)} y2={c.y(c.med)} stroke="var(--fg2)" stroke-width="1.5" />
            <line x1="0" x2={W} y1={c.y(c.thr)} y2={c.y(c.thr)} stroke="var(--fg2)" stroke-width="1" stroke-dasharray="4 3" />
            {#if v.learning_until}<rect x="0" y="0" width={Math.max(0, Math.min(W, c.x(v.learning_until)))} height={H} fill="var(--fg)" opacity="0.05" /><text x="3" y="10" font-size="9" fill="var(--mut)">learning</text>{/if}
            <line x1="0" x2={W} y1={H + 0.5} y2={H + 0.5} stroke="var(--line2)" />
            <text x="0" y={H + 13} font-size="9" fill="var(--mut)">{c.name(c.lo)}</text>
            <text x={W} y={H + 13} font-size="9" fill="var(--mut)" text-anchor="end">{c.name(c.hi - c.u)}</text>
          </svg>
        </div>
      {:else}
        <div class="mut small">{caseHealth()?.unread ? `Nothing to count: the log files of this case were not read. ${readHint()}` : 'No such events in this case.'}</div>
      {/each}
    </div>
  </div>

  <div class="panel">
    <div class="row">
      <h3 class="grow">Findings {ruleF ? `· ${ruleF} ${RULE_FOR(ruleF)?.title ?? ''}` : ''}</h3>
      <label class="inline small">Host <select bind:value={hostF}><option value="">all</option>{#each (d?.by_host ?? []).filter((h: any) => h.host) as h}<option value={h.host}>{h.host} ({h.n})</option>{/each}</select></label>
      <label class="inline small">Severity <select bind:value={minLevel}><option value={0}>any</option>{#each [2, 3, 4, 5] as n}<option value={n}>{SEV[n].name}+</option>{/each}</select></label>
      {#if ruleF || hostF || minLevel}<button class="btn small ghost" onclick={() => { ruleF = ''; hostF = ''; minLevel = 0; }}>clear</button>{/if}
    </div>
    {#if ruleF && RULE_FOR(ruleF)}<p class="small" style="color:var(--fg2)">{RULE_FOR(ruleF).description}</p>{/if}
    <div class="scroll" style="max-height:520px">
      <table class="grid small"><tbody>
        <tr><th></th><th>When</th><th>Host</th><th>Rule</th><th>Finding</th></tr>
        {#each list.slice(0, 600) as a (a.id)}
          <tr class="click" onclick={() => openDetail({ type: 'anomaly', id: a.id })}>
            <td><Sev level={a.level_num} /></td><td class="nowrap">{fmtTs(a.ts, prefs.tz, false)}</td><td class="mono">{a.host ?? ''}</td><td class="nowrap">{a.rule_id}</td><td>{a.description}</td>
          </tr>
        {:else}
          <tr><td colspan="5" class="mut">No findings with these filters.</td></tr>
        {/each}
      </tbody></table>
    </div>
  </div>
</div>
{#if tip}<div class="tooltip" style="left:{tip.x}px;top:{tip.y}px">{tip.text}</div>{/if}

<style>
  .tiles { display: grid; grid-template-columns: repeat(4, minmax(120px, 1fr)); gap: 8px; }
  .tile { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: 8px 12px; display: flex; flex-direction: column; }
  .tile .big { font-size: 22px; font-weight: 700; }
  .tile .lbl { color: var(--mut); font-size: 12px; }
  .rules { display: grid; grid-template-columns: repeat(auto-fill, minmax(250px, 1fr)); gap: 6px; }
  .rule { text-align: left; display: grid; grid-template-columns: 54px 1fr; grid-template-rows: auto auto auto; gap: 0 8px; align-content: start; background: var(--panel); border: 1px solid var(--line); border-left: 4px solid var(--sevc); border-radius: var(--radius); padding: 6px 10px; cursor: pointer; font-size: 12px; }
  .rule.none { opacity: .55; }
  .rule.act { outline: 2px solid var(--accent); }
  .rid { color: var(--mut); }
  .rt { font-weight: 600; }
  .rc { grid-column: 2; }
  .cat { grid-column: 2; grid-row: 3; font-size: 11px; }
  .seg { display: inline-flex; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; }
  .seg button { background: var(--panel2); border: 0; padding: 3px 9px; cursor: pointer; font-size: 12px; }
  .seg button.on { background: var(--accent); color: var(--accent-fg); font-weight: 600; }
  .multiples { display: grid; grid-template-columns: repeat(auto-fill, minmax(380px, 1fr)); gap: 12px; margin-top: 8px; }
  .mult { background: var(--panel2); border: 1px solid var(--line); border-radius: var(--radius); padding: 6px 8px; }
  .hitbar { cursor: pointer; }
  .note { color: var(--fg2); }
  .nowrap { white-space: nowrap; }
  tr.click { cursor: pointer; }
  tr.click:hover { background: var(--hover); }
</style>
