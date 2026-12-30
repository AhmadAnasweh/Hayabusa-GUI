<script lang="ts">
  // One endpoint: its own alerts, timelines, connections, anomalies, accounts and evidence.
  import { app, openDetail, toast, load as loadData, go, prefs } from '../lib/state.svelte';
  import { SEV, fmtTs, fmtNum, fmtDay, protoColor, sev, sourceLabel } from '../lib/format';
  import { pcSvg } from '../lib/icons';
  import Sev from './Sev.svelte';
  import ConnPanel from './ConnPanel.svelte';
  import AlertsView from '../views/AlertsView.svelte';
  import TimelineView from '../views/TimelineView.svelte';

  interface Props { host: string; onback: () => void }
  let { host, onback }: Props = $props();
  type Tab = 'overview' | 'alerts' | 'timeline' | 'custom' | 'conns' | 'anomalies' | 'accounts' | 'files';
  let tab = $state<Tab>('overview');
  let d: any = $state(null);
  let dev: any = $state(null);
  let sel: { src: string; dst: string } | null = $state(null);
  let tip: { x: number; y: number; text: string } | null = $state(null);

  let loading = $state(false);
  let seq = 0;
  $effect(() => {
    void host; void app.dataVersion;
    const my = ++seq; // the device opened before may arrive last
    (async () => {
      loading = true;
      try {
        const [dd, l] = await Promise.all([loadData('device.detail', { host }), loadData('devices.list')]);
        if (my !== seq) return;
        d = dd;
        dev = (l.devices as any[]).find((x) => x.host === host) ?? null;
      } catch (e) {
        if (my !== seq) return;
        toast(String(e), 'error');
      }
      loading = false;
    })();
  });
  const dark = $derived(prefs.theme === 'dark');
  const risk = $derived(dev?.risk ?? 0);
  const icon = $derived('data:image/svg+xml;utf8,' + encodeURIComponent(pcSvg(dark ? '#1b2432' : '#eef2f7', risk >= 3 ? sev(risk).color : dark ? '#2f6db5' : '#5b9be0', risk >= 3 ? sev(risk).color : '#4a5a70', dark ? '#5d6b80' : '#8a97a8')));
  const sum = (v: number[] | undefined, from: number) => (v ?? []).slice(from).reduce((a, b) => a + b, 0);
  const TABS: { id: Tab; label: string }[] = [
    { id: 'overview', label: 'Overview' }, { id: 'alerts', label: 'Alerts' }, { id: 'timeline', label: 'Detection timeline' }, { id: 'custom', label: 'Custom Sigma timeline' },
    { id: 'conns', label: 'Connections' }, { id: 'anomalies', label: 'Anomalies' }, { id: 'accounts', label: 'Accounts' }, { id: 'files', label: 'Evidence files' },
  ];

  // daily activity: two small charts on a shared time axis (no dual axis)
  let W = $state(900);
  const H = 80;
  const allDays = $derived([...new Set([...(d?.conn_days ?? []).map((x: any) => x.day), ...(d?.alert_days ?? []).map((x: any) => x.day)])].sort((a, b) => a - b));
  const dlo = $derived(allDays[0] ?? 0);
  const dhi = $derived((allDays[allDays.length - 1] ?? 1) + 864e8);
  const xs = (t: number) => ((t - dlo) / Math.max(1, dhi - dlo)) * W;
  const bw = $derived(Math.max(2, (W * 864e8) / Math.max(864e8, dhi - dlo) - 1));
  const maxConn = $derived(Math.max(1, ...((d?.conn_days ?? []) as any[]).map((x) => x.inbound + x.outbound)));
  const lg = (v: number, max: number) => (Math.log1p(v) / Math.log1p(max)) * (H - 4);
  const maxAl = $derived(Math.max(1, ...((d?.alert_days ?? []) as any[]).map((x) => x.n)));
  const peerName = (p: any, side: 'in' | 'out') => (side === 'in' ? p.src : p.dst);
</script>

<div class="col">
  <div class="row">
    <button class="btn small" onclick={onback}>← All devices</button>
    <div class="spacer"></div>
    <button class="btn small" onclick={() => go('graph')} title="Network topology">Topology</button>
  </div>
  <div class="hero panel" style="--sevc:{risk >= 3 ? sev(risk).color : 'var(--line2)'}">
    <img src={icon} alt="" />
    <div class="grow">
      <h2 class="mono hn">{host}</h2>
      <div class="mono small mut">{d?.ips?.join(' · ') || 'no address seen in the logs'}</div>
      {#if dev}<div class="small">{fmtNum(dev.events)} events in {dev.files} log files · {fmtDay(dev.first_ts, prefs.tz)} → {fmtDay(dev.last_ts, prefs.tz)}</div>{/if}
    </div>
    {#if dev}
      <div class="kpis">
        <div class="kpi"><span class="big">{fmtNum(sum(dev.hayabusa, 4))}</span><span class="lbl">Hayabusa high/crit</span></div>
        <div class="kpi"><span class="big">{fmtNum(sum(dev.custom, 1))}</span><span class="lbl">your rules & packs</span></div>
        <div class="kpi"><span class="big">{fmtNum(sum(dev.anomalies, 1))}</span><span class="lbl">baseline anomalies</span></div>
        <div class="kpi"><span class="big">{fmtNum(dev.conn_in)}</span><span class="lbl">inbound ({fmtNum(dev.conn_in_sources)} sources)</span></div>
        <div class="kpi"><span class="big">{fmtNum(dev.conn_out)}</span><span class="lbl">outbound ({fmtNum(dev.conn_out_peers)} peers)</span></div>
      </div>
    {/if}
  </div>

  {#if loading && !d}<div class="mut small" role="status">Loading {host}…</div>{/if}
  <div class="tabs" role="tablist">
    {#each TABS as t}<button role="tab" aria-selected={tab === t.id} class:on={tab === t.id} onclick={() => (tab = t.id)}>{t.label}</button>{/each}
  </div>

  {#if tab === 'overview' && d}
    <div class="panel">
      <h3>Activity per day</h3>
      {#if allDays.length}
        <div class="small cap">Connections and logon attempts (blue = all, red = failed)</div>
        <div bind:clientWidth={W}>
          <svg width={W} height={H + 2} role="img" aria-label="Connections per day" onmouseleave={() => (tip = null)}>
            {#each d.conn_days as x}
              {@const h = Math.max(1.5, lg(x.inbound + x.outbound, maxConn))}
              {@const hf = x.fail ? Math.max(1.5, lg(x.fail, maxConn)) : 0}
              <rect x={xs(x.day)} y={H - h} width={bw} height={h} rx="1" fill="var(--accent)" />
              {#if hf > 0}<rect x={xs(x.day)} y={H - hf} width={bw} height={hf} rx="1" fill="#e34948" />{/if}
              <rect x={xs(x.day) - 1} y="0" width={bw + 2} height={H} fill="transparent" role="presentation" onmousemove={(e) => (tip = { x: e.clientX + 12, y: e.clientY + 10, text: `${fmtDay(x.day, prefs.tz)}: ${fmtNum(x.inbound)} in, ${fmtNum(x.outbound)} out, ${fmtNum(x.fail)} failed` })} />
            {/each}
            <line x1="0" x2={W} y1={H + 0.5} y2={H + 0.5} stroke="var(--line2)" />
          </svg>
        </div>
        <div class="small cap" style="margin-top:8px">Detections (colour = highest severity that day; violet tick = your rules / packs)</div>
        <svg width={W} height={H + 18} role="img" aria-label="Detections per day" onmouseleave={() => (tip = null)}>
          {#each d.alert_days as x}
            {@const h = Math.max(1.5, lg(x.n, maxAl))}
            <rect x={xs(x.day)} y={H - h} width={bw} height={h} rx="1" fill={sev(x.level).color} />
            {#if x.custom > 0}<rect x={xs(x.day)} y={H - h - 4} width={bw} height="2.5" fill="#9085e9" />{/if}
            <rect x={xs(x.day) - 1} y="0" width={bw + 2} height={H} fill="transparent" role="presentation" onmousemove={(e) => (tip = { x: e.clientX + 12, y: e.clientY + 10, text: `${fmtDay(x.day, prefs.tz)}: ${fmtNum(x.n)} detections (low+), highest ${sev(x.level).name}${x.custom ? `, ${x.custom} from your rules/packs` : ''}` })} />
          {/each}
          <line x1="0" x2={W} y1={H + 0.5} y2={H + 0.5} stroke="var(--line2)" />
          <text x="0" y={H + 14} font-size="11" fill="var(--mut)">{fmtDay(dlo, prefs.tz)}</text>
          <text x={W} y={H + 14} font-size="11" fill="var(--mut)" text-anchor="end">{fmtDay(dhi - 864e8, prefs.tz)}</text>
        </svg>
        <div class="mut small">Both charts use a log scale, so ordinary days stay visible next to brute-force days. Hover a bar for exact numbers.</div>
      {:else}<div class="mut small">No dated activity.</div>{/if}
    </div>
    <div class="grid2">
      <div class="panel">
        <h3>Top rules on this device</h3>
        <table class="grid small"><tbody>
          <tr><th></th><th>Rule</th><th>Caught by</th><th>Events</th><th>Last</th></tr>
          {#each d.top_rules.slice(0, 15) as r}
            <tr><td><Sev level={r.level} /></td><td>{r.rule_title}</td><td class="mut">{sourceLabel(r.source, r.source_name)}</td><td>{fmtNum(r.n)}</td><td class="nowrap">{fmtTs(r.last_ts, prefs.tz, false)}</td></tr>
          {/each}
        </tbody></table>
      </div>
      <div class="panel">
        <h3>Who connected to it</h3>
        <table class="grid small"><tbody>
          <tr><th>Source</th><th>Protocols</th><th>Events</th><th>OK</th><th>Failed</th></tr>
          {#each d.peers_in.slice(0, 15) as p}
            <tr class="click" onclick={() => { sel = { src: p.src, dst: host }; tab = 'conns'; }}>
              <td class="mono">{p.src_kind === 'host' ? '🖥 ' : ''}{p.src}</td>
              <td>{#each String(p.protos).split(',') as pn}<span class="sw" style="background:{protoColor(pn, prefs.theme)}" title={pn}></span>{/each}{p.protos}</td>
              <td>{fmtNum(p.n)}</td><td class:okhot={p.logons > 0 && p.src_kind === 'ip'} title={p.logons > 0 && p.src_kind === 'ip' ? `${fmtNum(p.logons)} successful logons from the internet` : ''}>{fmtNum(p.ok)}</td><td>{fmtNum(p.fail)}</td>
            </tr>
          {/each}
        </tbody></table>
      </div>
    </div>
  {:else if tab === 'alerts'}
    <AlertsView {host} embedded />
  {:else if tab === 'timeline'}
    <TimelineView sources="builtin" hosts={[host]} title="Detection timeline · {host}" />
  {:else if tab === 'custom'}
    <TimelineView sources="custom" hosts={[host]} title="Custom Sigma timeline · {host}" />
  {:else if tab === 'conns' && d}
    <div class="conns" class:with-side={!!sel}>
      <div class="col">
        {#each [{ side: 'in', list: d.peers_in, t: 'Inbound: who reached ' + host }, { side: 'out', list: d.peers_out, t: 'Outbound: what ' + host + ' reached' }] as blk}
          <div class="panel">
            <h3>{blk.t}</h3>
            {#if blk.list.length}
              <table class="grid small"><tbody>
                <tr><th>{blk.side === 'in' ? 'Source' : 'Destination'}</th><th>Protocols</th><th>Events</th><th>OK</th><th>Failed</th><th>Detection</th><th>First</th><th>Last</th></tr>
                {#each blk.list as p}
                  {@const peer = peerName(p, blk.side as 'in' | 'out')}
                  <tr class="click" class:act={sel && (sel.src === peer || sel.dst === peer)} onclick={() => (sel = blk.side === 'in' ? { src: peer, dst: host } : { src: host, dst: peer })}>
                    <td class="mono">{(blk.side === 'in' ? p.src_kind : p.dst_kind) === 'host' ? '🖥 ' : ''}{peer}</td>
                    <td>{p.protos}</td><td>{fmtNum(p.n)}</td><td>{fmtNum(p.ok)}</td><td>{fmtNum(p.fail)}</td>
                    <td>{#if p.level}<Sev level={p.level} />{/if}</td>
                    <td class="nowrap">{fmtTs(p.first_ts, prefs.tz, false)}</td><td class="nowrap">{fmtTs(p.last_ts, prefs.tz, false)}</td>
                  </tr>
                {/each}
              </tbody></table>
            {:else}<div class="mut small">None recorded.</div>{/if}
          </div>
        {/each}
      </div>
      {#if sel}<aside class="panel side"><ConnPanel src={sel.src} dst={sel.dst} onclose={() => (sel = null)} /></aside>{/if}
    </div>
  {:else if tab === 'anomalies' && d}
    <div class="panel">
      {#if d.anomalies.length}
        <table class="grid small"><tbody>
          <tr><th></th><th>When</th><th>Rule</th><th>Finding</th></tr>
          {#each d.anomalies as a}
            <tr class="click" onclick={() => openDetail({ type: 'anomaly', id: a.id })}><td><Sev level={a.level_num} /></td><td class="nowrap">{fmtTs(a.ts, prefs.tz, false)}</td><td>{a.rule_id} · {a.rule_title}</td><td>{a.description}</td></tr>
          {/each}
        </tbody></table>
      {:else}<div class="mut small">No baseline anomalies on this device.</div>{/if}
    </div>
  {:else if tab === 'accounts' && d}
    <div class="panel">
      <table class="grid small"><tbody>
        <tr><th>Account</th><th>Logon events</th><th>Successful</th><th>Failed</th><th>First</th><th>Last</th></tr>
        {#each d.users as u}<tr><td class="mono">{u.user}</td><td>{fmtNum(u.n)}</td><td>{fmtNum(u.ok)}</td><td>{fmtNum(u.fail)}</td><td class="nowrap">{fmtTs(u.first_ts, prefs.tz, false)}</td><td class="nowrap">{fmtTs(u.last_ts, prefs.tz, false)}</td></tr>{/each}
      </tbody></table>
    </div>
  {:else if tab === 'files' && d}
    <div class="panel">
      <table class="grid small"><tbody>
        <tr><th>File</th><th>Channel</th><th>Records</th><th>First</th><th>Last</th><th>SHA-256</th></tr>
        {#each d.files as f}<tr><td class="mono small">{f.path}</td><td>{f.channel}</td><td>{fmtNum(f.records)}</td><td class="nowrap">{fmtTs(f.first_ts, prefs.tz, false)}</td><td class="nowrap">{fmtTs(f.last_ts, prefs.tz, false)}</td><td class="mono small">{String(f.sha256).slice(0, 16)}…</td></tr>{/each}
      </tbody></table>
    </div>
  {/if}
</div>
{#if tip}<div class="tooltip" style="left:{tip.x}px;top:{tip.y}px">{tip.text}</div>{/if}

<style>
  .hero { display: flex; gap: 16px; align-items: center; border-left: 4px solid var(--sevc); flex-wrap: wrap; }
  .hero img { width: 96px; height: 84px; }
  .hn { font-size: 20px; }
  .cap { color: var(--fg2); margin: 4px 0 2px; }
  .kpis { display: flex; gap: 10px; flex-wrap: wrap; }
  .kpi { background: var(--panel2); border: 1px solid var(--line); border-radius: var(--radius); padding: 6px 12px; min-width: 110px; display: flex; flex-direction: column; }
  .kpi .big { font-size: 20px; font-weight: 700; }
  .kpi .lbl { font-size: 11px; color: var(--mut); }
  .tabs { display: flex; gap: 2px; border-bottom: 1px solid var(--line); flex-wrap: wrap; }
  .tabs button { background: none; border: 0; border-bottom: 2px solid transparent; padding: 6px 12px; cursor: pointer; }
  .tabs button.on { border-bottom-color: var(--accent); font-weight: 600; }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  @media (max-width: 1100px) { .grid2 { grid-template-columns: 1fr; } }
  .grid2 .panel + .panel { margin-top: 0; }
  .conns { display: grid; grid-template-columns: 1fr; gap: 10px; }
  .conns.with-side { grid-template-columns: 1fr minmax(340px, 34%); }
  .side { align-self: start; position: sticky; top: 0; max-height: 86vh; overflow: auto; }
  .sw { display: inline-block; width: 9px; height: 9px; border-radius: 2px; margin-right: 3px; vertical-align: -1px; }
  .nowrap { white-space: nowrap; }
  tr.click { cursor: pointer; }
  tr.click:hover, tr.act { background: var(--hover); }
  .okhot { color: #ffb36b; font-weight: 700; }
</style>
