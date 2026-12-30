<script lang="ts">
  // "When and what is this connection": everything behind one line of a network view.
  import { call, failure } from '../lib/api';
  import type { Failure } from '../lib/api';
  import NoAnswer from './NoAnswer.svelte';
  import { app, drill, openDetail, toast, prefs } from '../lib/state.svelte';
  import { fmtTs, fmtNum, fmtDay, protoColor, sev } from '../lib/format';
  import Sev from './Sev.svelte';

  interface Props {
    src: string;
    dst: string;
    kept?: string[];
    from?: number | null;
    to?: number | null;
    /** how the two ends are called on the page (a group of internet addresses has an internal name) */
    srcLabel?: string;
    dstLabel?: string;
    /** the filters of the drawing: they decide which internet addresses are in a group */
    filter?: { protos?: string[]; outcome?: string; min_level?: number; focus?: string | null };
    onclose: () => void;
  }
  let { src, dst, kept = [], from = null, to = null, srcLabel = '', dstLabel = '', filter = {}, onclose }: Props = $props();
  let d: any = $state(null);
  let loading = $state(false);
  let failed = $state<Failure | null>(null);
  let shown = '';
  let tip: { x: number; y: number; text: string } | null = $state(null);

  $effect(() => {
    void src; void dst; void from; void to;
    load();
  });
  let seq = 0;
  async function load() {
    const my = ++seq; // the connection clicked before may arrive last
    loading = true;
    failed = null;
    const of = `${src}|${dst}`;
    if (of !== shown) d = null; // the numbers of another connection never stand under this one
    shown = of;
    try {
      const r = await call('net.edge_detail', { ...filter, src, dst, from_ts: from, to_ts: to, kept_external: kept });
      if (my !== seq) return;
      d = r;
    } catch (e) {
      if (my !== seq) return;
      d = null;
      failed = failure(e);
    }
    loading = false;
  }
  async function openAll(proto?: string) {
    let uids: number[];
    try {
      uids = await call('net.edge_events', { ...filter, src, dst, proto, from_ts: from, to_ts: to, kept_external: kept });
    } catch (e) {
      return toast(String(e), 'error');
    }
    drill({ label: `${srcLabel || src} → ${dstLabel || dst}${proto ? ' (' + proto + ')' : ''}: ${uids.length} events`, tab: 'events', uids });
  }
  const days = $derived((d?.days ?? []) as { day: number; n: number; fail: number }[]);
  const maxDay = $derived(Math.max(1, ...days.map((x) => x.n)));
  const W = 360, H = 70;
  const lt = (t: string | null) => (t ? ` · type ${t}` : '');
</script>

<div class="cpanel">
  <div class="row">
    <h3 class="grow">Connection</h3>
    <button class="btn small ghost" onclick={onclose} aria-label="Close connection details">✕</button>
  </div>
  <div class="route"><span class="mono">{srcLabel || src}</span> <span class="mut">→</span> <span class="mono">{dstLabel || dst}</span></div>
  {#if loading && !d}<div class="mut small">loading…</div>{/if}
  {#if failed}<NoAnswer {failed} onretry={load} />{/if}
  {#if d?.total}
    <div class="kv small">
      <div>Events</div><div><b>{fmtNum(d.total.n)}</b> · <span class="ok">{fmtNum(d.total.ok)} successful</span> · <span class="bad">{fmtNum(d.total.fail)} failed</span></div>
      <div>First seen</div><div>{fmtTs(d.total.first_ts, prefs.tz)}</div>
      <div>Last seen</div><div>{fmtTs(d.total.last_ts, prefs.tz)}</div>
    </div>
    <h3 style="margin-top:10px">What</h3>
    <table class="grid small"><tbody>
      <tr><th>Protocol</th><th>Events</th><th>OK</th><th>Failed</th><th>First</th><th>Detection</th><th></th></tr>
      {#each d.protos as p}
        <tr>
          <td class="nowrap"><span class="sw" style="background:{protoColor(p.proto, prefs.theme)}"></span>{p.proto}</td>
          <td>{fmtNum(p.n)}</td><td>{fmtNum(p.ok)}</td><td>{fmtNum(p.fail)}</td>
          <td class="nowrap">{fmtTs(p.first_ts, prefs.tz, false)}</td>
          <td>{#if p.level}<Sev level={p.level} />{:else}<span class="mut">none</span>{/if}</td>
          <td><button class="btn small" onclick={() => openAll(p.proto)}>events</button></td>
        </tr>
      {/each}
    </tbody></table>
    <h3 style="margin-top:10px">When <span class="mut small" style="text-transform:none">events per day ({days.length} day{days.length === 1 ? '' : 's'})</span></h3>
    {#if days.length}
      <svg width="100%" viewBox="0 0 {W} {H + 16}" role="img" aria-label="Events per day between these endpoints" onmouseleave={() => (tip = null)}>
        {#each days as x, i}
          {@const bw = Math.max(2, W / days.length - 2)}
          {@const bx = (i * W) / days.length}
          {@const h = Math.max(1.5, (x.n / maxDay) * H)}
          {@const hf = (x.fail / maxDay) * H}
          <rect x={bx} y={H - h} width={bw} height={h} rx="1.5" fill="var(--accent)" opacity=".9" />
          {#if hf > 0}<rect x={bx} y={H - hf} width={bw} height={hf} rx="1.5" fill="#e34948" opacity=".85" />{/if}
          <rect x={bx - 1} y="0" width={bw + 2} height={H} fill="transparent" role="presentation"
            onmousemove={(e) => (tip = { x: e.clientX + 12, y: e.clientY + 10, text: `${fmtDay(x.day, prefs.tz)}: ${fmtNum(x.n)} events, ${fmtNum(x.fail)} failed` })} />
        {/each}
        <line x1="0" x2={W} y1={H + 0.5} y2={H + 0.5} stroke="var(--line2)" />
        <text x="0" y={H + 13} font-size="10" fill="var(--mut)">{fmtDay(days[0].day, prefs.tz)}</text>
        <text x={W} y={H + 13} font-size="10" fill="var(--mut)" text-anchor="end">{fmtDay(days[days.length - 1].day, prefs.tz)}</text>
      </svg>
      <div class="mut small"><span class="sw" style="background:var(--accent)"></span>all events <span class="sw" style="background:#e34948;margin-left:8px"></span>failed</div>
    {/if}
    {#if d.users?.length}
      <h3 style="margin-top:10px">Accounts</h3>
      <div class="chips">{#each d.users as u}<span class="chip" title="{u.n} events, {u.ok} successful">{u.user} <b>{fmtNum(u.n)}</b>{#if u.ok > 0}<span class="ok">✓{u.ok}</span>{/if}</span>{/each}</div>
    {/if}
    {#if d.sources?.length > 1}
      <h3 style="margin-top:10px">Sources in this group</h3>
      <div class="chips">{#each d.sources as s}<span class="chip mono">{s.src} <b>{fmtNum(s.n)}</b></span>{/each}</div>
    {/if}
    <h3 style="margin-top:10px">First events</h3>
    <table class="grid small"><tbody>
      {#each d.first as e}
        <tr class="click" onclick={() => openDetail({ type: 'event', uid: e.uid })} title="Open the raw event">
          <td class="nowrap">{fmtTs(e.ts, prefs.tz, false)}</td><td>{e.proto}{lt(e.logon_type)}</td><td class:bad={e.outcome === 'fail'}>{e.outcome}</td><td class="mono">{e.user ?? ''}</td><td>{e.event_id}</td><td>{#if e.level}<span class="dot" style="background:{sev(e.level).color}"></span>{/if}</td>
        </tr>
      {/each}
    </tbody></table>
    <div class="row" style="margin-top:8px"><button class="btn small primary" onclick={() => openAll()}>Open all events in Search</button></div>
  {:else if d}
    <div class="mut small">No events in the selected time window.</div>
  {/if}
</div>
{#if tip}<div class="tooltip" style="left:{tip.x}px;top:{tip.y}px">{tip.text}</div>{/if}

<style>
  .cpanel { display: flex; flex-direction: column; gap: 4px; }
  .route { font-size: 14px; font-weight: 600; word-break: break-all; }
  .sw { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 6px; vertical-align: -1px; }
  .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; }
  .ok { color: var(--ok-fg); }
  .bad { color: var(--bad); }
  .chips { display: flex; flex-wrap: wrap; gap: 4px; }
  .nowrap { white-space: nowrap; }
  tr.click { cursor: pointer; }
  tr.click:hover { background: var(--hover); }
</style>
