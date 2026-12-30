<script lang="ts">
  // SIEM-style alert channel. One card per (source, rule, host): what was detected, on which host and
  // file, and which rule caught it. Sources: the analyst's own Sigma rules, community packs, IOC lists,
  // built-in baseline anomalies and Hayabusa's high/critical detections.
  import { call } from '../lib/api';
  import { app, openDetail, toast, load as loadData, peek, go, prefs, shared, inv, hasRange, triaged } from '../lib/state.svelte';
  import { SEV, fmtTs, fmtNum, sev, sourceLabel, parseJsonArr, phaseColor } from '../lib/format';
  import { alertMenu, groupMenu } from '../lib/marking';
  import Sev from '../components/Sev.svelte';
  import { brief } from '../lib/keydata';
  import KeyLine from '../components/KeyLine.svelte';
  import NoAnswer from '../components/NoAnswer.svelte';
  import { failure } from '../lib/api';
  import type { Failure } from '../lib/api';

  interface Props {
    host?: string;
    embedded?: boolean;
  }
  let { host = '', embedded = false }: Props = $props();

  const SOURCES = [
    { id: 'custom', label: 'Your Sigma rules' },
    { id: 'pack', label: 'Community packs' },
    { id: 'ioc', label: 'IOC lists' },
    { id: 'anomaly', label: 'Baseline anomalies' },
    { id: 'hayabusa-high', label: 'Hayabusa high/critical' },
  ];
  let sources = $state<string[]>(SOURCES.map((s) => s.id));
  let minLevel = $state(0);
  let hbMin = $state(4);
  let hostF = $state('');
  let triageF = $state('open');
  let q = $state('');
  let data: any = $state(null);
  let loading = $state(false);
  let open: Record<string, any[] | 'loading'> = $state({});
  let shown = $state(150);

  let failed = $state<Failure | null>(null);
  let seq = 0;
  async function load() {
    const my = ++seq;
    const params = { sources, min_level: minLevel, host: host || hostF, hayabusa_min_level: hbMin, from_ts: shared.range.from, to_ts: shared.range.to };
    failed = null;
    const hit = peek('alerts.feed', params);
    if (hit) {
      // answered before: shown at once, no request
      data = hit;
      loading = false;
      return;
    }
    loading = true;
    try {
      const d = await loadData('alerts.feed', params);
      if (my === seq) data = d; // an older, slower answer never replaces a newer one
    } catch (e) {
      if (my === seq) {
        data = null; // the alerts of other filters
        failed = failure(e);
      }
    } finally {
      if (my === seq) loading = false;
    }
  }
  $effect(() => {
    void sources.join(','); void minLevel; void hbMin; void hostF; void host; void app.dataVersion; void shared.range.from; void shared.range.to;
    load();
  });

  const key = (g: any) => `${g.kind}|${g.source}|${g.rule_id}|${g.host ?? ''}`;
  const groups = $derived.by(() => {
    let gs: any[] = ((data?.groups ?? []) as any[]).map((g) => ({ ...g, triage: triaged.get(key(g), g.triage) }));
    if (triageF === 'open') gs = gs.filter((g) => !g.triage || g.triage === 'escalated');
    else if (triageF !== 'all') gs = gs.filter((g) => (g.triage ?? 'new') === triageF);
    if (q.trim()) {
      const s = q.toLowerCase();
      gs = gs.filter((g) => [g.rule_title, g.host, g.files, g.source_name, g.details].some((x) => String(x ?? '').toLowerCase().includes(s)));
    }
    return gs;
  });
  const hosts = $derived([...new Set(((data?.groups ?? []) as any[]).map((g) => g.host).filter(Boolean))].sort());
  const sevCount = $derived.by(() => {
    const m: Record<number, number> = {};
    for (const g of groups) m[g.level] = (m[g.level] ?? 0) + 1;
    return m;
  });
  const srcCount = $derived.by(() => {
    const m: Record<string, number> = {};
    for (const g of (data?.groups ?? []) as any[]) {
      const k = g.source === 'anomaly' ? 'anomaly' : g.source === 'hayabusa' || g.source === 'soc-tool' ? 'hayabusa-high' : g.source;
      m[k] = (m[k] ?? 0) + 1;
    }
    return m;
  });
  const urgent = $derived(groups.filter((g) => g.level >= 4 && !g.triage && g.source !== 'hayabusa' && g.source !== 'soc-tool'));

  async function toggle(g: any) {
    const k = key(g);
    if (open[k]) { delete open[k]; return; }
    open[k] = 'loading';
    try {
      open[k] = await call('alerts.group_items', { kind: g.kind, rule_id: g.rule_id, host: g.host ?? '', source: g.source });
    } catch (e) {
      toast(String(e), 'error');
      delete open[k];
    }
  }
  async function triage(g: any, status: string) {
    try {
      await call('alerts.triage_set', { key: key(g), status });
    } catch (e) {
      return toast(String(e), 'error');
    }
    triaged.set(key(g), status || null);
    toast(status ? `Marked ${status}` : 'Status cleared', 'ok');
  }
  function details(g: any): string {
    if (g.kind === 'anomaly') return String(g.details ?? '');
    try {
      const d = JSON.parse(g.details ?? '{}');
      // the fields an analyst reads first, then the rest in Hayabusa's order
      const pri = (k: string) => { const i = KEY_FIRST.findIndex((r) => r.test(k)); return i < 0 ? 99 : i; };
      return Object.entries(d)
        .filter(([, v]) => v !== '' && v !== '-' && v !== 'n/a')
        .sort((a, b) => pri(a[0]) - pri(b[0]))
        .map(([k, v]) => `${k}: ${v}`).join(' · ');
    } catch {
      return String(g.details ?? '');
    }
  }
  const fileName = (f: string) => f.split(/[\\/]/).pop();
  function files(g: any): string[] {
    return String(g.files ?? '').split(',').filter(Boolean);
  }
  function ago(us: number): string {
    const ref = data?.groups?.reduce((m: number, x: any) => Math.max(m, x.last_ts), 0) ?? us;
    const d = (ref - us) / 864e8;
    return d < 1 ? 'latest day of the case' : `${Math.round(d)} d before the latest event`;
  }
  const KEY_FIRST = [/^threat/i, /^(path|file|tgtfile|image|proc)/i, /^(cmdline|cmd)/i, /^(tgtuser|user|srcuser)/i, /^(srcip|ip|src)/i, /^(svc|service|task)/i, /^(script|payload)/i];
  const TRIAGE: Record<string, string> = { acknowledged: 'Acknowledged', escalated: 'Escalated', false_positive: 'False positive' };
</script>

<div class="col" class:embedded class:page={!embedded}>
  {#if !embedded}
    <div class="row">
      <h2 class="grow">Alerts</h2>
      <span class="mut small">{loading ? 'loading…' : `${groups.length} alert group(s)`}{hasRange() ? ' · limited to the selected time range' : ''}</span>
    </div>
    <p class="mut small" style="margin:0">One card per rule and host. Your own Sigma rules, community packs, IOC lists and baseline anomalies are always listed; Hayabusa's built-in rules only at high/critical (all of them are on the Detection timeline and the Search page).</p>
  {/if}

  {#if urgent.length && !embedded}
    <div class="banner urgent" role="alert">
      <b>⚠ Be careful: {urgent.length} high/critical alert group{urgent.length === 1 ? '' : 's'} from your rules, packs or baselines need review.</b>
      {#each urgent.slice(0, 3) as g}<div class="small">{g.rule_title} on <b>{g.host ?? 'case'}</b> ({fmtNum(g.n)}×), caught by {sourceLabel(g.source, g.source_name)}</div>{/each}
    </div>
  {/if}

  <div class="tiles">
    {#each [5, 4, 3, 2, 1] as l}
      <button class="tile" class:act={minLevel === l} onclick={() => (minLevel = minLevel === l ? 0 : l)} title="Show {SEV[l].name} and above">
        <span class="bar" style="background:{SEV[l].color}"></span><span class="big">{fmtNum(sevCount[l] ?? 0)}</span><span class="lbl">{SEV[l].name}</span>
      </button>
    {/each}
  </div>

  <div class="row small filters">
    {#each SOURCES as s}
      <label class="pchip" class:off={!sources.includes(s.id)}><input type="checkbox" value={s.id} bind:group={sources} /> {s.label} <span class="mut">{srcCount[s.id] ?? 0}</span></label>
    {/each}
    {#if sources.includes('hayabusa-high')}
      <label class="inline">Hayabusa from <select bind:value={hbMin}><option value={4}>high</option><option value={5}>critical</option><option value={3}>medium</option></select></label>
    {/if}
    {#if !host}
      <label class="inline">Host <select bind:value={hostF}><option value="">all</option>{#each hosts as h}<option>{h}</option>{/each}</select></label>
    {/if}
    <label class="inline">Status <select bind:value={triageF}><option value="open">open</option><option value="all">all</option><option value="acknowledged">acknowledged</option><option value="escalated">escalated</option><option value="false_positive">false positive</option></select></label>
    <input type="search" placeholder="Filter text…" bind:value={q} aria-label="Filter alerts" style="width:180px" />
  </div>

  {#if failed}<NoAnswer {failed} onretry={load} />
  {:else if !data}
    <div class="mut small" role="status">Loading alerts…</div>
  {/if}
  <div class="feed" class:scrolling={!embedded}>
    {#each groups.slice(0, shown) as g (key(g))}
      {@const k = key(g)}
      <article class="alert" class:triaged={!!g.triage && g.triage !== 'escalated'} style="--sevc:{sev(g.level).color}" oncontextmenu={(e) => { if (g.kind !== 'anomaly') groupMenu(e, g); }}>
        <div class="head">
          <Sev level={g.level} />
          <b class="title">{g.rule_title}</b>
          <span class="src s-{g.source}" title="The rule set that caught this">{g.source === 'anomaly' ? '◆ ' : ''}{sourceLabel(g.source, g.source_name)}</span>
          {#if g.triage}<span class="chip tri-{g.triage}">{TRIAGE[g.triage] ?? g.triage}</span>{/if}
          <div class="spacer"></div>
          <span class="count" title="Events in this group">{fmtNum(g.n)}×</span>
        </div>
        <div class="meta small">
          <span>on <button class="linkish" onclick={(e) => { if (g.host) go('devices', { device: g.host }, { newTab: e.ctrlKey, title: `Device: ${g.host}` }); }} title="Open the device page">{g.host ?? 'case-wide'}</button></span>
          <span>first {fmtTs(g.first_ts, prefs.tz, false)}</span>
          <span>last {fmtTs(g.last_ts, prefs.tz, false)} <span class="mut">({ago(g.last_ts)})</span></span>
          {#if g.channel}<span class="mut">{g.channel} {g.event_id ?? ''}</span>{/if}
        </div>
        {#if prefs.threats && g.threats?.length}
          <div class="small threats" title="Threat names the antivirus reported"><span class="mut">Threat:</span> {#each g.threats as t}<b>{t.threat}</b>{#if t.n > 1}<span class="mut"> ×{fmtNum(t.n)}</span>{/if}{' '}{/each}</div>
        {/if}
        {#if g.kind === 'anomaly'}<div class="small">{details(g)}</div>{:else}<KeyLine details={g.details} eventId={g.event_id} />{/if}
        <div class="about small">
        {#if files(g).length}
          <div><span class="mut">File:</span> {#each files(g).slice(0, 3) as f}<span class="mono file" title={f}>{fileName(f)}</span>{/each}{#if files(g).length > 3}<span class="mut"> +{files(g).length - 3} more</span>{/if}</div>
        {/if}
        <div><span class="mut">Caught by:</span> {#if g.kind === 'anomaly'}built-in baseline rule <span class="mono">{g.rule_id}</span>{:else}<span class="mono">{g.rule_file ?? ''}</span> <span class="mut mono">{g.rule_id}</span>{/if}
          {#if parseJsonArr(g.mitre_tags).length}<span class="mut"> · {parseJsonArr(g.mitre_tags).join(' ')}</span>{/if}</div>
        </div>
        <div class="row small actions">
          <button class="btn small" onclick={() => toggle(g)}>{open[k] ? 'Hide' : 'Show'} {g.kind === 'anomaly' ? 'findings' : 'events'}</button>
          <button class="btn small" onclick={() => (g.kind === 'anomaly' ? openDetail({ type: 'anomaly', id: g.sample_id }) : openDetail({ type: 'alert', id: g.sample_id }))}>Open first</button>
          {#if g.kind !== 'anomaly'}<button class="btn small primary" onclick={(e) => groupMenu(e, g)} title="Mark every detection of this group: phase, verdict, timeline (or right-click the card)">Mark all {fmtNum(g.n)}…</button>{/if}
          <span class="sep"></span>
          <button class="btn small ghost" onclick={() => triage(g, 'acknowledged')} title="Reviewed, nothing to do">Acknowledge</button>
          <button class="btn small ghost" onclick={() => triage(g, 'escalated')} title="Needs follow-up">Escalate</button>
          <button class="btn small ghost" onclick={() => triage(g, 'false_positive')}>False positive</button>
          {#if g.triage}<button class="btn small ghost" onclick={() => triage(g, '')}>Reset</button>{/if}
        </div>
        {#if open[k] === 'loading'}<div class="mut small">loading…</div>
        {:else if open[k]}
          <div class="items">
            <table class="grid small"><tbody>
              {#each (open[k] as any[]).slice(0, 300) as it}
                {#if g.kind === 'anomaly'}
                  <tr class="click" onclick={() => openDetail({ type: 'anomaly', id: it.id })}><td class="nowrap">{fmtTs(it.ts, prefs.tz, false)}</td><td><Sev level={it.level_num} /></td><td>{it.description}</td></tr>
                {:else}
                  {@const m = inv.marks[it.id]}
                  <tr class="click" style={m?.phase ? `box-shadow: inset 4px 0 0 ${phaseColor(m.phase, prefs.phases, prefs.theme)}` : ''} onclick={() => openDetail({ type: 'alert', id: it.id })} onmouseenter={() => (app.hover = { id: it.id, row: { ...it, rule_title: g.rule_title, host: g.host } })} onmouseleave={() => (app.hover = null)} oncontextmenu={(e) => { e.stopPropagation(); alertMenu(e, { ...it, rule_title: g.rule_title, host: g.host }); }} title={m?.phase ? `On the timeline: ${m.phase}` : 'Click: details · right-click or A: add to the timeline'}><td class="nowrap">{fmtTs(it.ts, prefs.tz)}</td><td class="mono det1" title={brief(it.details)}>{brief(it.details)}</td></tr>
                {/if}
              {/each}
            </tbody></table>
            {#if (open[k] as any[]).length > 300}<div class="mut small">First 300 of {(open[k] as any[]).length} shown.</div>{/if}
          </div>
        {/if}
      </article>
    {:else}
      {#if data}<div class="empty">{sources.length ? 'No alerts with these filters.' : 'Choose at least one source.'}{sources.includes('custom') && !srcCount['custom'] ? ' No hits from your own Sigma rules (choose rule folders in the prompt when you press Start analysis).' : ''}</div>{/if}
    {/each}
    {#if groups.length > shown}<button class="btn" onclick={() => (shown += 150)}>Show more ({groups.length - shown} left)</button>{/if}
  </div>
</div>

<style>
  .threats b { color: var(--bad); margin-right: 2px; }
  /* as a page: header and filters stay, the list of alert groups scrolls */
  .page { height: 100%; min-height: 0; }
  .page > * { flex: none; }
  .page > .feed.scrolling { flex: 1 1 auto; min-height: 0; overflow: auto; padding-right: 4px; }
  .tiles { display: grid; grid-template-columns: repeat(5, minmax(90px, 1fr)); gap: 8px; }
  .tile { display: grid; grid-template-columns: 4px 1fr; grid-template-rows: auto auto; column-gap: 10px; text-align: left; background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: 8px 10px; cursor: pointer; }
  .tile.act { outline: 2px solid var(--accent); }
  .tile .bar { grid-row: 1 / 3; border-radius: 2px; }
  .tile .big { font-size: 20px; font-weight: 700; }
  .tile .lbl { color: var(--mut); font-size: 12px; }
  .filters { gap: 6px 10px; }
  .pchip { display: inline-flex; gap: 5px; align-items: center; background: var(--panel2); border: 1px solid var(--line2); border-radius: 12px; padding: 1px 9px; cursor: pointer; }
  .pchip.off { opacity: .5; }
  .feed { display: flex; flex-direction: column; gap: 8px; }
  .alert { background: var(--panel); border: 1px solid var(--line); border-left: 4px solid var(--sevc); border-radius: var(--radius-card); padding: 8px 12px; display: flex; flex-direction: column; gap: 4px; }
  .alert.triaged { opacity: .6; }
  .head { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .title { font-size: 14px; }
  .src { font-size: 11px; padding: 0 7px; border-radius: 10px; border: 1px solid var(--line2); color: var(--fg2); line-height: 18px; }
  .src.s-custom { border-color: #9085e9; color: #b8b0f5; }
  .src.s-pack { border-color: #199e70; color: #7fd8b3; }
  .src.s-anomaly { border-color: var(--amber-line); color: var(--amber); }
  .src.s-ioc { border-color: #d55181; color: #f3a3c0; }
  :global([data-theme="light"]) .src.s-custom { color: #4a3cb5; }
  :global([data-theme="light"]) .src.s-pack { color: #0e6e4c; }
  :global([data-theme="light"]) .src.s-anomaly { color: #7a4b00; }
  :global([data-theme="light"]) .src.s-ioc { color: #9b2457; }
  .count { font-weight: 700; font-size: 14px; }
  .meta { display: flex; gap: 14px; flex-wrap: wrap; color: var(--fg2); }
  .file { background: var(--panel2); padding: 0 5px; border-radius: 3px; margin-right: 4px; }
  /* what describes the alert itself: last, small */
  .about { display: flex; flex-wrap: wrap; gap: 0 18px; font-size: 11px; color: var(--mut); }
  .det1 { max-width: 0; width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .actions { margin-top: 2px; gap: 4px; }
  .sep { width: 1px; height: 16px; background: var(--line2); margin: 0 4px; }
  .linkish { background: none; border: 0; padding: 0; color: var(--accent); cursor: pointer; font-weight: 600; }
  .items { max-height: 320px; overflow: auto; border-top: 1px solid var(--line); margin-top: 4px; padding-top: 4px; }
  .nowrap { white-space: nowrap; }
  tr.click { cursor: pointer; }
  tr.click:hover { background: var(--hover); }
  .banner.urgent { background: var(--err-bg); color: var(--err-fg); border: 1px solid var(--bad-line); border-radius: var(--radius-card); padding: 8px 12px; }
  .tri-acknowledged { color: var(--ok-fg); }
  .tri-escalated { color: #ffb36b; }
  .tri-false_positive { color: var(--mut); }
</style>
