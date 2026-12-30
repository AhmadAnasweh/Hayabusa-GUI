<script lang="ts">
  import { untrack, tick } from 'svelte';
  import { call } from '../lib/api';
  import { app, openDetail, toast, prefs, shared, useTab, caseHealth, readHint } from '../lib/state.svelte';
  import { fmtTs, sev, fmtNum } from '../lib/format';
  import NoAnswer from '../components/NoAnswer.svelte';
  import { failure } from '../lib/api';
  import type { Failure } from '../lib/api';
  import HowTo from '../components/HowTo.svelte';

  let hosts: any[] = $state([]);
  let host = $state('');
  let search = $state('');
  let onlyAlerted = $state(true);
  let minLevel = $state(2);
  let useRange = $state(false);
  let procs: any[] = $state([]);
  let truncated = $state(false);
  let collapsed: Record<string, boolean> = $state({});
  let selected = $state('');
  let loading = $state(false);
  let hostsRead = $state(false);
  // "Show in process tree" of a detection: that process, with its parents and children, whatever the filters say
  const want = untrack(() => useTab()?.params ?? {}) as { host?: string; focus?: string };
  let focus = $state(want.focus ?? '');

  $effect(() => {
    void app.dataVersion;
    call('process.hosts').then((h: any) => {
      hosts = h;
      hostsRead = true;
      if (!host && h.length) host = want.host && h.some((x: any) => x.host === want.host) ? want.host : h[0].host;
    }).catch((e) => toast(String(e), 'error'));
  });

  let failed = $state<Failure | null>(null);
  let seq = 0;
  /** the process asked for is opened once; from then on the page follows the analyst */
  let toOpen = !!want.focus;
  async function load() {
    if (!host) return;
    const my = ++seq; // the tree of the computer chosen before may arrive last
    loading = true;
    failed = null;
    try {
      const r: any = await call('process.tree', { host, search, only_alerted: onlyAlerted, min_level: minLevel, from_ts: useRange ? shared.range.from : null, to_ts: useRange ? shared.range.to : null, limit: 8000, focus: focus || null });
      if (my !== seq) return;
      procs = r.processes;
      truncated = r.truncated;
      if (toOpen && procs.some((p) => p.pkey === focus)) {
        toOpen = false;
        selected = focus;
        openDetail({ type: 'process', pkey: focus });
        await tick();
        requestAnimationFrame(() => document.querySelector(`.tree [data-pkey="${CSS.escape(focus)}"]`)?.scrollIntoView({ block: 'center' }));
      }
    } catch (e) {
      if (my !== seq) return;
      procs = []; // of another host or filter
      failed = failure(e);
    }
    loading = false;
  }
  $effect(() => {
    void host; void onlyAlerted; void minLevel; void useRange; void shared.range.from; void shared.range.to; void app.dataVersion;
    untrack(load); // the search box applies on Enter / Apply, not on every keystroke
  });

  type Node = { p: any; children: Node[]; depth: number };
  const rows = $derived.by(() => {
    const by = new Map<string, Node>();
    for (const p of procs) by.set(p.pkey, { p, children: [], depth: 0 });
    const roots: Node[] = [];
    const ghost = new Map<string, Node>();
    for (const n of by.values()) {
      const par = n.p.parent_key ? by.get(n.p.parent_key) : undefined;
      if (par) par.children.push(n);
      else {
        // Parent not recorded (started before logging, or filtered): group under a placeholder.
        const gk = n.p.parent_key || `none:${n.p.parent_image ?? '?'}`;
        let g = ghost.get(gk);
        if (!g) {
          g = { p: { pkey: gk, image: n.p.parent_image ?? '(parent not recorded)', ghost: true, cmdline: '', alerts: 0, level: 0, net: 0 }, children: [], depth: 0 };
          ghost.set(gk, g);
          roots.push(g);
        }
        g.children.push(n);
      }
    }
    const out: Node[] = [];
    const walk = (n: Node, d: number) => {
      n.depth = d;
      out.push(n);
      if (collapsed[n.p.pkey]) return;
      n.children.sort((a, b) => (a.p.ts ?? 0) - (b.p.ts ?? 0));
      for (const c of n.children) walk(c, d + 1);
    };
    roots.sort((a, b) => (a.children[0]?.p.ts ?? 0) - (b.children[0]?.p.ts ?? 0));
    for (const r of roots) walk(r, 0);
    // a focused process far down a long list is still drawn
    const cut = out.slice(0, 6000);
    const at = focus ? out.findIndex((n) => n.p.pkey === focus) : -1;
    return at >= 6000 ? out.slice(Math.max(0, at - 3000), at + 3000) : cut;
  });
  const subtreeMax = (n: Node): number => Math.max(n.p.level ?? 0, ...n.children.map(subtreeMax));
  const base = (s: string) => { const b = (s ?? '').split('\\').pop() ?? ''; return b === '' || b === '?' || b === '-' ? '(parent not recorded)' : b; };
</script>

<div class="col page">
  <div class="row">
    <h2>Process tree</h2>
    <label class="inline" title="Endpoint">Host
      <select bind:value={host}>{#each hosts as h}<option value={h.host}>{h.host} ({h.n} processes{h.sysmon ? `, ${h.sysmon} Sysmon` : ''}{h.sec4688 ? `, ${h.sec4688} 4688` : ''})</option>{/each}</select></label>
    <input type="search" placeholder="Filter by image, command line or user" bind:value={search} onkeydown={(e) => e.key === 'Enter' && load()} style="width:300px" aria-label="Filter processes" />
    <button class="btn small" onclick={load}>Apply</button>
    <label class="inline" title="Show processes with a Hayabusa detection of the chosen severity, plus their parent chain. (Hayabusa has informational rules for every process start; those are not counted.)"><input type="checkbox" bind:checked={onlyAlerted} /> only processes with detections</label>
    <label class="inline" title="Which detections count">of <select bind:value={minLevel} disabled={!onlyAlerted} aria-label="Lowest severity"><option value={2}>low and above</option><option value={3}>medium and above</option><option value={4}>high and above</option><option value={5}>critical</option></select></label>
    <label class="inline"><input type="checkbox" bind:checked={useRange} /> selected range only</label>
    <div class="spacer"></div>
    <span class="mut small">{loading ? 'loading…' : `${fmtNum(procs.length)} processes${truncated ? ' (the first ones: narrow the list for the rest)' : ''}`}</span>
  </div>
  <p class="mut small">Built from Sysmon 1 (ProcessGuid / ParentProcessGuid) and Security 4688 (PID and parent PID matched by time). Click a process to see its events, detections and network connections.</p>
  {#if failed}<NoAnswer {failed} onretry={load} />
  {:else if hosts.length === 0}
    <div class="empty">{!hostsRead ? 'Loading…' : caseHealth()?.unread ? `No processes yet: the log files of this case were not read. ${readHint()}` : 'No process-creation events (Sysmon 1 or Security 4688) in this case.'} <HowTo id="process-tree" /></div>
  {:else if !loading && procs.length === 0}
    <div class="empty">No process matches. {#if onlyAlerted}<button class="btn small" onclick={() => (onlyAlerted = false)}>Show the processes without detections too</button>{/if}</div>
  {:else}
    <div class="tree" role="tree" aria-label="Processes on {host}">
      {#each rows as n (n.p.pkey)}
        {@const lv = n.p.ghost ? subtreeMax(n) : n.p.level}
        <div class="node" class:sel={selected === n.p.pkey} role="treeitem" aria-selected={selected === n.p.pkey} aria-expanded={n.children.length ? !collapsed[n.p.pkey] : undefined} style="padding-left:{8 + n.depth * 18}px">
          {#if n.children.length}
            <button class="tog" onclick={() => (collapsed[n.p.pkey] = !collapsed[n.p.pkey])} aria-label={collapsed[n.p.pkey] ? 'Expand' : 'Collapse'}>{collapsed[n.p.pkey] ? '▸' : '▾'}</button>
          {:else}<span class="tog"></span>{/if}
          <span class="sevbar" style="background:{lv ? sev(lv).color : 'transparent'}" title={lv ? `highest detection: ${sev(lv).name}` : 'no detection'}></span>
          <button class="main" data-pkey={n.p.pkey} disabled={n.p.ghost} onclick={() => { selected = n.p.pkey; openDetail({ type: 'process', pkey: n.p.pkey }); }} title={n.p.ghost ? 'Parent process not recorded in these logs' : 'Open process details'}>
            <span class="img" class:ghost={n.p.ghost}>{base(n.p.image)}</span>
            {#if !n.p.ghost}
              <span class="mut small">PID {n.p.pid ?? '?'} · {fmtTs(n.p.ts, prefs.tz, false)} · {n.p.user ?? ''}</span>
              {#if n.p.alerts}<span class="sev" style="background:{sev(n.p.level).color};color:{sev(n.p.level).text}" title="{n.p.alerts} Hayabusa detection(s) of the chosen severity">{n.p.alerts} alert{n.p.alerts > 1 ? 's' : ''}</span>{/if}
              {#if n.p.net}<span class="chip" title="Network connections (Sysmon 3)">⇄ {n.p.net}</span>{/if}
              {#if n.children.length && collapsed[n.p.pkey]}<span class="chip">{n.children.length} children</span>{/if}
              <div class="cmd mono">{n.p.cmdline}</div>
            {:else}
              <span class="mut small">{n.children.length} child process(es)</span>
            {/if}
          </button>
        </div>
      {/each}
    </div>
  {/if}
</div>

<style>
  .page { height: 100%; min-height: 0; }
  .page > * { flex: none; }
  .page > .tree { flex: 1 1 auto; min-height: 0; overflow: auto; }
  .tree { border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel); }
  .node { display: flex; align-items: stretch; gap: 6px; border-bottom: 1px solid var(--line); padding: 3px 8px; }
  .node.sel { background: var(--sel); }
  .tog { width: 16px; flex: none; background: none; border: 0; cursor: pointer; color: var(--fg2); padding: 0; }
  .main { flex: 1; min-width: 0; text-align: left; background: none; border: 0; cursor: pointer; padding: 0; display: flex; flex-wrap: wrap; gap: 6px; align-items: baseline; }
  .main:hover:not(:disabled) .img { text-decoration: underline; }
  .img { font-weight: 600; font-family: var(--mono); }
  .img.ghost { color: var(--mut); font-style: italic; font-weight: 400; }
  .cmd { width: 100%; color: var(--fg2); white-space: pre-wrap; word-break: break-all; font-size: 11.5px; }
</style>
