<script lang="ts">
  import { onMount } from 'svelte';
  import type cytoscape from 'cytoscape';
  import { loadCytoscape } from '../lib/cy';
  import { call } from '../lib/api';
  import { app, drill, openDetail, toast, prefs, shared } from '../lib/state.svelte';
  import { SEV, LINK_COLOR, OBSERVED_COLOR, fmtTs, sev } from '../lib/format';


  const KINDS = [
    { id: 'host', label: 'Hosts', shape: 'round-rectangle', help: 'Endpoints (Computer field or folder name)' },
    { id: 'ip', label: 'IP addresses', shape: 'diamond', help: 'Source and destination addresses from logon, Kerberos, share and network events' },
    { id: 'user', label: 'Users', shape: 'ellipse', help: 'Accounts from logon and credential events' },
    { id: 'logon', label: 'Logon sessions', shape: 'hexagon', help: 'Logon IDs of interactive, network and RDP sessions' },
    { id: 'process', label: 'Processes', shape: 'rectangle', help: 'Processes by Sysmon ProcessGuid (or PID+time for Security 4688)' },
  ];
  let kinds = $state<string[]>(['host', 'ip', 'user']);
  let observed = $state(true);
  let links = $state(true);
  let hideSystem = $state(true);
  let minLevel = $state(0);
  let useRange = $state(true);
  let maxEdges = $state(1500);
  let layoutName = $state('fcose');
  let find = $state('');
  let pathFrom: any = $state(null);
  let pathTo: any = $state(null);
  let pathInfo = $state('');
  let info = $state('');
  let tip: { x: number; y: number; html: string } | null = $state(null);
  let el: HTMLDivElement;
  let cy: cytoscape.Core | null = null;
  let loading = $state(false);

  const css = (v: string) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();

  function style(): any[] {
    const fg = css('--fg'), bg = css('--panel2');
    return [
      { selector: 'node', style: { label: 'data(label)', 'font-size': 10, color: fg, 'text-valign': 'bottom', 'text-margin-y': 3, 'background-color': bg, 'border-width': 2, 'border-color': 'data(color)', width: 'data(size)', height: 'data(size)', shape: 'data(shape)', 'text-max-width': '140px', 'text-wrap': 'ellipsis', 'min-zoomed-font-size': 7 } },
      { selector: 'node[kind="host"]', style: { 'background-color': css('--sel'), 'font-weight': 'bold' } },
      { selector: 'edge', style: { width: 'data(w)', 'line-color': 'data(color)', 'target-arrow-color': 'data(color)', 'target-arrow-shape': 'triangle', 'curve-style': 'bezier', 'arrow-scale': 0.8, opacity: 0.85 } },
      { selector: 'edge[style="observed"]', style: { 'line-style': 'solid', opacity: 0.45 } },
      { selector: 'edge[style="analyst"]', style: { 'line-style': 'dashed', 'line-dash-pattern': [6, 4], 'line-color': LINK_COLOR, 'target-arrow-color': LINK_COLOR, width: 2.5, label: 'analyst-view', 'font-size': 8, color: LINK_COLOR, 'text-rotation': 'autorotate', 'text-background-color': bg, 'text-background-opacity': 0.8 } },
      { selector: '.dim', style: { opacity: 0.12 } },
      { selector: '.hl', style: { opacity: 1, 'border-width': 4, width: 'mapData(w, 0, 10, 3, 8)', 'z-index': 99 } },
      { selector: 'edge.hl', style: { width: 4, opacity: 1 } },
      { selector: '.found', style: { 'border-color': '#4aa3ff', 'border-width': 5 } },
      { selector: 'node:selected', style: { 'border-color': '#4aa3ff', 'border-width': 5 } },
    ];
  }

  let seq = 0;
  let drawnText = '';
  async function load() {
    const my = ++seq; // the graph of the filters before may arrive last
    loading = true;
    try {
      const d: any = await call('graph', {
        kinds, include_observed: observed, include_links: links, hide_system: hideSystem, min_level: minLevel, max_edges: maxEdges,
        from_ts: useRange ? shared.range.from : null, to_ts: useRange ? shared.range.to : null,
      });
      if (my !== seq) return;
      // the same answer again (something else changed in another window): what was moved and zoomed stays
      const text = JSON.stringify(d);
      if (cy && text === drawnText) {
        loading = false;
        return;
      }
      drawnText = text;
      const shape = (k: string) => KINDS.find((x) => x.id === k)?.shape ?? 'ellipse';
      const els: any[] = [];
      for (const n of d.nodes) els.push({ data: { id: 'n' + n.id, eid: n.id, label: n.label, kind: n.kind, level: n.level, count: n.count, first: n.first_ts, last: n.last_ts, shape: shape(n.kind), color: n.level ? sev(n.level).color : OBSERVED_COLOR, size: n.kind === 'host' ? 34 : 20 + Math.min(12, Math.log2(1 + n.count)) } });
      for (const e of d.edges) els.push({ data: { ...e, id: e.id, source: 'n' + e.source, target: 'n' + e.target, w: Math.min(8, 1 + Math.log2(1 + e.count)), color: e.style === 'detection' ? sev(e.level).color : OBSERVED_COLOR } });
      for (const l of d.links) els.push({ data: { ...l, id: l.id, source: 'n' + l.source, target: 'n' + l.target, w: 2.5, color: LINK_COLOR } });
      info = `${d.nodes.length} nodes · ${d.edges.length} edges · ${d.links.length} analyst-view links${d.truncated ? ` · limited to ${maxEdges} edges (strongest detections first). Narrow by time range or types.` : ''}`;
      const cytoscapeLib = await loadCytoscape();
      if (my !== seq) return;
      cy?.destroy();
      cy = cytoscapeLib({ container: el, elements: els, style: style(), wheelSensitivity: 0.25, minZoom: 0.05, maxZoom: 4 });
      runLayout();
      bind();
      (window as any).__socCy = cy; // test hook (read-only use in the GUI test)
    } catch (e) {
      if (my !== seq) return;
      toast(String(e), 'error');
    }
    loading = false;
  }
  function runLayout() {
    if (!cy) return;
    const opts: any = layoutName === 'fcose'
      ? { name: 'fcose', quality: cy.nodes().length > 600 ? 'draft' : 'default', randomize: true, animate: false, nodeRepulsion: 9000, idealEdgeLength: 90, nodeSeparation: 60 }
      : layoutName === 'concentric'
        ? { name: 'concentric', concentric: (n: any) => (n.data('kind') === 'host' ? 10 : n.data('level')), levelWidth: () => 2, animate: false }
        : { name: 'breadthfirst', directed: true, spacingFactor: 1.2, animate: false };
    cy.layout(opts).run();
  }
  const esc = (s: any) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]!);
  function bind() {
    if (!cy) return;
    cy.on('mouseover', 'edge', (ev) => {
      const d = ev.target.data();
      const head = d.style === 'analyst'
        ? `<span style="color:${LINK_COLOR}">analyst-view link</span> · ${esc(d.confidence)} confidence${d.skew_dependent ? '<br>⚠ depends on uncorrected clocks' : ''}${d.backed_by_detection ? '<br>evidence events carry Hayabusa detections' : ''}<br><b>${esc(d.label)}</b><br><span class="mono small">${esc(String(d.condition).slice(0, 300))}</span>`
        : `<b>${esc(d.kind)}</b> · ${d.style === 'detection' ? `Hayabusa detection (${sev(d.level).name})` : 'observed event, no detection'}<br>${esc(d.label)}`;
      tip = {
        x: ev.originalEvent.clientX + 14, y: ev.originalEvent.clientY + 10,
        html: `${head}<br>${d.count} event(s) · ${fmtTs(d.first_ts, prefs.tz, false)} → ${fmtTs(d.last_ts, prefs.tz, false)}${d.users ? `<br>user: ${esc(d.users)}` : ''}${d.ips ? `<br>IP: ${esc(d.ips)}` : ''}${d.event_ids ? `<br>event IDs: ${esc(d.event_ids)}` : ''}<br><i>click: open the events behind it</i>`,
      };
    });
    cy.on('mouseover', 'node', (ev) => {
      const d = ev.target.data();
      tip = { x: ev.originalEvent.clientX + 14, y: ev.originalEvent.clientY + 10, html: `<b>${esc(d.kind)}</b>: ${esc(d.label)}<br>${d.count} event(s)${d.level ? ` · highest detection ${sev(d.level).name}` : ''}<br>${fmtTs(d.first, prefs.tz, false)} → ${fmtTs(d.last, prefs.tz, false)}<br><i>click: details · drag: move</i>` };
    });
    cy.on('mouseout', () => (tip = null));
    cy.on('tap', 'edge', async (ev) => {
      const d = ev.target.data();
      if (d.style === 'analyst') return openDetail({ type: 'link', ids: d.link_ids });
      try {
        const uids: number[] = await call('graph.edge_events', { src: Number(d.source.slice(1)), dst: Number(d.target.slice(1)), kind: d.kind, style: d.style, from_ts: useRange ? shared.range.from : null, to_ts: useRange ? shared.range.to : null });
        drill({ label: `Edge: ${d.label} (${uids.length} events)`, tab: d.style === 'detection' ? 'alerts' : 'events', uids });
      } catch (e) {
        toast(String(e), 'error');
      }
    });
    cy.on('tap', 'node', (ev) => {
      const d = ev.target.data();
      if (pathMode === 'from') { pathFrom = d; pathMode = 'to'; return; }
      if (pathMode === 'to') { pathTo = d; pathMode = ''; highlightPath(); return; }
      openDetail({ type: 'entity', id: d.eid });
    });
  }
  let pathMode = $state('');
  function highlightPath() {
    if (!cy || !pathFrom || !pathTo) return;
    cy.elements().removeClass('hl dim');
    const r = cy.elements().aStar({ root: '#n' + pathFrom.eid, goal: '#n' + pathTo.eid, directed: false });
    if (!r.found) { pathInfo = 'No path between these nodes in the current graph.'; return; }
    cy.elements().addClass('dim');
    r.path.removeClass('dim').addClass('hl');
    pathInfo = `Path: ${r.path.nodes().map((n: any) => n.data('label')).join(' → ')} (${r.path.edges().length} hops)`;
  }
  function clearPath() {
    cy?.elements().removeClass('hl dim');
    pathFrom = pathTo = null;
    pathInfo = '';
    pathMode = '';
  }
  function doFind() {
    if (!cy) return;
    cy.nodes().removeClass('found');
    if (!find) return;
    const m = cy.nodes().filter((n) => String(n.data('label')).toLowerCase().includes(find.toLowerCase()));
    m.addClass('found');
    if (m.length) cy.animate({ fit: { eles: m, padding: 80 } }, { duration: 300 });
    else toast('No node matches');
  }
  $effect(() => {
    void kinds; void observed; void links; void hideSystem; void minLevel; void useRange; void maxEdges; void app.dataVersion;
    if (useRange) { void shared.range.from; void shared.range.to; }
    load();
  });
  $effect(() => {
    void prefs.theme;
    cy?.style(style());
  });
  onMount(() => () => cy?.destroy());
</script>

<div class="gwrap">
  <div class="row toolbar">
    <span class="mut small">Entity graph: hosts, IPs, users, sessions and processes from individual events.</span>
    {#each KINDS as k}
      <label class="inline" title={k.help}><input type="checkbox" value={k.id} bind:group={kinds} /> {k.label}</label>
    {/each}
    <span class="sep"></span>
    <label class="inline" title="Grey edges: events with no Hayabusa detection"><input type="checkbox" bind:checked={observed} /> observed edges</label>
    <label class="inline" title="Dashed purple: relationships inferred by this tool (not detections)"><input type="checkbox" bind:checked={links} /> analyst-view links</label>
    <label class="inline" title="Hide SYSTEM, LOCAL SERVICE, machine accounts (ending in $) and similar"><input type="checkbox" bind:checked={hideSystem} /> hide system accounts</label>
    <label class="inline" title="Only edges whose events have a detection at or above this level">Min severity <select bind:value={minLevel}><option value={0}>any</option>{#each [1, 2, 3, 4, 5] as n}<option value={n}>{SEV[n].name}</option>{/each}</select></label>
    <label class="inline" title="Use the time range selected on the timeline"><input type="checkbox" bind:checked={useRange} /> selected range only</label>
  </div>
  <div class="row toolbar">
    <label class="inline">Layout <select bind:value={layoutName} onchange={runLayout}><option value="fcose">force-directed</option><option value="concentric">concentric (hosts centre)</option><option value="breadthfirst">hierarchy</option></select></label>
    <label class="inline" title="Maximum edges drawn (strongest detections first)">Max edges <select bind:value={maxEdges}>{#each [500, 1500, 3000, 6000] as n}<option value={n}>{n}</option>{/each}</select></label>
    <input type="search" placeholder="Find node…" bind:value={find} onkeydown={(e) => e.key === 'Enter' && doFind()} aria-label="Find node" />
    <button class="btn small" onclick={doFind}>Find</button>
    <button class="btn small" onclick={() => cy?.fit(undefined, 40)} title="Fit the graph to the window">Fit</button>
    <button class="btn small" class:primary={pathMode !== ''} onclick={() => { clearPath(); pathMode = 'from'; }} title="Click two nodes to highlight the shortest path between them">Path between two nodes</button>
    {#if pathMode}<span class="chip">click the {pathMode === 'from' ? 'first' : 'second'} node</span>{/if}
    {#if pathInfo}<span class="chip">{pathInfo}<button onclick={clearPath} aria-label="Clear path">✕</button></span>{/if}
    <div class="spacer"></div>
    <span class="mut small">{loading ? 'loading…' : info}</span>
  </div>
  <div class="canvas" bind:this={el} role="img" aria-label="Network graph of hosts, addresses, users, sessions and processes"></div>
  <div class="legend small mut">
    Node shapes: ▢ host · ◇ IP · ◯ user · ⬡ logon session · ▭ process. Border colour = highest detection severity. Solid coloured edge = Hayabusa detection on the event; grey = observed event; <span style="color:{LINK_COLOR}">dashed purple = analyst-view link (inferred, not a detection)</span>.
  </div>
</div>
{#if tip}<div class="tooltip" style="left:{tip.x}px;top:{tip.y}px">{@html tip.html}</div>{/if}

<style>
  .gwrap { display: grid; grid-template-rows: auto auto 1fr auto; height: 100%; gap: 6px; }
  .toolbar { gap: 10px; }
  .sep { width: 1px; height: 18px; background: var(--line2); }
  .canvas { border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel); min-height: 420px; }
</style>
