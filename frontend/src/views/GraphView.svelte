<script lang="ts">
  // Network topology: who connected to whom, over which protocol, when, and whether it worked.
  // Four drawings of the same aggregated connection data (zones, attack flow, host-centric, matrix) plus
  // the original entity graph. Layouts are deterministic so the picture does not change between loads.
  import { onMount } from 'svelte';
  import type cytoscape from 'cytoscape';
  import { loadCytoscape } from '../lib/cy';
  import { app, toast, load as loadData, peek, go, useTab, prefs, shared, hasRange } from '../lib/state.svelte';
  import { SEV, fmtTs, fmtNum, protoColor, PROTO_ORDER, PROTO_OTHER, sev, rangeText } from '../lib/format';
  import TimeWindow from '../components/TimeWindow.svelte';
  import { pcIcon, towerIcon, cloudIcon, globeIcon } from '../lib/icons';
  import ConnPanel from '../components/ConnPanel.svelte';
  import EntityGraph from '../components/EntityGraph.svelte';
  import NoAnswer from '../components/NoAnswer.svelte';
  import { failure } from '../lib/api';
  import type { Failure } from '../lib/api';

  type Mode = 'zones' | 'flow' | 'radial' | 'matrix' | 'entity';
  const MODES: { id: Mode; label: string; help: string }[] = [
    { id: 'zones', label: 'Zones', help: 'Case endpoints in the middle, the internet on the left, internal subnets and other hosts on the right. Bundled lines per endpoint pair.' },
    { id: 'flow', label: 'Attack flow', help: 'Left to right in order of first contact: internet sources → entry hosts → hosts reached from them (lateral movement).' },
    { id: 'radial', label: 'Host-centric', help: 'One host in the centre; sources that reached it on the left, destinations it reached on the right, busiest closest.' },
    { id: 'matrix', label: 'Matrix', help: 'Source × destination grid with counts. Readable with any number of connections.' },
    { id: 'entity', label: 'Entity graph', help: 'The detailed graph of hosts, IPs, users, logon sessions and processes from individual events.' },
  ];
  let mode = $state<Mode>((() => { try { return (localStorage.getItem('soc.topo.mode') as Mode) || 'zones'; } catch { return 'zones' as Mode; } })());
  $effect(() => {
    try { localStorage.setItem('soc.topo.mode', mode); } catch { /* ignore */ }
    // a selection or tooltip from another drawing does not apply to this one
    tip = null; sel = null; selNode = null;
  });

  let protos = $state<string[]>([]);
  let outcome = $state<'all' | 'ok' | 'fail'>('all');
  let minLevel = $state(0);
  let topExternal = $state(12);
  let useRange = $state(false);
  let focus = $state<string>('');
  let labels = $state<'auto' | 'on' | 'off'>('auto');
  let data: any = $state(null);
  let loading = $state(false);
  let sel: { src: string; dst: string } | null = $state(null);
  let selNode: any = $state(null);
  let tip: { x: number; y: number; html: string } | null = $state(null);
  let el: HTMLDivElement | undefined = $state();
  let cy: cytoscape.Core | null = null;
  // This tab's time window: kept in the tab, so it is still there after switching tabs or reopening the case.
  const tabRef = useTab();
  let localTopo = $state({ from: null as number | null, to: null as number | null, viewLo: null as number | null, viewHi: null as number | null });
  if (tabRef && !tabRef.params.topo) tabRef.params.topo = { from: null, to: null, viewLo: null, viewHi: null };
  // svelte-ignore state_referenced_locally
  const topo = tabRef ? tabRef.params.topo : localTopo;

  const span = $derived(data?.span ?? null);
  const winFrom = $derived(useRange ? shared.range.from : topo.from);
  const winTo = $derived(useRange ? shared.range.to : topo.to);

  // threat-intel verdicts of the addresses (empty when the case has no lookups)
  let intel: Record<string, { verdict: string; country: string }> = $state({});
  $effect(() => {
    void app.dataVersion;
    loadData('intel.list').then((d: any) => {
      const m: Record<string, { verdict: string; country: string }> = {};
      for (const r of d.rows ?? []) if (r.ti) m[r.ip] = { verdict: r.ti.verdict ?? 'unknown', country: r.ti.country ?? '' };
      intel = m;
    }).catch(() => {});
  });

  let reqSeq = 0;
  let drawnText = '';
  async function load() {
    const seq = ++reqSeq;
    const want = { mode, focus: mode === 'radial' ? focus : '' };
    const params = {
      from_ts: winFrom, to_ts: winTo, protos, outcome, min_level: minLevel, top_external: topExternal,
      focus: mode === 'radial' && focus ? focus : null,
    };
    // answered before (this page was open a moment ago): drawn at once, without a request
    const hit = peek('net.topology', params);
    if (!hit) loading = true;
    try {
      const got = hit ?? (await loadData('net.topology', params));
      if (seq !== reqSeq) return; // a newer request is on its way
      failed = null;
      const d = { ...got, __for: want }; // the cached answer is shared with later visits: never modified
      if (mode === 'radial' && !focus) {
        // pick the busiest case endpoint as the centre, then load its own view
        const h = (d.nodes as any[]).filter((n) => n.case_host).sort((a, b) => b.count - a.count)[0];
        if (h) {
          allHosts = (d.nodes as any[]).filter((n) => n.case_host).map((n) => n.id).sort();
          focus = h.id;
          return;
        }
      }
      if (mode !== 'radial') allHosts = (d.nodes as any[]).filter((n) => n.case_host).map((n) => n.id).sort();
      // the same answer again (something else changed in another window): what was moved and zoomed stays
      const text = JSON.stringify([want, params, got]);
      if (data && text === drawnText) return;
      drawnText = text;
      data = d;
    } catch (e) {
      if (seq === reqSeq) failed = failure(e);
    } finally {
      if (seq === reqSeq) loading = false;
    }
  }
  let failed = $state<Failure | null>(null);
  let allHosts: string[] = $state([]);
  let t: ReturnType<typeof setTimeout> | undefined;
  let firstLoad = true;
  $effect(() => {
    void protos.join(','); void outcome; void minLevel; void topExternal; void winFrom; void winTo; void app.dataVersion; void focus;
    if (mode === 'entity') return;
    void mode;
    clearTimeout(t);
    if (firstLoad) {
      // the page was just opened: fetch at once (debouncing only helps while filters are being changed)
      firstLoad = false;
      load();
    } else {
      t = setTimeout(load, 120);
    }
  });

  const css = (v: string) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
  const dark = $derived(prefs.theme === 'dark');

  function nodeIcon(n: any): string {
    const frame = css('--bg2');
    const stand = css('--mut');
    const lv = Math.max(n.alert_level ?? 0, n.level ?? 0);
    if (n.kind === 'host' && n.case_host) {
      const screen = lv >= 3 ? sev(lv).color : dark ? '#2f6db5' : '#5b9be0';
      return pcIcon(frame, screen, lv >= 3 ? sev(lv).color : css('--line2'), stand);
    }
    if (n.kind === 'host') return towerIcon(frame, css('--mut'));
    if (n.kind === 'external_group') return cloudIcon(css('--panel2'), n.logons > 0 ? SEV[4].color : css('--mut'));
    return globeIcon(css('--panel2'), n.logons > 0 ? SEV[4].color : n.fail > 0 ? (dark ? '#c98500' : '#b07a00') : css('--accent'));
  }

  function mainProto(e: any): string {
    return e.protos?.[0]?.proto ?? '';
  }
  function edgeLabel(e: any): string {
    const ps = (e.protos as any[]).slice(0, 2).map((p) => p.proto).join(' + ');
    const more = e.protos.length > 2 ? ` +${e.protos.length - 2}` : '';
    return `${ps}${more} · ${fmtNum(e.count)}${e.ok === 0 ? ' ✕' : ''}`;
  }

  // ---------- deterministic layouts
  type Pos = Record<string, { x: number; y: number }>;
  let colX: Record<number, number> = {};
  function layoutZones(nodes: any[]): { pos: Pos; parents: Record<string, string> } {
    // Compact, balanced blocks: internet (left), case endpoints (centre), every other zone stacked in one
    // column on the right. Keeps the drawing roughly as tall as it is wide so "Fit" stays readable.
    const pos: Pos = {};
    const parents: Record<string, string> = {};
    const byZone = new Map<string, any[]>();
    for (const n of nodes) {
      if (!byZone.has(n.zone)) byZone.set(n.zone, []);
      byZone.get(n.zone)!.push(n);
    }
    const rank = (a: any, b: any) => (b.ok > 0 ? 1 : 0) - (a.ok > 0 ? 1 : 0) || Math.max(b.alert_level, b.level) - Math.max(a.alert_level, a.level) || b.count - a.count;
    const caseH = (byZone.get('Case endpoints') ?? []).sort((a, b) => a.id.localeCompare(b.id));
    const rest = [...byZone.keys()].filter((z) => z !== 'Internet' && z !== 'Case endpoints').sort();
    const cols = Math.max(1, Math.ceil(Math.sqrt(caseH.length)));
    const centreH = Math.ceil(caseH.length / cols) * 170;
    const inet = (byZone.get('Internet') ?? []).sort(rank);
    // The zones on the right stand in one, two or more columns, and the internet in as many as it takes: whichever fills
    // the drawing best. (One column of many small zones made the picture so tall that "Fit" shrank it past reading.)
    const zoneW = (z: string) => Math.min(3, byZone.get(z)!.length) * 150 + 40;
    const zoneH = (z: string) => Math.ceil(byZone.get(z)!.length / 3) * 88 + 72;
    const view = { w: Math.max(400, (el?.clientWidth ?? 1200) - 80), h: Math.max(240, (el?.clientHeight ?? 600) - 80) };
    const pack = (n: number) => {
      const target = rest.reduce((a, z) => a + zoneH(z), 0) / n;
      const c: { zs: string[]; h: number; w: number }[] = [];
      for (const z of rest) {
        const last = c[c.length - 1];
        if (!last || (last.h + zoneH(z) / 2 > target && c.length < n)) c.push({ zs: [z], h: zoneH(z), w: zoneW(z) });
        else { last.zs.push(z); last.h += zoneH(z); last.w = Math.max(last.w, zoneW(z)); }
      }
      return c;
    };
    let best = { zoom: 0, right: pack(1), perCol: 6 };
    for (let n = 1; n <= Math.min(5, Math.max(1, rest.length)); n++) for (const perCol of [3, 4, 5, 6, 8, 10]) {
      const right = pack(n);
      const w = (inet.length ? Math.ceil(inet.length / perCol) * 150 + 170 : 0) + cols * 200 + right.reduce((a, c) => a + c.w + 50, 0) + (rest.length ? 120 : 0);
      const h = Math.max(centreH, Math.min(perCol, inet.length) * 88, ...right.map((c) => c.h));
      const zoom = Math.min(view.w / w, view.h / h, 1.25);
      if (zoom > best.zoom + 0.001) best = { zoom, right, perCol };
    }
    const { right, perCol } = best;
    const mid = Math.max(centreH, Math.min(perCol, inet.length) * 88, ...right.map((c) => c.h)) / 2;
    const icols = Math.ceil(inet.length / perCol);
    const iy = mid - (Math.min(perCol, inet.length) * 88) / 2 + 30;
    inet.forEach((n, i) => { pos[n.id] = { x: Math.floor(i / perCol) * 150, y: iy + (i % perCol) * 88 }; parents[n.id] = 'z:Internet'; });
    const x0 = inet.length ? icols * 150 + 170 : 0;
    const cy0 = mid - centreH / 2 + 60;
    caseH.forEach((n, i) => { pos[n.id] = { x: x0 + (i % cols) * 200, y: cy0 + Math.floor(i / cols) * 170 }; parents[n.id] = 'z:Case endpoints'; });
    let x1 = x0 + cols * 200 + 120;
    for (const c of right) {
      let y = mid - c.h / 2 + 40;
      for (const z of c.zs) {
        const ns = byZone.get(z)!.sort(rank);
        ns.forEach((n, i) => { pos[n.id] = { x: x1 + (i % 3) * 150, y: y + Math.floor(i / 3) * 88 }; parents[n.id] = 'z:' + z; });
        y += zoneH(z);
      }
      x1 += c.w + 50;
    }
    return { pos, parents };
  }
  function layoutFlow(nodes: any[], edges: any[]): Pos {
    const pos: Pos = {};
    const first: Record<string, number> = {};
    for (const e of edges) {
      first[e.target] = Math.min(first[e.target] ?? Infinity, e.first_ts);
      first[e.source] = Math.min(first[e.source] ?? Infinity, e.first_ts);
    }
    const stages = new Map<number, any[]>();
    for (const n of nodes) {
      const s = n.stage ?? 1;
      if (!stages.has(s)) stages.set(s, []);
      stages.get(s)!.push(n);
    }
    const keys = [...stages.keys()].sort((a, b) => a - b);
    const ROWS = 8;
    let x = 0;
    colX = {};
    for (const s of keys) {
      const ns = stages.get(s)!.sort((a, b) => (first[a.id] ?? 0) - (first[b.id] ?? 0));
      const sub = Math.ceil(ns.length / ROWS);
      const rows = Math.min(ROWS, ns.length);
      ns.forEach((n, i) => (pos[n.id] = { x: x + Math.floor(i / ROWS) * 190, y: (i % ROWS) * 115 - ((rows - 1) * 115) / 2 }));
      colX[s] = x + ((sub - 1) * 190) / 2;
      x += (sub - 1) * 190 + 380;
    }
    return pos;
  }
  function layoutRadial(nodes: any[], edges: any[], center: string): Pos {
    const pos: Pos = { [center]: { x: 0, y: 0 } };
    const inN = new Map<string, number>(), outN = new Map<string, number>();
    for (const e of edges) {
      if (e.target === center) inN.set(e.source, (inN.get(e.source) ?? 0) + e.count);
      if (e.source === center) outN.set(e.target, (outN.get(e.target) ?? 0) + e.count);
    }
    const both = nodes.filter((n) => n.id !== center && inN.has(n.id) && outN.has(n.id));
    const ins = nodes.filter((n) => n.id !== center && inN.has(n.id) && !outN.has(n.id)).sort((a, b) => inN.get(b.id)! - inN.get(a.id)!);
    const outs = nodes.filter((n) => n.id !== center && outN.has(n.id) && !inN.has(n.id)).sort((a, b) => outN.get(b.id)! - outN.get(a.id)!);
    const place = (list: any[], a0: number, a1: number) => {
      // rings of growing capacity; the busiest peers sit on the inner ring
      let i = 0, ring = 0;
      while (i < list.length) {
        const r = 230 + ring * 150;
        const cap = Math.max(4, Math.floor(((a1 - a0) * r) / 120));
        const chunk = list.slice(i, i + cap);
        chunk.forEach((n, k) => {
          const a = chunk.length === 1 ? (a0 + a1) / 2 : a0 + ((a1 - a0) * (k + 0.5)) / chunk.length;
          pos[n.id] = { x: Math.cos(a) * r, y: Math.sin(a) * r };
        });
        i += cap;
        ring++;
      }
    };
    place(ins, Math.PI * 0.62, Math.PI * 1.38); // left
    place(outs, -Math.PI * 0.38, Math.PI * 0.38); // right
    place(both, -Math.PI * 0.86, -Math.PI * 0.64); // top
    for (const n of nodes) if (!pos[n.id]) pos[n.id] = { x: 0, y: 420 };
    return pos;
  }

  async function draw() {
    const cytoscapeLib = await loadCytoscape();
    if (!el || !data || mode === 'matrix' || mode === 'entity') return;
    if (mode === 'radial' && (!focus || data.__for?.focus !== focus)) return;
    if (mode !== 'radial' && data.__for?.mode === 'radial') return;
    const nodes: any[] = data.nodes;
    const edges: any[] = data.edges;
    let pos: Pos = {};
    let parents: Record<string, string> = {};
    if (mode === 'zones') ({ pos, parents } = layoutZones(nodes));
    else if (mode === 'flow') pos = layoutFlow(nodes, edges);
    else pos = layoutRadial(nodes, edges, focus);
    const els: any[] = [];
    if (mode === 'zones') {
      for (const z of new Set(Object.values(parents))) els.push({ data: { id: z, label: z.slice(2), kind: 'zone' }, classes: 'zone' });
    }
    if (mode === 'flow') {
      const cols = [...new Set(nodes.map((n) => n.stage ?? 1))].sort((a, b) => a - b);
      const names = (s: number) => (s === 0 ? 'Internet sources' : s === 1 ? 'Entry / source hosts' : `Hop ${s - 1}`);
      const ymin = Math.min(...Object.values(pos).map((p) => p.y)) - 120;
      cols.forEach((s) => els.push({ data: { id: 'col' + s, label: names(s) }, position: { x: colX[s] ?? 0, y: ymin }, classes: 'colhead', selectable: false, grabbable: false }));
    }
    if (mode === 'radial') {
      const xs = Object.values(pos).map((p) => p.x), ys = Object.values(pos).map((p) => p.y);
      const top = Math.min(...ys) - 90;
      if (xs.some((x) => x < -50)) els.push({ data: { id: 'col-in', label: '← reached this host' }, position: { x: Math.min(...xs), y: top }, classes: 'colhead', selectable: false, grabbable: false });
      if (xs.some((x) => x > 50)) els.push({ data: { id: 'col-out', label: 'reached by this host →' }, position: { x: Math.max(...xs), y: top }, classes: 'colhead', selectable: false, grabbable: false });
    }
    for (const n of nodes) {
      const isHost = n.kind === 'host';
      const ti = intel[n.id];
      const tiTag = ti && (ti.verdict === 'malicious' || ti.verdict === 'suspicious' || ti.country) ? `\n${ti.verdict === 'malicious' ? '⚠ malicious' : ti.verdict === 'suspicious' ? 'suspicious' : ''}${ti.country ? ` ${ti.country}` : ''}`.replace('\n ', '\n') : '';
      const label = n.kind === 'external_group' ? n.label : n.id + (isHost && n.ips?.length ? '\n' + n.ips.slice(0, 2).join(', ') : '') + tiTag;
      els.push({
        data: { ...n, id: n.id, label, parent: parents[n.id], icon: nodeIcon(n), w: n.kind === 'external_group' ? 86 : isHost && n.case_host ? 62 : isHost ? 34 : 30, h: n.kind === 'external_group' ? 58 : isHost && n.case_host ? 54 : isHost ? 46 : 30 },
        position: pos[n.id],
        classes: n.kind + (n.id === focus && mode === 'radial' ? ' focus' : '') + (ti?.verdict === 'malicious' ? ' ti-bad' : ti?.verdict === 'suspicious' ? ' ti-sus' : ''),
      });
    }
    const showLabels = labels === 'on' || (labels === 'auto' && edges.length <= 25);
    const maxC = Math.max(1, ...edges.map((e) => e.count));
    for (const e of edges) {
      els.push({
        data: { ...e, id: e.id, source: e.source, target: e.target, color: protoColor(mainProto(e), prefs.theme), w: 1.5 + (7 * Math.log1p(e.count)) / Math.log1p(maxC), label: edgeLabel(e) },
        classes: (e.ok === 0 ? 'failonly' : 'okedge') + (showLabels ? ' lbl' : ''),
      });
    }
    cy?.destroy();
    if (el.clientWidth === 0 || el.clientHeight === 0) {
      // not laid out yet: try again on the next frame instead of drawing into a 0x0 box
      requestAnimationFrame(() => draw());
      return;
    }
    const fg = css('--fg'), mut = css('--mut'), bg = css('--panel'), line2 = css('--line2');
    cy = cytoscapeLib({
      container: el, elements: els, layout: { name: 'preset', padding: 40 }, wheelSensitivity: 0.25, minZoom: 0.05, maxZoom: 3,
      style: [
        { selector: 'node', style: { 'background-opacity': 0, 'background-image': 'data(icon)', 'background-fit': 'contain', 'background-clip': 'none', shape: 'rectangle', width: 'data(w)', height: 'data(h)', label: 'data(label)', 'font-size': 11, color: fg, 'text-valign': 'bottom', 'text-margin-y': 4, 'text-wrap': 'wrap', 'text-max-width': '170px', 'border-width': 0, 'min-zoomed-font-size': 6, 'text-background-color': bg, 'text-background-opacity': 0.75, 'text-background-padding': '1px', 'text-background-shape': 'roundrectangle' } },
        { selector: 'node.host', style: { 'font-weight': 'bold', 'font-size': 12 } },
        { selector: 'node.focus', style: { width: 84, height: 74, 'font-size': 14 } },
        { selector: 'node.ti-bad', style: { color: SEV[5].color, 'font-weight': 'bold', 'border-width': 2, 'border-color': SEV[5].color, 'border-style': 'solid', shape: 'ellipse' } },
        { selector: 'node.ti-sus', style: { color: dark ? SEV[3].color : '#8a5a00', 'font-weight': 'bold' } },
        { selector: 'node.zone', style: { shape: 'round-rectangle', 'background-image': 'none', 'background-opacity': 0.05, 'background-color': fg, 'border-width': 1.5, 'border-style': 'dashed', 'border-color': line2, label: 'data(label)', 'text-valign': 'top', 'text-halign': 'center', 'text-margin-y': -6, 'font-size': 13, 'font-weight': 'bold', color: mut, padding: '28px', 'text-background-opacity': 0 } },
        { selector: 'node.colhead', style: { 'background-image': 'none', width: 1, height: 1, label: 'data(label)', 'font-size': 14, 'font-weight': 'bold', color: mut, 'text-valign': 'center', 'text-background-opacity': 0, events: 'no' } },
        { selector: 'edge', style: { width: 'data(w)', 'line-color': 'data(color)', 'target-arrow-color': 'data(color)', 'target-arrow-shape': 'triangle', 'arrow-scale': 0.9, 'curve-style': 'bezier', opacity: 0.82, 'font-size': 10, color: fg, 'text-rotation': 'autorotate', 'text-background-color': bg, 'text-background-opacity': 0.9, 'text-background-padding': '2px', 'text-background-shape': 'roundrectangle', 'min-zoomed-font-size': 7 } as any },
        ...(mode === 'flow' ? [{ selector: 'edge', style: { 'curve-style': 'unbundled-bezier', 'control-point-distances': [30], 'control-point-weights': [0.5] } }] : []),
        { selector: 'edge.lbl', style: { label: 'data(label)' } },
        { selector: 'edge.failonly', style: { 'line-style': 'dashed', 'line-dash-pattern': [7, 5], opacity: 0.35 } },
        // the rest stays readable (light and dark): highlighted, not hidden
        { selector: '.dim', style: { opacity: dark ? 0.28 : 0.32 } },
        { selector: 'edge.hl', style: { opacity: 1, label: 'data(label)', 'z-index': 99 } },
        { selector: 'node.hl', style: { opacity: 1 } },
        { selector: ':selected', style: { 'overlay-color': css('--accent'), 'overlay-opacity': 0.18, 'overlay-padding': 6 } },
      ],
    });
    (window as any).__socTopo = cy;
    cy.fit(undefined, 40);
    // pressing a node (to drag it or to open it) shows everything: no dimming while the button is down
    let pressed = false;
    cy.on('tapstart grab', 'node', () => { pressed = true; cy!.elements().removeClass('dim hl'); tip = null; });
    cy.on('tapend free', () => { pressed = false; });
    cy.on('mouseover', 'node', (ev) => {
      const n = ev.target;
      if (pressed || n.hasClass('zone') || n.hasClass('colhead')) return;
      const d = n.data();
      cy!.elements().addClass('dim');
      n.closedNeighborhood().removeClass('dim').addClass('hl');
      n.ancestors().removeClass('dim');
      const t = intel[d.id];
      const head = (d.kind === 'external_group' ? `<b>${esc(d.label)}</b><br>${d.members} internet addresses not drawn individually` : `<b>${esc(d.id)}</b> · ${kindName(d.kind)}`) + (t ? `<br>threat intel: <b>${esc(t.verdict)}</b>${t.country ? ` · ${esc(t.country)}` : ''}` : '');
      tip = { x: ev.originalEvent.clientX + 14, y: ev.originalEvent.clientY + 10, html: `${head}<br>${fmtNum(d.in)} in · ${fmtNum(d.out)} out · <span style="color:var(--good)">${fmtNum(d.ok)} ok</span> · <span style="color:var(--bad)">${fmtNum(d.fail)} failed</span>${d.alerts ? `<br>${fmtNum(d.alerts)} medium+ detections` : ''}${d.ips?.length ? `<br>${esc(d.ips.join(', '))}` : ''}<br>${fmtTs(d.first_ts, prefs.tz, false)} → ${fmtTs(d.last_ts, prefs.tz, false)}<br><i>click for details</i>` };
    });
    cy.on('mouseout', 'node', () => { cy!.elements().removeClass('dim hl'); tip = null; });
    cy.on('mouseover', 'edge', (ev) => {
      const d = ev.target.data();
      ev.target.addClass('hl');
      const ps = (d.protos as any[]).map((p) => `<span style="color:${protoColor(p.proto, prefs.theme)}">■</span> ${esc(p.proto)}: ${fmtNum(p.count)} (${fmtNum(p.ok)} ok, ${fmtNum(p.fail)} failed)`).join('<br>');
      tip = { x: ev.originalEvent.clientX + 14, y: ev.originalEvent.clientY + 10, html: `<b>${esc(nodeName(d.source))} → ${esc(nodeName(d.target))}</b><br>${ps}<br>first ${fmtTs(d.first_ts, prefs.tz, false)}<br>last ${fmtTs(d.last_ts, prefs.tz, false)}${d.level ? `<br>highest detection: ${sev(d.level).name}` : ''}<br><i>click: when and what</i>` };
    });
    cy.on('mouseout', 'edge', (ev) => { ev.target.removeClass('hl'); tip = null; });
    cy.on('tap', 'edge', (ev) => {
      const d = ev.target.data();
      selNode = null;
      sel = { src: d.source, dst: d.target };
    });
    cy.on('tap', 'node', (ev) => {
      const d = ev.target.data();
      if (ev.target.hasClass('zone') || ev.target.hasClass('colhead')) return;
      sel = null;
      selNode = d;
    });
  }
  const kindName = (k: string) => ({ host: 'host', internal_ip: 'internal address', external_ip: 'internet address', external_group: 'internet (grouped)' })[k] ?? k;
  const nodeName = (id: string) => (id === '@internet-other' || id === '@internet-ok' ? (nodeById.get(id)?.label ?? 'Internet (grouped)') : id);
  const esc = (s: any) => String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]!);

  $effect(() => {
    void data; void mode; void labels; void app.themeRev; void el; void intel;
    draw();
  });
  // A drawing made while its area had no size (window still laying out, view switched mid-load) stays
  // blank until resized: keep cytoscape in step with the container and refit when it first gets a size.
  $effect(() => {
    const box = el;
    if (!box) return;
    let had = box.clientWidth > 0 && box.clientHeight > 0;
    const ro = new ResizeObserver(() => {
      if (!cy) return;
      const has = box.clientWidth > 0 && box.clientHeight > 0;
      cy.resize();
      if (has && !had) cy.fit(undefined, 40);
      had = has;
    });
    ro.observe(box);
    return () => ro.disconnect();
  });
  onMount(() => () => {
    clearTimeout(t);
    cy?.destroy();
    cy = null;
    if ((window as any).__socTopo) (window as any).__socTopo = null;
  });

  // ---------- matrix
  const matrix = $derived.by(() => {
    if (!data || mode !== 'matrix') return null;
    const edges: any[] = data.edges;
    const srcT = new Map<string, number>(), dstT = new Map<string, number>();
    for (const e of edges) {
      srcT.set(e.source, (srcT.get(e.source) ?? 0) + e.count);
      dstT.set(e.target, (dstT.get(e.target) ?? 0) + e.count);
    }
    const rows = [...srcT.entries()].sort((a, b) => b[1] - a[1]).slice(0, 80).map((x) => x[0]);
    const cols = [...dstT.entries()].sort((a, b) => b[1] - a[1]).slice(0, 40).map((x) => x[0]);
    const cell = new Map<string, any>();
    for (const e of edges) cell.set(e.source + '\u0000' + e.target, e);
    const max = Math.max(1, ...edges.map((e) => e.count));
    return { rows, cols, cell, max, srcT, dstT, hiddenRows: srcT.size - rows.length, hiddenCols: dstT.size - cols.length };
  });
  function cellBg(n: number, max: number) {
    const a = 0.12 + 0.88 * (Math.log1p(n) / Math.log1p(max));
    return dark ? `rgba(57,135,229,${a.toFixed(3)})` : `rgba(42,120,214,${a.toFixed(3)})`;
  }
  const nodeById = $derived(new Map<string, any>((data?.nodes ?? []).map((n: any) => [n.id, n])));
  const caseHosts = $derived(allHosts);
  function toggleProto(p: string) {
    protos = protos.includes(p) ? protos.filter((x) => x !== p) : [...protos, p];
  }
  const shownProtos = $derived([...PROTO_ORDER, ...((data?.protocols ?? []) as any[]).map((p) => p.proto).filter((p: string) => !PROTO_ORDER.includes(p))]);
  const protoCount = $derived(new Map<string, number>(((data?.protocols ?? []) as any[]).map((p) => [p.proto, p.n])));
</script>

<div class="topo">
  <div class="row toolbar">
    <h2>Network topology</h2>
    <div class="seg" role="tablist" aria-label="Topology">
      {#each MODES as m}<button role="tab" aria-selected={mode === m.id} class:on={mode === m.id} title={m.help} onclick={() => (mode = m.id)}>{m.label}</button>{/each}
    </div>
    {#if mode === 'radial'}
      <label class="inline">Centre <select bind:value={focus}>{#each caseHosts as h}<option>{h}</option>{/each}{#if focus && !caseHosts.includes(focus)}<option>{focus}</option>{/if}</select></label>
    {/if}
    <div class="spacer"></div>
    <span class="mut small">{loading ? 'loading…' : data ? `${data.nodes.length} endpoints · ${data.edges.length} links · ${fmtNum(data.external_total)} internet addresses (${data.external_shown} drawn, ${fmtNum(data.external_grouped)} grouped)` : ''}</span>
  </div>
  {#if mode !== 'entity'}
    <div class="row toolbar small">
      <span class="mut">Protocols</span>
      {#each shownProtos.filter((p) => protoCount.has(p)) as p}
        <button class="pchip" class:off={protos.length > 0 && !protos.includes(p)} onclick={() => toggleProto(p)} title="Show only selected protocols (click again to remove)">
          <span class="sw" style="background:{protoColor(p, prefs.theme)}"></span>{p} <span class="mut">{fmtNum(protoCount.get(p))}</span>
        </button>
      {/each}
      {#if protos.length}<button class="btn small ghost" onclick={() => (protos = [])}>all</button>{/if}
      <span class="sep"></span>
      <label class="inline">Outcome <select bind:value={outcome}><option value="all">all</option><option value="ok">successful only</option><option value="fail">failed only</option></select></label>
      <label class="inline" title="Only connections whose event carries a Hayabusa detection at or above this level">Detection <select bind:value={minLevel}><option value={0}>any</option>{#each [2, 3, 4, 5] as n}<option value={n}>{SEV[n].name}+</option>{/each}</select></label>
      <label class="inline" title="Internet addresses drawn on their own (any address with a successful logon is kept); the rest are one grouped cloud">Internet shown <select bind:value={topExternal}>{#each [0, 6, 12, 25, 50] as n}<option value={n}>{n}</option>{/each}</select></label>
      {#if mode !== 'matrix'}<label class="inline">Line labels <select bind:value={labels}><option value="auto">auto</option><option value="on">always</option><option value="off">on hover</option></select></label>{/if}
    </div>
    <div class="timebar">
      {#if !useRange && span && span.lo !== null}
        <TimeWindow hours={data?.hours ?? []} lo={span.lo} hi={span.hi} bind:from={topo.from} bind:to={topo.to} bind:viewLo={topo.viewLo} bind:viewHi={topo.viewHi} />
      {/if}
      <div class="row toolbar small">
        <label class="inline" title="Use the time range at the top of the window (or drag over the Detection timeline) instead of this page's own window"><input type="checkbox" bind:checked={useRange} disabled={!hasRange() && !useRange} /> use the timeline selection</label>
        {#if useRange}<span class="mono">{hasRange() ? rangeText(shared.range, prefs.tz) : 'whole case'}</span>{/if}
        <div class="spacer"></div>
        {#if mode !== 'matrix'}<button class="btn small" onclick={() => cy?.fit(undefined, 40)}>Fit</button>{/if}
      </div>
    </div>
  {/if}

  {#if failed && mode !== 'entity'}<NoAnswer {failed} onretry={load} note={data ? 'What is drawn is the state before.' : ''} />{/if}
  <div class="body" class:with-side={!!sel || !!selNode}>
    {#if mode === 'entity'}
      <div class="entity"><EntityGraph /></div>
    {:else if mode === 'matrix'}
      <div class="mx">
        {#if matrix && matrix.rows.length}
          <table class="matrix">
            <thead><tr><th class="corner">source ↓ · destination →</th>{#each matrix.cols as c}<th class="ch" title={nodeName(c)}><span>{nodeName(c)}</span></th>{/each}<th class="tot">total</th></tr></thead>
            <tbody>
              {#each matrix.rows as r}
                {@const rn = nodeById.get(r)}
                <tr>
                  <th class="rh" title={r}><span class="kind k-{rn?.kind}"></span>{nodeName(r)}</th>
                  {#each matrix.cols as c}
                    {@const e = matrix.cell.get(r + '\u0000' + c)}
                    {#if e}
                      <td class="cell" style="background:{cellBg(e.count, matrix.max)}" onclick={() => (sel = { src: r, dst: c })}
                        title="{nodeName(r)} → {nodeName(c)}: {e.count} events ({e.ok} ok, {e.fail} failed) · {e.protos.map((p: any) => p.proto).join(', ')}">
                        <span class="n">{e.count >= 10000 ? Math.round(e.count / 1000) + 'k' : e.count >= 1000 ? (e.count / 1000).toFixed(1) + 'k' : e.count}</span>
                        {#if e.ok === 0}<span class="x" title="failed only">✕</span>{/if}
                        {#if e.level >= 3}<span class="lv" style="background:{sev(e.level).color}"></span>{/if}
                      </td>
                    {:else}<td class="cell empty"></td>{/if}
                  {/each}
                  <td class="tot">{fmtNum(matrix.srcT.get(r))}</td>
                </tr>
              {/each}
            </tbody>
          </table>
          <div class="mut small" style="margin-top:6px">Cell shade = number of events (log scale). ✕ = only failed attempts. Coloured corner = highest Hayabusa detection on those events. {#if matrix.hiddenRows > 0 || matrix.hiddenCols > 0}{matrix.hiddenRows} quieter sources and {matrix.hiddenCols} destinations not shown.{/if} Click a cell for when and what.</div>
        {:else if data}<div class="empty">No connections with these filters.</div>{/if}
      </div>
    {:else}
      <div class="canvas" class:stale={loading} bind:this={el} role="img" aria-label="Network topology ({mode}). The matrix view is the accessible table form."></div>
      {#if data && !loading && data.nodes.length === 0}<div class="nodata">No connections in this time window with these filters.</div>{/if}
    {/if}
    {#if sel || selNode}
      <aside class="side panel">
        {#if sel}
          <ConnPanel src={sel.src} dst={sel.dst} srcLabel={nodeName(sel.src)} dstLabel={nodeName(sel.dst)} kept={data?.kept_external ?? []} filter={{ protos: $state.snapshot(protos), outcome, min_level: minLevel, focus: mode === 'radial' && focus ? focus : null }} from={winFrom} to={winTo} onclose={() => (sel = null)} />
        {:else if selNode}
          <div class="row"><h3 class="grow">{kindName(selNode.kind)}</h3><button class="btn small ghost" onclick={() => (selNode = null)} aria-label="Close">✕</button></div>
          <div class="route mono">{selNode.kind === 'external_group' ? selNode.label : selNode.id}</div>
          <div class="kv small">
            <div>Inbound</div><div>{fmtNum(selNode.in)}</div>
            <div>Outbound</div><div>{fmtNum(selNode.out)}</div>
            <div>Successful / failed</div><div>{fmtNum(selNode.ok)} / {fmtNum(selNode.fail)}</div>
            <div>Active</div><div>{fmtTs(selNode.first_ts, prefs.tz, false)} → {fmtTs(selNode.last_ts, prefs.tz, false)}</div>
            {#if selNode.ips?.length}<div>Addresses</div><div class="mono">{selNode.ips.join(', ')}</div>{/if}
            {#if selNode.alerts}<div>Detections</div><div>{fmtNum(selNode.alerts)} medium or higher</div>{/if}
          </div>
          <div class="row" style="margin-top:8px">
            {#if selNode.case_host}<button class="btn small primary" onclick={() => go('devices', { device: selNode.id }, { title: `Device: ${selNode.id}` })}>Open device page</button>{/if}
            {#if selNode.kind === 'host'}<button class="btn small" onclick={() => { focus = selNode.id; mode = 'radial'; }}>Centre host-centric view here</button>{/if}
          </div>
          <h3 style="margin-top:10px">Links</h3>
          <table class="grid small"><tbody>
            {#each (data?.edges ?? []).filter((e: any) => e.source === selNode.id || e.target === selNode.id).sort((a: any, b: any) => b.count - a.count).slice(0, 40) as e}
              <tr class="click" onclick={() => (sel = { src: e.source, dst: e.target })}>
                <td>{e.source === selNode.id ? '→ ' + nodeName(e.target) : '← ' + nodeName(e.source)}</td>
                <td><span class="sw" style="background:{protoColor(mainProto(e), prefs.theme)}"></span>{e.protos.map((p: any) => p.proto).join(', ')}</td>
                <td>{fmtNum(e.count)}</td><td class:bad={e.ok === 0}>{e.ok === 0 ? 'failed' : fmtNum(e.ok) + ' ok'}</td>
              </tr>
            {/each}
          </tbody></table>
        {/if}
      </aside>
    {/if}
  </div>
  {#if mode !== 'entity'}
    <div class="legend small">
      <span class="li"><img alt="" src={pcIcon(dark ? '#1b2432' : '#eef2f7', dark ? '#2f6db5' : '#5b9be0', dark ? '#4a5a70' : '#9aa8ba', '#7f8a9b')} />case endpoint (screen colour = highest detection)</span>
      <span class="li"><img alt="" src={towerIcon(dark ? '#1b2432' : '#eef2f7', '#7f8a9b')} />other named host</span>
      <span class="li"><img alt="" src={globeIcon(dark ? '#202a3a' : '#f0f3f7', '#7f8a9b')} />internet address</span>
      <span class="li"><img alt="" src={cloudIcon(dark ? '#243045' : '#e6edf6', '#7f8a9b')} />grouped internet sources</span>
      <span class="li"><span class="ln"></span>successful</span>
      <span class="li"><span class="ln dash"></span>failed attempts only</span>
      <span class="li">line colour = main protocol, width = number of events</span>
      {#each PROTO_ORDER as p}<span class="li"><span class="sw" style="background:{protoColor(p, prefs.theme)}"></span>{p}</span>{/each}
      <span class="li"><span class="sw" style="background:{PROTO_OTHER}"></span>other</span>
    </div>
  {/if}
</div>
{#if tip}<div class="tooltip" style="left:{tip.x}px;top:{tip.y}px">{@html tip.html}</div>{/if}

<style>
  .topo { display: grid; grid-template-rows: auto auto auto 1fr auto; height: 100%; gap: 6px; min-height: 620px; }
  .timebar { display: grid; gap: 4px; min-width: 0; }
  .canvas.stale { opacity: .55; transition: opacity .2s; }
  .nodata { position: absolute; left: 16px; top: 14px; padding: 6px 10px; background: var(--panel2); border: 1px solid var(--line2); border-radius: var(--radius); color: var(--fg2); }
  .toolbar { gap: 10px; }
  .seg { display: inline-flex; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; }
  .seg button { background: var(--panel2); border: 0; padding: 4px 12px; cursor: pointer; }
  .seg button.on { background: var(--accent); color: var(--accent-fg); font-weight: 600; }
  .sep { width: 1px; height: 18px; background: var(--line2); }
  .pchip { display: inline-flex; gap: 5px; align-items: center; background: var(--panel2); border: 1px solid var(--line2); border-radius: 12px; padding: 1px 9px; cursor: pointer; font-size: 12px; }
  .pchip.off { opacity: .4; }
  .sw { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 5px; vertical-align: -1px; }
  .body { display: grid; grid-template-columns: 1fr; min-height: 0; gap: 8px; position: relative; }
  .body.with-side { grid-template-columns: 1fr minmax(340px, 30%); }
  .canvas { border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel); min-height: 460px; }
  .entity { min-height: 520px; }
  .side { overflow: auto; max-height: 100%; }
  .route { font-size: 14px; font-weight: 600; word-break: break-all; margin-bottom: 6px; }
  .bad { color: var(--bad); }
  tr.click { cursor: pointer; }
  tr.click:hover { background: var(--hover); }
  .legend { display: flex; flex-wrap: wrap; gap: 4px 14px; color: var(--fg2); align-items: center; }
  .legend .li { display: inline-flex; align-items: center; gap: 5px; }
  .legend img { width: 20px; height: 18px; }
  .ln { display: inline-block; width: 22px; border-top: 3px solid var(--fg2); }
  .ln.dash { border-top-style: dashed; }
  .mx { overflow: auto; border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel); padding: 8px; min-height: 460px; }
  table.matrix { border-collapse: separate; border-spacing: 2px; font-size: 11px; }
  .matrix th { font-weight: 600; color: var(--fg2); background: var(--panel); position: sticky; }
  .matrix thead th { top: 0; z-index: 2; }
  .matrix .corner { left: 0; z-index: 3; text-align: left; color: var(--mut); font-weight: 400; min-width: 180px; }
  .matrix .ch { height: 120px; vertical-align: bottom; width: 34px; }
  .matrix .ch span { writing-mode: vertical-rl; transform: rotate(180deg); white-space: nowrap; display: inline-block; max-height: 116px; overflow: hidden; text-overflow: ellipsis; }
  .matrix .rh { left: 0; z-index: 1; text-align: left; white-space: nowrap; max-width: 220px; overflow: hidden; text-overflow: ellipsis; padding-right: 6px; font-family: var(--mono); }
  .matrix tr { height: 28px; }
  .matrix td, .matrix th.rh { height: 26px; padding: 0 4px; }
  .matrix .cell { width: 38px; height: 26px; line-height: 26px; text-align: center; border-radius: 3px; cursor: pointer; position: relative; color: var(--fg); }
  .matrix .cell.empty { background: var(--panel2); cursor: default; opacity: .5; }
  .matrix .cell:hover:not(.empty) { outline: 2px solid var(--accent); }
  .matrix .cell .x { position: absolute; left: 2px; top: 0; font-size: 8px; color: var(--bad); }
  .matrix .cell .lv { position: absolute; right: 2px; top: 2px; width: 6px; height: 6px; border-radius: 50%; }
  .matrix .tot { color: var(--mut); text-align: right; padding-left: 6px; }
  .kind { display: inline-block; width: 8px; height: 8px; margin-right: 6px; border-radius: 2px; background: var(--mut); }
  .kind.k-host { background: var(--accent); }
  .kind.k-external_ip, .kind.k-external_group { background: var(--amber-bg); border-radius: 50%; }
</style>
