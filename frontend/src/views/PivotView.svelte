<script lang="ts">
  // Indicator search: every mention of an IP address, user, file name, hash, host or any text in the case.
  // The map lights up the hosts where it appears (screen colour = highest detection among those mentions)
  // with its role on each host; below it: when, which rules detected activity involving it, related values
  // to pivot to, and the events and detections themselves. A lookup over the case, not a detection.
  import { untrack } from 'svelte';
  import type cytoscape from 'cytoscape';
  import { loadCytoscape } from '../lib/cy';
  import { app, toast, load as loadData, peek, openDetail, drill, go, useTab, valueMenu, prefs, shared, hasRange } from '../lib/state.svelte';
  import { parseTs } from '../lib/format';
  import { call, failure } from '../lib/api';
  import type { Failure } from '../lib/api';
  import NoAnswer from '../components/NoAnswer.svelte';
  import { SEV, sev, fmtTs, fmtNum, sourceLabel, clip } from '../lib/format';
  import { pcIcon, towerIcon, globeIcon, userIcon, fileIcon, tagIcon } from '../lib/icons';
  import Sev from '../components/Sev.svelte';

  const KINDS: { id: string; label: string }[] = [
    { id: 'auto', label: 'Auto' }, { id: 'ip', label: 'IP address' }, { id: 'user', label: 'User' }, { id: 'file', label: 'File name' },
    { id: 'hash', label: 'Hash' }, { id: 'host', label: 'Host' }, { id: 'text', label: 'Any text' },
  ];
  const KIND_NAME: Record<string, string> = { ip: 'IP address', user: 'user', file: 'file', hash: 'hash', host: 'host', text: 'text' };

  // every Indicator search tab has its own value and time range (kept in the tab)
  const tabRef = useTab();
  const isFront = () => !tabRef || app.view === tabRef.view;
  // svelte-ignore state_referenced_locally
  let q = $state<string>(tabRef?.params.q ?? '');
  // svelte-ignore state_referenced_locally
  let kind = $state<string>(tabRef?.params.kind || 'auto');
  // svelte-ignore state_referenced_locally
  let useRange = $state<boolean>(!!tabRef?.params.useRange);
  // svelte-ignore state_referenced_locally
  let fromS = $state<string>(tabRef?.params.fromS ?? '');
  // svelte-ignore state_referenced_locally
  let toS = $state<string>(tabRef?.params.toS ?? '');
  let current = '';
  let ti: any = $state(null);
  $effect(() => {
    const d = data;
    ti = null;
    if (d?.kind === 'ip') call('intel.get', { ip: d.q }).then((r: any) => { if (data === d) ti = r.ti; }).catch(() => {});
  });
  let lower = $state<'list' | 'rules' | 'related'>('list');
  let data: any = $state(null);
  let loading = $state(false);
  let failed = $state<Failure | null>(null);
  let suggest: any = $state(null);
  let selHost: string | null = $state(null);
  let ruleF: { id: string; title: string } | null = $state(null);
  let period: [number, number] | null = $state(null);
  let what = $state<'event' | 'alert'>('event');
  let ev: any = $state(null);
  let evLoading = $state(false);
  let tip: { x: number; y: number; head: string; lines: string[] } | null = $state(null);

  function ownRange(): [number | null, number | null] {
    const a = fromS.trim() ? parseTs(fromS.trim(), prefs.tz) : null;
    let b = toS.trim() ? parseTs(toS.trim(), prefs.tz) : null;
    if (b !== null) b += /:\d\d:\d\d$/.test(toS.trim()) ? 999_999 : 59_999_999;
    return [a, b];
  }
  const params = (v: string) => {
    const [a, b] = useRange ? [shared.range.from, shared.range.to] : ownRange();
    return { q: v, kind, from_ts: a, to_ts: b };
  };

  let runs = 0;
  async function run(value?: string, k?: string) {
    if (value !== undefined) q = value;
    if (k !== undefined) kind = k;
    const v = q.trim();
    if (!v) return;
    current = v;
    if (tabRef) {
      tabRef.params.q = v;
      tabRef.params.kind = kind;
      tabRef.params.useRange = useRange;
      tabRef.params.fromS = fromS;
      tabRef.params.toS = toS;
      tabRef.title = `Indicator: ${clip(v, 32)}`;
    }
    app.pivot.q = v;
    app.pivot.kind = kind;
    app.pivot.history = [v, ...app.pivot.history.filter((h: string) => h !== v)].slice(0, 10);
    selHost = null;
    ruleF = null;
    period = null;
    failed = null;
    // the list belongs to the previous value: drop it, and any answer for it still on its way
    ev = null;
    evSeq++;
    const p = params(v);
    const my = ++runs; // the same value with another kind or period is another question too
    const hit = peek('pivot.search', p);
    if (hit) {
      data = hit;
      loading = false;
    } else {
      loading = true;
      try {
        const d = await loadData('pivot.search', p);
        if (my !== runs) return; // a newer search is on its way
        data = d;
      } catch (e) {
        if (my !== runs) return;
        failed = failure(e);
        data = null;
      }
      loading = false;
    }
    // the list effect below loads the events for the new result
    what = data && data.events === 0 && data.alerts > 0 ? 'alert' : 'event';
  }

  let evSeq = 0;
  /** no answer: neither the list of another host nor "None." is right then */
  let evFailed = $state<Failure | null>(null);
  async function loadEvents(reset: boolean) {
    // only for the value currently searched (a filter reset during a new search must not reload the old one)
    if (!data || data.q !== current) return;
    const my = ++evSeq;
    const offset = reset ? 0 : (ev?.hits?.length ?? 0);
    const p = {
      q: data.q, what, host: selHost, rule_id: ruleF?.id ?? null, offset, limit: 200,
      from_ts: period ? period[0] : data.from_ts, to_ts: period ? period[1] : data.to_ts,
    };
    evLoading = true;
    evFailed = null;
    try {
      const r = await loadData('pivot.events', p);
      if (my !== evSeq) return;
      ev = reset ? r : { ...r, hits: [...(ev?.hits ?? []), ...r.hits] };
    } catch (e) {
      if (my === evSeq && reset) {
        ev = null; // the events of another host, rule or period
        evFailed = failure(e);
      } else if (my === evSeq) toast(String(e), 'error');
    }
    if (my === evSeq) evLoading = false;
  }
  // the list follows the result and its filters (and nothing else it happens to read)
  $effect(() => {
    void data; void selHost; void ruleF; void period; void what;
    untrack(() => loadEvents(true));
  });
  // test hook (read-only use in the GUI test)
  $effect(() => {
    void app.view;
    if (!isFront()) return;
    (window as any).__socPivotData = data;
    (window as any).__socPivotEvents = ev;
    (window as any).__socPivot = cy;
  });

  // first visit: the last search again (from the cache), else starting points for this case
  let started = false;
  $effect(() => {
    void app.dataVersion;
    untrack(() => {
      if (!started) {
        started = true;
        if (q.trim()) run();
      } else if (data) run(data.q);
      loadData('pivot.suggest').then((s) => (suggest = s)).catch(() => {});
    });
  });

  // ---------- the map
  let el: HTMLDivElement | undefined = $state();
  let cy: cytoscape.Core | null = null;
  const dark = $derived(prefs.theme === 'dark');
  const hosts = $derived(((data?.hosts ?? []) as any[]));
  const lit = $derived(hosts.filter((h) => h.hit).sort((a, b) => b.events + b.alerts - (a.events + a.alerts) || a.host.localeCompare(b.host)));
  const dim = $derived(hosts.filter((h) => !h.hit && h.case_host).sort((a, b) => a.host.localeCompare(b.host)));
  const caseHosts = $derived(hosts.filter((h) => h.case_host).length);

  function centreIcon(k: string): string {
    const fill = dark ? '#1d2a3c' : '#e8f0fb';
    const stroke = dark ? '#4aa3ff' : '#1565c0';
    if (k === 'ip') return globeIcon(fill, stroke);
    if (k === 'user') return userIcon(fill, stroke);
    if (k === 'file') return fileIcon(fill, stroke);
    if (k === 'host') return pcIcon(fill, stroke, stroke, dark ? '#5d6b80' : '#8a97a8');
    return tagIcon(fill, stroke);
  }
  function hostIcon(h: any, on: boolean): string {
    const frame = dark ? '#1b2432' : '#eef2f7';
    const stand = dark ? '#5d6b80' : '#8a97a8';
    if (!h.case_host) return towerIcon(frame, on ? (dark ? '#c3cbd6' : '#3d4a5c') : (dark ? '#4a5568' : '#a0aab8'));
    if (!on) return pcIcon(frame, dark ? '#2a3445' : '#d5dde8', dark ? '#344055' : '#c7d0dc', stand);
    const screen = h.level >= 2 ? sev(h.level).color : dark ? '#2f6db5' : '#5b9be0';
    return pcIcon(frame, screen, h.level >= 2 ? sev(h.level).color : dark ? '#4a5a70' : '#9aa8ba', stand);
  }
  /** One short line per host for the line from the indicator: its strongest role, else the counts. */
  function edgeLabel(h: any): string {
    const parts = [];
    if (h.events) parts.push(`${fmtNum(h.events)} events`);
    if (h.alerts) parts.push(`${fmtNum(h.alerts)} detections`);
    return parts.join(' · ') || (h.roles?.[0] ?? '');
  }
  const ring = (list: any[], r0: number, gap: number, minSpacing: number) => {
    const pos: Record<string, { x: number; y: number }> = {};
    let i = 0, k = 0;
    while (i < list.length) {
      const r = r0 + k * gap;
      const cap = Math.max(6, Math.floor((2 * Math.PI * r) / minSpacing));
      const chunk = list.slice(i, i + cap);
      chunk.forEach((h, j) => {
        const a = -Math.PI / 2 + (2 * Math.PI * (j + (k % 2) * 0.5)) / chunk.length;
        pos[h.host] = { x: Math.cos(a) * r, y: Math.sin(a) * r };
      });
      i += cap;
      k++;
    }
    return { pos, outer: r0 + Math.max(0, k - 1) * gap };
  };
  async function draw() {
    const cytoscapeLib = await loadCytoscape();
    if (!el || !data) return;
    if (el.clientWidth === 0 || el.clientHeight === 0) { requestAnimationFrame(draw); return; }
    const inner = ring(lit, lit.length <= 6 ? 170 : 220, 140, 140);
    const outer = ring(dim, inner.outer + 130, 90, 95);
    const els: any[] = [{ data: { id: '@ind', label: clip(data.q, 40), icon: centreIcon(data.kind), w: 72, h: 72 }, position: { x: 0, y: 0 }, classes: 'ind' }];
    const maxN = Math.max(1, ...lit.map((h) => h.events + h.alerts));
    for (const h of lit) {
      els.push({ data: { id: 'h:' + h.host, host: h.host, label: h.host, icon: hostIcon(h, true), w: h.case_host ? 70 : 38, h: h.case_host ? 60 : 52 }, position: inner.pos[h.host], classes: 'on' });
      const color = h.alerts && h.level >= 2 ? sev(h.level).color : dark ? '#4aa3ff' : '#1565c0';
      els.push({ data: { id: 'e:' + h.host, source: '@ind', target: 'h:' + h.host, label: edgeLabel(h), color, w: 1.5 + (6 * Math.log1p(h.events + h.alerts)) / Math.log1p(maxN) }, classes: h.events + h.alerts === 0 ? 'role' : '' });
    }
    for (const h of dim) els.push({ data: { id: 'h:' + h.host, host: h.host, label: h.host, icon: hostIcon(h, false), w: 40, h: 34 }, position: outer.pos[h.host], classes: 'off' });
    cy?.destroy();
    const fg = getComputedStyle(document.documentElement).getPropertyValue('--fg').trim();
    const mut = getComputedStyle(document.documentElement).getPropertyValue('--mut').trim();
    const bg = getComputedStyle(document.documentElement).getPropertyValue('--panel').trim();
    cy = cytoscapeLib({
      container: el, elements: els, layout: { name: 'preset', padding: 30 }, wheelSensitivity: 0.25, minZoom: 0.1, maxZoom: 3,
      style: [
        { selector: 'node', style: { 'background-opacity': 0, 'background-image': 'data(icon)', 'background-fit': 'contain', 'background-clip': 'none', shape: 'rectangle', width: 'data(w)', height: 'data(h)', label: 'data(label)', 'font-size': 14, color: fg, 'text-valign': 'bottom', 'text-margin-y': 4, 'text-background-color': bg, 'text-background-opacity': 0.8, 'text-background-padding': '1px', 'text-background-shape': 'roundrectangle', 'min-zoomed-font-size': 6 } },
        { selector: 'node.ind', style: { 'font-size': 16, 'font-weight': 'bold', 'text-wrap': 'ellipsis', 'text-max-width': '300px' } },
        { selector: 'node.on', style: { 'font-weight': 'bold', 'font-size': 15 } },
        { selector: 'node.off', style: { color: mut, 'font-size': 12, opacity: 0.6 } },
        { selector: 'node.sel', style: { 'overlay-color': '#4aa3ff', 'overlay-opacity': 0.2, 'overlay-padding': 8 } },
        { selector: 'edge', style: { width: 'data(w)', 'line-color': 'data(color)', 'target-arrow-color': 'data(color)', 'target-arrow-shape': 'triangle', 'arrow-scale': 0.8, 'curve-style': 'bezier', opacity: 0.85, label: 'data(label)', 'font-size': 13, color: fg, 'text-rotation': 'autorotate', 'text-background-color': bg, 'text-background-opacity': 0.9, 'text-background-padding': '2px', 'text-background-shape': 'roundrectangle', 'min-zoomed-font-size': 7 } as any },
        { selector: 'edge.role', style: { 'line-style': 'dashed', 'line-dash-pattern': [6, 4] } },
      ],
    });
    if (isFront()) (window as any).__socPivot = cy;
    // zoom to the indicator and the hosts where it appears (the dimmed ring of other hosts may be cut off)
    const focus = cy.nodes('.ind, .on');
    cy.fit(focus.length > 1 ? focus : undefined, 40);
    if (cy.zoom() > 1.3) { cy.zoom(1.3); cy.center(focus); }
    markSelected(untrack(() => selHost));
    cy.on('tap', 'node', (e) => {
      const h = e.target.data('host');
      if (h) selHost = selHost === h ? null : h;
    });
    cy.on('mouseover', 'node', (e) => {
      const d = e.target.data();
      const h = hosts.find((x) => x.host === d.host);
      if (!h) return;
      const lines = h.hit
        ? [...(h.roles ?? []), `${fmtNum(h.events)} events · ${fmtNum(h.alerts)} detections`, h.first_ts ? `${fmtTs(h.first_ts, prefs.tz, false)} → ${fmtTs(h.last_ts, prefs.tz, false)}` : '', 'click: only this host below']
        : ['not mentioned on this host'];
      tip = { x: e.originalEvent.clientX + 14, y: e.originalEvent.clientY + 10, head: h.host, lines: lines.filter(Boolean) };
    });
    cy.on('mouseout', 'node', () => (tip = null));
  }
  function markSelected(h: string | null) {
    if (!cy) return;
    cy.nodes().removeClass('sel');
    if (h) cy.nodes().filter((n) => n.data('host') === h).addClass('sel');
  }
  // redraw for a new result or theme; a click on a host only moves the highlight (keeps zoom and pan)
  $effect(() => {
    void data; void prefs.theme; void el;
    untrack(draw);
  });
  $effect(() => markSelected(selHost));
  // the map follows its box (the side panel opening and closing, window resizes)
  $effect(() => {
    const box = el;
    if (!box) return;
    const ro = new ResizeObserver(() => cy?.resize());
    ro.observe(box);
    return () => ro.disconnect();
  });
  $effect(() => () => { cy?.destroy(); cy = null; });

  // ---------- activity strip (events above the line, detections below)
  let stripW = $state(900);
  let stripBox: HTMLDivElement | undefined = $state();
  $effect(() => {
    const b = stripBox;
    if (!b) return;
    const ro = new ResizeObserver(() => (stripW = b.clientWidth));
    ro.observe(b);
    stripW = b.clientWidth;
    return () => ro.disconnect();
  });
  const SH = 50, MID = 25, HALF = 22;
  const strip = $derived.by(() => {
    const bins: [number, number, number][] = data?.histogram?.bins ?? [];
    const width: number = data?.histogram?.width ?? 3.6e9;
    if (!bins.length) return null;
    const lo = bins[0][0], hi = bins[bins.length - 1][0] + width;
    const W = Math.max(100, stripW - 16);
    const x = (t: number) => 8 + ((t - lo) / Math.max(1, hi - lo)) * W;
    const mx = Math.max(1, ...bins.map((b) => Math.max(b[1], b[2])));
    const hOf = (n: number) => (n > 0 ? Math.max(2, Math.sqrt(n / mx) * HALF) : 0);
    const slot = Math.max(1, x(lo + width) - x(lo));
    const bw = Math.max(1, Math.min(24, slot - (slot >= 6 ? 2 : slot >= 3 ? 1 : 0)));
    return { lo, hi, width, W, bars: bins.map(([t, e, a]) => ({ t, e, a, x: x(t) + (slot - bw) / 2, bw, he: hOf(e), ha: hOf(a), slot })) };
  });
  const unit = $derived((data?.histogram?.width ?? 0) >= 7 * 864e8 ? 'week' : (data?.histogram?.width ?? 0) >= 864e8 ? 'day' : 'hour');
  const EV_C = $derived(dark ? '#3987e5' : '#1565c0');
  const AL_C = '#e34948';

  const rules = $derived((data?.rules ?? []) as any[]);
  const related = $derived(Object.entries((data?.related ?? {}) as Record<string, { value: string; n: number }[]>).filter(([, v]) => v.length));
  const RELATED_NAME: Record<string, string> = { users: 'Users', ips: 'Addresses', files: 'Programs', parents: 'Started by', hashes: 'Hashes' };
  const sel = $derived(selHost ? hosts.find((h) => h.host === selHost) : null);
  const examples = $derived.by(() => {
    const s = suggest ?? {};
    const out: { v: string; why: string }[] = [];
    for (const x of s.ip ?? []) out.push({ v: x.value, why: x.ok ? `${fmtNum(x.ok)} successful logons` : `${fmtNum(x.n)} connections` });
    for (const x of s.user ?? []) out.push({ v: x.value, why: `${fmtNum(x.n)} logons` });
    for (const x of s.file ?? []) out.push({ v: String(x.value).split('\\').pop() ?? x.value, why: 'behind high detections' });
    return out;
  });
</script>

<div class="pivot">
  <div class="row toolbar">
    <h2>Indicator search</h2>
    <form class="row grow nowrap" onsubmit={(e) => { e.preventDefault(); run(); }}>
      <input class="grow mono" type="text" bind:value={q} placeholder="IP address, user, file name, hash, host or any text, e.g. 203.0.113.7 · jdoe · mimikatz.exe" aria-label="Indicator" />
      <select bind:value={kind} aria-label="Indicator type" title="What the value is; Auto works it out">{#each KINDS as k}<option value={k.id}>{k.label}</option>{/each}</select>
      <button class="btn primary" type="submit" disabled={!q.trim() || loading}>{loading ? 'Searching…' : 'Search'}</button>
    </form>
  </div>
  <div class="row small">
    <span class="mut" title="Each Indicator search tab keeps its own time range">Time</span>
    <label class="inline" title="Start ({prefs.tz === 'utc' ? 'UTC' : 'local time'}); empty = start of the case">From <input type="text" bind:value={fromS} placeholder="YYYY-MM-DD HH:MM" style="width:150px" disabled={useRange} onkeydown={(e) => e.key === 'Enter' && run()} /></label>
    <label class="inline">To <input type="text" bind:value={toS} placeholder="YYYY-MM-DD HH:MM" style="width:150px" disabled={useRange} onkeydown={(e) => e.key === 'Enter' && run()} /></label>
    <button class="btn small ghost" disabled={useRange || (!fromS && !toS)} onclick={() => { fromS = ''; toS = ''; run(); }}>Whole case</button>
    <label class="inline" title="Only the time range at the top of the window (or drag over the Detection timeline)"><input type="checkbox" bind:checked={useRange} disabled={!hasRange() && !useRange} onchange={() => run()} /> timeline selection</label>
    {#if app.pivot.history.length > 1}
      <span class="mut hist">Recent:</span>{#each app.pivot.history.filter((h) => h !== current).slice(0, 6) as h}<button class="chip link" onclick={(e) => (e.ctrlKey ? go('pivot', { q: h, kind: 'auto' }, { newTab: true, title: `Indicator: ${clip(h, 32)}` }) : run(h, 'auto'))} title="Ctrl+click: in a new tab">{clip(h, 32)}</button>{/each}
    {/if}
  </div>

  {#if failed}<NoAnswer {failed} onretry={() => run(current)} />{/if}

  {#if !data && !loading && !failed}
    <div class="panel intro">
      <p>Type any value to see <b>where it appears in the case</b>: the hosts light up on the map, with its role on each (owner of an address, logons from it, processes of a file), when it was active, the <b>rules that detected activity involving it</b> and every event that mentions it. Exact fields (users, addresses, hosts) and any text inside events (command lines, paths, hashes) are searched.</p>
      {#if examples.length}
        <div class="row" style="margin-top:6px"><span class="mut small">Start with:</span>{#each examples as x}<button class="chip link" onclick={() => run(x.v, 'auto')} title={x.why}><span class="mono">{clip(x.v, 40)}</span> <span class="mut">· {x.why}</span></button>{/each}</div>
      {/if}
    </div>
  {:else if data}
    <div class="cards">
      <div class="card"><span class="big small">{KIND_NAME[data.kind] ?? data.kind}</span><span class="lbl">searched as</span></div>
      <div class="card"><span class="big">{fmtNum(data.events)}</span><span class="lbl">events mention it</span></div>
      <div class="card"><span class="big">{fmtNum(data.alerts)}</span><span class="lbl">detections mention it</span></div>
      <div class="card"><span class="big">{lit.length}</span><span class="lbl">hosts of {caseHosts} in the case</span></div>
      <div class="card"><span class="big small">{data.first_ts ? fmtTs(data.first_ts, prefs.tz, false) : '—'}<br />{data.last_ts ? fmtTs(data.last_ts, prefs.tz, false) : ''}</span><span class="lbl">first / last seen</span></div>
      {#if ti?.verdict}
        <button class="card ticard v-{ti.verdict}" onclick={() => go('intel')} title="{ti.reason || 'Threat intel lookup result'} · click: Threat intel page">
          <span class="big small">{ti.verdict === 'malicious' ? '⚠ ' : ''}{ti.verdict}{ti.country ? ` · ${ti.country}` : ''}</span>
          <span class="lbl">threat intel{ti.vt_checked && !ti.vt_error ? ` · VT ${ti.vt_malicious ?? 0}/${ti.vt_suspicious ?? 0}` : ''}{ti.abuse_checked && !ti.abuse_error ? ` · AbuseIPDB ${ti.abuse_score ?? 0}%` : ''}</span>
        </button>
      {/if}
      <div class="card actions">
        <button class="btn small" onclick={() => drill({ label: `Everything mentioning ${data.q}`, tab: 'events', query: `"${data.q.replace(/"/g, '')}"` })} title="All raw events with this value, in a new Search tab">Open in Search</button>
        <span class="mut small">{data.took_ms} ms</span>
      </div>
    </div>

    {#if data.index_misses_long}
      <div class="banner small">This case's search index was built by an older version, which leaves out words of 40 or more characters, so this hash is found only in the process records (the roles on the map), not in the text of every event. Analyse the evidence again into a new case to search hashes everywhere.</div>
    {/if}
    <div class="upper" class:with-side={!!sel}>
      <div class="mapwrap">
        <div class="map" class:stale={loading} bind:this={el} role="img" aria-label="Hosts where {data.q} appears; the lists below hold the same data"></div>
        {#if data.events + data.alerts === 0 && !lit.length}<div class="nodata">Not found in this case{useRange || fromS || toS ? ' within the chosen time' : ''}.</div>{/if}
        <div class="maplegend small"><span>● lit: mentioned there (screen colour = highest detection)</span><span class="mut">dimmed: other case hosts</span><span>dashed line: role only (connection or process record)</span></div>
      </div>
      {#if sel}
        <aside class="side panel">
          <div class="row"><h3 class="grow">{sel.host}</h3><button class="btn small ghost" onclick={() => (selHost = null)} aria-label="Close">✕</button></div>
          {#if sel.roles?.length}<ul class="roles">{#each sel.roles as r}<li>{r}</li>{/each}</ul>{/if}
          <div class="kv small">
            <div>Events</div><div>{fmtNum(sel.events)}</div>
            <div>Detections</div><div>{fmtNum(sel.alerts)}{#if sel.level}&nbsp;<Sev level={sel.level} />{/if}</div>
            {#if sel.first_ts}<div>Active</div><div>{fmtTs(sel.first_ts, prefs.tz, false)} → {fmtTs(sel.last_ts, prefs.tz, false)}</div>{/if}
          </div>
          {#if sel.case_host}<button class="btn small" style="margin-top:8px" onclick={() => go('devices', { device: sel.host }, { title: `Device: ${sel.host}` })}>Open device page</button>{/if}
          <p class="mut small">The lists below show only this host. Click it again on the map to show all.</p>
        </aside>
      {/if}
    </div>

    {#if strip}
      <div class="stripwrap" bind:this={stripBox}>
        <svg width={strip.W + 16} height={SH + 16} role="img" aria-label="Mentions per {unit}: events above the line, detections below">
          <line x1="8" x2={strip.W + 8} y1={MID} y2={MID} stroke="var(--line2)" />
          {#each strip.bars as b (b.t)}
            {#if b.he}<rect x={b.x} y={MID - 1 - b.he} width={b.bw} height={b.he} rx={b.bw >= 8 ? 3 : 0} fill={EV_C} />{/if}
            {#if b.ha}<rect x={b.x} y={MID + 1} width={b.bw} height={b.ha} rx={b.bw >= 8 ? 3 : 0} fill={AL_C} />{/if}
            <rect x={b.x - (b.slot - b.bw) / 2} y="0" width={Math.max(b.slot, 3)} height={SH} fill="transparent" role="presentation" class="hit"
              onmousemove={(e) => (tip = { x: e.clientX + 14, y: e.clientY + 10, head: `${fmtNum(b.e)} events · ${fmtNum(b.a)} detections`, lines: [`${fmtTs(b.t, prefs.tz, false)} (${unit})`, 'click: list only this period'] })}
              onmouseleave={() => (tip = null)} onclick={() => { period = [b.t, b.t + strip.width - 1]; lower = 'list'; }} />
          {/each}
          <text x="8" y={SH + 12} font-size="10" fill="var(--mut)">{fmtTs(strip.lo, prefs.tz, false).slice(0, 16)}</text>
          <text x={strip.W + 8} y={SH + 12} font-size="10" fill="var(--mut)" text-anchor="end">{fmtTs(strip.hi, prefs.tz, false).slice(0, 16)}</text>
        </svg>
        <div class="small foot"><span><span class="sw" style="background:{EV_C}"></span>events (above the line)</span><span><span class="sw" style="background:{AL_C}"></span>detections (below)</span><span class="mut">one bar per {unit} · height ∝ √count · click a bar to list that {unit}</span></div>
      </div>
    {/if}

    <div class="panel lowerp">
      <div class="row lhead">
        <div class="seg" role="tablist" aria-label="Lists">
          <button role="tab" aria-selected={lower === 'list' && what === 'event'} class:on={lower === 'list' && what === 'event'} onclick={() => { lower = 'list'; what = 'event'; ruleF = null; }}>Events that mention it {fmtNum(data.events)}</button>
          <button role="tab" aria-selected={lower === 'list' && what === 'alert'} class:on={lower === 'list' && what === 'alert'} onclick={() => { lower = 'list'; what = 'alert'; }}>Detections {fmtNum(data.alerts)}</button>
          <button role="tab" aria-selected={lower === 'rules'} class:on={lower === 'rules'} onclick={() => (lower = 'rules')}>Rules {rules.length}</button>
          {#if related.length}<button role="tab" aria-selected={lower === 'related'} class:on={lower === 'related'} onclick={() => (lower = 'related')}>Related values</button>{/if}
        </div>
        {#if lower === 'list'}
          <span class="mut small">({ev ? fmtNum(ev.total) : '…'}{selHost ? ` on ${selHost}` : ''}{ruleF ? `, rule ${clip(ruleF.title, 50)}` : ''}{period ? `, ${fmtTs(period[0], prefs.tz, false)} (${unit})` : ''})</span>
          {#if selHost}<button class="chip link" onclick={() => (selHost = null)}>host {selHost} ✕</button>{/if}
          {#if ruleF}<button class="chip link" onclick={() => (ruleF = null)}>rule ✕</button>{/if}
          {#if period}<button class="chip link" onclick={() => (period = null)}>period ✕</button>{/if}
        {/if}
        <div class="spacer"></div>
        <span class="mut small">right-click a value: include / exclude in Search</span>
      </div>
      <div class="lbody">
        {#if lower === 'rules'}
          {#if rules.length}
            <table class="grid small fixed"><colgroup><col style="width:96px" /><col /><col style="width:150px" /><col style="width:90px" /><col style="width:22%" /><col style="width:150px" /><col style="width:150px" /></colgroup>
              <thead><tr><th>Level</th><th>Rule</th><th>Source</th><th class="num">Detections</th><th>Hosts</th><th>First</th><th>Last</th></tr></thead><tbody>
              {#each rules as r}
                <tr class="click" class:on={ruleF?.id === r.rule_id} onclick={() => { ruleF = { id: r.rule_id, title: r.rule_title }; what = 'alert'; lower = 'list'; }} title="Click: list these detections">
                  <td><Sev level={r.level} /></td><td class="wrapc" oncontextmenu={(e) => valueMenu(e, 'rule', r.rule_title)}>{r.rule_title}</td><td class="mut cut">{sourceLabel(r.source, r.source_name)}</td><td class="num">{fmtNum(r.n)}</td>
                  <td class="mono small cut" title={String(r.hosts ?? '').replace(/,/g, ', ')}>{String(r.hosts ?? '').replace(/,/g, ', ')}</td><td class="cut">{fmtTs(r.first_ts, prefs.tz, false)}</td><td class="cut">{fmtTs(r.last_ts, prefs.tz, false)}</td>
                </tr>
              {/each}
            </tbody></table>
          {:else}<div class="mut small">No detection mentions it.</div>{/if}
        {:else if lower === 'related'}
          {#each related as [k, vals]}
            <div class="row rel"><span class="mut small relk">{RELATED_NAME[k] ?? k}</span>{#each vals.slice(0, 20) as r}<button class="chip link" onclick={(e) => (e.ctrlKey ? go('pivot', { q: r.value, kind: 'auto' }, { newTab: true, title: `Indicator: ${clip(r.value, 32)}` }) : run(r.value, 'auto'))} oncontextmenu={(e) => valueMenu(e, k === 'ips' ? 'ip' : k === 'users' ? 'user' : 'text', r.value)} title="{fmtNum(r.n)} records · click: search it · Ctrl+click: in a new tab"><span class="mono">{clip(r.value, 48)}</span></button>{/each}</div>
          {/each}
        {:else if evFailed}<NoAnswer failed={evFailed} onretry={() => loadEvents(true)} />
        {:else if ev?.hits?.length}
          <table class="grid small evs fixed" class:stale={evLoading}>
            <colgroup><col style="width:204px" /><col style="width:150px" />{#if what === 'alert'}<col style="width:92px" /><col style="width:26%" />{:else}<col style="width:210px" />{/if}<col /></colgroup>
            <thead><tr><th>Time</th><th>Host</th>{#if what === 'alert'}<th>Level</th><th>Rule</th>{:else}<th>Event</th>{/if}<th>What</th></tr></thead><tbody>
            {#each ev.hits as h}
              <tr class="click" onclick={() => (what === 'alert' ? openDetail({ type: 'alert', id: h.alert_id }) : openDetail({ type: 'event', uid: h.uid }))}>
                <td class="mono cut" title={fmtTs(h.ts, prefs.tz)}>{fmtTs(h.ts, prefs.tz)}</td>
                <td class="cut" title={h.host} oncontextmenu={(e) => valueMenu(e, 'host', h.host)}>{h.host}</td>
                {#if what === 'alert'}<td><Sev level={h.level} /></td><td class="wrapc" oncontextmenu={(e) => valueMenu(e, 'rule', h.rule_title)}>{h.rule_title}</td>
                {:else}<td class="cut" title="{h.event_id} · {h.channel}" oncontextmenu={(e) => valueMenu(e, 'EventID', h.event_id)}><b>{h.event_id}</b> <span class="mut">{String(h.channel ?? '').replace(/^Microsoft-Windows-/, '')}</span></td>{/if}
                <td class="what">{#each String(h.summary ?? '').split(' ¦ ').filter(Boolean) as part}{@const i = part.indexOf(': ')}<span class="pair" role="button" tabindex="-1" oncontextmenu={(e) => { if (i > 0) valueMenu(e, part.slice(0, i), part.slice(i + 2)); }}>{#if i > 0}<span class="k">{part.slice(0, i)}:</span> {clip(part.slice(i + 2), 140)}{:else}{part}{/if}</span>{/each}</td>
              </tr>
            {/each}
          </tbody></table>
          {#if ev.hits.length < ev.total}<button class="btn small" style="margin:6px" disabled={evLoading} onclick={() => loadEvents(false)}>{evLoading ? 'Loading…' : `Show more (${fmtNum(ev.total - ev.hits.length)} left)`}</button>{/if}
        {:else if evLoading}<div class="mut small">Loading…</div>
        {:else}<div class="mut small">None.</div>{/if}
      </div>
    </div>
  {/if}
</div>
{#if tip}
  <div class="tooltip" style="left:{tip.x}px;top:{tip.y}px"><b>{tip.head}</b>{#each tip.lines as l}<div>{l}</div>{/each}</div>
{/if}

<style>
  /* the page fits the window: the map and strip on top, the lists below scroll on their own */
  .pivot { display: flex; flex-direction: column; gap: 8px; min-width: 0; min-height: 100%; height: 100%; }
  .pivot > * { flex: none; }
  .toolbar { gap: 10px; }
  .toolbar form { gap: 8px; min-width: 320px; }
  .hist { margin-left: 8px; }
  .chip.link { cursor: pointer; color: var(--fg); }
  .chip.link:hover { border-color: var(--accent); }
  .intro p { margin: 0; max-width: 1000px; }
  .cards { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 8px; }
  .card { display: grid; gap: 2px; background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: 6px 10px; min-height: 0; }
  .card .big { font-size: 19px; font-weight: 700; }
  .card .big.small { font-size: 12px; }
  .card .lbl { color: var(--mut); font-size: 11px; }
  .card.actions { align-content: center; justify-items: start; }
  .cards { grid-auto-flow: column; grid-auto-columns: minmax(0, 1fr); grid-template-columns: none; }
  .ticard { text-align: left; cursor: pointer; font: inherit; color: inherit; border-left: 4px solid var(--line2); }
  .ticard.v-malicious { border-left-color: var(--sev-5); }
  .ticard.v-malicious .big { color: var(--bad); }
  .ticard.v-suspicious { border-left-color: var(--sev-3); }
  .ticard.v-clean { border-left-color: var(--good-line); }
  .upper { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; }
  .upper.with-side { grid-template-columns: minmax(0, 1fr) minmax(260px, 26%); }
  .mapwrap { position: relative; display: grid; grid-template-columns: minmax(0, 1fr); gap: 4px; min-width: 0; }
  .map { height: clamp(200px, 32vh, 440px); min-width: 0; overflow: hidden; border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel); }
  .map.stale { opacity: .55; }
  .maplegend { display: flex; gap: 16px; flex-wrap: wrap; color: var(--fg2); }
  .nodata { position: absolute; left: 14px; top: 12px; padding: 6px 10px; background: var(--panel2); border: 1px solid var(--line2); border-radius: var(--radius); }
  .side { overflow: auto; max-height: clamp(200px, 32vh, 440px); }
  .roles { margin: 4px 0 8px; padding-left: 18px; }
  .stripwrap { display: grid; gap: 2px; }
  .stripwrap svg { display: block; background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); }
  .stripwrap .hit { cursor: pointer; }
  .foot { display: flex; gap: 14px; color: var(--fg2); flex-wrap: wrap; }
  .sw { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 5px; vertical-align: -1px; }
  .lowerp { flex: 1 1 auto; min-height: 190px; display: flex; flex-direction: column; padding: 8px 10px; }
  .lhead { flex: none; margin-bottom: 6px; }
  .lbody { flex: 1; min-height: 0; overflow: auto; }
  .rel { gap: 6px; margin-top: 4px; align-items: center; }
  .relk { width: 90px; flex: none; }
  .seg { display: inline-flex; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; flex-wrap: wrap; }
  .seg button { background: var(--panel2); border: 0; padding: 3px 10px; cursor: pointer; font-size: 12px; }
  .seg button.on { background: var(--accent); color: var(--accent-fg); font-weight: 600; }
  tr.click { cursor: pointer; }
  tr.click:hover { background: var(--hover); }
  tr.on { background: var(--sel); }
  .num { text-align: right; }
  /* fixed columns: a long value is cut with … (full text on hover) or wraps, never runs into the next column */
  table.fixed { table-layout: fixed; width: 100%; }
  .cut { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .wrapc { overflow-wrap: anywhere; }
  .what { overflow-wrap: anywhere; line-height: 1.5; }
  .pair { display: inline; margin-right: 10px; border-radius: 3px; padding: 0 2px; }
  .pair:hover { background: var(--sel); }
  .pair .k { color: var(--mut); }
  .evs.stale { opacity: .5; }
  .nowrap { white-space: nowrap; }
</style>
