<script lang="ts">
  // Search over detections and raw events, like Kibana's Discover: a query bar (free text and field:value,
  // any letter case), filters built with a form (field / is / contains / exists / one of / between), a
  // histogram of when the hits happened (drag to choose a period), the fields of the results with their
  // most common values, and a results table whose values can be right-clicked to include or exclude them.
  // Every Search tab keeps its own query, filters and time range.
  import { untrack } from 'svelte';
  import { call, failure } from '../lib/api';
  import type { Failure } from '../lib/api';
  import NoAnswer from '../components/NoAnswer.svelte';
  import { app, openDetail, toast, useTab, valueMenu, go, load as loadData, prefs, shared, hasRange } from '../lib/state.svelte';
  import type { SearchFilter } from '../lib/state.svelte';
  import { SEV, fmtTs, parseTs, parseJsonArr, clip, fmtNum, eventFields, detailPairs, filterText } from '../lib/format';
  import Sev from '../components/Sev.svelte';
  import FilterEditor from '../components/FilterEditor.svelte';
  import SearchHistogram from '../components/SearchHistogram.svelte';

  const tabRef = useTab();
  const PAGE = 200;

  // ---------- the state of this tab (restored from tab.params.search)
  const saved = untrack(() => tabRef?.params.search ?? null);
  // "Raw events" of the Search page means the raw events. (It opened with a list of detections, on a second pair of the same two tabs;
  // the detections have the whole other half of the Search page.)
  let kind = $state<'alerts' | 'events'>('events');
  let query = $state<string>(saved?.query ?? '');
  let filters = $state<SearchFilter[]>(saved?.filters ?? []);
  let fromS = $state<string>(saved?.fromS ?? '');
  let toS = $state<string>(saved?.toS ?? '');
  let exact: { fromS: string; toS: string; from: number | null; to: number | null } = saved?.exact ?? { fromS: '', toS: '', from: null, to: null };
  let host = $state<string>(saved?.host ?? '');
  let minLevel = $state<number>(saved?.minLevel ?? 2);
  let sort = $state<'time' | 'level'>(saved?.sort ?? 'time');
  let preset = $state<{ label: string; alertIds?: number[]; uids?: number[] } | null>(saved?.preset ?? null);
  let columns = $state<string[]>(saved?.columns ?? []);
  let showFields = $state<boolean>(saved?.showFields ?? true);

  let rows: any[] = $state([]);
  let total = $state(0);
  let took = $state(0);
  let warnings: string[] = $state([]);
  let rewritten = $state('');
  let loading = $state(false);
  let offset = 0;
  let selected = $state<number | null>(null);
  let hist: any = $state(null);
  let histLoading = $state(false);
  let stats: any = $state(null);
  let allFields: string[] = $state([]);
  let editing: { index: number | null } | null = $state(null);
  let openField: string | null = $state(null);
  let fieldQ = $state('');

  // a drill-down from another page, or filters it sent, configure this tab once
  {
    const p = untrack(() => tabRef?.params ?? {});
    if (p.drill) {
      const d = p.drill;
      kind = d.tab;
      query = d.query ?? '';
      filters = [];
      preset = d.alertIds || d.uids ? { label: d.label, alertIds: d.alertIds, uids: d.uids } : null;
      if (d.alertIds || d.uids || d.query?.includes('level:')) minLevel = 0; // every detection behind what was clicked
      host = d.host ?? '';
      setRange(d.from ?? null, d.to ?? null);
      delete p.drill;
    } else if (p.filters) {
      filters = p.filters;
      kind = 'events';
      minLevel = 0;
      delete p.filters;
    } else if (!saved && hasRange()) {
      setRange(shared.range.from, shared.range.to);
    }
  }

  function setRange(a: number | null, b: number | null) {
    fromS = a != null ? fmtTs(a, prefs.tz).replace(/ (UTC|[+-]\d\d:\d\d)$/, '') : '';
    toS = b != null ? fmtTs(b, prefs.tz).replace(/ (UTC|[+-]\d\d:\d\d)$/, '') : '';
    // keep microsecond precision unless the analyst edits the text
    exact = { fromS, toS, from: a, to: b };
  }
  function times(): { from: number | null; to: number | null } | null {
    const from = fromS ? (fromS === exact.fromS && exact.from !== null ? exact.from : parseTs(fromS, prefs.tz)) : null;
    let to = toS ? (toS === exact.toS && exact.to !== null ? exact.to : parseTs(toS, prefs.tz)) : null;
    // a typed end time includes the whole last millisecond / second / minute shown
    if (to !== null && !(toS === exact.toS && exact.to !== null)) to += /\.\d{3}$/.test(toS) ? 999 : /:\d\d:\d\d$/.test(toS) ? 999_999 : 59_999_999;
    if ((fromS && from === null) || (toS && to === null)) return null;
    return { from, to };
  }
  const active = (fs: SearchFilter[]) => fs.filter((f) => !f.disabled);

  function persist() {
    if (!tabRef) return;
    tabRef.params.search = JSON.parse(JSON.stringify({ kind, query, filters, fromS, toS, exact, host, minLevel, sort, preset, columns, showFields }));
    const what = query.trim() || (filters[0] ? filterText(filters[0]) : '') || preset?.label || (kind === 'alerts' ? 'detections' : 'raw events');
    tabRef.title = `Search: ${clip(what, 40)}`;
  }

  /** the search has no answer (an antivirus cut it out, an error) */
  let failed = $state<Failure | null>(null);
  let seq = 0;
  async function run(more = false) {
    // Each run owns its offset; a newer run makes older in-flight results stale (they are dropped).
    const tm = times();
    if (!tm) {
      toast('Time format: YYYY-MM-DD HH:MM[:SS]', 'error');
      return; // before the number: a search on its way goes on, and "searching…" ends with it
    }
    const my = ++seq;
    const off = more ? offset : 0;
    const { from, to } = tm;
    loading = true;
    failed = null;
    if (!more) persist();
    const q = query.trim();
    const fl = active(filters);
    try {
      let res: any;
      const k = kind;
      if (k === 'alerts') {
        if (preset?.uids && !preset.alertIds) {
          // detections on the given events
          const ev: any = await call('events.search', { kind: 'alert', uids: preset.uids.slice(0, 1000), query: q, filters: fl, from_ts: from, to_ts: to, limit: 1000 });
          const ids = ev.hits.map((h: any) => h.alert_id);
          res = ids.length ? await call('alerts.list', { ids, query: '', from_ts: from, to_ts: to, min_level: minLevel, host, limit: PAGE, offset: off, sort }) : { total: 0, rows: [] };
        } else {
          res = await call('alerts.list', { query: q, filters: fl, from_ts: from, to_ts: to, min_level: minLevel, host, ids: preset?.alertIds, limit: PAGE, offset: off, sort });
        }
      } else if (preset?.alertIds && !preset.uids) {
        // raw events behind the given detections
        const a: any = await call('alerts.list', { ids: preset.alertIds, limit: 5000 });
        const uids = a.rows.map((r: any) => r.uid).filter((u: any) => u);
        res = uids.length ? await call('events.search', { kind: 'event', query: q, filters: fl, uids, from_ts: from, to_ts: to, limit: PAGE, offset: off, include_raw: true }) : { total: 0, hits: [], took_ms: 0, warnings: [] };
      } else {
        res = await call('events.search', { kind: 'event', query: q, filters: fl, from_ts: from, to_ts: to, hosts: host ? [host] : [], uids: preset?.uids?.slice(0, 5000) ?? [], limit: PAGE, offset: off, desc: false, include_raw: true });
      }
      if (my !== seq || k !== kind) return; // superseded by a newer search
      took = res.took_ms ?? 0;
      warnings = (res.warnings ?? []).map(String);
      total = res.total;
      const got = k === 'alerts' ? res.rows : res.hits;
      // event fields once per row, before the rows become page state
      if (k === 'events') for (const r of got) { r.__f = eventFields(r.raw); delete r.raw; }
      rows = more ? [...rows, ...got] : got;
      offset = off + PAGE;
    } catch (e) {
      if (my !== seq) return;
      if (more) toast(String(e), 'error'); // what is listed already is right
      else {
        // the events of the search before would pass for those of this one
        failed = failure(e);
        rows = [];
        total = 0;
        took = 0;
        hist = null;
        stats = null;
      }
      loading = false;
      return;
    }
    if (my === seq) loading = false;
    if (!more && my === seq) side(my, from, to);
  }

  // histogram, field overview and what the query became: after the list, so the list comes first
  async function side(my: number, from: number | null, to: number | null) {
    const q = query.trim();
    const base: any = { kind: kind === 'alerts' ? 'alert' : 'event', query: q, filters: active(filters), from_ts: from, to_ts: to, hosts: host ? [host] : [], uids: kind === 'events' ? (preset?.uids?.slice(0, 5000) ?? []) : [] };
    if (kind === 'alerts' && minLevel > 0) base.min_level = minLevel;
    const presetOnly = !!preset?.alertIds; // the histogram of an id list is not worth a second query here
    histLoading = true;
    try {
      const [h, s, x] = await Promise.all([
        presetOnly ? Promise.resolve(null) : loadData('search.histogram', { ...base, bins: 120 }),
        presetOnly ? Promise.resolve(null) : loadData('search.field_stats', { ...base, sample: 400, top: 8 }),
        q ? loadData('search.explain', { query: q }) : Promise.resolve(null),
      ]);
      if (my !== seq) return;
      hist = h;
      stats = s;
      const norm = (v: string) => v.replace(/\s+/g, ' ').trim();
      rewritten = x && norm(x.rewritten) !== norm(q) ? x.rewritten : '';
    } catch {
      /* the list is what matters; the overview stays as it was */
    }
    if (my === seq) histLoading = false;
  }

  $effect(() => {
    // first visit of the tab, and again when an analysis changes the data
    void app.dataVersion;
    untrack(() => run());
  });
  $effect(() => {
    // field names for the filter builder (once per case)
    loadData('search.fields').then((f: any) => (allFields = [...(f.core ?? []), ...(f.data ?? [])])).catch(() => {});
  });
  // filters sent to this tab (right-click "include", ＋/－ in its detail panel)
  $effect(() => {
    const n = tabRef?.inbox.length ?? 0;
    if (!n || !tabRef) return;
    untrack(() => {
      const msgs = tabRef.inbox.splice(0);
      let changed = false;
      for (const m of msgs) {
        const f = m.filter;
        if (!f) continue;
        if (!filters.some((x) => x.field === f.field && x.value === f.value && x.op === f.op && x.negate === f.negate)) {
          // the opposite filter on the same value is replaced (include -> exclude)
          filters = [...filters.filter((x) => !(x.field === f.field && x.value === f.value && x.op === f.op)), f];
          changed = true;
        }
      }
      if (changed) run();
    });
  });

  function rowClick(r: any) {
    if (kind === 'alerts') { selected = r.id; openDetail({ type: 'alert', id: r.id }); }
    else { selected = r.uid; openDetail({ type: 'event', uid: r.uid }); }
  }
  function saveFilter(f: SearchFilter) {
    if (editing?.index !== null && editing?.index !== undefined) filters[editing.index] = f;
    else filters = [...filters, f];
    editing = null;
    run();
  }
  function include(field: string, value: string, negate: boolean) {
    filters = [...filters.filter((x) => !(x.field === field && x.value === value && x.op === 'is')), { field, op: 'is', value, negate }];
    run();
  }
  function toggleColumn(f: string) {
    columns = columns.includes(f) ? columns.filter((c) => c !== f) : [...columns, f];
    persist();
  }
  const statsFields = $derived(((stats?.fields ?? []) as any[]).filter((f) => !fieldQ.trim() || f.field.toLowerCase().includes(fieldQ.trim().toLowerCase())));
  const valueSugg = $derived(Object.fromEntries(((stats?.fields ?? []) as any[]).map((f) => [f.field, f.top]))) as Record<string, { value: string; n: number }[]>;
  const builderFields = $derived([...((stats?.fields ?? []) as any[]).map((f) => f.field), ...allFields]);
  const evf = (r: any): Record<string, string> => r.__f ?? {};
  const summaryPairs = (r: any): [string, string][] => {
    const f = evf(r);
    return Object.entries(f).filter(([k]) => !['EventID', 'Channel', 'Computer'].includes(k) && !columns.includes(k)).slice(0, 14) as [string, string][];
  };
  const shortChannel = (c: string) => String(c ?? '').replace(/^Microsoft-Windows-/, '');
  const examples = ['EventID:4625', 'mimikatz', 'EventID:4624 AND LogonType:3', 'C:\\Windows\\Temp', 'host:DC01 AND level:high', 'powershell -enc', 'NOT EventID:4624'];
</script>

<div class="search">
  <div class="row top">
    <h2>Raw events</h2>
    <span class="mut small">every record of the log files, also those without a detection</span>
    <div class="spacer"></div>
    <span class="mut small" role="status">{loading ? 'searching…' : failed ? 'no answer' : `${fmtNum(total)} ${kind === 'alerts' ? 'detections' : 'events'}${took ? ` · ${took} ms` : ''}`}</span>
  </div>

  <div class="row">
    <input class="grow qb mono" type="search" bind:value={query} placeholder="Free text and/or field:value, e.g.  mimikatz   EventID:4625   TargetUserName:admin   C:\Windows\Temp   (press / to focus)" onkeydown={(e) => e.key === 'Enter' && run()} aria-label="Query" title="Free text and Field:value in any combination; field names in any letter case; AND / OR / NOT, quotes for phrases, -word searches the text '-word', -Field:value excludes. Windows paths and backslashes work as typed." />
    <button class="btn primary" onclick={() => run()}>Search</button>
  </div>
  {#if rewritten}<div class="mut small mono" title="What the query bar sent to the index (field names resolved, paths quoted)">searched as: {rewritten}</div>{/if}

  <div class="row filters">
    {#each filters as f, i}
      <span class="pill mono" class:neg={f.negate} class:off={f.disabled} role="group" aria-label="Filter {filterText(f)}">
        <button class="ptext" title="Edit this filter" onclick={() => (editing = { index: i })}>{f.negate && f.op === 'is' ? 'NOT ' : ''}{filterText({ ...f, negate: f.op === 'is' ? false : f.negate })}</button>
        <button class="pbtn" title={f.negate ? 'Include instead' : 'Exclude instead'} aria-label="Invert filter" onclick={() => { f.negate = !f.negate; run(); }}>±</button>
        <button class="pbtn" title={f.disabled ? 'Enable' : 'Disable (keep it, do not apply)'} aria-label="Toggle filter" onclick={() => { f.disabled = !f.disabled; run(); }}>{f.disabled ? '○' : '●'}</button>
        <button class="pbtn" title="Remove" aria-label="Remove filter" onclick={() => { filters.splice(i, 1); run(); }}>✕</button>
      </span>
    {/each}
    {#if preset}<span class="chip" title="Opened from another page">📌 {clip(preset.label, 70)}<button aria-label="Remove preset" onclick={() => { preset = null; run(); }}>✕</button></span>{/if}
    <div class="addwrap">
      <button class="btn small" onclick={() => (editing = editing ? null : { index: null })} title="Build a filter: field, operator (is, contains, exists, one of, between) and value">＋ Add filter</button>
      {#if editing}
        <FilterEditor initial={editing.index !== null ? filters[editing.index] : null} fields={builderFields} values={valueSugg} onsave={saveFilter} oncancel={() => (editing = null)} />
      {/if}
    </div>
    {#if filters.length}<button class="btn small ghost" onclick={() => { filters = []; run(); }}>Clear filters</button>{/if}
  </div>

  <div class="row small">
    <label class="inline" title="Start of this tab's time range ({prefs.tz === 'utc' ? 'UTC' : 'local time'})">From <input type="text" bind:value={fromS} placeholder="YYYY-MM-DD HH:MM:SS" style="width:170px" onkeydown={(e) => e.key === 'Enter' && run()} /></label>
    <label class="inline">To <input type="text" bind:value={toS} placeholder="YYYY-MM-DD HH:MM:SS" style="width:170px" onkeydown={(e) => e.key === 'Enter' && run()} /></label>
    <span class="mut">({prefs.tz === 'utc' ? 'UTC' : 'local'})</span>
    <button class="btn small" onclick={() => { setRange(null, null); run(); }} title="Search the whole case">Whole case</button>
    <button class="btn small" disabled={!hasRange()} onclick={() => { setRange(shared.range.from, shared.range.to); run(); }} title="Use the range selected on the timeline">Timeline selection</button>
    <label class="inline">Host <input type="text" bind:value={host} placeholder="any" style="width:120px" onkeydown={(e) => e.key === 'Enter' && run()} /></label>
    {#if kind === 'alerts'}
      <label class="inline" title="Hide detections below this severity">Min severity <select bind:value={minLevel} onchange={() => run()}><option value={0}>any</option>{#each [1, 2, 3, 4, 5] as n}<option value={n}>{SEV[n].name}</option>{/each}</select></label>
      <label class="inline" title="Order of the detection list">Sort <select bind:value={sort} onchange={() => run()}><option value="time">by time</option><option value="level">by severity, then time</option></select></label>
    {/if}
    <div class="spacer"></div>
    <button class="btn small ghost" onclick={() => (showFields = !showFields)} title="Show or hide the fields of the results">{showFields ? '◧ Hide fields' : '◨ Fields'}</button>
    <button class="btn small ghost" onclick={() => { query = ''; filters = []; preset = null; setRange(null, null); host = ''; minLevel = 0; sort = 'time'; run(); }}>Clear all</button>
  </div>
  {#if warnings.length}<div class="banner small">Part of the query was not understood and was ignored: {warnings.join('; ')}</div>{/if}
  {#if !query && !filters.length && !preset}<div class="mut small ex">Try: {#each examples as ex}<button class="btn small ghost mono" onclick={() => { query = ex; run(); }}>{ex}</button>{/each}</div>{/if}

  {#if failed}<NoAnswer {failed} onretry={() => run()} />{/if}
  <SearchHistogram data={hist} loading={histLoading} onrange={(a, b) => { setRange(a, b); run(); }} />

  <div class="body" class:nofields={!showFields}>
    {#if showFields}
      <aside class="fields" aria-label="Fields of the results">
        <div class="row fh"><b class="grow small">Fields</b>{#if stats}<span class="mut small" title="Counted over the newest {stats.sampled} results">{stats.sampled} sampled</span>{/if}</div>
        <input type="search" class="ff" bind:value={fieldQ} placeholder="Filter field names" aria-label="Filter field names" />
        <div class="flist">
          {#each statsFields as f (f.field)}
            <div class="fld" class:open={openField === f.field}>
              <button class="fname mono" onclick={() => (openField = openField === f.field ? null : f.field)} title="{f.field}: in {f.present} of {stats.sampled} sampled results, {f.distinct} different value(s)">
                <span class="nm">{f.field}</span><span class="pct" style="--p:{Math.round((100 * f.present) / Math.max(1, stats.sampled))}%"></span>
              </button>
              {#if openField === f.field}
                <div class="vals">
                  {#each f.top as v}
                    <div class="val" role="row" tabindex="-1" oncontextmenu={(e) => valueMenu(e, f.field, v.value)}>
                      <span class="vv mono" title={v.value}>{v.value}</span>
                      <span class="vn mut">{Math.round((100 * v.n) / Math.max(1, stats.sampled))}%</span>
                      <button class="fb" title="Include: {f.field} is this value" aria-label="Include {v.value}" onclick={() => include(f.field, v.value, false)}>＋</button>
                      <button class="fb" title="Exclude: {f.field} is not this value" aria-label="Exclude {v.value}" onclick={() => include(f.field, v.value, true)}>－</button>
                    </div>
                  {/each}
                  <div class="row vact">
                    <button class="btn small ghost" onclick={() => { editing = { index: null }; }} title="Build a filter on this field">Filter…</button>
                    {#if kind === 'events'}<button class="btn small ghost" onclick={() => toggleColumn(f.field)}>{columns.includes(f.field) ? 'Remove column' : 'Add as column'}</button>{/if}
                  </div>
                </div>
              {/if}
            </div>
          {:else}
            <div class="mut small" style="padding:6px">{histLoading ? 'Reading fields…' : 'No fields.'}</div>
          {/each}
        </div>
      </aside>
    {/if}

    <div class="results" class:stale={loading}>
      {#if kind === 'alerts'}
        <table class="grid res">
          <colgroup><col style="width:204px" /><col style="width:150px" /><col style="width:96px" /><col style="width:24%" /><col style="width:110px" /><col style="width:110px" /><col /></colgroup>
          <thead><tr><th>Time ({prefs.tz === 'utc' ? 'UTC' : 'local'})</th><th>Host</th><th>Severity</th><th>Rule (Hayabusa)</th><th>ATT&amp;CK</th><th>Event</th><th>Details <span class="mut">(right-click a value)</span></th></tr></thead>
          <tbody>
            {#each rows as r, i (r.id ?? 'row' + i)}
              <tr class="click" class:selected={selected === r.id} onclick={() => rowClick(r)}>
                <td class="mono small cut" title={fmtTs(r.ts, prefs.tz)}>{fmtTs(r.ts, prefs.tz)}</td>
                <td class="mono cut" title={r.host} oncontextmenu={(e) => valueMenu(e, 'host', r.host)}>{r.host}</td>
                <td oncontextmenu={(e) => valueMenu(e, 'level', ['', 'informational', 'low', 'medium', 'high', 'critical'][r.level_num] ?? '')}><Sev level={r.level_num} /></td>
                <td class="wrap2" title={r.rule_title} oncontextmenu={(e) => valueMenu(e, 'rule', r.rule_title)}>{r.rule_title}{#if r.is_correlation} <span class="chip small" title="Correlation rule over several events">correlation</span>{/if}{#if r.tag} <span class="chip {r.tag === 'suspicious' ? 'tag-suspicious' : r.tag === 'benign' ? 'tag-benign' : 'tag-review'}">{r.tag}</span>{/if}</td>
                <td class="mono small cut" title={parseJsonArr(r.mitre_tags).join(' ')}>{parseJsonArr(r.mitre_tags).join(' ')}</td>
                <td class="small cut" title="{r.channel} {r.event_id} · record {r.record_id ?? '—'}" oncontextmenu={(e) => valueMenu(e, 'EventID', r.event_id)}>{r.event_id} <span class="mut">#{r.record_id ?? '—'}</span></td>
                <td class="small pairs">{#each detailPairs(r.details).slice(0, 12) as [k, v]}<span class="pair" role="button" tabindex="-1" oncontextmenu={(e) => valueMenu(e, k, v)} title="{k}: {v} · right click: include / exclude"><span class="k">{k}:</span> {clip(v, 120)}</span>{/each}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {:else}
        <table class="grid res">
          <colgroup><col style="width:204px" /><col style="width:140px" /><col style="width:150px" /><col style="width:64px" />{#each columns as _c}<col style="width:160px" />{/each}<col /></colgroup>
          <thead><tr><th>Time ({prefs.tz === 'utc' ? 'UTC' : 'local'})</th><th>Host</th><th>Channel</th><th>Event ID</th>
            {#each columns as c}<th class="mono" title={c}>{c} <button class="colx" aria-label="Remove column {c}" onclick={() => toggleColumn(c)}>✕</button></th>{/each}
            <th>Event data <span class="mut">(right-click a value)</span></th></tr></thead>
          <tbody>
            {#each rows as r, i (r.uid + ':' + i)}
              <tr class="click" class:selected={selected === r.uid} onclick={() => rowClick(r)}>
                <td class="mono small cut" title={fmtTs(r.ts, prefs.tz)}>{fmtTs(r.ts, prefs.tz)}</td>
                <td class="mono cut" title={r.host} oncontextmenu={(e) => valueMenu(e, 'host', r.host)}>{r.host}</td>
                <td class="small cut" title={r.channel} oncontextmenu={(e) => valueMenu(e, 'channel', r.channel)}>{shortChannel(r.channel)}</td>
                <td oncontextmenu={(e) => valueMenu(e, 'EventID', r.event_id)} title="Right click: include / exclude Event ID {r.event_id}">{r.event_id}</td>
                {#each columns as c}{@const v = evf(r)[c] ?? ''}<td class="mono small cut" title={v} oncontextmenu={(e) => valueMenu(e, c, v)}>{v}</td>{/each}
                <td class="small pairs">{#each summaryPairs(r) as [k, v]}<span class="pair" role="button" tabindex="-1" oncontextmenu={(e) => valueMenu(e, k, v)} title="{k}: {v} · right click: include / exclude"><span class="k">{k}:</span> {clip(v, 140)}</span>{/each}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
      {#if rows.length === 0 && !loading && !failed}<div class="empty">Nothing matches.{#if kind === 'alerts' && minLevel > 0} Detections below "{SEV[minLevel].name}" are hidden (Min severity).{/if}</div>{/if}
      {#if rows.length < total}<div class="row" style="padding:8px"><button class="btn" onclick={() => run(true)} disabled={loading}>Load more ({fmtNum(total - rows.length)} remaining)</button>
        {#if kind === 'events'}<button class="btn ghost small" onclick={() => go('export')}>Export…</button>{/if}</div>{/if}
    </div>
  </div>
</div>

<style>
  .search { display: flex; flex-direction: column; gap: 7px; min-height: 0; height: 100%; }
  .search > * { flex: none; }
  .top { gap: 10px; }
  .qb { font-size: 13px; padding: 6px 10px; }
  .filters { gap: 6px; }
  .pill { display: inline-flex; align-items: center; border: 1px solid var(--accent); border-radius: 13px; background: var(--sel); font-size: 12px; overflow: hidden; max-width: 100%; }
  .pill.neg { border-color: #c43c5c; background: var(--err-bg); }
  .pill.off { opacity: .5; text-decoration: line-through; }
  .ptext { background: none; border: 0; padding: 2px 6px 2px 10px; cursor: pointer; color: var(--fg); max-width: 520px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .pbtn { background: none; border: 0; border-left: 1px solid var(--line2); padding: 2px 6px; cursor: pointer; color: var(--fg2); }
  .pbtn:hover, .ptext:hover { background: var(--hover); }
  .addwrap { position: relative; }
  .ex { display: flex; flex-wrap: wrap; gap: 2px; align-items: center; }
  .body { flex: 1 1 auto; min-height: 0; display: grid; grid-template-columns: 230px minmax(0, 1fr); gap: 8px; }
  .body.nofields { grid-template-columns: minmax(0, 1fr); }
  .fields { display: flex; flex-direction: column; min-height: 0; border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel); }
  .fh { padding: 6px 8px 2px; }
  .ff { margin: 4px 6px; }
  .flist { overflow: auto; min-height: 0; flex: 1; padding: 0 4px 6px; }
  .fname { display: grid; grid-template-columns: minmax(0, 1fr) 36px; gap: 6px; align-items: center; width: 100%; text-align: left; background: none; border: 0; padding: 3px 4px; cursor: pointer; border-radius: 4px; font-size: 12px; }
  .fname:hover, .fld.open .fname { background: var(--hover); }
  .nm { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .pct { height: 5px; border-radius: 3px; background: linear-gradient(to right, var(--accent) var(--p), var(--line2) var(--p)); }
  .vals { padding: 2px 2px 6px 8px; border-left: 2px solid var(--accent); margin: 2px 0 4px 4px; }
  .val { display: grid; grid-template-columns: minmax(0, 1fr) auto auto auto; gap: 4px; align-items: center; font-size: 12px; padding: 1px 0; }
  .val:hover { background: var(--hover); }
  .vv { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .vn { font-size: 11px; }
  .fb { background: var(--panel2); border: 1px solid var(--line2); border-radius: 3px; cursor: pointer; font-size: 11px; padding: 0 4px; line-height: 16px; }
  .vact { margin-top: 3px; gap: 2px; }
  .results { min-height: 0; min-width: 0; overflow: auto; border: 1px solid var(--line); border-radius: var(--radius); background: var(--panel); }
  .results.stale { opacity: .6; }
  table.res { table-layout: fixed; width: 100%; }
  /* one value per cell, cut with … instead of spilling over the next column */
  .cut { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .wrap2 { overflow-wrap: anywhere; }
  .pairs { overflow-wrap: anywhere; line-height: 1.5; }
  .pair { display: inline; margin-right: 10px; border-radius: 3px; padding: 0 2px; }
  .pair:hover { background: var(--sel); }
  .pair .k { color: var(--mut); }
  .colx { background: none; border: 0; color: var(--mut); cursor: pointer; font-size: 10px; padding: 0 2px; }
  th { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>
