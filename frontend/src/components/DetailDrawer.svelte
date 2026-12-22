<script lang="ts">
  import { call } from '../lib/api';
  import { app, drill, openDetail, toast, useTab, addFilter, go, prefs } from '../lib/state.svelte';
  import { fmtTs, parseJsonArr, sev, fmtDur, tacticName, jsonOr, threatName } from '../lib/format';
  import Sev from './Sev.svelte';
  import JsonTree from './JsonTree.svelte';
  import Annotate from './Annotate.svelte';
  import AlertMarks from './AlertMarks.svelte';

  // the detail panel of the tab it is in
  const tab = useTab()!;
  let data: any = $state(null);
  let loading = $state(false);
  let err = $state('');
  // Hayabusa's own output line for the open detection, read back from its output file and hash-checked
  let raw: any = $state(null);

  $effect(() => {
    const d = tab.detail;
    void app.dataVersion;
    if (!d) return;
    data = null; // never render one detail's data with another detail's template
    raw = null;
    load(d);
  });
  async function showRaw(id: number) {
    try {
      raw = await call('alert.raw', { id });
    } catch (e) {
      toast(String(e), 'error');
    }
  }

  async function load(d: any) {
    loading = true;
    err = '';
    let r: any = null;
    try {
      if (d.type === 'alert') r = await call('alert.get', { id: d.id });
      else if (d.type === 'event') r = await call('event.get', { uid: d.uid });
      else if (d.type === 'entity') r = await call('entity.get', { id: d.id });
      else if (d.type === 'link') r = { links: await call('link.get', { ids: d.ids }) };
      else if (d.type === 'process') r = await call('process.detail', { pkey: d.pkey });
      else if (d.type === 'anomaly') r = { anomaly: await call('anomaly.get', { id: d.id }) };
    } catch (e) {
      if (tab.detail === d) err = String(e);
    }
    // a slower response for a detail the analyst already left is discarded
    if (tab.detail !== d) return;
    if (r) r.__for = d;
    data = r;
    loading = false;
  }
  // ＋ / － on a value: narrows the search of this tab, or opens a new Search tab from any other page
  function filter(field: string, value: string, exclude: boolean) {
    addFilter({ field, op: 'is', value, negate: exclude });
  }
  function entityQuery(e: any): string {
    const q = (s: string) => `"${String(s).replace(/"/g, '\\"')}"`;
    switch (e.kind) {
      case 'ip': return `ip:${q(e.key)}`;
      case 'user': return `user:${q(e.label)}`;
      case 'host': return `host:${q(e.key)}`;
      case 'logon': {
        const [h, id] = String(e.key).split(':');
        return `host:${q(h)} AND (TargetLogonId:${q(id)} OR SubjectLogonId:${q(id)} OR LogonId:${q(id)})`;
      }
      default: return q(e.label);
    }
  }
  const title = $derived.by(() => {
    const d = tab.detail;
    if (!d) return '';
    return { alert: 'Detection', event: 'Raw event', entity: 'Entity', link: 'Analyst-view link', process: 'Process', anomaly: 'Baseline anomaly' }[d.type];
  });
</script>

<aside class="drawer" aria-label="Details">
  <div class="head">
    <h2>{title}</h2>
    <div class="spacer"></div>
    <button class="btn small" onclick={() => (tab.detail = null)} title="Close [Esc]" aria-label="Close details">✕</button>
  </div>
  <div class="body">
    {#if err}
      <div class="banner err">{err}</div>
    {:else if !data || data.__for !== tab.detail}
      <div class="empty">Loading…</div>
    {:else if data && data.__for === tab.detail && tab.detail?.type === 'alert'}
      {@const a = data.alert}
      {@const r = data.rule}
      <div class="row"><Sev level={a.level_num} /><b class="grow">{a.rule_title}</b></div>
      <div class="mut small" style="margin:4px 0 10px">{fmtTs(a.ts, prefs.tz)} · {a.host} {a.computer && a.computer !== a.host ? `(${a.computer})` : ''}</div>
      {#if a.is_correlation}
        <div class="banner" style="margin-bottom:8px">Hayabusa correlation rule. It has no single source record; it fired over several events (Hayabusa reports the start of the window). Candidate contributing detections are listed below. They are Hayabusa detections of the referenced rules, filtered by this tool to the correlation's time window and group-by values.</div>
      {/if}
      <h3>Detected by Hayabusa</h3>
      <div class="kv small">
        <div>Rule</div><div>{a.rule_title}</div>
        {#if threatName(a.details, a.all_fields)}<div>Threat name</div><div class="mono"><b class="bad-text">{threatName(a.details, a.all_fields)}</b></div>{/if}
        <div>Rule ID</div><div class="mono">{a.rule_id}</div>
        <div>Rule version</div><div title="Sigma rules have no version number; the rule's modified date and the SHA-256 of the exact rule file identify the version used.">modified {a.rule_modified || r?.modified || 'n/a'} · status {a.rule_status || r?.status} · file SHA-256 <span class="mono">{r?.sha256?.slice(0, 16) ?? 'n/a'}…</span></div>
        <div>Rule file</div><div class="mono">{r?.rule_path ?? a.rule_file}</div>
        <div>Severity</div><div>{a.level}</div>
        <div>ATT&amp;CK tactics</div><div title="As reported by Hayabusa: {parseJsonArr(a.mitre_tactics).join(', ')}">{parseJsonArr(a.mitre_tactics).map(tacticName).join(', ') || '—'}</div>
        <div>ATT&amp;CK techniques</div><div class="mono">{parseJsonArr(a.mitre_tags).join(', ') || '—'}</div>
        <div>Other tags</div><div class="mono small">{parseJsonArr(a.other_tags).join(', ') || '—'}</div>
        <div>Author</div><div>{a.rule_author}</div>
        <div>Source</div><div>{a.channel} {a.event_id} · record {a.record_id ?? '—'}</div>
        <div>EVTX file</div><div class="mono small">{a.evtx_file}</div>
        <div>Hayabusa output</div><div class="mono small" title="SHA-256 of the exact Hayabusa JSONL line this alert came from">run {data.hayabusa_run?.id} · line SHA-256 {a.raw_sha256?.slice(0, 16)}…
          {#if !raw}<button class="btn small ghost" onclick={() => showRaw(a.id)} title="Read this detection's line back from Hayabusa's output file and check it against the SHA-256">Show line</button>{/if}</div>
      </div>
      {#if raw}
        {#if raw.line}
          <div class="small" style="margin-top:6px">
            {#if raw.verified}<span class="ok-text">✓ SHA-256 matches</span>{:else}<span class="bad-text">✕ SHA-256 does not match: the file was changed after the analysis</span>{/if}
            · from {raw.from}{#if raw.path}{' '}<span class="mono">{raw.path}</span>{` at byte ${raw.offset}`}{/if}
          </div>
          <pre class="rawline mono small">{raw.line}</pre>
        {:else}
          <div class="banner err small" style="margin-top:6px">Hayabusa's output line could not be read: the output file is missing from the case's hayabusa folder.</div>
        {/if}
      {/if}
      {#if r?.correlation && r.correlation !== 'null' && jsonOr<any>(r.correlation, null)?.note}
        <div class="banner small" style="margin-top:6px">{jsonOr<any>(r.correlation, null).note}</div>
      {/if}

      {#if !a.is_correlation}
        <h3 style="margin-top:12px">Matched fields</h3>
        <p class="mut small">Fields named in the rule's detection block, with this event's values. Hayabusa made the match; this table shows the evidence and does not re-run the rule.</p>
        {#if data.rule_fields?.length}
          <table class="grid small"><tbody>
            <tr><th>Field</th><th>Event value</th><th>Rule condition</th></tr>
            {#each data.rule_fields as f}
              <tr>
                <td class="mono">{f.field}</td>
                <td class="mono wrap">{f.event_value === null ? '(not in event)' : typeof f.event_value === 'object' ? JSON.stringify(f.event_value) : String(f.event_value)}</td>
                <td class="mono wrap small">{f.rule_condition.selection}{f.rule_condition.modifiers.length ? ' |' + f.rule_condition.modifiers.join('|') : ''}: {JSON.stringify(f.rule_condition.values).slice(0, 300)}</td>
              </tr>
            {/each}
          </tbody></table>
        {:else}
          <div class="mut small">Rule file not available for field display.</div>
        {/if}
      {/if}

      <h3 style="margin-top:12px">Fields reported by Hayabusa</h3>
      {#if data.hayabusa_fields}
        <JsonTree value={data.hayabusa_fields} onfilter={filter} />
      {/if}

      {#if data.correlation_candidates?.length}
        <h3 style="margin-top:12px">Candidate contributing detections ({data.correlation_candidates.length})</h3>
        <table class="grid small"><tbody>
          {#each data.correlation_candidates as c}
            <tr class="click" onclick={() => openDetail({ type: 'alert', id: c.alert_ref })}><td>{fmtTs(c.ts, prefs.tz)}</td><td>{c.host}</td><td>{c.rule_title}</td><td>{c.event_id} #{c.record_id}</td></tr>
          {/each}
        </tbody></table>
        <button class="btn small" style="margin-top:4px" onclick={() => drill({ label: `Events behind correlation "${a.rule_title}"`, tab: 'events', uids: data.correlation_candidates.map((c: any) => c.uid).filter((u: number) => u) })}>Open these raw events in search</button>
      {/if}

      {#if r?.yaml}
        <details style="margin-top:12px"><summary>Sigma rule (YAML, as run by Hayabusa)</summary><pre class="json">{r.yaml}</pre></details>
      {/if}

      {#if data.event}
        <h3 style="margin-top:12px">Source event</h3>
        <div class="row">
          <button class="btn small" onclick={() => openDetail({ type: 'event', uid: a.uid })} title="Open the raw event behind this detection">Open raw event</button>
          <button class="btn small" onclick={() => drill({ label: `Raw event of "${a.rule_title}"`, tab: 'events', uids: [a.uid] })}>Show in search</button>
          <button class="btn small" onclick={() => drill({ label: `±5 min around ${a.host}`, tab: 'events', query: `host:${a.host}`, from: a.ts - 300e6, to: a.ts + 300e6 })} title="Raw events on the same host, 5 minutes either side">Events ±5 min on host</button>
        </div>
        <details style="margin-top:6px"><summary>Raw event JSON</summary><JsonTree value={data.event.raw} onfilter={filter} /></details>
      {:else if !a.is_correlation}
        <div class="banner err small">The raw event for this detection was not found in the index.</div>
      {/if}
      <AlertMarks row={a} />
    {:else if data && data.__for === tab.detail && tab.detail?.type === 'event'}
      {@const ev = data.event}
      {#if ev}
        <div class="row"><b class="grow">{ev.channel} · Event ID {ev.event_id}</b></div>
        <div class="mut small" style="margin:4px 0 10px">{fmtTs(ev.ts, prefs.tz)} · {ev.host} · record {ev.record_id}</div>
        <h3>Detections on this event ({data.alerts.length})</h3>
        {#if data.alerts.length === 0}<div class="mut small">No Hayabusa rule fired on this event.</div>{/if}
        {#each data.alerts as al}
          <button class="arow" onclick={() => openDetail({ type: 'alert', id: al.id })}><Sev level={al.level_num} /> {al.rule_title} <span class="mono mut small">{parseJsonArr(al.mitre_tags).join(' ')}</span></button>
        {/each}
        {#if data.links?.length}
          <h3 style="margin-top:10px">Analyst-view links using this event</h3>
          {#each data.links as l}
            <button class="arow" onclick={() => openDetail({ type: 'link', ids: [l.id] })}><span class="analyst">analyst-view</span> {l.label} <span class="mut small">({l.confidence})</span></button>
          {/each}
        {/if}
        <h3 style="margin-top:10px">Source file</h3>
        <div class="mono small">{data.file?.path}<br />SHA-256 {data.file?.sha256}</div>
        <h3 style="margin-top:10px">Event data</h3>
        <p class="mut small">Hover a value and use ＋ / － to filter the search for it.</p>
        <JsonTree value={ev.raw} onfilter={filter} />
        <Annotate kind="event" id={ev.uid} current={data.annotation} />
      {:else}
        <div class="banner err">Event not found.</div>
      {/if}
    {:else if data && data.__for === tab.detail && tab.detail?.type === 'entity'}
      {@const e = data.entity}
      {#if e}
        <div class="row"><span class="chip">{e.kind}</span><b class="grow mono">{e.label}</b>{#if e.max_level}<Sev level={e.max_level} />{/if}</div>
        <div class="kv small" style="margin-top:8px">
          <div>Key</div><div class="mono">{e.key}</div>
          <div>Seen</div><div>{fmtTs(e.first_ts, prefs.tz)} → {fmtTs(e.last_ts, prefs.tz)}</div>
          <div>Events</div><div>{e.count}</div>
          <div>Highest detection</div><div>{sev(e.max_level).name}</div>
        </div>
        <div class="row" style="margin-top:8px">
          <button class="btn small" onclick={() => drill({ label: `${e.kind} ${e.label}`, tab: 'alerts', query: entityQuery(e) })}>Detections involving it</button>
          <button class="btn small" onclick={() => drill({ label: `${e.kind} ${e.label}`, tab: 'events', query: entityQuery(e) })}>Raw events involving it</button>
          {#if e.kind === 'process'}<button class="btn small" onclick={() => openDetail({ type: 'process', pkey: e.key })}>Process details</button>{/if}
        </div>
        <Annotate kind="entity" id={e.id} current={data.annotation} />
      {/if}
    {:else if data && data.__for === tab.detail && tab.detail?.type === 'link'}
      <div class="banner small">Analyst-view links are relationships this tool inferred by joining event fields. They are not detections and not proof. Each one lists the exact condition and the events that produced it.</div>
      {#each data.links as l}
        <div class="panel" style="margin-top:8px">
          <div class="row"><span class="analyst">analyst-view link</span><b class="grow">{l.label}</b></div>
          <div class="kv small" style="margin-top:6px">
            <div>Time</div><div>{fmtTs(l.ts, prefs.tz)}</div>
            <div>From → to</div><div>{l.src_host} → {l.dst_host}</div>
            <div>Confidence</div><div>{l.confidence}</div>
            <div>Clock</div><div>{l.skew_dependent ? 'Depends on uncorrected clocks: pairs events from two hosts by time' : 'Not time-dependent, or both hosts have offsets set'}{l.delta_us !== null && l.delta_us !== undefined ? ` (observed Δ ${fmtDur(l.delta_us)})` : ''}</div>
            <div>Condition</div><div class="mono wrap">{l.condition}</div>
            <div>Backing detections</div><div>{parseJsonArr(l.backing_alert_ids).length ? parseJsonArr(l.backing_alert_ids).length + ' Hayabusa detection(s) on the evidence events' : 'none (no Hayabusa rule at level low or above fired on these events)'}</div>
          </div>
          <details><summary>Fields used</summary><pre class="json">{JSON.stringify(jsonOr<unknown>(l.fields, l.fields), null, 2)}</pre></details>
          <div class="row" style="margin-top:6px">
            <button class="btn small" onclick={() => drill({ label: `Evidence for: ${l.label}`, tab: 'events', uids: parseJsonArr(l.evidence).map(Number) })}>Open evidence events</button>
            {#if parseJsonArr(l.backing_alert_ids).length}
              <button class="btn small" onclick={() => drill({ label: `Detections behind: ${l.label}`, tab: 'alerts', alertIds: parseJsonArr(l.backing_alert_ids).map(Number) })}>Open backing detections</button>
            {/if}
          </div>
          <Annotate kind="link" id={l.id} current={null} />
        </div>
      {/each}
    {:else if data && data.__for === tab.detail && tab.detail?.type === 'process'}
      {@const p = data.process}
      {#if p}
        <div class="row"><b class="grow mono">{p.image?.split('\\').pop()}</b><span class="mut small">PID {p.pid}</span></div>
        <div class="kv small" style="margin-top:6px">
          <div>Image</div><div class="mono wrap">{p.image}</div>
          <div>Command line</div><div class="mono wrap">{p.cmdline}</div>
          <div>Started</div><div>{fmtTs(p.ts, prefs.tz)} on {p.host}</div>
          <div>User</div><div>{p.user ?? '—'} {p.integrity ? `(${p.integrity})` : ''}</div>
          <div>Logon ID</div><div class="mono">{p.logon_id ?? '—'}</div>
          <div>Process GUID</div><div class="mono">{p.guid ?? '(Security 4688: no GUID; parent matched by PID and time)'}</div>
          <div>Parent</div><div class="mono wrap">{data.parent ? data.parent.image : (p.parent_image ?? 'not recorded')}</div>
          <div>Hashes</div><div class="mono wrap small">{p.hashes ?? '—'}</div>
          <div>Source</div><div>{p.source}</div>
        </div>
        <h3 style="margin-top:10px">Detections ({data.alerts.length})</h3>
        {#each data.alerts as al}
          <button class="arow" onclick={() => openDetail({ type: 'alert', id: al.id })}><Sev level={al.level_num} /> {fmtTs(al.ts, prefs.tz, false)} {al.rule_title}</button>
        {/each}
        <h3 style="margin-top:10px">Network connections ({data.network.length})</h3>
        <table class="grid small"><tbody>
          {#each data.network.slice(0, 200) as n}
            <tr class="click" onclick={() => openDetail({ type: 'event', uid: n.uid })}><td>{fmtTs(n.ts, prefs.tz, false)}</td><td class="mono">{n.initiated === 'true' ? '→' : '←'} {n.dst_ip}:{n.dst_port}</td><td class="mono small">{n.dst_host ?? ''}</td></tr>
          {/each}
        </tbody></table>
        <h3 style="margin-top:10px">Children ({data.children.length})</h3>
        {#each data.children.slice(0, 100) as c}
          <button class="arow" onclick={() => openDetail({ type: 'process', pkey: c.pkey })}><span class="mono">{c.image?.split('\\').pop()}</span> <span class="mut small mono">{c.cmdline?.slice(0, 120)}</span></button>
        {/each}
        <div class="row" style="margin-top:8px">
          <button class="btn small" onclick={() => drill({ label: `Events of ${p.image?.split('\\').pop()} (${p.pid})`, tab: 'events', uids: data.event_uids })}>All events in search</button>
        </div>
        <Annotate kind="process" id={p.pkey} current={null} />
      {/if}
    {:else if data && data.__for === tab.detail && tab.detail?.type === 'anomaly'}
      {@const a = data.anomaly}
      {@const det = (() => { try { return JSON.parse(a.details ?? '{}'); } catch { return {}; } })()}
      {@const uids = parseJsonArr(a.uids).map(Number)}
      <div class="row"><Sev level={a.level_num} /><b class="grow">{a.rule_title}</b></div>
      <div class="banner small" style="margin-top:6px">Baseline anomaly ({a.rule_id}, {a.category}): computed by Hayabusa GUI from statistics over this case. Not a Hayabusa detection.</div>
      <p style="margin:8px 0">{a.description}</p>
      <div class="kv small">
        <div>Host</div><div class="mono">{a.host ?? '—'}</div>
        <div>When</div><div>{fmtTs(a.ts, prefs.tz)}</div>
        {#if a.first_ts && a.last_ts && a.last_ts !== a.first_ts}<div>Evidence span</div><div>{fmtTs(a.first_ts, prefs.tz, false)} → {fmtTs(a.last_ts, prefs.tz, false)}</div>{/if}
        <div>Entity</div><div class="mono wrap">{a.entity}</div>
        {#if a.score}<div>Observed / baseline</div><div>{Math.round(a.observed).toLocaleString()} vs median {Math.round(a.baseline).toLocaleString()} · robust z {Number(a.score).toFixed(1)}</div>{/if}
        <div>Rule</div><div>{a.rule?.description}</div>
      </div>
      <h3 style="margin-top:10px">Details</h3>
      <JsonTree value={det} onfilter={filter} />
      <div class="row" style="margin-top:8px">
        {#if uids.length}<button class="btn small primary" onclick={() => drill({ label: `${a.rule_id} on ${a.host ?? 'case'}: ${uids.length} evidence events`, tab: 'events', uids })}>Open {uids.length} evidence event(s)</button>{/if}
        {#if a.host}<button class="btn small" onclick={() => go('devices', { device: a.host }, { title: `Device: ${a.host}` })}>Open device</button>{/if}
      </div>
    {/if}
  </div>
</aside>

<style>
  .rawline { white-space: pre-wrap; word-break: break-all; max-height: 260px; overflow: auto; background: var(--panel2); border: 1px solid var(--line); border-radius: var(--radius); padding: 6px 8px; margin: 4px 0 0; }
  .ok-text { color: var(--ok-fg); }
  .bad-text { color: var(--err-fg); }
  .drawer { border-left: 1px solid var(--line); background: var(--bg2); display: flex; flex-direction: column; min-height: 0; min-width: 0; }
  .head { display: flex; align-items: center; padding: 8px 12px; border-bottom: 1px solid var(--line); }
  .body { overflow: auto; padding: 12px; min-height: 0; }
  .arow { display: flex; gap: 8px; align-items: center; width: 100%; text-align: left; background: none; border: 0; border-bottom: 1px solid var(--line); padding: 4px 2px; cursor: pointer; }
  .arow:hover { background: var(--hover); }
  h3 { margin-bottom: 4px; }
</style>
