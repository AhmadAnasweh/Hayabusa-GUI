<script lang="ts">
  import { untrack, tick } from 'svelte';
  import { call } from '../lib/api';
  import { app, drill, openDetail, toast, useTab, addFilter, go, prefs, caseHealth } from '../lib/state.svelte';
  import type { Detail } from '../lib/state.svelte';
  import { fmtTs, parseJsonArr, sev, fmtDur, tacticName, jsonOr, threatName, eventFields } from '../lib/format';
  import { allFields } from '../lib/keydata';
  import KeyData from './KeyData.svelte';
  import EventsNotice from './EventsNotice.svelte';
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

  /** the detail that was asked for last, and the answer on screen as text */
  let of: any = null;
  let text = '';
  let body: HTMLDivElement | undefined = $state();
  /** what the panel shows: the detail before stays until the next one is there, or the panel would flash at every step through a list */
  const shown: Detail = $derived(data?.__for ?? null);
  let late: ReturnType<typeof setTimeout> | undefined;
  $effect(() => () => clearTimeout(late));
  $effect(() => {
    const d = tab.detail;
    void app.dataVersion;
    if (!d) return;
    if (d !== of) {
      of = d;
      // but only for a moment: nobody should read the old one as the new one
      clearTimeout(late);
      late = setTimeout(() => { if (data?.__for !== tab.detail) data = null; }, 200);
    }
    // the same detail again (something changed in another window): it stays, with what is being read and typed in it, and only
    // takes over what is new
    untrack(() => load(d));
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
      if (tab.detail === d && data?.__for !== d) err = String(e); // what is shown already stays
    }
    // a slower response for a detail the analyst already left is discarded
    if (tab.detail !== d) return;
    loading = false;
    const t = JSON.stringify(r);
    if (data?.__for === d && (!r || t === text)) return;
    text = t;
    if (r) r.__for = d;
    const other = data?.__for !== d, inside = !!body?.contains(document.activeElement);
    data = r;
    if (!other) return;
    raw = null;
    await tick();
    if (!body) return;
    body.scrollTop = 0; // what happened is on top
    // a button in the details that led here is gone: the keys stay in the details
    if (inside && !body.contains(document.activeElement)) body.focus({ preventScroll: true });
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
  // Security 4688 gives the integrity level as a security identifier
  const INTEGRITY: Record<string, string> = { 'S-1-16-0': 'untrusted', 'S-1-16-4096': 'low', 'S-1-16-8192': 'medium', 'S-1-16-8448': 'medium plus', 'S-1-16-12288': 'high', 'S-1-16-16384': 'system', Low: 'low', Medium: 'medium', High: 'high', System: 'system' };
  // every field of the detection's event, for the facts on top
  const fields = $derived(data?.alert ? allFields(data.hayabusa_fields, data.alert.details, eventFields(data.event?.raw)) : new Map<string, string>());
  /** the detection's process in the tree, with its parents and children */
  function inTree(p: { pkey: string; host: string }) {
    go('process', { host: p.host, focus: p.pkey });
  }
  const title = $derived.by(() => {
    const d = shown ?? tab.detail;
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
  <!-- it can have the focus: after a click in it the arrow keys scroll it, everywhere else they go to the next detection -->
  <div class="body" bind:this={body} tabindex="-1">
    {#key shown}
    {#if err}
      <div class="banner err">{err}</div>
    {:else if !data}
      <div class="empty">Loading…</div>
    {:else if shown?.type === 'alert'}
      {@const a = data.alert}
      {@const r = data.rule}
      <div class="row"><Sev level={a.level_num} /><b class="grow">{a.rule_title}</b></div>
      <div class="mut small" style="margin:4px 0 10px">{fmtTs(a.ts, prefs.tz)} · {a.host} {a.computer && a.computer !== a.host ? `(${a.computer})` : ''}</div>
      {#if a.is_correlation}
        <div class="banner" style="margin-bottom:8px">Hayabusa correlation rule. It has no single source record; it fired over several events (Hayabusa reports the start of the window). Candidate contributing detections are listed below. They are Hayabusa detections of the referenced rules, filtered by this tool to the correlation's time window and group-by values.</div>
      {/if}
      <KeyData {fields} eventId={a.event_id} ruleFields={data.rule_fields} />

      <div class="row acts">
        {#if data.process}<button class="btn small" onclick={() => inTree(data.process)} title="The process {data.process.image?.split('\\').pop()} ({data.process.pid}) with its parents and children" data-testid="show-in-tree">Show in process tree</button>{/if}
        {#if data.event}
          <button class="btn small" onclick={() => openDetail({ type: 'event', uid: a.uid })} title="The event as it is in the log">Raw event</button>
          <button class="btn small" onclick={() => drill({ label: `±5 min around ${a.host}`, tab: 'events', query: `host:${a.host}`, from: a.ts - 300e6, to: a.ts + 300e6 })} title="Every event on {a.host}, 5 minutes before and after">±5 min on {a.host}</button>
          <button class="btn small" onclick={() => drill({ label: `Raw event of "${a.rule_title}"`, tab: 'events', uids: [a.uid] })} title="This event on the Search page">Show in search</button>
        {/if}
      </div>

      <AlertMarks row={a} />

      {#if data.hayabusa_fields}
        <details class="sec" open><summary><h3>All data of the event</h3></summary><JsonTree value={data.hayabusa_fields} onfilter={filter} /></details>
      {/if}

      {#if data.correlation_candidates?.length}
        <h3 class="sp">Candidate contributing detections ({data.correlation_candidates.length})</h3>
        <table class="grid small"><tbody>
          {#each data.correlation_candidates as c}
            <tr class="click" onclick={() => openDetail({ type: 'alert', id: c.alert_ref })}><td>{fmtTs(c.ts, prefs.tz)}</td><td>{c.host}</td><td>{c.rule_title}</td><td>{c.event_id} #{c.record_id}</td></tr>
          {/each}
        </tbody></table>
        <button class="btn small" style="margin-top:4px" onclick={() => drill({ label: `Events behind correlation "${a.rule_title}"`, tab: 'events', uids: data.correlation_candidates.map((c: any) => c.uid).filter((u: number) => u) })}>Open these raw events in search</button>
      {/if}

      {#if data.event}
        <details class="sec"><summary><h3>Raw event (JSON)</h3></summary><JsonTree value={data.event.raw} onfilter={filter} /></details>
      {:else if !a.is_correlation}
        {#if caseHealth()?.unread}<EventsNotice compact />{:else}
          <p class="mut small sp">The data above is what Hayabusa reported about the event. The raw event itself is not in this case{app.status?.case?.manifest?.inputs?.some((i: any) => String(i.kind).startsWith('hayabusa-')) ? ' (it was made from Hayabusa results, without the log files)' : ''}.</p>
        {/if}
      {/if}

      {#if !a.is_correlation}
        <details class="sec" open={!data.rule_fields?.length ? undefined : true}><summary><h3>Why the rule fired</h3></summary>
          {#if data.rule_fields?.length}
            <table class="grid small"><tbody>
              <tr><th>Field</th><th>Value in the event</th><th>The rule looks for</th></tr>
              {#each data.rule_fields as f}
                <tr>
                  <td class="mono">{f.field}</td>
                  <td class="mono wrap">{f.event_value === null ? '(not in event)' : typeof f.event_value === 'object' ? JSON.stringify(f.event_value) : String(f.event_value)}</td>
                  <td class="mono wrap small">{f.rule_condition.selection}{f.rule_condition.modifiers.length ? ' |' + f.rule_condition.modifiers.join('|') : ''}: {JSON.stringify(f.rule_condition.values).slice(0, 300)}</td>
                </tr>
              {/each}
            </tbody></table>
            <p class="mut small">The fields the rule names, with this event's values. Hayabusa made the match; this table does not run the rule again.</p>
          {:else}
            <div class="mut small">The rule file is not available for showing its fields.</div>
          {/if}
        </details>
      {/if}

      <details class="sec meta" data-testid="alert-meta"><summary><h3>About the alert: rule, file, evidence</h3></summary>
        <div class="kv small">
          <div>Rule</div><div>{a.rule_title}</div>
          <div>Severity</div><div>{a.level}</div>
          <div>ATT&amp;CK tactics</div><div title="As reported by Hayabusa: {parseJsonArr(a.mitre_tactics).join(', ')}">{parseJsonArr(a.mitre_tactics).map(tacticName).join(', ') || '—'}</div>
          <div>ATT&amp;CK techniques</div><div class="mono">{parseJsonArr(a.mitre_tags).join(', ') || '—'}</div>
          <div>Other tags</div><div class="mono small">{parseJsonArr(a.other_tags).join(', ') || '—'}</div>
          <div>Log</div><div>{a.channel} · event ID {a.event_id} · record {a.record_id ?? '—'}</div>
          <div>EVTX file</div><div class="mono small">{a.evtx_file}</div>
          <div>Rule ID</div><div class="mono">{a.rule_id}</div>
          <div>Rule file</div><div class="mono">{r?.rule_path ?? a.rule_file}</div>
          <div>Rule version</div><div title="Sigma rules have no version number; the rule's modified date and the SHA-256 of the exact rule file identify the version used.">modified {a.rule_modified || r?.modified || 'n/a'} · status {a.rule_status || r?.status} · file SHA-256 <span class="mono">{r?.sha256?.slice(0, 16) ?? 'n/a'}…</span></div>
          <div>Author</div><div>{a.rule_author}</div>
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
        {#if r?.yaml}
          <details style="margin-top:8px"><summary>Sigma rule (YAML, as run by Hayabusa)</summary><pre class="json">{r.yaml}</pre></details>
        {/if}
      </details>
    {:else if shown?.type === 'event'}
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
    {:else if shown?.type === 'entity'}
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
    {:else if shown?.type === 'link'}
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
          <Annotate kind="link" id={l.id} current={l.annotation} />
        </div>
      {/each}
    {:else if shown?.type === 'process'}
      {@const p = data.process}
      {#if p}
        <div class="row"><b class="grow mono">{p.image?.split('\\').pop()}</b><span class="mut small">PID {p.pid}</span></div>
        <div class="kv small" style="margin-top:6px">
          <div>Image</div><div class="mono wrap">{p.image}</div>
          <div>Command line</div><div class="mono wrap">{p.cmdline}</div>
          <div>Started</div><div>{fmtTs(p.ts, prefs.tz)} on {p.host}</div>
          <div>User</div><div>{p.user ?? '—'} {p.integrity ? `(${INTEGRITY[p.integrity] ?? p.integrity} integrity)` : ''}</div>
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
        <Annotate kind="process" id={p.pkey} current={data.annotation} />
      {/if}
    {:else if shown?.type === 'anomaly'}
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
    {/key}
  </div>
</aside>

<style>
  .rawline { white-space: pre-wrap; word-break: break-all; max-height: 260px; overflow: auto; background: var(--panel2); border: 1px solid var(--line); border-radius: var(--radius); padding: 6px 8px; margin: 4px 0 0; }
  .ok-text { color: var(--ok-fg); }
  .bad-text { color: var(--err-fg); }
  .drawer { border-left: 1px solid var(--line); background: color-mix(in srgb, var(--bg2) 92%, transparent); display: flex; flex-direction: column; min-height: 0; min-width: 0; }
  .head { display: flex; align-items: center; padding: 8px 12px; border-bottom: 1px solid var(--line); }
  .body { overflow: auto; padding: 12px; min-height: 0; outline-offset: -2px; }
  .arow { display: flex; gap: 8px; align-items: center; width: 100%; text-align: left; background: none; border: 0; border-bottom: 1px solid var(--line); padding: 4px 2px; cursor: pointer; }
  .arow:hover { background: var(--hover); }
  h3 { margin-bottom: 4px; }
  .acts { gap: 5px; margin: 8px 0 0; }
  .sp { margin-top: 12px; }
  .sec { margin-top: 12px; border-top: 1px solid var(--line); padding-top: 8px; }
  .sec > summary { list-style: none; display: flex; align-items: center; gap: 6px; }
  .sec > summary::before { content: '▸'; color: var(--mut); font-size: 11px; width: 10px; }
  .sec[open] > summary::before { content: '▾'; }
  .sec > summary h3 { margin: 0; }
  .sec > summary:hover h3 { color: var(--accent); }
  .sec[open] > summary { margin-bottom: 6px; }
  .meta { opacity: .95; }
</style>
