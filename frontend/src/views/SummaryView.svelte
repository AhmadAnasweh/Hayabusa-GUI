<script lang="ts">
  import { app, drill, openDetail, toast, load as loadData, peek, go, prefs, shared, inv, hasRange } from '../lib/state.svelte';
  import { SEV, fmtTs, fmtNum, sev, fmtDur, phaseColor, rangeText } from '../lib/format';
  import { alertMenu, groupMenu } from '../lib/marking';
  import Sev from '../components/Sev.svelte';
  import NoAnswer from '../components/NoAnswer.svelte';
  import { failure } from '../lib/api';
  import type { Failure } from '../lib/api';

  let minLevel = $state(2);
  let data: any = $state(null);
  let loading = $state(false);

  let failed = $state<Failure | null>(null);
  let seq = 0;
  async function load() {
    const my = ++seq;
    failed = null;
    const params = { from_ts: shared.range.from, to_ts: shared.range.to, min_level: minLevel, max_sentences: 600 };
    const hit = peek('summary', params);
    if (hit) { data = hit; loading = false; return; }
    loading = true;
    try {
      const d = await loadData('summary', params);
      if (my !== seq) return;
      data = d;
    } catch (e) {
      if (my !== seq) return;
      data = null; // the numbers of another period
      failed = failure(e);
    }
    loading = false;
  }
  $effect(() => {
    void shared.range.from; void shared.range.to; void minLevel; void app.dataVersion;
    load();
  });
  function openSentence(s: any) {
    const r = s.refs ?? {};
    if (r.link_ids?.length) return openDetail({ type: 'link', ids: r.link_ids });
    if (r.alert_ids?.length === 1) return openDetail({ type: 'alert', id: r.alert_ids[0] });
    if (r.alert_ids?.length) return drill({ label: `Sources of: ${s.text.slice(0, 60)}…`, tab: 'alerts', alertIds: r.alert_ids });
    if (r.uids?.length === 1) return openDetail({ type: 'event', uid: r.uids[0] });
    if (r.uids?.length) return drill({ label: `Sources of: ${s.text.slice(0, 60)}…`, tab: 'events', uids: r.uids });
  }
  const c = $derived(data?.cards);
</script>

<div class="col">
  <div class="row">
    <h2>Attack summary</h2>
    <span class="chip" title="The global time range (header): set it on any timeline or histogram by dragging">
      {#if hasRange()}{rangeText(shared.range, prefs.tz)}{shared.range.from !== null && shared.range.to !== null ? ` (${fmtDur(shared.range.to - shared.range.from)})` : ''}{:else}Whole case (no range selected){/if}
    </span>
    {#if !hasRange()}<button class="btn small" onclick={() => go('timeline')}>Select a range on the Detection timeline</button>{/if}
    <label class="inline" title="Lowest detection severity used in the narrative">Narrative from severity <select bind:value={minLevel}>{#each [1, 2, 3, 4, 5] as n}<option value={n}>{SEV[n].name}</option>{/each}</select></label>
    <div class="spacer"></div>
    {#if loading}<span class="mut small">building…</span>{/if}
  </div>

  {#if failed}<NoAnswer {failed} onretry={load} />{/if}
  {#if c}
    <div class="cards">
      <div class="card" title="Raw events in the range"><span class="big">{fmtNum(c.events)}</span><span class="lbl">events</span></div>
      <div class="card" title="Hayabusa detections in the range (all severities)"><span class="big">{fmtNum(c.alerts)}</span><span class="lbl">detections</span></div>
      {#each c.alerts_by_level as l}
        <button class="card click" onclick={() => drill({ label: `${sev(l.level).name} detections in range`, tab: 'alerts', from: shared.range.from, to: shared.range.to, query: `level:${l.level}` })} title="Open these detections"><span class="big sevn" style="--c:{sev(l.level).color}">{fmtNum(l.n)}</span><span class="lbl">{sev(l.level).name}</span></button>
      {/each}
      <div class="card" title="Relationships inferred by this tool. Not detections."><span class="big" style="color:var(--link)">{c.analyst_links.length}</span><span class="lbl">analyst-view links</span></div>
    </div>

    <div class="g3">
      <div class="panel">
        <h3>Top detections</h3>
        <table class="grid small"><tbody>
          {#each c.top_alerts as t}<tr class="click" oncontextmenu={(e) => groupMenu(e, { rule_id: t.rule_id, host: null, source: '', rule_title: t.rule_title, n: t.n })} title="Right-click: mark all of them" onclick={() => drill({ label: t.rule_title, tab: 'alerts', query: `rule_id:"${t.rule_id}"`, from: shared.range.from, to: shared.range.to })}><td><Sev level={t.level} /></td><td>{t.rule_title}</td><td class="num">{t.n}</td><td class="mut num" title="number of hosts">{t.hosts} host{t.hosts === 1 ? '' : 's'}</td></tr>{/each}
        </tbody></table>
      </div>
      <div class="panel">
        <h3>Top hosts</h3>
        <table class="grid small"><tbody>{#each c.top_hosts as t}<tr class="click" onclick={() => drill({ label: t.host, tab: 'alerts', host: t.host, from: shared.range.from, to: shared.range.to })}><td><Sev level={t.level} /></td><td class="mono">{t.host}</td><td class="num">{t.n}</td></tr>{/each}</tbody></table>
        <h3 style="margin-top:10px">Top users</h3>
        <table class="grid small"><tbody>{#each c.top_users as t}<tr class="click" onclick={() => drill({ label: t.user, tab: 'alerts', query: `user:"${t.user}"`, from: shared.range.from, to: shared.range.to })}><td><Sev level={t.level} /></td><td class="mono">{t.user}</td><td class="num">{t.n}</td></tr>{/each}</tbody></table>
      </div>
      <div class="panel">
        <h3>Top source IPs (logons)</h3>
        <table class="grid small"><tbody>{#each c.top_logon_source_ips as t}<tr class="click" onclick={() => drill({ label: t.ip, tab: 'events', query: `ip:"${t.ip}"`, from: shared.range.from, to: shared.range.to })}><td class="mono">{t.ip}</td><td class="num">{t.n}</td><td class="mut num" title="number of hosts">{t.hosts} host{t.hosts === 1 ? '' : 's'}</td></tr>{/each}</tbody></table>
        <h3 style="margin-top:10px">IPs in detections</h3>
        <table class="grid small"><tbody>{#each c.top_alert_ips as t}<tr class="click" onclick={() => drill({ label: t.ip, tab: 'alerts', query: `ip:"${t.ip}"`, from: shared.range.from, to: shared.range.to })}><td><Sev level={t.level} /></td><td class="mono">{t.ip}</td><td class="num">{t.n}</td></tr>{/each}</tbody></table>
      </div>
    </div>
    <div class="g2">
      <div class="panel">
        <h3>Lateral movement (Hayabusa detections tagged Lateral Movement)</h3>
        {#if c.lateral_movement_alerts.length === 0}<div class="mut small">None in range.</div>{/if}
        <table class="grid small"><tbody>{#each c.lateral_movement_alerts.slice(0, 40) as a}{@const m = inv.marks[a.id]}<tr class="click" style={m?.phase ? `box-shadow: inset 4px 0 0 ${phaseColor(m.phase, prefs.phases, prefs.theme)}` : ''} onclick={() => openDetail({ type: 'alert', id: a.id })} oncontextmenu={(e) => alertMenu(e, { ...a, mitre_tactics: a.mitre_tactics ?? '["LatMov"]' })} title="Right-click to mark"><td class="nowrap">{fmtTs(a.ts, prefs.tz, false)}</td><td class="mono">{a.host}</td><td><Sev level={a.level} /></td><td>{a.rule_title}</td></tr>{/each}</tbody></table>
      </div>
      <div class="panel">
        <h3>Analyst-view links <span class="analyst">inferred, not detections</span></h3>
        {#if c.analyst_links.length === 0}<div class="mut small">None in range.</div>{/if}
        <table class="grid small"><tbody>{#each c.analyst_links.slice(0, 40) as l}<tr class="click" onclick={() => openDetail({ type: 'link', ids: [l.id] })}><td class="nowrap">{fmtTs(l.ts, prefs.tz, false)}</td><td>{l.label}</td><td class="mut">{l.confidence}{l.skew_dependent ? ' ⏱' : ''}</td></tr>{/each}</tbody></table>
      </div>
    </div>

    <div class="panel">
      <div class="row"><h3 class="grow">What happened</h3><span class="mut small">{data.narrative_note}</span></div>
      {#if data.narrative.length === 0}<div class="empty">No detections at this severity and no key events in range.</div>{/if}
      <ol class="narr">
        {#each data.narrative as s}
          <li class:link={s.kind === 'link'} class:ev={s.kind === 'event'} oncontextmenu={(e) => { const ids = s.refs?.alert_ids ?? []; if (ids.length) { shared.selection = ids.length > 1 ? [...ids] : shared.selection; alertMenu(e, { id: ids[0], ts: s.ts, rule_title: s.text, host: s.host }); } }}>
            <span class="sevbar" style="background:{s.kind === 'link' ? 'var(--link)' : s.kind === 'event' ? 'var(--line2)' : sev(s.level).color}"></span>
            <span class="grow">{s.text}</span>
            <button class="btn small" onclick={() => openSentence(s)} title="Open the event(s) this sentence came from">sources ({(s.refs.alert_ids?.length ?? 0) || (s.refs.uids?.length ?? 0) || (s.refs.link_ids?.length ?? 0)})</button>
          </li>
        {/each}
      </ol>
      {#if data.narrative_truncated}<div class="mut small">Showing {data.narrative.length} of {data.narrative_total} sentences. Narrow the time range or raise the severity.</div>{/if}
    </div>
  {/if}
</div>

<style>
  .g3 { display: grid; grid-template-columns: 1.4fr 1fr 1fr; gap: 10px; }
  .g2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  /* long lists scroll inside their panel, so the page stays about one screen high */
  .g3 > .panel, .g2 > .panel { max-height: 360px; overflow: auto; min-width: 0; margin: 0; }
  ol.narr { max-height: calc(100vh - 230px); overflow: auto; }
  /* the severity colour, pulled towards the text colour so that yellow stays readable on white */
  .sevn { color: color-mix(in srgb, var(--c) 60%, var(--fg)); }
  .num { text-align: right; }
  .nowrap { white-space: nowrap; }
  .card.click { cursor: pointer; text-align: left; }
  .card.click:hover { background: var(--hover); }
  ol.narr { list-style: none; padding: 0; margin: 6px 0 0; }
  ol.narr li { display: flex; gap: 10px; align-items: center; padding: 5px 0; border-bottom: 1px solid var(--line); }
  ol.narr li.link { color: var(--link); }
  ol.narr li.ev { color: var(--fg2); }
</style>
