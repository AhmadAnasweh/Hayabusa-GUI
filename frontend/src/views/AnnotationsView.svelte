<script lang="ts">
  // Everything the analyst said about the case: the phase, verdict and note of detections, and the tags and notes of events, entities,
  // connections and processes. (Up to the third build of 2.2 the marks of detections were missing here, while the number in the sidebar
  // counted them.)
  import { call, failure } from '../lib/api';
  import type { Failure } from '../lib/api';
  import { app, inv, prefs, shared, openDetail, go } from '../lib/state.svelte';
  import { fmtNum, fmtTs, phaseColor, inkOn, verdictOf } from '../lib/format';
  import { alertMenu } from '../lib/marking';
  import Sev from '../components/Sev.svelte';
  import NoAnswer from '../components/NoAnswer.svelte';
  import GuideGif from '../components/GuideGif.svelte';
  import { guideById } from '../lib/guides';

  const LIMIT = 1000;
  let rows: any[] = $state.raw([]);
  let total = $state<number | null>(null);
  let filter = $state('');
  let failed = $state<Failure | null>(null);
  let seq = 0;
  async function load() {
    const my = ++seq;
    try {
      const r = await call('annotations.list', { filter, limit: LIMIT });
      if (my !== seq) return;
      rows = r.rows;
      total = r.total;
      failed = null;
    } catch (e) {
      if (my !== seq) return;
      rows = [];
      total = null;
      failed = failure(e);
    }
  }
  $effect(() => {
    // read when the page is looked at: every mark made anywhere changes this list
    if (app.view !== 'annotations') return;
    void app.dataVersion; void inv.rev; void filter;
    void load();
  });
  function open(r: any) {
    const id = r.target_id;
    if (r.target_kind === 'alert') openDetail({ type: 'alert', id: Number(id) });
    else if (r.target_kind === 'event') openDetail({ type: 'event', uid: Number(id) });
    else if (r.target_kind === 'entity') openDetail({ type: 'entity', id: Number(id) });
    else if (r.target_kind === 'link') openDetail({ type: 'link', ids: [Number(id)] });
    else if (r.target_kind === 'process') openDetail({ type: 'process', pkey: id });
  }
  /** a note on a connection that another analysis no longer found: it is kept, but there is nothing to open */
  const gone = (r: any) => r.target_kind === 'link' && String(r.target_id).startsWith('gone-');
  const isAlert = (r: any) => r.target_kind === 'alert';
  const TAG: Record<string, string> = { suspicious: 'tag-suspicious', benign: 'tag-benign', 'needs review': 'tag-review', malicious: 'tag-suspicious', 'false positive': 'tag-benign' };
  const when = (s: string) => { const t = Date.parse(s); return Number.isFinite(t) ? fmtTs(t * 1000, prefs.tz, false) : ''; };
  /** the marked detections with all their columns, on the Search page (pinned filters and the time range count there, as always) */
  function inSearch() {
    shared.search.dataView = 'alerts';
    shared.search.ids = null;
    shared.search.filters = shared.search.filters.filter((p) => p.pinned);
    shared.search.lang = 'kql';
    shared.search.query = 'Phase:* or Verdict:* or Note:*';
    go('search');
  }
  const how = guideById('annotate')!;
</script>

<div class="col">
  <div class="row">
    <h2>Annotations</h2>
    <label class="inline">Show <select bind:value={filter} aria-label="Which annotations">
      <option value="">all</option><option value="phase">with a phase</option><option value="note">with a note</option>
      <optgroup label="Verdict or tag"><option>malicious</option><option>suspicious</option><option>benign</option><option>false positive</option><option>needs review</option></optgroup>
    </select></label>
    <span class="mut small" data-testid="annotation-count">{total === null ? '' : `${fmtNum(total)} item${total === 1 ? '' : 's'}`}{total !== null && total > rows.length ? `, the newest ${fmtNum(rows.length)} are listed` : ''}. Phases, verdicts, tags and notes are saved in the case and are in every export.</span>
    <div class="spacer"></div>
    {#if Object.keys(inv.marks).length}<button class="btn small" onclick={inSearch} title="The marked detections of the chosen time range with all of their columns: sort, filter, copy, export">Marked detections in Search</button>{/if}
  </div>
  {#if failed}<NoAnswer {failed} onretry={load} />
  {:else if total === 0 && filter}
    <div class="empty">Nothing with "{filter}". <button class="btn small" onclick={() => (filter = '')}>Show all</button></div>
  {:else if total === 0}
    <div class="none" data-testid="annotations-empty">
      <div class="g"><GuideGif id="annotate" /></div>
      <div>
        <b>Nothing marked yet</b>
        <p>Right-click a detection on any page for a phase, a verdict or a note. Processes, events, entities and connections have tags and a note at the bottom of their details:</p>
        <ol>{#each how.steps as s}<li>{s}</li>{/each}</ol>
        <button class="btn small" onclick={() => (app.guide = '')}>▶ More moving pictures</button>
      </div>
    </div>
  {:else if total !== null}
    <table class="grid"><tbody>
      <tr><th>Phase, verdict, tag</th><th>Type</th><th>Item</th><th>Note</th><th>Changed</th></tr>
      {#each rows as r (`${r.target_kind}|${r.target_id}`)}
        {@const pc = r.phase ? phaseColor(r.phase, prefs.phases, prefs.theme) : ''}
        <tr class:click={!gone(r)} onclick={() => !gone(r) && open(r)} oncontextmenu={(e) => { if (isAlert(r)) alertMenu(e, { id: Number(r.target_id), ts: r.ts, rule_title: r.rule_title, host: r.host, mitre_tactics: r.mitre_tactics }); }} title={isAlert(r) ? 'Click: details · right-click: change the marks' : ''} data-testid="annotation-row">
          <td class="tags">{#if r.phase}<span class="pb" style="background:{pc};color:{inkOn(pc)}">{r.phase}</span>{/if}{#if r.tag}<span class="chip {TAG[r.tag] ?? ''}">{r.verdict ? `${verdictOf(r.verdict)?.icon ?? ''} ` : ''}{r.tag}</span>{/if}</td>
          <td>{isAlert(r) ? 'detection' : r.target_kind}</td>
          <td>{#if isAlert(r)}<Sev level={r.level_num} /> {r.rule_title} <span class="mut small">· {r.host} · {fmtTs(r.ts, prefs.tz, false)}{r.on_timeline ? ' · ◆ on the timeline' : ''}</span>{:else}{r.target_label ?? r.target_id}{/if}</td>
          <td class="nt">{r.note ?? ''}</td><td class="small mut nw">{when(r.updated)}</td>
        </tr>
      {/each}
    </tbody></table>
  {/if}
</div>

<style>
  .tags { white-space: nowrap; }
  .pb { font-size: 11px; font-weight: 700; border-radius: 3px; padding: 1px 6px; margin-right: 5px; }
  .nt { white-space: pre-wrap; overflow-wrap: anywhere; }
  .nw { white-space: nowrap; }
  .none { display: flex; flex-wrap: wrap; gap: 18px; padding: 16px; align-items: flex-start; }
  .none .g { flex: 1 1 320px; max-width: 520px; }
  .none > div:last-child { flex: 1 1 280px; max-width: 520px; }
  .none ol { margin: 8px 0 12px; padding-left: 20px; display: grid; gap: 5px; }
</style>
