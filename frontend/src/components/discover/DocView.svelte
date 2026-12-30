<script lang="ts">
  // One detection expanded in the results table: every field as a table (with filter / column / copy actions per
  // field) or as JSON, plus the analyst's marks.
  import { prefs, copyText, inv } from '../../lib/state.svelte';
  import { fmtTs, phaseColor, inkOn, verdictOf } from '../../lib/format';
  import { cellText } from '../../lib/discover';
  import { allFields } from '../../lib/keydata';
  import KeyData from '../KeyData.svelte';

  interface Props {
    row: any;
    columns: string[];
    hl: (field: string, text: string) => { t: string; hit: boolean }[];
    ontoggle: (f: string) => void;
    onfilter: (f: string, v: string, negate: boolean) => void;
    onexists: (f: string) => void;
    onsurrounding: (id: number) => void;
    ondetail: (id: number) => void;
  }
  let { row, columns, hl, ontoggle, onfilter, onexists, onsurrounding, ondetail }: Props = $props();
  let mode = $state<'table' | 'json'>('table');
  let q = $state('');

  // what is in the event first; when and where it was logged; what describes the rule last
  const EVENT = ['Timestamp', 'Computer', 'Host', 'EventID', 'Channel', 'Provider', 'RecordID', 'EvtxFile'];
  const RULE = ['RuleTitle', 'Level', 'MitreTactics', 'MitreTags', 'OtherTags', 'Status', 'RuleAuthor', 'RuleID', 'RuleFile', 'RuleCreationDate', 'RuleModifiedDate', 'Source', 'SourceName'];
  const m = $derived(inv.marks[row.id]);
  const entries = $derived.by(() => {
    const out: { field: string; group: string; value: unknown }[] = [];
    for (const [k, v] of Object.entries(row.Details ?? {})) out.push({ field: k, group: 'Details', value: v });
    const seen = new Set(Object.keys(row.Details ?? {}));
    for (const [k, v] of Object.entries(row.AllFieldInfo ?? {})) {
      if (seen.has(k) && JSON.stringify((row.Details ?? {})[k]) === JSON.stringify(v)) continue;
      out.push({ field: k, group: 'AllFieldInfo', value: v });
    }
    for (const [group, keys] of [['Event', EVENT], ['Rule', RULE]] as const) {
      for (const k of keys) {
        const v = row[k];
        if (v === null || v === undefined || (Array.isArray(v) && !v.length) || v === '') continue;
        out.push({ field: k, group, value: v });
      }
    }
    const s = q.toLowerCase();
    return s ? out.filter((e) => e.field.toLowerCase().includes(s) || cellText(e.value).toLowerCase().includes(s)) : out;
  });
  const HEADS: Record<string, string> = { Event: 'When and where it was logged', Rule: 'About the rule' };
  const json = $derived(JSON.stringify({ ...row, mark: m ?? row.mark ?? undefined }, null, 2));
</script>

<div class="doc" role="region" aria-label="Detection details">
  <div class="dh">
    <div class="seg" role="tablist">
      <button role="tab" aria-selected={mode === 'table'} class:on={mode === 'table'} onclick={() => (mode = 'table')}>Table</button>
      <button role="tab" aria-selected={mode === 'json'} class:on={mode === 'json'} onclick={() => (mode = 'json')}>JSON</button>
    </div>
    {#if mode === 'table'}<input type="search" placeholder="Filter fields and values" bind:value={q} aria-label="Filter fields" />{/if}
    {#if m && (m.phase || m.verdict || m.note)}
      <span class="marks">
        {#if m.phase}<span class="pb" style="background:{phaseColor(m.phase, prefs.phases, prefs.theme)};color:{inkOn(phaseColor(m.phase, prefs.phases, prefs.theme))}">{m.phase}</span>{/if}
        {#if m.verdict}<span class="chip">{verdictOf(m.verdict)?.icon} {verdictOf(m.verdict)?.label}</span>{/if}
        {#if m.note}<span class="note" title={m.note}>📝 {m.note}</span>{/if}
      </span>
    {/if}
    <div class="spacer"></div>
    <button class="btn small" onclick={() => onsurrounding(row.id)} title="The detections just before and after this one">Surrounding events</button>
    <button class="btn small" onclick={() => ondetail(row.id)} title="Rule, raw event, evidence line and links in the side panel">Open details</button>
    <button class="btn small ghost" onclick={() => copyText(json)}>Copy JSON</button>
  </div>
  {#if mode === 'table'}
    {#if !q}<KeyData fields={allFields(row.AllFieldInfo, row.Details, {})} eventId={Number(row.EventID) || null} />{/if}
    <table class="kvt">
      <tbody>
        {#each entries as e, i}
          {#if HEADS[e.group] && entries[i - 1]?.group !== e.group}<tr class="gh"><td colspan="3">{HEADS[e.group]}</td></tr>{/if}
          {@const text = e.field === 'Timestamp' ? `${e.value}  (${fmtTs(row.ts, prefs.tz)})` : cellText(e.value)}
          <tr>
            <td class="acts">
              <button title="Filter for this value" aria-label="Filter for {e.field}" onclick={() => onfilter(e.field, cellText(e.value), false)}>⊕</button>
              <button title="Filter out this value" aria-label="Filter out {e.field}" onclick={() => onfilter(e.field, cellText(e.value), true)}>⊖</button>
              <button title={columns.includes(e.field) ? 'Remove column' : 'Add as column'} aria-label="Toggle column {e.field}" onclick={() => ontoggle(e.field)}>▦</button>
              <button title="Filter: field exists" aria-label="Filter {e.field} exists" onclick={() => onexists(e.field)}>∃</button>
              <button title="Copy value" aria-label="Copy {e.field}" onclick={() => copyText(cellText(e.value))}>⧉</button>
            </td>
            <td class="k mono" title="{e.group}">{e.field}{#if !HEADS[e.group]}<span class="grp">{e.group === 'Details' ? 'D' : 'A'}</span>{/if}</td>
            <td class="v mono">{#each hl(e.field, text) as p}{#if p.hit}<mark>{p.t}</mark>{:else}{p.t}{/if}{/each}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <pre class="json">{json}</pre>
  {/if}
</div>

<style>
  .doc { padding: 8px 10px 12px 64px; background: var(--panel); border-bottom: 1px solid var(--line2); display: grid; gap: 6px; }
  .dh { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .seg { display: inline-flex; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; }
  .seg button { background: var(--panel2); border: 0; padding: 2px 10px; cursor: pointer; font-size: 12px; }
  .seg button.on { background: var(--accent); color: var(--accent-fg); font-weight: 600; }
  .marks { display: inline-flex; gap: 6px; align-items: center; min-width: 0; }
  .pb { font-size: 11px; font-weight: 700; border-radius: 3px; padding: 1px 6px; }
  .note { font-size: 12px; color: var(--fg2); max-width: 340px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .kvt { border-collapse: collapse; width: 100%; table-layout: fixed; }
  .kvt td { padding: 2px 6px; border-bottom: 1px solid var(--line); vertical-align: top; font-size: 12px; }
  .kvt .gh td { padding: 10px 6px 2px; color: var(--mut); font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; }
  .acts { width: 112px; white-space: nowrap; }
  .acts button { background: none; border: 0; cursor: pointer; color: var(--mut); padding: 0 2px; font-size: 12px; opacity: .3; }
  tr:hover .acts button, .acts button:focus-visible { opacity: 1; }
  .acts button:hover { color: var(--accent); }
  .k { width: 230px; color: var(--fg2); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .grp { font-size: 9px; color: var(--mut); border: 1px solid var(--line2); border-radius: 3px; padding: 0 3px; margin-left: 4px; vertical-align: 1px; }
  .v { white-space: pre-wrap; word-break: break-word; }
  .json { max-height: 420px; overflow: auto; font-family: var(--mono); font-size: 12px; margin: 0; background: var(--bg2); padding: 8px; border-radius: 4px; border: 1px solid var(--line); }
  mark { background: color-mix(in srgb, var(--amber-bg) 55%, transparent); color: inherit; border-radius: 2px; }
</style>
