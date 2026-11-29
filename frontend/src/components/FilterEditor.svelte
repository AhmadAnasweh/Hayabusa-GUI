<script lang="ts">
  // The filter builder: pick a field, how to compare, and a value (with the values this search finds as
  // suggestions). No query syntax needed. Used for "+ Add filter" and to edit a filter pill.
  import type { SearchFilter } from '../lib/state.svelte';

  interface Props {
    initial?: SearchFilter | null;
    /** field names: those seen in the current results first, then every field of the index */
    fields: string[];
    /** field -> its most common values in the current results */
    values: Record<string, { value: string; n: number }[]>;
    onsave: (f: SearchFilter) => void;
    oncancel: () => void;
  }
  let { initial = null, fields, values, onsave, oncancel }: Props = $props();

  const OPS = [
    { id: 'is', label: 'is', negate: false },
    { id: 'is_not', label: 'is not', negate: true },
    { id: 'contains', label: 'contains', negate: false },
    { id: 'not_contains', label: 'does not contain', negate: true },
    { id: 'one_of', label: 'is one of', negate: false },
    { id: 'none_of', label: 'is none of', negate: true },
    { id: 'exists', label: 'exists', negate: false },
    { id: 'not_exists', label: 'does not exist', negate: true },
    { id: 'between', label: 'is between', negate: false },
  ];
  const opOf = (f: SearchFilter | null) => {
    if (!f) return 'is';
    const base = f.op === 'one_of' ? (f.negate ? 'none_of' : 'one_of') : f.op === 'exists' ? (f.negate ? 'not_exists' : 'exists') : f.op === 'contains' ? (f.negate ? 'not_contains' : 'contains') : f.op === 'between' ? 'between' : f.negate ? 'is_not' : 'is';
    return base;
  };
  // svelte-ignore state_referenced_locally
  let field = $state(initial?.field ?? '');
  // svelte-ignore state_referenced_locally
  let op = $state(opOf(initial));
  // svelte-ignore state_referenced_locally
  let value = $state(initial?.value ?? '');
  // svelte-ignore state_referenced_locally
  let multi = $state((initial?.values ?? []).join('\n'));
  // svelte-ignore state_referenced_locally
  let lo = $state(initial?.values?.[0] ?? '');
  // svelte-ignore state_referenced_locally
  let hi = $state(initial?.values?.[1] ?? '');
  let fieldFilter = $state('');

  const fieldList = $derived.by(() => {
    const q = fieldFilter.trim().toLowerCase();
    const all = [...new Set(fields)];
    if (!q) return all.slice(0, 300);
    const rank = (x: string) => { const l = x.toLowerCase(); return l === q ? 0 : l.startsWith(q) ? 1 : 2; };
    return all.filter((x) => x.toLowerCase().includes(q)).sort((a, b) => rank(a) - rank(b) || a.length - b.length).slice(0, 300);
  });
  const sugg = $derived((values[field] ?? []).slice(0, 12));
  const needsValue = $derived(!['exists', 'not_exists'].includes(op));
  const valid = $derived(!!field.trim() && (!needsValue || (op === 'between' ? !!(lo.trim() || hi.trim()) : op === 'one_of' || op === 'none_of' ? multi.split(/[\n,]/).some((x) => x.trim()) : !!value.trim())));

  function save() {
    if (!valid) return;
    const o = OPS.find((x) => x.id === op)!;
    const kind = op.includes('contains') ? 'contains' : op.includes('exists') ? 'exists' : op === 'one_of' || op === 'none_of' ? 'one_of' : op === 'between' ? 'between' : 'is';
    const f: SearchFilter = { field: field.trim(), op: kind, value: kind === 'is' || kind === 'contains' ? value : '', negate: o.negate, disabled: false };
    if (kind === 'one_of') f.values = multi.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
    if (kind === 'between') f.values = [lo.trim(), hi.trim()];
    onsave(f);
  }
</script>

<div class="fe" role="dialog" aria-label="Filter" tabindex="-1" onkeydown={(e) => { if (e.key === 'Escape') { e.stopPropagation(); oncancel(); } if (e.key === 'Enter' && !(e.target instanceof HTMLTextAreaElement)) { e.preventDefault(); save(); } }}>
  <div class="grid">
    <label for="fe-field">Field</label>
    <div class="fieldpick">
      <input id="fe-field" class="mono" type="text" bind:value={field} oninput={() => (fieldFilter = field)} placeholder="e.g. TargetUserName, Image, EventID, host" autocomplete="off" />
      {#if fieldFilter.trim() || !field}
        <div class="flist" role="listbox" aria-label="Fields">
          {#each fieldList as x}
            <button type="button" role="option" aria-selected={x === field} class="mono" onclick={() => { field = x; fieldFilter = ''; }}>{x}{#if values[x]?.length}<span class="mut"> · {values[x].length} value{values[x].length === 1 ? '' : 's'} here</span>{/if}</button>
          {:else}<div class="mut small" style="padding:4px 6px">No field by that name in this case; it is searched as typed.</div>{/each}
        </div>
      {/if}
    </div>
    <label for="fe-op">Operator</label>
    <select id="fe-op" bind:value={op}>{#each OPS as o}<option value={o.id}>{o.label}</option>{/each}</select>
    {#if needsValue}
      <label for="fe-value">Value</label>
      <div>
        {#if op === 'between'}
          <div class="row"><input class="mono" type="text" bind:value={lo} placeholder="from (number)" style="width:140px" /> and <input class="mono" type="text" bind:value={hi} placeholder="to (number)" style="width:140px" /></div>
        {:else if op === 'one_of' || op === 'none_of'}
          <textarea id="fe-value" rows="4" bind:value={multi} placeholder="one value per line (or separated by commas)"></textarea>
        {:else}
          <input id="fe-value" class="mono wide" type="text" bind:value={value} placeholder={op.includes('contains') ? 'part of the value, e.g. mimikatz' : 'the value, e.g. 4625'} autocomplete="off" />
        {/if}
        {#if sugg.length && op !== 'between'}
          <div class="sugg"><span class="mut small">In these results:</span>
            {#each sugg as s}<button type="button" class="chip mono" title="{s.n} of the sampled results" onclick={() => { if (op === 'one_of' || op === 'none_of') multi = (multi.trim() ? multi.trim() + '\n' : '') + s.value; else value = s.value; }}>{s.value.length > 50 ? s.value.slice(0, 49) + '…' : s.value} <span class="mut">{s.n}</span></button>{/each}
          </div>
        {/if}
      </div>
    {/if}
  </div>
  <p class="mut small help">
    <b>is</b>: the whole words of the value (letter case does not matter) · <b>contains</b>: also inside words ("mimi" finds mimikatz.exe) ·
    <b>exists</b>: the event has the field. Filters are combined with AND, and with the query above.
  </p>
  <div class="row">
    <div class="spacer"></div>
    <button class="btn" type="button" onclick={oncancel}>Cancel</button>
    <button class="btn primary" type="button" disabled={!valid} onclick={save}>{initial ? 'Update filter' : 'Add filter'}</button>
  </div>
</div>

<style>
  .fe { position: absolute; z-index: 50; top: calc(100% + 4px); left: 0; width: min(620px, 90vw); background: var(--panel); border: 1px solid var(--line2); border-radius: 8px; box-shadow: 0 12px 30px rgba(0, 0, 0, .35); padding: 12px; }
  .grid { display: grid; grid-template-columns: 80px minmax(0, 1fr); gap: 8px 10px; align-items: start; }
  .grid > label { padding-top: 5px; color: var(--fg2); }
  .fieldpick { position: relative; }
  .fieldpick input, .wide { width: 100%; }
  .flist { max-height: 170px; overflow: auto; border: 1px solid var(--line); border-radius: var(--radius); margin-top: 3px; background: var(--bg2); }
  .flist button { display: block; width: 100%; text-align: left; background: none; border: 0; padding: 3px 8px; cursor: pointer; font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .flist button:hover, .flist button[aria-selected='true'] { background: var(--hover); }
  .sugg { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 6px; align-items: center; }
  .sugg .chip { cursor: pointer; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .sugg .chip:hover { border-color: var(--accent); }
  .help { margin: 10px 0 8px; }
  textarea { font-size: 12px; }
</style>
