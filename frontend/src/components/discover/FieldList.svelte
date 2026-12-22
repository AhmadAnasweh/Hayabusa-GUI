<script lang="ts">
  // Field list of the Search page: every field with its type, grouped as Selected (the table's columns), Popular
  // (what you use most) and Available. Click a field for its top 5 values in the current result (with + / - to
  // filter for or against a value), add it as a column, or filter on "has a value".
  import { untrack } from 'svelte';
  import { prefs, shared, discover, bumpPopular, showMenu, copyColumnItems } from '../../lib/state.svelte';
  import type { Pill } from '../../lib/state.svelte';
  import { TYPE_ICON, CORE_ORDER } from '../../lib/discover';
  import type { Field } from '../../lib/discover';
  import { fmtNum } from '../../lib/format';

  interface Props {
    fields: Field[];
    columns: string[];
    request: any;
    ontoggle: (f: string) => void;
    total: number | null;
  }
  let { fields, columns, request, ontoggle, total }: Props = $props();
  let q = $state('');
  let open: string | null = $state(null);
  let stats: any = $state(null);
  let loading = $state(false);
  let showAll = $state(false);

  const match = (f: Field) => !q || f.name.toLowerCase().includes(q.toLowerCase());
  const selected = $derived(columns.map((c) => fields.find((f) => f.name === c) ?? ({ name: c, type: 'string', source: 'event' } as Field)).filter(match));
  const popular = $derived(
    fields.filter((f) => !columns.includes(f.name) && (prefs.popular[f.name] ?? 0) > 0 && match(f)).sort((a, b) => (prefs.popular[b.name] ?? 0) - (prefs.popular[a.name] ?? 0)).slice(0, 8),
  );
  const available = $derived.by(() => {
    const pop = new Set(popular.map((f) => f.name));
    const rest = fields.filter((f) => !columns.includes(f.name) && !pop.has(f.name) && match(f));
    const rank = (f: Field) => (f.source === 'hayabusa' ? CORE_ORDER.indexOf(f.name) + 1 || 50 : f.source === 'mark' ? 60 : 100);
    return rest.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
  });

  let seq = 0;
  async function details(f: Field) {
    if (open === f.name) {
      open = null;
      return;
    }
    open = f.name;
    stats = null;
    loading = true;
    const my = ++seq;
    try {
      const r = await discover('discover.field_stats', { ...request, field: f.name, top: 5 });
      if (my === seq) stats = r;
    } catch (e) {
      if (my === seq) stats = { error: String(e) };
    }
    if (my === seq) loading = false;
  }
  // the result changed: the open field's values are for another result. Only `request` is a dependency: reading `open`
  // here as well made every click on a field re-run this effect, which reopened the field, ... (an endless loop)
  $effect(() => {
    void JSON.stringify(request);
    untrack(() => {
      if (!open) return;
      const f = fields.find((x) => x.name === open);
      open = null;
      if (f) details(f);
    });
  });
  function filter(field: string, value: string, negate: boolean) {
    const p: Pill = { field, op: 'is', value, negate };
    shared.search.filters = [...shared.search.filters.filter((x) => !(x.field === field && x.op === 'is' && x.value === value)), p];
    bumpPopular(field);
  }
  function exists(field: string) {
    shared.search.filters = [...shared.search.filters, { field, op: 'exists', value: '', negate: false }];
    bumpPopular(field);
  }
</script>

{#snippet item(f: Field)}
  <div class="fi" class:open={open === f.name}>
    <div class="fr">
      <button class="fn" onclick={() => details(f)} title="{f.name}: {f.help ?? ''} (click for the top values)" aria-expanded={open === f.name}>
        <span class="ty ty-{f.type}" aria-label={f.type}>{TYPE_ICON[f.type] ?? 't'}</span>
        <span class="nm">{f.name}</span>
      </button>
      <button class="ac" onclick={() => ontoggle(f.name)} title={columns.includes(f.name) ? 'Remove the column' : 'Add as a column'} aria-label={columns.includes(f.name) ? `Remove column ${f.name}` : `Add column ${f.name}`}>{columns.includes(f.name) ? '−' : '+'}</button>
    </div>
    {#if open === f.name}
      <div class="det" aria-live="polite">
        {#if loading}<div class="mut small">Counting…</div>
        {:else if stats?.error}<div class="err small">{stats.error}</div>
        {:else if stats}
          <div class="mut small hd">
            {#if stats.method === 'sample'}Top 5 values in the first {fmtNum(stats.examined)} of {fmtNum(stats.total)} results{:else}Top 5 values in {fmtNum(stats.total)} results{/if}{#if stats.missing} · {fmtNum(stats.missing)} without a value{/if}
          </div>
          {#if !stats.top?.length}<div class="mut small">No values.</div>{/if}
          {#each stats.top ?? [] as v}
            <div class="val">
              <div class="vt">
                <span class="vn mono" title={v.value}>{v.value === '' ? '(empty)' : v.value}</span>
                <span class="pc">{v.pct}%</span>
                <button class="fb" title="Filter for this value" aria-label="Filter for {v.value}" onclick={() => filter(f.name, String(v.value), false)}>⊕</button>
                <button class="fb" title="Filter out this value" aria-label="Filter out {v.value}" onclick={() => filter(f.name, String(v.value), true)}>⊖</button>
              </div>
              <div class="bar"><div style="width:{Math.min(100, v.pct)}%"></div></div>
            </div>
          {/each}
          {#if stats.min !== undefined}<div class="small">First: {stats.min} · last: {stats.max}</div>{/if}
          <div class="row" style="margin-top:4px">
            <button class="btn small" onclick={() => ontoggle(f.name)}>{columns.includes(f.name) ? 'Remove column' : 'Add as column'}</button>
            {#if f.type !== 'date'}<button class="btn small ghost" onclick={() => exists(f.name)} title="Only results where {f.name} has a value">Filter: exists</button>{/if}
            <button class="btn small ghost" onclick={(e) => showMenu(e, copyColumnItems($state.snapshot(request), f.name, total), f.name)} title="Copy the values of {f.name} from every result">Copy values…</button>
          </div>
        {/if}
      </div>
    {/if}
  </div>
{/snippet}

<aside class="fl" aria-label="Fields">
  <input type="search" placeholder="Search field names" bind:value={q} aria-label="Search field names" />
  <div class="grp">
    <div class="gh">Selected fields <span class="mut">{selected.length}</span></div>
    {#each selected as f (f.name)}{@render item(f)}{/each}
  </div>
  {#if popular.length}
    <div class="grp">
      <div class="gh">Popular fields</div>
      {#each popular as f (f.name)}{@render item(f)}{/each}
    </div>
  {/if}
  <div class="grp">
    <div class="gh">Available fields <span class="mut">{available.length}</span></div>
    {#each available.slice(0, showAll || q ? 2000 : 60) as f (f.name)}{@render item(f)}{/each}
    {#if !showAll && !q && available.length > 60}<button class="btn small ghost" onclick={() => (showAll = true)}>Show all {available.length} fields</button>{/if}
  </div>
  {#if total !== null}<div class="mut small foot">{fields.length} fields</div>{/if}
</aside>

<style>
  .fl { display: flex; flex-direction: column; gap: 6px; min-height: 0; overflow: auto; padding-right: 4px; }
  .fl input[type='search'] { width: 100%; }
  .grp { display: grid; gap: 1px; }
  .gh { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .04em; color: var(--fg2); padding: 6px 2px 3px; }
  .fi { border-radius: 4px; }
  .fi.open { background: var(--panel); border: 1px solid var(--line); }
  .fr { display: flex; align-items: center; }
  .fn { flex: 1; min-width: 0; display: flex; gap: 6px; align-items: center; background: none; border: 0; cursor: pointer; padding: 3px 4px; text-align: left; border-radius: 4px; }
  .fn:hover { background: var(--hover); }
  .nm { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12px; }
  .ty { width: 16px; height: 16px; border-radius: 3px; display: inline-grid; place-items: center; font-size: 10px; font-weight: 800; background: var(--panel2); flex: none; color: var(--fg2); }
  .ty-string { color: var(--accent); }
  .ty-number { color: #0b7285; }
  :global([data-theme='dark']) .ty-number { color: #56b6c2; }
  .ty-mark { color: var(--amber); }
  .ac { background: none; border: 1px solid transparent; border-radius: 4px; cursor: pointer; width: 22px; height: 20px; color: var(--fg2); font-weight: 700; opacity: 0; }
  .fi:hover .ac, .ac:focus-visible, .fi.open .ac { opacity: 1; border-color: var(--line2); }
  .det { padding: 4px 6px 8px; display: grid; gap: 4px; }
  .hd { margin-bottom: 2px; }
  .val { display: grid; gap: 2px; }
  .vt { display: flex; gap: 4px; align-items: center; }
  .vn { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 11px; }
  .pc { font-size: 11px; color: var(--fg2); font-variant-numeric: tabular-nums; }
  .fb { background: none; border: 0; cursor: pointer; color: var(--fg2); font-size: 13px; padding: 0 2px; }
  .fb:hover { color: var(--accent); }
  .bar { height: 4px; background: var(--panel2); border-radius: 2px; overflow: hidden; }
  .bar > div { height: 100%; background: var(--accent); border-radius: 2px; }
  .err { color: var(--err-fg); }
  .foot { padding: 4px 2px; }
</style>
