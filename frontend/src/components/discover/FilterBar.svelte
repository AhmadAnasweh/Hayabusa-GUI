<script lang="ts">
  // Filter pills (Kibana's filter bar): structured filters next to the query. Each pill can be edited, pinned
  // (applies on every page that lists detections), negated (include / exclude), disabled or removed.
  import { shared, showMenu, discover, bumpPopular } from '../../lib/state.svelte';
  import type { Pill } from '../../lib/state.svelte';
  import type { Field } from '../../lib/discover';

  let { fields }: { fields: Field[] } = $props();
  let editing: { index: number | null; draft: Pill } | null = $state(null);
  let values: string[] = $state([]);

  const OPS: [string, string, boolean][] = [
    ['is', 'is', false], ['is_not', 'is not', true], ['is_one_of', 'is one of', false], ['is_not_one_of', 'is not one of', true],
    ['exists', 'exists', false], ['not_exists', 'does not exist', true], ['between', 'is between', false], ['not_between', 'is not between', true],
    ['contains', 'contains', false], ['not_contains', 'does not contain', true], ['query', 'custom KQL', false],
  ];
  const uiOp = (p: Pill) => {
    const base = p.op === 'is_one_of' ? 'is_one_of' : p.op;
    if (!p.negate) return base;
    return { is: 'is_not', is_one_of: 'is_not_one_of', exists: 'not_exists', between: 'not_between', contains: 'not_contains' }[base] ?? base;
  };
  function fromUi(op: string): { op: string; negate: boolean } {
    const m: Record<string, [string, boolean]> = { is_not: ['is', true], is_not_one_of: ['is_one_of', true], not_exists: ['exists', true], not_between: ['between', true], not_contains: ['contains', true] };
    const [o, n] = m[op] ?? [op, false];
    return { op: o, negate: n };
  }

  export function text(p: Pill): string {
    if (p.label) return (p.negate ? 'NOT ' : '') + p.label;
    const v = (s: string) => (s.length > 50 ? s.slice(0, 49) + '…' : s);
    const not = p.negate ? 'NOT ' : '';
    switch (p.op) {
      case 'exists': return `${not}${p.field} exists`;
      case 'is_one_of': return `${not}${p.field}: ${v((p.values ?? []).join(', '))}`;
      case 'between': return `${not}${p.field}: ${p.values?.[0] || '…'} to ${p.values?.[1] || '…'}`;
      case 'contains': return `${not}${p.field} contains ${v(p.value)}`;
      case 'query': return `${not}${v(p.value)}`;
      default: return `${not}${p.field}: ${v(p.value)}`;
    }
  }

  function setAt(i: number, p: Pill | null) {
    const f = [...shared.search.filters];
    if (p) f[i] = p;
    else f.splice(i, 1);
    shared.search.filters = f;
  }
  function pillMenu(e: MouseEvent, i: number) {
    const p = shared.search.filters[i];
    showMenu(e, [
      { label: 'Edit filter', action: () => openEditor(i) },
      { label: p.pinned ? 'Unpin (this page only)' : 'Pin across pages', hint: p.pinned ? '' : 'Hayabusa Timeline too', action: () => setAt(i, { ...p, pinned: !p.pinned }) },
      { label: p.negate ? 'Include results' : 'Exclude results', action: () => setAt(i, { ...p, negate: !p.negate }) },
      { label: p.disabled ? 'Re-enable' : 'Temporarily disable', action: () => setAt(i, { ...p, disabled: !p.disabled }) },
      { separator: true, label: '' },
      { label: 'Delete', danger: true, action: () => setAt(i, null) },
    ], text(p));
  }
  function allMenu(e: MouseEvent) {
    const fs = shared.search.filters;
    showMenu(e, [
      { label: 'Enable all', disabled: !fs.length, action: () => (shared.search.filters = fs.map((p) => ({ ...p, disabled: false }))) },
      { label: 'Disable all', disabled: !fs.length, action: () => (shared.search.filters = fs.map((p) => ({ ...p, disabled: true }))) },
      { label: 'Pin all', disabled: !fs.length, action: () => (shared.search.filters = fs.map((p) => ({ ...p, pinned: true }))) },
      { label: 'Unpin all', disabled: !fs.length, action: () => (shared.search.filters = fs.map((p) => ({ ...p, pinned: false }))) },
      { label: 'Invert inclusion of all', disabled: !fs.length, action: () => (shared.search.filters = fs.map((p) => ({ ...p, negate: !p.negate }))) },
      { separator: true, label: '' },
      { label: 'Remove all', danger: true, disabled: !fs.length, action: () => (shared.search.filters = []) },
    ], 'All filters');
  }

  function openEditor(index: number | null) {
    const p = index === null ? { field: '', op: 'is', value: '', values: [], negate: false } : $state.snapshot(shared.search.filters[index]);
    editing = { index, draft: { ...p, values: p.values ?? [] } };
    loadValues();
  }
  let vt: ReturnType<typeof setTimeout> | undefined;
  function loadValues() {
    clearTimeout(vt);
    vt = setTimeout(async () => {
      if (!editing?.draft.field) return (values = []);
      try {
        const r = await discover('discover.values', { field: editing.draft.field, prefix: editing.draft.op === 'is_one_of' ? '' : editing.draft.value, limit: 30 });
        values = (r.values ?? []).map((v: any) => String(v.value));
      } catch {
        values = [];
      }
    }, 150);
  }
  function save() {
    if (!editing) return;
    const d = editing.draft;
    if (d.op !== 'query' && !d.field.trim()) return;
    const clean: Pill = { field: d.field.trim(), op: d.op, value: d.value, values: d.values, negate: d.negate, pinned: d.pinned, disabled: d.disabled, label: d.label?.trim() || undefined };
    if (clean.op === 'query') clean.field = clean.field || 'query';
    bumpPopular(clean.field);
    if (editing.index === null) shared.search.filters = [...shared.search.filters, clean];
    else setAt(editing.index, clean);
    editing = null;
  }
</script>

<div class="fb" aria-label="Filters">
  <button class="btn small ghost" onclick={allMenu} title="Change all filters" aria-label="Change all filters">☰</button>
  {#each shared.search.filters as p, i}
    <span class="pill" class:neg={p.negate} class:off={p.disabled} class:pin={p.pinned} data-testid="filter-pill">
      <button class="pt" onclick={(e) => pillMenu(e, i)} oncontextmenu={(e) => pillMenu(e, i)} title="{text(p)}{p.pinned ? ' · pinned across pages' : ''}{p.disabled ? ' · disabled' : ''} (click for options)">
        {#if p.pinned}<span aria-label="pinned">📌</span>{/if}{text(p)}
      </button>
      <button class="px" aria-label="Remove filter {text(p)}" title="Remove" onclick={() => setAt(i, null)}>✕</button>
    </span>
  {/each}
  <button class="btn small add" onclick={() => openEditor(null)} data-testid="add-filter">+ Add filter</button>
</div>

{#if editing}
  <div class="modal-bg" role="presentation" onclick={() => (editing = null)}>
    <div class="modal ed" role="dialog" aria-modal="true" aria-label={editing.index === null ? 'Add filter' : 'Edit filter'} tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={(e) => { if (e.key === 'Enter' && !(e.target as HTMLElement).matches('textarea')) save(); }}>
      <h2>{editing.index === null ? 'Add filter' : 'Edit filter'}</h2>
      <div class="g">
        {#if uiOp(editing.draft) !== 'query'}
          <label>Field
            <input list="hg-filter-fields" bind:value={editing.draft.field} oninput={loadValues} placeholder="e.g. Computer" aria-label="Field" />
            <datalist id="hg-filter-fields">{#each fields as f}<option value={f.name}></option>{/each}</datalist>
          </label>
        {/if}
        <label>Operator
          <select value={uiOp(editing.draft)} onchange={(e) => { const r = fromUi((e.currentTarget as HTMLSelectElement).value); editing!.draft.op = r.op; editing!.draft.negate = r.negate; loadValues(); }} aria-label="Operator">
            {#each OPS as [id, l]}<option value={id}>{l}</option>{/each}
          </select>
        </label>
        {#if editing.draft.op === 'is' || editing.draft.op === 'contains'}
          <label class="wide">Value
            <input list="hg-filter-values" bind:value={editing.draft.value} oninput={loadValues} aria-label="Value" />
            <datalist id="hg-filter-values">{#each values as v}<option value={v}></option>{/each}</datalist>
          </label>
        {:else if editing.draft.op === 'is_one_of'}
          <label class="wide">Values (one per line)
            <textarea rows="4" value={(editing.draft.values ?? []).join('\n')} oninput={(e) => (editing!.draft.values = (e.currentTarget as HTMLTextAreaElement).value.split('\n').map((x) => x.trim()).filter(Boolean))} aria-label="Values"></textarea>
            {#if values.length}<span class="mut small">Values in this case: {values.slice(0, 12).join(', ')}</span>{/if}
          </label>
        {:else if editing.draft.op === 'between'}
          <label>From <input value={editing.draft.values?.[0] ?? ''} oninput={(e) => (editing!.draft.values = [(e.currentTarget as HTMLInputElement).value, editing!.draft.values?.[1] ?? ''])} aria-label="From" placeholder="4624 or 2024-01-01" /></label>
          <label>To <input value={editing.draft.values?.[1] ?? ''} oninput={(e) => (editing!.draft.values = [editing!.draft.values?.[0] ?? '', (e.currentTarget as HTMLInputElement).value])} aria-label="To" placeholder="4634 or 2024-01-31" /></label>
        {:else if editing.draft.op === 'query'}
          <label class="wide">KQL query <textarea rows="3" class="mono" bind:value={editing.draft.value} aria-label="KQL query" placeholder="e.g. EventID:4624 and not LogonType:3"></textarea></label>
        {/if}
        <label class="wide">Custom label (optional) <input bind:value={editing.draft.label} aria-label="Custom label" /></label>
        <label class="inline"><input type="checkbox" bind:checked={editing.draft.pinned} /> Pin across pages</label>
      </div>
      <div class="row" style="margin-top:10px"><div class="spacer"></div><button class="btn" onclick={() => (editing = null)}>Cancel</button><button class="btn primary" onclick={save} data-testid="filter-save">Save</button></div>
    </div>
  </div>
{/if}

<style>
  .fb { display: flex; gap: 5px; flex-wrap: wrap; align-items: center; min-height: 26px; }
  .pill { display: inline-flex; align-items: center; border: 1px solid var(--accent); border-radius: 12px; background: color-mix(in srgb, var(--accent) 14%, transparent); overflow: hidden; max-width: 420px; }
  .pill.neg { border-color: var(--bad-line); background: color-mix(in srgb, var(--bad-line) 16%, transparent); }
  .pill.off { opacity: .55; border-style: dashed; }
  .pill.off .pt { text-decoration: line-through; }
  .pill.pin { box-shadow: inset 3px 0 0 var(--amber-line); }
  .pt { background: none; border: 0; cursor: pointer; padding: 1px 4px 1px 9px; font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 380px; }
  .px { background: none; border: 0; cursor: pointer; padding: 1px 7px 1px 3px; color: var(--mut); font-size: 11px; }
  .px:hover { color: var(--fg); }
  .add { border-style: dashed; }
  .ed { width: min(560px, 94vw); }
  .g { display: grid; grid-template-columns: 1fr 1fr; gap: 8px 10px; margin-top: 8px; }
  .g label { display: grid; gap: 3px; font-size: 12px; color: var(--fg2); }
  .g label.inline { display: inline-flex; grid-column: 1 / -1; }
  .g .wide { grid-column: 1 / -1; }
  .g input, .g select, .g textarea { width: 100%; }
</style>
