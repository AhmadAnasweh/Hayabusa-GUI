<script lang="ts">
  import JsonTree from './JsonTree.svelte';
  import { valueMenu } from '../lib/state.svelte';
  let {
    value,
    path = '',
    depth = 0,
    onfilter = null,
  }: { value: any; path?: string; depth?: number; onfilter?: ((field: string, value: string, exclude: boolean) => void) | null } = $props();
  let open = $state(true);
  const isObj = $derived(value !== null && typeof value === 'object');
  const entries = $derived(isObj ? Object.entries(value).filter(([k]) => k !== '#attributes' || depth > 0) : []);
  function leafField(p: string) {
    // Event.EventData.TargetUserName -> TargetUserName ; Event.System.Computer -> Computer
    const parts = p.split('.').filter((x) => x && x !== '#text' && x !== '#attributes');
    return parts[parts.length - 1] ?? p;
  }
</script>

{#if isObj}
  <div class="obj" style="margin-left:{depth ? 12 : 0}px">
    {#if depth > 0}
      <button class="tog" onclick={() => (open = !open)} aria-expanded={open} title={open ? 'Collapse' : 'Expand'}>{open ? '▾' : '▸'} {path.split('.').pop()}</button>
    {/if}
    {#if open || depth === 0}
      {#each entries as [k, v]}
        {#if v !== null && typeof v === 'object'}
          <JsonTree value={v} path={path ? `${path}.${k}` : k} depth={depth + 1} {onfilter} />
        {:else}
          {@const fname = k === '#text' ? leafField(path) : leafField(`${path}.${k}`)}
          <div class="leaf" style="margin-left:12px" role="row" tabindex="-1" oncontextmenu={(e) => { if (onfilter && String(v) !== '') valueMenu(e, fname, String(v)); }} title={onfilter ? 'Right click: include / exclude in the search, copy, Indicator search' : undefined}>
            <span class="k">{k}</span>
            <span class="v mono">{String(v)}</span>
            {#if onfilter && String(v) !== ''}
              <button class="f" title="Filter for this value" aria-label="Filter for {k} = {v}" onclick={() => onfilter!(fname, String(v), false)}>＋</button>
              <button class="f" title="Filter out this value" aria-label="Filter out {k} = {v}" onclick={() => onfilter!(fname, String(v), true)}>－</button>
            {/if}
          </div>
        {/if}
      {/each}
    {/if}
  </div>
{:else}
  <span class="mono">{String(value)}</span>
{/if}

<style>
  .tog { background: none; border: 0; cursor: pointer; color: var(--fg2); padding: 1px 0; font-size: 12px; font-weight: 600; }
  .leaf { display: flex; gap: 8px; align-items: baseline; padding: 1px 0; }
  .leaf:hover { background: var(--hover); }
  .k { color: var(--mut); min-width: 140px; font-size: 12px; }
  .v { overflow-wrap: anywhere; flex: 1; min-width: 0; }
  .k { overflow-wrap: anywhere; }
  .f { opacity: 0; background: var(--panel2); border: 1px solid var(--line2); border-radius: 3px; cursor: pointer; font-size: 11px; padding: 0 4px; }
  .leaf:hover .f { opacity: 1; }
</style>
