<script lang="ts">
  // The top of a detection's details: what happened, in the values of the log itself. The command (or script) first and
  // largest, then program, parent, user, addresses, files; the words the rule looks for are highlighted.
  import { copyText, valueMenu } from '../lib/state.svelte';
  import { keyFacts, ruleWords, markWords } from '../lib/keydata';
  import type { KeyFact } from '../lib/keydata';

  let { fields, eventId = null, ruleFields = [] }: { fields: Map<string, string>; eventId?: number | null; ruleFields?: any[] } = $props();
  const facts = $derived(keyFacts(fields, eventId));
  const words = $derived(ruleWords(ruleFields));
  const big = $derived(facts.filter((f) => f.kind === 'command' || f.kind === 'script' || f.kind === 'threat'));
  const rest = $derived(facts.filter((f) => !big.includes(f)));
  let open = $state<Record<string, boolean>>({});
  const LONG = 900;
  const ICON: Record<string, string> = { process: '▣', parent: '↳', user: '☻', network: '⇄', object: '◇', logon: '⚿', other: '·' };
</script>

{#snippet value(f: KeyFact, s: string)}{#each markWords(s, words) as p}{#if p.hit}<mark>{p.t}</mark>{:else}{p.t}{/if}{/each}{/snippet}

<div class="kd" data-testid="key-data">
  {#each big as f (f.field)}
    {@const long = f.value.length > LONG && !open[f.field]}
    <div class="big {f.kind}" role="group" aria-label={f.label} data-field={f.field}>
      <div class="bh"><span>{f.label}</span><button class="cp" onclick={() => copyText(f.raw)} title="Copy" aria-label="Copy {f.label}">⧉ copy</button></div>
      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <div class="bv mono" oncontextmenu={(e) => valueMenu(e, f.field, f.raw)}>{@render value(f, long ? f.value.slice(0, LONG) : f.value)}{#if long}… <button class="lk" onclick={() => (open = { ...open, [f.field]: true })}>show all {f.value.length.toLocaleString('en-US')} characters</button>{/if}</div>
    </div>
  {/each}
  {#if rest.length}
    <div class="grid2">
      {#each rest as f (f.field)}
        <div class="lb"><span class="ic k-{f.kind}" aria-hidden="true">{ICON[f.kind] ?? '·'}</span>{f.label}</div>
        <!-- svelte-ignore a11y_no_static_element_interactions -->
        <div class="vl k-{f.kind}" data-field={f.field} oncontextmenu={(e) => valueMenu(e, f.field, f.raw)} title="Right-click: search for this value, or leave it out">
          <span class="mono main">{@render value(f, f.value)}</span><button class="cp" onclick={() => copyText(f.raw)} title="Copy" aria-label="Copy {f.label}">⧉</button>
          {#if f.sub}<div class="mono sub">{@render value(f, f.sub)}</div>{/if}
        </div>
      {/each}
    </div>
  {/if}
</div>

<style>
  .kd { display: grid; gap: 8px; }
  .big { border: 1px solid color-mix(in srgb, var(--accent) 45%, var(--line2)); border-left: 4px solid var(--accent); border-radius: var(--radius-card); background: color-mix(in srgb, var(--accent) 9%, var(--panel)); overflow: hidden; }
  .big.threat { border-color: var(--bad-line); background: color-mix(in srgb, var(--bad-line) 12%, var(--panel)); }
  .big.threat .bv { color: var(--bad); font-weight: 600; }
  .bh { display: flex; justify-content: space-between; align-items: center; padding: 4px 10px 0; font-size: 11px; font-weight: 600; color: var(--fg2); text-transform: uppercase; letter-spacing: .04em; }
  .bv { padding: 2px 10px 8px; font-size: 13px; line-height: 1.5; color: var(--fg); white-space: pre-wrap; overflow-wrap: anywhere; max-height: 340px; overflow: auto; }
  .grid2 { display: grid; grid-template-columns: minmax(96px, max-content) minmax(0, 1fr); border: 1px solid var(--line); border-radius: var(--radius-card); background: var(--panel); overflow: hidden; }
  .grid2 > div { padding: 4px 10px; border-bottom: 1px solid var(--line); }
  .grid2 > div:nth-last-child(-n + 2) { border-bottom: 0; }
  .lb { color: var(--fg2); font-size: 12px; white-space: nowrap; display: flex; gap: 6px; }
  .ic { width: 13px; text-align: center; color: var(--mut); }
  .vl { min-width: 0; overflow-wrap: anywhere; }
  .vl .main { font-size: 12.5px; font-weight: 600; color: var(--fg); }
  .vl.k-user .main, .ic.k-user { color: var(--accent); }
  .vl.k-network .main, .ic.k-network { color: var(--link); }
  .sub { font-size: 11px; color: var(--mut); }
  .cp { background: none; border: 0; cursor: pointer; color: var(--mut); font-size: 11px; padding: 0 4px; }
  .vl .cp { opacity: 0; }
  .vl:hover .cp, .cp:focus-visible { opacity: 1; }
  .cp:hover { color: var(--accent); }
  .lk { background: none; border: 0; padding: 0; color: var(--accent); cursor: pointer; text-decoration: underline; font: inherit; }
  mark { background: color-mix(in srgb, var(--amber-bg) 48%, transparent); color: inherit; border-radius: 2px; padding: 0 1px; }
</style>
