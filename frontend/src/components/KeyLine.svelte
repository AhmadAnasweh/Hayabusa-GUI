<script lang="ts">
  // The facts of a detection in the space of a card: what was run (or the script, file ...) on its own line, then program,
  // user and addresses.
  import { allFields, keyFacts } from '../lib/keydata';
  let { details, fields = undefined, eventId = null }: { details: unknown; fields?: unknown; eventId?: number | null } = $props();
  const facts = $derived(keyFacts(allFields(details, fields, {}), eventId));
  const main = $derived(facts.find((f) => f.kind === 'command' || f.kind === 'script') ?? facts.find((f) => f.kind === 'object'));
  const rest = $derived(facts.filter((f) => f !== main && f.kind !== 'threat' && f.label !== 'Hashes').slice(0, 6));
</script>

{#if main}<div class="m mono" title={main.value.slice(0, 1500)}><span class="l">{main.label}</span>{main.value}</div>{/if}
{#if rest.length}
  <div class="r">{#each rest as f (f.field)}<span class="i" title={f.sub ?? f.value}><span class="l">{f.label}</span><b class="mono" class:u={f.kind === 'user'}>{f.value.length > 90 ? f.value.slice(0, 89) + '…' : f.value}</b></span>{/each}</div>
{/if}

<style>
  .m { border-left: 3px solid var(--accent); background: color-mix(in srgb, var(--accent) 9%, var(--panel)); border-radius: 3px; padding: 4px 9px; font-size: 12.5px; overflow: hidden; display: -webkit-box; -webkit-line-clamp: 3; line-clamp: 3; -webkit-box-orient: vertical; overflow-wrap: anywhere; }
  .l { color: var(--fg2); font-family: var(--font); font-size: 11px; margin-right: 7px; }
  .r { display: flex; flex-wrap: wrap; gap: 2px 16px; font-size: 12px; }
  .i { min-width: 0; overflow-wrap: anywhere; }
  .i b { font-weight: 600; }
  .u { color: var(--accent); }
</style>
