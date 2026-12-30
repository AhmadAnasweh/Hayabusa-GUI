<script lang="ts">
  // Marks of one detection in the detail panel: phase (with the MitreTactics suggestion), verdict, timeline and
  // note. The same marks as the right-click menu everywhere; changes show on every page at once.
  import { untrack } from 'svelte';
  import { prefs, inv } from '../lib/state.svelte';
  import { mark } from '../lib/marking';
  import { VERDICTS, phaseColor, inkOn, suggestPhases } from '../lib/format';

  let { row }: { row: any } = $props();
  const id = $derived(Number(row.id));
  const m = $derived(inv.marks[id]);
  const sugg = $derived(suggestPhases(row.mitre_tactics ?? row.MitreTactics, prefs.phases));
  let note = $state('');
  // What was saved when it was last taken over: a text typed since is never replaced, whatever is marked elsewhere meanwhile. (Up to
  // the first build of 2.2 leaving the field put the saved text back, and "Save note" is leaving the field: it saved nothing.)
  let base = { of: -1, note: '' };
  $effect(() => {
    const now = { of: id, note: m?.note ?? '' };
    untrack(() => {
      if (now.of !== base.of || note === base.note) note = now.note;
      base = now;
    });
  });
  async function save() {
    base = { of: id, note }; // the server may store it slightly differently (without spaces at the ends): then that counts
    await mark([id], { note }, note.trim() ? 'Note saved' : 'Note removed');
  }
</script>

<div class="am" aria-label="Your marks">
  <h3>Your marks</h3>
  <div class="row">
    <span class="mut small">Phase</span>
    <select value={m?.phase ?? ''} onchange={(e) => { const v = (e.currentTarget as HTMLSelectElement).value; mark([id], { phase: v || null }, v ? `Marked as ${v}` : 'Phase cleared'); }} aria-label="Phase">
      <option value="">(none)</option>
      {#each prefs.phases as p}<option value={p.name}>{p.name}</option>{/each}
    </select>
    {#if m?.phase}<span class="pb" style="background:{phaseColor(m.phase, prefs.phases, prefs.theme)};color:{inkOn(phaseColor(m.phase, prefs.phases, prefs.theme))}">{m.phase}</span>{/if}
    {#each sugg.filter((s) => s !== m?.phase).slice(0, 2) as s}
      <button class="btn small ghost" onclick={() => mark([id], { phase: s }, `Marked as ${s}`)} title="Suggested from the rule's MitreTactics (not applied until you click)">suggest: {s}</button>
    {/each}
  </div>
  <div class="row">
    <span class="mut small">Verdict</span>
    {#each VERDICTS as v}
      <button class="chip vb" class:on={m?.verdict === v.id} aria-pressed={m?.verdict === v.id} onclick={() => mark([id], { verdict: m?.verdict === v.id ? null : v.id }, m?.verdict === v.id ? 'Verdict cleared' : v.label)}>{v.icon} {v.label}</button>
    {/each}
  </div>
  <div class="row">
    {#if m && m.on_timeline > 0}
      <span class="small">◆ On the Hayabusa Timeline</span><button class="btn small ghost" onclick={() => mark([id], { timeline: 'remove' }, 'Removed from the timeline')}>Remove</button>
    {:else}
      <button class="btn small" onclick={() => mark([id], { timeline: 'add' }, 'Added to the timeline')}>Add to timeline</button>
    {/if}
  </div>
  <textarea rows="2" placeholder="Note on this detection (saved in the case)" bind:value={note} aria-label="Note"></textarea>
  <div class="row"><button class="btn small primary" disabled={(m?.note ?? '') === note} onclick={save}>Save note</button></div>
</div>

<style>
  .am { display: grid; gap: 6px; border-top: 1px solid var(--line); padding-top: 8px; margin-top: 8px; }
  .pb { font-size: 11px; font-weight: 700; border-radius: 3px; padding: 1px 6px; }
  .vb { cursor: pointer; background: transparent; }
  .vb.on { background: var(--sel); font-weight: 600; border-color: var(--accent); }
  textarea { font-family: var(--font); font-size: 12px; }
</style>
