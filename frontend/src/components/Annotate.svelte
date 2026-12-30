<script lang="ts">
  import { untrack } from 'svelte';
  import { call } from '../lib/api';
  import { toast, app } from '../lib/state.svelte';
  let { kind, id, current = null }: { kind: string; id: string | number; current?: any } = $props();
  let tag = $state('');
  let note = $state('');
  let saving = $state(false);
  // what was saved when it was last taken over: something typed since is never replaced (the panel is read again whenever something
  // changes anywhere)
  let base = { of: '', tag: '', note: '' };
  $effect(() => {
    const now = { of: `${kind}|${id}`, tag: current?.tag ?? '', note: current?.note ?? '' };
    untrack(() => {
      if (now.of !== base.of || (tag === base.tag && note === base.note)) {
        tag = now.tag;
        note = now.note;
      }
      base = now;
    });
  });
  async function save() {
    saving = true;
    try {
      await call('annotations.set', { target_kind: kind, target_id: String(id), tag, note });
      toast(tag || note ? 'Annotation saved to the case' : 'Annotation removed', 'ok');
      app.dataVersion++;
    } catch (e) {
      toast(String(e), 'error');
    }
    saving = false;
  }
</script>

<div class="annot" aria-label="Annotation">
  <div class="row">
    <span class="mut small">Tag:</span>
    {#each [['suspicious', 'tag-suspicious'], ['benign', 'tag-benign'], ['needs review', 'tag-review']] as [t, cls]}
      <button class="chip {cls}" class:on={tag === t} onclick={() => (tag = tag === t ? '' : t)} title="Tag this {kind} as {t}" aria-pressed={tag === t}>{t}</button>
    {/each}
  </div>
  <textarea rows="2" placeholder="Analyst note (saved in the case file)" bind:value={note} aria-label="Analyst note"></textarea>
  <div class="row"><button class="btn small primary" disabled={saving} onclick={save} title="Save tag and note to the case">Save annotation</button></div>
</div>

<style>
  .annot { display: grid; gap: 6px; border-top: 1px solid var(--line); padding-top: 8px; margin-top: 8px; }
  .chip { cursor: pointer; background: transparent; }
  .chip.on { background: var(--sel); font-weight: 600; }
</style>
