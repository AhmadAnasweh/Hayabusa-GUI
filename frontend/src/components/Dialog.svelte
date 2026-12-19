<script lang="ts">
  // A small text dialog (note, custom phase name). Enter confirms (Ctrl+Enter in a multi-line note), Esc cancels.
  import { tick } from 'svelte';
  import { app } from '../lib/state.svelte';
  let value = $state('');
  let input: HTMLInputElement | HTMLTextAreaElement | undefined = $state();
  $effect(() => {
    const d = app.dialog;
    if (!d) return;
    value = d.value ?? '';
    tick().then(() => { input?.focus(); input?.select?.(); });
  });
  function done(v: string | null) {
    const d = app.dialog;
    app.dialog = null;
    d?.resolve(v);
  }
  function key(e: KeyboardEvent) {
    if (e.key === 'Escape') { done(null); e.stopPropagation(); e.preventDefault(); }
    else if (e.key === 'Enter' && (!app.dialog?.multiline || e.ctrlKey)) { done(value); e.preventDefault(); }
  }
</script>

{#if app.dialog}
  <div class="modal-bg" role="presentation" onclick={() => done(null)}>
    <div class="modal dlg" role="dialog" aria-modal="true" aria-label={app.dialog.title} tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={key}>
      <h2>{app.dialog.title}</h2>
      {#if app.dialog.text}<p class="mut">{app.dialog.text}</p>{/if}
      {#if app.dialog.multiline}
        <textarea rows="5" bind:value bind:this={input} placeholder={app.dialog.placeholder} aria-label={app.dialog.title}></textarea>
        <div class="mut small">Ctrl+Enter to save</div>
      {:else}
        <input type="text" bind:value bind:this={input} placeholder={app.dialog.placeholder} aria-label={app.dialog.title} style="width:100%" />
      {/if}
      <div class="row" style="margin-top:12px"><div class="spacer"></div><button class="btn" onclick={() => done(null)}>Cancel</button><button class="btn primary" onclick={() => done(value)}>{app.dialog.ok}</button></div>
    </div>
  </div>
{/if}

<style>
  .dlg { width: min(520px, 92vw); display: grid; gap: 6px; }
  textarea { font-family: var(--font); font-size: 13px; }
</style>
