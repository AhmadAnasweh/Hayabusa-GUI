<script lang="ts">
  // Hayabusa Timeline page: the alert list on the left, the timeline graphic built from what you mark on the
  // right. The divider can be dragged; each half can be opened in its own window (both stay in sync).
  import { app, shared } from '../lib/state.svelte';
  import AlertList from '../components/inv/AlertList.svelte';
  import TimelineBuilder from '../components/inv/TimelineBuilder.svelte';

  let wrap: HTMLDivElement | undefined = $state();
  let dragging = $state(false);
  const panel = $derived(app.detached?.view === 'investigation' ? app.detached.panel : 'page');
  function down(e: PointerEvent) {
    (e.currentTarget as Element).setPointerCapture(e.pointerId);
    dragging = true;
  }
  function move(e: PointerEvent) {
    if (!dragging || !wrap) return;
    const r = wrap.getBoundingClientRect();
    shared.inv.split = Math.round(Math.min(0.75, Math.max(0.2, (e.clientX - r.left) / r.width)) * 1000) / 1000;
  }
  function key(e: KeyboardEvent) {
    if (e.key === 'ArrowLeft') shared.inv.split = Math.max(0.2, shared.inv.split - 0.02);
    else if (e.key === 'ArrowRight') shared.inv.split = Math.min(0.75, shared.inv.split + 0.02);
  }
</script>

{#if panel === 'list'}
  <div class="one"><AlertList /></div>
{:else if panel === 'builder'}
  <div class="one"><TimelineBuilder /></div>
{:else}
  <div class="split" bind:this={wrap} style="grid-template-columns: minmax(280px, {shared.inv.split * 100}fr) 8px minmax(380px, {(1 - shared.inv.split) * 100}fr)">
    <section class="half" aria-label="Alerts"><AlertList /></section>
    <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
    <div class="div" class:on={dragging} role="separator" aria-orientation="vertical" aria-label="Resize the two halves" tabindex="0"
      onpointerdown={down} onpointermove={move} onpointerup={() => (dragging = false)} onpointercancel={() => (dragging = false)} onkeydown={key}></div>
    <section class="half" aria-label="Timeline"><TimelineBuilder /></section>
  </div>
{/if}

<style>
  /* the shares are written as 27fr / 73fr, not .27fr / .73fr: when the list is at its smallest width, factors below 1 give
     away only that part of the rest and left an empty strip on the right */
  .split { display: grid; min-height: 0; height: 100%; }
  .half { min-width: 0; min-height: 0; display: flex; flex-direction: column; }
  .half > :global(*) { flex: 1; }
  .div { cursor: col-resize; position: relative; touch-action: none; }
  .div::after { content: ''; position: absolute; left: 3px; top: 0; bottom: 0; width: 2px; background: var(--line); border-radius: 1px; }
  .div:hover::after, .div.on::after, .div:focus-visible::after { background: var(--accent); }
  .one { height: 100%; min-height: 0; display: flex; flex-direction: column; }
  .one > :global(*) { flex: 1; }
</style>
