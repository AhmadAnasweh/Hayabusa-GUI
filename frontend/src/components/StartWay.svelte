<script lang="ts">
  // The start page, before a case is open: the way from a folder of logs to a report, as five moving pictures.
  import { app, prefs } from '../lib/state.svelte';
  import { GUIDES, WAY, guideById } from '../lib/guides';
  import GuideGif from './GuideGif.svelte';
  const way = WAY.map((id) => guideById(id)!);
</script>

{#if !prefs.hints.off}
  <section class="panel sw" aria-label="How it works" data-testid="start-way">
    <div class="row">
      <h2>How it works</h2>
      <span class="mut small">From a folder of event logs to a timeline for the report. Click a picture to see it larger.</span>
      <div class="spacer"></div>
      <button class="btn small" onclick={() => { app.guideBig = true; app.guide = ''; }} data-testid="all-guides">All {GUIDES.length} moving pictures</button>
      <button class="btn small ghost" onclick={() => (prefs.hints.off = true)} title="Hide this and the hints on the pages. The settings bring them back" aria-label="Hide">✕</button>
    </div>
    <ol>
      {#each way as g, i (g.id)}
        <li><button onclick={() => { app.guideBig = true; app.guide = g.id; }} data-guide={g.id}><GuideGif id={g.id} alt="" /><b><span class="n">{i + 1}</span>{g.title}</b><span class="mut small">{g.about}</span></button></li>
      {/each}
    </ol>
  </section>
{/if}

<style>
  .sw { margin-top: 0; }
  ol { list-style: none; margin: 10px 0 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; }
  li button { width: 100%; display: grid; gap: 4px; text-align: left; background: none; border: 0; padding: 0; cursor: zoom-in; color: inherit; }
  li button:hover :global(img) { border-color: var(--accent); }
  li b { font-size: 13px; margin-top: 3px; }
  .n { display: inline-grid; place-items: center; width: 18px; height: 18px; border-radius: 50%; background: var(--accent); color: var(--accent-fg); font-size: 11px; margin-right: 6px; }
</style>
