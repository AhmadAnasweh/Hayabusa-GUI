<script lang="ts">
  // In the place of a list whose first answer is still on its way. The first time a case is opened its detections are prepared for the
  // search, which takes a while on a large case: an empty list looked as if there was nothing.
  import { app } from '../lib/state.svelte';
  const pct = $derived(app.indexing?.total ? Math.min(100, Math.round((100 * app.indexing.done) / app.indexing.total)) : null);
</script>

<div class="empty pre" role="status" data-testid="preparing">
  {#if app.indexing}<b>Preparing the detections of this case{pct === null ? '…' : `: ${pct} %`}</b><br />Only the first time. Searches and lists are quick afterwards.{:else}Loading…{/if}
</div>

<style>
  /* not for the blink of an eye that an answer takes normally */
  .pre { animation: late .2s .35s both; }
  @keyframes late { from { opacity: 0; } }
</style>
