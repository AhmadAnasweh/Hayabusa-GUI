<script lang="ts">
  // Opens a guide of the help beside the page, from the place where somebody may be stuck (an empty page, a dialog).
  import { app } from '../lib/state.svelte';
  import { guideById } from '../lib/guides';
  let { id, label = 'Show me how' }: { id: string; label?: string } = $props();
</script>

<button class="btn small howto" type="button" onclick={(e) => { e.stopPropagation(); app.guide = id; }} title="A short moving picture: {guideById(id)?.title}" data-testid="howto-{id}"><span aria-hidden="true">▶</span> {label}</button>

<style>
  .howto { white-space: nowrap; }
  .howto span { color: var(--accent); font-size: 10px; }
</style>
