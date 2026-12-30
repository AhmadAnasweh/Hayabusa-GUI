<script lang="ts">
  // Stands where an answer did not come (the antivirus cut it out, the server had an error). What was shown before belonged to
  // another question: a page clears it, or says that it is the state before. The message stays until the answer is there.
  import { retryBlocked } from '../lib/api';
  import type { Failure } from '../lib/api';
  let { failed, onretry, note = '' }: { failed: Failure; onretry: () => void; note?: string } = $props();
</script>

<div class="na" role="alert" data-testid="no-answer">
  <span class="ic" aria-hidden="true">!</span>
  <div class="tx">
    {#if failed.blocked}
      <b>Your antivirus blocked this answer.</b> It holds attack commands from the logs, and the antivirus reads web traffic, also on this computer. The case is fine and nothing is lost.
    {:else}<b>No answer.</b> {failed.text}{/if}
    {note}
  </div>
  <button class="btn small" onclick={() => { retryBlocked(); onretry(); }} title={failed.blocked ? 'Asks once more: when the antivirus is paused or trusts Hayabusa GUI' : 'Asks once more'}>Try again</button>
</div>

<style>
  .na { display: flex; gap: 10px; align-items: center; padding: 8px 10px; background: var(--warn-bg); color: var(--warn-fg); border: 1px solid var(--amber-line); border-radius: var(--radius-card); font-size: 12.5px; flex: none; align-self: start; }
  .ic { width: 20px; height: 20px; flex: none; display: grid; place-items: center; border-radius: 50%; background: var(--amber-bg); color: #1a1a1a; font-weight: 800; }
  .tx { flex: 1; min-width: 0; overflow-wrap: anywhere; }
</style>
