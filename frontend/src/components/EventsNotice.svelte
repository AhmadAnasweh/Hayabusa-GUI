<script lang="ts">
  // Shown above every page while something is missing in the case because an analysis stopped early:
  //  * Hayabusa did not finish: there are no detections, or not all of them. That must never look like logs without findings, and
  //    only analysing the evidence again helps;
  //  * the raw events were not (completely) read: the detections are there, but the process tree, devices, topology, anomaly and
  //    raw-event pages have nothing to show. One click reads them; Hayabusa does not run again, and marks and the timeline stay.
  import { app, caseHealth, toast, go, refreshStatus } from '../lib/state.svelte';
  import { call } from '../lib/api';
  import { fmtNum, fmtBytes } from '../lib/format';

  let { compact = false }: { compact?: boolean } = $props();
  const h = $derived(caseHealth());
  const running = $derived(!!app.status?.progress?.running);
  const all = $derived(h && h.unread >= h.files);
  const gone = $derived(h && h.unread > 0 && h.missing >= h.unread);
  const stopped = $derived((h?.no_detections ?? '') as string);
  /** the evidence of this case once more, by way of the rules as before every analysis */
  function again() {
    app.startWith = [...h.roots];
    go('case');
  }
  let starting = $state(false);
  async function read() {
    starting = true;
    try {
      await call('ingest.start', { events_only: true });
      await refreshStatus();
      go('case');
    } catch (e) {
      toast(String(e), 'error');
    }
    starting = false;
  }
</script>

{#if (stopped || h?.unread > 0 || h?.unfinished) && !running}
  <div class="en" class:compact role="status" data-testid="events-notice">
    <span class="ic" aria-hidden="true">!</span>
    <div class="tx">
      {#if stopped}
        <b>{h.alerts ? 'Detections are missing in this case.' : 'This case has no detections, and that does not mean that the logs are clean.'}</b>
        {stopped}{h.last_error && !stopped.includes(h.last_error) ? ` (${h.last_error})` : ''}. Analyse the evidence again: what is in the case already stays, and nothing is listed twice.
        {#if gone}<br />The evidence is no longer at <span class="mono">{h.folder}</span>: connect the drive or put the folder back first.{/if}
      {:else if !h.unread}
        <b>The last analysis was not finished.</b> The events were read, but the links between them, the connections and the baseline rules were not worked out: the process tree, devices, network topology and anomaly dashboard may be incomplete.
      {:else}
      <b>{all ? 'The events behind these detections were never read' : `The events of ${fmtNum(h.unread)} of ${fmtNum(h.files)} log files were never read`}.</b>
      {#if h.last_error}The analysis stopped with "{h.last_error}" before it reached them.{:else}The analysis that added this evidence stopped before it reached them.{/if}
      That is why the process tree, devices, network topology, anomaly dashboard and raw events are {all ? 'empty' : 'incomplete'}.
      {#if gone}<br />The evidence is no longer at <span class="mono">{h.folder}</span>: connect the drive or put the folder back, then press the button.{:else if !compact}<span class="mut">Your marks and the timeline stay as they are.</span>{/if}
      {/if}
    </div>
    {#if stopped}<button class="btn small primary" onclick={again} disabled={!h.roots?.length} data-testid="analyse-again" title="Hayabusa runs again over {(h.roots ?? []).join(', ')}">Analyse again…</button>
    {:else}<button class="btn small primary" onclick={read} disabled={starting} data-testid="read-events" title={h.unread ? `Reads ${fmtNum(h.unread)} log files (${fmtBytes(h.unread_bytes)}) from ${h.folder}. Hayabusa does not run again.` : 'Only the last steps are done again. Hayabusa does not run again.'}>{h.unread ? 'Read the events now' : 'Finish it now'}</button>{/if}
  </div>
{/if}

<style>
  .en { display: flex; gap: 10px; align-items: center; flex: none; margin: 10px 12px 0; padding: 7px 10px; background: var(--warn-bg); color: var(--warn-fg); border: 1px solid var(--amber-line); border-radius: var(--radius-card); font-size: 12.5px; }
  .en.compact { margin: 6px 0; align-items: flex-start; flex-direction: column; }
  .en.compact .ic { display: none; }
  .ic { width: 20px; height: 20px; flex: none; display: grid; place-items: center; border-radius: 50%; background: var(--amber-bg); color: #1a1a1a; font-weight: 800; }
  .tx { flex: 1; min-width: 0; }
  .mut { color: inherit; opacity: .85; }
</style>
