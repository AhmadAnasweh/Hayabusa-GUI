<script lang="ts">
  // One page and its own detail panel. Pages stay mounted (hidden) once opened, so their query, results and
  // scroll position are there when the analyst comes back; opening a page with new parameters (a link from
  // another page) starts it afresh.
  import { setContext } from 'svelte';
  import type { Tab } from '../lib/state.svelte';
  import CaseView from '../views/CaseView.svelte';
  import SummaryView from '../views/SummaryView.svelte';
  import TimelineView from '../views/TimelineView.svelte';
  import GraphView from '../views/GraphView.svelte';
  import ProcessView from '../views/ProcessView.svelte';
  import SearchView from '../views/SearchView.svelte';
  import InvestigationView from '../views/InvestigationView.svelte';
  import AnnotationsView from '../views/AnnotationsView.svelte';
  import ExportView from '../views/ExportView.svelte';
  import AlertsView from '../views/AlertsView.svelte';
  import DevicesView from '../views/DevicesView.svelte';
  import AnomalyView from '../views/AnomalyView.svelte';
  import PivotView from '../views/PivotView.svelte';
  import IntelView from '../views/IntelView.svelte';
  import DetailDrawer from './DetailDrawer.svelte';

  let { tab, active }: { tab: Tab; active: boolean } = $props();
  // svelte-ignore state_referenced_locally
  setContext('soc-tab', tab);
  const FILL = ['search', 'graph', 'timeline', 'custom', 'process', 'alerts', 'intel', 'pivot', 'investigation'];
</script>

<div class="pane" class:active class:with-detail={!!tab.detail} data-view={tab.view} aria-hidden={!active} inert={!active}>
  <section class="view" class:fill={FILL.includes(tab.view)} aria-label={tab.title}>
    {#key tab.version}
      {#if tab.view === 'case'}
        <CaseView />
      {:else if tab.view === 'summary'}
        <SummaryView />
      {:else if tab.view === 'alerts'}
        <AlertsView />
      {:else if tab.view === 'search'}
        <SearchView />
      {:else if tab.view === 'investigation'}
        <InvestigationView />
      {:else if tab.view === 'timeline'}
        <TimelineView sources="builtin" title="Detection timeline" />
      {:else if tab.view === 'custom'}
        <TimelineView sources="custom" title="Custom Sigma timeline" note="Detections from your own Sigma rules, the community packs you selected and IOC lists. All of them were executed by Hayabusa; the built-in Hayabusa rules are on the Detection timeline." />
      {:else if tab.view === 'devices'}
        <DevicesView />
      {:else if tab.view === 'anomaly'}
        <AnomalyView />
      {:else if tab.view === 'graph'}
        <GraphView />
      {:else if tab.view === 'pivot'}
        <PivotView />
      {:else if tab.view === 'process'}
        <ProcessView />
      {:else if tab.view === 'intel'}
        <IntelView />
      {:else if tab.view === 'annotations'}
        <AnnotationsView />
      {:else if tab.view === 'export'}
        <ExportView />
      {/if}
    {/key}
  </section>
  {#if tab.detail}
    <DetailDrawer />
  {/if}
</div>

<style>
  .pane { position: absolute; inset: 0; display: grid; grid-template-columns: minmax(0, 1fr); min-height: 0; min-width: 0; }
  .pane.with-detail { grid-template-columns: minmax(0, 1fr) clamp(360px, 34%, 620px); }
  /* half a screen: the details lie over the page instead of pressing it together */
  @media (max-width: 1240px) {
    .pane.with-detail { grid-template-columns: minmax(0, 1fr); }
    .pane.with-detail > :global(.drawer) { position: absolute; top: 0; right: 0; bottom: 0; width: min(560px, 94%); z-index: 40; background: var(--bg2); box-shadow: var(--shadow); }
  }
  /* hidden, not removed: graphs keep their size, pages keep their scroll position */
  .pane:not(.active) { visibility: hidden; pointer-events: none; }
  .view { min-height: 0; min-width: 0; overflow: auto; padding: 12px; }
  /* pages that fit the window: their own lists scroll, the page does not */
  .view.fill { overflow: auto; display: flex; flex-direction: column; }
  .view.fill > :global(*) { flex: 1; min-height: 0; }
  .view.fill > :global(.tooltip) { flex: none; }
</style>
