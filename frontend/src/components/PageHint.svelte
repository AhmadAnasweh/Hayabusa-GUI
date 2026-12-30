<script lang="ts">
  // On top of a page until it is closed there: what can be done here, as a moving picture with its steps. For somebody who opens the page
  // for the first time. "Got it" closes it on this page for good, in every window; the settings bring all of them back.
  import { app, prefs } from '../lib/state.svelte';
  import { guidesFor, hintFor } from '../lib/guides';
  import GuideGif from './GuideGif.svelte';

  let w = $state(1600), h = $state(950);
  const g = $derived(hintFor(app.view));
  const show = $derived(!!g && !app.detached && app.view !== 'case' && !prefs.hints.off && !prefs.hints.closed.includes(app.view));
  const others = $derived(g ? guidesFor(app.view).filter((x) => x.id !== g.id) : []);
  /** little room: one line, the picture is one click away */
  const small = $derived(w < 1000 || h < 700);
  /** not much room: fewer lines, the rest is in the larger picture */
  const tight = $derived(w < 1500 || h < 880);
  const close = () => (prefs.hints.closed = [...prefs.hints.closed, app.view]);
</script>

<svelte:window bind:innerWidth={w} bind:innerHeight={h} />

{#if show && g}
  <section class="ph" class:small class:tight aria-label="How this page works" data-testid="page-hint">
    {#if small}
      <button class="btn small" onclick={() => (app.guide = g.id)}><span class="pl" aria-hidden="true">▶</span> {g.title}</button>
      <span class="mut small tx1">{g.about}</span>
    {:else}
      <button class="pic" onclick={() => (app.guide = g.id)} title="Larger, with the steps beside your work" aria-label="{g.title}: show it larger"><GuideGif id={g.id} /></button>
      <div class="tx">
        <b>{g.title}</b>
        <ol>{#each g.steps.slice(0, tight ? 3 : 4) as s}<li>{s}</li>{/each}</ol>
      </div>
      {#if others.length}
        <div class="more"><span class="mut small">Also on this page</span>{#each others.slice(0, tight ? 4 : 5) as o}<button class="lk" onclick={() => (app.guide = o.id)} title={o.about}>▶ {o.title}</button>{/each}{#if others.length > (tight ? 4 : 5)}<button class="lk" onclick={() => (app.guide = '')}>and {others.length - (tight ? 4 : 5)} more…</button>{/if}</div>
      {/if}
    {/if}
    <div class="end">
      <button class="btn small primary" onclick={close} title="Close this on this page. The help (F1) always has it" data-testid="hint-ok">Got it</button>
      <button class="lk mut" onclick={() => (prefs.hints.off = true)} title="No such hints on any page. The settings bring them back" data-testid="hint-off">not on any page</button>
    </div>
  </section>
{/if}

<style>
  .ph { flex: none; display: flex; gap: 14px; align-items: flex-start; margin: 10px 12px 0; padding: 8px 10px; background: var(--panel); border: 1px solid var(--line2); border-left: 3px solid var(--accent); border-radius: var(--radius-card); }
  .ph.small { align-items: center; gap: 8px; padding: 4px 8px; }
  .pic { flex: none; width: 208px; padding: 0; border: 0; background: none; cursor: zoom-in; }
  .pic:hover :global(img) { border-color: var(--accent); }
  .tx { flex: 1.6; min-width: 0; }
  .tx1 { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  ol { margin: 5px 0 0; padding-left: 20px; display: grid; gap: 2px; font-size: 12.5px; color: var(--fg2); }
  ol li::marker { color: var(--accent); font-weight: 700; }
  .more { flex: 1; min-width: 0; display: grid; gap: 2px; justify-items: start; align-content: start; }
  .lk { background: none; border: 0; padding: 0; color: var(--accent); cursor: pointer; text-align: left; font-size: 12.5px; }
  .lk.mut { color: var(--mut); font-size: 11px; }
  .lk:hover { text-decoration: underline; }
  .end { flex: none; display: grid; gap: 6px; justify-items: end; align-self: stretch; align-content: space-between; }
  .small .end { display: flex; align-items: center; }
  .tight .pic { width: 176px; }
  .tight ol, .tight .lk { font-size: 12px; }
  .tight ol { margin-top: 3px; gap: 1px; }
  .pl { color: var(--accent); font-size: 10px; }
</style>
