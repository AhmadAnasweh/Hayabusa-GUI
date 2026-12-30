<script lang="ts">
  // Help that stays beside the work: the "Show me how" button of the sidebar (on every page) opens a card with the moving
  // picture and the steps for that page. The card does not cover the app, so the steps can be followed while it plays.
  // Made larger, its list is a gallery of all pictures.
  import { app, prefs } from '../lib/state.svelte';
  import { GUIDES, TOPICS, guideById, guidesFor } from '../lib/guides';
  import type { Guide } from '../lib/guides';
  import GuideGif from './GuideGif.svelte';

  let q = $state('');
  let side = $state<'right' | 'left'>('right');
  /** larger because the analyst pressed ⤢ (it stays so), or because it was opened as a gallery on the start page (only until it is closed) */
  let mine = $state(false);
  const big = $derived(mine || app.guideBig);
  function size() {
    mine = !big;
    app.guideBig = false;
  }
  const open = $derived(app.guide !== null);
  const here = $derived(guidesFor(app.view));
  const cur = $derived(guideById(app.guide));
  const at = $derived(cur ? GUIDES.indexOf(cur) : -1);
  const found = $derived.by(() => {
    const w = q.toLowerCase().split(/\s+/).filter(Boolean);
    return w.length ? GUIDES.filter((g) => w.every((x) => `${g.title} ${g.about} ${g.words ?? ''} ${g.steps.join(' ')}`.toLowerCase().includes(x))) : GUIDES;
  });
  // what belongs to the page first, then all of them by what they are about
  const groups = $derived.by(() => {
    const rest = found.filter((g) => !here.includes(g));
    return [{ name: 'On this page', list: here.filter((g) => found.includes(g)) }, ...TOPICS.map((t) => ({ name: t as string, list: rest.filter((g) => g.topic === t) }))].filter((x) => x.list.length);
  });
  // each time the help is opened it starts with everything, not with what was typed last time
  $effect(() => {
    if (open) return;
    q = '';
    app.guideBig = false;
  });
  function show(g: Guide) {
    app.guide = g.id;
  }
</script>

{#if open}
  <aside class="gd {side}" class:big class:gallery={big && !cur} aria-label="Help" data-testid="guide">
    <div class="gh">
      {#if cur}<button class="btn small ghost" onclick={() => (app.guide = '')} title="All guides" aria-label="All guides">‹ All</button>{/if}
      <b class="gt">{cur ? cur.title : 'How do I …?'}</b>
      <button class="btn small ghost" onclick={() => (side = side === 'right' ? 'left' : 'right')} title="Move this card to the other side" aria-label="Move to the other side">⇆</button>
      <button class="btn small ghost" onclick={size} title={big ? 'Smaller' : 'Larger'} aria-label={big ? 'Smaller' : 'Larger'}>{big ? '⤡' : '⤢'}</button>
      <button class="btn small ghost" onclick={() => (app.guide = null)} title="Close [Esc]" aria-label="Close help">✕</button>
    </div>
    {#if cur}
      <div class="gb">
        <GuideGif id={cur.id} alt="{cur.title}: moving picture" calm={false} testid="guide-gif" />
        <ol>{#each cur.steps as s}<li>{s}</li>{/each}</ol>
        {#if here.filter((g) => g !== cur).length}
          <div class="more small"><span class="mut">Also on this page:</span>{#each here.filter((g) => g !== cur) as g}<button class="lk" onclick={() => show(g)}>{g.title}</button>{/each}</div>
        {/if}
        <div class="nx small">
          <button class="lk" disabled={at <= 0} onclick={() => show(GUIDES[at - 1])} title={GUIDES[at - 1]?.title} aria-label="Previous guide">‹ {GUIDES[at - 1]?.title ?? ''}</button>
          <span class="mut" data-testid="guide-place">{at + 1} / {GUIDES.length}</span>
          <button class="lk" disabled={at >= GUIDES.length - 1} onclick={() => show(GUIDES[at + 1])} title={GUIDES[at + 1]?.title} aria-label="Next guide">{GUIDES[at + 1]?.title ?? ''} ›</button>
        </div>
      </div>
    {:else}
      <!-- svelte-ignore a11y_autofocus -->
      <input type="search" placeholder="What do you want to do?" bind:value={q} aria-label="Search the guides" autofocus />
      <div class="gl">
        {#each groups as t (t.name)}
          <h4>{t.name}</h4>
          <div class="gs">
            {#each t.list as g (g.id)}
              <button class="gi" onclick={() => show(g)} data-guide={g.id}>
                <span class="th"><GuideGif id={g.id} /></span>
                <span><b>{g.title}</b><br /><span class="mut small">{g.about}</span></span>
              </button>
            {/each}
          </div>
        {:else}<div class="empty">Nothing found. Try another word, for example "timeline".</div>{/each}
      </div>
      <div class="row small mut">
        <label class="inline"><input type="checkbox" bind:checked={prefs.guideButton} /> "Show me how" button in the sidebar</label>
        <label class="inline"><input type="checkbox" checked={!prefs.hints.off} onchange={(e) => (prefs.hints = { off: !(e.currentTarget as HTMLInputElement).checked, closed: [] })} data-testid="hints-on" /> hints on the pages</label>
      </div>
    {/if}
  </aside>
{/if}

<style>
  /* above the dialogs: they have a "Show me how", too */
  .gd { position: fixed; bottom: 12px; z-index: 1600; width: min(430px, calc(100vw - 24px)); max-height: calc(100vh - 70px); display: flex; flex-direction: column; gap: 8px; background: var(--panel); border: 1px solid var(--line2); border-radius: 8px; box-shadow: var(--shadow); padding: 8px 10px 10px; animation: up .16s ease-out; }
  .gd.right { right: 12px; }
  .gd.left { left: 12px; }
  .gd.big { width: min(780px, calc(100vw - 24px)); }
  .gd.gallery { width: min(1060px, calc(100vw - 24px)); height: calc(100vh - 70px); }
  @keyframes up { from { opacity: 0; transform: translateY(8px); } }
  .gh { display: flex; align-items: center; gap: 2px; }
  .gt { flex: 1; min-width: 0; padding-left: 4px; font-size: 14px; }
  .gb { overflow: auto; display: grid; gap: 8px; }
  ol { margin: 0; padding-left: 22px; display: grid; gap: 4px; }
  ol li::marker { color: var(--accent); font-weight: 700; }
  .more { display: flex; flex-wrap: wrap; gap: 2px 10px; border-top: 1px solid var(--line); padding-top: 6px; }
  .nx { display: grid; grid-template-columns: 1fr auto 1fr; gap: 10px; border-top: 1px solid var(--line); padding-top: 6px; }
  .nx .lk { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; text-align: left; }
  .nx .lk:last-child { text-align: right; }
  .lk { background: none; border: 0; padding: 0; color: var(--accent); cursor: pointer; }
  .lk:disabled { visibility: hidden; }
  .lk:hover { text-decoration: underline; }
  .gl { overflow: auto; min-height: 120px; flex: 1; }
  .gl h4 { margin: 8px 4px 3px; font-size: 12px; color: var(--fg2); font-weight: 600; }
  .gl h4:first-child { margin-top: 0; }
  .gs { display: grid; gap: 4px; }
  .gi { display: flex; gap: 10px; align-items: center; text-align: left; background: none; border: 1px solid transparent; border-radius: 6px; padding: 4px; cursor: pointer; color: inherit; }
  .gi:hover { background: var(--hover); border-color: var(--line); }
  .th { width: 112px; flex: none; }
  .gallery .gs { grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 10px; }
  .gallery .gi { display: grid; gap: 5px; align-content: start; align-items: start; }
  .gallery .th { width: 100%; }
</style>
