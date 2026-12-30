<script lang="ts">
  // The themes, each shown as a small picture of the app in its own colours. A click applies it at once.
  import { onMount } from 'svelte';
  import { app, prefs, setTheme } from '../lib/state.svelte';
  import { THEMES, themeById } from '../lib/themes';
  import type { Theme } from '../lib/themes';
  import { sevFor } from '../lib/format';

  const GROUPS = ['Windows 11', 'Hayabusa', 'High contrast'] as const;
  let box: HTMLDivElement | undefined = $state();
  const css = (t: Theme) => Object.entries(t.vars).map(([k, v]) => `${k}:${v}`).join(';');
  onMount(() => box?.querySelector<HTMLElement>('[aria-checked="true"]')?.focus({ preventScroll: true }));
  /** arrow keys go through the cards, as in a Windows gallery */
  function key(e: KeyboardEvent) {
    const d = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!d || !box) return;
    const all = [...box.querySelectorAll<HTMLElement>('[role="radio"]')];
    const i = all.indexOf(document.activeElement as HTMLElement);
    all[(i + d + all.length) % all.length]?.focus();
    e.preventDefault();
  }
</script>

{#snippet mock(t: Theme)}
  <span class="mock" style="{css(t)};color-scheme:{t.base}" aria-hidden="true">
    <span class="mt"><i class="lg"></i><i class="ln" style="width:34%"></i><i class="ac"></i></span>
    <span class="mn"><i class="on"></i><i></i><i></i><i></i></span>
    <span class="mc">
      {#each [5, 4, 3, 2] as n, i}<span class="mr" class:sl={i === 1}><i class="sv" style="background:{sevFor(n, t.base).color}"></i><i class="ln" style="width:{[62, 78, 48, 66][i]}%"></i></span>{/each}
    </span>
  </span>
{/snippet}

<div class="veil" role="presentation" onclick={() => (app.themes = false)}></div>
<div class="gal" role="dialog" aria-label="Themes" bind:this={box} data-testid="theme-gallery">
  <div class="gh"><h2>Themes</h2><div class="spacer"></div><button class="btn small ghost" onclick={() => (app.themes = false)} aria-label="Close" title="Close [Esc]">✕</button></div>
  <div role="radiogroup" aria-label="Theme" tabindex="-1" onkeydown={key}>
    <button class="auto" class:sel={prefs.themeId === 'auto'} role="radio" aria-checked={prefs.themeId === 'auto'} onclick={() => setTheme('auto')} data-theme-id="auto">
      <span class="half">{@render mock(themeById('win11-light')!)}{@render mock(themeById('win11-dark')!)}</span>
      <span><b>Same as Windows</b><br /><span class="mut small">Windows 11 light or dark, and it changes when Windows does</span></span>
    </button>
    {#each GROUPS as g}
      <h3>{g}</h3>
      <div class="cards">
        {#each THEMES.filter((t) => t.group === g) as t (t.id)}
          <button class="tc" class:sel={prefs.themeId === t.id} role="radio" aria-checked={prefs.themeId === t.id} onclick={() => setTheme(t.id)} title={t.about} data-theme-id={t.id}>
            {@render mock(t)}
            <span class="nm">{t.name}</span>
          </button>
        {/each}
      </div>
    {/each}
  </div>
  <p class="mut small">T switches between a theme and its light or dark partner. The timeline graphic has its own light / dark switch (☀ on the timeline), so a report stays white on a dark screen.</p>
</div>

<style>
  .veil { position: fixed; inset: 0; z-index: 1400; }
  .gal { position: fixed; right: 12px; top: 52px; z-index: 1401; width: min(560px, calc(100vw - 24px)); max-height: calc(100vh - 64px); overflow: auto; background: var(--panel); border: 1px solid var(--line2); border-radius: 8px; box-shadow: var(--shadow); padding: 12px 14px; animation: in .14s ease-out; }
  @keyframes in { from { opacity: 0; transform: translateY(-6px); } }
  .gh { display: flex; align-items: center; margin-bottom: 8px; }
  h3 { margin: 12px 0 6px; }
  p { margin: 12px 0 0; }
  .cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(124px, 1fr)); gap: 8px; }
  button.tc, button.auto { background: var(--panel); border: 1px solid var(--line2); border-radius: 8px; padding: 6px; cursor: pointer; text-align: left; font-size: 12px; }
  button.tc:hover, button.auto:hover { background: var(--hover); }
  button.sel { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent); }
  .auto { display: flex; gap: 10px; align-items: center; width: 100%; }
  .half { position: relative; width: 112px; height: 62px; flex: none; }
  .half .mock { position: absolute; inset: 0; }
  .half .mock:last-child { clip-path: polygon(58% 0, 100% 0, 100% 100%, 42% 100%); }
  .nm { display: block; padding: 5px 2px 0; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  /* the small picture: everything in it uses the variables of its own theme */
  .mock { display: grid; grid-template: 11px 1fr / 26% 1fr; height: 62px; border-radius: 5px; overflow: hidden; border: 1px solid var(--line2); background: var(--wall), var(--bg); }
  .mock i { display: block; }
  .mt { grid-column: 1 / -1; display: flex; align-items: center; gap: 4px; padding: 0 4px; background: var(--bg2); border-bottom: 1px solid var(--line); }
  .lg { width: 6px; height: 6px; border-radius: 2px; background: var(--accent); }
  .ln { height: 3px; border-radius: 2px; background: var(--fg2); opacity: .75; }
  .ac { margin-left: auto; width: 15px; height: 5px; border-radius: 2px; background: var(--accent); }
  .mn { background: var(--bg2); border-right: 1px solid var(--line); padding: 5px 4px; display: grid; gap: 4px; align-content: start; }
  .mn i { height: 5px; border-radius: 2px; background: var(--hover); }
  .mn i.on { background: var(--sel); box-shadow: inset 2px 0 0 var(--accent); }
  .mc { padding: 5px; display: grid; gap: 3px; align-content: start; }
  .mr { display: flex; align-items: center; gap: 4px; background: var(--panel); border: 1px solid var(--line); border-radius: 2px; padding: 1.5px 3px; }
  .mr.sl { background: var(--sel); }
  .sv { width: 8px; height: 5px; border-radius: 1px; flex: none; }
</style>
