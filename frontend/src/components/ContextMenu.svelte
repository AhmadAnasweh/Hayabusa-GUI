<script lang="ts">
  // The one right-click menu of the app (app.menu): values in tables and in the detail panel, tabs.
  import { tick } from 'svelte';
  import { app } from '../lib/state.svelte';

  let el: HTMLDivElement | undefined = $state();
  let pos = $state({ x: 0, y: 0 });
  $effect(() => {
    const m = app.menu;
    if (!m) return;
    pos = { x: m.x, y: m.y };
    // keep the menu inside the window
    tick().then(() => {
      if (!el) return;
      const r = el.getBoundingClientRect();
      pos = { x: Math.max(4, Math.min(m.x, window.innerWidth - r.width - 6)), y: Math.max(4, Math.min(m.y, window.innerHeight - r.height - 6)) };
      el.querySelector<HTMLButtonElement>('button:not(:disabled)')?.focus();
    });
  });
  function close() {
    app.menu = null;
  }
  function pick(a?: () => void) {
    close();
    a?.();
  }
  function key(e: KeyboardEvent) {
    if (!el) return;
    const bs = [...el.querySelectorAll<HTMLButtonElement>('button:not(:disabled)')];
    const i = bs.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === 'ArrowDown') { bs[(i + 1) % bs.length]?.focus(); e.preventDefault(); }
    else if (e.key === 'ArrowUp') { bs[(i - 1 + bs.length) % bs.length]?.focus(); e.preventDefault(); }
    else if (e.key === 'Escape') { close(); e.preventDefault(); e.stopPropagation(); }
  }
</script>

<svelte:window onmousedown={(e) => { if (app.menu && el && !el.contains(e.target as Node)) close(); }} onblur={close} onresize={close} />

{#if app.menu}
  <div class="ctx" bind:this={el} style="left:{pos.x}px;top:{pos.y}px" role="menu" tabindex="-1" aria-label={app.menu.title ?? 'Menu'} onkeydown={key}>
    {#if app.menu.title}<div class="ttl mono">{app.menu.title}</div>{/if}
    {#each app.menu.items as it}
      {#if it.separator}<div class="sep"></div>
      {:else}<button role="menuitem" disabled={it.disabled} onclick={() => pick(it.action)}><span class="lbl">{it.label}</span>{#if it.hint}<span class="hint">{it.hint}</span>{/if}</button>{/if}
    {/each}
  </div>
{/if}

<style>
  .ctx { position: fixed; z-index: 3000; min-width: 240px; max-width: min(520px, 90vw); background: var(--panel); border: 1px solid var(--line2); border-radius: var(--radius); box-shadow: 0 10px 28px rgba(0, 0, 0, .35); padding: 4px; }
  .ttl { font-size: 11px; color: var(--mut); padding: 3px 8px 5px; border-bottom: 1px solid var(--line); margin-bottom: 3px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  button { display: flex; gap: 14px; width: 100%; text-align: left; background: none; border: 0; border-radius: 4px; padding: 5px 8px; cursor: pointer; align-items: baseline; }
  button:hover:not(:disabled), button:focus-visible { background: var(--hover); outline: none; }
  button:disabled { opacity: .45; cursor: default; }
  .lbl { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .hint { color: var(--mut); font-size: 11px; white-space: nowrap; }
  .sep { height: 1px; background: var(--line); margin: 3px 4px; }
</style>
