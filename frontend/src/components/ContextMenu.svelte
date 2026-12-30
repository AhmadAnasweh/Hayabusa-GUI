<script lang="ts">
  // The one right-click menu of the app (app.menu), with submenus, colour swatches and check marks.
  // Keyboard: arrows move, Right / Enter opens a submenu, Left / Escape goes back.
  import { tick } from 'svelte';
  import { app } from '../lib/state.svelte';
  import type { MenuItem } from '../lib/state.svelte';

  let el: HTMLDivElement | undefined = $state();
  let pos = $state({ x: 0, y: 0 });
  // open submenus, one per level: index of the item and the box position
  let subs: { items: MenuItem[]; x: number; y: number; parent: number }[] = $state([]);
  let subEls: HTMLDivElement[] = $state([]);

  $effect(() => {
    const m = app.menu;
    subs = [];
    if (!m) return;
    pos = { x: m.x, y: m.y };
    tick().then(() => {
      if (!el) return;
      const r = el.getBoundingClientRect();
      pos = { x: Math.max(4, Math.min(m.x, window.innerWidth - r.width - 6)), y: Math.max(4, Math.min(m.y, window.innerHeight - r.height - 6)) };
      el.querySelector<HTMLButtonElement>('button:not(:disabled)')?.focus();
    });
  });
  function close() {
    settle();
    app.menu = null;
    subs = [];
  }
  function pick(it: MenuItem) {
    if (it.children) return;
    close();
    it.action?.();
  }
  async function openSub(level: number, idx: number, items: MenuItem[], btn: HTMLElement, focus = false) {
    const r = btn.getBoundingClientRect();
    subs = [...subs.slice(0, level), { items, x: r.right - 2, y: r.top - 5, parent: idx }];
    await tick();
    const box = subEls[level];
    if (!box) return;
    const b = box.getBoundingClientRect();
    const s = subs[level];
    // flip to the left side / up when there is no room
    const x = s.x + b.width > window.innerWidth - 4 ? Math.max(4, r.left - b.width + 2) : s.x;
    const y = Math.max(4, Math.min(s.y, window.innerHeight - b.height - 6));
    subs[level] = { ...s, x, y };
    if (focus) box.querySelector<HTMLButtonElement>('button:not(:disabled)')?.focus();
  }
  // The way from an item to its submenu is a diagonal over other items. While the mouse heads for the open submenu they do
  // not take it away; when it stops on one of them (or turns), that one counts.
  let last = { x: 0, y: 0 };
  let wait: { t: ReturnType<typeof setTimeout>; level: number; run: () => void } | null = null;
  function heading(level: number, x: number, y: number) {
    const b = subs[level] && subEls[level]?.getBoundingClientRect();
    if (!b) return false;
    const right = b.left + b.width / 2 > x;
    const ex = right ? b.left : b.right;
    if (right ? x >= ex || x <= last.x : x <= ex || x >= last.x) return false;
    // inside the triangle between where the mouse was and the near edge of the submenu (a little larger than it)
    const k = (x - last.x) / (ex - last.x);
    return y >= last.y + (b.top - 24 - last.y) * k - 3 && y <= last.y + (b.bottom + 24 - last.y) * k + 3;
  }
  function settle() {
    if (wait) clearTimeout(wait.t);
    wait = null;
  }
  function hover(level: number, idx: number, it: MenuItem, e: MouseEvent) {
    const btn = e.currentTarget as HTMLElement;
    const run = () => {
      settle();
      if (it.children && !it.disabled) { if (subs[level]?.parent !== idx) openSub(level, idx, it.children, btn); }
      else if (subs.length > level) subs = subs.slice(0, level);
    };
    settle();
    if (subs[level] && subs[level].parent !== idx && heading(level, e.clientX, e.clientY)) wait = { t: setTimeout(run, 320), level, run };
    else run();
  }
  function moved(e: MouseEvent) {
    if (!app.menu) return;
    if (wait && Math.hypot(e.clientX - last.x, e.clientY - last.y) > 1) {
      const w = wait;
      clearTimeout(w.t);
      if (heading(w.level, e.clientX, e.clientY)) wait = { ...w, t: setTimeout(w.run, 320) };
      else if (subEls[w.level]?.contains(e.target as Node)) wait = null; // arrived
      else w.run();
    }
    last = { x: e.clientX, y: e.clientY };
  }
  function key(e: KeyboardEvent, level: number) {
    const box = level === 0 ? el : subEls[level - 1];
    if (!box) return;
    const bs = [...box.querySelectorAll<HTMLButtonElement>(':scope > button:not(:disabled)')];
    const i = bs.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === 'ArrowDown') { bs[(i + 1) % bs.length]?.focus(); e.preventDefault(); }
    else if (e.key === 'ArrowUp') { bs[(i - 1 + bs.length) % bs.length]?.focus(); e.preventDefault(); }
    else if (e.key === 'ArrowRight' || (e.key === 'Enter' && (document.activeElement as HTMLElement)?.dataset.sub)) {
      const b = document.activeElement as HTMLButtonElement;
      const idx = Number(b?.dataset.idx);
      const items = level === 0 ? app.menu?.items : subs[level - 1]?.items;
      const it = items?.[idx];
      if (it?.children) { openSub(level, idx, it.children, b, true); e.preventDefault(); }
    } else if (e.key === 'ArrowLeft' && level > 0) {
      // close this submenu and go back to the item that opened it
      const parentIdx = subs[level - 1]?.parent;
      subs = subs.slice(0, level - 1);
      const parentBox = level - 1 === 0 ? el : subEls[level - 2];
      parentBox?.querySelector<HTMLButtonElement>(`:scope > button[data-idx="${parentIdx}"]`)?.focus();
      e.preventDefault();
    } else if (e.key === 'Escape') { close(); e.preventDefault(); e.stopPropagation(); }
  }
  function outside(e: MouseEvent) {
    if (!app.menu) return;
    const t = e.target as Node;
    if (el?.contains(t) || subEls.some((s) => s?.contains(t))) return;
    close();
  }
</script>

<svelte:window onmousemove={moved} onmousedown={outside} onblur={close} onresize={close} />

{#snippet list(items: MenuItem[], level: number)}
  {#each items as it, idx}
    {#if it.separator}<div class="sep"></div>
    {:else if it.header}<div class="hdr">{it.label}</div>
    {:else}
      <button role="menuitem" class:danger={it.danger} disabled={it.disabled} data-idx={idx} data-sub={it.children ? '1' : undefined}
        aria-haspopup={it.children ? 'menu' : undefined}
        class:open={subs[level]?.parent === idx && !!it.children}
        onmouseenter={(e) => hover(level, idx, it, e)}
        onclick={(e) => { if (it.children) openSub(level, idx, it.children, e.currentTarget as HTMLElement, true); else pick(it); }}>
        <span class="ck">{#if it.checked}✓{/if}</span>
        {#if it.swatch}<span class="sw" style="background:{it.swatch}"></span>{/if}
        <span class="lbl">{it.label}</span>
        {#if it.hint}<span class="hint">{it.hint}</span>{/if}
        {#if it.children}<span class="arr">›</span>{/if}
      </button>
    {/if}
  {/each}
{/snippet}

{#if app.menu}
  <div class="ctx" bind:this={el} style="left:{pos.x}px;top:{pos.y}px" role="menu" tabindex="-1" aria-label={app.menu.title ?? 'Menu'} onkeydown={(e) => key(e, 0)} data-testid="context-menu">
    {#if app.menu.title}<div class="ttl">{app.menu.title}</div>{/if}
    {@render list(app.menu.items, 0)}
  </div>
  {#each subs as s, level (level + ':' + s.parent)}
    <div class="ctx sub" bind:this={subEls[level]} style="left:{s.x}px;top:{s.y}px" role="menu" tabindex="-1" onkeydown={(e) => key(e, level + 1)}>
      {@render list(s.items, level + 1)}
    </div>
  {/each}
{/if}

<style>
  .ctx { position: fixed; z-index: 3000; min-width: 250px; max-width: min(560px, 92vw); max-height: 86vh; overflow: auto; background: var(--panel); border: 1px solid var(--line2); border-radius: 8px; box-shadow: 0 12px 30px rgba(0, 0, 0, .38); padding: 4px; }
  .ctx.sub { z-index: 3001; min-width: 220px; }
  .ttl { font-size: 12px; color: var(--fg2); font-weight: 600; padding: 4px 8px 6px; border-bottom: 1px solid var(--line); margin-bottom: 3px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 520px; }
  .hdr { font-size: 11px; color: var(--mut); padding: 5px 8px 2px; text-transform: uppercase; letter-spacing: .04em; }
  button { display: flex; gap: 8px; width: 100%; text-align: left; background: none; border: 0; border-radius: 5px; padding: 5px 8px 5px 4px; cursor: pointer; align-items: center; font-size: 13px; }
  button:hover:not(:disabled), button:focus-visible, button.open { background: var(--hover); outline: none; }
  button:disabled { opacity: .45; cursor: default; }
  button.danger .lbl { color: var(--bad); }
  .ck { width: 14px; text-align: center; color: var(--accent); font-weight: 700; flex: none; }
  .sw { width: 12px; height: 12px; border-radius: 3px; flex: none; box-shadow: inset 0 0 0 1px rgba(0,0,0,.25); }
  .lbl { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .hint { color: var(--mut); font-size: 11px; white-space: nowrap; }
  .arr { color: var(--mut); font-size: 15px; line-height: 1; }
  .sep { height: 1px; background: var(--line); margin: 3px 4px; }
</style>
