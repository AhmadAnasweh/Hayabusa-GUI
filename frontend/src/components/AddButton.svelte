<script lang="ts">
  // The small + of a row of detections, shown while the mouse is on the row: onto the timeline with one click. A right
  // click on it (or Shift + click) asks for the phase.
  import { inv } from '../lib/state.svelte';
  import { mark, phaseMenu, targetIds } from '../lib/marking';
  let { row }: { row: any } = $props();
  const on = $derived((inv.marks[row.id]?.on_timeline ?? 0) > 0);
  function add(e: MouseEvent) {
    e.stopPropagation();
    e.preventDefault();
    const ids = targetIds(row.id);
    if (e.shiftKey || e.type === 'contextmenu') return phaseMenu(e, ids, row);
    void mark(ids, { timeline: on && ids.length === 1 ? 'remove' : 'add' }, on && ids.length === 1 ? 'Removed from the timeline' : 'Added to the timeline');
  }
</script>

<button class="addb" class:on tabindex="-1" onclick={add} oncontextmenu={add} ondblclick={(e) => e.stopPropagation()} title={on ? 'On the timeline: click to take it off, right-click to change its phase' : 'Add to the timeline [A]. Right-click: with a phase [Shift+A]'} aria-label={on ? 'Remove from the timeline' : 'Add to the timeline'}>{on ? '◆' : '+'}</button>

<style>
  .addb { width: 20px; height: 18px; padding: 0; line-height: 15px; border: 1px solid var(--line2); border-radius: 4px; background: var(--panel2); color: var(--fg); font-weight: 700; font-size: 13px; cursor: pointer; visibility: hidden; }
  .addb:hover { background: var(--accent); color: var(--accent-fg); border-color: var(--accent); }
  /* inherit, not visible: a page in the background is hidden, and "visible" would shine through it */
  .addb.on { visibility: inherit; border-color: transparent; background: none; color: var(--accent); font-size: 10px; }
  :global(.it:hover .addb), :global(.row:hover .addb) { visibility: inherit; }
</style>
