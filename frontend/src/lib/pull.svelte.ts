// Hold the mouse on a row and pull over others: they are selected as the mouse passes them, and the list scrolls on when
// it reaches an edge. Pulled sideways onto the timeline they are added to it. The same for every list of detections.
//  * press on a row and pull up or down: selects from that row on (a pull with Ctrl adds to what is selected);
//  * press on a row and pull sideways: carries that one alert to the timeline;
//  * press on a row of a selection of several and pull: drags them all (the browser's own drag, so that it also works
//    from one window to another).
import { app, shared, discover, toast } from './state.svelte';
import { failure } from './api';
import { mark } from './marking';

export interface PullList {
  /** the scrolling element */
  el: () => HTMLElement | undefined;
  /** height of a row, and what is above the first one inside the scrolling element */
  row: number | (() => number);
  top?: number;
  total: () => number;
  idAt: (i: number) => number | undefined;
  /** the row at a height of the window, when rows are not all of one height */
  at?: (y: number) => number;
  /** the text inside a row stays selectable: a pull begins where the mouse leaves its row */
  text?: boolean;
  /** the ids of rows that were passed before they were loaded */
  idsIn: (from: number, to: number) => Promise<number[]>;
}
/** The ids of rows a to b of a search's results, also where the rows were never loaded. */
export async function idsBetween(request: any, a: number, b: number): Promise<number[]> {
  return (await discover<{ ids: number[] }>('discover.ids', { ...request, cap: b + 1 })).ids.slice(a, b + 1);
}
/** A part of what was meant must not pass for all of it: nothing is selected then, and this says why. */
export function notSelected(e: unknown) {
  const f = failure(e);
  toast(`Not selected: ${f.blocked ? 'your antivirus blocked the list of these detections' : f.text}`, 'error');
}
/** Select all: every detection of a list or a search, not only the rows that are loaded. The ids, or null when it did not work. `still`:
 *  whether the list shows the same thing when the answer comes. */
export async function selectAllOf(request: any, total: number, still: () => boolean = () => true): Promise<number[] | null> {
  try {
    const { ids } = await discover<{ ids: number[] }>('discover.ids', { ...request, cap: total });
    if (!still()) return null;
    shared.selection = ids;
    if (ids.length < total) toast(`Selected the first ${ids.length.toLocaleString('en-US')} of ${total.toLocaleString('en-US')}: narrow the period for the rest`, 'info');
    return ids;
  } catch (e) {
    notSelected(e);
    return null;
  }
}
/** Shift + click: everything from the last click to this one joins the selection. */
export async function selectStretch(l: Pick<PullList, 'idAt' | 'idsIn'>, from: number, to: number) {
  const [a, b] = [Math.min(from, to), Math.max(from, to)];
  const ids = new Set(shared.selection);
  try {
    let k = a;
    for (; k <= b; k++) {
      const id = l.idAt(k);
      if (id === undefined) break;
      ids.add(id);
    }
    if (k <= b) for (const id of await l.idsIn(a, b)) ids.add(id);
    shared.selection = [...ids];
  } catch (e) {
    notSelected(e);
  }
}
/** Where detections can be let go: an element with this attribute. */
export const DROP = 'data-tl-drop';

export function pullRows(l: PullList) {
  let st: { i0: number; at: number; x0: number; y0: number; x: number; y: number; id: number; base: number[]; on: boolean; carry: boolean; one: boolean } | null = null;
  let done = 0; // when a pull ended: the click that follows it is not a click
  const rowH = () => (typeof l.row === 'function' ? l.row() : l.row);
  const indexAt = (y: number) => {
    if (l.at) return Math.max(0, Math.min(l.total() - 1, l.at(y)));
    const r = l.el()!.getBoundingClientRect();
    return Math.max(0, Math.min(l.total() - 1, Math.floor((y - r.top + l.el()!.scrollTop - (l.top ?? 0)) / rowH())));
  };
  function select(from: number, to: number) {
    const ids = new Set(st!.base);
    for (let k = Math.min(from, to); k <= Math.max(from, to); k++) {
      const id = l.idAt(k);
      if (id !== undefined) ids.add(id);
    }
    shared.selection = [...ids];
  }
  /** over the timeline (in this window), outside the list */
  const over = (x: number, y: number) => {
    const r = l.el()!.getBoundingClientRect();
    if (x >= r.left && x <= r.right) return null;
    return document.elementFromPoint(x, y)?.closest(`[${DROP}]`) ?? null;
  };
  function step() {
    if (!st?.on || st.one) return;
    const el = l.el();
    if (el && !st.carry) {
      const r = el.getBoundingClientRect();
      const d = st.y < r.top + 14 + (l.top ?? 0) ? st.y - r.top - 14 - (l.top ?? 0) : st.y > r.bottom - 14 ? st.y - r.bottom + 14 : 0;
      if (d) {
        el.scrollTop += Math.sign(d) * Math.min(28, 2 + Math.abs(d) / 3);
        track(st.x, st.y);
      }
    }
    requestAnimationFrame(step);
  }
  function track(x: number, y: number) {
    if (!st) return;
    st.x = x;
    st.y = y;
    if (!st.on) {
      if (l.text ? indexAt(y) === st.i0 : Math.hypot(x - st.x0, y - st.y0) < 5) return;
      st.on = true;
      if (l.text) {
        document.documentElement.style.userSelect = 'none';
        getSelection()?.removeAllRanges();
      }
      // sideways, with the timeline on the page: this alert is taken over there, the rows it crosses are not meant
      st.one = !l.text && Math.abs(x - st.x0) > 1.3 * Math.abs(y - st.y0) && !!document.querySelector(`.pane.active [${DROP}]`);
      select(st.i0, st.i0);
      requestAnimationFrame(step);
    }
    const target = over(x, y);
    st.carry = !!target;
    app.carry = target || st.one ? { n: shared.selection.length, x, y, over: !!target } : null;
    if (st.carry || st.one) return;
    const i = indexAt(y);
    if (i !== st.at || shared.selection.length === 0) {
      st.at = i;
      select(st.i0, i);
    }
  }
  const move = (e: PointerEvent) => track(e.clientX, e.clientY);
  async function up() {
    const s = st;
    stop();
    if (!s?.on) return;
    done = performance.now();
    // rows that went by before they were loaded
    const [a, b] = s.at < 0 ? [s.i0, s.i0] : [Math.min(s.i0, s.at), Math.max(s.i0, s.at)];
    let missing = false;
    for (let k = a; k <= b && !missing; k++) missing = l.idAt(k) === undefined;
    if (missing) {
      try {
        shared.selection = [...new Set([...s.base, ...(await l.idsIn(a, b))])];
      } catch (e) {
        shared.selection = s.base;
        return notSelected(e);
      }
    }
    if (s.carry) await mark([...shared.selection], { timeline: 'add' }, 'Added to the timeline');
  }
  function stop() {
    window.removeEventListener('pointermove', move, true);
    window.removeEventListener('pointerup', up, true);
    window.removeEventListener('pointercancel', stop, true);
    window.removeEventListener('keydown', esc, true);
    st = null;
    app.carry = null;
    if (l.text) document.documentElement.style.userSelect = '';
  }
  function esc(e: KeyboardEvent) {
    if (e.key !== 'Escape' || !st) return;
    if (st.on) shared.selection = st.base;
    stop();
    e.preventDefault();
    e.stopPropagation();
  }
  return {
    /** pointerdown on row i */
    down(e: PointerEvent, i: number) {
      const id = l.idAt(i);
      if (e.button !== 0 || e.shiftKey || id === undefined || (e.target as Element).closest(l.text ? 'button, a' : 'button, input, a')) return;
      // one of several selected rows: the browser drags them
      if (!l.text && !e.ctrlKey && !e.metaKey && shared.selection.length > 1 && shared.selection.includes(id)) return;
      stop();
      st = { i0: i, at: -1, x0: e.clientX, y0: e.clientY, x: e.clientX, y: e.clientY, id, base: e.ctrlKey || e.metaKey ? [...shared.selection] : [], on: false, carry: false, one: false };
      window.addEventListener('pointermove', move, true);
      window.addEventListener('pointerup', up, true);
      window.addEventListener('pointercancel', stop, true);
      window.addEventListener('keydown', esc, true);
    },
    /** true for the click event that ends a pull */
    pulled: () => performance.now() - done < 80,
  };
}
