// Test matrix item 3: the Detection timeline with a real mouse — drag-select a range, resize / move the selection,
// hover (crosshair, tooltips that stay on screen), click markers and aggregated squares, presets, start / end inputs,
// zoom (buttons, keys, wheel), pan, reset, every zoom level, a drag released outside the chart, and every host lane
// reachable. This is the page whose broken time selection and hover the rebuild had to fix (TEST_REPORT §Timeline).
// Data: the public hayabusa-sample-evtx case (68 hosts, 40,653 detections over several years).
import { test, expect, Hg } from '../lib/fixtures';
import type { Locator, Page } from '@playwright/test';
import { revealLane } from '../lib/ui';

type Hit = { x: number; y: number; kind: string; id?: number; ts?: number; lane?: string; n?: number; t0?: number; t1?: number };
type TL = {
  hits: Hit[]; lanes: string[]; mode: string; lo: number; hi: number; dataLo: number; dataHi: number; scrollY: number; viewH: number;
  plotLeft: number; plotW: number; axisH: number; laneH: number; total: number; hover: number | null; sel: { a: number; b: number } | null;
};
type Box = { x: number; y: number; width: number; height: number };

const tl = (page: Page): Promise<TL> => page.evaluate(() => (window as any).__socTimeline);
const tsAt = (t: TL, px: number) => t.lo + ((px - t.plotLeft) / t.plotW) * (t.hi - t.lo);
const pxAt = (t: TL, ts: number) => t.plotLeft + ((ts - t.lo) / (t.hi - t.lo)) * t.plotW;
const usPerPx = (t: TL) => (t.hi - t.lo) / t.plotW;
const fmtUtc = (us: number) => new Date(Math.floor(us / 1000)).toISOString().slice(0, 19).replace('T', ' ');

/** The view has settled: nothing loading and the drawing no longer changes. */
async function settle(hg: Hg): Promise<TL> {
  await expect(hg.pane().locator('.toolbar .mut.small', { hasText: 'loading' })).toBeHidden({ timeout: 30_000 }); // it keeps its place: nothing moves when it comes and goes
  let prev = '';
  for (let i = 0; i < 60; i++) {
    const t = await tl(hg.page);
    const k = t ? `${t.lo}|${t.hi}|${t.mode}|${t.total}|${t.hits.length}|${t.lanes.length}|${t.scrollY}` : '';
    if (t && k === prev) return t;
    prev = k;
    await hg.page.waitForTimeout(200);
  }
  throw new Error('the timeline did not settle');
}

async function open(hg: Hg) {
  const pane = await hg.view('timeline');
  await expect(pane.getByTestId('tl-status')).toContainText('detection', { timeout: 60_000 });
  const t = await settle(hg);
  const canvas = pane.locator('canvas');
  const wrap = pane.locator('.tl');
  return { pane, canvas, wrap, t };
}

async function boxes(canvas: Locator, wrap: Locator): Promise<{ cb: Box; wb: Box }> {
  return { cb: (await canvas.boundingBox())!, wb: (await wrap.boundingBox())! };
}

/** A mouse drag in small steps (like a hand). */
async function drag(page: Page, a: { x: number; y: number }, b: { x: number; y: number }, opts: { steps?: number; button?: 'left' | 'middle'; shift?: boolean } = {}) {
  if (opts.shift) await page.keyboard.down('Shift');
  await page.mouse.move(a.x, a.y);
  await page.mouse.down({ button: opts.button ?? 'left' });
  const n = opts.steps ?? 14;
  for (let i = 1; i <= n; i++) await page.mouse.move(a.x + ((b.x - a.x) * i) / n, a.y + ((b.y - a.y) * i) / n);
  await page.mouse.up({ button: opts.button ?? 'left' });
  if (opts.shift) await page.keyboard.up('Shift');
}

/** Select [f1, f2] of the plot width by dragging across empty lane space. */
async function selectByDrag(hg: Hg, canvas: Locator, wrap: Locator, f1: number, f2: number) {
  const t = await settle(hg);
  const { cb, wb } = await boxes(canvas, wrap);
  const y = wb.y + t.axisH + 6; // just below the axis strip, on the first lane's line
  const x1 = cb.x + t.plotLeft + t.plotW * f1, x2 = cb.x + t.plotLeft + t.plotW * f2;
  await drag(hg.page, { x: x1, y }, { x: x2, y });
  return { t, from: tsAt(t, x1 - cb.x), to: tsAt(t, x2 - cb.x) };
}

test.describe('Detection timeline interaction', () => {
  test('all detections and every host lane are shown by default; the wheel scrolls to every lane', async ({ hg }) => {
    const { pane, wrap, t } = await open(hg);
    const ov = await hg.api('case.overview');
    const whole = await hg.api('timeline', { from_ts: null, to_ts: null, min_level: 1, lane: 'host', max_items: 1, bins: 100, sources: 'builtin', hosts: [] });
    // all severities by default (the old page hid informational), all detections of the case in view
    await expect(pane.locator('select').first()).toHaveValue('1');
    expect(t.total).toBe(ov.counts.alerts);
    expect(t.lanes.length).toBe(whole.lanes.length);
    expect(t.lanes.length).toBeGreaterThan(50);
    await expect(pane.getByTestId('tl-status')).toContainText(`${t.total.toLocaleString('en-US')} detections in view on ${t.lanes.length} hosts`);
    await hg.shot('whole-case');

    // the lanes do not fit: the wheel over them must scroll (not zoom), down to the last host
    expect(await wrap.evaluate((el) => el.scrollHeight > el.clientHeight)).toBe(true);
    const { wb } = await boxes(pane.locator('canvas'), wrap);
    await hg.page.mouse.move(wb.x + wb.width / 2, wb.y + wb.height * 0.7);
    await hg.page.mouse.wheel(0, 500);
    await expect.poll(() => wrap.evaluate((el) => el.scrollTop), { message: 'the wheel scrolls the host lanes' }).toBeGreaterThan(0);
    const t1 = await settle(hg);
    expect(t1.hi - t1.lo, 'scrolling did not zoom').toBeCloseTo(t.hi - t.lo, -6);
    for (let i = 0; i < 12; i++) await hg.page.mouse.wheel(0, 1200);
    await expect.poll(() => wrap.evaluate((el) => Math.ceil(el.scrollTop + el.clientHeight) >= el.scrollHeight)).toBe(true);
    const t2 = await settle(hg);
    const lastTop = t2.axisH + (t2.lanes.length - 1) * t2.laneH;
    expect(lastTop, 'last lane below the sticky axis').toBeGreaterThanOrEqual(t2.scrollY + t2.axisH);
    expect(lastTop + t2.laneH, 'last lane fully visible').toBeLessThanOrEqual(t2.scrollY + t2.viewH + 1);
    await hg.shot('scrolled-to-the-last-host');

    // the sticky axis covers lanes scrolled under it: no hidden marker may react there
    const hidden = t2.hits.find((h) => h.y < t2.scrollY + t2.axisH - 4 && h.y > t2.scrollY + 4 && h.x > t2.plotLeft + 5);
    if (hidden) {
      const { cb } = await boxes(pane.locator('canvas'), wrap);
      await hg.page.mouse.move(cb.x + hidden.x, cb.y + hidden.y);
      await hg.page.waitForTimeout(150);
      await expect(hg.page.locator('.tooltip'), 'no tooltip of a marker hidden under the axis').toHaveCount(0);
    }
  });

  test('drag selects a time range, also when the mouse is released outside the chart', async ({ hg }) => {
    const { pane, canvas, wrap } = await open(hg);
    const sel = await selectByDrag(hg, canvas, wrap, 0.3, 0.55);
    let r = (await hg.caseUi()).range;
    expect(Math.abs(r.from - sel.from)).toBeLessThanOrEqual(2 * usPerPx(sel.t));
    expect(Math.abs(r.to - sel.to)).toBeLessThanOrEqual(2 * usPerPx(sel.t));
    await expect(pane.getByLabel('Range start')).toHaveValue(fmtUtc(r.from));
    await expect(pane.getByLabel('Range end')).toHaveValue(fmtUtc(r.to));
    // the view zooms to the selection: both edges on screen, with room to grab them
    let t = await settle(hg);
    expect(t.sel).not.toBeNull();
    expect(t.sel!.a).toBeGreaterThan(t.plotLeft + 5);
    expect(t.sel!.b).toBeLessThan(t.plotLeft + t.plotW - 5);
    await hg.shot('range-selected-by-drag');

    // released above the chart, over the toolbar: the selection ends at the plot's right edge
    let { cb, wb } = await boxes(canvas, wrap);
    const y = wb.y + t.axisH + 6;
    const s1 = cb.x + t.plotLeft + t.plotW * 0.2;
    await drag(hg.page, { x: s1, y }, { x: hg.page.viewportSize()!.width - 4, y: wb.y - 60 });
    r = (await hg.caseUi()).range;
    expect(Math.abs(r.from - tsAt(t, s1 - cb.x))).toBeLessThanOrEqual(2 * usPerPx(t));
    expect(Math.abs(r.to - t.hi)).toBeLessThanOrEqual(2 * usPerPx(t));

    // released over the host names left of the plot: clamped to the plot's left edge
    t = await settle(hg);
    ({ cb, wb } = await boxes(canvas, wrap));
    const s2 = cb.x + t.plotLeft + t.plotW * 0.7;
    await drag(hg.page, { x: s2, y }, { x: cb.x + 20, y });
    r = (await hg.caseUi()).range;
    expect(Math.abs(r.from - t.lo)).toBeLessThanOrEqual(2 * usPerPx(t));
    expect(Math.abs(r.to - tsAt(t, s2 - cb.x))).toBeLessThanOrEqual(2 * usPerPx(t));

    // released outside the browser window (right of it): the drag still ends where the button was released
    t = await settle(hg);
    ({ cb, wb } = await boxes(canvas, wrap));
    const s3 = cb.x + t.plotLeft + t.plotW * 0.4;
    await drag(hg.page, { x: s3, y }, { x: hg.page.viewportSize()!.width + 120, y });
    r = (await hg.caseUi()).range;
    expect(Math.abs(r.from - tsAt(t, s3 - cb.x))).toBeLessThanOrEqual(2 * usPerPx(t));
    expect(Math.abs(r.to - t.hi)).toBeLessThanOrEqual(2 * usPerPx(t));

    // nothing stuck: moving over the chart without a button pressed changes nothing
    t = await settle(hg);
    await hg.page.mouse.move(cb.x + t.plotLeft + 40, y, { steps: 4 });
    await hg.page.mouse.move(cb.x + t.plotLeft + t.plotW - 40, y, { steps: 8 });
    expect((await hg.caseUi()).range).toEqual(r);
    expect((await tl(hg.page)).sel).toEqual(t.sel);
  });

  test('the selection is resized at either edge and moved by dragging inside it', async ({ hg }) => {
    const { canvas, wrap } = await open(hg);
    await selectByDrag(hg, canvas, wrap, 0.35, 0.6);
    let r = (await hg.caseUi()).range;
    let t = await settle(hg);
    let { cb, wb } = await boxes(canvas, wrap);
    const yAxis = wb.y + 46; // the density strip: no markers there
    // left edge 60 px to the left
    let a = pxAt(t, r.from);
    await drag(hg.page, { x: cb.x + a, y: yAxis }, { x: cb.x + a - 60, y: yAxis });
    let r2 = (await hg.caseUi()).range;
    expect(Math.abs(r2.to - r.to), 'right edge kept').toBeLessThanOrEqual(usPerPx(t));
    expect(Math.abs(r2.from - tsAt(t, a - 60))).toBeLessThanOrEqual(2 * usPerPx(t));
    await hg.shot('left-edge-resized');
    // right edge 50 px to the right
    t = await settle(hg);
    ({ cb, wb } = await boxes(canvas, wrap));
    const b = pxAt(t, r2.to);
    await drag(hg.page, { x: cb.x + b, y: yAxis }, { x: cb.x + b + 50, y: yAxis });
    let r3 = (await hg.caseUi()).range;
    expect(Math.abs(r3.from - r2.from), 'left edge kept').toBeLessThanOrEqual(usPerPx(t));
    expect(Math.abs(r3.to - tsAt(t, b + 50))).toBeLessThanOrEqual(2 * usPerPx(t));
    // move: drag inside by +70 px, the length stays
    t = await settle(hg);
    ({ cb, wb } = await boxes(canvas, wrap));
    const mid = (pxAt(t, r3.from) + pxAt(t, r3.to)) / 2;
    await drag(hg.page, { x: cb.x + mid, y: yAxis }, { x: cb.x + mid + 70, y: yAxis });
    const r4 = (await hg.caseUi()).range;
    const shift = 70 * usPerPx(t);
    expect(Math.abs(r4.from - r3.from - shift)).toBeLessThanOrEqual(2 * usPerPx(t));
    expect(Math.abs(r4.to - r4.from - (r3.to - r3.from))).toBeLessThanOrEqual(2 * usPerPx(t));
    await hg.shot('selection-moved');
    // the cursor tells what a drag will do
    t = await settle(hg);
    ({ cb } = await boxes(canvas, wrap));
    await hg.page.mouse.move(cb.x + pxAt(t, r4.from), yAxis);
    await expect(canvas).toHaveCSS('cursor', 'ew-resize');
    await hg.page.mouse.move(cb.x + (pxAt(t, r4.from) + pxAt(t, r4.to)) / 2, yAxis);
    await expect(canvas).toHaveCSS('cursor', 'grab');
  });

  test('hover: crosshair with the time anywhere, tooltips on markers stay fully on screen', async ({ hg }) => {
    const { canvas, wrap } = await open(hg);
    const t = await settle(hg);
    const { cb, wb } = await boxes(canvas, wrap);
    const vp = hg.page.viewportSize()!;
    // empty space: a crosshair (and its time label), no tooltip
    const visible = (h: Hit) => h.y > t.scrollY + t.axisH + 8 && h.y < t.scrollY + t.viewH - 8 && h.x > t.plotLeft && h.x < t.plotLeft + t.plotW;
    const free = [0.13, 0.27, 0.41, 0.66, 0.79].map((f) => t.plotLeft + t.plotW * f).find((px) => !t.hits.some((h) => Math.abs(h.x - px) < 14 && Math.abs(h.y - (t.axisH + 6)) < 14));
    expect(free).toBeDefined();
    await hg.page.mouse.move(cb.x + free!, wb.y + t.axisH + 6);
    await expect.poll(async () => (await tl(hg.page)).hover).toBeCloseTo(free!, 0);
    await expect(hg.page.locator('.tooltip')).toHaveCount(0);
    // a marker near the right edge, one near the bottom: the tooltip is readable and inside the window
    const vis = t.hits.filter(visible);
    expect(vis.length).toBeGreaterThan(0);
    const right = vis.reduce((m, h) => (h.x > m.x ? h : m));
    const bottom = vis.reduce((m, h) => (h.y > m.y ? h : m));
    for (const [name, h] of [['right-edge', right], ['bottom-edge', bottom]] as const) {
      await hg.page.mouse.move(cb.x + h.x, cb.y + h.y);
      const tip = hg.page.locator('.tooltip');
      await expect(tip).toBeVisible();
      const b = (await tip.boundingBox())!;
      expect(b.x, `${name}: left`).toBeGreaterThanOrEqual(0);
      expect(b.y, `${name}: top`).toBeGreaterThanOrEqual(0);
      expect(b.x + b.width, `${name}: right`).toBeLessThanOrEqual(vp.width);
      expect(b.y + b.height, `${name}: bottom`).toBeLessThanOrEqual(vp.height);
      expect(b.width, `${name}: not squeezed`).toBeGreaterThanOrEqual(180);
      await expect(tip).toContainText(/detection|UTC/);
      await hg.shot(`tooltip-${name}`);
    }
    // leaving the chart clears the hover
    await hg.page.mouse.move(cb.x + cb.width / 2, wb.y - 80);
    await expect(hg.page.locator('.tooltip')).toHaveCount(0);
  });

  test('clicks: an aggregated square lists its detections, a single marker opens its detail, right-click marks', async ({ hg }) => {
    const { pane, canvas, wrap } = await open(hg);
    let t = await settle(hg);
    let { cb } = await boxes(canvas, wrap);
    // whole case: aggregated squares (40k detections). Click one: the list below holds exactly its detections.
    expect(t.mode).toBe('bins');
    const visible = (x: TL, h: Hit) => h.y > x.scrollY + x.axisH + 8 && h.y < x.scrollY + x.viewH - 8 && h.x > x.plotLeft + 4 && h.x < x.plotLeft + x.plotW - 4;
    const bin = t.hits.filter((h) => h.kind === 'bin' && visible(t, h)).sort((a, b) => (a.n ?? 0) - (b.n ?? 0)).at(-1)!;
    expect(bin).toBeDefined();
    // squares of several severities lie on top of each other: the tooltip counts them all, a click lists them all
    const there = t.hits.filter((h) => h.kind === 'bin' && h.lane === bin.lane && h.t0 === bin.t0);
    const sum = there.reduce((a, h) => a + (h.n ?? 0), 0);
    expect(there.length, 'a square with several severities').toBeGreaterThan(1);
    await hg.page.mouse.move(cb.x + bin.x, cb.y + bin.y);
    await expect(hg.page.locator('.tooltip b').first()).toHaveText(`${sum.toLocaleString('en-US')} detections`);
    await hg.page.mouse.click(cb.x + bin.x, cb.y + bin.y);
    await expect(pane.getByTestId('range-focus')).toBeVisible();
    await expect(pane.getByTestId('range-count')).toHaveText(`${sum.toLocaleString('en-US')} detections`, { timeout: 30_000 });
    await hg.shot('square-clicked-its-detections-listed-below');
    // the same on the Search page
    await pane.getByRole('button', { name: 'Open in Search' }).click();
    const search = hg.page.locator('.pane.active[data-view="search"]');
    await expect(search).toBeVisible();
    await expect(search.getByTestId('hit-count')).toContainText(sum.toLocaleString('en-US'), { timeout: 30_000 });

    // back on the timeline, zoomed into that period: single markers
    await hg.view('timeline');
    t = await settle(hg);
    expect(t.mode, 'a short period shows single markers').toBe('items');
    // a critical detection with no other detection of its host within ±3 s: its marker stands alone
    const crit = await hg.api('timeline', { from_ts: null, to_ts: null, min_level: 5, lane: 'host', max_items: 100, bins: 100, sources: 'builtin', hosts: [] });
    let target: any = null;
    for (const c of crit.items ?? []) {
      const near = await hg.api('timeline', { from_ts: c.ts - 3e6, to_ts: c.ts + 3e6, min_level: 1, lane: 'host', max_items: 1000, bins: 100, sources: 'builtin', hosts: [] });
      if ((near.items ?? []).filter((x: any) => x.lane === c.lane).length === 1) { target = c; break; }
    }
    expect(target, 'a stand-alone critical detection in the sample case').not.toBeNull();
    await pane.getByLabel('Range start').fill(fmtUtc(target.ts - 20e6));
    await pane.getByLabel('Range end').fill(fmtUtc(target.ts + 20e6));
    await pane.getByLabel('Range end').press('Enter');
    await expect.poll(async () => (await tl(hg.page)).mode).toBe('items');
    await revealLane(hg.page, target.lane); // markers are drawn for lanes in view only
    await expect.poll(async () => (await tl(hg.page)).hits.some((h) => h.id === target.id)).toBe(true);
    t = await settle(hg);
    ({ cb } = await boxes(canvas, wrap));
    const one = t.hits.find((h) => h.id === target.id && h.kind === 'alert')!;
    if (!visible(t, one)) {
      await wrap.evaluate((el, y) => (el.scrollTop = Math.max(0, y - el.clientHeight / 2)), one.y);
      t = await settle(hg);
      ({ cb } = await boxes(canvas, wrap));
    }
    await hg.page.mouse.move(cb.x + one!.x, cb.y + one!.y);
    const title = (await hg.page.locator('.tooltip b').first().innerText()).trim();
    await hg.page.mouse.click(cb.x + one!.x, cb.y + one!.y);
    await expect(hg.page.locator('.pane.active.with-detail')).toBeVisible();
    await expect(hg.page.locator('.pane.active.with-detail')).toContainText(title.slice(0, 40));
    await hg.shot('marker-clicked-detail-open');
    await hg.page.keyboard.press('Escape');
    // right-click: the same marking menu as everywhere
    await hg.page.mouse.click(cb.x + one!.x, cb.y + one!.y, { button: 'right' });
    const menu = hg.page.getByTestId('context-menu');
    await expect(menu).toBeVisible();
    await expect(menu).toContainText(/phase/i);
    await hg.shot('marker-right-click-menu');
    await hg.page.keyboard.press('Escape');
    await expect(menu).toHaveCount(0);
    void pane;
  });

  test('presets, start/end inputs, zoom buttons, keys, wheel and reset', async ({ hg }) => {
    const { pane, canvas, wrap } = await open(hg);
    let t = await settle(hg);
    const H = 3600e6;
    for (const [label, len] of [['Last 1h', H], ['Last 24h', 24 * H], ['Last 7d', 7 * 24 * H]] as const) {
      await pane.getByRole('button', { name: label, exact: true }).click();
      const r = (await hg.caseUi()).range;
      expect(r.to - r.from, label).toBe(len);
      expect(r.to, `${label} ends at the last detection`).toBe(t.dataHi + 1);
    }
    await pane.getByRole('button', { name: 'All', exact: true }).click();
    expect((await hg.caseUi()).range).toMatchObject({ from: null, to: null });

    // typed start / end (UTC)
    const day0 = Math.floor(t.dataLo / 86400e6) * 86400e6 + 86400e6;
    const a = fmtUtc(day0 + 3 * H), b = fmtUtc(day0 + 5 * H + 30 * 60e6);
    await pane.getByLabel('Range start').fill(a);
    await pane.getByLabel('Range end').fill(b);
    await pane.getByLabel('Range end').press('Enter');
    let r = (await hg.caseUi()).range;
    expect(r.from).toBe(day0 + 3 * H);
    expect(r.to).toBe(day0 + 5 * H + 30 * 60e6 + 999_999);
    t = await settle(hg);
    expect(t.lo).toBeLessThan(r.from);
    expect(t.hi).toBeGreaterThan(r.to);
    await hg.shot('typed-range');
    // wrong input: a clear message, the range stays
    await pane.getByLabel('Range start').fill('2019-13-45 99:99');
    await pane.getByLabel('Range start').press('Enter');
    await expect(hg.page.locator('.toast.error')).toContainText('YYYY-MM-DD');
    await pane.getByLabel('Range start').fill(b);
    await pane.getByLabel('Range end').fill(a);
    await pane.getByRole('button', { name: 'Apply', exact: true }).click();
    await expect(hg.page.locator('.toast.error')).toContainText('end must be after the start');
    expect((await hg.caseUi()).range).toMatchObject({ from: r.from, to: r.to });

    // zoom buttons around the middle
    t = await settle(hg);
    let span = t.hi - t.lo;
    await pane.getByRole('button', { name: 'Zoom in' }).click();
    t = await settle(hg);
    expect((t.hi - t.lo) / span).toBeCloseTo(0.6, 2);
    span = t.hi - t.lo;
    await pane.getByRole('button', { name: 'Zoom out' }).click();
    t = await settle(hg);
    expect((t.hi - t.lo) / span).toBeCloseTo(1.6, 2);
    // keys on the focused chart: + - and arrows
    const { cb, wb } = await boxes(canvas, wrap);
    await canvas.focus();
    span = t.hi - t.lo;
    await hg.page.keyboard.press('+');
    t = await settle(hg);
    expect((t.hi - t.lo) / span).toBeCloseTo(0.7, 2);
    const lo0 = t.lo;
    span = t.hi - t.lo;
    await hg.page.keyboard.press('ArrowRight');
    t = await settle(hg);
    expect((t.lo - lo0) / span).toBeCloseTo(0.15, 2);
    // the wheel zooms over the time axis, and anywhere with Ctrl (also a touchpad pinch)
    span = t.hi - t.lo;
    await hg.page.mouse.move(cb.x + t.plotLeft + t.plotW / 2, wb.y + 15);
    await hg.page.mouse.wheel(0, -100);
    t = await settle(hg);
    expect((t.hi - t.lo) / span).toBeCloseTo(0.8, 2);
    span = t.hi - t.lo;
    await hg.page.mouse.move(cb.x + t.plotLeft + t.plotW / 2, wb.y + t.axisH + 30);
    await hg.page.keyboard.down('Control');
    await hg.page.mouse.wheel(0, 100);
    await hg.page.keyboard.up('Control');
    t = await settle(hg);
    expect((t.hi - t.lo) / span).toBeCloseTo(1.25, 2);
    // the range is unchanged by zooming and panning
    expect((await hg.caseUi()).range).toMatchObject({ from: r.from, to: r.to });
    // Reset: no range, the whole case
    await pane.getByRole('button', { name: 'Reset', exact: true }).click();
    r = (await hg.caseUi()).range;
    expect(r).toMatchObject({ from: null, to: null });
    t = await settle(hg);
    expect(t.lo).toBeLessThanOrEqual(t.dataLo);
    expect(t.hi).toBeGreaterThanOrEqual(t.dataHi);
    await expect(pane.getByLabel('Range start')).toHaveValue('');
  });

  test('works at every zoom level: seconds-wide and far zoomed-out selections, pan, Escape cancels', async ({ hg }) => {
    const { pane, canvas, wrap } = await open(hg);
    let t = await settle(hg);
    // a two-minute window around a detection
    const det = await hg.api('timeline', { from_ts: null, to_ts: null, min_level: 4, lane: 'host', max_items: 50, bins: 100, sources: 'builtin', hosts: [] });
    const ts: number = (det.items?.[0]?.ts ?? t.dataLo + (t.dataHi - t.dataLo) / 2);
    await pane.getByLabel('Range start').fill(fmtUtc(ts - 60e6));
    await pane.getByLabel('Range end').fill(fmtUtc(ts + 60e6));
    await pane.getByLabel('Range end').press('Enter');
    t = await settle(hg);
    expect(t.hi - t.lo).toBeLessThan(5 * 60e6);
    let sel = await selectByDrag(hg, canvas, wrap, 0.25, 0.5);
    let r = (await hg.caseUi()).range;
    expect(Math.abs(r.from - sel.from)).toBeLessThanOrEqual(2 * usPerPx(sel.t));
    expect(r.to - r.from).toBeLessThan(2 * 60e6);
    await hg.shot('seconds-wide-selection');

    // far out: the whole case and more
    await pane.getByRole('button', { name: 'Reset', exact: true }).click();
    for (let i = 0; i < 3; i++) await pane.getByRole('button', { name: 'Zoom out' }).click();
    t = await settle(hg);
    expect(t.hi - t.lo).toBeGreaterThan((t.dataHi - t.dataLo) * 3);
    sel = await selectByDrag(hg, canvas, wrap, 0.45, 0.52);
    r = (await hg.caseUi()).range;
    expect(Math.abs(r.to - sel.to)).toBeLessThanOrEqual(2 * usPerPx(sel.t));

    // Shift + drag and middle-button drag pan; the range stays
    t = await settle(hg);
    let { cb, wb } = await boxes(canvas, wrap);
    const y = wb.y + t.axisH + 6;
    const before = t.lo;
    await drag(hg.page, { x: cb.x + t.plotLeft + 300, y }, { x: cb.x + t.plotLeft + 100, y }, { shift: true });
    t = await settle(hg);
    expect((t.lo - before) / usPerPx(t)).toBeCloseTo(200, -1);
    const lo1 = t.lo;
    await drag(hg.page, { x: cb.x + t.plotLeft + 100, y }, { x: cb.x + t.plotLeft + 250, y }, { button: 'middle' });
    t = await settle(hg);
    expect((lo1 - t.lo) / usPerPx(t)).toBeCloseTo(150, -1);
    expect((await hg.caseUi()).range).toMatchObject({ from: r.from, to: r.to });

    // Escape during a drag cancels it
    ({ cb, wb } = await boxes(canvas, wrap));
    await hg.page.mouse.move(cb.x + t.plotLeft + 200, y);
    await hg.page.mouse.down();
    await hg.page.mouse.move(cb.x + t.plotLeft + 260, y, { steps: 3 });
    await hg.page.mouse.move(cb.x + t.plotLeft + 420, y, { steps: 5 });
    await hg.page.keyboard.press('Escape');
    await hg.page.mouse.up();
    expect((await hg.caseUi()).range, 'Escape cancelled the drag').toMatchObject({ from: r.from, to: r.to });
  });

  test('light theme and local time render readably', async ({ hg }) => {
    await hg.page.keyboard.press('t');
    await hg.page.keyboard.press('u');
    const { pane } = await open(hg);
    await expect(pane.getByText('(local time)')).toBeVisible();
    await hg.shot('light-theme-local-time');
  });
});
