// Fixtures of the UI specs: a signed-in page of the main test instance (started by the global setup on fresh copies
// of the public cases), with the investigation and the view settings reset before every test, plus helpers for
// screenshots, page navigation and API cross-checks.
//
//   import { test, expect } from '../lib/fixtures';
//   test('...', async ({ hg }) => { await hg.view('timeline'); await hg.shot('timeline'); });
import { test as base, expect, Locator, Page } from '@playwright/test';
import * as fs from 'fs';
import * as path from 'path';
import { CASES, HOME, SHOTS, PRIVATE_SHOTS, freshUrl, sleep } from './env';
import { MAIN_CASE } from './data';
import { signIn, Session } from './http';

export { expect };

export type ViewId =
  | 'case' | 'alerts' | 'summary' | 'search' | 'investigation' | 'timeline' | 'custom' | 'devices' | 'graph' | 'process'
  | 'pivot' | 'anomaly' | 'intel' | 'annotations' | 'export';

export interface Hg {
  page: Page;
  /** API session of the test itself: the page sees its changes like changes made in another window */
  s: Session;
  api: (method: string, params?: unknown) => Promise<any>;
  /** screenshot of the page (or an element) into reports/screenshots/<browser>/<spec>/NN-name.png */
  shot: (name: string, opts?: { el?: Locator; fullPage?: boolean; private?: boolean }) => Promise<string>;
  /** open a page from the sidebar and wait until it is the active one */
  view: (id: ViewId) => Promise<Locator>;
  /** the active page */
  pane: () => Locator;
  /** the case state as the server has it (after the page's debounced sync) */
  caseUi: () => Promise<any>;
  /** a new signed-in page (another tab / window of the same instance) */
  newPage: () => Promise<Page>;
  /** open another public test case in the instance (the page follows) */
  openCase: (name: string) => Promise<void>;
}

/** Back to a clean investigation and factory view settings (keeps the open case and the recent-case list). */
export async function resetState(s: Session) {
  const l = await s.call('inv.list');
  const items = (l.marks ?? []).map((m: any) => ({ alert_id: m.alert_id, state: null }));
  const manual = (l.manual ?? []).map((m: any) => ({ id: m.id, state: null }));
  const boxes = (l.boxes ?? []).map((b: any) => ({ phase: b.phase, note: null }));
  if (items.length || manual.length || boxes.length) await s.call('inv.restore', { items, manual, boxes });
  const st = await s.call('status');
  if (st.case) await s.call('ui.set', { scope: 'case', patch: { range: null, search: null, selection: null, inv: null, pages: null, lastView: null } });
  await s.call('ui.set', {
    scope: 'global',
    patch: { theme: null, themeId: null, fitTimeline: null, guideButton: null, hints: { off: true, closed: [] }, tz: null, phases: null, columns: null, exportOpts: null, threats: null, history: null, savedSearches: null, popular: null, windows: null, pendingParams: null, onboarded: true },
  });
}

/** Wait until the app shell is up with the case open and nothing is loading or indexing. */
export async function waitReady(page: Page) {
  await page.locator('.shell').waitFor();
  await page.locator('header .casechip').waitFor({ timeout: 60_000 });
  await expect(page.locator('header', { hasText: 'Indexing' })).toHaveCount(0, { timeout: 120_000 });
}

const counters = new Map<string, number>();

export const test = base.extend<{ hg: Hg; caseName: string }>({
  caseName: [MAIN_CASE, { option: true }],
  hg: async ({ page, context, caseName }, use, ti) => {
    const s = await signIn(await freshUrl(HOME));
    const dir = path.join(CASES, caseName);
    const st = await s.call('status');
    if (!st.case || path.resolve(st.case.dir).toLowerCase() !== dir.toLowerCase()) await s.call('case.open', { dir });
    await resetState(s);
    // test mode: the Detection timeline publishes its marker list (window.__socTimeline.hits) for the specs
    await context.addInitScript(() => { (window as any).__hgTest = true; });
    page.on('dialog', (d) => d.accept().catch(() => {}));
    // every uncaught exception in the page fails the test (an effect loop, a TypeError ...)
    const pageErrors: string[] = [];
    page.on('pageerror', (e) => pageErrors.push(String(e).slice(0, 300)));
    await page.goto(await freshUrl(HOME));
    await waitReady(page);

    const spec = path.basename(ti.file).replace(/\.spec\.ts$/, '');
    const hg: Hg = {
      page,
      s,
      api: s.call,
      pane: () => page.locator('.pane.active'),
      async view(id) {
        await page.locator(`nav button[data-view="${id}"]`).click();
        const p = page.locator(`.pane.active[data-view="${id}"]`);
        await p.waitFor();
        return p;
      },
      async shot(name, opts = {}) {
        // <spec>/<test title>--NN-<step>.png: stable names, a re-run overwrites its own pictures
        const key = `${ti.project.name}/${spec}/${ti.title}`;
        const n = (counters.get(key) ?? 0) + 1;
        counters.set(key, n);
        const dirOut = opts.private ? path.join(PRIVATE_SHOTS, ti.project.name, spec) : path.join(SHOTS, ti.project.name, spec);
        fs.mkdirSync(dirOut, { recursive: true });
        const slug = (x: string) => x.toLowerCase().replace(/[^\w.-]+/g, '-').replace(/^-+|-+$/g, '');
        const file = path.join(dirOut, `${slug(ti.title).slice(0, 48)}--${String(n).padStart(2, '0')}-${slug(name)}.png`);
        await page.waitForTimeout(500); // the timeline graphic animates re-layouts for 450 ms: picture the settled state
        if (opts.el) await opts.el.screenshot({ path: file });
        else await page.screenshot({ path: file, fullPage: !!opts.fullPage });
        await ti.attach(name, { path: file, contentType: 'image/png' });
        return file;
      },
      async caseUi() {
        await sleep(450); // the page sends its state 200 ms after the last change
        return (await s.call('ui.get')).case;
      },
      async newPage() {
        const p = await context.newPage();
        p.on('dialog', (d) => d.accept().catch(() => {}));
        await p.goto(await freshUrl(HOME));
        await waitReady(p);
        return p;
      },
      async openCase(name) {
        await s.call('case.open', { dir: path.join(CASES, name) });
        // the chip's tooltip names the open case folder
        await page.locator(`header .casechip[title$="${name}"]`).waitFor({ timeout: 60_000 });
        await waitReady(page);
      },
    };
    await use(hg);
    expect(pageErrors, 'uncaught exceptions in the page').toEqual([]);
  },
});

/** Errors the page reported as toasts during a test (an empty list is the expectation of most tests). */
export async function errorToasts(page: Page): Promise<string[]> {
  return page.locator('.toast.error').allInnerTexts();
}
