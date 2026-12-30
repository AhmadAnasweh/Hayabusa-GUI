// Test matrix item 12: performance with 500k+ detections. Data: 569,142 synthetic detections (the public sample case
// x14, time-shifted, hosts renamed; lib/perf-data.ts) imported through the normal pipeline, and — when
// HG_REAL_PERF_CASE names a case folder — the analyst's real 649k collection (numbers only, private screenshots).
// Measured: import + index time, launcher start, UI shell load (< 3 s), typical searches (< 1 s), frame times while
// dragging the timeline brush / histogram and scrolling the results (smooth), and a soak session (HG_SOAK_MIN, default
// 30 minutes) for memory growth in the page (JS heap) and the server (RSS). Results: work/e2e-perf/perf-results.json.
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { test, expect, Page } from '@playwright/test';
import { WORK, GOLDEN, HOME, serverExe, appEnv, startLauncher, quitInstance, freshUrl, instance, sleep } from '../lib/env';
import { signIn } from '../lib/http';
import { waitReady } from '../lib/fixtures';
import { makePerfJsonl } from '../lib/perf-data';

const PDIR = path.join(WORK, 'e2e-perf');
const PHOME = path.join(WORK, 'e2e-perf-home');
const SYN = path.join(PDIR, 'synthetic.case');
const REAL = process.env.HG_REAL_PERF_CASE ?? '';
const RESULTS = path.join(PDIR, 'perf-results.json');
const results: Record<string, any> = fs.existsSync(RESULTS) ? JSON.parse(fs.readFileSync(RESULTS, 'utf8')) : {};
const save = (k: string, v: unknown) => {
  results[k] = v;
  fs.mkdirSync(PDIR, { recursive: true });
  fs.writeFileSync(RESULTS, JSON.stringify(results, null, 2));
  test.info().annotations.push({ type: 'measure', description: `${k}: ${JSON.stringify(v)}` });
};
const stats = (a: number[]) => {
  const s = [...a].sort((x, y) => x - y);
  return { n: s.length, p50: Math.round(s[Math.floor(s.length * 0.5)]), p95: Math.round(s[Math.min(s.length - 1, Math.floor(s.length * 0.95))]), max: Math.round(s[s.length - 1]) };
};
function extracted(): Record<string, string> {
  const d = path.join(HOME, 'data');
  const x = fs.existsSync(d) ? fs.readdirSync(d).find((n) => n.startsWith('hayabusa-') && fs.existsSync(path.join(d, n, '.extracted-ok'))) : undefined;
  return x ? { SOC_HAYABUSA_DIR: path.join(d, x) } : {};
}
async function frames(page: Page, start: boolean) {
  if (start) {
    await page.evaluate(() => {
      const w = window as any;
      w.__fr = [];
      w.__frOn = true;
      let last = performance.now();
      const loop = (t: number) => { w.__fr.push(t - last); last = t; if (w.__frOn) requestAnimationFrame(loop); };
      requestAnimationFrame(loop);
    });
    return null;
  }
  return page.evaluate(() => { const w = window as any; w.__frOn = false; return (w.__fr as number[]).slice(2); });
}
async function view(page: Page, id: string) {
  await page.locator(`nav button[data-view="${id}"]`).click();
  const p = page.locator(`.pane.active[data-view="${id}"]`);
  await p.waitFor();
  return p;
}
async function hits(page: Page) {
  const hc = page.locator('.pane.active').getByTestId('hit-count');
  await expect(hc).not.toHaveText('…', { timeout: 120_000 });
  await expect(page.locator('.pane.active .hist .hh', { hasText: 'updating' })).toHaveCount(0, { timeout: 120_000 });
  return Number((await hc.locator('b').innerText()).replace(/,/g, ''));
}

/**
 * How long the person at the screen waits for a search, by the page's own clock: from Enter until its results are drawn. Waiting for it
 * with expect() measured the steps in which the test tool looks (after 100, 250, 500 ms ...): 900 ms for a search of 40.
 */
async function searchTime(page: Page, enter: () => Promise<void>): Promise<number> {
  await page.evaluate(() => {
    const w = window as any;
    w.__searchMs = 0;
    window.addEventListener('keydown', () => {
      performance.clearResourceTimings();
      const t0 = performance.now();
      const look = () => {
        const answered = performance.getEntriesByType('resource').some((r) => r.name.endsWith('/api/discover.search') && (r as PerformanceResourceTiming).responseEnd > t0);
        const updating = (document.querySelector('.pane.active .hist .hh') as HTMLElement | null)?.innerText.includes('updating');
        if (answered && !updating) w.__searchMs = performance.now() - t0;
        else requestAnimationFrame(look);
      };
      requestAnimationFrame(look);
    }, { capture: true, once: true });
  });
  await enter();
  await page.waitForFunction(() => (window as any).__searchMs > 0, null, { timeout: 120_000 });
  return page.evaluate(() => (window as any).__searchMs as number);
}

const CASES_UNDER_TEST: { key: string; dir: () => string; private: boolean }[] = [{ key: 'synthetic-569k', dir: () => SYN, private: false }];
if (REAL) CASES_UNDER_TEST.push({ key: 'real-collection', dir: () => REAL, private: true });

for (const C of CASES_UNDER_TEST) {
  test.describe(`Performance: ${C.key}`, () => {
    test.skip(({ channel }) => channel !== 'chrome', 'measured once, in Chrome');
    test.beforeAll(async () => {
      test.setTimeout(7_200_000);
      if (C.key === 'synthetic-569k' && !fs.existsSync(path.join(SYN, 'discover', 'CURRENT'))) {
        const jsonl = path.join(PDIR, 'synthetic-569k.jsonl');
        const t0 = Date.now();
        const n = await makePerfJsonl(path.join(GOLDEN, 'sample-evtx.case'), jsonl, 14);
        const t1 = Date.now();
        fs.rmSync(SYN, { recursive: true, force: true });
        execFileSync(serverExe(), ['import', '--case', SYN, '--name', 'Synthetic 569k (sample x14)', '--file', jsonl], { env: appEnv(path.join(WORK, 'e2e-home-cli')), stdio: 'ignore', timeout: 7_000_000 });
        results['synthetic-569k.dataset'] = { detections: n, generate_s: Math.round((t1 - t0) / 1000), import_and_index_s: Math.round((Date.now() - t1) / 1000), jsonl_mb: Math.round(fs.statSync(jsonl).size / 1048576) };
      }
      await quitInstance(PHOME);
      const t0 = Date.now();
      await startLauncher({ home: PHOME, caseDir: C.dir(), tag: 'perf', env: extracted(), timeoutMs: 600_000 });
      results[`${C.key}.launcher_start_ms`] = Date.now() - t0;
      const s = await signIn(await freshUrl(PHOME));
      await s.call('ui.set', { scope: 'global', patch: { onboarded: true } });
      await s.call('ui.set', { scope: 'case', patch: { range: null, search: null, selection: null } });
      // the detections index of a case opened for the first time builds in the background: wait for it
      const t1 = Date.now();
      for (;;) {
        const st = await s.call('discover.status');
        if (st.ready) break;
        if (Date.now() - t1 > 3_600_000) throw new Error('index not ready after 1 h');
        await sleep(2000);
      }
      results[`${C.key}.index_wait_s`] = Math.round((Date.now() - t1) / 1000);
    });
    test.afterAll(async () => quitInstance(PHOME));

    test('UI shell under 3 s, first results shown', async ({ page }) => {
      const t0 = Date.now();
      await page.goto(await freshUrl(PHOME));
      await page.locator('.shell').waitFor();
      const shell = Date.now() - t0;
      await waitReady(page);
      const ready = Date.now() - t0;
      const pane = await view(page, 'search');
      const n = await hits(page);
      const first = Date.now() - t0;
      const timing = () => page.evaluate(() => {
        const e = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming;
        const fcp = performance.getEntriesByType('paint').find((x) => x.name === 'first-contentful-paint');
        const js = (performance.getEntriesByType('resource') as PerformanceResourceTiming[]).filter((r) => /\/assets\/.*\.js$/.test(r.name)).map((r) => ({ start: Math.round(r.startTime), ms: Math.round(r.duration), kb: Math.round((r.encodedBodySize || r.transferSize) / 1024) }));
        return { fcp: Math.round(fcp?.startTime ?? -1), response_end: Math.round(e.responseEnd), dcl: Math.round(e.domContentLoadedEventEnd), load: Math.round(e.loadEventEnd), js };
      });
      // the browser notes the moment of the first picture a little later than it happens: wait for the note, the time in it is the real one
      await page.waitForFunction(() => performance.getEntriesByType('paint').some((x) => x.name === 'first-contentful-paint'), null, { timeout: 10_000 });
      const cold = await timing();
      // the same tab again (the bundle comes from the browser cache, like every visit after the first)
      const t1 = Date.now();
      await page.reload();
      await page.locator('.shell').waitFor();
      const warmShell = Date.now() - t1;
      const warm = await timing();
      save(`${C.key}.load`, { shell_ms: shell, case_ready_ms: ready, first_results_ms: first, detections: n, cold, warm_shell_ms: warmShell, warm });
      expect(n).toBeGreaterThan(500_000);
      // "initial load feedback < 3 s": the boot screen is painted as soon as index.html arrives
      expect.soft(cold.fcp, 'first paint (feedback) < 3 s').toBeGreaterThan(0);
      expect.soft(cold.fcp, 'first paint (feedback) < 3 s').toBeLessThan(3000);
      expect.soft(shell, 'UI shell < 3 s (first visit)').toBeLessThan(3000);
      expect.soft(warmShell, 'UI shell < 3 s (later visits)').toBeLessThan(3000);
      await page.screenshot({ path: test.info().outputPath(`${C.key}-search.png`) });
      void pane;
    });

    test('typical searches answer in under 1 s', async ({ page }) => {
      await page.goto(await freshUrl(PHOME));
      await waitReady(page);
      const pane = await view(page, 'search');
      const s = await signIn(await freshUrl(PHOME));
      const QS = ['Level:crit', 'Level >= high', 'EventID:4624 and LogonType:10', 'MitreTactics:*Lateral*', '"mimikatz"', 'Channel:Security and EventID:4625', 'RuleTitle:*PowerShell*', 'not Level:info and EventID:(7045 or 4697)', 'Computer:FS03*', 'EventID >= 4600 and EventID <= 4700'];
      const ui: number[] = [], server: number[] = [];
      for (const q of QS) {
        const input = pane.getByTestId('query-input');
        await input.fill(q);
        await input.press('Escape');
        await page.waitForTimeout(250);
        ui.push(await searchTime(page, () => input.press('Enter')));
        const r = await s.call('discover.search', { query: q, lang: 'kql', filters: [], offset: 0, limit: 200, histogram: true, bins: 90 });
        server.push(r.took_ms);
      }
      save(`${C.key}.search`, { ui_ms: stats(ui), server_ms: stats(server), queries: QS.length });
      expect.soft(stats(ui).p95, 'search p95 (UI) < 1 s').toBeLessThan(1000);
    });

    test('scrolling the results and dragging the brushes stay smooth', async ({ page }) => {
      await page.goto(await freshUrl(PHOME));
      await waitReady(page);
      let pane = await view(page, 'search');
      await hits(page);
      // scroll the virtual results table
      const sc = pane.locator('.rt .scroll');
      const b = (await sc.boundingBox())!;
      await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
      await frames(page, true);
      for (let k = 0; k < 60; k++) await page.mouse.wheel(0, 600);
      await sc.evaluate((el) => (el.scrollTop = el.scrollHeight / 2));
      await page.waitForTimeout(300);
      const fScroll = (await frames(page, false)) as number[];
      const t0 = Date.now();
      await expect(pane.locator('.rt .row .loading')).toHaveCount(0, { timeout: 10_000 });
      const rowsAfterJump = Date.now() - t0;
      // histogram brush
      const svg = pane.getByRole('img', { name: /Detections over time/ });
      const hb = (await svg.boundingBox())!;
      await frames(page, true);
      await page.mouse.move(hb.x + 60, hb.y + 40);
      await page.mouse.down();
      for (let k = 1; k <= 40; k++) await page.mouse.move(hb.x + 60 + (hb.width - 120) * (k / 40), hb.y + 40);
      await page.mouse.up();
      const fHist = (await frames(page, false)) as number[];
      await page.evaluate(() => 0);
      // Detection timeline brush
      const s = await signIn(await freshUrl(PHOME));
      await s.call('ui.set', { scope: 'case', patch: { range: null } });
      pane = await view(page, 'timeline');
      await expect(pane.getByTestId('tl-status')).toContainText('detections', { timeout: 60_000 });
      await page.waitForTimeout(1000);
      const t = await page.evaluate(() => (window as any).__socTimeline);
      const cb = (await pane.locator('canvas').boundingBox())!;
      const wb = (await pane.locator('.tl').boundingBox())!;
      const y = wb.y + t.axisH + 6;
      await frames(page, true);
      await page.mouse.move(cb.x + t.plotLeft + 20, y);
      await page.mouse.down();
      for (let k = 1; k <= 60; k++) await page.mouse.move(cb.x + t.plotLeft + 20 + (t.plotW - 40) * (k / 60), y);
      await page.mouse.up();
      const fBrush = (await frames(page, false)) as number[];
      save(`${C.key}.frames`, { scroll: stats(fScroll), rows_after_jump_ms: rowsAfterJump, histogram_drag: stats(fHist), timeline_drag: stats(fBrush) });
      expect.soft(stats(fBrush).p95, 'timeline brush p95 frame (ms)').toBeLessThan(50);
      expect.soft(stats(fHist).p95, 'histogram brush p95 frame (ms)').toBeLessThan(50);
      expect.soft(stats(fScroll).p95, 'scrolling p95 frame (ms)').toBeLessThan(50);
      expect.soft(rowsAfterJump, 'rows after jumping to the middle').toBeLessThan(1500);
      await page.screenshot({ path: test.info().outputPath(`${C.key}-timeline.png`) });
    });

    test('soak: a long session does not blow up memory (page heap, server RSS)', async ({ page }) => {
      const minutes = Number(process.env.HG_SOAK_MIN ?? (C.private ? 5 : 30));
      test.setTimeout((minutes + 10) * 60_000);
      await page.goto(await freshUrl(PHOME));
      await waitReady(page);
      const s = await signIn(await freshUrl(PHOME));
      const pid = instance(PHOME)!.pid;
      const rss = () => Number(execFileSync('powershell', ['-NoProfile', '-Command', `(Get-Process -Id ${pid}).WorkingSet64`], { encoding: 'utf8' }).trim());
      const heap = () => page.evaluate(() => (performance as any).memory?.usedJSHeapSize ?? 0);
      const samples: { min: number; heap_mb: number; rss_mb: number }[] = [];
      const QS = ['Level:crit', 'Level:high', 'EventID:4624', '"powershell"', 'MitreTactics:*Lateral*', 'Level:med', 'EventID:4688'];
      const t0 = Date.now();
      let k = 0;
      let lastSample = -1;
      while (Date.now() - t0 < minutes * 60_000) {
        const m = Math.floor((Date.now() - t0) / 60_000);
        if (m !== lastSample) {
          samples.push({ min: m, heap_mb: Math.round((await heap()) / 1048576), rss_mb: Math.round(rss() / 1048576) });
          lastSample = m;
        }
        const pane = await view(page, 'search');
        const input = pane.getByTestId('query-input');
        await input.fill(QS[k % QS.length]);
        await input.press('Escape');
        await input.press('Enter');
        await hits(page);
        const sc = pane.locator('.rt .scroll');
        await sc.evaluate((el, f) => (el.scrollTop = el.scrollHeight * f), (k % 10) / 10);
        await page.waitForTimeout(400);
        if (k % 3 === 0) {
          const r = (await s.call('discover.search', { query: QS[k % QS.length], lang: 'kql', filters: [], offset: 0, limit: 1 })).rows[0];
          if (r) await s.call('inv.mark', { ids: [r.id], phase: k % 2 ? 'Execution' : null });
        }
        await view(page, ['investigation', 'timeline', 'summary', 'alerts'][k % 4]);
        await page.waitForTimeout(800);
        k++;
      }
      samples.push({ min: minutes, heap_mb: Math.round((await heap()) / 1048576), rss_mb: Math.round(rss() / 1048576) });
      const warm = samples.slice(1, 4), end = samples.slice(-3);
      const avg = (a: typeof samples, f: 'heap_mb' | 'rss_mb') => a.reduce((x, y) => x + y[f], 0) / Math.max(1, a.length);
      save(`${C.key}.soak`, { minutes, rounds: k, samples });
      expect.soft(avg(end, 'heap_mb'), 'page heap at the end vs after warm-up').toBeLessThan(Math.max(avg(warm, 'heap_mb') * 1.6, avg(warm, 'heap_mb') + 120));
      expect.soft(avg(end, 'rss_mb'), 'server memory at the end vs after warm-up').toBeLessThan(Math.max(avg(warm, 'rss_mb') * 1.6, avg(warm, 'rss_mb') + 400));
    });
  });
}
