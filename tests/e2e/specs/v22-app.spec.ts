// 2.2, the rest of the app: the data of an alert first and the rule last, its process in the tree, eleven themes, the moving
// pictures of the help, many windows at once, hosts with short logs on the anomaly dashboard, and a case whose log files
// were never read (an analysis that stopped early) made whole with one click.
import { execFileSync, spawn } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { test, expect, Hg } from '../lib/fixtures';
import { CASES, ROOT, WORK, SLOT, HOME, appEnv, freshUrl, serverExe } from '../lib/env';
import { menuPick, expectNote, pickTheme, weakTexts } from '../lib/ui';

test.use({ caseName: 'demo.case' });
const alertId = async (hg: Hg, rule: number) => (await hg.api('discover.ids', { query: `RuleID:"a1b2c3d4-0000-4000-8000-${String(rule).padStart(12, '0')}"`, lang: 'kql', filters: [], cap: 1 })).ids[0] as number;

test.describe('What an alert says', () => {
  test('the command, program and user stand on top and are highlighted; the rule and its files are at the bottom', async ({ hg }) => {
    const pane = await hg.view('investigation');
    await pane.getByRole('group', { name: 'Levels' }).getByRole('button', { name: 'crit', exact: true }).click();
    await expect(pane.getByTestId('list-count')).toHaveText('3 in range');
    await pane.locator('.al .it[data-id]').first().dblclick();
    const d = pane.locator('.drawer'), key = d.getByTestId('key-data'), meta = d.getByTestId('alert-meta');
    await expect(key.locator('.big[data-field="CommandLine"] .bv')).toHaveText('wscript.exe C:\\Users\\a.khalil\\AppData\\Roaming\\invoice-viewer.js');
    await expect(key.locator('[data-field="Image"] .main')).toHaveText('wscript.exe');
    await expect(key.locator('[data-field="User"] .main')).toHaveText('NORDWIND\\a.khalil');
    await expect(key).toContainText('Started by');
    // order from top to bottom: facts, the event's data, why it fired, and last what describes the alert
    const y = async (l: any) => (await l.boundingBox())!.y;
    const heads = await d.locator('.body h3').allInnerTexts();
    expect(heads.at(-1)!.toLowerCase()).toContain('about the alert');
    expect(await y(key)).toBeLessThan(await y(d.locator('summary', { hasText: 'All data of the event' })));
    expect(await y(d.locator('summary', { hasText: 'All data of the event' }))).toBeLessThan(await y(meta));
    // the rule's ID and file are not in sight until asked for
    await expect(meta.getByText('demo_11.yml')).toBeHidden();
    await meta.locator('summary').first().click();
    await expect(meta.getByText('demo_11.yml')).toBeVisible();
    await hg.shot('data-first');
    // the command is the largest text of the facts
    const size = (l: any) => l.evaluate((e: HTMLElement) => parseFloat(getComputedStyle(e).fontSize));
    expect(await size(key.locator('.bv').first())).toBeGreaterThan(await size(meta.locator('.kv').first()));
  });

  test('"Show in process tree" leads to the process between its parents and children', async ({ hg }) => {
    const id = await alertId(hg, 13);
    const pane = await hg.view('search');
    await hg.page.evaluate(() => {});
    await pane.getByTestId('query-input').fill('RuleTitle:"Program Runs From a User-Writable Folder"');
    await hg.page.keyboard.press('Escape');
    await hg.page.keyboard.press('Enter');
    await expect(pane.getByTestId('hit-count').locator('b')).toHaveText('1');
    await pane.locator('.rt .row[data-row="0"] .c.ts').click({ button: 'right' });
    await menuPick(hg.page, ['Open details']);
    expect(id).toBeGreaterThan(0);
    await pane.getByTestId('show-in-tree').click();
    const tree = hg.page.locator('.pane.active[data-view="process"]');
    const node = tree.locator('.node.sel');
    await expect(node).toContainText('helper.exe');
    await expect(node).toBeInViewport();
    const names = (await tree.locator('.node .img').allInnerTexts()).join(' > ');
    expect(names).toContain('explorer.exe > OUTLOOK.EXE > WINWORD.EXE > wscript.exe > schtasks.exe > helper.exe > net.exe');
    await expect(tree.locator('.drawer')).toContainText('C:\\ProgramData\\helper.exe --quiet');
    await hg.shot('in-the-process-tree');
    // only the most serious ones
    await tree.getByLabel('Lowest severity').selectOption('5');
    await expect(tree.locator('.node .sev')).toHaveCount(1);
  });

  test('the cards of the Alerts page lead with the command, the file and the rule come last', async ({ hg }) => {
    const pane = await hg.view('alerts');
    const card = pane.locator('article.alert', { hasText: 'File Sent to an Address on the Internet' });
    await expect(card.locator('.m')).toContainText('curl.exe -T D:\\Temp\\q3.7z');
    expect((await card.locator('.m').boundingBox())!.y).toBeLessThan((await card.locator('.about').boundingBox())!.y);
    await hg.shot('alert-cards');
  });
});

const THEMES = ['win11-dark', 'win11-light', 'glow', 'motion', 'flow', 'sunrise', 'classic-dark', 'classic-light', 'carbon', 'contrast-night', 'contrast-desert'];
test.describe('Themes', () => {
  test('each one from the gallery: applied at once, readable on every page, the same in another window, kept after a reload', async ({ hg }) => {
    test.setTimeout(420_000);
    await hg.api('inv.mark', { ids: [await alertId(hg, 10)], phase: 'Initial Access' });
    await hg.api('inv.mark', { ids: [await alertId(hg, 11)], phase: 'Execution', verdict: 'malicious' });
    // the hint with the moving picture is on one of the pages, too
    await hg.api('ui.set', { scope: 'global', patch: { hints: { off: false, closed: ['alerts', 'investigation', 'timeline', 'search', 'devices', 'anomaly'] } } });
    const second = await hg.newPage();
    // contrast of every visible text against what is behind it
    const weak = () => weakTexts(hg.page);
    let texts = 0;
    const seen = new Set<string>();
    for (const id of THEMES) {
      await pickTheme(hg.page, id);
      await expect(hg.page.locator('html')).toHaveAttribute('data-skin', id);
      await expect(second.locator('html')).toHaveAttribute('data-skin', id);
      seen.add(await hg.page.evaluate(() => ['--bg', '--panel', '--accent'].map((v) => getComputedStyle(document.documentElement).getPropertyValue(v)).join()));
      for (const v of ['alerts', 'investigation', 'timeline', 'search', 'process', 'devices', 'anomaly'] as const) {
        await hg.view(v);
        await hg.page.waitForTimeout(250);
        const r = await weak();
        texts += r.n;
        expect.soft(r.bad, `${id}, ${v}`).toEqual([]);
        if (v === 'investigation' || v === 'devices') await hg.shot(`${id}-${v}`);
      }
    }
    expect(seen.size, 'eleven different looks').toBe(THEMES.length);
    console.log(`${texts} texts measured`);
    await hg.page.reload();
    await hg.page.locator('.shell').waitFor();
    await expect(hg.page.locator('html')).toHaveAttribute('data-skin', 'contrast-desert');
    await second.close();
  });

  test('T switches light and dark; "Same as Windows" follows Windows; the severity colours of open pages follow; Default goes back', async ({ hg }) => {
    const html = hg.page.locator('html');
    await expect(html).toHaveAttribute('data-skin', 'win11-dark');
    const pane = await hg.view('alerts');
    const badge = pane.locator('article.alert .sev').first();
    const dark = await badge.evaluate((e) => getComputedStyle(e).backgroundColor);
    await hg.page.keyboard.press('t');
    await expect(html).toHaveAttribute('data-skin', 'win11-light');
    await expect.poll(() => badge.evaluate((e) => getComputedStyle(e).backgroundColor)).not.toBe(dark);
    await hg.page.emulateMedia({ colorScheme: 'dark' });
    await pickTheme(hg.page, 'auto');
    await expect(html).toHaveAttribute('data-skin', 'win11-dark');
    await hg.page.emulateMedia({ colorScheme: 'light' });
    await expect(html).toHaveAttribute('data-skin', 'win11-light');
    await hg.page.emulateMedia({ colorScheme: null });
    // the gallery with the keyboard
    await hg.page.getByTestId('btn-themes').click();
    await hg.page.keyboard.press('ArrowRight');
    await hg.page.keyboard.press('ArrowRight');
    await hg.page.keyboard.press('ArrowRight');
    await hg.page.keyboard.press('Enter');
    await expect(html).toHaveAttribute('data-skin', 'glow');
    await hg.shot('gallery');
    await hg.page.keyboard.press('Escape');
    await hg.page.getByTestId('btn-default').click();
    await expect(html).not.toHaveAttribute('data-skin', 'glow');
  });
});

test.describe('Help', () => {
  test('a moving picture for every guide; the one of the page first; found by words; beside the work, not over it', async ({ hg }) => {
    await hg.view('investigation');
    await hg.page.getByTestId('guide-button').click();
    const card = hg.page.getByTestId('guide');
    await expect(card.locator('.gt')).toHaveText('Put an alert on the timeline');
    const gif = card.getByTestId('guide-gif');
    await expect.poll(() => gif.evaluate((i: HTMLImageElement) => i.complete && i.naturalWidth)).toBeGreaterThan(400);
    await hg.shot('guide-beside-the-timeline');
    // the page still works while the card is open
    await hg.pane().locator('.al .it[data-id]').first().click({ button: 'right' });
    await menuPick(hg.page, ['Add to timeline']);
    await expectNote(hg.page, 'Alert added to the timeline');
    await card.getByRole('button', { name: 'All guides' }).click();
    const ids = await card.locator('[data-guide]').evaluateAll((l) => l.map((e) => (e as HTMLElement).dataset.guide!));
    expect(ids.length).toBe(37);
    for (const id of ids) {
      const r = await hg.page.evaluate(async (u) => { const b = new Uint8Array(await (await fetch(u)).arrayBuffer()); let frames = 0; for (let i = 0; i < b.length - 8; i++) if (b[i] === 0x21 && b[i + 1] === 0xf9 && b[i + 2] === 4) frames++; return { sig: String.fromCharCode(...b.slice(0, 6)), kb: Math.round(b.length / 1024), frames }; }, `/assets/guide/${id}.gif`);
      expect(r.sig, id).toBe('GIF89a');
      expect(r.frames, `${id} moves`).toBeGreaterThan(8);
    }
    await card.getByLabel('Search the guides').fill('phishing');
    await expect(card.locator('[data-guide]')).toHaveCount(1);
    await card.locator('[data-guide="custom-event"]').click();
    await expect(card.locator('ol li')).not.toHaveCount(0);
    await hg.page.keyboard.press('Escape');
    await expect(card).toHaveCount(0);
    // F1 on any page
    await hg.view('process');
    await hg.page.keyboard.press('F1');
    await expect(card).toBeVisible();
    await expect(card.locator('[data-guide]').first()).toHaveAttribute('data-guide', 'process-tree');
    await hg.page.keyboard.press('F1');
    await expect(card).toHaveCount(0);
    // every page has a guide of its own
    for (const v of ['case', 'alerts', 'summary', 'search', 'investigation', 'timeline', 'custom', 'devices', 'graph', 'process', 'pivot', 'anomaly', 'intel', 'annotations', 'export'] as const) {
      await hg.view(v);
      await hg.page.getByTestId('guide-button').click();
      await expect(card.getByTestId('guide-gif'), v).toBeVisible();
      await hg.page.getByTestId('guide-button').click();
    }
  });

  test('the first start shows the tour with its pictures', async ({ hg }) => {
    await hg.api('ui.set', { scope: 'global', patch: { onboarded: false } });
    await hg.page.reload();
    const tour = hg.page.getByRole('dialog', { name: 'Getting started' });
    await expect(tour).toContainText('Welcome');
    for (const t of ['Open a case', 'Read an alert', 'Put it on the timeline', 'Select many at once', 'Finish the timeline', 'Lost? Press F1']) {
      await tour.getByRole('button', { name: 'Next' }).click();
      await expect(tour.locator('h2')).toHaveText(t);
      await expect.poll(() => tour.locator('img').evaluate((i: HTMLImageElement) => i.naturalWidth)).toBeGreaterThan(400);
    }
    await hg.shot('tour');
    await tour.getByRole('button', { name: 'Start' }).click();
    await expect(tour).toHaveCount(0);
  });
});

test('ten windows at once: every one loads, and changes still arrive when the first one is closed', async ({ hg }) => {
  const views = ['alerts', 'summary', 'search', 'investigation', 'timeline', 'devices', 'graph', 'process', 'anomaly'];
  const base = new URL(hg.page.url()).origin;
  const open = await Promise.all(views.map(async (v) => { const p = await hg.page.context().newPage(); await p.goto(`${base}/#/${v}`); await p.locator(`.pane.active[data-view="${v}"]`).waitFor({ timeout: 30_000 }); return p; }));
  await expect(open[3].locator('.al .it[data-id]').first()).toBeVisible({ timeout: 30_000 });
  await expect(open[7].locator('.node').first()).toBeVisible({ timeout: 30_000 });
  // the window that was first holds the live connection for all of them
  const id = await alertId(hg, 17);
  await hg.api('inv.mark', { ids: [id], phase: 'Lateral Movement' });
  await expect(open[3].getByTestId('tl-count')).toHaveText('1 detection');
  await hg.page.close();
  await open[3].waitForTimeout(800);
  await hg.api('inv.mark', { ids: [await alertId(hg, 18)], phase: 'Collection' });
  await expect(open[3].getByTestId('tl-count')).toHaveText('2 detections');
});

test('a change made while a window is loading is not missed, and a page picked meanwhile stays', async ({ hg }) => {
  const id = await alertId(hg, 17), base = new URL(hg.page.url()).origin;
  for (const pause of [0, 40, 120, 300]) {
    await hg.s.call('inv.restore', { items: [{ alert_id: id, state: null }], manual: [], boxes: [] });
    await hg.page.goto('about:blank');
    await hg.page.goto(`${base}/`);
    await hg.page.locator('.shell').waitFor();
    await hg.page.waitForTimeout(pause);
    await hg.page.evaluate(() => { location.hash = '#/investigation'; });
    await hg.s.call('inv.mark', { ids: [id], phase: 'Collection' });
    await expect(hg.page.locator('.pane.active').getByTestId('tl-count'), `${pause} ms after the page appeared`).toHaveText('1 detection', { timeout: 5000 });
    await hg.page.waitForTimeout(400);
    await expect(hg.page.locator('.pane.active')).toHaveAttribute('data-view', 'investigation');
  }
});

test('settings that cannot be read are never overwritten: no first-start tour, no lost searches', async ({ hg }) => {
  await hg.s.call('ui.set', { scope: 'global', patch: { themeId: 'glow', savedSearches: [{ name: 'Keep me', query: 'Level:crit', lang: 'kql', filters: [] }], onboarded: true } });
  const reload = async () => { await hg.page.goto('about:blank'); await hg.page.goto(`${new URL(base).origin}/`); await hg.page.locator('.shell').waitFor(); };
  const base = hg.page.url();
  // for a moment: asked again, nothing is to be seen of it
  let n = 0;
  await hg.page.route('**/api/ui.get', (r) => (n++ < 2 ? r.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"busy"}' }) : r.fallback()));
  await reload();
  await expect(hg.page.locator('html')).toHaveAttribute('data-skin', 'glow');
  await expect(hg.page.getByRole('dialog', { name: 'Getting started' })).toHaveCount(0);
  // for good: said plainly, and a change of one setting leaves all others alone
  n = -1000;
  await reload();
  await expect(hg.page.locator('.toast.error')).toContainText('could not be read');
  await expect(hg.page.getByRole('dialog', { name: 'Getting started' })).toHaveCount(0);
  await pickTheme(hg.page, 'carbon');
  await expect.poll(async () => (await hg.s.call('ui.get')).global.themeId).toBe('carbon');
  const g = (await hg.s.call('ui.get')).global;
  expect(g.savedSearches).toHaveLength(1);
  expect(g.onboarded).toBe(true);
  await hg.page.unroute('**/api/ui.get');
  // a change that could not be saved is saved a little later
  await reload();
  n = 0;
  await hg.page.route('**/api/ui.set', (r) => (n++ < 1 ? r.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"busy"}' }) : r.fallback()));
  await pickTheme(hg.page, 'sunrise');
  await expect.poll(async () => (await hg.s.call('ui.get')).global.themeId, { timeout: 8000 }).toBe('sunrise');
  await hg.page.unroute('**/api/ui.set');
});

test('a log file that something holds locked is left out and named; all others are analysed', async ({ hg }) => {
  test.setTimeout(400_000);
  const src = path.join(ROOT, 'testdata', 'evtx', 'fakelab');
  test.skip(!fs.existsSync(src), 'needs the synthetic lab logs');
  const dir = path.join(CASES, 'locked.case'), ev = path.join(CASES, 'locked-evidence');
  for (const d of [dir, ev]) fs.rmSync(d, { recursive: true, force: true });
  fs.cpSync(src, ev, { recursive: true });
  // another program with the file open for itself alone, as an antivirus does it
  const held = path.join(ev, 'fakelab-srv02.evtx');
  const ps = spawn('powershell', ['-NoProfile', '-Command', `$f=[IO.File]::Open('${held}','Open','Read','None'); 'held'; [Console]::In.ReadLine() | Out-Null; $f.Close()`], { stdio: ['pipe', 'pipe', 'ignore'] });
  await new Promise<void>((r) => ps.stdout.on('data', (d) => String(d).includes('held') && r()));
  try {
    await hg.s.call('case.create', { dir, name: 'One locked' });
    await hg.page.locator('header .casechip[title$="locked.case"]').waitFor();
    await hg.s.call('ingest.start', { inputs: [ev] });
    const over = async () => { const p = (await hg.api('status')).progress; return p.running ? 'running' : p.phase; };
    await expect.poll(over, { timeout: 200_000, intervals: [1000] }).toBe('done');
    const box = (await hg.view('case')).getByTestId('not-read');
    await expect(box).toContainText('1 log file could not be read');
    await expect(box).toContainText('fakelab-srv02.evtx');
    await expect(box).toContainText('cannot be opened');
    await hg.shot('one-file-locked');
    const c1 = (await hg.api('case.overview')).counts;
    expect(c1.alerts, 'detections of the other file').toBeGreaterThan(0);
    expect(c1.events).toBeGreaterThan(0);
    // let go: the folder once more, and it is all there, nothing twice
    ps.stdin.write('\n');
    await new Promise((r) => ps.on('exit', r));
    await hg.s.call('ingest.start', { inputs: [ev] });
    await expect.poll(over, { timeout: 200_000, intervals: [1000] }).toBe('done');
    await expect(hg.pane().getByTestId('not-read')).toHaveCount(0);
    const c2 = (await hg.api('case.overview')).counts;
    expect(c2.events).toBe(64);
    // the 97 of a fresh analysis; a correlation that counts over more files now is another detection than the one before
    expect(c2.alerts - 97).toBeGreaterThanOrEqual(0);
    expect(c2.alerts - 97).toBeLessThanOrEqual(2);
    expect((await hg.api('verify.parity')).pass, 'every line of Hayabusa once').toBe(true);
  } finally {
    ps.kill();
  }
});

test('a log file that has changed since the analysis is not read into it, but named with the reason', async ({ hg }) => {
  const dir = path.join(CASES, 'changed.case'), ev = path.join(CASES, 'changed-evidence');
  fs.rmSync(dir, { recursive: true, force: true });
  fs.cpSync(path.join(CASES, 'demo.case'), dir, { recursive: true });
  fs.mkdirSync(ev, { recursive: true });
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(path.join(dir, 'case.sqlite'));
  const [a] = db.prepare('SELECT id FROM files ORDER BY id LIMIT 1').all();
  const file = path.join(ev, 'Security.evtx');
  fs.writeFileSync(file, 'another file than the one that was analysed');
  db.exec("UPDATE files SET state = 'done'");
  db.prepare("UPDATE files SET state = 'pending', path = ?, input_root = ? WHERE id = ?").run(file, ev, a.id);
  db.close();
  await hg.s.call('case.open', { dir });
  await hg.page.locator('header .casechip[title$="changed.case"]').waitFor();
  await hg.view('alerts');
  await hg.page.getByTestId('read-events').first().click();
  await expect.poll(async () => { const p = (await hg.api('status')).progress; return p.running ? 'running' : p.phase; }, { timeout: 60_000 }).toBe('done');
  const box = (await hg.view('case')).getByTestId('not-read');
  await expect(box).toContainText('1 log file could not be read');
  await expect(box).toContainText('changed since the analysis (another SHA-256)');
  await expect(hg.page.getByTestId('events-notice')).toHaveCount(0);
  expect((await hg.api('case.overview')).counts.alerts, 'the detections stay').toBe(343);
});

test('nothing of a page in the background shines through the page in front', async ({ hg }) => {
  const ids = (await hg.api('discover.ids', { query: '', lang: 'kql', filters: [], cap: 400 })).ids;
  await hg.api('inv.mark', { ids, timeline: 'add' }); // every row of every list carries its mark
  const pane = await hg.view('alerts');
  await pane.locator('article.alert').first().getByRole('button', { name: /^Show events/ }).click();
  await expect(pane.locator('.items tr.click').first()).toBeVisible();
  for (const v of ['investigation', 'search', 'timeline', 'custom', 'summary', 'process', 'devices', 'anomaly', 'annotations', 'case'] as const) {
    await hg.view(v);
    await hg.page.waitForTimeout(500);
    const through = await hg.page.evaluate(() => [...document.querySelectorAll('.pane:not(.active) *')].filter((e) => getComputedStyle(e).visibility === 'visible' && e.getClientRects().length).map((e) => `${e.closest<HTMLElement>('.pane')!.dataset.view}: <${e.tagName.toLowerCase()} class="${e.getAttribute('class')}"> ${e.textContent!.slice(0, 20)}`).slice(0, 5));
    expect(through, `in front: ${v}`).toEqual([]);
  }
});

test('an answer that does not come leaves nothing of the one before, says why in its place, and comes with "Try again"', async ({ hg }) => {
  test.setTimeout(300_000);
  const block = new Set<string>();
  // as an antivirus does it that reads web traffic: its own page in place of the answer
  await hg.page.route('**/api/*', (r) => (block.has(r.request().url().split('/api/')[1]) ? r.fulfill({ status: 499, contentType: 'text/html', body: '<html>Request has been forbidden by antivirus</html>' }) : r.fallback()));
  await hg.api('inv.mark', { ids: [await alertId(hg, 10)], timeline: 'add' });
  const ask = async (q: string) => { const i = hg.pane().getByTestId('query-input'); await i.fill(q); await i.press('Escape'); await i.press('Enter'); };
  const none = () => hg.pane().getByTestId('no-answer');

  // Search: 23 low ones, then a query that is blocked: not one of the 23 may stay under it
  await hg.view('search');
  await ask('Level:low');
  await expect(hg.pane().getByTestId('hit-count')).toHaveText('23 hits');
  block.add('discover.search');
  await ask('Level:crit');
  await expect(none()).toContainText('Your antivirus blocked this answer');
  await expect(hg.pane().getByTestId('hit-count')).toHaveText('no answer');
  await expect(hg.pane().locator('.rt .row')).toHaveCount(0);
  await hg.shot('search-blocked');
  block.clear();
  await none().getByRole('button', { name: 'Try again' }).click();
  await expect(hg.pane().getByTestId('hit-count')).toHaveText('3 hits');
  await expect(none()).toHaveCount(0);

  // Hayabusa Timeline: the list, and the timeline itself, which must not look empty
  for (const m of ['discover.search', 'inv.timeline']) block.add(m);
  await hg.page.reload();
  await hg.view('investigation');
  await expect(none()).toHaveCount(2);
  await expect(hg.pane().getByTestId('tl-count')).toHaveText('not shown');
  await expect(hg.pane().getByTestId('list-count')).toHaveText('no answer');
  await expect(hg.pane().getByText('Your timeline is saved')).toBeVisible();
  await expect(hg.pane().getByTestId('tl-empty')).toHaveCount(0);
  await expect(hg.pane().getByTestId('timeline-svg')).toBeHidden();
  await hg.shot('timeline-blocked');
  block.clear();
  for (let i = 0; i < 2; i++) await none().first().getByRole('button', { name: 'Try again' }).click();
  await expect(hg.pane().getByTestId('tl-count')).toHaveText('1 detection');
  await expect(hg.pane().getByTestId('list-count')).toHaveText('343 in range');
  // a change whose new state is blocked: the old drawing says that it is the old one
  block.add('inv.timeline');
  await hg.api('inv.mark', { ids: [await alertId(hg, 11)], timeline: 'add' });
  await expect(none()).toContainText('What is drawn is the state before');
  block.clear();
  await none().getByRole('button', { name: 'Try again' }).click();
  await expect(hg.pane().getByTestId('tl-count')).toHaveText('2 detections');

  // Detection timeline: other severities, blocked
  await hg.view('timeline');
  await expect(hg.pane().getByTestId('range-count')).toHaveText('337 detections');
  for (const m of ['discover.search', 'timeline']) block.add(m);
  await hg.pane().getByLabel(/Min severity/).selectOption('5');
  await expect(none()).toHaveCount(2);
  await expect(hg.pane().getByTestId('range-count')).toHaveText('No answer');
  await expect(hg.pane().getByTestId('tl-status')).not.toContainText('337');
  block.clear();
  for (let i = 0; i < 2; i++) await none().first().getByRole('button', { name: 'Try again' }).click();
  await expect(hg.pane().getByTestId('range-count')).toHaveText('3 detections');

  // the other pages
  const pages = { alerts: ['alerts.feed', 'article.alert'], summary: ['summary', '.cards .big'], process: ['process.tree', '.node'], devices: ['devices.list', '.pc'], anomaly: ['anomaly.dashboard', '.tile'], graph: ['net.topology', '.canvas canvas'] } as const;
  for (const [v, [method, content]] of Object.entries(pages)) {
    block.add(method);
    await hg.page.reload();
    await hg.view(v as any);
    await expect(none(), v).toContainText('Your antivirus blocked this answer');
    await expect(hg.pane().locator(content), `${v}: nothing in its place`).toHaveCount(0);
    block.clear();
    await none().getByRole('button', { name: 'Try again' }).click();
    await expect(hg.pane().locator(content).first(), v).toBeVisible();
    await expect(none(), v).toHaveCount(0);
  }
});

test('the case page names the rule and log files that could not be read', async ({ hg }) => {
  const dir = path.join(CASES, 'partly.case');
  if (!fs.existsSync(dir)) fs.cpSync(path.join(CASES, 'demo.case'), dir, { recursive: true });
  const mf = path.join(dir, 'case.json'), m = JSON.parse(fs.readFileSync(mf, 'utf8'));
  m.hayabusa.rule_files = 4998;
  m.hayabusa.blocked_rules = [{ file: 'hayabusa/builtin/WMI/one.yml', reason: 'Access is denied' }, { file: 'hayabusa/builtin/WMI/two.yml', reason: 'Access is denied' }];
  fs.writeFileSync(mf, JSON.stringify(m));
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(path.join(dir, 'case.sqlite'));
  db.exec("UPDATE files SET state = 'done', error = NULL; UPDATE files SET state = 'failed', error = 'the file is damaged' WHERE id = (SELECT MIN(id) FROM files)");
  db.close();
  await hg.s.call('case.open', { dir });
  await hg.page.locator('header .casechip[title$="partly.case"]').waitFor();
  const pane = await hg.view('case');
  const box = pane.getByTestId('not-read');
  await expect(box).toContainText('1 log file could not be read');
  await expect(box).toContainText('the file is damaged');
  await expect(box).toContainText('2 of 5,000 detection rules did not run');
  await box.locator('summary').click();
  await expect(box).toContainText('hayabusa/builtin/WMI/two.yml');
  await hg.shot('not-read');
});

test('anomaly dashboard: findings, volumes and a way to the period', async ({ hg }) => {
  const pane = await hg.view('anomaly');
  await expect(pane.locator('.tile .big').first()).not.toHaveText('0');
  await expect(pane.locator('.mult').first()).toBeVisible();
  await pane.getByRole('group', { name: 'Metric' }).getByRole('button', { name: 'Failed logons' }).click();
  await expect(pane.locator('.mult', { hasText: 'FS01' })).toBeVisible();
  await hg.shot('anomalies');
  await pane.locator('.mult', { hasText: 'FS01' }).locator('.hitbar').nth(10).click();
  await expect(hg.page.locator('.pane.active[data-view="timeline"]')).toBeVisible();
  expect((await hg.caseUi()).range.from).not.toBeNull();
});

test('a case whose log files were never read says so, and one click makes it whole', async ({ hg }) => {
  test.setTimeout(400_000);
  const src = path.join(ROOT, 'testdata', 'evtx', 'fakelab');
  test.skip(!fs.existsSync(src), 'needs the synthetic lab logs');
  const dir = path.join(CASES, 'unread.case');
  const cli = (...a: string[]) => execFileSync(serverExe(), a, { env: appEnv(path.join(WORK, `e2e-home-cli${SLOT}`)), encoding: 'utf8', timeout: 300_000, stdio: ['ignore', 'pipe', 'ignore'] });
  const hb = path.join(ROOT, 'vendor', 'hayabusa');
  if (!fs.existsSync(path.join(dir, 'case.json'))) cli('ingest', '--hayabusa', hb, '--case', dir, '--name', 'Never read', '--input', src);
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(path.join(dir, 'case.sqlite'));
  const one = (q: string) => Number(Object.values(db.prepare(q).get())[0]);
  const whole = { events: one('SELECT SUM(records) FROM files'), processes: one('SELECT COUNT(*) FROM processes'), conns: one('SELECT COUNT(*) FROM conns'), alerts: one('SELECT COUNT(*) FROM alerts') };
  expect(whole.processes).toBeGreaterThan(0);
  // as 2.1.0 left it: the first analysis stopped before it read a file, the second one skipped them all as "already in case"
  db.exec("UPDATE files SET records = 0, host = NULL, host_source = NULL, channel = NULL, first_ts = NULL, last_ts = NULL, state = NULL; DELETE FROM key_events; DELETE FROM processes; DELETE FROM net_conns; DELETE FROM conns; DELETE FROM edges; DELETE FROM links; DELETE FROM anomalies; DELETE FROM host_ips; DELETE FROM meta WHERE key IN ('finish_pending', 'last_analysis')");
  db.close();
  await hg.s.call('case.open', { dir });
  await hg.page.locator('header .casechip[title$="unread.case"]').waitFor();
  const notice = hg.page.locator('[data-testid="events-notice"]').first();
  await expect(notice).toContainText('were never read');
  const tree = await hg.view('process');
  await expect(tree.locator('.empty')).toContainText('Read the events now');
  await hg.shot('never-read');
  await notice.getByTestId('read-events').click();
  await expect(notice).toHaveCount(0);
  await expect.poll(async () => (await hg.api('status')).progress.phase, { timeout: 200_000 }).toBe('done');
  const ov = (await hg.api('case.overview')).counts;
  expect({ events: ov.events, processes: ov.processes, alerts: ov.alerts }).toEqual({ events: whole.events, processes: whole.processes, alerts: whole.alerts });
  await hg.view('process');
  await expect(hg.pane().locator('.node').first()).toBeVisible();
  expect((await hg.api('net.topology', {})).edges.length).toBeGreaterThan(0);
  expect((await hg.api('verify.event_links')).pass, 'every detection finds its event').toBe(true);
  await expect(hg.page.getByTestId('events-notice')).toHaveCount(0);
  await hg.shot('read-now');
  // the same folder analysed once more: nothing is there twice
  await hg.s.call('ingest.start', { inputs: [src] });
  await expect.poll(async () => { const p = (await hg.api('status')).progress; return p.running ? 'running' : p.phase; }, { timeout: 300_000, intervals: [1000] }).toBe('done');
  const again = (await hg.api('case.overview')).counts;
  expect({ events: again.events, alerts: again.alerts }).toEqual({ events: whole.events, alerts: whole.alerts });
  expect((await hg.api('verify.parity')).pass).toBe(true);
  void HOME; void freshUrl;
});
