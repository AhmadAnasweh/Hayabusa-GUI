// 2.2, fourth build: what a check of the installed third build found (2026-12-30), each problem in the way a user meets it. Every one of
// these tests failed on that build. Bugs 103 to 119 of reports/TEST_REPORT.md (the raw events: search.spec).
import * as fs from 'fs';
import * as path from 'path';
import { test, expect, Hg } from '../lib/fixtures';
import { CASES, ROOT, appEnv, serverExe } from '../lib/env';
import { makeDemoCase } from '../lib/demo-case.cjs';
import { menuPick, answerDialog, expectNote, row } from '../lib/ui';

test.use({ caseName: 'demo.case' });
const ids = async (hg: Hg, query: string, n: number) => (await hg.api('discover.ids', { query, lang: 'kql', filters: [], cap: n })).ids as number[];
const runQuery = async (hg: Hg, q: string) => { const i = hg.pane().getByTestId('query-input'); await i.fill(q); await i.press('Escape'); await i.press('Enter'); };

test('Annotations lists what was marked on any page, as it is marked; one kind at a time; a right click changes it', async ({ hg }) => {
  const badge = hg.page.locator('nav button[data-view="annotations"] .badge');
  let pane = await hg.view('annotations');
  await expect(pane.getByTestId('annotations-empty')).toContainText('Nothing marked yet');
  await expect(badge).toHaveCount(0);
  // marked by hand on the Search page
  await hg.view('search');
  await runQuery(hg, 'Level:crit');
  await expect(hg.pane().getByTestId('hit-count').locator('b')).toHaveText('3');
  await row(hg, 0).locator('.c.ts').click({ button: 'right' });
  await menuPick(hg.page, ['Verdict', /Malicious/]);
  await row(hg, 0).locator('.c.ts').click({ button: 'right' });
  await menuPick(hg.page, ['Add note…']);
  await answerDialog(hg.page, 'The user confirmed: this was not them');
  await row(hg, 1).locator('.c.ts').click({ button: 'right' });
  await menuPick(hg.page, ['Add to timeline with a phase', 'Exfiltration']);
  pane = await hg.view('annotations');
  const rows = pane.getByTestId('annotation-row');
  await expect(rows).toHaveCount(2);
  await expect(badge).toHaveText('2');
  await expect(pane.getByTestId('annotation-count')).toContainText('2 items');
  const noted = rows.filter({ hasText: 'this was not them' });
  await expect(noted).toContainText('malicious');
  await expect(noted).toContainText('detection');
  await expect(rows.filter({ hasText: 'Exfiltration' })).toContainText('on the timeline');
  // while the page is open something is marked in another window, and a process is tagged
  await hg.api('inv.mark', { ids: await ids(hg, 'Level:high', 1), verdict: 'false positive' });
  await expect(rows).toHaveCount(3);
  await hg.api('annotations.set', { target_kind: 'entity', target_id: 'somebody', tag: 'needs review', note: 'who is this?' });
  await expect(rows).toHaveCount(4);
  await hg.shot('everything-marked');
  const show = pane.getByLabel('Which annotations');
  for (const [what, n] of [['malicious', 1], ['phase', 1], ['note', 2], ['needs review', 1], ['benign', 0]] as const) {
    await show.selectOption(what);
    await expect(rows, what).toHaveCount(n);
  }
  await expect(pane.locator('.empty')).toContainText('Nothing with "benign"');
  await show.selectOption('');
  // a click shows the alert, a right click changes its marks; undone it is off the list
  await noted.click();
  await expect(pane.locator('.drawer').getByTestId('key-data')).toBeVisible();
  await noted.click({ button: 'right' });
  await menuPick(hg.page, ['Verdict', /Benign/]);
  await expect(noted).toContainText('benign');
  await hg.page.keyboard.press('Escape');
  await rows.filter({ hasText: 'false positive' }).click({ button: 'right' });
  await menuPick(hg.page, ['Verdict', 'Clear verdict']);
  await expect(rows).toHaveCount(3);
  await hg.api('annotations.set', { target_kind: 'entity', target_id: 'somebody', tag: '', note: '' });
  await pane.getByRole('button', { name: 'Marked detections in Search' }).click();
  await expect(hg.pane()).toHaveAttribute('data-view', 'search');
  await expect(hg.pane().getByTestId('hit-count').locator('b')).toHaveText('2');
});

/** Press a format on the Export page; the file. */
async function exported(hg: Hg, format: RegExp): Promise<string> {
  const pane = await hg.view('export');
  const n = await pane.locator('.panel', { hasText: 'Exported' }).locator('tr').count();
  await pane.locator('button.fmt', { hasText: format }).click();
  await expect(pane.locator('.panel', { hasText: 'Exported' }).locator('tr')).toHaveCount(n + 1, { timeout: 90_000 });
  return pane.locator('.panel', { hasText: 'Exported' }).locator('tr').first().locator('td.mono').innerText();
}

test('phase, verdict and note of a detection are in the exports of the case', async ({ hg }) => {
  const [a, b] = await ids(hg, 'Level:crit', 2);
  await hg.api('inv.mark', { ids: [a], phase: 'Exfiltration', verdict: 'malicious', note: 'Archive with the finance folder; sent out' });
  await hg.api('inv.mark', { ids: [b], verdict: 'false positive' });
  const csv = fs.readFileSync(await exported(hg, /^CSV timeline/), 'utf8');
  const line = csv.split('\n').find((l) => l.includes('Archive with the finance folder'))!;
  expect(line, 'the note is in the CSV').toBeTruthy();
  expect(line).toContain('malicious');
  expect(line).toContain('Exfiltration');
  expect(csv.split('\n')[0]).toContain('analyst_tag,analyst_note');
  expect(csv).toContain('false positive');
  const json = JSON.parse(fs.readFileSync(await exported(hg, /^JSON timeline/), 'utf8'));
  expect(json.alerts.filter((x: any) => x.annotation_tag || x.analyst_phase)).toHaveLength(2);
  const html = await exported(hg, /^HTML report/);
  const p = await hg.page.context().newPage();
  await p.goto('file:///' + html.split('\\').map(encodeURIComponent).join('/').replace('%3A', ':'));
  await expect(p.locator('#alerts tr', { hasText: 'Archive with the finance folder' })).toContainText('Exfiltration · malicious');
  await expect(p.locator('h2', { hasText: 'Analyst annotations' }).locator('xpath=following-sibling::table[1]')).toContainText('Archive with the finance folder');
  await p.close();
});

test('a case called "Incident #4471 100%" can be exported as PDF', async ({ hg }) => {
  test.setTimeout(200_000);
  const dir = path.join(CASES, 'Incident #4471 100%.case');
  makeDemoCase(dir, { server: serverExe(), env: appEnv(path.join(ROOT, 'work', 'e2e-home-cli')), name: 'Incident #4471 100%' });
  await hg.s.call('case.open', { dir });
  await expect(hg.page.locator('header .casechip')).toContainText('Incident #4471 100%', { timeout: 60_000 });
  const f = await exported(hg, /^PDF/);
  const pdf = fs.readFileSync(f);
  expect(pdf.subarray(0, 5).toString()).toBe('%PDF-');
  expect(pdf.length, 'the report, not a page that says that the file was not found').toBeGreaterThan(100_000);
});

test('a custom event is saved once: double click, and Enter pressed again while the case is busy', async ({ hg }) => {
  const pane = await hg.view('investigation');
  const dlg = hg.page.getByTestId('custom-event');
  const named = async (t: string) => ((await hg.api('inv.list')).manual as any[]).filter((m) => m.title === t).length;
  await pane.getByTestId('add-custom').click();
  await dlg.getByLabel('What happened').fill('Call from the help desk');
  await dlg.getByTestId('custom-save').dblclick();
  await expect(dlg).toHaveCount(0);
  await expectNote(hg.page, 'Custom event added');
  await hg.page.waitForTimeout(500);
  expect(await named('Call from the help desk')).toBe(1);
  await hg.page.route('**/api/inv.manual_set', async (r) => { await new Promise((x) => setTimeout(x, 900)); await r.fallback(); });
  await pane.getByTestId('add-custom').click();
  await dlg.getByLabel('What happened').fill('Second call');
  await hg.page.keyboard.press('Enter');
  await expect(dlg.getByTestId('custom-save')).toHaveText('Saving…');
  await expect(dlg.getByTestId('custom-save')).toBeDisabled();
  await hg.page.keyboard.press('Enter');
  await expect(dlg).toHaveCount(0);
  await hg.page.waitForTimeout(1200);
  expect(await named('Second call')).toBe(1);
  await expect(pane.getByTestId('tl-count')).toContainText('2 custom events');
});

test('the status of an alert is the same on the Alerts page and on the page of its device, in both directions', async ({ hg }) => {
  const T = 'File Sent to an Address on the Internet';
  const card = () => hg.pane().locator('article.alert', { hasText: T });
  const status = async (s: string) => { await hg.pane().locator('label', { hasText: 'Status' }).locator('select').selectOption(s); };
  await hg.view('devices');
  await hg.pane().locator('.pc', { hasText: 'FS01' }).click();
  await hg.pane().getByRole('tab', { name: 'Alerts' }).click();
  await expect(card()).toHaveCount(1);
  await hg.view('alerts');
  await card().getByRole('button', { name: 'Escalate' }).click();
  await expect(card().locator('.tri-escalated')).toBeVisible();
  await hg.view('devices');
  await expect(card().locator('.tri-escalated')).toBeVisible();
  // put away on the page of the device: it is not open on the Alerts page either
  await card().getByRole('button', { name: 'Acknowledge' }).click();
  await expect(card()).toHaveCount(0);
  await hg.view('alerts');
  await expect(card()).toHaveCount(0);
  await status('acknowledged');
  await expect(card()).toHaveCount(1);
  // taken back in another window: that counts then
  const k = (await hg.api('alerts.feed', { sources: ['hayabusa-high'], min_level: 0, host: 'FS01', hayabusa_min_level: 4 })).groups.find((g: any) => g.rule_title === T);
  await hg.api('alerts.triage_set', { key: `${k.kind}|${k.source}|${k.rule_id}|${k.host}`, status: '' });
  await expect(card()).toHaveCount(0);
  await status('open');
  await expect(card()).toHaveCount(1);
  await expect(card().locator('.tri-escalated')).toHaveCount(0);
});

test('a mistake in the query leaves the list before usable: rows further down still come', async ({ hg }) => {
  let pane = await hg.view('investigation');
  await expect(pane.getByTestId('list-count')).toHaveText('343 in range');
  const q = pane.getByLabel('Search the alert list');
  await q.fill('Level:(high or');
  await q.press('Enter');
  await expect(pane.locator('.al .banner.err')).toBeVisible();
  await pane.locator('.al .list').evaluate((e) => { e.scrollTop = e.scrollHeight; });
  await expect(pane.locator('.al .it[data-id]').first()).toBeVisible();
  await expect(pane.locator('.al .it', { hasText: 'loading…' })).toHaveCount(0);
  await q.fill('');
  await q.press('Enter');
  await expect(pane.locator('.al .banner.err')).toHaveCount(0);
  // the same on the Search page, and what is marked there are the results on the screen
  pane = await hg.view('search');
  await expect(pane.getByTestId('hit-count').locator('b')).toHaveText('343');
  await runQuery(hg, 'Level:(high or');
  await expect(pane.locator('[role="alert"]').first()).toBeVisible();
  await pane.locator('.rt .scroll').evaluate((e) => { e.scrollTop = e.scrollHeight; });
  await expect(row(hg, 342).locator('.c.ts')).toBeVisible();
  await expect(pane.locator('.rt .loading')).toHaveCount(0);
});

test('a double click on "Create case" makes one case and says nothing about an error', async ({ hg }) => {
  const root = path.join(CASES, 'made-by-hand');
  fs.rmSync(root, { recursive: true, force: true });
  fs.mkdirSync(root, { recursive: true });
  await hg.page.evaluate(() => { (window as any).__toasts = []; new MutationObserver(() => { const t = document.querySelector('.toast'); if (t) (window as any).__toasts.push(`${t.classList.contains('error') ? 'ERROR ' : ''}${t.textContent}`); }).observe(document.body, { childList: true, subtree: true, characterData: true }); });
  const pane = await hg.view('case');
  await pane.getByRole('button', { name: 'Close case' }).click();
  await hg.page.getByLabel('Case name', { exact: true }).fill('Double');
  await hg.page.getByLabel('Case location').fill(root);
  const go = hg.page.getByRole('button', { name: /^Create case/ });
  await expect(go).toBeEnabled();
  await go.dblclick();
  await expect(hg.page.locator('header .casechip')).toContainText('Double');
  await hg.page.waitForTimeout(700);
  const said = await hg.page.evaluate(() => (window as any).__toasts as string[]);
  expect(said.some((t) => t.includes('Case created'))).toBe(true);
  expect(said.filter((t) => t.startsWith('ERROR'))).toEqual([]);
  expect(fs.readdirSync(root)).toEqual(['Double.case']);
});

test('a time range with only an end is a range on every page, and can be switched off', async ({ hg }) => {
  await hg.view('summary');
  await expect(hg.pane().locator('.chip').first()).toContainText('Whole case');
  await hg.page.getByTestId('timepicker').click();
  const pop = hg.page.getByRole('dialog', { name: 'Time range' });
  await pop.getByLabel('Start', { exact: true }).fill('');
  await pop.getByLabel('End', { exact: true }).fill('2026-11-06 00:00:00');
  await hg.page.keyboard.press('Enter');
  await expect(hg.pane().locator('.chip').first()).toHaveText(/start of the data → 2026-11-06 00:00:00 UTC/);
  await expect(hg.pane().getByRole('button', { name: 'Select a range on the Detection timeline' })).toHaveCount(0);
  await expect((await hg.view('alerts')).locator('.row').first()).toContainText('limited to the selected time range');
  const box = (await hg.view('export')).getByLabel(/selected range only/);
  await expect(box).toBeEnabled();
  await expect(hg.pane().locator('label', { hasText: 'selected range only' })).toContainText('start of the data → 2026-11-06');
  await box.uncheck();
  // network topology: on, and off again also after the range is gone
  const g = (await hg.view('graph')).getByLabel('use the timeline selection');
  await g.check();
  await expect(hg.pane().locator('.timebar')).toContainText('start of the data → 2026-11-06');
  await hg.page.getByRole('button', { name: 'Clear time range' }).click();
  await expect(hg.pane().locator('.timebar')).toContainText('whole case');
  await expect(g).toBeEnabled();
  await g.uncheck();
  await expect(g).toBeDisabled();
});

const BLOCKED = { status: 499, contentType: 'text/html', body: '<html>Request has been forbidden by antivirus</html>' };

test('the first time a case is opened the lists say how far its preparation is, and the header says the same', async ({ hg }) => {
  // as the server answers while the index of the detections is being built
  let left = 6;
  await hg.page.route('**/api/discover.search', (r) => (left-- > 0 ? r.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: 'indexing: preparing the detections index for search (50% of 400 detections, indexing detections)', code: 'indexing' }) }) : r.fallback()));
  const pane = await hg.view('investigation');
  await expect(pane.locator('.al').getByTestId('preparing')).toContainText('Preparing the detections of this case: 50 %');
  await expect(hg.page.locator('header', { hasText: 'Indexing 50%' })).toBeVisible();
  await expect(pane.getByTestId('list-count')).toHaveText('343 in range', { timeout: 20_000 });
  await expect(pane.getByTestId('preparing')).toHaveCount(0);
});

test('visits of a web server are no logons: starting points of the indicator search, threat intel, page of the device', async ({ hg }) => {
  let pane = await hg.view('pivot');
  const start = pane.locator('.intro button.chip');
  await expect(start.filter({ hasText: '203.0.113.' }).first()).toContainText('connections');
  await expect(start.filter({ hasText: 'successful logons' })).toHaveCount(0);
  await expect(start.filter({ hasText: 'a.khalil' })).toContainText('logons');
  pane = await hg.view('intel');
  await pane.getByLabel('Show').selectOption('all');
  const visitor = pane.locator('tbody tr', { hasText: '203.0.113.28' });
  expect(Number(await visitor.locator('td').nth(6).innerText()), 'connections in').toBeGreaterThan(0);
  await expect(visitor.locator('td').nth(8), 'successful logons').toHaveText('');
  await hg.view('devices');
  await hg.pane().locator('.pc', { hasText: 'WEB02' }).click();
  await hg.pane().getByRole('tab', { name: 'Connections' }).click();
  await expect(hg.pane().locator('.conns')).toContainText('203.0.113.');
  await expect(hg.pane().locator('.okhot')).toHaveCount(0);
});

test('network topology: a line to grouped internet addresses opens with what it counts, and no line with the numbers of another', async ({ hg }) => {
  const pane = await hg.view('graph');
  await pane.getByRole('tab', { name: 'Matrix' }).click();
  await pane.getByLabel(/Internet shown/).selectOption('0');
  await expect(pane.locator('.toolbar').first()).toContainText('(0 drawn');
  const cells = pane.locator('td.cell:not(.empty)');
  await expect.poll(() => cells.count()).toBeGreaterThan(5);
  const n = await cells.count();
  const panel = pane.locator('.cpanel');
  let groups = 0;
  for (let i = 0; i < n; i++) {
    const title = (await cells.nth(i).getAttribute('title'))!;
    const want = /: (\d+) events/.exec(title)![1];
    if (!title.includes('Internet')) continue;
    groups++;
    await cells.nth(i).click();
    await expect(panel.locator('.kv b').first(), title).toHaveText(want);
  }
  expect(groups, 'from the internet and to it').toBeGreaterThan(2);
  await expect(pane.locator('.topo'), 'the groups have a name, not their internal one').not.toContainText('@internet');
  // the answer for the next one is cut out: nothing of the one before may stand there
  await hg.page.route('**/api/net.edge_detail', (r) => r.fulfill(BLOCKED));
  const inside = cells.filter({ hasNotText: '✕' }).last();
  await inside.click();
  await expect(panel.getByTestId('no-answer')).toBeVisible();
  await expect(panel.locator('.kv')).toHaveCount(0);
  await hg.page.unroute('**/api/net.edge_detail');
  await panel.getByRole('button', { name: 'Try again' }).click();
  await expect(panel.locator('.kv b').first()).toHaveText(/^\d+$/);
  await expect(panel.getByTestId('no-answer')).toHaveCount(0);
});

test('indicator search: the list of one computer never shows that of all when its answer does not come', async ({ hg }) => {
  const pane = await hg.view('pivot');
  await pane.getByLabel('Indicator', { exact: true }).fill('10.20.1.17');
  await hg.page.keyboard.press('Enter');
  const rows = pane.locator('table.evs tbody tr');
  await expect(rows.first()).toBeVisible();
  const all = await rows.count();
  expect(all).toBeGreaterThan(5);
  await hg.page.route('**/api/pivot.events', (r) => r.fulfill(BLOCKED));
  await pane.getByRole('tab', { name: /^Rules/ }).click();
  await pane.locator('.lbody tr.click', { hasText: 'Remote Desktop Logon' }).click();
  await expect(pane.locator('.lbody').getByTestId('no-answer')).toBeVisible();
  await expect(rows).toHaveCount(0);
  await hg.page.unroute('**/api/pivot.events');
  await pane.locator('.lbody').getByRole('button', { name: 'Try again' }).click();
  await expect(rows).toHaveCount(1);
  // and a search without an answer says so instead of an empty map
  await hg.page.route('**/api/pivot.search', (r) => r.fulfill(BLOCKED));
  await pane.getByLabel('Indicator', { exact: true }).fill('support');
  await hg.page.keyboard.press('Enter');
  await expect(pane.getByTestId('no-answer')).toBeVisible();
  await expect(pane.locator('.cards')).toHaveCount(0);
  await hg.page.unroute('**/api/pivot.search');
  await pane.getByRole('button', { name: 'Try again' }).click();
  await expect(pane.locator('.cards')).toBeVisible();
});

test('surrounding events: pressed twice quickly the longer list stays, also when the shorter one arrives last', async ({ hg }) => {
  const pane = await hg.view('search');
  await runQuery(hg, 'Level:crit');
  await expect(pane.getByTestId('hit-count').locator('b')).toHaveText('3');
  await row(hg, 1).locator('.c.ts').click({ button: 'right' });
  await menuPick(hg.page, ['Surrounding events']);
  const n = () => pane.locator('.surr .rt').getAttribute('aria-rowcount');
  await expect.poll(n).toBe('21');
  let k = 0;
  await hg.page.route('**/api/discover.surrounding', async (r) => { if (k++ === 0) await new Promise((x) => setTimeout(x, 1200)); await r.fallback(); });
  await pane.getByRole('button', { name: 'Load 10 older' }).click();
  await pane.getByRole('button', { name: 'Load 10 older' }).click();
  await expect.poll(n).toBe('41');
  await hg.page.waitForTimeout(1500);
  expect(await n()).toBe('41');
});
