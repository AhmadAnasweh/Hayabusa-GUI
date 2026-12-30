// Test matrix item 5: the Search page (Kibana Discover over the Hayabusa detections). KQL and Lucene (valid, invalid,
// nested, wildcard, range, phrase) with counts checked against the index API and the known level counts of the public
// sample case, autocomplete of fields / operators / values, did-you-mean, filter pills (add, negate, pin, disable,
// edit, remove), the histogram (hover, click, drag), columns (add, remove, reorder, resize, sort), expandable rows
// (Table / JSON, copy value), surrounding events, history, saved searches, presets, highlighting, CSV / JSONL export.
import * as fs from 'fs';
import { test, expect, Hg } from '../lib/fixtures';
import { COUNTS as SAMPLE, DEMO } from '../lib/data';
import { search, hitCount, row, menuPick, answerDialog, submitAndWait } from '../lib/ui';

/** total of the same request through the API (what the UI must show) */
async function apiTotal(hg: Hg, query: string, lang: 'kql' | 'lucene' = 'kql', extra: Record<string, unknown> = {}): Promise<number> {
  const r = await hg.api('discover.search', { query, lang, filters: [], from_ts: null, to_ts: null, offset: 0, limit: 1, tz_offset_min: 0, ...extra });
  if (r.error) throw new Error(r.error.message);
  return r.total;
}
async function columnsShown(hg: Hg): Promise<string[]> {
  return hg.pane().locator('.rt .hdr .colh .lab').evaluateAll((els) => els.map((e) => (e.textContent ?? '').replace(/[▲▼]/g, '').trim()));
}


test.describe('Search', () => {
  test('KQL and Lucene: valid, nested, wildcard, range and phrase queries give the right counts', async ({ hg }) => {
    expect(await search(hg, '')).toBe(SAMPLE.all);
    expect(await search(hg, 'Level:crit')).toBe(SAMPLE.crit);
    expect(await search(hg, 'Level:high')).toBe(SAMPLE.high);
    expect(await search(hg, 'Level >= high')).toBe(SAMPLE.crit + SAMPLE.high);
    expect(await search(hg, 'not Level:info')).toBe(SAMPLE.all - SAMPLE.info);
    const cases: [string, 'kql' | 'lucene'][] = [
      ['EventID:4624 and LogonType:10', 'kql'],
      ['MitreTactics:*Lateral*', 'kql'],
      ['(Level:crit or Level:high) and not (Computer:IE10Win7 or Computer:MSEDGEWIN10)', 'kql'],
      ['EventID >= 4624 and EventID <= 4634', 'kql'],
      ['Computer:FS0*', 'kql'],
      ['RuleTitle:"Suspicious Service Installation"', 'kql'],
      ['"lsass"', 'kql'],
      ['Level:critical AND EventID:[4600 TO 4700] -Computer:dc01', 'lucene'],
      ['+Channel:Security +EventID:(4624 OR 4625)', 'lucene'],
    ];
    for (const [q, lang] of cases) {
      const ui = await search(hg, q, lang);
      expect(ui, `${lang}: ${q}`).toBe(await apiTotal(hg, q, lang));
    }
    expect(await search(hg, 'MitreTactics:*Lateral*')).toBe(await apiTotal(hg, 'MitreTactics:LatMov'));
    expect(await search(hg, 'MitreTactics:*Lateral*')).toBeGreaterThan(0);
    await hg.shot('lucene-query');
    // took < 1 s for typical queries on 40k (the 500k+ budget is measured in performance.spec)
    const took = await hg.pane().locator('.tools .mut.small').innerText();
    expect(Number(/(\d+) ms/.exec(took)?.[1] ?? 9999)).toBeLessThan(1000);
  });

  test('invalid queries: inline error at the right place, did-you-mean with a one-click fix', async ({ hg }) => {
    const pane = await hg.view('search');
    const input = pane.getByTestId('query-input');
    await input.fill('Level:crit and (EventID:4624');
    await expect(pane.getByTestId('query-error')).toBeVisible();
    await expect(pane.locator('.qbox')).toHaveClass(/bad/);
    await expect(pane.locator('.hl .bad').first()).toBeVisible();
    await hg.shot('query-error');
    await input.fill('Levle:crit');
    await expect(pane.getByText(/Levle/).first()).toBeVisible();
    const fix = pane.getByRole('button', { name: 'Use Level:crit', exact: true });
    await expect(fix).toBeVisible();
    // the values answer late (a slow disk): the list must not open over the fixed query and swallow Enter
    await hg.page.route('**/api/discover.values', async (r) => { await new Promise((f) => setTimeout(f, 400)); await r.continue(); });
    await fix.click();
    await expect(input).toHaveValue('Level:crit');
    await expect(input).toBeFocused();
    await hg.page.waitForTimeout(700);
    await expect(pane.getByRole('listbox', { name: 'Suggestions' })).toHaveCount(0);
    await hg.page.unroute('**/api/discover.values');
    await submitAndWait(hg, () => input.press('Enter'));
    expect(await hitCount(hg)).toBe(SAMPLE.crit);
    // a value that does not exist: a hint instead of an empty page
    await search(hg, 'Computer:dc011');
    await expect(pane.locator('.banner').first()).toBeVisible();
  });

  test('autocomplete: field names, operators and real values with counts', async ({ hg }) => {
    const pane = await hg.view('search');
    const input = pane.getByTestId('query-input');
    await input.click();
    await input.pressSequentially('Comp', { delay: 40 });
    const ac = pane.getByRole('listbox', { name: 'Suggestions' });
    await expect(ac.getByRole('option', { name: /Computer/ }).first()).toBeVisible();
    await hg.shot('autocomplete-fields');
    await input.press('Enter');
    await expect(input).toHaveValue(/^Computer:/);
    // values of Computer from the data, most frequent first, with counts
    await expect(ac.getByRole('option').nth(1)).toBeVisible();
    const firstVal = (await ac.getByRole('option').nth(1).locator('.lb').innerText()).trim();
    await expect(ac.getByRole('option').nth(1).locator('.ct')).toHaveText(/\d/);
    await input.press('ArrowDown');
    await input.press('Enter');
    await expect(input).toHaveValue(new RegExp(`^Computer:"?${firstVal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"? $`));
    await hg.shot('autocomplete-values');
    // operators after a complete term
    await input.pressSequentially('a', { delay: 40 });
    await expect(ac.getByRole('option', { name: /and/ }).first()).toBeVisible();
    await input.press('Escape');
    await input.fill(`Computer:"${firstVal}"`);
    await input.press('Escape'); // close the suggestions: Enter then runs the search
    await input.press('Enter');
    expect(await hitCount(hg)).toBe(await apiTotal(hg, `Computer:"${firstVal}"`));
  });

  test('field list and filter pills: include / exclude, disable, negate, pin, edit, remove, add-filter dialog', async ({ hg }) => {
    await search(hg, '');
    const pane = hg.pane();
    const fl = pane.getByRole('complementary', { name: 'Fields' });
    await fl.locator('button.fn').filter({ has: hg.page.locator('.nm').getByText('Level', { exact: true }) }).first().click();
    await expect(fl.locator('.det .val').first()).toBeVisible();
    await expect(fl.locator('.det')).toContainText('%');
    await hg.shot('field-top-values');
    await fl.getByRole('button', { name: 'Filter for high' }).click();
    const pills = pane.getByTestId('filter-pill');
    await expect(pills).toHaveCount(1);
    await expect(pills.first()).toContainText('Level: high');
    expect(await hitCount(hg)).toBe(SAMPLE.high);
    // pill menu: exclude (negate)
    await pills.first().locator('.pt').click();
    await menuPick(hg.page, ['Exclude results']);
    await expect(pills.first()).toHaveClass(/neg/);
    expect(await hitCount(hg)).toBe(SAMPLE.all - SAMPLE.high);
    // disable / re-enable
    await pills.first().locator('.pt').click();
    await menuPick(hg.page, ['Temporarily disable']);
    await expect(pills.first()).toHaveClass(/off/);
    expect(await hitCount(hg)).toBe(SAMPLE.all);
    await pills.first().locator('.pt').click();
    await menuPick(hg.page, ['Re-enable']);
    expect(await hitCount(hg)).toBe(SAMPLE.all - SAMPLE.high);
    // pin across pages: the Hayabusa Timeline's alert list follows the pinned filter
    await pills.first().locator('.pt').click();
    await menuPick(hg.page, ['Pin across pages']);
    await expect(pills.first()).toHaveClass(/pin/);
    let inv = await hg.view('investigation');
    await expect(inv.getByTestId('list-count')).toHaveText(`${(SAMPLE.all - SAMPLE.high).toLocaleString('en-US')} in range`);
    await hg.view('search');
    // edit: value medium, include
    await pills.first().locator('.pt').click();
    await menuPick(hg.page, ['Edit filter']);
    const ed = hg.page.getByRole('dialog', { name: 'Edit filter' });
    await ed.getByLabel('Operator').selectOption('is');
    await ed.getByLabel('Value').fill('medium');
    await ed.getByTestId('filter-save').click();
    await expect(pills.first()).toContainText('Level: medium');
    expect(await hitCount(hg)).toBe(SAMPLE.med);
    inv = await hg.view('investigation');
    await expect(inv.getByTestId('list-count')).toHaveText(`${SAMPLE.med.toLocaleString('en-US')} in range`);
    await hg.view('search');
    // remove
    await pills.first().getByRole('button', { name: /^Remove filter/ }).click();
    await expect(pills).toHaveCount(0);
    expect(await hitCount(hg)).toBe(SAMPLE.all);
    // add-filter dialog: is one of / is between
    await pane.getByTestId('add-filter').click();
    let dlg = hg.page.getByRole('dialog', { name: 'Add filter' });
    await dlg.getByLabel('Field').fill('EventID');
    await dlg.getByLabel('Operator').selectOption('is_one_of');
    await dlg.getByLabel('Values').fill('4624\n4625');
    await dlg.getByTestId('filter-save').click();
    expect(await hitCount(hg)).toBe(await apiTotal(hg, 'EventID:(4624 or 4625)'));
    await pane.getByRole('button', { name: 'Change all filters' }).click();
    await menuPick(hg.page, ['Remove all']);
    await pane.getByTestId('add-filter').click();
    dlg = hg.page.getByRole('dialog', { name: 'Add filter' });
    await dlg.getByLabel('Field').fill('EventID');
    await dlg.getByLabel('Operator').selectOption('between');
    await dlg.getByLabel('From', { exact: true }).fill('4600');
    await dlg.getByLabel('To', { exact: true }).fill('4700');
    await dlg.getByTestId('filter-save').click();
    expect(await hitCount(hg)).toBe(await apiTotal(hg, 'EventID >= 4600 and EventID <= 4700'));
    await hg.shot('filter-between');
  });

  test('histogram: hover shows counts, drag selects the global range, click zooms to a bar', async ({ hg }) => {
    await search(hg, '');
    const pane = hg.pane();
    const svg = pane.getByRole('img', { name: /Detections over time/ });
    const b = (await svg.boundingBox())!;
    // hover a bar
    const bars = await svg.locator('rect').evaluateAll((rs) => rs.map((r) => ({ x: Number(r.getAttribute('x')), w: Number(r.getAttribute('width')), y: Number(r.getAttribute('y')), h: Number(r.getAttribute('height')) })).filter((r) => r.h > 3 && r.w >= 1 && r.w < 200)); // the bars, not the area under them
    expect(bars.length).toBeGreaterThan(0);
    const tall = bars.reduce((m, r) => (r.h > m.h ? r : m));
    await hg.page.mouse.move(b.x + tall.x + tall.w / 2, b.y + tall.y + tall.h / 2);
    await expect(hg.page.locator('.tooltip')).toContainText(/\d/);
    await hg.shot('histogram-hover');
    // drag 30% -> 60%
    const x1 = b.x + 44 + (b.width - 52) * 0.3, x2 = b.x + 44 + (b.width - 52) * 0.6, y = b.y + 40;
    await hg.page.mouse.move(x1, y);
    await hg.page.mouse.down();
    for (let i = 1; i <= 10; i++) await hg.page.mouse.move(x1 + ((x2 - x1) * i) / 10, y);
    await hg.page.mouse.up();
    const r = (await hg.caseUi()).range;
    expect(r.from).not.toBeNull();
    expect(await hitCount(hg)).toBe(await apiTotal(hg, '', 'kql', { from_ts: r.from, to_ts: r.to }));
    // the header time picker and the Detection timeline follow the same range
    const tl = await hg.view('timeline');
    await expect(tl.getByLabel('Range start')).toHaveValue(new Date(Math.floor(r.from / 1000)).toISOString().slice(0, 19).replace('T', ' '));
    await hg.view('search');
    await hg.shot('histogram-range');
  });

  test('columns: add, remove, reorder, resize, sort; rows expand to Table / JSON; copy a value; surrounding events', async ({ hg }) => {
    await search(hg, 'Level:crit');
    const pane = hg.pane();
    // add Channel from the field list
    await pane.getByRole('complementary', { name: 'Fields' }).getByRole('button', { name: 'Add column Channel' }).click();
    expect(await columnsShown(hg)).toContain('Channel');
    // remove MitreTactics with its column menu
    await pane.locator('.rt .hdr .colh', { hasText: 'MitreTactics' }).click({ button: 'right' });
    await menuPick(hg.page, ['Remove column']);
    expect(await columnsShown(hg)).not.toContain('MitreTactics');
    // reorder: drag EventID onto Level
    const before = await columnsShown(hg);
    await pane.locator('.rt .hdr .colh', { hasText: 'EventID' }).dragTo(pane.locator('.rt .hdr .colh', { hasText: 'Level' }));
    const after = await columnsShown(hg);
    expect(after.indexOf('EventID')).toBeLessThan(after.indexOf('Level'));
    expect(after.length).toBe(before.length);
    // resize RuleTitle by +80 px
    const head = pane.locator('.rt .hdr .colh', { hasText: 'RuleTitle' });
    const w0 = (await head.boundingBox())!.width;
    const rz = (await pane.getByRole('separator', { name: 'Resize column RuleTitle' }).boundingBox())!;
    await hg.page.mouse.move(rz.x + rz.width / 2, rz.y + rz.height / 2);
    await hg.page.mouse.down();
    await hg.page.mouse.move(rz.x + 40, rz.y + rz.height / 2, { steps: 4 });
    await hg.page.mouse.move(rz.x + 83, rz.y + rz.height / 2, { steps: 4 });
    await hg.page.mouse.up();
    await expect.poll(async () => (await head.boundingBox())!.width).toBeGreaterThan(w0 + 60);
    expect((await hg.caseUi()).search.widths.RuleTitle).toBeGreaterThan(w0 + 60);
    // sort by EventID ascending, then descending
    await head.page().locator('.pane.active .rt .hdr .colh', { hasText: 'EventID' }).locator('.lab').click();
    await expect(pane.locator('.rt .hdr .colh', { hasText: 'EventID' })).toHaveAttribute('aria-sort', 'ascending');
    const asc = await hg.api('discover.search', { query: 'Level:crit', lang: 'kql', filters: [], offset: 0, limit: 3, sort_field: 'EventID', sort_dir: 'asc', tz_offset_min: 0 });
    await expect(row(hg, 0)).toContainText(String(asc.rows[0].EventID));
    await hg.shot('columns-changed-sorted');
    // expand row 0: Table, then JSON
    await row(hg, 0).getByRole('button', { name: 'Expand' }).click();
    const doc = pane.getByRole('region', { name: 'Detection details' });
    await expect(doc).toBeVisible();
    await expect(doc.locator('.kvt')).toContainText('RuleTitle');
    await doc.getByRole('tab', { name: 'JSON' }).click();
    await expect(doc).toContainText('"RuleTitle"');
    await doc.getByRole('tab', { name: 'Table' }).click();
    // copy a value (secure context: the Clipboard API works on 127.0.0.1)
    await doc.getByRole('button', { name: 'Copy RuleTitle' }).click();
    const clip = await hg.page.evaluate(() => navigator.clipboard.readText());
    expect(clip).toBe(asc.rows[0].RuleTitle);
    await hg.shot('row-expanded');
    // surrounding events
    await doc.getByRole('button', { name: 'Surrounding events' }).click();
    await expect(pane.getByRole('heading', { name: 'Surrounding events' })).toBeVisible();
    await expect(pane.locator('.rt .row.anchor')).toHaveCount(1);
    await pane.getByRole('button', { name: 'Load 10 older' }).click();
    await expect(pane.locator('.rt .row')).toHaveCount(31);
    await pane.getByRole('button', { name: /Back to the search/ }).click();
    await expect(pane.getByTestId('query-input')).toBeVisible();
  });

  test('history, saved searches, presets and match highlighting', async ({ hg }) => {
    await search(hg, 'Level:crit');
    await search(hg, 'EventID:4688');
    const pane = hg.pane();
    await pane.getByRole('button', { name: 'Query history' }).click();
    const hist = pane.locator('.drop');
    await expect(hist).toContainText('EventID:4688');
    await expect(hist).toContainText('Level:crit');
    await hist.getByRole('menuitem', { name: /Level:crit/ }).click();
    expect(await hitCount(hg)).toBe(SAMPLE.crit);
    // save the current search with a filter
    await pane.getByTestId('add-filter').click();
    const dlg = hg.page.getByRole('dialog', { name: 'Add filter' });
    await dlg.getByLabel('Field').fill('Channel');
    await dlg.getByLabel('Value').fill('Security');
    await dlg.getByTestId('filter-save').click();
    const n = await hitCount(hg);
    await pane.getByRole('button', { name: 'Saved searches' }).click();
    await pane.getByRole('menuitem', { name: /Save the current search/ }).click();
    await answerDialog(hg.page, 'Critical on Security');
    // change everything, then load it back
    await pane.getByRole('button', { name: 'Change all filters' }).click();
    await menuPick(hg.page, ['Remove all']);
    await search(hg, 'EventID:4688');
    await pane.getByRole('button', { name: 'Saved searches' }).click();
    await pane.getByRole('menuitem', { name: /Critical on Security/ }).click();
    await expect(pane.getByTestId('query-input')).toHaveValue('Level:crit');
    await expect(pane.getByTestId('filter-pill')).toContainText('Channel: Security');
    expect(await hitCount(hg)).toBe(n);
    expect((await hg.api('ui.get')).global.savedSearches[0].name).toBe('Critical on Security');
    // presets
    await pane.getByRole('button', { name: 'Change all filters' }).click();
    await menuPick(hg.page, ['Remove all']);
    await pane.locator('.presets').getByRole('button', { name: 'Critical', exact: true }).click();
    expect(await hitCount(hg)).toBe(SAMPLE.crit);
    // highlighting
    await search(hg, 'RuleTitle:*Service*');
    await expect(row(hg, 0).locator('mark').first()).toBeVisible();
    await hg.shot('highlighted-matches');
  });

  test('export CSV and JSON Lines of the current result', async ({ hg }) => {
    await search(hg, 'Level:crit');
    const pane = hg.pane();
    for (const [label, ext] of [['CSV (the columns shown, Hayabusa style)', 'csv'], ['JSON Lines (every field)', 'jsonl']] as const) {
      await pane.getByTestId('export-btn').click();
      const dl = hg.page.waitForEvent('download');
      await menuPick(hg.page, [label]);
      const d = await dl;
      const file = await d.path();
      const text = fs.readFileSync(file!, 'utf8').replace(/^\ufeff/, '');
      const lines = text.split(/\r?\n/).filter((l) => l.trim());
      if (ext === 'csv') {
        // count records, not lines: quoted fields may hold line breaks
        let records = 0, quoted = false;
        for (let k = 0; k < text.length; k++) {
          const ch = text[k];
          if (ch === '"') quoted = !quoted;
          else if (ch === '\n' && !quoted) records++;
        }
        if (!text.endsWith('\n')) records++;
        expect(lines[0]).toMatch(/Timestamp/);
        expect(records - 1).toBe(SAMPLE.crit);
      } else {
        expect(lines.length).toBe(SAMPLE.crit);
        for (const l of lines) expect(JSON.parse(l).Level).toMatch(/crit/);
      }
      expect(d.suggestedFilename()).toMatch(new RegExp(`\\.${ext}$`));
    }
  });
});

test('raw events: the events themselves; nothing of the search before under a query without an answer; a wrong time stops nothing', async ({ hg }) => {
  test.skip(DEMO, 'needs a case with raw events (the public lab logs)');
  await hg.openCase('FAKELAB.case');
  const pane = await hg.view('search');
  await pane.getByRole('tab', { name: 'Raw events' }).click();
  const raw = pane.locator('.search'), count = raw.locator('.top [role="status"]'), q = raw.locator('input.qb'), rows = raw.locator('table.res tbody tr');
  // events, not a second list of detections
  await expect(raw.locator('h2')).toHaveText('Raw events');
  await expect(count).toContainText(/^[\d,]+ events/);
  const all = Number((await count.innerText()).replace(/[^\d].*$/, ''));
  expect(all).toBe((await hg.api('case.overview')).counts.events);
  await expect(rows.first()).toBeVisible();
  // a query finds what the events say
  await q.fill('EventID:4624');
  await q.press('Enter');
  await expect(count).not.toContainText(`${all} events`);
  await expect(rows.first()).toContainText('4624');
  for (const t of await rows.allInnerTexts()) expect(t).toContain('4624');
  await hg.shot('raw-events');
  // the next answer is cut out by the antivirus
  await hg.page.route('**/api/events.search', (r) => r.fulfill({ status: 499, contentType: 'text/html', body: '<html>Request has been forbidden by antivirus</html>' }));
  await q.fill('EventID:4625');
  await q.press('Enter');
  await expect(raw.getByTestId('no-answer')).toBeVisible();
  await expect(rows).toHaveCount(0);
  await expect(count).toHaveText('no answer');
  await hg.page.unroute('**/api/events.search');
  await raw.getByRole('button', { name: 'Try again' }).click();
  await expect(raw.getByTestId('no-answer')).toHaveCount(0);
  await expect(count).toContainText('events');
  // a time that is none, typed while a search is on its way
  await hg.page.route('**/api/events.search', async (r) => { await new Promise((x) => setTimeout(x, 700)); await r.fallback(); });
  await q.fill('EventID:4624');
  await q.press('Enter');
  await expect(count).toHaveText('searching…');
  const from = raw.locator('label', { hasText: 'From' }).locator('input');
  await from.fill('yesterday');
  await from.press('Enter');
  await expect(hg.page.locator('.toast.error')).toContainText('Time format');
  await expect(count).toContainText(/^[\d,]+ events/);
  await expect(rows.first()).toContainText('4624');
  await hg.page.unroute('**/api/events.search');
  await from.fill('');
  // a click opens the event with its detections
  await rows.first().click();
  await expect(pane.locator('.drawer')).toContainText('Event data');
});
