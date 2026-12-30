// 2.2, fourth build: moving pictures everywhere. A hint on top of each page until it is closed there, the way from the logs to the report on
// the start page, pictures where a page is empty, "Show me how" in the dialogs, all 37 films in one gallery. The films themselves are
// checked in v22-app.spec ("Help").
import { test, expect, Hg, ViewId } from '../lib/fixtures';
import { pickTheme, weakTexts } from '../lib/ui';

test.use({ caseName: 'demo.case' });
/** as for somebody who has just begun */
const fresh = (hg: Hg) => hg.api('ui.set', { scope: 'global', patch: { hints: null } });
const PAGES: Record<string, string> = {
  alerts: 'Read an alert', summary: 'See the whole attack on one page', search: 'Search like in Kibana', investigation: 'Select many alerts at once', timeline: 'Look at one period', custom: 'Use your own Sigma rules',
  devices: 'See the computers and who talked to whom', graph: 'See the computers and who talked to whom', process: 'Find out what started what', pivot: 'Follow an address, a user or a file', anomaly: 'Find what is unusual',
  intel: 'Check addresses online', annotations: 'Say what an alert is', export: 'Export the case',
};

test('every page explains itself with a moving picture, until "Got it"; then never again, in no window', async ({ hg }) => {
  await fresh(hg);
  const hint = hg.page.getByTestId('page-hint');
  for (const [v, title] of Object.entries(PAGES)) {
    await hg.view(v as ViewId);
    await expect(hint.locator('b').first(), v).toHaveText(title);
    const img = hint.locator('.pic img');
    await expect.poll(() => img.evaluate((i: HTMLImageElement) => (i.complete ? i.naturalWidth : 0)), v).toBe(720);
    expect(await img.evaluate((i: HTMLImageElement) => i.currentSrc), v).toMatch(/\.gif$/);
    expect(await hint.locator('ol li').count(), v).toBeGreaterThan(1);
    if (v === 'process' || v === 'search') await hg.shot(`hint-${v}`);
  }
  // the picture leads to the larger one beside the work
  await hg.view('process');
  await hint.locator('.pic').click();
  const card = hg.page.getByTestId('guide');
  await expect(card.locator('.gt')).toHaveText(PAGES.process);
  await hg.page.keyboard.press('Escape');
  await expect(card).toHaveCount(0);
  const second = await hg.newPage();
  await second.locator('nav button[data-view="process"]').click();
  await expect(second.getByTestId('page-hint')).toBeVisible();
  await hint.getByTestId('hint-ok').click();
  await expect(hint).toHaveCount(0);
  await expect(second.getByTestId('page-hint')).toHaveCount(0);
  await hg.view('devices');
  await expect(hint).toBeVisible();
  await hg.page.waitForTimeout(400);
  await hg.page.reload();
  await hg.page.locator('.shell').waitFor();
  await hg.view('process');
  await hg.page.waitForTimeout(400);
  await expect(hint).toHaveCount(0);
  // none at all, and all of them back in the settings
  await hg.view('devices');
  await hint.getByTestId('hint-off').click();
  await hg.view('summary');
  await expect(hint).toHaveCount(0);
  await hg.page.getByRole('button', { name: 'Settings', exact: true }).click();
  await hg.page.getByTestId('settings-hints').check();
  await hg.page.getByRole('dialog', { name: 'Settings' }).getByRole('button', { name: 'Close' }).click();
  await hg.view('process');
  await expect(hint).toBeVisible();
  // the page in a window of its own has none: there the analyst knows what the page is for
  await second.goto(new URL('/#/process?w=page', hg.page.url()).href);
  await second.reload();
  await expect(second.locator('.pane.active .node').first()).toBeVisible();
  await expect(second.getByTestId('page-hint')).toHaveCount(0);
  await second.close();
});

test('the hint leaves room for the page and nothing is cut off: full window, half a window, a small one', async ({ hg }) => {
  await fresh(hg);
  const hint = hg.page.getByTestId('page-hint');
  for (const [w, h] of [[1600, 950], [1280, 800], [960, 1040], [820, 640]] as const) {
    await hg.page.setViewportSize({ width: w, height: h });
    for (const v of ['investigation', 'timeline', 'search', 'alerts', 'process', 'graph'] as ViewId[]) {
      const at = `${v} at ${w} x ${h}`;
      const pane = await hg.view(v);
      await expect(hint, at).toBeVisible();
      const b = (await hint.boundingBox())!, p = (await pane.boundingBox())!;
      expect(b.y + b.height, `${at}: above the page, not over it`).toBeLessThanOrEqual(p.y + 1);
      expect(b.x + b.width, at).toBeLessThanOrEqual(w);
      expect(b.height, `${at}: a part of the window only`).toBeLessThan(w < 1000 || h < 700 ? 60 : 190);
      const out = await hint.evaluate((el) => {
        const r = el.getBoundingClientRect();
        return [...el.querySelectorAll('button, b, li, .tx1')].filter((e) => { const x = e.getBoundingClientRect(); return x.right > r.right + 1 || x.bottom > r.bottom + 1 || (e.matches('button') && x.width < 8); }).map((e) => e.textContent!.trim().slice(0, 40));
      });
      expect(out, at).toEqual([]);
      if (v === 'investigation') {
        // both halves can still be worked with
        await expect(pane.locator('.al .it[data-id]').first(), at).toBeInViewport();
        await expect(pane.getByTestId('copy-image'), at).toBeInViewport();
      }
    }
    if (w === 960) await hg.shot('hint-half-a-window');
  }
});

test('the start page shows the way from the logs to the report, and all 37 pictures by what they are about', async ({ hg }) => {
  await fresh(hg);
  await hg.view('case');
  await hg.pane().getByRole('button', { name: 'Close case' }).click();
  const way = hg.page.getByTestId('start-way');
  await expect(way.locator('[data-guide]')).toHaveCount(5);
  for (const img of await way.locator('img').all()) {
    await img.scrollIntoViewIfNeeded();
    await expect.poll(() => img.evaluate((i: HTMLImageElement) => (i.complete ? i.naturalWidth : 0))).toBe(720);
  }
  await expect(way.locator('li b')).toHaveText([/Analyse event logs/, /Read an alert/, /Put an alert on the timeline/, /Arrange the timeline/, /Put the timeline into a report/]);
  await hg.shot('start-page', { el: way }); // only this: the page beside it names the drives and folders of the computer the test runs on
  await way.locator('[data-guide="export"]').click();
  const card = hg.page.getByTestId('guide');
  await expect(card).toHaveClass(/big/);
  await expect(card.locator('.gt')).toHaveText('Put the timeline into a report');
  expect((await card.getByTestId('guide-gif').boundingBox())!.width).toBeGreaterThan(700);
  // from one to the next, to the end of the list
  const place = card.getByTestId('guide-place');
  await expect(place).toHaveText('21 / 37');
  await card.getByLabel('Next guide').click();
  await expect(place).toHaveText('22 / 37');
  await expect(card.locator('.gt')).toHaveText('Look at one period');
  await card.getByLabel('Previous guide').click();
  await expect(place).toHaveText('21 / 37');
  await hg.page.keyboard.press('Escape');
  // large because it was opened here; elsewhere it opens beside the work again
  await hg.page.getByTestId('btn-help').click();
  await expect(card).not.toHaveClass(/big/);
  await hg.page.keyboard.press('Escape');
  await way.getByTestId('all-guides').click();
  await expect(card.locator('[data-guide]')).toHaveCount(37);
  expect(new Set(await card.locator('[data-guide]').evaluateAll((l) => l.map((e) => (e as HTMLElement).dataset.guide))).size).toBe(37);
  await expect(card.locator('h4')).toHaveText(['On this page', 'Start', 'Read the alerts', 'Search', 'Put it on the timeline', 'Build the timeline', 'Choose the time', 'Look around the case', 'Write it down', 'Make it yours'].filter((t) => t !== 'Start'));
  await hg.shot('all-pictures', { el: card });
  await card.getByLabel('Search the guides').fill('sigma rules');
  await expect(card.locator('[data-guide="own-rules"]')).toBeVisible();
  await hg.page.keyboard.press('Escape');
  await way.getByRole('button', { name: 'Hide' }).click();
  await expect(way).toHaveCount(0);
});

test('"Show me how" where somebody may be stuck: over the dialog, and Escape closes the help first', async ({ hg }) => {
  const card = hg.page.getByTestId('guide');
  const over = async (id: string, dialog: ReturnType<Hg['pane']>) => {
    await dialog.getByTestId(`howto-${id}`).click();
    await expect(card.getByTestId('guide-gif')).toHaveAttribute('src', `/assets/guide/${id}.gif`);
    // nothing of the dialog lies over the card
    const b = (await card.boundingBox())!;
    expect(await hg.page.evaluate(([x, y]) => !!document.elementFromPoint(x, y)?.closest('[data-testid="guide"]'), [b.x + b.width / 2, b.y + b.height / 2])).toBe(true);
    await hg.page.keyboard.press('Escape');
    await expect(card).toHaveCount(0);
    await expect(dialog).toBeVisible();
    await hg.page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
  };
  const pane = await hg.view('investigation');
  await pane.locator('.al .it[data-id]').first().hover();
  await hg.page.keyboard.press('a');
  await expect(pane.getByTestId('tl-count')).toHaveText('1 detection');
  await pane.getByTestId('tl-export').click();
  await over('export', hg.page.getByTestId('export-dialog'));
  await pane.getByTestId('add-custom').click();
  await over('custom-event', hg.page.getByTestId('custom-event'));
  // the question about the rules, before an analysis
  const c = await hg.view('case');
  await c.getByLabel('Add folder…: path').fill('C:\\nowhere');
  await hg.page.keyboard.press('Enter');
  await c.getByRole('button', { name: 'Start analysis' }).click();
  const rules = hg.page.getByRole('dialog', { name: 'Rules for this analysis' });
  await rules.getByTestId('howto-own-rules').click();
  await expect(card.locator('.gt')).toHaveText('Use your own Sigma rules');
  await hg.page.keyboard.press('Escape');
  await expect(card).toHaveCount(0);
  await rules.getByRole('button', { name: 'Cancel' }).click();
  // a search without a result
  const s = await hg.view('search');
  await s.getByTestId('query-input').fill('Computer:nobody');
  await hg.page.keyboard.press('Escape');
  await hg.page.keyboard.press('Enter');
  await s.locator('.rt .empty').getByTestId('howto-search').click();
  await expect(card.locator('.gt')).toHaveText('Search like in Kibana');
});

test('with the animations of Windows switched off the pictures on the pages stand still; the one opened on purpose moves', async ({ hg }) => {
  await fresh(hg);
  await hg.page.emulateMedia({ reducedMotion: 'reduce' });
  await hg.view('process');
  const img = hg.page.getByTestId('page-hint').locator('.pic img');
  await expect.poll(() => img.evaluate((i: HTMLImageElement) => `${i.complete ? i.naturalWidth : 0} ${i.currentSrc.split('/').pop()}`)).toBe('720 process-tree.webp');
  await hg.page.getByTestId('page-hint').locator('.pic').click();
  await expect.poll(() => hg.page.getByTestId('guide-gif').evaluate((i: HTMLImageElement) => i.currentSrc.split('/').pop())).toBe('process-tree.gif');
  // every film has its still
  const missing = await hg.page.evaluate(async () => {
    const ids = [...document.querySelectorAll<HTMLElement>('[data-guide]')].map((e) => e.dataset.guide!);
    return ids;
  });
  expect(missing).toEqual([]); // (the card shows one film, not the list)
  await hg.page.getByTestId('guide').getByRole('button', { name: 'All guides' }).click();
  const bad = await hg.page.evaluate(async () => {
    const out: string[] = [];
    for (const e of document.querySelectorAll<HTMLElement>('[data-guide]')) {
      const r = await fetch(`/assets/guide/${e.dataset.guide}.webp`);
      const b = new Uint8Array(await r.arrayBuffer());
      if (!r.ok || String.fromCharCode(...b.slice(8, 12)) !== 'WEBP') out.push(e.dataset.guide!);
    }
    return out;
  });
  expect(bad).toEqual([]);
  await hg.page.emulateMedia({ reducedMotion: null });
});

test('the gallery is readable in dark, light and high contrast', async ({ hg }) => {
  await hg.view('process');
  for (const t of ['win11-dark', 'win11-light', 'glow', 'contrast-desert']) {
    await pickTheme(hg.page, t);
    await hg.page.keyboard.press('F1');
    await hg.page.getByTestId('guide').getByRole('button', { name: 'Larger' }).click();
    await hg.page.waitForTimeout(250);
    const r = await weakTexts(hg.page);
    expect(r.n).toBeGreaterThan(80);
    expect.soft(r.bad, t).toEqual([]);
    await hg.page.getByTestId('guide').getByRole('button', { name: 'Smaller' }).click();
    await hg.page.keyboard.press('F1');
    await expect(hg.page.getByTestId('guide')).toHaveCount(0);
  }
});
