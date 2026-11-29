// Development aid: tabs + search in the browser build. usage: node scripts/dev-tabs.mjs <outDir>
import { chromium } from '@playwright/test';
import fs from 'fs';
const out = process.argv[2];
fs.mkdirSync(out, { recursive: true });
const b = await chromium.launch({ channel: 'msedge' });
const p = await b.newPage({ viewport: { width: 1920, height: 1000 } });
const errors = [];
p.on('pageerror', (e) => errors.push(String(e)));
p.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
await p.goto('http://127.0.0.1:5173');
await p.evaluate(() => { localStorage.clear(); localStorage.setItem('soc.onboarded', '1'); });
await p.reload();
await p.waitForSelector('.tabbar');
let n = 0;
const shot = (name) => p.screenshot({ path: `${out}/${String(++n).padStart(2, '0')}-${name}.png` });
await p.click('nav button[data-view="search"]');
await p.waitForSelector('.pane.active .qb');
await p.locator('.pane.active .qb').fill('svchost EventID:3');
await p.keyboard.press('Enter');
await p.waitForTimeout(3000);
await shot('search-alerts-query');
await p.click('.pane.active .tabs button:has-text("Raw events")');
await p.waitForTimeout(4000);
await shot('search-events');
// right click the event id cell
await p.locator('.pane.active table.res tbody tr').first().locator('td').nth(3).click({ button: 'right' });
await p.waitForSelector('.ctx');
await shot('context-menu');
await p.locator('.ctx button', { hasText: 'Exclude' }).first().click();
await p.waitForTimeout(3000);
await shot('after-exclude');
// add filter via builder
await p.click('.pane.active button:has-text("Add filter")');
await p.waitForSelector('.fe');
await p.fill('#fe-field', 'Image');
await p.locator('.fe .flist button').first().click().catch(() => {});
await p.selectOption('#fe-op', 'contains');
await p.fill('#fe-value', 'system32');
await shot('builder');
await p.click('.fe button:has-text("Add filter")');
await p.waitForTimeout(3000);
await shot('after-builder');
// open alerts in a new tab with ctrl-click
await p.click('nav button[data-view="alerts"]', { modifiers: ['Control'] });
await p.waitForTimeout(4000);
await shot('alerts-tab');
// back to search tab: state preserved?
await p.locator('.tabbar .tab[data-view="search"]').first().click();
await p.waitForTimeout(500);
const pills = await p.locator('.pane.active .pill').count();
console.log('pills after switching back', pills, 'query', await p.locator('.pane.active .qb').inputValue());
await shot('search-again');
// pivot
await p.click('nav button[data-view="pivot"]');
await p.getByLabel('Indicator', { exact: true }).fill('svchost.exe');
await p.click('.pane.active .pivot form button[type=submit]');
await p.waitForSelector('.pane.active table.evs', { timeout: 120000 });
await p.waitForTimeout(1500);
await p.locator('.pane.active table.evs tbody tr').first().click();
await p.waitForTimeout(1500);
await shot('pivot-drawer');
const sh = await p.evaluate(() => { const s = document.querySelector('.pane.active section.view'); return s.scrollHeight + '/' + s.clientHeight; });
console.log('pivot page height', sh);
console.log('tabs', await p.locator('.tabbar .tab').allInnerTexts());
console.log('errors', JSON.stringify(errors));
await b.close();
