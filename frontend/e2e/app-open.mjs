// Open one case from Recent in the real app and watch for 40 s (for the API trace).
import { chromium } from '@playwright/test';
const [port, caseDir] = process.argv.slice(2);
let browser;
for (let i = 0; ; i++) { try { browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`); break; } catch (e) { if (i > 120) throw e; await new Promise((r) => setTimeout(r, 1000)); } }
const page = browser.contexts()[0].pages()[0];
page.on('console', (m) => console.log('console.' + m.type(), m.text().slice(0, 200)));
page.on('pageerror', (e) => console.log('PAGEERROR', String(e).slice(0, 300)));
await page.waitForSelector('header');
const t0 = Date.now();
if (await page.locator('button:has-text("Close case")').count()) { await page.click('button:has-text("Close case")'); await page.waitForTimeout(500); }
console.log('recent:', await page.locator('button.small[title^="Open "]').evaluateAll((bs) => bs.map((b) => b.getAttribute('title'))));
await page.getByTitle(`Open ${caseDir}`, { exact: true }).first().click();
for (let i = 0; i < 8; i++) {
  await page.waitForTimeout(5000);
  console.log(((Date.now() - t0) / 1000).toFixed(0) + 's', (await page.locator('main').innerText()).replace(/\s+/g, ' ').slice(0, 120));
}
await browser.close();
