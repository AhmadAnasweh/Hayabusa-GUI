// New-case form in the REAL app: the case name names the folder, evidence chosen before "Create case" is
// analysed, a case location inside the evidence folder is refused (form and backend).
// usage: node e2e/new-case.mjs <port> <scratchDir> <evidenceDir> <shotsDir>
//   scratchDir: empty folder for the test cases; evidenceDir: small folder of .evtx files (a copy: the
//   backend-guard test creates a case inside it)
import { chromium } from '@playwright/test';
import fs from 'fs';
import path from 'path';

const [port, scratch, evidence, shots] = process.argv.slice(2);
fs.mkdirSync(shots, { recursive: true });
const t0 = Date.now();
const log = (m) => console.log(((Date.now() - t0) / 1000).toFixed(1).padStart(7) + 's ' + m);
let browser;
for (let i = 0; ; i++) {
  try { browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`); break; } catch (e) { if (i > 120) throw e; await new Promise((r) => setTimeout(r, 1000)); }
}
const page = browser.contexts()[0].pages()[0];
const errors = [];
page.on('pageerror', (e) => errors.push(String(e)));
await page.waitForSelector('header');
await page.keyboard.press('Escape');
const results = [];
let n = 0;
const check = (name, ok, why = '') => { results.push({ name, pass: !!ok, why: String(why) }); log(`${ok ? 'pass' : 'FAIL'} ${name}${why ? ': ' + why : ''}`); };
const shot = (name) => page.screenshot({ path: path.join(shots, `${String(++n).padStart(2, '0')}-${name}.png`) });
const nav = (v) => page.click(`nav button[data-view="${v}"]`);
const name = page.getByLabel('Case name', { exact: true });
const where = page.getByLabel('Case location', { exact: true });
const evTyped = page.getByLabel('Add evidence folder…: path', { exact: true });
const preview = () => page.locator('.newcase').innerText();
const createBtn = page.locator('.newcase button.primary');
async function closeIfOpen() {
  await nav('case');
  if (await page.locator('button:has-text("Close case")').count()) { await page.click('button:has-text("Close case")'); await page.waitForSelector('.newcase'); }
}
async function toast(re, ms = 20000) {
  const s = Date.now();
  while (Date.now() - s < ms) {
    const t = (await page.locator('.toast').count()) ? await page.locator('.toast').innerText() : '';
    if (re.test(t)) return [true, t];
    await page.waitForTimeout(150);
  }
  return [false, (await page.locator('.toast').count()) ? await page.locator('.toast').innerText() : '(no toast)'];
}

// ---------- 1. the name names the folder
await closeIfOpen();
await shot('start-empty');
check('Create is disabled without a name and location', await createBtn.isDisabled());
// storage advice before a location is chosen, and for a hard-disk location (this PC: D: hard disk, C: NVMe)
await where.fill(''); // the form remembers the last location
await page.waitForFunction(() => /SSD or NVMe/.test(document.querySelector('.newcase')?.innerText ?? ''), null, { timeout: 10000 }).catch(() => {});
check('SSD/NVMe advice shown before a location is chosen', /SSD or NVMe/.test(await preview()), (await preview()).split('\n').find((l) => /SSD/.test(l)) ?? '');
await name.fill('Example');
await where.fill('D:\\SOC-Tools\\soc-tool\\work\\cases');
// the warning box itself (the general tip above also mentions hard disks)
await page.waitForFunction(() => /hard disk/.test(document.querySelector('.newcase .banner')?.innerText ?? ''), null, { timeout: 10000 }).catch(() => {});
let adv = (await page.locator('.newcase .banner').count()) ? await page.locator('.newcase .banner').first().innerText() : '';
check('a hard-disk location gets the warning with faster drives', /^D:\\ hard disk/.test(adv) && /NVMe SSD/.test(adv), adv.replace(/\n/g, ' | ').slice(0, 220));
await shot('storage-advice-hdd');
const fast = page.locator('.newcase .chip.drive').first();
if (await fast.count()) {
  await fast.click();
  await page.waitForFunction(() => /good for cases/.test(document.querySelector('.newcase')?.innerText ?? ''), null, { timeout: 10000 }).catch(() => {});
  check('one click moves the case to the fast drive', /Hayabusa-Cases$/.test(await where.inputValue()) && /good for cases/.test(await preview()), await where.inputValue());
  await shot('storage-advice-fast');
}
await name.fill('Example');
await where.fill(scratch);
let p = await preview();
check('preview shows <location>\\Example.case', p.includes(`Case folder: ${scratch}\\Example.case`), p.split('\n').find((l) => l.startsWith('Case folder')) ?? p);
await name.fill('Example: day 1?');
p = await preview();
check('renaming changes the folder at once (invalid characters replaced)', p.includes(`${scratch}\\Example- day 1.case`), p.split('\n').find((l) => l.startsWith('Case folder')) ?? '');

// ---------- 2. evidence chosen before the case exists, and the inside-the-evidence guard
await evTyped.fill(evidence);
await evTyped.press('Enter');
check('evidence folder listed on the start page', (await preview()).includes(evidence));
check('button offers to analyse', /Create case and analyse/.test(await createBtn.innerText()), await createBtn.innerText());
await where.fill(evidence);
await page.waitForTimeout(100);
check('location inside the evidence folder is refused', (await page.locator('.newcase .banner.err').count()) > 0 && (await createBtn.isDisabled()));
await shot('inside-evidence-refused');
await where.fill(scratch);
await name.fill('Example day 1');
await page.waitForTimeout(100);
check('refusal clears with another location', (await page.locator('.newcase .banner.err').count()) === 0 && !(await createBtn.isDisabled()));
await shot('form-filled');
await createBtn.click();
await page.waitForSelector('.modal.rules', { timeout: 20000 });
check('rules prompt opens right after Create case and analyse', true);
await shot('rules-prompt');
check('case folder named after the case', fs.existsSync(path.join(scratch, 'Example day 1.case', 'case.json')), path.join(scratch, 'Example day 1.case'));
const manifest = JSON.parse(fs.readFileSync(path.join(scratch, 'Example day 1.case', 'case.json'), 'utf8'));
check('case name stored', manifest.name === 'Example day 1', manifest.name);
check('no new.case folder created', !fs.existsSync(path.join(scratch, 'new.case')));
await page.check('.modal.rules input[type=radio][value=no]'); // no own Sigma rules for this test
await page.click('.modal.rules button:has-text("Start analysis")');
// the analysis of the evidence chosen on the start page
const s = Date.now();
let events = '0';
while (Date.now() - s < 600000) {
  const t = await page.locator('main').innerText();
  if (/Ingest failed|failed:/i.test(t)) { log('analysis failed: ' + t.slice(0, 300)); break; }
  if (/events indexed/.test(t) && !(await page.locator('header').innerText()).includes('Analysis')) {
    events = await page.locator('.card .big').first().innerText();
    if (events !== '0') break;
  }
  await page.waitForTimeout(1000);
}
check('evidence from the start page was analysed', Number(events.replace(/,/g, '')) > 0, `${events} events indexed in ${Math.round((Date.now() - s) / 1000)} s`);
const m2 = JSON.parse(fs.readFileSync(path.join(scratch, 'Example day 1.case', 'case.json'), 'utf8'));
check('case records the evidence folder', m2.inputs.some((i) => i.path === evidence), JSON.stringify(m2.inputs.map((i) => i.path)));
await shot('analysed');

// ---------- 3. backend guard: evidence folder that contains the case
await closeIfOpen();
await name.fill('inside');
await where.fill(evidence);
await createBtn.click();
await page.waitForSelector('button:has-text("Close case")', { timeout: 20000 });
await page.getByLabel('Add folder…: path', { exact: true }).fill(evidence);
await page.getByLabel('Add folder…: path', { exact: true }).press('Enter');
await page.click('button:has-text("Start analysis")');
await page.waitForSelector('.modal.rules', { timeout: 20000 });
await page.check('.modal.rules input[type=radio][value=no]'); // no own Sigma rules for this test
await page.click('.modal.rules button:has-text("Start analysis")');
const [ok, t] = await toast(/inside the evidence folder/);
check('analysis refused: the evidence folder contains the case', ok, t.slice(0, 160));
await shot('backend-guard');
await closeIfOpen();

check('no page errors', errors.length === 0, errors.slice(0, 3).join(' || '));
fs.writeFileSync(path.join(shots, 'results.json'), JSON.stringify(results, null, 1));
log(`${results.filter((r) => r.pass).length}/${results.length} passed`);
await browser.close();
