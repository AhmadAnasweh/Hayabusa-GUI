// Five investigations from start to finish, the way a SOC / DFIR analyst works: find a lead, pivot, mark phases and
// verdicts, take notes, build the Hayabusa Timeline, export it for the report. Data: the public hayabusa-sample-evtx
// case (real attack recordings of several hosts) and, for the last one, a colleague's Hayabusa CSV imported as a new
// case. A screenshot at every important step (reports/screenshots/<browser>/scenarios).
import * as fs from 'fs';
import * as path from 'path';
import { test, expect, Hg } from '../lib/fixtures';
import { CASES, DATA } from '../lib/env';
import { EDGE_FILES, makeEdgeData } from '../lib/edge-data';
import { search, row, menuPick, answerDialog, marks, tlEntries, tlBoxes, hitCount, revealLane, exportTimeline, WITH_PHASE } from '../lib/ui';

const qv = (s: string) => `"${s.replace(/"/g, '\\"')}"`;

/** Find a detection by host and rule in the Search page and mark it from its right-click menu. */
async function markRule(hg: Hg, host: string, rule: string, menu: (string | RegExp)[], opts: { all?: boolean } = {}) {
  const n = await search(hg, `Computer:${qv(host)} and RuleTitle:${qv(rule)}`);
  expect(n, `${host}: ${rule}`).toBeGreaterThan(0);
  if (opts.all && n > 1) {
    await hg.pane().getByRole('button', { name: 'Mark all results…' }).click();
    const phase = String(menu[menu.length - 1]);
    await menuPick(hg.page, [`Mark all as ${phase}`]);
    return n;
  }
  await row(hg, n - 1).locator('.c.ts').click({ button: 'right' }); // the earliest one (newest first)
  await menuPick(hg.page, menu);
  return n;
}
async function phaseOrder(hg: Hg): Promise<string[]> {
  return (await tlBoxes(hg.page)).map((b) => b.key);
}

test.describe('Scenarios', () => {
  test('1. MSEDGEWIN10: malicious help file -> script -> bitsadmin download -> sticky-key backdoor -> hive dump -> Impacket', async ({ hg }) => {
    test.setTimeout(600_000);
    const H = 'MSEDGEWIN10';
    // lead: the high / critical detections of the host
    await search(hg, `Computer:${H} and Level >= high`);
    await hg.shot('lead-high-and-critical-on-the-host');
    await markRule(hg, H, 'HTML Help HH.EXE Suspicious Child Process', [WITH_PHASE, 'Initial Access']);
    await markRule(hg, H, 'Cscript/Wscript Uncommon Script Extension Execution', [WITH_PHASE, 'Execution']);
    await markRule(hg, H, 'File Download Via Bitsadmin To A Suspicious Target Folder', [WITH_PHASE, 'C2']);
    await markRule(hg, H, 'Sticky Key Like Backdoor Usage - Registry', [WITH_PHASE, 'Persistence']);
    // pivot: ±5 minutes on the same computer around the backdoor -> the hive dump right next to it
    await row(hg, 0).locator('.c.ts').click({ button: 'right' });
    await menuPick(hg.page, ['Pivot', '±5 minutes on the same computer']);
    await hitCount(hg);
    await hg.shot('pivot-5-minutes-around-the-backdoor');
    await markRule(hg, H, 'Dumping of Sensitive Hives Via Reg.EXE', [WITH_PHASE, 'Credential Access']);
    await hg.api('ui.set', { scope: 'case', patch: { range: null } });
    await markRule(hg, H, 'HackTool - Potential Impacket Lateral Movement Activity', [WITH_PHASE, 'Lateral Movement']);
    await markRule(hg, H, 'Sticky Key Like Backdoor Usage - Registry', ['Verdict', /Malicious/]);
    await row(hg, 0).locator('.c.ts').click({ button: 'right' });
    await menuPick(hg.page, [/^(Add|Edit) note…$/]);
    await answerDialog(hg.page, 'Utilman/sethc replaced: SYSTEM shell at the logon screen. Confirm with the RDP logs.');
    // the timeline: chronological, boxes ordered by their first event
    const inv = await hg.view('investigation');
    await expect(inv.getByTestId('tl-count')).toContainText('detection');
    await hg.shot('hayabusa-timeline-vertical');
    await inv.getByTestId('layout-boxes').click();
    const boxes = await phaseOrder(hg);
    expect(boxes.length).toBeGreaterThanOrEqual(5);
    await hg.shot('hayabusa-timeline-boxes');
    await inv.getByTestId('layout-vertical').click();
    await inv.getByTestId('copy-image').click();
    await expect(hg.page.locator('.toast.ok')).toContainText('Timeline image copied');
    expect((await exportTimeline(hg, 'mine', 'word')).name).toMatch(/\.doc$/);
  });

  test('2. IE10Win7: Cobalt Strike service -> getsystem -> Mimikatz (x20) -> logs cleared, found from the Detection timeline', async ({ hg }) => {
    test.setTimeout(600_000);
    const H = 'IE10Win7';
    // lead: the host's lane on the Detection timeline, its first square
    const tl = await hg.view('timeline');
    await expect(tl.getByTestId('tl-status')).toContainText('detections');
    await hg.page.waitForTimeout(800);
    const lane = ((await hg.page.evaluate(() => (window as any).__socTimeline)).lanes as string[]).find((l) => l.toUpperCase() === H.toUpperCase())!;
    await revealLane(hg.page, lane); // squares are drawn for lanes in view only
    const t = await hg.page.evaluate(() => (window as any).__socTimeline);
    const bin = t.hits.filter((h: any) => h.kind === 'bin' && String(h.lane).toUpperCase() === H.toUpperCase()).sort((a: any, b: any) => a.x - b.x).pop();
    expect(bin, 'a square on the IE10WIN7 lane').toBeDefined();
    const cb = (await tl.locator('canvas').boundingBox())!;
    await hg.page.mouse.click(cb.x + bin.x, cb.y + bin.y);
    // its detections are listed below the timeline, and from there on the Search page
    await expect(tl.getByTestId('range-focus')).toContainText(lane);
    // squares of several severities lie on top of each other: a click lists all of them
    const there = t.hits.filter((h: any) => h.kind === 'bin' && h.lane === bin.lane && h.t0 === bin.t0).reduce((a: number, h: any) => a + h.n, 0);
    await expect(tl.getByTestId('range-count')).toHaveText(`${there.toLocaleString('en-US')} detection${there === 1 ? '' : 's'}`);
    await hg.shot('square-on-the-host-lane-listed-below');
    await tl.getByRole('button', { name: 'Open in Search' }).click();
    await expect(hg.page.locator('.pane.active[data-view="search"]')).toBeVisible();
    await hg.api('ui.set', { scope: 'case', patch: { range: null } });
    await markRule(hg, H, 'CobaltStrike Service Installations - System', [WITH_PHASE, 'Persistence']);
    await markRule(hg, H, 'Meterpreter or Cobalt Strike Getsystem Service Installation - System', [WITH_PHASE, 'Privilege Escalation']);
    const n = await markRule(hg, H, 'HackTool - Mimikatz Execution', ['Credential Access'], { all: true });
    expect(n).toBe(20);
    await markRule(hg, H, 'Log Cleared', [WITH_PHASE, 'Defense Evasion']);
    const inv = await hg.view('investigation');
    await expect(inv.getByTestId('tl-count')).toContainText('detections');
    await inv.getByLabel('group repeats').check();
    await hg.page.waitForTimeout(600);
    const es = await tlEntries(hg.page);
    expect(es.length, 'the 20 Mimikatz detections collapse into one entry').toBeLessThan(10);
    await hg.shot('grouped-repeats');
    // for the client report: redacted, light, horizontal
    await inv.getByTestId('redact').check();
    await inv.getByTestId('layout-horizontal').click();
    await expect(inv.getByTestId('timeline-svg')).not.toContainText(H);
    await hg.shot('redacted-horizontal');
    await inv.getByTestId('copy-image').click();
    await expect(hg.page.locator('.toast.ok')).toContainText('Timeline image copied');
  });

  test('3. FS03: overpass-the-hash -> Kirbi -> LSASS dump via comsvcs -> log cleared -> shadow copies deleted', async ({ hg }) => {
    test.setTimeout(600_000);
    const H = 'FS03';
    // lead: a keyword across the whole case, then the host
    await search(hg, '"lsass"');
    await hg.pane().getByRole('complementary', { name: 'Fields' }).locator('button.fn').filter({ has: hg.page.locator('.nm').getByText('Computer', { exact: true }) }).first().click();
    await hg.shot('lsass-keyword-computers');
    await markRule(hg, H, 'Successful Overpass the Hash Attempt', [WITH_PHASE, 'Lateral Movement']);
    await markRule(hg, H, 'HackTool - Mimikatz Kirbi File Creation', [WITH_PHASE, 'Credential Access']);
    await markRule(hg, H, 'Lsass Memory Dump via Comsvcs DLL', [WITH_PHASE, 'Credential Access']);
    await markRule(hg, H, 'Important Log File Cleared', [WITH_PHASE, 'Defense Evasion']);
    await markRule(hg, H, 'Deletion of Volume Shadow Copies via WMI with PowerShell - PS Script', [WITH_PHASE, 'Impact']);
    for (const r of ['Lsass Memory Dump via Comsvcs DLL', 'Successful Overpass the Hash Attempt']) await markRule(hg, H, r, ['Verdict', /Malicious/]);
    const inv = await hg.view('investigation');
    await inv.getByTestId('layout-boxes').click();
    const order = await phaseOrder(hg);
    expect(order[0]).toBe('Credential Access'); // the Kirbi ticket file came first (2021-10-20 09:18), then overpass-the-hash (13:39)
    expect(order.at(-1)).toBe('Impact');
    await hg.shot('boxes-in-attack-order');
    expect((await exportTimeline(hg, 'mine', 'svg')).buf.toString()).toContain('Impact');
  });

  test('4. FS03VULN: CrackMapExec -> admin share -> SecretDump -> hidden admin account, worked from the alert list', async ({ hg }) => {
    test.setTimeout(600_000);
    const inv = await hg.view('investigation');
    await inv.getByRole('combobox', { name: 'Computer' }).selectOption('FS03VULN');
    // the level buttons: once one is chosen, only the chosen levels show -> critical and high
    await inv.getByRole('group', { name: 'Levels' }).getByRole('button', { name: 'crit' }).click();
    await inv.getByRole('group', { name: 'Levels' }).getByRole('button', { name: 'high' }).click();
    await expect(inv.getByTestId('list-count')).not.toContainText('…');
    await hg.shot('alert-list-filtered-to-the-host');
    const markFromList = async (rule: string, phase: string) => {
      const q = inv.getByRole('searchbox', { name: 'Search the alert list' });
      await q.fill(`RuleTitle:${qv(rule)}`);
      await q.press('Enter');
      await expect(inv.getByTestId('list-count')).not.toHaveText('0 in range');
      await inv.getByRole('listbox', { name: 'Detections' }).locator('[role="option"]').first().click({ button: 'right' });
      await menuPick(hg.page, [WITH_PHASE, phase]);
    };
    await markFromList('HackTool - CrackMapExec Execution Patterns', 'Execution');
    await markFromList('SMB Create Remote File Admin Share', 'Lateral Movement');
    await markFromList('Possible Impacket SecretDump Remote Activity', 'Credential Access');
    await markFromList('Hidden User Account Created', 'Persistence');
    // a free-text entry from the firewall log, pinned at the top of its day
    await inv.getByTestId('add-custom').click();
    const dlg = hg.page.getByRole('dialog', { name: 'Add a custom event' });
    await dlg.getByLabel(/^Time/).fill('2021-04-22 08:00:00');
    await dlg.getByLabel('Phase').selectOption('Initial Access');
    await dlg.getByLabel('What happened').fill('Firewall: SMB (445) from 10.0.2.17 to FS03VULN allowed');
    await dlg.getByLabel('Computer').fill('FS03VULN');
    await dlg.getByTestId('custom-save').click();
    await expect(inv.getByTestId('tl-count')).toContainText('+ 1 custom event');
    const es = await tlEntries(hg.page);
    expect(es[0].label).toContain('Firewall');
    await hg.shot('timeline-with-analyst-entry');
    const md = (await exportTimeline(hg, 'mine', 'md')).buf.toString();
    expect(md).toContain('Firewall: SMB');
    expect(md).toContain('SecretDump');
  });

  test("5. a colleague's Hayabusa CSV imported as a new case: phishing -> task -> Mimikatz -> RDP -> 7-Zip -> rclone -> log cleared", async ({ hg }) => {
    test.setTimeout(600_000);
    if (!fs.existsSync(path.join(DATA, EDGE_FILES.colleague))) makeEdgeData(DATA);
    const dir = path.join(CASES, 'Colleague import.case');
    fs.rmSync(dir, { recursive: true, force: true });
    const c = await hg.view('case');
    // a new case: close the open one first, the Cases page then offers "Import Hayabusa results"
    await c.getByRole('button', { name: 'Close case' }).click();
    // without a case the Cases page is the whole work area (not a page pane)
    const f = hg.page.locator('main.work');
    await hg.page.waitForTimeout(1500);
    await expect(hg.page.locator('.toast.error'), 'no error after closing the case').toHaveCount(0);
    await f.getByLabel('Name of the imported case').fill('Colleague import');
    await f.getByLabel('Choose where to save it…: path').fill(CASES);
    await f.getByLabel('Choose where to save it…: path').press('Enter');
    await f.getByLabel('Add results file(s)…: path').fill(path.join(DATA, EDGE_FILES.colleague));
    await f.getByLabel('Add results file(s)…: path').press('Enter');
    // only this form: the one beside it names the drives of the computer the test runs on
    await hg.shot('import-form', { el: f.getByLabel('Name of the imported case').locator('xpath=ancestor::div[.//h3][1]') });
    await f.getByTestId('import-new').click();
    await expect(hg.page.locator('header .casechip')).toContainText('Colleague import', { timeout: 120_000 });
    await expect(hg.page.locator('header', { hasText: 'Indexing' })).toHaveCount(0, { timeout: 120_000 });
    expect(await search(hg, '')).toBe(7);
    await hg.shot('imported-case-search');
    // mark each detection with the phase the menu suggests from its MitreTactics
    for (let i = 0; i < 7; i++) {
      await row(hg, i).locator('.c.ts').click({ button: 'right' });
      const sug = hg.page.getByTestId('context-menu').locator('button[role="menuitem"]').filter({ hasText: /Mark as (?!phase)/ }).first();
      await expect(sug).toBeVisible();
      await sug.click();
    }
    // the last ones may still be on their way (they are saved one after the other, and a hard disk takes its time)
    await expect.poll(async () => Object.values(await marks(hg)).filter((x: any) => x.phase).length).toBe(7);
    const inv = await hg.view('investigation');
    await expect(inv.getByTestId('tl-count')).toHaveText('7 detections');
    await inv.getByTestId('layout-boxes').click();
    const order = await phaseOrder(hg);
    expect(order[0]).toBe('Initial Access');
    expect(order).toContain('Exfiltration');
    await hg.shot('colleague-boxes');
    await inv.getByTestId('layout-vertical').click();
    await hg.shot('colleague-vertical');
    await inv.getByTestId('copy-image').click();
    await expect(hg.page.locator('.toast.ok')).toContainText('Timeline image copied');
  });
});
