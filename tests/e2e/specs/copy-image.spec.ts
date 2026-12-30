// Test matrix item 9: "Copy image" puts the rendered timeline on the clipboard as a PNG that pastes into Word / an image
// editor — all 3 layouts x light / dark x redact on / off x UTC / local. Checked twice: in the page (Clipboard API:
// image/png, exact 2x size, not blank) and on the Windows clipboard (what Word would paste: CF_DIB / PNG), saved to
// reports/screenshots so the pictures can be looked at. Microsoft Word is not installed on the test machine (noted in
// the report); the OS clipboard check covers what Word receives. Also: Save PNG / SVG, Markdown, Word (.doc) export,
// redaction of hostnames, IPs and user names, and the investigation JSON export / import round trip.
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { test, expect, Hg } from '../lib/fixtures';
import { SHOTS } from '../lib/env';
import { exportTimeline } from '../lib/ui';

async function seed(hg: Hg) {
  const rows = (await hg.api('discover.search', { query: 'Level >= high', lang: 'kql', filters: [], offset: 0, limit: 400, sort_field: '', sort_dir: 'asc', tz_offset_min: 0 })).rows as any[];
  const pick = [0, 60, 120, 200, 300].map((i) => rows[Math.min(i, rows.length - 1)]);
  const phases = ['Initial Access', 'Execution', 'Persistence', 'Lateral Movement', 'Exfiltration'];
  for (let i = 0; i < pick.length; i++) await hg.api('inv.mark', { ids: [pick[i].id], phase: phases[i] });
  await hg.api('inv.manual_set', { ts: pick[2].ts + 60e6, title: 'Analyst: RDP from 10.20.30.40 as CORP\\jdoe to FS03', host: 'FS03', phase: 'Lateral Movement', note: 'confirmed with the firewall log' });
  return pick;
}

/** The image on the page's clipboard: type, size and whether it has content. */
async function readClipboardImage(hg: Hg) {
  return hg.page.evaluate(async () => {
    const items = await navigator.clipboard.read();
    const it = items.find((i) => i.types.includes('image/png'));
    if (!it) return { types: items.flatMap((i) => i.types), w: 0, h: 0, distinct: 0, size: 0 };
    const blob = await it.getType('image/png');
    const bmp = await createImageBitmap(blob);
    const c = new OffscreenCanvas(bmp.width, bmp.height);
    const g = c.getContext('2d')!;
    g.drawImage(bmp, 0, 0);
    const d = g.getImageData(0, 0, bmp.width, bmp.height).data;
    const seen = new Set<number>();
    for (let k = 0; k < d.length; k += 4 * 97) seen.add((d[k] << 16) | (d[k + 1] << 8) | d[k + 2]);
    return { types: it.types, w: bmp.width, h: bmp.height, distinct: seen.size, size: blob.size };
  });
}

/** The Windows clipboard (what Word pastes), saved as PNG. */
function osClipboardToPng(file: string): { w: number; h: number; formats: string } {
  const ps = `Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing;
$i = [System.Windows.Forms.Clipboard]::GetImage(); $f = ([System.Windows.Forms.Clipboard]::GetDataObject().GetFormats() -join ',');
if ($i) { $i.Save('${file.replace(/'/g, "''")}', [System.Drawing.Imaging.ImageFormat]::Png); "$($i.Width) $($i.Height) $f" } else { "0 0 $f" }`;
  const out = execFileSync('powershell', ['-NoProfile', '-STA', '-Command', ps], { encoding: 'utf8', windowsHide: true }).trim();
  const [w, h, ...f] = out.split(' ');
  return { w: Number(w), h: Number(h), formats: f.join(' ') };
}

async function svgSize(hg: Hg) {
  return hg.pane().getByTestId('timeline-svg').evaluate((s) => {
    const vb = s.getAttribute('viewBox')!.split(/\s+/).map(Number);
    return { w: vb[2], h: vb[3], text: s.textContent ?? '' };
  });
}

test.describe('Copy image and exports', () => {
  test('Copy image: 3 layouts x theme x redact x time zone, PNG on the clipboard at 2x, sharp and not cropped', async ({ hg }) => {
    test.setTimeout(600_000);
    const picks = await seed(hg);
    const pane = await hg.view('investigation');
    await expect(pane.getByTestId('tl-count')).toHaveText('5 detections + 1 custom event');
    // on the screen as in the picture (with "fit to window" the screen follows the panel, the picture the image width)
    await pane.getByTestId('tl-fit').uncheck();
    const out = path.join(SHOTS, test.info().project.name, 'copy-image');
    fs.mkdirSync(out, { recursive: true });
    const host = picks[0].Host as string;
    let combos = 0;
    for (const layout of ['vertical', 'horizontal', 'boxes'] as const) {
      await pane.getByTestId(`layout-${layout}`).click();
      for (const theme of ['Light', 'Dark'] as const) {
        // one small button: a press switches the colours, the next press switches back
        const now = await pane.getByTestId('tl-theme').getAttribute('data-theme-now');
        if (now !== theme.toLowerCase()) await pane.getByTestId('tl-theme').click();
        await expect(pane.getByTestId('tl-theme')).toHaveAttribute('data-theme-now', theme.toLowerCase());
        for (const redact of [false, true]) {
          await pane.getByTestId('redact').setChecked(redact);
          for (const tz of ['UTC', 'Local'] as const) {
            await pane.getByRole('group', { name: 'Time zone of the timeline' }).getByRole('button', { name: tz, exact: true }).click();
            await hg.page.waitForTimeout(500);
            const sz = await svgSize(hg);
            // redaction: no hostname, IP or user name in the picture
            if (redact) {
              expect(sz.text).not.toContain(host);
              expect(sz.text).not.toContain('10.20.30.40');
              expect(sz.text).not.toContain('jdoe');
            } else expect(sz.text).toContain('10.20.30.40');
            expect(sz.text).toContain(tz === 'UTC' ? 'times in UTC' : 'times in local time');
            await hg.page.evaluate(() => navigator.clipboard.writeText('')); // so the old picture cannot be read back
            await pane.getByTestId('copy-image').click();
            const name = `${layout}-${theme.toLowerCase()}-${redact ? 'redacted' : 'plain'}-${tz.toLowerCase()}`;
            await expect.poll(async () => (await readClipboardImage(hg)).w, { message: `${name}: the new picture on the clipboard`, timeout: 10_000 }).toBe(sz.w * 2);
            const img = await readClipboardImage(hg);
            expect(img.types, name).toContain('image/png');
            expect(img.w, `${name}: width = 2 x the graphic`).toBe(sz.w * 2);
            expect(img.h, `${name}: height = 2 x the graphic`).toBe(Math.ceil(sz.h) * 2);
            expect(img.distinct, `${name}: not blank`).toBeGreaterThan(8);
            // the Windows clipboard has it too (what Word pastes)
            const os = osClipboardToPng(path.join(out, `${name}.png`));
            expect(os.w, `${name}: OS clipboard image (${os.formats})`).toBe(img.w);
            expect(os.h).toBe(img.h);
            combos++;
          }
        }
      }
    }
    expect(combos).toBe(24);
  });

  test('Save PNG, Save SVG, Markdown and Word files; investigation JSON export and import', async ({ hg }) => {
    await seed(hg);
    const pane = await hg.view('investigation');
    await expect(pane.getByTestId('tl-count')).toHaveText('5 detections + 1 custom event');
    const png = await exportTimeline(hg, 'mine', 'png');
    expect(png.name).toMatch(/\.png$/);
    expect(png.buf.subarray(1, 4).toString()).toBe('PNG');
    const svg = await exportTimeline(hg, 'mine', 'svg');
    expect(svg.buf.toString()).toMatch(/^<svg xmlns="http:\/\/www.w3.org\/2000\/svg"/);
    expect(svg.buf.toString()).toContain('Initial Access');
    const md = await exportTimeline(hg, 'mine', 'md');
    const mdt = md.buf.toString();
    expect(mdt.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('|---')).length).toBe(1 + 6);
    const doc = await exportTimeline(hg, 'mine', 'word');
    expect(doc.name).toMatch(/\.doc$/);
    expect(doc.buf.toString('utf8')).toContain('data:image/png;base64,');
    // redacted exports carry no hostnames
    await pane.getByTestId('redact').setChecked(true);
    const mdr = (await exportTimeline(hg, 'mine', 'md')).buf.toString();
    expect(mdr).not.toContain('10.20.30.40');
    expect(mdr).not.toContain('FS03');
    await pane.getByTestId('redact').setChecked(false);
    // JSON round trip: export, clear everything, import -> the same marks and entries
    await pane.getByTestId('tl-export').click();
    const dl = hg.page.waitForEvent('download');
    await hg.page.getByTestId('export-json').click();
    const js = { buf: fs.readFileSync((await (await dl).path())!) };
    await hg.page.getByTestId('export-dialog').getByRole('button', { name: 'Close' }).click();
    const data = JSON.parse(js.buf.toString());
    expect(data.format).toBe('hayabusa-gui-investigation/1');
    const before = await hg.api('inv.list');
    await hg.api('inv.restore', { items: before.marks.map((m: any) => ({ alert_id: m.alert_id, state: null })), manual: before.manual.map((m: any) => ({ id: m.id, state: null })) });
    await expect(pane.getByTestId('tl-count')).toHaveText('0 detections');
    fs.mkdirSync(test.info().outputDir, { recursive: true });
    const file = path.join(test.info().outputDir, 'investigation.json');
    fs.writeFileSync(file, js.buf);
    await pane.getByTestId('tl-export').click();
    const chooser = hg.page.waitForEvent('filechooser');
    await hg.page.getByTestId('import-json').click();
    await (await chooser).setFiles(file);
    await expect(hg.page.locator('.toast.ok')).toContainText('6 marks matched'.replace('6', String(before.marks.length)));
    await expect(pane.getByTestId('tl-count')).toHaveText('5 detections + 1 custom event');
    const after = await hg.api('inv.list');
    expect(after.marks.map((m: any) => [m.alert_id, m.phase]).sort()).toEqual(before.marks.map((m: any) => [m.alert_id, m.phase]).sort());
  });
});
