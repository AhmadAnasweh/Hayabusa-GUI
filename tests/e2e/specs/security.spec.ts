// Test matrix item 15: no external requests (every request of every page, as the network tab would show it), the
// API refuses calls without the token and from other web sites (also from a real page of another origin in the same
// browser), the token never appears in a URL, storage or the log, the session cookie is not readable by scripts, an
// injected inline script does not run (CSP), and search terms do not reach the log.
import * as fs from 'fs';
import * as path from 'path';
import { test, expect } from '../lib/fixtures';
import { HOME } from '../lib/env';
import { search } from '../lib/ui';

const VIEWS = ['case', 'alerts', 'summary', 'search', 'investigation', 'timeline', 'custom', 'devices', 'graph', 'process', 'pivot', 'anomaly', 'annotations', 'export'] as const;

test.describe('Security', () => {
  test('every request of every page stays on 127.0.0.1 of this instance; the token is in no URL or storage', async ({ hg }) => {
    const urls: string[] = [];
    hg.page.on('request', (r) => urls.push(r.url()));
    await hg.page.reload();
    await hg.page.locator('header .casechip').waitFor();
    for (const v of VIEWS) {
      await hg.view(v);
      await hg.page.waitForTimeout(1200);
    }
    const base = `http://127.0.0.1:${hg.s.port}/`;
    const outside = urls.filter((u) => !u.startsWith(base) && !u.startsWith('data:') && !u.startsWith('blob:'));
    // an antivirus that inspects web traffic (Kaspersky) injects its own script into every page it scans: that request
    // is the security product's, not the app's; it is reported as an environment finding, never hidden
    const av = outside.filter((u) => /kaspersky-labs\.com|kis\.v2\.scr\./i.test(u));
    const foreign = outside.filter((u) => !av.includes(u));
    test.info().annotations.push({ type: 'measure', description: `${urls.length} requests on ${VIEWS.length} pages, ${foreign.length} by the app to other hosts` });
    if (av.length) test.info().annotations.push({ type: 'environment', description: `${av.length} requests to ${new URL(av[0]).host} from a script the antivirus injected into the page (not the app)` });
    expect(foreign, 'requests made by the app to other hosts').toEqual([]);
    for (const u of urls) expect(u).not.toContain(hg.s.token);
    expect(hg.page.url()).not.toMatch(/code=|token/);
    const storage = await hg.page.evaluate(() => JSON.stringify({ l: { ...localStorage }, s: { ...sessionStorage } }));
    expect(storage).not.toContain(hg.s.token);
    // the session cookie is HttpOnly: scripts cannot read it
    expect(await hg.page.evaluate(() => document.cookie)).not.toContain('hg_session');
  });

  test('the API refuses calls without the token, with a wrong one, and from a page of another origin', async ({ hg, context }) => {
    const inPage = await hg.page.evaluate(async () => {
      const a = await fetch('/api/status', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
      const b = await fetch('/api/status', { method: 'POST', headers: { 'content-type': 'application/json', 'x-hg-token': '0'.repeat(64) }, body: '{}' });
      return [a.status, b.status];
    });
    expect(inPage).toEqual([401, 401]);
    // a web page of another origin in the same browser (with the user's cookie jar) gets nothing
    const evil = await context.newPage();
    await evil.goto('data:text/html,<title>evil</title><p>other site</p>');
    const res = await evil.evaluate(async (port) => {
      try {
        const r = await fetch(`http://127.0.0.1:${port}/api/inv.list`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: '{}', credentials: 'include' });
        return `status ${r.status}: ${(await r.text()).slice(0, 80)}`;
      } catch (e) {
        return `blocked: ${e}`;
      }
    }, hg.s.port);
    expect(res).toMatch(/^blocked|^status 401/);
    const page = await evil.evaluate(async (port) => {
      try {
        const r = await fetch(`http://127.0.0.1:${port}/`, { credentials: 'include' });
        return await r.text();
      } catch (e) {
        return `blocked: ${e}`;
      }
    }, hg.s.port);
    expect(page).not.toContain('hg-token');
    await evil.close();
  });

  test('an injected inline script does not run (Content-Security-Policy)', async ({ hg }) => {
    const violations: string[] = [];
    hg.page.on('console', (m) => { if (/Content Security Policy/i.test(m.text())) violations.push(m.text()); });
    const ran = await hg.page.evaluate(async () => {
      const s = document.createElement('script');
      s.textContent = 'window.__pwned = 1';
      document.head.appendChild(s);
      const img = document.createElement('img');
      img.src = 'https://example.com/x.png';
      document.body.appendChild(img);
      await new Promise((r) => setTimeout(r, 300));
      return (window as any).__pwned === 1;
    });
    expect(ran).toBe(false);
    expect(violations.length).toBeGreaterThan(0);
  });

  test('search terms, tokens and paths do not reach the log', async ({ hg }) => {
    await search(hg, '"zz-unique-secret-term-7731"');
    await hg.api('discover.search', { query: 'Computer:"zz-unique-secret-term-7731"', lang: 'kql', filters: [], offset: 0, limit: 1 });
    await hg.page.waitForTimeout(500);
    const dir = path.join(HOME, 'data', 'logs');
    const log = fs.readdirSync(dir).map((f) => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n');
    expect(log).toContain('api discover.search ok');
    expect(log).not.toContain('zz-unique-secret-term-7731');
    expect(log).not.toContain(hg.s.token);
    expect(log).not.toMatch(/[A-Za-z]:\\[^\s<]*\.case/);
  });
});
