// Test matrix item 1, the launcher (dist\Hayabusa-GUI.exe): first start, 127.0.0.1 only, session security, the
// browser opening by itself, a second start reusing the instance, quitting (also with tabs open), the notification-
// area icon, idle exit, a crashed instance, fixed ports, and secrets kept out of the log.
// Every test uses its own settings folder under work\e2e-launcher, so the instance of the other specs is untouched.
// Browser-independent tests run once (Chrome project); the auto-open test runs in Chrome and Edge.
// Opt-in, opens the analyst's own default browser:  $env:HG_REAL_DEFAULT_BROWSER='1'
import { test, expect } from '@playwright/test';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as http from 'http';
import * as net from 'net';
import * as path from 'path';
import { ROOT, WORK, startLauncher, instance, isRunning, sleep, LaunchOptions } from '../lib/env';

const BASE = path.join(WORK, 'e2e-launcher');
const TRAY_PS1 = path.join(ROOT, 'tests', 'e2e', 'lib', 'tray.ps1');
const RECORDER = path.join(ROOT, 'tests', 'e2e', 'lib', 'record-url.cjs');
const BROWSERS: Record<string, string> = {
  chrome: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  msedge: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
};
// one Hayabusa extraction shared by all launcher homes (extracting 5,000 rule files per test is slow on this disk)
const SHARED_HOME = path.join(BASE, 'shared');

// ------------------------------------------------------------------ helpers

type Res = { status: number; headers: http.IncomingHttpHeaders; body: string };

function req(port: number, method: string, p: string, headers: Record<string, string> = {}, body?: string): Promise<Res> {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, method, path: p, agent: false, headers: { host: `127.0.0.1:${port}`, ...headers } }, (res) => {
      let b = '';
      res.setEncoding('utf8');
      res.on('data', (c) => (b += c));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: b }));
    });
    r.on('error', reject);
    r.setTimeout(15_000, () => r.destroy(new Error(`timeout: ${method} ${p}`)));
    if (body !== undefined) r.write(body);
    r.end();
  });
}

/** Sign in like a browser tab: the one-time URL gives the cookie, the page gives the API token. */
async function signIn(url: string) {
  const u = new URL(url);
  const port = Number(u.port);
  const a = await req(port, 'GET', u.pathname + u.search);
  expect(a.status, 'one-time sign-in URL redirects').toBe(303);
  const setCookie = String((a.headers['set-cookie'] ?? [])[0] ?? '');
  const cookie = setCookie.split(';')[0];
  const page = await req(port, 'GET', '/', { cookie });
  expect(page.status).toBe(200);
  const token = /name="hg-token" content="([0-9a-f]+)"/.exec(page.body)?.[1] ?? '';
  expect(token).toMatch(/^[0-9a-f]{64}$/);
  return { port, cookie, setCookie, token, code: u.searchParams.get('code') ?? '', page, authPath: u.pathname + u.search };
}

/** An open live-update stream, the way every open tab holds one. */
function openEvents(port: number, token: string): Promise<{ close: () => void; ended: Promise<void> }> {
  return new Promise((resolve, reject) => {
    let endedResolve: () => void = () => {};
    const ended = new Promise<void>((r) => (endedResolve = r));
    const r = http.request({ host: '127.0.0.1', port, method: 'GET', path: '/api/_events', agent: false, headers: { host: `127.0.0.1:${port}`, 'x-hg-token': token } }, (res) => {
      if (res.statusCode !== 200) return reject(new Error(`events: HTTP ${res.statusCode}`));
      res.once('data', () => resolve({ close: () => r.destroy(), ended }));
      res.on('end', endedResolve);
      res.on('close', endedResolve);
      res.on('error', endedResolve);
    });
    r.on('error', (e) => {
      endedResolve();
      reject(e);
    });
    r.end();
  });
}

async function control(home: string, what: 'ping' | 'open' | 'quit'): Promise<any> {
  const i = instance(path.join(home))!;
  const r = await req(i.port, 'POST', `/__control/${what}`, { 'x-hg-control': i.control });
  expect(r.status).toBe(200);
  return JSON.parse(r.body);
}

async function waitFor(what: string, cond: () => boolean | Promise<boolean>, ms: number, step = 250) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    try {
      if (await cond()) return Date.now() - t0;
    } catch {
      /* not yet */
    }
    await sleep(step);
  }
  throw new Error(`timed out after ${ms} ms waiting for: ${what}`);
}

function ps(command: string): string {
  return execFileSync('powershell', ['-NoProfile', '-NonInteractive', '-Command', command], { encoding: 'utf8', windowsHide: true });
}

function listening(pid: number): { LocalAddress: string; LocalPort: number }[] {
  const out = ps(`@(Get-NetTCPConnection -State Listen -OwningProcess ${pid} -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort) | ConvertTo-Json -Compress`).trim();
  if (!out) return [];
  const v = JSON.parse(out);
  return Array.isArray(v) ? v : [v];
}

function tray(pid: number, action: 'find' | 'click' | 'exit'): any {
  return JSON.parse(execFileSync('powershell', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', TRAY_PS1, '-ProcessId', String(pid), '-Action', action], { encoding: 'utf8', windowsHide: true }).trim());
}

/** End only the browser processes started with this test profile (never the analyst's own browser windows). */
function killProfile(profile: string) {
  const like = profile.replace(/'/g, "''");
  ps(`Get-CimInstance Win32_Process -Filter "Name='chrome.exe' OR Name='msedge.exe'" | Where-Object { $_.CommandLine -like '*${like}*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`);
}

/** A fresh settings folder for one test (the shared Hayabusa extraction is reused through SOC_HAYABUSA_DIR). */
function home(name: string): string {
  const h = path.join(BASE, name);
  killProfile(path.join(h, 'browser-profile'));
  fs.rmSync(h, { recursive: true, force: true });
  fs.mkdirSync(h, { recursive: true });
  return h;
}
function sharedDist(): string | undefined {
  const d = path.join(SHARED_HOME, 'data');
  if (!fs.existsSync(d)) return undefined;
  const x = fs.readdirSync(d).find((n) => n.startsWith('hayabusa-') && fs.existsSync(path.join(d, n, '.extracted-ok')));
  return x ? path.join(d, x) : undefined;
}
function launch(h: string, o: LaunchOptions = {}) {
  const dist = sharedDist();
  return startLauncher({ home: h, ...o, env: { ...(dist ? { SOC_HAYABUSA_DIR: dist } : {}), ...(o.env ?? {}) } });
}

/** Quit an instance and wait until its process is gone. */
async function quit(h: string) {
  const i = instance(h);
  if (!i) return;
  try {
    await control(h, 'quit');
  } catch {
    /* already gone */
  }
  await waitFor('instance ends', () => !isRunning(i.pid), 20_000).catch(() => {
    try {
      process.kill(i.pid);
    } catch {
      /* gone */
    }
  });
}

function logText(h: string): string {
  const d = path.join(h, 'data', 'logs');
  if (!fs.existsSync(d)) return '';
  return fs.readdirSync(d).map((f) => fs.readFileSync(path.join(d, f), 'utf8')).join('\n');
}

const onlyOnce = (name: string) => test.skip(test.info().project.name !== 'chrome', `${name}: browser-independent, runs once`);

// ------------------------------------------------------------------ tests

test.describe('Launcher', () => {
  // a failed test must not leave its instance running (it would lock dist\Hayabusa-GUI.exe for the next build)
  test.afterEach(async () => {
    if (!fs.existsSync(BASE)) return;
    for (const name of fs.readdirSync(BASE)) {
      const h = path.join(BASE, name);
      killProfile(path.join(h, 'browser-profile'));
      const i = instance(h);
      if (i && isRunning(i.pid)) await quit(h);
    }
  });

  test('first start: Hayabusa extracted, 127.0.0.1 only, instance file, sign-in and API security', async () => {
    onlyOnce('first start');
    const h = SHARED_HOME;
    await quit(h);
    fs.mkdirSync(h, { recursive: true });
    test.setTimeout(900_000);
    const t0 = Date.now();
    const { url, port, pid } = await startLauncher({ home: h, tag: 'first', timeoutMs: 840_000 });
    const startMs = Date.now() - t0;
    test.info().annotations.push({ type: 'measure', description: `start to sign-in URL: ${startMs} ms (includes Hayabusa extraction if it was not extracted yet)` });

    // instance file and process
    const inst = instance(h)!;
    expect(inst.pid).toBe(pid);
    expect(inst.port).toBe(port);
    expect(inst.control).toMatch(/^[0-9a-f]{64}$/);
    expect(url).toMatch(new RegExp(`^http://127\\.0\\.0\\.1:${port}/auth\\?code=[0-9a-f]{48}&next=%2F$`));
    // the embedded Hayabusa bundle was extracted and verified
    expect(sharedDist(), 'extracted Hayabusa with its .extracted-ok marker').toBeTruthy();

    // listening on the loopback address only
    const socks = listening(pid!);
    expect(socks.length).toBeGreaterThan(0);
    for (const s of socks) expect(s.LocalAddress, `socket ${s.LocalAddress}:${s.LocalPort}`).toBe('127.0.0.1');
    expect(socks.map((s) => s.LocalPort)).toContain(port);

    // not signed in: locked page, no token
    const locked = await req(port, 'GET', '/');
    expect(locked.status).toBe(401);
    expect(locked.body).not.toContain('hg-token');
    // wrong Host header (DNS rebinding): refused
    expect((await req(port, 'GET', '/', { host: `evil.example:${port}` })).status).toBe(421);
    // sign in with the one-time code
    const s = await signIn(url);
    expect(s.setCookie).toMatch(new RegExp(`^hg_session_${port}=[0-9a-f]{64}; HttpOnly; SameSite=Strict; Path=/$`));
    // the code works once only; a reused code without the cookie gets the locked page
    expect((await req(port, 'GET', s.authPath)).status).toBe(401);
    // ...and with the cookie a reload just goes on
    expect((await req(port, 'GET', s.authPath, { cookie: s.cookie })).status).toBe(303);
    // security headers of the page
    const csp = String(s.page.headers['content-security-policy'] ?? '');
    expect(csp).toContain("default-src 'self'");
    expect(csp).toMatch(/connect-src 'self'/);
    expect(csp).toMatch(/frame-ancestors 'none'/);
    expect(s.page.headers['access-control-allow-origin']).toBeUndefined();

    // API: token required; other origins refused; preflight refused
    const body = '{}';
    const json = { 'content-type': 'application/json' };
    expect((await req(port, 'POST', '/api/app.info', json, body)).status).toBe(401);
    expect((await req(port, 'POST', '/api/app.info', { ...json, cookie: s.cookie }, body)).status, 'cookie alone is not enough').toBe(401);
    expect((await req(port, 'POST', '/api/app.info', { ...json, 'x-hg-token': '0'.repeat(64) }, body)).status).toBe(401);
    const ok = await req(port, 'POST', '/api/app.info', { ...json, 'x-hg-token': s.token }, body);
    expect(ok.status).toBe(200);
    expect(JSON.parse(ok.body).server.port).toBe(port);
    expect((await req(port, 'POST', '/api/app.info', { ...json, 'x-hg-token': s.token, origin: 'https://evil.example' }, body)).status).toBe(401);
    const pre = await req(port, 'OPTIONS', '/api/app.info', { origin: 'https://evil.example', 'access-control-request-method': 'POST' });
    expect(pre.status).toBeGreaterThanOrEqual(400);
    expect(pre.headers['access-control-allow-origin']).toBeUndefined();
    expect((await req(port, 'GET', '/api/app.info', { 'x-hg-token': s.token })).status).toBe(405);
    // the control endpoint needs its secret and refuses browsers (an Origin header)
    expect((await req(port, 'POST', '/__control/ping')).status).toBe(401);
    expect((await req(port, 'POST', '/__control/ping', { 'x-hg-control': inst.control, origin: `http://127.0.0.1:${port}` })).status).toBe(401);
    expect((await control(h, 'ping')).pid).toBe(pid);
    // downloads need a signed-in tab and a link the UI was given
    expect((await req(port, 'GET', '/dl/abc')).status).toBe(401);
    expect((await req(port, 'GET', '/dl/abc', { cookie: s.cookie })).status).toBe(404);
    // embedded UI assets are served
    const scripts = [...s.page.body.matchAll(/(?:src|href)="\.?(\/assets\/[^"]+)"/g)].map((m) => m[1]);
    expect(scripts.length).toBeGreaterThan(0);
    for (const a of scripts) expect((await req(port, 'GET', a)).status, a).toBe(200);
    // one policy only, the header: a <meta> policy would be enforced too (a Tauri-era one blocked blob: images)
    expect(s.page.body).not.toMatch(/http-equiv="Content-Security-Policy"/i);
    // nothing in the page loads from another host
    expect(s.page.body).not.toMatch(/(?:src|href)="(?:https?:)?\/\//);

    // secrets never reach the log
    await quit(h);
    expect(isRunning(pid!)).toBe(false);
    const log = logText(h);
    expect(log).toContain(`listening on 127.0.0.1:${port}`);
    for (const secret of [s.token, inst.control, s.code]) expect(log).not.toContain(secret);
    expect(instance(h), 'instance.json removed on quit').toBeNull();
  });

  test('second start reuses the running instance (hand-over)', async () => {
    onlyOnce('hand-over');
    const h = home('handover');
    const first = await launch(h, { tag: 'first' });
    const t0 = Date.now();
    const second = await launch(h, { tag: 'second' });
    const ms = Date.now() - t0;
    test.info().annotations.push({ type: 'measure', description: `second start to signed-in URL: ${ms} ms` });
    expect(second.port).toBe(first.port);
    expect(second.url).not.toBe(first.url);
    expect(instance(h)!.pid).toBe(first.pid);
    await waitFor('second process ends', () => !isRunning(second.pid!), 10_000);
    expect(isRunning(first.pid!)).toBe(true);
    // both codes sign in (each once)
    await signIn(first.url);
    await signIn(second.url);
    // a third and fourth start at the same moment: both get the same instance
    const [a, b] = await Promise.all([launch(h, { tag: 'third' }), launch(h, { tag: 'fourth' })]);
    expect([a.port, b.port]).toEqual([first.port, first.port]);
    expect(instance(h)!.pid).toBe(first.pid);
    await quit(h);
  });

  test('quit ends the process even while tabs hold their live-update streams', async () => {
    onlyOnce('quit with open streams');
    const h = home('quit-streams');
    const { url, pid, port } = await launch(h);
    const s = await signIn(url);
    const ev1 = await openEvents(port, s.token);
    const ev2 = await openEvents(port, s.token);
    await waitFor('two clients counted', async () => (await control(h, 'ping')).clients === 2, 5_000);
    const t0 = Date.now();
    await control(h, 'quit');
    await waitFor('process ends after Quit with open tabs', () => !isRunning(pid!), 15_000);
    test.info().annotations.push({ type: 'measure', description: `Quit with 2 open streams: process gone after ${Date.now() - t0} ms` });
    await Promise.race([Promise.all([ev1.ended, ev2.ended]), sleep(3_000)]);
    ev1.close();
    ev2.close();
    expect(instance(h)).toBeNull();
    await expect(req(port, 'GET', '/')).rejects.toThrow();
  });

  test('Quit from the UI (app.quit) ends the process', async () => {
    onlyOnce('app.quit');
    const h = home('app-quit');
    const { url, pid, port } = await launch(h);
    const s = await signIn(url);
    const ev = await openEvents(port, s.token);
    const r = await req(port, 'POST', '/api/app.quit', { 'content-type': 'application/json', 'x-hg-token': s.token }, '{"force":false}');
    expect(r.status, r.body).toBe(200);
    await waitFor('process ends after app.quit', () => !isRunning(pid!), 15_000);
    ev.close();
    expect(instance(h)).toBeNull();
  });

  test('the launcher opens the browser by itself, signed in; closing the browser keeps the instance healthy', async ({}, ti) => {
    const exe = BROWSERS[ti.project.name];
    test.skip(!exe || !fs.existsSync(exe), 'browser not installed');
    const h = home(`auto-open-${ti.project.name}`);
    const profile = path.join(h, 'browser-profile');
    const env = {
      HAYABUSA_GUI_BROWSER: exe,
      HAYABUSA_GUI_BROWSER_ARGS: `--user-data-dir=${profile} --no-first-run --no-default-browser-check --disable-features=Translate --window-size=1280,860`,
    };
    try {
      const t0 = Date.now();
      const { pid } = await launch(h, { browser: true, env });
      const ms = await waitFor('the opened browser tab connects', async () => (await control(h, 'ping')).clients >= 1, 60_000);
      test.info().annotations.push({ type: 'measure', description: `${ti.project.name}: launcher start to connected tab: ${Date.now() - t0} ms` });
      expect(ms).toBeGreaterThanOrEqual(0);
      // the tab signed in and called the API
      await waitFor('API calls in the log', () => /api \S+ ok/.test(logText(h)), 20_000);
      // a second start opens another signed-in tab of the same instance
      await launch(h, { browser: true, env, tag: 'second' });
      await waitFor('two tabs connected', async () => (await control(h, 'ping')).clients >= 2, 60_000);
      // "closing the tab": the browser ends abruptly
      killProfile(profile);
      await waitFor('tabs disconnected', async () => (await control(h, 'ping')).clients === 0, 30_000);
      expect(isRunning(pid!)).toBe(true);
      // settings written by the tab are intact
      const ui = path.join(h, 'settings', 'ui-state.json');
      if (fs.existsSync(ui)) expect(() => JSON.parse(fs.readFileSync(ui, 'utf8'))).not.toThrow();
      // and a new start still hands over
      const again = await launch(h, { tag: 'after-close' });
      await signIn(again.url);
    } finally {
      killProfile(profile);
      await quit(h);
    }
  });

  test('notification-area icon: registered, a click opens a signed-in tab, its Quit path ends the instance', async () => {
    onlyOnce('tray');
    const h = home('tray');
    const rec = path.join(h, 'opened-urls.txt');
    const env = { HAYABUSA_GUI_BROWSER: process.execPath, HAYABUSA_GUI_BROWSER_ARGS: RECORDER, HG_RECORD_FILE: rec };
    const { pid, port } = await launch(h, { tray: true, env });
    let t: any;
    await waitFor('tray window', () => (t = tray(pid!, 'find')).found, 10_000, 500);
    test.info().annotations.push({ type: 'info', description: `Shell_NotifyIconGetRect HRESULT ${t.iconHr}, icon ${JSON.stringify(t.icon)}` });
    // S_OK (0): shown on the taskbar; S_FALSE (1): registered, in the hidden-icons flyout (where Windows puts new icons);
    // a failure HRESULT (negative, E_FAIL) would mean no icon
    expect(t.iconHr, 'the icon is registered with the notification area').toBeGreaterThanOrEqual(0);
    // left click: the launcher opens the browser on a fresh one-time URL
    tray(pid!, 'click');
    await waitFor('a URL was opened', () => fs.existsSync(rec) && fs.readFileSync(rec, 'utf8').trim().length > 0, 10_000);
    const opened = fs.readFileSync(rec, 'utf8').trim().split('\n').pop()!;
    expect(opened).toMatch(new RegExp(`^http://127\\.0\\.0\\.1:${port}/auth\\?code=`));
    await signIn(opened);
    // the menu's Quit stops the server and ends the message loop; the loop ending must end the process
    tray(pid!, 'exit');
    await waitFor('process ends', () => !isRunning(pid!), 15_000);
    expect(instance(h)).toBeNull();
  });

  test('idle exit: without any browser window the instance ends after the idle time', async () => {
    onlyOnce('idle exit');
    test.setTimeout(200_000);
    const h = home('idle');
    const { url, pid, port } = await launch(h, { idleMin: 1 });
    // a connected tab keeps it alive past the idle time
    const s = await signIn(url);
    const ev = await openEvents(port, s.token);
    await sleep(85_000);
    expect(isRunning(pid!), 'an open tab keeps the instance running').toBe(true);
    // the last tab closes: it ends one idle time later (checked every 20 s)
    ev.close();
    const t0 = Date.now();
    await waitFor('idle exit', () => !isRunning(pid!), 110_000, 1_000);
    const s1 = (Date.now() - t0) / 1000;
    test.info().annotations.push({ type: 'measure', description: `ended ${s1.toFixed(0)} s after the last tab closed (idle time 60 s)` });
    expect(s1).toBeGreaterThanOrEqual(55);
    expect(logText(h)).toContain('no browser window for 1 min');
    expect(instance(h)).toBeNull();
  });

  test('a crashed instance does not block the next start', async () => {
    onlyOnce('crash recovery');
    const h = home('crash');
    const first = await launch(h);
    process.kill(first.pid!); // TerminateProcess: no clean-up at all
    await waitFor('process gone', () => !isRunning(first.pid!), 10_000);
    expect(instance(h)?.pid, 'stale instance file left behind').toBe(first.pid);
    const second = await launch(h, { tag: 'after-crash' });
    expect(second.pid).not.toBe(first.pid);
    expect(instance(h)!.pid).toBe(second.pid);
    await signIn(second.url);
    await quit(h);
  });

  test('fixed port: used when free, a free port instead when taken', async () => {
    onlyOnce('fixed port');
    const port = await new Promise<number>((r) => {
      const s = net.createServer().listen(0, '127.0.0.1', () => {
        const p = (s.address() as net.AddressInfo).port;
        s.close(() => r(p));
      });
    });
    const h = home('port');
    const a = await launch(h, { extra: ['--port', String(port)] });
    expect(a.port).toBe(port);
    await quit(h);
    // the port of the settings file (launcher.json) works the same
    fs.mkdirSync(path.join(h, 'settings'), { recursive: true });
    fs.writeFileSync(path.join(h, 'settings', 'launcher.json'), JSON.stringify({ port }));
    const b = await launch(h, { tag: 'settings-port' });
    expect(b.port).toBe(port);
    await quit(h);
    // taken by another program: a free port, and a note in the log
    const blocker = net.createServer().listen(port, '127.0.0.1');
    await new Promise((r) => blocker.once('listening', r));
    try {
      const c = await launch(h, { tag: 'taken' });
      expect(c.port).not.toBe(port);
      await signIn(c.url);
      expect(logText(h)).toContain(`port ${port} is taken`);
      await quit(h);
    } finally {
      blocker.close();
    }
  });

  test('real default browser opens (opt-in)', async () => {
    onlyOnce('default browser');
    test.skip(process.env.HG_REAL_DEFAULT_BROWSER !== '1', 'opens the analyst\'s own default browser: set HG_REAL_DEFAULT_BROWSER=1');
    const h = home('default-browser');
    try {
      await launch(h, { browser: true, env: { HAYABUSA_GUI_BROWSER: '' } });
      await waitFor('the default browser tab connects', async () => (await control(h, 'ping')).clients >= 1, 60_000);
    } finally {
      await quit(h);
    }
  });
});
