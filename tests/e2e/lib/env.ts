// Paths and process helpers shared by the global setup, fixtures and specs.
import { spawn, execFileSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';

export const ROOT = path.resolve(__dirname, '..', '..', '..');
export const WORK = path.join(ROOT, 'work');
/** Two runs at the same time (run.ps1 -Slot b): each has its own instance, settings, cases and results. */
export const SLOT = process.env.HG_SLOT ? `-${process.env.HG_SLOT}` : '';
export const RUN = path.join(WORK, `e2e-run${SLOT}`);
export const HOME = path.join(WORK, `e2e-home${SLOT}`);
export const CASES = path.join(WORK, `e2e-cases${SLOT}`);
export const GOLDEN = path.join(WORK, 'e2e-golden');
export const DATA = path.join(WORK, `e2e-data${SLOT}`);
export const SHOTS = path.join(ROOT, 'reports', 'screenshots');
export const PRIVATE_SHOTS = path.join(SHOTS, 'private');
export const TMP = path.join(WORK, 'tmp');

/** The launcher under test: the release build in dist\ (falls back to target\release). */
export function launcherExe(): string {
  // a debug build while working on the UI: HG_LAUNCHER=target\debug\soc-app.exe
  if (process.env.HG_LAUNCHER) return path.resolve(ROOT, process.env.HG_LAUNCHER);
  for (const p of [path.join(ROOT, 'dist', 'Hayabusa-GUI.exe'), path.join(ROOT, 'target', 'release', 'soc-app.exe')]) if (fs.existsSync(p)) return p;
  throw new Error('No launcher build: run scripts\\build.ps1 first');
}
export function serverExe(): string {
  if (process.env.HG_SERVER) return path.resolve(ROOT, process.env.HG_SERVER);
  for (const p of [path.join(ROOT, 'dist', 'soc-server.exe'), path.join(ROOT, 'target', 'release', 'soc-server.exe')]) if (fs.existsSync(p)) return p;
  throw new Error('No soc-server build: run scripts\\build.ps1 first');
}

/** Environment of every process started by the tests: settings, temp files and Hayabusa extraction stay in work\. */
export function appEnv(home = HOME): NodeJS.ProcessEnv {
  fs.mkdirSync(TMP, { recursive: true });
  return { ...process.env, HAYABUSA_GUI_HOME: home, TMP, TEMP: TMP, HAYABUSA_GUI_BROWSER: '' };
}

export function sleep(ms: number) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitFile(f: string, ms: number): Promise<string> {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    if (fs.existsSync(f)) {
      const s = fs.readFileSync(f, 'utf8');
      if (s.includes('\n')) return s;
    }
    await sleep(150);
  }
  throw new Error(`timed out waiting for ${f}`);
}

export interface LaunchOptions {
  home?: string;
  caseDir?: string;
  extra?: string[];
  tag?: string;
  /** show the notification-area icon (default: no tray) */
  tray?: boolean;
  /** let the launcher open a browser itself (default: no browser) */
  browser?: boolean;
  /** --idle-exit-min (default 0: never) */
  idleMin?: number;
  /** extra environment of the launcher (e.g. HAYABUSA_GUI_BROWSER) */
  env?: NodeJS.ProcessEnv;
  /** how long to wait for the sign-in URL (default 90 s; a first start extracts Hayabusa first) */
  timeoutMs?: number;
}

/**
 * Start the launcher (by default without browser and tray). Returns the sign-in URL and the port. With an instance
 * already running in the same home, this is a second start: it hands over and returns a fresh URL of the running
 * instance (and `pid` is the pid of the second, short-lived process).
 */
export async function startLauncher(opts: LaunchOptions = {}): Promise<{ url: string; port: number; pid?: number }> {
  fs.mkdirSync(RUN, { recursive: true });
  const urlFile = path.join(RUN, `url-${opts.tag ?? 'main'}-${Date.now()}-${Math.floor(Math.random() * 1e6)}.txt`);
  const args = [
    ...(opts.browser ? [] : ['--no-browser']),
    ...(opts.tray ? [] : ['--no-tray']),
    '--idle-exit-min',
    String(opts.idleMin ?? 0),
    '--url-file',
    urlFile,
    ...(opts.caseDir ? ['--case', opts.caseDir] : []),
    ...(opts.extra ?? []),
  ];
  const p = spawn(launcherExe(), args, { env: { ...appEnv(opts.home), ...(opts.env ?? {}) }, detached: true, stdio: 'ignore', windowsHide: true });
  p.unref();
  const s = await waitFile(urlFile, opts.timeoutMs ?? 90_000);
  fs.rmSync(urlFile, { force: true });
  const [url, port] = s.split('\n').map((x) => x.trim());
  return { url, port: Number(port), pid: p.pid };
}

/** A fresh one-time sign-in URL for the running instance of `home` (second start = hand-over). */
export async function freshUrl(home = HOME): Promise<string> {
  return (await startLauncher({ home, tag: 'handover' })).url;
}

/** Ask the instance of `home` to quit (control endpoint, like the tray icon's Quit). */
export async function quitInstance(home = HOME) {
  const f = path.join(home, 'data', 'instance.json');
  if (!fs.existsSync(f)) return;
  const inst = JSON.parse(fs.readFileSync(f, 'utf8'));
  try {
    await fetch(`http://127.0.0.1:${inst.port}/__control/quit`, { method: 'POST', headers: { 'x-hg-control': inst.control } });
  } catch {
    /* already gone */
  }
  const t0 = Date.now();
  while (Date.now() - t0 < 20_000 && isRunning(inst.pid)) await sleep(200);
}

export function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

export function instance(home = HOME): { pid: number; port: number; control: string } | null {
  const f = path.join(home, 'data', 'instance.json');
  return fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : null;
}

/** Copy a folder (robocopy: fast, keeps everything). */
export function copyDir(from: string, to: string) {
  fs.mkdirSync(to, { recursive: true });
  try {
    execFileSync('robocopy', [from, to, '/E', '/MT:16', '/NFL', '/NDL', '/NJH', '/NJS', '/NP'], { stdio: 'ignore' });
  } catch (e: any) {
    // robocopy exit codes below 8 mean success
    if (typeof e?.status === 'number' && e.status >= 8) throw e;
  }
}

/** Import a synthetic results file as a case of its own (once per run); returns the case folder's name. */
export function importEdgeCase(key: string, file: string): string {
  const name = `edge-${key}.case`;
  const dir = path.join(CASES, name);
  if (!fs.existsSync(path.join(dir, 'case.json'))) {
    const out = execFileSync(serverExe(), ['import', '--case', dir, '--name', `Edge: ${key}`, '--file', file], { env: appEnv(path.join(WORK, `e2e-home-cli${SLOT}`)), encoding: 'utf8', timeout: 300_000 });
    fs.writeFileSync(path.join(dir, 'import-report.json'), out);
  }
  return name;
}
