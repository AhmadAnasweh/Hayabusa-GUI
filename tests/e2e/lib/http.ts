// Talking to a running instance the way a browser tab does: one-time sign-in URL -> cookie -> page -> API token.
// Used by the launcher spec (security checks) and by the fixtures (state reset, API cross-checks).
import * as http from 'http';

export type Res = { status: number; headers: http.IncomingHttpHeaders; body: string };

export function req(port: number, method: string, p: string, headers: Record<string, string> = {}, body?: string): Promise<Res> {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, method, path: p, agent: false, headers: { host: `127.0.0.1:${port}`, ...headers } }, (res) => {
      let b = '';
      res.setEncoding('utf8');
      res.on('data', (c) => (b += c));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: b }));
    });
    r.on('error', reject);
    r.setTimeout(120_000, () => r.destroy(new Error(`timeout: ${method} ${p}`)));
    if (body !== undefined) r.write(body);
    r.end();
  });
}

export interface Session {
  port: number;
  cookie: string;
  setCookie: string;
  token: string;
  code: string;
  authPath: string;
  page: Res;
  /** POST /api/<method> with the session token; throws on an error answer */
  call: (method: string, params?: unknown) => Promise<any>;
}

/** Sign in with a one-time URL (consumes it). Throws if the sign-in does not work. */
export async function signIn(url: string): Promise<Session> {
  const u = new URL(url);
  const port = Number(u.port);
  const authPath = u.pathname + u.search;
  const a = await req(port, 'GET', authPath);
  if (a.status !== 303) throw new Error(`sign-in: HTTP ${a.status}`);
  const setCookie = String((a.headers['set-cookie'] ?? [])[0] ?? '');
  const cookie = setCookie.split(';')[0];
  const page = await req(port, 'GET', '/', { cookie });
  if (page.status !== 200) throw new Error(`page after sign-in: HTTP ${page.status}`);
  const token = /name="hg-token" content="([0-9a-f]+)"/.exec(page.body)?.[1] ?? '';
  if (!token) throw new Error('no API token in the page');
  const call = async (method: string, params: unknown = {}) => {
    const r = await req(port, 'POST', `/api/${method}`, { 'content-type': 'application/json', 'x-hg-token': token }, JSON.stringify(params ?? {}));
    let v: any;
    try {
      v = JSON.parse(r.body);
    } catch {
      throw new Error(`${method}: HTTP ${r.status}, not JSON (${r.status === 499 ? 'blocked by antivirus web protection' : r.body.slice(0, 120)})`);
    }
    if (r.status !== 200) throw new Error(`${method}: HTTP ${r.status}: ${v?.error ?? r.body}`);
    return v;
  };
  return { port, cookie, setCookie, token, code: u.searchParams.get('code') ?? '', authPath, page, call };
}

/** An open live-update stream, the way every open tab holds one. */
export function openEvents(port: number, token: string): Promise<{ close: () => void; ended: Promise<void> }> {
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
