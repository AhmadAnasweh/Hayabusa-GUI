// Transport to the Hayabusa GUI web server (127.0.0.1). The session token comes from index.html (the server
// writes it there for a signed-in tab only) and goes with every call in the X-HG-Token header. Every window
// has its own id (`origin`): the server echoes it with each change, so a window ignores its own changes when
// they come back on the event stream.

export class ApiError extends Error {
  code: string;
  constructor(msg: string, code?: string) {
    super(msg);
    this.code = code ?? msg.split(':')[0] ?? 'error';
  }
}

const meta = typeof document !== 'undefined' ? document.querySelector('meta[name="hg-token"]') : null;
export const TOKEN = meta?.getAttribute('content') ?? '';
/** This window's id (changes are announced to every other window, not back to this one). */
export const ORIGIN = (typeof crypto !== 'undefined' && 'randomUUID' in crypto ? crypto.randomUUID() : String(Math.random()).slice(2)).slice(0, 12);

// Methods that only read the case. Any other call may change it, so the page cache below is dropped
// when one finishes (a method missing from this list only costs a refetch).
const READ_ONLY = new Set([
  'status', 'progress', 'case.overview', 'skew.report', 'alerts.list', 'alert.get', 'events.search', 'events.histogram',
  'event.get', 'graph', 'graph.edge_events', 'entity.get', 'link.get', 'timeline', 'timeline.ids', 'summary', 'process.hosts',
  'process.tree', 'process.detail', 'annotations.list', 'views.list', 'ioc.preview', 'fs.list', 'rules.sources',
  'fs.storage', 'pivot.search', 'pivot.events', 'pivot.suggest', 'alert.raw', 'rules.preview_dir', 'rules.case_report', 'net.topology', 'net.edge_detail', 'net.edge_events', 'devices.list',
  'device.detail', 'anomaly.dashboard', 'anomaly.get', 'alerts.feed', 'alerts.group_items', 'verify.event_links', 'verify.parity',
  'search.fields', 'search.field_stats', 'search.explain', 'search.histogram', 'intel.status', 'intel.list', 'intel.get', 'intel.settings_get',
  'discover.status', 'discover.search', 'discover.column', 'discover.ids', 'discover.field_stats', 'discover.values', 'discover.fields', 'discover.validate',
  'discover.get', 'discover.get_many', 'discover.surrounding', 'discover.place', 'inv.list', 'inv.timeline', 'inv.export', 'ui.get', 'app.info', 'case.import_report',
]);
/** Changes that do not alter what the data pages show (no need to drop their cached answers). */
const KEEPS_CACHE = new Set(['ui.set', 'ui.save_default', 'views.save', 'views.delete', 'rules.remember_dirs', 'discover.export', 'export']);

/**
 * Page cache. The backend answers one database request at a time, so switching quickly between pages used
 * to queue the same big queries; the last answers are kept (keyed by case, data version, method and
 * parameters) and shown at once, and a request already on its way is shared instead of sent again.
 */
const cache = new Map<string, unknown>();
const inflight = new Map<string, Promise<unknown>>();
const CACHE_MAX = 64;
let generation = 0;

export function invalidate() {
  generation++;
  cache.clear();
  inflight.clear();
}

/** The cached answer for `key`, or undefined. Treat it as read-only: other pages share the object. */
export function cachePeek<T>(key: string): T | undefined {
  return cache.get(key) as T | undefined;
}

/** `call`, answered from the cache when `useCache` and joined with an identical request in flight. */
export function cachedCall<T = any>(key: string, method: string, params: unknown, useCache: boolean): Promise<T> {
  if (useCache && cache.has(key)) return Promise.resolve(cache.get(key) as T);
  const pending = inflight.get(key);
  if (pending) return pending as Promise<T>;
  const gen = generation;
  const p: Promise<T> = call<T>(method, params)
    .then((v) => {
      // an answer that started before a change to the case is not kept
      if (useCache && gen === generation) {
        cache.delete(key);
        cache.set(key, v);
        if (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value as string);
      }
      return v;
    })
    .finally(() => {
      if (inflight.get(key) === p) inflight.delete(key);
    });
  inflight.set(key, p);
  return p;
}

/** Connection state of this window to the server (shown in the header). */
export const net = { online: true, listeners: new Set<(online: boolean) => void>() };
/**
 * The server no longer accepts this tab's token: Hayabusa GUI was restarted (every start has a new token). A tab
 * never signs itself in again (that is the security model); the app shows how to get a new signed-in tab.
 */
export const session = { ended: false, listeners: new Set<() => void>() };
function sessionEnded() {
  if (session.ended) return;
  session.ended = true;
  for (const l of session.listeners) l();
}
function setOnline(v: boolean) {
  if (net.online === v) return;
  net.online = v;
  for (const l of net.listeners) l(v);
}

/**
 * The big queries of the data pages. The server answers them one after the other, and a browser keeps only six requests open:
 * sent all at once (a quick walk through the pages of a large case) they would hold up everything small behind them, a mark, the
 * timeline, the settings. So two are on their way at most; the others wait here, and the page opened last is served first.
 */
const HEAVY = new Set([
  'case.overview', 'skew.report', 'graph', 'timeline', 'summary', 'process.hosts', 'process.tree', 'net.topology', 'devices.list', 'device.detail',
  'anomaly.dashboard', 'alerts.feed', 'alerts.group_items', 'pivot.search', 'pivot.events', 'pivot.suggest', 'intel.list', 'annotations.list',
]);
const HEAVY_MAX = 2;
let heavy = 0;
const heavyNext: (() => void)[] = [];
async function inTurn<T>(run: () => Promise<T>): Promise<T> {
  if (heavy < HEAVY_MAX) heavy++;
  else await new Promise<void>((go) => heavyNext.push(go)); // the place of one that has finished
  try {
    return await run();
  } finally {
    const next = heavyNext.pop();
    if (next) next();
    else heavy--;
  }
}

/**
 * The case this window shows. Everything that is done to it names it (`_case`): another window may have opened another case since, and
 * alert 17 is another alert there. The server refuses a change that was made for a case which is no longer open.
 */
export const shownCase = { dir: '' };
const OF_THE_CASE = new Set([
  'annotations.set', 'alerts.triage_set', 'offsets.set', 'case.set_notes', 'case.close', 'ingest.start', 'live.collect', 'anomaly.rerun',
  'intel.start', 'intel.rules_rerun', 'export', 'ioc.save',
]);
/** Changes carry this window's id, and the case they belong to. */
function signed(method: string, params: unknown): unknown {
  if (!params || typeof params !== 'object' || Array.isArray(params)) return params;
  const p: Record<string, unknown> = { ...(params as object), _origin: ORIGIN };
  const ofCase = method.startsWith('inv.') || OF_THE_CASE.has(method) || (method === 'ui.set' && p.scope === 'case') || (method === 'case.import' && !p.dir);
  if (ofCase && !('_case' in p) && shownCase.dir) p._case = shownCase.dir;
  return p;
}

export async function call<T = any>(method: string, params: unknown = null): Promise<T> {
  if (HEAVY.has(method)) return inTurn(() => transport<T>(method, params));
  if (READ_ONLY.has(method)) return transport<T>(method, params);
  const p = signed(method, params);
  try {
    return await transport<T>(method, p);
  } finally {
    if (!KEEPS_CACHE.has(method)) invalidate();
  }
}

/**
 * Reads an antivirus blocked are not sent again by themselves for a while: opening the same page once more would only
 * raise the same alert once more. "Try again" (the header's antivirus chip) or a few minutes lift it. What is sent and
 * how never changes: the antivirus still sees everything it asks to see.
 */
const heldBack = new Map<string, number>();
const HOLD_MS = 5 * 60_000;
/** small answers the app cannot run without: always asked again */
const NEVER_HELD = new Set(['status', 'progress', 'ui.get', 'app.info', 'inv.list', 'discover.status']);
export function retryBlocked() {
  heldBack.clear();
}

async function transport<T>(method: string, params: unknown, keepalive = false): Promise<T> {
  const holdKey = heldBack.size && READ_ONLY.has(method) ? `${method}|${JSON.stringify(params ?? null)}` : '';
  if (holdKey) {
    const until = heldBack.get(holdKey);
    if (until && Date.now() < until) throw new ApiError(BLOCKED_MSG, 'blocked');
    if (until) heldBack.delete(holdKey);
  }
  let r: Response;
  try {
    r = await fetch(`/api/${method}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-hg-token': TOKEN },
      body: JSON.stringify(params ?? null),
      keepalive,
      cache: 'no-store',
    });
  } catch {
    setOnline(false);
    throw new ApiError('offline: Hayabusa GUI is not reachable. Is it still running? (start it again to reconnect)', 'offline');
  }
  setOnline(true);
  // a security product that inspects web traffic may replace an answer with its own block page (Kaspersky
  // answers 499 "Request has been forbidden by antivirus"): say so plainly; the request is not retried
  const ct = r.headers.get('content-type') ?? '';
  if (r.status === 499 || (!ct.includes('application/json') && ct.includes('text/html'))) {
    blockedByAntivirus(method);
    if (READ_ONLY.has(method) && !NEVER_HELD.has(method)) heldBack.set(`${method}|${JSON.stringify(params ?? null)}`, Date.now() + HOLD_MS);
    throw new ApiError(BLOCKED_MSG, 'blocked');
  }
  const j = await r.json().catch(() => ({ error: r.statusText }));
  if (r.status === 401) sessionEnded();
  if (!r.ok) throw new ApiError(j.error ?? r.statusText, j.code);
  return j as T;
}

/** Why an answer did not come, for the place where it would have been (NoAnswer.svelte). */
export interface Failure {
  blocked: boolean;
  text: string;
}
export function failure(e: unknown): Failure {
  const x = e as { code?: string; message?: string };
  return { blocked: x?.code === 'blocked', text: String(x?.message ?? e).replace(/^(blocked|offline|internal|error): /, '') };
}

export const BLOCKED_MSG =
  'blocked: your antivirus blocked an answer from Hayabusa GUI. It scans web traffic, also on this computer (127.0.0.1), and detection data often contains attack strings (command lines, payloads). Nothing was changed. Ask your administrator to exclude Hayabusa GUI / 127.0.0.1 from web traffic scanning; until then some pages may show partial results.';
/** Methods whose answers an antivirus blocked (shown once in the header, listed in Settings). */
export const avBlocks = { count: 0, methods: new Set<string>(), listeners: new Set<() => void>() };
function blockedByAntivirus(method: string) {
  avBlocks.count++;
  avBlocks.methods.add(method);
  for (const l of avBlocks.listeners) l();
}

/** A change sent while the page is closing (the browser keeps the request alive). */
export function callOnUnload(method: string, params: unknown) {
  transport(method, signed(method, params), true).catch(() => {});
}

/** Start a download of a file the server produced (single-use link that needs the session cookie). */
export function download(url: string) {
  const a = document.createElement('a');
  a.href = url;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
}

export type ServerEvent = { type: string; seq?: number; origin?: string | null; [k: string]: any };

/**
 * The server's live updates for this window. A browser opens at most 6 connections to one address, and the event stream
 * keeps one open: with a stream per window, the sixth window left none for anything else and every page hung at
 * "loading". So one window holds the stream (a Web Lock says which) and passes the events on to the others; when it
 * closes, the next one takes over.
 *
 * Every (re)connection begins with a "hello" that carries the number of the last change: a window that knows less has missed
 * something and loads its state again.
 */
export function connectEvents(onEvent: (e: ServerEvent) => void): void {
  if (typeof BroadcastChannel !== 'function' || !navigator.locks) return void openStream(onEvent, () => {});
  const others = new BroadcastChannel('hg-events');
  others.onmessage = (m) => onEvent(m.data);
  navigator.locks
    .request('hg-events', () => {
      if (session.ended) return;
      // until this window closes, or the session ends (the server was restarted): then the stream belongs to the windows of
      // the new session
      return new Promise<void>((ended) => void openStream((e) => { onEvent(e); others.postMessage(e); }, ended));
    })
    .catch(() => {});
}

/** The event stream itself. Reconnects with a growing pause. */
async function openStream(onEvent: (e: ServerEvent) => void, ended: () => void): Promise<void> {
  let delay = 500;
  for (;;) {
    try {
      const r = await fetch('/api/_events', { headers: { 'x-hg-token': TOKEN }, cache: 'no-store' });
      if (r.status === 401) {
        // restarted: this tab's token is no longer valid, reconnecting cannot help
        setOnline(true);
        sessionEnded();
        ended();
        return;
      }
      if (!r.ok || !r.body) throw new Error(String(r.status));
      setOnline(true);
      delay = 500;
      const reader = r.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let i: number;
        while ((i = buf.indexOf('\n\n')) >= 0) {
          const chunk = buf.slice(0, i);
          buf = buf.slice(i + 2);
          for (const line of chunk.split('\n')) {
            if (!line.startsWith('data: ')) continue;
            try {
              onEvent(JSON.parse(line.slice(6)));
            } catch {
              /* not JSON: ignore */
            }
          }
        }
      }
    } catch {
      /* the server stopped or the connection broke: again below */
    }
    setOnline(false);
    await new Promise((res) => setTimeout(res, delay));
    delay = Math.min(delay * 2, 8000);
  }
}
