// One API, two transports: Tauri IPC inside Hayabusa GUI, HTTP (soc-server) in a browser.
export const isTauri = typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

export class ApiError extends Error {
  code: string;
  constructor(msg: string) {
    super(msg);
    this.code = msg.split(':')[0] ?? 'error';
  }
}

// Methods that only read the case. Any other call may change it, so the page cache below is dropped
// when one finishes (a method missing from this list only costs a refetch).
const READ_ONLY = new Set([
  'status', 'progress', 'case.overview', 'skew.report', 'alerts.list', 'alert.get', 'events.search', 'events.histogram',
  'event.get', 'graph', 'graph.edge_events', 'entity.get', 'link.get', 'timeline', 'summary', 'process.hosts',
  'process.tree', 'process.detail', 'annotations.list', 'views.list', 'ioc.preview', 'fs.list', 'rules.sources',
  'fs.storage', 'pivot.search', 'pivot.events', 'pivot.suggest', 'alert.raw', 'rules.preview_dir', 'rules.case_report', 'net.topology', 'net.edge_detail', 'net.edge_events', 'devices.list',
  'device.detail', 'anomaly.dashboard', 'anomaly.get', 'alerts.feed', 'alerts.group_items', 'verify.event_links', 'verify.parity',
  'search.fields', 'search.field_stats', 'search.explain', 'search.histogram', 'intel.status', 'intel.list', 'intel.get', 'intel.settings_get',
]);

/**
 * Page cache. Every page is rebuilt when it is opened, and the backend answers one request at a time, so
 * switching quickly between pages used to queue the same big queries again and again: the page in front
 * waited behind requests of pages already left. Now the last answers are kept (keyed by case, data
 * version, method and parameters) and shown at once, and a request already on its way is shared instead
 * of being sent again.
 */
const cache = new Map<string, unknown>();
const inflight = new Map<string, Promise<unknown>>();
const CACHE_MAX = 48;
let generation = 0;

function invalidate() {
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

export async function call<T = any>(method: string, params: unknown = null): Promise<T> {
  if (READ_ONLY.has(method)) return transport<T>(method, params);
  try {
    return await transport<T>(method, params);
  } finally {
    invalidate();
  }
}

async function transport<T>(method: string, params: unknown): Promise<T> {
  if (isTauri) {
    const { invoke } = await import('@tauri-apps/api/core');
    try {
      return (await invoke('api', { method, params })) as T;
    } catch (e) {
      throw new ApiError(String(e));
    }
  }
  const r = await fetch(`/api/${method}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(params),
  });
  const j = await r.json().catch(() => ({ error: r.statusText }));
  if (!r.ok) throw new ApiError(j.error ?? r.statusText);
  return j as T;
}

/** Native folder/file pickers in Hayabusa GUI; null in the browser (the UI then shows its own browser). */
export async function pickPath(opts: { directory: boolean; multiple?: boolean; filters?: { name: string; extensions: string[] }[]; title?: string }): Promise<string[] | null> {
  if (!isTauri) return null;
  const { open } = await import('@tauri-apps/plugin-dialog');
  const r = await open({ directory: opts.directory, multiple: opts.multiple ?? false, filters: opts.filters, title: opts.title });
  if (r === null) return [];
  return Array.isArray(r) ? r : [r];
}

/** Drag-and-drop of files/folders onto the window (Hayabusa GUI gives real paths). */
export async function onFileDrop(cb: (paths: string[]) => void): Promise<() => void> {
  if (!isTauri) return () => {};
  const { getCurrentWebview } = await import('@tauri-apps/api/webview');
  const un = await getCurrentWebview().onDragDropEvent((ev) => {
    if (ev.payload.type === 'drop') cb(ev.payload.paths);
  });
  return un;
}

export async function relaunchElevated(): Promise<void> {
  if (!isTauri) throw new ApiError('Only available in Hayabusa GUI');
  const { invoke } = await import('@tauri-apps/api/core');
  await invoke('relaunch_elevated');
}
