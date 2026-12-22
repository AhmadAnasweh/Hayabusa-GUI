// Severity palette: single source for every view (exports use the light values). Validated with the dataviz
// validator for both themes (adjacent pairs low..critical; informational is a neutral context gray).
type SevEntry = { name: string; short: string; color: string; text: string };
const SEV_LIGHT: Record<number, SevEntry> = {
  5: { name: 'critical', short: 'crit', color: '#d42a6a', text: '#ffffff' },
  4: { name: 'high', short: 'high', color: '#f0621a', text: '#ffffff' },
  3: { name: 'medium', short: 'med', color: '#d6a600', text: '#111111' },
  2: { name: 'low', short: 'low', color: '#3b82f6', text: '#ffffff' },
  1: { name: 'informational', short: 'info', color: '#8b95a7', text: '#ffffff' },
  0: { name: 'none', short: '-', color: '#5f6b7d', text: '#ffffff' },
};
const SEV_DARK: Record<number, SevEntry> = {
  5: { name: 'critical', short: 'crit', color: '#cf47a8', text: '#ffffff' },
  4: { name: 'high', short: 'high', color: '#ea4a2a', text: '#ffffff' },
  3: { name: 'medium', short: 'med', color: '#c9a400', text: '#111111' },
  2: { name: 'low', short: 'low', color: '#338ced', text: '#ffffff' },
  1: { name: 'informational', short: 'info', color: '#8b95a7', text: '#111111' },
  0: { name: 'none', short: '-', color: '#5f6b7d', text: '#ffffff' },
};
/** The palette of the current theme (kept in step by setTheme). */
export const SEV: Record<number, SevEntry> = { ...SEV_DARK };
let sevTheme: 'dark' | 'light' = 'dark';
export function setSevTheme(t: 'dark' | 'light') {
  sevTheme = t;
  Object.assign(SEV, t === 'dark' ? SEV_DARK : SEV_LIGHT);
}
export function sevFor(n: number | null | undefined, theme: 'dark' | 'light'): SevEntry {
  const p = theme === 'dark' ? SEV_DARK : SEV_LIGHT;
  return p[Math.max(0, Math.min(5, Number(n ?? 0)))] ?? p[0];
}
export const currentSevTheme = () => sevTheme;
export const LINK_COLOR = '#9b7bff';
export const OBSERVED_COLOR = '#7d8899';

export function sev(n: number | null | undefined) {
  return SEV[Math.max(0, Math.min(5, Number(n ?? 0)))] ?? SEV[0];
}
export function levelNum(name: string): number {
  const m: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, informational: 1, info: 1 };
  return m[name?.toLowerCase()] ?? 0;
}

export type Tz = 'utc' | 'local';
const pad = (n: number, w = 2) => String(n).padStart(w, '0');

/** Timestamps are stored as UTC microseconds. Display in UTC or the analyst workstation's local time. */
export function fmtTs(us: number | null | undefined, tz: Tz, withMs = true): string {
  if (us === null || us === undefined || !isFinite(us)) return '';
  const d = new Date(Math.floor(us / 1000));
  const ms = Math.floor(us / 1000) % 1000;
  if (tz === 'utc') {
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}${withMs ? '.' + pad((ms + 1000) % 1000, 3) : ''} UTC`;
  }
  const off = -d.getTimezoneOffset();
  const sign = off >= 0 ? '+' : '-';
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}${withMs ? '.' + pad((ms + 1000) % 1000, 3) : ''} ${sign}${pad(Math.floor(Math.abs(off) / 60))}:${pad(Math.abs(off) % 60)}`;
}

/** Parse "YYYY-MM-DD HH:MM[:SS]" in the current display zone to UTC microseconds. */
export function parseTs(s: string, tz: Tz): number | null {
  const m = s.trim().match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,6}))?)?/);
  if (!m) return null;
  const [, y, mo, d, h, mi, se, frac] = m;
  const ms = frac ? Number(frac.padEnd(3, '0').slice(0, 3)) : 0;
  // Date rolls impossible values over (month 13, day 45, 99:99): refuse them instead of guessing another time
  if (+mo < 1 || +mo > 12 || +d < 1 || +d > new Date(Date.UTC(+y, +mo, 0)).getUTCDate() || +h > 23 || +mi > 59 || +(se ?? 0) > 59) return null;
  const t = tz === 'utc'
    ? Date.UTC(+y, +mo - 1, +d, +h, +mi, +(se ?? 0), ms)
    : new Date(+y, +mo - 1, +d, +h, +mi, +(se ?? 0), ms).getTime();
  return t * 1000;
}

export function fmtDur(us: number): string {
  const s = Math.abs(us) / 1e6;
  if (s < 1) return `${(us / 1000).toFixed(0)} ms`;
  if (s < 120) return `${(us / 1e6).toFixed(1)} s`;
  if (s < 7200) return `${(us / 6e7).toFixed(1)} min`;
  if (s < 172800) return `${(us / 3.6e9).toFixed(1)} h`;
  return `${(us / 8.64e10).toFixed(1)} days`;
}

/** JSON text from the backend that may also be plain text (older or imported records): the value, or `fallback`. */
export function jsonOr<T>(s: unknown, fallback: T): T {
  if (typeof s !== 'string') return (s ?? fallback) as T;
  try {
    return JSON.parse(s) as T;
  } catch {
    return fallback;
  }
}
export function fmtNum(n: number | null | undefined): string {
  return (n ?? 0).toLocaleString('en-US');
}
export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1 << 20) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1 << 30) return `${(n / (1 << 20)).toFixed(1)} MB`;
  return `${(n / (1 << 30)).toFixed(2)} GB`;
}
export function parseJsonArr(s: unknown): string[] {
  if (Array.isArray(s)) return s as string[];
  try {
    const v = JSON.parse(String(s ?? '[]'));
    return Array.isArray(v) ? v : [];
  } catch {
    return [];
  }
}
/** Hayabusa writes ATT&CK tactics as abbreviations (config/mitre_tactics.txt); defense-evasion maps to Stealth. */
export const TACTICS: Record<string, string> = {
  Recon: 'Reconnaissance', ResDev: 'Resource Development', InitAccess: 'Initial Access', Exec: 'Execution', Persis: 'Persistence',
  PrivEsc: 'Privilege Escalation', Stealth: 'Stealth (incl. Defense Evasion)', DefImpair: 'Defense Impairment', CredAccess: 'Credential Access',
  Disc: 'Discovery', LatMov: 'Lateral Movement', Collect: 'Collection', C2: 'Command and Control', Exfil: 'Exfiltration', Impact: 'Impact',
};
export const tacticName = (t: string) => TACTICS[t] ?? t;

/** Hayabusa Details (JSON object) as "Field: value ¦ Field: value". */
export function detailsText(s: unknown): string {
  let v: any = s;
  if (typeof s === 'string') {
    try {
      v = JSON.parse(s);
    } catch {
      return s;
    }
  }
  if (v && typeof v === 'object' && !Array.isArray(v)) {
    return Object.entries(v)
      .filter(([, x]) => x !== '' && x !== '-' && x !== null)
      .map(([k, x]) => `${k}: ${typeof x === 'object' ? JSON.stringify(x) : x}`)
      .join(' ¦ ');
  }
  return v === null || v === undefined ? '' : String(v);
}
/**
 * The malware name of an antivirus detection (Exploit:Script/IISNemes.A!gen), else ''. Hayabusa's Details call it
 * Threat, the event itself "Threat Name".
 */
export function threatName(details: unknown, allFields?: unknown): string {
  const pick = (v: unknown, keys: string[]): string => {
    const o = typeof v === 'string' ? jsonOr<any>(v, null) : (v as any);
    for (const k of keys) {
      const t = typeof o?.[k] === 'string' ? o[k].trim() : '';
      if (t && t !== '-' && t !== 'n/a') return t;
    }
    return '';
  };
  return pick(allFields, ['Threat Name', 'ThreatName']) || pick(details, ['Threat', 'ThreatName', 'Threat Name']);
}
export function clip(s: string, n: number) {
  return s && s.length > n ? s.slice(0, n) + '…' : s ?? '';
}

// Protocol identity on network views: fixed categorical order (validated palette; never by rank).
export const PROTO_ORDER = ['RDP', 'SMB', 'Network logon', 'NTLM', 'Kerberos', 'WinRM', 'Explicit credentials'];
const PROTO_LIGHT = ['#2a78d6', '#eb6834', '#1baf7a', '#eda100', '#e87ba4', '#008300', '#6250d6'];
const PROTO_DARK = ['#3987e5', '#d95926', '#199e70', '#c98500', '#d55181', '#0ca30c', '#9085e9'];
export const PROTO_OTHER = '#8b95a7';
export function protoColor(p: string | null | undefined, theme: 'dark' | 'light' = 'dark'): string {
  const i = PROTO_ORDER.indexOf(String(p ?? ''));
  if (i < 0) return PROTO_OTHER;
  return (theme === 'dark' ? PROTO_DARK : PROTO_LIGHT)[i];
}

/** Where a detection came from. Hayabusa built-in rules vs everything the analyst added. */
export const SOURCE_LABEL: Record<string, string> = {
  hayabusa: 'Hayabusa rules',
  'soc-tool': 'Hayabusa GUI correlation',
  pack: 'Community Sigma pack',
  custom: 'Your Sigma rules',
  ioc: 'IOC list',
  anomaly: 'Baseline anomaly',
};
export function sourceLabel(s: string | null | undefined, name?: string | null): string {
  const b = SOURCE_LABEL[String(s ?? '')] ?? String(s ?? '');
  return name && s !== 'hayabusa' ? `${b}: ${name}` : b;
}

export function fmtDay(us: number | null | undefined, tz: Tz): string {
  return fmtTs(us, tz, false).slice(0, 10);
}
export function fmtEta(s: number | null | undefined): string {
  if (s === null || s === undefined || !isFinite(s)) return 'estimating…';
  if (s < 60) return `${Math.max(1, Math.round(s))} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
  return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
}

/** 1234 -> 1.2k, 61346 -> 61k, 1500000 -> 1.5M */
export function fmtCompact(n: number | null | undefined): string {
  const v = Number(n ?? 0);
  if (v < 1000) return String(v);
  if (v < 10000) return (v / 1000).toFixed(1).replace(/\.0$/, '') + 'k';
  if (v < 1e6) return Math.round(v / 1000) + 'k';
  return (v / 1e6).toFixed(1).replace(/\.0$/, '') + 'M';
}

/** The fields of a raw EVTX event (System basics, then EventData / UserData leaves) as name -> text. */
export function eventFields(raw: any): Record<string, string> {
  const out: Record<string, string> = {};
  const ev = raw?.Event ?? raw;
  if (!ev || typeof ev !== 'object') return out;
  const txt = (v: any): string => (v === null || v === undefined ? '' : typeof v === 'object' ? (v['#text'] !== undefined ? String(v['#text']) : '') : String(v));
  const sys = ev.System;
  if (sys) {
    out.EventID = txt(sys.EventID);
    out.Channel = txt(sys.Channel);
    out.Computer = txt(sys.Computer);
  }
  const walk = (o: any, parent: string) => {
    for (const [k, v] of Object.entries(o ?? {})) {
      if (k === '#attributes' || k === 'xmlns') continue;
      const name = k === '#text' ? parent : k;
      if (v !== null && typeof v === 'object' && !Array.isArray(v)) walk(v, name);
      else if (Array.isArray(v)) out[name] = v.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ');
      else if (v !== null && v !== undefined && v !== '' && v !== '-') out[name] = String(v);
    }
  };
  walk(ev.EventData, 'EventData');
  walk(ev.UserData, 'UserData');
  return out;
}

/** "k: v" pairs of a Hayabusa details object / JSON string, in its own order. */
export function detailPairs(s: unknown): [string, string][] {
  let o: any = s;
  if (typeof s === 'string') {
    try {
      o = JSON.parse(s);
    } catch {
      return s ? [['Details', s]] : [];
    }
  }
  if (!o || typeof o !== 'object') return [];
  return Object.entries(o)
    .filter(([, v]) => v !== '' && v !== '-' && v !== 'n/a' && v !== null)
    .map(([k, v]) => [k, typeof v === 'object' ? JSON.stringify(v) : String(v)]);
}

/** Short text of a search filter, e.g. "NOT Image contains mimikatz". */
export function filterText(f: { field: string; op: string; value: string; values?: string[]; negate: boolean }): string {
  const v = (x: string) => (x.length > 60 ? x.slice(0, 59) + '…' : x);
  switch (f.op) {
    case 'exists': return `${f.field} ${f.negate ? 'does not exist' : 'exists'}`;
    case 'contains': return `${f.field} ${f.negate ? 'does not contain' : 'contains'} ${v(f.value)}`;
    case 'one_of': return `${f.field} ${f.negate ? 'is none of' : 'is one of'} ${v((f.values ?? []).join(', '))}`;
    case 'between': return `${f.field} ${f.negate ? 'not between' : 'between'} ${f.values?.[0] || '…'} and ${f.values?.[1] || '…'}`;
    default: return `${f.field} ${f.negate ? 'is not' : 'is'} ${v(f.value)}`;
  }
}


// ---------- attack phases (marking) ----------

export interface Phase {
  name: string;
  /** colour on light surfaces */
  color: string;
  /** colour on dark surfaces (defaults to `color`) */
  dark?: string;
  custom?: boolean;
}

/** Default phases in kill-chain order. Colours validated (dataviz validator, adjacent pairs, both themes):
 * Initial Access is red as requested; every entry also shows its phase name, so colour is never alone. */
export const DEFAULT_PHASES: Phase[] = [
  { name: 'Initial Access', color: '#ec4647', dark: '#eb6263' },
  { name: 'Execution', color: '#257de0', dark: '#338ced' },
  { name: 'Persistence', color: '#f47230', dark: '#e76624' },
  { name: 'Privilege Escalation', color: '#00b894', dark: '#00a888' },
  { name: 'Defense Evasion', color: '#f2a600', dark: '#d28e05' },
  { name: 'Credential Access', color: '#ee7fac', dark: '#e24d8b' },
  { name: 'Discovery', color: '#008a17', dark: '#0aac23' },
  { name: 'Lateral Movement', color: '#6a4ce2', dark: '#9887ef' },
  { name: 'Collection', color: '#d08a00', dark: '#c98a10' },
  { name: 'C2', color: '#0a8f9e', dark: '#119fae' },
  { name: 'Exfiltration', color: '#a83cc9', dark: '#b56ee6' },
  { name: 'Impact', color: '#5d8f00', dark: '#74ad12' },
  { name: 'Post-Exploitation', color: '#2f6fd6', dark: '#5b8ff0' },
];
export const NO_PHASE_COLOR = { light: '#7d8899', dark: '#8b95a7' };

/** Hayabusa tactic abbreviation (or ATT&CK name) -> suggested phase. A suggestion only: never applied without a click. */
const TACTIC_PHASE: Record<string, string> = {
  initaccess: 'Initial Access', 'initial access': 'Initial Access',
  exec: 'Execution', execution: 'Execution',
  persis: 'Persistence', persistence: 'Persistence',
  privesc: 'Privilege Escalation', 'privilege escalation': 'Privilege Escalation',
  evas: 'Defense Evasion', stealth: 'Defense Evasion', defimpair: 'Defense Evasion', 'defense evasion': 'Defense Evasion',
  credaccess: 'Credential Access', 'credential access': 'Credential Access',
  disc: 'Discovery', discovery: 'Discovery',
  latmov: 'Lateral Movement', 'lateral movement': 'Lateral Movement',
  collect: 'Collection', collection: 'Collection',
  c2: 'C2', 'command and control': 'C2', commandandcontrol: 'C2',
  exfil: 'Exfiltration', exfiltration: 'Exfiltration',
  impact: 'Impact',
};
/** Phases suggested by a detection's MitreTactics, in kill-chain order, without duplicates. */
export function suggestPhases(tactics: unknown, phases: Phase[]): string[] {
  const list = parseJsonArr(tactics);
  const names = new Set<string>();
  for (const t of list) {
    const p = TACTIC_PHASE[String(t).toLowerCase()];
    if (p) names.add(p);
  }
  const order = phases.map((p) => p.name);
  return [...names].sort((a, b) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99));
}

export function phaseColor(name: string | null | undefined, phases: Phase[], theme: 'dark' | 'light'): string {
  const p = phases.find((x) => x.name === name);
  if (!p) return theme === 'dark' ? NO_PHASE_COLOR.dark : NO_PHASE_COLOR.light;
  return theme === 'dark' ? p.dark ?? p.color : p.color;
}

/** Text colour with enough contrast on a fill (white, or near-black on light fills such as yellow). */
export function inkOn(hex: string): string {
  const m = /^#?([0-9a-f]{6})$/i.exec(hex.trim());
  if (!m) return '#ffffff';
  const n = parseInt(m[1], 16);
  const lin = (c: number) => { const v = c / 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
  const L = 0.2126 * lin((n >> 16) & 255) + 0.7152 * lin((n >> 8) & 255) + 0.0722 * lin(n & 255);
  // contrast with white vs with near-black (#111111, L ~ 0.0056)
  return (1.05) / (L + 0.05) >= (L + 0.05) / 0.0556 ? '#ffffff' : '#111111';
}

export const VERDICTS: { id: string; label: string; icon: string; cls: string }[] = [
  { id: 'malicious', label: 'Malicious', icon: '✖', cls: 'v-mal' },
  { id: 'suspicious', label: 'Suspicious', icon: '!', cls: 'v-sus' },
  { id: 'benign', label: 'Benign', icon: '✓', cls: 'v-ben' },
  { id: 'false positive', label: 'False positive', icon: '○', cls: 'v-fp' },
];
export const verdictOf = (id: string | null | undefined) => VERDICTS.find((v) => v.id === id);

/** Minutes east of UTC of the display zone (for typed dates without a zone). */
export const tzOffsetMin = (tz: Tz) => (tz === 'utc' ? 0 : -new Date().getTimezoneOffset());
