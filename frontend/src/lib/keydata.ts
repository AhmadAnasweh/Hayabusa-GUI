// What a detection is about, taken from the fields of its event: the command, the process, the user, the addresses, the
// file or registry key. The detail panel shows this first; what describes the rule comes last.
import { jsonOr } from './format';

export type Kind = 'command' | 'script' | 'process' | 'parent' | 'user' | 'network' | 'object' | 'threat' | 'logon' | 'other';
export interface KeyFact {
  kind: Kind;
  label: string;
  value: string;
  /** a second, quieter line (the meaning of a code, the path of a program) */
  sub?: string;
  /** the field a filter on this value uses */
  field: string;
  raw: string;
}

const EMPTY = /^(-|n\/a|null|\(null\)|%%1793|0x0|::|0\.0\.0\.0|)$/i;
const text = (v: unknown): string => (v === null || v === undefined ? '' : Array.isArray(v) ? v.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join('\n') : typeof v === 'object' ? JSON.stringify(v, null, 1) : String(v)).trim();
export const LOGON_TYPES: Record<string, string> = { '0': 'system start', '2': 'interactive (at the keyboard)', '3': 'network (shares, remote management)', '4': 'batch (scheduled task)', '5': 'service', '7': 'unlock', '8': 'network, clear-text password', '9': 'new credentials (runas /netonly)', '10': 'remote desktop (RDP)', '11': 'cached credentials', '12': 'cached remote desktop', '13': 'cached unlock' };
const LOGON_STATUS: Record<string, string> = { '0xc0000064': 'no such user', '0xc000006a': 'wrong password', '0xc000006d': 'wrong user name or password', '0xc000006e': 'account restriction', '0xc000006f': 'outside the allowed hours', '0xc0000070': 'not allowed from this computer', '0xc0000071': 'password expired', '0xc0000072': 'account disabled', '0xc0000193': 'account expired', '0xc0000224': 'password must be changed', '0xc0000234': 'account locked', '0xc000015b': 'logon type not granted' };
/** What Hayabusa writes instead of the code of a failed logon (its config\data_mapping\Security_4625_FailedLogon.yaml). */
const LOGON_TEXT: Record<string, string> = {
  'UNKNOWN USER': 'no such user', 'WRONG PW': 'wrong password', 'BAD USER OR PW': 'wrong user name or password', 'ACCOUNT RESTRICTION POLICY PREVENTED LOGON': 'account restriction', 'OUTSIDE AUTHORIZED HOURS': 'outside the allowed hours',
  'UNAUTHORIZED COMPUTER': 'not allowed from this computer', 'PW EXPIRED': 'password expired', 'ACCOUNT DISABLED': 'account disabled', 'ACCOUNT EXPIRED': 'account expired', 'USER REQUIRED TO CHANGE PASSWORD': 'password must be changed',
  'ACCOUNT LOCKED': 'account locked', 'ACCOUNT LOCKOUT': 'account locked', 'NO LOGON RIGHT': 'logon type not granted', 'USER NOT GRANTED REQUESTED LOGON TYPE': 'logon type not granted', 'NO LOGON SERVER': 'no logon server could be reached',
  'CLOCK OUT OF SYNC WITH DC': 'clock out of step with the domain controller',
};
/** Result codes of Kerberos (events 4768, 4769, 4771). */
const KERBEROS: Record<string, string> = { '0x6': 'no such user', '0x7': 'no such service', '0x12': 'account disabled, locked or expired', '0x17': 'password expired', '0x18': 'wrong password', '0x20': 'ticket expired', '0x25': 'clocks too far apart' };
/** Why a logon failed: the field that says it, and what it means. */
function whyFailed(f: Map<string, string>, eventId?: number | null): [string, string] | null {
  for (const k of ['SubStatus', 'Status', 'FailureReason']) {
    const v = f.get(k);
    if (!v || /^(success|0x0+)$/i.test(v)) continue;
    const known = LOGON_STATUS[v.toLowerCase()] ?? LOGON_TEXT[v.toUpperCase()] ?? (eventId === 4768 || eventId === 4769 || eventId === 4771 ? KERBEROS[v.toLowerCase()] : undefined);
    if (known) return [k, known];
  }
  return null;
}
export const baseName = (p: string) => p.replace(/^"|"$/g, '').split(/[\\/]/).pop() ?? p;

/** Every field of the event by name: Hayabusa's AllFieldInfo, its Details, and the raw event where they are silent. */
export function allFields(hayabusa: unknown, details: unknown, raw: Record<string, string>): Map<string, string> {
  const m = new Map<string, string>();
  const add = (o: unknown) => {
    const v = typeof o === 'string' ? jsonOr<any>(o, null) : (o as any);
    if (!v || typeof v !== 'object') return;
    for (const [k, x] of Object.entries(v)) {
      const t = text(x);
      if (!EMPTY.test(t) && !m.has(k)) m.set(k, t);
    }
  };
  add(hayabusa);
  add(raw);
  add(details);
  return m;
}

/** The facts an analyst reads first, in the order they are read. */
export function keyFacts(f: Map<string, string>, eventId?: number | null): KeyFact[] {
  const out: KeyFact[] = [];
  const used = new Set<string>();
  const get = (...names: string[]): [string, string] | null => {
    for (const n of names) {
      const v = f.get(n);
      if (v) return [n, v];
    }
    return null;
  };
  const put = (kind: Kind, label: string, hit: [string, string] | null, sub?: string, shown?: string) => {
    if (!hit || used.has(hit[0])) return;
    // the same value under another name says nothing new
    if (out.some((o) => o.value === (shown ?? hit[1]) && o.kind !== 'user')) return;
    used.add(hit[0]);
    out.push({ kind, label, value: shown ?? hit[1], sub, field: hit[0], raw: hit[1] });
  };
  const account = (name: string, domain: string): [string, string, string] | null => {
    const u = f.get(name);
    if (!u) return null;
    const d = f.get(domain);
    return [name, u, d && !u.includes('\\') ? `${d}\\${u}` : u];
  };
  const user = (label: string, a: [string, string, string] | null, sub?: string) => a && put('user', label, [a[0], a[1]], sub, a[2]);

  put('threat', 'Threat found', get('Threat Name', 'ThreatName', 'Threat'));
  // what was run
  put('command', 'Command line', get('CommandLine', 'ProcessCommandLine', 'Cmdline', 'Process Command Line', 'Command', 'HostApplication'));
  put('script', 'Script', get('ScriptBlockText', 'ScriptBlock', 'Payload'));
  const img = get('Image', 'NewProcessName', 'Proc', 'SourceImage', 'SrcProc', 'ProcessName', 'Process Name', 'Application', 'NewProcess');
  if (img) put('process', 'Program', img, img[1] !== baseName(img[1]) ? img[1] : undefined, baseName(img[1]));
  const target = get('TargetImage', 'TgtProc');
  if (target) put('process', 'Acts on program', target, target[1] !== baseName(target[1]) ? target[1] : undefined, baseName(target[1]));
  const pcmd = get('ParentCommandLine', 'ParentCmdline');
  const par = get('ParentImage', 'ParentProcessName', 'ParentProc');
  if (pcmd) put('parent', 'Started by', pcmd);
  else if (par) put('parent', 'Started by', par, par[1] !== baseName(par[1]) ? par[1] : undefined, baseName(par[1]));
  // services, tasks, registry, files, shares, names
  const service = get('ServiceName', 'Svc') ?? (eventId && eventId >= 7000 && eventId <= 7050 ? get('param1') : null);
  put('object', 'Service', service);
  put('command', 'Service runs', get('ImagePath', 'ServiceFileName') ?? (service ? get('Path') : null));
  put('object', 'Scheduled task', get('TaskName', 'Task Name'));
  put('script', 'Task definition', get('TaskContent', 'TaskContentNew'));
  put('object', 'Registry key', get('TargetObject', 'TgtObj', 'RegKey'));
  // 4656 to 4663 and 4674: the type of the object says what its name is
  const type = f.get('ObjectType') ?? f.get('ObjType') ?? '';
  const object = get('ObjectName', 'ObjName');
  const OBJECT: Record<string, string> = { Key: 'Registry key', File: 'File', 'SERVICE OBJECT': 'Service' };
  if (object && type === 'Process') put('process', 'Acts on program', object, object[1] !== baseName(object[1]) ? object[1] : undefined, baseName(object[1]));
  else put('object', OBJECT[type] ?? 'Object', object);
  if (type !== 'Process' && !OBJECT[type]) put('object', 'Object type', get('ObjectType', 'ObjType'));
  put('object', eventId === 13 || f.has('TargetObject') ? 'New value' : 'Details', get('Details', 'NewValue'));
  put('object', 'File', get('TargetFilename', 'TgtFile', 'FileName', 'Filename'));
  put('object', 'Module loaded', get('ImageLoaded'));
  put('object', 'Share', get('ShareName'));
  put('object', 'File on the share', get('RelativeTargetName'));
  // what a path is depends on the event: a file on a share, the script of a script block, what an antivirus found
  put('object', f.has('ShareName') ? 'File on the share' : f.has('ScriptBlockText') || f.has('ScriptBlock') ? 'Script file' : out.some((o) => o.kind === 'threat') ? 'Infected file' : 'File', get('Path'));
  put('object', 'Named pipe', get('PipeName'));
  const query = get('QueryName', 'Query');
  put('object', query && /^\W*select\s/i.test(query[1]) ? 'WMI query' : 'DNS name', query);
  put('object', 'WMI filter', get('Filter'));
  put('object', 'WMI consumer', get('Consumer'));
  put('object', 'Access', get('GrantedAccess'));
  put('object', 'Group', get('TgtGrp'));
  // who
  user(f.has('SubjectUserName') ? 'Target account' : 'User', account('TargetUserName', 'TargetDomainName'));
  user('User', account('User', ''));
  user('Done by', account('SubjectUserName', 'SubjectDomainName'));
  user('User', account('AccountName', 'AccountDomain'));
  user('User', account('Detection User', ''));
  user('User', account('TgtUser', ''));
  user('User', account('SrcUser', ''));
  put('user', 'Member', get('MemberName', 'MemberSid'));
  // logons
  // "Type" is a logon type only in the short details of a logon ("3 - NETWORK"); other events call other things so
  const lt = get('LogonType') ?? (eventId === 4624 || eventId === 4625 || / - /.test(f.get('Type') ?? '') ? get('Type') : null);
  if (lt && LOGON_TYPES[lt[1].split(' ')[0]]) put('logon', 'Logon type', lt, undefined, `${lt[1].split(' ')[0]}: ${LOGON_TYPES[lt[1].split(' ')[0]]}`);
  const why = whyFailed(f, eventId);
  if (why) put('logon', 'Failed because', [why[0], f.get(why[0])!], undefined, why[1]);
  // where from, where to
  const end = (ip: [string, string] | null, port: string | undefined, host: string | undefined) => (ip ? `${ip[1]}${port && port !== '0' && !EMPTY.test(port) ? `:${port}` : ''}${host && host !== ip[1] ? `  (${host})` : ''}` : '');
  const src = get('IpAddress', 'SourceIp', 'SrcIP', 'SourceAddress', 'ClientAddress', 'Client Address', 'Address');
  if (src) put('network', 'From', src, undefined, end(src, f.get('IpPort') ?? f.get('SourcePort') ?? f.get('SrcPort'), f.get('SourceHostname') ?? f.get('WorkstationName')));
  else put('network', 'From computer', get('WorkstationName', 'Workstation', 'SrcComp'));
  const dst = get('DestinationIp', 'TgtIP', 'DestAddress');
  if (dst) put('network', 'To', dst, undefined, end(dst, f.get('DestinationPort') ?? f.get('DestPort') ?? f.get('TgtPort'), f.get('DestinationHostname')));
  put('network', 'To server', get('TargetServerName', 'TgtSvr'));
  put('object', 'Hashes', get('Hashes', 'Hash'));
  // nothing with a name of its own: the first value the event carries, under the name it has there
  if (!out.length) put('other', 'param1', get('param1'));
  return out;
}

/** The one thing a list row should say about a detection beside its rule: the command, else script, file, address, user. */
export function brief(details: unknown, hayabusa?: unknown): string {
  const facts = keyFacts(allFields(details, hayabusa, {}));
  const f = facts.find((x) => x.kind === 'command' || x.kind === 'script') ?? facts.find((x) => x.kind === 'object') ?? facts.find((x) => x.kind === 'network') ?? facts.find((x) => x.kind === 'process') ?? facts.find((x) => x.kind === 'user');
  return f ? f.value.replace(/\s+/g, ' ') : '';
}

/** The parts of a value that a rule's condition names, for highlighting. */
export function ruleWords(ruleFields: any[] | undefined): string[] {
  const words = new Set<string>();
  for (const r of ruleFields ?? []) {
    const mods: string[] = r.rule_condition?.modifiers ?? [];
    if (mods.some((m) => /^(re|cidr|base64|base64offset|wide|exists|gt|gte|lt|lte)$/.test(m))) continue;
    // a filter ("not ...") names what the rule leaves out, not what it found
    if (/^(filter|exclu|fp|legit|not)/i.test(r.rule_condition?.selection ?? '')) continue;
    for (const v of [r.rule_condition?.values].flat(3)) {
      const w = String(v ?? '').replace(/^\*+|\*+$/g, '').trim();
      if (w.length >= 3 && !/^\d{1,5}$/.test(w)) words.add(w);
    }
  }
  return [...words].sort((a, b) => b.length - a.length);
}
/** A value cut into plain and highlighted pieces. */
export function markWords(s: string, words: string[]): { t: string; hit: boolean }[] {
  const low = s.toLowerCase();
  const on = new Uint8Array(s.length);
  for (const w of words) {
    const lw = w.toLowerCase();
    for (let i = low.indexOf(lw); i >= 0; i = low.indexOf(lw, i + 1)) on.fill(1, i, i + lw.length);
  }
  const out: { t: string; hit: boolean }[] = [];
  for (let i = 0; i < s.length; ) {
    let j = i + 1;
    while (j < s.length && on[j] === on[i]) j++;
    out.push({ t: s.slice(i, j), hit: !!on[i] });
    i = j;
  }
  return out;
}
