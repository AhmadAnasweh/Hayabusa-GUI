// Helpers of the Search page (Discover): reading a field of a detection, cell text, match highlighting, and a
// small lexer of the query languages for colouring and autocomplete (the server parses for real).
import { inv } from './state.svelte';

export interface Field {
  name: string;
  type: 'string' | 'number' | 'date' | 'mark';
  source: 'hayabusa' | 'event' | 'mark';
  multi?: boolean;
  help?: string;
  sortable?: boolean;
  aggregatable?: boolean;
}

export const CORE_ORDER = ['Timestamp', 'Level', 'RuleTitle', 'Computer', 'Host', 'Channel', 'EventID', 'RecordID', 'MitreTactics', 'MitreTags', 'Details', 'Provider', 'RuleFile', 'RuleID', 'EvtxFile', 'OtherTags', 'RuleAuthor', 'Status', 'Source'];

/** The value of a field of a detection row (Hayabusa column, mark, or event field from Details / AllFieldInfo). */
export function fieldValue(row: any, f: string): unknown {
  if (!row) return undefined;
  switch (f) {
    case 'Phase': return inv.marks[row.id]?.phase ?? row.mark?.phase ?? null;
    case 'Verdict': return inv.marks[row.id]?.verdict ?? row.mark?.verdict ?? null;
    case 'Note': return inv.marks[row.id]?.note ?? row.mark?.note ?? null;
    case 'OnTimeline': return (inv.marks[row.id]?.on_timeline ?? 0) > 0;
  }
  if (f in row && f !== 'mark') return row[f];
  const af = row.AllFieldInfo ?? {};
  if (f in af) return af[f];
  const d = row.Details ?? {};
  if (f in d) return d[f];
  return undefined;
}

export function cellText(v: unknown): string {
  if (v === null || v === undefined) return '';
  if (Array.isArray(v)) return v.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ');
  if (typeof v === 'object') {
    return Object.entries(v as Record<string, unknown>)
      .filter(([, x]) => x !== '' && x !== '-' && x !== null && x !== 'n/a')
      .map(([k, x]) => `${k}: ${typeof x === 'object' ? JSON.stringify(x) : x}`)
      .join(' ¦ ');
  }
  return String(v);
}

/** Highlight terms (from the server) as one case-insensitive regex per field (null field = everywhere). */
export function highlighter(terms: { field: string | null; value: { kind: string; text: string } }[]): (field: string, text: string) => { t: string; hit: boolean }[] {
  const res: { field: string | null; re: RegExp }[] = [];
  const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  for (const t of terms ?? []) {
    const v = t.value?.text ?? '';
    if (!v || v === '*') continue;
    let src: string;
    if (t.value.kind === 'wildcard') src = v.split('*').filter(Boolean).map(esc).join('.*?');
    else if (t.value.kind === 'regex') src = v;
    else src = esc(v);
    if (!src) continue;
    try {
      res.push({ field: t.field ? t.field.toLowerCase() : null, re: new RegExp(src, 'gi') });
    } catch {
      /* an invalid regex highlights nothing */
    }
  }
  return (field, text) => {
    if (!res.length || !text) return [{ t: text, hit: false }];
    const ranges: [number, number][] = [];
    for (const r of res) {
      if (r.field && r.field !== field.toLowerCase() && !(r.field === 'host' && field === 'Computer')) continue;
      r.re.lastIndex = 0;
      let m: RegExpExecArray | null;
      let guard = 0;
      while ((m = r.re.exec(text)) && guard++ < 50) {
        if (m[0].length === 0) { r.re.lastIndex++; continue; }
        ranges.push([m.index, m.index + m[0].length]);
      }
    }
    if (!ranges.length) return [{ t: text, hit: false }];
    ranges.sort((a, b) => a[0] - b[0]);
    const out: { t: string; hit: boolean }[] = [];
    let pos = 0;
    for (const [a, b] of ranges) {
      if (b <= pos) continue;
      const s = Math.max(a, pos);
      if (s > pos) out.push({ t: text.slice(pos, s), hit: false });
      out.push({ t: text.slice(s, b), hit: true });
      pos = b;
    }
    if (pos < text.length) out.push({ t: text.slice(pos), hit: false });
    return out;
  };
}

// ---------------------------------------------------------------- query lexer (colours, autocomplete context)

export type TokKind = 'field' | 'op' | 'str' | 'val' | 'word' | 'paren' | 'ws' | 'cmp' | 'wild' | 'colon';
export interface Tok { kind: TokKind; text: string; start: number; end: number }

export function lex(q: string, lang: 'kql' | 'lucene'): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  const kw = (w: string) => (lang === 'kql' ? /^(and|or|not)$/i.test(w) : /^(AND|OR|NOT|TO)$/.test(w));
  while (i < q.length) {
    const c = q[i];
    const start = i;
    if (/\s/.test(c)) {
      while (i < q.length && /\s/.test(q[i])) i++;
      out.push({ kind: 'ws', text: q.slice(start, i), start, end: i });
    } else if (c === '"') {
      i++;
      while (i < q.length && q[i] !== '"') { if (q[i] === '\\' && q[i + 1] === '"') i++; i++; }
      if (i < q.length) i++;
      out.push({ kind: 'str', text: q.slice(start, i), start, end: i });
    } else if (c === '(' || c === ')' || (lang === 'lucene' && '[]{}'.includes(c))) {
      i++;
      out.push({ kind: 'paren', text: c, start, end: i });
    } else if (c === ':') {
      i++;
      out.push({ kind: 'colon', text: c, start, end: i });
    } else if (c === '<' || c === '>') {
      i++;
      if (q[i] === '=') i++;
      out.push({ kind: 'cmp', text: q.slice(start, i), start, end: i });
    } else if (lang === 'lucene' && (q.startsWith('&&', i) || q.startsWith('||', i))) {
      i += 2;
      out.push({ kind: 'op', text: q.slice(start, i), start, end: i });
    } else {
      while (i < q.length && !/[\s():"<>]/.test(q[i]) && !(lang === 'lucene' && '[]{}'.includes(q[i]))) {
        if (q[i] === '\\' && i + 1 < q.length) i++;
        i++;
      }
      const w = q.slice(start, i);
      const next = q[i];
      let kind: TokKind = 'word';
      if (kw(w)) kind = 'op';
      else if (next === ':' || next === '<' || next === '>' || /^\s*[<>]/.test(q.slice(i))) kind = 'field';
      else if (/[*?]/.test(w)) kind = 'wild';
      out.push({ kind, text: w, start, end: i });
    }
  }
  // a word right after a colon or comparison is a value
  for (let k = 0; k < out.length; k++) {
    const t = out[k];
    if (t.kind !== 'word' && t.kind !== 'wild') continue;
    let j = k - 1;
    while (j >= 0 && out[j].kind === 'ws') j--;
    if (j >= 0 && (out[j].kind === 'colon' || out[j].kind === 'cmp')) t.kind = t.kind === 'wild' ? 'wild' : 'val';
  }
  return out;
}

/** What to suggest at the cursor: a field name, or a value of a field (with the prefix typed so far). */
export function completionContext(q: string, cursor: number, lang: 'kql' | 'lucene'): { kind: 'field' | 'value' | 'op' | 'none'; prefix: string; field?: string; from: number; to: number; afterTerm?: boolean } {
  const toks = lex(q.slice(0, cursor), lang);
  const last = toks[toks.length - 1];
  if (!last) return { kind: 'field', prefix: '', from: cursor, to: cursor };
  const prevNonWs = (k: number) => { let j = k; while (j >= 0 && toks[j].kind === 'ws') j--; return j; };
  if (last.kind === 'ws') {
    const j = prevNonWs(toks.length - 1);
    const p = toks[j];
    if (p && (p.kind === 'colon' || p.kind === 'cmp')) {
      const f = toks[prevNonWs(j - 1)];
      return { kind: 'value', prefix: '', field: f?.text, from: cursor, to: cursor };
    }
    // after a complete term: an operator or the next field
    if (p && (p.kind === 'val' || p.kind === 'str' || p.kind === 'word' || p.kind === 'wild' || (p.kind === 'paren' && p.text === ')'))) return { kind: 'op', prefix: '', from: cursor, to: cursor };
    return { kind: 'field', prefix: '', from: cursor, to: cursor };
  }
  if (last.kind === 'colon' || last.kind === 'cmp') {
    const f = toks[prevNonWs(toks.length - 2)];
    return { kind: 'value', prefix: '', field: f?.text, from: cursor, to: cursor };
  }
  if (last.kind === 'val' || (last.kind === 'str' && toks.length > 1) || last.kind === 'wild') {
    const j = prevNonWs(toks.length - 2);
    if (j >= 0 && (toks[j].kind === 'colon' || toks[j].kind === 'cmp')) {
      const f = toks[prevNonWs(j - 1)];
      return { kind: 'value', prefix: last.text.replace(/^"/, '').replace(/"$/, ''), field: f?.text, from: last.start, to: cursor };
    }
  }
  if (last.kind === 'word' || last.kind === 'field' || last.kind === 'op') {
    // "Level:crit a|": the start of an operator as well as of a field name
    const j = prevNonWs(toks.length - 2);
    const p = toks[j];
    const afterTerm = j < toks.length - 2 && !!p && (p.kind === 'val' || p.kind === 'str' || p.kind === 'word' || p.kind === 'wild' || (p.kind === 'paren' && p.text === ')'));
    return { kind: 'field', prefix: last.text, from: last.start, to: cursor, afterTerm };
  }
  return { kind: 'none', prefix: '', from: cursor, to: cursor };
}

/** A value as it must be written in a query (quoted when it has spaces or special characters). */
export function quoteValue(v: string): string {
  if (/^[\w.@$-]+$/.test(v) && !/^(and|or|not)$/i.test(v)) return v;
  return `"${v.replace(/\\(?=")/g, '\\\\').replace(/"/g, '\\"')}"`;
}

export const TYPE_ICON: Record<string, string> = { string: 't', number: '#', date: '◷', mark: '★' };
