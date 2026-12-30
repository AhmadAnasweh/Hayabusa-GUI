<script lang="ts">
  // Query bar of the Search page: KQL (default) or Lucene, coloured as you type, with autocomplete of field names,
  // operators and real values from the case, inline problems ("did you mean ...?") with a one-click fix, the query
  // history, saved searches and one-click presets.
  import HowTo from '../HowTo.svelte';
  import { tick } from 'svelte';
  import { prefs, shared, toast, ask, discover, bumpPopular, tzOffset } from '../../lib/state.svelte';
  import { lex, completionContext, quoteValue, TYPE_ICON } from '../../lib/discover';
  import type { Field } from '../../lib/discover';

  interface Props {
    fields: Field[];
    onsubmit: (q: string) => void;
  }
  let { fields, onsubmit }: Props = $props();

  let draft = $state(shared.search.query);
  let ta: HTMLTextAreaElement | undefined = $state();
  let hl: HTMLDivElement | undefined = $state();
  let sugg: { label: string; insert: string; kind: string; detail?: string; count?: number }[] = $state([]);
  let sel = $state(0);
  let ctx: ReturnType<typeof completionContext> | null = null;
  let problem: { message: string; pos: number; len: number; suggestion?: string | null } | null = $state(null);
  let warnings: { message: string; pos: number; len: number; suggestion?: string }[] = $state([]);
  let menu = $state<'' | 'history' | 'saved'>('');
  let focused = $state(false);

  // the applied query changed elsewhere (another window, a preset, a pivot): show it
  let lastApplied = shared.search.query;
  $effect(() => {
    const q = shared.search.query;
    if (q !== lastApplied) {
      lastApplied = q;
      draft = q;
    }
  });

  const PRESETS: [string, string][] = [
    ['Critical', 'Level:crit'],
    ['High and above', 'Level >= high'],
    ['Lateral movement', 'MitreTactics:*Lateral*'],
    ['RDP logons', 'EventID:4624 and LogonType:10'],
    ['Failed logons', 'EventID:4625'],
    ['New services', 'EventID:(7045 or 4697)'],
    ['PowerShell', 'Channel:*PowerShell* or RuleTitle:*PowerShell*'],
    ['Log cleared', 'EventID:(1102 or 104)'],
    ['Marked by me', 'Phase:* or Verdict:* or OnTimeline:true'],
    ['Not reviewed (high+)', 'Level >= high and not Verdict:*'],
  ];

  const tokens = $derived(lex(draft, shared.search.lang));
  function cls(k: string) {
    return { field: 'f', op: 'o', str: 's', val: 'v', wild: 'w', paren: 'p', cmp: 'c', colon: 'c', word: 't', ws: '' }[k] ?? '';
  }
  /** the overlay: tokens, with the problem range underlined */
  const pieces = $derived.by(() => {
    const out: { t: string; c: string; bad: boolean; warn: boolean }[] = [];
    const bad = problem ? [problem.pos, problem.pos + Math.max(1, problem.len)] : null;
    const warn = warnings.map((w) => [w.pos, w.pos + Math.max(1, w.len)]);
    for (const t of tokens) {
      const inBad = !!bad && t.start < bad[1] && t.end > bad[0];
      const inWarn = warn.some((w) => t.start < w[1] && t.end > w[0]);
      out.push({ t: t.text, c: cls(t.kind), bad: inBad && t.kind !== 'ws', warn: inWarn && t.kind !== 'ws' });
    }
    // a problem at the end (unclosed quote): mark the end
    return out;
  });

  let vt: ReturnType<typeof setTimeout> | undefined;
  let vseq = 0;
  function validate() {
    clearTimeout(vt);
    vt = setTimeout(async () => {
      const my = ++vseq;
      try {
        const r = await discover('discover.validate', { query: draft, lang: shared.search.lang, tz_offset_min: tzOffset() });
        if (my !== vseq) return;
        problem = r.ok ? null : r.error;
        warnings = r.warnings ?? [];
      } catch {
        /* no case */
      }
    }, 220);
  }

  // every completion request has a number: one that answers after Escape, Enter or newer typing is dropped (a late
  // value lookup used to reopen the list after Escape, and Enter then inserted a value instead of searching)
  let acSeq = 0;
  let quiet = false;
  async function complete() {
    if (!ta || quiet) return;
    const my = ++acSeq;
    const cur = ta.selectionStart ?? draft.length;
    ctx = completionContext(draft, cur, shared.search.lang);
    const c = ctx;
    const list: typeof sugg = [];
    if (c.kind === 'field') {
      const p = c.prefix.toLowerCase();
      const popular = (f: Field) => prefs.popular[f.name] ?? 0;
      const fs = fields.filter((f) => f.name.toLowerCase().includes(p)).sort((a, b) => Number(!a.name.toLowerCase().startsWith(p)) - Number(!b.name.toLowerCase().startsWith(p)) || popular(b) - popular(a) || Number(a.source !== 'hayabusa') - Number(b.source !== 'hayabusa') || a.name.localeCompare(b.name));
      // after a complete term the word may be an operator: those first
      if (c.afterTerm && p) {
        const kql = shared.search.lang === 'kql';
        for (const o of ['and', 'or', 'not']) if (o.startsWith(p)) list.push({ label: kql ? o : o.toUpperCase(), insert: `${kql ? o : o.toUpperCase()} `, kind: 'op', detail: o === 'and' ? 'both must match' : o === 'or' ? 'either matches' : 'exclude what follows' });
      }
      for (const f of fs.slice(0, 12)) list.push({ label: f.name, insert: `${f.name}:`, kind: TYPE_ICON[f.type] ?? 't', detail: f.source === 'event' ? 'event field' : f.source === 'mark' ? 'your marks' : 'Hayabusa' });
      if (!c.afterTerm && p && 'not'.startsWith(p) && shared.search.lang === 'kql') list.push({ label: 'not', insert: 'not ', kind: 'op', detail: 'exclude' });
    } else if (c.kind === 'op') {
      const ops = shared.search.lang === 'kql' ? ['and', 'or', 'not'] : ['AND', 'OR', 'NOT'];
      for (const o of ops) list.push({ label: o, insert: `${o} `, kind: 'op', detail: o.toLowerCase() === 'and' ? 'both must match' : o.toLowerCase() === 'or' ? 'either matches' : 'exclude what follows' });
    } else if (c.kind === 'value' && c.field) {
      try {
        const r = await discover('discover.values', { field: c.field, prefix: c.prefix, limit: 12 });
        for (const v of r.values ?? []) list.push({ label: String(v.value), insert: quoteValue(String(v.value)) + ' ', kind: 'v', count: v.count });
        if (!c.prefix) list.unshift({ label: '*', insert: '* ', kind: 'w', detail: 'has any value' });
      } catch {
        /* unknown field: no values */
      }
    }
    if (my !== acSeq) return;
    sugg = focused ? list : [];
    sel = 0;
  }

  function accept(i = sel) {
    const s = sugg[i];
    if (!s || !ctx || !ta) return;
    const before = draft.slice(0, ctx.from);
    const after = draft.slice(ctx.to);
    draft = before + s.insert + after.replace(/^\S*/, (m) => (s.kind === 'v' ? '' : m));
    const pos = (before + s.insert).length;
    sugg = [];
    if (s.kind !== 'v') bumpPopular(s.label);
    tick().then(() => {
      ta?.focus();
      ta?.setSelectionRange(pos, pos);
      validate();
      complete();
    });
  }

  function submit() {
    acSeq++;
    sugg = [];
    lastApplied = draft;
    onsubmit(draft);
    if (draft.trim()) {
      prefs.history = [{ q: draft, lang: shared.search.lang, at: new Date().toISOString() }, ...prefs.history.filter((h) => !(h.q === draft && h.lang === shared.search.lang))].slice(0, 50);
    }
  }

  function key(e: KeyboardEvent) {
    // Escape also cancels a lookup that has not answered yet (the list is not open yet)
    if (e.key === 'Escape') acSeq++;
    if (sugg.length) {
      if (e.key === 'ArrowDown') { sel = (sel + 1) % sugg.length; e.preventDefault(); return; }
      if (e.key === 'ArrowUp') { sel = (sel - 1 + sugg.length) % sugg.length; e.preventDefault(); return; }
      if (e.key === 'Tab' || (e.key === 'Enter' && !e.ctrlKey)) { accept(); e.preventDefault(); return; }
      if (e.key === 'Escape') { sugg = []; e.preventDefault(); e.stopPropagation(); return; }
    }
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      submit();
    }
  }
  function input() {
    validate();
    complete();
    sync();
  }
  function sync() {
    if (hl && ta) {
      hl.scrollTop = ta.scrollTop;
      hl.scrollLeft = ta.scrollLeft;
      ta.style.height = 'auto';
      ta.style.height = Math.min(110, ta.scrollHeight) + 'px';
    }
  }
  function applySuggestion(q: string) {
    // the fix is the whole query: the keyboard goes back to the bar without the suggestion list, so Enter searches
    // (a lookup still on its way, or one started by the focus, used to open the list and Enter then inserted a value)
    draft = q;
    problem = null;
    tick().then(() => {
      quiet = true;
      ta?.focus();
      quiet = false;
      ta?.setSelectionRange(q.length, q.length);
      acSeq++;
      sugg = [];
      sync();
    });
    validate();
  }
  function setLang(l: 'kql' | 'lucene') {
    shared.search.lang = l;
    validate();
  }
  async function saveCurrent() {
    const name = (await ask('Save search', { text: 'The query, filters and columns are saved (in all cases).', placeholder: 'e.g. RDP from outside' }))?.trim();
    if (!name) return;
    prefs.savedSearches = [{ name, query: draft, lang: shared.search.lang, filters: $state.snapshot(shared.search.filters).filter((p) => !p.pinned), columns: shared.search.columns ?? undefined }, ...prefs.savedSearches.filter((s) => s.name !== name)];
    toast(`Saved search "${name}"`, 'ok');
    menu = '';
  }
  function loadSaved(s: (typeof prefs.savedSearches)[number]) {
    shared.search.lang = s.lang as 'kql' | 'lucene';
    shared.search.filters = [...shared.search.filters.filter((p) => p.pinned), ...s.filters];
    if (s.columns) shared.search.columns = s.columns;
    draft = s.query;
    menu = '';
    submit();
  }
  $effect(() => {
    void shared.search.lang; void fields.length;
    validate();
  });
</script>

<div class="qb-wrap">
  <div class="qb-row">
    <div class="lang seg" role="group" aria-label="Query language">
      <button class:on={shared.search.lang === 'kql'} onclick={() => setLang('kql')} title="Kibana Query Language: field:value, and / or / not, wildcards *, ranges (EventID >= 4624), phrases &quot;...&quot;">KQL</button>
      <button class:on={shared.search.lang === 'lucene'} onclick={() => setLang('lucene')} title="Lucene: field:value, AND / OR / NOT, + / -, ranges [a TO b], wildcards * ?, /regex/">Lucene</button>
    </div>
    <div class="qbox" class:bad={!!problem} class:focus={focused}>
      <div class="hl mono" bind:this={hl} aria-hidden="true">{#each pieces as p}<span class="{p.c}" class:bad={p.bad} class:warn={p.warn}>{p.t}</span>{/each}{#if problem && problem.pos >= draft.length}<span class="bad end"> </span>{/if}&#8203;</div>
      <textarea
        bind:this={ta}
        bind:value={draft}
        class="qi mono"
        rows="1"
        spellcheck="false"
        autocomplete="off"
        data-testid="query-input"
        aria-label="Search query ({shared.search.lang === 'kql' ? 'KQL' : 'Lucene'})"
        placeholder={shared.search.lang === 'kql' ? 'Search… e.g. Level:crit   EventID:4624 and LogonType:10   MitreTactics:*Lateral*   "psexec"' : 'Search… e.g. Level:critical AND EventID:[4624 TO 4634] -Computer:dc01'}
        oninput={input}
        onkeydown={key}
        onscroll={sync}
        onfocus={() => { focused = true; complete(); }}
        onblur={() => setTimeout(() => { if (document.activeElement === ta) return; focused = false; sugg = []; }, 150)}
        onclick={complete}
      ></textarea>
      {#if sugg.length}
        <div class="ac" role="listbox" aria-label="Suggestions">
          {#each sugg as s, i}
            <button role="option" aria-selected={i === sel} class:on={i === sel} onmousedown={(e) => { e.preventDefault(); accept(i); }} onmouseenter={() => (sel = i)}>
              <span class="ty ty-{s.kind}">{s.kind === 'v' ? '=' : s.kind === 'op' ? '⊕' : s.kind}</span>
              <span class="lb mono">{s.label}</span>
              {#if s.count !== undefined}<span class="ct">{s.count.toLocaleString()}</span>{/if}
              {#if s.detail}<span class="dt">{s.detail}</span>{/if}
            </button>
          {/each}
          <div class="tip">↑↓ choose · Enter / Tab insert · Esc close</div>
        </div>
      {/if}
    </div>
    <div class="menus">
      <button class="btn" onclick={() => (menu = menu === 'history' ? '' : 'history')} title="Query history" aria-label="Query history" aria-expanded={menu === 'history'}>⟲</button>
      <button class="btn" onclick={() => (menu = menu === 'saved' ? '' : 'saved')} title="Saved searches" aria-label="Saved searches" aria-expanded={menu === 'saved'}>★</button>
      <button class="btn primary" onclick={submit} data-testid="query-submit" title="Run the search [Enter]">Search</button>
      {#if menu === 'history'}
        <div class="drop" role="menu">
          <div class="dh">Recent queries</div>
          {#if !prefs.history.length}<div class="mut small pad">No queries yet.</div>{/if}
          {#each prefs.history.slice(0, 20) as h}
            <button role="menuitem" onclick={() => { shared.search.lang = h.lang as 'kql' | 'lucene'; draft = h.q; menu = ''; submit(); }}><span class="mono">{h.q}</span><span class="mut small">{h.lang}</span></button>
          {/each}
          {#if prefs.history.length}<button role="menuitem" class="clear" onclick={() => { prefs.history = []; menu = ''; }}>Clear history</button>{/if}
        </div>
      {:else if menu === 'saved'}
        <div class="drop" role="menu">
          <div class="dh">Saved searches</div>
          <button role="menuitem" onclick={saveCurrent}><b>Save the current search…</b></button>
          {#each prefs.savedSearches as s}
            <div class="sv">
              <button role="menuitem" onclick={() => loadSaved(s)}><span>{s.name}</span><span class="mono mut small">{s.query}{s.filters.length ? ` + ${s.filters.length} filter(s)` : ''}</span></button>
              <button class="x" aria-label="Delete saved search {s.name}" onclick={() => (prefs.savedSearches = prefs.savedSearches.filter((x) => x !== s))}>✕</button>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  </div>
  {#if problem}
    <div class="hint bad" role="alert" data-testid="query-error">
      <span>⚠ {problem.message}</span>
      {#if problem.suggestion}<button class="btn small" onclick={() => applySuggestion(problem!.suggestion!)}>Use <span class="mono">{problem.suggestion}</span></button>{/if}
    </div>
  {:else if warnings.length}
    {#each warnings as w}
      <div class="hint warn"><span>ⓘ {w.message}</span>{#if w.suggestion}<button class="btn small" onclick={() => applySuggestion(w.suggestion!)}>Use <span class="mono">{w.suggestion}</span></button>{/if}</div>
    {/each}
  {/if}
  <div class="presets" aria-label="Preset queries">
    {#each PRESETS as [l, q]}
      <button class="chip pre" onclick={() => { if (shared.search.lang !== 'kql') shared.search.lang = 'kql'; draft = q; submit(); }} title={q}>{l}</button>
    {/each}
    <HowTo id="search" label="How to search" />
  </div>
</div>
<svelte:window onmousedown={(e) => { if (menu && !(e.target as HTMLElement).closest('.menus')) menu = ''; }} />

<style>
  .qb-wrap { display: grid; gap: 5px; }
  .qb-row { display: flex; gap: 6px; align-items: flex-start; }
  .seg { display: inline-flex; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; flex: none; height: 32px; }
  .seg button { background: var(--panel2); border: 0; padding: 0 9px; cursor: pointer; font-size: 12px; font-weight: 600; color: var(--fg2); }
  .seg button + button { border-left: 1px solid var(--line2); }
  .seg button.on { background: var(--accent); color: var(--accent-fg); }
  .qbox { position: relative; flex: 1; min-width: 0; border: 1px solid var(--line2); border-radius: var(--radius); background: var(--bg2); }
  .qbox.focus { border-color: var(--accent); box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 25%, transparent); }
  .qbox.bad { border-color: var(--bad-line); }
  .hl, .qi { margin: 0; padding: 6px 9px; font-size: 13px; line-height: 18px; white-space: pre-wrap; word-break: break-word; min-height: 30px; }
  .hl { position: absolute; inset: 0; overflow: hidden; pointer-events: none; color: var(--fg); }
  .qi { position: relative; display: block; width: 100%; background: transparent; border: 0; color: transparent; caret-color: var(--fg); resize: none; outline: none; overflow: auto; }
  .qi::placeholder { color: var(--mut); }
  .qi::selection { background: color-mix(in srgb, var(--accent) 35%, transparent); color: transparent; }
  .hl .f { color: var(--accent); font-weight: 600; }
  .hl .o { color: #c678dd; font-weight: 700; }
    :global([data-theme='light']) .hl .o { color: #8f3aa8; }
  .hl .s { color: #98c379; }
    :global([data-theme='light']) .hl .s { color: #2f7d32; }
  .hl .v { color: #e5c07b; }
    :global([data-theme='light']) .hl .v { color: #8a5a00; }
  .hl .w { color: #56b6c2; }
    :global([data-theme='light']) .hl .w { color: #0b7285; }
  .hl .p, .hl .c { color: var(--fg2); font-weight: 700; }
  .hl .bad { text-decoration: underline wavy var(--bad); text-underline-offset: 3px; }
  .hl .bad.end { background: color-mix(in srgb, var(--bad) 40%, transparent); }
  .hl .warn { text-decoration: underline wavy var(--amber-line); text-underline-offset: 3px; }
  .ac { position: absolute; left: 0; right: 0; top: calc(100% + 3px); z-index: 50; background: var(--panel); border: 1px solid var(--line2); border-radius: 6px; box-shadow: 0 10px 26px rgba(0,0,0,.35); padding: 3px; max-height: 340px; overflow: auto; }
  .ac button { display: flex; gap: 8px; align-items: center; width: 100%; border: 0; background: none; text-align: left; padding: 4px 6px; border-radius: 4px; cursor: pointer; }
  .ac button.on { background: var(--sel); }
  .ty { width: 18px; height: 18px; border-radius: 3px; display: inline-grid; place-items: center; font-size: 11px; font-weight: 700; background: var(--panel2); color: var(--fg2); flex: none; }
  .ty-t { color: var(--accent); }
  .ty-\# { color: #56b6c2; }
  .ty-v { color: #e5c07b; }
  .lb { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .ct { color: var(--mut); font-size: 11px; }
  .dt { color: var(--mut); font-size: 11px; }
  .tip { font-size: 11px; color: var(--mut); padding: 3px 6px 1px; border-top: 1px solid var(--line); margin-top: 2px; }
  .menus { position: relative; display: flex; gap: 4px; }
  .menus .btn { height: 32px; }
  .drop { position: absolute; right: 0; top: 36px; z-index: 60; width: 440px; max-height: 420px; overflow: auto; background: var(--panel); border: 1px solid var(--line2); border-radius: 6px; box-shadow: 0 10px 26px rgba(0,0,0,.35); padding: 4px; }
  .drop button { display: flex; flex-direction: column; align-items: flex-start; gap: 1px; width: 100%; border: 0; background: none; text-align: left; padding: 5px 7px; border-radius: 4px; cursor: pointer; }
  .drop button:hover { background: var(--hover); }
  .drop .clear { color: var(--bad); }
  .dh { font-size: 11px; text-transform: uppercase; color: var(--mut); padding: 4px 7px; letter-spacing: .04em; }
  .pad { padding: 4px 7px; }
  .sv { display: flex; }
  .sv .x { width: auto; flex: none; color: var(--mut); }
  .hint { display: flex; gap: 10px; align-items: center; padding: 4px 9px; border-radius: var(--radius); font-size: 12px; }
  .hint.bad { background: var(--err-bg); color: var(--err-fg); }
  .hint.warn { background: var(--warn-bg); color: var(--warn-fg); }
  .presets { display: flex; gap: 5px; flex-wrap: wrap; }
  .pre { cursor: pointer; background: transparent; }
  .pre:hover { background: var(--hover); }
</style>
