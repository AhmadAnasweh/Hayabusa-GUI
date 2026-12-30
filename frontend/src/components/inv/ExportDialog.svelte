<script lang="ts">
  // Export of the Hayabusa Timeline, in two versions side by side: "My timeline" (what you built: times, phases, titles
  // and notes) and "Full details" (the same timeline plus everything Hayabusa reported about each detection).
  import { onMount, untrack } from 'svelte';
  import { app, prefs, toast, discover, invChange, inv } from '../../lib/state.svelte';
  import { call } from '../../lib/api';
  import { toSvg, svgToPng, saveBlob, toMarkdown } from '../../lib/timeline';
  import type { Entry, Opts, Layout } from '../../lib/timeline';
  import { sections, reportHtml, fullMarkdown, fullCsv, fullText } from '../../lib/report';
  import type { Section } from '../../lib/report';
  import HowTo from '../HowTo.svelte';

  // `lay`: the graphic at the width set for images (on screen it may be as wide as its panel)
  let { entries, opts, lay, loading, onclose }: { entries: Entry[]; opts: Opts; lay: Layout; loading: boolean; onclose: () => void } = $props();
  let dlg: HTMLDivElement | undefined = $state();
  let fileInput: HTMLInputElement | undefined = $state();
  let failed = $state('');
  let busy = $state('');
  const empty = $derived(!entries.length || loading);

  // every field of every detection on the timeline (from the case's index). The timeline may still be loading when the
  // dialog opens, or change in another window meanwhile: what is missing is fetched, and nothing is exported before
  // every detection is here
  let rows = $state.raw(new Map<number, any>());
  let looked = $state.raw(new Set<number>());
  const ids = $derived(entries.filter((e) => e.kind === 'alert').map((e) => e.id));
  const complete = $derived(ids.every((id) => looked.has(id)));
  $effect(() => {
    const missing = ids.filter((id) => !looked.has(id)).slice(0, 200);
    if (missing.length && !failed) untrack(() => fetchRows(missing));
  });
  async function fetchRows(want: number[]) {
    try {
      const got = await discover<any[]>('discover.get_many', { ids: want });
      rows = new Map([...rows, ...got.map((r) => [r.id, r] as [number, any])]);
      looked = new Set([...looked, ...want]);
    } catch (e: any) {
      failed = String(e?.message ?? e).replace(/^blocked: /, '');
    }
  }
  const full = $derived<Section[] | null>(complete && !failed && !loading ? sections(entries, rows, opts) : null);
  onMount(() => {
    dlg?.focus();
    // on the window: a format button that is disabled while it works drops the keyboard focus out of the dialog
    const esc = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || app.guide !== null) return; // the help that lies over the dialog closes first
      e.preventDefault();
      e.stopPropagation();
      onclose();
    };
    window.addEventListener('keydown', esc, true);
    return () => window.removeEventListener('keydown', esc, true);
  });
  const short = $derived(sections(entries, new Map(), opts));
  const first = $derived(full?.find((s) => !s.manual) ?? full?.[0]);
  const own = $derived(short.filter((s) => s.manual).length);

  const base = (kind: 'mine' | 'full') => `timeline-${(opts.redact ? 'redacted' : (app.status?.case?.manifest?.name ?? 'case')).replace(/[^\w.-]+/g, '_')}${kind === 'full' ? '-full-details' : ''}-${new Date().toISOString().slice(0, 10)}`;
  const png = () => svgToPng(toSvg(lay), lay.width, lay.height, 2);
  async function dataUrl(b: Blob): Promise<string> {
    return new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(String(r.result)); r.onerror = () => rej(r.error); r.readAsDataURL(b); });
  }
  async function html(kind: 'mine' | 'full') {
    return reportHtml(kind, kind === 'full' ? full! : short, opts, await dataUrl(await png()), lay.width, entries);
  }
  async function run(id: string, f: () => Promise<unknown>, done: string) {
    busy = id;
    try {
      await f();
      toast(done, 'ok');
    } catch (e: any) {
      toast(`Export failed: ${String(e?.message ?? e)}`, 'error');
    }
    busy = '';
  }
  const text = (s: string, type: string) => new Blob([s], { type: `${type};charset=utf-8` });
  type Fmt = { id: string; label: string; help: string; run: () => Promise<unknown>; done: string };
  const MINE: Fmt[] = [
    { id: 'copy', label: 'Copy image', help: 'Paste it into Word with Ctrl+V', run: () => navigator.clipboard.write([new ClipboardItem({ 'image/png': png() })]), done: 'Timeline image copied: paste it with Ctrl+V' },
    { id: 'word', label: 'Word', help: 'The image and a table of your events and notes', run: async () => saveBlob(text('\ufeff' + (await html('mine')), 'application/msword'), `${base('mine')}.doc`), done: 'Saved: your timeline for Word' },
    { id: 'png', label: 'PNG', help: 'Picture', run: async () => saveBlob(await png(), `${base('mine')}.png`), done: 'Saved: PNG' },
    { id: 'svg', label: 'SVG', help: 'Vector picture', run: async () => saveBlob(text(toSvg(lay), 'image/svg+xml'), `${base('mine')}.svg`), done: 'Saved: SVG' },
    { id: 'md', label: 'Markdown', help: 'Table for tickets and wikis', run: async () => saveBlob(text(toMarkdown(entries, opts), 'text/markdown'), `${base('mine')}.md`), done: 'Saved: Markdown' },
  ];
  const FULL: Fmt[] = [
    { id: 'copy', label: 'Copy', help: 'Tables for Word, plain text for chats and tickets', run: () => navigator.clipboard.write([new ClipboardItem({ 'text/html': html('full').then((h) => text(h, 'text/html')), 'text/plain': text(fullText(full!), 'text/plain') })]), done: 'Full details copied: paste them into Word with Ctrl+V' },
    { id: 'word', label: 'Word', help: 'The image, the overview and every detail', run: async () => saveBlob(text('\ufeff' + (await html('full')), 'application/msword'), `${base('full')}.doc`), done: 'Saved: full details for Word' },
    { id: 'html', label: 'HTML', help: 'One file for the browser (print it to PDF there)', run: async () => saveBlob(text(await html('full'), 'text/html'), `${base('full')}.html`), done: 'Saved: HTML' },
    { id: 'csv', label: 'CSV', help: 'One row per event, for Excel', run: async () => saveBlob(text(fullCsv(full!, opts), 'text/csv'), `${base('full')}.csv`), done: 'Saved: CSV' },
    { id: 'md', label: 'Markdown', help: 'Every detail as tables', run: async () => saveBlob(text(fullMarkdown(full!, opts), 'text/markdown'), `${base('full')}.md`), done: 'Saved: Markdown' },
  ];

  async function exportJson() {
    await run('json', async () => saveBlob(text(JSON.stringify(await call('inv.export'), null, 2), 'application/json'), `${base('mine').replace('timeline-', 'investigation-')}.json`), 'Saved: investigation file');
  }
  async function importJson(f: File) {
    try {
      const data = JSON.parse(await f.text());
      const r = await invChange('Investigation imported', 'inv.import', { data });
      onclose();
      toast(`Imported: ${r.matched} marks matched this case's detections, ${r.unmatched} did not, ${r.manual_added} free-text entries added`, 'ok');
    } catch (e) {
      toast(`Import failed: ${e}`, 'error');
    }
  }
</script>

<div class="modal-bg" role="presentation" onclick={onclose}>
  <div class="modal xd" role="dialog" aria-modal="true" aria-label="Export the timeline" tabindex="-1" bind:this={dlg} onclick={(e) => e.stopPropagation()} onkeydown={() => {}} data-testid="export-dialog">
    <div class="row"><h2>Export the timeline</h2><div class="spacer"></div><HowTo id="export" /><HowTo id="redact" label="Hide names" /><button class="btn small ghost" onclick={onclose} aria-label="Close">✕</button></div>
    <div class="cards2">
      <section class="ver" aria-label="My timeline">
        <h3>My timeline</h3>
        <p class="small mut">What you built: times, phases, titles and your notes, without the data of the alerts.</p>
        <div class="pv light" aria-hidden="true"><img src="data:image/svg+xml;charset=utf-8,{encodeURIComponent(toSvg(lay))}" alt="" /></div>
        <div class="fm">
          {#each MINE as f, i}<button class="btn" class:primary={i === 0} disabled={empty || !!busy} onclick={() => run(`mine-${f.id}`, f.run, f.done)} title={f.help} data-testid="export-mine-{f.id}">{busy === `mine-${f.id}` ? '…' : f.label}</button>{/each}
        </div>
      </section>
      <section class="ver" aria-label="Full details">
        <h3>Full details</h3>
        <p class="small mut">The same timeline and notes, plus everything about each alert: rule, threat name, computer, event, ATT&amp;CK, all fields, evidence.{#if own} <b data-testid="export-own">{own === 1 ? 'Your custom event is' : `Your ${own} custom events are`} marked as added manually, not from the logs.</b>{/if}</p>
        <div class="pv" data-testid="export-full-preview">
          {#if failed}<div class="banner err small">{failed}</div>
          {:else if !full}<div class="empty">Reading the alerts…</div>
          {:else if !first}<div class="empty">Nothing on the timeline yet.</div>
          {:else}
            <b>{first.n}. {first.title}</b>
            <div class="small mut">{[first.time, first.phase, first.host].filter(Boolean).join(' · ')}</div>
            {#if first.threat}<div class="small thr">{first.threat}</div>{/if}
            {#if first.note}<div class="small nt">{first.note}</div>{/if}
            <table><tbody>{#each [...first.facts, ...first.details, ...first.fields] as f}<tr><td>{f.k}</td><td class="mono">{f.v}</td></tr>{/each}</tbody></table>
          {/if}
        </div>
        <div class="fm">
          {#each FULL as f, i}<button class="btn" class:primary={i === 1} disabled={empty || !full || !!busy} onclick={() => run(`full-${f.id}`, f.run, f.done)} title={f.help} data-testid="export-full-{f.id}">{busy === `full-${f.id}` ? '…' : f.label}</button>{/each}
        </div>
      </section>
    </div>
    <div class="row small ft">
      <span class="mut">Both use the timeline's template, colours, time zone{opts.redact ? ', and redaction is on' : ''}.</span>
      {#if !opts.redact}<label class="inline" title="Mask hostnames, IP addresses, user names and account SIDs in both versions"><input type="checkbox" bind:checked={prefs.exportOpts.redact} /> redact</label>{:else}<button class="btn small" onclick={() => (prefs.exportOpts.redact = false)}>Turn redaction off</button>{/if}
      <div class="spacer"></div>
      <span class="mut">Investigation file (to continue on another PC):</span>
      <button class="btn small" onclick={exportJson} disabled={!Object.keys(inv.marks).length && !inv.manual.length} data-testid="export-json">Save</button>
      <button class="btn small" onclick={() => fileInput?.click()} data-testid="import-json">Load…</button>
    </div>
  </div>
</div>
<input type="file" accept=".json,application/json" bind:this={fileInput} style="display:none" onchange={(e) => { const f = (e.currentTarget as HTMLInputElement).files?.[0]; if (f) importJson(f); (e.currentTarget as HTMLInputElement).value = ''; }} />

<style>
  .xd { width: min(1040px, 95vw); display: grid; gap: 12px; outline: none; }
  .cards2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  @media (max-width: 860px) { .cards2 { grid-template-columns: 1fr; } }
  .ver { display: grid; grid-template-rows: auto auto 1fr auto; gap: 7px; border: 1px solid var(--line2); border-radius: 8px; padding: 12px; min-width: 0; }
  .ver h3 { text-transform: none; letter-spacing: 0; font-size: 15px; color: var(--fg); }
  .ver p { margin: 0; min-height: 34px; }
  .pv { height: 270px; overflow: auto; border: 1px solid var(--line); border-radius: 6px; background: var(--bg2); padding: 8px; }
  .pv.light { padding: 0; }
  .pv img { width: 100%; display: block; }
  .pv table { border-collapse: collapse; width: 100%; margin-top: 6px; table-layout: fixed; }
  .pv td { border-bottom: 1px solid var(--line); padding: 2px 6px 2px 0; vertical-align: top; font-size: 11px; overflow-wrap: anywhere; }
  .pv td:first-child { width: 32%; color: var(--fg2); }
  .thr { color: var(--bad); font-weight: 600; }
  .nt { font-style: italic; }
  .fm { display: flex; gap: 6px; flex-wrap: wrap; }
  .ft { border-top: 1px solid var(--line); padding-top: 10px; }
</style>
