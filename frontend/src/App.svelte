<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { app, prefs, shared, inv, VIEWS, slots, flipTheme, currentTheme, setTz, refreshStatus, toast, go, activeTab, startApp, openWindow, saveAsDefault, resetToDefault, undo, redo, applyTheme } from './lib/state.svelte';
  import type { View } from './lib/state.svelte';
  import { call, BLOCKED_MSG, retryBlocked } from './lib/api';
  import { keyOf, isTyping } from './lib/keys';
  import { SEV, fmtEta } from './lib/format';
  import CaseView from './views/CaseView.svelte';
  import Page from './components/Page.svelte';
  import ContextMenu from './components/ContextMenu.svelte';
  import Onboarding from './components/Onboarding.svelte';
  import TimePicker from './components/TimePicker.svelte';
  import Dialog from './components/Dialog.svelte';
  import Settings from './components/Settings.svelte';
  import ThemeGallery from './components/ThemeGallery.svelte';
  import EventsNotice from './components/EventsNotice.svelte';
  import Guide from './components/Guide.svelte';
  import PageHint from './components/PageHint.svelte';
  import { addHovered } from './lib/marking';
  import { guidesFor } from './lib/guides';
  import { NAV_ICON } from './lib/icons';
  import type { MenuItem } from './lib/state.svelte';

  // Severity colours as CSS variables, per theme (format.ts holds both palettes)
  $effect(() => {
    void prefs.themeId;
    untrack(applyTheme);
    void app.themeRev;
    for (const [n, s] of Object.entries(SEV)) {
      document.documentElement.style.setProperty(`--sev-${n}`, s.color);
      document.documentElement.style.setProperty(`--sev-${n}-fg`, s.text);
    }
  });

  const hasCase = $derived(!!app.status?.case);
  const hb = $derived(app.status?.hayabusa);
  const ti = $derived(app.status?.intel);
  const marked = $derived(Object.values(inv.marks).filter((m) => m.phase || m.verdict || m.note).length);
  const onTimeline = $derived(Object.values(inv.marks).filter((m) => m.on_timeline > 0).length + inv.manual.length);
  let quitting = $state(false);
  // a clock for "offline for more than a few seconds"
  let now = $state(Date.now());
  const offlineLong = $derived(!app.online && !app.sessionEnded && !quitting && app.offlineSince > 0 && now - app.offlineSince > 6000);

  onMount(() => {
    startApp();
    // the safety net: an action that failed and that nobody caught is said, too
    const failed = (e: PromiseRejectionEvent) => toast(String(e.reason?.message ?? e.reason), 'error');
    window.addEventListener('unhandledrejection', failed);
    // Poll every second while an analysis runs and every 3 s otherwise (status is cheap); changes made in
    // other windows arrive on the event stream at once.
    let n = 0;
    const t = setInterval(() => {
      n++;
      now = Date.now();
      if (app.status?.progress?.running || app.status?.intel?.running || app.indexing || n % 3 === 0) refreshStatus();
    }, 1000);
    return () => {
      clearInterval(t);
      window.removeEventListener('unhandledrejection', failed);
    };
  });

  /** Half a screen: what does not fit into the header is in this menu. */
  function moreMenu(e: MouseEvent) {
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    const items: MenuItem[] = [
      { label: app.undo.length ? `Undo: ${app.undo[app.undo.length - 1].label}` : 'Undo', hint: 'Ctrl+Z', disabled: !app.undo.length, action: undo },
      { label: 'Redo', hint: 'Ctrl+Y', disabled: !app.redo.length, action: redo },
      { separator: true, label: '' },
      { label: 'Times in UTC', hint: 'U', checked: prefs.tz === 'utc', action: () => setTz('utc') },
      { label: 'Times in local time', hint: 'U', checked: prefs.tz === 'local', action: () => setTz('local') },
      { separator: true, label: '' },
      { label: 'Default settings', action: () => void resetToDefault() },
      { label: 'Save these settings as default', action: () => void saveAsDefault() },
      { label: 'Open this page in a new window', disabled: !hasCase, action: () => openWindow(app.view) },
      { label: 'Settings', action: () => (app.settings = true) },
      { label: 'Keyboard shortcuts', hint: '?', action: () => (app.shortcuts = true) },
      { separator: true, label: '' },
      { label: 'Quit Hayabusa GUI', danger: true, action: () => void quit() },
    ];
    app.menu = { x: r.right, y: r.bottom + 4, items };
  }

  function nav(e: MouseEvent, v: View) {
    if (e.ctrlKey || e.metaKey || e.button === 1) {
      if (v !== 'case' && !hasCase) return toast('Open or create a case first');
      return openWindow(v);
    }
    go(v);
  }

  async function quit() {
    if (!confirm('Quit Hayabusa GUI?\n\nThe case is closed cleanly and the local server stops. Your marks, timeline and view settings are saved and come back next time.')) return;
    quitting = true;
    try {
      await call('app.quit', { force: false });
    } catch (e: any) {
      if (String(e).includes('busy') && confirm(String(e.message ?? e))) await call('app.quit', { force: true }).catch(() => {});
      else {
        quitting = false;
        return toast(String(e), 'error');
      }
    }
  }

  /** Ask again for what the antivirus blocked (after pausing it, or once it trusts Hayabusa GUI). */
  function avRetry() {
    retryBlocked();
    app.dataVersion++;
  }

  function onKey(e: KeyboardEvent) {
    // a page or panel already used this key (Delete / Ctrl+A / Escape on the timeline)
    if (e.defaultPrevented) return;
    const text = isTyping(e);
    // letters in a list jump to an item, so page keys wait; undo works there
    const typing = text || (e.target as HTMLElement)?.tagName === 'SELECT';
    const key = keyOf(e);
    if (e.key === 'Escape') {
      if (app.menu) app.menu = null;
      else if (app.dialog) { app.dialog.resolve(null); app.dialog = null; }
      else if (app.themes) app.themes = false;
      else if (app.settings) app.settings = false;
      else if (app.guide !== null) app.guide = null;
      else if (app.onboarding) app.onboarding = false;
      else if (app.shortcuts) app.shortcuts = false;
      else {
        const t = activeTab();
        if (t?.detail) t.detail = null;
        else if (shared.selection.length) shared.selection = [];
      }
      return;
    }
    if ((e.ctrlKey || e.metaKey) && !e.altKey && !text && hasCase && !app.dialog && !document.querySelector('.modal')) {
      if (key.toLowerCase() === 'z' && !e.shiftKey) { undo(); e.preventDefault(); return; }
      if (key.toLowerCase() === 'y' || (key.toLowerCase() === 'z' && e.shiftKey)) { redo(); e.preventDefault(); return; }
    }
    if (e.key === 'F1') { app.guide = app.guide === null ? '' : null; e.preventDefault(); return; }
    if (typing || e.ctrlKey || e.altKey || e.metaKey) return;
    // A: the detection under the mouse, or the selected ones, onto the timeline; Shift+A: with a phase
    if (key.toLowerCase() === 'a' && hasCase && !app.menu && !app.dialog && !document.querySelector('.modal')) {
      if (addHovered(e.shiftKey)) e.preventDefault();
      return;
    }
    const v = VIEWS.find((x) => x.key === key);
    if (v) {
      if (v.id !== 'case' && !hasCase) return toast('Open or create a case first');
      go(v.id);
      e.preventDefault();
    } else if (key === 't') flipTheme();
    else if (key === 'u') setTz(prefs.tz === 'utc' ? 'local' : 'utc');
    else if (key === '?') app.shortcuts = !app.shortcuts;
    else if (key === '/') {
      if (!hasCase) return;
      go('search');
      setTimeout(() => (document.querySelector('.pane.active [data-testid="query-input"]') as HTMLElement | null)?.focus(), 40);
      e.preventDefault();
    }
  }
</script>

<svelte:window onkeydown={onKey} />

<div class="shell" class:detached={!!app.detached}>
  <header>
    <div class="brand" title="Hayabusa GUI: an unofficial investigation front end for Yamato Security's Hayabusa. Hayabusa is the detection engine.">
      <span class="logo">H</span><b class="hide-xs">Hayabusa GUI</b>{#if !app.detached}<span class="mut small hide-m">unofficial</span>{/if}
    </div>
    {#if app.detached}
      <span class="chip">{VIEWS.find((v) => v.id === app.view)?.label}{app.detached.panel !== 'page' ? ` · ${app.detached.panel}` : ''} <span class="mut">(separate window, synced)</span></span>
    {/if}
    {#if hasCase}
      <span class="chip casechip" title="Open case folder: {app.status.case.dir}">Case: <b>{app.status.case.manifest.name}</b></span>
      <TimePicker compact={!!app.detached} />
    {/if}
    {#if hb && !app.detached}
      <span class="chip hide-s" title="Detection engine: Hayabusa {hb.version}, exe SHA-256 {hb.exe_sha256}, rules commit {hb.rules_commit}">Hayabusa {hb.version}</span>
    {:else if app.status && !hb && !app.detached}
      <span class="chip tag-suspicious" title={app.status.hayabusa_error}>Hayabusa unavailable</span>
    {/if}
    {#if app.status?.progress?.running}
      <button class="chip" style="cursor:pointer" title="{app.status.progress.message} (click for details)" onclick={() => go('case')}>⏳ {app.status.progress.phase === 'import' ? 'Import' : 'Analysis'} {Math.floor(app.status.progress.pct ?? 0)}%{app.status.progress.eta_s ? ` · ${fmtEta(app.status.progress.eta_s)} left` : ''}</button>
    {/if}
    {#if app.indexing}
      <span class="chip" title="Preparing the detections index for Search and the Hayabusa Timeline (once per case)">⏳ Indexing {app.indexing.total ? Math.round((100 * app.indexing.done) / Math.max(1, app.indexing.total)) : 0}%</span>
    {/if}
    <div class="spacer"></div>
    {#if app.avBlocked}
      <button class="chip conn-bad" style="cursor:pointer" onclick={() => toast(BLOCKED_MSG.replace(/^blocked: /, ''), 'error', { label: 'Try again', run: avRetry })} title="{BLOCKED_MSG.replace(/^blocked: /, '')} The same request is not sent again for 5 minutes, so that it does not raise the same alert again; click to try again now.">⚠ Antivirus blocked {app.avBlocked}<span class="hide-m">&nbsp;answer{app.avBlocked === 1 ? '' : 's'}</span></button>
    {/if}
    {#if !app.online}
      <span class="chip conn-bad" role="status" title="This window lost its connection to Hayabusa GUI. It reconnects automatically when the server is back (start Hayabusa GUI again if you quit it).">● Disconnected: reconnecting…</span>
    {:else if ti?.running}
      <button class="chip online" style="cursor:pointer" title="Threat intelligence lookups are running: public IP addresses of this case are being sent to {ti.providers?.join(' and ')} (click for details)" onclick={() => go('intel')}>● Online: threat intel {ti.done ?? 0}/{ti.total ?? 0}</button>
    {:else}
      <span class="chip offline hide-s" title="Hayabusa GUI runs on this computer only (127.0.0.1) and makes no network connections unless you start a threat-intelligence lookup.">● Local · offline</span>
    {/if}
    {#if hasCase}
      <div class="seg hide-m" role="group" aria-label="Undo and redo">
        <button disabled={!app.undo.length} onclick={undo} title={app.undo.length ? `Undo: ${app.undo[app.undo.length - 1].label} [Ctrl+Z]` : 'Nothing to undo'} aria-label="Undo">↶</button>
        <button disabled={!app.redo.length} onclick={redo} title={app.redo.length ? `Redo: ${app.redo[app.redo.length - 1].label} [Ctrl+Y]` : 'Nothing to redo'} aria-label="Redo">↷</button>
      </div>
    {/if}
    <div class="seg hide-m" role="group" aria-label="Time zone">
      <button class:on={prefs.tz === 'utc'} onclick={() => setTz('utc')} title="Show timestamps in UTC [U]">UTC</button>
      <button class:on={prefs.tz === 'local'} onclick={() => setTz('local')} title="Show timestamps in this computer's local time zone [U]">Local</button>
    </div>
    <button class="btn small thm" class:on={app.themes} onclick={() => (app.themes = !app.themes)} title="Themes: {currentTheme().name}{prefs.themeId === 'auto' ? ' (as Windows is set)' : ''}. [T] switches between light and dark." aria-expanded={app.themes} data-testid="btn-themes"><span class="sw" aria-hidden="true"><i></i><i></i><i></i></span>Themes</button>
    {#if !app.detached}
      <div class="seg hide-m" role="group" aria-label="Defaults">
        <button onclick={() => resetToDefault()} title="Back to the saved default settings (time range, filters, query, columns, layouts, theme, phase colours). Marks and notes are kept." data-testid="btn-default">Default</button>
        <button onclick={() => saveAsDefault()} title="Make the current settings the default that the Default button returns to" data-testid="btn-save-default">Save as default</button>
      </div>
      {#if hasCase}<button class="btn small hide-m" onclick={() => openWindow(app.view)} title="Open this page in a separate browser window (stays in sync) [Ctrl+click a page]" aria-label="Open this page in a new window">⧉</button>{/if}
      <button class="btn small help" class:on={app.guide !== null} onclick={() => (app.guide = app.guide === null ? '' : null)} title="Help: short moving pictures that show how everything is done [F1]" aria-expanded={app.guide !== null} data-testid="btn-help">? Help</button>
      <button class="btn small hide-m" onclick={() => (app.settings = true)} title="Settings: phases and colours, defaults, port" aria-label="Settings">⚙</button>
      <button class="btn small hide-m" onclick={() => (app.shortcuts = true)} title="Keyboard shortcuts [?]" aria-label="Keyboard shortcuts">⌨</button>
      <button class="btn small only-m" onclick={moreMenu} title="Undo, time zone, defaults, settings, quit" aria-label="More" data-testid="btn-more">⋯</button>
      <button class="btn small danger hide-m" onclick={quit} disabled={quitting} title="Quit Hayabusa GUI (closes the case cleanly and stops the local server)" data-testid="btn-quit">Quit</button>
    {/if}
  </header>

  {#if !app.detached}
    <nav aria-label="Pages">
      {#each VIEWS as v}
        <button
          class:active={app.view === v.id}
          disabled={v.id !== 'case' && !hasCase}
          title="{v.label}: {v.help} [{v.key}] · Ctrl+click or middle click: open in a new window"
          onclick={(e) => nav(e, v.id)}
          onauxclick={(e) => { if (e.button === 1) { e.preventDefault(); nav(e, v.id); } }}
          data-view={v.id}
          aria-current={app.view === v.id ? 'page' : undefined}
        >
          <svg class="ico" width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d={NAV_ICON[v.id]} fill="none" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round" stroke-linecap="round" /></svg><span class="nl">{v.label}</span>
          {#if v.id === 'investigation' && onTimeline}<span class="badge" title="{onTimeline} entries on the timeline">{onTimeline}</span>{/if}
          {#if v.id === 'annotations' && marked}<span class="badge" title="{marked} detection{marked === 1 ? '' : 's'} with a phase, a verdict or a note">{marked}</span>{/if}
          <span class="k" aria-hidden="true">{v.key}</span>
        </button>
      {/each}
      <div class="spacer"></div>
      {#if prefs.guideButton}
        <button class="how" class:on={app.guide !== null} onclick={() => (app.guide = app.guide === null ? guidesFor(app.view)[0]?.id ?? '' : null)} title="A short moving picture of what to do on this page [F1]" aria-expanded={app.guide !== null} data-testid="guide-button"><span class="pl" aria-hidden="true">▶</span><span class="nl">Show me how</span></button>
      {/if}
      <div class="legend" title="Severity colours are the same in every view">
        {#each [5, 4, 3, 2, 1] as n}
          <div><span class="dot" style="background:{SEV[n].color}"></span>{SEV[n].name}</div>
        {/each}
        <div><span class="dash"></span>analyst-view link</div>
      </div>
    </nav>
  {/if}

  <main class="work">
    {#if quitting && !app.online}
      <div class="panes nocase"><section class="view"><div class="empty"><h2>Hayabusa GUI has stopped</h2><p>The case was closed cleanly. You can close this tab. Start Hayabusa GUI again to continue where you left off.</p></div></section></div>
    {:else if hasCase}
      {#if !app.detached}<EventsNotice /><PageHint />{/if}
      <div class="panes">
        {#each Object.values(slots) as t (t.view)}
          {#if t.mounted || t.view === app.view}<Page tab={t} active={t.view === app.view} />{/if}
        {/each}
      </div>
    {:else}
      <div class="panes nocase"><section class="view"><CaseView /></section></div>
    {/if}
  </main>
</div>

<ContextMenu />
<Dialog />
{#if app.settings}<Settings />{/if}
{#if app.themes}<ThemeGallery />{/if}
<Guide />
{#if app.note}
  {#key app.note.n}
    <div class="tinynote" role="status" aria-live="polite" data-testid="tiny-note"><span class="tk" aria-hidden="true">✓</span>{app.note.text}{#if app.note.undo}<button onclick={() => { app.note?.undo?.(); app.note = null; }}>Undo</button>{/if}</div>
  {/key}
{/if}
{#if app.toast}
  <div class="toast {app.toast.kind}" role="status" aria-live="polite">
    <span>{app.toast.text}</span>
    {#if app.toast.action}<button class="btn small" onclick={() => { app.toast?.action?.run(); app.toast = null; }}>{app.toast.action.label}</button>{/if}
  </div>
{/if}
{#if app.onboarding && !app.sessionEnded}
  <Onboarding />
{/if}
{#if app.sessionEnded && !quitting}
  <div class="modal-bg gone" role="presentation">
    <div class="modal" role="alertdialog" aria-modal="true" aria-labelledby="gone-h" data-testid="session-ended">
      <h2 id="gone-h">This tab is no longer signed in</h2>
      <p>Hayabusa GUI was restarted (or quit and started again). Each start signs in only the tabs it opens itself, so that other programs and web sites cannot reach your case data. Nothing was lost: your marks, timeline and view settings are saved.</p>
      <p><b>To continue:</b> start Hayabusa GUI again (double-click <span class="mono">Hayabusa-GUI.exe</span>) or click its icon in the notification area. It opens a new signed-in tab. You can close this one.</p>
    </div>
  </div>
{:else if offlineLong}
  <div class="modal-bg gone" role="presentation">
    <div class="modal" role="alertdialog" aria-modal="true" aria-labelledby="off-h" data-testid="server-offline">
      <h2 id="off-h">Hayabusa GUI is not running</h2>
      <p>This tab lost its connection to Hayabusa GUI on this computer ({Math.round((now - app.offlineSince) / 1000)} s ago). It keeps trying and continues by itself when Hayabusa GUI is back.</p>
      <p>If you quit it or it was closed: start Hayabusa GUI again. It opens a new signed-in tab, and this one can be closed.</p>
      <p class="mut small">● reconnecting…</p>
    </div>
  </div>
{/if}
{#if app.shortcuts}
  <div class="modal-bg" role="presentation" onclick={() => (app.shortcuts = false)}>
    <div class="modal" role="dialog" aria-label="Keyboard shortcuts" tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={() => {}}>
      <h2>Keyboard shortcuts</h2>
      <table class="grid"><tbody>
        {#each VIEWS as v}<tr><td><span class="kbd">{v.key}</span></td><td>{v.label}</td></tr>{/each}
        <tr><td><span class="kbd">/</span></td><td>Search: focus the query bar</td></tr>
        <tr><td><span class="kbd">Ctrl</span> + <span class="kbd">Z</span> / <span class="kbd">Y</span></td><td>Undo / redo a mark or timeline change</td></tr>
        <tr><td><span class="kbd">Delete</span></td><td>Hayabusa Timeline: take the selected entries off the timeline</td></tr>
        <tr><td>Drag over the entries of the Hayabusa Timeline</td><td>Select them (from an empty place, or with <span class="kbd">Shift</span> from anywhere); drag a selected one to move them all; <span class="kbd">Alt</span> + <span class="kbd">↑</span> / <span class="kbd">↓</span>: one place earlier / later; <span class="kbd">Ctrl</span> + <span class="kbd">A</span>: all</td></tr>
        <tr><td><span class="kbd">A</span> / <span class="kbd">Shift</span> + <span class="kbd">A</span></td><td>Add the detection under the mouse (or the selected ones) to the timeline / with a phase</td></tr>
        <tr><td><span class="kbd">↓</span> / <span class="kbd">↑</span></td><td>Detection timelines: details of the next / previous detection of the list. After a click in the details they scroll the details</td></tr>
        <tr><td><span class="kbd">Ctrl</span> + <span class="kbd">A</span></td><td>Select every detection of the list or of the search, also those further down</td></tr>
        <tr><td>Hold the mouse and pull over detections</td><td>Select them, in every list; then right click, or drag them onto the timeline. On a detection timeline: <span class="kbd">Ctrl</span> + drag, or the Select tool</td></tr>
        <tr><td><span class="kbd">T</span></td><td>Switch between the light and the dark theme</td></tr>
        <tr><td><span class="kbd">F1</span></td><td>Help: how everything is done, as short moving pictures</td></tr>
        <tr><td><span class="kbd">U</span></td><td>Toggle UTC / local time</td></tr>
        <tr><td>Drag on a timeline or histogram</td><td>Select a time range (applies to every page)</td></tr>
        <tr><td>Wheel on the Detection timeline</td><td>Scroll the hosts; on the time axis or with <span class="kbd">Ctrl</span>: zoom</td></tr>
        <tr><td>Right click a detection</td><td>Mark phase / verdict, add to timeline, note, pivot</td></tr>
        <tr><td><span class="kbd">Shift</span> + click</td><td>Select a range of rows; <span class="kbd">Ctrl</span> + click: add to the selection</td></tr>
        <tr><td><span class="kbd">Esc</span></td><td>Close the menu, dialog or detail panel; then clear the selection</td></tr>
        <tr><td><span class="kbd">Ctrl</span> + click a page</td><td>Open it in a separate window (middle click too)</td></tr>
        <tr><td><span class="kbd">?</span></td><td>This list</td></tr>
      </tbody></table>
      <div class="row" style="margin-top:10px"><div class="spacer"></div><button class="btn" onclick={() => (app.shortcuts = false)}>Close</button></div>
    </div>
  </div>
{/if}

<style>
  .shell { display: grid; grid-template-rows: 46px minmax(0, 1fr); grid-template-columns: 224px minmax(0, 1fr); height: 100%; background: var(--wall); }
  .shell.detached { grid-template-columns: minmax(0, 1fr); }
  header { grid-column: 1 / -1; display: flex; align-items: center; gap: 7px; padding: 0 10px; background: color-mix(in srgb, var(--bg2) 88%, transparent); border-bottom: 1px solid var(--line); min-width: 0; overflow: hidden; }
  .brand { display: flex; align-items: baseline; gap: 4px; margin-right: 4px; white-space: nowrap; }
  .logo { background: var(--accent); color: var(--accent-fg); font-weight: 800; border-radius: 4px; padding: 0 6px; }
  header .chip { white-space: nowrap; flex: none; }
  header .casechip { flex: 0 1 auto; min-width: 70px; max-width: 260px; overflow: hidden; }
  .seg { display: inline-flex; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; flex: none; }
  .seg button { background: var(--panel2); border: 0; padding: 3px 8px; cursor: pointer; font-size: 12px; }
  .seg button + button { border-left: 1px solid var(--line2); }
  .seg button:hover:not(:disabled) { background: var(--hover); }
  .seg button:disabled { opacity: .4; cursor: default; }
  .seg button.on { background: var(--accent); color: var(--accent-fg); font-weight: 600; }
  .offline { color: var(--ok-fg); }
  .conn-bad { color: var(--err-fg); background: var(--err-bg); border-color: var(--bad-line); }
  nav { display: flex; flex-direction: column; gap: 1px; padding: 8px; background: color-mix(in srgb, var(--bg2) 88%, transparent); border-right: 1px solid var(--line); overflow: auto; }
  nav button { position: relative; text-align: left; background: none; border: 0; border-radius: var(--radius); padding: 7px 9px; cursor: pointer; display: flex; gap: 8px; align-items: center; }
  nav button:hover:not(:disabled) { background: var(--hover); }
  nav button.active { background: var(--sel); font-weight: 600; }
  /* the accent mark of the open page, as in Windows 11 */
  nav button.active::before { content: ''; position: absolute; left: 0; top: 50%; width: 3px; height: 16px; margin-top: -8px; border-radius: 2px; background: var(--accent); }
  nav button:disabled { opacity: .4; cursor: not-allowed; }
  nav .how { border: 1px solid var(--line2); justify-content: center; margin: 6px 0; padding: 5px 8px; font-weight: 600; background: var(--panel2); }
  nav .how .nl { flex: none; }
  nav .how .pl { color: var(--accent); font-size: 11px; }
  nav .how.on { border-color: var(--accent); }
  nav .k { font-family: var(--mono); font-size: 10px; color: var(--mut); width: 8px; text-align: right; }
  nav .ico { flex: none; color: var(--fg2); }
  nav button.active .ico { color: var(--accent); }
  nav .nl { flex: 1; white-space: nowrap; }
  .badge { font-size: 11px; background: var(--panel2); border: 1px solid var(--line2); border-radius: 10px; padding: 0 6px; color: var(--fg2); font-weight: 600; }
  .legend { font-size: 11px; color: var(--fg2); display: grid; gap: 3px; padding: 8px; border-top: 1px solid var(--line); }
  .legend .dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 6px; vertical-align: -1px; }
  .legend .dash { display: inline-block; width: 18px; border-top: 2px dashed var(--link); margin-right: 6px; vertical-align: 3px; }
  .work { display: flex; flex-direction: column; min-height: 0; min-width: 0; }
  .panes { position: relative; flex: 1; min-height: 0; min-width: 0; }
  .panes.nocase { display: grid; }
  .panes.nocase .view { min-height: 0; min-width: 0; overflow: auto; padding: 12px; }
  .online { color: var(--warn-fg); border-color: var(--warn-fg); background: var(--warn-bg); }
  .thm { display: inline-flex; align-items: center; gap: 6px; }
  .thm .sw { display: inline-flex; }
  .thm .sw i { width: 9px; height: 9px; border-radius: 50%; margin-left: -3px; border: 1px solid var(--bg2); background: var(--accent); }
  .thm .sw i:first-child { margin-left: 0; background: var(--fg2); }
  .thm .sw i:last-child { background: var(--sel); }
  .btn.on { background: var(--sel); border-color: var(--accent); }
  .help { font-weight: 600; }
  /* very small on purpose: it confirms, it does not interrupt */
  .tinynote { position: fixed; left: 50%; bottom: 10px; transform: translateX(-50%); z-index: 2100; display: inline-flex; align-items: center; gap: 5px; max-width: 80vw; white-space: nowrap; font-size: 11px; line-height: 16px; padding: 2px 9px; border-radius: 10px; background: color-mix(in srgb, var(--panel2) 94%, transparent); color: var(--fg); border: 1px solid var(--line2); box-shadow: var(--shadow-s); animation: note 2.2s ease both; }
  .tinynote .tk { color: var(--good); font-weight: 700; }
  .tinynote button { border: 0; background: none; color: var(--accent); font-size: 11px; padding: 0 0 0 3px; cursor: pointer; text-decoration: underline; }
  @keyframes note { 0% { opacity: 0; transform: translate(-50%, 5px); } 7%, 86% { opacity: 1; transform: translate(-50%, 0); } 100% { opacity: 0; } }
  .toast { position: fixed; bottom: 14px; right: 14px; display: flex; gap: 12px; align-items: center; padding: 8px 12px 8px 14px; border-radius: var(--radius); background: var(--panel2); border: 1px solid var(--line2); z-index: 2000; max-width: 520px; box-shadow: var(--shadow); }
  .toast.error { background: var(--err-bg); color: var(--err-fg); }
  .toast.ok { background: var(--ok-bg); color: var(--ok-fg); }
  .only-m { display: none; }
  .conn-bad { white-space: nowrap; flex: none; }
  @media (max-width: 1500px) { .hide-s { display: none; } }
  @media (max-width: 1240px) { .hide-m { display: none; } .only-m { display: inline-block; font-weight: 700; } }
  @media (max-width: 700px) { .hide-xs { display: none; } .casechip { max-width: 120px; } }
  @media (max-width: 1000px) { .shell { grid-template-columns: 52px minmax(0, 1fr); } nav button { justify-content: center; padding: 8px 0; } nav .nl, nav .badge, nav .k, .legend { display: none; } }
  :global(.modal-bg) { position: fixed; inset: 0; background: var(--scrim); display: grid; place-items: center; z-index: 1500; }
  :global(.modal) { background: var(--panel); border: 1px solid var(--line2); border-radius: 8px; padding: 18px; width: min(640px, 92vw); max-height: 86vh; overflow: auto; box-shadow: var(--shadow); }
</style>
