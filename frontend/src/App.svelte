<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { app, VIEWS, setTheme, setTz, refreshStatus, toast, go, activate, closeTab, openTab, duplicateTab, closeOtherTabs, moveTab, restoreTabs, saveTabs, showMenu, activeTab } from './lib/state.svelte';
  import type { View } from './lib/state.svelte';
  import { SEV, fmtTs, fmtEta } from './lib/format';
  import CaseView from './views/CaseView.svelte';
  import TabPane from './components/TabPane.svelte';
  import ContextMenu from './components/ContextMenu.svelte';
  import Onboarding from './components/Onboarding.svelte';

  // Severity colours are injected as CSS variables from the one palette in format.ts.
  for (const [n, s] of Object.entries(SEV)) {
    document.documentElement.style.setProperty(`--sev-${n}`, s.color);
    document.documentElement.style.setProperty(`--sev-${n}-fg`, s.text);
  }
  document.documentElement.dataset.theme = app.theme;

  const hasCase = $derived(!!app.status?.case);
  const caseDir = $derived(app.status?.case?.dir ?? '');
  const hb = $derived(app.status?.hayabusa);
  const ti = $derived(app.status?.intel);

  // the open case's tabs: restored when a case is opened, saved whenever they change
  let tabsFor = '';
  $effect(() => {
    const dir = caseDir;
    untrack(() => {
      if (dir === tabsFor) return;
      tabsFor = dir;
      if (dir) restoreTabs(dir);
      else app.tabs = [];
    });
  });
  let saveTimer: ReturnType<typeof setTimeout> | undefined;
  $effect(() => {
    const snap = JSON.stringify([app.active, app.tabs.map((t) => [t.view, t.title, t.params])]);
    void snap;
    const dir = tabsFor;
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => saveTabs(dir), 400);
  });

  onMount(() => {
    // Poll every second while an analysis runs and every 3 s otherwise, so a run started from anywhere
    // (another view, live collection after an elevated restart, the CLI on the same case) shows up.
    // `status` is cheap: elevation is read once from the process token, no child process is started.
    refreshStatus();
    let n = 0;
    const t = setInterval(() => {
      n++;
      if (app.status?.progress?.running || app.status?.intel?.running || n % 3 === 0) refreshStatus();
    }, 1000);
    return () => clearInterval(t);
  });

  function nav(e: MouseEvent, v: View) {
    const newTab = e.ctrlKey || e.metaKey || e.button === 1;
    go(v, undefined, { newTab });
  }
  function tabMenu(e: MouseEvent, id: number) {
    const i = app.tabs.findIndex((x) => x.id === id);
    showMenu(e, [
      { label: 'Duplicate tab', action: () => duplicateTab(id) },
      { label: 'Move left', disabled: i <= 0, action: () => moveTab(id, i - 1) },
      { label: 'Move right', disabled: i >= app.tabs.length - 1, action: () => moveTab(id, i + 1) },
      { separator: true, label: '' },
      { label: 'Close tab', hint: 'Ctrl+W / middle click', action: () => closeTab(id) },
      { label: 'Close other tabs', disabled: app.tabs.length < 2, action: () => closeOtherTabs(id) },
    ], app.tabs[i]?.title);
  }
  function newTabMenu(e: MouseEvent) {
    showMenu(e, VIEWS.map((v) => ({ label: v.label, hint: v.key, action: () => go(v.id, undefined, { newTab: true }) })), 'Open in a new tab');
  }
  let dragId: number | null = null;

  function onKey(e: KeyboardEvent) {
    const tgt = e.target as HTMLElement;
    // Shortcuts are suppressed only while typing text (not when a checkbox or button has focus).
    const textInput = tgt?.tagName === 'INPUT' && !['checkbox', 'radio', 'button', 'submit', 'range', 'color'].includes((tgt as HTMLInputElement).type);
    const typing = tgt && (textInput || tgt.tagName === 'TEXTAREA' || tgt.tagName === 'SELECT' || tgt.isContentEditable);
    if (e.key === 'Escape') {
      if (app.menu) app.menu = null;
      else if (app.onboarding) app.onboarding = false;
      else if (app.shortcuts) app.shortcuts = false;
      else {
        const t = activeTab();
        if (t) t.detail = null;
      }
      return;
    }
    // tabs: Ctrl+W closes, Ctrl+Tab / Ctrl+Shift+Tab switch
    if (e.ctrlKey && !e.altKey && hasCase && app.tabs.length) {
      const i = app.tabs.findIndex((x) => x.id === app.active);
      if (e.key.toLowerCase() === 'w') {
        closeTab(app.active);
        e.preventDefault();
        return;
      }
      if (e.key === 'Tab') {
        const n = app.tabs.length;
        activate(app.tabs[(i + (e.shiftKey ? n - 1 : 1)) % n].id);
        e.preventDefault();
        return;
      }
    }
    if (typing || e.ctrlKey || e.altKey || e.metaKey) return;
    const v = VIEWS.find((x) => x.key === e.key);
    if (v) {
      if (v.id !== 'case' && !hasCase) return toast('Open or create a case first');
      go(v.id);
      e.preventDefault();
    } else if (e.key === 't') setTheme(app.theme === 'dark' ? 'light' : 'dark');
    else if (e.key === 'u') setTz(app.tz === 'utc' ? 'local' : 'utc');
    else if (e.key === '?') app.shortcuts = !app.shortcuts;
    else if (e.key === '/') {
      go('search');
      setTimeout(() => (document.querySelector('.pane.active .qb') as HTMLInputElement | null)?.focus(), 30);
      e.preventDefault();
    }
  }
</script>

<svelte:window onkeydown={onKey} />

<div class="shell">
  <header>
    <div class="brand" title="Hayabusa GUI: an unofficial investigation front end for Yamato Security's Hayabusa. Hayabusa is the detection engine.">
      <span class="logo">H</span><b>Hayabusa GUI</b><span class="mut small">unofficial</span>
    </div>
    {#if hasCase}
      <span class="chip" title="Open case folder: {app.status.case.dir}">Case: <b>{app.status.case.manifest.name}</b></span>
    {/if}
    {#if hb}
      <span class="chip" title="Detection engine: Hayabusa {hb.version}, exe SHA-256 {hb.exe_sha256}, rules commit {hb.rules_commit}">Hayabusa {hb.version} · rules {hb.rules_commit?.slice(0, 8)}</span>
    {:else if app.status}
      <span class="chip tag-suspicious" title={app.status.hayabusa_error}>Hayabusa unavailable</span>
    {/if}
    {#if app.range.from !== null}
      <span class="chip" title="Selected time range. It drives the attack summary and exports. Set it by Shift+dragging on the timeline.">
        Range: {fmtTs(app.range.from, app.tz, false)} → {fmtTs(app.range.to, app.tz, false)}
        <button aria-label="Clear time range" title="Clear time range" onclick={() => (app.range = { from: null, to: null })}>✕</button>
      </span>
    {/if}
    {#if app.status?.progress?.running}
      <button class="chip" style="cursor:pointer" title="{app.status.progress.message} (click for details)" onclick={() => go('case')}>⏳ Analysis {Math.floor(app.status.progress.pct ?? 0)}%{app.status.progress.eta_s ? ` · ${fmtEta(app.status.progress.eta_s)} left` : ''}</button>
    {/if}
    <div class="spacer"></div>
    {#if ti?.running}
      <button class="chip online" style="cursor:pointer" title="Threat intelligence lookups are running: public IP addresses of this case are being sent to {ti.providers?.join(' and ')} (click for details)" onclick={() => go('intel')}>● Online: threat intel {ti.done ?? 0}/{ti.total ?? 0}</button>
    {:else}
      <span class="chip offline" title="The tool makes no network connections unless you start a threat-intelligence lookup on the Threat intel page (only public IP addresses are sent, only to the services whose API key you entered).">● Offline</span>
    {/if}
    <div class="seg" role="group" aria-label="Time zone">
      <button class:on={app.tz === 'utc'} onclick={() => setTz('utc')} title="Show timestamps in UTC (stored format) [U]">UTC</button>
      <button class:on={app.tz === 'local'} onclick={() => setTz('local')} title="Show timestamps in this computer's local time zone [U]">Local</button>
    </div>
    <div class="seg" role="group" aria-label="Theme">
      <button class:on={app.theme === 'dark'} onclick={() => setTheme('dark')} title="Dark SOC theme [T]">Dark</button>
      <button class:on={app.theme === 'light'} onclick={() => setTheme('light')} title="Light theme for printing and presentations [T]">Light</button>
    </div>
    <button class="btn small" onclick={() => (app.shortcuts = true)} title="Keyboard shortcuts [?]">⌨</button>
    <button class="btn small" onclick={() => (app.onboarding = true)} title="Show the short guide again">Guide</button>
  </header>

  <nav aria-label="Views">
    {#each VIEWS as v}
      <button
        class:active={app.view === v.id}
        disabled={v.id !== 'case' && !hasCase}
        title="{v.help} [{v.key}] · Ctrl+click or middle click: open in a new tab"
        onclick={(e) => nav(e, v.id)}
        onauxclick={(e) => { if (e.button === 1) { e.preventDefault(); nav(e, v.id); } }}
        data-view={v.id}
      >
        <span class="k">{v.key}</span>{v.label}
      </button>
    {/each}
    <div class="spacer"></div>
    <div class="legend" title="Severity colours are the same in every view and in exported reports">
      {#each [5, 4, 3, 2, 1] as n}
        <div><span class="dot" style="background:{SEV[n].color}"></span>{SEV[n].name}</div>
      {/each}
      <div><span class="dash"></span>analyst-view link</div>
    </div>
  </nav>

  <div class="work">
    {#if hasCase}
      <div class="tabbar" role="tablist" aria-label="Open pages">
        {#each app.tabs as t, i (t.id)}
          <div
            class="tab"
            class:on={t.id === app.active}
            role="tab"
            tabindex="0"
            aria-selected={t.id === app.active}
            data-tab={t.id}
            data-view={t.view}
            title="{t.title} · middle click or Ctrl+W: close · right click: more"
            draggable="true"
            ondragstart={() => (dragId = t.id)}
            ondragover={(e) => e.preventDefault()}
            ondrop={() => { if (dragId !== null) moveTab(dragId, i); dragId = null; }}
            onclick={() => activate(t.id)}
            onkeydown={(e) => { if (e.key === 'Enter' || e.key === ' ') activate(t.id); }}
            onauxclick={(e) => { if (e.button === 1) { e.preventDefault(); closeTab(t.id); } }}
            oncontextmenu={(e) => tabMenu(e, t.id)}
          >
            <span class="tt">{t.title}</span>
            <button class="x" aria-label="Close tab {t.title}" title="Close [Ctrl+W]" onclick={(e) => { e.stopPropagation(); closeTab(t.id); }}>✕</button>
          </div>
        {/each}
        <button class="newtab" title="Open a page in a new tab (or Ctrl+click a page on the left)" aria-label="New tab" onclick={newTabMenu}>＋</button>
      </div>
      <div class="panes">
        {#each app.tabs as t (t.id)}
          {#if t.mounted}<TabPane tab={t} active={t.id === app.active} />{/if}
        {/each}
      </div>
    {:else}
      <div class="panes nocase"><section class="view"><CaseView /></section></div>
    {/if}
  </div>
</div>

<ContextMenu />
{#if app.toast}
  <div class="toast {app.toast.kind}" role="status">{app.toast.text}</div>
{/if}
{#if app.onboarding}
  <Onboarding />
{/if}
{#if app.shortcuts}
  <div class="modal-bg" role="presentation" onclick={() => (app.shortcuts = false)}>
    <div class="modal" role="dialog" aria-label="Keyboard shortcuts" tabindex="-1" onclick={(e) => e.stopPropagation()} onkeydown={() => {}}>
      <h2>Keyboard shortcuts</h2>
      <table class="grid"><tbody>
        {#each VIEWS as v}<tr><td><span class="kbd">{v.key}</span></td><td>{v.label}</td></tr>{/each}
        <tr><td><span class="kbd">/</span></td><td>Search: focus the query bar</td></tr>
        <tr><td><span class="kbd">T</span></td><td>Toggle dark / light theme</td></tr>
        <tr><td><span class="kbd">U</span></td><td>Toggle UTC / local time</td></tr>
        <tr><td><span class="kbd">Shift</span> + drag</td><td>Timeline: select a time range</td></tr>
        <tr><td><span class="kbd">Esc</span></td><td>Close the detail panel or dialog</td></tr>
        <tr><td><span class="kbd">Ctrl</span> + click a page</td><td>Open it in a new tab (middle click too)</td></tr>
        <tr><td><span class="kbd">Ctrl</span> + <span class="kbd">W</span></td><td>Close the tab</td></tr>
        <tr><td><span class="kbd">Ctrl</span> + <span class="kbd">Tab</span></td><td>Next tab (Shift: previous)</td></tr>
        <tr><td>Right click a value</td><td>Include / exclude it in the search, copy it, Indicator search</td></tr>
        <tr><td><span class="kbd">?</span></td><td>This list</td></tr>
      </tbody></table>
      <div class="row" style="margin-top:10px"><div class="spacer"></div><button class="btn" onclick={() => (app.shortcuts = false)}>Close</button></div>
    </div>
  </div>
{/if}

<style>
  .shell { display: grid; grid-template-rows: 44px minmax(0, 1fr); grid-template-columns: 200px minmax(0, 1fr); height: 100%; }
  header { grid-column: 1 / 3; display: flex; align-items: center; gap: 8px; padding: 0 12px; background: var(--bg2); border-bottom: 1px solid var(--line); }
  .brand { display: flex; align-items: baseline; gap: 4px; margin-right: 8px; }
  .logo { background: var(--accent); color: var(--accent-fg); font-weight: 800; border-radius: 4px; padding: 0 6px; }
  .seg { display: inline-flex; border: 1px solid var(--line2); border-radius: var(--radius); overflow: hidden; }
  .seg button { background: var(--panel2); border: 0; padding: 3px 9px; cursor: pointer; font-size: 12px; }
  .seg button.on { background: var(--accent); color: var(--accent-fg); font-weight: 600; }
  .offline { color: var(--ok-fg); }
  nav { display: flex; flex-direction: column; gap: 2px; padding: 8px; background: var(--bg2); border-right: 1px solid var(--line); overflow: auto; }
  nav button { text-align: left; background: none; border: 0; border-radius: var(--radius); padding: 7px 10px; cursor: pointer; display: flex; gap: 8px; align-items: center; }
  nav button:hover:not(:disabled) { background: var(--hover); }
  nav button.active { background: var(--sel); font-weight: 600; }
  nav button:disabled { opacity: .4; cursor: not-allowed; }
  nav .k { font-family: var(--mono); font-size: 11px; color: var(--mut); width: 12px; }
  .legend { font-size: 11px; color: var(--fg2); display: grid; gap: 3px; padding: 8px; border-top: 1px solid var(--line); }
  .legend .dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 6px; vertical-align: -1px; }
  .legend .dash { display: inline-block; width: 18px; border-top: 2px dashed var(--link); margin-right: 6px; vertical-align: 3px; }
  .work { display: grid; grid-template-rows: auto minmax(0, 1fr); min-height: 0; min-width: 0; }
  .tabbar { display: flex; align-items: flex-end; gap: 2px; padding: 5px 8px 0; background: var(--bg2); border-bottom: 1px solid var(--line); overflow-x: auto; overflow-y: hidden; scrollbar-width: thin; }
  .tab { display: flex; align-items: center; gap: 6px; min-width: 90px; max-width: 230px; flex: 0 1 auto; padding: 5px 6px 5px 11px; border: 1px solid var(--line); border-bottom: 0; border-radius: 7px 7px 0 0; background: var(--panel2); color: var(--fg2); cursor: pointer; font-size: 12px; user-select: none; position: relative; top: 1px; }
  .tab:hover { background: var(--hover); color: var(--fg); }
  .tab.on { background: var(--bg); color: var(--fg); font-weight: 600; border-color: var(--line2); }
  .tab.on::before { content: ''; position: absolute; left: -1px; right: -1px; top: -1px; height: 2px; background: var(--accent); border-radius: 7px 7px 0 0; }
  .tab .tt { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1; }
  .tab .x { background: none; border: 0; color: var(--mut); cursor: pointer; padding: 0 3px; border-radius: 3px; font-size: 11px; line-height: 16px; }
  .tab .x:hover { background: var(--line2); color: var(--fg); }
  .newtab { background: none; border: 0; color: var(--fg2); cursor: pointer; padding: 3px 9px 6px; font-size: 15px; border-radius: 4px; }
  .newtab:hover { background: var(--hover); }
  .panes { position: relative; min-height: 0; min-width: 0; }
  .panes.nocase { display: grid; }
  .panes.nocase .view { min-height: 0; min-width: 0; overflow: auto; padding: 12px; }
  .online { color: var(--warn-fg); border-color: var(--warn-fg); background: var(--warn-bg); }
  .toast { position: fixed; bottom: 14px; right: 14px; padding: 8px 14px; border-radius: var(--radius); background: var(--panel2); border: 1px solid var(--line2); z-index: 2000; max-width: 460px; box-shadow: 0 6px 18px rgba(0,0,0,.35); }
  .toast.error { background: var(--err-bg); color: var(--err-fg); }
  .toast.ok { background: var(--ok-bg); color: var(--ok-fg); }
  :global(.modal-bg) { position: fixed; inset: 0; background: rgba(0,0,0,.55); display: grid; place-items: center; z-index: 1500; }
  :global(.modal) { background: var(--panel); border: 1px solid var(--line2); border-radius: 8px; padding: 18px; width: min(640px, 92vw); max-height: 86vh; overflow: auto; }
</style>
