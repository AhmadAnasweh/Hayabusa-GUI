<script lang="ts">
  // The first start: seven steps, each with a short moving picture of the app.
  import { app, prefs } from '../lib/state.svelte';
  import GuideGif from './GuideGif.svelte';
  let step = $state(0);
  const steps: { t: string; b: string; g?: string }[] = [
    { t: 'Welcome', b: 'Hayabusa GUI turns Windows event logs into a finished attack timeline. It runs in your browser, served by a small program on this computer only (127.0.0.1). Hayabusa finds the detections; your evidence files are only read, never changed.' },
    { t: 'Open a case', g: 'new-case', b: 'Choose a folder with .evtx files and Hayabusa runs over them. You can also import Hayabusa results you already have. Your last case opens by itself next time.' },
    { t: 'Read an alert', g: 'read-alert', b: 'Click an alert: what was run, by which program and which user stands on top. The rule and the evidence are at the bottom. "Show in process tree" shows what started it.' },
    { t: 'Put it on the timeline', g: 'add-to-timeline', b: 'Right-click an alert on any page and add it to the timeline, with an attack phase or without. Faster: point at it and press A. Ctrl+Z takes it back.' },
    { t: 'Select many at once', g: 'select-many', b: 'Hold the mouse and pull over alerts to select them, then right-click. On the detection timeline, "Select events" pulls a box over them.' },
    { t: 'Finish the timeline', g: 'edit-timeline', b: 'The Hayabusa Timeline sorts itself. Add custom events for what the logs do not hold, pick a template, and copy it into Word as an image, or export every detail.' },
    { t: 'Lost? Press F1', g: 'themes', b: 'Every page has such a picture on top until you press "Got it". F1, or "Show me how" in the sidebar, brings it back at any time and stays beside your work. "Themes" at the top changes the look.' },
  ];
  const s = $derived(steps[step]);
  function done() {
    prefs.onboarded = true;
    app.onboarding = false;
  }
</script>

<div class="modal-bg" role="presentation">
  <div class="modal ob" role="dialog" aria-label="Getting started" aria-modal="true">
    <div class="mut small">Getting started · {step + 1} / {steps.length}</div>
    <h2>{s.t}</h2>
    {#if s.g}<GuideGif id={s.g} alt="{s.t}: moving picture" />{/if}
    <p>{s.b}</p>
    <div class="dots">{#each steps as _, i}<span class:on={i === step}></span>{/each}</div>
    <div class="row" style="margin-top:14px">
      <button class="btn ghost" onclick={done}>Skip</button>
      <div class="spacer"></div>
      {#if step > 0}<button class="btn" onclick={() => step--}>Back</button>{/if}
      {#if step < steps.length - 1}<button class="btn primary" onclick={() => step++}>Next</button>{:else}<button class="btn primary" onclick={done}>Start</button>{/if}
    </div>
  </div>
</div>

<style>
  .ob { width: min(700px, 94vw); }
  h2 { margin: 6px 0 10px; }
  p { font-size: 14px; line-height: 1.6; margin: 10px 0; }
  .dots { display: flex; gap: 6px; }
  .dots span { width: 8px; height: 8px; border-radius: 50%; background: var(--line2); }
  .dots span.on { background: var(--accent); }
</style>
