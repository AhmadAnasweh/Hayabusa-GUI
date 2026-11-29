<script lang="ts">
  import { app } from '../lib/state.svelte';
  let step = $state(0);
  const steps = [
    { t: 'Welcome', b: 'This tool runs Hayabusa over Windows event logs and helps you investigate what it found. Hayabusa is the only detection engine: every alert you see is a Hayabusa detection with its Sigma rule, matched fields and ATT&CK mapping. Original EVTX files are only ever read, never changed.' },
    { t: '1 · Create a case', b: 'On the Case page, choose a folder for the case (it holds the index, Hayabusa output and your notes). Reopen it any time without re-parsing.' },
    { t: '2 · Add evidence', b: 'Pick a folder (subfolders are searched for .evtx files), pick files, drag them onto the window, or collect this machine\'s logs (needs administrator). Then press Start analysis. Progress is shown live; the UI stays usable.' },
    { t: '3 · Find the attack', b: 'Timeline: detections per host, coloured by severity. Shift+drag selects a time range. Network graph: hosts, IPs, users, sessions and processes. Dashed purple lines are analyst-view links, relationships this tool inferred, never detections. Process tree: parent/child chains with full command lines.' },
    { t: '4 · Drill down', b: 'Click any alert, edge or marker to open the raw events behind it in Search. Search works like Kibana: EventID:4624 AND IpAddress:10.0.0.5. Alerts come first; raw events are one tab away.' },
    { t: '5 · Summarise and report', b: 'Attack summary turns the selected range into dated sentences built from event fields. Each sentence links to its source records. Tag items as suspicious, benign or needs review, then export HTML, PDF, DOCX, CSV/JSON, IOC lists or Sigma rules. Every export records the Hayabusa version, rules and input hashes.' },
  ];
  function done() {
    localStorage.setItem('soc.onboarded', '1');
    app.onboarding = false;
  }
</script>

<div class="modal-bg" role="presentation">
  <div class="modal" role="dialog" aria-label="Getting started" aria-modal="true">
    <div class="mut small">Getting started · {step + 1} / {steps.length}</div>
    <h2 style="margin:6px 0 10px">{steps[step].t}</h2>
    <p style="font-size:14px;line-height:1.6">{steps[step].b}</p>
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
  .dots { display: flex; gap: 6px; }
  .dots span { width: 8px; height: 8px; border-radius: 50%; background: var(--line2); }
  .dots span.on { background: var(--accent); }
</style>
