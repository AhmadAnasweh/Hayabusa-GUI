<script lang="ts">
  import { call } from '../lib/api';
  import { app, openDetail, toast } from '../lib/state.svelte';
  let rows: any[] = $state([]);
  let filter = $state('');
  $effect(() => {
    void app.dataVersion;
    call('annotations.list').then((r: any) => (rows = r)).catch((e) => toast(String(e), 'error'));
  });
  function open(r: any) {
    const id = r.target_id;
    if (r.target_kind === 'alert') openDetail({ type: 'alert', id: Number(id) });
    else if (r.target_kind === 'event') openDetail({ type: 'event', uid: Number(id) });
    else if (r.target_kind === 'entity') openDetail({ type: 'entity', id: Number(id) });
    else if (r.target_kind === 'link') openDetail({ type: 'link', ids: [Number(id)] });
    else if (r.target_kind === 'process') openDetail({ type: 'process', pkey: id });
  }
  const shown = $derived(rows.filter((r) => !filter || r.tag === filter));
</script>

<div class="col">
  <div class="row">
    <h2>Annotations</h2>
    <label class="inline">Show <select bind:value={filter}><option value="">all</option><option>suspicious</option><option>benign</option><option>needs review</option></select></label>
    <span class="mut small">{shown.length} item(s). Tags and notes are saved in the case and included in exports.</span>
  </div>
  {#if shown.length === 0}
    <div class="empty">Nothing tagged yet. Open any detection, event, entity, link or process and use the tag buttons at the bottom of the panel.</div>
  {:else}
    <table class="grid"><tbody>
      <tr><th>Tag</th><th>Type</th><th>Item</th><th>Note</th><th>Updated</th></tr>
      {#each shown as r}
        <tr class="click" onclick={() => open(r)}>
          <td>{#if r.tag}<span class="chip {r.tag === 'suspicious' ? 'tag-suspicious' : r.tag === 'benign' ? 'tag-benign' : 'tag-review'}">{r.tag}</span>{/if}</td>
          <td>{r.target_kind}</td><td>{r.target_label ?? r.target_id}</td><td>{r.note}</td><td class="small mut">{r.updated}</td>
        </tr>
      {/each}
    </tbody></table>
  {/if}
</div>
