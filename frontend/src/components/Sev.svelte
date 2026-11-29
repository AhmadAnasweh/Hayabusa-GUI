<script lang="ts">
  import { sev } from '../lib/format';
  let { level, label = '' }: { level: number; label?: string } = $props();
  const s = $derived(sev(level));
</script>

<span class="sev" style="background:{s.color};color:{s.text}" title="Severity: {s.name} (from the Hayabusa rule's level)">{label || s.name}</span>
