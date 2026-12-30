<script lang="ts">
  // A moving picture of the help. Where it plays by itself (on the pages, on the start page) it stands still for somebody who switched
  // the animations of Windows off; opened on purpose in the help it always moves.
  import { guideSrc, guideStill } from '../lib/guides';
  let { id, alt = '', calm = true, testid = undefined }: { id: string; alt?: string; calm?: boolean; testid?: string } = $props();
</script>

{#key id}
  <picture>
    {#if calm}<source srcset={guideStill(id)} media="(prefers-reduced-motion: reduce)" />{/if}
    <img src={guideSrc(id)} {alt} width="720" height="450" loading="lazy" decoding="async" data-testid={testid} />
  </picture>
{/key}

<style>
  picture { display: contents; }
  img { width: 100%; height: auto; display: block; border: 1px solid var(--line); border-radius: 6px; background: var(--bg2); }
</style>
