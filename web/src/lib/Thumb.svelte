<script lang="ts">
  import { app } from './app.svelte';
  let { id, large = false }: { id: string; large?: boolean } = $props();
  let url = $state('');
  let failed = $state(false);
  $effect(() => {
    let live = true;
    app.blobUrl(id).then((u) => { if (live) url = u; }).catch(() => { if (live) failed = true; });
    return () => { live = false; };
  });
</script>

{#if url}<img class={large ? 'photo' : 'thumb'} src={url} alt="" />
{:else}<span class={large ? 'photo ph' : 'thumb ph'}>{failed ? '⚠' : ''}</span>{/if}
