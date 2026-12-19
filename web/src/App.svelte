<script lang="ts">
  import { onMount } from 'svelte';
  import { app } from './lib/app.svelte';
  import Gate from './lib/Gate.svelte';
  import Main from './lib/Main.svelte';

  onMount(() => { void app.start(); });
</script>

{#if app.phase === 'loading'}
  <div class="center"><p class="muted">Loading…</p></div>
{:else if app.phase === 'ready'}
  <Main />
{:else}
  <Gate />
{/if}
