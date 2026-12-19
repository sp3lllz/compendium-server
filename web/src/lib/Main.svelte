<script lang="ts">
  import { app } from './app.svelte';
  import EntryList from './EntryList.svelte';
  import Detail from './Detail.svelte';
  import Devices from './Devices.svelte';
  import NewEntry from './NewEntry.svelte';
  import type { Filter } from './types';

  let adding = $state(false);
  const nav: { label: string; f: Filter }[] = [
    { label: 'All', f: 'all' }, { label: 'Notes', f: 'note' }, { label: 'Links', f: 'link' }, { label: 'Quotes', f: 'quote' },
    { label: 'Photos', f: 'photo' }, { label: 'Reminders', f: 'reminder' }, { label: 'Pinned', f: 'pinned' }, { label: 'Archive', f: 'archive' },
  ];
  const same = (a: Filter, b: Filter) => JSON.stringify(a) === JSON.stringify(b);
  const title = $derived(typeof app.filter === 'object' ? `#${app.filter.tag}` : nav.find((n) => n.f === app.filter)?.label ?? '');
</script>

<div class="layout">
  <nav class="sidebar" aria-label="Collections">
    <h1><img src="/favicon.svg" alt="" width="24" height="24" /> Compendium</h1>
    {#each nav as n}
      <button class="navitem" class:active={same(app.filter, n.f)} onclick={() => { app.filter = n.f; app.query = ''; }}>{n.label}</button>
    {/each}
    {#if app.tags.length}
      <h3>Tags</h3>
      {#each app.tags as t}
        <button class="navitem" class:active={same(app.filter, { tag: t })} onclick={() => { app.filter = { tag: t }; app.query = ''; }}># {t}</button>
      {/each}
    {/if}
    <div class="spacer"></div>
    <button class="navitem" data-testid="devices-button" onclick={() => (app.showDevices = true)}>Devices</button>
    <button class="navitem" data-testid="lock" onclick={() => app.lock()}>Lock</button>
    <p class="muted small status">{app.syncing ? 'Syncing…' : app.lastSync ? 'Synced' : ''}</p>
  </nav>

  <section class="list">
    <header>
      <h2>{title}</h2>
      <button class="primary" data-testid="new-entry" onclick={() => (adding = true)}>+ New</button>
    </header>
    <input class="search" type="search" placeholder="Search" aria-label="Search" data-testid="search" bind:value={app.query} />
    <EntryList />
  </section>

  <section class="detail">
    {#if app.selected}
      {#key app.selected.id}<Detail entry={app.selected} />{/key}
    {:else}
      <div class="center"><p class="muted">Select an entry, or create a new one.</p></div>
    {/if}
  </section>
</div>

{#if adding}<NewEntry onclose={() => (adding = false)} />{/if}
{#if app.showDevices}<Devices />{/if}
{#if app.error}<div class="toast" role="alert" data-testid="error">{app.error} <button onclick={() => (app.error = '')} aria-label="Dismiss">×</button></div>{/if}
