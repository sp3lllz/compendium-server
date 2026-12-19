<script lang="ts">
  import { app } from './app.svelte';
  let { onclose }: { onclose: () => void } = $props();
  let kind = $state<'note' | 'link' | 'quote' | 'reminder'>('note');
  let url = $state('');
  let text = $state('');
  let who = $state('');
  let due = $state('');
  let err = $state('');

  function normalise(s: string): string | null {
    let t = s.trim();
    if (!t || /\s/.test(t)) return null;
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(t)) t = 'https://' + t;
    try { const u = new URL(t); return /^https?:$/.test(u.protocol) && u.hostname.includes('.') ? u.href : null; } catch { return null; }
  }

  function submit(e: Event) {
    e.preventDefault(); err = '';
    if (kind === 'note') app.create({ kind: 'note', title: text.trim() });
    else if (kind === 'link') {
      const u = normalise(url);
      if (!u) { err = "That doesn't look like a web address."; return; }
      app.create({ kind: 'link', url: u, title: new URL(u).host });
    } else if (kind === 'quote') {
      if (!text.trim()) { err = 'Type the quote first.'; return; }
      app.create({ kind: 'quote', body: text.trim(), attribution: who.trim() });
    } else {
      const t = new Date(due).getTime();
      if (!text.trim() || Number.isNaN(t)) { err = 'A reminder needs a title and a time.'; return; }
      app.create({ kind: 'reminder', title: text.trim(), due_ms: t });
    }
    onclose();
  }

  function photo(e: Event) {
    const f = (e.currentTarget as HTMLInputElement).files?.[0];
    if (f) { void app.addPhoto(f); onclose(); }
  }
</script>

<div class="overlay" role="presentation" onclick={onclose}>
  <form class="dialog" role="dialog" aria-modal="true" aria-label="New entry" onsubmit={submit} onclick={(e) => e.stopPropagation()}>
    <h2>New entry</h2>
    <div class="seg">
      {#each ['note', 'link', 'quote', 'reminder'] as k}
        <button type="button" class:on={kind === k} data-testid={`kind-${k}`} onclick={() => { kind = k as typeof kind; err = ''; }}>{k[0].toUpperCase() + k.slice(1)}</button>
      {/each}
    </div>
    {#if kind === 'note'}
      <label>Title <input data-testid="new-title" bind:value={text} /></label>
    {:else if kind === 'link'}
      <label>Web address <input data-testid="new-url" bind:value={url} placeholder="example.com/page" autocapitalize="off" /></label>
      <p class="muted small">The web app saves the address only. Titles and offline copies are fetched by the phone apps.</p>
    {:else if kind === 'quote'}
      <label>Quote <textarea data-testid="new-quote" rows="4" bind:value={text}></textarea></label>
      <label>Who said it <input bind:value={who} /></label>
    {:else}
      <label>What to remember <input bind:value={text} /></label>
      <label>When <input type="datetime-local" bind:value={due} /></label>
    {/if}
    {#if err}<p class="error" role="alert">{err}</p>{/if}
    <div class="row">
      <label class="button file">Add a photo <input type="file" accept="image/*" hidden onchange={photo} data-testid="photo-input" /></label>
      <span class="spacer"></span>
      <button type="button" onclick={onclose}>Cancel</button>
      <button class="primary" type="submit" data-testid="create">Create</button>
    </div>
  </form>
</div>
