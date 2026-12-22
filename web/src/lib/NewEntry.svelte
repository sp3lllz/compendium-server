<script lang="ts">
  import { app } from './app.svelte';
  import PlaceFields from './PlaceFields.svelte';
  import { parsePlace, type Place } from './place';
  let { onclose }: { onclose: () => void } = $props();
  let kind = $state<'note' | 'link' | 'reminder'>('note');
  let url = $state('');
  let text = $state('');
  let due = $state('');
  let urgent = $state(false);
  let place = $state<Place>({ trigger: '', name: '', lat: '', lon: '', radius: '200' });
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
    } else {
      const t = due ? new Date(due).getTime() : null;
      if (!text.trim()) { err = 'A reminder needs a title.'; return; }
      if (t !== null && Number.isNaN(t)) { err = 'That time is not valid.'; return; }
      const fields: Record<string, unknown> = { kind: 'reminder', title: text.trim(), urgent };
      if (t !== null) fields.due_ms = t;
      if (place.trigger) {
        const r = parsePlace(place);
        if (typeof r === 'string') { err = r; return; }
        Object.assign(fields, { location_trigger: place.trigger, location_name: place.name.trim(), ...r });
      }
      if (t === null && !place.trigger) { err = 'Pick a time, a place or both.'; return; }
      app.create(fields);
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
      {#each ['note', 'link', 'reminder'] as k}
        <button type="button" class:on={kind === k} data-testid={`kind-${k}`} onclick={() => { kind = k as typeof kind; err = ''; }}>{k[0].toUpperCase() + k.slice(1)}</button>
      {/each}
    </div>
    {#if kind === 'note'}
      <label>Title <input data-testid="new-title" bind:value={text} /></label>
    {:else if kind === 'link'}
      <label>Web address <input data-testid="new-url" bind:value={url} placeholder="example.com/page" autocapitalize="off" /></label>
      <p class="muted small">The web app saves the address only. Titles and offline copies are fetched by the phone apps.</p>
    {:else}
      <label>What to remember <input data-testid="new-reminder" bind:value={text} /></label>
      <label>When <input type="datetime-local" data-testid="new-due" bind:value={due} /></label>
      <label class="check"><input type="checkbox" data-testid="new-urgent" bind:checked={urgent} /> Urgent</label>
      <PlaceFields bind:place />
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
