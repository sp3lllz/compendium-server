<script lang="ts">
  import { app } from './app.svelte';
  import type { Entry } from './types';
  import MarkdownEditor from './MarkdownEditor.svelte';
  import Markdown from './Markdown.svelte';
  import Thumb from './Thumb.svelte';

  let { entry }: { entry: Entry } = $props();
  // Local drafts so typing is never overwritten by a sync that lands mid-edit.
  let title = $state(entry.title);
  let body = $state(entry.body);
  let url = $state(entry.url);
  let attribution = $state(entry.attribution);
  let description = $state(entry.description);
  let tags = $state(entry.tags.join(', '));
  let preview = $state(false);
  let snapshot = $state<string | null>(null);

  const parseTags = (s: string) => s.split(/[,\s]+/).filter(Boolean);
  const toLocal = (ms: number | null) => (ms ? new Date(ms - new Date(ms).getTimezoneOffset() * 60000).toISOString().slice(0, 16) : '');

  async function showSnapshot() {
    snapshot = await app.blobText(entry.snapshot_id);
  }
  function save(patch: Parameters<typeof app.update>[1]) { app.update(entry.id, patch); }
</script>

<article class="entry-detail">
  <header class="actions">
    <button onclick={() => app.update(entry.id, { pinned: !entry.pinned }, true)} aria-pressed={entry.pinned}>{entry.pinned ? 'Unpin' : 'Pin'}</button>
    <button onclick={() => app.update(entry.id, { archived: !entry.archived }, true)}>{entry.archived ? 'Unarchive' : 'Archive'}</button>
    <button class="danger" data-testid="delete" onclick={() => { if (confirm('Delete this entry?')) app.remove(entry.id); }}>Delete</button>
  </header>

  {#if entry.kind === 'note'}
    <input class="title-input" placeholder="Title" aria-label="Title" data-testid="title" bind:value={title} oninput={() => save({ title })} />
    <div class="seg">
      <button class:on={!preview} onclick={() => (preview = false)}>Write</button>
      <button class:on={preview} data-testid="preview-toggle" onclick={() => (preview = true)}>Preview</button>
    </div>
    {#if preview}<Markdown source={body} />
    {:else}<MarkdownEditor value={body} onchange={(v) => { body = v; save({ body: v }); }} />{/if}

  {:else if entry.kind === 'link'}
    {#if entry.thumb_id}<Thumb id={entry.thumb_id} large />{/if}
    <input class="title-input" placeholder="Title" aria-label="Title" data-testid="title" bind:value={title} oninput={() => save({ title })} />
    <label>Address <input aria-label="Address" bind:value={url} oninput={() => save({ url })} /></label>
    {#if entry.description}<p class="muted">{entry.description}</p>{/if}
    {#if /^https?:\/\//i.test(entry.url)}<a class="button" href={entry.url} target="_blank" rel="noopener noreferrer">Open link</a>{/if}
    {#if entry.snapshot_id}<button onclick={showSnapshot}>View saved page</button>{/if}
    {#if snapshot !== null}<iframe title="Saved page" sandbox="" srcdoc={snapshot} class="snapshot"></iframe>{/if}
    <label>Notes <textarea rows="5" bind:value={body} oninput={() => save({ body })}></textarea></label>

  {:else if entry.kind === 'quote'}
    <label>Quote <textarea rows="6" data-testid="quote-text" bind:value={body} oninput={() => save({ body })}></textarea></label>
    <label>Who said it <input bind:value={attribution} oninput={() => save({ attribution })} /></label>
    <label>Address <input bind:value={url} oninput={() => save({ url })} /></label>

  {:else if entry.kind === 'photo'}
    {#if entry.blob_id}<Thumb id={entry.blob_id} large />{/if}
    <label>Caption <input bind:value={description} oninput={() => save({ description })} /></label>

  {:else if entry.kind === 'reminder'}
    <input class="title-input" placeholder="What to remember" aria-label="Title" bind:value={title} oninput={() => save({ title })} />
    <label>When <input type="datetime-local" value={toLocal(entry.due_ms)} onchange={(e) => { const t = new Date(e.currentTarget.value).getTime(); if (!Number.isNaN(t)) app.update(entry.id, { due_ms: t }); }} /></label>
    <label>Repeat
      <select value={entry.repeat_rule} onchange={(e) => app.update(entry.id, { repeat_rule: e.currentTarget.value }, true)}>
        <option value="">Never</option><option value="daily">Daily</option><option value="weekly">Weekly</option><option value="monthly">Monthly</option><option value="yearly">Yearly</option>
      </select>
    </label>
    <label class="check"><input type="checkbox" checked={entry.done} onchange={(e) => app.update(entry.id, { done: e.currentTarget.checked }, true)} /> Done</label>
    <label>Notes <textarea rows="5" bind:value={body} oninput={() => save({ body })}></textarea></label>
  {/if}

  <label>Tags <input placeholder="comma separated" aria-label="Tags" data-testid="tags" bind:value={tags} oninput={() => save({ tags: parseTags(tags) })} /></label>
  <p class="muted small">Edited {new Date(entry.modified_ms).toLocaleString()}</p>
</article>
