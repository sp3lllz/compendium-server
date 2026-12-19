<script lang="ts">
  import { app } from './app.svelte';
  import type { Entry } from './types';
  import Thumb from './Thumb.svelte';

  const icon = { note: '📝', link: '🔗', quote: '❝', photo: '🖼', reminder: '🔔' } as const;
  function heading(e: Entry): string {
    if (e.kind === 'quote') return `“${e.body.slice(0, 80)}”`;
    if (e.kind === 'photo') return e.description || 'Photo';
    if (e.kind === 'link') return e.title || e.url;
    if (e.title) return e.title;
    return e.body.split('\n').find((l) => l.trim()) ?? 'New note';
  }
  function sub(e: Entry): string {
    if (e.kind === 'link') { try { return new URL(e.url).host; } catch { return e.url; } }
    if (e.kind === 'quote') return e.attribution;
    if (e.kind === 'reminder') return e.done ? 'Done' : e.due_ms ? new Date(e.due_ms).toLocaleString() : '';
    if (e.kind === 'note') return e.body.split('\n').filter((l) => l.trim()).slice(e.title ? 0 : 1, e.title ? 2 : 3).join(' ');
    return '';
  }
</script>

<ul class="entries" data-testid="entry-list">
  {#each app.visible as e (e.id)}
    <li>
      <button class="entry" class:selected={app.selectedId === e.id} onclick={() => (app.selectedId = e.id)}>
        {#if e.thumb_id}<Thumb id={e.thumb_id} />{:else}<span class="kind" aria-hidden="true">{icon[e.kind]}</span>{/if}
        <span class="text">
          <span class="title" class:done={e.kind === 'reminder' && e.done}>{#if e.pinned}📌 {/if}{heading(e)}</span>
          {#if sub(e)}<span class="sub">{sub(e)}</span>{/if}
          {#if e.tags.length}<span class="tags">{e.tags.map((t) => '#' + t).join(' ')}</span>{/if}
        </span>
      </button>
    </li>
  {:else}
    <li class="muted empty">{app.query ? 'No matches.' : 'Nothing here yet.'}</li>
  {/each}
</ul>
