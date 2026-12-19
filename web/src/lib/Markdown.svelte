<script lang="ts">
  import { marked } from 'marked';
  import DOMPurify from 'dompurify';
  let { source }: { source: string } = $props();

  DOMPurify.addHook('afterSanitizeAttributes', (node) => {
    if (node.tagName === 'A') { node.setAttribute('rel', 'noopener noreferrer'); node.setAttribute('target', '_blank'); }
  });
  const html = $derived(
    DOMPurify.sanitize(marked.parse(source, { async: false, gfm: true, breaks: false }) as string, {
      ALLOWED_URI_REGEXP: /^(?:https?|mailto):/i,
      FORBID_TAGS: ['style', 'form', 'input', 'button', 'iframe', 'img'],
    }),
  );
</script>

<!-- eslint-disable-next-line svelte/no-at-html-tags: sanitised above -->
<div class="markdown" data-testid="preview">{@html html}</div>
