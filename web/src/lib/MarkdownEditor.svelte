<script lang="ts">
  import { untrack } from 'svelte';
  import { EditorView, keymap, placeholder } from '@codemirror/view';
  import { EditorState } from '@codemirror/state';
  import { defaultKeymap, history, historyKeymap } from '@codemirror/commands';
  import { markdown } from '@codemirror/lang-markdown';
  import { syntaxHighlighting, defaultHighlightStyle } from '@codemirror/language';

  let { value, onchange }: { value: string; onchange: (v: string) => void } = $props();
  let host: HTMLDivElement;
  let view: EditorView | undefined;

  $effect(() => {
    view = new EditorView({
      parent: host,
      state: EditorState.create({
        doc: untrack(() => value),
        extensions: [
          history(), keymap.of([...defaultKeymap, ...historyKeymap]), markdown(), syntaxHighlighting(defaultHighlightStyle),
          EditorView.lineWrapping, placeholder('Write in Markdown…'),
          EditorView.updateListener.of((u) => { if (u.docChanged) onchange(u.state.doc.toString()); }),
          EditorView.contentAttributes.of({ 'aria-label': 'Note body', 'data-testid': 'note-body' }),
        ],
      }),
    });
    return () => view?.destroy();
  });

  function wrap(pre: string, post = pre) {
    if (!view) return;
    const { from, to } = view.state.selection.main;
    const sel = view.state.sliceDoc(from, to);
    const before = view.state.sliceDoc(Math.max(0, from - pre.length), from), after = view.state.sliceDoc(to, to + post.length);
    if (before === pre && after === post) {
      view.dispatch({ changes: [{ from: from - pre.length, to: from }, { from: to, to: to + post.length }], selection: { anchor: from - pre.length, head: to - pre.length } });
    } else {
      view.dispatch({ changes: { from, to, insert: pre + sel + post }, selection: { anchor: from + pre.length, head: to + pre.length } });
    }
    view.focus();
  }
  function lines(prefix: string) {
    if (!view) return;
    const { from, to } = view.state.selection.main;
    const a = view.state.doc.lineAt(from).number, b = view.state.doc.lineAt(to).number;
    const all = Array.from({ length: b - a + 1 }, (_, i) => view!.state.doc.line(a + i)).every((l) => l.text.startsWith(prefix));
    const changes = [];
    for (let n = a; n <= b; n++) {
      const l = view.state.doc.line(n);
      changes.push(all ? { from: l.from, to: l.from + prefix.length } : { from: l.from, insert: prefix });
    }
    view.dispatch({ changes });
    view.focus();
  }
  function link() {
    if (!view) return;
    const { from, to } = view.state.selection.main;
    const label = view.state.sliceDoc(from, to);
    view.dispatch({ changes: { from, to, insert: `[${label}](url)` }, selection: { anchor: from + label.length + 3, head: from + label.length + 6 } });
    view.focus();
  }
</script>

<div class="toolbar" role="toolbar" aria-label="Formatting">
  <button type="button" title="Bold" onclick={() => wrap('**')}><b>B</b></button>
  <button type="button" title="Italic" onclick={() => wrap('*')}><i>I</i></button>
  <button type="button" title="Code" onclick={() => wrap('`')}>{'</>'}</button>
  <button type="button" title="Link" onclick={link}>🔗</button>
  <button type="button" title="Heading" onclick={() => lines('# ')}>H</button>
  <button type="button" title="Bullet list" onclick={() => lines('- ')}>•</button>
  <button type="button" title="Checklist" onclick={() => lines('- [ ] ')}>☑</button>
  <button type="button" title="Quote" onclick={() => lines('> ')}>❝</button>
</div>
<div class="editor" bind:this={host}></div>
