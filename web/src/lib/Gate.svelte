<script lang="ts">
  import { app } from './app.svelte';
  let phrase = $state('');
  let confirm = $state('');
  let remember = $state(false);
  const words = $derived(app.newPhrase.split(' '));
  const wordCount = $derived(phrase.trim().split(/\s+/).filter(Boolean).length);
</script>

<main class="gate">
  <h1><img src="/favicon.svg" alt="" width="36" height="36" /> Compendium</h1>

  {#if app.phase === 'signin'}
    <p class="muted">Your private commonplace book. Everything is encrypted in your browser before it reaches the server.</p>
    <button class="primary" data-testid="sign-in" onclick={() => app.signIn()}>
      {app.mode?.dev_insecure && !app.mode?.oidc ? 'Sign in (development server)' : 'Sign in'}
    </button>
  {:else if app.phase === 'phrase' || app.phase === 'unlock'}
    <h2>{app.phase === 'phrase' ? 'Unlock your notebook' : 'Unlock your notebook'}</h2>
    {#if app.passkeys.length}
      <button class="primary" data-testid="unlock-passkey" disabled={app.busy} onclick={() => app.unlockWithPasskey(remember)}>Unlock with passkey</button>
      <p class="muted small">Or type your recovery phrase:</p>
    {/if}
    <p class="muted">Type the 24 words you saved when you turned on sync. They never leave this browser.</p>
    <textarea data-testid="phrase" rows="4" bind:value={phrase} autocapitalize="off" autocomplete="off" spellcheck="false" placeholder="word1 word2 word3 …"></textarea>
    <label class="check"><input type="checkbox" bind:checked={remember} data-testid="remember" /> Stay unlocked on this browser</label>
    <p class="muted small">Anyone using this browser profile could open your notebook. Leave unticked on shared computers.</p>
    <button class="primary" data-testid="unlock" disabled={wordCount < 24 || app.busy}
      onclick={() => (app.phase === 'phrase' ? app.joinWithPhrase(phrase, remember) : app.unlockWithPhrase(phrase, remember))}>
      {app.busy ? 'Unlocking…' : app.phase === 'phrase' ? 'Join this account' : 'Unlock'}
    </button>
  {:else if app.phase === 'create'}
    <h2>Create your vault</h2>
    <p>This is your recovery phrase. It is the only way to open your notebook on a new device. <strong>We cannot reset it.</strong> Save it in a password manager or write it down.</p>
    <p class="phrase" data-testid="new-phrase">{app.newPhrase}</p>
    <p>To confirm, type words {[4, 12, 20].join(', ')}:</p>
    <input data-testid="confirm-words" bind:value={confirm} autocapitalize="off" autocomplete="off" spellcheck="false" placeholder="three words, separated by spaces" />
    <label class="check"><input type="checkbox" bind:checked={remember} /> Stay unlocked on this browser</label>
    <button class="primary" data-testid="create-vault" disabled={app.busy} onclick={() => app.createVault(confirm, remember)}>
      {app.busy ? 'Creating…' : 'Create vault'}
    </button>
    <span class="hidden">{words.length}</span>
  {/if}

  {#if app.error}<p class="error" role="alert" data-testid="error">{app.error}</p>{/if}
</main>
