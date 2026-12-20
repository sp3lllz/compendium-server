<script lang="ts">
  import { app } from './app.svelte';
  $effect(() => { void app.loadDevices(); void app.loadPasskeys(); });
  let adding = $state(false);
  let phrase = $state('');
  async function add() { if (await app.addPasskey(phrase)) { adding = false; phrase = ''; } }
</script>

<div class="overlay" role="presentation" onclick={() => (app.showDevices = false)}>
  <div class="dialog" role="dialog" aria-modal="true" aria-label="Devices" onclick={(e) => e.stopPropagation()}>
    <h2>Connected devices</h2>
    <ul class="devices" data-testid="device-list">
      {#each app.devices as d (d.id)}
        <li>
          <div><strong>{d.name}</strong>{d.mine ? ' (this browser)' : ''}<br /><span class="muted small">Last seen {new Date(d.lastSeen).toLocaleString()}</span></div>
          <button class="danger" data-testid="remove-device" onclick={() => { if (confirm(d.mine ? 'Sign this browser out?' : `Remove ${d.name}?`)) void app.removeDevice(d.id); }}>
            {d.mine ? 'Sign out' : 'Remove'}
          </button>
        </li>
      {/each}
    </ul>
    {#if app.canPasskey}
      <h2>Passkeys</h2>
      <ul class="devices" data-testid="passkey-list">
        {#each app.passkeys as p (p.credential_id)}
          <li><div>Passkey <span class="muted small">…{p.credential_id.slice(-6)}</span></div>
            <button class="danger" data-testid="remove-passkey" onclick={() => { if (confirm('Remove this passkey? You can still unlock with your recovery phrase.')) void app.removePasskey(p.credential_id); }}>Remove</button></li>
        {/each}
      </ul>
      {#if adding}
        <p class="muted small">Enter your recovery phrase to confirm you have it, then choose a passkey. It lets you open Compendium on a new device without typing the phrase.</p>
        <textarea data-testid="passkey-phrase" rows="3" bind:value={phrase} autocapitalize="off" autocomplete="off" spellcheck="false" placeholder="24-word recovery phrase"></textarea>
        <div class="row"><button class="primary" data-testid="passkey-create" disabled={app.busy || phrase.trim().split(/\s+/).length < 24} onclick={add}>Create passkey</button><button onclick={() => (adding = false)}>Cancel</button></div>
      {:else}
        <button data-testid="add-passkey" onclick={() => (adding = true)}>Add a passkey</button>
      {/if}
    {/if}
    <p class="muted small">Removing a device cuts off its access to the server straight away. It keeps whatever it had already synced.</p>
    <div class="row"><span class="spacer"></span><button onclick={() => (app.showDevices = false)}>Close</button></div>
  </div>
</div>
