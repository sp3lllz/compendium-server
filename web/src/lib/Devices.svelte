<script lang="ts">
  import { app } from './app.svelte';
  $effect(() => { void app.loadDevices(); });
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
    <p class="muted small">Removing a device cuts off its access to the server straight away. It keeps whatever it had already synced.</p>
    <div class="row"><span class="spacer"></span><button onclick={() => (app.showDevices = false)}>Close</button></div>
  </div>
</div>
