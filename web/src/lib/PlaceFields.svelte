<script lang="ts">
  // Place for a reminder. Coordinates are typed (or taken from this device); nothing is looked up online.
  import { parsePlace, type Place } from './place';
  let { place = $bindable(), onchange }: { place: Place; onchange?: () => void } = $props();
  let err = $state('');

  function check() {
    if (place.trigger) { const r = parsePlace(place); err = typeof r === 'string' ? r : ''; } else err = '';
    onchange?.();
  }
  function here() {
    navigator.geolocation?.getCurrentPosition((pos) => {
      place.lat = pos.coords.latitude.toFixed(5); place.lon = pos.coords.longitude.toFixed(5);
      if (!place.trigger) place.trigger = 'arrive';
      check();
    }, () => { err = 'Location is not available.'; });
  }
</script>

<fieldset class="place">
  <legend>Place</legend>
  <label>Remind me
    <select data-testid="place-trigger" bind:value={place.trigger} onchange={check}>
      <option value="">Nowhere</option><option value="arrive">When I arrive</option><option value="leave">When I leave</option>
    </select>
  </label>
  {#if place.trigger}
    <label>Name <input data-testid="place-name" bind:value={place.name} oninput={check} /></label>
    <div class="row">
      <label>Latitude <input data-testid="place-lat" inputmode="decimal" bind:value={place.lat} oninput={check} /></label>
      <label>Longitude <input data-testid="place-lon" inputmode="decimal" bind:value={place.lon} oninput={check} /></label>
      <label>Radius <input placeholder="m" data-testid="place-radius" inputmode="numeric" bind:value={place.radius} oninput={check} /></label>
    </div>
    <button type="button" onclick={here}>Use my location</button>
    {#if err}<p class="error" role="alert" data-testid="place-error">{err}</p>{/if}
  {/if}
</fieldset>
