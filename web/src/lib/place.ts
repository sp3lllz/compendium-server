export interface Place { trigger: string; name: string; lat: string; lon: string; radius: string }

/** Validate typed coordinates. Returns the fields to send, or a short error message. */
export function parsePlace(p: Place): { latitude: number; longitude: number; radius_m: number } | string {
  const lat = Number(p.lat.trim().replace(',', '.')), lon = Number(p.lon.trim().replace(',', '.'));
  if (p.lat.trim() === '' || p.lon.trim() === '' || !Number.isFinite(lat) || !Number.isFinite(lon)) return 'Enter latitude and longitude.';
  if (Math.abs(lat) > 90 || Math.abs(lon) > 180) return 'Latitude is -90 to 90, longitude -180 to 180.';
  const r = p.radius.trim() === '' ? 200 : Math.round(Number(p.radius));
  if (!Number.isFinite(r) || r < 50 || r > 50000) return 'Radius is 50 to 50000 m.';
  return { latitude: lat, longitude: lon, radius_m: r };
}
