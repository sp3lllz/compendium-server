// Browser-side helpers: base64, the device login message, device keys and "stay unlocked".
export function toB64(u: Uint8Array): string {
  let s = '';
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
}
export function fromB64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
export function b64url(u: Uint8Array): string {
  return toB64(u).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function randomVerifier(): string {
  return b64url(crypto.getRandomValues(new Uint8Array(48)));
}
export async function pkceChallenge(verifier: string): Promise<string> {
  return b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
}

/** Exactly what the server expects a device to sign: see compendium_protocol::device::auth_message. */
export function authMessage(deviceId: string, nonce: Uint8Array): Uint8Array {
  const prefix = new TextEncoder().encode('compendium/auth/v1\0');
  const id = new TextEncoder().encode(deviceId);
  const out = new Uint8Array(prefix.length + 4 + id.length + nonce.length);
  out.set(prefix, 0);
  new DataView(out.buffer).setUint32(prefix.length, id.length, false);
  out.set(id, prefix.length + 4);
  out.set(nonce, prefix.length + 4 + id.length);
  return out;
}

export async function newDeviceKeys(): Promise<CryptoKeyPair> {
  // Non-extractable: script running in this page can use the key but never read it.
  return (await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])) as CryptoKeyPair;
}
export async function publicRaw(k: CryptoKeyPair): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey));
}
export async function sign(k: CryptoKeyPair, msg: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, k.privateKey, msg as BufferSource));
}

export interface Remembered { wrapKey: CryptoKey; iv: Uint8Array; ct: Uint8Array; epoch: number }

/** Wrap the vault key with a non-extractable AES key so it can sit in IndexedDB between visits. */
export async function rememberKey(vaultKey: Uint8Array, epoch: number): Promise<Remembered> {
  const wrapKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrapKey, vaultKey as BufferSource));
  return { wrapKey, iv, ct, epoch };
}
export async function recallKey(r: Remembered): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: r.iv as BufferSource }, r.wrapKey, r.ct as BufferSource));
}
