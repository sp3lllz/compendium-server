import { b64url, fromB64 } from './crypto';

/** Passkeys used as a key source (WebAuthn PRF). Nothing is verified by a server. */
export const passkeysSupported = () => typeof PublicKeyCredential !== 'undefined' && !!navigator.credentials;

const buf = (u: Uint8Array): ArrayBuffer => u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength) as ArrayBuffer;
const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));

export class PasskeyError extends Error {}

function prfOf(cred: PublicKeyCredential): Uint8Array | null {
  const r = (cred.getClientExtensionResults() as { prf?: { results?: { first?: ArrayBuffer } } }).prf;
  return r?.results?.first ? new Uint8Array(r.results.first) : null;
}

/** The relying-party id is this site's hostname, so each self-hosted domain has its own passkeys. */
export const rpId = () => location.hostname;

/** Creates a passkey and returns its credential id and the PRF secret for `salt`. */
export async function createPasskey(salt: Uint8Array, label: string): Promise<{ id: string; secret: Uint8Array }> {
  let cred: PublicKeyCredential | null;
  try {
    cred = (await navigator.credentials.create({
      publicKey: {
        rp: { id: rpId(), name: 'Compendium' }, user: { id: buf(rand(16)), name: label, displayName: label },
        challenge: buf(rand(32)), pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
        extensions: { prf: { eval: { first: buf(salt) } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
  } catch { throw new PasskeyError('Passkey setup was cancelled.'); }
  if (!cred) throw new PasskeyError('Passkey setup was cancelled.');
  const id = b64url(new Uint8Array(cred.rawId));
  const direct = prfOf(cred);
  if (direct) return { id, secret: direct };
  // Many authenticators only evaluate the PRF on a later sign-in.
  const again = await getSecret([id], salt);
  return { id, secret: again.secret };
}

/** Asks for one of the given passkeys and returns the PRF secret for `salt`. */
export async function getSecret(credentialIds: string[], salt: Uint8Array): Promise<{ id: string; secret: Uint8Array }> {
  let cred: PublicKeyCredential | null;
  try {
    cred = (await navigator.credentials.get({
      publicKey: {
        rpId: rpId(), challenge: buf(rand(32)), userVerification: 'required',
        allowCredentials: credentialIds.map((id) => ({ type: 'public-key' as const, id: buf(fromB64(id.replace(/-/g, '+').replace(/_/g, '/'))) })),
        extensions: { prf: { eval: { first: buf(salt) } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
  } catch { throw new PasskeyError('Passkey unlock was cancelled.'); }
  if (!cred) throw new PasskeyError('Passkey unlock was cancelled.');
  const secret = prfOf(cred);
  if (!secret) throw new PasskeyError("This passkey can't unlock Compendium: its provider doesn't support the PRF extension. Use your recovery phrase.");
  return { id: b64url(new Uint8Array(cred.rawId)), secret };
}
