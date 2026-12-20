import { authMessage, fromB64, sign, toB64 } from './crypto';

export class HttpError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export interface SlotInfo { credential_id: string; rp_id: string; epoch: number; blob: string }
export interface Mode { oidc: boolean; dev_insecure: boolean }
export interface DeviceInfo { id: string; name_enc: string; last_seen: number }

/** Plain fetch wrapper for the Compendium server API. Cookies are never used. */
export class Api {
  token: string | null = null;
  constructor(private base = '') {}

  async raw(method: string, path: string, opts: { token?: string | null; json?: unknown; body?: Uint8Array } = {}): Promise<Response> {
    const headers: Record<string, string> = {};
    const t = opts.token === undefined ? this.token : opts.token;
    if (t) headers.Authorization = `Bearer ${t}`;
    let body: BodyInit | undefined;
    if (opts.json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(opts.json); }
    if (opts.body) { headers['Content-Type'] = 'application/octet-stream'; body = opts.body as BodyInit; }
    return fetch(this.base + path, { method, headers, body, credentials: 'omit', cache: 'no-store' });
  }

  private async fail(r: Response): Promise<never> {
    let msg = '';
    try { msg = (await r.json()).error ?? ''; } catch { /* not JSON */ }
    throw new HttpError(r.status, msg || `The server answered ${r.status}.`);
  }

  async json<T>(method: string, path: string, opts: { token?: string | null; json?: unknown } = {}, ok: number[] = [200]): Promise<T> {
    const r = await this.raw(method, path, opts);
    if (!ok.includes(r.status)) await this.fail(r);
    return (await r.json()) as T;
  }

  mode(): Promise<Mode> { return this.json<Mode>('GET', '/v1/auth/mode', { token: null }); }
  devEnrol(name: string): Promise<{ token: string }> { return this.json('POST', '/v1/dev/enrol', { token: null, json: { name } }); }
  oidcExchange(code: string, verifier: string): Promise<{ token: string }> {
    return this.json('POST', '/v1/auth/oidc/exchange', { token: null, json: { code, code_verifier: verifier } });
  }
  escrows(token?: string | null): Promise<{ epoch: number; blob: string }[]> { return this.json('GET', '/v1/escrow', { token }); }
  async putEscrow(epoch: number, blob: string): Promise<void> {
    const r = await this.raw('PUT', `/v1/escrow/${epoch}`, { json: { epoch, blob } });
    if (r.status !== 204) await this.fail(r);
  }
  slots(token?: string | null): Promise<SlotInfo[]> { return this.json('GET', '/v1/slots', { token }); }
  async putSlot(slot: SlotInfo): Promise<void> {
    const r = await this.raw('PUT', '/v1/slots', { json: slot });
    if (r.status !== 204) await this.fail(r);
  }
  async deleteSlot(credentialId: string): Promise<void> {
    const r = await this.raw('DELETE', `/v1/slots/${encodeURIComponent(credentialId)}`);
    if (r.status !== 204) await this.fail(r);
  }
  register(enrol: string, publicKey: Uint8Array, nameEnc: Uint8Array): Promise<{ id: string }> {
    return this.json('POST', '/v1/devices', { token: enrol, json: { public_key: toB64(publicKey), name_enc: toB64(nameEnc) } });
  }

  /** Proves possession of the device key. Throws HttpError(401) if the device was removed. */
  async login(deviceId: string, keys: CryptoKeyPair): Promise<void> {
    const c = await this.json<{ nonce: string }>('POST', '/v1/auth/challenge', { token: null, json: { device_id: deviceId } });
    const nonce = fromB64(c.nonce);
    const sig = await sign(keys, authMessage(deviceId, nonce));
    const t = await this.json<{ token: string }>('POST', '/v1/auth/token', { token: null, json: { device_id: deviceId, nonce: c.nonce, signature: toB64(sig) } });
    this.token = t.token;
  }

  devices(): Promise<DeviceInfo[]> { return this.json('GET', '/v1/devices'); }
  async revoke(id: string): Promise<void> {
    const r = await this.raw('DELETE', `/v1/devices/${id}`);
    if (r.status !== 204) await this.fail(r);
  }
}
