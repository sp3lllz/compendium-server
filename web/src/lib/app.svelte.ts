import { Api, HttpError, type SlotInfo } from './api';
import { createPasskey, getSecret, passkeysSupported, PasskeyError, rpId } from './passkey';
import { kvDel, kvGet, kvSet } from './db';
import { b64url, fromB64, newDeviceKeys, pkceChallenge, publicRaw, randomVerifier, recallKey, rememberKey, toB64, type Remembered } from './crypto';
import { Sync } from './sync';
import { loadWasm, Session, NewVault } from './wasm';
import type { DeviceRow, Entry, Filter, Patch } from './types';

type Phase = 'loading' | 'signin' | 'phrase' | 'create' | 'unlock' | 'ready';

interface StoredDevice { id: string; keys: CryptoKeyPair }

const word = (s: string) => s.trim().toLowerCase().split(/\s+/).filter(Boolean);

class AppState {
  phase = $state<Phase>('loading');
  error = $state('');
  busy = $state(false);
  mode = $state<{ oidc: boolean; dev_insecure: boolean } | null>(null);
  entries = $state<Entry[]>([]);
  filter = $state<Filter>('all');
  query = $state('');
  selectedId = $state<string | null>(null);
  devices = $state<DeviceRow[]>([]);
  showDevices = $state(false);
  syncing = $state(false);
  lastSync = $state<number | null>(null);
  newPhrase = $state('');       // shown once while creating a vault
  /** Passkeys on this account that work on this domain. */
  passkeys = $state<SlotInfo[]>([]);
  canPasskey = passkeysSupported();

  private api = new Api();
  private session: Session | null = null;
  private sync: Sync | null = null;
  private device: StoredDevice | null = null;
  private enrolToken: string | null = null;
  private escrow: { epoch: number; blob: string } | null = null;
  private pendingVault: NewVault | null = null;
  private abort: AbortController | null = null;
  private saveTimers = new Map<string, ReturnType<typeof setTimeout>>();

  // ---------- derived ----------
  tags = $derived([...new Set(this.entries.filter((e) => !e.archived).flatMap((e) => e.tags))].sort());

  visible = $derived.by(() => {
    const f = this.filter;
    const q = this.query.trim().toLowerCase();
    let list = this.entries.filter((e) => (f === 'archive' ? e.archived : !e.archived));
    if (f === 'pinned') list = list.filter((e) => e.pinned);
    else if (typeof f === 'object') list = list.filter((e) => e.tags.includes(f.tag));
    else if (f !== 'all' && f !== 'archive') list = list.filter((e) => e.kind === f);
    if (q) {
      const terms = q.split(/\s+/);
      list = this.entries.filter((e) => {
        const hay = [e.title, e.body, e.url, e.attribution, e.description, ...e.tags].join(' ').toLowerCase();
        return terms.every((t) => hay.includes(t));
      });
    }
    return list;
  });

  selected = $derived(this.entries.find((e) => e.id === this.selectedId) ?? null);

  // ---------- boot ----------
  async start() {
    try {
      await loadWasm();
      if (!crypto?.subtle) throw new Error('This page needs a secure connection (HTTPS) to use encryption.');
      this.mode = await this.api.mode();
      if (location.pathname === '/auth/callback') return await this.finishOidc();
      this.device = (await kvGet<StoredDevice>('device')) ?? null;
      if (!this.device) { this.phase = 'signin'; return; }
      try { await this.api.login(this.device.id, this.device.keys); }
      catch (e) {
        if (e instanceof HttpError && e.status === 401) { await this.forgetDevice('This browser was removed from your account. Sign in again to reconnect.'); return; }
        throw e;
      }
      const escrows = await this.api.escrows();
      this.escrow = escrows[0] ?? null;
      await this.loadPasskeys();
      const remembered = await kvGet<Remembered>('remember');
      if (remembered && this.escrow) {
        try {
          this.session = Session.fromKey(await recallKey(remembered), remembered.epoch);
          return await this.enter();
        } catch { await kvDel('remember'); }
      }
      this.phase = 'unlock';
    } catch (e) { this.fail(e); this.phase = this.phase === 'loading' ? 'signin' : this.phase; }
  }

  private fail(e: unknown) { this.error = e instanceof Error ? e.message : String(e); }

  // ---------- sign-in ----------
  async signIn() {
    this.error = '';
    try {
      if (this.mode?.dev_insecure && !this.mode.oidc) {
        // Development servers only: ?dev_account=NAME picks the account, otherwise a fresh one.
        const name = new URLSearchParams(location.search).get('dev_account') ?? 'web-' + b64url(crypto.getRandomValues(new Uint8Array(8)));
        this.enrolToken = (await this.api.devEnrol(name)).token;
        return await this.afterEnrol();
      }
      const verifier = randomVerifier(), state = randomVerifier();
      sessionStorage.setItem('oidc', JSON.stringify({ verifier, state }));
      const q = new URLSearchParams({ redirect_uri: `${location.origin}/auth/callback`, code_challenge: await pkceChallenge(verifier), state });
      location.href = `/v1/auth/oidc/start?${q}`;
    } catch (e) { this.fail(e); }
  }

  private async finishOidc() {
    const p = new URLSearchParams(location.search);
    const saved = JSON.parse(sessionStorage.getItem('oidc') ?? 'null');
    sessionStorage.removeItem('oidc');
    history.replaceState(null, '', '/');
    if (!saved || p.get('state') !== saved.state || !p.get('code')) { this.error = 'Sign-in did not complete. Please try again.'; this.phase = 'signin'; return; }
    try {
      this.enrolToken = (await this.api.oidcExchange(p.get('code')!, saved.verifier)).token;
      await this.afterEnrol();
    } catch (e) { this.fail(e); this.phase = 'signin'; }
  }

  private async afterEnrol() {
    const escrows = await this.api.escrows(this.enrolToken);
    this.escrow = escrows[0] ?? null;
    if (this.escrow) { await this.loadPasskeys(this.enrolToken); this.phase = 'phrase'; return; }
    this.pendingVault = Session.newVault();
    this.newPhrase = this.pendingVault.phrase;
    this.phase = 'create';
  }

  /** Joining an existing account from this browser. */
  async joinWithPhrase(phrase: string, remember: boolean) {
    this.busy = true; this.error = '';
    try {
      if (!this.escrow) throw new Error('No vault found on this account.');
      this.session = Session.unlock(phrase, fromB64(this.escrow.blob), this.escrow.epoch);
      await this.registerDevice();
      if (remember) await this.remember();
      await this.enter();
    } catch (e) { this.session = null; this.fail(e); } finally { this.busy = false; }
  }

  /** Re-opening an already registered browser. */
  async unlockWithPhrase(phrase: string, remember: boolean) {
    this.busy = true; this.error = '';
    try {
      if (!this.escrow) throw new Error('No vault found on this account.');
      this.session = Session.unlock(phrase, fromB64(this.escrow.blob), this.escrow.epoch);
      if (remember) await this.remember();
      await this.enter();
    } catch (e) { this.session = null; this.fail(e); } finally { this.busy = false; }
  }

  async loadPasskeys(token?: string | null) {
    if (!this.canPasskey) { this.passkeys = []; return; }
    try { this.passkeys = (await this.api.slots(token)).filter((p) => p.rp_id === rpId()); } catch { this.passkeys = []; }
  }

  /** Unlock (or join, from a new browser) with a passkey instead of the phrase. */
  async unlockWithPasskey(remember: boolean) {
    this.busy = true; this.error = '';
    try {
      const slots = this.passkeys;
      if (!slots.length) throw new PasskeyError('No passkey is set up for this account on this address.');
      const got = await getSecret(slots.map((p) => p.credential_id), Session.passkeySalt());
      const slot = slots.find((p) => p.credential_id === got.id) ?? slots[0];
      this.session = Session.unlockWithPasskey(got.secret, fromB64(slot.blob), slot.epoch);
      if (this.phase === 'phrase') await this.registerDevice();
      if (remember) await this.remember();
      await this.enter();
    } catch (e) { this.session = null; this.fail(e); } finally { this.busy = false; }
  }

  /** Adds a passkey. Asking for the phrase proves the user holds their backup, and lets the slot carry it. */
  async addPasskey(phrase: string): Promise<boolean> {
    this.busy = true; this.error = '';
    try {
      // The phrase must be this account's own, or the slot would carry the wrong backup.
      const esc = (await this.api.escrows())[0];
      if (!esc) throw new Error('No vault found on this account.');
      try { Session.unlock(phrase, fromB64(esc.blob), esc.epoch).free(); } catch { throw new Error('That recovery phrase does not match this account.'); }
      const created = await createPasskey(Session.passkeySalt(), 'Compendium');
      const slot: SlotInfo = { credential_id: created.id, rp_id: rpId(), epoch: this.session!.epoch(), blob: toB64(this.session!.passkeySlot(created.secret, phrase)) };
      await this.api.putSlot(slot);
      await this.loadPasskeys();
      return true;
    } catch (e) { this.fail(e); return false; } finally { this.busy = false; }
  }

  async removePasskey(id: string) {
    try { await this.api.deleteSlot(id); await this.loadPasskeys(); } catch (e) { this.fail(e); }
  }

  async createVault(confirm: string, remember: boolean) {
    this.error = '';
    const w = word(this.newPhrase), typed = word(confirm);
    if (typed.length !== 3 || typed[0] !== w[3] || typed[1] !== w[11] || typed[2] !== w[19]) { this.error = 'Those words do not match. Check your saved phrase.'; return; }
    this.busy = true;
    try {
      const v = this.pendingVault!;
      const escrowBlob = v.escrow;
      this.session = v.takeSession();
      await this.registerDevice();
      await this.api.putEscrow(this.session.epoch(), toB64(escrowBlob));
      this.pendingVault = null; this.newPhrase = '';
      if (remember) await this.remember();
      await this.enter();
    } catch (e) { this.fail(e); } finally { this.busy = false; }
  }

  private async registerDevice() {
    const keys = await newDeviceKeys();
    const name = this.browserName();
    const d = await this.api.register(this.enrolToken!, await publicRaw(keys), this.session!.sealDeviceName(name));
    this.device = { id: d.id, keys };
    await kvSet('device', this.device);
    this.enrolToken = null;
    await this.api.login(d.id, keys);
  }

  private browserName(): string {
    const ua = navigator.userAgent;
    const b = /Firefox\//.test(ua) ? 'Firefox' : /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
    const os = /Mac OS X/.test(ua) ? 'macOS' : /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /Linux/.test(ua) ? 'Linux' : /iPhone|iPad/.test(ua) ? 'iOS' : '';
    return os ? `${b} on ${os} (web)` : `${b} (web)`;
  }

  private async remember() {
    await kvSet('remember', await rememberKey(this.session!.keyBytes(), this.session!.epoch()));
  }

  private async forgetDevice(msg = '') {
    this.abort?.abort();
    await kvDel('device'); await kvDel('remember');
    this.device = null; this.session = null; this.sync = null; this.entries = [];
    this.phase = 'signin'; this.error = msg;
  }

  // ---------- running ----------
  private async enter() {
    const session = this.session!;
    this.sync = new Sync(this.api, session, () => this.api.login(this.device!.id, this.device!.keys));
    this.phase = 'ready';
    await this.syncNow();
    this.abort = new AbortController();
    this.sync.listen(() => void this.syncNow(), this.abort.signal);
    void this.loadDevices();
  }

  private refresh() {
    if (!this.session) return;
    this.entries = JSON.parse(this.session.entries()) as Entry[];
  }

  async syncNow() {
    if (!this.sync) return;
    this.syncing = true;
    try { await this.sync.run(); this.lastSync = Date.now(); this.error = ''; }
    catch (e) {
      if (e instanceof HttpError && e.status === 401) { await this.forgetDevice('This browser was removed from your account.'); return; }
      this.fail(e);
    } finally { this.syncing = false; this.refresh(); }
  }

  // ---------- editing ----------
  create(fields: Record<string, unknown>): string | null {
    try {
      const id = this.session!.create(JSON.stringify(fields));
      this.refresh(); void this.syncNow();
      this.selectedId = id;
      return id;
    } catch (e) { this.fail(e); return null; }
  }

  /** Debounced: edits made in the editor are saved shortly after typing stops. */
  update(id: string, patch: Patch, immediate = false) {
    try {
      this.session!.update(id, JSON.stringify(patch));
      this.refresh();
    } catch (e) { this.fail(e); return; }
    clearTimeout(this.saveTimers.get(id));
    const go = () => { this.saveTimers.delete(id); void this.syncNow(); };
    if (immediate) go(); else this.saveTimers.set(id, setTimeout(go, 800));
  }

  remove(id: string) {
    try {
      this.session!.remove(id);
      if (this.selectedId === id) this.selectedId = null;
      this.refresh(); void this.syncNow();
    } catch (e) { this.fail(e); }
  }

  async addPhoto(file: File) {
    if (!this.sync || !this.session) return;
    this.busy = true;
    try {
      const [full, thumb] = [await reencode(file, 2560, 0.85), await reencode(file, 480, 0.7)];   // drops EXIF/GPS
      const blobId = this.session.newBlobId(), thumbId = this.session.newBlobId();
      await this.sync.putBlob(blobId, full); await this.sync.putBlob(thumbId, thumb);
      this.create({ kind: 'photo', blob_id: blobId, thumb_id: thumbId, description: file.name.replace(/\.[^.]+$/, '') });
    } catch (e) { this.fail(e); } finally { this.busy = false; }
  }

  blobUrl(id: string, type = 'image/jpeg') { return this.sync!.blobUrl(id, type); }
  blobText(id: string) { return this.sync!.blobText(id); }

  // ---------- devices ----------
  async loadDevices() {
    try {
      const list = await this.api.devices();
      this.devices = list.map((d) => ({
        id: d.id, mine: d.id === this.device?.id, lastSeen: d.last_seen * 1000,
        name: this.session?.openDeviceName(fromB64(d.name_enc)) ?? 'Unknown device',
      }));
    } catch (e) { this.fail(e); }
  }

  async removeDevice(id: string) {
    try {
      await this.api.revoke(id);
      if (id === this.device?.id) return await this.forgetDevice();
      await this.loadDevices();
    } catch (e) { this.fail(e); }
  }

  async signOut() { await this.removeDevice(this.device!.id); }

  lock() { this.abort?.abort(); void kvDel('remember'); this.session = null; this.sync = null; this.entries = []; this.phase = 'unlock'; }
}

async function reencode(file: File, maxEdge: number, quality: number): Promise<Uint8Array> {
  const bmp = await createImageBitmap(file, { imageOrientation: 'from-image' });
  const scale = Math.min(1, maxEdge / Math.max(bmp.width, bmp.height));
  const c = document.createElement('canvas');
  c.width = Math.round(bmp.width * scale); c.height = Math.round(bmp.height * scale);
  c.getContext('2d')!.drawImage(bmp, 0, 0, c.width, c.height);
  const blob = await new Promise<Blob | null>((res) => c.toBlob(res, 'image/jpeg', quality));
  if (!blob) throw new Error('That image could not be read.');
  return new Uint8Array(await blob.arrayBuffer());
}

export const app = new AppState();
export { b64url };
