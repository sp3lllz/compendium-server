import { Api, HttpError } from './api';
import { fromB64, toB64 } from './crypto';
import type { Session } from './wasm';

/** Pull, push and blob transfer for one unlocked session. */
export class Sync {
  private cursor = 0;
  private blobCache = new Map<string, Promise<string>>();
  private running: Promise<void> | null = null;
  private again = false;

  constructor(private api: Api, private session: Session, private relogin: () => Promise<void>) {}

  private async authed<T>(fn: () => Promise<T>): Promise<T> {
    try { return await fn(); }
    catch (e) {
      if (e instanceof HttpError && e.status === 401) { await this.relogin(); return fn(); }
      throw e;
    }
  }

  /** Coalesces overlapping calls: at most one round in flight and one queued behind it. */
  run(): Promise<void> {
    if (this.running) { this.again = true; return this.running; }
    this.running = (async () => {
      try {
        do { this.again = false; await this.round(); } while (this.again);
      } finally { this.running = null; }
    })();
    return this.running;
  }

  private async round(): Promise<void> {
    for (let i = 0; i < 5; i++) {
      await this.pull();
      const dirty = JSON.parse(this.session.dirty()) as { id: string; epoch: number; base_version: number; data: string; digest: string }[];
      if (dirty.length === 0) return;
      for (const d of dirty) await this.push(d);
    }
  }

  private async pull(): Promise<void> {
    for (;;) {
      const ch = await this.authed(() => this.api.json<{ records: unknown[]; cursor: number; more: boolean }>('GET', `/v1/changes?since=${this.cursor}&limit=200`));
      if (ch.records.length) {
        const [, failed] = this.session.applyRemote(JSON.stringify(ch.records)).split(',').map(Number);
        if (failed) console.warn(`${failed} records could not be decrypted and were skipped`);
      }
      this.cursor = ch.cursor;
      if (!ch.more) return;
    }
  }

  private async push(d: { id: string; epoch: number; base_version: number; data: string; digest: string }): Promise<void> {
    const r = await this.authed(() => this.api.raw('PUT', `/v1/records/${d.id}`, { json: { epoch: d.epoch, base_version: d.base_version, data: d.data } }));
    if (r.status === 200) {
      const out = (await r.json()) as { version: number };
      this.session.pushed(d.id, out.version, d.digest);
    } else if (r.status === 409) {
      const cur = await r.json();
      if (cur) this.session.applyRemote(JSON.stringify([cur]));   // merged copy is pushed on the next round
    } else {
      throw new HttpError(r.status, `Upload failed (${r.status}).`);
    }
  }

  // ---- blobs ----
  async putBlob(id: string, bytes: Uint8Array): Promise<void> {
    const sealed = this.session.sealBlob(id, bytes);
    const r = await this.authed(() => this.api.raw('PUT', `/v1/blobs/${id}`, { body: sealed }));
    if (r.status !== 201 && r.status !== 204) throw new HttpError(r.status, `Attachment upload failed (${r.status}).`);
  }

  /** Object URL for a decrypted attachment. Cached per blob. */
  blobUrl(id: string, type: string): Promise<string> {
    let p = this.blobCache.get(id);
    if (!p) {
      p = (async () => {
        const r = await this.authed(() => this.api.raw('GET', `/v1/blobs/${id}`));
        if (!r.ok) throw new HttpError(r.status, 'Attachment not available.');
        const plain = this.session.openBlob(id, new Uint8Array(await r.arrayBuffer()));
        return URL.createObjectURL(new Blob([plain as BlobPart], { type }));
      })();
      p.catch(() => this.blobCache.delete(id));
      this.blobCache.set(id, p);
    }
    return p;
  }

  async blobText(id: string): Promise<string> {
    const r = await this.authed(() => this.api.raw('GET', `/v1/blobs/${id}`));
    if (!r.ok) throw new HttpError(r.status, 'Attachment not available.');
    return new TextDecoder().decode(this.session.openBlob(id, new Uint8Array(await r.arrayBuffer())));
  }

  // ---- live updates ----
  /** Server-sent events over fetch (EventSource cannot send an Authorization header). */
  listen(onPing: () => void, signal: AbortSignal): void {
    (async () => {
      let delay = 1000;
      while (!signal.aborted) {
        try {
          const r = await this.authed(() => this.api.raw('GET', '/v1/events'));
          if (!r.ok || !r.body) throw new Error('events unavailable');
          delay = 1000;
          const reader = r.body.pipeThrough(new TextDecoderStream()).getReader();
          signal.addEventListener('abort', () => reader.cancel(), { once: true });
          let buf = '';
          for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += value;
            let i: number;
            while ((i = buf.indexOf('\n')) >= 0) {
              const line = buf.slice(0, i); buf = buf.slice(i + 1);
              if (line.startsWith('event:')) onPing();
            }
          }
        } catch { /* reconnect below */ }
        if (signal.aborted) return;
        await new Promise((res) => setTimeout(res, delay));
        delay = Math.min(delay * 2, 30000);
        onPing();   // catch up after a dropped connection
      }
    })();
  }
}

export { toB64 };
