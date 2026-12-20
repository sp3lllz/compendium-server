import { expect, test, type BrowserContext, type Page } from '@playwright/test';

// Needs the stack from deploy/traefik-test (run.sh sets these).
const POCKET = process.env.POCKET_URL ?? 'https://id.localtest.me:8443';
const API_KEY = process.env.POCKET_API_KEY ?? '';
test.skip(!API_KEY, 'run via deploy/traefik-test/run.sh');

async function oneTimeToken(): Promise<string> {
  const h = { 'X-API-Key': API_KEY, 'Content-Type': 'application/json' };
  const users = (await (await fetch(`${POCKET}/api/admin/users`, { headers: h })).json()) as { data: { id: string; username: string }[] };
  const pat = users.data.find((u) => u.username === 'pat')!;
  const t = (await (await fetch(`${POCKET}/api/admin/users/${pat.id}/one-time-access-token`, { method: 'POST', headers: h, body: '{}' })).json()) as { token: string };
  return t.token;
}

/** Logs the browser into Pocket ID the way a user would, without a passkey ceremony. */
async function loginToPocket(ctx: BrowserContext) {
  // Exchanging the one-time token sets the session cookie in this browser context.
  const r = await ctx.request.post(`${POCKET}/api/one-time-access-token`, { data: { token: await oneTimeToken() } });
  expect(r.ok(), `one-time login: ${r.status()}`).toBe(true);
  const me = await ctx.request.get(`${POCKET}/api/users/me`);
  expect(me.status()).toBe(200);
}

async function signInThroughPocket(page: Page) {
  await page.goto('/');
  await page.getByTestId('sign-in').click();
  // Pocket ID has a session, so the authorize step bounces straight back (consent skipped for this client).
  await expect(page).toHaveURL(/compendium\.localtest\.me/, { timeout: 30_000 });
}

test('custom domain over HTTPS: UI, security headers and secure-context crypto', async ({ page, request }) => {
  const r = await request.get('/', { ignoreHTTPSErrors: true });
  expect(r.status()).toBe(200);
  expect(r.headers()['content-security-policy']).toContain("default-src 'self'");
  await page.goto('/');
  await expect(page.getByTestId('sign-in')).toBeVisible();
  expect(await page.evaluate(() => window.isSecureContext && !!crypto.subtle)).toBe(true);
  expect(await page.evaluate(() => location.origin)).toBe('https://compendium.localtest.me:8443');
  // unknown hostnames are not served by this router
  const other = await request.get('https://localtest.me:8443/', { ignoreHTTPSErrors: true }).catch(() => null);
  expect(other === null || other.status() === 404).toBe(true);
});

test('sign in with Pocket ID, create a vault, sync and live-update a second browser', async ({ browser }) => {
  const c1 = await browser.newContext({ ignoreHTTPSErrors: true });
  const c2 = await browser.newContext({ ignoreHTTPSErrors: true });
  await loginToPocket(c1);
  const p1 = await c1.newPage();
  await signInThroughPocket(p1);

  // first sign-in for this Pocket ID user creates a vault, or (on a re-run) asks for the phrase
  let phrase = '';
  if (await p1.getByTestId('new-phrase').isVisible()) {
    phrase = (await p1.getByTestId('new-phrase').innerText()).trim();
    const w = phrase.split(/\s+/);
    await p1.getByTestId('confirm-words').fill(`${w[3]} ${w[11]} ${w[19]}`);
    await p1.getByTestId('create-vault').click();
  } else {
    throw new Error('This Pocket ID user already has a vault; run.sh starts from a clean stack');
  }
  await expect(p1.getByTestId('new-entry')).toBeVisible();

  await p1.getByTestId('new-entry').click();
  await p1.getByTestId('new-title').fill('Through Traefik');
  await p1.getByTestId('create').click();
  await p1.getByTestId('note-body').click();
  await p1.keyboard.type('hello from the homelab');
  await expect(p1.getByText('Synced')).toBeVisible();

  // second browser: signs in as the same Pocket ID user, joins with the phrase
  await loginToPocket(c2);
  const p2 = await c2.newPage();
  await signInThroughPocket(p2);
  await p2.getByTestId('phrase').fill(phrase);
  await p2.getByTestId('unlock').click();
  await expect(p2.getByTestId('entry-list')).toContainText('Through Traefik', { timeout: 20_000 });

  // server-sent events must pass through the proxy unbuffered
  await p1.getByTestId('new-entry').click();
  await p1.getByTestId('kind-quote').click();
  await p1.getByTestId('new-quote').fill('Live through the proxy');
  await p1.getByTestId('create').click();
  await expect(p2.getByTestId('entry-list')).toContainText('Live through the proxy', { timeout: 15_000 });

  // a large encrypted photo passes the proxy
  const big = Buffer.alloc(6 * 1024 * 1024);
  for (let i = 0; i < big.length; i += 4) big.writeUInt32LE((i * 2654435761) >>> 0, i);
  await p1.getByTestId('new-entry').click();
  // build a real, large JPEG in the page so decoding works
  const jpeg = await p1.evaluate(async () => {
    const c = document.createElement('canvas'); c.width = 2400; c.height = 1800;
    const g = c.getContext('2d')!; const id = g.createImageData(c.width, c.height);
    crypto.getRandomValues(id.data.subarray(0, 65536));
    for (let i = 65536; i < id.data.length; i++) id.data[i] = (i * 2654435761) >>> 24;
    g.putImageData(id, 0, 0);
    const b = await new Promise<Blob>((r) => c.toBlob((x) => r(x!), 'image/jpeg', 0.95));
    return Array.from(new Uint8Array(await b.arrayBuffer()));
  });
  expect(jpeg.length).toBeGreaterThan(500_000);
  await p1.getByTestId('photo-input').setInputFiles({ name: 'big.jpg', mimeType: 'image/jpeg', buffer: Buffer.from(jpeg) });
  await expect(p2.getByTestId('entry-list')).toContainText('big', { timeout: 30_000 });

  // devices list (decrypted names) and removal through the proxy
  await p1.getByTestId('devices-button').click();
  await expect(p1.getByTestId('device-list').locator('li')).toHaveCount(2);
  p1.once('dialog', (d) => d.accept());
  await p1.getByTestId('device-list').locator('li').filter({ hasNotText: '(this browser)' }).getByTestId('remove-device').click();
  await expect(p1.getByTestId('device-list').locator('li')).toHaveCount(1);
  await p2.reload();
  await expect(p2.getByTestId('sign-in')).toBeVisible();
  await c1.close(); await c2.close();
});

test('the phone-app redirect flow (custom URL scheme) works through the proxy', async ({ browser }) => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  await loginToPocket(ctx);
  const verifier = 'v'.repeat(64);
  const challenge = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))).toString('base64url');
  let url = `https://compendium.localtest.me:8443/v1/auth/oidc/start?redirect_uri=${encodeURIComponent('compendium://auth')}&code_challenge=${challenge}&state=phone-state`;
  // Follow redirects by hand, like ASWebAuthenticationSession would, until the app's URL scheme appears.
  for (let hop = 0; hop < 8 && !url.startsWith('compendium://'); hop++) {
    const r = await ctx.request.get(url, { maxRedirects: 0 });
    expect([301, 302, 303, 307]).toContain(r.status());
    url = new URL(r.headers()['location'], url).href.replace(/^(compendium):\/\//, 'compendium://');
  }
  expect(url.startsWith('compendium://auth?')).toBe(true);
  const q = new URL(url).searchParams;
  expect(q.get('state')).toBe('phone-state');
  const ex = await ctx.request.post('https://compendium.localtest.me:8443/v1/auth/oidc/exchange', { data: { code: q.get('code'), code_verifier: verifier } });
  expect(ex.status()).toBe(200);
  const { token } = (await ex.json()) as { token: string };
  const esc = await ctx.request.get('https://compendium.localtest.me:8443/v1/escrow', { headers: { Authorization: `Bearer ${token}` } });
  expect(esc.status()).toBe(200);
  expect((await esc.json()).length, 'same Pocket ID user lands in the same account (vault exists)').toBe(1);
  // the code cannot be replayed
  const again = await ctx.request.post('https://compendium.localtest.me:8443/v1/auth/oidc/exchange', { data: { code: q.get('code'), code_verifier: verifier } });
  expect(again.status()).toBe(400);
  await ctx.close();
});
