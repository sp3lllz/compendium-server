import { expect, test, type BrowserContext, type Page } from '@playwright/test';

const phraseWords = (s: string) => s.trim().split(/\s+/);

async function createVault(page: Page, account = ''): Promise<string> {
  await page.goto(account ? `/?dev_account=${account}` : '/');
  await page.getByTestId('sign-in').click();
  const phrase = (await page.getByTestId('new-phrase').innerText()).trim();
  const w = phraseWords(phrase);
  expect(w).toHaveLength(24);
  await page.getByTestId('confirm-words').fill('wrong words here');
  await page.getByTestId('create-vault').click();
  await expect(page.getByTestId('error')).toBeVisible();
  await page.getByTestId('confirm-words').fill(`${w[3]} ${w[11]} ${w[19]}`);
  await page.getByTestId('create-vault').click();
  await expect(page.getByTestId('new-entry')).toBeVisible();
  return phrase;
}

async function addNote(page: Page, title: string, body: string) {
  await page.getByTestId('new-entry').click();
  await page.getByTestId('new-title').fill(title);
  await page.getByTestId('create').click();
  await page.getByTestId('note-body').click();
  await page.keyboard.type(body);
}

async function join(ctx: BrowserContext, phrase: string, account: string): Promise<Page> {
  const p = await ctx.newPage();
  await p.goto(`/?dev_account=${account}`);
  await p.getByTestId('sign-in').click();
  await p.getByTestId('phrase').fill(phrase);
  await p.getByTestId('unlock').click();
  await expect(p.getByTestId('new-entry')).toBeVisible();
  return p;
}

test('create vault, write, preview, search, organise, reload and unlock', async ({ page }) => {
  const phrase = await createVault(page);

  await addNote(page, 'Bristol legends', '# Heading\n\nThe **Cabot Tower** story');
  await page.getByTestId('preview-toggle').click();
  await expect(page.getByTestId('preview').locator('h1')).toHaveText('Heading');
  await expect(page.getByTestId('preview').locator('strong')).toHaveText('Cabot Tower');

  await page.getByTestId('new-entry').click();
  await page.getByTestId('kind-link').click();
  await page.getByTestId('new-url').fill('not a url');
  await page.getByTestId('create').click();
  await expect(page.getByRole('alert')).toContainText("doesn't look like a web address");
  await page.getByTestId('new-url').fill('example.com/post');
  await page.getByTestId('create').click();

  await page.getByTestId('new-entry').click();
  await page.getByTestId('kind-note').click();
  await page.getByTestId('new-title').fill('Not all those who wander are lost');
  await page.getByTestId('create').click();

  const list = page.getByTestId('entry-list');
  await expect(list.locator('li')).toHaveCount(3);
  await page.getByTestId('search').fill('cabot');
  await expect(list.locator('li')).toHaveCount(1);
  await expect(list).toContainText('Bristol legends');
  await page.getByTestId('search').fill('');

  // tag, pin, archive
  await list.getByText('Bristol legends').click();
  await page.getByTestId('tags').fill('folklore, bristol');
  await page.locator('.actions').getByRole('button', { name: 'Pin', exact: true }).click();
  await page.getByRole('button', { name: '# folklore' }).click();
  await expect(list.locator('li')).toHaveCount(1);
  await page.locator('nav').getByRole('button', { name: 'Pinned' }).click();
  await expect(list.locator('li')).toHaveCount(1);
  await page.locator('nav').getByRole('button', { name: 'All' }).click();
  await list.locator('.title', { hasText: 'example.com' }).click();
  await page.locator('.actions').getByRole('button', { name: 'Archive' }).click();
  await expect(list.locator('li')).toHaveCount(2);
  await page.locator('nav').getByRole('button', { name: 'Archive' }).click();
  await expect(list.locator('li')).toHaveCount(1);
  await page.locator('nav').getByRole('button', { name: 'All' }).click();

  // everything reaches the server: wait for sync, reload, and unlock with the phrase
  await expect(page.getByText('Synced')).toBeVisible();
  await page.reload();
  await expect(page.getByTestId('unlock')).toBeVisible();
  await page.getByTestId('phrase').fill(phrase);
  await page.getByTestId('unlock').click();
  await expect(page.getByTestId('entry-list').locator('li')).toHaveCount(2);
  await expect(page.getByTestId('entry-list')).toContainText('Bristol legends');
  await expect(page.getByTestId('entry-list')).toContainText('Not all those who wander');
});

test('wrong phrase is refused', async ({ page }) => {
  await createVault(page);
  await page.reload();
  await page.getByTestId('phrase').fill(Array(24).fill('abandon').join(' '));
  await page.getByTestId('unlock').click();
  await expect(page.getByTestId('error')).toContainText('does not match');
  await expect(page.getByTestId('new-entry')).toHaveCount(0);
});

test('the server only ever sees ciphertext', async ({ page }) => {
  const bodies: string[] = [];
  await page.route('**/v1/**', async (route) => {
    const req = route.request();
    if (req.method() === 'PUT') bodies.push(req.postData() ?? '');
    await route.continue();
  });
  const phrase = await createVault(page);
  await addNote(page, 'SECRET-TITLE-xyzzy', 'secret body plugh');
  await expect(page.getByText('Synced')).toBeVisible();
  await page.waitForTimeout(1500);
  const all = bodies.join('\n');
  expect(all.length).toBeGreaterThan(100);
  expect(all).not.toContain('xyzzy');
  expect(all).not.toContain('plugh');
  for (const w of phraseWords(phrase).slice(0, 3)) expect(all).not.toContain(w + ' ');
});

test('two browsers sync, devices are listed with decrypted names, removal locks the other out', async ({ browser }) => {
  const c1 = await browser.newContext(), c2 = await browser.newContext();
  const p1 = await c1.newPage();
  const acct = `acct-${Date.now()}`;
  const phrase = await createVault(p1, acct);
  await addNote(p1, 'From browser one', 'hello');
  await expect(p1.getByText('Synced')).toBeVisible();

  const p2 = await join(c2, phrase, acct);
  await expect(p2.getByTestId('entry-list')).toContainText('From browser one');

  // live update: p1 creates, p2 sees it without reloading
  await p1.getByTestId('new-entry').click();
  await p1.getByTestId('kind-note').click();
  await p1.getByTestId('new-title').fill('Live quote');
  await p1.getByTestId('create').click();
  await expect(p2.getByTestId('entry-list')).toContainText('Live quote', { timeout: 15_000 });

  // concurrent edit on p2 flows back
  await p2.getByTestId('entry-list').getByText('From browser one').click();
  await p2.getByTestId('title').fill('Renamed on two');
  await expect(p1.getByTestId('entry-list')).toContainText('Renamed on two', { timeout: 15_000 });

  await p1.getByTestId('devices-button').click();
  const rows = p1.getByTestId('device-list').locator('li');
  await expect(rows).toHaveCount(2);
  await expect(p1.getByTestId('device-list')).toContainText('(this browser)');
  await expect(p1.getByTestId('device-list')).not.toContainText('Unknown device');
  p1.once('dialog', (d) => d.accept());
  await rows.filter({ hasNotText: '(this browser)' }).getByTestId('remove-device').click();
  await expect(rows).toHaveCount(1);

  await p2.reload();
  await expect(p2.getByTestId('sign-in')).toBeVisible();
  await expect(p2.getByText('removed from your account')).toBeVisible();
  await c1.close(); await c2.close();
});

test('hostile markdown cannot run script or smuggle bad links', async ({ page }) => {
  let alerted = false;
  page.on('dialog', async (d) => { alerted = true; await d.dismiss(); });
  await createVault(page);
  await addNote(page, 'xss', '<img src=x onerror="alert(1)">\n\n<script>alert(2)</script>\n\n[bad](javascript:alert(3)) [ok](https://example.com)\n\n<a href="javascript:alert(4)">x</a>');
  await page.getByTestId('preview-toggle').click();
  const pv = page.getByTestId('preview');
  await expect(pv).toContainText('ok');
  expect(await pv.locator('script, img, iframe').count()).toBe(0);
  const hrefs = await pv.locator('a').evaluateAll((as) => as.map((a) => a.getAttribute('href')));
  expect(hrefs.every((h) => !h || /^https?:/.test(h))).toBe(true);
  expect(await pv.innerHTML()).not.toMatch(/onerror|javascript:/i);
  await page.waitForTimeout(500);
  expect(alerted).toBe(false);
});

test('photos are encrypted, uploaded and shown', async ({ page }) => {
  await createVault(page);
  await page.getByTestId('new-entry').click();
  // 64x48 PNG
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAEAAAAAwCAIAAAAuKetIAAAAZ0lEQVR4nNXOMREAIBDAsFJBDPjDOyJ+4BoFWfseyiRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4iRO4vwdmHorHAE9gS06JwAAAABJRU5ErkJggg==', 'base64');
  await page.getByTestId('photo-input').setInputFiles({ name: 'cat.png', mimeType: 'image/png', buffer: png });
  const list = page.getByTestId('entry-list');
  await expect(list).toContainText('cat');
  await expect(list.locator('img.thumb')).toBeVisible({ timeout: 15_000 });
  expect(await list.locator('img.thumb').evaluate((i: HTMLImageElement) => i.naturalWidth)).toBeGreaterThan(0);
  await list.getByText('cat').click();
  await expect(page.locator('img.photo')).toBeVisible({ timeout: 15_000 });
});

test('security headers are set on the app', async ({ request }) => {
  const r = await request.get('/');
  const csp = r.headers()['content-security-policy'];
  expect(csp).toContain("default-src 'self'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(r.headers()['x-content-type-options']).toBe('nosniff');
  const spa = await request.get('/auth/callback?code=x');
  expect(spa.status()).toBe(200);
  expect(await spa.text()).toContain('<div id="app">');
});

// Passkeys need a real hostname as the relying-party id (browsers reject IP addresses), hence localhost.
const LOCAL = 'http://localhost:18100';

async function addVirtualPasskeyDevice(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true } as never,
  });
  return { cdp, authenticatorId };
}

test('passkey: add one, then a brand-new browser unlocks with it and no phrase', async ({ browser }) => {
  const c1 = await browser.newContext();
  const p1 = await c1.newPage();
  const auth1 = await addVirtualPasskeyDevice(p1);
  await p1.goto(`${LOCAL}/?dev_account=pk-acct`);
  await p1.getByTestId('sign-in').click();
  const phrase = (await p1.getByTestId('new-phrase').innerText()).trim();
  const w = phraseWords(phrase);
  await p1.getByTestId('confirm-words').fill(`${w[3]} ${w[11]} ${w[19]}`);
  await p1.getByTestId('create-vault').click();
  await addNote(p1, 'Locked away', 'only a passkey holder can read this');
  await expect(p1.getByText('Synced')).toBeVisible();

  await p1.getByTestId('devices-button').click();
  await p1.getByTestId('add-passkey').click();
  await p1.getByTestId('passkey-phrase').fill('abandon '.repeat(23) + 'art');   // not this account's phrase
  await p1.getByTestId('passkey-create').click();
  await expect(p1.getByTestId('error')).toBeVisible();      // a wrong phrase is refused, no slot stored
  await expect(p1.getByTestId('passkey-list').locator('li')).toHaveCount(0);
  await p1.getByTestId('passkey-phrase').fill(phrase);
  await p1.getByTestId('passkey-create').click();
  await expect(p1.getByTestId('passkey-list').locator('li')).toHaveCount(1);

  // A brand-new browser profile that has the same passkey (as a synced iCloud / 1Password passkey would):
  // wipe this browser's stored device so the app sees it as a fresh install, keeping the authenticator.
  await p1.evaluate(async () => { for (const d of await indexedDB.databases()) indexedDB.deleteDatabase(d.name!); localStorage.clear(); sessionStorage.clear(); });
  await p1.goto(`${LOCAL}/?dev_account=pk-acct`);
  await p1.getByTestId('sign-in').click();
  await p1.getByTestId('unlock-passkey').click();
  await expect(p1.getByTestId('entry-list')).toContainText('Locked away', { timeout: 20_000 });
  await p1.getByTestId('devices-button').click();
  await expect(p1.getByTestId('device-list').locator('li')).toHaveCount(2);   // old registration + this new one

  // a different passkey (no slot on the account) cannot unlock it
  const c3 = await browser.newContext();
  const p3 = await c3.newPage();
  await addVirtualPasskeyDevice(p3);
  await p3.goto(`${LOCAL}/?dev_account=pk-acct`);
  await p3.getByTestId('sign-in').click();
  await p3.getByTestId('unlock-passkey').click();
  await expect(p3.getByTestId('error').first()).toBeVisible();
  await expect(p3.getByTestId('entry-list')).toHaveCount(0);

  await c1.close(); await c3.close();
});

test('reminders: time, urgent flag and a place with typed coordinates sync to a second browser', async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const phrase = await createVault(page, 'rich-rem');

  // time + urgent
  await page.getByTestId('new-entry').click();
  await page.getByTestId('kind-reminder').click();
  await page.getByTestId('new-reminder').fill('Call the plumber');
  await page.getByTestId('new-due').fill('2031-05-04T09:30');
  await page.getByTestId('new-urgent').check();
  await page.getByTestId('create').click();
  await expect(page.getByTestId('entry-list')).toContainText('Call the plumber');
  await expect(page.getByTestId('urgent')).toBeChecked();
  await expect(page.getByTestId('due')).toHaveValue('2031-05-04T09:30');

  // a place-only reminder; bad coordinates are refused with a message
  await page.getByTestId('new-entry').click();
  await page.getByTestId('kind-reminder').click();
  const dlg = page.getByRole('dialog');
  await page.getByTestId('new-reminder').fill('Buy milk');
  await dlg.getByTestId('place-trigger').selectOption('arrive');
  await dlg.getByTestId('place-name').fill('Corner shop');
  await dlg.getByTestId('place-lat').fill('95');
  await dlg.getByTestId('place-lon').fill('-2.58');
  await page.getByTestId('create').click();
  await expect(dlg.getByTestId('place-error')).toBeVisible();
  await dlg.getByTestId('place-lat').fill('51.4545');
  await dlg.getByTestId('place-radius').fill('300');
  await page.getByTestId('create').click();
  await expect(page.getByTestId('entry-list')).toContainText('Arriving at Corner shop');

  // edit the place in the detail pane: switch to leave
  await page.getByRole('article').getByTestId('place-trigger').selectOption('leave');
  await expect(page.getByTestId('entry-list')).toContainText('Leaving Corner shop');
  await expect(page.getByText('Synced')).toBeVisible();

  // a second browser sees the same fields, decrypted
  const ctx2 = await browser.newContext();
  const p2 = await join(ctx2, phrase, 'rich-rem');
  await expect(p2.getByTestId('entry-list')).toContainText('Leaving Corner shop');
  await p2.getByText('Buy milk').click();
  await expect(p2.getByTestId('place-lat')).toHaveValue('51.4545');
  await expect(p2.getByTestId('place-radius')).toHaveValue('300');
  await p2.getByText('Call the plumber').click();
  await expect(p2.getByTestId('urgent')).toBeChecked();
  await ctx.close(); await ctx2.close();
});
