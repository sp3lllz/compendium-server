import { test } from '@playwright/test';

// Not part of the normal run: SCREENS=/path npx playwright test screens
test.skip(!process.env.SCREENS, 'set SCREENS to a directory to capture screenshots');
test('screenshots', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto('/');
  await page.screenshot({ path: `${process.env.SCREENS}/signin.png` });
  await page.getByTestId('sign-in').click();
  await page.screenshot({ path: `${process.env.SCREENS}/create.png` });
  const w = (await page.getByTestId('new-phrase').innerText()).trim().split(/\s+/);
  await page.getByTestId('confirm-words').fill(`${w[3]} ${w[11]} ${w[19]}`);
  await page.getByTestId('create-vault').click();
  for (const [t, b] of [['Bristol legends', '# Cabot Tower\n\nA **tall** story with `code`\n\n- [ ] visit\n> quote']]) {
    await page.getByTestId('new-entry').click(); await page.getByTestId('new-title').fill(t); await page.getByTestId('create').click();
    await page.getByTestId('note-body').click(); await page.keyboard.type(b);
  }
  await page.getByTestId('new-entry').click(); await page.getByTestId('kind-quote').click();
  await page.getByTestId('new-quote').fill('Not all those who wander are lost'); await page.getByTestId('create').click();
  await page.getByTestId('entry-list').locator('li').filter({ hasText: 'Bristol' }).click();
  await page.screenshot({ path: `${process.env.SCREENS}/main.png` });
  await page.getByTestId('devices-button').click();
  await page.screenshot({ path: `${process.env.SCREENS}/devices.png` });
});
