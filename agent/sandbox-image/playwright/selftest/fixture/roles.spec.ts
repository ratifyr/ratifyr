import { test, expect } from '@playwright/test';
test('US-0001.1 admin is Ada', { tag: '@as:ada-example-test' }, async ({ page }) => {
  await page.goto('/');
  await expect(page.getByTestId('who')).toHaveText('Ada Admin');
});
test('US-0001.2 untagged runs as the no-role persona', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByTestId('who')).toHaveText('Nora NoRole');
});
test('US-0001.3 unknown persona tag runs as the no-role persona, not nowhere', { tag: '@as:ghost-persona' }, async ({ page }) => {
  await page.goto('/');
  await expect(page.getByTestId('who')).toHaveText('Nora NoRole');
});
