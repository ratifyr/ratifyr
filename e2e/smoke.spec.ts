import { expect, test } from "@playwright/test";

// data-testid locators only (the repo's locator rule).
test("the third-party notices are served", async ({ request }) => {
  const res = await request.get("/third-party-notices.txt");
  expect(res.ok()).toBe(true);
  expect(await res.text()).toContain("ratifyr");
});

test("the signed-in workspace renders with its brand and its CSS", async ({ page }) => {
  // AIDW_E2E_MODE bypasses sign-in, so the workspace opens with no agent and no GitHub token.
  await page.goto("/select");
  await expect(page.getByTestId("repo-select")).toBeVisible();
  await expect(page.getByTestId("brand-lockup")).toBeVisible();
  const footer = page.getByTestId("brand-footer");
  await expect(footer).toBeVisible();
  // The "unstyled signed-in pages" regression: with the stylesheet loaded the footer is the Ink band,
  // not the browser's transparent default.
  const background = await footer.evaluate((el) => getComputedStyle(el).backgroundColor);
  expect(background).not.toBe("rgba(0, 0, 0, 0)");
});

test("the landing page offers GitHub sign-in", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByTestId("landing-sign-in")).toBeVisible();
  await expect(page.getByTestId("brand-footer")).toBeVisible();
});
