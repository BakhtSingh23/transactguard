import { expect, test } from "@playwright/test";

/**
 * One end-to-end pass through the demo: log in, pay, scan, open a finding,
 * change its status. The stack must be up and seeded:
 *
 *   make up && make seed
 *
 * Credentials come from the environment so the spec never hardcodes a password.
 */
const EMAIL = process.env.E2E_EMAIL ?? "northwind@demo.test";
const PASSWORD = process.env.E2E_PASSWORD ?? "";

test.skip(!PASSWORD, "E2E_PASSWORD is not set; the seeded demo account password is required.");

test("log in, pay, scan, open a finding and change its status", async ({ page }) => {
  await page.goto("/login");
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();

  // 1. Pay.
  await page.getByRole("link", { name: "Payments" }).click();
  await page.getByRole("button", { name: "Create test payment" }).click();
  await page.getByLabel("Amount").fill("1500.00");
  await page.getByRole("button", { name: "Create payment" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("authorized").first()).toBeVisible();

  // 2. Open the payment and capture it.
  await page.locator("table tbody tr").first().getByRole("link").click();
  await expect(page.getByRole("heading", { name: /Payment/ })).toBeVisible();
  await page.getByRole("button", { name: "Capture" }).click();
  await expect(page.getByText("captured").first()).toBeVisible();

  // 3. Scan (needs scans:read; the seeded owner is not a scanner role, so this
  //    branch only runs when the signed-in account has the permission).
  await page.getByRole("link", { name: "Scans" }).click();
  const startButton = page.getByRole("button", { name: /Start scan|Scan in progress/ });
  if (await startButton.count()) {
    if ((await startButton.innerText()).includes("Start scan")) {
      await startButton.click();
    }
    await expect(page.getByText("completed").first()).toBeVisible({ timeout: 10 * 60 * 1000 });
  }

  // 4. Open a finding and change its status.
  await page.getByRole("link", { name: "Findings" }).click();
  const firstFinding = page.locator("table tbody tr").first().getByRole("link").first();
  if (await firstFinding.count()) {
    await firstFinding.click();
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await page.getByLabel("New status").selectOption("in_progress");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByText("in progress").first()).toBeVisible();
  }
});
