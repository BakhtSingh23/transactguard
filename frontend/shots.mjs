/**
 * Screenshot pass for the visual review. Signs in per role against a running
 * stack (API on :8020, vite on :5173) and writes one full-page PNG per screen.
 */
import { chromium } from "@playwright/test";

const BASE = process.env.SHOT_BASE ?? "http://127.0.0.1:5173";
const OUT = process.env.SHOT_OUT ?? "/downloads/shots";
const PASSWORD = process.env.SEED_PASSWORD;
const VIEWPORT = { width: 1440, height: 900 };

const browser = await chromium.launch();

async function settle(page) {
  await page.waitForLoadState("networkidle");
  // Wait out the loading skeletons so a shot never captures placeholder boxes.
  await page
    .waitForFunction(() => !document.querySelector('[aria-busy="true"]'), null, { timeout: 15000 })
    .catch(() => {});
  await page.waitForTimeout(400);
}

async function session(email) {
  const context = await browser.newContext({ viewport: VIEWPORT, deviceScaleFactor: 1 });
  const page = await context.newPage();
  await page.goto(`${BASE}/login`, { waitUntil: "networkidle" });
  if (email) {
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(PASSWORD);
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.waitForURL((url) => !url.pathname.startsWith("/login"), { timeout: 20000 });
    await settle(page);
  }
  return { context, page };
}

async function go(page, path) {
  await page.goto(`${BASE}${path}`, { waitUntil: "networkidle" });
  await settle(page);
}

async function shot(page, name) {
  // Park the pointer so recharts tooltips and hover cursors stay out of the shot.
  await page.mouse.move(0, 0);
  await page.waitForTimeout(900);
  await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: true });
  console.log("shot", name);
}

// 1. Login screen, signed out.
{
  const { context, page } = await session(null);
  await shot(page, "01-login");
  await context.close();
}

// 2-5. Merchant owner.
{
  const { context, page } = await session("northwind@demo.test");
  await go(page, "/payments");
  await shot(page, "03-payments");
  await page.locator("table tbody tr").nth(2).getByRole("link").first().click();
  await settle(page);
  await shot(page, "04-payment-detail");
  await go(page, "/scans");
  await shot(page, "05-permission-denied");
  await context.close();
}

// 6-9. Analyst.
{
  const { context, page } = await session("analyst@transactguard.test");
  await go(page, "/");
  await shot(page, "02-overview");
  await go(page, "/scans");
  await shot(page, "06-scans");
  await go(page, "/findings");
  await shot(page, "07-findings");
  await page.locator("table tbody tr").nth(2).getByRole("link").first().click();
  await settle(page);
  await shot(page, "08-finding-detail");
  await go(page, "/compare");
  const selects = page.locator("select");
  await selects.nth(0).selectOption({ index: 1 });
  await selects.nth(1).selectOption({ index: 2 });
  await settle(page);
  await shot(page, "09-compare");
  await context.close();
}

// 10. Auditor.
{
  const { context, page } = await session("auditor@transactguard.test");
  await go(page, "/audit-logs");
  const expander = page.locator("table tbody tr button").first();
  if (await expander.count()) {
    await expander.click();
    await page.waitForTimeout(300);
  }
  await shot(page, "10-audit-log");
  await context.close();
}

// 11. Webhooks.
{
  const { context, page } = await session("northwind@demo.test");
  await go(page, "/webhooks");
  await shot(page, "11-webhooks");
  await context.close();
}

await browser.close();
console.log("done");
