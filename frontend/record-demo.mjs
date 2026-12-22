/**
 * Walk the real dashboard as each role and record every API response it makes.
 * The output feeds the static showcase build; nothing here fabricates data.
 */
import { chromium } from "@playwright/test";
import fs from "node:fs";

const BASE = "http://127.0.0.1:5173";
const PASSWORD = process.env.SEED_PASSWORD;
const OUT = "/tmp/recorded.json";

const entries = [];
const seen = new Set();

async function record(page, role) {
  page.on("response", async (response) => {
    const request = response.request();
    if (!response.url().includes("/api/")) return;
    const url = new URL(response.url());
    const key = `${role} ${request.method()} ${url.pathname}${url.search}`;
    if (seen.has(key)) return;
    seen.add(key);
    let body = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }
    const post = request.postData();
    entries.push({
      role,
      method: request.method(),
      path: url.pathname + url.search,
      status: response.status(),
      body,
      requestBody: post ? JSON.parse(post) : null,
    });
  });
}

const browser = await chromium.launch();

async function visit(role, email, paths) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  await record(page, role);
  await page.goto(`${BASE}/login`, { waitUntil: "networkidle" });
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL((url) => !url.pathname.startsWith("/login"), { timeout: 20000 });
  await page.waitForLoadState("networkidle");
  for (const path of paths) {
    await page.goto(`${BASE}${path}`, { waitUntil: "networkidle" });
    await page.waitForTimeout(500);
    // The comparison screen needs two scans selected before it asks for a diff.
    if (path === "/compare") {
      const selects = page.locator("select");
      if ((await selects.count()) >= 2) {
        await selects.nth(0).selectOption({ index: 1 }).catch(() => {});
        await selects.nth(1).selectOption({ index: 2 }).catch(() => {});
        await page.waitForTimeout(800);
      }
    }
    // Follow the first row of any table so detail screens are recorded too.
    const link = page.locator("table tbody tr").first().getByRole("link").first();
    if ((await link.count()) > 0) {
      try {
        await link.click({ timeout: 3000 });
        await page.waitForLoadState("networkidle");
        await page.waitForTimeout(300);
      } catch {
        /* no detail to open on this screen */
      }
    }
  }
  // Let the async response handlers finish writing before the context closes.
  await page.waitForTimeout(1500);
  await context.close();
}

await visit("merchant_owner", "northwind@demo.test", ["/", "/payments", "/webhooks", "/users"]);
await visit("security_analyst", "analyst@transactguard.test", ["/", "/scans", "/findings", "/compare"]);
await visit("auditor", "auditor@transactguard.test", ["/audit-logs", "/findings"]);

await browser.close();
fs.writeFileSync(OUT, JSON.stringify(entries, null, 2));
console.log("recorded", entries.length, "responses");
