import { chromium } from "@playwright/test";
const BASE = process.env.DEMO_URL ?? "http://127.0.0.1:8099/transactguard/";
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
page.on("console", (m) => { if (m.type() === "error") errors.push(m.text().slice(0, 160)); });
await page.goto(BASE, { waitUntil: "networkidle" });
await page.waitForTimeout(600);
await page.getByRole("button", { name: "Sign in" }).click();
await page.waitForTimeout(2000);
console.log("banner:", await page.locator(".demo-banner").innerText().catch(() => "MISSING"));
console.log("heading:", await page.locator("h1").first().innerText().catch(() => "none"));
console.log("overview stats:", (await page.locator(".stat .value").allInnerTexts()).join(" | "));
await page.screenshot({ path: "/downloads/shots/demo-overview.png", fullPage: true });

await page.getByRole("link", { name: "Findings" }).click();
await page.waitForTimeout(1500);
console.log("findings rows:", await page.locator("table tbody tr").count());
await page.screenshot({ path: "/downloads/shots/demo-findings.png", fullPage: true });

await page.locator("table tbody tr").first().getByRole("link").first().click();
await page.waitForTimeout(1500);
console.log("finding title:", await page.locator("h1").first().innerText().catch(() => "none"));
await page.screenshot({ path: "/downloads/shots/demo-finding-detail.png", fullPage: true });

await page.getByRole("link", { name: "Scan comparison" }).click();
await page.waitForTimeout(800);
const selects = page.locator("select");
if (await selects.count() >= 2) {
  await selects.nth(0).selectOption({ index: 1 });
  await selects.nth(1).selectOption({ index: 2 });
  await page.waitForTimeout(1200);
}
console.log("compare counts:", (await page.locator(".stat .value").allInnerTexts()).join(" | "));
await page.screenshot({ path: "/downloads/shots/demo-compare.png", fullPage: true });
console.log("errors:", errors.slice(0, 4));
await browser.close();
