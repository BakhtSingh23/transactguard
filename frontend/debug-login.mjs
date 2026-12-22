import { chromium } from "@playwright/test";
const BASE = "http://127.0.0.1:5173";
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
page.on("console", (m) => console.log("console:", m.type(), m.text().slice(0, 300)));
page.on("requestfailed", (r) => console.log("failed:", r.method(), r.url(), r.failure()?.errorText));
page.on("response", async (r) => {
  if (r.url().includes("/api/")) {
    let body = "";
    try { body = (await r.text()).slice(0, 400); } catch {}
    console.log("api:", r.status(), r.request().method(), r.url(), body);
  }
});
await page.goto(`${BASE}/login`, { waitUntil: "networkidle" });
console.log("url:", page.url());
console.log("inputs:", await page.locator("input").count());
await page.getByLabel("Email").fill("northwind@demo.test");
await page.getByLabel("Password").fill(process.env.SEED_PASSWORD);
await page.getByRole("button", { name: "Sign in" }).click();
await page.waitForTimeout(4000);
console.log("after url:", page.url());
console.log("text:", (await page.locator("body").innerText()).slice(0, 600));
await page.screenshot({ path: "/downloads/shots/debug-login.png", fullPage: true });
await browser.close();
