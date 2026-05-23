// Screenshot the apkscope UI for each section.
// Usage: PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers node scripts/screenshot.mjs /tmp/fdroid.apk
import { chromium } from "playwright";
import { readFileSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";

const APK_PATH = process.argv[2] || "/tmp/fdroid.apk";
const APK_NAME = APK_PATH.split("/").pop();
const APK_BYTES = readFileSync(APK_PATH);
const OUT_DIR = resolve("docs/screenshots");
mkdirSync(OUT_DIR, { recursive: true });

const SECTIONS = [
  ["overview",   "01-overview.png"],
  ["signing",    "02-signing.png"],
  ["perms",      "03-permissions.png"],
  ["activities", "04-activities.png"],
  ["libs",       "05-libraries.png"],
  ["yara",       "06-yara.png"],
  ["strings",    "07-strings.png"],
  ["code",       "08-code.png"],
  ["assets",     "09-files-assets.png"],
  ["errors",     "10-issues.png"],
];

const browser = await chromium.launch({
  executablePath: "/opt/pw-browsers/chromium-1194/chrome-linux/chrome",
  args: ["--no-sandbox"],
});
const ctx = await browser.newContext({
  viewport: { width: 1440, height: 900 },
  deviceScaleFactor: 2,
});
const page = await ctx.newPage();
page.on("pageerror", (e) => console.error("PAGE ERROR:", e.message));
page.on("console", (msg) => {
  if (msg.type() === "error") console.error("BROWSER:", msg.text());
});

await page.goto("http://localhost:5174/");
await page.waitForSelector(".drop-card");

// Drop the APK via file input.
const fileInput = await page.$('input[type="file"]');
if (!fileInput) throw new Error("file input not found");
// Use buffer-based set so we don't need a real filesystem path.
await fileInput.setInputFiles({
  name: APK_NAME,
  mimeType: "application/vnd.android.package-archive",
  buffer: APK_BYTES,
});

console.log("waiting for analysis to finish…");
await page.waitForSelector(".sidebar .side-item", { timeout: 60000 });
// Wait for the drop overlay to disappear (analysis done).
await page.waitForSelector(".drop-overlay", { state: "detached", timeout: 60000 });
// Tiny settle to let charts/styles paint.
await page.waitForTimeout(400);

// Capture drop zone too (re-open via "new scan").
async function captureSection(id, file) {
  console.log(`→ ${id}`);
  // Click the matching sidebar item.
  const items = await page.$$(".side-item");
  for (const it of items) {
    const text = (await it.innerText()).toLowerCase();
    const map = {
      overview: "overview",
      signing: "signing",
      perms: "permissions",
      activities: "activities",
      libs: "libraries",
      yara: "yara matches",
      strings: "strings",
      code: "code",
      assets: "files & assets",
      errors: "issues",
    };
    if (text.includes(map[id])) {
      await it.click();
      break;
    }
  }
  await page.waitForTimeout(250);
  // For Permissions and Activities, expand a representative row so the
  // screenshot is informative.
  if (id === "activities") {
    const head = await page.$(".lib-head");
    if (head) await head.click();
    await page.waitForTimeout(150);
  }
  if (id === "libs") {
    const head = await page.$(".lib-head");
    if (head) await head.click();
    await page.waitForTimeout(150);
  }
  if (id === "code") {
    // Bounce through Activities first → click "code" on the first activity row
    // so the Code view lands on something real.
    const items2 = await page.$$(".side-item");
    for (const it of items2) {
      if ((await it.innerText()).toLowerCase().includes("activities")) {
        await it.click();
        break;
      }
    }
    await page.waitForTimeout(200);
    const codeBtn = await page.$(".lib-meta .iconbtn");
    if (codeBtn) await codeBtn.click();
    await page.waitForTimeout(300);
  }
  await page.screenshot({ path: resolve(OUT_DIR, file), fullPage: false });
}

for (const [id, file] of SECTIONS) {
  await captureSection(id, file);
}

// Drop-zone screenshot last (reopen via header "new scan").
const newScanBtn = await page.$("text=new scan");
if (newScanBtn) {
  await newScanBtn.click();
  await page.waitForSelector(".drop-card");
  await page.waitForTimeout(200);
  await page.screenshot({ path: resolve(OUT_DIR, "00-drop-zone.png"), fullPage: false });
}

await browser.close();
console.log("done");
