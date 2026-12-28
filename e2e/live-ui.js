// Xem hết các màn hình của bản đang chạy, chỉ in lỗi. Không bấm nút nào đổi cấu hình. Cách chạy: CONTRIBUTING.md.
const { chromium, webkit, devices } = require("playwright");
const { URL: url, PASSWORD: password, USERNAME: username = "admin", SHOTS: shots = "/shots" } = process.env;

let screens = 0, failed = 0;
const fail = (...text) => { failed++; console.log("HỎNG", ...text); };

async function walk(tag, engine, options) {
  const browser = await engine.launch();
  try {
    const page = await (await browser.newContext({ ignoreHTTPSErrors: true, timezoneId: "Asia/Ho_Chi_Minh", ...options })).newPage();
    page.setDefaultTimeout(12000);
    page.on("dialog", (d) => d.dismiss());
    page.on("pageerror", (e) => fail(tag, "JavaScript:", e.message));
    page.on("console", (m) => m.type() === "error" && fail(tag, "console:", m.text().slice(0, 200)));
    page.on("response", (r) => r.status() >= 400 && fail(tag, "HTTP", r.status(), r.url()));
    page.on("request", (r) => r.method() !== "GET" && !r.url().endsWith("/api/login") && fail(tag, "không được ghi:", r.method(), r.url()));

    const look = async (name, area = "dialog", fullPage = false) => {
      await page.waitForTimeout(1200);
      await page.screenshot({ path: `${shots}/${tag}-${name.replace(/ /g, "-")}.png`, fullPage });
      const wide = await page.evaluate(() => {
        const d = document.querySelector("dialog");
        return Math.max(d?.open ? d.scrollWidth - d.clientWidth : 0, document.documentElement.scrollWidth - innerWidth);
      });
      if (wide > 0) fail(tag, name, `tràn ngang ${wide}px`);
      const odd = (await page.locator(area).innerText()).match(/.{0,40}(undefined|NaN|\[object).{0,40}/);
      if (odd) fail(tag, name, "chữ lạ:", odd[0]);
      screens++;
    };
    const close = async () => { await page.keyboard.press("Escape"); await page.waitForTimeout(400); };

    await page.goto(url);
    await page.fill("input[autocomplete=username]", username);
    await page.fill("input[type=password]", password);
    await page.click('button:has-text("Đăng nhập")');
    await page.waitForSelector(".stage button.node");
    await look("sơ đồ", "main", true);

    const nodes = page.locator(".stage button.node, .stage button.hub");
    for (let i = 0; i < await nodes.count(); i++) {
      if (!(await nodes.nth(i).isVisible())) continue;
      const name = (await nodes.nth(i).innerText()).split("\n")[0].replace(/[^\p{L}\p{N} ]/gu, "");
      await nodes.nth(i).click();
      await look(name);
      const help = page.locator("dialog .help");
      if (await help.count()) {
        await help.nth(2).click();
        await look(`${name} giải thích`);
        await help.nth(2).click();
      }
      await close();
    }
    for (const name of (await page.locator("header nav a").allInnerTexts()).slice(1)) {
      await page.locator("header nav a", { hasText: name }).click();
      await page.locator("main.page").waitFor();
      await look(name, "main.page", true);
    }
  } catch (e) {
    fail(tag, "dừng giữa chừng:", e.message.slice(0, 600));
  } finally {
    await browser.close();
  }
}

(async () => {
  await Promise.all([
    walk("pc", chromium, { viewport: { width: 1366, height: 860 } }),
    walk("iphone", webkit, devices["iPhone 13"]),
  ]);
  console.log(failed ? `${failed} lỗi` : "Đạt", `trên ${screens} màn hình, ảnh ở ${shots}`);
  process.exit(failed ? 1 : 0);
})();
