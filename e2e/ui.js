// Đi qua giao diện bằng trình duyệt thật. run.py --ui gọi file này, với một Firewall lạ đang chờ cho phép.
const { chromium, devices } = require("playwright");
const fs = require("fs");
const { execFileSync } = require("child_process");
const { E2E_URL: url, E2E_PASSWORD: password, E2E_SHOTS: shots } = process.env;
fs.mkdirSync(shots, { recursive: true });

let failed = 0;
const check = (name, ok, info = "") => {
  console.log(ok ? "ĐẠT " : "HỎNG", name, ok ? "" : info);
  failed += !ok;
};

async function open(browser, options, username, secret) {
  const page = await (await browser.newContext({ ignoreHTTPSErrors: true, ...options })).newPage();
  page.setDefaultTimeout(10000);
  page.on("dialog", (d) => d.accept());
  page.on("pageerror", (e) => check("không có lỗi JavaScript", false, e.message));
  await page.goto(url);
  await page.fill("input[autocomplete=username]", username);
  await page.fill("input[type=password]", secret);
  await page.click('button:has-text("Đăng nhập")');
  await page.waitForSelector(".stage button.node");
  return page;
}

const node = (page, text) => page.locator(".stage button.node, .stage button.hub", { hasText: text }).first();
const settle = (page) => page.waitForTimeout(900);
const goto = async (page, name) => { await page.locator("header nav a", { hasText: name }).click(); await settle(page); };
const current = (page) => page.locator("header nav [aria-current=page]").innerText();
const get = (page, path) => page.evaluate(async (path) => (await fetch(`/api${path}`)).json(), path);
const overflow = (page) => page.evaluate(() => {
  const d = document.querySelector("dialog");
  return Math.max(d.scrollWidth - d.clientWidth, document.documentElement.scrollWidth - innerWidth);
});

/* Các trang, form đích và bản nháp. Xong thì trả cấu hình về như cũ, vì các bước sau của run.py dùng tiếp. */
async function pagesAndForms(page) {
  const drawer = page.locator("dialog"), form = drawer.locator("form");
  const focused = () => page.evaluate(() => document.activeElement.closest("[data-field]")?.dataset.field);
  const notice = () => page.locator("p[role=status]:visible").first().innerText();
  const press = async () => { await form.locator("button.btn-main").click(); await settle(page); };
  const dest = async (id) => (await get(page, "/destinations")).find((d) => d.id === id);

  for (const [width, height] of [[1728, 970], [2560, 1300]]) {
    await page.setViewportSize({ width, height });
    await settle(page);
    const [box, scroll] = await page.evaluate(() => [document.querySelector(".stage").getBoundingClientRect().toJSON(), document.documentElement.scrollHeight]);
    check(`Dashboard lấp cửa sổ ${width}x${height}`, box.width >= width - 80 && box.height >= height * 0.6 && scroll <= height, JSON.stringify([box, scroll]));
  }
  await page.setViewportSize({ width: 1728, height: 970 });

  const names = await page.locator("header nav a").allInnerTexts();
  check("thứ tự các trang", String(names) === "Dashboard,Báo cáo,Nhật ký,Webhook,Quản lý user,root", names);
  let same = true;
  for (const name of names) {
    await goto(page, name);
    same &&= (await current(page)) === name && !(await drawer.isVisible()) && (await page.locator("main:visible").count()) === 1;
  }
  check("mục nào cũng mở thành trang và được đánh dấu", same);
  await page.goBack();
  await settle(page);
  check("nút Back về trang trước", (await current(page)) === "Quản lý user");
  await page.reload();
  await settle(page);
  check("tải lại vẫn ở trang đó", (await current(page)) === "Quản lý user");
  check("không còn nền sáng", !(await page.locator("text=/Nền (sáng|tối)/").count()));

  const add = page.locator('button:has-text("Thêm user")');
  check("danh sách và nút Thêm user thấy ngay, không cần cuộn", (await add.boundingBox()).y < 300 && (await page.locator("main.page table").boundingBox()).y < 600);
  await add.click();
  await page.locator('#new-user button:has-text("Tạo user")').click();
  check("báo lỗi tiếng Việt có tên ô", (await page.locator("#new-user input").first().evaluate((e) => e.validationMessage)) === "Tên đăng nhập: chưa nhập");
  await page.fill("#new-user input[autocomplete=off]", "tam");
  await page.fill("#new-user input[type=password]", "mat-khau-tam-1");
  await page.selectOption("#new-user select", "admin");
  await page.locator('#new-user button:has-text("Tạo user")').click();
  await settle(page);
  check("tạo được Admin", (await get(page, "/users")).some((u) => u.username === "tam" && u.role === "admin"));
  await page.locator("tr", { hasText: "tam" }).locator("text=Xoá").click();
  await settle(page);
  check("xoá được user", !(await get(page, "/users")).some((u) => u.username === "tam"));

  await goto(page, "Dashboard");
  await node(page, "hq").click();
  await settle(page);
  await drawer.locator("summary", { hasText: "Nâng cao" }).click();
  const central = await drawer.innerText();
  check("nhãn mới của Central", central.includes("Lấy log mới mỗi (giây)") && central.includes("Lần đầu kết nối, lấy lại log cũ trong (phút)") && !/cursor/i.test(central), central);
  await page.keyboard.press("Escape");
  await settle(page);

  // Bản nháp
  const config = async () => (await get(page, "/config")).yaml;
  const before = await config();
  await node(page, "Thêm đích").click();
  await drawer.locator("button.choice", { hasText: "Splunk" }).click();
  await settle(page);
  await form.locator("button.switch").click();
  check("công tắc ghi Đang tắt", /Đang tắt/.test(await form.innerText()));
  await press();
  check("đích đang tắt vẫn phải có tên", (await focused()) === "name" && !(await get(page, "/destinations")).some((d) => d.type === "splunk_hec"));
  await form.locator("[data-field=name]").fill("SIEM Trụ sở");
  await press();
  const draft = await dest("siem-tru-so");
  check("lưu bản nháp chỉ với tên", draft?.name === "SIEM Trụ sở" && !draft.enabled && String(draft.missing) === "endpoint,token", JSON.stringify(draft));
  check("bản nháp hiện trên sơ đồ, không vào cấu hình Vector", /Chưa cấu hình xong/.test(await node(page, "SIEM Trụ sở").innerText()) && (await config()) === before);
  await node(page, "SIEM Trụ sở").click();
  await settle(page);
  check("bản nháp không có nút Test", !(await form.locator('button:has-text("Test bản đã lưu")').isVisible()));
  await form.locator("button.switch").click();
  await press();
  const refused = await notice();
  check("chưa đủ thì không bật được, nêu tên ô và đưa con trỏ tới đó", /Endpoint: chưa nhập; HEC token: chưa nhập/.test(refused) && (await focused()) === "endpoint" && !(await dest("siem-tru-so")).enabled, refused);
  await form.locator("button.switch").click();
  await form.locator("[data-field=endpoint] input").fill("khong-phai-url");
  await press();
  check("ô đã điền sai vẫn bị báo", /Endpoint/.test(await notice()) && (await focused()) === "endpoint", await notice());
  await form.locator("[data-field=endpoint] input").fill("http://fake:9000");

  // Nhận log từ
  const pick = form.locator('label:has-text("Nhận log từ") select'), ticks = form.locator("fieldset[data-field=sources] input");
  const reopen = async () => { await node(page, "SIEM Trụ sở").click(); await settle(page); };
  check("danh sách nguồn chỉ hiện khi tự chọn", !(await ticks.first().isVisible()));
  await pick.selectOption("custom");
  await press();
  check("tự chọn thì phải chọn ít nhất một nguồn", /chọn ít nhất một nguồn/.test(await notice()), await notice());
  let ok = true;
  const seen = [];
  for (const [key, tick, want] of [["custom", "hq", [["central"], ["hq"]]], ["firewall", "", [["firewall"], []]], ["central", "", [["central"], []]], ["all", "", [["firewall", "central"], []]]]) {
    await pick.selectOption(key);
    if (tick) await form.locator(`fieldset[data-field=sources] input[value=${tick}]`).check();
    await press();
    const d = await dest("siem-tru-so");
    await reopen();
    seen.push([key, await pick.inputValue(), d.streams, d.sources]);
    ok &&= JSON.stringify([d.streams, d.sources]) === JSON.stringify(want) && (await pick.inputValue()) === key;
  }
  check("bốn lựa chọn lưu đúng và mở lại đúng", ok, JSON.stringify(seen));
  await drawer.locator('button:has-text("Xoá")').last().click();
  await settle(page);
  check("xoá bản nháp", !(await dest("siem-tru-so")));

  // Nút Đẩy bù: giờ thiếu chỉ ghi vào SQLite của stack thử, request đẩy bù bị chặn ở trình duyệt nên không đổi số liệu của các bước sau.
  const gap = (sql) => execFileSync("docker", ["exec", "slc-e2e-web-collector-1", "python", "-c", `import sys; sys.path.insert(0, "/app")
from history import History
History("/app/data/history.db").run(${JSON.stringify(sql)})`]);
  const hour = Math.floor(Date.now() / 3600000) * 3600 - 3 * 3600, fill = form.locator("button", { hasText: "Đẩy bù từ Local" });
  const openWithGap = async (name) => {
    await page.waitForResponse((r) => r.url().endsWith("/api/status")); // app tự làm mới mỗi 5 giây
    await node(page, name).click();
    await fill.waitFor();
  };
  await page.evaluate(() => fetch("/api/destinations", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "S3 nháp", type: "aws_s3", enabled: false }) }));
  gap(`INSERT INTO gaps VALUES ('s3-main', 'firewall', ${hour}, 9), ('s3-nhap', 'firewall', ${hour}, 9)`);
  let sent = 0;
  await page.route("**/api/destinations/*/backfill", (route) => { sent++; return route.fulfill({ status: 202, json: {} }); });
  await page.reload();
  await openWithGap("s3-main");
  check("S3 đủ thông tin: bấm được Test", await form.locator("button", { hasText: "Test bản đã lưu" }).isEnabled());
  const ready = await fill.isEnabled();
  if (ready) await fill.click();
  await settle(page);
  check("S3 đủ thông tin và thiếu log: bấm được Đẩy bù", ready && sent === 1, JSON.stringify([ready, sent]));
  await page.keyboard.press("Escape");
  await openWithGap("S3 nháp");
  check("S3 nháp: nút Đẩy bù khoá", await fill.isDisabled());
  await page.keyboard.press("Escape");
  await page.unroute("**/api/destinations/*/backfill");
  await page.evaluate(() => fetch("/api/destinations/s3-nhap", { method: "DELETE" }));
  gap(`DELETE FROM gaps WHERE hour = ${hour}`);
  await page.reload();
  await settle(page);

  // Đích có từ bản cũ
  const old = await dest("s3-main"), whole = await config();
  await node(page, "s3-main").click();
  await settle(page);
  check("đích cũ hiện đúng lựa chọn", (await pick.inputValue()) === (old.sources.length ? "custom" : old.streams.length > 1 ? "all" : old.streams[0]));
  await press();
  check("lưu lại đích cũ không đổi gì", JSON.stringify(await dest("s3-main")) === JSON.stringify(old) && (await config()) === whole, JSON.stringify(await dest("s3-main")));
  await node(page, "s3-main").click();
  await settle(page);
  await form.locator("[data-field=name]").fill("Kho chính");
  await press();
  const renamed = await dest("s3-main");
  check("đổi tên hiển thị không đổi sink, buffer, revision", JSON.stringify({ ...renamed, name: old.name }) === JSON.stringify(old) && renamed.name === "Kho chính" && (await config()) === whole, JSON.stringify(renamed));
  check("sơ đồ dùng tên mới", await node(page, "Kho chính").isVisible());
  await node(page, "Kho chính").click();
  await settle(page);
  await form.locator("[data-field=name]").fill("");
  await press();
}

(async () => {
  const browser = await chromium.launch();
  const page = await open(browser, { viewport: { width: 1366, height: 860 } }, "root", password);
  await page.waitForTimeout(1000); // ít hơn 5 giây của lần làm mới kế tiếp
  check("sơ đồ có dây ngay sau khi đăng nhập", (await page.locator(".cables path").count()) > 0);
  const drawer = page.locator("dialog");
  const hostLine = page.locator('button:has-text("Máy chủ: CPU")');
  await hostLine.waitFor();
  await page.screenshot({ path: `${shots}/main.png` });

  await node(page, "Firewall chờ cho phép").click();
  await settle(page);
  await drawer.locator('label:has-text("Tên mới") input').first().fill("Chi nhánh Đà Nẵng");
  await drawer.locator('button:has-text("Cho phép")').first().click();
  await node(page, "chi-nhanh-da-nang").waitFor();
  check("cho phép Firewall lạ trên giao diện", true);

  await hostLine.click();
  await settle(page);
  const text = await drawer.innerText();
  check("bảng Vector có số liệu máy chủ", /RAM đã dùng/.test(text) && /của \d+ nhân/.test(text), text.slice(0, 600));
  check("bảng Vector có danh sách container", /docker-proxy/.test(text) && /web-collector/.test(text), text.slice(0, 600));
  await drawer.locator('button:has-text("RAM máy chủ")').click();
  await settle(page);
  check("có biểu đồ RAM", /RAM trung bình \d/.test(await drawer.innerText()), (await drawer.innerText()).slice(0, 300));
  await page.screenshot({ path: `${shots}/vector.png` });
  await page.keyboard.press("Escape");

  await goto(page, "root");
  const account = page.locator("main.page");
  await account.locator('form:has-text("Tải backup") input[type=password]').fill("backup-password");
  const [file] = await Promise.all([page.waitForEvent("download"), account.locator('button:has-text("Tải backup")').click()]);
  await file.saveAs(`${shots}/ui.backup`);
  await account.locator("input[type=file]").setInputFiles(`${shots}/ui.backup`);
  await account.locator('label:has-text("Mật khẩu của file") input').fill("backup-password");
  await account.locator("text=Xem trước").click();
  await account.locator('button:has-text("Restore, thay")').waitFor();
  check("tải backup và xem trước Restore", true);

  const phone = await open(browser, devices["iPhone 13"], "root", password);
  await settle(phone);
  await phone.screenshot({ path: `${shots}/phone.png`, fullPage: true });
  for (const name of ["chi-nhanh-da-nang", "s3-main", "Local Storage", "Vector"]) {
    await node(phone, name).click();
    await settle(phone);
    check(`điện thoại: ${name} không tràn ngang`, (await overflow(phone)) <= 0, await overflow(phone));
    await phone.screenshot({ path: `${shots}/phone-${name.replace(/ /g, "-")}.png` });
    await phone.keyboard.press("Escape");
  }

  await goto(phone, "Quản lý user");
  const sizes = await phone.locator("main.page .link").evaluateAll((all) => all.map((b) => b.getBoundingClientRect()).map((r) => [r.width, r.height]));
  check("điện thoại: nút của từng user đủ to để chạm", sizes.length >= 2 && sizes.flat().every((n) => n >= 44), JSON.stringify(sizes));
  check("điện thoại: bảng user không tràn ngang", (await overflow(phone)) <= 0, await overflow(phone));
  await phone.screenshot({ path: `${shots}/phone-users.png` });
  for (const name of ["Webhook", "root", "Báo cáo", "Dashboard"]) {
    await goto(phone, name);
    check(`điện thoại: trang ${name} không tràn ngang`, (await overflow(phone)) <= 0, await overflow(phone));
  }
  await node(phone, "hq").tap();
  await settle(phone);
  const form = phone.locator("dialog"), tips = form.locator(".help-text:visible");
  await form.locator("legend", { hasText: "Loại log cần lấy" }).scrollIntoViewIfNeeded();
  await phone.screenshot({ path: `${shots}/phone-hq.png` });
  const helps = form.locator(".help");
  let good = (await helps.count()) === 5;
  for (let i = 0; i < await helps.count(); i++) {
    await helps.nth(i).tap();
    await phone.waitForTimeout(150);
    const box = (await tips.count()) === 1 && await tips.boundingBox();
    good &&= box && box.x >= 0 && box.x + box.width <= 390 && (await tips.innerText()).length > 40 && (await overflow(phone)) <= 0;
    if (i === 2) await phone.screenshot({ path: `${shots}/phone-hq-help.png` });
  }
  check("điện thoại: chạm dấu ? hiện giải thích của từng loại log", good);
  await phone.keyboard.press("Escape");
  await phone.waitForTimeout(150);
  check("Esc chỉ đóng giải thích, không đóng bảng", !(await tips.count()) && await form.isVisible());
  await helps.first().tap();
  await form.locator("legend", { hasText: "Loại log cần lấy" }).tap();
  await form.locator('label:has-text("Tên hiển thị")').tap();
  await phone.waitForTimeout(150);
  check("chạm chỗ khác thì đóng giải thích", !(await tips.count()));
  await form.locator('label:has-text("Case") input').uncheck();
  await form.locator('label:has-text("Mức Detection") select').selectOption("0.4");
  await form.locator("button.btn-main", { hasText: "Lưu" }).tap();
  await settle(phone);
  const hq = await phone.evaluate(async () => (await (await fetch("/api/centrals")).json()).find((c) => c.id === "hq"));
  check("tắt một loại và đổi mức Detection", hq.log_types.length === 4 && !hq.log_types.includes("cases") && hq.detection_min_severity === 0.4, JSON.stringify([hq.log_types, hq.detection_min_severity]));
  await phone.keyboard.press("Escape");
  await settle(phone);
  await node(phone, "Local Storage").tap();
  await settle(phone);
  check("Local Storage có dòng riêng cho Audit", /hq · Audit/.test(await form.innerText()), (await form.innerText()).slice(0, 900));
  await form.locator("details", { hasText: /\d\d\/\d\d\/\d{4}/ }).first().locator("summary").tap();
  await settle(phone);
  check("mở một ngày thì hiện các file của ngày đó", (await form.locator("details td", { hasText: ".json.gz" }).count()) > 0);
  await form.locator("h3", { hasText: "Theo từng nguồn" }).scrollIntoViewIfNeeded();
  await phone.screenshot({ path: `${shots}/phone-local-types.png` });
  await phone.keyboard.press("Escape");
  await settle(phone);

  // Hai trang cùng mở: page lưu trước, phone đang giữ danh sách cũ.
  const save = async (p, name) => {
    if (name) { await node(p, name).click(); await settle(p); }
    await p.locator('dialog button.btn-main:visible', { hasText: "Lưu" }).first().click();
    await settle(p);
  };
  await goto(page, "Dashboard");
  await save(page, "chi-nhanh-da-nang");
  await save(phone, "chi-nhanh-da-nang");
  check("lưu danh sách Firewall cũ thì bị từ chối", /vừa được người khác sửa/.test(await phone.locator("dialog").innerText()), (await phone.locator("dialog").innerText()).slice(0, 300));
  await save(phone);
  check("danh sách đã tải lại nên lưu lại được", (await phone.locator("p[role=status]:visible", { hasText: "Đã lưu Firewall chi-nhanh-da-nang" }).count()) > 0);

  await goto(page, "Báo cáo");
  await page.locator("main.report").waitFor();
  await settle(page);
  check("trang báo cáo", /Kết luận[\s\S]*Nguồn log[\s\S]*Local Storage[\s\S]*Amazon S3[\s\S]*Sự cố[\s\S]*Thay đổi cấu hình/.test(await page.locator("main.report").innerText()));
  await page.screenshot({ path: `${shots}/report.png`, fullPage: true });
  await page.emulateMedia({ media: "print" });
  const print = await page.evaluate(() => [getComputedStyle(document.body).backgroundColor, getComputedStyle(document.querySelector("main.report h2")).color, getComputedStyle(document.querySelector("header")).display]);
  check("bản in chữ đậm trên nền trắng", String(print) === "rgb(255, 255, 255),rgb(0, 0, 0),none", print);
  await page.emulateMedia({ media: "screen" });
  await goto(page, "Dashboard");
  check("rời báo cáo thì sơ đồ vẽ lại", (await page.locator(".cables path").count()) > 0);

  const journal = page.locator("main.journal");
  await goto(page, "Nhật ký");
  await journal.locator(".entries li").first().waitFor();
  check("trang nhật ký", /Vector[\s\S]*App|App[\s\S]*Vector/.test(await journal.innerText()));
  await page.screenshot({ path: `${shots}/journal.png` });
  await journal.locator("select").nth(0).selectOption("vector");
  await journal.locator("select").nth(1).selectOption("WARNING");
  await settle(page);
  check("bộ lọc nhật ký", !/INFO/.test((await journal.locator(".entries li").allInnerTexts()).join(" ")));
  await goto(page, "Dashboard");
  check("rời nhật ký thì sơ đồ vẽ lại", (await page.locator(".cables path").count()) > 0);
  await phone.keyboard.press("Escape");
  await goto(phone, "Nhật ký");
  await phone.locator("main.journal .entries li").first().waitFor();
  check("điện thoại: nhật ký không tràn ngang", (await overflow(phone)) <= 0, await overflow(phone));
  await phone.screenshot({ path: `${shots}/phone-journal.png` });

  await node(page, "fw-b").click();
  await settle(page);
  await drawer.locator('button:has-text("Xem trong 5 phút")').click();
  await drawer.locator("text=/Đã thấy \\d+ dòng/").waitFor();
  await page.waitForTimeout(6000);
  execFileSync("docker", ["exec", "slc-e2e-fw-b-1", "python", "-c", `import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b'<30>device_name="FW fw-b" device_id=SER-B log_type="Firewall" log_subtype="Allowed" src_ip="10.0.0.5" dst_port=443', ("vector", 514))`]);
  await drawer.locator("text=/Parse được 6 trường, Firewall Allowed/").waitFor();
  check("xem log trực tiếp trên giao diện", true);
  await drawer.locator("h3:has-text('Log trực tiếp')").scrollIntoViewIfNeeded();
  await page.screenshot({ path: `${shots}/live.png` });
  await page.keyboard.press("Escape");
  await settle(page);
  check("đóng bảng thì tự dừng", (await page.evaluate(async () => (await (await fetch("/api/firewall/fw-b/live")).json()).until)) === null);

  const viewer = await open(browser, { viewport: { width: 1366, height: 860 } }, "xem", "viewer-password");
  await settle(viewer);
  check("Viewer không thấy nút Nhật ký", !(await viewer.locator("header >> text=Nhật ký").isVisible()));
  check("Viewer không thấy nút thêm và công tắc", !(await viewer.locator("text=Thêm nguồn").isVisible()) && !(await viewer.locator(".switch:visible").count()));
  await node(viewer, "Vector").click();
  await settle(viewer);
  await viewer.locator('dialog button:has-text("CPU máy chủ")').click();
  await settle(viewer);
  check("Viewer xem được biểu đồ CPU", /CPU trung bình \d/.test(await viewer.locator("dialog").innerText()));
  await viewer.keyboard.press("Escape");
  for (const id of ["user", "webhook", "nhat-ky"]) {
    await viewer.goto(`${url}/#/${id}`);
    await settle(viewer);
    check(`Viewer mở #/${id} thì về Dashboard`, (await current(viewer)) === "Dashboard" && new URL(viewer.url()).hash === "#/" && await viewer.locator(".stage").isVisible(), viewer.url());
  }
  await goto(viewer, "xem");
  check("Viewer chỉ thấy phần đổi mật khẩu", !/Backup|Restore|Nhật ký thao tác/.test(await viewer.locator("main.page").innerText()));

  await pagesAndForms(page);
  await browser.close();
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e.message); process.exit(1); });
