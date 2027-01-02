const GIB = 1024 ** 3;
const MIN_BUFFER = 268435488; // Vector từ chối disk buffer nhỏ hơn

const TYPES = {
  aws_s3: {
    icon: "bucket",
    label: "Amazon S3",
    defaults: { bucket: "", region: "ap-southeast-1", key_prefix: "", auth_mode: "static", access_key_id: "", secret_access_key: "", batch_max_bytes: 52428800, batch_timeout_secs: 900 },
    fields: [
      { key: "bucket", label: "Bucket" },
      { key: "region", label: "Region", suggest: "regions" },
      { key: "key_prefix", label: "Prefix (tuỳ chọn)" },
      { key: "auth_mode", label: "Xác thực", options: { static: "Access key", iam_role: "IAM role của máy chủ" } },
      { key: "access_key_id", label: "Access key ID", secret: true, when: (s) => s.auth_mode === "static" },
      { key: "secret_access_key", label: "Secret access key", secret: true, when: (s) => s.auth_mode === "static" },
      { key: "batch_max_bytes", advanced: true, label: "Gom tối đa (MB)", scale: 1048576 },
      { key: "batch_timeout_secs", advanced: true, label: "Gửi chậm nhất sau (giây)", number: true },
    ],
  },
  splunk_hec: {
    icon: "chevron",
    label: "Splunk HEC",
    defaults: { endpoint: "", token: "", index: "", sourcetype: "", tls_verify: true },
    fields: [
      { key: "endpoint", label: "Endpoint", placeholder: "https://splunk.example:8088" },
      { key: "token", label: "HEC token", secret: true },
      { key: "index", label: "Index (tuỳ chọn)" },
      { key: "sourcetype", label: "Sourcetype (tuỳ chọn)" },
      { key: "tls_verify", advanced: true, label: "Kiểm tra TLS certificate", check: true },
    ],
  },
  elasticsearch: {
    icon: "search",
    label: "Elasticsearch",
    defaults: { endpoints: [], auth_mode: "none", username: "", password: "", api_key: "", index: "sophos-%Y.%m.%d", tls_verify: true },
    fields: [
      { key: "endpoints", label: "Endpoint, cách nhau bằng dấu phẩy", list: true, placeholder: "https://elastic.example:9200" },
      { key: "auth_mode", label: "Xác thực", options: { none: "Không", basic: "Basic", api_key: "API key" } },
      { key: "username", label: "Tên đăng nhập", when: (s) => s.auth_mode === "basic" },
      { key: "password", label: "Mật khẩu", secret: true, when: (s) => s.auth_mode === "basic" },
      { key: "api_key", label: "API key", secret: true, when: (s) => s.auth_mode === "api_key" },
      { key: "index", label: "Index pattern" },
      { key: "tls_verify", advanced: true, label: "Kiểm tra TLS certificate", check: true },
    ],
  },
  syslog: {
    icon: "lines",
    label: "Syslog",
    defaults: { host: "", port: 514, mode: "tcp", tls: false, tls_verify: true },
    fields: [
      { key: "host", label: "Host" },
      { key: "port", label: "Port", number: true },
      { key: "mode", label: "Giao thức", options: { tcp: "TCP", udp: "UDP" } },
      { key: "tls", label: "Dùng TLS", check: true, when: (s) => s.mode === "tcp" },
      { key: "tls_verify", advanced: true, label: "Kiểm tra TLS certificate", check: true, when: (s) => s.mode === "tcp" && s.tls },
    ],
  },
  http: {
    icon: "braces",
    label: "HTTP",
    defaults: { uri: "", method: "post", headers: {}, tls_verify: true },
    fields: [
      { key: "uri", label: "URI (đặt token ở header, không đặt trong URI)", placeholder: "https://siem.example/ingest" },
      { key: "method", label: "Method", options: { post: "POST", put: "PUT" } },
      { key: "tls_verify", advanced: true, label: "Kiểm tra TLS certificate", check: true },
    ],
  },
};

const CENTRAL_TYPES = [
  { id: "events", source: "central_event", label: "Event", help: "Nhật ký hằng ngày của máy và user: cập nhật, quét, chặn web, phát hiện malware, thay đổi chính sách. Sophos chỉ giữ 24 giờ để lấy qua API." },
  { id: "alerts", source: "central_alert", label: "Alert", help: "Việc Sophos cho là cần người xử lý, ví dụ malware chưa dọn được hoặc máy mất bảo vệ. Ít dòng nhưng đáng xem nhất. Có thể trùng nội dung với một Event." },
  { id: "detections", source: "central_detection", label: "Detection", help: "Hành vi đáng ngờ do XDR hoặc MDR phát hiện, có điểm mức độ và kỹ thuật MITRE ATT&CK. Phần lớn ở mức Informational, chỉ để tham khảo khi điều tra. Cần license XDR hoặc MDR." },
  { id: "audit", source: "central_audit", label: "Audit", help: "Ai đã làm gì trong Sophos Central: đăng nhập, đổi chính sách, tạo API key. Có email và IP của admin, nên cân nhắc số ngày lưu riêng trong Local Storage." },
  { id: "cases", source: "central_case", label: "Case", help: "Vụ việc điều tra do MDR hoặc admin mở, gom nhiều Detection lại. Mỗi lần case thay đổi thì ghi thêm một dòng, dòng có updatedAt mới nhất là hiện trạng. Lần đầu lấy case có thay đổi trong 30 ngày." },
];
const SEVERITIES = [[0, "Lấy tất cả"], [0.2, "Từ Low (0.2)"], [0.4, "Từ Medium (0.4)"], [0.6, "Từ High (0.6)"], [0.8, "Chỉ Critical (0.8)"]];
const SPANS = { "24h": "24 giờ", "7d": "7 ngày", "30d": "30 ngày" };
/* Mỗi trang một hash, để nút Back và tải lại trang hoạt động đúng. */
const PAGES = [
  { id: "", label: "Dashboard", icon: "flow" }, { id: "bao-cao", label: "Báo cáo", icon: "chart" }, { id: "nhat-ky", label: "Nhật ký", icon: "lines", admin: true },
  { id: "webhook", label: "Cài đặt", icon: "gear", admin: true },
  { id: "webhook", label: "Webhook", parent: "webhook", admin: true }, { id: "user", label: "Quản lý user", parent: "webhook", admin: true },
  { id: "backup", label: "Backup và Restore", parent: "webhook", admin: true }, { id: "tai-khoan", label: "Tài khoản" },
];
const PICKS = { all: "Tất cả nguồn", firewall: "Chỉ Firewall", central: "Chỉ Central", custom: "Tự chọn nguồn" };
const commaList = (text) => text.split(/[\s,;]+/).filter(Boolean);
const clone = (value) => JSON.parse(JSON.stringify(value));
const slug = (text) => text.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/đ/g, "d")
  .replace(/[^a-z0-9-]+/g, "-").replace(/^-+/, "").slice(0, 32);

/* Trình duyệt báo lỗi theo ngôn ngữ của nó, nên thay bằng câu tiếng Việt có tên ô. */
document.addEventListener("invalid", ({ target: field }) => {
  field.setCustomValidity("");
  const v = field.validity;
  const text = v.valueMissing ? "chưa nhập" : v.tooShort ? `cần ít nhất ${field.minLength} ký tự` : v.badInput ? "phải là số"
    : v.rangeUnderflow ? `phải từ ${field.min} trở lên` : v.rangeOverflow ? `tối đa ${field.max}` : v.stepMismatch ? "phải là số nguyên" : field.title || "không đúng dạng";
  field.setCustomValidity(`${field.getAttribute("aria-label") || field.labels[0]?.innerText.split("\n")[0].trim() || "Ô này"}: ${text}`);
  field.addEventListener("input", () => field.setCustomValidity(""), { once: true });
}, true);

document.addEventListener("alpine:init", () => {
  Alpine.data("console_", () => ({
    ready: false, me: null, hasUsers: true, recovering: false, credentials: { username: "", password: "", token: "" }, loginError: "",
    busy: false, notice: null, question: null, clean: "null", page: null, picks: PICKS,
    types: TYPES,
    status: null, firewall: null, centrals: [], localSaved: null, destinations: [],
    panel: null, // node đang mở: {kind, id, isNew}
    form: null, local: null, stats: null, history: [], config: null,
    pending: [], denied: [], names: {}, mergeInto: {}, webhook: null, users: [], auditLog: [], newUser: null,
    passwords: { old: "", new: "" }, backupForm: { password: "", metrics: false }, restoreForm: null,
    chart: null, spans: SPANS, centralTypes: CENTRAL_TYPES, severities: SEVERITIES,
    estimate: { gbPerDay: 20, ratio: 6 },
    drawn: {}, report: null, bar: null, periods: { day: "Ngày", week: "Tuần", month: "Tháng" },
    journal: null, live: null, // trang nhật ký hệ thống, và log trực tiếp của Firewall đang mở
    services: { all: "Tất cả", "web-collector": "App", vector: "Vector", "docker-proxy": "docker-proxy" },
    levels: { DEBUG: "Mọi mức", INFO: "Từ INFO", WARNING: "Từ cảnh báo", ERROR: "Chỉ lỗi" },
    ranges: { 15: "15 phút", 60: "1 giờ", 1440: "24 giờ", 10080: "7 ngày" },

    async init() {
      await this.loadSession();
      this.ready = true;
      if (this.me) this.start();
      setInterval(() => {
        if (this.me && !document.hidden) this.quietly(() => this.loadStatus());
        if (this.journal?.auto && !this.journal.loading && !document.hidden) this.quietly(() => this.fetchJournal());
      }, 5000);
      addEventListener("hashchange", () => this.route());
      addEventListener("beforeunload", (e) => { if (this.dirty) e.preventDefault(); });
      new ResizeObserver(() => this.draw()).observe(document.body);
    },
    get isAdmin() { return this.me?.role === "admin"; },
    async loadSession() {
      const s = await (await fetch("/api/session")).json();
      this.me = s.user;
      this.hasUsers = s.has_users;
      this.recovering = !s.has_users;
    },
    async start() { await this.run("load", () => this.loadAll()); this.route(); },

    /* ---------- Trang ---------- */
    get pages() { return PAGES.filter((p) => !p.admin || this.isAdmin); },
    get current() { return PAGES.findLast((p) => p.id === this.page); },
    get health() {
      const alerts = this.status?.alerts || [];
      if (!alerts.length) return { level: "ok", text: "Chạy tốt" };
      return { level: alerts.some((a) => a.level === "critical") ? "bad" : "warn", text: `${alerts.length} cảnh báo` };
    },
    go(path) { location.hash = `#/${path}`; },
    async route() {
      if (!this.me) return;
      const hash = location.hash, [id = "", ...rest] = hash.replace(/^#\/?/, "").split("/");
      if (!this.pages.some((p) => p.id === id)) return location.replace("#/");
      const fresh = id !== this.page;
      if ((fresh || this.panel) && !(await this.discard())) return history[history.state ? "pushState" : "replaceState"](1, "", `#/${this.page}`); // trang đã xem (bấm Back) thì giữ lại trong lịch sử
      if (location.hash !== hash) return; // đã sang trang khác trong lúc hỏi
      history.replaceState(1, ""); // đánh dấu đã xem
      this.close();
      this.notice = null;
      this.page = id;
      if (id !== "bao-cao") this.report = null;
      this.journal = null;
      if (fresh) { this.webhook = this.newUser = this.restoreForm = null; scrollTo(0, 0); }
      try {
        if (!id) this.$nextTick(() => this.draw());
        if (id === "nhat-ky") await this.openJournal(rest[0] in this.services ? rest[0] : "all");
        if (id === "webhook") this.webhook = await this.api("GET", "/webhook");
        if (id === "webhook") this.mark();
        if (id === "user") await this.loadUsers();
        if (id === "tai-khoan") await this.openAccount();
        if (id === "backup") this.openBackup();
        if (id === "bao-cao") {
          const report = await this.api("GET", `/report?${new URLSearchParams({ period: rest[0] in this.periods ? rest[0] : "day", ...(rest[1] && { date: rest[1] }) })}`);
          if (location.hash === hash) { this.report = report; this.bar = null; } // đã bấm sang kỳ hoặc trang khác thì bỏ kết quả cũ
        }
      } catch (e) { if (location.hash === hash) this.say(e.message, true); }
    },

    async api(method, path, body) { return (await this.request(method, path, body)).json(); },
    async request(method, path, body, headers) {
      const response = await fetch("/api" + path, {
        method, headers: headers || (body ? { "Content-Type": "application/json" } : {}), body: headers ? body : body && JSON.stringify(body),
      });
      if (response.ok) return response;
      const data = await response.json().catch(() => ({}));
      if (response.status === 401 && !["/login", "/recover"].includes(path)) this.leave();
      throw Object.assign(new Error(data.detail || `HTTP ${response.status}`), { status: response.status, fields: data.fields });
    },
    async run(name, action) {
      if (this.busy) return;
      this.busy = name;
      this.notice = null;
      try { await action(); } catch (e) { this.say(e.message, true); this.focusField(e.fields?.[0]); } finally { this.busy = false; } // Alpine coi "" là disabled
    },
    /* Đưa con trỏ tới ô bị lỗi, mở cả mục đang đóng chứa ô đó. */
    focusField(name) {
      const field = name && (this.drawer.open ? this.drawer : document.querySelector(".page"))?.querySelector(`[data-field="${name}"]`);
      if (!field) return;
      field.closest("details")?.setAttribute("open", "");
      this.$nextTick(() => (field.matches("input, select, textarea") ? field : field.querySelector("input:not([type=hidden]), select"))?.focus());
    },
    async quietly(action) { try { await action(); } catch { /* lần làm mới sau sẽ thử lại */ } },
    /* Trên trang, báo thành công tự ẩn; báo lỗi và thông báo trong bảng thì giữ lại. */
    say(text, bad = false) {
      const notice = this.notice = { text, bad, at: Date.now() };
      if (!bad) setTimeout(() => { if (this.notice?.at === notice.at && !this.panel) this.notice = null; }, 8000);
    },
    /* Hỏi lại bằng hộp thoại của app. Trả về true, mật khẩu vừa nhập, hoặc false. */
    ask(question) {
      return new Promise((resolve) => {
        this.question = { value: "", ...question, resolve };
        this.$nextTick(() => { if (this.question) document.querySelector(".ask").showModal(); });
      });
    },
    answer(ok) {
      const q = this.question;
      if (!q) return;
      this.question = null;
      document.querySelector(".ask")?.close();
      q.resolve(ok && (q.password ? q.value : true));
    },
    /* Form đang mở so với lúc mới mở, để không làm mất phần đã nhập. */
    get draft() { return JSON.stringify(this.form || this.local || this.webhook || this.newUser); },
    get dirty() { return this.draft !== "null" && this.draft !== this.clean; },
    mark() { this.clean = this.draft; },
    async discard() {
      return !this.dirty || this.ask({ text: "Bỏ phần đã nhập? Thay đổi chưa lưu sẽ mất.", action: "Bỏ thay đổi", cancel: "Sửa tiếp" });
    },
    sayResult(r, ok) { this.say(r.status === "ok" ? ok : r.message, r.status !== "ok"); },

    async login() {
      this.loginError = "";
      try {
        const { username, password, token } = this.credentials;
        this.me = this.recovering
          ? await this.api("POST", "/recover", { username: username.trim(), password, token: token.trim() })
          : await this.api("POST", "/login", { username, password });
        this.credentials = { username: "", password: "", token: "" };
        this.recovering = false;
        this.start();
      } catch (e) { this.loginError = e.message; }
    },
    async logout() { await this.api("POST", "/logout"); this.leave(); },
    leave() { this.close(); this.question = null; this.report = this.journal = this.webhook = this.newUser = this.restoreForm = this.me = this.page = null; },

    async loadAll() {
      [this.firewall, this.centrals, this.localSaved, this.destinations] = await Promise.all(
        ["/firewall", "/centrals", "/local-storage", "/destinations"].map((path) => this.api("GET", path)));
      await this.loadStatus();
    },
    async loadStatus() {
      this.status = await this.api("GET", "/status");
      this.$nextTick(() => this.draw());
    },

    /* ---------- Sơ đồ ---------- */
    get sources() {
      if (!this.status) return [];
      const down = !this.status.vector_healthy;
      const node = (kind, icon, s, live, error) => ({
        key: `${kind}:${s.id}`, kind, id: s.id, name: s.name, icon, enabled: s.enabled, rate: s.enabled ? live?.rate || 0 : 0,
        state: !s.enabled ? "off" : live?.silent_since ? "bad" : down || error ? "warn" : "ok",
        text: !s.enabled ? "Đang tắt" : live?.silent_since ? `Im lặng từ ${this.clock(live.silent_since)}` : error ? "Sync lỗi" : live?.total ? `${this.count(live.total)} log`
          : live?.last_success_at ? "Chưa có log mới" : "Chờ log đầu tiên",
      });
      const list = this.firewall.sources.map((s) =>
        node("firewall", "shield", s, this.status.firewalls.find((f) => f.id === s.id)));
      for (const s of this.centrals) {
        const live = this.status.centrals.find((c) => c.id === s.id);
        list.push(node("central", "cloud", s, live, live?.last_error));
      }
      if (this.status.pending) {
        list.push({ key: "pending", icon: "shield", name: "Firewall chờ cho phép", state: "off", rate: 0, text: `Đang chặn ${this.status.pending} thiết bị`, alert: true, fixed: true });
      }
      return list;
    },
    get targets() {
      if (!this.status) return [];
      const live = (prefix) => this.status.sinks.filter((s) => s.name === prefix || s.name.startsWith(prefix + "_"));
      const node = (key, icon, name, kind, enabled, sinks) => {
        const sum = (field) => sinks.reduce((total, s) => total + s[field], 0);
        const bad = sinks.some((s) => s.discard_alert_at || s.dropping), warn = sinks.some((s) => s.failing) || !this.status.vector_healthy;
        return {
          key, icon, name, kind, enabled, rate: enabled ? sum("rate") : 0,
          state: !enabled ? "off" : bad ? "bad" : warn ? "warn" : "ok",
          text: !enabled ? "Đang tắt" : bad ? "Đang thiếu log" : warn ? "Đang gửi lỗi" : sum("sent") ? `${this.count(sum("sent"))} log` : "Chờ log đầu tiên",
        };
      };
      const list = [node("local", "disk", "Local Storage", "local", this.localSaved.enabled, live("local"))];
      const primary = this.destinations.find((d) => d.role === "primary");
      if (!primary && !this.destinations.some((d) => d.type === "aws_s3" && d.missing.length)) {
        list.push({ key: "s3", icon: "bucket", name: "Amazon S3", kind: "s3", state: "off", rate: 0, text: "Bấm để thiết lập", ghost: true });
      }
      for (const d of [...this.destinations].sort((a, b) => (b.role === "primary") - (a.role === "primary"))) {
        const isPrimary = d === primary;
        list.push({ ...node(isPrimary ? "s3" : `dest:${d.id}`, TYPES[d.type].icon, d.name || d.id,
          "dest", d.enabled, live(isPrimary ? "s3" : `dest_${d.id}`)), dest: d, ...(d.missing.length && { text: "Chưa cấu hình xong", alert: true }) });
      }
      return list;
    },
    speed: (rate) => (rate > 100 ? 1.6 : rate > 5 ? 2.6 : rate > 0 ? 4.2 : 0),
    rate(value) {
      if (!value) return "0 log/s";
      return value < 0.1 ? "< 0,1 log/s" : `${value.toLocaleString("vi-VN", { maximumFractionDigits: value < 10 ? 1 : 0 })} log/s`;
    },

    /* Chỉ ghép số và tên class do code sinh ra vào SVG, không ghép dữ liệu người dùng nhập. */
    draw() {
      if (!this.status) return;
      // Không dùng $refs: ngay sau khi đăng nhập, Alpine còn tìm từ form đăng nhập đã bị gỡ khỏi trang.
      const stage = document.querySelector(".stage");
      if (!stage) return;
      const base = stage.getBoundingClientRect();
      if (!base.width) return; // đang xem báo cáo hoặc nhật ký
      const box = (el) => {
        const r = el.getBoundingClientRect();
        return { left: r.left - base.left, right: r.right - base.left, top: r.top - base.top, bottom: r.bottom - base.top,
          x: r.left - base.left + r.width / 2, y: r.top - base.top + r.height / 2 };
      };
      const hub = box(stage.querySelector("[data-hub]"));
      const wide = matchMedia("(min-width: 64rem)").matches;
      const roomy = matchMedia("(min-width: 85rem)").matches; // hẹp hơn thì tốc độ nằm dưới tên
      const S = (x1, y1, x2, y2) => `M${x1} ${y1}C${(x1 + x2) / 2} ${y1} ${(x1 + x2) / 2} ${y2} ${x2} ${y2}`;
      const cables = [], tags = [];
      const add = (path, node, tag) => {
        const seconds = this.speed(node.rate);
        const color = { off: "#33434a", warn: "#d9a23c", bad: "#e8604f" }[node.state] || "url(#flow)";
        const width = node.state === "off" ? 3 : 10;
        let svg = node.state === "off" ? "" : `<path d="${path}" stroke="${color}" stroke-width="24" opacity=".14"/>`;
        svg += `<path d="${path}" stroke="${color}" stroke-width="${width}"${node.state === "off" ? ' stroke-dasharray="3 9"' : ""}/>`;
        if (node.state !== "off") svg += `<path d="${path}" stroke="#fff" stroke-width="1.6" stroke-dasharray="0.1 6" opacity=".8"/>`;
        if (seconds) {
          for (const lag of [0, 0.5]) {
            svg += `<circle class="dot" r="4.5" fill="#fff"><animateMotion dur="${seconds}s" begin="${-lag * seconds}s" repeatCount="indefinite" path="${path}"/></circle>`;
          }
        }
        cables[node.state === "off" ? "unshift" : "push"](svg); // dây đang tắt nằm dưới, vì trên điện thoại các dây chung một đoạn
        if (tag && roomy && node.state !== "off") {
          const text = this.rate(node.rate).replace("<", "&lt;"), w = text.replace("&lt;", "<").length * 7.4 + 18;
          tags.push(`<rect x="${tag.x - w / 2}" y="${tag.y - 13}" width="${w}" height="26" rx="5" fill="#07282d" stroke="#2bd0e2"/>` +
            `<text x="${tag.x}" y="${tag.y + 4.5}" text-anchor="middle" fill="#8eeaf4" font-size="13">${text}</text>`);
        }
      };
      const ports = (side) => [...stage.querySelectorAll(`.${side} [data-node]`)].map((el) => box(el));
      const from = ports("sources"), to = ports("destinations");
      this.sources.forEach((node, i) => {
        const p = from[i];
        if (!p) return;
        if (wide) add(S(p.right - 2, p.y, hub.left + 24, hub.y), node, { x: (p.right + hub.left + 24) / 2 - 24, y: p.y + (hub.y - p.y) * 0.36 });
        else {
          const rail = 14;
          add(`M${p.left} ${p.y}Q${rail} ${p.y} ${rail} ${p.y + 24}V${hub.top - 34}Q${rail} ${hub.top - 6} ${rail + 40} ${hub.top - 6}H${hub.x - 30}Q${hub.x} ${hub.top - 6} ${hub.x} ${hub.y}`, node);
        }
      });
      this.targets.forEach((node, i) => {
        const p = to[i];
        if (!p) return;
        if (wide) add(S(hub.right - 24, hub.y, p.left + 2, p.y), node, { x: (hub.right - 24 + p.left) / 2 + 24, y: p.y - (p.y - hub.y) * 0.36 });
        else {
          const rail = 14, y = hub.y + 26;
          add(`M${hub.left + 30} ${y}H${rail + 24}Q${rail} ${y} ${rail} ${y + 24}V${p.y - 24}Q${rail} ${p.y} ${p.left + 2} ${p.y}`, node);
        }
      });
      // Vẽ lại chỉ khi đổi, để các chấm không giật về đầu dây mỗi lần làm mới.
      for (const [name, parts] of [["cables", cables], ["tags", tags]]) {
        const html = parts.join("");
        const layer = stage.querySelector(`[data-layer=${name}]`);
        if (layer.childElementCount === 0 || this.drawn[name] !== html) layer.innerHTML = this.drawn[name] = html;
      }
      for (const [key, value] of [["x1", 0], ["x2", base.width]]) stage.querySelector("#flow").setAttribute(key, value);
    },

    /* ---------- Bảng cấu hình ---------- */
    open(key) {
      const [kind, ...rest] = key.split(":");
      const id = rest.join(":");
      this.notice = null;
      this.form = null;
      const primary = this.destinations.find((d) => d.role === "primary");
      if (kind === "s3" && !primary) return this.newDestination("aws_s3", true);
      if (kind === "webhook") return this.go("webhook");
      this.panel = { kind: kind === "s3" ? "dest" : kind, id: kind === "s3" ? primary.id : id, isNew: false };
      if (this.panel.kind === "firewall") this.editFirewall(this.firewall.sources.find((s) => s.id === id));
      if (kind === "pending") this.quietly(() => this.loadPending());
      if (this.panel.kind === "central") this.form = clone(this.centrals.find((s) => s.id === id));
      if (this.panel.kind === "dest") this.editDestination(this.destinations.find((d) => d.id === this.panel.id));
      if (kind === "local") this.quietly(() => this.loadLocal());
      if (kind === "vector" && this.isAdmin) this.quietly(async () => { this.config = await this.api("GET", "/config"); });
      const d = this.form?.type && this.form;
      const name = { firewall: `src:${id}`, central: `src:${id}`, vector: "src:*", local: "local_*", pending: "blocked" }[this.panel.kind]
        || (d.role === "primary" ? "s3_*" : `dest_${d.id}${d.type === "aws_s3" ? "_*" : ""}`);
      this.loadChart(name, "24h");
      this.show();
    },
    // Không dùng $refs: nút vừa bấm có thể đã bị gỡ khỏi trang khi bảng đổi nội dung.
    get drawer() { return document.querySelector(".drawer"); },
    destName(id) { const d = this.destinations.find((x) => x.id === id); return d?.name || id; },
    /* s3_firewall, dest_<id>_<loại log>, local_central. id không có dấu gạch dưới. */
    sinkLabel(name) {
      const [kind, a, b] = name.split("_"), stream = kind === "dest" ? b : a;
      const title = kind === "dest" ? this.destName(a) : kind === "s3" ? this.destName(this.destinations.find((d) => d.role === "primary")?.id) || "S3" : kind === "local" ? "Local Storage" : name;
      return ["s3", "dest", "local"].includes(kind) && stream ? `${title} (log ${stream})` : title;
    },
    show() { this.mark(); this.$nextTick(() => { if (!this.drawer.open) this.drawer.showModal(); this.drawer.scrollTop = 0; }); },
    close() { this.drawer?.close(); },
    async dismiss() {
      if (this.question || !(await this.discard())) return false;
      this.close();
      return true;
    },
    closed() { this.stopLive(); this.panel = this.form = this.local = this.chart = null; if (this.notice?.bad) this.notice = null; },
    get title() {
      const p = this.panel;
      if (!p) return "";
      const names = {
        "add-source": "Thêm nguồn", "add-dest": "Thêm đích", vector: "Vector", local: "Local Storage",
        pending: "Firewall chờ cho phép",
        firewall: p.isNew ? "Thêm Sophos Firewall" : `Sophos Firewall: ${this.sourceName(p.id)}`,
        central: p.isNew ? "Thêm Sophos Central" : `Sophos Central: ${this.sourceName(p.id)}`,
      };
      if (names[p.kind]) return names[p.kind];
      const label = TYPES[this.form.type].label, name = this.destName(p.id);
      return p.isNew ? `Thêm ${label}` : name === label ? name : `${label}: ${name}`;
    },
    choose(kind) { this.notice = this.chart = null; this.panel = { kind }; this.show(); },
    async saved(text) { await this.loadAll(); this.close(); this.say(text); },

    /* ---------- Báo cáo ---------- */
    loadReport(period, date) { this.go(["bao-cao", period, date].filter(Boolean).join("/")); },
    // Ngày dạng YYYY-MM-DD: tách chuỗi, vì new Date() hiểu là nửa đêm UTC.
    day: (iso) => iso.split("-").reverse().join("/"),
    stamp(t) { return new Date(t * 1000).toLocaleString("vi-VN", { timeZone: this.report?.timezone, day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }).replace("-", "/"); },
    sum: (rows, key) => rows.reduce((total, r) => total + r[key], 0),
    get reportTitle() {
      const r = this.report;
      if (r.period === "day") return `Báo cáo ngày ${this.day(r.start)}`;
      return r.period === "month" ? `Báo cáo tháng ${r.start.slice(5, 7)}/${r.start.slice(0, 4)}` : `Báo cáo tuần ${this.day(r.start)} đến ${this.day(r.end)}`;
    },
    get reportSpan() {
      const r = this.report;
      return r.period === "day" ? this.day(r.start) : r.period === "month" ? `${r.start.slice(5, 7)}/${r.start.slice(0, 4)}` : `${this.day(r.start).slice(0, 5)} đến ${this.day(r.end).slice(0, 5)}`;
    },
    get verdict() {
      const n = (level) => this.sum(this.report.summary.filter((s) => s.level === level), "n");
      return n("bad") ? { level: "bad", text: `${n("bad")} việc cần xem` } : n("warn") ? { level: "warn", text: `${n("warn")} điểm cần lưu ý` } : { level: "ok", text: "Không phát hiện vấn đề" };
    },
    /* Một log bị bỏ ở hai đích thì tính hai lần, nên nhãn ghi rõ là ở các đích. */
    get reportFigures() {
      const r = this.report, lost = r.local.lost + this.sum(r.s3, "lost") + this.sum(r.others, "lost"), recovered = this.sum(r.s3.filter((d) => d.recovered), "lost");
      return [["Log đã nhận", this.count(r.logs)], ["Dung lượng gốc", r.raw_bytes ? this.bytes(r.raw_bytes) : "–"],
        ["Log bị bỏ ở các đích", this.count(lost), lost > recovered, recovered && (lost > recovered ? `${this.count(recovered)} log đã đẩy bù` : "đã đẩy bù")], ["Thời gian App chạy", this.percentText(r.uptime.app)]];
    },
    barLabel(t) { return this.report.period === "day" ? this.stamp(t).slice(0, 5) : new Date(t * 1000).toLocaleDateString("vi-VN", { timeZone: this.report.timezone, day: "2-digit", month: "2-digit" }).replace("-", "/"); },
    get volumeTop() { return Math.max(1, ...this.report.volume.map((p) => p[1])); },
    get volumeText() {
      if (this.bar) return `${this.barLabel(this.bar[0])}: ${this.bar[1] === null ? "chưa có số liệu" : `${this.count(this.bar[1])} log`}`;
      const top = this.report.volume.reduce((a, b) => (b[1] > a[1] ? b : a));
      return top[1] ? `Cao nhất ${this.barLabel(top[0])}, ${this.count(top[1])} log` : "Chưa có log nào";
    },
    get volumeAxis() {
      const v = this.report.volume;
      return this.report.period === "day" ? ["00:00", "06:00", "12:00", "18:00", "24:00"] : [v[0], v[v.length - 1]].map((p) => this.barLabel(p[0]));
    },
    sourceNote: (s) => [{ firewall: "Firewall", central: "Central", deleted: "Đã xoá khỏi cấu hình", unknown: "" }[s.kind], ...s.notes].filter(Boolean).join(". "),
    fileLabel(s) { return !s.source ? `Trước khi tách (${s.stream})` : s.source === "unknown" ? `Không rõ nguồn (${s.stream})` : this.sourceName(s.source); },
    gapText(d) {
      if (d.backfill) return "–";
      const parts = [[d.hours_missing, "chưa đẩy bù"], [d.hours_backfilled, "đã đẩy bù"], [d.hours_gone, "không đẩy bù được"]].filter(([n]) => n);
      return parts.map(([n, label]) => `${n} giờ ${label}`).join(", ") || "Không có";
    },
    get localFacts() {
      const l = this.report.local, now = l.now, times = (n) => `${n.toLocaleString("vi-VN", { maximumFractionDigits: 1 })} lần`;
      const files = (n, size) => `${this.count(n)} file, ${this.bytes(size)}`;
      const forecast = !now || now.enough === null ? "Chưa đủ 7 ngày dữ liệu" : now.enough ? `Đủ chỗ, cần ${this.bytes(now.needed)} cho số ngày lưu đã chọn`
        : `Không đủ, đầy vào khoảng ${new Date(now.full_at * 1000).toLocaleDateString("vi-VN", { timeZone: this.report.timezone })}`;
      return [
        ["Ổ đĩa, tính tới lúc xem", now ? `Đã dùng ${this.percentText(now.percent)}, còn trống ${this.bytes(now.free)}` : "Không đọc được", !now],
        ["Dự báo", l.enabled ? forecast : "Local Storage đang tắt", now?.enough === false],
        ["File tạo ra trong kỳ", files(l.files_created, l.bytes_written)],
        ["Xoá do hết hạn", files(l.expired_files, l.expired_bytes)],
        ["Bị xoá sớm vì thiếu chỗ", files(l.early_files, l.early_bytes), l.early_files > 0],
        ["Log không ghi được", this.count(l.lost), l.lost > 0],
        ["Log gốc, JSON, file gzip", l.gzip_bytes ? `${this.bytes(l.raw_bytes)}, ${this.bytes(l.json_bytes)}, ${this.bytes(l.gzip_bytes)}` : "Chưa có số liệu"],
        ["Tỉ lệ nén", l.json_ratio ? `Nhỏ hơn JSON ${times(l.json_ratio)}${l.raw_ratio ? `, nhỏ hơn log gốc ${times(l.raw_ratio)}` : ""}` : "Chưa có số liệu"],
      ];
    },

    /* ---------- Nhật ký hệ thống ---------- */
    openJournal(service) {
      this.journal = { loading: false, service, level: "INFO", minutes: "60", search: "", auto: true, data: null, error: "" };
      return this.fetchJournal();
    },
    get journalQuery() {
      const { service, level, minutes, search } = this.journal;
      return new URLSearchParams({ service, level, minutes, search });
    },
    async fetchJournal() {
      const query = String(this.journalQuery), current = () => this.journal && String(this.journalQuery) === query;
      this.journal.loading = true;
      try {
        const data = await this.api("GET", `/logs?${query}`);
        if (current()) Object.assign(this.journal, { data, error: "" });
      } catch (e) { if (current()) this.journal.error = e.message; }
      if (current()) this.journal.loading = false;
    },
    get journalCount() {
      const d = this.journal.data;
      if (!d.rows.length) return "Không có dòng nào khớp.";
      return `${d.truncated ? `Chỉ hiện ${this.count(d.rows.length)} dòng mới nhất` : `${this.count(d.rows.length)} dòng`}, mới nhất trước. App phiên bản ${d.version}.`;
    },
    setDebug(on) {
      this.run("debug", async () => {
        this.journal.data.debug_until = (await this.api("POST", "/logs/debug", { on })).debug_until;
        if (on) this.journal.level = "DEBUG";
        await this.fetchJournal();
      });
    },

    /* ---------- Log trực tiếp của một Firewall ---------- */
    startLive() {
      const id = this.panel.id;
      this.run("live", async () => {
        this.live = { id, ...(await this.api("POST", `/firewall/${id}/live`)) };
        this.watchLive(this.live);
      });
    },
    async watchLive(live) {
      for (;;) {
        await new Promise((resolve) => setTimeout(resolve, 1000));
        if (this.live?.id !== live.id || !this.live.until) return;
        await this.quietly(async () => {
          const next = await this.api("GET", `/firewall/${live.id}/live`);
          if (this.live?.id !== live.id) return;
          // Hết 5 phút thì giữ lại các dòng đang xem trên màn hình.
          if (next.until) Object.assign(this.live, next); else this.live.until = null;
        });
      }
    },
    stopLive() {
      const live = this.live;
      this.live = null;
      if (live?.until && this.me) this.quietly(() => this.api("DELETE", `/firewall/${live.id}/live`));
    },
    liveTitle(row) {
      if (row.long) return "Dòng dài hơn 8 KB, chỉ hiện phần đầu";
      const n = Object.keys(row.fields || {}).length;
      return row.parsed ? `Parse được ${n} trường${row.fields.log_type ? `, ${[row.fields.log_type, row.fields.log_subtype].filter(Boolean).join(" ")}` : ""}` : "Không parse được";
    },

    /* ---------- Biểu đồ ---------- */
    async loadChart(name, span) {
      this.chart = { name, span, points: [], step: 0, totals: null, hover: null };
      await this.quietly(async () => {
        const r = await this.api("GET", `/history?name=${encodeURIComponent(name)}&span=${span}&totals=${name === "src:*"}`);
        if (this.chart?.name === name && this.chart.span === span) Object.assign(this.chart, r);
      });
    },
    get isGauge() { return this.chart?.name.startsWith("host:"); },
    percentText: (value) => value === null ? "–" : `${value.toLocaleString("vi-VN", { maximumFractionDigits: 1 })}%`,
    /* Dải số liệu dưới sơ đồ, bấm vào thì mở bảng liên quan. */
    get vitals() {
      const s = this.status, on = this.targets.filter((t) => t.enabled), good = on.filter((t) => t.state === "ok").length;
      const broken = (s.containers || []).filter((c) => c.state !== "running" || c.health === "unhealthy").length;
      return [
        { label: "Đang nhận", value: this.rate(this.sum(this.sources, "rate")), target: "vector" },
        { label: "Đích chạy tốt", value: on.length ? `${good} trên ${on.length}` : "Chưa bật đích nào", level: on.some((t) => t.state === "bad") ? "bad" : good < on.length ? "warn" : "", target: "vector" },
        { label: "Đĩa còn trống", value: this.bytes(s.local?.free), target: "local" },
        ...(s.host ? [{ label: "CPU máy chủ", value: this.percentText(s.host.cpu_percent), target: "vector" }, { label: "RAM máy chủ", value: this.percentText(s.host.memory_percent), target: "vector" }] : []),
        ...(broken ? [{ label: "Container đang lỗi", value: broken, level: "bad", target: "vector" }] : []),
      ];
    },
    duration(seconds) {
      const d = Math.floor(seconds / 86400), h = Math.floor(seconds / 3600) % 24, m = Math.floor(seconds / 60) % 60;
      return d ? `${d} ngày ${h} giờ` : h ? `${h} giờ ${m} phút` : `${m} phút`;
    },
    get chartPeak() {
      const c = this.chart, step = c.step >= 3600 ? `${c.step / 3600} giờ` : `${c.step / 60} phút`;
      const top = Math.max(...c.points.map((p) => p[1]));
      return this.isGauge ? `Cao nhất ${this.percentText(top)}, trung bình mỗi ${step}` : `Cao nhất ${this.count(top)} log mỗi ${step}`;
    },
    get chartTop() { return this.isGauge ? 100 : Math.max(1, ...this.chart.points.map((p) => p[1])); },
    get chartText() {
      const c = this.chart, p = c.hover;
      if (this.isGauge) {
        const label = c.name === "host:cpu" ? "CPU" : "RAM", values = c.points.map((q) => q[1]).filter((v) => v !== null);
        if (p) return `${this.when(p[0])}: ${p[1] === null ? "chưa có số liệu" : `${label} ${this.percentText(p[1])}`}`;
        return values.length ? `${label} trung bình ${this.percentText(values.reduce((a, b) => a + b) / values.length)} trong ${SPANS[c.span]}` : "Chưa có số liệu";
      }
      if (p) return `${this.when(p[0])}: ${this.count(p[1])} log${p[2] ? `, bỏ ${this.count(p[2])}` : ""}${p[3] ? `, ${this.count(p[3])} lỗi` : ""}`;
      const sum = (i) => c.points.reduce((total, q) => total + q[i], 0);
      return `${this.count(sum(1))} log trong ${SPANS[c.span]}${sum(2) ? `, bỏ ${this.count(sum(2))}` : ""}`;
    },
    historyLabel(name) {
      const [kind, id] = name.split(":");
      if (kind === "src") return id === "unknown" ? "Không rõ nguồn" : this.sourceName(id);
      return name === "blocked" ? "Firewall bị chặn" : this.sinkLabel(name);
    },

    /* ---------- Nguồn ---------- */
    get allSources() {
      return [...this.firewall.sources.map((s) => ({ ...s, stream: "firewall" })), ...this.centrals.map((s) => ({ ...s, stream: "central" }))];
    },
    sourceName(id) { return this.allSources.find((s) => s.id === id)?.name || id; },
    sourceLive(id) { return [...this.status.firewalls, ...this.status.centrals].find((s) => s.id === id); },
    editFirewall(s) {
      this.form = { ...clone(s), ipText: s.ips.join(", "), deviceText: s.device_ids.filter(Boolean).join(", "), noId: s.device_ids.includes(""), ports: this.ports };
    },
    newSource(kind) {
      this.notice = null;
      if (kind === "firewall") this.editFirewall({ id: "", name: "", enabled: true, ips: [], device_ids: [], silent_minutes: 15, tls_only: false, ca_cert: "" });
      else this.form = { id: "", name: "", client_id: "", client_secret: "", enabled: true, poll_interval_sec: 60, from_date_offset_minutes: 720,
        log_types: CENTRAL_TYPES.map((t) => t.id), detection_min_severity: 0 };
      this.panel = { kind, id: "", isNew: true };
      this.show();
    },
    get ports() {
      const { udp_enabled, tcp_enabled, tls_enabled, tls_verify, keep_raw_message } = this.firewall;
      return { udp_enabled, tcp_enabled, tls_enabled, tls_verify, keep_raw_message };
    },
    async putFirewallSources(sources, ports = this.ports) {
      try {
        await this.api("PUT", "/firewall", { sources, ...ports, version: this.firewall.version });
      } catch (e) {
        if (e.status === 409) {
          await this.loadAll();
          const latest = this.panel?.kind === "firewall" && !this.panel.isNew && this.firewall.sources.find((s) => s.id === this.panel.id);
          if (latest) { this.editFirewall(latest); this.mark(); }
        }
        throw e;
      }
    },
    saveFirewall() {
      this.run("save", async () => {
        const others = this.firewall.sources.filter((s) => s.id !== this.panel.id);
        const at = this.panel.isNew ? others.length : this.firewall.sources.findIndex((s) => s.id === this.panel.id);
        const { ports, ipText, deviceText, noId, ...source } = this.form;
        source.ips = commaList(ipText);
        source.device_ids = [...commaList(deviceText), ...(noId ? [""] : [])];
        others.splice(at, 0, source);
        await this.putFirewallSources(others, ports);
        await this.saved(`Đã lưu Firewall ${this.form.id}.`);
      });
    },
    async deleteFirewall() {
      if (!(await this.ask({ text: `Xoá Firewall ${this.panel.id} khỏi sơ đồ? Log thiết bị này gửi tới sẽ bị chặn. Log đã lưu không bị ảnh hưởng.`, action: "Xoá Firewall" }))) return;
      this.run("delete", async () => {
        await this.putFirewallSources(this.firewall.sources.filter((s) => s.id !== this.panel.id));
        await this.saved(`Đã xoá Firewall ${this.panel.id}.`);
      });
    },
    async readCa(event) {
      const file = event.target.files[0];
      if (file) this.form.ca_cert = await file.text();
      event.target.value = "";
    },
    async loadPending() {
      [this.pending, this.firewall] = await Promise.all([this.api("GET", "/firewall/pending"), this.api("GET", "/firewall")]);
      for (const d of this.pending) {
        const key = `${d.ip}|${d.device_id}`;
        this.names[key] ??= slug(d.name) || "";
        this.mergeInto[key] ??= d.same_device || d.same_ip[0] || "";
      }
    },
    async decide(device, action, id) {
      if (action === "deny" && !(await this.ask({ text: `Từ chối thiết bị ${device.device_id || "không có Device ID"} ở IP ${device.ip}? Log của nó tiếp tục bị chặn và không hỏi lại.`, action: "Từ chối" }))) return;;
      this.run("save", async () => {
        await this.api("POST", "/firewall/decide", { ip: device.ip, device_id: device.device_id, action, id: id || null });
        await this.loadPending();
        await this.loadAll();
        const done = { allow: `Đã cho phép Firewall ${id}. Log mới bắt đầu được lưu.`, merge: `Đã thêm thiết bị vào ${id}.`,
          replace_ip: `Đã cập nhật IP của ${id}.`, deny: "Đã từ chối thiết bị.", ask_again: "Sẽ hỏi lại khi thiết bị này gửi log." }[action];
        if (!this.pending.length && action !== "ask_again") this.close();
        this.say(done);
      });
    },

    /* ---------- Webhook ---------- */
    saveWebhook() {
      this.run("save", async () => {
        this.webhook = await this.api("PUT", "/webhook", this.webhook);
        this.mark();
        await this.loadStatus();
        this.say("Đã lưu webhook.");
      });
    },
    testWebhook() {
      this.run("test", async () => this.sayResult(await this.api("POST", "/webhook/test", this.webhook), "Máy nhận đã trả lời thành công."));
    },

    /* ---------- Tài khoản và backup ---------- */
    async openAccount() {
      this.passwords = { old: "", new: "" };
      if (this.isAdmin) this.auditLog = await this.api("GET", "/audit");
    },
    openBackup() {
      this.backupForm = { password: "", metrics: false };
      this.restoreForm = { file: null, password: "", plan: null };
    },
    startUser() { this.newUser = { username: "", password: "", role: "viewer" }; this.mark(); this.$nextTick(() => document.querySelector("#new-user input").focus()); },
    async loadUsers() { this.users = await this.api("GET", "/users"); },
    changePassword() {
      this.run("save", async () => {
        await this.api("POST", "/me/password", this.passwords);
        this.passwords = { old: "", new: "" };
        this.say("Đã đổi mật khẩu. Các phiên đăng nhập khác của bạn đã bị thoát.");
      });
    },
    addUser() {
      this.run("save", async () => {
        await this.api("POST", "/users", this.newUser);
        const name = this.newUser.username;
        this.newUser = null;
        await this.loadUsers();
        this.say(`Đã thêm ${name}.`);
      });
    },
    changeRole(u, role) {
      this.run("save", async () => {
        try { await this.api("PUT", `/users/${u.username}`, { role }); } finally { await this.quietly(() => this.loadUsers()); }
        this.say(`${u.username} giờ là ${role === "admin" ? "Admin" : "Viewer"} và phải đăng nhập lại.`);
        await this.loadSession();
      });
    },
    async resetPassword(u) {
      const password = await this.ask({ text: `Đặt lại mật khẩu của ${u.username}. Các phiên đăng nhập của user này sẽ bị thoát.`, action: "Đặt lại", password: true });
      if (!password) return;
      this.run("save", async () => {
        await this.api("PUT", `/users/${u.username}`, { role: u.role, password });
        this.say(`Đã đặt lại mật khẩu của ${u.username}.`);
        await this.loadSession();
      });
    },
    async deleteUser(u) {
      if (!(await this.ask({ text: `Xoá user ${u.username}?`, action: "Xoá user" }))) return;
      this.run("delete", async () => { await this.api("DELETE", `/users/${u.username}`); await this.loadSession(); if (this.me) await this.loadUsers(); this.say(`Đã xoá ${u.username}.`); });
    },
    downloadBackup() {
      this.run("backup", async () => {
        const response = await this.request("POST", "/backup", this.backupForm);
        const link = document.createElement("a");
        link.href = URL.createObjectURL(await response.blob());
        link.download = response.headers.get("Content-Disposition").match(/filename="(.+)"/)[1];
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 60000);
        this.backupForm.password = "";
        this.say("Đã tải backup. Hãy cất mật khẩu ở nơi khác với file: quên mật khẩu thì không mở được.");
      });
    },
    async restore(preview) {
      if (!preview && !(await this.ask({ text: "Restore sẽ thay toàn bộ cấu hình, secret và user hiện tại.", action: "Restore" }))) return;
      this.run("restore", async () => {
        const { file, password } = this.restoreForm;
        const headers = { "Content-Type": "application/octet-stream", "X-Backup-Password": encodeURIComponent(password) };
        const r = await (await this.request("POST", preview ? "/restore/preview" : "/restore", file, headers)).json();
        if (preview) { this.restoreForm.plan = r; return; }
        await this.loadSession();
        if (this.me) { await this.loadAll(); this.openBackup(); }
        this.say("Đã Restore cấu hình.");
      });
    },
    restoreRows(plan) {
      return [["Firewall", "firewalls"], ["Central", "centrals"], ["Đích", "destinations"], ["User", "users"]]
        .map(([label, key]) => ({ label, now: plan.current[key].join(", ") || "không có", next: plan.new[key].join(", ") || "không có" }));
    },

    saveCentral() {
      this.run("save", async () => {
        const { isNew, id } = this.panel;
        await this.api(isNew ? "POST" : "PUT", isNew ? "/centrals" : `/centrals/${id}`, this.form);
        await this.saved(`Đã lưu Central ${this.form.id}.`);
      });
    },
    async deleteCentral() {
      if (!(await this.ask({ text: `Xoá Central ${this.panel.id}? Log đã lưu không bị ảnh hưởng.`, action: "Xoá Central" }))) return;
      this.run("delete", async () => {
        await this.api("DELETE", `/centrals/${this.panel.id}`);
        await this.saved(`Đã xoá Central ${this.panel.id}.`);
      });
    },
    testCentral() {
      this.run("test", async () => {
        const r = await this.api("POST", "/centrals/test", { ...this.form, id: this.panel.id });
        this.sayResult(r, `Kết nối được. Tenant ${r.tenant_id}, ${r.data_region}`);
      });
    },
    centralCounts() {
      return CENTRAL_TYPES.filter((t) => this.centralLive.log_types.includes(t.id)).map((t) => `${this.count(this.centralLive.counts[t.id])} ${t.label}`).join(", ");
    },
    typeLabel(source) { return CENTRAL_TYPES.find((t) => t.source === source)?.label || source; },
    get centralLive() { return this.status?.centrals.find((c) => c.id === this.panel?.id); },
    syncCentral() {
      const id = this.panel.id;
      this.run("sync", async () => {
        await this.api("POST", `/centrals/${id}/sync`);
        do {
          await new Promise((resolve) => setTimeout(resolve, 1000));
          await this.loadStatus();
        } while (this.panel?.id === id && this.centralLive?.running);
        const c = this.centralLive;
        if (c) this.say(c.last_error || `Sync xong: ${this.centralCounts()}.`, !!c.last_error);
      });
    },
    async resetCursor() {
      if (!(await this.ask({ text: `Lấy lại log cũ trong ${this.centrals.find((c) => c.id === this.panel.id).from_date_offset_minutes} phút gần nhất, riêng Case là 30 ngày? Log đã lấy trước đó có thể bị trùng.`, action: "Lấy lại log cũ" }))) return;
      this.run("reset", async () => { await this.api("POST", `/centrals/${this.panel.id}/reset-cursor`); this.say("Đã đặt lại. Lần sync kế tiếp sẽ lấy lại log cũ."); });
    },

    /* ---------- Bật/tắt ngay trên sơ đồ ---------- */
    async toggle(node) {
      const on = !node.enabled;
      if (!on && !(await this.ask({ action: "Tắt", text: `Tắt ${node.name || node.id}? ${{
        firewall: "Log từ Firewall này sẽ bị bỏ cho tới khi bật lại.",
        central: "Collector ngừng kéo log. Sophos chỉ giữ log 24 giờ.",
        local: "Log mới sẽ không được lưu trên máy chủ.",
        dest: "Log mới sẽ không được gửi tới đích này.",
      }[node.kind]}` }))) return;
      this.run("save", async () => {
        if (node.kind === "firewall") {
          await this.putFirewallSources(this.firewall.sources.map((s) => (s.id === node.id ? { ...s, enabled: on } : s)));
        } else if (node.kind === "central") {
          await this.api("PUT", `/centrals/${node.id}`, { ...this.centrals.find((c) => c.id === node.id), enabled: on });
        } else if (node.kind === "local") {
          await this.api("PUT", "/local-storage", { ...this.localSaved, enabled: on });
        } else {
          await this.putDestination({ ...clone(node.dest), enabled: on }, false);
        }
        await this.loadAll();
        this.say(`Đã ${on ? "bật" : "tắt"} ${node.name || node.id}.`);
      });
    },

    /* ---------- Local Storage ---------- */
    async loadLocal() {
      [this.localSaved, this.stats, this.history] = await Promise.all([
        this.api("GET", "/local-storage"), this.api("GET", "/local-storage/stats"), this.api("GET", "/local-storage/purge-history"),
      ]);
      if (this.dirty) return; // dọn file trong lúc đang sửa: giữ phần đã nhập
      this.local = clone(this.localSaved);
      this.mark();
    },
    /* Mỗi nguồn một dòng, kể cả nguồn chưa có file; file có từ trước khi tách nằm ở dòng riêng. */
    get localRows() {
      const rows = [...this.stats.sources];
      for (const s of this.allSources) {
        for (const type of s.stream === "central" ? ["", ...CENTRAL_TYPES.filter((t) => s.log_types.includes(t.id)).map((t) => t.source)] : [""]) {
          if (!rows.some((r) => r.source === s.id && r.type === type)) rows.push({ stream: s.stream, source: s.id, type, size: 0, days: 0, last_at: 0 });
        }
      }
      const name = (r) => !r.source ? `Trước khi tách (${r.stream})` : r.source === "unknown" ? "Không rõ nguồn" : this.sourceName(r.source);
      const part = (r) => r.type ? ` · ${this.typeLabel(r.type)}` : r.source && r.stream === "central" ? " · các loại không đặt riêng" : "";
      return rows.map((r) => ({ ...r, key: `${r.stream}/${r.source}/${r.type}`, daysKey: r.source + (r.type && `/${r.type}`), label: name(r) + part(r) }));
    },
    setRetention(source, value) {
      if (value) this.local.source_retention[source] = Number(value);
      else delete this.local.source_retention[source];
    },
    async saveLocal() {
      const days = (config, s) => config.source_retention[`${s.source}/${s.type}`] || config.source_retention[s.source] || config.retention_days;
      const fewer = this.local.retention_days < this.localSaved.retention_days
        || this.stats.sources.some((s) => days(this.local, s) < days(this.localSaved, s));
      if (fewer && !(await this.ask({ text: "Giảm số ngày lưu sẽ xoá các file cũ hơn ở lần dọn kế tiếp.", action: "Lưu và xoá file cũ" }))) return;
      this.run("save", async () => {
        await this.api("PUT", "/local-storage", this.local);
        await this.saved("Đã lưu cấu hình Local Storage.");
      });
    },
    testLocal() {
      this.run("test", async () => {
        const r = await this.api("POST", "/local-storage/test");
        this.sayResult(r, `Ghi được. Còn trống ${this.bytes(r.free)}.`);
      });
    },
    cleanup() {
      this.run("cleanup", async () => {
        const r = await this.api("POST", "/local-storage/cleanup");
        await this.loadLocal();
        this.say(r.removed.length ? `Đã xoá ${r.removed.length} file.` : "Không có file nào cần xoá.");
      });
    },

    /* ---------- Đích ---------- */
    newDestination(type, primary = false) {
      this.notice = null;
      this.form = {
        name: primary ? "Amazon S3" : "", type, enabled: true, missing: [], pick: "all", role: primary ? "primary" : "secondary",
        streams: ["firewall", "central"], sources: [], drop_message: false, settings: clone(TYPES[type].defaults), headerRows: [],
        buffer: { max_size_bytes: primary ? { firewall: 5 * GIB, central: GIB / 2 } : { firewall: GIB / 2, central: MIN_BUFFER } },
      };
      this.panel = { kind: "dest", id: "", isNew: true };
      this.show();
    },
    editDestination(d) {
      this.form = {
        ...clone(d), headerRows: Object.entries(d.settings.headers || {}).map(([name, value]) => ({ name, value })),
        pick: d.sources.length ? "custom" : d.streams.length > 1 ? "all" : d.streams[0],
      };
      // Bản nháp luôn được lưu là secondary. Chưa có đích S3 chính thì bản nháp này sẽ là đích chính khi điền xong.
      if (d.missing.length && d.type === "aws_s3" && !this.primaryTaken) this.form.role = "primary";
    },
    /* Nguồn đã xoá vẫn nằm trong danh sách chọn, để danh sách không thành rỗng rồi hiểu nhầm là tất cả. */
    get pickable() {
      const gone = this.form.sources.filter((id) => !this.allSources.some((s) => s.id === id));
      return [...this.allSources, ...gone.map((id) => ({ id, name: `${id} (đã xoá)` }))];
    },
    /* Ô "Nhận log từ" -> streams và sources. Lựa chọn không đổi thì giữ nguyên streams cũ, để không dựng lại sink. */
    get routing() {
      const { pick, sources } = this.form, saved = this.destinations.find((d) => d.id === this.form.id);
      if (pick !== "custom") return { streams: pick === "all" ? ["firewall", "central"] : [pick], sources: [] };
      if (saved && String([...saved.sources].sort()) === String([...sources].sort())) return { streams: saved.streams, sources };
      const picked = this.pickable.filter((s) => sources.includes(s.id));
      // Không biết loại của nguồn đã xoá, nên giữ loại log mà đích đang nhận.
      const kinds = [...picked.map((s) => s.stream), ...(picked.some((s) => !s.stream) ? saved?.streams || [] : [])];
      return { streams: ["firewall", "central"].filter((s) => kinds.includes(s)), sources };
    },
    get feeding() {
      const { streams, sources } = this.routing;
      return this.allSources.filter((s) => streams.includes(s.stream) && (!sources.length || sources.includes(s.id)));
    },
    get gaps() { return this.status.gaps.filter((g) => g.dest === this.panel?.id); },
    backfill() {
      const id = this.panel.id;
      this.run("backfill", async () => {
        await this.api("POST", `/destinations/${id}/backfill`);
        do {
          await new Promise((resolve) => setTimeout(resolve, 1000));
          await this.loadStatus();
        } while (this.status.backfill.running);
        this.say(this.status.backfill.message, !this.status.backfill.ok);
      });
    },
    get primaryTaken() { return this.destinations.some((d) => d.role === "primary" && d.id !== this.panel?.id); },
    async putDestination(body, isNew) {
      const [method, path] = isNew ? ["POST", "/destinations"] : ["PUT", `/destinations/${body.id}`];
      try {
        await this.api(method, path, body);
      } catch (e) {
        if (e.status !== 409 || !(await this.ask({ text: `${e.message}\n\nNếu cấu hình sai, Vector sẽ bỏ log gửi tới S3 mà không gửi lại.`, action: "Vẫn lưu" }))) throw e;
        await this.api(method, path + "?force=true", body);
      }
    },
    saveDestination() {
      this.run("save", async () => {
        const { headerRows, pick, ...body } = { ...clone(this.form), ...this.routing };
        if (pick === "custom" && !body.sources.length) throw Object.assign(new Error("Nhận log từ: chọn ít nhất một nguồn"), { fields: ["sources"] });
        if (body.settings.mode === "udp") body.settings.tls = false; // ô TLS đang ẩn
        if (body.type === "http") body.settings.headers = Object.fromEntries(headerRows.filter((h) => h.name).map((h) => [h.name, h.value]));
        await this.putDestination(body, this.panel.isNew);
        await this.saved(`Đã lưu đích ${body.name || body.id}.`);
      });
    },
    testDestination() {
      this.run("test", async () => {
        const r = await this.api("POST", `/destinations/${this.panel.id}/test`);
        this.sayResult(r, r.message);
      });
    },
    async deleteDestination() {
      if (!(await this.ask({ text: `Xoá đích ${this.destName(this.panel.id)}? Log đang chờ trong buffer vẫn được gửi nốt cho tới khi Vector khởi động lại.`, action: "Xoá đích" }))) return;
      this.run("delete", async () => {
        const name = this.destName(this.panel.id);
        await this.api("DELETE", `/destinations/${this.panel.id}`);
        await this.saved(`Đã xoá đích ${name}.`);
      });
    },
    slug,
    scaled: (value, scale) => +(value / scale).toFixed(2),
    unscaled: (text, scale) => (text === "" ? "" : Math.round(text * scale)),
    bufferBytes: (gib) => Math.max(MIN_BUFFER, Math.round(gib * GIB)),
    GIB,

    count: (n) => Math.round(n || 0).toLocaleString("vi-VN"),
    bytes(n) {
      if (n == null) return "–";
      const units = ["B", "KB", "MB", "GB", "TB"];
      const i = n < 1 ? 0 : Math.min(Math.floor(Math.log(n) / Math.log(1024)), 4);
      return `${(n / 1024 ** i).toLocaleString("vi-VN", { maximumFractionDigits: i ? 1 : 0 })} ${units[i]}`;
    },
    clock: (t) => new Date(t * 1000).toLocaleTimeString("vi-VN", { hour: "2-digit", minute: "2-digit" }),
    when: (t) => (t ? new Date(t * 1000).toLocaleString("vi-VN") : "Chưa có"),
    percent: (part, whole) => (whole ? Math.min(100, (100 * part) / whole) : 0),
    forecast(s) {
      if (!s || s.forecast_days == null) return "Cần ít nhất một ngày log đầy đủ để dự báo";
      return s.enough_for_retention
        ? "Đủ chỗ cho số ngày lưu đã chọn" : `Còn khoảng ${Math.floor(s.forecast_days)} ngày là đầy`;
    },
    estimated() {
      return (this.estimate.gbPerDay * this.local.retention_days / (this.estimate.ratio || 1) * 1.3).toFixed(0);
    },
    toggleDay(d, open) {
      if (open && !d.files) this.quietly(async () => { d.files = await this.api("GET", `/local-storage/files?day=${d.day}`); });
    },
    chartMax() { return Math.max(1, ...this.stats.days.map((d) => d.size)); },
  }));
});
