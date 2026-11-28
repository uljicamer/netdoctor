"use strict";
const TOKEN = window.ND_TOKEN;
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
let INFO = {};

// ---------------------------------------------------------------- utils
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtFix = s => esc(s).replace(/`([^`]+)`/g, (_, c) => `<code class="cmd" title="Click to copy">${c}</code>`);
const unesc = s => { const t = document.createElement("textarea"); t.innerHTML = s; return t.value; };

function toast(msg) {
  const t = $("#toast"); t.textContent = msg; t.classList.add("show");
  clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove("show"), 1400);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); }
  catch { const ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select(); document.execCommand("copy"); ta.remove(); }
  toast("Copied");
}
document.addEventListener("click", e => {
  const c = e.target.closest("code.cmd");
  if (c) { e.stopPropagation(); copy(unesc(c.innerHTML)); }
});

async function api(path, body) {
  const opt = { method: body === undefined ? "GET" : "POST", headers: { "X-NetDoctor-Token": TOKEN } };
  if (body !== undefined) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

async function stream(path, body, onEvent) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-NetDoctor-Token": TOKEN },
    body: JSON.stringify(body),
  });
  if (!r.ok) { const j = await r.json().catch(() => ({})); throw new Error(j.error || r.statusText); }
  const reader = r.body.getReader(), dec = new TextDecoder();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1);
      if (line.trim()) onEvent(JSON.parse(line));
    }
  }
}

// ---------------------------------------------------------------- tabs
$$(".tab-btn").forEach(b => b.onclick = () => {
  $$(".tab-btn").forEach(x => x.classList.toggle("active", x === b));
  $$(".tab").forEach(t => t.classList.toggle("active", t.id === "tab-" + b.dataset.tab));
  location.hash = b.dataset.tab;
});
function gotoTab(t) { const b = $(`.tab-btn[data-tab="${t}"]`); if (b) b.click(); }
document.addEventListener("click", e => {
  const g = e.target.closest(".goto"); if (g) { e.preventDefault(); $("#upd-modal").classList.add("hidden"); gotoTab(g.dataset.goto); }
});
$("#nav-toggle").onclick = () => $("#side").classList.toggle("open");
$$(".tab-btn").forEach(b => b.addEventListener("click", () => { $("#side").classList.remove("open"); window.scrollTo(0, 0); }));
const TAB_ALIASES = { device: "health" };
window.addEventListener("hashchange", () => { let t = location.hash.slice(1); t = TAB_ALIASES[t] || t; if (t && $(`#tab-${t}`) && !$(`#tab-${t}`).classList.contains("active")) gotoTab(t); });

// ---------------------------------------------------------------- info
async function loadInfo() {
  INFO = await api("/api/info");
  $("#sysinfo").innerHTML = [
    `<span class="chip">${esc(INFO.hostname)}</span>`,
    `<span class="chip">${esc(INFO.os)}</span>`,
    `<span class="chip ${INFO.admin ? "good" : "bad"}" title="${INFO.admin ? "" : "Some nmap scans (SYN, UDP, OS) need admin/root"}">${INFO.admin ? "admin" : "not admin"}</span>`,
    `<span class="chip ${INFO.nmap ? "good" : "bad"}">${INFO.nmap ? "nmap " + esc(INFO.nmap) : "nmap missing"}</span>`,
  ].join("");
  if (!INFO.admin) {
    for (const id of ["#health-admin-note", "#sec-admin-note"]) {
      const n = $(id);
      n.textContent = `Running without admin rights: disk wear/temperature, some security settings and full log access will be limited. Restart NetDoctor ${INFO.oskey === "win" ? "with \"Run as admin\"" : "with sudo"} for complete results.`;
      n.classList.remove("hidden");
    }
  }
  if (!INFO.nmap) {
    const how = {
      win: `Download the installer from <a href="https://nmap.org/download.html#windows" target="_blank" rel="noopener">nmap.org</a> (it includes Npcap), then restart NetDoctor.`,
      linux: `Install it with <code>sudo apt install nmap</code> (Debian/Ubuntu), <code>sudo dnf install nmap</code> (Fedora) or <code>sudo pacman -S nmap</code> (Arch), then restart NetDoctor.`,
      mac: `Install it with <code>brew install nmap</code> or the .dmg from <a href="https://nmap.org/download.html#macosx" target="_blank" rel="noopener">nmap.org</a>, then restart NetDoctor.`,
    }[INFO.oskey];
    const n = $("#nmap-missing"); n.innerHTML = `<b>nmap isn't installed.</b> ${how} You can still build commands below.`; n.classList.remove("hidden");
    $("#nmap-run").disabled = true;
  }
}

// ---------------------------------------------------------------- one-click fixes
let FIXES = {};
// Which fixes to offer on which failing check (optionally only when the summary matches).
const CHECK_FIXES = {
  interfaces: [["renew_dhcp"], ["restart_adapter"], ["reset_stack"]],
  gateway: [["restart_adapter"], ["renew_dhcp"]],
  internet: [["restart_adapter"], ["renew_dhcp"]],
  dns: [["flush_dns"], ["dns_public"]],
  dnsprivacy: [["dns_public"]],
  https: [["sync_clock", /certificate|TLS/i]],
  clock: [["sync_clock"]],
  disks: [["clean_temp"], ["component_cleanup"], ["clean_linux"]],
  smart: [["chkdsk"]],
  devices: [["open_devmgr"]],
  crashes: [["sfc", /blue screen|hardware|panic/i], ["dism", /blue screen|hardware/i], ["chkdsk", /disk/i]],
  startup: [["open_startup"]],
  appupdates: [["winget_all"]],
  firewall: [["firewall_on"]],
  antivirus: [["defender_update", /out of date|No antivirus|not/i], ["defender_scan", /threat|detection|No antivirus/i]],
  updates: [["open_wu"], ["apt_update"]],
  hardening: [["smb1_off", /SMBv1/]],
};

function fixButton(fid, onDone) {
  const f = FIXES[fid]; if (!f) return null;
  const b = document.createElement("button");
  b.className = "btn small fix-btn";
  b.textContent = (f.admin && !INFO.admin ? "🔒 " : "⚡ ") + f.label;
  b.title = f.desc + (f.warn ? "\n\n⚠ " + f.warn : "") + (f.long ? "\n\nTakes a while." : "") + (f.admin && !INFO.admin ? "\n\nNeeds admin: restart NetDoctor as administrator / with sudo." : "");
  if (f.admin && !INFO.admin) { b.disabled = true; return b; }
  let armed = null;
  b.onclick = async e => {
    e.stopPropagation();
    if (!armed) {  // two-step confirm, no browser dialogs
      b.classList.add("armed"); b.textContent = "Click again to run: " + f.label + (f.warn ? " ⚠" : "");
      const orig = b.textContent;
      armed = setTimeout(() => { armed = null; b.classList.remove("armed"); b.textContent = orig; }, 5000);
      return;
    }
    clearTimeout(armed); armed = null; b.classList.remove("armed");
    b.textContent = b.closest(".qf") ? "Run" : "⚡ " + f.label;
    await onDone(fid);
  };
  return b;
}

async function runFix(fid, pre, setBusy) {
  pre.classList.remove("hidden");
  pre.textContent = "";
  setBusy?.(true);
  let lastCr = false, ok = false;
  const put = (text, cls, cr) => {
    if (lastCr && pre.lastChild) pre.removeChild(pre.lastChild);
    const s = document.createElement("span"); if (cls) s.className = cls; s.textContent = text + "\n"; pre.appendChild(s);
    lastCr = !!cr; pre.scrollTop = pre.scrollHeight;
  };
  try {
    await stream("/api/fix", { id: fid }, ev => {
      if (ev.type === "start") put("▶ " + ev.cmd, "sys-line");
      else if (ev.type === "line") put(ev.text, ev.sys ? "sys-line" : null, ev.cr);
      else if (ev.type === "error") put("Error: " + ev.error, "err-line");
      else if (ev.type === "end") { ok = !ev.code && !ev.stopped; put(ev.stopped ? "■ Stopped" : ev.code ? `✕ Finished with errors (exit ${ev.code})` : "✓ Done", ev.code ? "err-line" : "ok-line"); }
    });
  } catch (e) { put("Error: " + e.message, "err-line"); }
  setBusy?.(false);
  return ok;
}

// ---------------------------------------------------------------- check suites (Network + Device tabs)
let ALLCHECKS = [];
const LABEL = { pass: "PASS", warn: "WARN", fail: "FAIL", info: "INFO", skip: "SKIP", running: "", idle: "—" };

function Suite(o) {
  // o: {groups:[...], lists:{group:el}, verdictEl, factsEl, runBtn, exportBtn, title, verdict(S), facts(S), after(S)}
  const S = { checks: [], results: {}, fixLogs: {}, running: false, lastRun: null, ...o };
  S.init = () => {
    S.checks = ALLCHECKS.filter(c => S.groups.includes(c.group));
    for (const g of S.groups) {
      S.lists[g].innerHTML = S.checks.filter(c => c.group === g).map(c => `
        <div class="check" id="chk-${c.id}" data-status="idle">
          <div class="chk-head">
            <span class="pill">—</span>
            <div class="chk-title"><b>${esc(c.name)}</b><span class="chk-sum">${esc(c.desc)}</span></div>
            <span class="chk-ms"></span>
            <button class="btn small ghost rerun" data-id="${c.id}">Run</button>
            <span class="caret">▸</span>
          </div>
          <div class="chk-body"></div>
        </div>`).join("");
    }
    S.checks.forEach(c => {
      const el = $("#chk-" + c.id);
      $(".chk-head", el).onclick = e => { if (!e.target.closest(".rerun")) el.classList.toggle("open"); };
      $(".rerun", el).onclick = async () => { if (S.running) return; await S.runOne(c.id); S.refresh(); };
    });
    S.runBtn.onclick = S.runAll;
    S.exportBtn.onclick = S.export;
  };
  S.setStatus = (id, st) => {
    const el = $("#chk-" + id); el.dataset.status = st;
    const p = $(".pill", el); p.className = "pill " + st; p.textContent = LABEL[st] ?? st.toUpperCase();
  };
  S.runOne = async id => {
    const el = $("#chk-" + id);
    S.setStatus(id, "running");
    $(".chk-sum", el).textContent = "Running…";
    let r;
    try { r = await api("/api/check/" + id, {}); }
    catch (e) { r = { status: "fail", summary: "Request failed: " + e.message, fixes: [], details: "", data: {} }; }
    S.results[id] = r;
    S.setStatus(id, r.status);
    $(".chk-sum", el).textContent = r.summary;
    $(".chk-ms", el).textContent = r.ms != null ? (r.ms / 1000).toFixed(1) + "s" : "";
    let body = "";
    if (r.fixes?.length) body += `<div class="fixes"><h4>Suggested fixes</h4><ol>${r.fixes.map(f => `<li>${fmtFix(f)}</li>`).join("")}</ol></div>`;
    if (r.details) body += `<details><summary>Raw output</summary><pre class="console" style="min-height:0">${esc(r.details)}</pre></details>`;
    if (!body) body = `<span class="muted small">No further details.</span>`;
    $(".chk-body", el).innerHTML = body;
    const offers = (r.status === "fail" || r.status === "warn" || (r.status === "info" && id === "startup"))
      ? (CHECK_FIXES[id] || []).filter(([fid, re]) => FIXES[fid] && (!re || re.test(r.summary))) : [];
    if (offers.length) {
      const bar = document.createElement("div"); bar.className = "fix-bar";
      bar.innerHTML = `<span class="fix-lbl">One-click fix</span>`;
      const pre = document.createElement("pre"); pre.className = "console fix-out hidden";
      offers.forEach(([fid]) => bar.appendChild(fixButton(fid, async f => {
        const ok = await runFix(f, pre, busy => $$("button", bar).forEach(x => x.disabled = busy || x.title.includes("Needs admin")));
        S.fixLogs[id] = pre.innerHTML;
        if (ok && !FIXES[f].long) { await S.runOne(id); S.refresh(); }
      })));
      $(".chk-body", el).prepend(pre); $(".chk-body", el).prepend(bar);
      if (S.fixLogs[id]) { pre.innerHTML = S.fixLogs[id]; pre.classList.remove("hidden"); }
    }
    el.classList.toggle("open", r.status === "fail" || r.status === "warn");
  };
  S.refresh = () => { S.renderFacts(); S.renderVerdict(); S.after?.(S); navBadge(S); };
  S.runAll = async () => {
    if (S.running) return;
    S.running = true;
    const label = S.runBtn.textContent;
    S.runBtn.disabled = true; S.exportBtn.disabled = true; S.runBtn.textContent = "Checking…";
    S.results = {};
    S.checks.forEach(c => { S.setStatus(c.id, "idle"); const el = $("#chk-" + c.id); el.classList.remove("open"); $(".chk-sum", el).textContent = c.desc; $(".chk-ms", el).textContent = ""; });
    const v = S.verdictEl; v.className = "verdict running"; navBadge(S, "run");
    for (let i = 0; i < S.checks.length; i++) {
      v.innerHTML = `<div class="v-icon">⋯</div><div><h2>Running check ${i + 1} of ${S.checks.length}</h2><p>${esc(S.checks[i].name)}</p></div>`;
      await S.runOne(S.checks[i].id);
      S.renderFacts(); S.after?.(S);
    }
    S.lastRun = new Date();
    S.renderVerdict(); navBadge(S);
    await afterSuiteRun(S);
    if ($("#tab-home").classList.contains("active")) renderHome();
    S.running = false;
    S.runBtn.disabled = false; S.exportBtn.disabled = false; S.runBtn.textContent = "Run again";
  };
  S.renderFacts = () => {
    const facts = S.facts(S).filter(f => f[1] != null && f[1] !== "");
    S.factsEl.classList.toggle("hidden", !facts.length);
    S.factsEl.innerHTML = facts.map(([k, v]) => `<div class="fact"><div class="k">${k}</div><div class="v">${esc(v)}</div></div>`).join("");
  };
  S.renderVerdict = () => {
    const [cls, icon, title, text] = S.verdict(S);
    S.verdictEl.className = "verdict " + cls;
    S.verdictEl.innerHTML = `<div class="v-icon">${icon}</div><div><h2>${esc(title)}</h2><p>${esc(text)}</p></div>`;
  };
  S.export = () => {
    const lines = [`NetDoctor ${S.title} report: ${(S.lastRun || new Date()).toLocaleString()}`, `Host: ${INFO.hostname}  OS: ${INFO.os}`, ""];
    lines.push("VERDICT: " + ($("h2", S.verdictEl)?.textContent || ""), $("p", S.verdictEl)?.textContent || "", "");
    for (const g of S.groups) {
      if (S.groups.length > 1) lines.push(`==== ${({ security: "THIS COMPUTER", netsec: "NETWORK & ROUTER" })[g] || g.toUpperCase()} ====`, "");
      for (const c of S.checks.filter(c => c.group === g)) {
        const r = S.results[c.id]; if (!r) continue;
        lines.push(`[${r.status.toUpperCase()}] ${c.name}`, `    ${r.summary}`);
        r.fixes?.forEach(f => lines.push("    - " + f.replace(/`/g, "")));
        if (r.details) lines.push("", r.details.split("\n").map(l => "    | " + l).join("\n"));
        lines.push("");
      }
    }
    download(lines.join("\n"), `netdoctor-${S.title.toLowerCase()}-${stamp()}.txt`, "text/plain");
  };
  return S;
}

function navBadge(S, mode) {
  const id = { Network: "diag", Health: "health", Security: "security" }[S.title];
  const el = $("#nb-" + id); if (!el) return;
  if (mode === "run") { el.className = "nb run"; el.textContent = "…"; return; }
  const sts = S.checks.map(c => S.results[c.id]?.status).filter(Boolean);
  if (!sts.length) { el.textContent = ""; return; }
  const f = sts.filter(x => x === "fail").length, w = sts.filter(x => x === "warn").length;
  el.className = "nb " + (f ? "fail" : w ? "warn" : "ok"); el.textContent = f || w || "✓";
  el.title = f ? `${f} problem(s)` : w ? `${w} warning(s)` : "all good";
}

function stamp() { return new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-"); }
function download(text, name, type) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

// ---- Network suite
const NET = Suite({
  title: "Network", groups: ["network"], lists: { network: $("#checks") },
  verdictEl: $("#verdict"), factsEl: $("#facts"), runBtn: $("#run-all"), exportBtn: $("#export"),
  facts: S => {
    const d = id => S.results[id]?.data || {};
    const lat = d("latency").internet;
    return [
      ["Local IP", d("interfaces").local_ip], ["Interface", d("interfaces").interface], ["Gateway", d("interfaces").gateway],
      ["DNS servers", (d("dns").servers || []).slice(0, 3).join(", ")], ["Public IP", d("https").public_ip], ["Country", d("https").country],
      ["Latency", lat?.avg != null ? `${lat.avg} ms` : null], ["Wi-Fi", d("wifi").ssid ? `${d("wifi").ssid} (${d("wifi").signal}%)` : null], ["MTU", d("mtu").mtu],
    ];
  },
  verdict: S => {
    const s = id => S.results[id]?.status;
    if (s("interfaces") === "fail") return ["fail", "✕", "No working network connection", "Your device doesn't have a usable IP address. The problem is the adapter, cable/Wi-Fi association or DHCP, not the internet."];
    if (s("gateway") === "fail") return ["fail", "✕", "Can't reach your router", "The device is on a network but can't talk to the router. Check the Wi-Fi/cable and restart the router."];
    if (s("internet") === "fail") return ["fail", "✕", "Router OK, internet down", "Your local network works, but nothing gets past the router. It's a modem, line or ISP problem."];
    if (s("dns") === "fail") return ["fail", "✕", "Internet works, DNS is broken", "Connectivity is fine by IP address, but names don't resolve. Switching DNS servers usually fixes this immediately."];
    if (s("http") === "warn") return ["warn", "!", "Captive portal detected", "This network wants you to log in or accept terms before it lets traffic through."];
    if (s("https") === "fail" || s("clock") === "fail") return ["fail", "✕", "Secure connections are failing", "HTTPS doesn't work properly. Check the system clock and any antivirus HTTPS scanning."];
    const fails = S.checks.filter(c => s(c.id) === "fail"), warns = S.checks.filter(c => s(c.id) === "warn");
    if (fails.length || warns.length)
      return [fails.length ? "fail" : "warn", "!", "Connected, with issues", `The basics work, but there are problems with: ${[...fails, ...warns].map(c => c.name).join(", ")}. Open the flagged checks for fixes.`];
    return ["pass", "✓", "Everything looks healthy", "Adapter, router, internet, DNS, web and TLS all check out. If something still feels off, it's likely the specific site or app, or something intermittent, so rerun when it happens."];
  },
});

// ---- Device health suite
function sumChips(S, groups) {
  const cs = S.checks.filter(c => groups.includes(c.group)).map(c => S.results[c.id]?.status);
  const f = cs.filter(x => x === "fail").length, w = cs.filter(x => x === "warn").length, done = cs.filter(Boolean).length;
  return !done ? "" : (f ? `<span class="chip bad-red">${f} problem${f > 1 ? "s" : ""}</span>` : "") + (w ? `<span class="chip bad">${w} warning${w > 1 ? "s" : ""}</span>` : "") + (!f && !w ? `<span class="chip good">all good</span>` : "");
}
function genericVerdict(S, okTitle, okText) {
  const st = id => S.results[id]?.status;
  const fails = S.checks.filter(c => st(c.id) === "fail"), warns = S.checks.filter(c => st(c.id) === "warn");
  if (fails.length) return ["fail", "✕", `${fails.length} problem${fails.length > 1 ? "s" : ""} need attention`, `Problems: ${fails.map(c => c.name).join(", ")}${warns.length ? `. Warnings: ${warns.map(c => c.name).join(", ")}` : ""}.`];
  if (warns.length) return ["warn", "!", "Mostly fine, a few things to tidy up", `Warnings: ${warns.map(c => c.name).join(", ")}.`];
  return ["pass", "✓", okTitle, okText];
}
const HEALTH = Suite({
  title: "Health", groups: ["health"], lists: { health: $("#health-checks") },
  verdictEl: $("#health-verdict"), factsEl: $("#health-facts"), runBtn: $("#health-run"), exportBtn: $("#health-export"),
  facts: S => {
    const d = id => S.results[id]?.data || {};
    return [
      ["Model", d("sysinfo").model], ["OS", d("sysinfo").os], ["CPU", d("sysinfo").cpu], ["RAM", d("sysinfo").ram_h],
      ["Uptime", d("sysinfo").uptime_h], ["RAM used", d("memory").used_pct != null ? d("memory").used_pct + "%" : null],
      ["System drive free", d("disks").system_free], ["Hottest sensor", d("temps").max_c != null ? Math.round(d("temps").max_c) + " °C" : null],
      ["Battery health", d("battery").health != null ? d("battery").health + "%" : null],
    ];
  },
  verdict: S => {
    if (S.results.smart?.status === "fail") return ["fail", "✕", "A drive is failing: back up now", "The disk health check found a failing or erroring drive. Copy your important files off it before anything else."];
    return genericVerdict(S, "This computer is healthy", "No hardware, stability or maintenance problems found.");
  },
});

// ---- Security suite (this computer + network & router)
function secScore(S = SEC) {
  const w = { pass: 1, info: 1, warn: 0.5, fail: 0 };
  const rs = S.checks.map(c => S.results[c.id]?.status).filter(st => st in w);
  return rs.length ? Math.round(100 * rs.reduce((a, st) => a + w[st], 0) / rs.length) : null;
}
const SEC = Suite({
  title: "Security", groups: ["security", "netsec"], lists: { security: $("#sec-local"), netsec: $("#sec-net") },
  verdictEl: $("#sec-verdict"), factsEl: $("#sec-facts"), runBtn: $("#sec-run"), exportBtn: $("#sec-export"),
  facts: S => {
    const d = id => S.results[id]?.data || {};
    const sc = secScore(S);
    return [["Security score", sc != null ? sc + " / 100" : null], ["Public IP", d("ipreputation").ip || d("vpn").public_ip], ["Router", d("router").model], ["DNS exits via", d("dnsprivacy").resolver_egress]];
  },
  after: S => { $("#sec-local-sum").innerHTML = sumChips(S, ["security"]); $("#sec-net-sum").innerHTML = sumChips(S, ["netsec"]); },
  verdict: S => {
    const v = genericVerdict(S, "Well protected", "No security problems found on this computer or your network.");
    const sc = secScore(S); if (sc != null) v[3] += ` Security score ${sc}/100.`;
    return v;
  },
});
const SUITES = { network: NET, health: HEALTH, security: SEC };

// ---------------------------------------------------------------- speed test
const SP = { job: null, pts: [], phase: null };
function spDraw() {
  const cv = $("#sp-chart"), dpr = window.devicePixelRatio || 1, W = cv.clientWidth || 900, H = 200;
  cv.style.height = H + "px"; cv.width = W * dpr; cv.height = H * dpr;
  const g = cv.getContext("2d"); g.scale(dpr, dpr); g.clearRect(0, 0, W, H);
  const L = 52, B = 18, T = 8, pw = W - L - 10, ph = H - T - B;
  const pts = SP.pts.filter(p => p.mbps != null);
  g.font = "11px ui-monospace, Consolas, monospace"; g.fillStyle = "#7d8a9c";
  if (!pts.length) { g.fillText("Mbps over time appears here during the test.", L + 8, T + 20); return; }
  let ymax = Math.max(10, ...pts.map(p => p.mbps)) * 1.15; const step = [1, 2, 5, 10, 20, 50, 100, 200, 250, 500, 1000, 2000].find(x => ymax / x <= 5) || 2000; ymax = Math.ceil(ymax / step) * step;
  const X = t => L + t / 20 * pw, Y = v => T + ph - v / ymax * ph;
  g.strokeStyle = "#243041"; g.textAlign = "right";
  for (let v = 0; v <= ymax; v += step) { const y = Y(v); g.beginPath(); g.moveTo(L, y); g.lineTo(W - 10, y); g.stroke(); g.fillText(v + "", L - 6, y + 4); }
  for (const [ph_, col] of [["download", "#3ddc97"], ["upload", "#6cb6ff"]]) {
    const ps_ = pts.filter(p => p.phase === ph_); if (!ps_.length) continue;
    g.strokeStyle = col; g.lineWidth = 2; g.beginPath();
    ps_.forEach((p, i) => { const x = X(p.t + (ph_ === "upload" ? 10 : 0)), y = Y(p.mbps); i ? g.lineTo(x, y) : g.moveTo(x, y); });
    g.stroke();
  }
  g.textAlign = "left"; g.fillStyle = "#3ddc97"; g.fillText("download", L + 6, H - 4); g.fillStyle = "#6cb6ff"; g.fillText("upload", L + pw / 2 + 6, H - 4);
}
const fmtMbps = v => v == null ? "—" : v >= 100 ? Math.round(v) : v.toFixed(1);
function spVerdict(r) {
  const out = [];
  const g = r.grade;
  if (g === "A+" || g === "A") out.push(["ok", `Bufferbloat ${g}: latency stays low under load (+${r.bloat_ms} ms), so calls and games won't lag while the line is busy.`]);
  else if (g === "B") out.push(["", `Bufferbloat B: latency rises ${r.bloat_ms} ms under load. Mostly fine; heavy uploads may cause brief lag.`]);
  else if (g !== "?") out.push(["err", `Bufferbloat ${g}: latency jumps ${r.bloat_ms} ms when the line is busy, which causes lag in calls and games during downloads and uploads. Fix: enable SQM/Smart Queue/QoS on the router (set it to ~90% of these speeds) or use a router that supports it (OpenWrt cake, Ubiquiti, eero, etc.).`]);
  if (r.idle_ms > 60) out.push(["", `Idle latency of ${r.idle_ms} ms is high: you're on mobile/satellite/Wi-Fi far from the router, or the route to Cloudflare is poor.`]);
  if (r.jitter_ms > 15) out.push(["", `Jitter of ${r.jitter_ms} ms is high. Usually Wi-Fi interference: try a cable or 5 GHz.`]);
  if (r.errors?.length) out.push(["err", "Errors: " + r.errors.join("; ")]);
  $("#sp-verdict").innerHTML = out.map(([c, t]) => `<div class="note ${c}">${esc(t)}</div>`).join("");
}
async function spHistory() {
  const h = (await api("/api/speed/history").catch(() => [])).slice().reverse();
  $("#sp-history").innerHTML = !h.length ? `<div class="empty" style="border:0">No tests yet.</div>` :
    `<table><tr><th>When</th><th>Down</th><th>Up</th><th>Idle</th><th>Busy</th><th>Bufferbloat</th><th>Server</th><th>ISP</th></tr>${h.slice(0, 30).map(r =>
      `<tr><td class="mono">${new Date(r.ts * 1000).toLocaleString()}</td><td class="mono">${fmtMbps(r.down)} Mbps</td><td class="mono">${fmtMbps(r.up)} Mbps</td><td class="mono">${r.idle_ms} ms</td>
       <td class="mono">${Math.max(r.loaded_down_ms || 0, r.loaded_up_ms || 0) || "—"} ms</td><td><b>${esc(r.grade)}</b> <span class="muted">+${r.bloat_ms ?? "?"} ms</span></td>
       <td>${esc([r.colo, r.country].filter(Boolean).join(", "))}</td><td>${esc(r.isp || "")}</td></tr>`).join("")}</table>`;
}
$("#sp-run").onclick = async () => {
  SP.pts = []; spDraw(); $("#sp-verdict").innerHTML = "";
  ["#sp-down", "#sp-up", "#sp-idle", "#sp-loaded", "#sp-grade"].forEach(x => $(x).textContent = "—");
  $("#sp-grade").className = "v"; $("#sp-run").disabled = true; $("#sp-stop").disabled = false;
  const lat = [];
  try {
    await stream("/api/speed", {}, ev => {
      if (ev.type === "start") SP.job = ev.job;
      else if (ev.type === "meta") $("#sp-meta").textContent = [ev.isp, ev.city || ev.colo, ev.country].filter(Boolean).join(" · ");
      else if (ev.type === "phase") $("#sp-phase").textContent = { latency: "Measuring latency…", download: "Testing download…", upload: "Testing upload…" }[ev.phase];
      else if (ev.type === "sample") {
        if (ev.phase === "latency") { if (ev.ms != null) lat.push(ev.ms); $("#sp-idle").textContent = lat.length ? Math.round(lat.reduce((a, b) => a + b, 0) / lat.length) : "…"; }
        else { SP.pts.push(ev); $(ev.phase === "download" ? "#sp-down" : "#sp-up").textContent = fmtMbps(ev.mbps); if (ev.lat != null) $("#sp-loaded").textContent = Math.round(ev.lat); spDraw(); }
      }
      else if (ev.type === "result") {
        $("#sp-down").textContent = fmtMbps(ev.down); $("#sp-up").textContent = fmtMbps(ev.up);
        $("#sp-idle").textContent = ev.idle_ms; $("#sp-jit").textContent = `ms · jitter ${ev.jitter_ms} ms`;
        $("#sp-loaded").textContent = Math.max(ev.loaded_down_ms || 0, ev.loaded_up_ms || 0) || "—";
        $("#sp-grade").textContent = ev.grade; $("#sp-grade").className = "v " + ev.grade[0]; $("#sp-bloat").textContent = ev.bloat_ms != null ? `+${ev.bloat_ms} ms under load` : "";
        spVerdict(ev); SP.last = ev; if (ev.down || ev.up) saveRun("speed", ev);
      }
      else if (ev.type === "error") $("#sp-verdict").innerHTML = `<div class="note err">${esc(ev.error)}</div>`;
      else if (ev.type === "end") $("#sp-phase").textContent = ev.stopped ? "Stopped." : "Done.";
    });
  } catch (e) { $("#sp-verdict").innerHTML = `<div class="note err">${esc(e.message)}</div>`; }
  SP.job = null; $("#sp-run").disabled = false; $("#sp-stop").disabled = true; spHistory();
};
$("#sp-stop").onclick = () => SP.job && api("/api/stop", { job: SP.job });
$$(".tab-btn").forEach(b => b.addEventListener("click", () => { if (b.dataset.tab === "speed") { spHistory(); setTimeout(spDraw, 0); } }));

// ---------------------------------------------------------------- wi-fi & lan
function wfChart(band, usage, rec, own) {
  const chans = band === "2.4 GHz" ? [1,2,3,4,5,6,7,8,9,10,11,12,13] : [...new Set([36,40,44,48,149,153,157,161, ...Object.keys(usage || {}).map(Number)])].sort((a, b) => a - b);
  const u = usage || {}; const mx = Math.max(1, ...chans.map(c => u[c]?.n || 0));
  return `<div class="panel wf-chart"><h4><span>${band}</span><span>${rec ? "best: channel " + rec : ""}</span></h4>
    <div class="wf-bars">${chans.map(c => { const x = u[c] || { n: 0, max: 0 }; return `<div class="wf-bar ${x.own ? "own" : ""} ${c === rec ? "rec" : ""}" title="channel ${c}: ${x.n} network(s), strongest ${x.max}%">
      <span class="n">${x.n || ""}</span><div class="b" style="height:${x.n ? Math.max(6, x.n / mx * 85) : 0}%"></div></div>`; }).join("")}</div>
    <div class="wf-lbls">${chans.map(c => `<span>${c}</span>`).join("")}</div></div>`;
}
$("#wf-scan").onclick = async () => {
  const b = $("#wf-scan"); b.disabled = true; b.textContent = "Scanning…";
  let r;
  try { r = await api("/api/wifi/scan", {}); } catch (e) { $("#wf-msg").innerHTML = `<div class="note err">${esc(e.message)}</div>`; b.disabled = false; b.textContent = "Scan Wi-Fi"; return; }
  b.disabled = false; b.textContent = "Scan again";
  const msgs = [];
  if (r.error) msgs.push(["err", r.error]);
  const c = r.connected;
  if (c && c.load != null && c.best != null) {
    if (c.band === "2.4 GHz" && c.best !== c.channel && c.load - c.best_load > 0.3)
      msgs.push(["", `Your network "${c.ssid}" is on 2.4 GHz channel ${c.channel}, shared with neighbours (interference ${c.load}). Channel ${c.best} is quieter (${c.best_load}). Change it in the router's Wi-Fi settings, and use 5 GHz where you can.`]);
    else if (c.band === "5 GHz" && c.best !== c.channel && c.load - c.best_load > 0.4)
      msgs.push(["", `Your network "${c.ssid}" is on 5 GHz channel ${c.channel} (interference ${c.load}). Channel ${c.best} is less crowded. Note: channels 149–161 aren't allowed everywhere, and 52–144 are DFS (radar-checked) channels.`]);
    else msgs.push(["ok", `Your network "${c.ssid}" is on ${c.band} channel ${c.channel}, which is a good choice. Signal ${c.signal}%.`]);
    if (c.signal < 40) msgs.push(["", `Weak signal (${c.signal}%) to your router: move closer, raise the router, or add a mesh node/access point.`]);
  }
  const weak = r.networks.filter(x => x.weak && x.ssid);
  if (weak.some(x => x.connected)) msgs.push(["err", "You're connected to an open/weakly encrypted network. Anyone nearby can see your traffic."]);
  $("#wf-msg").innerHTML = msgs.map(([cl, t]) => `<div class="note ${cl}">${esc(t)}</div>`).join("");
  $("#wf-sum").innerHTML = `<span class="chip">${r.networks.length} networks</span>`;
  $("#wf-charts").innerHTML = wfChart("2.4 GHz", r.usage["2.4 GHz"], r.recommend["2.4 GHz"]) + wfChart("5 GHz", r.usage["5 GHz"], r.recommend["5 GHz"]);
  $("#wf-table").innerHTML = !r.networks.length ? `<div class="empty" style="border:0">No networks found.</div>` :
    `<table><tr><th>Network</th><th>Signal</th><th>Channel</th><th>Band</th><th>Security</th><th>Radio</th><th>BSSID</th></tr>${r.networks.map(x =>
      `<tr class="${x.connected ? "own" : ""}"><td><b>${esc(x.ssid || "(hidden)")}</b>${x.connected ? '<span class="badge you">CONNECTED</span>' : ""}</td>
       <td class="mono"><span class="sigbar"><i style="width:${x.signal}%;background:${x.signal >= 60 ? "var(--pass)" : x.signal >= 35 ? "var(--warn)" : "var(--fail)"}"></i></span>${x.signal}% <span class="muted">${x.dbm} dBm</span></td>
       <td class="mono">${x.channel ?? "?"}</td><td>${esc(x.band)}</td><td class="${x.weak ? "k-dns" : ""}">${esc(x.security || "Open")}${x.weak ? " ⚠" : ""}</td>
       <td class="muted">${esc(x.radio || "")}</td><td class="mono muted">${esc(x.bssid)}</td></tr>`).join("")}</table>`;
};

const LAN = { job: null, view: null };
function lanRender(v) {
  LAN.view = v;
  if (!v.netid) return;
  const on = v.devices.filter(d => d.online).length, nw = v.devices.filter(d => d.new).length, off = v.devices.length - on;
  $("#lan-sum").innerHTML = `<span class="chip good">${on} online</span>${nw ? `<span class="chip bad">${nw} new</span>` : ""}${off ? `<span class="chip">${off} offline</span>` : ""}<span class="chip">${esc(v.subnet)}</span>`;
  const msgs = [];
  if (v.first_scan) msgs.push(["ok", "First scan of this network: these devices are now your baseline. Future scans will flag anything new. Label the devices you recognise."]);
  if (nw) msgs.push(["err", `${nw} new device(s) appeared since the last scan. If you don't recognise one, check the router's client list, then change the Wi-Fi password if needed.`]);
  if (!v.has_vendors) msgs.push(["", "Install nmap to see device manufacturers (NetDoctor uses nmap's MAC-vendor list)."]);
  $("#lan-msg").innerHTML = msgs.map(([c, t]) => `<div class="note ${c}">${esc(t)}</div>`).join("") + (v.last_scan ? `<div class="muted small">Last scan ${new Date(v.last_scan * 1000).toLocaleString()} · ${v.scans} scan(s) of this network</div>` : "");
  $("#lan-table").innerHTML = `<table><tr><th></th><th>IP</th><th>Name</th><th>Label</th><th>MAC</th><th>Manufacturer</th><th>First seen</th><th></th></tr>${v.devices.map(d =>
    `<tr class="${d.online ? "" : "offline"}" data-key="${esc(d.key)}"><td><span class="dot ${d.online ? "" : "off"}" title="${d.online ? "online" : "not seen in last scan"}"></span></td>
     <td class="mono">${esc(d.ip || "")}${d.self ? '<span class="badge you">THIS PC</span>' : ""}${d.router ? '<span class="badge rt">ROUTER</span>' : ""}${d.new ? '<span class="badge new">NEW</span>' : ""}</td>
     <td>${esc((d.names || []).join(", ") || "—")}</td>
     <td class="lbl-cell">${d.label ? `<b>${esc(d.label)}</b>` : '<span class="muted">—</span>'} <button class="linkbtn lbl-btn" title="Set a label">✎</button></td>
     <td class="mono muted">${esc(d.mac || "—")}</td><td>${esc(d.vendor || "")}</td>
     <td class="muted small">${d.first_seen ? new Date(d.first_seen * 1000).toLocaleDateString() : ""}</td>
     <td><button class="linkbtn nm-btn" title="Port-scan this device in the Nmap tab">nmap</button>${d.self || d.router ? "" : '<button class="linkbtn forget-btn" title="Remove from inventory">forget</button>'}</td></tr>`).join("")}</table>`;
  $$("#lan-table tr[data-key]").forEach(tr => {
    const key = tr.dataset.key, d = v.devices.find(x => x.key === key);
    $(".lbl-btn", tr).onclick = () => {
      const cell = $(".lbl-cell", tr); cell.innerHTML = `<input class="lbl-edit" maxlength="60" value="${esc(d.label || "")}" placeholder="e.g. Living room TV">`;
      const inp = $("input", cell); inp.focus();
      const save = async () => { try { lanRender(await api("/api/lan/update", { netid: v.netid, key, label: inp.value })); } catch (e) { toast(e.message); } };
      inp.onkeydown = e => { if (e.key === "Enter") save(); if (e.key === "Escape") lanRender(LAN.view); };
      inp.onblur = save;
    };
    $(".nm-btn", tr).onclick = () => { $("#nm-target").value = d.ip; $(".tab-btn[data-tab=nmap]").click(); nmFormChanged(false); };
    const fb = $(".forget-btn", tr); if (fb) fb.onclick = async () => { try { lanRender(await api("/api/lan/update", { netid: v.netid, key, forget: true })); } catch (e) { toast(e.message); } };
  });
}
$("#lan-scan").onclick = async () => {
  const prog = $("#lan-progress"); prog.classList.remove("hidden"); $("#lan-bar").style.width = "0";
  $("#lan-scan").disabled = true; $("#lan-stop").disabled = false;
  try {
    await stream("/api/lan/scan", {}, ev => {
      if (ev.type === "start") LAN.job = ev.job;
      else if (ev.type === "progress") { $("#lan-bar").style.width = (ev.total ? 100 * ev.done / ev.total : 0) + "%"; $("#lan-pct").textContent = `${ev.stage}… ${ev.done}/${ev.total}${ev.found != null ? " · " + ev.found + " responding" : ""}`; }
      else if (ev.type === "result") lanRender(ev);
      else if (ev.type === "error") $("#lan-msg").innerHTML = `<div class="note err">${esc(ev.error)}</div>`;
    });
  } catch (e) { $("#lan-msg").innerHTML = `<div class="note err">${esc(e.message)}</div>`; }
  LAN.job = null; prog.classList.add("hidden"); $("#lan-scan").disabled = false; $("#lan-stop").disabled = true; $("#lan-scan").textContent = "Scan again";
};
$("#lan-stop").onclick = () => LAN.job && api("/api/stop", { job: LAN.job });
$$(".tab-btn").forEach(b => b.addEventListener("click", async () => { if (b.dataset.tab === "lan" && !LAN.view) { try { lanRender(await api("/api/lan/inventory")); } catch {} } }));

// ---------------------------------------------------------------- connections
const CN = { job: null, rows: {}, intel: {}, active: new Set(), beacons: {}, done: false };
const RANKV = { malicious: 3, suspicious: 2, clean: 0, local: -1, unknown: 0 };
function cnVerdict(r) {
  const ii = CN.intel[r.raddr] || {};
  const bk = CN.beacons[`${r.proc}|${r.raddr}|${r.rport}`];
  let v = ii.verdict === "malicious" ? "malicious" : (ii.verdict === "suspicious" || r.flags.length || bk) ? "suspicious" : ii.verdict || "pending";
  return v;
}
function cnRender() {
  const showLocal = $("#cn-local").checked, onlyFlag = $("#cn-flagged").checked, q = $("#cn-filter").value.trim().toLowerCase();
  let rows = Object.values(CN.rows).map(r => ({ r, v: cnVerdict(r), ii: CN.intel[r.raddr] || {} }));
  const all = rows.filter(x => x.ii.scope !== "local" || showLocal);
  rows = all.filter(x => (!onlyFlag || x.v === "malicious" || x.v === "suspicious") &&
    (!q || [x.r.proc, x.r.raddr, x.r.path, x.ii.org, x.ii.cc, x.ii.host, String(x.r.rport)].some(v => (v || "").toString().toLowerCase().includes(q))));
  rows.sort((a, b) => (RANKV[b.v] ?? 0) - (RANKV[a.v] ?? 0) || a.r.proc.localeCompare(b.r.proc) || a.r.raddr.localeCompare(b.r.raddr));
  const nMal = all.filter(x => x.v === "malicious").length, nSus = all.filter(x => x.v === "suspicious").length;
  const procs = new Set(all.map(x => x.r.proc)), hosts = new Set(all.map(x => x.r.raddr));
  $("#cn-sum").innerHTML = `<span class="chip">${all.length} connection${all.length === 1 ? "" : "s"}</span><span class="chip">${procs.size} program${procs.size === 1 ? "" : "s"}</span><span class="chip">${hosts.size} remote host${hosts.size === 1 ? "" : "s"}</span>` +
    (nMal ? `<span class="chip bad-red">${nMal} malicious</span>` : "") + (nSus ? `<span class="chip bad">${nSus} suspicious</span>` : "") + (!nMal && !nSus && CN.done && all.length ? `<span class="chip good">nothing flagged</span>` : "");
  const nb = $("#nb-conns"); nb.className = "nb " + (nMal ? "fail" : nSus ? "warn" : CN.done ? "ok" : ""); nb.textContent = nMal || nSus || (CN.done && all.length ? "✓" : "");
  if (!rows.length) { $("#cn-table").innerHTML = `<div class="empty" style="border:0">${Object.keys(CN.rows).length ? "Nothing matches the filter." : "No connections yet."}</div>`; return; }
  $("#cn-table").innerHTML = `<table><tr><th>Verdict</th><th>Program</th><th>Remote</th><th>Host</th><th>Owner</th><th></th><th>Why</th><th></th></tr>${rows.slice(0, 600).map(({ r, v, ii }) => {
    const bk = CN.beacons[`${r.proc}|${r.raddr}|${r.rport}`];
    const flags = [...(ii.flags || []).map(f => `<span class="flag m">${esc(f)}</span>`), ...r.flags.map(f => `<span class="flag s">${esc(f)}</span>`),
      bk ? `<span class="flag s">reconnects every ~${bk}s (beacon-like)</span>` : ""].join("");
    const gone = CN.done ? false : !CN.active.has(r.key);
    const st = v === "pending" ? "pending" : v === "local" ? "info" : v;
    return `<tr class="${v} ${gone ? "gone" : ""}"><td><span class="st ${st === "clean" ? "clean" : st}">${v === "pending" ? "checking" : v === "local" ? "LAN" : v === "clean" ? "ok" : v}</span></td>
      <td class="proc" title="${esc(r.path || "")}"><b>${esc(r.proc)}</b><span class="pid">${r.pid ?? ""}</span></td>
      <td class="mono">${esc(r.raddr)}:${r.rport}</td><td class="muted">${esc(ii.host || "")}</td><td>${esc(ii.org || (ii.scope === "local" ? "local network" : ""))}</td>
      <td>${ii.cc ? `<span class="cc">${esc(ii.cc)}</span>` : ""}</td><td>${flags}</td>
      <td>${ii.scope === "internet" ? `<button class="linkbtn cn-intel" data-ip="${esc(r.raddr)}" title="Full lookup in Threat intel">intel</button>` : ""}</td></tr>`;
  }).join("")}</table>${rows.length > 600 ? `<div class="muted small" style="padding:8px 12px">Showing 600 of ${rows.length}. Use the filter.</div>` : ""}`;
  $$("#cn-table .cn-intel").forEach(b => b.onclick = () => { $("#ioc-in").value = b.dataset.ip; gotoTab("intel"); $("#ioc-run").click(); });
}
$("#cn-run").onclick = async () => {
  Object.assign(CN, { rows: {}, intel: {}, active: new Set(), beacons: {}, done: false });
  const watch = +$("#cn-watch").value, prog = $("#cn-progress");
  $("#cn-run").disabled = true; $("#cn-stop").disabled = false; $("#cn-msg").innerHTML = "";
  prog.classList.toggle("hidden", !watch); $("#cn-bar").style.width = "0";
  cnRender();
  try {
    await stream("/api/conns", { watch }, ev => {
      if (ev.type === "start") CN.job = ev.job;
      else if (ev.type === "conns") {
        ev.rows.forEach(r => CN.rows[r.key] = r); CN.active = new Set(ev.active);
        if (watch) { $("#cn-bar").style.width = Math.min(100, 100 * ev.elapsed / watch) + "%"; $("#cn-pct").textContent = `watching… ${ev.elapsed}s / ${watch}s · ${Object.keys(CN.rows).length} connections seen`; }
        cnRender();
      } else if (ev.type === "intel") { CN.intel[ev.ip] = ev; cnRender(); }
      else if (ev.type === "beacons") { ev.items.forEach(b => CN.beacons[b.key] = b.every); cnRender(); }
    });
  } catch (e) { $("#cn-msg").innerHTML = `<div class="note err">${esc(e.message)}</div>`; }
  CN.done = true; CN.job = null; prog.classList.add("hidden");
  $("#cn-run").disabled = false; $("#cn-stop").disabled = true; $("#cn-run").textContent = "Run again";
  const mal = Object.values(CN.rows).filter(r => cnVerdict(r) === "malicious");
  if (mal.length) $("#cn-msg").innerHTML = `<div class="note err">${mal.length} connection(s) go to addresses on threat lists (${esc([...new Set(mal.map(r => r.proc))].join(", "))}). Check those programs: where they're installed, whether you recognise them, and run a full antivirus scan.</div>`;
  else if (!INFO.admin) $("#cn-msg").innerHTML = `<div class="note">Not running as admin, so some programs may show without a name or path.</div>`;
  cnRender();
};
$("#cn-stop").onclick = () => CN.job && api("/api/stop", { job: CN.job });
["#cn-flagged", "#cn-local"].forEach(x => $(x).onchange = cnRender);
$("#cn-filter").oninput = cnRender;

// ---------------------------------------------------------------- monitor
const MON = { samples: [], total: 0, started: null, incidents: [], running: false, cfg: {}, win: 900, timer: null };
const SERIES = [
  { i: 1, key: "gw", name: "Router", color: "#6cb6ff" },
  { i: 2, key: "inet", name: "Internet", color: "#3ddc97" },
  { i: 3, key: "dns", name: "DNS", color: "#f5b74e" },
];
const KIND = { local: ["Router unreachable", "local network / Wi-Fi / router problem"], internet: ["Internet outage", "router OK, nothing gets past it: ISP side"], dns: ["DNS failure", "connection OK, name lookups failing"] };

function pct(arr, p) { if (!arr.length) return null; const a = [...arr].sort((x, y) => x - y); return a[Math.min(a.length - 1, Math.floor(p / 100 * a.length))]; }
function fmtDur(s) { s = Math.round(s); return s < 60 ? s + " s" : s < 3600 ? Math.floor(s / 60) + " min " + (s % 60) + " s" : Math.floor(s / 3600) + " h " + Math.floor(s % 3600 / 60) + " min"; }
function fms(v) { return v == null ? "—" : v >= 10 ? Math.round(v) + " ms" : v.toFixed(1) + " ms"; }

function monStats(samples, idx) {
  const vals = samples.map(s => s[idx]);
  const ok = vals.filter(v => v != null);
  let jit = 0; for (let k = 1; k < ok.length; k++) jit += Math.abs(ok[k] - ok[k - 1]);
  return { n: vals.length, loss: vals.length ? 100 * (vals.length - ok.length) / vals.length : 0, avg: ok.length ? ok.reduce((a, b) => a + b, 0) / ok.length : null,
           p95: pct(ok, 95), jitter: ok.length > 1 ? jit / (ok.length - 1) : null, last: vals.length ? vals[vals.length - 1] : undefined };
}

async function monPoll() {
  let d;
  try { d = await api("/api/monitor/data?since=" + MON.total); } catch { return; }
  if (d.started !== MON.started || d.total < MON.total) {   // new session: reload everything
    MON.started = d.started; MON.samples = []; MON.total = 0;
    d = await api("/api/monitor/data?since=0");
  }
  MON.samples.push(...d.samples);
  if (MON.samples.length > 20000) MON.samples.splice(0, MON.samples.length - 20000);
  MON.total = d.total; MON.incidents = d.incidents; MON.running = d.running; MON.cfg = d.cfg || {}; MON.stopped = d.stopped; MON.now = d.now;
  monRender();
  if (!MON.running && MON.timer) { clearInterval(MON.timer); MON.timer = null; }
}

function monRender() {
  const c = MON.cfg, run = MON.running;
  $("#mon-toggle").textContent = run ? "Stop monitoring" : "Start monitoring";
  $("#mon-toggle").classList.toggle("primary", !run);
  $("#mon-csv").disabled = !MON.samples.length;
  ["#mon-target", "#mon-dns", "#mon-interval"].forEach(x => $(x).disabled = run);
  if (run && c.target) { $("#mon-target").value = c.target; $("#mon-dns").value = c.dns_name; $("#mon-interval").value = String(c.interval); }
  if (!MON.started) { $("#mon-status").textContent = "Not running."; $("#mon-cards").innerHTML = ""; drawChart(); return; }
  const end = run ? MON.now : (MON.stopped || MON.now);
  const dur = end - MON.started;
  const outS = MON.incidents.filter(i => i.kind !== "dns").reduce((a, i) => a + (i.end - i.start + (c.interval || 2)), 0);
  const up = dur > 0 ? Math.max(0, 100 - 100 * outS / dur) : 100;
  $("#mon-status").innerHTML = `${run ? "● <b>Monitoring</b>" : "■ <b>Stopped</b>"} for ${fmtDur(dur)} · ${MON.total} samples every ${c.interval}s ·
    router <b>${esc(c.gateway || "unknown")}</b>${c.gw_mode === "tcp" ? " (TCP, it ignores ping)" : ""} · target <b>${esc(c.target)}</b>${c.target_mode === "tcp" ? " (TCP)" : ""} · DNS <b>${esc(c.dns_server || "system resolver")}</b> → ${esc(c.dns_name)} ·
    uptime <b>${up.toFixed(up < 100 ? 2 : 0)}%</b>`;
  const win = winSamples();
  $("#mon-cards").innerHTML = SERIES.map(sr => {
    const st = monStats(win, sr.i);
    const na = sr.key === "gw" && !c.gateway;
    return `<div class="mcard" style="--c:${sr.color}"><div class="t"><span>${sr.name}</span><span>${MON.win ? "last " + (MON.win >= 3600 ? MON.win / 3600 + " h" : MON.win / 60 + " min") : "all"}</span></div>
      <div class="now ${st.last === null ? "down" : ""}">${na ? "n/a" : st.last === null ? "DOWN" : fms(st.last)}</div>
      <div class="st"><span>avg <b>${fms(st.avg)}</b></span><span>p95 <b>${fms(st.p95)}</b></span><span>jitter <b>${fms(st.jitter)}</b></span><span>loss <b class="${st.loss > 0 ? "k-dns" : ""}">${st.loss.toFixed(st.loss && st.loss < 1 ? 1 : 0)}%</b></span></div></div>`;
  }).join("");
  const inc = MON.incidents;
  const dnsN = inc.filter(i => i.kind === "dns").length, outN = inc.length - dnsN;
  $("#mon-inc-sum").innerHTML = !inc.length ? (MON.total ? `<span class="chip good">no drops</span>` : "") :
    (outN ? `<span class="chip bad-red">${outN} outage${outN > 1 ? "s" : ""} · ${fmtDur(outS)} down</span>` : "") +
    (dnsN ? `<span class="chip bad">${dnsN} DNS failure${dnsN > 1 ? "s" : ""}</span>` : "");
  $("#mon-incidents").innerHTML = !inc.length ? `<div class="empty" style="border:0">No incidents yet.</div>` :
    `<table><tr><th>Started</th><th>Duration</th><th>What failed</th><th>Meaning</th></tr>${[...inc].reverse().map(i =>
      `<tr><td class="mono">${new Date(i.start * 1000).toLocaleString()}</td><td class="mono">${i.ongoing ? "ongoing · " : ""}${fmtDur(i.end - i.start + (c.interval || 2))}</td>
       <td class="k-${i.kind}"><b>${KIND[i.kind][0]}</b></td><td class="muted">${KIND[i.kind][1]}</td></tr>`).join("")}</table>`;
  drawChart();
}

function winSamples() {
  if (!MON.win || !MON.samples.length) return MON.samples;
  const t0 = MON.samples[MON.samples.length - 1][0] - MON.win;
  let i = MON.samples.length; while (i > 0 && MON.samples[i - 1][0] >= t0) i--;
  return MON.samples.slice(i);
}

function drawChart(canvas = $("#mon-chart"), samples = winSamples(), light = false) {
  const dpr = window.devicePixelRatio || 1, W = canvas.clientWidth || 1000, H = +canvas.dataset.h || 280;
  canvas.style.height = H + "px";
  canvas.width = W * dpr; canvas.height = H * dpr;
  const g = canvas.getContext("2d"); g.scale(dpr, dpr); g.clearRect(0, 0, W, H);
  const ink = light ? "#5b6878" : "#7d8a9c", grid = light ? "#e6ebf0" : "#243041";
  const L = 52, R = 10, T = 10, B = 24, pw = W - L - R, ph = H - T - B;
  g.font = "11px ui-monospace, Consolas, monospace"; g.fillStyle = ink;
  if (samples.length < 2) { g.fillText(MON.running ? "Collecting samples…" : "Start monitoring to see the graph.", L + 10, T + 20); return; }
  const tA = samples[0][0], tB = samples[samples.length - 1][0], span = Math.max(1, tB - tA);
  const all = []; samples.forEach(s => SERIES.forEach(sr => s[sr.i] != null && all.push(s[sr.i])));
  let ymax = Math.max(20, (pct(all, 98) || 20) * 1.3); const step = [5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000].find(x => ymax / x <= 5) || 2000; ymax = Math.ceil(ymax / step) * step;
  const X = t => L + (t - tA) / span * pw, Y = v => T + ph - Math.min(v, ymax) / ymax * ph;
  const dt = (MON.cfg.interval || 2);
  samples.forEach(s => {   // outage bands
    const bad = (MON.cfg.gateway && s[1] == null) || s[2] == null, dnsBad = !bad && s[3] == null;
    if (bad || dnsBad) { g.fillStyle = bad ? "rgba(255,107,107,.30)" : "rgba(245,183,78,.13)"; const x = X(s[0]); g.fillRect(x - 1, T, Math.max(2, dt / span * pw), ph); }
  });
  g.strokeStyle = grid; g.lineWidth = 1; g.fillStyle = ink; g.textAlign = "right";
  for (let v = 0; v <= ymax; v += step) { const y = Y(v); g.beginPath(); g.moveTo(L, y); g.lineTo(W - R, y); g.stroke(); g.fillText(v + " ms", L - 6, y + 4); }
  g.textAlign = "center";
  const ticks = 6; for (let k = 0; k <= ticks; k++) { const t = tA + span * k / ticks; g.textAlign = k === 0 ? "left" : k === ticks ? "right" : "center"; g.fillText(new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: span < 600 ? "2-digit" : undefined }), X(t), H - 6); }
  SERIES.forEach(sr => {
    g.strokeStyle = sr.color; g.lineWidth = 1.5; g.beginPath(); let pen = false;
    samples.forEach(s => { const v = s[sr.i]; if (v == null) { pen = false; return; } const x = X(s[0]), y = Y(v); pen ? g.lineTo(x, y) : g.moveTo(x, y); pen = true; });
    g.stroke();
  });
}

$("#mon-toggle").onclick = async () => {
  const b = $("#mon-toggle"); b.disabled = true;
  try {
    if (MON.running) { await api("/api/monitor/stop", {}); }
    else {
      b.textContent = "Starting…";
      await api("/api/monitor/start", { target: $("#mon-target").value.trim(), dns_name: $("#mon-dns").value.trim(), interval: +$("#mon-interval").value });
      MON.samples = []; MON.total = 0; MON.started = null;
      if (!MON.timer) MON.timer = setInterval(monPoll, 2000);
    }
  } catch (e) { toast(e.message); }
  b.disabled = false;
  await monPoll();
};
$$("#mon-win .sub-btn").forEach(btn => btn.onclick = () => {
  $$("#mon-win .sub-btn").forEach(x => x.classList.toggle("active", x === btn));
  MON.win = +btn.dataset.w; monRender();
});
$("#mon-csv").onclick = () => {
  const rows = ["time,router_ms,internet_ms,dns_ms"].concat(MON.samples.map(s => [new Date(s[0] * 1000).toISOString(), s[1] ?? "", s[2] ?? "", s[3] ?? ""].join(",")));
  download(rows.join("\n"), `netdoctor-monitor-${stamp()}.csv`, "text/csv");
};
window.addEventListener("resize", () => drawChart());
$$(".tab-btn").forEach(b => b.addEventListener("click", () => { if (b.dataset.tab === "monitor") { monPoll(); setTimeout(() => drawChart(), 0); } }));

// ---------------------------------------------------------------- tools
const TOOLS = {
  ping: { label: "Host", ph: "1.1.1.1 or example.com", hint: "Sends ICMP echo requests. Loss or unstable times point to a bad link.",
    opts: `<label class="field"><span>Count</span><input id="o-count" type="number" min="1" max="100" value="4"></label>` },
  traceroute: { label: "Host", ph: "1.1.1.1", hint: "Shows every router hop to the target. Where latency jumps or * * * starts is where the problem begins (some hops ignore probes; that's normal if later hops answer).",
    opts: `<label class="field"><span>Max hops</span><input id="o-hops" type="number" min="1" max="64" value="30"></label>` },
  dns: { label: "Name", ph: "example.com (or an IP for PTR)", hint: "Query DNS records. Set a server (e.g. 1.1.1.1) to compare your resolver against a public one.",
    opts: `<label class="field"><span>Type</span><select id="o-type">${["A","AAAA","MX","TXT","NS","CNAME","SOA","PTR","SRV","CAA"].map(t => `<option>${t}</option>`).join("")}</select></label>
           <label class="field"><span>Server</span><input id="o-server" placeholder="default"></label>` },
  port: { label: "Host", ph: "192.168.1.1", hint: "Plain TCP connect test: open = something listening, closed = host replied with refusal, filtered = no answer (firewall).",
    opts: `<label class="field wide"><span>Ports</span><input id="o-ports" value="22,53,80,443,445,3389,8080"></label>
           <label class="field"><span>Timeout (s)</span><input id="o-timeout" type="number" step="0.5" min="0.5" max="10" value="2"></label>` },
  http: { label: "URL", ph: "https://example.com", hint: "Follows redirects hop by hop, shows status codes, key headers, and TLS certificate details.", opts: "" },
  arp: { label: "", ph: "", hint: "Devices this machine has recently talked to on the local network (IP ↔ MAC). Run an nmap ping sweep first to populate it.", opts: "", noTarget: true },
};
let toolJob = null;

function renderToolOpts() {
  const t = TOOLS[$("#tool-sel").value];
  $("#tool-opts").innerHTML = t.opts;
  $("#tool-target-label").textContent = t.label;
  $("#tool-target").placeholder = t.ph;
  $("#tool-target-wrap").classList.toggle("hidden", !!t.noTarget);
  $("#tool-hint").textContent = t.hint;
}
$("#tool-sel").onchange = renderToolOpts;
renderToolOpts();

function consoleAppend(pre, text, cls) {
  const atBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40;
  if (cls) { const s = document.createElement("span"); s.className = cls; s.textContent = text + "\n"; pre.appendChild(s); }
  else pre.appendChild(document.createTextNode(text + "\n"));
  if (atBottom) pre.scrollTop = pre.scrollHeight;
}

async function runTool() {
  const tool = $("#tool-sel").value;
  const val = id => $(id)?.value;
  const body = { tool, target: $("#tool-target").value.trim(),
    opts: { days: val("#o-days"), count: val("#o-count"), hops: val("#o-hops"), type: val("#o-type"), server: val("#o-server"), ports: val("#o-ports"), timeout: val("#o-timeout") } };
  if (!TOOLS[tool].noTarget && !body.target) { $("#tool-target").focus(); return toast("Enter a target"); }
  const out = $("#tool-out");
  out.textContent = "";
  $("#tool-run").disabled = true; $("#tool-stop").disabled = false;
  const t0 = performance.now();
  try {
    await stream("/api/tool", body, ev => {
      if (ev.type === "start") { toolJob = ev.job; $("#tool-cmd").textContent = "$ " + ev.cmd; }
      else if (ev.type === "line") consoleAppend(out, ev.text);
      else if (ev.type === "error") consoleAppend(out, "Error: " + ev.error, "err-line");
      else if (ev.type === "end") consoleAppend(out, `\n[${ev.stopped ? "stopped" : "exit " + ev.code} · ${((performance.now() - t0) / 1000).toFixed(1)}s]`, "sys-line");
    });
  } catch (e) { consoleAppend(out, "Error: " + e.message, "err-line"); }
  toolJob = null;
  $("#tool-run").disabled = false; $("#tool-stop").disabled = true;
}
function renderQuickFixes() {
  const grid = $("#qf-grid"); grid.innerHTML = "";
  Object.values(FIXES).forEach(f => {
    const card = document.createElement("div"); card.className = "qf";
    card.innerHTML = `<div><b>${esc(f.label)}</b>${f.admin ? ' <span class="tag">admin</span>' : ""}${f.long ? ' <span class="tag">slow</span>' : ""}</div><div class="muted small">${esc(f.desc)}</div>`;
    card.appendChild(fixButton(f.id, async fid => {
      $("#qf-cmd").textContent = "⚡ " + f.label;
      await runFix(fid, $("#qf-out"), busy => { $$("#qf-grid button").forEach(x => x.disabled = busy || x.title.includes("Needs admin")); });
    }));
    $("button", card).textContent = $("button", card).disabled ? "🔒 Needs admin" : "Run";
    grid.appendChild(card);
  });
  if (!Object.keys(FIXES).length) grid.innerHTML = `<div class="empty">No one-click fixes are available on this system.</div>`;
}

$("#ev-run").onclick = async () => {
  const out = $("#ev-out"); out.textContent = ""; $("#ev-run").disabled = true;
  const t0 = performance.now();
  try {
    await stream("/api/tool", { tool: "eventlog", opts: { days: $("#ev-days").value } }, ev => {
      if (ev.type === "start") $("#ev-cmd").textContent = ev.cmd;
      else if (ev.type === "line") consoleAppend(out, ev.text, ev.text.trim().startsWith("→") ? "ok-line" : null);
      else if (ev.type === "end") consoleAppend(out, `[done · ${((performance.now() - t0) / 1000).toFixed(1)}s]`, "sys-line");
    });
  } catch (e) { consoleAppend(out, "Error: " + e.message, "err-line"); }
  $("#ev-run").disabled = false;
};

$("#tool-run").onclick = runTool;
$("#tool-target").onkeydown = e => { if (e.key === "Enter") runTool(); };
$("#tool-stop").onclick = () => toolJob && api("/api/stop", { job: toolJob });
$("#tool-clear").onclick = () => { $("#tool-out").textContent = ""; };

// ---------------------------------------------------------------- nmap
const TIMING = ["T0 paranoid", "T1 sneaky", "T2 polite", "T3 normal", "T4 aggressive", "T5 insane"];
const FLAGS = ["sV", "sC", "O", "Pn", "n", "open", "reason", "traceroute", "v", "6"];
const PRESETS = {
  sweep:    { type: "sn", timing: 4, flags: [] },
  quick:    { portmode: "fast", timing: 4, flags: [] },
  standard: { timing: 4, flags: ["sV"] },
  full:     { portmode: "all", timing: 4, flags: ["open"] },
  intense:  { timing: 4, flags: ["sV", "sC", "O", "traceroute", "v"] },
  udp:      { udp: true, portmode: "top", top: 100, timing: 4, flags: ["sV"] },
  vuln:     { timing: 4, flags: ["sV"], scripts: "vuln" },
  stealth:  { type: "sS", timing: 3, flags: [] },
  firewall: { type: "sA", timing: 4, flags: ["reason"] },
  web:      { portmode: "custom", ports: "80,443,8000,8008,8080,8443,8888", timing: 4, flags: ["sV", "open"], scripts: "http-title,http-headers,http-methods,ssl-cert" },
  smb:      { portmode: "custom", ports: "139,445", timing: 4, flags: ["sV"], scripts: "smb-os-discovery,smb-enum-shares,smb-security-mode,smb2-security-mode" },
};
const PORT_NOTES = {
  21: "FTP: cleartext credentials", 23: "Telnet: cleartext, disable it", 25: "SMTP", 53: "DNS: check it's not an open resolver",
  69: "TFTP: no auth", 80: "HTTP: look for admin panels", 110: "POP3 cleartext", 111: "RPCbind", 135: "MS RPC",
  137: "NetBIOS", 139: "NetBIOS/SMB", 143: "IMAP cleartext", 161: "SNMP: try default community strings", 389: "LDAP",
  445: "SMB: never expose to the internet", 512: "rexec", 513: "rlogin", 514: "rsh/syslog", 873: "rsync: check anonymous modules",
  1433: "MSSQL", 1521: "Oracle DB", 1883: "MQTT: often no auth", 1900: "UPnP/SSDP", 2049: "NFS: check exports",
  2375: "Docker API unencrypted: critical", 3306: "MySQL", 3389: "RDP: brute-force target, put behind VPN",
  5000: "UPnP/dev server", 5432: "PostgreSQL", 5555: "Android ADB: critical", 5900: "VNC: often weak auth",
  6379: "Redis: often no auth", 7547: "TR-069 ISP management", 8080: "HTTP alt / proxy", 8443: "HTTPS alt / admin",
  9100: "Raw printing (JetDirect)", 9200: "Elasticsearch: often no auth", 11211: "Memcached", 27017: "MongoDB: often no auth",
};
let nmapJob = null, nmapHistory = [], buildTimer = null, currentScan = null;

function setPreset(name) {
  const p = PRESETS[name]; if (!p) return;
  $("#nm-type").value = p.type || "";
  $("#nm-udp").checked = !!p.udp;
  $("#nm-portmode").value = p.portmode || "default";
  if (p.top) $("#nm-top").value = p.top;
  if (p.ports) $("#nm-ports").value = p.ports;
  $("#nm-timing").value = p.timing ?? 3;
  FLAGS.forEach(f => $("#nm-" + f).checked = (p.flags || []).includes(f));
  $("#nm-scripts").value = p.scripts || "";
  $("#nm-sargs").value = ""; $("#nm-extra").value = "";
  nmFormChanged(false);
}

function nmOpts() {
  const flags = {}; FLAGS.forEach(f => flags[f] = $("#nm-" + f).checked);
  return {
    target: $("#nm-target").value.trim(), scan_type: $("#nm-type").value, udp: $("#nm-udp").checked,
    port_mode: $("#nm-portmode").value, top_ports: +$("#nm-top").value, ports: $("#nm-ports").value,
    timing: +$("#nm-timing").value, flags, scripts: $("#nm-scripts").value, script_args: $("#nm-sargs").value, extra: $("#nm-extra").value,
  };
}

function nmFormChanged(clearPreset = true) {
  if (clearPreset) $("#nm-preset").value = "";
  const pm = $("#nm-portmode").value, sweep = $("#nm-type").value === "sn";
  $("#nm-top-wrap").classList.toggle("hidden", pm !== "top" || sweep);
  $("#nm-ports-wrap").classList.toggle("hidden", pm !== "custom" || sweep);
  $("#nm-portmode").disabled = sweep;
  $("#nm-timing-lbl").textContent = TIMING[$("#nm-timing").value];
  clearTimeout(buildTimer);
  buildTimer = setTimeout(buildPreview, 150);
}

async function buildPreview() {
  const o = nmOpts();
  const preview = { ...o, target: o.target || "<target>" };
  const notes = $("#nmap-notes");
  try {
    const r = await api("/api/nmap/build", o.target ? o : { ...preview, target: "TARGET" });
    $("#nmap-cmd").textContent = o.target ? r.cmd : r.cmd.replace(/TARGET$/, "<target>");
    const n = [...r.notes];
    if (r.needs_root.length && !r.admin) n.unshift(`${r.needs_root.join(", ")} need${r.needs_root.length > 1 ? "" : "s"} admin/root. Restart NetDoctor ${INFO.oskey === "win" ? "from an Administrator terminal" : "with sudo"}, or nmap will refuse to run.`);
    notes.innerHTML = n.map(x => `<div class="note">${esc(x)}</div>`).join("");
    $("#nmap-run").disabled = !INFO.nmap || !!nmapJob;
  } catch (e) {
    notes.innerHTML = `<div class="note err">${esc(e.message)}</div>`;
    $("#nmap-run").disabled = true;
  }
}

$("#nm-preset").onchange = e => setPreset(e.target.value);
$$("#nmap-form input, #nmap-form select").forEach(el => {
  if (el.id === "nm-preset") return;
  el.addEventListener(el.type === "checkbox" || el.tagName === "SELECT" || el.type === "range" ? "change" : "input", () => nmFormChanged(el.id !== "nm-target"));
  if (el.type === "range") el.addEventListener("input", () => nmFormChanged(true));
});
$("#nm-target").addEventListener("keydown", e => { if (e.key === "Enter" && !$("#nmap-run").disabled) runNmap(); });
$("#nm-lan").onclick = () => { if (INFO.subnet) { $("#nm-target").value = INFO.subnet; nmFormChanged(false); } else toast("Couldn't detect your subnet"); };
$("#nmap-copy").onclick = () => copy($("#nmap-cmd").textContent);
$$(".sub-btn").forEach(b => b.onclick = () => {
  $$(".sub-btn").forEach(x => x.classList.toggle("active", x === b));
  $("#nmap-results").classList.toggle("hidden", b.dataset.sub !== "results");
  $("#nmap-raw").classList.toggle("hidden", b.dataset.sub !== "raw");
});

async function runNmap() {
  const o = nmOpts();
  if (!o.target) { $("#nm-target").focus(); return toast("Enter a target"); }
  const raw = $("#nmap-raw"), prog = $("#nmap-progress");
  raw.textContent = "";
  $("#nmap-results").innerHTML = `<div class="empty">Scanning… results appear when nmap finishes. Watch <b>Raw output</b> for live progress.</div>`;
  $("#nmap-xml").classList.add("hidden"); $("#nmap-html").classList.add("hidden");
  prog.classList.remove("hidden"); prog.classList.add("indet");
  $("#nmap-bar").style.width = "0"; $("#nmap-pct").textContent = "starting…";
  $("#nmap-run").disabled = true; $("#nmap-stop").disabled = false;
  $("#nmap-status").textContent = "";
  const t0 = performance.now();
  let job = null, cmd = "", result = null, stopped = false, code = null;
  const tick = setInterval(() => $("#nmap-status").textContent = `running ${((performance.now() - t0) / 1000).toFixed(0)}s`, 1000);
  try {
    await stream("/api/nmap/scan", o, ev => {
      if (ev.type === "start") { job = nmapJob = ev.job; cmd = ev.cmd; consoleAppend(raw, "$ " + ev.cmd + "\n", "sys-line"); }
      else if (ev.type === "line") {
        if (/^Stats: |^(SYN|Connect|UDP|Service|NSE|Ping|ARP|Parallel DNS|OS).*Timing: About/.test(ev.text)) return;
        consoleAppend(raw, ev.text, /QUITTING|requires root|Failed to/i.test(ev.text) ? "err-line" : null);
      }
      else if (ev.type === "progress") {
        prog.classList.remove("indet");
        $("#nmap-bar").style.width = ev.pct + "%";
        $("#nmap-pct").textContent = `${ev.pct.toFixed(1)}%${ev.remaining ? " · " + ev.remaining + " left" : ""}`;
      }
      else if (ev.type === "result") result = ev;
      else if (ev.type === "error") consoleAppend(raw, "Error: " + ev.error, "err-line");
      else if (ev.type === "end") { stopped = ev.stopped; code = ev.code; }
    });
  } catch (e) {
    consoleAppend(raw, "Error: " + e.message, "err-line");
  }
  clearInterval(tick);
  nmapJob = null;
  prog.classList.add("hidden");
  $("#nmap-stop").disabled = true;
  buildPreview();
  const secs = ((performance.now() - t0) / 1000).toFixed(1);
  $("#nmap-status").textContent = stopped ? `stopped after ${secs}s` : `finished in ${secs}s${code ? " (exit " + code + ")" : ""}`;
  if (result) {
    renderNmap(result);
    currentScan = { job, cmd, result, raw: raw.textContent, when: new Date() };
    $("#nmap-xml").dataset.job = job; $("#nmap-xml").classList.remove("hidden"); $("#nmap-html").classList.remove("hidden");
    nmapHistory.unshift(currentScan);
    saveRun("nmap", { cmd, result });
    nmapHistory = nmapHistory.slice(0, 15);
    renderHistory();
  } else {
    $("#nmap-results").innerHTML = `<div class="empty">${stopped ? "Scan stopped." : "No results. Check <b>Raw output</b> for errors."}</div>`;
    if (!stopped) $(".sub-btn[data-sub=raw]").click();
  }
}

$("#nmap-run").onclick = runNmap;
$("#nmap-stop").onclick = () => nmapJob && api("/api/stop", { job: nmapJob });
$("#nmap-xml").onclick = async e => {
  e.preventDefault();
  const r = await fetch("/api/nmap/xml/" + e.target.dataset.job, { headers: { "X-NetDoctor-Token": TOKEN } });
  if (!r.ok) return toast("XML no longer available");
  const a = document.createElement("a"); a.href = URL.createObjectURL(await r.blob());
  a.download = `nmap-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}.xml`; a.click();
};

$("#nmap-html").onclick = e => {
  e.preventDefault();
  if (!currentScan) return;
  download(nmapReportHtml(currentScan), `nmap-report-${stamp()}.html`, "text/html");
};

const REPORT_CSS = `body{font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif;margin:32px;color:#1b2430;background:#fff}h1{margin:0 0 4px;font-size:22px}
  .meta{color:#5b6878;margin-bottom:18px}.cmd{font-family:ui-monospace,Consolas,monospace;background:#f2f5f8;padding:8px 12px;border-radius:6px;word-break:break-all}
  .sum span{display:inline-block;margin:10px 8px 18px 0;padding:3px 10px;border:1px solid #d3dbe4;border-radius:99px;font-size:13px}
  .host{border:1px solid #d3dbe4;border-radius:8px;margin:0 0 16px;overflow:hidden;page-break-inside:avoid}
  .hh{background:#f2f5f8;padding:8px 14px;border-bottom:1px solid #d3dbe4}.hh b{font-family:ui-monospace,Consolas,monospace;font-size:15px}.hh small{color:#5b6878;margin-left:10px}
  .x{padding:6px 14px;color:#5b6878;font-size:13px;border-bottom:1px solid #e6ebf0}
  table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;background:#fafbfc;color:#5b6878;font-weight:600;font-size:11px;text-transform:uppercase;padding:6px 14px}
  td{padding:5px 14px;border-top:1px solid #e6ebf0;vertical-align:top}.open{color:#11804f;font-weight:600}.filtered{color:#a86500}.risk{color:#b54700}
  pre{white-space:pre-wrap;background:#f7f9fb;border:1px solid #e6ebf0;border-radius:4px;padding:6px 8px;margin:4px 0;font-size:12px}
  .foot{color:#8a96a5;font-size:12px;margin-top:24px}
  h2{font-size:18px;margin:34px 0 10px;padding-bottom:6px;border-bottom:2px solid #1b2430}h3{font-size:14px;margin:18px 0 8px;color:#5b6878;text-transform:uppercase;letter-spacing:.6px}
  .verdict{padding:12px 16px;border-radius:8px;margin:8px 0 14px;border:1px solid}.verdict.pass{background:#eefaf4;border-color:#9fdcbf}.verdict.warn{background:#fff7ea;border-color:#f0cf95}.verdict.fail{background:#fff0f0;border-color:#f2a8a8}
  .verdict b{display:block;font-size:15px}.facts{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 12px}.facts div{border:1px solid #d3dbe4;border-radius:6px;padding:4px 10px;font-size:12px}.facts span{color:#5b6878;margin-right:6px}
  .pill{display:inline-block;width:46px;text-align:center;font:700 10px ui-monospace,Consolas,monospace;padding:2px 0;border-radius:4px;border:1px solid}
  .pill.pass{color:#11804f;border-color:#9fdcbf;background:#eefaf4}.pill.warn{color:#a86500;border-color:#f0cf95;background:#fff7ea}.pill.fail{color:#c22;border-color:#f2a8a8;background:#fff0f0}.pill.info{color:#2b6cb0;border-color:#b5d3f2;background:#f0f7ff}.pill.skip{color:#8a96a5;border-color:#d3dbe4}
  details summary{cursor:pointer;color:#5b6878;font-size:12px}ol{margin:4px 0;padding-left:20px}code{background:#f2f5f8;padding:0 4px;border-radius:3px;font-size:12px}
  .toc a{margin-right:14px}img.chart{width:100%;border:1px solid #d3dbe4;border-radius:8px}
  .cve-list{font-size:12px;margin:4px 0}.sev{font:700 10px monospace;padding:1px 5px;border-radius:3px;margin:0 6px;background:#f2f5f8}.sev.CRITICAL,.sev.HIGH{background:#fde2e2;color:#b00}
  .badge{font-size:10px;font-weight:700;padding:1px 5px;border-radius:3px;background:#7a1020;color:#fff}.muted{color:#5b6878}
  @media print{details{display:none}body{margin:12mm}}`;

function nmapBody(sc) {
  const r = sc.result;
  const up = r.hosts.filter(h => h.state === "up");
  const openN = r.hosts.reduce((n, h) => n + h.ports.filter(p => p.state === "open").length, 0);
  const hosts = up.map(h => {
    const meta = [h.hostnames.join(", "), h.mac && `${h.mac}${h.vendor ? " (" + h.vendor + ")" : ""}`].filter(Boolean).join(" · ");
    let s = `<div class="host"><div class="hh"><b>${esc(h.ip)}</b><small>${esc(meta)}</small></div>`;
    if (h.os.length) s += `<div class="x">OS guess: ${h.os.map(o => `${esc(o.name)} (${esc(o.accuracy)}%)`).join(" · ")}</div>`;
    if (h.ports.length) s += `<table><tr><th>Port</th><th>State</th><th>Service</th><th>Version / scripts</th><th>Notes</th></tr>` + h.ports.map(p =>
      `<tr><td>${p.port}/${esc(p.proto)}</td><td class="${esc(p.state.split("|")[0])}">${esc(p.state)}</td><td>${esc((p.tunnel ? p.tunnel + "/" : "") + p.service)}</td>
       <td>${esc(p.version)}${p.scripts.map(x => `<div><small>${esc(x.id)}</small><pre>${esc(x.output)}</pre></div>`).join("")}${cveHtml(p, true)}</td>
       <td class="risk">${p.state === "open" && PORT_NOTES[p.port] ? esc(PORT_NOTES[p.port]) : ""}</td></tr>`).join("") + `</table>`;
    const ex = h.extraports.map(e => `${e.count} ${e.state}`).join(", ");
    if (ex) s += `<div class="x">Not shown: ${esc(ex)} ports</div>`;
    if (h.hostscripts.length) s += `<div class="x">${h.hostscripts.map(x => `<small>${esc(x.id)}</small><pre>${esc(x.output)}</pre>`).join("")}</div>`;
    if (h.trace.length) s += `<div class="x">Trace: ${h.trace.map(t => `${esc(t.ttl)}. ${esc(t.ip)}`).join(" → ")}</div>`;
    return s + `</div>`;
  }).join("") || `<p>No hosts responded.</p>`;
  return `<div class="cmd">$ ${esc(sc.cmd)}</div>
  <div class="sum"><span>${r.up ?? up.length} hosts up</span><span>${r.total ?? r.hosts.length} scanned</span><span>${openN} open ports</span>${r.elapsed ? `<span>${esc(r.elapsed)} s</span>` : ""}</div>
  ${hosts}`;
}

function nmapReportHtml(sc) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>Nmap report ${esc(sc.when.toLocaleString())}</title><style>${REPORT_CSS}</style></head><body>
  <h1>Nmap scan report</h1><div class="meta">${esc(sc.when.toLocaleString())} · from ${esc(INFO.hostname)}</div>
  ${nmapBody(sc)}<div class="foot">Generated by NetDoctor</div></body></html>`;
}

function renderNmap(res, keepCves) {
  const up = res.hosts.filter(h => h.state === "up");
  const cpeN = new Set(up.flatMap(h => h.ports.filter(p => p.state === "open").flatMap(p => (p.cpe || []).map(cpeKey).filter(Boolean)))).size;
  const looked = up.some(h => h.ports.some(p => portCves(p).length));
  const anyPorts = res.hosts.some(h => h.ports.length || h.extraports.length);
  let html = `<div class="scan-sum">
    <span class="chip good">${res.up ?? up.length} up</span>
    <span class="chip">${res.total ?? res.hosts.length} scanned</span>
    <span class="chip">${res.hosts.reduce((n, h) => n + h.ports.filter(p => p.state === "open").length, 0)} open ports</span>
    ${res.elapsed ? `<span class="chip">${esc(res.elapsed)}s</span>` : ""}
  </div>`;
  if (cpeN) html += `<div class="cve-bar"><span>${cpeN} service version(s) detected.</span><span class="muted small">CVEs are matched by version; Linux distros often backport fixes, so treat matches as leads, not proof.</span><span class="spacer" style="flex:1"></span><button class="btn small primary" id="cve-btn">${looked ? "Refresh CVEs" : "Look up CVEs"}</button></div>`;
  else if (up.some(h => h.ports.some(p => p.state === "open"))) html += `<div class="cve-bar muted small">Tip: enable <b>Service versions (-sV)</b> to look up known vulnerabilities (CVEs) for the services found.</div>`;
  if (!up.length) {
    html += `<div class="empty">No hosts responded. If you know the host is up, it's probably blocking ping. Try enabling <b>-Pn</b>.</div>`;
  } else if (!anyPorts) {
    html += `<div class="host"><table class="sweep-table"><tr><th>IP</th><th>Hostname</th><th>MAC</th><th>Vendor</th><th>Reason</th></tr>
      ${up.map(h => `<tr><td>${esc(h.ip)}</td><td>${esc(h.hostnames.join(", ") || "—")}</td><td class="mono">${esc(h.mac || "—")}</td><td>${esc(h.vendor || "—")}</td><td class="muted">${esc(h.reason)}</td></tr>`).join("")}
    </table></div>`;
  } else {
    html += up.map(renderHost).join("");
  }
  $("#nmap-results").innerHTML = html;
  const cb = $("#cve-btn"); if (cb) cb.onclick = () => lookupCves(cb);
}

function renderHost(h) {
  const meta = [h.hostnames.join(", "), h.mac && `${h.mac}${h.vendor ? " (" + h.vendor + ")" : ""}`].filter(Boolean).join(" · ");
  const extras = h.extraports.map(e => `${e.count} ${e.state}`).join(", ");
  let html = `<div class="host"><div class="host-head">
      <span class="ip">${esc(h.ip)}</span><span class="meta">${esc(meta)}</span>
      <span class="state ${esc(h.state)}">${esc(h.state)}${h.reason ? " · " + esc(h.reason) : ""}</span></div>`;
  if (h.os.length) html += `<div class="host-extra"><b>OS guess:</b> ${h.os.map(o => `${esc(o.name)} (${esc(o.accuracy)}%)`).join(" · ")}</div>`;
  if (h.ports.length) {
    html += `<table><tr><th>Port</th><th>State</th><th>Service</th><th>Version</th><th>Notes</th></tr>` +
      h.ports.map(p => {
        const note = p.state === "open" && PORT_NOTES[p.port] ? `<span class="risk">${esc(PORT_NOTES[p.port])}</span>` : "";
        const scripts = p.scripts.map(s => `<div class="small muted">${esc(s.id)}</div><pre class="script-out">${esc(s.output)}</pre>`).join("");
        return `<tr><td class="mono">${p.port}/${esc(p.proto)}</td><td class="st-${esc(p.state)}">${esc(p.state)}</td>
          <td>${esc((p.tunnel ? p.tunnel + "/" : "") + p.service)}</td><td>${esc(p.version)}${scripts}${cveHtml(p)}</td><td>${note}</td></tr>`;
      }).join("") + `</table>`;
  }
  if (extras) html += `<div class="host-extra">Not shown: ${esc(extras)} ports</div>`;
  if (h.hostscripts.length) html += `<div class="host-extra">${h.hostscripts.map(s => `<div class="small">${esc(s.id)}</div><pre class="script-out">${esc(s.output)}</pre>`).join("")}</div>`;
  if (h.trace.length) html += `<div class="host-extra"><b>Trace:</b> ${h.trace.map(t => `${esc(t.ttl)}. ${esc(t.ip)}${t.rtt ? " (" + esc(t.rtt) + " ms)" : ""}`).join(" → ")}</div>`;
  return html + `</div>`;
}

function renderHistory() {
  if (nmapHistory.length < 2) { $("#nmap-history").innerHTML = ""; return; }
  $("#nmap-history").innerHTML = `<h4>This session's scans</h4>` + nmapHistory.map((h, i) =>
    `<div class="hist-item" data-i="${i}"><span>${h.when.toLocaleTimeString()}</span><span>${esc(h.cmd)}</span><span class="spacer"></span><span>${h.result.up ?? "?"} up</span></div>`).join("");
  $$(".hist-item").forEach(el => el.onclick = () => {
    const h = nmapHistory[+el.dataset.i];
    renderNmap(h.result); $("#nmap-raw").textContent = h.raw; currentScan = h;
    $("#nmap-xml").dataset.job = h.job; $("#nmap-xml").classList.remove("hidden"); $("#nmap-html").classList.remove("hidden");
    $(".sub-btn[data-sub=results]").click();
  });
}

// ---------------------------------------------------------------- intel: IOC checker + settings
const ST_RANK = { malicious: 5, suspicious: 4, error: 1, info: 2, clean: 3, unknown: 0, skipped: 0 };
let IOC_JOB = null;
async function loadSettings() {
  const s = await api("/api/settings");
  for (const k of Object.keys(s.names)) { const el = $("#key-" + k); if (el) { el.value = ""; el.placeholder = s.keys[k] ? "saved ✓ (type to replace, or clear and save to remove)" : "not set"; } }
  const have = Object.entries(s.keys).filter(([, v]) => v).map(([k]) => s.names[k].split(" (")[0]);
  $("#ioc-keys").innerHTML = have.filter(x => x !== "GitHub token").length ? "Using: " + esc(have.filter(x => x !== "GitHub token").join(", ")) + " + DNS blocklists" : `No API keys yet, so only DNS blocklists are checked. <a href="#settings" class="goto" data-goto="settings">Add free keys in Settings</a>.`;
  window.__dataDir = s.data_dir;
  return s;
}
$("#key-save").onclick = async () => {
  const keys = {};
  for (const k of ["virustotal", "abuseipdb", "abusech", "nvd"]) { const v = $("#key-" + k).value; if (v !== "") keys[k] = v; }
  try { await api("/api/settings", { keys }); await loadSettings(); toast("Keys saved"); } catch (e) { toast(e.message); }
};
$$("#settings input").forEach(inp => inp.addEventListener("keydown", e => { if (e.key === "Enter") $("#key-save").click(); }));
$("#ioc-run").onclick = async () => {
  const out = $("#ioc-out"); out.innerHTML = "";
  $("#ioc-run").disabled = true; $("#ioc-stop").disabled = false;
  const cards = {};
  const verdict = c => { const sts = c.sources.map(x => x.status); const w = sts.sort((a, b) => (ST_RANK[b] ?? 0) - (ST_RANK[a] ?? 0))[0] || "pending";
    c.el.className = "ioc " + (w === "malicious" || w === "suspicious" ? w : ""); $(".verdict-chip", c.el).className = "st verdict-chip " + w; $(".verdict-chip", c.el).textContent = w === "clean" ? "no hits" : w; };
  try {
    await stream("/api/ioc", { text: $("#ioc-in").value }, ev => {
      if (ev.type === "start") IOC_JOB = ev.job;
      else if (ev.type === "ioc") {
        const el = document.createElement("div"); el.className = "ioc";
        el.innerHTML = `<div class="ioc-head"><code>${esc(ev.value)}</code><span class="tag">${esc(ev.kind || "?")}</span><span class="st verdict-chip pending">checking…</span></div><table></table>`;
        out.appendChild(el); cards[ev.value] = { el, sources: [] };
      } else if (ev.type === "source") {
        const c = cards[ev.value]; if (!c) return;
        c.sources.push(ev);
        const tr = document.createElement("tr");
        tr.innerHTML = `<td style="width:110px"><span class="st ${esc(ev.status)}">${esc(ev.status)}</span></td><td style="width:140px"><b>${esc(ev.source)}</b></td>
          <td>${esc(ev.summary)}${(ev.details || []).map(d => `<div class="det">${esc(d)}</div>`).join("")}</td>
          <td style="width:60px">${ev.link ? `<a href="${esc(ev.link)}" target="_blank" rel="noopener">open ↗</a>` : ""}</td>`;
        $("table", c.el).appendChild(tr); verdict(c);
      }
    });
  } catch (e) { out.innerHTML = `<div class="note err">${esc(e.message)}</div>`; }
  IOC_JOB = null; $("#ioc-run").disabled = false; $("#ioc-stop").disabled = true;
};
$("#ioc-stop").onclick = () => IOC_JOB && api("/api/stop", { job: IOC_JOB });
$$(".tab-btn").forEach(b => b.addEventListener("click", () => { if (b.dataset.tab === "intel") loadSettings().catch(() => {}); if (b.dataset.tab === "settings") loadSettingsPage(); }));

// ---- CVE lookup for nmap results
const CVES = {};
function cpeKey(c) {   // mirrors server-side cpe23()
  if (!c) return null; let p;
  if (c.startsWith("cpe:2.3:")) p = c.split(":").slice(2); else if (c.startsWith("cpe:/")) p = c.slice(5).split(":"); else return null;
  if (p.length < 4 || !p[3] || p[3] === "*" || p[3] === "-") return null;
  return "cpe:2.3:" + p.slice(0, 4).map(x => x.toLowerCase()).join(":");
}
function portCves(p) {
  return (p.cpe || []).map(cpeKey).filter(k => k && CVES[k]).map(k => CVES[k]);
}
function cveHtml(p, light = false) {
  const rs = portCves(p); if (!rs.length) return "";
  return rs.map(r => {
    if (r.error) return `<div class="cve-list muted">CVE lookup failed: ${esc(r.error)}</div>`;
    if (!r.total) return `<div class="cve-list muted">No known CVEs for ${esc(r.cpe.split(":").slice(3).join(" "))}</div>`;
    return `<div class="cve-list"><b>${r.total} known CVE${r.total > 1 ? "s" : ""}</b> for ${esc(r.cpe.split(":").slice(3).join(" "))} · max CVSS ${r.max}${r.kev ? ` · <span class="badge kev">${r.kev} ACTIVELY EXPLOITED</span>` : ""}
      ${r.cves.slice(0, 5).map(c => `<div><a href="https://nvd.nist.gov/vuln/detail/${esc(c.id)}" target="_blank" rel="noopener">${esc(c.id)}</a><span class="sev ${esc(c.sev || "")}">${c.score ?? "?"}</span>${c.kev ? '<span class="badge kev">KEV</span> ' : ""}<span class="${light ? "" : "muted"}">${esc(c.desc.slice(0, 140))}</span></div>`).join("")}
      ${r.total > 5 ? `<div class="muted">+${r.total - 5} more on NVD</div>` : ""}</div>`;
  }).join("");
}
async function lookupCves(btn) {
  const cpes = [...new Set((currentScan?.result.hosts || []).flatMap(h => h.ports.filter(p => p.state === "open").flatMap(p => p.cpe || [])))];
  btn.disabled = true;
  try {
    await stream("/api/cve", { cpes }, ev => {
      if (ev.type === "progress") btn.textContent = `Looking up ${ev.i}/${ev.n}: ${ev.cpe.split(":").slice(3).join(" ")}…`;
      else if (ev.type === "cve") { CVES[ev.cpe] = ev; renderNmap(currentScan.result, true); }
    });
  } catch (e) { toast(e.message); }
  renderNmap(currentScan.result, true);
}

// ---------------------------------------------------------------- history, compare, schedule
const RANK = { pass: 0, info: 0, skip: 0, warn: 1, fail: 2 };
const checkName = id => (ALLCHECKS.find(c => c.id === id) || {}).name || id;
function slimResults(results) {
  const o = {}; for (const [id, r] of Object.entries(results)) o[id] = { status: r.status, summary: r.summary, data: r.data || {}, fixes: r.fixes || [], details: (r.details || "").slice(0, 3000) };
  return o;
}
function diffChecks(a, b) {
  const ids = [...new Set([...Object.keys(a || {}), ...Object.keys(b || {})])];
  const out = { worse: [], better: [], changed: [], text: [], same: 0 };
  for (const id of ids) {
    const o = (a || {})[id], n = (b || {})[id];
    if (!o || !n) { out.changed.push({ id, o, n }); continue; }
    if (o.status !== n.status) (RANK[n.status] > RANK[o.status] ? out.worse : RANK[n.status] < RANK[o.status] ? out.better : out.changed).push({ id, o, n });
    else if (o.summary !== n.summary) out.text.push({ id, o, n });
    else out.same++;
  }
  return out;
}
function chgRow(x, cls) {
  return `<div class="chg"><span class="arrow ${cls}">${esc((x.o?.status || "—").toUpperCase())} → ${esc((x.n?.status || "—").toUpperCase())}</span><b>${esc(checkName(x.id))}</b><span class="muted">${esc(x.n?.summary || "")}</span></div>`;
}
function diffHtml(d, oldTs) {
  if (!d.worse.length && !d.better.length && !d.changed.length) return `<span class="muted">No status changes since ${new Date(oldTs * 1000).toLocaleString()} (${d.same + d.text.length} checks unchanged).</span>`;
  return `<div><b>Since ${new Date(oldTs * 1000).toLocaleString()}:</b>${d.worse.length ? ` <span class="w">${d.worse.length} got worse</span>` : ""}${d.better.length ? ` <span class="b">${d.better.length} improved</span>` : ""}</div>` +
    d.worse.map(x => chgRow(x, "w")).join("") + d.better.map(x => chgRow(x, "b")).join("") + d.changed.map(x => chgRow(x, "")).join("") +
    (d.text.length ? `<details><summary>${d.text.length} check(s) with same status but different details</summary>${d.text.map(x => chgRow(x, "")).join("")}</details>` : "");
}
async function saveRun(kind, payload) {
  try { return await api("/api/history/save", { kind, payload }); } catch (e) { console.warn("history save failed", e); }
}
async function afterSuiteRun(S) {
  const kind = S.title.toLowerCase(), payload = slimResults(S.results);
  const box = $({ network: "#net-changes", health: "#health-changes", security: "#sec-changes" }[kind]);
  try {
    const prev = (await api("/api/history?kind=" + kind))[0];
    if (prev) { const old = await api("/api/history/get?id=" + prev.id); box.innerHTML = diffHtml(diffChecks(old.payload, payload), old.ts); box.classList.remove("hidden"); }
  } catch {}
  await saveRun(kind, payload);
}

function diffNmap(a, b) {
  const host = r => Object.fromEntries((r?.hosts || []).filter(h => h.state === "up").map(h => [h.ip, h]));
  const A = host(a), B = host(b), lines = [];
  for (const ip of Object.keys(B)) if (!A[ip]) lines.push(["w", `New host ${ip} ${(B[ip].hostnames || []).join(", ")}`]);
  for (const ip of Object.keys(A)) if (!B[ip]) lines.push(["", `Host ${ip} no longer up`]);
  for (const ip of Object.keys(B)) if (A[ip]) {
    const po = Object.fromEntries(A[ip].ports.filter(p => p.state === "open").map(p => [p.port + "/" + p.proto, p]));
    const pn = Object.fromEntries(B[ip].ports.filter(p => p.state === "open").map(p => [p.port + "/" + p.proto, p]));
    for (const k of Object.keys(pn)) if (!po[k]) lines.push(["w", `${ip}: port ${k} (${pn[k].service}) newly OPEN`]);
    for (const k of Object.keys(po)) if (!pn[k]) lines.push(["b", `${ip}: port ${k} (${po[k].service}) now closed`]);
    for (const k of Object.keys(pn)) if (po[k] && po[k].version !== pn[k].version && pn[k].version) lines.push(["", `${ip}: ${k} version ${po[k].version || "?"} → ${pn[k].version}`]);
  }
  return lines.length ? lines.map(([c, t]) => `<div class="chg"><span class="${c === "w" ? "w" : c === "b" ? "b" : ""}">${c === "w" ? "▲" : c === "b" ? "▼" : "•"}</span>${esc(t)}</div>`).join("") : `<span class="muted">No differences in hosts or open ports.</span>`;
}
function statsText(e) {
  const s = e.stats || {};
  if (["network", "health", "security", "device"].includes(e.kind)) return ["fail", "warn", "pass"].filter(k => s[k]).map(k => `<span class="st ${k === "pass" ? "clean" : k === "fail" ? "malicious" : "suspicious"}">${s[k]} ${k}</span>`).join(" ");
  if (e.kind === "nmap") return `${s.up ?? "?"} up · ${s.open ?? "?"} open ports <span class="muted mono">${esc(s.cmd || "")}</span>`;
  if (e.kind === "speed") return `${s.down ?? "?"} ↓ / ${s.up ?? "?"} ↑ Mbps · ${s.idle_ms ?? "?"} ms · ${esc(s.grade || "")}`;
  return "";
}
let H_SEL = [];
const KIND_LBL = { network: "Network", health: "Device health", security: "Security", device: "Device (older)", nmap: "Nmap", speed: "Speed" };
async function histLoad() {
  const list = await api("/api/history" + ($("#h-kind").value ? "?kind=" + $("#h-kind").value : ""));
  H_SEL = H_SEL.filter(id => list.some(e => e.id === id));
  $("#h-cmp").disabled = !(H_SEL.length === 2 && new Set(list.filter(e => H_SEL.includes(e.id)).map(e => e.kind)).size === 1);
  $("#h-list").innerHTML = !list.length ? `<div class="empty" style="border:0">Nothing saved yet: run a diagnosis, scan or speed test.</div>` :
    `<table><tr><th></th><th>When</th><th>Kind</th><th>Result</th><th></th></tr>${list.slice(0, 200).map(e =>
      `<tr data-id="${esc(e.id)}" class="${H_SEL.includes(e.id) ? "sel" : ""}"><td><input type="checkbox" ${H_SEL.includes(e.id) ? "checked" : ""}></td>
       <td class="mono">${new Date(e.ts * 1000).toLocaleString()}</td><td>${esc(KIND_LBL[e.kind] || e.kind)}${e.scheduled ? ' <span class="tag">scheduled</span>' : ""}</td><td>${statsText(e)}</td>
       <td><button class="linkbtn h-view">view</button><button class="linkbtn h-del">delete</button></td></tr>`).join("")}</table>`;
  $$("#h-list tr[data-id]").forEach(tr => {
    const id = tr.dataset.id;
    $("input", tr).onchange = e => { H_SEL = e.target.checked ? [...H_SEL, id].slice(-2) : H_SEL.filter(x => x !== id); histLoad(); };
    $(".h-view", tr).onclick = () => histView(id);
    $(".h-del", tr).onclick = async () => { await api("/api/history/delete", { id }); H_SEL = H_SEL.filter(x => x !== id); histLoad(); };
  });
}
async function histView(id) {
  const e = await api("/api/history/get?id=" + id);
  let body = "";
  if (["network", "health", "security", "device"].includes(e.kind))
    body = `<table><tr><th>Status</th><th>Check</th><th>Result</th></tr>${Object.entries(e.payload).map(([cid, r]) =>
      `<tr><td><span class="pill ${esc(r.status)}">${esc(r.status.toUpperCase())}</span></td><td><b>${esc(checkName(cid))}</b></td><td>${esc(r.summary)}${r.details ? `<details><summary>Raw output</summary><pre class="console" style="min-height:0">${esc(r.details)}</pre></details>` : ""}</td></tr>`).join("")}</table>`;
  else if (e.kind === "nmap") { body = `<div class="panel" style="padding:12px">${nmapBody({ cmd: e.payload.cmd, result: e.payload.result, when: new Date(e.ts * 1000) })}</div>`; }
  else if (e.kind === "speed") { const r = e.payload; body = `<div class="panel" style="padding:12px">↓ <b>${fmtMbps(r.down)}</b> Mbps · ↑ <b>${fmtMbps(r.up)}</b> Mbps · idle ${r.idle_ms} ms · busy ${Math.max(r.loaded_down_ms || 0, r.loaded_up_ms || 0)} ms · bufferbloat <b>${esc(r.grade)}</b> · ${esc([r.isp, r.colo].filter(Boolean).join(", "))}</div>`; }
  $("#h-view").innerHTML = `<div class="hv-head"><h3>${esc(e.kind)} · ${new Date(e.ts * 1000).toLocaleString()}</h3>${e.scheduled ? '<span class="tag">scheduled</span>' : ""}<span class="spacer" style="flex:1"></span><button class="btn small" onclick="document.getElementById('h-view').innerHTML=''">Close</button></div>${body}`;
  $("#h-view").scrollIntoView({ behavior: "smooth" });
}
$("#h-kind").onchange = () => { H_SEL = []; histLoad(); };
$("#h-cmp").onclick = async () => {
  const [a, b] = (await Promise.all(H_SEL.map(id => api("/api/history/get?id=" + id)))).sort((x, y) => x.ts - y.ts);
  let body;
  if (["network", "health", "security", "device"].includes(a.kind)) body = diffHtml(diffChecks(a.payload, b.payload), a.ts);
  else if (a.kind === "nmap") body = diffNmap(a.payload.result, b.payload.result);
  else { const d = (k) => { const x = (b.payload[k] || 0) - (a.payload[k] || 0); return `${x >= 0 ? "+" : ""}${Math.round(x * 10) / 10}`; };
    body = `Download ${fmtMbps(a.payload.down)} → <b>${fmtMbps(b.payload.down)}</b> Mbps (${d("down")}) · Upload ${fmtMbps(a.payload.up)} → <b>${fmtMbps(b.payload.up)}</b> (${d("up")}) · Idle latency ${a.payload.idle_ms} → <b>${b.payload.idle_ms}</b> ms · Bufferbloat ${esc(a.payload.grade)} → <b>${esc(b.payload.grade)}</b>`; }
  $("#h-view").innerHTML = `<div class="hv-head"><h3>Compare ${esc(a.kind)}: ${new Date(a.ts * 1000).toLocaleString()} → ${new Date(b.ts * 1000).toLocaleString()}</h3><span class="spacer" style="flex:1"></span><button class="btn small" onclick="document.getElementById('h-view').innerHTML=''">Close</button></div><div class="panel changes" style="margin:0">${body}</div>`;
};

// ---- schedule + notifications
let SC_EV = null;
function scRender(v) {
  const c = v.cfg;
  $("#sc-on").checked = c.enabled; $("#sc-int").value = String(c.interval_min); $("#sc-desk").checked = c.notify_desktop;
  $("#sc-net").checked = c.suites.includes("network"); $("#sc-health").checked = c.suites.includes("health"); $("#sc-sec").checked = c.suites.includes("security");
  const last = v.last[0];
  $("#sc-status").innerHTML = (v.running ? "● Running scheduled checks now… " : c.enabled ? `Next run ${v.next_run ? new Date(v.next_run * 1000).toLocaleTimeString() : "soon"}. ` : "Off. ") +
    (last ? `Last run ${new Date(last.ts * 1000).toLocaleString()} (${last.suite}): ${last.worse.length ? `<span class="k-local">${last.worse.length} new problem(s): ${esc(last.worse.map(w => w.name).join(", "))}</span>` : "no new problems"}.` : "") +
    " Runs only while NetDoctor is running.";
}
async function scPoll() {
  try {
    const v = await api("/api/schedule?since=" + (SC_EV ?? 0));
    if (SC_EV !== null) for (const e of v.events) {
      toast(e.title);
      try { if ("Notification" in window && Notification.permission === "granted") new Notification(e.title, { body: e.body }); } catch {}
    }
    SC_EV = v.ev_id;
    if ($("#tab-history").classList.contains("active")) scRender(v);
    return v;
  } catch {}
}
async function scSave() {
  const suites = [$("#sc-net").checked && "network", $("#sc-health").checked && "health", $("#sc-sec").checked && "security"].filter(Boolean);
  try {
    if ($("#sc-on").checked && "Notification" in window && Notification.permission === "default") Notification.requestPermission();
    scRender(await api("/api/schedule", { enabled: $("#sc-on").checked, interval_min: +$("#sc-int").value, suites, notify_desktop: $("#sc-desk").checked }));
  } catch (e) { toast(e.message); scPoll().then(v => v && scRender(v)); }
}
["#sc-on", "#sc-int", "#sc-net", "#sc-health", "#sc-sec", "#sc-desk"].forEach(x => $(x).onchange = scSave);
$("#sc-run").onclick = async () => {
  const suites = [$("#sc-net").checked && "network", $("#sc-health").checked && "health", $("#sc-sec").checked && "security"].filter(Boolean);
  try { await api("/api/schedule/run", { suites }); toast("Started"); setTimeout(() => scPoll().then(v => v && scRender(v)), 800); } catch (e) { toast(e.message); }
};
setInterval(scPoll, 20000);
$$(".tab-btn").forEach(b => b.addEventListener("click", () => { if (b.dataset.tab === "history") { histLoad(); scPoll().then(v => v && scRender(v)); } }));

// ---------------------------------------------------------------- self-update
const MODE_TXT = { git: "git checkout: updates with git pull", source: "source files: downloads the latest code from GitHub", exe: "standalone build: downloads the latest release from GitHub" };
function updRender(r, info) {
  const cur = r?.current || info?.current || {};
  const mode = r?.mode || info?.mode;
  $("#upd-info").innerHTML = `Version ${esc(INFO.version)}${cur.build ? " · build " + esc(cur.build) : ""}${cur.sha ? ` · <code>${esc(cur.sha.slice(0, 7))}</code>` : ""} · ${esc(MODE_TXT[mode] || mode || "")} · repo <code>${esc(r?.repo || info?.repo || "")}</code>`;
  if (!r) return;
  const msgs = [];
  if (r.error) msgs.push(["err", r.error]);
  else if (r.available) msgs.push(["ok", `A newer version is available${r.latest?.build ? " (build " + r.latest.build + ")" : ""}.`]);
  else msgs.push(["", "You're on the latest version."]);
  if (r.warning) msgs.push(["", r.warning]);
  $("#upd-status").innerHTML = msgs.map(([c, t]) => `<div class="note ${c}">${esc(t)}</div>`).join("");
  $("#upd-changes").innerHTML = r.available && r.changes?.length ? `<b>What's new:</b>` + r.changes.map(l => { const m = l.match(/^([0-9a-f]{7}) (.*)$/); return `<div class="c">${m ? `<code>${m[1]}</code>${esc(m[2])}` : esc(l)}</div>`; }).join("") : "";
  $("#upd-apply").disabled = !r.available;
  $("#upd-btn").classList.toggle("has", !!r.available);
  $("#upd-btn").title = r.available ? "A new version is available" : "Check for a newer version";
}
async function updCheck(force) {
  $("#upd-check").disabled = true; $("#upd-check").textContent = "Checking…";
  let r; try { r = await api("/api/update/check", { force }); } catch (e) { r = { error: e.message }; }
  $("#upd-check").disabled = false; $("#upd-check").textContent = "Check now";
  updRender(r); return r;
}
async function updOpen() {
  $("#upd-modal").classList.remove("hidden");
  const info = await api("/api/update/info").catch(() => ({}));
  updRender(info.cached, info);
  if (!info.cached) updCheck(false);
}
async function waitForRestart() {
  const t0 = Date.now();
  while (Date.now() - t0 < 60000) {
    await new Promise(r => setTimeout(r, 1000));
    try {
      const html = await (await fetch("/", { cache: "no-store" })).text();
      const tok = (html.match(/ND_TOKEN = "([^"]+)"/) || [])[1];
      if (tok && tok !== TOKEN) { location.reload(); return; }
    } catch {}
  }
  $("#upd-status").innerHTML = `<div class="note err">NetDoctor didn't come back after 60 s. Start it again manually.</div>`;
}
async function loadSettingsPage() {
  try {
    await loadSettings();
    const info = await api("/api/update/info");
    $("#upd-repo").value = info.repo || ""; $("#upd-token").value = ""; $("#upd-token").placeholder = info.has_token ? "saved ✓ (type to replace)" : "not set";
    const cur = info.current || {};
    const row = (k, v) => `<div>${k}</div><div>${v}</div>`;
    $("#about").innerHTML = row("Version", esc(info.version) + (cur.build ? " · build " + esc(cur.build) : "") + (cur.sha ? ` · <code>${esc(cur.sha.slice(0, 7))}</code>` : "")) +
      row("Installed as", esc(MODE_TXT[info.mode] || info.mode)) + row("Computer", esc(INFO.hostname) + " · " + esc(INFO.os)) +
      row("Admin rights", INFO.admin ? "yes" : "no: some checks are limited") + row("nmap", INFO.nmap ? esc(INFO.nmap) : "not installed") +
      row("Data folder", `<code>${esc(window.__dataDir || "")}</code>`);
  } catch (e) { toast(e.message); }
}
$("#set-upd-check").onclick = updOpen;
$("#upd-btn").onclick = updOpen;
$("#upd-close").onclick = () => $("#upd-modal").classList.add("hidden");
$("#upd-modal").onclick = e => { if (e.target.id === "upd-modal") $("#upd-modal").classList.add("hidden"); };
$("#upd-check").onclick = () => updCheck(true);
$("#upd-save").onclick = async () => {
  const body = { repo: $("#upd-repo").value.trim() }; if ($("#upd-token").value) body.token = $("#upd-token").value;
  try { await api("/api/update/config", body); toast("Saved"); await loadSettingsPage(); api("/api/update/check", { force: true }).then(updRender).catch(() => {}); } catch (e) { toast(e.message); }
};
$("#upd-apply").onclick = async () => {
  const log = $("#upd-log"); log.textContent = ""; log.classList.remove("hidden");
  $("#upd-apply").disabled = true; $("#upd-check").disabled = true;
  let restarting = false;
  try {
    await stream("/api/update/apply", {}, ev => {
      if (ev.type === "line") consoleAppend(log, ev.text);
      else if (ev.type === "restart") restarting = true;
      else if (ev.type === "error") consoleAppend(log, "Error: " + ev.error, "err-line");
    });
  } catch (e) { consoleAppend(log, "Error: " + e.message, "err-line"); }
  if (restarting) { $("#upd-status").innerHTML = `<div class="note ok">Updated. Restarting, and this page reloads by itself…</div>`; waitForRestart(); }
  else { $("#upd-apply").disabled = false; $("#upd-check").disabled = false; }
};

// ---------------------------------------------------------------- overview dashboard
function ago(ts) {
  const s = (Date.now() / 1000) - ts;
  return s < 90 ? "just now" : s < 3600 ? Math.round(s / 60) + " min ago" : s < 86400 ? Math.round(s / 3600) + " h ago" : Math.round(s / 86400) + " days ago";
}
async function suiteSnapshot(kind) {
  const S = SUITES[kind];
  if (S.checks.some(c => S.results[c.id])) return { results: S.results, ts: (S.lastRun?.getTime() || Date.now()) / 1000, live: true };
  try {
    const last = (await api("/api/history?kind=" + kind))[0];
    if (last) { const e = await api("/api/history/get?id=" + last.id); return { results: e.payload, ts: e.ts }; }
  } catch {}
  return null;
}
function suiteCard(kind, title, tab, snap, extra = "") {
  if (!snap) return `<div class="hcard" data-go="${tab}"><div class="ht"><span>${title}</span></div><div class="hv muted">Not checked yet</div><div class="hs">Run a full check-up, or open this section.</div></div>`;
  const S = SUITES[kind], pseudo = { checks: S.checks, results: snap.results };
  const [cls, , vt] = S.verdict(pseudo);
  const probs = S.checks.map(c => ({ c, r: snap.results[c.id] })).filter(x => x.r && (x.r.status === "fail" || x.r.status === "warn"))
    .sort((a, b) => (b.r.status === "fail") - (a.r.status === "fail"));
  return `<div class="hcard ${cls}" data-go="${tab}"><div class="ht"><span>${title}</span>${extra}</div><div class="hv">${esc(vt)}</div>
    ${probs.length ? `<ul class="hl">${probs.slice(0, 4).map(x => `<li class="${x.r.status === "fail" ? "f" : "w"}"><b>${esc(x.c.name)}</b>: <span class="muted">${esc(x.r.summary.length > 95 ? x.r.summary.slice(0, 92).replace(/\s+\S*$/, "") + "…" : x.r.summary)}</span></li>`).join("")}${probs.length > 4 ? `<li class="muted">+${probs.length - 4} more</li>` : ""}</ul>` : `<div class="hs">All ${Object.keys(snap.results).length} checks passed or are informational.</div>`}
    <div class="when">${snap.live ? "This session" : "Last run"} · ${ago(snap.ts)}</div></div>`;
}
async function renderHome() {
  const [net, health, sec, speeds, lan, sched, upd] = await Promise.all([
    suiteSnapshot("network"), suiteSnapshot("health"), suiteSnapshot("security"),
    api("/api/speed/history").catch(() => []), api("/api/lan/inventory").catch(() => ({})), api("/api/schedule").catch(() => null), api("/api/update/info").catch(() => null)]);
  const cards = [];
  cards.push(suiteCard("network", "Network", "diag", net));
  cards.push(suiteCard("health", "Device health", "health", health));
  const sc = sec ? secScore({ checks: SEC.checks, results: sec.results }) : null;
  cards.push(suiteCard("security", "Security", "security", sec, sc != null ? `<span>score ${sc}/100</span>` : ""));
  const sp = speeds[speeds.length - 1];
  cards.push(sp ? `<div class="hcard ${["A+", "A", "B"].includes(sp.grade) ? "pass" : "warn"}" data-go="speed"><div class="ht"><span>Speed</span><span>bufferbloat ${esc(sp.grade)}</span></div>
      <div class="hv">↓ ${fmtMbps(sp.down)} · ↑ ${fmtMbps(sp.up)} Mbps</div><div class="hs">Latency ${sp.idle_ms} ms idle, ${Math.max(sp.loaded_down_ms || 0, sp.loaded_up_ms || 0) || "?"} ms busy${sp.isp ? " · " + esc(sp.isp) : ""}</div>
      <div class="when">${ago(sp.ts)}${speeds.length > 1 ? ` · previous: ↓ ${fmtMbps(speeds[speeds.length - 2].down)}` : ""}</div></div>`
    : `<div class="hcard" data-go="speed"><div class="ht"><span>Speed</span></div><div class="hv muted">No speed test yet</div><div class="hs">About 25 seconds.</div></div>`);
  const outN = MON.incidents.filter(i => i.kind !== "dns").length;
  cards.push(`<div class="hcard ${MON.running ? (MON.incidents.length ? "warn" : "pass") : ""}" data-go="monitor"><div class="ht"><span>Live monitor</span><span>${MON.running ? "● running" : ""}</span></div>
    <div class="hv${MON.started ? "" : " muted"}">${MON.started ? (MON.incidents.length ? `${MON.incidents.length} incident${MON.incidents.length > 1 ? "s" : ""}` : "No drops") : "Not running"}</div>
    <div class="hs">${MON.started ? `${outN} outage(s), ${MON.incidents.length - outN} DNS failure(s) over ${fmtDur((MON.running ? MON.now : MON.stopped || MON.now) - MON.started)}` : "Leave it running to catch problems that only happen now and then."}</div></div>`);
  const devs = lan.devices || [];
  const on = devs.filter(d => d.online).length, nw = devs.filter(d => d.new).length;
  cards.push(`<div class="hcard ${!lan.netid ? "" : nw ? "warn" : "pass"}" data-go="lan"><div class="ht"><span>LAN devices</span><span>${esc(lan.subnet || "")}</span></div>
    <div class="hv${lan.netid ? "" : " muted"}">${lan.netid ? `${on} online${nw ? ` · ${nw} new` : ""}` : "Not scanned yet"}</div>
    <div class="hs">${lan.netid ? `${devs.length} known device(s)${nw ? ", and unknown newcomers are flagged" : ""}` : "Find every device on your network and get alerts for new ones."}</div>
    ${lan.last_scan ? `<div class="when">${ago(lan.last_scan)}</div>` : ""}</div>`);
  if (sched) {
    const c = sched.cfg, last = sched.last[0];
    cards.push(`<div class="hcard ${c.enabled ? "info" : ""}" data-go="history"><div class="ht"><span>Scheduled checks</span></div>
      <div class="hv${c.enabled ? "" : " muted"}">${c.enabled ? `Every ${c.interval_min >= 60 ? c.interval_min / 60 + " h" : c.interval_min + " min"}` : "Off"}</div>
      <div class="hs">${c.enabled ? esc(c.suites.map(x => KIND_LBL[x] || x).join(", ")) + (sched.next_run ? " · next " + new Date(sched.next_run * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "") : "Check in the background and get notified when something breaks."}</div>
      ${last ? `<div class="when">Last: ${ago(last.ts)} · ${last.worse.length ? last.worse.length + " new problem(s)" : "no new problems"}</div>` : ""}</div>`);
  }
  const updAvail = $("#upd-btn").classList.contains("has");
  cards.push(`<div class="hcard ${updAvail ? "info" : ""}" data-go="settings"><div class="ht"><span>NetDoctor</span><span>${upd ? esc(upd.mode) : ""}</span></div>
    <div class="hv">${updAvail ? "Update available" : "Version " + esc(INFO.version || "")}</div>
    <div class="hs">${INFO.admin ? "Running as admin" : "Not running as admin, so some checks are limited"} · nmap ${INFO.nmap ? esc(INFO.nmap) : "not installed"}</div></div>`);
  $("#home-cards").innerHTML = cards.join("");
  $$("#home-cards .hcard").forEach(c => c.onclick = () => gotoTab(c.dataset.go));
}
$("#home-run").onclick = async () => {
  const b = $("#home-run"); b.disabled = true;
  for (const [S, lbl] of [[NET, "network"], [HEALTH, "device health"], [SEC, "security"]]) {
    if (S.running) continue;
    b.textContent = `Checking ${lbl}…`;
    await S.runAll();
    renderHome();
  }
  b.disabled = false; b.textContent = "Run full check-up";
};
$$(".tab-btn").forEach(b => b.addEventListener("click", () => { if (b.dataset.tab === "home") renderHome(); }));

// ---------------------------------------------------------------- support bundle
function suiteSection(S, title, anchor) {
  const done = S.checks.some(c => S.results[c.id]);
  if (!done) return `<h2 id="${anchor}">${title}</h2><p>Not run.</p>`;
  const [cls, , vt, vx] = S.verdict(S);
  const facts = S.facts(S).filter(f => f[1] != null && f[1] !== "");
  let h = `<h2 id="${anchor}">${title}</h2><div class="verdict ${cls}"><b>${esc(vt)}</b>${esc(vx)}</div>`;
  if (facts.length) h += `<div class="facts">${facts.map(([k, v]) => `<div><span>${esc(k)}</span>${esc(v)}</div>`).join("")}</div>`;
  for (const g of S.groups) {
    if (S.groups.length > 1) h += `<h3>${({ security: "This computer", netsec: "Network & router" })[g] || g}</h3>`;
    h += `<table><tr><th style="width:60px">Status</th><th style="width:220px">Check</th><th>Result</th></tr>`;
    for (const c of S.checks.filter(c => c.group === g)) {
      const r = S.results[c.id];
      if (!r) { h += `<tr><td><span class="pill skip">—</span></td><td>${esc(c.name)}</td><td class="muted">not run</td></tr>`; continue; }
      const fx = r.fixes?.length ? `<details><summary>Suggested fixes</summary><ol>${r.fixes.map(f => `<li>${esc(f).replace(/`([^`]+)`/g, "<code>$1</code>")}</li>`).join("")}</ol></details>` : "";
      const raw = r.details ? `<details><summary>Raw output</summary><pre>${esc(r.details)}</pre></details>` : "";
      const fixLog = S.fixLogs[c.id] ? `<details><summary>Fix applied in this session</summary><pre>${S.fixLogs[c.id]}</pre></details>` : "";
      h += `<tr><td><span class="pill ${r.status}">${r.status.toUpperCase()}</span></td><td><b>${esc(c.name)}</b></td><td>${esc(r.summary)}${fx}${fixLog}${raw}</td></tr>`;
    }
    h += `</table>`;
  }
  return h;
}

function monitorSection() {
  if (!MON.samples.length) return "";
  const c = MON.cfg, end = MON.running ? MON.now : (MON.stopped || MON.now), dur = end - MON.started;
  const cv = document.createElement("canvas"); cv.dataset.h = 260; cv.style.width = "1000px";
  document.body.appendChild(cv); cv.style.position = "absolute"; cv.style.left = "-9999px";
  drawChart(cv, MON.samples, true); const img = cv.toDataURL("image/png"); cv.remove();
  const outS = MON.incidents.filter(i => i.kind !== "dns").reduce((a, i) => a + (i.end - i.start + (c.interval || 2)), 0);
  let h = `<h2 id="monitor">Connection monitor</h2>
    <div class="meta">${new Date(MON.started * 1000).toLocaleString()} for ${fmtDur(dur)} · ${MON.total} samples every ${c.interval}s ·
    router ${esc(c.gateway || "?")} · target ${esc(c.target)} · DNS ${esc(c.dns_server || "system")} → ${esc(c.dns_name)} ·
    uptime ${(dur > 0 ? Math.max(0, 100 - 100 * outS / dur) : 100).toFixed(2)}%</div>
    <img class="chart" src="${img}" alt="latency chart">
    <table><tr><th>Target</th><th>Avg</th><th>p95</th><th>Jitter</th><th>Loss</th></tr>${SERIES.map(sr => { const st = monStats(MON.samples, sr.i);
      return `<tr><td>${sr.name}</td><td>${fms(st.avg)}</td><td>${fms(st.p95)}</td><td>${fms(st.jitter)}</td><td>${st.loss.toFixed(1)}%</td></tr>`; }).join("")}</table>`;
  h += `<h3>Incidents (${MON.incidents.length})</h3>` + (!MON.incidents.length ? `<p>No drops recorded.</p>` :
    `<table><tr><th>Started</th><th>Duration</th><th>What failed</th><th>Meaning</th></tr>${MON.incidents.map(i =>
      `<tr><td>${new Date(i.start * 1000).toLocaleString()}</td><td>${fmtDur(i.end - i.start + (c.interval || 2))}${i.ongoing ? " (ongoing)" : ""}</td><td><b>${KIND[i.kind][0]}</b></td><td>${KIND[i.kind][1]}</td></tr>`).join("")}</table>`);
  return h;
}

async function supportBundle() {
  const b = $("#bundle"); b.disabled = true;
  try {
    const need = [NET, HEALTH, SEC].filter(S => !S.checks.some(c => S.results[c.id]));
    for (const S of need) {
      if (S.running) continue;
      b.textContent = `Running ${S.title.toLowerCase()} checks…`;
      await S.runAll();
    }
    b.textContent = "Building report…";
    const when = new Date();
    const parts = [
      suiteSection(NET, "Network diagnostics", "network"),
      suiteSection(HEALTH, "Device health", "health"),
      suiteSection(SEC, "Security", "security"),
      monitorSection(),
      currentScan ? `<h2 id="nmap">Nmap scan</h2><div class="meta">${esc(currentScan.when.toLocaleString())}</div>${nmapBody(currentScan)}` : "",
    ];
    const toc = [["network", "Network"], ["health", "Device health"], ["security", "Security"], MON.samples.length && ["monitor", "Monitor"], currentScan && ["nmap", "Nmap"]].filter(Boolean)
      .map(([a, t]) => `<a href="#${a}">${t}</a>`).join("");
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>NetDoctor report: ${esc(INFO.hostname)} ${esc(when.toLocaleString())}</title><style>${REPORT_CSS}</style></head><body>
      <h1>NetDoctor support report</h1>
      <div class="meta">${esc(INFO.hostname)} · ${esc(INFO.os)} · ${INFO.admin ? "run as admin" : "run without admin rights (some checks limited)"} · ${esc(when.toLocaleString())}</div>
      <div class="toc">${toc}</div>
      ${parts.join("\n")}
      <div class="foot">Generated by NetDoctor ${esc(INFO.version)}. Contains local IPs, device names and system details; share it only with people you trust.</div></body></html>`;
    download(html, `netdoctor-${(INFO.hostname || "pc").replace(/[^\w-]/g, "")}-${stamp()}.html`, "text/html");
    toast("Support bundle saved");
  } catch (e) { toast("Bundle failed: " + e.message); }
  b.disabled = false; b.textContent = "Support bundle";
}
$("#bundle").onclick = supportBundle;

// ---------------------------------------------------------------- boot
(async () => {
  try {
    await loadInfo();
    [ALLCHECKS, FIXES] = await Promise.all([api("/api/checks"), api("/api/fixes").then(l => Object.fromEntries(l.map(f => [f.id, f])))]);
    NET.init(); HEALTH.init(); SEC.init(); renderQuickFixes();
    await monPoll(); if (MON.running && !MON.timer) MON.timer = setInterval(monPoll, 2000);
    scPoll();
    setTimeout(() => api("/api/update/check", {}).then(r => updRender(r)).catch(() => {}), 3000);
    loadSettings().catch(() => {});
    const t = location.hash.slice(1);
    if (t && $(`#tab-${TAB_ALIASES[t] || t}`)) gotoTab(TAB_ALIASES[t] || t); else renderHome();
  }
  catch (e) { document.body.insertAdjacentHTML("afterbegin", `<div class="note err" style="margin:16px">Can't talk to the NetDoctor backend: ${esc(e.message)}. Is it still running? Reload the page after restarting it.</div>`); return; }
  setPreset("quick");
  nmFormChanged(false);
})();
