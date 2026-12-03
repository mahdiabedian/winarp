import {
  buildDesktop,
  buildMobileList,
  isIpAddress,
  parseWarpKey,
  parseWindscribeConf
} from "./src/core.js";

const STORAGE_API_KEY = "winarp_api_url";

const $ = (id) => document.getElementById(id);

const state = {
  warp: null,
  wsList: [],
  tab: "mobile", // "mobile" | "desktop"
  desktopIndex: 0
};

function setStatus(id, text, cls = "") {
  const el = $(id);
  el.textContent = text;
  el.className = cls ? `status ${cls}` : "status";
}

async function resolveEndpoint(host) {
  const clean = String(host || "").trim();
  if (!clean) return "";
  if (isIpAddress(clean)) return clean.replace(/^\[|\]$/g, "");

  const endpoints = [
    {
      url: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(clean)}&type=A`,
      headers: { accept: "application/dns-json" }
    },
    {
      url: `https://dns.google/resolve?name=${encodeURIComponent(clean)}&type=A`,
      headers: { accept: "application/json" }
    }
  ];

  for (const ep of endpoints) {
    try {
      const res = await fetch(ep.url, {
        headers: ep.headers,
        signal: AbortSignal.timeout(8000)
      });
      if (!res.ok) continue;
      const data = await res.json();
      const answers = Array.isArray(data?.Answer) ? data.Answer : [];
      const aRec = answers.find((a) => a.type === 1 && a.data && isIpAddress(a.data));
      if (aRec) return aRec.data.trim();
    } catch (_) {
      // try fallback DoH
    }
  }
  return "";
}

function getOpts() {
  return {
    masqueEndpoint: $("masqueEndpoint").value.trim() || "162.159.198.2",
    masquePort: Number($("masquePort").value) || 443,
    mode: $("mode").value,
    sni: $("sni").value.trim() || "consumer-masque.cloudflareclient.com",
    innerMtu: Number($("innerMtu").value) || 1200,
    dns: $("dns").value.trim() || "1.1.1.1",
    finalmask: $("finalmask").checked,
    iranDirect: $("iranDirect").checked,
    blockQuic: $("blockQuic").checked,
    includeV6: $("includeV6").checked,
    useWsDns: $("useWsDns").checked
  };
}

function updateOutput() {
  const copyBtn = $("btnCopy");
  const dlBtn = $("btnDownload");
  const outEl = $("outputText");

  if (!state.warp || state.wsList.length === 0) {
    outEl.value = "";
    copyBtn.disabled = true;
    dlBtn.disabled = true;
    setStatus("outStatus", "برای ساخت خروجی، کلید WARP و حداقل یک فایل .conf اضافه کنید.");
    return;
  }

  const opts = getOpts();
  if (opts.masquePort < 1 || opts.masquePort > 65535) {
    outEl.value = "";
    copyBtn.disabled = true;
    dlBtn.disabled = true;
    setStatus("outStatus", "خطا: پورت MASQUE باید بین 1 تا 65535 باشد.", "err");
    return;
  }
  if (opts.innerMtu < 576 || opts.innerMtu > 1420) {
    outEl.value = "";
    copyBtn.disabled = true;
    dlBtn.disabled = true;
    setStatus("outStatus", "خطا: MTU داخلی باید بین 576 تا 1420 باشد.", "err");
    return;
  }

  try {
    let data;
    if (state.tab === "desktop") {
      const idx = Math.min(state.desktopIndex, state.wsList.length - 1);
      data = buildDesktop(state.warp, state.wsList[idx], opts);
    } else {
      data = buildMobileList(state.warp, state.wsList, opts);
    }
    outEl.value = JSON.stringify(data, null, 2);
    copyBtn.disabled = false;
    dlBtn.disabled = false;

    const unresolved = state.wsList.filter((w) => !w.resolvedIp && !isIpAddress(w.host));
    if (unresolved.length > 0) {
      setStatus(
        "outStatus",
        `آماده است؛ اما IP سرور برای ${unresolved.map((u) => u.name).join("، ")} با DoH پیدا نشد و از دامنه استفاده شده است (در صورت مشکل، IP را دستی وارد کنید).`,
        "warn"
      );
    } else {
      setStatus(
        "outStatus",
        `خروجی آماده است (${state.tab === "mobile" ? `${state.wsList.length} پروفایل` : state.wsList[Math.min(state.desktopIndex, state.wsList.length - 1)].name}).`,
        "ok"
      );
    }
  } catch (err) {
    outEl.value = "";
    copyBtn.disabled = true;
    dlBtn.disabled = true;
    setStatus("outStatus", `خطا در ساخت کانفیگ: ${err.message}`, "err");
  }
}

function renderWarpMeta() {
  const box = $("warpMeta");
  if (!state.warp) {
    box.classList.remove("show");
    return;
  }
  $("metaId").textContent = state.warp.id || "n/a";
  $("metaV4").textContent = state.warp.v4 || "-";
  $("metaV6").textContent = state.warp.v6 || "-";
  box.classList.add("show");
}

function applyWarpData(input, sourceLabel) {
  const parsed = parseWarpKey(input);
  state.warp = parsed;
  renderWarpMeta();
  setStatus("warpStatus", `کلید WARP با موفقیت بارگذاری شد (${sourceLabel}).`, "ok");
  updateOutput();
}

function renderDesktopSelector() {
  const wrap = $("desktopSelectWrap");
  const sel = $("desktopLocSelect");
  sel.innerHTML = "";
  state.wsList.forEach((ws, i) => {
    const opt = document.createElement("option");
    opt.value = String(i);
    opt.textContent = ws.name;
    sel.appendChild(opt);
  });
  if (state.desktopIndex >= state.wsList.length) state.desktopIndex = 0;
  sel.value = String(state.desktopIndex);
  wrap.classList.toggle("hidden", state.tab !== "desktop" || state.wsList.length === 0);
}

function renderWsList() {
  const listEl = $("wsList");
  listEl.innerHTML = "";

  if (state.wsList.length === 0) {
    setStatus("wsStatus", "هنوز هیچ کانفیگ Windscribe اضافه نشده است.");
    renderDesktopSelector();
    updateOutput();
    return;
  }

  setStatus("wsStatus", `${state.wsList.length} لوکیشن Windscribe آماده است.`, "ok");

  state.wsList.forEach((ws, idx) => {
    const item = document.createElement("div");
    item.className = "ws-item";

    const info = document.createElement("div");

    const meta = document.createElement("div");
    meta.className = "ws-meta";

    const nameEl = document.createElement("span");
    nameEl.className = "ws-name";
    nameEl.textContent = ws.name;

    const epEl = document.createElement("span");
    epEl.className = "ws-ep";
    epEl.textContent = `${ws.host}:${ws.port}`;

    meta.append(nameEl, epEl);

    const ipWrap = document.createElement("div");
    ipWrap.className = "ws-ip-wrap";

    const ipLabel = document.createElement("span");
    ipLabel.className = "hint";
    ipLabel.textContent = "IP سرور:";

    const ipInput = document.createElement("input");
    ipInput.type = "text";
    ipInput.className = "ltr";
    ipInput.value = ws.resolvedIp || "";
    ipInput.placeholder = ws.resolving ? "در حال یافتن IP..." : "IP را دستی وارد کنید";
    ipInput.addEventListener("input", () => {
      ws.resolvedIp = ipInput.value.trim();
      updateOutput();
    });

    const stateHint = document.createElement("span");
    stateHint.className = "hint";
    if (ws.resolving) {
      stateHint.textContent = "در حال استعلام DoH...";
    } else if (ws.resolvedIp) {
      stateHint.style.color = "var(--ok)";
      stateHint.textContent = "تأیید شده";
    } else {
      stateHint.style.color = "var(--warn)";
      stateHint.textContent = "DoH ناموفق بود — در صورت نیاز IP را دستی وارد کنید";
    }

    ipWrap.append(ipLabel, ipInput, stateHint);
    info.append(meta, ipWrap);

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn danger";
    delBtn.textContent = "حذف";
    delBtn.addEventListener("click", () => {
      state.wsList.splice(idx, 1);
      renderWsList();
    });

    item.append(info, delBtn);
    listEl.appendChild(item);
  });

  renderDesktopSelector();
  updateOutput();
}

async function addWindscribeConf(text, filename) {
  const ws = parseWindscribeConf(text, filename);
  ws.resolving = !ws.resolvedIp;
  state.wsList.push(ws);
  renderWsList();

  if (ws.resolving) {
    const ip = await resolveEndpoint(ws.host);
    ws.resolvedIp = ip;
    ws.resolving = false;
    renderWsList();
  }
}

// Init saved API URL
const savedApiUrl = localStorage.getItem(STORAGE_API_KEY) || "";
$("apiUrl").value = savedApiUrl;
if (savedApiUrl) {
  const presetOpt = Array.from($("apiPreset").options).find((o) => o.value === savedApiUrl);
  if (presetOpt) $("apiPreset").value = savedApiUrl;
}

$("apiPreset").addEventListener("change", () => {
  const val = $("apiPreset").value;
  if (val !== "custom") {
    $("apiUrl").value = val;
    localStorage.setItem(STORAGE_API_KEY, val);
  }
});

$("apiUrl").addEventListener("input", () => {
  const val = $("apiUrl").value.trim();
  localStorage.setItem(STORAGE_API_KEY, val);
  const presetOpt = Array.from($("apiPreset").options).find((o) => o.value === val);
  $("apiPreset").value = presetOpt ? val : "custom";
});

$("btnRegister").addEventListener("click", async () => {
  const url = $("apiUrl").value.trim();
  if (!url) {
    setStatus("warpStatus", "لطفاً آدرس Worker ثبت‌نام را وارد کنید یا یکی از سرویس‌های پیش‌فرض را انتخاب نمایید.", "err");
    return;
  }

  const btn = $("btnRegister");
  btn.disabled = true;
  btn.textContent = "در حال ثبت حساب WARP...";
  setStatus("warpStatus", "در حال ارسال درخواست ثبت‌نام...");

  try {
    const res = await fetch(url, {
      method: "GET",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      signal: AbortSignal.timeout(30000)
    });
    const text = await res.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch (_) {
      throw new Error(`پاسخ سرور JSON معتبر نبود (HTTP ${res.status}): ${text.trim().slice(0, 120)}`);
    }
    if (!res.ok || data?.success === false) {
      const msg = data?.message || `HTTP ${res.status}`;
      const isRl = res.status === 429 || /1015|rate/i.test(msg);
      throw new Error(isRl ? `محدودیت درخواست Cloudflare (Rate Limit): ${msg}` : msg);
    }
    applyWarpData(data, "ثبت‌نام آنلاین");
  } catch (err) {
    setStatus("warpStatus", `خطا در ثبت حساب WARP: ${err.message}`, "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "ثبت حساب جدید WARP";
  }
});

$("btnToggleWarpPaste").addEventListener("click", () => {
  $("warpPasteBox").classList.toggle("hidden");
});

$("btnParseWarp").addEventListener("click", () => {
  try {
    applyWarpData($("warpJsonInput").value, "ورودی متنی");
  } catch (err) {
    setStatus("warpStatus", `خطا: ${err.message}`, "err");
  }
});

$("warpFile").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    const text = await file.text();
    applyWarpData(text, file.name);
  } catch (err) {
    setStatus("warpStatus", `خطا در خواندن فایل ${file.name}: ${err.message}`, "err");
  } finally {
    e.target.value = "";
  }
});

$("wsFiles").addEventListener("change", async (e) => {
  const files = Array.from(e.target.files || []);
  for (const file of files) {
    try {
      const text = await file.text();
      await addWindscribeConf(text, file.name);
    } catch (err) {
      setStatus("wsStatus", `خطا در فایل ${file.name}: ${err.message}`, "err");
    }
  }
  e.target.value = "";
});

$("btnToggleWsPaste").addEventListener("click", () => {
  $("wsPasteBox").classList.toggle("hidden");
});

$("btnAddWsPaste").addEventListener("click", async () => {
  const text = $("wsPasteText").value;
  const name = $("wsPasteName").value.trim();
  try {
    await addWindscribeConf(text, name);
    $("wsPasteText").value = "";
    $("wsPasteName").value = "";
  } catch (err) {
    setStatus("wsStatus", `خطا در کانفیگ متنی: ${err.message}`, "err");
  }
});

$("masqueEndpointPreset").addEventListener("change", () => {
  const val = $("masqueEndpointPreset").value;
  if (val !== "custom") {
    $("masqueEndpoint").value = val;
    updateOutput();
  }
});

$("masqueEndpoint").addEventListener("input", () => {
  const val = $("masqueEndpoint").value.trim();
  const opt = Array.from($("masqueEndpointPreset").options).find((o) => o.value === val);
  $("masqueEndpointPreset").value = opt ? val : "custom";
  updateOutput();
});

[
  "masquePort",
  "mode",
  "sni",
  "innerMtu",
  "dns",
  "finalmask",
  "iranDirect",
  "blockQuic",
  "includeV6",
  "useWsDns"
].forEach((id) => {
  $(id).addEventListener("input", updateOutput);
  $(id).addEventListener("change", updateOutput);
});

$("tabMobile").addEventListener("click", () => {
  state.tab = "mobile";
  $("tabMobile").classList.add("active");
  $("tabDesktop").classList.remove("active");
  renderDesktopSelector();
  updateOutput();
});

$("tabDesktop").addEventListener("click", () => {
  state.tab = "desktop";
  $("tabDesktop").classList.add("active");
  $("tabMobile").classList.remove("active");
  renderDesktopSelector();
  updateOutput();
});

$("desktopLocSelect").addEventListener("change", () => {
  state.desktopIndex = Number($("desktopLocSelect").value) || 0;
  updateOutput();
});

$("btnCopy").addEventListener("click", async () => {
  const text = $("outputText").value;
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    setStatus("outStatus", "کانفیگ با موفقیت کپی شد.", "ok");
  } catch (_) {
    $("outputText").select();
    document.execCommand("copy");
    setStatus("outStatus", "کانفیگ کپی شد.", "ok");
  }
});

$("btnDownload").addEventListener("click", () => {
  const text = $("outputText").value;
  if (!text) return;
  const filename = state.tab === "mobile" ? "winarp-mobile.json" : "winarp-desktop.json";
  const blob = new Blob([text], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
});
