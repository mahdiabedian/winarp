import {
  buildDesktop,
  buildHiddifyText,
  buildMobileList,
  buildThroneLinks,
  buildThroneXrayConfig,
  buildVlessDesktop,
  buildVlessHiddifyText,
  buildVlessMobileList,
  buildVlessThroneLinks,
  buildVlessThroneXrayConfig,
  generateMasqueEndpoints,
  isIpAddress,
  parseVlessLink,
  parseWarpKey,
  parseWarpPoolEntry,
  parseWindscribeConf
} from "./src/core.js?v=20261207b";
import { t } from "./src/i18n.js?v=20261207b";

const STORAGE_API_KEY = "winarp_api_url";
const STORAGE_PRESET_KEY = "winarp_api_preset";
const STORAGE_POOL_IDX_KEY = "winarp_pool_idx";
const STORAGE_LANG_KEY = "winarp_lang";

const POOL_APIS = [
  "https://masque.configwireguard.workers.dev/",
  "https://masque.configwireguard2.workers.dev/",
  "https://masque.configwireguard3.workers.dev/",
  "https://masque.configwireguard4.workers.dev/"
];
const PUBLIC_LIST_URL = "https://masque.configwireguard1.workers.dev/api/list";

const $ = (id) => document.getElementById(id);

const state = {
  lang: localStorage.getItem(STORAGE_LANG_KEY) === "fa" ? "fa" : "en",
  outerMode: "warp", // "warp" | "vless"
  warp: null,
  warpSourceKey: "",
  warpSourceVars: {},
  warpSourceRaw: "",
  vless: null,
  poolCache: null,
  poolUsed: new Set(),
  endpointList: [],
  wsList: [],
  tab: "mobile", // "mobile" | "desktop"
  desktopIndex: 0
};

function tr(key, vars) {
  return t(state.lang, key, vars);
}

function setStatus(id, text, cls = "") {
  const el = $(id);
  el.textContent = text;
  el.className = cls ? `status ${cls}` : "status";
}

function applyLang(lang) {
  state.lang = lang === "fa" ? "fa" : "en";
  localStorage.setItem(STORAGE_LANG_KEY, state.lang);

  document.documentElement.lang = state.lang;
  document.documentElement.dir = state.lang === "fa" ? "rtl" : "ltr";
  document.title = tr("pageTitle");
  $("btnLang").textContent = tr("langToggle");

  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = tr(el.dataset.i18n);
  });
  document.querySelectorAll("[data-i18n-html]").forEach((el) => {
    el.innerHTML = tr(el.dataset.i18nHtml);
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    el.placeholder = tr(el.dataset.i18nPlaceholder);
  });

  if (state.warp) {
    const srcLabel = state.warpSourceKey
      ? tr(state.warpSourceKey, state.warpSourceVars)
      : state.warpSourceRaw;
    setStatus("warpStatus", tr("warpStatusLoaded", { source: srcLabel }), "ok");
  } else {
    setStatus("warpStatus", tr("warpStatusIdle"));
  }

  if (state.vless) {
    setStatus("vlessStatus", tr("vlessStatusLoaded", { name: state.vless.remark }), "ok");
  } else {
    setStatus("vlessStatus", tr("vlessStatusIdle"));
  }

  syncApiPresetUi();
  renderEndpointPreview();
  $("clientNote").textContent = tr(TAB_META[state.tab].note);
  renderWsList();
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

function getPortMode() {
  const preset = $("masquePortPreset").value;
  return preset === "custom" ? String(Number($("masquePort").value) || 443) : preset;
}

function renderEndpointPreview() {
  const list = state.endpointList || [];
  const shown = list
    .slice(0, 3)
    .map((e) => (e.server.includes(":") ? `[${e.server}]:${e.port}` : `${e.server}:${e.port}`))
    .join(", ");
  const extra = list.length > 3 ? ` (+${list.length - 3})` : "";
  $("endpointPreview").textContent = tr("endpointPreviewLabel", { list: (shown || "-") + extra });
}

function regenEndpoints() {
  const variants = Number($("variantsPerLoc").value) || 1;
  const count = Math.max(1, state.wsList.length) * variants;
  state.endpointList = generateMasqueEndpoints({
    preset: $("masqueEndpointPreset").value,
    count,
    portMode: getPortMode(),
    customText: $("masqueCustomEndpoints").value
  });
  renderEndpointPreview();
}

function getOpts() {
  const portPreset = $("masquePortPreset").value;
  const customPort = Number($("masquePort").value);
  const masquePort =
    portPreset === "custom" ? customPort : portPreset === "random" ? 443 : Number(portPreset) || 443;

  return {
    masqueEndpoint: state.endpointList[0]?.server || "162.159.198.2",
    masquePort,
    mode: $("mode").value,
    fingerprint: $("fingerprint").value,
    sni: $("sni").value.trim() || "tgju.org",
    rotateSni: $("rotateSni").checked,
    variantsPerLocation: Number($("variantsPerLoc").value) || 1,
    endpointList: state.endpointList,
    labelEndpoints: $("masqueEndpointPreset").value !== "custom" || state.endpointList.length > 1,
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

  const variants = Number($("variantsPerLoc").value) || 1;
  const needed = Math.max(1, state.wsList.length) * variants;
  if (state.endpointList.length !== needed) {
    regenEndpoints();
  }

  const hasOuter = state.outerMode === "vless" ? !!state.vless : !!state.warp;
  if (!hasOuter || state.wsList.length === 0) {
    outEl.value = "";
    copyBtn.disabled = true;
    dlBtn.disabled = true;
    setStatus("outStatus", tr(state.outerMode === "vless" ? "outStatusIdleVless" : "outStatusIdle"));
    return;
  }

  const opts = getOpts();
  if (
    state.outerMode === "warp" &&
    $("masquePortPreset").value === "custom" &&
    (opts.masquePort < 1 || opts.masquePort > 65535)
  ) {
    outEl.value = "";
    copyBtn.disabled = true;
    dlBtn.disabled = true;
    setStatus("outStatus", tr("outErrPort"), "err");
    return;
  }
  if (opts.innerMtu < 576 || opts.innerMtu > 1420) {
    outEl.value = "";
    copyBtn.disabled = true;
    dlBtn.disabled = true;
    setStatus("outStatus", tr("outErrMtu"), "err");
    return;
  }

  try {
    let outStr = "";
    let profileCount = 1;
    if (state.outerMode === "vless") {
      if (state.tab === "desktop") {
        const idx = Math.min(state.desktopIndex, state.wsList.length - 1);
        const data = buildVlessDesktop(state.vless, state.wsList[idx], opts);
        outStr = JSON.stringify(data, null, 2);
      } else if (state.tab === "thronePc") {
        const data = buildVlessThroneXrayConfig(state.vless, state.wsList, opts);
        outStr = JSON.stringify(data, null, 2);
        profileCount = data.length;
      } else if (state.tab === "throne") {
        const links = buildVlessThroneLinks(state.vless, state.wsList, opts);
        outStr = links.join("\n");
        profileCount = links.length;
      } else if (state.tab === "hiddify") {
        outStr = buildVlessHiddifyText(state.vless, state.wsList, opts);
        profileCount = state.wsList.length;
      } else {
        const data = buildVlessMobileList(state.vless, state.wsList, opts);
        outStr = JSON.stringify(data, null, 2);
        profileCount = data.length;
      }
    } else if (state.tab === "desktop") {
      const idx = Math.min(state.desktopIndex, state.wsList.length - 1);
      const ep = state.endpointList[0] || { server: opts.masqueEndpoint, port: opts.masquePort };
      const data = buildDesktop(state.warp, state.wsList[idx], {
        ...opts,
        masqueEndpoint: ep.server,
        masquePort: ep.port
      });
      outStr = JSON.stringify(data, null, 2);
    } else if (state.tab === "thronePc") {
      const data = buildThroneXrayConfig(state.warp, state.wsList, opts);
      outStr = JSON.stringify(data, null, 2);
      profileCount = data.length;
    } else if (state.tab === "throne") {
      const links = buildThroneLinks(state.warp, state.wsList, opts);
      outStr = links.join("\n");
      profileCount = links.length;
    } else if (state.tab === "hiddify") {
      outStr = buildHiddifyText(state.warp, state.wsList, opts);
      profileCount = state.wsList.length * Math.max(1, Number(opts.variantsPerLocation) || 1);
    } else {
      const data = buildMobileList(state.warp, state.wsList, opts);
      outStr = JSON.stringify(data, null, 2);
      profileCount = data.length;
    }
    outEl.value = outStr;
    copyBtn.disabled = false;
    dlBtn.disabled = false;

    const unresolved = state.wsList.filter((w) => !w.resolvedIp && !isIpAddress(w.host));
    if (unresolved.length > 0) {
      const sep = state.lang === "fa" ? "، " : ", ";
      setStatus(
        "outStatus",
        tr("outWarnUnresolved", { names: unresolved.map((u) => u.name).join(sep) }),
        "warn"
      );
    } else {
      const msg =
        state.tab === "desktop"
          ? tr("outReadyDesktop", {
              name: state.wsList[Math.min(state.desktopIndex, state.wsList.length - 1)].name
            })
          : tr("outReadyMobile", { count: profileCount });
      setStatus("outStatus", msg, "ok");
    }
  } catch (err) {
    outEl.value = "";
    copyBtn.disabled = true;
    dlBtn.disabled = true;
    setStatus("outStatus", tr("outErrBuild", { msg: err.message }), "err");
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

function applyWarpData(input, sourceKey, sourceRaw = "", sourceVars = {}) {
  const parsed = parseWarpKey(input);
  state.warp = parsed;
  state.warpSourceKey = sourceKey;
  state.warpSourceVars = sourceVars;
  state.warpSourceRaw = sourceRaw;
  renderWarpMeta();
  const srcLabel = sourceKey ? tr(sourceKey, sourceVars) : sourceRaw;
  setStatus("warpStatus", tr("warpStatusLoaded", { source: srcLabel }), "ok");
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
    setStatus("wsStatus", tr("wsStatusIdle"));
    renderDesktopSelector();
    updateOutput();
    return;
  }

  setStatus("wsStatus", tr("wsStatusCount", { count: state.wsList.length }), "ok");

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
    ipLabel.textContent = tr("wsServerIpLabel");

    const ipInput = document.createElement("input");
    ipInput.type = "text";
    ipInput.className = "ltr";
    ipInput.value = ws.resolvedIp || "";
    ipInput.placeholder = ws.resolving
      ? tr("wsIpPlaceholderResolving")
      : tr("wsIpPlaceholderManual");
    ipInput.addEventListener("input", () => {
      ws.resolvedIp = ipInput.value.trim();
      updateOutput();
    });

    const stateHint = document.createElement("span");
    stateHint.className = "hint";
    if (ws.resolving) {
      stateHint.textContent = tr("wsIpResolving");
    } else if (ws.resolvedIp) {
      stateHint.style.color = "var(--ok)";
      stateHint.textContent = tr("wsIpResolved");
    } else {
      stateHint.style.color = "var(--warn)";
      stateHint.textContent = tr("wsIpFailed");
    }

    ipWrap.append(ipLabel, ipInput, stateHint);
    info.append(meta, ipWrap);

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn danger";
    delBtn.textContent = tr("btnRemove");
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

function syncApiPresetUi() {
  const preset = $("apiPreset").value;
  const urlInput = $("apiUrl");
  if (preset === "pool") {
    urlInput.disabled = true;
    urlInput.value = "";
    urlInput.placeholder = tr("apiUrlPoolPlaceholder");
  } else if (preset === "custom") {
    urlInput.disabled = false;
    urlInput.value = localStorage.getItem(STORAGE_API_KEY) || "";
    urlInput.placeholder = tr("apiUrlPlaceholder");
  } else {
    urlInput.disabled = false;
    urlInput.value = preset;
    urlInput.placeholder = tr("apiUrlPlaceholder");
  }
}

const savedPreset = localStorage.getItem(STORAGE_PRESET_KEY);
const savedApiUrl = localStorage.getItem(STORAGE_API_KEY) || "";
if (savedPreset && Array.from($("apiPreset").options).some((o) => o.value === savedPreset)) {
  $("apiPreset").value = savedPreset;
} else if (savedApiUrl) {
  const presetOpt = Array.from($("apiPreset").options).find((o) => o.value === savedApiUrl);
  $("apiPreset").value = presetOpt ? savedApiUrl : "custom";
} else {
  $("apiPreset").value = "pool";
}

$("btnLang").addEventListener("click", () => {
  applyLang(state.lang === "en" ? "fa" : "en");
});

$("apiPreset").addEventListener("change", () => {
  const val = $("apiPreset").value;
  localStorage.setItem(STORAGE_PRESET_KEY, val);
  if (val !== "pool" && val !== "custom") {
    localStorage.setItem(STORAGE_API_KEY, val);
  }
  syncApiPresetUi();
  if (val === "custom") $("apiUrl").focus();
});

$("apiUrl").addEventListener("input", () => {
  const val = $("apiUrl").value.trim();
  localStorage.setItem(STORAGE_API_KEY, val);
  const presetOpt = Array.from($("apiPreset").options).find(
    (o) => o.value !== "pool" && o.value !== "custom" && o.value === val
  );
  const nextPreset = presetOpt ? val : "custom";
  $("apiPreset").value = nextPreset;
  localStorage.setItem(STORAGE_PRESET_KEY, nextPreset);
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function fetchSingleApi(url) {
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
    throw new Error(
      tr("warpStatusInvalidResp", { status: res.status, snippet: text.trim().slice(0, 120) })
    );
  }
  if (!res.ok || data?.success === false || (data?.error && !data?.private_key)) {
    const msg = data?.message || data?.error || `HTTP ${res.status}`;
    const isRl =
      res.status === 429 ||
      /1015|rate/i.test(text) ||
      (res.status === 500 && /reg|cloudflare/i.test(msg));
    throw new Error(isRl ? tr("warpStatusRateLimit", { msg }) : msg);
  }
  return data;
}

$("btnRegister").addEventListener("click", async () => {
  const preset = $("apiPreset").value;
  const btn = $("btnRegister");
  btn.disabled = true;
  btn.textContent = tr("btnRegisterBusy");

  try {
    if (preset === "pool") {
      const start =
        (parseInt(localStorage.getItem(STORAGE_POOL_IDX_KEY) || "0", 10) || 0) % POOL_APIS.length;
      for (let step = 0; step < POOL_APIS.length; step++) {
        const idx = (start + step) % POOL_APIS.length;
        const apiUrl = POOL_APIS[idx];
        const host = new URL(apiUrl).host;
        setStatus(
          "warpStatus",
          tr("warpStatusTryingPool", { step: step + 1, total: POOL_APIS.length, host })
        );
        if (step > 0) await sleep(1000);
        try {
          const data = await fetchSingleApi(apiUrl);
          localStorage.setItem(STORAGE_POOL_IDX_KEY, String((idx + 1) % POOL_APIS.length));
          applyWarpData(data, "warpSourceOnline");
          return;
        } catch (_) {
          // try next worker in pool
        }
      }
      setStatus("warpStatus", tr("warpStatusPoolAllFailed"), "err");
      return;
    }

    const url = $("apiUrl").value.trim();
    if (!url) {
      setStatus("warpStatus", tr("warpStatusMissingUrl"), "err");
      return;
    }
    setStatus("warpStatus", tr("warpStatusSending"));
    const data = await fetchSingleApi(url);
    applyWarpData(data, "warpSourceOnline");
  } catch (err) {
    setStatus("warpStatus", tr("warpStatusRegError", { msg: err.message }), "err");
  } finally {
    btn.disabled = false;
    btn.textContent = tr("btnRegister");
  }
});

$("btnImportPool").addEventListener("click", async () => {
  const btn = $("btnImportPool");
  btn.disabled = true;
  btn.textContent = tr("btnImportPoolBusy");

  try {
    if (!state.poolCache) {
      const res = await fetch(PUBLIC_LIST_URL, {
        method: "GET",
        credentials: "omit",
        referrerPolicy: "no-referrer",
        signal: AbortSignal.timeout(30000)
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const d = await res.json();
      const arr = Array.isArray(d) ? d : d?.keys;
      const seen = new Set();
      state.poolCache = (arr || []).filter((x) => {
        if (!x || !(x.private_key_raw || x.private_key) || !x.address) return false;
        const id = x.id || x.private_key_raw || x.private_key;
        if (seen.has(id)) return false;
        seen.add(id);
        return true;
      });
      if (!state.poolCache.length) {
        state.poolCache = null;
        throw new Error("Pool list is empty.");
      }
    }

    let free = state.poolCache.map((_, i) => i).filter((i) => !state.poolUsed.has(i));
    if (!free.length) {
      state.poolUsed.clear();
      free = state.poolCache.map((_, i) => i);
    }
    const idx = free[Math.floor(Math.random() * free.length)];
    state.poolUsed.add(idx);

    const parsed = parseWarpPoolEntry(state.poolCache[idx]);
    state.warp = parsed;
    state.warpSourceKey = "warpSourcePool";
    state.warpSourceVars = { num: idx + 1, total: state.poolCache.length };
    state.warpSourceRaw = "";
    renderWarpMeta();
    setStatus(
      "warpStatus",
      tr("warpStatusLoaded", { source: tr("warpSourcePool", state.warpSourceVars) }),
      "ok"
    );
    updateOutput();
  } catch (err) {
    setStatus("warpStatus", tr("warpStatusPoolErr", { msg: err.message }), "err");
  } finally {
    btn.disabled = false;
    btn.textContent = tr("btnImportPool");
  }
});

$("btnToggleWarpPaste").addEventListener("click", () => {
  $("warpPasteBox").classList.toggle("hidden");
});

$("btnParseWarp").addEventListener("click", () => {
  try {
    applyWarpData($("warpJsonInput").value, "warpSourcePaste");
  } catch (err) {
    setStatus("warpStatus", tr("warpStatusParseErr", { msg: err.message }), "err");
  }
});

function renderVlessMeta() {
  const box = $("vlessMeta");
  if (!state.vless) {
    box.classList.remove("show");
    return;
  }
  $("vlessMetaHost").textContent = `${state.vless.host}:${state.vless.port}`;
  $("vlessMetaType").textContent = state.vless.type || "tcp";
  $("vlessMetaSec").textContent = state.vless.security || "none";
  $("vlessMetaName").textContent = state.vless.remark || "-";
  box.classList.add("show");
}

function applyVlessInput(silentIfEmpty = false) {
  const raw = $("vlessInput").value.trim();
  if (!raw) {
    state.vless = null;
    renderVlessMeta();
    if (!silentIfEmpty) setStatus("vlessStatus", tr("vlessStatusIdle"));
    updateOutput();
    return;
  }
  try {
    state.vless = parseVlessLink(raw);
    renderVlessMeta();
    setStatus("vlessStatus", tr("vlessStatusLoaded", { name: state.vless.remark }), "ok");
    updateOutput();
  } catch (err) {
    state.vless = null;
    renderVlessMeta();
    setStatus("vlessStatus", tr("vlessStatusErr", { msg: err.message }), "err");
    updateOutput();
  }
}

function setOuterMode(mode) {
  state.outerMode = mode === "vless" ? "vless" : "warp";
  const isVless = state.outerMode === "vless";
  $("outerTabWarp").classList.toggle("active", !isVless);
  $("outerTabVless").classList.toggle("active", isVless);
  $("warpPanel").classList.toggle("hidden", isVless);
  $("vlessPanel").classList.toggle("hidden", !isVless);
  document.querySelectorAll("[data-masque-only]").forEach((el) => {
    el.classList.toggle("hidden", isVless);
  });
  if (!isVless) {
    $("masqueCustomEndpointsWrap").classList.toggle("hidden", $("masqueEndpointPreset").value !== "custom");
    $("masquePortWrap").classList.toggle("hidden", $("masquePortPreset").value !== "custom");
  }
  updateOutput();
}

$("outerTabWarp").addEventListener("click", () => setOuterMode("warp"));
$("outerTabVless").addEventListener("click", () => setOuterMode("vless"));
$("btnApplyVless").addEventListener("click", () => applyVlessInput(false));
$("btnClearVless").addEventListener("click", () => {
  $("vlessInput").value = "";
  applyVlessInput(false);
});
$("vlessInput").addEventListener("input", () => {
  if (/^\s*vless:\/\//i.test($("vlessInput").value) || !$("vlessInput").value.trim()) {
    applyVlessInput(true);
  }
});

$("warpFile").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    const text = await file.text();
    applyWarpData(text, "", file.name);
  } catch (err) {
    setStatus("warpStatus", tr("warpStatusFileErr", { name: file.name, msg: err.message }), "err");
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
      setStatus("wsStatus", tr("wsFileErr", { name: file.name, msg: err.message }), "err");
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
    setStatus("wsStatus", tr("wsPasteErr", { msg: err.message }), "err");
  }
});

$("masqueEndpointPreset").addEventListener("change", () => {
  const isCustom = $("masqueEndpointPreset").value === "custom";
  $("masqueCustomEndpointsWrap").classList.toggle("hidden", !isCustom);
  regenEndpoints();
  updateOutput();
});

$("masqueCustomEndpoints").addEventListener("input", () => {
  regenEndpoints();
  updateOutput();
});

$("masquePortPreset").addEventListener("change", () => {
  const isCustom = $("masquePortPreset").value === "custom";
  $("masquePortWrap").classList.toggle("hidden", !isCustom);
  regenEndpoints();
  updateOutput();
});

$("masquePort").addEventListener("input", () => {
  regenEndpoints();
  updateOutput();
});

$("variantsPerLoc").addEventListener("change", () => {
  regenEndpoints();
  updateOutput();
});

$("btnShuffleEndpoints").addEventListener("click", () => {
  regenEndpoints();
  updateOutput();
});

$("sniPreset").addEventListener("change", () => {
  const val = $("sniPreset").value;
  if (val !== "custom") {
    $("sni").value = val;
    updateOutput();
  } else {
    $("sni").focus();
  }
});

$("sni").addEventListener("input", () => {
  const val = $("sni").value.trim();
  const opt = Array.from($("sniPreset").options).find((o) => o.value !== "custom" && o.value === val);
  $("sniPreset").value = opt ? val : "custom";
  updateOutput();
});

[
  "mode",
  "fingerprint",
  "rotateSni",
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

const TAB_META = {
  mobile: { btn: "tabMobile", note: "noteMobile", file: "winarp-xray-mobile.json", mime: "application/json;charset=utf-8" },
  desktop: { btn: "tabDesktop", note: "noteDesktop", file: "winarp-xray-desktop.json", mime: "application/json;charset=utf-8" },
  thronePc: { btn: "tabThronePc", note: "noteThronePc", file: "winarp-throne-pc.json", mime: "application/json;charset=utf-8" },
  throne: { btn: "tabThrone", note: "noteThrone", file: "winarp-throne.txt", mime: "text/plain;charset=utf-8" },
  hiddify: { btn: "tabHiddify", note: "noteHiddify", file: "winarp-hiddify.json", mime: "application/json;charset=utf-8" }
};

function setTab(tab) {
  state.tab = TAB_META[tab] ? tab : "mobile";
  Object.entries(TAB_META).forEach(([key, meta]) => {
    $(meta.btn).classList.toggle("active", key === state.tab);
  });
  $("clientNote").textContent = tr(TAB_META[state.tab].note);
  renderDesktopSelector();
  updateOutput();
}

Object.entries(TAB_META).forEach(([key, meta]) => {
  $(meta.btn).addEventListener("click", () => setTab(key));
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
    setStatus("outStatus", tr("outCopied"), "ok");
  } catch (_) {
    $("outputText").select();
    document.execCommand("copy");
    setStatus("outStatus", tr("outCopied"), "ok");
  }
});

$("btnDownload").addEventListener("click", () => {
  const text = $("outputText").value;
  if (!text) return;
  const meta = TAB_META[state.tab] || { file: "winarp-config.json", mime: "application/json;charset=utf-8" };
  const blob = new Blob([text], { type: meta.mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = meta.file;
  a.click();
  URL.revokeObjectURL(url);
});

regenEndpoints();
applyLang(state.lang);
