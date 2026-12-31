import { DEFAULT_OPTIONS } from "./lib/query.js";

const form = document.getElementById("options-form");
const modeRadios = [...document.querySelectorAll('input[name="query_mode"]')];
const customApiSection = document.getElementById("custom-api-section");
const apiUrlInput = document.getElementById("api-url");
const apiErrorEl = document.getElementById("api-error");
const fallbackToggle = document.getElementById("fallback-to-direct");
const showIcpToggle = document.getElementById("show-icp");
const showWhoisToggle = document.getElementById("show-whois");
const showDnsToggle = document.getElementById("show-dns");
const cacheTtlInput = document.getElementById("cache-ttl");
const clearCacheBtn = document.getElementById("clear-cache-btn");
const cacheStatusEl = document.getElementById("cache-status");
const saveStatusEl = document.getElementById("save-status");

let saveTimer;

function getSelectedMode() {
  const checked = modeRadios.find((r) => r.checked);
  return checked ? checked.value : "direct";
}

function syncModeVisibility() {
  const isCustom = getSelectedMode() === "custom";
  customApiSection.classList.toggle("hidden", !isCustom);
  if (!isCustom) {
    apiErrorEl.classList.add("hidden");
  }
}

modeRadios.forEach((r) => r.addEventListener("change", syncModeVisibility));

async function refreshCacheCount() {
  try {
    const all = await chrome.storage.local.get(null);
    const count = Object.keys(all || {}).filter((k) => k.startsWith("cache:")).length;
    cacheStatusEl.textContent = count > 0 ? `当前已缓存 ${count} 条` : "当前无缓存";
  } catch {
    cacheStatusEl.textContent = "";
  }
}

clearCacheBtn.addEventListener("click", async () => {
  try {
    const all = await chrome.storage.local.get(null);
    const cacheKeys = Object.keys(all || {}).filter((k) => k.startsWith("cache:"));
    if (cacheKeys.length > 0) {
      await chrome.storage.local.remove(cacheKeys);
    }
    cacheStatusEl.textContent = `已清空 ${cacheKeys.length} 条缓存`;
    setTimeout(refreshCacheCount, 2200);
  } catch {
    cacheStatusEl.textContent = "清空缓存失败";
  }
});

async function ensureHostPermission(parsedUrl) {
  if (!chrome.permissions?.request) return true;
  const originPattern = `${parsedUrl.protocol}//${parsedUrl.hostname}/*`;
  try {
    const granted = await chrome.permissions.request({ origins: [originPattern] });
    return Boolean(granted);
  } catch {
    return false;
  }
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  apiErrorEl.classList.add("hidden");

  const queryMode = getSelectedMode();
  const apiUrl = apiUrlInput.value.trim();

  if (queryMode === "custom") {
    let parsed;
    try {
      parsed = new URL(apiUrl);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("bad protocol");
      }
    } catch {
      apiErrorEl.textContent = "请输入有效的 HTTP 或 HTTPS API 地址";
      apiErrorEl.classList.remove("hidden");
      apiUrlInput.focus();
      return;
    }

    const granted = await ensureHostPermission(parsed);
    if (!granted) {
      apiErrorEl.textContent = `未授予 ${parsed.hostname} 的网络访问权限，请允许授权后重试`;
      apiErrorEl.classList.remove("hidden");
      return;
    }
  }

  if (!showIcpToggle.checked && !showWhoisToggle.checked && !showDnsToggle.checked) {
    saveStatusEl.textContent = "请至少开启一个显示模块";
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => {
      saveStatusEl.textContent = "";
    }, 2500);
    return;
  }

  const parsedTtl = Number.parseInt(cacheTtlInput.value, 10);
  const ttl = Number.isNaN(parsedTtl) ? 30 : Math.max(0, Math.min(1440, parsedTtl));
  cacheTtlInput.value = String(ttl);

  const options = {
    ...DEFAULT_OPTIONS,
    query_mode: queryMode,
    api_url: apiUrl,
    fallback_to_direct: fallbackToggle.checked,
    show_icp: showIcpToggle.checked,
    show_whois: showWhoisToggle.checked,
    show_dns: showDnsToggle.checked,
    cache_ttl_minutes: ttl
  };

  chrome.storage.sync.set({ options }, () => {
    saveStatusEl.textContent = chrome.runtime.lastError ? "保存失败，请重试" : "设置已保存";
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => {
      saveStatusEl.textContent = "";
    }, 2500);
  });
});

chrome.storage.sync.get("options", (res) => {
  const opts = chrome.runtime.lastError
    ? { ...DEFAULT_OPTIONS }
    : { ...DEFAULT_OPTIONS, ...(res?.options || {}) };
  modeRadios.forEach((r) => {
    r.checked = r.value === opts.query_mode;
  });
  apiUrlInput.value = opts.api_url || "";
  fallbackToggle.checked = opts.fallback_to_direct !== false;
  showIcpToggle.checked = opts.show_icp !== false;
  showWhoisToggle.checked = opts.show_whois !== false;
  showDnsToggle.checked = opts.show_dns !== false;
  cacheTtlInput.value = String(opts.cache_ttl_minutes ?? 30);
  syncModeVisibility();
  refreshCacheCount();
});
