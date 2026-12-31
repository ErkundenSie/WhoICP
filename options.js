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

clearCacheBtn.addEventListener("click", async () => {
  const all = await chrome.storage.local.get(null);
  const cacheKeys = Object.keys(all).filter((k) => k.startsWith("cache:"));
  if (cacheKeys.length > 0) {
    await chrome.storage.local.remove(cacheKeys);
  }
  cacheStatusEl.textContent = `已清空 ${cacheKeys.length} 条缓存`;
  setTimeout(() => {
    cacheStatusEl.textContent = "";
  }, 2500);
});

form.addEventListener("submit", (e) => {
  e.preventDefault();
  apiErrorEl.classList.add("hidden");

  const queryMode = getSelectedMode();
  const apiUrl = apiUrlInput.value.trim();

  if (queryMode === "custom") {
    try {
      const parsed = new URL(apiUrl);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("bad protocol");
      }
    } catch {
      apiErrorEl.textContent = "请输入有效的 HTTP 或 HTTPS API 地址";
      apiErrorEl.classList.remove("hidden");
      return;
    }
  }

  const ttl = Math.max(0, Math.min(1440, Number.parseInt(cacheTtlInput.value, 10) || 0));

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
    saveStatusEl.textContent = "设置已保存";
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => {
      saveStatusEl.textContent = "";
    }, 2500);
  });
});

chrome.storage.sync.get("options", (res) => {
  const opts = { ...DEFAULT_OPTIONS, ...(res?.options || {}) };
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
});
