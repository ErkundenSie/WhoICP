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
const clickToCopyToggle = document.getElementById("click-to-copy");
const cacheTtlInput = document.getElementById("cache-ttl");
const segButtons = [...document.querySelectorAll(".seg-btn")];
const clearCacheBtn = document.getElementById("clear-cache-btn");
const cacheStatusEl = document.getElementById("cache-status");
const saveStatusText = document.getElementById("save-status-text");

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

function setActiveTtl(minutes) {
  const normalized = [0, 15, 30, 60].includes(minutes) ? minutes : 30;
  cacheTtlInput.value = String(normalized);
  segButtons.forEach((btn) => {
    const isMatch = Number(btn.dataset.ttl) === normalized;
    btn.classList.toggle("active", isMatch);
    btn.setAttribute("aria-pressed", String(isMatch));
  });
}

async function refreshCacheCount() {
  try {
    const all = await chrome.storage.local.get(null);
    const count = Object.keys(all || {}).filter((k) => k.startsWith("cache:")).length;
    cacheStatusEl.textContent = `已缓存 ${count} 个域名`;
  } catch {
    cacheStatusEl.textContent = "本地缓存可用";
  }
}

modeRadios.forEach((r) => r.addEventListener("change", syncModeVisibility));

segButtons.forEach((btn) => {
  btn.addEventListener("click", () => {
    setActiveTtl(Number(btn.dataset.ttl));
  });
});

clearCacheBtn.addEventListener("click", async () => {
  const all = await chrome.storage.local.get(null);
  const cacheKeys = Object.keys(all || {}).filter((k) => k.startsWith("cache:"));
  if (cacheKeys.length > 0) {
    await chrome.storage.local.remove(cacheKeys);
  }
  cacheStatusEl.textContent = `已清空 ${cacheKeys.length} 条缓存`;
  setTimeout(refreshCacheCount, 2200);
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
      apiUrlInput.focus();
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
    click_to_copy: clickToCopyToggle.checked,
    cache_ttl_minutes: ttl
  };

  chrome.storage.sync.set({ options }, () => {
    saveStatusText.textContent = "设置已保存";
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => {
      saveStatusText.textContent = "配置已同步";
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
  clickToCopyToggle.checked = opts.click_to_copy !== false;
  setActiveTtl(Number(opts.cache_ttl_minutes ?? 30));
  syncModeVisibility();
  refreshCacheCount();
});
