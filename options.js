import { DEFAULT_OPTIONS } from "./lib/query.js";
import {
  AI_PRESETS,
  DEFAULT_AI_OPTIONS,
  normalizeChatCompletionsUrl,
  testAiConnection
} from "./lib/ai.js";

const form = document.getElementById("options-form");
const modeRadios = [...document.querySelectorAll('input[name="query_mode"]')];
const customApiSection = document.getElementById("custom-api-section");
const apiUrlInput = document.getElementById("api-url");
const apiErrorEl = document.getElementById("api-error");
const fallbackToggle = document.getElementById("fallback-to-direct");
const showIcpToggle = document.getElementById("show-icp");
const showSecurityToggle = document.getElementById("show-security");
const showWhoisToggle = document.getElementById("show-whois");
const showDnsToggle = document.getElementById("show-dns");
const enableRiskBadgeToggle = document.getElementById("enable-risk-badge");
const autoPrefetchToggle = document.getElementById("auto-prefetch-domain");
const cacheTtlInput = document.getElementById("cache-ttl");
const clearCacheBtn = document.getElementById("clear-cache-btn");
const cacheStatusEl = document.getElementById("cache-status");
const saveStatusEl = document.getElementById("save-status");

// AI elements
const aiEnabledToggle = document.getElementById("ai-enabled");
const aiConfigSection = document.getElementById("ai-config-section");
const aiBaseUrlInput = document.getElementById("ai-base-url");
const aiModelInput = document.getElementById("ai-model");
const aiApiKeyInput = document.getElementById("ai-api-key");
const aiAutoAnalyzeToggle = document.getElementById("ai-auto-analyze");
const toggleKeyBtn = document.getElementById("toggle-key-btn");
const testAiBtn = document.getElementById("test-ai-btn");
const aiStatusEl = document.getElementById("ai-status");
const presetButtons = [...document.querySelectorAll(".preset-chip")];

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

function syncAiVisibility() {
  aiConfigSection.classList.toggle("hidden", !aiEnabledToggle.checked);
  if (!aiEnabledToggle.checked) {
    setAiStatus("", "");
  }
}

function setAiStatus(text, tone = "") {
  aiStatusEl.textContent = text;
  aiStatusEl.classList.remove("hidden", "ok", "err");
  if (!text) {
    aiStatusEl.classList.add("hidden");
    return;
  }
  if (tone) aiStatusEl.classList.add(tone);
}

modeRadios.forEach((r) => r.addEventListener("change", syncModeVisibility));
aiEnabledToggle.addEventListener("change", syncAiVisibility);

presetButtons.forEach((btn) => {
  btn.addEventListener("click", () => {
    const preset = AI_PRESETS[btn.dataset.preset];
    if (!preset) return;
    aiBaseUrlInput.value = preset.baseUrl;
    aiModelInput.value = preset.model;
    setAiStatus(`已填充 ${preset.label} 预设，请填入 API Key 后测试连接`, "");
  });
});

toggleKeyBtn.addEventListener("click", () => {
  const isHidden = aiApiKeyInput.type === "password";
  aiApiKeyInput.type = isHidden ? "text" : "password";
  toggleKeyBtn.textContent = isHidden ? "隐藏" : "显示";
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

testAiBtn.addEventListener("click", async () => {
  const baseUrl = aiBaseUrlInput.value.trim();
  const model = aiModelInput.value.trim();
  const apiKey = aiApiKeyInput.value.trim();

  const endpoint = normalizeChatCompletionsUrl(baseUrl);
  if (!endpoint) {
    setAiStatus("请先填写有效的 HTTP 或 HTTPS Base URL", "err");
    aiBaseUrlInput.focus();
    return;
  }
  if (!model) {
    setAiStatus("请填写模型名称（例如 deepseek-chat / gpt-4o-mini）", "err");
    aiModelInput.focus();
    return;
  }

  const granted = await ensureHostPermission(endpoint);
  if (!granted) {
    setAiStatus(`未授予 ${endpoint.hostname} 的网络访问权限`, "err");
    return;
  }

  testAiBtn.disabled = true;
  setAiStatus("正在测试连接...", "");
  try {
    const result = await testAiConnection({ baseUrl, apiKey, model });
    if (result.ok) {
      setAiStatus(`连接成功（响应耗时 ${result.latencyMs}ms）`, "ok");
    } else {
      setAiStatus(result.error || "连接失败", "err");
    }
  } finally {
    testAiBtn.disabled = false;
  }
});

async function refreshCacheCount() {
  try {
    const all = await chrome.storage.local.get(null);
    const count = Object.keys(all || {}).filter(
      (k) => k.startsWith("cache:") || k.startsWith("ai_cache:")
    ).length;
    cacheStatusEl.textContent = count > 0 ? `当前已缓存 ${count} 条` : "当前无缓存";
  } catch {
    cacheStatusEl.textContent = "";
  }
}

clearCacheBtn.addEventListener("click", async () => {
  try {
    const all = await chrome.storage.local.get(null);
    const cacheKeys = Object.keys(all || {}).filter(
      (k) => k.startsWith("cache:") || k.startsWith("ai_cache:")
    );
    if (cacheKeys.length > 0) {
      await chrome.storage.local.remove(cacheKeys);
    }
    cacheStatusEl.textContent = `已清空 ${cacheKeys.length} 条缓存`;
    setTimeout(refreshCacheCount, 2200);
  } catch {
    cacheStatusEl.textContent = "清空缓存失败";
  }
});

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  apiErrorEl.classList.add("hidden");
  setAiStatus("", "");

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

  const aiEnabled = aiEnabledToggle.checked;
  const aiBaseUrl = aiBaseUrlInput.value.trim();
  const aiModel = aiModelInput.value.trim();
  const aiApiKey = aiApiKeyInput.value.trim();

  if (aiEnabled) {
    const aiEndpoint = normalizeChatCompletionsUrl(aiBaseUrl);
    if (!aiEndpoint) {
      setAiStatus("请输入有效的 AI Base URL（如 https://api.deepseek.com/v1）", "err");
      aiBaseUrlInput.focus();
      return;
    }
    if (!aiModel) {
      setAiStatus("请输入模型名称（Model）", "err");
      aiModelInput.focus();
      return;
    }
    const isLocal = aiEndpoint.hostname === "localhost" || aiEndpoint.hostname === "127.0.0.1";
    if (!aiApiKey && !isLocal) {
      setAiStatus("请输入 API Key（本地 Ollama 接口可留空）", "err");
      aiApiKeyInput.focus();
      return;
    }
    const aiGranted = await ensureHostPermission(aiEndpoint);
    if (!aiGranted) {
      setAiStatus(`未授予 ${aiEndpoint.hostname} 的网络访问权限，请允许授权后重试`, "err");
      return;
    }
  }

  if (!showIcpToggle.checked && !showSecurityToggle.checked && !showWhoisToggle.checked && !showDnsToggle.checked) {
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
    ...DEFAULT_AI_OPTIONS,
    query_mode: queryMode,
    api_url: apiUrl,
    fallback_to_direct: fallbackToggle.checked,
    show_icp: showIcpToggle.checked,
    show_security: showSecurityToggle.checked,
    show_whois: showWhoisToggle.checked,
    show_dns: showDnsToggle.checked,
    enable_risk_badge: enableRiskBadgeToggle.checked,
    auto_prefetch_domain: autoPrefetchToggle.checked,
    cache_ttl_minutes: ttl,
    ai_enabled: aiEnabled,
    ai_base_url: aiBaseUrl || DEFAULT_AI_OPTIONS.ai_base_url,
    ai_model: aiModel || DEFAULT_AI_OPTIONS.ai_model,
    ai_auto_analyze: aiAutoAnalyzeToggle.checked
  };

  try {
    await chrome.storage.local.set({ ai_secrets: { api_key: aiApiKey } });
  } catch {
    setAiStatus("保存本机 API Key 失败，请重试", "err");
    return;
  }

  chrome.storage.sync.set({ options }, () => {
    saveStatusEl.textContent = chrome.runtime.lastError ? "保存失败，请重试" : "设置已保存";
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => {
      saveStatusEl.textContent = "";
    }, 2500);
  });
});

async function loadInitialOptions() {
  const [syncOpts, localSecrets] = await Promise.all([
    new Promise((resolve) => {
      chrome.storage.sync.get("options", (res) => {
        if (chrome.runtime.lastError) {
          resolve({});
          return;
        }
        resolve(res?.options || {});
      });
    }),
    new Promise((resolve) => {
      chrome.storage.local.get("ai_secrets", (res) => {
        if (chrome.runtime.lastError) {
          resolve({});
          return;
        }
        resolve(res?.ai_secrets || {});
      });
    })
  ]);

  const opts = { ...DEFAULT_OPTIONS, ...DEFAULT_AI_OPTIONS, ...syncOpts };
  modeRadios.forEach((r) => {
    r.checked = r.value === opts.query_mode;
  });
  apiUrlInput.value = opts.api_url || "";
  fallbackToggle.checked = opts.fallback_to_direct !== false;
  showIcpToggle.checked = opts.show_icp !== false;
  showSecurityToggle.checked = opts.show_security !== false;
  showWhoisToggle.checked = opts.show_whois !== false;
  showDnsToggle.checked = opts.show_dns !== false;
  enableRiskBadgeToggle.checked = opts.enable_risk_badge !== false;
  autoPrefetchToggle.checked = Boolean(opts.auto_prefetch_domain);
  cacheTtlInput.value = String(opts.cache_ttl_minutes ?? 30);

  aiEnabledToggle.checked = Boolean(opts.ai_enabled);
  aiBaseUrlInput.value = opts.ai_base_url || DEFAULT_AI_OPTIONS.ai_base_url;
  aiModelInput.value = opts.ai_model || DEFAULT_AI_OPTIONS.ai_model;
  aiAutoAnalyzeToggle.checked = Boolean(opts.ai_auto_analyze);
  aiApiKeyInput.value = localSecrets?.api_key || "";

  syncModeVisibility();
  syncAiVisibility();
  refreshCacheCount();
}

loadInitialOptions();
