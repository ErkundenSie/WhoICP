import { getRegistrableDomain, isIpAddress, isLocalHostname, parseHttpHostname } from "./lib/domain.js";
import { DEFAULT_OPTIONS } from "./lib/query.js";
import {
  checkCloudflareSecurityBlock,
  computeToolbarRiskPresentation,
  matchKnownBrandByDomain
} from "./lib/trust-signals.js";

const COLOR_ICONS = {
  16: "icons/icon16.png",
  32: "icons/icon32.png",
  48: "icons/icon48.png",
  64: "icons/icon64.png",
  128: "icons/icon128.png"
};

const GREY_ICON = "icons/icon_grey.png";
const THREAT_CACHE_TTL_MS = 30 * 60 * 1000;
const MAX_THREAT_CACHE = 300;

const threatCache = new Map(); // hostname -> { threatIntel, savedAt }
const inFlightChecks = new Map(); // hostname -> Promise<threatIntel>
let cachedRiskBadgeEnabled = null;

function safeActionCall(fn) {
  try {
    fn();
  } catch {
    // ignore if tab closed mid-update
  }
}

function applyPresentation(tabId, isActiveWeb, presentation) {
  const path = isActiveWeb ? COLOR_ICONS : GREY_ICON;
  safeActionCall(() => {
    chrome.action.setIcon({ path, tabId }, () => void chrome.runtime.lastError);
  });
  safeActionCall(() => {
    chrome.action.setBadgeText({ text: presentation.badgeText || "", tabId }, () => void chrome.runtime.lastError);
  });
  if (presentation.badgeBg) {
    safeActionCall(() => {
      chrome.action.setBadgeBackgroundColor({ color: presentation.badgeBg, tabId }, () => void chrome.runtime.lastError);
    });
  }
  if (presentation.badgeColor && chrome.action.setBadgeTextColor) {
    safeActionCall(() => {
      chrome.action.setBadgeTextColor({ color: presentation.badgeColor, tabId }, () => void chrome.runtime.lastError);
    });
  }
  safeActionCall(() => {
    chrome.action.setTitle({ title: presentation.title || "WhoICP", tabId }, () => void chrome.runtime.lastError);
  });
}

async function isRiskBadgeEnabled() {
  if (cachedRiskBadgeEnabled !== null) return cachedRiskBadgeEnabled;
  return new Promise((resolve) => {
    chrome.storage.sync.get("options", (res) => {
      if (chrome.runtime.lastError) {
        resolve(true);
        return;
      }
      const enabled = res?.options?.enable_risk_badge !== false;
      cachedRiskBadgeEnabled = enabled;
      resolve(enabled);
    });
  });
}

async function getThreatIntelCached(hostname) {
  const now = Date.now();
  const cached = threatCache.get(hostname);
  if (cached && now - cached.savedAt < THREAT_CACHE_TTL_MS) {
    return cached.threatIntel;
  }
  if (inFlightChecks.has(hostname)) {
    return inFlightChecks.get(hostname);
  }

  const promise = checkCloudflareSecurityBlock(hostname, [])
    .then((threatIntel) => {
      if (threatCache.size >= MAX_THREAT_CACHE) {
        const oldestKey = threatCache.keys().next().value;
        if (oldestKey) threatCache.delete(oldestKey);
      }
      if (threatIntel.checked) {
        threatCache.set(hostname, { threatIntel, savedAt: Date.now() });
      }
      return threatIntel;
    })
    .catch(() => ({ checked: false, cloudflareBlocked: false }))
    .finally(() => {
      inFlightChecks.delete(hostname);
    });

  inFlightChecks.set(hostname, promise);
  return promise;
}

async function updateActionStateByTab(tabId, rawUrl, rawTitle = "") {
  if (typeof tabId !== "number" || tabId < 0) return;
  const hostname = parseHttpHostname(rawUrl);
  const isPublicWeb = Boolean(hostname && !isIpAddress(hostname) && !isLocalHostname(hostname));

  if (!isPublicWeb) {
    applyPresentation(tabId, false, { badgeText: "", title: "WhoICP" });
    return;
  }

  const badgeEnabled = await isRiskBadgeEnabled();
  if (!badgeEnabled) {
    applyPresentation(tabId, true, { badgeText: "", title: "WhoICP" });
    return;
  }

  const rootDomain = getRegistrableDomain(hostname);
  const protocol = String(rawUrl || "").startsWith("https://") ? "https" : "http";
  const cachedThreat = threatCache.get(hostname);
  const initialThreat = cachedThreat && Date.now() - cachedThreat.savedAt < THREAT_CACHE_TTL_MS
    ? cachedThreat.threatIntel
    : null;

  // Phase 1: 0ms instant deterministic local pre-check
  const initialPresentation = computeToolbarRiskPresentation({
    hostname,
    rootDomain,
    protocol,
    pageTitle: rawTitle || "",
    liveSecurity: initialThreat ? { threatIntel: initialThreat } : null
  });
  applyPresentation(tabId, true, initialPresentation);

  // Phase 2: Lightweight async Cloudflare Security DoH check (skip known brands or already high-risk)
  if (initialThreat || initialPresentation.level === "high" || matchKnownBrandByDomain(rootDomain)) {
    return;
  }

  const threatIntel = await getThreatIntelCached(hostname);
  if (!threatIntel.cloudflareBlocked) return;

  // Verify tab still displays the same hostname before applying async high-risk alert
  chrome.tabs.get(tabId, (latestTab) => {
    if (chrome.runtime.lastError || !latestTab) return;
    if (parseHttpHostname(latestTab.url) !== hostname) return;
    const upgraded = computeToolbarRiskPresentation({
      hostname,
      rootDomain,
      protocol,
      pageTitle: latestTab.title || rawTitle || "",
      liveSecurity: { threatIntel }
    });
    applyPresentation(tabId, true, upgraded);
  });
}

function syncActiveTabIcon() {
  try {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (chrome.runtime.lastError || !tabs?.[0]) return;
      void updateActionStateByTab(tabs[0].id, tabs[0].url, tabs[0].title);
    });
  } catch {
    // ignore
  }
}

chrome.runtime.onInstalled.addListener((details) => {
  if (details.reason === chrome.runtime.OnInstalledReason.INSTALL) {
    chrome.storage.sync.get("options", (res) => {
      if (chrome.runtime.lastError) return;
      if (!res?.options) {
        chrome.storage.sync.set({ options: DEFAULT_OPTIONS });
      }
    });
  }
  syncActiveTabIcon();
});

chrome.runtime.onStartup.addListener(() => {
  syncActiveTabIcon();
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "sync" || !changes.options) return;
  cachedRiskBadgeEnabled = changes.options.newValue?.enable_risk_badge !== false;
  syncActiveTabIcon();
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" && !changeInfo.url && !changeInfo.title) return;
  void updateActionStateByTab(tabId, changeInfo.url || tab?.url, changeInfo.title || tab?.title);
});

chrome.tabs.onActivated.addListener(({ tabId }) => {
  chrome.tabs.get(tabId, (tab) => {
    if (chrome.runtime.lastError || !tab) return;
    void updateActionStateByTab(tabId, tab.url, tab.title);
  });
});

chrome.runtime.onMessage.addListener((message) => {
  if (!message || message.type !== "WHOICP_UPDATE_TAB_BADGE") return;
  const { tabId, hostname, protocol, pageTitle, data, aiVerdict } = message;
  if (typeof tabId !== "number" || tabId < 0 || !hostname) return;

  void isRiskBadgeEnabled().then((enabled) => {
    if (!enabled) return;
    chrome.tabs.get(tabId, (tab) => {
      if (chrome.runtime.lastError || !tab) return;
      if (parseHttpHostname(tab.url) !== hostname) return;
      if (data?.security?.threatIntel?.checked) {
        threatCache.set(hostname, { threatIntel: data.security.threatIntel, savedAt: Date.now() });
      }
      const presentation = computeToolbarRiskPresentation({
        hostname,
        rootDomain: getRegistrableDomain(hostname),
        protocol: protocol || "",
        pageTitle: pageTitle || tab.title || "",
        data: data || {},
        liveSecurity: data?.security || null,
        aiVerdict: aiVerdict || ""
      });
      applyPresentation(tabId, true, presentation);
    });
  });
});
