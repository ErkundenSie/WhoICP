import { hasIcpSuffix, parseHttpHostname } from "./lib/domain.js";
import { DEFAULT_OPTIONS } from "./lib/query.js";

const COLOR_ICONS = {
  16: "icons/icon16.png",
  32: "icons/icon32.png",
  48: "icons/icon48.png",
  64: "icons/icon64.png",
  128: "icons/icon128.png"
};

const GREY_ICON = "icons/icon_grey.png";

chrome.runtime.onInstalled.addListener((details) => {
  if (details.reason === chrome.runtime.OnInstalledReason.INSTALL) {
    chrome.storage.sync.get("options", (res) => {
      if (!res?.options) {
        chrome.storage.sync.set({ options: DEFAULT_OPTIONS });
      }
    });
  }
});

function updateActionIconByTabUrl(tabId, rawUrl) {
  if (typeof tabId !== "number" || tabId < 0) return;
  const hostname = parseHttpHostname(rawUrl);
  const path = hostname && hasIcpSuffix(hostname) ? COLOR_ICONS : GREY_ICON;
  try {
    chrome.action.setIcon({ path, tabId }, () => {
      // Ignore errors if tab closed mid-update
      void chrome.runtime.lastError;
    });
  } catch {
    // ignore
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" && !changeInfo.url) return;
  updateActionIconByTabUrl(tabId, changeInfo.url || tab?.url);
});

chrome.tabs.onActivated.addListener(({ tabId }) => {
  chrome.tabs.get(tabId, (tab) => {
    if (chrome.runtime.lastError || !tab) return;
    updateActionIconByTabUrl(tabId, tab.url);
  });
});
