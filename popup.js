import { normalizeDomainInput, parseHttpHostname } from "./lib/domain.js";
import { DEFAULT_OPTIONS, ERROR_MSG, queryDomain } from "./lib/query.js";

const contentEl = document.getElementById("content");
const domainInput = document.getElementById("domain-input");
const queryForm = document.getElementById("query-form");
const refreshBtn = document.getElementById("refresh-btn");
const optionsBtn = document.getElementById("options-btn");
const sourceBadge = document.getElementById("source-badge");

let currentOptions = { ...DEFAULT_OPTIONS };
let currentDomain = "";
let activeQuerySeq = 0;
let activeAbortController = null;
let toastTimer;

function showCopyToast(message) {
  let toast = document.getElementById("copy-toast");
  if (!toast) {
    toast = el("div", "copy-toast");
    toast.id = "copy-toast";
    toast.setAttribute("role", "status");
    toast.setAttribute("aria-live", "polite");
    document.body.append(toast);
  }
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("show"), 1400);
}

async function copyValue(text) {
  if (!text || text === "-") return;
  try {
    await navigator.clipboard.writeText(text);
    showCopyToast(`已复制：${text}`);
  } catch {
    showCopyToast("复制失败，请手动选择");
  }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function formatDate(rawDate) {
  if (!rawDate) return "-";
  const d = new Date(rawDate);
  if (Number.isNaN(d.getTime())) return String(rawDate);
  try {
    return new Intl.DateTimeFormat("zh-CN", {
      timeZone: "Asia/Shanghai",
      year: "numeric",
      month: "2-digit",
      day: "2-digit"
    })
      .format(d)
      .replace(/\//g, "-");
  } catch {
    return d.toLocaleDateString();
  }
}

function formatDateTime(rawDate) {
  if (!rawDate) return "-";
  const d = new Date(rawDate);
  if (Number.isNaN(d.getTime())) return String(rawDate);
  try {
    const str = new Intl.DateTimeFormat("zh-CN", {
      timeZone: "Asia/Shanghai",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false
    })
      .format(d)
      .replace(/\//g, "-");
    return `${str} 北京时间`;
  } catch {
    return String(rawDate);
  }
}

function formatDomainStatus(status) {
  return String(status).replace(/\s+https?:\/\/\S+$/i, "").trim();
}

function createSection(title, subtitle) {
  const sec = el("section", "result-section");
  const head = el("div", "section-heading");
  head.append(el("h2", "", title), el("span", "", subtitle));
  sec.append(head);
  return sec;
}

function createRow(label, valueNodeOrText) {
  const row = el("div", "info-row");
  row.append(el("span", "label", label));
  if (valueNodeOrText instanceof Node) {
    row.append(valueNodeOrText);
  } else {
    row.append(el("div", "value", valueNodeOrText || "-"));
  }
  return row;
}

function createChipList(items, formatter = (v) => v) {
  const box = el("div", "value chip-list");
  if (!Array.isArray(items) || items.length === 0) {
    box.append(el("span", "value-chip", "-"));
    return box;
  }
  for (const item of items) {
    const formatted = formatter(item);
    const chip = el("button", "value-chip copyable", formatted);
    chip.type = "button";
    chip.title = "点击复制";
    chip.addEventListener("click", () => copyValue(formatted));
    box.append(chip);
  }
  return box;
}

function renderLoading(domain) {
  contentEl.replaceChildren();
  const box = el("div", "loading-box");
  box.append(
    el("p", "loading-text", `正在查询 ${domain} ...`),
    el("div", "skeleton-line"),
    el("div", "skeleton-line wide"),
    el("div", "skeleton-card")
  );
  contentEl.append(box);
}

function resetSourceBadge(label) {
  sourceBadge.textContent = label || (currentOptions.query_mode === "custom" ? "自定义 API" : "直连");
  sourceBadge.title = currentOptions.query_mode === "custom" ? "自定义后端 API 查询" : "内置免 Token 直连查询";
  sourceBadge.classList.remove("clickable");
}

function renderError(message, showRetry = true) {
  resetSourceBadge();
  contentEl.replaceChildren();
  const card = el("div", "state-card");
  card.append(el("strong", "", "查询未完成"), el("p", "", message));

  const actions = el("div", "state-actions");
  if (showRetry && currentDomain) {
    const retryBtn = el("button", "pill-btn", "重新查询");
    retryBtn.type = "button";
    retryBtn.addEventListener("click", () => runQuery(currentDomain, true));
    actions.append(retryBtn);
  }
  const optBtn = el("button", "pill-btn", "检查设置");
  optBtn.type = "button";
  optBtn.addEventListener("click", () => chrome.runtime.openOptionsPage());
  actions.append(optBtn);

  card.append(actions);
  contentEl.append(card);
}

function renderResult(data) {
  contentEl.replaceChildren();

  if (data.warn) {
    contentEl.append(el("div", "banner banner-warn", data.warn));
  }

  if (data.msg && !data.icp && !data.whois && !data.dns) {
    renderError(data.msg);
    return;
  }

  if (data.msg) {
    contentEl.append(el("div", "banner banner-warn", data.msg));
  }

  // 1. ICP section
  if (currentOptions.show_icp && data.icp) {
    const sec = createSection("ICP 备案", "主体与许可证");
    if (data.icp.subject && data.icp.website) {
      const list = el("div", "row-list");
      list.append(createRow("备案类型", data.icp.subject.nature || "-"));

      const sponsorVal = el("div", "value");
      const sponsorName = data.icp.subject.name || "-";
      if (data.icp.subject.nature === "企业" && sponsorName !== "-") {
        const link = el("a", "iq-link", sponsorName);
        link.href = `https://www.tianyancha.com/search?key=${encodeURIComponent(sponsorName)}`;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        sponsorVal.append(link);
      } else {
        sponsorVal.textContent = sponsorName;
      }
      list.append(createRow("主办方", sponsorVal));
      const license = data.icp.website.license || data.icp.subject.license || "-";
      if (license !== "-") {
        const licBtn = el("button", "copyable-text", license);
        licBtn.type = "button";
        licBtn.title = "点击复制备案号";
        licBtn.addEventListener("click", () => copyValue(license));
        const licWrap = el("div", "value");
        licWrap.append(licBtn);
        list.append(createRow("备案号", licWrap));
      } else {
        list.append(createRow("备案号", "-"));
      }
      if (data.icp.website.domain) {
        list.append(createRow("备案域名", data.icp.website.domain));
      }
      if (data.icp.subject.updateTime) {
        list.append(createRow("审核日期", formatDate(data.icp.subject.updateTime)));
      }
      sec.append(list);
    } else {
      sec.append(el("p", "empty-copy", data.icp.msg || "未查询到 ICP 备案信息"));
    }
    contentEl.append(sec);
  }

  // 2. WHOIS section
  if (currentOptions.show_whois && data.whois) {
    const sec = createSection("WHOIS", "注册商与域名状态");
    const list = el("div", "row-list");
    list.append(createRow("域名状态", createChipList(data.whois["Domain Status"], formatDomainStatus)));
    list.append(createRow("DNS 服务器", createChipList(data.whois["Name Server"])));
    list.append(createRow("注册日期", formatDateTime(data.whois["Created Date"])));
    list.append(createRow("更新日期", formatDateTime(data.whois["Updated Date"])));
    list.append(createRow("截止日期", formatDateTime(data.whois["Expiry Date"])));
    list.append(createRow("注册商", data.whois.Registrar || "-"));
    if (data.whois["Registrant Organization"]) {
      list.append(createRow("所属机构", data.whois["Registrant Organization"]));
    }
    if (data.whois["Registrant Country"]) {
      list.append(createRow("注册属地", data.whois["Registrant Country"]));
    }
    sec.append(list);
    contentEl.append(sec);
  }

  // 3. DNS section
  if (currentOptions.show_dns && data.dns) {
    const sec = createSection("DNS 解析", "记录与归属地");
    const list = el("div", "row-list");
    list.append(createRow("A 记录", createChipList(data.dns.A)));
    if (Array.isArray(data.dns.AAAA) && data.dns.AAAA.length > 0) {
      list.append(createRow("AAAA", createChipList(data.dns.AAAA)));
    }
    if (Array.isArray(data.dns.CNAME) && data.dns.CNAME.length > 0) {
      list.append(createRow("CNAME", createChipList(data.dns.CNAME)));
    }
    list.append(createRow("NS 记录", createChipList(data.dns.NS)));
    if (data.dns.GEO) {
      list.append(createRow("地理位置", data.dns.GEO.area || "-"));
      list.append(createRow("运营商", data.dns.GEO.isp || "-"));
    }
    sec.append(list);
    contentEl.append(sec);
  }

  if (data._fromCache) {
    sourceBadge.textContent = "已缓存";
    sourceBadge.title = "来自本地缓存，点击立即刷新";
    sourceBadge.classList.add("clickable");
  } else if (data._meta?.source === "direct") {
    sourceBadge.textContent = "直连";
    sourceBadge.title = "内置免 Token 直连查询";
    sourceBadge.classList.remove("clickable");
  } else {
    sourceBadge.textContent = "自定义 API";
    sourceBadge.title = "自定义后端 API 查询";
    sourceBadge.classList.remove("clickable");
  }
}

async function runQuery(hostname, forceRefresh = false) {
  const seq = ++activeQuerySeq;
  if (activeAbortController) {
    activeAbortController.abort();
  }
  const controller = new AbortController();
  activeAbortController = controller;

  currentDomain = hostname;
  domainInput.value = hostname;
  refreshBtn.disabled = true;
  resetSourceBadge("查询中...");
  renderLoading(hostname);

  try {
    const data = await queryDomain(hostname, currentOptions, {
      forceRefresh,
      storage: chrome.storage?.local,
      signal: controller.signal
    });
    if (seq !== activeQuerySeq) return;
    renderResult(data);
  } catch (err) {
    if (seq !== activeQuerySeq || controller.signal.aborted) return;
    renderError(ERROR_MSG.server);
  } finally {
    if (seq === activeQuerySeq) {
      activeAbortController = null;
      refreshBtn.disabled = false;
    }
  }
}

async function loadOptions() {
  return new Promise((resolve) => {
    chrome.storage.sync.get("options", (res) => {
      if (chrome.runtime.lastError) {
        resolve({ ...DEFAULT_OPTIONS });
        return;
      }
      resolve({ ...DEFAULT_OPTIONS, ...(res?.options || {}) });
    });
  });
}

async function getActiveTabUrl() {
  return new Promise((resolve) => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (chrome.runtime.lastError) {
        resolve("");
        return;
      }
      resolve(tabs?.[0]?.url || "");
    });
  });
}

queryForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const parsed = normalizeDomainInput(domainInput.value);
  if (!parsed) {
    renderError("请输入有效的域名或网址，例如 baidu.com", false);
    return;
  }
  runQuery(parsed, true);
});

refreshBtn.addEventListener("click", () => {
  const target = normalizeDomainInput(domainInput.value) || currentDomain;
  if (target) {
    runQuery(target, true);
  }
});

sourceBadge?.addEventListener("click", () => {
  if (!sourceBadge.classList.contains("clickable")) return;
  const target = normalizeDomainInput(domainInput.value) || currentDomain;
  if (target) {
    runQuery(target, true);
  }
});

optionsBtn?.addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

async function init() {
  currentOptions = await loadOptions();
  sourceBadge.textContent = currentOptions.query_mode === "custom" ? "自定义 API" : "直连";
  sourceBadge.classList.remove("clickable");

  const activeUrl = await getActiveTabUrl();
  const hostname = parseHttpHostname(activeUrl);
  if (!hostname) {
    refreshBtn.disabled = true;
    renderError(ERROR_MSG.invalidPage, false);
    domainInput.focus();
    return;
  }

  await runQuery(hostname, false);
}

init();
