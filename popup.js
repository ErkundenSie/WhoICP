import { normalizeDomainInput, parseHttpHostname } from "./lib/domain.js";
import { DEFAULT_OPTIONS, ERROR_MSG, queryDomain } from "./lib/query.js";
import { DEFAULT_AI_OPTIONS, analyzeWebsiteTrust, getCachedAiTrust } from "./lib/ai.js";

const contentEl = document.getElementById("content");
const domainInput = document.getElementById("domain-input");
const queryForm = document.getElementById("query-form");
const refreshBtn = document.getElementById("refresh-btn");
const optionsBtn = document.getElementById("options-btn");
const sourceBadge = document.getElementById("source-badge");

let currentOptions = { ...DEFAULT_OPTIONS, ...DEFAULT_AI_OPTIONS };
let currentAiApiKey = "";
let currentDomain = "";
let activeTabInfo = { hostname: "", protocol: "", title: "" };
let activeQuerySeq = 0;
let activeAbortController = null;
let activeAiSeq = 0;
let activeAiController = null;
let toastTimer;

const VERDICT_LABELS = {
  official: "高度可信",
  trusted: "正规站点",
  caution: "需谨慎核验",
  suspicious: "高风险 · 疑似仿冒"
};

const OFFICIAL_LABELS = {
  yes: "官方站点",
  likely: "大概率官网",
  uncertain: "无法确认官网",
  no: "非官网/仿冒"
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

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

function renderAiIdle(aiCard, hostname, data, isPendingData = false) {
  aiCard.className = "ai-card";
  aiCard.replaceChildren();

  const bar = el("div", "ai-bar");
  const textBox = el("div", "ai-bar-text");
  textBox.append(el("p", "ai-bar-title", "AI 官网与可信度鉴别"));

  if (!currentOptions.ai_enabled) {
    textBox.append(el("p", "ai-bar-sub", "配置 OpenAI / DeepSeek 等接口后可研判真伪"));
    const cfgBtn = el("button", "ai-trigger-btn subtle", "前往配置");
    cfgBtn.type = "button";
    cfgBtn.addEventListener("click", () => chrome.runtime.openOptionsPage());
    bar.append(textBox, cfgBtn);
  } else if (isPendingData) {
    textBox.append(el("p", "ai-bar-sub", "正在收集备案与域名数据，完成后即可鉴别"));
    const waitBtn = el("button", "ai-trigger-btn subtle", "准备中");
    waitBtn.type = "button";
    waitBtn.disabled = true;
    bar.append(textBox, waitBtn);
  } else {
    textBox.append(el("p", "ai-bar-sub", "综合域名、备案、WHOIS 与节点特征判断是否为官网"));
    const runBtn = el("button", "ai-trigger-btn", "AI 鉴别");
    runBtn.type = "button";
    runBtn.addEventListener("click", () => runAiAnalysis(aiCard, hostname, data, false));
    bar.append(textBox, runBtn);
  }

  aiCard.append(bar);
}

function renderAiLoading(aiCard) {
  aiCard.className = "ai-card";
  aiCard.replaceChildren();
  const box = el("div", "ai-loading");
  box.append(
    el("p", "ai-loading-text", "AI 正在综合分析域名、备案与注册特征..."),
    el("div", "skeleton-line wide"),
    el("div", "skeleton-line")
  );
  aiCard.append(box);
}

function renderAiError(aiCard, message, hostname, data) {
  aiCard.className = "ai-card verdict-suspicious";
  aiCard.replaceChildren();
  const box = el("div", "ai-error-box");
  box.append(el("span", "", message));
  const acts = el("div", "ai-head-right");
  const retryBtn = el("button", "ai-mini-btn", "重试");
  retryBtn.type = "button";
  retryBtn.addEventListener("click", () => runAiAnalysis(aiCard, hostname, data, true));
  const optBtn = el("button", "ai-mini-btn", "设置");
  optBtn.type = "button";
  optBtn.addEventListener("click", () => chrome.runtime.openOptionsPage());
  acts.append(retryBtn, optBtn);
  box.append(acts);
  aiCard.append(box);
}

function renderAiVerdict(aiCard, result, hostname, data) {
  const verdict = result.verdict || "caution";
  const isPositive = verdict === "official" || verdict === "trusted";
  const autoExpand = verdict === "suspicious";

  aiCard.className = `ai-card verdict-${verdict}`;
  aiCard.replaceChildren();

  const head = el("div", "ai-head");
  const badges = el("div", "ai-badges");
  const verdictPill = el("span", "ai-verdict-pill");
  verdictPill.append(
    el("span", "ai-dot"),
    document.createTextNode(VERDICT_LABELS[verdict] || "需谨慎核验")
  );
  badges.append(
    verdictPill,
    el("span", "ai-official-tag", OFFICIAL_LABELS[result.isOfficial] || "待核验")
  );

  const scoreTier = result.score >= 75 ? "high" : result.score >= 45 ? "mid" : "low";
  const right = el("div", "ai-head-right");
  right.append(el("span", `ai-score ${scoreTier}`, `${result.score} 分`));
  const reBtn = el("button", "ai-mini-btn", "重测");
  reBtn.type = "button";
  reBtn.title = "忽略缓存重新执行 AI 鉴别";
  reBtn.addEventListener("click", () => runAiAnalysis(aiCard, hostname, data, true));
  right.append(reBtn);

  head.append(badges, right);
  aiCard.append(head);

  const body = el("div", "ai-body");
  body.append(el("p", "ai-summary", result.summary));

  const reasons = Array.isArray(result.reasons) ? result.reasons : [];
  const risks = Array.isArray(result.risks) ? result.risks : [];
  const hasDetails = reasons.length > 0 || risks.length > 0;

  if (hasDetails) {
    const details = el("div", `ai-details${autoExpand ? "" : " hidden"}`);

    if (reasons.length > 0) {
      const ul = el("ul", "ai-list");
      for (const reason of reasons) {
        ul.append(el("li", "", reason));
      }
      details.append(ul);
    }

    if (risks.length > 0) {
      const riskBox = el("div", `ai-risks${isPositive ? " subtle" : ""}`);
      const prefix = isPositive ? "补充提示：" : "风险提示：";
      riskBox.textContent = `${prefix}${risks.join("；")}`;
      details.append(riskBox);
    }

    const meta = el("div", "ai-meta");
    meta.append(
      el("span", "", "AI 研判仅供参考"),
      el("span", "", result._fromCache ? `${result._model || "AI"} · 已缓存` : (result._model || "AI"))
    );
    details.append(meta);

    const toggleRow = el("button", "ai-details-toggle");
    toggleRow.type = "button";
    toggleRow.setAttribute("aria-expanded", String(autoExpand));

    const summaryCount = reasons.length > 0 ? `${reasons.length} 条依据` : "详情";
    const riskHint = risks.length > 0 ? (isPositive ? " · 含提示" : " · 含风险提醒") : "";
    const leftText = el("span", "ai-toggle-label", autoExpand ? "收起分析详情" : `查看 ${summaryCount}${riskHint}`);
    const rightMeta = el("span", "ai-toggle-right", autoExpand ? "收起 ▴" : `${result._model || "AI"} ▾`);
    toggleRow.append(leftText, rightMeta);

    toggleRow.addEventListener("click", () => {
      const expanded = details.classList.toggle("hidden") === false;
      toggleRow.setAttribute("aria-expanded", String(expanded));
      leftText.textContent = expanded ? "收起分析详情" : `查看 ${summaryCount}${riskHint}`;
      rightMeta.textContent = expanded ? "收起 ▴" : `${result._model || "AI"} ▾`;
    });

    body.append(details, toggleRow);
  }

  aiCard.append(body);
}

async function runAiAnalysis(aiCard, hostname, data, forceRefresh = false) {
  const aiSeq = ++activeAiSeq;
  if (activeAiController) {
    activeAiController.abort();
  }
  const controller = new AbortController();
  activeAiController = controller;

  renderAiLoading(aiCard);

  const isSameAsActiveTab = activeTabInfo.hostname === hostname;
  try {
    const result = await analyzeWebsiteTrust({
      hostname,
      protocol: isSameAsActiveTab ? activeTabInfo.protocol : "",
      pageTitle: isSameAsActiveTab ? activeTabInfo.title : "",
      data,
      aiOptions: currentOptions,
      apiKey: currentAiApiKey,
      cacheTtlMinutes: currentOptions.cache_ttl_minutes,
      forceRefresh,
      storage: chrome.storage?.local,
      signal: controller.signal
    });
    if (aiSeq !== activeAiSeq) return;
    if (result.error) {
      renderAiError(aiCard, result.error, hostname, data);
      return;
    }
    renderAiVerdict(aiCard, result, hostname, data);
  } catch (err) {
    if (aiSeq !== activeAiSeq || controller.signal.aborted) return;
    renderAiError(aiCard, "AI 鉴别中断，请重试", hostname, data);
  } finally {
    if (aiSeq === activeAiSeq) {
      activeAiController = null;
    }
  }
}

function createPendingSection(title, subtitle) {
  const sec = createSection(title, subtitle);
  const box = el("div", "section-pending");
  box.append(el("div", "skeleton-line wide"), el("div", "skeleton-line"));
  sec.append(box);
  return sec;
}

function renderResult(data, hostname, { isPartial = false, querySeq = activeQuerySeq } = {}) {
  contentEl.replaceChildren();

  if (data.warn) {
    contentEl.append(el("div", "banner banner-warn", data.warn));
  }

  if (!isPartial && data.msg && !data.icp && !data.whois && !data.dns) {
    renderError(data.msg);
    return;
  }

  if (data.msg) {
    contentEl.append(el("div", "banner banner-warn", data.msg));
  }

  const pending = data._pending || {};

  // 0. AI Trust & Official-Site Card (top of panel, before ICP)
  const aiCard = el("section", "ai-card");
  renderAiIdle(aiCard, hostname, data, isPartial);
  contentEl.append(aiCard);

  if (!isPartial && currentOptions.ai_enabled) {
    const isSameAsActiveTab = activeTabInfo.hostname === hostname;
    void getCachedAiTrust({
      hostname,
      protocol: isSameAsActiveTab ? activeTabInfo.protocol : "",
      pageTitle: isSameAsActiveTab ? activeTabInfo.title : "",
      data,
      aiOptions: currentOptions,
      cacheTtlMinutes: currentOptions.cache_ttl_minutes,
      storage: chrome.storage?.local
    }).then((cachedVerdict) => {
      if (querySeq !== activeQuerySeq || !aiCard.isConnected) return;
      if (cachedVerdict) {
        renderAiVerdict(aiCard, cachedVerdict, hostname, data);
      } else if (currentOptions.ai_auto_analyze) {
        void runAiAnalysis(aiCard, hostname, data, false);
      }
    });
  }

  // 1. ICP section
  if (currentOptions.show_icp) {
    if (data.icp) {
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
    } else if (pending.icp) {
      contentEl.append(createPendingSection("ICP 备案", "查询中..."));
    }
  }

  // 2. WHOIS section
  if (currentOptions.show_whois) {
    if (data.whois) {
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
    } else if (pending.whois) {
      contentEl.append(createPendingSection("WHOIS", "查询中..."));
    }
  }

  // 3. DNS section
  if (currentOptions.show_dns) {
    if (data.dns) {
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
    } else if (pending.dns) {
      contentEl.append(createPendingSection("DNS 解析", "查询中..."));
    }
  }

  if (isPartial) {
    resetSourceBadge("加载中...");
  } else if (data._fromCache) {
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
  if (activeAiController) {
    activeAiController.abort();
    activeAiController = null;
  }
  activeAiSeq++;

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
      signal: controller.signal,
      onPartial: (partial) => {
        if (seq !== activeQuerySeq || controller.signal.aborted) return;
        renderResult(partial, hostname, { isPartial: true, querySeq: seq });
      }
    });
    if (seq !== activeQuerySeq) return;
    renderResult(data, hostname, { isPartial: false, querySeq: seq });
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

async function loadOptionsAndSecrets() {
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
  return {
    options: { ...DEFAULT_OPTIONS, ...DEFAULT_AI_OPTIONS, ...syncOpts },
    apiKey: localSecrets?.api_key || ""
  };
}

async function getActiveTabInfo() {
  return new Promise((resolve) => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (chrome.runtime.lastError || !tabs?.[0]) {
        resolve({ url: "", title: "" });
        return;
      }
      resolve({ url: tabs[0].url || "", title: tabs[0].title || "" });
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
  const [loaded, tab] = await Promise.all([loadOptionsAndSecrets(), getActiveTabInfo()]);
  currentOptions = loaded.options;
  currentAiApiKey = loaded.apiKey;
  resetSourceBadge();

  const hostname = parseHttpHostname(tab.url);
  if (hostname) {
    activeTabInfo = {
      hostname,
      protocol: tab.url.startsWith("https://") ? "https" : "http",
      title: tab.title || ""
    };
  }

  if (!hostname) {
    refreshBtn.disabled = true;
    renderError(ERROR_MSG.invalidPage, false);
    domainInput.focus();
    return;
  }

  await runQuery(hostname, false);
}

init();
