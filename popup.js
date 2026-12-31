import { normalizeDomainInput, parseHttpHostname } from "./lib/domain.js";
import { DEFAULT_OPTIONS, ERROR_MSG, queryDomain } from "./lib/query.js";

const contentEl = document.getElementById("content");
const domainInput = document.getElementById("domain-input");
const protoTag = document.getElementById("proto-tag");
const queryForm = document.getElementById("query-form");
const refreshBtn = document.getElementById("refresh-btn");
const optionsBtn = document.getElementById("options-btn");
const sourceBadge = document.getElementById("source-badge");
const statusDot = document.getElementById("status-dot");
const copyToast = document.getElementById("copy-toast");

let currentOptions = { ...DEFAULT_OPTIONS };
let currentDomain = "";
let toastTimer;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function showToast(msg) {
  copyToast.textContent = msg;
  copyToast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    copyToast.classList.remove("show");
  }, 1500);
}

async function copyText(text, triggerEl, copiedLabel) {
  if (!text || text === "-" || currentOptions.click_to_copy === false) return;
  try {
    await navigator.clipboard.writeText(text);
    if (triggerEl) {
      const prev = triggerEl.textContent;
      triggerEl.classList.add("copied");
      if (copiedLabel) triggerEl.textContent = copiedLabel;
      setTimeout(() => {
        triggerEl.classList.remove("copied");
        if (copiedLabel) triggerEl.textContent = prev;
      }, 1500);
    }
    showToast(`已复制：${text}`);
  } catch {
    showToast("复制失败，请手动选择");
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

function computeWhoisLifecycle(createdRaw, expiryRaw) {
  const now = Date.now();
  const created = createdRaw ? new Date(createdRaw).getTime() : NaN;
  const expiry = expiryRaw ? new Date(expiryRaw).getTime() : NaN;
  const createdYear = !Number.isNaN(created) ? String(new Date(created).getFullYear()) : "";
  const expiryDate = formatDate(expiryRaw);

  let percent = 50;
  let expiringSoon = false;
  if (!Number.isNaN(expiry)) {
    const remainingDays = Math.ceil((expiry - now) / (1000 * 60 * 60 * 24));
    expiringSoon = remainingDays <= 90;
    if (!Number.isNaN(created) && expiry > created) {
      percent = Math.round(((now - created) / (expiry - created)) * 100);
      percent = Math.max(8, Math.min(98, percent));
    } else {
      percent = expiringSoon ? 92 : 60;
    }
  }
  return { createdYear, expiryDate, percent, expiringSoon };
}

function renderLoading() {
  contentEl.replaceChildren();

  const hero = el("div", "bento-card");
  hero.style.display = "flex";
  hero.style.flexDirection = "column";
  hero.style.gap = "8px";
  hero.append(el("div", "sk-bar pill"), el("div", "sk-bar title"), el("div", "sk-bar sub"));

  const row = el("div", "bento-grid-2");
  for (let i = 0; i < 2; i++) {
    const tile = el("div", "bento-card bento-tile");
    tile.append(el("div", "sk-bar sm"), el("div", "sk-bar md"), el("div", "sk-bar prog"));
    row.append(tile);
  }

  contentEl.append(hero, row);
}

function renderState({ title, message, isError = false, showExamples = false, showRetry = false }) {
  contentEl.replaceChildren();
  const card = el("div", `bento-card state-card${isError ? " error" : ""}`);
  card.append(el("strong", "", title), el("p", "", message));

  const actions = el("div", "state-actions");
  if (showExamples) {
    for (const sample of ["baidu.com", "github.com"]) {
      const btn = el("button", `chip${sample === "baidu.com" ? " accent" : ""}`, sample);
      btn.type = "button";
      btn.addEventListener("click", () => runQuery(sample, true));
      actions.append(btn);
    }
  }
  if (showRetry && currentDomain) {
    const retryBtn = el("button", "chip accent", "重新查询");
    retryBtn.type = "button";
    retryBtn.addEventListener("click", () => runQuery(currentDomain, true));
    actions.append(retryBtn);
  }
  const optBtn = el("button", "chip", "检查设置");
  optBtn.type = "button";
  optBtn.addEventListener("click", () => chrome.runtime.openOptionsPage());
  actions.append(optBtn);

  card.append(actions);
  contentEl.append(card);
}

function buildIcpCard(icp) {
  const hasRecord = Boolean(icp?.subject && icp?.website);
  if (!hasRecord) {
    const card = el("section", "bento-card unfiled-icp");
    const pill = el("span", "status-pill neutral");
    pill.append(el("span", "pill-dot"), document.createTextNode(icp?.msg || "未查询到 ICP 备案"));
    card.append(
      pill,
      el("p", "unfiled-desc", "该域名属于海外或未备案站点，下方仍正常展示 WHOIS 与 DNS 信息。")
    );
    return card;
  }

  const card = el("section", "bento-card hero-icp");
  const top = el("div", "hero-top");
  const nature = icp.subject.nature && icp.subject.nature !== "-" ? ` · ${icp.subject.nature}` : "";
  const pill = el("span", "status-pill");
  pill.append(el("span", "pill-dot"), document.createTextNode(`工信部已备案${nature}`));
  top.append(pill);

  if (icp.subject.updateTime) {
    top.append(el("span", "meta-date", `${formatDate(icp.subject.updateTime)} 审核`));
  }
  card.append(top);

  const sponsorName = icp.subject.name || "-";
  const titleEl = el("h2", "sponsor-title");
  if (icp.subject.nature === "企业" && sponsorName !== "-") {
    const link = el("a", "sponsor-link");
    link.href = `https://www.tianyancha.com/search?key=${encodeURIComponent(sponsorName)}`;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.append(document.createTextNode(sponsorName), el("span", "ext-arrow", "↗"));
    titleEl.append(link);
  } else {
    titleEl.textContent = sponsorName;
  }
  card.append(titleEl);

  const license = icp.website.license || icp.subject.license || "-";
  const licRow = el("div", "license-row");
  licRow.append(el("span", "license-code", license));
  if (license !== "-" && currentOptions.click_to_copy !== false) {
    const copyBtn = el("button", "copy-pill", "复制备案号");
    copyBtn.type = "button";
    copyBtn.addEventListener("click", () => copyText(license, copyBtn, "✓ 已复制"));
    licRow.append(copyBtn);
  }
  card.append(licRow);
  return card;
}

function buildWhoisTile(whois) {
  const lc = computeWhoisLifecycle(whois["Created Date"], whois["Expiry Date"]);
  const tile = el("section", `bento-card bento-tile${lc.expiringSoon ? " expiring" : ""}`);
  tile.append(
    el("span", "tile-label", lc.expiringSoon ? "WHOIS · 临期提醒" : "WHOIS 生命周期"),
    el("div", "tile-value", lc.expiryDate !== "-" ? `${lc.expiryDate} 到期` : "已注册域名")
  );
  const registrar = whois.Registrar && whois.Registrar !== "-" ? whois.Registrar : "未知注册商";
  const subText = lc.createdYear ? `${lc.createdYear} 注册 · ${registrar}` : registrar;
  const subEl = el("div", "tile-sub mono", subText);
  subEl.title = subText;
  tile.append(subEl);

  const track = el("div", "progress-track");
  const fill = el("div", `progress-fill${lc.expiringSoon ? " warn" : ""}`);
  fill.style.width = `${lc.percent}%`;
  track.append(fill);
  tile.append(track);
  return tile;
}

function buildNodeTile(dns) {
  const tile = el("section", "bento-card bento-tile");
  const area = dns?.GEO?.area || "解析节点";
  const isp = dns?.GEO?.isp || (dns?.A?.length ? "IPv4 已解析" : "暂无归属信息");
  const primaryIp = dns?.A?.[0] || dns?.AAAA?.[0] || "-";

  tile.append(
    el("span", "tile-label", "服务器节点"),
    el("div", "tile-value", area),
    el("div", "tile-sub", isp)
  );

  if (primaryIp !== "-") {
    const ipBtn = el("button", "tile-ip-btn", primaryIp);
    ipBtn.type = "button";
    ipBtn.title = currentOptions.click_to_copy !== false ? "点击复制 IP" : primaryIp;
    ipBtn.addEventListener("click", () => copyText(primaryIp, ipBtn));
    tile.append(ipBtn);
  } else {
    tile.append(el("div", "tile-sub mono", "-"));
  }
  return tile;
}

function buildDnsCard(dns, source) {
  const card = el("section", "bento-card");
  const head = el("div", "card-head");
  head.append(
    el("span", "card-title", currentOptions.click_to_copy !== false ? "DNS 记录（点击芯片复制）" : "DNS 记录"),
    el("span", "card-meta", source === "direct" ? "AliDNS / DoH" : "Custom API")
  );
  card.append(head);

  const wrap = el("div", "chip-wrap");
  const addChip = (prefix, val, isAccent = false) => {
    const btn = el("button", `chip${isAccent ? " accent" : ""}`, `${prefix} ${val}`);
    btn.type = "button";
    btn.title = val;
    btn.addEventListener("click", () => copyText(val, btn));
    wrap.append(btn);
  };

  for (const ip of (dns.A || []).slice(0, 3)) addChip("A", ip, true);
  for (const ip6 of (dns.AAAA || []).slice(0, 1)) addChip("AAAA", ip6, true);
  for (const cn of (dns.CNAME || []).slice(0, 2)) addChip("CNAME", cn, false);

  const nsList = dns.NS || [];
  if (nsList.length > 0) {
    if (nsList.length === 1) {
      addChip("NS", nsList[0], false);
    } else {
      const moreBtn = el("button", "chip", `NS ${nsList[0]} +${nsList.length - 1}`);
      moreBtn.type = "button";
      moreBtn.title = nsList.join("\n");
      moreBtn.addEventListener("click", () => {
        moreBtn.remove();
        for (const ns of nsList) addChip("NS", ns, false);
      });
      wrap.append(moreBtn);
    }
  }

  if (wrap.childElementCount === 0) {
    const emptyChip = el("span", "chip static", "暂无 DNS 解析记录");
    wrap.append(emptyChip);
  }

  card.append(wrap);
  return card;
}

function buildWhoisAccordion(whois) {
  const statuses = (whois["Domain Status"] || []).map(formatDomainStatus).filter(Boolean);
  const nameServers = whois["Name Server"] || [];
  const card = el("section", "accordion-card");

  const trigger = el("button", "accordion-trigger");
  trigger.type = "button";
  trigger.setAttribute("aria-expanded", "false");

  const left = el("div", "acc-left");
  left.append(el("span", "acc-label", "域名状态"));
  const previewText =
    statuses.length > 1
      ? `${statuses[0]} +${statuses.length - 1}`
      : statuses[0] || "查看 WHOIS 详情";
  left.append(el("span", "acc-preview", previewText));

  const toggleLbl = el("span", "acc-toggle", "展开 ▾");
  trigger.append(left, toggleLbl);
  card.append(trigger);

  const body = el("div", "accordion-body hidden");
  const addDetail = (k, v) => {
    if (!v || v === "-") return;
    const row = el("div", "detail-row");
    row.append(el("span", "detail-k", k), el("span", "detail-v", v));
    body.append(row);
  };

  if (statuses.length > 0) {
    const row = el("div", "detail-row");
    row.append(el("span", "detail-k", "状态列表"));
    const chips = el("div", "chip-wrap");
    for (const st of statuses) {
      const ch = el("button", "chip", st);
      ch.type = "button";
      ch.addEventListener("click", () => copyText(st, ch));
      chips.append(ch);
    }
    row.append(chips);
    body.append(row);
  }

  if (nameServers.length > 0) {
    const row = el("div", "detail-row");
    row.append(el("span", "detail-k", "DNS 服务"));
    const chips = el("div", "chip-wrap");
    for (const ns of nameServers) {
      const ch = el("button", "chip", ns);
      ch.type = "button";
      ch.addEventListener("click", () => copyText(ns, ch));
      chips.append(ch);
    }
    row.append(chips);
    body.append(row);
  }

  addDetail("注册时间", formatDateTime(whois["Created Date"]));
  addDetail("更新时间", formatDateTime(whois["Updated Date"]));
  addDetail("截止时间", formatDateTime(whois["Expiry Date"]));
  addDetail("所属机构", whois["Registrant Organization"]);
  addDetail("注册属地", whois["Registrant Country"]);

  card.append(body);
  trigger.addEventListener("click", () => {
    const expanded = body.classList.toggle("hidden") === false;
    trigger.setAttribute("aria-expanded", String(expanded));
    toggleLbl.textContent = expanded ? "收起 ▴" : "展开 ▾";
  });
  return card;
}

function renderResult(data, elapsedMs) {
  contentEl.replaceChildren();

  if (data.warn) {
    const warn = el("div", "notice-banner");
    warn.append(el("span", "notice-dot"), document.createTextNode(data.warn));
    contentEl.append(warn);
  }

  if (data.msg && !data.icp && !data.whois && !data.dns) {
    renderState({ title: "查询未完成", message: data.msg, isError: true, showRetry: true });
    return;
  }

  if (data.msg) {
    const warn = el("div", "notice-banner");
    warn.append(el("span", "notice-dot"), document.createTextNode(data.msg));
    contentEl.append(warn);
  }

  // 1. Hero ICP Card
  if (currentOptions.show_icp && data.icp) {
    contentEl.append(buildIcpCard(data.icp));
  }

  // 2. 2-Column Bento Row (WHOIS Lifecycle + Server Node)
  const hasWhois = Boolean(currentOptions.show_whois && data.whois);
  const hasDns = Boolean(currentOptions.show_dns && data.dns);
  if (hasWhois || hasDns) {
    const grid = el("div", `bento-grid-2${hasWhois && hasDns ? "" : " single-col"}`);
    if (hasWhois) grid.append(buildWhoisTile(data.whois));
    if (hasDns) grid.append(buildNodeTile(data.dns));
    contentEl.append(grid);
  }

  // 3. DNS Chips Card
  if (hasDns) {
    contentEl.append(buildDnsCard(data.dns, data._meta?.source));
  }

  // 4. Collapsible WHOIS Detail Strip
  if (hasWhois) {
    contentEl.append(buildWhoisAccordion(data.whois));
  }

  // Footer mode badge
  statusDot.classList.toggle("cached", Boolean(data._fromCache));
  if (data._fromCache) {
    sourceBadge.textContent = "已缓存 · 点刷新";
  } else if (data._meta?.source === "direct") {
    sourceBadge.textContent = elapsedMs ? `直连模式 · ${elapsedMs}ms` : "直连模式";
  } else {
    sourceBadge.textContent = elapsedMs ? `自定义 API · ${elapsedMs}ms` : "自定义 API";
  }
}

async function runQuery(hostname, forceRefresh = false) {
  currentDomain = hostname;
  domainInput.value = hostname;
  refreshBtn.disabled = true;
  sourceBadge.textContent = "查询中...";
  renderLoading();

  const startedAt = performance.now();
  try {
    const data = await queryDomain(hostname, currentOptions, {
      forceRefresh,
      storage: chrome.storage?.local
    });
    const elapsedMs = Math.max(1, Math.round(performance.now() - startedAt));
    renderResult(data, elapsedMs);
  } catch {
    renderState({ title: "查询未完成", message: ERROR_MSG.server, isError: true, showRetry: true });
    sourceBadge.textContent = "查询异常";
  } finally {
    refreshBtn.disabled = false;
  }
}

async function loadOptions() {
  return new Promise((resolve) => {
    chrome.storage.sync.get("options", (res) => {
      resolve({ ...DEFAULT_OPTIONS, ...(res?.options || {}) });
    });
  });
}

async function getActiveTabUrl() {
  return new Promise((resolve) => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      resolve(tabs?.[0]?.url || "");
    });
  });
}

queryForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const parsed = normalizeDomainInput(domainInput.value);
  if (!parsed) {
    renderState({
      title: "请输入有效域名",
      message: "支持输入域名或完整网址，例如 baidu.com 或 https://github.com。",
      showExamples: true
    });
    return;
  }
  protoTag.classList.add("hidden");
  runQuery(parsed, true);
});

refreshBtn.addEventListener("click", () => {
  const target = normalizeDomainInput(domainInput.value) || currentDomain;
  if (target) runQuery(target, true);
});

optionsBtn?.addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

async function init() {
  currentOptions = await loadOptions();
  sourceBadge.textContent = currentOptions.query_mode === "custom" ? "自定义 API" : "直连模式";

  const activeUrl = await getActiveTabUrl();
  const hostname = parseHttpHostname(activeUrl);
  if (!hostname) {
    refreshBtn.disabled = true;
    protoTag.classList.add("hidden");
    sourceBadge.textContent = "就绪";
    renderState({
      title: "当前页面不支持自动读取",
      message: "仅支持 HTTP / HTTPS 网页自动识别，可直接在上方命令栏输入任意域名查询。",
      showExamples: true
    });
    domainInput.focus();
    return;
  }

  protoTag.textContent = activeUrl.startsWith("https://") ? "HTTPS" : "HTTP";
  protoTag.classList.remove("hidden");
  await runQuery(hostname, false);
}

init();
