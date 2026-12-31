import { hasIcpSuffix, isIpAddress, isLocalHostname } from "./domain.js";

const ENTERPRISE_REGISTRAR_PATTERNS = [
  { name: "MarkMonitor", re: /markmonitor/i },
  { name: "CSC Corporate Domains", re: /csc corporate|corporation service company/i },
  { name: "SafeNames", re: /safenames/i },
  { name: "RegistrarSafe", re: /registrarsafe/i },
  { name: "Com Laude", re: /com laude|nom-iq/i },
  { name: "BrandShelter", re: /brandshelter/i },
  { name: "Lexsynergy", re: /lexsynergy/i }
];

// Public shared hosting / static site platforms (free subdomains frequently abused for phishing)
export const SHARED_HOSTING_DOMAINS = new Set([
  "github.io",
  "githubusercontent.com",
  "pages.dev",
  "workers.dev",
  "r2.dev",
  "vercel.app",
  "netlify.app",
  "web.app",
  "firebaseapp.com",
  "notion.site",
  "gitee.io",
  "herokuapp.com",
  "azurewebsites.net",
  "blogspot.com",
  "wordpress.com",
  "wixsite.com",
  "weebly.com"
]);

// High-target global & Chinese official brands for exact-root verification & spoofing detection
// `exactOnly: true` keywords are common English words and must match whole dot/hyphen tokens only
export const KNOWN_BRANDS = [
  // Global Tech & Cloud
  { name: "Google", domains: ["google.com", "googleapis.com", "gstatic.com", "youtube.com", "gmail.com"], keywords: ["google", "gmail", "youtube"] },
  { name: "GitHub", domains: ["github.com"], keywords: ["github"] },
  { name: "Apple", domains: ["apple.com", "icloud.com", "me.com"], keywords: ["icloud"], tokenKeywords: ["apple"] },
  { name: "Microsoft", domains: ["microsoft.com", "live.com", "outlook.com", "office.com", "azure.com", "windows.com"], keywords: ["microsoft", "outlook", "office365", "onedrive"] },
  { name: "Amazon", domains: ["amazon.com", "amazon.cn", "amazon.co.jp", "amazon.co.uk"], keywords: ["amazon"], tokenKeywords: ["aws"] },
  { name: "OpenAI", domains: ["openai.com", "chatgpt.com"], keywords: ["openai", "chatgpt"] },
  { name: "Anthropic", domains: ["anthropic.com", "claude.ai"], keywords: ["anthropic"], tokenKeywords: ["claude"] },
  { name: "Cloudflare", domains: ["cloudflare.com", "cloudflare.net"], keywords: ["cloudflare"] },
  { name: "Meta", domains: ["meta.com", "facebook.com", "instagram.com", "whatsapp.com"], keywords: ["facebook", "instagram", "whatsapp"] },
  { name: "Netflix", domains: ["netflix.com"], keywords: ["netflix"] },
  { name: "Adobe", domains: ["adobe.com"], keywords: [], tokenKeywords: ["adobe"] },
  { name: "NVIDIA", domains: ["nvidia.com"], keywords: ["nvidia"] },
  { name: "Steam", domains: ["steampowered.com", "steamcommunity.com", "valvesoftware.com"], keywords: ["steampowered", "steamcommunity"], tokenKeywords: ["steam"] },
  { name: "Discord", domains: ["discord.com", "discord.gg"], keywords: ["discord"] },
  { name: "Telegram", domains: ["telegram.org", "t.me"], keywords: ["telegram"] },
  { name: "Notion", domains: ["notion.so"], keywords: [], tokenKeywords: ["notion"] },
  { name: "Figma", domains: ["figma.com"], keywords: [], tokenKeywords: ["figma"] },
  { name: "Dropbox", domains: ["dropbox.com"], keywords: ["dropbox"] },
  { name: "Zoom", domains: ["zoom.us", "zoom.com"], keywords: [], tokenKeywords: ["zoom"] },
  { name: "LinkedIn", domains: ["linkedin.com"], keywords: ["linkedin"] },
  { name: "Wikipedia", domains: ["wikipedia.org", "wikimedia.org"], keywords: ["wikipedia"] },
  { name: "Mozilla", domains: ["mozilla.org", "firefox.com"], keywords: ["mozilla", "firefox"] },
  // Global Finance, Payments & Crypto
  { name: "PayPal", domains: ["paypal.com", "paypal.me"], keywords: ["paypal"] },
  { name: "Stripe", domains: ["stripe.com"], keywords: [], tokenKeywords: ["stripe"] },
  { name: "Wise", domains: ["wise.com"], keywords: ["transferwise"] },
  { name: "Visa", domains: ["visa.com"], keywords: [], tokenKeywords: ["visa"] },
  { name: "Binance", domains: ["binance.com", "binance.us"], keywords: ["binance", "币安"] },
  { name: "Coinbase", domains: ["coinbase.com"], keywords: ["coinbase"] },
  { name: "OKX", domains: ["okx.com"], keywords: ["欧易"], tokenKeywords: ["okx"] },
  { name: "MetaMask", domains: ["metamask.io"], keywords: ["metamask"] },
  { name: "Ledger", domains: ["ledger.com"], keywords: [], tokenKeywords: ["ledger"] },
  { name: "Chase", domains: ["chase.com"], keywords: [], tokenKeywords: ["chase"] },
  { name: "HSBC", domains: ["hsbc.com", "hsbc.com.hk", "hsbc.com.cn"], keywords: ["汇丰"], tokenKeywords: ["hsbc"] },
  // Chinese Major Brands & Finance
  { name: "百度", domains: ["baidu.com"], keywords: ["baidu", "百度"] },
  { name: "腾讯", domains: ["qq.com", "tencent.com", "wechat.com"], keywords: ["tencent", "wechat", "腾讯", "微信"] },
  { name: "阿里巴巴 / 淘宝", domains: ["taobao.com", "tmall.com", "alibaba.com", "aliyun.com", "1688.com"], keywords: ["taobao", "tmall", "aliyun", "alibaba", "淘宝", "天猫", "阿里云"] },
  { name: "支付宝", domains: ["alipay.com", "antgroup.com"], keywords: ["alipay", "支付宝"] },
  { name: "京东", domains: ["jd.com", "360buyimg.com"], keywords: ["jingdong", "京东"] },
  { name: "字节跳动 / 抖音", domains: ["bytedance.com", "douyin.com", "feishu.cn", "larkoffice.com"], keywords: ["bytedance", "douyin", "feishu", "抖音", "飞书"] },
  { name: "华为", domains: ["huawei.com", "huaweicloud.com"], keywords: ["huawei", "华为"] },
  { name: "小米", domains: ["mi.com", "xiaomi.com"], keywords: ["xiaomi", "小米"] },
  { name: "网易", domains: ["163.com", "126.com", "netease.com"], keywords: ["netease", "网易"] },
  { name: "哔哩哔哩", domains: ["bilibili.com"], keywords: ["bilibili", "哔哩哔哩"] },
  { name: "知乎", domains: ["zhihu.com"], keywords: ["zhihu", "知乎"] },
  { name: "微博", domains: ["weibo.com", "sina.com.cn"], keywords: ["weibo", "微博"] },
  { name: "美团", domains: ["meituan.com", "dianping.com"], keywords: ["meituan", "美团"] },
  { name: "拼多多", domains: ["pinduoduo.com", "yangkeduo.com"], keywords: ["pinduoduo", "拼多多"] },
  { name: "携程", domains: ["ctrip.com", "trip.com"], keywords: ["ctrip", "携程"] },
  { name: "铁路12306", domains: ["12306.cn"], keywords: ["12306"] },
  { name: "工商银行", domains: ["icbc.com.cn", "icbc.com"], keywords: ["工商银行"], tokenKeywords: ["icbc"] },
  { name: "建设银行", domains: ["ccb.com"], keywords: ["建设银行"] },
  { name: "农业银行", domains: ["abchina.com", "abchina.com.cn"], keywords: ["abchina", "农业银行"] },
  { name: "中国银行", domains: ["boc.cn", "bankofchina.com"], keywords: ["bankofchina", "中国银行"] },
  { name: "招商银行", domains: ["cmbchina.com"], keywords: ["cmbchina", "招商银行"] },
  { name: "DeepSeek", domains: ["deepseek.com"], keywords: ["deepseek"] },
  { name: "Kimi / 月之暗面", domains: ["moonshot.cn", "kimi.com"], keywords: ["moonshot"] }
];

const HIGH_ABUSE_TLDS = new Set([
  "tk", "ml", "ga", "cf", "gq", "zip", "mov", "click", "loan", "work",
  "top", "xyz", "icu", "buzz", "surf", "rest", "cfd", "sbs", "vip"
]);

const SENSITIVE_TITLE_RE = /登录|登入|账号|密码|支付|钱包|银行|官网|官方|客服|认证|验证|找回|sign\s*in|log\s*in|login|verify|account|wallet|billing|banking|official|support|security\s*alert/i;

const OFFICIAL_GOV_EDU_RE = /\.(gov|edu|mil|gov\.cn|edu\.cn|ac\.cn|gov\.uk|ac\.uk|gov\.au|edu\.au|go\.jp|ac\.jp|gov\.sg|edu\.sg|gov\.hk|edu\.hk|gov\.tw|edu\.tw)$/i;

export function detectEnterpriseRegistrar(registrar) {
  if (!registrar || typeof registrar !== "string") return null;
  for (const item of ENTERPRISE_REGISTRAR_PATTERNS) {
    if (item.re.test(registrar)) return item.name;
  }
  return null;
}

export function matchKnownBrandByDomain(rootDomain) {
  const clean = String(rootDomain || "").toLowerCase();
  for (const brand of KNOWN_BRANDS) {
    if (brand.domains.includes(clean)) {
      return brand;
    }
  }
  return null;
}

export function isSharedHostingDomain(rootDomain) {
  return SHARED_HOSTING_DOMAINS.has(String(rootDomain || "").toLowerCase());
}

function domainContainsBrandToken(hostname, rootDomain, brand) {
  const lowerHost = hostname.toLowerCase();
  const lowerRoot = rootDomain.toLowerCase();
  // On shared hosting (e.g. paypal-login.github.io), inspect ONLY the user-chosen subdomain labels
  const inspectPart = isSharedHostingDomain(lowerRoot) && lowerHost.endsWith(`.${lowerRoot}`)
    ? lowerHost.slice(0, -(lowerRoot.length + 1))
    : lowerHost.split(".").slice(0, -1).join(".");

  if (!inspectPart) return null;
  const tokens = inspectPart.split(/[.-]+/).filter(Boolean);

  // Common-word brands: require exact dot/hyphen token boundary match (prevents purchase.com -> chase, pineapple.com -> apple)
  for (const tk of brand.tokenKeywords || []) {
    const lowerTk = tk.toLowerCase();
    if (tokens.includes(lowerTk)) return lowerTk;
  }

  // Distinct brand keywords: match whole token or compound spoofing (e.g. paypalverify.xyz)
  for (const kw of brand.keywords || []) {
    if (/[^\x00-\x7f]/.test(kw)) continue;
    const lowerKw = kw.toLowerCase();
    if (lowerKw.length < 4) continue;
    if (tokens.includes(lowerKw)) return lowerKw;
    if (lowerKw.length >= 6 && inspectPart.includes(lowerKw) && !brand.domains.includes(lowerRoot)) {
      return lowerKw;
    }
  }
  return null;
}

function titleMentionsBrand(pageTitle, brand) {
  if (!pageTitle) return false;
  const lower = pageTitle.toLowerCase();
  const allKeywords = [...(brand.keywords || []), ...(brand.tokenKeywords || [])];
  for (const kw of allKeywords) {
    if (/[^\x00-\x7f]/.test(kw)) {
      if (pageTitle.includes(kw)) return true;
    } else if (kw.length >= 3) {
      const re = new RegExp(`(^|[^a-z0-9])${kw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}([^a-z0-9]|$)`, "i");
      if (re.test(lower)) return true;
    }
  }
  return false;
}

export function detectIdnHomographSuspect(hostname) {
  const labels = String(hostname || "").toLowerCase().split(".").filter(Boolean);
  if (labels.length < 2) return false;
  const nonTldLabels = labels.slice(0, -1);
  const hasPunycodeLabel = nonTldLabels.some((l) => l.startsWith("xn--"));
  if (!hasPunycodeLabel) return false;
  // Legitimate Chinese IDN domains under Chinese IDN TLDs (e.g. .xn--fiqs8s / .中国) are expected
  const tld = `.${labels[labels.length - 1]}`;
  if (tld.startsWith(".xn--") && hasIcpSuffix(hostname)) {
    return false;
  }
  return true;
}

export function parseDmarcPolicy(txtRecords) {
  if (!Array.isArray(txtRecords)) return { hasDmarc: false, dmarcPolicy: "" };
  for (const raw of txtRecords) {
    const clean = String(raw).replace(/^"|"$/g, "").replace(/"\s*"/g, "");
    if (/^v=DMARC1\b/i.test(clean)) {
      const m = clean.match(/\bp=(reject|quarantine|none)\b/i);
      return { hasDmarc: true, dmarcPolicy: m ? m[1].toLowerCase() : "present" };
    }
  }
  return { hasDmarc: false, dmarcPolicy: "" };
}

export function hasSpfRecord(txtRecords) {
  if (!Array.isArray(txtRecords)) return false;
  return txtRecords.some((raw) => {
    const clean = String(raw).replace(/^"|"$/g, "").replace(/"\s*"/g, "");
    return /^v=spf1\b/i.test(clean);
  });
}

async function fetchWithShortTimeout(url, options = {}, timeoutMs = 2500, externalSignal = null) {
  const controller = new AbortController();
  const onExternalAbort = () => controller.abort(externalSignal?.reason);
  if (externalSignal) {
    if (externalSignal.aborted) {
      throw externalSignal.reason || new DOMException("Aborted", "AbortError");
    }
    externalSignal.addEventListener("abort", onExternalAbort, { once: true });
  }
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
    if (externalSignal) externalSignal.removeEventListener("abort", onExternalAbort);
  }
}

async function resolveDohTxt(name, signal = null) {
  const endpoints = [
    { url: `https://dns.alidns.com/resolve?name=${encodeURIComponent(name)}&type=16`, headers: {} },
    { url: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`, headers: { Accept: "application/dns-json" } }
  ];
  for (const ep of endpoints) {
    try {
      const res = await fetchWithShortTimeout(ep.url, { headers: ep.headers }, 2500, signal);
      if (!res.ok) continue;
      const json = await res.json();
      if (Array.isArray(json.Answer)) {
        return json.Answer.filter((a) => a.type === 16 && a.data).map((a) => String(a.data));
      }
      return [];
    } catch (err) {
      if (signal?.aborted) throw err;
    }
  }
  return [];
}

async function resolveDohCaa(name, signal = null) {
  try {
    const res = await fetchWithShortTimeout(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=CAA`,
      { headers: { Accept: "application/dns-json" } },
      2500,
      signal
    );
    if (!res.ok) return false;
    const json = await res.json();
    return Array.isArray(json.Answer) && json.Answer.some((a) => a.type === 257);
  } catch (err) {
    if (signal?.aborted) throw err;
    return false;
  }
}

export async function checkCloudflareSecurityBlock(hostname, normalARecords = [], signal = null) {
  try {
    const res = await fetchWithShortTimeout(
      `https://security.cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`,
      { headers: { Accept: "application/dns-json" } },
      2500,
      signal
    );
    if (!res.ok) return { checked: false, cloudflareBlocked: false };
    const json = await res.json();
    const answers = Array.isArray(json.Answer)
      ? json.Answer.filter((a) => a.type === 1 && a.data).map((a) => String(a.data).trim())
      : [];
    const comments = Array.isArray(json.Comment) ? json.Comment.join(" ") : String(json.Comment || "");

    const returnedZeroIp = answers.includes("0.0.0.0");
    const hasFilterComment = /filtered|censored|blocked|malware|phishing/i.test(comments);
    const normalHadRealIp = Array.isArray(normalARecords) && normalARecords.some((ip) => ip && ip !== "0.0.0.0");

    return {
      checked: true,
      cloudflareBlocked: Boolean((returnedZeroIp && (normalHadRealIp || normalARecords.length === 0)) || hasFilterComment)
    };
  } catch (err) {
    if (signal?.aborted) throw err;
    return { checked: false, cloudflareBlocked: false };
  }
}

export async function fetchGlobalSecuritySignals(hostname, rootDomain, normalARecords = [], signal = null) {
  const targetRoot = rootDomain || hostname;
  const [dmarcRes, rootTxtRes, caaRes, cfSecRes] = await Promise.allSettled([
    resolveDohTxt(`_dmarc.${targetRoot}`, signal),
    resolveDohTxt(targetRoot, signal),
    resolveDohCaa(targetRoot, signal),
    checkCloudflareSecurityBlock(hostname, normalARecords, signal)
  ]);

  if (signal?.aborted) {
    throw signal.reason || new DOMException("Aborted", "AbortError");
  }

  const dmarc = parseDmarcPolicy(dmarcRes.status === "fulfilled" ? dmarcRes.value : []);
  const hasSpf = hasSpfRecord(rootTxtRes.status === "fulfilled" ? rootTxtRes.value : []);
  const hasCaa = caaRes.status === "fulfilled" ? Boolean(caaRes.value) : false;
  const threatIntel = cfSecRes.status === "fulfilled"
    ? cfSecRes.value
    : { checked: false, cloudflareBlocked: false };

  return {
    dnsSecurity: {
      hasDmarc: dmarc.hasDmarc,
      dmarcPolicy: dmarc.dmarcPolicy,
      hasSpf,
      hasCaa
    },
    threatIntel
  };
}

export function evaluateDeterministicSignals({
  hostname,
  rootDomain,
  protocol = "",
  pageTitle = "",
  data = {},
  liveSecurity = null
}) {
  const cleanHost = String(hostname || "").toLowerCase();
  const cleanRoot = String(rootDomain || cleanHost).toLowerCase();
  const tld = cleanRoot.split(".").pop() || "";

  const positiveSignals = [];
  const riskFlags = [];

  // 1. Known official brand / Gov & Edu TLD / Shared hosting check
  const sharedHosting = isSharedHostingDomain(cleanRoot);
  const knownBrand = sharedHosting ? null : matchKnownBrandByDomain(cleanRoot);
  const isGovOrEdu = OFFICIAL_GOV_EDU_RE.test(cleanRoot);
  if (knownBrand) {
    positiveSignals.push(`命中已知官方根域（${knownBrand.name}）`);
  } else if (isGovOrEdu) {
    positiveSignals.push(`受严格资质管控的政务/教育官方后缀（.${tld}）`);
  }

  // 2. Enterprise brand-protection registrar (do NOT credit shared-hosting platform's own registrar to third-party user pages)
  const registrar = data.whois?.Registrar || "";
  const enterpriseRegistrar = sharedHosting ? null : detectEnterpriseRegistrar(registrar);
  if (enterpriseRegistrar) {
    positiveSignals.push(`托管于企业级品牌保护注册商（${enterpriseRegistrar}）`);
  }

  // 3. Domain age
  let domainAgeDays = null;
  if (data.whois?.["Created Date"]) {
    const createdMs = new Date(data.whois["Created Date"]).getTime();
    if (!Number.isNaN(createdMs)) {
      domainAgeDays = Math.max(0, Math.floor((Date.now() - createdMs) / (1000 * 60 * 60 * 24)));
    }
  }
  if (domainAgeDays !== null) {
    if (domainAgeDays >= 365 * 5) {
      positiveSignals.push(`域名已连续注册约 ${Math.floor(domainAgeDays / 365)} 年`);
    } else if (domainAgeDays < 30) {
      riskFlags.push({
        code: "NEW_DOMAIN_VERY_YOUNG",
        severity: "high",
        message: `域名仅注册 ${domainAgeDays} 天，属高风险新域`
      });
    } else if (domainAgeDays < 90) {
      riskFlags.push({
        code: "NEW_DOMAIN_YOUNG",
        severity: "medium",
        message: `域名注册仅 ${domainAgeDays} 天（不足 90 天）`
      });
    }
  }

  // 4. DNS & RDAP security baseline
  const dnssec = Boolean(data.whois?.DNSSEC);
  const dnsSec = {
    hasDmarc: Boolean(liveSecurity?.dnsSecurity?.hasDmarc),
    dmarcPolicy: liveSecurity?.dnsSecurity?.dmarcPolicy || "",
    hasSpf: Boolean(liveSecurity?.dnsSecurity?.hasSpf),
    hasCaa: Boolean(liveSecurity?.dnsSecurity?.hasCaa),
    dnssec
  };
  const secBadges = [];
  if (dnsSec.hasDmarc) secBadges.push(`DMARC(${dnsSec.dmarcPolicy || "on"})`);
  if (dnsSec.hasSpf) secBadges.push("SPF");
  if (dnsSec.hasCaa) secBadges.push("CAA");
  if (dnsSec.dnssec) secBadges.push("DNSSEC");
  if (secBadges.length >= 2) {
    positiveSignals.push(`已部署多项域名安全基线：${secBadges.join(" / ")}`);
  }

  // 5. Cloudflare real-time threat intelligence
  const threatIntel = liveSecurity?.threatIntel || { checked: false, cloudflareBlocked: false };
  if (threatIntel.cloudflareBlocked) {
    riskFlags.push({
      code: "CLOUDFLARE_MALWARE_BLOCKED",
      severity: "high",
      message: "已命中 Cloudflare 全球实时恶意/钓鱼黑名单"
    });
  }

  // 6. IDN Homograph attack check
  if (detectIdnHomographSuspect(cleanHost)) {
    riskFlags.push({
      code: "IDN_HOMOGRAPH_SUSPECT",
      severity: "high",
      message: "检测到 Punycode 国际化编码域名，高度警惕同形字仿冒攻击"
    });
  }

  // 7. Brand impersonation in domain or page title (when rootDomain is NOT the brand's official root)
  if (!knownBrand) {
    for (const brand of KNOWN_BRANDS) {
      const matchedToken = domainContainsBrandToken(cleanHost, cleanRoot, brand);
      if (matchedToken) {
        riskFlags.push({
          code: "BRAND_IMPERSONATION_DOMAIN",
          severity: "high",
          message: `域名包含知名品牌词「${brand.name}」，但根域 ${cleanRoot} 并非其官方域名`
        });
        break;
      }
    }

    if (pageTitle && (SENSITIVE_TITLE_RE.test(pageTitle) || pageTitle.trim().length <= 22)) {
      for (const brand of KNOWN_BRANDS) {
        if (titleMentionsBrand(pageTitle, brand)) {
          const icpName = data.icp?.subject?.name || "";
          const hasMatchingIcp = Boolean(data.icp?.subject && icpName && icpName.includes(brand.name));
          if (!hasMatchingIcp) {
            riskFlags.push({
              code: "BRAND_TITLE_MISMATCH",
              severity: "high",
              message: `页面标题宣称知名品牌「${brand.name}」官方/登录服务，但当前根域 ${cleanRoot} 并非对应官网`
            });
          }
          break;
        }
      }
    }
  }

  // 8. Suspicious domain structure & plain HTTP
  const labels = cleanHost.split(".").filter(Boolean);
  const hyphenCount = (cleanHost.match(/-/g) || []).length;
  if (labels.length >= 4 || hyphenCount >= 3 || cleanHost.length > 42) {
    riskFlags.push({
      code: "SUSPICIOUS_DOMAIN_STRUCTURE",
      severity: "medium",
      message: "域名层级过多、连字符密集或过长，存在钓鱼伪装特征"
    });
  }

  if (protocol === "http") {
    riskFlags.push({
      code: "PLAIN_HTTP",
      severity: "medium",
      message: "未使用 HTTPS 加密传输，切勿输入账号密码"
    });
  }

  // 9. Compounding check: high-abuse cheap TLD OR shared hosting + sensitive login/official title without strong backing
  const hasStrongBacking = Boolean(knownBrand || isGovOrEdu || enterpriseRegistrar || data.icp?.subject);
  if (!hasStrongBacking && (HIGH_ABUSE_TLDS.has(tld) || sharedHosting) && pageTitle && SENSITIVE_TITLE_RE.test(pageTitle)) {
    riskFlags.push({
      code: sharedHosting ? "SENSITIVE_TITLE_SHARED_HOSTING" : "SENSITIVE_TITLE_HIGH_ABUSE_TLD",
      severity: "medium",
      message: sharedHosting
        ? `公共免费托管域名 (${cleanRoot}) 上出现登录/官方类敏感页面，请核实是否为钓鱼页`
        : `高滥用后缀 (.${tld}) 搭配登录/官方类敏感标题且缺少权威背书`
    });
  }

  return {
    knownOfficialBrand: knownBrand ? knownBrand.name : (isGovOrEdu ? `Gov/Edu (.${tld})` : null),
    sharedHostingPlatform: sharedHosting ? cleanRoot : null,
    enterpriseRegistrar,
    domainAgeDays,
    dnsSecurity: dnsSec,
    threatIntel,
    positiveSignals,
    riskFlags
  };
}

export function computeToolbarRiskPresentation({
  hostname = "",
  rootDomain = "",
  protocol = "",
  pageTitle = "",
  data = {},
  liveSecurity = null,
  aiVerdict = ""
} = {}) {
  if (!hostname || isIpAddress(hostname) || isLocalHostname(hostname)) {
    return {
      level: "inactive",
      badgeText: "",
      badgeBg: "",
      badgeColor: "",
      title: "WhoICP"
    };
  }

  const signals = evaluateDeterministicSignals({
    hostname,
    rootDomain,
    protocol,
    pageTitle,
    data,
    liveSecurity: liveSecurity || data?.security || null
  });

  const highFlag = signals.riskFlags.find((f) => f.severity === "high");
  if (highFlag || aiVerdict === "suspicious") {
    const reason = highFlag ? highFlag.message : "AI 研判存在高风险或疑似仿冒特征";
    return {
      level: "high",
      badgeText: "!",
      badgeBg: "#DC2626",
      badgeColor: "#FFFFFF",
      title: `WhoICP · 高危预警：${reason}`
    };
  }

  const medFlag = signals.riskFlags[0];
  if (medFlag || aiVerdict === "caution") {
    const reason = medFlag ? medFlag.message : "AI 建议谨慎核验当前网站身份";
    return {
      level: "medium",
      badgeText: "!",
      badgeBg: "#D97706",
      badgeColor: "#FFFFFF",
      title: `WhoICP · 风险提示：${reason}`
    };
  }

  if (signals.knownOfficialBrand) {
    return {
      level: "safe",
      badgeText: "",
      badgeBg: "",
      badgeColor: "",
      title: `WhoICP · 已知官方根域（${signals.knownOfficialBrand}）`
    };
  }

  if (aiVerdict === "official") {
    return {
      level: "safe",
      badgeText: "",
      badgeBg: "",
      badgeColor: "",
      title: "WhoICP · AI 研判高度可信（官网）"
    };
  }

  return {
    level: "safe",
    badgeText: "",
    badgeBg: "",
    badgeColor: "",
    title: "WhoICP"
  };
}
