import { getRegistrableDomain } from "./domain.js";
import { evaluateDeterministicSignals, fetchGlobalSecuritySignals } from "./trust-signals.js";

export const DEFAULT_AI_OPTIONS = {
  ai_enabled: false,
  ai_base_url: "https://api.deepseek.com/v1",
  ai_model: "deepseek-chat",
  ai_auto_analyze: false
};

export const AI_PRESETS = {
  deepseek: {
    label: "DeepSeek",
    baseUrl: "https://api.deepseek.com/v1",
    model: "deepseek-chat"
  },
  openai: {
    label: "OpenAI",
    baseUrl: "https://api.openai.com/v1",
    model: "gpt-4o-mini"
  },
  qwen: {
    label: "通义千问",
    baseUrl: "https://dashscope.aliyuncs.com/compatible-mode/v1",
    model: "qwen-plus"
  },
  siliconflow: {
    label: "硅基流动",
    baseUrl: "https://api.siliconflow.cn/v1",
    model: "Qwen/Qwen2.5-7B-Instruct"
  },
  moonshot: {
    label: "Kimi",
    baseUrl: "https://api.moonshot.cn/v1",
    model: "moonshot-v1-8k"
  },
  ollama: {
    label: "Ollama 本地",
    baseUrl: "http://localhost:11434/v1",
    model: "qwen2.5:7b"
  }
};

export const AI_ERROR_MSG = {
  notConfigured: "尚未配置 AI 接口或 API Key，请前往设置页完成配置",
  invalidUrl: "AI 接口地址格式无效，请检查 Base URL 设置",
  missingPermission: "未授予该 AI 接口域名的访问权限，请前往设置页重新保存授权",
  unauthorized: "API Key 无效或无权限访问该模型（HTTP 401/403）",
  rateLimited: "AI 接口请求频率或额度已达上限（HTTP 429）",
  timeout: "AI 分析超时，请稍后重试",
  parseFailed: "AI 返回格式异常，无法解析分析结果",
  network: "无法连接到 AI 接口，请检查网络或接口地址"
};

const MAX_AI_CACHE_ENTRIES = 100;
const AI_PRUNE_INTERVAL_MS = 5 * 60 * 1000;
let lastAiPruneAt = 0;

export function normalizeChatCompletionsUrl(rawBaseUrl) {
  if (!rawBaseUrl || typeof rawBaseUrl !== "string") return null;
  const trimmed = rawBaseUrl.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    const cleanPath = parsed.pathname.replace(/\/+$/, "");
    if (/\/chat\/completions$/i.test(cleanPath)) {
      parsed.pathname = cleanPath;
    } else if (cleanPath === "" || cleanPath === "/") {
      parsed.pathname = "/v1/chat/completions";
    } else {
      parsed.pathname = `${cleanPath}/chat/completions`;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function buildEvidencePayload({ hostname, protocol = "", pageTitle = "", data = {}, liveSecurity = null }) {
  const rootDomain = getRegistrableDomain(hostname);
  const icp = data.icp;
  const whois = data.whois;
  const dns = data.dns;

  const preCheck = evaluateDeterministicSignals({
    hostname,
    rootDomain,
    protocol,
    pageTitle,
    data,
    liveSecurity
  });

  return {
    hostname,
    rootDomain,
    protocol: protocol || "unknown",
    pageTitle: pageTitle ? String(pageTitle).trim().slice(0, 120) : "",
    icp: icp?.subject && icp?.website
      ? {
          filed: true,
          nature: icp.subject.nature || "",
          sponsor: icp.subject.name || "",
          license: icp.website.license || icp.subject.license || "",
          registeredDomain: icp.website.domain || "",
          auditDate: icp.subject.updateTime || ""
        }
      : {
          filed: false,
          note: icp?.msg || "未查询到中国工信部 ICP 备案"
        },
    whois: whois
      ? {
          registrar: whois.Registrar || "",
          createdDate: whois["Created Date"] || "",
          expiryDate: whois["Expiry Date"] || "",
          domainAgeDays: preCheck.domainAgeDays,
          registrantOrg: whois["Registrant Organization"] || "",
          registrantCountry: whois["Registrant Country"] || "",
          dnssec: Boolean(whois.DNSSEC),
          statusCount: Array.isArray(whois["Domain Status"]) ? whois["Domain Status"].length : 0,
          nameServers: Array.isArray(whois["Name Server"]) ? whois["Name Server"].slice(0, 4) : []
        }
      : null,
    dns: dns
      ? {
          aRecords: Array.isArray(dns.A) ? dns.A.slice(0, 4) : [],
          cname: Array.isArray(dns.CNAME) ? dns.CNAME.slice(0, 3) : [],
          geoArea: dns.GEO?.area || "",
          geoIsp: dns.GEO?.isp || ""
        }
      : null,
    securitySignals: preCheck
  };
}

const SYSTEM_PROMPT = [
  "你是一名严谨的全球网站安全与官网真实性鉴别专家。请同时面向中国境内网站与全球海外网站，严格依据用户提供的客观证据（域名、页面标题、工信部 ICP 备案、WHOIS/RDAP 注册年限与企业注册商、DNS/DMARC/SPF/CAA/DNSSEC 安全基线、Cloudflare 威胁黑名单与本地预检风险标签）判断该网站是否可信、是否为官网。",
  "核心判断原则：",
  "1. 严禁编造证据中未出现的备案主体、注册日期或机构背景；信息不足时应诚实给出 caution。",
  "2. 国内外双轨评估：",
  "   - 中国境内站：重点核验 ICP 备案主体/性质与品牌是否一致、审核日期、域名年限与 DNS 安全基线；",
  "   - 国际/海外站：无中国 ICP 备案属完全正常，切勿因此扣分！应重点依据 knownOfficialBrand（已知官方根域）、enterpriseRegistrar（如 MarkMonitor/CSC/SafeNames 等企业级域名保护注册商）、域名运营年限、DMARC(p=reject/quarantine)/SPF/CAA/DNSSEC 安全基线及 CDN/托管特征综合评估。",
  "3. 强制高危防钓鱼红线（重点参考 securitySignals.riskFlags）：",
  "   - 若命中 CLOUDFLARE_MALWARE_BLOCKED、IDN_HOMOGRAPH_SUSPECT 或 BRAND_IMPERSONATION_DOMAIN / BRAND_TITLE_MISMATCH，通常应直接判定为 suspicious（低分）并明确指出仿冒/恶意风险；",
  "   - 域名注册不足 30/90 天却在标题宣称大品牌/登录/银行/钱包，或使用明文 http，应显著降分并提示谨慎。",
  "4. 仅输出合法 JSON 对象，不要包含任何多余说明或 Markdown 代码块，文案务必极简克制，字段格式严格如下：",
  '{"verdict":"official|trusted|caution|suspicious","score":0到100的整数,"isOfficial":"yes|likely|uncertain|no","summary":"不超过36字的一句话核心结论","reasons":["简短事实依据1（12-24字）","依据2（12-24字）"],"risks":["仅在存在明确风险或需注意项时给1条不超过28字的提示，否则为空数组[]"]}'
].join("\n");

function normalizeVerdict(raw) {
  const v = String(raw || "").toLowerCase().trim();
  if (["official", "trusted", "caution", "suspicious"].includes(v)) return v;
  return "caution";
}

function normalizeIsOfficial(raw, verdict) {
  const v = String(raw || "").toLowerCase().trim();
  if (["yes", "likely", "uncertain", "no"].includes(v)) return v;
  if (verdict === "official") return "yes";
  if (verdict === "suspicious") return "no";
  return "uncertain";
}

export function parseAiResponseContent(rawText) {
  if (!rawText || typeof rawText !== "string") return null;
  let cleaned = rawText.trim();

  // Strip optional ```json ... ``` fences
  const fenceMatch = cleaned.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenceMatch) {
    cleaned = fenceMatch[1].trim();
  }

  // Extract outermost JSON object if wrapped by prose
  const firstBrace = cleaned.indexOf("{");
  const lastBrace = cleaned.lastIndexOf("}");
  if (firstBrace !== -1 && lastBrace > firstBrace) {
    cleaned = cleaned.slice(firstBrace, lastBrace + 1);
  }

  let parsed;
  try {
    parsed = JSON.parse(cleaned);
  } catch {
    return null;
  }

  if (!parsed || typeof parsed !== "object") return null;
  const verdict = normalizeVerdict(parsed.verdict);
  const rawScore = Number(parsed.score);
  const score = Number.isFinite(rawScore) ? Math.max(0, Math.min(100, Math.round(rawScore))) : 50;
  const isOfficial = normalizeIsOfficial(parsed.isOfficial, verdict);
  const summary = typeof parsed.summary === "string" && parsed.summary.trim()
    ? parsed.summary.trim().slice(0, 120)
    : "已完成基础域名与备案特征评估，请结合下方原始记录核验。";

  const reasons = Array.isArray(parsed.reasons)
    ? parsed.reasons.map((item) => String(item).trim()).filter(Boolean).slice(0, 3)
    : [];
  const risks = Array.isArray(parsed.risks)
    ? parsed.risks.map((item) => String(item).trim()).filter(Boolean).slice(0, 2)
    : [];

  return { verdict, score, isOfficial, summary, reasons, risks };
}

async function fetchJsonWithTimeout(url, options, timeoutMs = 30000, externalSignal = null) {
  const controller = new AbortController();
  let timedOut = false;
  const onExternalAbort = () => controller.abort(externalSignal?.reason);

  if (externalSignal) {
    if (externalSignal.aborted) {
      throw externalSignal.reason || new DOMException("Aborted", "AbortError");
    }
    externalSignal.addEventListener("abort", onExternalAbort, { once: true });
  }

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort(new DOMException("Timeout", "TimeoutError"));
  }, timeoutMs);

  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } catch (err) {
    if (timedOut) {
      throw new DOMException("Timeout", "TimeoutError");
    }
    throw err;
  } finally {
    clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener("abort", onExternalAbort);
    }
  }
}

async function checkHostPermission(parsedUrl) {
  if (typeof chrome === "undefined" || !chrome.permissions?.contains) return true;
  try {
    const originPattern = `${parsedUrl.protocol}//${parsedUrl.hostname}/*`;
    return await chrome.permissions.contains({ origins: [originPattern] });
  } catch {
    return true;
  }
}

function buildAiCacheKey(endpoint, model, hostname, evidence) {
  return `ai_cache:${endpoint.origin}:${model}:${hostname}:${evidence.icp.filed ? 1 : 0}:${evidence.pageTitle.slice(0, 32)}`;
}

async function pruneAiCache(storage, ttlMs, force = false) {
  if (!storage?.get || !storage?.remove) return;
  const now = Date.now();
  if (!force && now - lastAiPruneAt < AI_PRUNE_INTERVAL_MS) return;
  lastAiPruneAt = now;

  try {
    const all = await storage.get(null);
    if (!all || typeof all !== "object") return;
    const entries = [];
    const toRemove = [];
    for (const [k, v] of Object.entries(all)) {
      if (!k.startsWith("ai_cache:")) continue;
      if (!v || typeof v.savedAt !== "number" || now - v.savedAt >= ttlMs) {
        toRemove.push(k);
      } else {
        entries.push({ k, savedAt: v.savedAt });
      }
    }
    if (entries.length > MAX_AI_CACHE_ENTRIES) {
      entries.sort((a, b) => a.savedAt - b.savedAt);
      for (let i = 0; i < entries.length - MAX_AI_CACHE_ENTRIES; i++) {
        toRemove.push(entries[i].k);
      }
    }
    if (toRemove.length > 0) {
      await storage.remove(toRemove);
    }
  } catch {
    // ignore cleanup failures
  }
}

export async function getCachedAiTrust({
  hostname,
  protocol = "",
  pageTitle = "",
  data = {},
  aiOptions = DEFAULT_AI_OPTIONS,
  cacheTtlMinutes = 30,
  storage = null
}) {
  if (!storage || !aiOptions?.ai_enabled) return null;
  const ttlMs = Math.max(0, Number(cacheTtlMinutes ?? 30)) * 60 * 1000;
  if (ttlMs <= 0) return null;

  const endpoint = normalizeChatCompletionsUrl(aiOptions.ai_base_url);
  const model = String(aiOptions.ai_model || "").trim();
  if (!endpoint || !model) return null;

  const evidence = buildEvidencePayload({ hostname, protocol, pageTitle, data });
  const cacheKey = buildAiCacheKey(endpoint, model, hostname, evidence);
  try {
    const wrapped = await storage.get(cacheKey);
    const entry = wrapped?.[cacheKey];
    if (entry && entry.result && Date.now() - entry.savedAt < ttlMs) {
      return { ...entry.result, _fromCache: true, _model: model };
    }
  } catch {
    // ignore
  }
  return null;
}

export async function analyzeWebsiteTrust({
  hostname,
  protocol = "",
  pageTitle = "",
  data = {},
  aiOptions = DEFAULT_AI_OPTIONS,
  apiKey = "",
  cacheTtlMinutes = 30,
  forceRefresh = false,
  storage = null,
  signal = null
}) {
  const endpoint = normalizeChatCompletionsUrl(aiOptions.ai_base_url);
  if (!endpoint) {
    return { error: AI_ERROR_MSG.invalidUrl };
  }
  const model = String(aiOptions.ai_model || "").trim();
  const cleanKey = String(apiKey || "").trim();
  const isLocalEndpoint = endpoint.hostname === "localhost" || endpoint.hostname === "127.0.0.1";
  if (!model || (!cleanKey && !isLocalEndpoint)) {
    return { error: AI_ERROR_MSG.notConfigured };
  }

  const hasPerm = await checkHostPermission(endpoint);
  if (!hasPerm) {
    return { error: AI_ERROR_MSG.missingPermission };
  }

  const baseEvidence = buildEvidencePayload({ hostname, protocol, pageTitle, data });
  const cacheKey = buildAiCacheKey(endpoint, model, hostname, baseEvidence);
  const ttlMs = Math.max(0, Number(cacheTtlMinutes ?? 30)) * 60 * 1000;

  if (!forceRefresh && storage && ttlMs > 0) {
    try {
      const wrapped = await storage.get(cacheKey);
      const entry = wrapped?.[cacheKey];
      if (entry && entry.result && Date.now() - entry.savedAt < ttlMs) {
        return { ...entry.result, _fromCache: true, _model: model };
      }
    } catch {
      // ignore storage errors
    }
  }

  // Reuse security signals already fetched by queryDirect, otherwise fetch live (~50ms)
  let liveSecurity = data.security || null;
  if (!liveSecurity) {
    try {
      liveSecurity = await fetchGlobalSecuritySignals(
        hostname,
        baseEvidence.rootDomain,
        data.dns?.A || [],
        signal
      );
    } catch (err) {
      if (signal?.aborted) throw err;
    }
  }

  const evidence = buildEvidencePayload({ hostname, protocol, pageTitle, data, liveSecurity });

  const headers = {
    "Content-Type": "application/json"
  };
  if (cleanKey) {
    headers.Authorization = `Bearer ${cleanKey}`;
  }

  const body = {
    model,
    temperature: 0.1,
    max_tokens: 280,
    messages: [
      { role: "system", content: SYSTEM_PROMPT },
      {
        role: "user",
        content: `请基于以下实时查询到的网站特征数据，判断该网站的可信度以及是否为官网：\n${JSON.stringify(evidence, null, 2)}`
      }
    ]
  };

  try {
    const res = await fetchJsonWithTimeout(
      endpoint.toString(),
      { method: "POST", headers, body: JSON.stringify(body) },
      30000,
      signal
    );

    if (res.status === 401 || res.status === 403) {
      return { error: AI_ERROR_MSG.unauthorized };
    }
    if (res.status === 429) {
      return { error: AI_ERROR_MSG.rateLimited };
    }
    if (!res.ok) {
      let detail = "";
      try {
        const errJson = await res.json();
        detail = errJson?.error?.message || errJson?.message || "";
      } catch {
        // ignore
      }
      return {
        error: detail
          ? `AI 接口返回错误 (HTTP ${res.status})：${detail.slice(0, 90)}`
          : `AI 接口请求失败 (HTTP ${res.status})`
      };
    }

    const json = await res.json();
    const content = json?.choices?.[0]?.message?.content;
    const parsed = parseAiResponseContent(content);
    if (!parsed) {
      return { error: AI_ERROR_MSG.parseFailed };
    }

    if (storage && ttlMs > 0) {
      try {
        await storage.set({ [cacheKey]: { result: parsed, savedAt: Date.now() } });
        void pruneAiCache(storage, ttlMs);
      } catch {
        // ignore quota errors
      }
    }

    return { ...parsed, _fromCache: false, _model: model };
  } catch (err) {
    if (signal?.aborted) throw err;
    if (err?.name === "TimeoutError") {
      return { error: AI_ERROR_MSG.timeout };
    }
    return { error: AI_ERROR_MSG.network };
  }
}

export async function testAiConnection({ baseUrl, apiKey, model }) {
  const endpoint = normalizeChatCompletionsUrl(baseUrl);
  if (!endpoint) {
    return { ok: false, error: AI_ERROR_MSG.invalidUrl };
  }
  const cleanModel = String(model || "").trim();
  const cleanKey = String(apiKey || "").trim();
  const isLocal = endpoint.hostname === "localhost" || endpoint.hostname === "127.0.0.1";
  if (!cleanModel || (!cleanKey && !isLocal)) {
    return { ok: false, error: AI_ERROR_MSG.notConfigured };
  }

  const headers = { "Content-Type": "application/json" };
  if (cleanKey) headers.Authorization = `Bearer ${cleanKey}`;

  const startedAt = performance.now();
  try {
    const res = await fetchJsonWithTimeout(
      endpoint.toString(),
      {
        method: "POST",
        headers,
        body: JSON.stringify({
          model: cleanModel,
          temperature: 0,
          max_tokens: 16,
          messages: [{ role: "user", content: "Reply with OK only." }]
        })
      },
      15000
    );
    const ms = Math.max(1, Math.round(performance.now() - startedAt));
    if (res.status === 401 || res.status === 403) {
      return { ok: false, error: AI_ERROR_MSG.unauthorized };
    }
    if (res.status === 429) {
      return { ok: false, error: AI_ERROR_MSG.rateLimited };
    }
    if (!res.ok) {
      return { ok: false, error: `连接失败 (HTTP ${res.status})` };
    }
    const json = await res.json();
    const reply = json?.choices?.[0]?.message?.content;
    if (typeof reply !== "string") {
      return { ok: false, error: "接口响应不符合 OpenAI Chat Completions 格式" };
    }
    return { ok: true, latencyMs: ms };
  } catch (err) {
    if (err?.name === "TimeoutError") {
      return { ok: false, error: AI_ERROR_MSG.timeout };
    }
    return { ok: false, error: AI_ERROR_MSG.network };
  }
}
