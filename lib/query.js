import { getRegistrableDomain, hasIcpSuffix, isIpAddress, isLocalHostname } from "./domain.js";
import { fetchGlobalSecuritySignals } from "./trust-signals.js";

export const DEFAULT_OPTIONS = {
  query_mode: "direct", // "direct" | "custom"
  api_url: "",
  fallback_to_direct: true,
  show_icp: true,
  show_security: true,
  show_whois: true,
  show_dns: true,
  enable_risk_badge: true,
  auto_prefetch_domain: false,
  cache_ttl_minutes: 30
};

export const ERROR_MSG = {
  server: "服务器暂时不可用，请稍后重试",
  limited: "API 今日查询次数已达上限",
  timeout: "查询超时，请稍后重试",
  invalidApi: "自定义 API 地址格式无效，请前往设置页检查",
  missingPermission: "未授予自定义 API 域名访问权限，请前往设置页重新保存以授权",
  invalidPage: "当前页面不支持自动查询（仅支持 HTTP/HTTPS 网站），可在上方手动输入域名查询",
  localHost: "当前为本地或内网地址，不支持 ICP / WHOIS 查询",
  noModules: "已关闭全部显示模块，请在设置中至少开启一项"
};

const MAX_CACHE_ENTRIES = 150;
const PRUNE_INTERVAL_MS = 5 * 60 * 1000;
let lastPruneAt = 0;

const RDAP_SERVERS = {
  com: "https://rdap.verisign.com/com/v1/domain/",
  net: "https://rdap.verisign.com/net/v1/domain/",
  org: "https://rdap.publicinterestregistry.org/rdap/domain/",
  gov: "https://rdap.nic.gov/domain/",
  io: "https://rdap.identitydigital.services/rdap/domain/",
  sh: "https://rdap.identitydigital.services/rdap/domain/",
  dev: "https://pubapi.registry.google/rdap/domain/",
  app: "https://pubapi.registry.google/rdap/domain/",
  page: "https://pubapi.registry.google/rdap/domain/",
  ai: "https://rdap.identitydigital.services/rdap/domain/",
  me: "https://rdap.identitydigital.services/rdap/domain/",
  info: "https://rdap.identitydigital.services/rdap/domain/",
  pro: "https://rdap.identitydigital.services/rdap/domain/",
  live: "https://rdap.identitydigital.services/rdap/domain/",
  life: "https://rdap.identitydigital.services/rdap/domain/",
  world: "https://rdap.identitydigital.services/rdap/domain/",
  today: "https://rdap.identitydigital.services/rdap/domain/",
  run: "https://rdap.identitydigital.services/rdap/domain/",
  ltd: "https://rdap.identitydigital.services/rdap/domain/",
  group: "https://rdap.identitydigital.services/rdap/domain/",
  co: "https://rdap.registry.co/rdap/domain/",
  xyz: "https://rdap.centralnic.com/xyz/domain/",
  top: "https://rdap.zdnsgtld.com/top/domain/",
  vip: "https://rdap.gname-dns.com/rdap/domain/",
  cc: "https://tld-rdap.verisign.com/cc/v1/domain/",
  tv: "https://rdap.nic.tv/domain/",
  icu: "https://rdap.centralnic.com/icu/domain/",
  site: "https://rdap.centralnic.com/site/domain/",
  online: "https://rdap.centralnic.com/online/domain/",
  store: "https://rdap.centralnic.com/store/domain/",
  tech: "https://rdap.centralnic.com/tech/domain/",
  space: "https://rdap.centralnic.com/space/domain/",
  fun: "https://rdap.centralnic.com/fun/domain/",
  cloud: "https://rdap.registry.cloud/rdap/domain/",
  shop: "https://rdap.gmoregistry.net/rd/domain/",
  club: "https://rdap.nic.club/domain/",
  wang: "https://rdap.zdnsgtld.com/wang/domain/",
  ren: "https://rdap.zdnsgtld.com/ren/domain/",
  // Major international ccTLDs
  uk: "https://rdap.nominet.uk/uk/domain/",
  ca: "https://rdap.ca.fury.ca/rdap/domain/",
  fr: "https://rdap.nic.fr/domain/",
  nl: "https://rdap.sidn.nl/domain/",
  ch: "https://rdap.nic.ch/domain/",
  au: "https://rdap.auda.org.au/domain/",
  br: "https://rdap.registro.br/domain/",
  in: "https://rdap.nixiregistry.in/rdap/domain/",
  sg: "https://rdap.sgnic.sg/rdap/domain/",
  jp: "https://rdap.jprs.jp/rdap/domain/",
  pl: "https://rdap.dns.pl/domain/",
  cz: "https://rdap.nic.cz/domain/",
  no: "https://rdap.norid.no/domain/",
  se: "https://rdap.iis.se/domain/",
  fi: "https://rdap.fi/rdap/rdap/domain/",
  id: "https://rdap.pandi.id/rdap/domain/",
  so: "https://rdap.nic.so/domain/",
  gg: "https://rdap.channelisles.net/domain/",
  ly: "https://rdap.nic.ly/domain/",
  is: "https://rdap.isnic.is/rdap/domain/"
};

export function asStringArray(raw) {
  if (Array.isArray(raw)) {
    return raw.map((item) => String(item).trim()).filter(Boolean);
  }
  if (typeof raw === "string") {
    return raw
      .split(/[\n,]+/)
      .map((item) => item.trim())
      .filter(Boolean);
  }
  return [];
}

export function normalizeData(raw) {
  if (!raw || typeof raw !== "object") {
    return { msg: ERROR_MSG.server };
  }
  const source = { ...raw };

  // Support V1 API top-level subject/website
  if (!source.icp && (source.subject || source.website)) {
    source.icp = {
      subject: source.subject,
      website: source.website,
      msg: typeof source.msg === "string" ? source.msg : undefined
    };
  }

  if (source.whois && typeof source.whois === "object") {
    source.whois = {
      ...source.whois,
      "Domain Status": asStringArray(source.whois["Domain Status"]),
      "Name Server": asStringArray(source.whois["Name Server"])
    };
  }

  if (source.dns && typeof source.dns === "object") {
    source.dns = {
      ...source.dns,
      A: asStringArray(source.dns.A),
      AAAA: asStringArray(source.dns.AAAA),
      CNAME: asStringArray(source.dns.CNAME),
      NS: asStringArray(source.dns.NS),
      GEO: source.dns.GEO && typeof source.dns.GEO === "object" ? source.dns.GEO : undefined
    };
  }

  return source;
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 12000, externalSignal = null) {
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

export async function queryCustomApi(apiUrl, hostname, opts = DEFAULT_OPTIONS, signal = null) {
  let url;
  try {
    url = new URL(apiUrl.trim());
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return { msg: ERROR_MSG.invalidApi, _failed: true };
    }
  } catch {
    return { msg: ERROR_MSG.invalidApi, _failed: true };
  }

  if (typeof chrome !== "undefined" && chrome.permissions?.contains) {
    try {
      const originPattern = `${url.protocol}//${url.hostname}/*`;
      const hasPerm = await chrome.permissions.contains({ origins: [originPattern] });
      if (!hasPerm) {
        return { msg: ERROR_MSG.missingPermission, _failed: true };
      }
    } catch {
      // ignore and fall through to fetch
    }
  }

  url.searchParams.set("url", hostname);
  url.searchParams.set("version", "2");
  if (opts.show_whois) url.searchParams.set("whois", "1");
  else url.searchParams.delete("whois");
  if (opts.show_dns) url.searchParams.set("dns", "1");
  else url.searchParams.delete("dns");
  if (opts.show_icp) url.searchParams.set("icp", "1");
  else url.searchParams.delete("icp");

  try {
    const res = await fetchWithTimeout(url.toString(), {}, 15000, signal);
    if (res.status === 429) {
      return { msg: ERROR_MSG.limited, _failed: true, _limited: true };
    }
    if (!res.ok) {
      return { msg: `${ERROR_MSG.server} (HTTP ${res.status})`, _failed: true };
    }
    const json = await res.json();
    const payload = Array.isArray(json) ? json[0] : json;
    const normalized = normalizeData(payload);

    // Detect soft rate-limit response (e.g. {"code":200,"msg":"limited(...)"})
    if (
      normalized.msg &&
      !normalized.icp &&
      !normalized.whois &&
      !normalized.dns &&
      /limit|too much|quota|频率|上限/i.test(normalized.msg)
    ) {
      return { ...normalized, _failed: true, _limited: true };
    }
    return normalized;
  } catch (err) {
    if (signal?.aborted) {
      throw err;
    }
    if (err && err.name === "TimeoutError") {
      return { msg: ERROR_MSG.timeout, _failed: true };
    }
    return { msg: ERROR_MSG.server, _failed: true };
  }
}

async function fetchIcpDirect(hostname, rootDomain, signal = null) {
  const target = rootDomain || hostname;
  if (!hasIcpSuffix(target) && !hasIcpSuffix(hostname)) {
    return {
      msg: "该域名后缀不支持工信部 ICP 备案",
      _unsupportedTld: true
    };
  }

  let lastNotFound = false;
  try {
    const res = await fetchWithTimeout(
      `https://uapis.cn/api/v1/network/icp?domain=${encodeURIComponent(target)}`,
      {},
      7000,
      signal
    );
    if (res.status === 404) {
      lastNotFound = true;
    } else if (res.ok) {
      const data = await res.json();
      if (data && (data.unitName || data.serviceLicence)) {
        const licence = data.serviceLicence || "-";
        const subjectLicense = licence.replace(/-\d+$/, "");
        return {
          subject: {
            name: data.unitName || "-",
            nature: data.natureName || "-",
            license: subjectLicense || licence,
            updateTime: data.updateRecordTime || data.updateTime || ""
          },
          website: {
            domain: data.domain || target,
            license: licence
          }
        };
      }
      if (data && (data.code === "NOT_FOUND" || /not found|未查|无备案/i.test(data.message || data.msg || ""))) {
        lastNotFound = true;
      }
    }
  } catch (err) {
    if (signal?.aborted) throw err;
  }

  return {
    msg: lastNotFound ? "未查询到 ICP 备案信息" : "ICP 查询服务暂时不可用",
    _transient: !lastNotFound
  };
}

function parseRdapToWhois(rdap) {
  if (!rdap || typeof rdap !== "object") return null;

  const events = Array.isArray(rdap.events) ? rdap.events : [];
  const findEvent = (actions) => {
    const found = events.find((e) => actions.includes(String(e.eventAction || "").toLowerCase()));
    return found?.eventDate || "";
  };

  let registrar = "";
  let registrantOrg = "";
  let registrantCountry = "";

  const entities = Array.isArray(rdap.entities) ? rdap.entities : [];
  for (const entity of entities) {
    const roles = Array.isArray(entity.roles) ? entity.roles.map((r) => String(r).toLowerCase()) : [];
    const vcard = Array.isArray(entity.vcardArray?.[1]) ? entity.vcardArray[1] : [];
    const fnEntry = vcard.find((item) => item[0] === "fn");
    const orgEntry = vcard.find((item) => item[0] === "org");
    const adrEntry = vcard.find((item) => item[0] === "adr");
    const name = (fnEntry?.[3] || orgEntry?.[3] || "").toString().trim();

    if (roles.includes("registrar") && !registrar && name) {
      registrar = name;
    }
    if (roles.includes("registrant")) {
      if (!registrantOrg && name) registrantOrg = name;
      if (!registrantCountry) {
        const country = Array.isArray(adrEntry?.[3]) ? adrEntry[3][6] : "";
        const labelLines = typeof adrEntry?.[1]?.label === "string"
          ? adrEntry[1].label.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
          : [];
        const fallbackCountry = labelLines.length > 0 ? labelLines[labelLines.length - 1] : "";
        const resolved = String(country || fallbackCountry || "").trim();
        if (resolved) registrantCountry = resolved;
      }
    }
  }

  const nameServers = Array.isArray(rdap.nameservers)
    ? rdap.nameservers.map((ns) => ns?.ldhName || ns?.unicodeName || "").filter(Boolean)
    : [];

  return {
    "Domain Status": asStringArray(rdap.status),
    "Name Server": nameServers,
    "Created Date": findEvent(["registration", "created"]),
    "Updated Date": findEvent(["last changed", "last update of rdap database", "updated"]),
    "Expiry Date": findEvent(["expiration", "expiry"]),
    Registrar: registrar || "-",
    "Registrant Organization": registrantOrg || "",
    "Registrant Country": registrantCountry || "",
    DNSSEC: Boolean(rdap.secureDNS?.delegationSigned)
  };
}

async function fetchWhoisDirect(rootDomain, signal = null) {
  const tld = rootDomain.split(".").pop()?.toLowerCase() || "";
  const rdapBase = RDAP_SERVERS[tld];

  // 1) Try authoritative RDAP server first (free, unlimited, fast)
  if (rdapBase) {
    try {
      const res = await fetchWithTimeout(`${rdapBase}${encodeURIComponent(rootDomain)}`, {
        headers: { Accept: "application/rdap+json, application/json" }
      }, 4500, signal);
      if (res.ok) {
        const rdap = await res.json();
        const parsed = parseRdapToWhois(rdap);
        if (parsed && (parsed["Created Date"] || parsed.Registrar !== "-" || parsed["Name Server"].length > 0)) {
          return parsed;
        }
      }
    } catch (err) {
      if (signal?.aborted) throw err;
      // fall through to uapis whois
    }
  }

  // 2) Fallback to uapis WHOIS (supports .cn, .com.cn, and other TLDs without RDAP)
  try {
    const res = await fetchWithTimeout(
      `https://uapis.cn/api/v1/network/whois?domain=${encodeURIComponent(rootDomain)}&format=json`,
      {},
      7000,
      signal
    );
    if (res.ok) {
      const json = await res.json();
      const w = json?.whois;
      if (json?.registered && w && typeof w === "object") {
        const d = w.domain || {};
        const reg = w.registrar || {};
        const registrant = w.registrant || {};
        return {
          "Domain Status": asStringArray(d.status),
          "Name Server": asStringArray(d.name_servers),
          "Created Date": d.created_date_in_time || d.created_date || "",
          "Updated Date": d.updated_date_in_time || d.updated_date || "",
          "Expiry Date": d.expiration_date_in_time || d.expiration_date || "",
          Registrar: reg.name || "-",
          "Registrant Organization": registrant.organization || registrant.name || "",
          "Registrant Country": registrant.country || ""
        };
      }
    }
  } catch (err) {
    if (signal?.aborted) throw err;
    // ignore
  }

  return null;
}

async function resolveDnsType(name, typeCode, typeName, signal = null) {
  // 1) AliDNS DoH JSON (fast in CN, free, unlimited)
  try {
    const res = await fetchWithTimeout(
      `https://dns.alidns.com/resolve?name=${encodeURIComponent(name)}&type=${typeCode}`,
      {},
      3500,
      signal
    );
    if (res.ok) {
      const json = await res.json();
      if (Array.isArray(json.Answer)) {
        return json.Answer
          .filter((a) => a.type === typeCode && a.data)
          .map((a) => String(a.data).replace(/\.$/, ""));
      }
      return [];
    }
  } catch (err) {
    if (signal?.aborted) throw err;
    // fallback to Cloudflare DoH
  }

  // 2) Cloudflare DoH JSON fallback
  try {
    const res = await fetchWithTimeout(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${typeName}`,
      { headers: { Accept: "application/dns-json" } },
      3500,
      signal
    );
    if (res.ok) {
      const json = await res.json();
      if (Array.isArray(json.Answer)) {
        return json.Answer
          .filter((a) => a.type === typeCode && a.data)
          .map((a) => String(a.data).replace(/\.$/, ""));
      }
    }
  } catch (err) {
    if (signal?.aborted) throw err;
    // ignore
  }

  return [];
}

async function fetchIpGeo(ip, signal = null) {
  if (!ip) return undefined;

  // 1) pconline (Chinese province/city + ISP, free, unlimited)
  try {
    const res = await fetchWithTimeout(
      `https://whois.pconline.com.cn/ipJson.jsp?ip=${encodeURIComponent(ip)}&json=true`,
      {},
      3500,
      signal
    );
    if (res.ok) {
      const buf = await res.arrayBuffer();
      const text = new TextDecoder("gb18030").decode(buf).trim();
      const data = JSON.parse(text);
      const areaParts = [data.pro, data.city].filter((v) => v && v.trim());
      const addr = (data.addr || "").trim();
      const tokens = addr.split(/\s+/).filter(Boolean);
      const isp = tokens.length > 1 ? tokens.slice(1).join(" ") : "";
      const area = areaParts.length > 0 ? areaParts.join(" ") : (tokens[0] || addr);
      if (area || isp) {
        return { area: area || "-", isp: isp || "-" };
      }
    }
  } catch (err) {
    if (signal?.aborted) throw err;
    // fallback
  }

  // 2) ipwho.is fallback (great for overseas IPs)
  try {
    const res = await fetchWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`, {}, 3500, signal);
    if (res.ok) {
      const data = await res.json();
      if (data?.success) {
        const area = [...new Set([data.country, data.region, data.city].filter(Boolean))].join(" ");
        const isp = data.connection?.isp || data.connection?.org || "-";
        return { area: area || "-", isp };
      }
    }
  } catch (err) {
    if (signal?.aborted) throw err;
    // ignore
  }

  return undefined;
}

async function fetchDnsDirect(hostname, rootDomain, signal = null) {
  // Start IP geolocation immediately when A record resolves, in parallel with AAAA/CNAME/NS
  const aPromise = resolveDnsType(hostname, 1, "A", signal);
  const geoPromise = aPromise.then((aRecs) => (aRecs.length > 0 ? fetchIpGeo(aRecs[0], signal) : undefined));

  const [aRecs, aaaaRecs, cnameRecs, nsRecs, geo] = await Promise.all([
    aPromise,
    resolveDnsType(hostname, 28, "AAAA", signal),
    resolveDnsType(hostname, 5, "CNAME", signal),
    resolveDnsType(rootDomain || hostname, 2, "NS", signal),
    geoPromise
  ]);

  return {
    A: [...new Set(aRecs)],
    AAAA: [...new Set(aaaaRecs)],
    CNAME: [...new Set(cnameRecs)],
    NS: [...new Set(nsRecs)],
    GEO: geo
  };
}

export async function queryDirect(hostname, opts = DEFAULT_OPTIONS, signal = null, onPartial = null) {
  const rootDomain = getRegistrableDomain(hostname);
  const tasks = {};
  const pending = {};

  if (opts.show_icp) {
    tasks.icp = fetchIcpDirect(hostname, rootDomain, signal);
    pending.icp = true;
  }
  if (opts.show_whois) {
    tasks.whois = fetchWhoisDirect(rootDomain, signal);
    pending.whois = true;
  }
  if (opts.show_dns) {
    tasks.dns = fetchDnsDirect(hostname, rootDomain, signal);
    pending.dns = true;
  }
  if (opts.show_security !== false) {
    tasks.security = fetchGlobalSecuritySignals(hostname, rootDomain, [], signal);
    pending.security = true;
  }

  const keys = Object.keys(tasks);
  if (keys.length === 0) {
    return { msg: ERROR_MSG.noModules };
  }

  const result = {
    _meta: {
      source: "direct",
      hostname,
      rootDomain,
      queriedAt: Date.now()
    }
  };

  let remaining = keys.length;
  const wrapped = keys.map((key) =>
    tasks[key].then(
      (value) => {
        if (value) result[key] = value;
        delete pending[key];
        remaining--;
        if (onPartial && remaining > 0 && !signal?.aborted) {
          onPartial(normalizeData({ ...result, _pending: { ...pending } }));
        }
      },
      () => {
        delete pending[key];
        remaining--;
        if (onPartial && remaining > 0 && !signal?.aborted) {
          onPartial(normalizeData({ ...result, _pending: { ...pending } }));
        }
      }
    )
  );

  await Promise.all(wrapped);
  if (signal?.aborted) {
    throw signal.reason || new DOMException("Aborted", "AbortError");
  }

  if (!result.icp && !result.whois && !result.dns && !result.security) {
    result.msg = ERROR_MSG.server;
  }

  return normalizeData(result);
}

function buildCacheKey(opts, hostname) {
  const modePart = opts.query_mode === "custom"
    ? `custom:${(opts.api_url || "").trim()}`
    : "direct";
  const flags = `${opts.show_icp ? 1 : 0}${opts.show_security !== false ? 1 : 0}${opts.show_whois ? 1 : 0}${opts.show_dns ? 1 : 0}`;
  return `cache:${modePart}:${hostname}:${flags}`;
}

async function pruneStorageCache(storage, ttlMs, force = false) {
  if (!storage?.get || !storage?.remove) return;
  const now = Date.now();
  if (!force && now - lastPruneAt < PRUNE_INTERVAL_MS) return;
  lastPruneAt = now;

  try {
    const all = await storage.get(null);
    if (!all || typeof all !== "object") return;
    const entries = [];
    const toRemove = [];

    for (const [key, val] of Object.entries(all)) {
      if (!key.startsWith("cache:")) continue;
      if (!val || typeof val.savedAt !== "number" || now - val.savedAt >= ttlMs) {
        toRemove.push(key);
      } else {
        entries.push({ key, savedAt: val.savedAt });
      }
    }

    if (entries.length > MAX_CACHE_ENTRIES) {
      entries.sort((a, b) => a.savedAt - b.savedAt);
      const excess = entries.length - MAX_CACHE_ENTRIES;
      for (let i = 0; i < excess; i++) {
        toRemove.push(entries[i].key);
      }
    }

    if (toRemove.length > 0) {
      await storage.remove(toRemove);
    }
  } catch {
    // ignore cleanup failures
  }
}

export async function queryDomain(
  hostname,
  rawOptions = {},
  { forceRefresh = false, storage = null, signal = null, onPartial = null } = {}
) {
  const opts = { ...DEFAULT_OPTIONS, ...rawOptions };

  if (!opts.show_icp && opts.show_security === false && !opts.show_whois && !opts.show_dns) {
    return { msg: ERROR_MSG.noModules };
  }

  if (!hostname || isIpAddress(hostname) || isLocalHostname(hostname)) {
    return { msg: ERROR_MSG.localHost };
  }

  const cacheKey = buildCacheKey(opts, hostname);
  const ttlMs = Math.max(0, Number(opts.cache_ttl_minutes ?? 30)) * 60 * 1000;

  if (!forceRefresh && storage && ttlMs > 0) {
    try {
      const cachedWrap = await storage.get(cacheKey);
      const entry = cachedWrap?.[cacheKey];
      if (entry && entry.data && Date.now() - entry.savedAt < ttlMs) {
        return { ...entry.data, _fromCache: true };
      }
    } catch {
      // ignore storage errors
    }
  }

  let data;
  if (opts.query_mode === "custom" && opts.api_url?.trim()) {
    const customRes = await queryCustomApi(opts.api_url, hostname, opts, signal);
    if (customRes._failed && opts.fallback_to_direct) {
      const directRes = await queryDirect(hostname, opts, signal, onPartial);
      data = {
        ...directRes,
        warn: customRes._limited
          ? "自定义 API 已触发限流，已自动切换为内置直连查询"
          : `自定义 API 请求失败（${customRes.msg}），已自动切换为内置直连查询`
      };
    } else {
      const { _failed, _limited, ...clean } = customRes;
      data = clean;
    }
  } else {
    data = await queryDirect(hostname, opts, signal, onPartial);
  }

  const hasTransientFailure = Boolean(data?.msg || data?.warn || data?.icp?._transient);
  if (storage && ttlMs > 0 && data && !hasTransientFailure) {
    try {
      await storage.set({ [cacheKey]: { data, savedAt: Date.now() } });
      void pruneStorageCache(storage, ttlMs);
    } catch {
      // ignore quota errors
    }
  }

  return data;
}
