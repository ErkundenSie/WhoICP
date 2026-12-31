import { getRegistrableDomain, isIpAddress, isLocalHostname } from "./domain.js";

export const DEFAULT_OPTIONS = {
  query_mode: "direct", // "direct" | "custom"
  api_url: "",
  fallback_to_direct: true,
  show_icp: true,
  show_whois: true,
  show_dns: true,
  click_to_copy: true,
  show_feedback: false,
  cache_ttl_minutes: 30
};

export const ERROR_MSG = {
  server: "服务器暂时不可用，请稍后重试",
  limited: "API 今日查询次数已达上限",
  timeout: "查询超时，请稍后重试",
  invalidApi: "自定义 API 地址格式无效，请前往设置页检查",
  invalidPage: "当前页面不支持自动查询（仅支持 HTTP/HTTPS 网站），可在上方手动输入域名查询",
  localHost: "当前为本地或内网地址，不支持 ICP / WHOIS 查询"
};

const RDAP_SERVERS = {
  com: "https://rdap.verisign.com/com/v1/domain/",
  net: "https://rdap.verisign.com/net/v1/domain/",
  org: "https://rdap.publicinterestregistry.org/rdap/domain/",
  io: "https://rdap.identitydigital.services/rdap/domain/",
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
  ren: "https://rdap.zdnsgtld.com/ren/domain/"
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

async function fetchWithTimeout(url, options = {}, timeoutMs = 12000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new DOMException("Timeout", "TimeoutError")), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

export async function queryCustomApi(apiUrl, hostname, opts = DEFAULT_OPTIONS) {
  let url;
  try {
    url = new URL(apiUrl.trim());
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return { msg: ERROR_MSG.invalidApi, _failed: true };
    }
  } catch {
    return { msg: ERROR_MSG.invalidApi, _failed: true };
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
    const res = await fetchWithTimeout(url.toString(), {}, 15000);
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
    if (err && err.name === "TimeoutError") {
      return { msg: ERROR_MSG.timeout, _failed: true };
    }
    return { msg: ERROR_MSG.server, _failed: true };
  }
}

async function fetchIcpDirect(hostname, rootDomain) {
  const candidates = rootDomain && rootDomain !== hostname ? [rootDomain, hostname] : [hostname];
  let lastNotFound = false;

  for (const domain of candidates) {
    try {
      const res = await fetchWithTimeout(
        `https://uapis.cn/api/v1/network/icp?domain=${encodeURIComponent(domain)}`,
        {},
        10000
      );
      if (res.status === 404) {
        lastNotFound = true;
        continue;
      }
      if (!res.ok) {
        continue;
      }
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
            domain: data.domain || domain,
            license: licence
          }
        };
      }
      if (data && (data.code === "NOT_FOUND" || /not found|未查|无备案/i.test(data.message || data.msg || ""))) {
        lastNotFound = true;
      }
    } catch {
      // try next candidate
    }
  }

  return {
    msg: lastNotFound ? "未查询到 ICP 备案信息" : "ICP 查询服务暂时不可用"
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
      if (!registrantCountry && Array.isArray(adrEntry?.[3])) {
        const country = adrEntry[3][6];
        if (country) registrantCountry = String(country).trim();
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
    "Registrant Country": registrantCountry || ""
  };
}

async function fetchWhoisDirect(rootDomain) {
  const tld = rootDomain.split(".").pop()?.toLowerCase() || "";
  const rdapBase = RDAP_SERVERS[tld];

  // 1) Try authoritative RDAP server first (free, unlimited, fast)
  if (rdapBase) {
    try {
      const res = await fetchWithTimeout(`${rdapBase}${encodeURIComponent(rootDomain)}`, {
        headers: { Accept: "application/rdap+json, application/json" }
      }, 8000);
      if (res.ok) {
        const rdap = await res.json();
        const parsed = parseRdapToWhois(rdap);
        if (parsed && (parsed["Created Date"] || parsed.Registrar !== "-" || parsed["Name Server"].length > 0)) {
          return parsed;
        }
      }
    } catch {
      // fall through to uapis whois
    }
  }

  // 2) Fallback to uapis WHOIS (supports .cn, .com.cn, and other TLDs without RDAP)
  try {
    const res = await fetchWithTimeout(
      `https://uapis.cn/api/v1/network/whois?domain=${encodeURIComponent(rootDomain)}&format=json`,
      {},
      10000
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
  } catch {
    // ignore
  }

  return null;
}

async function resolveDnsType(name, typeCode, typeName) {
  // 1) AliDNS DoH JSON (fast in CN, free, unlimited)
  try {
    const res = await fetchWithTimeout(
      `https://dns.alidns.com/resolve?name=${encodeURIComponent(name)}&type=${typeCode}`,
      {},
      6000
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
  } catch {
    // fallback to Cloudflare DoH
  }

  // 2) Cloudflare DoH JSON fallback
  try {
    const res = await fetchWithTimeout(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${typeName}`,
      { headers: { Accept: "application/dns-json" } },
      6000
    );
    if (res.ok) {
      const json = await res.json();
      if (Array.isArray(json.Answer)) {
        return json.Answer
          .filter((a) => a.type === typeCode && a.data)
          .map((a) => String(a.data).replace(/\.$/, ""));
      }
    }
  } catch {
    // ignore
  }

  return [];
}

async function fetchIpGeo(ip) {
  if (!ip) return undefined;

  // 1) pconline (Chinese province/city + ISP, free, unlimited)
  try {
    const res = await fetchWithTimeout(
      `https://whois.pconline.com.cn/ipJson.jsp?ip=${encodeURIComponent(ip)}&json=true`,
      {},
      5000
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
  } catch {
    // fallback
  }

  // 2) ipwho.is fallback (great for overseas IPs)
  try {
    const res = await fetchWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`, {}, 5000);
    if (res.ok) {
      const data = await res.json();
      if (data?.success) {
        const area = [...new Set([data.country, data.region, data.city].filter(Boolean))].join(" ");
        const isp = data.connection?.isp || data.connection?.org || "-";
        return { area: area || "-", isp };
      }
    }
  } catch {
    // ignore
  }

  return undefined;
}

async function fetchDnsDirect(hostname, rootDomain) {
  const [aRecs, aaaaRecs, cnameRecs, nsRecs] = await Promise.all([
    resolveDnsType(hostname, 1, "A"),
    resolveDnsType(hostname, 28, "AAAA"),
    resolveDnsType(hostname, 5, "CNAME"),
    resolveDnsType(rootDomain || hostname, 2, "NS")
  ]);

  const geo = aRecs.length > 0 ? await fetchIpGeo(aRecs[0]) : undefined;
  return {
    A: [...new Set(aRecs)],
    AAAA: [...new Set(aaaaRecs)],
    CNAME: [...new Set(cnameRecs)],
    NS: [...new Set(nsRecs)],
    GEO: geo
  };
}

export async function queryDirect(hostname, opts = DEFAULT_OPTIONS) {
  const rootDomain = getRegistrableDomain(hostname);
  const tasks = {};

  if (opts.show_icp) {
    tasks.icp = fetchIcpDirect(hostname, rootDomain);
  }
  if (opts.show_whois) {
    tasks.whois = fetchWhoisDirect(rootDomain);
  }
  if (opts.show_dns) {
    tasks.dns = fetchDnsDirect(hostname, rootDomain);
  }

  const keys = Object.keys(tasks);
  const settled = await Promise.allSettled(keys.map((k) => tasks[k]));
  const result = {
    _meta: {
      source: "direct",
      hostname,
      rootDomain,
      queriedAt: Date.now()
    }
  };

  keys.forEach((key, idx) => {
    const item = settled[idx];
    if (item.status === "fulfilled" && item.value) {
      result[key] = item.value;
    }
  });

  if (!result.icp && !result.whois && !result.dns) {
    result.msg = ERROR_MSG.server;
  }

  return normalizeData(result);
}

export async function queryDomain(hostname, rawOptions = {}, { forceRefresh = false, storage = null } = {}) {
  const opts = { ...DEFAULT_OPTIONS, ...rawOptions };

  if (!hostname || isIpAddress(hostname) || isLocalHostname(hostname)) {
    return { msg: ERROR_MSG.localHost };
  }

  const cacheKey = `cache:${opts.query_mode}:${hostname}:${opts.show_icp ? 1 : 0}${opts.show_whois ? 1 : 0}${opts.show_dns ? 1 : 0}`;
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
    const customRes = await queryCustomApi(opts.api_url, hostname, opts);
    if (customRes._failed && opts.fallback_to_direct) {
      const directRes = await queryDirect(hostname, opts);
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
    data = await queryDirect(hostname, opts);
  }

  if (storage && ttlMs > 0 && data && !data.msg) {
    try {
      await storage.set({ [cacheKey]: { data, savedAt: Date.now() } });
    } catch {
      // ignore quota errors
    }
  }

  return data;
}
