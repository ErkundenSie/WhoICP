export const ICP_SUFFIXES = [
  ".中国", ".政务", ".公益", ".公司", ".网络", ".网址", ".商城", ".网店",
  ".中信", ".商标", ".广东", ".佛山", ".信息", ".手机", ".在线", ".中文网",
  ".集团", ".我爱你", ".商店", ".企业", ".娱乐", ".游戏", ".购物", ".餐厅",
  ".招聘", ".时尚", ".移动", ".网站", ".联通", ".世界", ".健康", ".香港",
  // Punycode equivalents for Chinese IDN TLDs (returned by URL.hostname)
  ".xn--fiqs8s", ".xn--fiqz9s", ".xn--zfr164b", ".xn--55qw42g", ".xn--55qx5d",
  ".xn--io0a7i", ".xn--ses554g", ".xn--czru2d", ".xn--hxt814e", ".xn--fiq64b",
  ".xn--czr694b", ".xn--xhq521b", ".xn--1qqw23a", ".xn--vuq861b", ".xn--kput3i",
  ".xn--3ds443g", ".xn--fiq228c5hs", ".xn--3bst00m", ".xn--6qq986b3xl", ".xn--czrs0t",
  ".xn--vhquv", ".xn--fjq720a", ".xn--unup4y", ".xn--g2xx48c", ".xn--imr513n",
  ".xn--otu796d", ".xn--9et52u", ".xn--6frz82g", ".xn--5tzm5g", ".xn--8y0a063a",
  ".xn--rhqv96g", ".xn--nyqy26a", ".xn--j6w193g",
  ".ren", ".wang", ".citic", ".top", ".sohu", ".xin", ".com", ".net",
  ".club", ".xyz", ".site", ".shop", ".info", ".mobi", ".red", ".pro",
  ".kim", ".ltd", ".group", ".biz", ".link", ".store", ".tech", ".fun",
  ".online", ".art", ".design", ".love", ".center", ".video", ".social",
  ".team", ".show", ".cool", ".zone", ".world", ".today", ".city", ".chat",
  ".company", ".live", ".fund", ".gold", ".plus", ".guru", ".run", ".pub",
  ".email", ".life", ".co", ".baidu", ".cloud", ".host", ".space", ".press",
  ".website", ".archi", ".asia", ".bio", ".black", ".blue", ".green",
  ".lotto", ".organic", ".pet", ".pink", ".poker", ".promo", ".ski",
  ".vote", ".voto", ".icu", ".fans", ".unicom", ".jpmorgan", ".chase",
  ".cc", ".band", ".cab", ".cafe", ".cash", ".fan", ".fyi", ".games",
  ".market", ".mba", ".news", ".media", ".sale", ".shopping", ".studio",
  ".tax", ".technology", ".vin", ".baby", ".college", ".monster",
  ".protection", ".rent", ".security", ".storage", ".theatre", ".bond",
  ".cyou", ".uno", ".school", ".global", ".me", ".pw", ".hk", ".tv",
  ".saxo", ".click", ".auto", ".autos", ".beauty", ".boats", ".car",
  ".cars", ".hair", ".homes", ".makeup", ".motorcycles", ".quest", ".skin",
  ".tickets", ".yachts", ".kids", ".vip", ".beer", ".law", ".work",
  ".fashion", ".luxe", ".yoga", ".fit", ".ink", ".wiki", ".anquan", ".yun",
  ".cn", ".org"
];

const MULTI_LEVEL_SUFFIXES = new Set([
  // China second-level & provincial domains
  "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
  "bj.cn", "sh.cn", "tj.cn", "cq.cn", "he.cn", "sx.cn", "nm.cn", "ln.cn",
  "jl.cn", "hl.cn", "js.cn", "zj.cn", "ah.cn", "fj.cn", "jx.cn", "sd.cn",
  "ha.cn", "hb.cn", "hn.cn", "gd.cn", "gx.cn", "hi.cn", "sc.cn", "gz.cn",
  "yn.cn", "xz.cn", "sn.cn", "gs.cn", "qh.cn", "nx.cn", "xj.cn", "tw.cn",
  "hk.cn", "mo.cn",
  // Common international multi-level suffixes
  "com.hk", "org.hk", "edu.hk", "gov.hk", "net.hk",
  "com.tw", "org.tw", "edu.tw", "gov.tw", "net.tw",
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
  "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
  "com.sg", "org.sg", "edu.sg", "gov.sg",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.kr", "or.kr", "go.kr", "ac.kr",
  "co.nz", "org.nz", "govt.nz",
  "com.br", "org.br", "gov.br",
  "com.mx", "org.mx", "gob.mx",
  "co.in", "org.in", "gov.in", "ac.in"
]);

export function parseHttpHostname(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return null;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return null;
  }
}

export function normalizeDomainInput(input) {
  if (!input || typeof input !== "string") return null;
  const trimmed = input.trim();
  if (!trimmed || /\s/.test(trimmed)) return null;

  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
    if (
      !host ||
      !host.includes(".") ||
      host.startsWith(".") ||
      host.includes("..")
    ) {
      return null;
    }
    return host;
  } catch {
    return null;
  }
}

export function isIpAddress(hostname) {
  if (!hostname) return false;
  const clean = hostname.replace(/^\[|\]$/g, "");
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(clean)) {
    return clean.split(".").every((octet) => Number(octet) <= 255);
  }
  if (clean.includes(":")) return true; // IPv6
  return false;
}

export function isLocalHostname(hostname) {
  if (!hostname) return true;
  return (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal") ||
    !hostname.includes(".")
  );
}

export function getRegistrableDomain(hostname) {
  if (!hostname) return "";
  const clean = hostname.toLowerCase().replace(/\.$/, "");
  if (isIpAddress(clean) || isLocalHostname(clean)) return clean;

  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 2) return clean;

  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_LEVEL_SUFFIXES.has(lastTwo)) {
    if (parts.length === 2) return clean;
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

export function hasIcpSuffix(hostname) {
  if (!hostname || isIpAddress(hostname) || isLocalHostname(hostname)) return false;
  const clean = hostname.toLowerCase().replace(/\.$/, "");
  return ICP_SUFFIXES.some((suffix) => clean.endsWith(suffix));
}
