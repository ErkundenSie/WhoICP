import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  getRegistrableDomain,
  hasIcpSuffix,
  isIpAddress,
  normalizeDomainInput,
  parseHttpHostname
} from "../lib/domain.js";
import { DEFAULT_OPTIONS, ERROR_MSG, normalizeData, queryCustomApi, queryDomain } from "../lib/query.js";
import {
  checkCloudflareSecurityBlock,
  computeToolbarRiskPresentation,
  detectEnterpriseRegistrar,
  detectIdnHomographSuspect,
  evaluateDeterministicSignals,
  fetchGlobalSecuritySignals,
  hasSpfRecord,
  parseDmarcPolicy
} from "../lib/trust-signals.js";
import {
  AI_ERROR_MSG,
  analyzeWebsiteTrust,
  getCachedAiTrust,
  normalizeChatCompletionsUrl,
  parseAiResponseContent,
  testAiConnection
} from "../lib/ai.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    console.error(`  FAIL  ${name}`);
    console.error(err);
    process.exitCode = 1;
  }
}

function createMockStorage() {
  const map = new Map();
  return {
    map,
    async get(k) {
      if (k === null) return Object.fromEntries(map.entries());
      if (Array.isArray(k)) {
        const res = {};
        for (const key of k) {
          if (map.has(key)) res[key] = map.get(key);
        }
        return res;
      }
      return map.has(k) ? { [k]: map.get(k) } : {};
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) map.set(k, v);
    },
    async remove(keys) {
      for (const k of Array.isArray(keys) ? keys : [keys]) map.delete(k);
    }
  };
}

console.log("Running WhoICP automated test suite...\n");

// === 1. Domain & IDN Tests ===
await test("domain: normalizes URLs, strips query/hash/port, validates IPv4/IPv6", () => {
  assert.equal(normalizeDomainInput("baidu.com?a=1#top"), "baidu.com");
  assert.equal(normalizeDomainInput("https://www.github.com:443/org/repo"), "www.github.com");
  assert.equal(normalizeDomainInput("sub.example.co.uk."), "sub.example.co.uk");
  assert.equal(normalizeDomainInput("abc..com"), null);
  assert.equal(normalizeDomainInput("not a domain"), null);
  assert.equal(isIpAddress("110.242.68.66"), true);
  assert.equal(isIpAddress("999.1.1.1"), false);
  assert.equal(isIpAddress("[2001:db8::1]"), true);
  assert.equal(getRegistrableDomain("a.b.gov.cn"), "b.gov.cn");
  assert.equal(getRegistrableDomain("news.bbc.co.uk"), "bbc.co.uk");
});

await test("domain: recognizes Chinese IDN Punycode suffixes as ICP-eligible", () => {
  for (const url of ["https://中国政府网.中国", "https://示例.公司", "https://测试.网络"]) {
    const host = parseHttpHostname(url);
    assert.ok(host?.includes("xn--"), `Expected Punycode for ${url}`);
    assert.equal(hasIcpSuffix(host), true);
  }
  assert.equal(hasIcpSuffix("linux.do"), false);
});

// === 2. Global Deterministic Trust Signals Tests ===
await test("trust-signals: detects known official global/domestic brands & gov/edu TLDs", () => {
  const gh = evaluateDeterministicSignals({
    hostname: "github.com",
    rootDomain: "github.com",
    protocol: "https",
    pageTitle: "GitHub: Let's build from here",
    data: {
      whois: { Registrar: "MarkMonitor Inc.", "Created Date": "2007-10-09T18:20:50Z", DNSSEC: true }
    },
    liveSecurity: {
      dnsSecurity: { hasDmarc: true, dmarcPolicy: "reject", hasSpf: true, hasCaa: true },
      threatIntel: { checked: true, cloudflareBlocked: false }
    }
  });
  assert.equal(gh.knownOfficialBrand, "GitHub");
  assert.equal(gh.enterpriseRegistrar, "MarkMonitor");
  assert.equal(gh.riskFlags.length, 0);
  assert.ok(gh.positiveSignals.some((s) => s.includes("GitHub")));
  assert.ok(gh.positiveSignals.some((s) => s.includes("MarkMonitor")));
  assert.ok(gh.positiveSignals.some((s) => s.includes("DMARC(reject)")));

  const gov = evaluateDeterministicSignals({
    hostname: "www.whitehouse.gov",
    rootDomain: "whitehouse.gov",
    protocol: "https"
  });
  assert.equal(gov.knownOfficialBrand, "Gov/Edu (.gov)");
  assert.equal(gov.riskFlags.length, 0);
});

await test("trust-signals: zero false positives on legitimate overseas community site (linux.do)", () => {
  const res = evaluateDeterministicSignals({
    hostname: "linux.do",
    rootDomain: "linux.do",
    protocol: "https",
    pageTitle: "LINUX DO - 新的理想型社区 - GitHub 使用讨论",
    data: {
      whois: { Registrar: "NIC.DO", "Created Date": "2022-01-01T00:00:00Z" }
    }
  });
  assert.equal(res.riskFlags.length, 0, `Unexpected risk flags: ${JSON.stringify(res.riskFlags)}`);
});

await test("trust-signals: catches brand impersonation, shared hosting phishing, and avoids common-word FPs", () => {
  const subSpoof = evaluateDeterministicSignals({
    hostname: "paypal.com.verify-account.xyz",
    rootDomain: "verify-account.xyz",
    protocol: "https",
    pageTitle: "PayPal Sign In - Account Verification"
  });
  assert.ok(subSpoof.riskFlags.some((f) => f.code === "BRAND_IMPERSONATION_DOMAIN"));
  assert.ok(subSpoof.riskFlags.some((f) => f.code === "BRAND_TITLE_MISMATCH"));
  assert.ok(subSpoof.riskFlags.some((f) => f.code === "SENSITIVE_TITLE_HIGH_ABUSE_TLD"));

  const hyphenSpoof = evaluateDeterministicSignals({
    hostname: "apple-id-support.top",
    rootDomain: "apple-id-support.top",
    protocol: "http"
  });
  assert.ok(hyphenSpoof.riskFlags.some((f) => f.code === "BRAND_IMPERSONATION_DOMAIN"));
  assert.ok(hyphenSpoof.riskFlags.some((f) => f.code === "PLAIN_HTTP"));

  const ghPhish = evaluateDeterministicSignals({
    hostname: "paypal-login.github.io",
    rootDomain: "github.io",
    protocol: "https",
    pageTitle: "PayPal Login",
    data: { whois: { Registrar: "MarkMonitor Inc." } }
  });
  assert.equal(ghPhish.knownOfficialBrand, null);
  assert.equal(ghPhish.enterpriseRegistrar, null);
  assert.equal(ghPhish.sharedHostingPlatform, "github.io");
  assert.ok(ghPhish.riskFlags.some((f) => f.code === "BRAND_IMPERSONATION_DOMAIN"));

  const ghBlog = evaluateDeterministicSignals({
    hostname: "alice-notes.github.io",
    rootDomain: "github.io",
    protocol: "https",
    pageTitle: "Alice's Tech Notes"
  });
  assert.equal(ghBlog.knownOfficialBrand, null);
  assert.equal(ghBlog.riskFlags.length, 0);

  for (const legit of ["purchase.com", "pineapple.com", "steamboat.com", "pinestripe.org"]) {
    const clean = evaluateDeterministicSignals({
      hostname: legit,
      rootDomain: legit,
      protocol: "https",
      pageTitle: "Welcome"
    });
    assert.equal(clean.riskFlags.length, 0, `False positive on ${legit}: ${JSON.stringify(clean.riskFlags)}`);
  }
});

await test("trust-signals: catches IDN homograph attack without falsely flagging Chinese .中国 domains", () => {
  assert.equal(detectIdnHomographSuspect("xn--pple-43d.com"), true);
  assert.equal(detectIdnHomographSuspect("www.xn--pypal-4ve.net"), true);
  assert.equal(detectIdnHomographSuspect(parseHttpHostname("https://中国政府网.中国")), false);
  assert.equal(detectIdnHomographSuspect("github.com"), false);
});

await test("trust-signals: flags very young domains (<30d) & parses DMARC/SPF/Enterprise registrars", () => {
  const recentIso = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString();
  const young = evaluateDeterministicSignals({
    hostname: "fresh-promo.xyz",
    rootDomain: "fresh-promo.xyz",
    protocol: "https",
    data: { whois: { "Created Date": recentIso } }
  });
  assert.ok(young.riskFlags.some((f) => f.code === "NEW_DOMAIN_VERY_YOUNG" && f.severity === "high"));

  assert.deepEqual(parseDmarcPolicy(['"v=DMARC1; p=reject; rua=mailto:d@x.com"']), {
    hasDmarc: true,
    dmarcPolicy: "reject"
  });
  assert.equal(hasSpfRecord(['"v=spf1 include:_spf.google.com ~all"']), true);
  assert.equal(detectEnterpriseRegistrar("CSC Corporate Domains, Inc."), "CSC Corporate Domains");
  assert.equal(detectEnterpriseRegistrar("GoDaddy.com, LLC"), null);
});

await test("trust-signals: computes toolbar risk badge levels (high red, medium amber, safe clean, inactive)", () => {
  const highPhish = computeToolbarRiskPresentation({
    hostname: "paypal.com.verify-login.xyz",
    rootDomain: "verify-login.xyz",
    protocol: "https"
  });
  assert.equal(highPhish.level, "high");
  assert.equal(highPhish.badgeText, "!");
  assert.equal(highPhish.badgeBg, "#DC2626");
  assert.ok(highPhish.title.includes("高危预警"));

  const highCf = computeToolbarRiskPresentation({
    hostname: "evil-site.example",
    rootDomain: "evil-site.example",
    protocol: "https",
    liveSecurity: { threatIntel: { checked: true, cloudflareBlocked: true } }
  });
  assert.equal(highCf.level, "high");
  assert.equal(highCf.badgeBg, "#DC2626");

  const medHttp = computeToolbarRiskPresentation({
    hostname: "example.org",
    rootDomain: "example.org",
    protocol: "http"
  });
  assert.equal(medHttp.level, "medium");
  assert.equal(medHttp.badgeText, "!");
  assert.equal(medHttp.badgeBg, "#D97706");
  assert.ok(medHttp.title.includes("风险提示"));

  const aiSuspicious = computeToolbarRiskPresentation({
    hostname: "unknown-shop.example",
    rootDomain: "unknown-shop.example",
    protocol: "https",
    aiVerdict: "suspicious"
  });
  assert.equal(aiSuspicious.level, "high");
  assert.equal(aiSuspicious.badgeBg, "#DC2626");

  const safeOfficial = computeToolbarRiskPresentation({
    hostname: "github.com",
    rootDomain: "github.com",
    protocol: "https"
  });
  assert.equal(safeOfficial.level, "safe");
  assert.equal(safeOfficial.badgeText, "");
  assert.ok(safeOfficial.title.includes("GitHub"));

  const inactiveLocal = computeToolbarRiskPresentation({
    hostname: "localhost",
    rootDomain: "localhost",
    protocol: "http"
  });
  assert.equal(inactiveLocal.level, "inactive");
  assert.equal(inactiveLocal.badgeText, "");
});

await test("trust-signals: detects Cloudflare Security malware block (0.0.0.0) and aggregates DNS security", async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes("security.cloudflare-dns.com")) {
      return new Response(JSON.stringify({ Answer: [{ type: 1, data: "0.0.0.0" }] }), { status: 200 });
    }
    if (s.includes("_dmarc.")) {
      return new Response(JSON.stringify({ Answer: [{ type: 16, data: '"v=DMARC1; p=quarantine"' }] }), { status: 200 });
    }
    if (s.includes("type=16") || s.includes("type=TXT")) {
      return new Response(JSON.stringify({ Answer: [{ type: 16, data: '"v=spf1 -all"' }] }), { status: 200 });
    }
    if (s.includes("type=CAA")) {
      return new Response(JSON.stringify({ Answer: [{ type: 257, data: '0 issue "letsencrypt.org"' }] }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  };
  try {
    const block = await checkCloudflareSecurityBlock("evil-phish.test", ["93.184.216.34"]);
    assert.equal(block.checked, true);
    assert.equal(block.cloudflareBlocked, true);

    const sec = await fetchGlobalSecuritySignals("evil-phish.test", "evil-phish.test", ["93.184.216.34"]);
    assert.equal(sec.dnsSecurity.hasDmarc, true);
    assert.equal(sec.dnsSecurity.dmarcPolicy, "quarantine");
    assert.equal(sec.dnsSecurity.hasSpf, true);
    assert.equal(sec.dnsSecurity.hasCaa, true);
    assert.equal(sec.threatIntel.cloudflareBlocked, true);
  } finally {
    globalThis.fetch = origFetch;
  }
});

// === 3. Query Engine, Fallback, Cache & Abort Tests ===
await test("query: isolates cache per custom api_url, skips transient errors, and prunes >150 entries", async () => {
  const storage = createMockStorage();
  for (let i = 0; i < 156; i++) {
    storage.map.set(`cache:direct:old${i}.com:1111`, {
      data: { ok: true },
      savedAt: Date.now() - (i < 8 ? 99999999 : 1000 * i)
    });
  }

  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes("api-a.test")) {
      return new Response(JSON.stringify({
        icp: { subject: { name: "CorpA", nature: "企业" }, website: { license: "京ICP备1号" } }
      }), { status: 200 });
    }
    if (s.includes("api-b.test")) {
      return new Response(JSON.stringify({
        icp: { subject: { name: "CorpB", nature: "企业" }, website: { license: "京ICP备2号" } }
      }), { status: 200 });
    }
    return new Response("down", { status: 503 });
  };

  try {
    const rA = await queryDomain(
      "example.com",
      { query_mode: "custom", api_url: "https://api-a.test/q", show_security: false, show_whois: false, show_dns: false },
      { storage }
    );
    assert.equal(rA.icp.subject.name, "CorpA");

    // Different custom api_url must NOT hit api-a cache
    const rB = await queryDomain(
      "example.com",
      { query_mode: "custom", api_url: "https://api-b.test/q", show_security: false, show_whois: false, show_dns: false },
      { storage }
    );
    assert.equal(rB.icp.subject.name, "CorpB");
    assert.equal(rB._fromCache, undefined);

    // Same custom api_url hits cache
    const rB2 = await queryDomain(
      "example.com",
      { query_mode: "custom", api_url: "https://api-b.test/q", show_security: false, show_whois: false, show_dns: false },
      { storage }
    );
    assert.equal(rB2._fromCache, true);

    await new Promise((r) => setTimeout(r, 20));
    assert.ok(storage.map.size <= 150, `Expected pruned cache <= 150, got ${storage.map.size}`);

    // Transient 503 ICP error must NOT be cached
    const rErr = await queryDomain(
      "transient.com",
      { query_mode: "direct", show_security: false, show_whois: false, show_dns: false },
      { storage }
    );
    assert.equal(rErr.icp._transient, true);
    assert.equal(storage.map.has("cache:direct:transient.com:1000"), false);
  } finally {
    globalThis.fetch = origFetch;
  }
});

await test("query: custom API 429 and soft rate-limit auto-fallback to direct mode without caching warn", async () => {
  const storage = createMockStorage();
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes("rate429.test")) return new Response("too many", { status: 429 });
    if (s.includes("softlimit.test")) return new Response(JSON.stringify({ code: 200, msg: "limited(20/day)" }), { status: 200 });
    if (s.includes("uapis.cn/api/v1/network/icp")) {
      return new Response(JSON.stringify({
        unitName: "示例科技有限公司",
        natureName: "企业",
        serviceLicence: "京ICP备123456号-1",
        domain: "example.com"
      }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  };

  try {
    const r1 = await queryDomain(
      "example.com",
      { query_mode: "custom", api_url: "https://rate429.test/q", fallback_to_direct: true, show_security: false, show_whois: false, show_dns: false },
      { storage }
    );
    assert.ok(r1.warn.includes("限流"));
    assert.equal(r1.icp.subject.name, "示例科技有限公司");
    assert.equal(r1.icp.subject.license, "京ICP备123456号");
    assert.equal(storage.map.size, 0, "Fallback response with warn must not be cached");

    const r2 = await queryDomain(
      "example.com",
      { query_mode: "custom", api_url: "https://softlimit.test/q", fallback_to_direct: true, show_security: false, show_whois: false, show_dns: false },
      { storage }
    );
    assert.ok(r2.warn.includes("限流"));
    assert.equal(r2.icp.website.license, "京ICP备123456号-1");
  } finally {
    globalThis.fetch = origFetch;
  }
});

await test("query: falls back AliDNS -> Cloudflare DoH, pconline -> ipwho.is, normalizes V1 API, and honors AbortSignal", async () => {
  const v1 = normalizeData({
    subject: { name: "V1 Corp", nature: "企业" },
    website: { license: "沪ICP备1号-1" },
    whois: { "Domain Status": "ok, clientTransferProhibited", "Name Server": "ns1.a.com\nns2.a.com" },
    dns: { A: "1.1.1.1, 1.0.0.1" }
  });
  assert.equal(v1.icp.subject.name, "V1 Corp");
  assert.deepEqual(v1.whois["Domain Status"], ["ok", "clientTransferProhibited"]);
  assert.deepEqual(v1.dns.A, ["1.1.1.1", "1.0.0.1"]);

  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes("dns.alidns.com")) throw new Error("AliDNS unreachable");
    if (s.includes("cloudflare-dns.com") && s.includes("type=A")) {
      return new Response(JSON.stringify({ Answer: [{ type: 1, data: "8.8.8.8" }] }), { status: 200 });
    }
    if (s.includes("cloudflare-dns.com")) {
      return new Response(JSON.stringify({ Answer: [] }), { status: 200 });
    }
    if (s.includes("pconline.com.cn")) throw new Error("pconline timeout");
    if (s.includes("ipwho.is/8.8.8.8")) {
      return new Response(JSON.stringify({ success: true, country: "United States", region: "California", city: "Mountain View", connection: { isp: "Google LLC" } }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  };

  try {
    const res = await queryDomain("dns.google", { show_icp: false, show_security: false, show_whois: false, show_dns: true });
    assert.deepEqual(res.dns.A, ["8.8.8.8"]);
    assert.equal(res.dns.GEO.area, "United States California Mountain View");
    assert.equal(res.dns.GEO.isp, "Google LLC");

    const ac = new AbortController();
    ac.abort();
    await assert.rejects(() =>
      queryDomain("dns.google", { show_icp: false, show_security: false, show_whois: false, show_dns: true }, { signal: ac.signal })
    );
  } finally {
    globalThis.fetch = origFetch;
  }
});

await test("query: skips ICP fetch for non-ICP TLD, parses overseas RDAP + DNSSEC, streams partials", async () => {
  const origFetch = globalThis.fetch;
  const called = [];
  globalThis.fetch = async (url) => {
    const s = String(url);
    called.push(s);
    if (s.includes("rdap.nominet.uk")) {
      await new Promise((r) => setTimeout(r, 60));
      return new Response(JSON.stringify({
        status: ["active"],
        secureDNS: { delegationSigned: true },
        events: [{ eventAction: "registration", eventDate: "1996-08-01T00:00:00Z" }],
        nameservers: [{ ldhName: "ns1.bbc.co.uk" }],
        entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "CSC Corporate Domains"]]] }]
      }), { status: 200 });
    }
    if (s.includes("dns.alidns.com") && s.includes("type=1")) {
      return new Response(JSON.stringify({ Answer: [{ type: 1, data: "151.101.0.81" }] }), { status: 200 });
    }
    if (s.includes("dns.alidns.com")) {
      return new Response(JSON.stringify({ Answer: [] }), { status: 200 });
    }
    if (s.includes("ipJson.jsp")) {
      return new Response(JSON.stringify({ pro: "UK", city: "London", addr: "UK Fastly" }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  };
  try {
    const partials = [];
    const res = await queryDomain("www.bbc.co.uk", { show_icp: true, show_security: true, show_whois: true, show_dns: true }, {
      onPartial: (p) => partials.push(p)
    });
    assert.equal(called.some((u) => u.includes("/network/icp")), false);
    assert.equal(res.icp._unsupportedTld, true);
    assert.equal(res.whois.DNSSEC, true);
    assert.equal(res.whois.Registrar, "CSC Corporate Domains");
    assert.ok(res.security && res.security.dnsSecurity);
    assert.ok(partials.length >= 1);
  } finally {
    globalThis.fetch = origFetch;
  }
});

await test("query: reports missing optional permission and all-modules-disabled cleanly", async () => {
  assert.equal(DEFAULT_OPTIONS.auto_prefetch_domain, false);
  assert.equal(DEFAULT_OPTIONS.enable_risk_badge, true);
  const noMod = await queryDomain("baidu.com", { show_icp: false, show_security: false, show_whois: false, show_dns: false });
  assert.equal(noMod.msg, ERROR_MSG.noModules);

  globalThis.chrome = { permissions: { contains: async () => false } };
  try {
    const res = await queryCustomApi("https://custom.example.org/icp", "baidu.com");
    assert.equal(res._failed, true);
    assert.equal(res.msg, ERROR_MSG.missingPermission);
  } finally {
    delete globalThis.chrome;
  }
});

// === 4. AI Engine & Connection Tests ===
await test("ai: normalizes chat/completions URLs and parses noisy JSON responses safely", () => {
  assert.equal(
    normalizeChatCompletionsUrl("https://api.deepseek.com/v1").toString(),
    "https://api.deepseek.com/v1/chat/completions"
  );
  assert.equal(
    normalizeChatCompletionsUrl("https://dashscope.aliyuncs.com/compatible-mode/v1/").toString(),
    "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions"
  );
  assert.equal(normalizeChatCompletionsUrl("ftp://invalid"), null);

  const parsed = parseAiResponseContent(
    '```json\n{"verdict":"suspicious","score":15,"isOfficial":"no","summary":"疑似钓鱼站点","reasons":["命中黑名单","新域"],"risks":["切勿登录"]}\n```'
  );
  assert.equal(parsed.verdict, "suspicious");
  assert.equal(parsed.score, 15);
  assert.equal(parsed.isOfficial, "no");
  assert.equal(parsed.risks[0], "切勿登录");
  assert.equal(parseAiResponseContent("not json at all"), null);
});

await test("ai: reuses data.security without duplicate DoH fetches, enriches prompt, and restores 0ms cache", async () => {
  const storage = createMockStorage();
  const origFetch = globalThis.fetch;
  let capturedUserPrompt = "";
  const called = [];

  globalThis.fetch = async (url, init) => {
    const s = String(url);
    called.push(s);
    if (s.includes("api.deepseek.com")) {
      const payload = JSON.parse(init.body);
      capturedUserPrompt = payload.messages[1].content;
      return new Response(JSON.stringify({
        choices: [{ message: { content: JSON.stringify({ verdict: "official", score: 98, isOfficial: "yes", summary: "GitHub 官方站点", reasons: ["知名官方根域", "部署 DMARC reject"], risks: [] }) } }]
      }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  };

  try {
    const data = {
      icp: { msg: "未查询到 ICP 备案信息" },
      whois: { Registrar: "MarkMonitor Inc.", "Created Date": "2007-10-09T18:20:50Z", DNSSEC: true },
      dns: { A: ["140.82.121.4"], GEO: { area: "United States", isp: "GitHub" } },
      security: {
        dnsSecurity: { hasDmarc: true, dmarcPolicy: "reject", hasSpf: true, hasCaa: true },
        threatIntel: { checked: true, cloudflareBlocked: false }
      }
    };
    const aiOpts = { ai_enabled: true, ai_base_url: "https://api.deepseek.com/v1", ai_model: "deepseek-chat" };

    const res = await analyzeWebsiteTrust({
      hostname: "github.com",
      protocol: "https",
      pageTitle: "GitHub",
      data,
      aiOptions: aiOpts,
      apiKey: "sk-test",
      storage
    });
    assert.equal(res.verdict, "official");
    assert.equal(res.score, 98);
    assert.ok(capturedUserPrompt.includes("MarkMonitor"));
    assert.ok(capturedUserPrompt.includes("DMARC(reject)"));
    assert.equal(called.some((u) => u.includes("security.cloudflare-dns.com")), false, "Should reuse data.security without extra DoH");

    const cached = await getCachedAiTrust({
      hostname: "github.com",
      protocol: "https",
      pageTitle: "GitHub",
      data,
      aiOptions: aiOpts,
      storage
    });
    assert.equal(cached._fromCache, true);
    assert.equal(cached.score, 98);
  } finally {
    globalThis.fetch = origFetch;
  }
});

await test("ai: handles 401/429/malformed JSON/Ollama local without key and testAiConnection", async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes("unauth.test")) return new Response("denied", { status: 401 });
    if (s.includes("limit.test")) return new Response("limit", { status: 429 });
    if (s.includes("badjson.test")) {
      return new Response(JSON.stringify({ choices: [{ message: { content: "Sorry I cannot output JSON." } }] }), { status: 200 });
    }
    if (s.includes("localhost:11434")) {
      return new Response(JSON.stringify({
        choices: [{ message: { content: JSON.stringify({ verdict: "trusted", score: 80, isOfficial: "likely", summary: "本地模型判定可信", reasons: ["域名正常"], risks: [] }) } }]
      }), { status: 200 });
    }
    if (s.includes("ok-conn.test")) {
      return new Response(JSON.stringify({ choices: [{ message: { content: "OK" } }] }), { status: 200 });
    }
    return new Response("err", { status: 500 });
  };

  try {
    const r401 = await analyzeWebsiteTrust({ hostname: "a.com", aiOptions: { ai_base_url: "https://unauth.test/v1", ai_model: "m" }, apiKey: "bad" });
    assert.equal(r401.error, AI_ERROR_MSG.unauthorized);

    const r429 = await analyzeWebsiteTrust({ hostname: "a.com", aiOptions: { ai_base_url: "https://limit.test/v1", ai_model: "m" }, apiKey: "ok" });
    assert.equal(r429.error, AI_ERROR_MSG.rateLimited);

    const rBad = await analyzeWebsiteTrust({ hostname: "a.com", aiOptions: { ai_base_url: "https://badjson.test/v1", ai_model: "m" }, apiKey: "ok" });
    assert.equal(rBad.error, AI_ERROR_MSG.parseFailed);

    const rLocal = await analyzeWebsiteTrust({ hostname: "a.com", aiOptions: { ai_base_url: "http://localhost:11434/v1", ai_model: "qwen2.5:7b" }, apiKey: "" });
    assert.equal(rLocal.verdict, "trusted");

    const connOk = await testAiConnection({ baseUrl: "https://ok-conn.test/v1", apiKey: "sk-1", model: "m" });
    assert.equal(connOk.ok, true);
    assert.ok(connOk.latencyMs >= 1);

    const connFail = await testAiConnection({ baseUrl: "https://unauth.test/v1", apiKey: "bad", model: "m" });
    assert.equal(connFail.ok, false);
    assert.equal(connFail.error, AI_ERROR_MSG.unauthorized);

    const ac = new AbortController();
    ac.abort();
    await assert.rejects(() =>
      analyzeWebsiteTrust({ hostname: "a.com", aiOptions: { ai_base_url: "https://ok-conn.test/v1", ai_model: "m" }, apiKey: "sk-1", signal: ac.signal })
    );
  } finally {
    globalThis.fetch = origFetch;
  }
});

// === 5. Background Service Worker Event & Race Tests ===
await test("background: manages grey/color icons, risk badges, stale-tab guard, opt-in prefetch & popup sync", async () => {
  const localStore = createMockStorage();
  let syncOptions = { ...DEFAULT_OPTIONS, enable_risk_badge: true, auto_prefetch_domain: false };
  const tabsState = new Map([
    [1, { id: 1, url: "chrome://extensions/", title: "Extensions" }],
    [2, { id: 2, url: "https://paypal-login.github.io/", title: "PayPal Login" }],
    [3, { id: 3, url: "https://slow-malicious.test/", title: "Home" }],
    [4, { id: 4, url: "https://fresh-prefetch.example/", title: "Shop" }]
  ]);
  const actionState = new Map();
  const ensureAction = (tabId) => {
    if (!actionState.has(tabId)) actionState.set(tabId, {});
    return actionState.get(tabId);
  };

  const listeners = {
    onInstalled: [],
    onStartup: [],
    onChanged: [],
    onUpdated: [],
    onActivated: [],
    onMessage: []
  };

  globalThis.chrome = {
    runtime: {
      lastError: null,
      OnInstalledReason: { INSTALL: "install" },
      onInstalled: { addListener: (fn) => listeners.onInstalled.push(fn) },
      onStartup: { addListener: (fn) => listeners.onStartup.push(fn) },
      onMessage: { addListener: (fn) => listeners.onMessage.push(fn) }
    },
    storage: {
      sync: {
        get: (_k, cb) => cb({ options: syncOptions }),
        set: (obj, cb) => {
          if (obj.options) syncOptions = obj.options;
          if (cb) cb();
        }
      },
      local: localStore,
      onChanged: { addListener: (fn) => listeners.onChanged.push(fn) }
    },
    tabs: {
      query: (_q, cb) => cb([tabsState.get(2)]),
      get: (tabId, cb) => cb(tabsState.get(tabId)),
      onUpdated: { addListener: (fn) => listeners.onUpdated.push(fn) },
      onActivated: { addListener: (fn) => listeners.onActivated.push(fn) }
    },
    action: {
      setIcon: ({ path: p, tabId }, cb) => { ensureAction(tabId).icon = p; if (cb) cb(); },
      setBadgeText: ({ text, tabId }, cb) => { ensureAction(tabId).badgeText = text; if (cb) cb(); },
      setBadgeBackgroundColor: ({ color, tabId }, cb) => { ensureAction(tabId).badgeBg = color; if (cb) cb(); },
      setBadgeTextColor: ({ color, tabId }, cb) => { ensureAction(tabId).badgeColor = color; if (cb) cb(); },
      setTitle: ({ title, tabId }, cb) => { ensureAction(tabId).title = title; if (cb) cb(); }
    }
  };

  const origFetch = globalThis.fetch;
  let prefetchWhoisHits = 0;
  globalThis.fetch = async (url) => {
    const s = String(url);
    if (s.includes("security.cloudflare-dns.com") && s.includes("slow-malicious.test")) {
      await new Promise((r) => setTimeout(r, 40));
      return new Response(JSON.stringify({ Answer: [{ type: 1, data: "0.0.0.0" }] }), { status: 200 });
    }
    if (s.includes("uapis.cn/api/v1/network/whois") && s.includes("fresh-prefetch.example")) {
      prefetchWhoisHits++;
      const created5DaysAgo = new Date(Date.now() - 5 * 24 * 60 * 60 * 1000).toISOString();
      return new Response(JSON.stringify({
        registered: true,
        whois: { domain: { status: ["ok"], created_date: created5DaysAgo }, registrar: { name: "CheapReg" } }
      }), { status: 200 });
    }
    return new Response(JSON.stringify({ Answer: [] }), { status: 200 });
  };

  try {
    await import("../background.js");

    // 1. chrome:// page gets grey icon & empty badge
    listeners.onActivated[0]({ tabId: 1 });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(actionState.get(1).icon, "icons/icon_grey.png");
    assert.equal(actionState.get(1).badgeText, "");

    // 2. High-risk phishing page on github.io gets red "!" badge immediately
    listeners.onUpdated[0](2, { status: "complete" }, tabsState.get(2));
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(actionState.get(2).badgeText, "!");
    assert.equal(actionState.get(2).badgeBg, "#DC2626");

    // 3. Stale async race protection: tab 3 navigates to github.com before slow Cloudflare block resolves
    listeners.onUpdated[0](3, { status: "complete" }, tabsState.get(3));
    tabsState.set(3, { id: 3, url: "https://github.com/", title: "GitHub" });
    listeners.onUpdated[0](3, { status: "complete" }, tabsState.get(3));
    await new Promise((r) => setTimeout(r, 70));
    assert.equal(actionState.get(3).badgeText, "", "Stale slow-malicious.test block must NOT overwrite github.com");

    // 4. Disabling enable_risk_badge clears active tab badge immediately
    syncOptions = { ...syncOptions, enable_risk_badge: false };
    listeners.onChanged[0]({ options: { newValue: syncOptions } }, "sync");
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(actionState.get(2).badgeText, "");

    // 5. Opt-in auto_prefetch_domain queries WHOIS once, sets red badge for 5-day domain, and deduplicates 2nd visit
    syncOptions = { ...syncOptions, enable_risk_badge: true, auto_prefetch_domain: true };
    listeners.onChanged[0]({ options: { newValue: syncOptions } }, "sync");
    listeners.onUpdated[0](4, { status: "complete" }, tabsState.get(4));
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(prefetchWhoisHits, 1);
    assert.equal(actionState.get(4).badgeText, "!");
    assert.equal(actionState.get(4).badgeBg, "#DC2626");

    listeners.onUpdated[0](4, { status: "complete" }, tabsState.get(4));
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(prefetchWhoisHits, 1, "Second visit within TTL must reuse cache without duplicate WHOIS fetch");

    // 6. Popup sync message upgrades tab 3 (github.com -> custom AI verdict) cleanly
    tabsState.set(3, { id: 3, url: "https://unknown-store.example/", title: "Store" });
    listeners.onMessage[0]({
      type: "WHOICP_UPDATE_TAB_BADGE",
      tabId: 3,
      hostname: "unknown-store.example",
      protocol: "https",
      pageTitle: "Store",
      data: {},
      aiVerdict: "suspicious"
    });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(actionState.get(3).badgeText, "!");
    assert.equal(actionState.get(3).badgeBg, "#DC2626");
  } finally {
    globalThis.fetch = origFetch;
    delete globalThis.chrome;
  }
});

// === 6. Manifest V3 & HTML/JS DOM Contract Tests ===
await test("manifest: host_permissions covers 100% of built-in fetch origins & all icons exist", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(rootDir, "manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3);

  const files = ["lib/query.js", "lib/trust-signals.js"];
  const origins = new Set();
  for (const rel of files) {
    const src = fs.readFileSync(path.join(rootDir, rel), "utf8");
    for (const m of src.matchAll(/https?:\/\/[^/`"'\s]+/g)) {
      origins.add(`${m[0]}/*`);
    }
  }
  const missing = [...origins].filter((o) => !manifest.host_permissions.includes(o));
  assert.deepEqual(missing, [], `Missing host_permissions in manifest.json: ${missing.join(", ")}`);

  const iconFiles = new Set([
    ...Object.values(manifest.icons || {}),
    ...Object.values(manifest.action?.default_icon || {}),
    "icons/icon_grey.png"
  ]);
  for (const relIcon of iconFiles) {
    const abs = path.join(rootDir, relIcon);
    assert.ok(fs.existsSync(abs) && fs.statSync(abs).size > 0, `Missing or empty icon: ${relIcon}`);
  }
});

await test("contracts: every getElementById in popup.js and options.js exists in its HTML", () => {
  const dynamicIds = new Set(["copy-toast"]);
  for (const [jsFile, htmlFile] of [["popup.js", "popup.html"], ["options.js", "options.html"]]) {
    const js = fs.readFileSync(path.join(rootDir, jsFile), "utf8");
    const html = fs.readFileSync(path.join(rootDir, htmlFile), "utf8");
    const ids = [...js.matchAll(/getElementById\(\s*["']([^"']+)["']\s*\)/g)].map((m) => m[1]);
    assert.ok(ids.length > 0, `Expected getElementById calls in ${jsFile}`);
    for (const id of ids) {
      if (dynamicIds.has(id)) continue;
      const re = new RegExp(`id=["']${id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["']`);
      assert.ok(re.test(html), `${jsFile} references #${id} which is missing from ${htmlFile}`);
    }
  }
});

console.log(`\nDone: ${passed} tests passed.`);
