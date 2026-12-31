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
import { DEFAULT_OPTIONS, ERROR_MSG, queryCustomApi, queryDomain } from "../lib/query.js";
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
  buildEvidencePayload,
  getCachedAiTrust,
  normalizeChatCompletionsUrl,
  parseAiResponseContent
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
  // Blog/forum thread mentioning GitHub without login/official claim must NOT falsely trigger brand spoofing
  assert.equal(res.riskFlags.length, 0, `Unexpected risk flags: ${JSON.stringify(res.riskFlags)}`);
});

await test("trust-signals: catches brand impersonation in subdomain, hyphenated domain, and login title", () => {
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

  // Shared hosting phishing pages (github.io / notion.site / pages.dev) MUST NOT inherit official brand trust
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

  // Legitimate personal dev blog on github.io must have ZERO false-positive risk flags
  const ghBlog = evaluateDeterministicSignals({
    hostname: "alice-notes.github.io",
    rootDomain: "github.io",
    protocol: "https",
    pageTitle: "Alice's Tech Notes"
  });
  assert.equal(ghBlog.knownOfficialBrand, null);
  assert.equal(ghBlog.riskFlags.length, 0);

  // Common English words containing brand substrings must NOT falsely trigger brand impersonation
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

// === 3. Live Network Signals & Progressive Query Tests ===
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

await test("query: skips ICP fetch for non-ICP TLD, parses overseas RDAP + DNSSEC, streams partials", async () => {
  const origFetch = globalThis.fetch;
  const called = [];
  globalThis.fetch = async (url) => {
    const s = String(url);
    called.push(s);
    if (s.includes("rdap.nominet.uk")) {
      await new Promise((r) => setTimeout(r, 80));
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

// === 4. AI Engine Tests ===
await test("ai: normalizes chat/completions URLs and parses noisy JSON responses safely", () => {
  assert.equal(
    normalizeChatCompletionsUrl("https://api.deepseek.com/v1").toString(),
    "https://api.deepseek.com/v1/chat/completions"
  );
  assert.equal(
    normalizeChatCompletionsUrl("https://dashscope.aliyuncs.com/compatible-mode/v1/").toString(),
    "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions"
  );
  const parsed = parseAiResponseContent(
    '```json\n{"verdict":"suspicious","score":15,"isOfficial":"no","summary":"疑似钓鱼站点","reasons":["命中黑名单","新域"],"risks":["切勿登录"]}\n```'
  );
  assert.equal(parsed.verdict, "suspicious");
  assert.equal(parsed.score, 15);
  assert.equal(parsed.isOfficial, "no");
  assert.equal(parsed.risks[0], "切勿登录");
});

await test("ai: enriches prompt with live global security signals and restores 0ms cache", async () => {
  const storage = createMockStorage();
  const origFetch = globalThis.fetch;
  let capturedUserPrompt = "";

  globalThis.fetch = async (url, init) => {
    const s = String(url);
    if (s.includes("security.cloudflare-dns.com")) {
      return new Response(JSON.stringify({ Answer: [{ type: 1, data: "140.82.121.4" }] }), { status: 200 });
    }
    if (s.includes("_dmarc.")) {
      return new Response(JSON.stringify({ Answer: [{ type: 16, data: '"v=DMARC1; p=reject"' }] }), { status: 200 });
    }
    if (s.includes("type=16") || s.includes("type=TXT")) {
      return new Response(JSON.stringify({ Answer: [{ type: 16, data: '"v=spf1 include:_netblocks.github.com ~all"' }] }), { status: 200 });
    }
    if (s.includes("type=CAA")) {
      return new Response(JSON.stringify({ Answer: [{ type: 257, data: '0 issue "digicert.com"' }] }), { status: 200 });
    }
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
      dns: { A: ["140.82.121.4"], GEO: { area: "United States", isp: "GitHub" } }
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

// === 5. Manifest V3 Host Permissions Parity Test ===
await test("manifest: host_permissions covers 100% of built-in fetch origins", () => {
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
});

console.log(`\nDone: ${passed} tests passed.`);
