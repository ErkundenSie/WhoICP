# Privacy Policy — WhoICP

**Last updated:** 2026-12-31

[English](#english) | [简体中文](#简体中文)

---

## English

WhoICP ("the Extension") is a lightweight, open-source Manifest V3 browser extension for inspecting website authenticity and domain metadata (ICP filing, WHOIS/RDAP, DNS/server location, security baseline, and optional AI official-site verification). Protecting your privacy is a core design principle of WhoICP.

### 1. Summary

- **No developer-operated servers:** WhoICP has no backend server, analytics, telemetry, or user tracking.
- **No webpage content reading:** WhoICP never accesses webpage body content, DOM, cookies, credentials, form inputs, or personal browsing logs.
- **Minimal, transparent requests:** Only the domain hostname (and, when explicitly enabled for AI verification, the truncated page title ≤ 120 characters and public domain metadata) is sent directly from your browser to public lookup services or your own configured endpoint.

### 2. Data Accessed and How It Is Used

#### a. Active Tab Hostname, Protocol, and Page Title (`tabs` permission)
- **Purpose:** Used locally to run instant (0 ms) deterministic phishing, brand-impersonation, and IDN homograph pre-checks, display real-time toolbar risk badges, and populate the popup when you click the extension icon.
- **Scope:** Only the domain hostname, protocol (`http`/`https`), and page title are read. URL paths, query parameters, hash fragments, and page contents are never collected or sent.
- **Local/private exclusion:** `localhost`, private/LAN IP addresses, and internal browser pages (`chrome://`, `edge://`, etc.) are ignored and trigger **zero** network requests.

#### b. Local Storage (`storage` permission)
- **Preferences (`chrome.storage.sync`):** Stores your extension settings (display toggles, query mode, cache duration, and non-sensitive AI configuration such as base URL and model name).
- **Cache & API Key (`chrome.storage.local`):** Stores temporary domain/AI query caches to speed up repeat lookups, and stores any user-provided AI API Key **strictly locally on your device**. API keys are never synced to the cloud and are only transmitted in the `Authorization` header to the AI endpoint you explicitly configured.

### 3. Third-Party Network Requests

WhoICP communicates directly from your browser to third-party endpoints strictly to perform its core functionality:

1. **Toolbar Malware/Phishing Pre-Check (enabled by default; can be disabled in Options):**
   - For public websites not already in the built-in known-official list, WhoICP queries Cloudflare Security DNS-over-HTTPS (`https://security.cloudflare-dns.com/dns-query`) with **only the domain hostname** to check whether the domain is flagged as malicious/phishing. Results are cached in memory for 30 minutes per domain.
2. **Direct Domain Metadata Queries (triggered when you open the popup, manually search a domain, or opt in to background prefetch in Options):**
   - **WHOIS / RDAP / DNSSEC:** Authoritative TLD RDAP servers listed in `manifest.json` (e.g., Verisign, Google Registry, Identity Digital, Nominet) and fallback WHOIS (`uapis.cn`).
   - **DNS & Security Baseline (A/AAAA/CNAME/NS/DMARC/SPF/CAA):** AliDNS (`dns.alidns.com`) and Cloudflare DoH (`cloudflare-dns.com`).
   - **ICP Filing Lookup:** `uapis.cn` (automatically skipped for non-ICP top-level domains).
   - **Server IP Geolocation:** `whois.pconline.com.cn` and `ipwho.is` — receives only the **resolved server IP of the queried website**, never your personal IP address as a query parameter.
3. **Optional Custom API & AI Verification (disabled by default; strictly opt-in):**
   - Requires explicit per-origin host permission (`optional_host_permissions`) granted by you in the Options page.
   - **Custom ICP API:** Sends only the queried domain to the custom API URL you configure.
   - **AI Official-Site Verification:** Sends only structured evidence (hostname, protocol, page title truncated to ≤ 120 characters, and public ICP/WHOIS/DNS/security signals) to the OpenAI-compatible endpoint you configure (e.g., DeepSeek, OpenAI, Qwen, SiliconFlow, Kimi, or a local Ollama instance).

Each third-party service handles requests in accordance with its own privacy policy.

### 4. Data Sharing, Sale, and Limited Use Compliance

- We **do not** collect, store on remote servers, sell, rent, or transfer user data to third parties.
- We **do not** use any data for advertising, profiling, or determining creditworthiness/lending.
- The use of information received from Chrome APIs adheres to the [Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/user-data-faq), including the Limited Use requirements.

### 5. Your Controls & Data Deletion

- You can disable the toolbar risk badge, background prefetch, or AI verification at any time on the **Options** page.
- You can delete all locally cached query results at any time via **Clear local cache** in the **Options** page.
- Uninstalling the extension removes all locally stored settings, caches, and API keys.

### 6. Open Source & Contact

WhoICP is open source under the MIT License:  
https://github.com/ErkundenSie/WhoICP

If you have questions or concerns about this Privacy Policy, please open an issue at:  
https://github.com/ErkundenSie/WhoICP/issues

---

## 简体中文

WhoICP（以下简称“本扩展”）是一款开源、轻量的 Manifest V3 浏览器扩展，用于查询网站 ICP 备案、WHOIS（RDAP）、DNS 与节点归属、域名安全基线，并提供工具栏实时风险角标预警及可选的 AI 官网可信度鉴别。保护用户隐私是本扩展的核心设计原则。

### 1. 核心原则

- **无开发者后端服务器**：本扩展不设任何数据收集服务器，不含统计埋点、广告或用户行为追踪。
- **绝不读取网页正文**：本扩展不读取网页正文内容、DOM、Cookie、账号密码、表单输入或完整浏览历史记录。
- **最小化直连请求**：仅在执行查询或安全预检时，由浏览器直接向公开权威接口或用户自行配置的接口发送域名（以及在用户主动启用 AI 鉴别时发送截断至 120 字以内的当前页面标题与公开元数据）。

### 2. 数据访问范围与用途

#### （1）当前标签页域名、协议与页面标题（`tabs` 权限）
- **用途**：在本地执行 0ms 防钓鱼、品牌仿冒与同形字预检，更新工具栏实时风险角标，并在您点击扩展图标时自动查询当前网站。
- **范围**：仅读取域名（hostname）、协议（`http`/`https`）和页面标题。**不会**收集或上传 URL 路径、查询参数、锚点或网页内容。
- **内网与本地页面排除**：对于 `localhost`、局域网 IP 及浏览器内置页面（如 `chrome://`、`edge://`），本扩展自动静默，不发起任何网络请求。

#### （2）本地存储（`storage` 权限）
- **偏好设置（`chrome.storage.sync`）**：保存显示模块开关、查询模式、缓存时长以及不含密钥的 AI 基础配置（Base URL、模型名）。
- **本地缓存与密钥（`chrome.storage.local`）**：保存域名查询和 AI 研判的本地临时缓存以加速访问；您填写的 AI API Key **仅保存在本机**，不会同步到云端，且仅会通过请求头发送至您自行指定的 AI 接口。

### 3. 第三方网络请求说明

本扩展所有网络请求均直接由您的浏览器发起，仅用于实现核心功能：

1. **工具栏恶意域名轻量复核（默认开启，可在设置页关闭）**：
   - 当访问非内置已知官方白名单的公网站点时，仅向 Cloudflare Security DoH（`https://security.cloudflare-dns.com/dns-query`）发送**域名**，以核验该域名是否命中全球恶意/钓鱼拦截库，并在内存中缓存 30 分钟以去重。
2. **域名公开信息直连查询（点击弹窗、手动输入查询，或在设置页主动开启“首次访问后台自动预查”时触发）**：
   - **WHOIS / RDAP / DNSSEC**：向 `manifest.json` 白名单内的全球权威 RDAP 服务器及备用 WHOIS 接口（`uapis.cn`）查询域名注册信息。
   - **DNS 与安全基线（A/AAAA/CNAME/NS/DMARC/SPF/CAA）**：向 AliDNS（`dns.alidns.com`）与 Cloudflare DoH（`cloudflare-dns.com`）查询公开解析记录。
   - **ICP 备案查询**：向 `uapis.cn` 查询（非可备案后缀会自动跳过，不发请求）。
   - **服务器 IP 归属地查询**：向 `whois.pconline.com.cn` / `ipwho.is` 发送**目标网站解析出的服务器 IP**，不传递用户的个人数据。
3. **可选自定义 API 与 AI 鉴别（默认关闭，完全由用户按需启用）**：
   - 需由您在设置页手动配置并授予单个目标域名的按需访问权限（`optional_host_permissions`）。
   - **自定义 ICP API**：仅向您填写的自定义接口地址发送待查域名。
   - **AI 官网与可信度鉴别**：仅将结构化客观证据（域名、协议、≤120 字页面标题及上述公开 ICP/WHOIS/DNS/安全信号）发送至您自行配置的 OpenAI 兼容接口（如 DeepSeek、OpenAI、通义千问、硅基流动、Kimi 或本地 Ollama）。

上述第三方服务均受其各自的隐私政策约束。

### 4. 数据使用承诺

- 我们**不会**收集、云端留存、出售、出租或向无关第三方转让任何用户数据。
- 我们**不会**将数据用于广告投放、用户画像或信用评估/借贷用途。
- 本扩展对 Chrome API 数据的使用严格遵守 [Chrome Web Store 用户数据政策](https://developer.chrome.com/docs/webstore/program-policies/user-data-faq)（含“有限使用”条款）。

### 5. 用户控制权与数据清除

- 您可以随时在扩展**设置页**关闭工具栏风险角标、后台预查或 AI 鉴别功能。
- 您可以随时点击设置页中的**清空本地缓存**按钮，一键清除全部本地缓存数据。
- 卸载本扩展即可彻底清除本地保存的所有配置、缓存与 API Key。

### 6. 开源地址与联系方式

本扩展基于 MIT 协议开源：  
https://github.com/ErkundenSie/WhoICP

如对本隐私政策有任何疑问或建议，请通过 GitHub Issues 联系我们：  
https://github.com/ErkundenSie/WhoICP/issues
