<p align="center">
  <img src="icons/icon128.png" width="84" height="84" alt="WhoICP Logo" />
</p>

<h1 align="center">WhoICP</h1>

<p align="center">
  一款轻量的 Manifest V3 浏览器扩展，面向国内外网站一键查询 <strong>ICP 备案</strong>、<strong>安全与防钓鱼基线</strong>、<strong>DNS 与节点归属</strong>、<strong>WHOIS（RDAP）</strong>，并支持可选 <strong>AI 官网与可信度鉴别</strong> 及 <strong>工具栏实时风险角标预警</strong>。
</p>

## 核心特性

- **国内外官网与安全性三层鉴别**：融合本地确定性防钓鱼预检、全球实时安全基线（Cloudflare 恶意库 / DMARC / SPF / CAA / DNSSEC / 企业级注册商 / 工信部 ICP）以及可选 OpenAI 兼容 AI 综合研判，国内海外站点双轨精准评估。
- **工具栏实时分级角标预警**：无需点开弹窗，访问高危钓鱼、同形字或明文 HTTP 站点时自动亮红/琥珀色 `!` 角标并在悬停提示中说明原因；支持设置页按需开启「首次访问域名后台自动预查」（默认关闭，仅查免费数据、不消耗 AI Token）。
- **按常用程度智能排序的流式面板**：`AI 鉴别 → ICP 备案（海外未备案自动沉底）→ 安全与可信 → DNS 与节点 → WHOIS`，ICP / WHOIS / DNS / 安全检测并行流式上屏，非可备案后缀 0ms 跳过 ICP 请求，已缓存结果 0ms 秒开。
- **免 Token 直连 + 自定义 API 回退**：内置 50+ 全球权威 RDAP、工信部备案、AliDNS / Cloudflare DoH 与 IP 归属直连查询；同时兼容标准 v1/v2 自定义 API，限流/超时自动回退。
- **Manifest V3 最小权限与隐私保护**：`host_permissions` 精确白名单零通配符；自定义 API 与 AI 接口通过 `optional_host_permissions` 按需单域名授权；AI API Key 仅存储在本地 `chrome.storage.local`，不随云端同步。

---

## 判断网站「是不是官网 / 安不安全」的逻辑

WhoICP 采用 **「本地确定性预检 → 全球实时硬信号 → AI 综合研判」** 三层递进架构，避免纯靠大模型猜测或仅依赖中国 ICP 备案误伤海外官网：

### 第一层：0ms 本地确定性预检（`lib/trust-signals.js`）
纯代码规则，零延迟、零幻觉，用于即时触发工具栏角标并为 AI 提供硬风险标签：

- **正向强背书信号**：
  - **已知官方根域库**：精确匹配国内外高频官方根域（Google、GitHub、Apple、Microsoft、PayPal、Stripe、百度、腾讯、阿里、支付宝、主流银行等）或受严格资质管控的 `.gov` / `.edu` / `.mil` / `.gov.cn` / `.edu.cn` 后缀。
  - **企业级域名保护注册商**：自动识别 `MarkMonitor`、`CSC Corporate Domains`、`SafeNames`、`RegistrarSafe`、`Com Laude` 等大厂专属防劫持注册商。
  - **长期稳定域名**：结合 WHOIS 计算域名已注册天数（如连续运营 5 年以上）。
- **高危 / 中危风险红线**：
  - **IDN 同形字攻击（`IDN_HOMOGRAPH_SUSPECT`）**：检测非合法中文后缀下的 Punycode 编码域名（如用西里尔字母仿冒英文大牌），同时放行 `.中国` / `.公司` 等合规中文域名。
  - **品牌仿冒检测（`BRAND_IMPERSONATION_DOMAIN` / `BRAND_TITLE_MISMATCH`）**：域名子域或连字符拼接中夹带知名品牌词（如 `paypal.com.verify-login.xyz`、`apple-id-support.top`），或页面标题宣称知名品牌官方/登录页但根域不符（普通社区/博客讨论帖不误报）。
  - **短命新域预警**：注册不足 `30 天`（高危）或不足 `90 天`（中危）。
  - **传输与结构风险**：公网明文 `HTTP`、异常多级子域（≥4 层）或密集连字符、高滥用廉价后缀（`.xyz`/`.top`/`.tk` 等）搭配登录/支付/官方类敏感标题且缺乏权威背书。

### 第二层：全球实时网络硬信号（`lib/query.js` & `lib/trust-signals.js`）
- **Cloudflare 全球实时恶意/钓鱼黑名单**：通过 `security.cloudflare-dns.com` DoH 校验域名是否已被拦截（返回 `0.0.0.0` 即标红高危）。
- **全球域名安全基线**：并行查询 `_dmarc.<根域>` 邮件防伪策略（`reject` / `quarantine`）、`SPF`、`CAA` 证书签发限制，并从 RDAP 响应提取 `DNSSEC` 签名状态。
- **中国境内强背书**：查询工信部 ICP 备案主体性质（企业/个人/政府等）、主办单位名称、备案号与审核日期（海外非备案后缀 0ms 跳过）。
- **全球注册与节点信息**：通过 50+ 权威 RDAP 与 WHOIS 获取注册/到期年限、注册商及机构归属；通过 AliDNS / Cloudflare DoH 与 IP 归属获取解析记录及服务器地区/运营商。

### 第三层：AI 国内外双轨综合研判（可选，`lib/ai.js`）
配置 OpenAI 兼容接口（内置 DeepSeek / OpenAI / 通义千问 / 硅基流动 / Kimi / Ollama 本地预设）后，将前两层的结构化客观证据与当前标签页标题（仅限当前页，≤120 字）发给模型（`temperature: 0.1`）：

- **中国境内站**：重点交叉核验 ICP 备案主办方与页面品牌是否一致、域名年限、安全基线；快速识别「标题冒充大厂但备案主体为无关个人/陌生商贸公司」的山寨站。
- **国际 / 海外站**：绝不因「无中国 ICP 备案」扣分，重点依据官方根域、企业级域名保护注册商、域名历史年限、DMARC/SPF/CAA/DNSSEC 及 Cloudflare 恶意库综合评价。
- **结构化输出**：固定输出 4 档结论（`official` 高度可信 / `trusted` 正规站点 / `caution` 需谨慎核验 / `suspicious` 高风险疑似仿冒）、`0–100` 评分、是否官网判定、极简依据与风险提醒；高风险自动展开警示，正常站点默认折叠依据以保持首屏紧凑。

### 工具栏角标与触发时机

| 场景 | 工具栏显示 | 触发时机与开销 |
|---|---|---|
| **高危站点**（命中恶意黑名单 / 同形字 / 品牌仿冒 / 30 天内新域 / AI 判 `suspicious`） | 亮彩图标 + **红色 `!` 角标** + 悬停显示具体高危原因 | 切页/加载完成时 **0ms 本地预检** + 轻量异步恶意库复核（每域名 30 分钟缓存去重） |
| **需注意站点**（公网明文 HTTP / 异常结构 / 90 天内新域 / AI 判 `caution`） | 亮彩图标 + **琥珀色 `!` 角标** + 悬停显示提示 | 同上；点开弹窗查出新域或 AI 结论后自动联动同步 |
| **正常 / 已知官方站点** | **亮彩轻薄荷盾（无角标）**，已知官方根域悬停提示品牌名 | 默认仅在点开弹窗时加载完整备案/WHOIS/DNS；若开启「首次访问域名后台自动预查」（默认关闭），则首次进入新域名时后台自动预查免费数据并提前更新角标（点开弹窗 0ms 秒开） |
| **内网 / 非网页**（`localhost`、局域网 IP、`chrome://`） | **灰色静默盾（无角标）** | 不发任何网络请求 |

> **隐私与边界说明**：扩展绝不读取网页正文、Cookie、账号密码或表单输入；所有判断基于域名元数据与实时公开 DNS/RDAP/ICP 信号，AI 研判仅供参考，涉及登录、支付或敏感操作时请务必再次核对浏览器地址栏域名。

---

## 安装方式（Chrome / Edge）

1. 克隆或下载本仓库到本地：
   ```bash
   git clone https://github.com/ErkundenSie/WhoICP.git
   ```
2. 打开浏览器扩展管理页面（`chrome://extensions/` 或 `edge://extensions/`）。
3. 开启右上角 **开发者模式**。
4. 点击 **加载已解压的扩展程序**，选择 `WhoICP` 目录即可使用。

## 目录结构

```text
WhoICP/
├── manifest.json       # Manifest V3 扩展清单（精确 host_permissions + optional_host_permissions）
├── background.js       # Service Worker（实时风险角标预警、可选首次访问后台预查、弹窗状态联动）
├── popup.html/js/css   # 流式分段渲染弹窗、常用度排序卡片、AI 鉴别卡与一键复制
├── options.html/js/css # 设置页（直连/自定义 API 动态授权、AI 预设与连接测试、模块与预查开关）
├── lib/
│   ├── ai.js            # AI 全球官网/可信度研判引擎（OpenAI 兼容、连接测试与 0ms 缓存）
│   ├── domain.js        # 域名规范化、IPv4/IPv6 校验与中英文可备案后缀（含 Punycode）识别
│   ├── query.js         # 流式直连查询、全球 50+ RDAP/DNSSEC、自定义 API 与缓存淘汰
│   └── trust-signals.js # 本地防钓鱼预检、工具栏风险分级、DMARC/SPF/CAA 与 Cloudflare 威胁库
├── tests/
│   └── run-tests.mjs    # 零依赖 Node 自动化测试套件
├── icons/               # 轻薄荷玻璃盾全套透明底 PNG 图标（彩色 + 灰态）
└── LICENSE              # MIT License
```

## 运行测试

```bash
node tests/run-tests.mjs
```

## License

[MIT](LICENSE)
