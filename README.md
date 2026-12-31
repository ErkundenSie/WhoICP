<p align="center">
  <img src="icons/icon128.png" width="84" height="84" alt="WhoICP Logo" />
</p>

<h1 align="center">WhoICP</h1>

<p align="center">
  一款轻量的 Manifest V3 浏览器扩展，一键查询当前网站或任意域名的 <strong>ICP 备案</strong>、<strong>WHOIS（RDAP）</strong>、<strong>DNS 解析</strong> 与 <strong>IP 归属地</strong>。
</p>

## 核心特性

- **AI 国内外官网与可信度鉴别**：支持接入任意 OpenAI 兼容接口（内置 DeepSeek / OpenAI / 通义千问 / 硅基流动 / Kimi / Ollama 本地一键预设），结合 **国内 ICP 备案 + 全球 50+ 权威 RDAP/DNSSEC + DMARC/SPF/CAA 邮件安全基线 + Cloudflare Security 实时恶意库 + 本地确定性防钓鱼预检（同形字/品牌仿冒/企业级注册商识别）** 综合研判国内外网站是否为官网；API Key 仅保存在本机 `storage.local` 不上传云端。
- **流式极速查询与零 Token 直连**：ICP / WHOIS / DNS 谁先返回谁立即上屏，非可备案后缀 0ms 跳过 ICP 请求，IP 归属与 DNS 并行解析，已缓存 AI 研判 0ms 秒回。
- **Manifest V3 最小权限设计**：`host_permissions` 精确声明内置数据源 HTTPS 域名；自定义 API 与 AI 接口均通过 `optional_host_permissions` 按需动态申请单域名权限。
- **支持自定义 API 与自动回退**：兼容标准 v1/v2 备案查询接口协议；当自定义 API 触发限流（429）或超时时，自动回退至内置直连模式。
- **一键点击复制与快速刷新**：点击备案号、IP、CNAME、NS 或域名状态芯片即可一键复制；支持手动输入任意域名/网址、并发请求自动中止及点击「已缓存」标签强制刷新。
- **智能后缀识别与自动淘汰缓存**：支持英文及中文 IDN（Punycode）可备案后缀自动切换彩色/灰色图标；内置带过期清理与上限控制的本地缓存。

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
├── manifest.json       # Manifest V3 扩展清单（最小权限 + optional_host_permissions）
├── background.js       # Service Worker（默认配置初始化、标签页图标状态实时同步）
├── popup.html/js/css   # 扩展弹窗界面、并发查询控制与一键复制交互
├── options.html/js/css # 设置页（直连/自定义 API 动态授权、模块开关、缓存管理）
├── lib/
│   ├── ai.js            # AI 全球官网/可信度研判引擎（OpenAI 兼容、连接测试与缓存）
│   ├── domain.js        # 域名规范化、IPv4/IPv6 校验与中英文可备案后缀识别
│   ├── query.js         # 流式直连查询、全球 50+ RDAP/DNSSEC、自定义 API 与缓存淘汰
│   └── trust-signals.js # 本地防钓鱼预检（同形字/品牌仿冒/企业注册商）与 DMARC/Cloudflare 威胁库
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
