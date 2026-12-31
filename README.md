<p align="center">
  <img src="icons/icon128.png" width="84" height="84" alt="WhoICP Logo" />
</p>

<h1 align="center">WhoICP</h1>

<p align="center">
  一款轻量的 Manifest V3 浏览器扩展，一键查询当前网站或任意域名的 <strong>ICP 备案</strong>、<strong>WHOIS（RDAP）</strong>、<strong>DNS 解析</strong> 与 <strong>IP 归属地</strong>。
</p>

## 核心特性

- **AI 官网与可信度鉴别**：支持接入任意 OpenAI 兼容接口（内置 DeepSeek / OpenAI / 通义千问 / 硅基流动 / Kimi / Ollama 本地一键预设），综合域名、页面标题、工信部备案主体、WHOIS 域名年限与 DNS 节点给出可信度评分、官网判定、事实依据与防仿冒风险提醒；API Key 仅保存在本机 `storage.local` 不上传云端。
- **免 Token 内置直连查询**：默认开箱即用，直接查询工信部 ICP 备案、权威 RDAP / WHOIS、AliDNS / Cloudflare DoH 与 IP 地理位置及运营商，无共享每日配额限制。
- **Manifest V3 最小权限设计**：`host_permissions` 仅声明内置查询所需的 18 个精确 HTTPS 域名；自定义 API 通过 `optional_host_permissions` 按需动态申请单域名权限。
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
│   ├── ai.js           # AI 官网/可信度研判引擎（OpenAI 兼容、防幻觉提示词、连接测试与缓存）
│   ├── domain.js       # 域名规范化、IPv4/IPv6 校验与中英文可备案后缀识别
│   └── query.js        # 内置直连查询、自定义 API 适配、AbortSignal 与缓存淘汰
├── icons/              # 轻薄荷玻璃盾全套透明底 PNG 图标（彩色 + 灰态）
└── LICENSE             # MIT License
```

## License

[MIT](LICENSE)
