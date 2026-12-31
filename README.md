# WhoICP

一款轻量的浏览器扩展（Manifest V3），点击图标即可一键查询当前网站或任意域名的 **ICP 备案**、**WHOIS（RDAP）**、**DNS 解析** 与 **IP 归属地**。

## 核心特性

- **免 Token 内置直连查询**：默认开箱即用，直接查询工信部 ICP 备案、权威 RDAP / WHOIS、AliDNS / Cloudflare DoH 与 IP 地理位置及运营商，无共享每日配额限制。
- **支持自定义 API 与自动回退**：兼容标准 v1/v2 备案查询接口协议；当自定义 API 触发限流（429）或超时时，可自动回退至内置直连模式。
- **手动输入与强制刷新**：支持在弹窗内手动输入任意域名/网址查询，支持强制刷新忽略缓存。
- **可配置本地缓存与模块开关**：可自定义缓存有效期（默认 30 分钟），并按需开关 ICP / WHOIS / DNS 展示模块。
- **自动后缀识别图标**：根据当前标签页域名后缀自动切换彩色/灰色扩展图标。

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
├── manifest.json   # Manifest V3 扩展清单
├── background.js   # Service Worker（默认配置初始化、标签页图标状态更新）
├── popup.html/js/css   # 扩展弹窗界面与查询结果渲染
├── options.html/js/css # 设置页（查询模式、自定义 API、模块开关、缓存管理）
├── lib/
│   ├── domain.js   # 域名解析、规范化与可备案后缀识别
│   └── query.js    # 内置直连查询、自定义 API 适配与本地缓存逻辑
└── icons/          # 扩展图标资源
```
