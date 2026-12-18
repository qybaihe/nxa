<div align="center">

[English](../../README.md) · **简体中文** · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

<img src="../assets/logo.svg" alt="NXA" width="88" />

# NXA: Network X-ray Anything

在本地分析 HAR、Playwright Trace 和网络抓包，从响应正文定位 API 异常。

[![Release v1.4.0](../assets/badge-release.svg)](https://github.com/qybaihe/nxa/releases/tag/v1.4.0) [![Engine: Pure Rust](../assets/badge-engine.svg)](#分析自己的抓包) [![Agents: MCP](../assets/badge-agents.svg)](#agent-与-mcp-一键配置) [![License: MIT](../assets/badge-license.svg)](../../LICENSE)

**[官方网站](https://qybaihe.github.io/nxa/) · [在线试用](https://qybaihe.github.io/nxa/#playground)**

[快速开始](#快速开始) · [证据与局限](#证据与局限) · [常见异常](#常见异常) · [20 项基准](#20-目标基准测试结果) · [Agent 与 MCP](#agent-与-mcp-一键配置)

<a name="side-by-side-showcase"></a>
<img src="../assets/nxa-vs-raw-showcase.svg" alt="两次 POST /graphql 均返回 HTTP 200。@f1 有购物车数据，NXA 在 @f2 的 GraphQL 正文中识别到 TENANT_MISMATCH。" width="860" />

</div>

## 快速开始

[安装 nxa](#安装) 并加入 `PATH` 后，在**仓库根目录**分析这份[结账示例 HAR](../checkout.har)：

```sh
nxa docs/checkout.har --no-src
nxa inspect @f2 docs/checkout.har
```

两次 `POST /graphql` 都返回 `200 OK`。第一条命令把第二个请求 **`@f2`** 标为 `SILENT_HTTP200_FAULT`。第二条命令显示响应正文，`errors[0].extensions.code` 的值是 `TENANT_MISMATCH`。两条命令成功完成时均返回退出码 `0`，报告发现异常时也是如此。

**下一步：** 对照接口约定，确认拒绝是否符合预期，再看客户端如何处理 `errors`。响应本身无法解释租户为何不匹配。

### 安装

**给你的 AI Agent 的一句话指令**（直接粘贴到 Claude Code、Codex、Cursor 或 Antigravity）：

```text
请按照 https://qybaihe.github.io/nxa/llms.txt 为我安装并配置好 nxa（同时支持 MCP 和 Skill：curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh -s -- --setup），完成后运行 nxa doctor --verify-handshake 自检。
```

**一行终端命令安装与配置**（从 GitHub Releases 下载并强制校验 SHA-256）：

```sh
# macOS / Linux — 一键安装 + 配置 MCP 与 Skill + 实时握手自检
curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh -s -- --setup

# 仅 Skill（0 MCP Schema Token）或仅 MCP
curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh -s -- --skill
curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh -s -- --mcp
npx skills add qybaihe/nxa

# Windows (PowerShell)
$env:NXA_SETUP_ARGS="--setup"; irm https://qybaihe.github.io/nxa/install.ps1 | iex
```

也可以从 [Releases](https://github.com/qybaihe/nxa/releases) 手动下载压缩包，或用稳定版 Rust 和 Cargo 在仓库根目录源码安装：

```sh
cargo install --locked --path crates/nxa-cli
```

> **`v1.4.0` 新增能力**：支持 `MCP_JSONRPC_FAULT`（识别 JSON-RPC 2.0 错误、批处理部分失败及 Streamable HTTP MCP `isError=true`）、深度 LLM SSE 流式诊断（Anthropic `max_tokens` / OpenAI `finish_reason=length` 截断工具调用 JSON 及异常断流），以及跨请求因果链关联（`@f1 -> @f4`）。当前 32 项合成基准测试召回率 `32/32`，token 压缩 `99.45%`，`0` 原始凭据泄露。

### 分析自己的抓包

NXA（Network X-ray Anything）在本地分析 HAR、HAR.GZ、Playwright `trace.zip`、JSONL、PCAP 和 PCAPNG。把 `docs/checkout.har` 换成你的文件路径，再用 `nxa inspect` 查看**本次报告**给出的 `@f…` 请求编号。

示例用 `--no-src` 跳过源码搜索。去掉它后，NXA 会尝试在关联项目中查找匹配的代码行。要比较两次抓包，可把正常和异常的文件依次传给 `nxa diff`。比较成功时返回退出码 `0`，发现差异时也是如此。

### 为什么只看状态码不够？

用同一份示例对比下面两条查询。第一条只找状态码大于等于 400 的请求，结果为空。第二条还检查响应正文，能找到 `@f2`。

```sh
nxa query 'flows | status(>=400)' docs/checkout.har
nxa query 'flows | failed' docs/checkout.har
```

## 证据与局限

- **报告只反映已捕获的数据。** 示例 HAR 由一次成功的购物车查询和 [Playwright 基准样例](../../crates/nxa-cli/examples/bench_suite.rs)中的报错响应合成。符合预期的拒绝也可能触发提示，正文缺失或截断时则可能漏报。匹配到的代码行只是候选调用点，不能据此断定根因或修复方法。
- **何时用原生工具：** 用浏览器开发者工具看实时请求和完整响应，用 Playwright Trace Viewer 还原操作和截图，用 Wireshark 逐包分析。NXA 无法从加密的 HTTPS 流量中直接读出正文；要检查 GraphQL 错误，请导出包含响应内容的 HAR。
- **分享前请复核。** NXA 在本地分析并遮盖能识别的凭据。把报告或脱敏文件交给他人或 AI 前，请检查自由文本等字段里是否仍有敏感信息。
- **结果有适用范围。** [基准测试](../../crates/nxa-cli/examples/bench_suite.rs) 使用合成样本，[编程助手对照实验](../evals/empirical-agent-study.md) 使用特定任务。它们不能保证其他流量下的检出率、耗时或脱敏效果。

### 历史对照实验（v1.2.0）

六个代码修复任务各由一名对照组助手和一名试用 NXA 的助手完成。[实验方法与逐项结果](../evals/empirical-agent-study.md)。

<p align="center">
  <img src="../assets/agent-ab-eval.svg" alt="v1.2.0 对照实验：工具调用 43 对 39；助手暴露合成线路凭据的任务数 4 对 0；两组六项任务均通过。" width="860" />
</p>

## 常见异常

1. `AUTH_REFRESH_RACE` — Stale/expired JWT race vs concurrent `/refresh`
2. `REDIRECT_AUTH_STRIP` — Cross-origin `301/302/307/308` stripping `Authorization`
3. `CORS_PREFLIGHT_FAILURE` — Missing/mismatched `ACAO` / `ACAH` on `OPTIONS`
4. `SILENT_HTTP200_FAULT` — GraphQL `errors[]`, `success:false`, gRPC non-zero, WS abnormal close
5. `N_PLUS_ONE_WATERFALL` — Sequential parameterized API waterfalls
6. `TRANSPORT_TLS_DNS_FAULT` — DNS `NXDOMAIN`/`SERVFAIL`, TCP SYN timeout/RST, TLS alerts
7. `PAYLOAD_TRUNCATION_OR_CORRUPTION` — Truncated `Content-Length`, malformed chunked/gzip
8. `TAIL_LATENCY_BOTTLENECK` — Dominant timing phase outlier isolation
9. `SSE_STREAM_MID_FLIGHT_FAULT` — HTTP 200 `text/event-stream` mid-flight LLM/MCP errors & unclosed JSON
10. `RATE_LIMIT_RETRY_STORM` — `429`/`503` retries violating `Retry-After` or hammering `<100ms`
11. `COOKIE_POLICY_REJECTION` — `Secure` over `http://`, `SameSite=None` without `Secure`, expired `Max-Age=0`, `Domain`/`Path` mismatch
12. `HAPPY_EYEBALLS_IPV6_FALLBACK_STALL` — IPv6 `AAAA` SYN timeout before IPv4 fallback

## 20 目标基准测试结果

下表为 v1.2.0 的历史测量数据。

| Metric | Measured Result (`v1.2.0`) |
| --- | --- |
| Deterministic Recall | **20 / 20 (100%)** |
| Token Compression | **698,339 → 2,575 tokens (`99.63%` reduction)** |
| 合成凭据检查 | 在这 20 个场景的输出中，未发现基准测试检查的合成凭据原值 |
| Release Binary Size | **`753 KB` stripped pure Rust** |

## Agent 与 MCP 一键配置

```json
{
  "mcpServers": {
    "nxa": {
      "command": "nxa",
      "args": ["mcp"]
    }
  }
}
```

## 竞品对比矩阵

<div align="center">
<img src="../assets/benchmark-bars.svg" alt="NXA 4-Quadrant Benchmark" width="1000" />
</div>

| Capability | **NXA (Pure Rust)** | WireMCP (Node + tshark) | Wireshark-MCP (Py + tshark) | mitmproxy-mcp | Raw `.har` / `tshark` |
| --- | :---: | :---: | :---: | :---: | :---: |
| **Engine Stack** | **Pure Rust (`0` C deps)** | Node.js + `tshark` | Python + `tshark` | Python + `mitmproxy` | Manual CLI |
| **Install Size** | **`753 KB` static binary** | ~420 MB | ~450 MB | ~115 MB | ~400 MB |
| **Formats** | **HAR, HAR.GZ, PCAP, PCAPNG, JSONL** | PCAP / PCAPNG | PCAP / PCAPNG | Live MITM only | Single format |
| **凭据保护** | **遮盖能识别的凭据** | None | None | Manual | 可能含有凭据 |
| **异常检测** | [按规则识别异常](#常见异常) | None | None | None | 人工检查 |
| **Good-vs-Bad `diff`** | **Path-normalized + Vault IDs** | No | No | No | Manual |
| **LLM SSE Faults** | **Yes (`SSE_STREAM_MID_FLIGHT`)** | No | No | Partial | No |
| **Waterfall SVG** | **Zero-dep `< 50 KB` SVG** | No | No | No | No |
| **Browser WASM** | **Yes (`wasm32`)** | No | No | No | No |

## 凭据脱敏前后对照

<div align="center">
<img src="../assets/vault-transformation.svg" alt="NXA 用占位符替换已识别凭据的示例" width="1000" />
</div>

| 凭据类型 | 输入字段示意 | NXA 脱敏标记 | 可用的排查线索 |
| --- | --- | --- | --- |
| **Expired JWT** | `Authorization: Bearer [expired JWT]` | `<JWT#1 sub:19f8 exp:EXPIRED(-14s)>` | 用主体哈希和过期时间差辅助排查 `AUTH_REFRESH_RACE` |
| **Refreshed JWT** | `{"access_token":"[refreshed JWT]"}` | `<JWT#2 sub:19f8 exp:VALID(+48m)>` | Links stale vs fresh token via `sub:19f8` |
| **Multi-Key Cookie** | `Cookie: session_id=[value]` | `<COOKIE:session_id#1>` | Preserves cookie names for `SameSite`/`Secure` |
| **API Key** | `X-Api-Key: [value]` | `<SECRET:API_KEY#1>` | Detects key reuse & `302` header stripping |
| **`nxa curl`** | 浏览器复制的原始 cURL 命令 | 环境变量占位符 | 分享前仍需检查生成的命令 |

## 异常检测总览

<div align="center">
<img src="../assets/detectors-12-grid.svg" alt="15 Deterministic Root-Cause Detectors" width="1000" />
</div>

## 其他语言

[English](../../README.md) · **简体中文** · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

Full English documentation: [README.md](../../README.md) · License: [MIT](../../LICENSE)
