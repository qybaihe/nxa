<div align="center">

[English](../../README.md) · **简体中文** · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md)

<br />

<img src="../assets/logo.png" alt="NXA Logo" width="88" />

# NXA: Network X-ray Anything

### **抓包 → 脱敏 → 根因诊断。终结流量日志刷屏。**

专为 AI 编程 Agent 打造的 **`721 KB` 纯 Rust、零 C 依赖** 无头网络取证与 API 根因分析引擎。<br />
原生解析 `.har`、`.pcap` 与 `.pcapng`，将 **100% 凭据（`0` 明文残留）** 脱敏为语义指纹，并在 **16/16** 基准场景中将 316,824 原始 Token 压缩至 **1,907 Token（压缩率 `99.40%`）**。

</div>

---

> [!IMPORTANT]
> **零泄露与纯本地保证：** NXA 100% 本地运行，无遥测、无外部网络请求。所有 JWT、Bearer/Basic/Digest 请求头、Cookie、API Key、URL 敏感参数及 JSON/表单敏感字段均在 `nxa-core` 内部完成语义脱敏，绝不向云端 LLM 泄露任何原始凭据。

## 快速开始

```sh
# 一键安装（macOS / Linux）
curl -fsSL https://raw.githubusercontent.com/qybaihe/nxa/main/install.sh | sh
nxa doctor

# 1. 确定性根因诊断（~120–350 Token）
nxa critique capture.har
nxa critique capture.pcapng --focus auth

# 2. 使用 Nxa-Pipe 管道查询与因果回溯
nxa query 'flows | failed | trace | top(10)' capture.har
nxa query 'inspect(#181)' capture.har

# 3. 正常与异常抓包对比（路径归一化 + 共享脱敏 Token ID）
nxa diff good.har bad.har

# 4. 零 Wireshark 实时代理抓包并自动诊断
nxa capture --out trace.har --critique -- npm test

# 5. 生成零依赖瀑布流 SVG
nxa draw capture.har --out waterfall.svg
```

## MCP 配置（4 个工具，`< 600` Token）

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

## 8 大确定性根因检测器
1. `AUTH_REFRESH_RACE`：过期 JWT 或并发刷新竞态导致的 401/403
2. `REDIRECT_AUTH_STRIP`：跨源 301/302/307/308 重定向剥离 Authorization 请求头
3. `CORS_PREFLIGHT_FAILURE`：OPTIONS 预检失败或缺失 ACAO/ACAH 响应头
4. `SILENT_HTTP200_FAULT`：HTTP 200 内的 GraphQL 错误、gRPC 非零状态、WebSocket 异常关闭
5. `N_PLUS_ONE_WATERFALL`：同一路径模板的高频串行 N+1 瀑布流请求
6. `TRANSPORT_TLS_DNS_FAULT`：DNS NXDOMAIN/SERVFAIL、TCP SYN 超时/RST/零窗口、TLS Alert
7. `PAYLOAD_TRUNCATION_OR_CORRUPTION`：响应体截断、分块编码损坏或 gzip/deflate 解压失败
8. `TAIL_LATENCY_BOTTLENECK`：长尾延迟异常点及主导阶段归因（DNS/TCP/TLS/TTFB/下载）

## 开源协议
MIT — 详见 [`LICENSE`](../../LICENSE)。
