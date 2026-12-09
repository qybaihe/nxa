<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · **繁體中文** · [日本語](README_ja.md) · [한국어](README_ko.md)

<br />

<img src="../assets/logo.png" alt="NXA Logo" width="88" />

# NXA: Network X-ray Anything

### **擷取 → 脫敏 → 根因診斷。終結封包日誌洗版。**

專為 AI 程式設計 Agent 打造的 **`721 KB` 純 Rust、零 C 相依** 無頭網路鑑識與 API 根因分析引擎。<br />
原生解析 `.har`、`.pcap` 與 `.pcapng`，將 **100% 憑證（`0` 明文殘留）** 轉換為語意指紋，並在 **16/16** 基準測試中將 316,824 原始 Token 壓縮至 **1,907 Token（壓縮率 `99.40%`）**。

</div>

---

> [!IMPORTANT]
> **零洩漏與純本地保證：** NXA 100% 在本地端執行，無遙測、無外部網路連線。所有 JWT、Authorization 標頭、Cookie、API Key 與敏感 JSON/表單欄位均在 `nxa-core` 內部完成語意脫敏，絕不外洩任何原始憑證至雲端 LLM。

## 快速開始

```sh
# 一鍵安裝（macOS / Linux）
curl -fsSL https://raw.githubusercontent.com/qybaihe/nxa/main/install.sh | sh
nxa doctor

# 確定性根因診斷 / 管線查詢 / 差異比對 / 代理擷取 / SVG 瀑布圖
nxa critique capture.har
nxa query 'flows | failed | trace | top(10)' capture.har
nxa diff good.har bad.har
nxa capture --out trace.har --critique -- npm test
nxa draw capture.har --out waterfall.svg
```

## MCP 設定（4 個工具，`< 600` Token）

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

## 授權條款
MIT — 詳見 [`LICENSE`](../../LICENSE)。
