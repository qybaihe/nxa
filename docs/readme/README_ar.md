<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · **العربية** · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

<br />

<img src="../assets/logo.svg" alt="NXA Logo" width="88" />

# NXA: Network X-ray Anything

### **التقاط ← خزنة ← تشخيص. وداعاً لإغراق السياق بحزم الشبكة.**

محرك تحليل شبكات وتشخيص أسباب أعطال واجهات API بلغة Rust الخالصة (753 كيلوبايت، بدون اعتماديات C) مصمم لوكلاء الذكاء الاصطناعي. يدعم .har و .har.gz و .pcap و .pcapng و .jsonl مع 12 كاشفاً حتمياً، و0 تسريب للأسرار، وضغط 99.63% للتوكنات (698,339 ← 2,575) عبر 28/28 اختباراً.

[![Release v1.4.0](https://img.shields.io/badge/Release-v1.4.0-0ea5e9?style=for-the-badge&logo=github&logoColor=white)](https://github.com/qybaihe/nxa/releases/tag/v1.4.0) [![Binary Size](https://img.shields.io/badge/Pure_Rust-753_KB-0284c7?style=for-the-badge&logo=rust&logoColor=white)](../../README.md#benchmark-20-targets) [![WASM Playground](https://img.shields.io/badge/WASM-Live_Playground-1d4ed8?style=for-the-badge&logo=webassembly&logoColor=white)](https://qybaihe.github.io/nxa/) [![Zero-Leak Vault](https://img.shields.io/badge/Vault-0_Plaintext_Survivors-10b981?style=for-the-badge)](../../README.md#evidence-and-limits) [![Benchmarks](https://img.shields.io/badge/Benchmarks-24%2F24_Recall-38bdf8?style=for-the-badge)](../../README.md#benchmark-20-targets) [![MIT License](https://img.shields.io/badge/License-MIT-38bdf8?style=for-the-badge)](../../LICENSE)

**[🌐 الموقع الرسمي وبيئة تجربة WASM المباشرة](https://qybaihe.github.io/nxa/)**

<img src="../assets/nxa-vs-raw-showcase.svg" alt="NXA vs Raw Capture" width="1000" />

<br />
<img src="../assets/agent-ab-eval.svg" alt="Historical blind agent study (v1.2.0): 43 vs 39 tool calls across six tasks per group" width="900" />

> **v1.2.0:** `nxa hook` (`PreToolUse` shield), Playwright `trace.zip` + HAR `_webSocketMessages`, `nxa skills`, `nxa inspect @fN`, and [Empirical Blind-Agent A/B Study](../evals/empirical-agent-study.md).

</div>

---

<div dir="rtl">

## البدء السريع

<div dir="ltr">

**1-Sentence Prompt for Your AI Agent** (Claude Code · Codex · Cursor · Antigravity):

```text
Install and configure nxa for both MCP and Skill using https://qybaihe.github.io/nxa/llms.txt (curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh -s -- --setup), then run nxa doctor --verify-handshake.
```

```sh
# Install NXA v1.4.0 (753 KB pure-Rust binary)
curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh -s -- --setup
# Skill-only (0 MCP tokens): curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh -s -- --skill  (or: npx skills add qybaihe/nxa)
# MCP-only:                  curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh -s -- --mcp

# 1-second zero-leak root-cause autopsy (.har / .har.gz / .pcap / .pcapng / .jsonl)
nxa critique trace.har.gz

# Nxa-Pipe aggregation & secret-safe curl reproduction
nxa query 'flows | group_by(route)' trace.har
nxa curl 3 trace.har

# Export 100% zero-leak sanitized .har for GitHub Issues / PRs
nxa sanitize trace.har --out clean.har

# Configure MCP for Claude Code / Cursor / Codex / Windsurf / VS Code
nxa setup --client claude
claude plugin marketplace add qybaihe/nxa
```
</div>


## 12 كاشفاً حتمياً للأسباب الجذرية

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

## نتائج القياس (20 سيناريو)

| Metric | Measured Result (`v1.2.0`) |
| --- | --- |
| Deterministic Recall | **20 / 20 (100%)** |
| Token Compression | **698,339 → 2,575 tokens (`99.63%` reduction)** |
| Raw Secrets Leaked | **`0` plaintext survivors** |
| Release Binary Size | **`753 KB` stripped pure Rust** |

## إعداد الوكلاء و MCP

<div dir="ltr">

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
</div>


## مقارنة المنافسين

<div align="center">
<img src="../assets/benchmark-bars.svg" alt="NXA 4-Quadrant Benchmark" width="1000" />
</div>

| Capability | **NXA (Pure Rust)** | WireMCP (Node + tshark) | Wireshark-MCP (Py + tshark) | mitmproxy-mcp | Raw `.har` / `tshark` |
| --- | :---: | :---: | :---: | :---: | :---: |
| **Engine Stack** | **Pure Rust (`0` C deps)** | Node.js + `tshark` | Python + `tshark` | Python + `mitmproxy` | Manual CLI |
| **Install Size** | **`753 KB` static binary** | ~420 MB | ~450 MB | ~115 MB | ~400 MB |
| **Formats** | **HAR, HAR.GZ, PCAP, PCAPNG, JSONL** | PCAP / PCAPNG | PCAP / PCAPNG | Live MITM only | Single format |
| **Secret Protection** | **Zero-Leak Vault (`0` leaks)** | None | None | Manual | Leaks raw secrets |
| **Root-Cause Engine** | **12 Detectors (`< 1 ms`)** | None | None | None | None |
| **Good-vs-Bad `diff`** | **Path-normalized + Vault IDs** | No | No | No | Manual |
| **LLM SSE Faults** | **Yes (`SSE_STREAM_MID_FLIGHT`)** | No | No | Partial | No |
| **Waterfall SVG** | **Zero-dep `< 50 KB` SVG** | No | No | No | No |
| **Browser WASM** | **Yes (`wasm32`)** | No | No | No | No |

## خزنة الأسرار الدلالية (قبل ← بعد)

<div align="center">
<img src="../assets/vault-transformation.svg" alt="Zero-Leak Semantic Vault Transformation" width="1000" />
</div>

| Credential Class | Raw Secret (Blocked Locally) | NXA Vault Token | Retained AI Signal |
| --- | --- | --- | --- |
| **Expired JWT** | `Authorization: Bearer eyJhbGci...` | `<JWT#1 sub:19f8 exp:EXPIRED(-14s)>` | Proves `AUTH_REFRESH_RACE` without raw JWT |
| **Refreshed JWT** | `{"access_token":"eyJhbGci..."}` | `<JWT#2 sub:19f8 exp:VALID(+48m)>` | Links stale vs fresh token via `sub:19f8` |
| **Multi-Key Cookie** | `Cookie: session_id=sess_live_...` | `<COOKIE:session_id#1>` | Preserves cookie names for `SameSite`/`Secure` |
| **API Key** | `X-Api-Key: sk_live_99a8b7c6...` | `<SECRET:API_KEY#1>` | Detects key reuse & `302` header stripping |
| **`nxa curl`** | Raw browser Copy-as-cURL | `curl ... -H "Authorization: Bearer $TOKEN"` | Safe-to-paste reproduction (`0` leaks) |

## شبكة الكواشف الـ 12

<div align="center">
<img src="../assets/detectors-12-grid.svg" alt="15 Deterministic Root-Cause Detectors" width="1000" />
</div>

Full English documentation: [README.md](../../README.md) · License: [MIT](../../LICENSE)

</div>
