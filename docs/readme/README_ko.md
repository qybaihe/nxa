<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · **한국어** · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

<br />

<img src="../assets/logo.png" alt="NXA Logo" width="88" />

# NXA: Network X-ray Anything

### **캡처 → 볼트 → 원인 진단. 패킷 컨텍스트 범람을 끝내세요.**

AI 코딩 에이전트를 위해 설계된 753 KB 순수 Rust·무 C 의존성 헤드리스 네트워크 포렌식 및 API 근본 원인 분석 엔진. .har / .har.gz / .pcap / .pcapng / .jsonl을 지원하며 12개 결정론적 인과 탐지기와 제로 리크 볼트(평문 유출 0건)로 20/20 벤치마크에서 372,414 토큰을 2,570 토큰(99.31% 절감)으로 압축합니다.

[![Release v1.0.0](https://img.shields.io/badge/Release-v1.0.0-0ea5e9?style=for-the-badge&logo=github&logoColor=white)](https://github.com/qybaihe/nxa/releases/tag/v1.0.0) [![Binary Size](https://img.shields.io/badge/Pure_Rust-753_KB-0284c7?style=for-the-badge&logo=rust&logoColor=white)](../../README.md#benchmark-20-targets) [![WASM Playground](https://img.shields.io/badge/WASM-Live_Playground-1d4ed8?style=for-the-badge&logo=webassembly&logoColor=white)](https://qybaihe.github.io/nxa/) [![Zero-Leak Vault](https://img.shields.io/badge/Vault-0_Plaintext_Survivors-10b981?style=for-the-badge)](../../README.md#evidence-and-limits) [![Benchmarks](https://img.shields.io/badge/Benchmarks-20%2F20_Recall-38bdf8?style=for-the-badge)](../../README.md#benchmark-20-targets) [![MIT License](https://img.shields.io/badge/License-MIT-38bdf8?style=for-the-badge)](../../LICENSE)

**[🌐 공식 웹사이트 & 라이브 WASM 플레이그라운드](https://qybaihe.github.io/nxa/)**

<img src="../assets/nxa-vs-raw-showcase.svg" alt="NXA vs Raw Capture" width="1000" />

</div>

---

## 빠른 시작

```sh
# Install NXA v1.0.0 (753 KB pure-Rust binary)
curl -fsSL https://raw.githubusercontent.com/qybaihe/nxa/main/install.sh | sh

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

## 12개 인과 근본 원인 탐지기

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

## 20개 타겟 벤치마크

| Metric | Measured Result (`v1.0.0`) |
| --- | --- |
| Deterministic Recall | **20 / 20 (100%)** |
| Token Compression | **372,414 → 2,570 tokens (`99.31%` reduction)** |
| Raw Secrets Leaked | **`0` plaintext survivors** |
| Release Binary Size | **`753 KB` stripped pure Rust** |

## 에이전트 및 MCP 설정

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

Full English documentation: [README.md](../../README.md) · License: [MIT](../../LICENSE)
