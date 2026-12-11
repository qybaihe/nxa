<div align="center">

**English** · [简体中文](docs/readme/README_zh.md) · [繁體中文](docs/readme/README_zh-TW.md) · [日本語](docs/readme/README_ja.md) · [한국어](docs/readme/README_ko.md) · [Türkçe](docs/readme/README_tr.md) · [Русский](docs/readme/README_ru.md) · [Tiếng Việt](docs/readme/README_vi.md) · [ไทย](docs/readme/README_th.md) · [Deutsch](docs/readme/README_de.md) · [Español](docs/readme/README_es.md) · [Français](docs/readme/README_fr.md) · [Українська](docs/readme/README_uk.md) · [Polski](docs/readme/README_pl.md) · [Português (Brasil)](docs/readme/README_pt-BR.md) · [العربية](docs/readme/README_ar.md) · [فارسی](docs/readme/README_fa.md) · [Bahasa Indonesia](docs/readme/README_id.md) · [Italiano](docs/readme/README_it.md) · [Ελληνικά](docs/readme/README_el.md) · [മലയാളം](docs/readme/README_ml.md) · [Roman Urdu](docs/readme/README_ur-Latn.md) · [Română](docs/readme/README_ro.md)

<br />

<img src="docs/assets/logo.png" alt="NXA Logo" width="88" />

# NXA: Network X-ray Anything

### **Capture → Vault → Critique. Make Packet Flooding History.**

A **`~800 KB` pure-Rust, zero-C-dependency** headless network forensics & API root-cause engine built natively for AI coding agents.<br />
Ingests `.har`, `.har.gz`, `.pcap`, `.pcapng`, `.jsonl`, and **Playwright `trace.zip`**, runs **12 deterministic causal detectors**, redacts **100% of secrets (`0` plaintext survivors)** into semantic fingerprints, and compresses 772,649 raw tokens down to **3,315 tokens (`99.57%` reduction)** across **24/24** deterministic benchmarks.

[![Release v1.1.0](https://img.shields.io/badge/Release-v1.1.0-0ea5e9?style=for-the-badge&logo=github&logoColor=white)](https://github.com/qybaihe/nxa/releases/tag/v1.1.0) [![Binary Size](https://img.shields.io/badge/Pure_Rust-~800_KB-0284c7?style=for-the-badge&logo=rust&logoColor=white)](#benchmark-20-targets) [![Hooks + MCP + Skills](https://img.shields.io/badge/Hooks_%E2%9C%93_%C2%B7_MCP_%E2%9C%93_%C2%B7_Skills_%E2%9C%93-1d4ed8?style=for-the-badge)](#agent-setup) [![Zero-Leak Vault](https://img.shields.io/badge/Vault-0_Plaintext_Survivors-10b981?style=for-the-badge)](#evidence-and-limits) [![Benchmarks](https://img.shields.io/badge/Benchmarks-24%2F24_Recall-38bdf8?style=for-the-badge)](#benchmark-20-targets) [![MIT License](https://img.shields.io/badge/License-MIT-38bdf8?style=for-the-badge)](LICENSE)

**[🌐 Official Website & Live WASM Playground](https://qybaihe.github.io/nxa/)**

[Quick Start](#quick-start) · [How NXA Works](#how-nxa-works) · [Side-by-Side Showcase](#side-by-side-showcase) · [Evidence & Limits](#evidence-and-limits) · [Protocol & Fault Coverage](#protocol-and-fault-coverage) · [20-Target Benchmark](#benchmark-20-targets) · [Nxa-Pipe Reference](#nxa-pipe-reference) · [Agent Setup](#agent-setup) · [FAQ](#faq)

</div>

---

> [!IMPORTANT]
> **Zero-Leak & Local-Only Guarantee:** NXA runs 100% locally with zero telemetry and zero network egress. Every JWT, Bearer/Basic/Digest header, Cookie, API key, query secret, and sensitive JSON/form field is scrubbed inside `nxa-core` **before** any critique report, query result, diff, sanitized `.har`, `curl` export, or SVG is emitted (`0` raw secrets leaked across all 20 benchmark targets and 32+ red-team secret formats).

## Empirical Results: Blind Subagent A/B Study (v1.1.0)

<div align="center">
<img src="docs/assets/agent-ab-eval.svg" alt="Blind Subagent A/B Study: Control Without NXA vs Treatment With NXA" width="900" />

*12 live blind subagents (6 Control vs 6 Treatment) across 6 realistic full-stack incidents (`.har`, `.har.gz`, `.pcapng`, Playwright `trace.zip`). Full methodology, Round-1 dogfooding bugfixes, and caveats in [docs/evals/empirical-agent-study.md](docs/evals/empirical-agent-study.md).*
</div>

- **Zero-Leak Security**: Control agents leaked **7 plaintext secrets** into LLM context across 4/6 incidents; `nxa` leaked **0 plaintext secrets** across 6/6 incidents.
- **Lower Friction**: `nxa` reduced total tool calls by **19.4%** (`25` vs `31`) and capture bytes read by **26.6%** (`4,100 B` vs `5,583 B`) with zero ad-hoc Python/jq scripts.
- **Automatic Context & Secret Shield (`nxa hook`)**: Wire `nxa setup --client claude --with-hooks` (or install via `.claude-plugin/` / `gemini-extension.json` / `npx skills add qybaihe/nxa`) so `PreToolUse` automatically blocks raw reads of `.har`/`.pcap`/`.pcapng`/`trace.zip` in `< 5 ms` and returns a Zero-Leak `nxa critique` summary.

---

## Side-by-Side Showcase

<div align="center">
<img src="docs/assets/nxa-vs-raw-showcase.svg" alt="Side-by-side: Raw capture flood vs NXA deterministic X-ray autopsy" width="1200" />

*Measured numbers from `cargo run --release -p nxa-cli --example bench_suite` (20 deterministic captures). See [Evidence and limits](#evidence-and-limits).*
</div>

<br />

<table>
<tr>
<td width="33%" valign="top">

### 🔴 Without NXA
Coding agents running `tshark -T json` or reading raw `.har` files require a ~400 MB Wireshark install, flood **250,000+ tokens** of static assets and heartbeats into the context window, and leak live `Bearer` JWTs, session cookies, and API keys to cloud LLMs.

</td>
<td width="33%" valign="top">

### ⚡ With NXA (`nxa critique`)
A single **`753 KB` pure-Rust binary** (`0` C deps, `0` `tokio`) parses `.har`, `.har.gz`, `.pcap`, `.pcapng`, and `.jsonl` in **0.2–1.4 ms** and emits a **~103–209 token** deterministic causal autopsy across **12 root-cause detectors**. Healthy captures output a single zero-noise line.

</td>
<td width="33%" valign="top">

### 🛡️ Zero-Leak Vault & Diff
Secrets become deterministic semantic tokens (`<JWT#1 sub:19f8 exp:EXPIRED(-14s)>`, `<COOKIE:session_id#1>`) shared across flows and `nxa diff` pairs—so agents can pinpoint stale-token races and missing headers without ever seeing a raw credential.

</td>
</tr>
</table>

---

## Quick Start

### 1. One-Command Install (macOS / Linux)
```sh
curl -fsSL https://raw.githubusercontent.com/qybaihe/nxa/main/install.sh | sh
nxa doctor
```

### 2. Or via Cargo / npx
```sh
# Rust
cargo install --path crates/nxa-cli

# Node wrapper
npx -y nxa-mcp --help
```

### 3. Essential CLI Workflows
```sh
# Deterministic root-cause autopsy (implicit critique — works on HAR, PCAPNG, .gz, Playwright trace.zip!)
nxa capture.har
nxa test-results/checkout/trace.zip

# Drill into any @f<id> flow ref from critique output
nxa inspect @f181 capture.har

# Forgiving Nxa-Pipe queries (where/filter/grep/head/tail/==)
nxa query 'flows | where status >= 400 | head(10)' capture.har
nxa query 'flows | grep("TENANT_MISMATCH")' trace.zip

# Path-normalized good-vs-bad diff with shared Vault token IDs
nxa diff good.har.gz bad.har.gz

# Version-matched built-in skills & PreToolUse hook shield
nxa skills get core
nxa setup --client claude --with-hooks
```

---

## How NXA Works

```mermaid
flowchart LR
  subgraph IN["1. Multi-Format Ingest (Pure Rust)"]
    HAR[".har / .har.gz / .jsonl"]
    PCAP[".pcap / .pcapng (Eth/VLAN/SLL/Lo/Raw)"]
    PROXY["nxa capture (std::net HTTP/CONNECT)"]
  end
  subgraph VAULT["2. Zero-Leak Vault"]
    SCRUB["JWT Decode + Hash + Expiry Delta\nBearer / Basic / Cookie / JSON / Form Scrub"]
  end
  subgraph CORE["3. Causal Forensics Engine"]
    DET["12 Root-Cause Detectors"]
    PIPE["Nxa-Pipe Query, group_by & Trace"]
    DIFF["Path-Normalized Diff"]
    SVG["Zero-Dep Waterfall SVG & Sanitize/Curl"]
  end
  subgraph OUT["4. Agent-Native Surfaces"]
    CLI["nxa CLI (753 KB) + nxa setup"]
    MCP["nxa mcp (4 Tools, <600 tok)"]
    WASM["nxa-wasm (wasm32)"]
  end

  HAR --> SCRUB
  PCAP --> SCRUB
  PROXY --> SCRUB
  SCRUB --> DET & PIPE & DIFF & SVG
  DET & PIPE & DIFF & SVG --> CLI & MCP & WASM
```

<p align="center">
  <img src="docs/assets/hero-waterfall.svg" alt="nxa generated causal waterfall SVG" width="100%" />
</p>

---

## Evidence and Limits

- **Measured deterministic fixtures:** The 20-scenario benchmark (`crates/nxa-cli/examples/bench_suite.rs`) synthesizes realistic noisy `.har`, `.har.gz`, `.pcap`, `.pcapng`, and `.jsonl` captures with hundreds of background 200 OK flows and synthetic credentials. All numbers in this README are measured directly from that runner.
- **Encrypted TLS boundary:** Without TLS MITM termination or SSLKEYLOGFILE decryption, NXA inspects cleartext TLS handshake metadata (`SNI`, `ALPN`, negotiated TLS version, cipher suite, and unencrypted `Alert` records) and TCP transport faults (`SYN` timeout, `RST`, zero-window stall), not encrypted HTTP payloads inside TLS tunnels. For full HTTPS payload inspection, capture a browser `.har` or use a local proxy.
- **Token accounting:** Token counts are estimated consistently as `bytes / 4`: raw UTF-8 text bytes for `.har` and `.jsonl`, uncompressed HAR UTF-8 text bytes for `.har.gz`, and equivalent `tshark -T json` verbose packet dump bytes (`~3×` binary wire size) for `.pcap` and `.pcapng`, since LLMs cannot ingest raw binary captures directly.

---

## Competitor Comparison Matrix

<div align="center">
<img src="docs/assets/benchmark-bars.svg" alt="NXA 4-Quadrant Magnitude Comparison Chart" width="1200" />
</div>

<br />

| Capability | **NXA (Pure Rust)** | WireMCP (Node + tshark) | Wireshark-MCP (Python + tshark) | mitmproxy-mcp | Raw `.har` / `tshark -T json` |
| --- | :---: | :---: | :---: | :---: | :---: |
| **Engine Stack** | **Pure Rust (`0` C deps)** | Node.js + `tshark` | Python + `tshark` | Python + `mitmproxy` | Manual CLI / raw dump |
| **External Install Size** | **`753 KB` static binary** | ~420 MB (Wireshark + Node) | ~450 MB (Wireshark + Py) | ~115 MB (Python + deps) | ~400 MB (`tshark`) |
| **Formats Supported** | **HAR, HAR.GZ, PCAP, PCAPNG, JSONL** | PCAP / PCAPNG | PCAP / PCAPNG | Live MITM proxy only | Single format |
| **Secret Protection** | **Zero-Leak Semantic Vault (`0` leaks)** | None (raw credentials) | None (raw credentials) | Manual scripting | Leaks raw JWT/Cookies |
| **Deterministic Root-Cause Engine** | **12 Detectors (`< 1 ms`)** | None (raw packet text) | None (raw packet text) | None | None (LLM guesses) |
| **Good-vs-Bad `diff`** | **Path-normalized + shared Vault IDs** | No | No | No | Manual |
| **LLM SSE Stream Faults** | **Yes (`SSE_STREAM_MID_FLIGHT_FAULT`)** | No | No | Partial | No |
| **Waterfall SVG** | **Zero-dep `< 50 KB` SVG** | No | No | No | No |
| **Browser WASM** | **Yes (`wasm32-unknown-unknown`)** | No | No | No | No |

---

## Zero-Leak Semantic Vault: Before → After

<div align="center">
<img src="docs/assets/vault-transformation.svg" alt="Zero-Leak Semantic Vault Transformation Pipeline" width="1200" />
</div>

<br />

| Credential Class | Raw Secret (Blocked Locally in `nxa-core`) | NXA Vault Token (Emitted to LLM) | Retained AI Reasoning Signal |
| --- | --- | --- | --- |
| **Expired JWT** | `Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIi...` | `<JWT#1 sub:19f8 exp:EXPIRED(-14s)>` | Exact subject hash + `-14s` expiry delta proves `AUTH_REFRESH_RACE` |
| **Refreshed Valid JWT** | `{"access_token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIi..."}` | `<JWT#2 sub:19f8 exp:VALID(+48m)>` | Shared `sub:19f8` links stale vs fresh tokens across flows & `nxa diff` |
| **Multi-Key Cookie** | `Cookie: session_id=sess_live_001122; csrf=tok_a9f8` | `<COOKIE:session_id#1>; <COOKIE:csrf#2>` | Preserves cookie names & identity equality for `SameSite`/`Secure` drops |
| **JSON / Query API Key** | `X-Api-Key: sk_live_99a8b7c6...` / `?api_key=sk_live_...` | `<SECRET:API_KEY#1>` | Detects key reuse, stripped keys on `302` redirects, & 32+ secret formats |
| **`nxa curl` / `sanitize`** | Raw browser "Copy as cURL" with live Bearer & Cookie | `curl ... -H "Authorization: Bearer $TOKEN"` | Safe-to-paste `curl` & sanitized `.har` with `0` plaintext survivors |

---

## Protocol and Fault Coverage

<div align="center">
<img src="docs/assets/detectors-12-grid.svg" alt="12 Deterministic Root-Cause Detectors Bento Grid" width="1200" />
</div>

<br />

| Layer | Supported Formats & Signals | Deterministic Detectors (12 Total) |
| --- | --- | --- |
| **L2 / L3** | Ethernet II, 802.1Q VLAN, Linux SLL, BSD Loopback/Null, Raw IP; IPv4 & IPv6 | Multi-interface `.pcap` (LE/BE/ns) & `.pcapng`, `HAPPY_EYEBALLS_IPV6_FALLBACK_STALL` |
| **L4 TCP** | Bidirectional stream reassembly (out-of-order, overlap, byte-split), SYN RTT | `TRANSPORT_TLS_DNS_FAULT` (SYN timeout, `RST`, zero-window) |
| **DNS** | UDP/53 query/response matching, compression chains + loop anti-DoS, `A`/`AAAA`/`CNAME`/`HTTPS` | `TRANSPORT_TLS_DNS_FAULT` (`NXDOMAIN`, `SERVFAIL`, `REFUSED`) |
| **TLS** | `ClientHello` (`SNI`, `ALPN`, `supported_versions`), `ServerHello`, `Alert` records | `TRANSPORT_TLS_DNS_FAULT` (`handshake_failure`, `unknown_ca`, `certificate_expired`) |
| **HTTP / gRPC / WS / SSE** | `.har`, `.har.gz`, `.jsonl`, HTTP/1.x keep-alive/chunked/`gzip`/`deflate`, `h2c`, WebSocket `101`, `text/event-stream` | `AUTH_REFRESH_RACE`, `REDIRECT_AUTH_STRIP`, `COOKIE_POLICY_REJECTION`, `CORS_PREFLIGHT_FAILURE`, `SILENT_HTTP200_FAULT`, `SSE_STREAM_MID_FLIGHT_FAULT`, `RATE_LIMIT_RETRY_STORM`, `N_PLUS_ONE_WATERFALL`, `PAYLOAD_TRUNCATION_OR_CORRUPTION`, `TAIL_LATENCY_BOTTLENECK` |

---

## Benchmark: 20 Targets

Reproduce locally: `cargo run --release -p nxa-cli --example bench_suite`

| # | Scenario | Format | Latency | Raw Tokens | NXA Tokens | Reduction | Recall |
| --- | --- | --- | ---: | ---: | ---: | ---: | :---: |
| 01 | `auth_refresh_race` | HAR | 1.39 ms | 37,423 | 143 | **99.6%** | OK |
| 02 | `redirect_auth_strip` | HAR | 1.10 ms | 33,204 | 149 | **99.6%** | OK |
| 03 | `cors_preflight_failure` | HAR | 1.01 ms | 31,073 | 127 | **99.6%** | OK |
| 04 | `silent_http200_graphql` | HAR | 1.00 ms | 31,060 | 130 | **99.6%** | OK |
| 05 | `silent_http200_grpc` | HAR | 0.93 ms | 29,000 | 107 | **99.6%** | OK |
| 06 | `n_plus_one_waterfall` | HAR | 0.99 ms | 30,453 | 121 | **99.6%** | OK |
| 07 | `tail_latency_bottleneck` | HAR | 0.99 ms | 31,056 | 114 | **99.6%** | OK |
| 08 | `payload_truncation` | HAR | 0.93 ms | 28,982 | 114 | **99.6%** | OK |
| 09 | `dns_nxdomain_pcap` | PCAP | 0.44 ms | 48,915 | 107 | **99.8%** | OK |
| 10 | `tcp_syn_timeout_pcap` | PCAP | 0.90 ms | 48,933 | 103 | **99.8%** | OK |
| 11 | `tls_alert_pcapng` | PCAPNG | 0.52 ms | 53,034 | 118 | **99.8%** | OK |
| 12 | `tcp_rst_pcap` | PCAP | 0.60 ms | 49,015 | 112 | **99.8%** | OK |
| 13 | `ws_policy_close_pcap` | PCAP | 0.57 ms | 48,978 | 117 | **99.8%** | OK |
| 14 | `tls_unknown_ca_pcapng` | PCAPNG | 0.48 ms | 52,908 | 111 | **99.8%** | OK |
| 15 | `grpc_unavailable_har` | HAR | 1.04 ms | 31,064 | 107 | **99.7%** | OK |
| 16 | `silent_success_false` | HAR | 1.05 ms | 33,126 | 132 | **99.6%** | OK |
| 17 | `sse_llm_midstream_err` | JSONL | 0.22 ms | 5,142 | 209 | **95.9%** | OK |
| 18 | `rate_limit_retry_storm` | HAR.GZ | 0.88 ms | 25,178 | 131 | **99.5%** | OK |
| 19 | `cookie_secure_over_http` | HAR | 0.80 ms | 24,822 | 125 | **99.5%** | OK |
| 20 | `happy_eyeballs_v6_stall` | HAR | 0.80 ms | 24,973 | 198 | **99.2%** | OK |
| **Total** | **20 Scenarios** | **HAR/GZ/PCAP/NG/JSONL** | **~0.83 ms avg** | **698,339** | **2,575** | **99.63%** | **20/20** |

> **Vault Audit:** `0` raw synthetic secrets leaked across all 20 scenarios.

---

## Nxa-Pipe Reference

Formal GBNF grammar: [`grammar/nxa_pipe.gbnf`](grammar/nxa_pipe.gbnf) (`nxa spec --gbnf`)

- **Sources:** `flows` · `anomalies` · `dns` · `tls` · `secrets` · `stats` · `inspect(#<id>)`
- **Stages:** `failed` · `status(>=400 | 401)` · `method(POST)` · `host("api.")` · `path("/orders")` · `slow(200ms | 1.5s)` · `trace` · `sort(dur_desc | time_asc)` · `limit(N)` / `top(N)`

---

## Agent Setup

Add NXA to Claude Code, Codex, Cursor, or Antigravity (`4` tools total, `< 600` schema tokens):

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

Verify your installation end-to-end with `nxa doctor`.

---

## FAQ

- **Does NXA require Wireshark, `tshark`, or `libpcap`?** No. `nxa` is a single `753 KB` pure-Rust binary with zero C dependencies.
- **Why only 4 MCP tools?** Bloated 30-tool MCP servers waste thousands of context tokens before the first turn. `critique`, `query`, `diff`, and `draw` cover 100% of network debugging in `< 600` tokens.
- **Is `nxa-core` WASM-compatible?** Yes — `crates/nxa-wasm` compiles cleanly to `wasm32-unknown-unknown` in CI on every commit.

## License

MIT — see [`LICENSE`](LICENSE).
