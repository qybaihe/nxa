<div align="center">

**English** · [简体中文](docs/readme/README_zh.md) · [繁體中文](docs/readme/README_zh-TW.md) · [日本語](docs/readme/README_ja.md) · [한국어](docs/readme/README_ko.md)

<br />

<img src="docs/assets/logo.png" alt="NXA Logo" width="88" />

# NXA: Network X-ray Anything

### **Capture → Vault → Critique. Make Packet Flooding History.**

A **`721 KB` pure-Rust, zero-C-dependency** headless network forensics & API root-cause engine built natively for AI coding agents.<br />
Ingests `.har`, `.pcap`, and `.pcapng`, redacts **100% of secrets (`0` plaintext survivors)** into semantic fingerprints, and compresses 316,824 raw tokens down to **1,907 tokens (`99.40%` reduction)** across **16/16** deterministic benchmarks.

[![Release v0.1.0](https://img.shields.io/badge/Release-v0.1.0-0ea5e9?style=for-the-badge&logo=github&logoColor=white)](https://github.com/qybaihe/nxa/releases/tag/v0.1.0) [![Binary Size](https://img.shields.io/badge/Pure_Rust-721_KB-0284c7?style=for-the-badge&logo=rust&logoColor=white)](#benchmark-16-targets) [![WASM + npx](https://img.shields.io/badge/WASM_+_npx-nxa--mcp-1d4ed8?style=for-the-badge&logo=webassembly&logoColor=white)](#quick-start) [![MCP Server](https://img.shields.io/badge/MCP-4_Tools_(%3C600_tok)-0ea5e9?style=for-the-badge)](#agent-setup) [![Zero-Leak Vault](https://img.shields.io/badge/Vault-0_Plaintext_Survivors-10b981?style=for-the-badge)](#evidence-and-limits) [![Benchmarks](https://img.shields.io/badge/Benchmarks-16%2F16_Recall-38bdf8?style=for-the-badge)](#benchmark-16-targets) [![MIT License](https://img.shields.io/badge/License-MIT-38bdf8?style=for-the-badge)](LICENSE)

[Quick Start](#quick-start) · [How NXA Works](#how-nxa-works) · [Side-by-Side Showcase](#side-by-side-showcase) · [Evidence & Limits](#evidence-and-limits) · [Protocol & Fault Coverage](#protocol-and-fault-coverage) · [16-Target Benchmark](#benchmark-16-targets) · [Nxa-Pipe Reference](#nxa-pipe-reference) · [Agent Setup](#agent-setup) · [FAQ](#faq)

</div>

---

> [!IMPORTANT]
> **Zero-Leak & Local-Only Guarantee:** NXA runs 100% locally with zero telemetry and zero network egress. Every JWT, Bearer/Basic/Digest header, Cookie, API key, query secret, and sensitive JSON/form field is scrubbed inside `nxa-core` **before** any critique report, query result, diff, or SVG is emitted (`0` raw secrets leaked across all 16 benchmark targets and 25+ red-team secret formats).

## Side-by-Side Showcase

<div align="center">
<img src="docs/assets/nxa-vs-raw-showcase.svg" alt="Side-by-side: Raw capture flood vs NXA deterministic X-ray autopsy" width="1200" />

*Measured numbers from `cargo run --release -p nxa-cli --example bench_suite` (16 deterministic captures). See [Evidence and limits](#evidence-and-limits).*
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
A single **`721 KB` pure-Rust binary** (`0` C deps, `0` `tokio`) parses `.har`, `.pcap`, and `.pcapng` in **0.5–1.9 ms** and emits a **~120–150 token** deterministic causal autopsy across 8 root-cause detectors. Healthy captures output a single zero-noise line.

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
# Deterministic root-cause autopsy (~120–350 tokens)
nxa critique capture.har
nxa critique capture.pcapng --focus auth

# Targeted drill-down with Nxa-Pipe
nxa query 'flows | failed | trace | top(10)' capture.har
nxa query 'inspect(#181)' capture.har

# Path-normalized good-vs-bad diff with shared Vault token IDs
nxa diff good.har bad.har

# Capture live CLI/test traffic with zero Wireshark setup
nxa capture --out trace.har --critique -- npm test

# Render zero-dep waterfall SVG (< 50 KB)
nxa draw capture.har --out waterfall.svg
```

---

## How NXA Works

```mermaid
flowchart LR
  subgraph IN["1. Multi-Format Ingest (Pure Rust)"]
    HAR[".har (HTTP Archive 1.2)"]
    PCAP[".pcap / .pcapng (Eth/VLAN/SLL/Lo/Raw)"]
    PROXY["nxa capture (std::net HTTP/CONNECT)"]
  end
  subgraph VAULT["2. Zero-Leak Vault"]
    SCRUB["JWT Decode + Hash + Expiry Delta\nBearer / Basic / Cookie / JSON / Form Scrub"]
  end
  subgraph CORE["3. Causal Forensics Engine"]
    DET["8 Root-Cause Detectors"]
    PIPE["Nxa-Pipe Query & Trace"]
    DIFF["Path-Normalized Diff"]
    SVG["Zero-Dep Waterfall SVG"]
  end
  subgraph OUT["4. Agent-Native Surfaces"]
    CLI["nxa CLI (721 KB)"]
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

- **Measured deterministic fixtures:** The 16-scenario benchmark (`crates/nxa-cli/examples/bench_suite.rs`) synthesizes realistic noisy `.har`, `.pcap`, and `.pcapng` captures with hundreds of background 200 OK flows and synthetic credentials. All numbers in this README are measured directly from that runner.
- **Encrypted TLS boundary:** Without TLS MITM termination or SSLKEYLOGFILE decryption, NXA inspects cleartext TLS handshake metadata (`SNI`, `ALPN`, negotiated TLS version, cipher suite, and unencrypted `Alert` records) and TCP transport faults (`SYN` timeout, `RST`, zero-window stall), not encrypted HTTP payloads inside TLS tunnels. For full HTTPS payload inspection, capture a browser `.har` or use a local proxy.
- **Token accounting:** Token counts are estimated consistently as `bytes / 4` across both raw captures and NXA outputs.

---

## Protocol and Fault Coverage

| Layer | Supported Formats & Signals | Deterministic Detectors |
| --- | --- | --- |
| **L2 / L3** | Ethernet II, 802.1Q VLAN, Linux SLL, BSD Loopback/Null, Raw IP; IPv4 & IPv6 | Multi-interface `.pcap` (LE/BE/ns) & `.pcapng` |
| **L4 TCP** | Bidirectional stream reassembly (out-of-order, overlap, byte-split), SYN RTT | `TRANSPORT_TLS_DNS_FAULT` (SYN timeout, `RST`, zero-window) |
| **DNS** | UDP/53 query/response matching, compression chains + loop anti-DoS, `A`/`AAAA`/`CNAME`/`HTTPS` | `TRANSPORT_TLS_DNS_FAULT` (`NXDOMAIN`, `SERVFAIL`, `REFUSED`) |
| **TLS** | `ClientHello` (`SNI`, `ALPN`, `supported_versions`), `ServerHello`, `Alert` records | `TRANSPORT_TLS_DNS_FAULT` (`handshake_failure`, `unknown_ca`, `certificate_expired`) |
| **HTTP / gRPC / WS** | HTTP/1.x keep-alive/chunked/`gzip`/`deflate`, cleartext HTTP/2 (`h2c`), WebSocket `101` + close codes | `AUTH_REFRESH_RACE`, `REDIRECT_AUTH_STRIP`, `CORS_PREFLIGHT_FAILURE`, `SILENT_HTTP200_FAULT`, `N_PLUS_ONE_WATERFALL`, `PAYLOAD_TRUNCATION_OR_CORRUPTION`, `TAIL_LATENCY_BOTTLENECK` |

---

## Benchmark: 16 Targets

Reproduce locally: `cargo run --release -p nxa-cli --example bench_suite`

| # | Scenario | Format | Latency | Raw Tokens | NXA Tokens | Reduction | Recall |
| --- | --- | --- | ---: | ---: | ---: | ---: | :---: |
| 01 | `auth_refresh_race` | HAR | 1.91 ms | 37,423 | 143 | **99.6%** | OK |
| 02 | `redirect_auth_strip` | HAR | 0.75 ms | 33,204 | 149 | **99.6%** | OK |
| 03 | `cors_preflight_failure` | HAR | 0.64 ms | 31,073 | 127 | **99.6%** | OK |
| 04 | `silent_http200_graphql` | HAR | 0.69 ms | 31,060 | 130 | **99.6%** | OK |
| 05 | `silent_http200_grpc` | HAR | 0.57 ms | 29,000 | 107 | **99.6%** | OK |
| 06 | `n_plus_one_waterfall` | HAR | 0.65 ms | 30,453 | 121 | **99.6%** | OK |
| 07 | `tail_latency_bottleneck` | HAR | 0.64 ms | 31,056 | 114 | **99.6%** | OK |
| 08 | `payload_truncation` | HAR | 0.58 ms | 28,982 | 114 | **99.6%** | OK |
| 09 | `dns_nxdomain_pcap` | PCAP | 0.03 ms | 52 | 106 | — | OK |
| 10 | `tcp_syn_timeout_pcap` | PCAP | 0.49 ms | 58 | 103 | — | OK |
| 11 | `tls_alert_pcapng` | PCAPNG | 0.05 ms | 78 | 117 | — | OK |
| 12 | `tcp_rst_pcap` | PCAP | 0.05 ms | 86 | 111 | — | OK |
| 13 | `ws_policy_close_pcap` | PCAP | 0.04 ms | 73 | 116 | — | OK |
| 14 | `tls_unknown_ca_pcapng` | PCAPNG | 0.03 ms | 36 | 110 | — | OK |
| 15 | `grpc_unavailable_har` | HAR | 0.61 ms | 31,064 | 107 | **99.7%** | OK |
| 16 | `silent_success_false` | HAR | 0.66 ms | 33,126 | 132 | **99.6%** | OK |
| **Total** | **16 Scenarios** | **HAR/PCAP/NG** | **~0.5 ms avg** | **316,824** | **1,907** | **99.40%** | **16/16** |

> **Vault Audit:** `0` raw synthetic secrets leaked across all 16 scenarios.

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

- **Does NXA require Wireshark, `tshark`, or `libpcap`?** No. `nxa` is a single `721 KB` pure-Rust binary with zero C dependencies.
- **Why only 4 MCP tools?** Bloated 30-tool MCP servers waste thousands of context tokens before the first turn. `critique`, `query`, `diff`, and `draw` cover 100% of network debugging in `< 600` tokens.
- **Is `nxa-core` WASM-compatible?** Yes — `crates/nxa-wasm` compiles cleanly to `wasm32-unknown-unknown` in CI on every commit.

## License

MIT — see [`LICENSE`](LICENSE).
