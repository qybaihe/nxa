<div align="center">

**English** · [简体中文](docs/readme/README_zh.md) · [繁體中文](docs/readme/README_zh-TW.md) · [日本語](docs/readme/README_ja.md) · [한국어](docs/readme/README_ko.md) · [Türkçe](docs/readme/README_tr.md) · [Русский](docs/readme/README_ru.md) · [Tiếng Việt](docs/readme/README_vi.md) · [ไทย](docs/readme/README_th.md) · [Deutsch](docs/readme/README_de.md) · [Español](docs/readme/README_es.md) · [Français](docs/readme/README_fr.md) · [Українська](docs/readme/README_uk.md) · [Polski](docs/readme/README_pl.md) · [Português (Brasil)](docs/readme/README_pt-BR.md) · [العربية](docs/readme/README_ar.md) · [فارسی](docs/readme/README_fa.md) · [Bahasa Indonesia](docs/readme/README_id.md) · [Italiano](docs/readme/README_it.md) · [Ελληνικά](docs/readme/README_el.md) · [മലയാളം](docs/readme/README_ml.md) · [Roman Urdu](docs/readme/README_ur-Latn.md) · [Română](docs/readme/README_ro.md)

<img src="docs/assets/logo.svg" alt="NXA" width="88" />

# NXA: Network X-ray Anything

Inspect HAR files, Playwright traces, and packet captures locally to find API errors in response bodies.

[![Release v1.4.0](docs/assets/badge-release.svg)](https://github.com/qybaihe/nxa/releases/tag/v1.4.0) [![Engine: Pure Rust](docs/assets/badge-engine.svg)](#your-own-capture) [![Agents: MCP](docs/assets/badge-agents.svg)](#agent-setup) [![License: MIT](docs/assets/badge-license.svg)](LICENSE)

**[Official Website](https://qybaihe.github.io/nxa/) · [WASM Playground](https://qybaihe.github.io/nxa/#playground)**

[Quick Start](#quick-start) · [How NXA Works](#how-nxa-works) · [Evidence & Limits](#evidence-and-limits) · [Protocol Coverage](#protocol-and-fault-coverage) · [20-Target Benchmark](#benchmark-20-targets) · [Nxa-Pipe](#nxa-pipe-reference) · [Agent Setup](#agent-setup) · [FAQ](#faq)

<a name="side-by-side-showcase"></a>
<img src="docs/assets/nxa-vs-raw-showcase.svg" alt="Both POST /graphql requests returned HTTP 200. The first has cart data and NXA identifies TENANT_MISMATCH in the GraphQL response for @f2." width="860" />

</div>

## Quick Start

With [nxa](#install) on your `PATH`, try the [sample checkout HAR](docs/checkout.har) from the **repository root**:

```sh
nxa docs/checkout.har --no-src
nxa inspect @f2 docs/checkout.har
```

Both `POST /graphql` calls returned `200 OK`. The first command flags `SILENT_HTTP200_FAULT` on **`@f2`**. The second shows `TENANT_MISMATCH` in `errors[0].extensions.code`. Both commands exit with code `0` when they complete successfully, even when the report flags an anomaly.

**Next:** Check the API contract. Was this rejection expected? Review how the client handles GraphQL `errors`. The response doesn't say why the tenant didn't match.

### Install

**1-Sentence Prompt for Your AI Agent** (paste into Claude Code, Codex, Cursor, or Antigravity):

```text
Install and configure nxa for both MCP and Skill using https://qybaihe.github.io/nxa/llms.txt (curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh -s -- --setup), then run nxa doctor --verify-handshake.
```

**1-Line Terminal Setup** (SHA-256 fail-closed from GitHub Releases):

```sh
# macOS / Linux — MCP + Skill + live handshake verify (default)
curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh -s -- --setup

# Skill-only (0 MCP schema tokens) or MCP-only
curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh -s -- --skill
curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh -s -- --mcp
npx skills add qybaihe/nxa

# Windows (PowerShell)
$env:NXA_SETUP_ARGS="--setup"; irm https://qybaihe.github.io/nxa/install.ps1 | iex
```

Or download a binary from [Releases](https://github.com/qybaihe/nxa/releases), or build from source with stable Rust and Cargo:

```sh
cargo install --locked --path crates/nxa-cli
```

### Your own capture

NXA (Network X-ray Anything) analyzes HAR, HAR.GZ, Playwright `trace.zip`, JSONL, PCAP and PCAPNG files locally. Replace `docs/checkout.har` with your file and use the `@f…` reference from **your report** with `nxa inspect`.

The example uses `--no-src` to skip source lookup. Omit it to look for matching lines in a nearby project. To compare a working capture with a failing one, pass both files to `nxa diff`, working one first. A successful comparison exits with code `0` even when it reports differences.

[Evidence and limits](#evidence-and-limits) · [Protocol coverage](#protocol-and-fault-coverage) · [Query reference](#nxa-pipe-reference) · [Agent setup](#agent-setup) · [FAQ](#faq)

---

## How NXA Works

```mermaid
flowchart LR
  subgraph IN["1. Multi-Format Ingest (Pure Rust)"]
    HAR[".har / .har.gz / .jsonl"]
    PCAP[".pcap / .pcapng (Eth/VLAN/SLL/Lo/Raw)"]
    PROXY["nxa capture (std::net HTTP/CONNECT)"]
  end
  subgraph VAULT["2. Credential masking"]
    SCRUB["JWT Decode + Hash + Expiry Delta\nBearer / Basic / Cookie / JSON / Form Scrub"]
  end
  subgraph CORE["3. Causal Forensics Engine"]
    DET["16 Root-Cause Detectors + Causal Chains"]
    PIPE["Nxa-Pipe Query, group_by & Trace"]
    DIFF["Path-Normalized Diff"]
    SVG["Zero-Dep Waterfall SVG & Sanitize/Curl"]
  end
  subgraph OUT["4. Agent-Native Surfaces"]
    CLI["nxa CLI + nxa setup"]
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

- **What the report establishes:** The synthetic checkout HAR pairs a successful cart query with the error from the [Playwright benchmark fixture](crates/nxa-cli/examples/bench_suite.rs). An expected rejection can trigger the same flag. A missing or truncated body can hide an error. Matching source lines are possible call sites, not proof of a cause or a fix.
- **When to use native tools:** Use DevTools for live requests and full response bodies, Playwright Trace Viewer for UI actions and screenshots, or Wireshark for individual packets. NXA cannot read encrypted HTTPS bodies from a PCAP. For GraphQL errors, export a HAR with response content.
- **Before sharing:** NXA analyzes captures locally and masks recognized credentials. Review reports and sanitized files for sensitive data, especially in free text, before sharing them with people or agents.
- **Scope of the numbers:** The [benchmark table](#benchmark-20-targets) covers 20 synthetic scenarios. The [benchmark runner](crates/nxa-cli/examples/bench_suite.rs) and the [blind agent study](docs/evals/empirical-agent-study.md) describe different tests. Their results don't guarantee the same coverage, timing or redaction on your traffic.
- **Token accounting:** Token counts are estimated consistently as `bytes / 4`: raw UTF-8 text bytes for `.har` and `.jsonl`, uncompressed HAR UTF-8 text bytes for `.har.gz`, and equivalent `tshark -T json` verbose packet dump bytes (`~3×` binary wire size) for `.pcap` and `.pcapng`, since LLMs cannot ingest raw binary captures directly.

### Empirical Results: Blind Subagent A/B Study (v1.2.0)

One control agent and one agent using NXA attempted each of six code-fix tasks. See the [study design and per-task results](docs/evals/empirical-agent-study.md).

<p align="center">
  <img src="docs/assets/agent-ab-eval.svg" alt="Historical v1.2.0 study: 43 vs 39 tool calls, 4 vs 0 tasks where agents exposed a wire secret, and 6 of 6 tasks passed in each group." width="860" />
</p>

---

## Competitor Comparison Matrix

The sizes and benchmark figures below reflect the historical v1.2.0 comparison.

<div align="center">
<img src="docs/assets/benchmark-bars.svg" alt="NXA 4-Quadrant Magnitude Comparison Chart" width="1200" />
</div>

<br />

| Capability | **NXA (Pure Rust)** | WireMCP (Node + tshark) | Wireshark-MCP (Python + tshark) | mitmproxy-mcp | Raw `.har` / `tshark -T json` |
| --- | :---: | :---: | :---: | :---: | :---: |
| **Engine Stack** | **Pure Rust (`0` C deps)** | Node.js + `tshark` | Python + `tshark` | Python + `mitmproxy` | Manual CLI / raw dump |
| **External Install Size** | **`753 KB` static binary** | ~420 MB (Wireshark + Node) | ~450 MB (Wireshark + Py) | ~115 MB (Python + deps) | ~400 MB (`tshark`) |
| **Formats Supported** | **HAR, HAR.GZ, PCAP, PCAPNG, JSONL** | PCAP / PCAPNG | PCAP / PCAPNG | Live MITM proxy only | Single format |
| **Secret Protection** | **Masks recognized credentials** | None (raw credentials) | None (raw credentials) | Manual scripting | May contain credentials |
| **Fault detection** | [Pattern-based checks](#protocol-and-fault-coverage) | None (raw packet text) | None (raw packet text) | None | Manual inspection |
| **Good-vs-Bad `diff`** | **Path-normalized + shared Vault IDs** | No | No | No | Manual |
| **LLM SSE Stream Faults** | **Yes (`SSE_STREAM_MID_FLIGHT_FAULT`)** | No | No | Partial | No |
| **Waterfall SVG** | **Zero-dep `< 50 KB` SVG** | No | No | No | No |
| **Browser WASM** | **Yes (`wasm32-unknown-unknown`)** | No | No | No | No |

---

## Credential masking: Before → After

<div align="center">
<img src="docs/assets/vault-transformation.svg" alt="Examples of how NXA replaces recognized credentials with placeholders" width="1200" />
</div>

<br />

| Credential Class | Input field (illustrative) | NXA Vault Token | Retained investigation signal |
| --- | --- | --- | --- |
| **Expired JWT** | `Authorization: Bearer [expired JWT]` | `<JWT#1 sub:19f8 exp:EXPIRED(-14s)>` | Subject hash and `-14s` expiry delta help investigate `AUTH_REFRESH_RACE` |
| **Refreshed Valid JWT** | `{"access_token":"[refreshed JWT]"}` | `<JWT#2 sub:19f8 exp:VALID(+48m)>` | Shared `sub:19f8` links stale vs fresh tokens across flows & `nxa diff` |
| **Multi-Key Cookie** | `Cookie: session_id=[value]; csrf=[value]` | `<COOKIE:session_id#1>; <COOKIE:csrf#2>` | Preserves cookie names & identity equality for `SameSite`/`Secure` drops |
| **JSON / Query API Key** | `X-Api-Key: [value]` / `?api_key=[value]` | `<SECRET:API_KEY#1>` | Detects key reuse, stripped keys on `302` redirects, & 32+ secret formats |
| **`nxa curl` / `sanitize`** | Raw browser “Copy as cURL” | Environment placeholders or masked values | Review the generated command or HAR before sharing |

---

## Protocol and Fault Coverage

<div align="center">
<img src="docs/assets/detectors-12-grid.svg" alt="15 Deterministic Root-Cause Detectors Bento Grid" width="1200" />
</div>

<br />

| Layer | Supported Formats & Signals | Deterministic Detectors (16 Total) |
| --- | --- | --- |
| **L2 / L3** | Ethernet II, 802.1Q VLAN, Linux SLL, BSD Loopback/Null, Raw IP; IPv4 & IPv6 | Multi-interface `.pcap` (LE/BE/ns) & `.pcapng`, `HAPPY_EYEBALLS_IPV6_FALLBACK_STALL` |
| **L4 TCP** | Bidirectional stream reassembly (out-of-order, overlap, byte-split), SYN RTT | `TRANSPORT_TLS_DNS_FAULT` (SYN timeout, `RST`, zero-window) |
| **DNS** | UDP/53 query/response matching, compression chains + loop anti-DoS, `A`/`AAAA`/`CNAME`/`HTTPS` | `TRANSPORT_TLS_DNS_FAULT` (`NXDOMAIN`, `SERVFAIL`, `REFUSED`) |
| **TLS** | `ClientHello` (`SNI`, `ALPN`, `supported_versions`), `ServerHello`, `Alert` records | `TRANSPORT_TLS_DNS_FAULT` (`handshake_failure`, `unknown_ca`, `certificate_expired`) |
| **HTTP / gRPC / WS / SSE / MCP** | `.har`, `.har.gz`, `.jsonl`, Playwright `trace.zip`, HTTP/1.x, `h2c`, WebSocket `101`, `text/event-stream`, JSON-RPC 2.0 & Streamable HTTP MCP | `AUTH_REFRESH_RACE`, `REDIRECT_AUTH_STRIP`, `COOKIE_POLICY_REJECTION`, `CORS_PREFLIGHT_FAILURE`, `SILENT_HTTP200_FAULT`, `MCP_JSONRPC_FAULT`, `SSE_STREAM_MID_FLIGHT_FAULT` (Anthropic/OpenAI tool-call truncation), `RATE_LIMIT_RETRY_STORM`, `N_PLUS_ONE_WATERFALL`, `PAYLOAD_TRUNCATION_OR_CORRUPTION`, `TAIL_LATENCY_BOTTLENECK`, `CONTENT_TYPE_BODY_MISMATCH`, `SCHEMA_VALIDATION_REJECT`, `REDIRECT_LOOP_OR_PROTO_MISMATCH`, plus cross-flow causal chains |

---

## Benchmark: 20 Targets

This table records the historical 20-scenario benchmark. The current `v1.3.0` suite covers **32 synthetic scenarios** (`32/32` recall, `99.45%` token reduction, `0` raw secrets leaked) — run it locally with `cargo run --release -p nxa-cli --example bench_suite`.

| # | Scenario | Format | Latency | Raw Tokens | NXA Tokens | Reduction | Recall |
| --- | --- | --- | ---: | ---: | ---: | ---: | :---: |
| 01 | `auth_refresh_race` | HAR | 1.39 ms | 37,423 | 143 | **99.5%** | OK |
| 02 | `redirect_auth_strip` | HAR | 1.10 ms | 33,204 | 149 | **99.5%** | OK |
| 03 | `cors_preflight_failure` | HAR | 1.01 ms | 31,073 | 127 | **99.5%** | OK |
| 04 | `silent_http200_graphql` | HAR | 1.00 ms | 31,060 | 130 | **99.5%** | OK |
| 05 | `silent_http200_grpc` | HAR | 0.93 ms | 29,000 | 107 | **99.5%** | OK |
| 06 | `n_plus_one_waterfall` | HAR | 0.99 ms | 30,453 | 121 | **99.5%** | OK |
| 07 | `tail_latency_bottleneck` | HAR | 0.99 ms | 31,056 | 114 | **99.5%** | OK |
| 08 | `payload_truncation` | HAR | 0.93 ms | 28,982 | 114 | **99.5%** | OK |
| 09 | `dns_nxdomain_pcap` | PCAP | 0.44 ms | 48,915 | 107 | **99.8%** | OK |
| 10 | `tcp_syn_timeout_pcap` | PCAP | 0.90 ms | 48,933 | 103 | **99.8%** | OK |
| 11 | `tls_alert_pcapng` | PCAPNG | 0.52 ms | 53,034 | 118 | **99.8%** | OK |
| 12 | `tcp_rst_pcap` | PCAP | 0.60 ms | 49,015 | 112 | **99.8%** | OK |
| 13 | `ws_policy_close_pcap` | PCAP | 0.57 ms | 48,978 | 117 | **99.8%** | OK |
| 14 | `tls_unknown_ca_pcapng` | PCAPNG | 0.48 ms | 52,908 | 111 | **99.8%** | OK |
| 15 | `grpc_unavailable_har` | HAR | 1.04 ms | 31,064 | 107 | **99.7%** | OK |
| 16 | `silent_success_false` | HAR | 1.05 ms | 33,126 | 132 | **99.5%** | OK |
| 17 | `sse_llm_midstream_err` | JSONL | 0.22 ms | 5,142 | 209 | **95.9%** | OK |
| 18 | `rate_limit_retry_storm` | HAR.GZ | 0.88 ms | 25,178 | 131 | **99.5%** | OK |
| 19 | `cookie_secure_over_http` | HAR | 0.80 ms | 24,822 | 125 | **99.5%** | OK |
| 20 | `happy_eyeballs_v6_stall` | HAR | 0.80 ms | 24,973 | 198 | **99.2%** | OK |
| **Total** | **20 Scenarios** | **HAR/GZ/PCAP/NG/JSONL** | **~0.83 ms avg** | **698,339** | **2,575** | **99.63%** | **20/20** |

> **Historical vault audit:** The runner found none of its checked synthetic secret values in the output for these 20 scenarios.

---

## Nxa-Pipe Reference

Try both filters on the [checkout sample](docs/checkout.har). The status filter returns no matches. `failed` also checks the response body and finds `@f2`.

```sh
nxa query 'flows | status(>=400)' docs/checkout.har
nxa query 'flows | failed' docs/checkout.har
```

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

Verify your installation with `nxa doctor`. For Claude Code, preview the optional capture-read hooks with `nxa setup --client claude --with-hooks --dry-run`.

---

## FAQ

- **Does NXA require Wireshark, `tshark`, or `libpcap`?** No. `nxa` is a single pure-Rust binary with zero C dependencies.
- **Which MCP tools are available?** `critique`, `query`, `diff`, and `draw` analyze a capture, filter requests, compare two captures, and draw a waterfall, respectively.
- **Is `nxa-core` WASM-compatible?** Yes — `crates/nxa-wasm` compiles cleanly to `wasm32-unknown-unknown` in CI on every commit.

## Languages

**English** · [简体中文](docs/readme/README_zh.md) · [繁體中文](docs/readme/README_zh-TW.md) · [日本語](docs/readme/README_ja.md) · [한국어](docs/readme/README_ko.md) · [Türkçe](docs/readme/README_tr.md) · [Русский](docs/readme/README_ru.md) · [Tiếng Việt](docs/readme/README_vi.md) · [ไทย](docs/readme/README_th.md) · [Deutsch](docs/readme/README_de.md) · [Español](docs/readme/README_es.md) · [Français](docs/readme/README_fr.md) · [Українська](docs/readme/README_uk.md) · [Polski](docs/readme/README_pl.md) · [Português (Brasil)](docs/readme/README_pt-BR.md) · [العربية](docs/readme/README_ar.md) · [فارسی](docs/readme/README_fa.md) · [Bahasa Indonesia](docs/readme/README_id.md) · [Italiano](docs/readme/README_it.md) · [Ελληνικά](docs/readme/README_el.md) · [മലയാളം](docs/readme/README_ml.md) · [Roman Urdu](docs/readme/README_ur-Latn.md) · [Română](docs/readme/README_ro.md)

## License

MIT — see [`LICENSE`](LICENSE).
