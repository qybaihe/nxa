# nxa — Network X-ray Anything

**A `721 KB` pure-Rust, zero-C-dependency headless network forensics & API root-cause engine built natively for AI coding agents (CLI, WASM, and 4-tool MCP server).**

Coding agents (Claude Code, Codex, Cursor, Antigravity) cannot read raw `.har` or `.pcapng` captures: `tshark -T json` requires a 400 MB Wireshark install, floods 180,000+ tokens of static assets and heartbeats into the context window, and leaks live `Bearer` JWTs and session cookies to cloud LLMs.

`nxa` ingests `.har`, `.pcap`, and `.pcapng` (plus live local proxy capture via `nxa capture`), redacts **100% of secrets** into deterministic semantic fingerprints (`<JWT#1 sub:8f2a exp:EXPIRED(-14s)>`), and compresses tens of thousands of packets into a **~120–350 token** deterministic causal root-cause autopsy.

<p align="center">
  <img src="assets/hero-waterfall.svg" alt="nxa causal waterfall SVG" width="100%" />
</p>

---

## Measured Benchmarks (12-Scenario Suite)

Reproduce locally with `cargo run --release -p nxa-cli --example bench_suite`:

| Metric | Raw `.har` / `tshark -T json` | **`nxa` (v0.1.0)** |
| --- | ---: | ---: |
| **Install footprint** | ~400 MB (Wireshark / libpcap) | **`721 KB` single binary** (`620 KB` `nxa-mcp`) |
| **Dependencies** | C / libpcap / OpenSSL / Python | **Pure Rust, 0 C deps, 0 `tokio`** |
| **Context tokens (12 noisy captures)** | 252,525 tokens | **1,442 tokens (`99.43%` reduction)** |
| **Autopsy latency (180-flow HAR)** | ~450–1,200 ms | **`1.0–1.9 ms`** |
| **Root-cause recall (12 scenarios)** | Manual LLM guessing | **`12 / 12` deterministic** |
| **Raw secrets leaked to LLM** | All JWTs, Cookies, API keys | **`0` leaked (Zero-Leak Vault)** |
| **MCP tool schema overhead** | 20–40 tools (~6,000+ tokens) | **4 tools (`< 600` tokens)** |

---

## Before & After: 37,423 Raw Tokens -> 143-Token Autopsy

```text
$ nxa critique checkout-failure.har

NXA CRITIQUE | 182 flows (1 failed) | 1079ms window | 1 root-cause anomalies

1. [CRIT][AUTH_REFRESH_RACE] #181 GET /v1/orders -> 401 (stale token race with #182)
   Evidence: Flow #181 sent <JWT#2 sub:19f8 exp:EXPIRED(-14s)> 79ms before #182 finished refreshing (POST /auth/refresh -> 200), which issued <JWT#1 sub:19f8 exp:VALID(+48m)>.
   Fix: Await single-flight token refresh promise before dispatching concurrent API requests, or retry once on 401 with the newly issued token.

[VAULT] Redacted 364 secrets (jwt:182 bearer:0 cookie:2 other:180) | 0 raw secrets emitted
```

When a capture is healthy, `nxa` emits **zero noise**:
```text
OK: 142 flows clean (0 anomalies, 4 secrets vaulted)
```

---

## Quickstart

### Install
```sh
# From source (Rust)
cargo install --path crates/nxa-cli

# Or via npx (Node wrapper)
npx nxa-mcp --help
```

### CLI One-Liners
```sh
# 1. Deterministic root-cause autopsy
nxa critique capture.har
nxa critique capture.pcapng --focus auth

# 2. Targeted drill-down with Nxa-Pipe
nxa query 'flows | failed | trace | top(10)' capture.har
nxa query 'inspect(#181)' capture.har
nxa query 'dns' capture.pcap
nxa query 'tls' capture.pcapng

# 3. Diff working vs failing captures (path-normalized + shared Vault IDs)
nxa diff good.har bad.har

# 4. Capture live CLI/test traffic with zero Wireshark setup
nxa capture --out trace.har --critique -- npm test

# 5. Render zero-dep waterfall SVG (< 50 KB)
nxa draw capture.har --out waterfall.svg

# 6. Print compact ~350-token agent spec or GBNF grammar
nxa spec
nxa spec --gbnf
```

---

## MCP Configuration (Claude Code / Codex / Cursor / Antigravity)

`nxa mcp` (or standalone `nxa-mcp`) runs a zero-`tokio` synchronous stdio JSON-RPC 2.0 server exposing strictly **4 tools**: `critique`, `query`, `diff`, `draw`.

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

---

## 8 Deterministic Causal Root-Cause Detectors

1. **`AUTH_REFRESH_RACE`** — `401`/`403` using an expired or stale `<JWT#1>` racing against a nearby `/auth`/`/token`/`/refresh` flow issuing `<JWT#2>`.
2. **`REDIRECT_AUTH_STRIP`** — Cross-origin `301/302/303/307/308` redirect that drops `Authorization` / session cookie and triggers `401`/`403` on the target.
3. **`CORS_PREFLIGHT_FAILURE`** — `OPTIONS` preflight failing (`>=400`), missing/mismatched `Access-Control-Allow-Origin`, or omitting a requested header in `Access-Control-Allow-Headers`.
4. **`SILENT_HTTP200_FAULT`** — HTTP `200 OK` containing GraphQL `errors`, `"error"`, `"success": false`, or non-zero `grpc-status`.
5. **`N_PLUS_ONE_WATERFALL`** — `>= 6` clustered requests to the same normalized path template (`/api/v1/items/{id}`), quantifying cumulative vs parallelized latency.
6. **`TRANSPORT_TLS_DNS_FAULT`** — DNS `NXDOMAIN`/`SERVFAIL`, TCP SYN retransmit timeout, mid-flow `RST`, zero-window stall, or TLS handshake `Alert` (with SNI & RFC alert name).
7. **`PAYLOAD_TRUNCATION_OR_CORRUPTION`** — Body shorter than `Content-Length`, malformed chunked encoding, or `gzip`/`deflate` decompression failure.
8. **`TAIL_LATENCY_BOTTLENECK`** — Outliers `>= 500ms` and `>= 3x` median with dominant phase attribution (`DNS`, `TCP`, `TLS`, `TTFB/Server Wait`, `Download`).

---

## `Nxa-Pipe` Micro-Language Cheat Sheet

Formal grammar: [`grammar/nxa_pipe.gbnf`](grammar/nxa_pipe.gbnf)

- **Sources**: `flows`, `anomalies`, `dns`, `tls`, `secrets`, `stats`, `inspect(#<id>)`
- **Stages**: `failed`, `status(>=400)`, `method(POST)`, `host("api.")`, `path("/orders")`, `slow(200ms)`, `trace`, `sort(dur_desc | time_asc)`, `limit(N)` / `top(N)`

---

## Zero-Leak Semantic Fingerprint Vault

Every header, cookie, query parameter, and JSON body is scrubbed **inside `nxa-core` before any report, query, diff, or SVG is constructed**:
- **JWTs**: Base64url-decoded locally (never emitted raw); `sub`/`iss` hashed to 4 hex chars; `exp`/`nbf` compared to capture timestamp -> `<JWT#1 sub:8f2a exp:EXPIRED(-14s)>`.
- **Auth & Secrets**: `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, query keys (`token`, `api_key`, `sig`, `password`, …), and matching JSON fields -> `<BEARER#1 len:43>`, `<COOKIE:session_id#1>`, `<SECRET:api_key#1>`.
- Identical secrets receive the same `#N` ID across a session and across `nxa diff` pairs.

## License

MIT — see [`LICENSE`](LICENSE).
