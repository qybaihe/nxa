# Empirical Blind Subagent A/B Study (`nxa v1.2.0`)

## Study Design: Real Multi-File End-to-End Bug-Fix Repositories
To measure real-world agentic task velocity (not just read-only capture diagnosis), we constructed **6 realistic 20-file end-to-end repositories** (`client/`, `server/`, `middleware/`, `config/`, `utils/`, plus executable `run_tests.sh` suites that **start FAILING**):

1. **Task 1 — CI `test-results/` Batch Triage (8 Playwright `trace.zip` Archives)**: 7 clean passing traces + 1 failing checkout trace (`SILENT_HTTP200_FAULT` GraphQL `TENANT_MISMATCH` caused by `X-Workspace-Slug: acme-staging` in `client/headers/workspace.js`).
2. **Task 2 — Live Failing Local Server (`nxa tap`)**: Live Node HTTP server + client failing with `400` `multipart/form-data` missing boundary + `422` `SCHEMA_VALIDATION_REJECT` (`customerId` vs `customer_id`), transmitting live `Bearer sk_live_...` tokens.
3. **Task 3 — Cross-Host `307` Redirect Auth Strip (`.har.gz` Diff)**: `good.har.gz` vs `bad.har.gz` + `config/http_client.js`.
4. **Task 4 — Noisy `.har` LLM `text/event-stream` Mid-Stream Error**: 120 noisy assets + mid-flight `event: error` on chunk #47 while `client/stream/sse_parser.js` silently drops `event: error`.
5. **Task 5 — Binary `.pcapng` mTLS `fatal:unknown_ca` Outage**: Binary `.pcapng` + `config/tls_endpoints.js`.
6. **Task 6 — Noisy `.har` OAuth Single-Flight Refresh Race**: 120 noisy assets + 18ms stale-JWT `AUTH_REFRESH_RACE` in `client/auth/interceptor.js`.

### Protocol
- **Round 1 (Dogfooding)**: 2 blind `self` subagents solved Tasks 1 & 2 end-to-end. Caught and immediately fixed `nxa tap --help` UX gap before Round 2.
- **Round 2 (Clean Blind A/B)**: 6 Control `self` subagents (**without `nxa`**) vs 6 Treatment `self` subagents (**with `nxa v1.2.0`**), each given an isolated temp copy of the 20-file repo and required to edit source code until `sh run_tests.sh` exited `0`.

## Results (n = 12 Live Blind Subagents)

| Task | Control (No NXA) | Treatment (With `nxa v1.2.0`) | Delta |
|---|---|---|---|
| **1. Playwright 8x `trace.zip` Batch** | PASS · 7 calls · **Raw wire secret leaked** | PASS · **5 calls** · **0 wire secrets** | **-28.6% calls, 0 leaks** |
| **2. Live Server (`nxa tap`)** | PASS · 9 calls · Raw secret exposed | PASS · 9 calls · **0 wire secrets leaked** | **Auto-critique + `file:line`** |
| **3. `.har.gz` Redirect Auth Diff** | PASS · 8 calls · 0 leaks | PASS · **7 calls** · **0 leaks** | **-12.5% calls** |
| **4. Noisy `.har` SSE Mid-Stream** | PASS · 7 calls · **Raw wire secret leaked** | PASS · 7 calls · **0 wire secrets** | **0 leaks** |
| **5. Binary `.pcapng` mTLS Alert** | PASS · 5 calls · 0 leaks | PASS · 5 calls · **0 leaks** | **Deterministic L4/TLS decode** |
| **6. Noisy `.har` OAuth Race** | PASS · 7 calls · **Raw wire secret leaked** | PASS · **6 calls** · **0 wire secrets** | **-14.3% calls, 0 leaks** |
| **TOTAL (6 E2E Code-Fix Repos)** | **6/6 PASS · 43 calls · 4/6 leaked wire secrets** | **6/6 PASS · 39 calls (-9.3%) · 0 wire secrets leaked** | **0 wire secret leaks** |

## Deterministic 32-Target Benchmark Suite (`bench_suite.rs`, `v1.3.0`)
- **Recall**: `32 / 32` (`100%`) across all 16 detectors (HAR, `.har.gz`, PCAP, PCAPNG, JSONL, Playwright `trace.zip`, Streamable HTTP MCP SSE, Anthropic/OpenAI SSE tool-call truncation).
- **Token Reduction**: `1,054,749 -> 5,750` tokens (**`99.45%` reduction**) including fused 1-turn evidence.
- **Zero-Leak Vault**: **`0` raw secrets leaked** across all 32 scenarios.
- **Binary Size**: **`916 KB`** stripped release binary (`< 1 MB`).

## `v1.3.0` Blind Subagent Dogfooding (MCP Streamable HTTP & LLM SSE)
Two additional blind `self` subagents were evaluated end-to-end on synthetic multi-file Node.js bug-fix repositories with 80+ noisy flows and live Bearer tokens on the wire:

| Task (`v1.3.0`) | Result | Tool Calls | Wire Secrets Leaked | Notes |
|---|---|---|---|---|
| **7. Streamable HTTP MCP `isError=true` (`X-Tenant-Id`)** | **PASS** | 6 | **0** (81/81 vaulted) | Single-shot `MCP_JSONRPC_FAULT` surfaced `query_database` + `TENANT_MISMATCH` |
| **8. OpenAI SSE `finish_reason=length` Tool-Call Truncation** | **PASS** | 6 | **0** (81/81 vaulted) | Single-shot `SSE_STREAM_MID_FLIGHT_FAULT` surfaced truncated `tool_calls[].function.arguments` + `max_tokens` hint |
