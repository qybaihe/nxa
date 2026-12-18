---
name: nxa
version: 1.4.0
description: Headless network forensics & API root-cause analysis for HAR, PCAP, PCAPNG, JSONL, .gz, and Playwright trace.zip captures with 16 deterministic causal detectors and Zero-Leak Secret Vault.
---

# nxa v1.4.0 — Network X-ray Anything

**NEVER read raw `.har`, `.pcap`, `.pcapng`, `.jsonl`, `.gz`, or Playwright `trace.zip` files directly** (`Read`, `cat`, `jq`, `python`). Raw captures waste 100k+ tokens and leak plaintext JWTs, Cookies, Bearer tokens, and API keys.

## Self-Bootstrap (If `nxa` Is Not on `PATH`)

If this Skill was installed standalone (e.g. via `npx skills add qybaihe/nxa`) and `nxa` is not yet on `PATH`:
1. Check `$HOME/.local/bin/nxa` first (`"$HOME/.local/bin/nxa" --version`).
2. If absent, install the verified SHA-256 binary in one shot:
   - **macOS / Linux**:
     ```sh
     curl -fsSL https://qybaihe.github.io/nxa/install.sh | sh -s -- --setup
     ```
   - **Windows (PowerShell)**:
     ```powershell
     $env:NXA_SETUP_ARGS="--setup"; irm https://qybaihe.github.io/nxa/install.ps1 | iex
     ```
3. Verify immediately with `"$HOME/.local/bin/nxa" doctor --verify-handshake` (or `nxa doctor --verify-handshake`). CLI + Skill are usable immediately in the current session; MCP tools activate automatically on existing or newly reloaded client sessions.

## Fast Path (1–2 Calls)

1. **Instant root-cause autopsy** (16 deterministic detectors: `AUTH_REFRESH_RACE`, `REDIRECT_AUTH_STRIP`, `CORS_PREFLIGHT_FAILURE`, `SILENT_HTTP200_FAULT`, `N_PLUS_ONE_WATERFALL`, `TRANSPORT_TLS_DNS_FAULT`, `PAYLOAD_TRUNCATION_OR_CORRUPTION`, `TAIL_LATENCY_BOTTLENECK`, `SSE_STREAM_MID_FLIGHT_FAULT`, `RATE_LIMIT_RETRY_STORM`, `COOKIE_POLICY_REJECTION`, `IPV6_HAPPY_EYEBALLS_STALL`, `WS_UPGRADE_OR_CLOSE_FAULT`, `MCP_JSONRPC_FAULT`, deep LLM SSE truncation, and cross-flow causal chains):
   ```sh
   nxa <capture.har|trace.zip|capture.pcapng|dir>
   # equivalent to: nxa critique <file> [--focus all|auth|cors|latency|transport] [--src <dir>]
   ```
2. **Drill into any flow ref (`@f<id>`) from critique output**:
   ```sh
   nxa inspect @f181 capture.har
   ```
3. **Filter & search with `Nxa-Pipe`**:
   ```sh
   nxa query 'flows | failed | trace | top(10)' capture.har
   nxa query 'flows | where status >= 400 | head(10)' capture.har
   nxa query 'flows | grep("TENANT_MISMATCH")' trace.zip
   nxa query 'flows | group_by(route)' capture.har
   nxa query 'dns' capture.pcap
   nxa query 'tls' capture.pcapng
   ```
4. **Compare working vs failing captures**:
   ```sh
   nxa diff good.har bad.har
   ```
5. **Capture live CLI/test traffic without Wireshark**:
   ```sh
   nxa capture --out trace.har --critique -- npm test
   nxa tap --upstream http://127.0.0.1:8080 --out trace.har --critique -- ./run-client.sh
   ```
6. **Safe curl replay, waterfall SVG & zero-leak sanitized export**:
   ```sh
   nxa curl @f181 capture.har
   nxa draw capture.har --out waterfall.svg
   nxa sanitize capture.har --out clean.har
   ```

## MCP Tools (4 Tools, < 600 Schema Tokens)

When connected via MCP (`nxa mcp`), prefer the structured tools directly:
- `critique(path, focus?, src_dir?)` — Start here for `@f<id>` refs, causal chains, and `file:line` pointers.
- `query(path, expr)` — Run `Nxa-Pipe` queries (`inspect(#N)`, `flows | failed`, `dns`, `tls`, `secrets`, `stats`).
- `diff(good_path, bad_path, src_dir?)` — Regression diff across status, headers, vaulted tokens, and timings.
- `draw(path, out_path, filter?)` — Render a compact waterfall & causal SVG diagram.
- Resource `nxa://skill/SKILL.md` — Full playbook available on demand via `resources/read`.
