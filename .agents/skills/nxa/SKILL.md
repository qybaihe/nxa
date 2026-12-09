---
name: nxa
description: Headless network forensics & API root-cause analysis for HAR, PCAP, PCAPNG, JSONL, and .gz captures with 12 deterministic causal detectors and Zero-Leak Secret Vault.
---

# NXA — Network X-ray Anything

Use `nxa` whenever debugging API failures, 401/403 auth races, CORS preflight drops, SSE LLM mid-stream errors, rate-limit retry storms, cookie policy rejections, IPv6 Happy Eyeballs stalls, or latency regressions.

## Workflow
1. **Start with `critique`** (`nxa critique <file>` or MCP tool `critique`):
   - Runs all 12 deterministic root-cause detectors and returns a compact, zero-leak report.
2. **Drill down with `query`** (`nxa query '<pipe_expr>' <file>` or MCP tool `query`):
   - `flows | failed | trace`
   - `flows | group_by(route)` (count, error rate, p50/p95/p99)
   - `curl(#3)` (ready-to-run secret-safe curl command with `$NXA_*` env placeholders)
   - `inspect(#3)`, `dns`, `tls`, `secrets`, `stats`
3. **Compare regressions with `diff`** (`nxa diff <good> <bad>` or MCP tool `diff`).
4. **Visualize waterfalls with `draw`** (`nxa draw <file> --out waterfall.svg` or MCP tool `draw`).
5. **Share safely with `sanitize`** (`nxa sanitize <file> --out clean.har`):
   - Exports a 100% zero-leak `.har` file safe to attach to GitHub Issues/PRs.
