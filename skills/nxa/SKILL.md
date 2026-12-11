---
name: nxa
description: Headless network forensics & API root-cause analysis for HAR, PCAP, PCAPNG, JSONL, .gz, and Playwright trace.zip captures with 12 deterministic causal detectors and Zero-Leak Secret Vault.
---

# nxa — Network X-ray Anything

Use `nxa` whenever debugging API failures, auth races, CORS preflights, GraphQL/SSE/WebSocket silent faults, or TLS/DNS transport stalls from `.har`, `.pcap`, `.pcapng`, `.jsonl`, `.gz`, or Playwright `trace.zip` captures.

**Never read raw capture files directly** (`Read`, `cat`, `jq`, `python`) — they waste 100k+ tokens and leak plaintext JWTs, Cookies, and API keys.

## Quick Commands

```sh
# 1. Instant root-cause diagnosis (implicit critique)
nxa capture.har
nxa test-results/checkout/trace.zip

# 2. Drill into any flow ref (@f<id>) from critique output
nxa inspect @f181 capture.har

# 3. Filter & search with Nxa-Pipe
nxa query 'flows | failed' capture.har
nxa query 'flows | where status >= 400 | head(10)' capture.har
nxa query 'flows | grep("TENANT_MISMATCH")' trace.zip

# 4. Compare working vs broken captures
nxa diff good.har.gz bad.har.gz

# 5. Safe curl replay & sanitized HAR export (0 raw secrets)
nxa curl @f181 capture.har
nxa sanitize capture.har --out clean.har

# 6. Version-matched skill instructions
nxa skills get core
```
