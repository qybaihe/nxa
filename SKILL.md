---
name: nxa
description: Headless network forensics & API root-cause autopsy for .har, .pcap, and .pcapng captures with zero-leak secret redaction.
---

# nxa (Network X-ray Anything)

Use `nxa` instead of reading raw `.har` files or running `tshark -T json`.

## Workflow

1. **Autopsy first** (`~350–600` tokens):
   ```sh
   nxa critique capture.har
   nxa critique capture.pcapng --focus auth
   ```
2. **Targeted drill-down** with `Nxa-Pipe`:
   ```sh
   nxa query 'flows | failed | trace | top(10)' capture.har
   nxa query 'inspect(#14)' capture.har
   nxa query 'dns' capture.pcap
   nxa query 'tls' capture.pcapng
   ```
3. **Compare working vs failing captures**:
   ```sh
   nxa diff good.har bad.har
   ```
4. **Capture live CLI/test traffic** without Wireshark:
   ```sh
   nxa capture --out trace.har --critique -- npm test
   ```
5. **Render visual waterfall SVG**:
   ```sh
   nxa draw capture.har --out waterfall.svg
   ```

## MCP Tools (4 total)
- `critique(path, focus?)`
- `query(path, expr)`
- `diff(good_path, bad_path)`
- `draw(path, out_path, filter?)`
