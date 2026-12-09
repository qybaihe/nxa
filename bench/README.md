# nxa Benchmark Suite

Run the deterministic 12-scenario benchmark & zero-leak audit:

```sh
cargo run --release -p nxa-cli --example bench_suite
```

The suite synthesizes 12 realistic captures across `.har`, `.pcap`, and `.pcapng` (mixed with hundreds of background 200 OK flows and synthetic JWTs, Cookies, and API keys) and asserts:
- `12 / 12` root-cause anomaly recall
- `0` raw synthetic secrets leaked in any output
- `> 99%` token reduction vs raw capture size
- Regenerates `assets/hero-waterfall.svg`
