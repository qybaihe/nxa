# AGENTS.md — nxa

## Architecture
- `crates/nxa-core`: Pure synchronous Rust core (no `tokio`, no C deps, `wasm32-unknown-unknown` compatible).
- `crates/nxa-lang`: `Nxa-Pipe` parser, evaluator, spec, and GBNF grammar (`grammar/nxa_pipe.gbnf`).
- `crates/nxa-mcp`: Zero-`tokio` synchronous stdio JSON-RPC 2.0 MCP server (strictly 4 tools: `critique`, `query`, `diff`, `draw`).
- `crates/nxa-cli`: Single `nxa` binary (`critique`, `query`, `diff`, `draw`, `capture`, `mcp`, `spec`).
- `crates/nxa-wasm`: `wasm32-unknown-unknown` bindings.

## Verification Commands
```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
cargo run --release -p nxa-cli --example bench_suite
```

## Hard Invariants
- Never emit raw JWTs, Bearer/Basic tokens, Cookies, or API keys in any output (`0` raw secrets leaked).
- Keep release `nxa` binary `< 2 MB` stripped.
- Keep `nxa-core` 100% pure synchronous Rust with zero C dependencies.
