pub fn spec_text() -> &'static str {
    r#"nxa (Network X-ray Anything) — Agent Reference (~350 tokens)

CLI:
  nxa critique <file> [--focus all|auth|cors|latency|transport] [--json]
  nxa query '<pipe>' <file>
  nxa diff <good_file> <bad_file> [--json]
  nxa draw <file> --out <path.svg> [--filter '<pipe>']
  nxa capture --out <capture.har> [--critique] -- <cmd> [args...]
  nxa mcp

Nxa-Pipe Language:
  Sources:
    flows | anomalies | dns | tls | secrets | stats | inspect(#<id>)
  Stages (chain with `|`):
    failed                 status>=400, transport/payload/silent-200 faults
    status(>=400 | 401)    filter by HTTP status (=, >=, <=, >, <)
    method(POST)           filter by HTTP method
    host("api.")           substring match on host
    path("/orders")        substring match on path
    slow(200ms | 1.5s)     filter by duration threshold
    trace                  expand matched flows with causal DNS/redirect/auth neighbors
    sort(dur_desc|time_asc)
    limit(N) | top(N)

Examples:
  flows | failed | trace | top(10)
  flows | host("api.") | slow(500ms) | sort(dur_desc) | top(5)
  inspect(#14)

Zero-Leak Vault:
  All JWTs, Bearer/Basic tokens, Cookies, API keys & secret JSON fields are
  deterministically redacted to semantic fingerprints before output:
    <JWT#1 sub:8f2a exp:EXPIRED(-14s)>  <BEARER#1 len:43>  <COOKIE:sid#1>
"#
}

pub fn gbnf_grammar() -> &'static str {
    include_str!("../../../grammar/nxa_pipe.gbnf")
}
