//! v1.3.0 Forensics Tests:
//! - MCP_JSONRPC_FAULT (JSON-RPC 2.0 error, batch partial error, Streamable HTTP MCP isError)
//! - Deep LLM SSE forensics (Anthropic overloaded_error & max_tokens input_json_delta truncation,
//!   OpenAI tool_calls length truncation, response.failed, abrupt termination)
//! - Cross-flow causal chain correlation (token handoff, Set-Cookie -> Cookie, 30x redirect, traceparent)
//! - Enhanced pure-Rust source call-site pinning (MCP tool name, GraphQL inline op, X-Tenant-Id)

use nxa_core::{
    critique, format_critique, locate_code_pointers, parse_capture, AnomalyKind, CritiqueFocus,
};
use std::fs;

fn har_wrap(entries: &str) -> Vec<u8> {
    format!(r#"{{"log":{{"version":"1.2","entries":[{entries}]}}}}"#).into_bytes()
}

#[test]
fn v13_mcp_jsonrpc_error_and_batch_and_streamable_sse() {
    // 1. JSON-RPC 2.0 error over HTTP 200 application/json
    let har1 = har_wrap(
        r#"{"startedDateTime":"2026-12-18T10:00:00.000Z","time":35.0,
        "request":{"method":"POST","url":"https://mcp.example.test/rpc",
            "headers":[{"name":"Authorization","value":"Bearer sk_mcp_secret_11223344"}],
            "postData":{"text":"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"resources/read\",\"params\":{\"uri\":\"db://prod\"}}"}},
        "response":{"status":200,"statusText":"OK",
            "headers":[{"name":"Content-Type","value":"application/json"}],
            "content":{"size":95,"text":"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32602,\"message\":\"Invalid resource URI\"}}"}},
        "timings":{"wait":35}}"#,
    );
    let cap1 = parse_capture(&har1).unwrap();
    assert!(cap1.flows[0].is_failed());
    let rep1 = critique(&cap1, CritiqueFocus::All);
    assert!(rep1
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::McpJsonrpcFault));
    assert!(!rep1
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::SilentHttp200Fault));
    let txt1 = format_critique(&rep1);
    assert!(txt1.contains("MCP_JSONRPC_FAULT"));
    assert!(txt1.contains("resources/read"));
    assert!(txt1.contains("-32602"));
    assert!(!txt1.contains("sk_mcp_secret_11223344"));

    // 2. JSON-RPC 2.0 batch partial error
    let har2 = har_wrap(
        r#"{"startedDateTime":"2026-12-18T10:00:01.000Z","time":22.0,
        "request":{"method":"POST","url":"https://mcp.example.test/rpc",
            "postData":{"text":"[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"billing.charge\"}]"}},
        "response":{"status":200,"statusText":"OK",
            "headers":[{"name":"Content-Type","value":"application/json"}],
            "content":{"size":140,"text":"[{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"pong\"},{\"jsonrpc\":\"2.0\",\"id\":2,\"error\":{\"code\":-32001,\"message\":\"Insufficient quota\"}}]"}},
        "timings":{"wait":22}}"#,
    );
    let cap2 = parse_capture(&har2).unwrap();
    assert!(cap2.flows[0].is_failed());
    let rep2 = critique(&cap2, CritiqueFocus::All);
    let txt2 = format_critique(&rep2);
    assert!(txt2.contains("MCP_JSONRPC_FAULT"));
    assert!(txt2.contains("1/2 failed"));
    assert!(txt2.contains("-32001"));

    // 3. Streamable HTTP MCP tools/call with result.isError = true
    let har3 = har_wrap(
        r#"{"startedDateTime":"2026-12-18T10:00:02.000Z","time":48.0,
        "request":{"method":"POST","url":"https://mcp.example.test/mcp",
            "headers":[{"name":"Authorization","value":"Bearer sk_mcp_tool_secret_5566"}],
            "postData":{"text":"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"query_database\",\"arguments\":{\"sql\":\"SELECT 1\"}}}"}},
        "response":{"status":200,"statusText":"OK",
            "headers":[{"name":"Content-Type","value":"text/event-stream"}],
            "content":{"size":150,"text":"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"relation invoices does not exist\"}]}}\n\n"}},
        "timings":{"wait":48}}"#,
    );
    let cap3 = parse_capture(&har3).unwrap();
    assert!(cap3.flows[0].is_failed());
    let rep3 = critique(&cap3, CritiqueFocus::All);
    assert!(rep3
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::McpJsonrpcFault));
    assert!(!rep3
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::SseStreamMidFlightFault));
    let txt3 = format_critique(&rep3);
    assert!(txt3.contains("query_database"));
    assert!(txt3.contains("isError=true"));
    assert!(!txt3.contains("sk_mcp_tool_secret_5566"));
}

#[test]
fn v13_deep_llm_sse_truncation_and_errors() {
    // 1. Anthropic max_tokens truncating input_json_delta
    let anthropic_sse = concat!(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"sql\\\":\\\"SELECT * FROM orders\"}}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
    );
    let har1 = har_wrap(&format!(
        r#"{{"startedDateTime":"2026-12-18T10:01:00.000Z","time":120.0,
        "request":{{"method":"POST","url":"https://api.anthropic.com/v1/messages"}},
        "response":{{"status":200,"statusText":"OK",
            "headers":[{{"name":"Content-Type","value":"text/event-stream"}}],
            "content":{{"size":240,"text":{}}}}},
        "timings":{{"wait":120}}}}"#,
        serde_json::to_string(anthropic_sse).unwrap()
    ));
    let cap1 = parse_capture(&har1).unwrap();
    let rep1 = critique(&cap1, CritiqueFocus::All);
    let txt1 = format_critique(&rep1);
    assert!(txt1.contains("SSE_STREAM_MID_FLIGHT_FAULT"));
    assert!(txt1.contains("max_tokens"));
    assert!(txt1.contains("input_json_delta"));

    // 2. OpenAI Chat finish_reason=length truncating tool_calls arguments
    let openai_sse = concat!(
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"create_pr\",\"arguments\":\"{\\\"title\\\":\\\"Fix bug\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"length\"}]}\n\n",
        "data: [DONE]\n\n"
    );
    let har2 = har_wrap(&format!(
        r#"{{"startedDateTime":"2026-12-18T10:01:02.000Z","time":140.0,
        "request":{{"method":"POST","url":"https://api.openai.com/v1/chat/completions"}},
        "response":{{"status":200,"statusText":"OK",
            "headers":[{{"name":"Content-Type","value":"text/event-stream"}}],
            "content":{{"size":260,"text":{}}}}},
        "timings":{{"wait":140}}}}"#,
        serde_json::to_string(openai_sse).unwrap()
    ));
    let cap2 = parse_capture(&har2).unwrap();
    let rep2 = critique(&cap2, CritiqueFocus::All);
    let txt2 = format_critique(&rep2);
    assert!(txt2.contains("SSE_STREAM_MID_FLIGHT_FAULT"));
    assert!(txt2.contains("finish_reason=length"));
    assert!(txt2.contains("tool_calls"));

    // 3. OpenAI Responses API response.failed
    let resp_sse = "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"error\":{\"message\":\"upstream context window exceeded\"}}}\n\n";
    let har3 = har_wrap(&format!(
        r#"{{"startedDateTime":"2026-12-18T10:01:04.000Z","time":90.0,
        "request":{{"method":"POST","url":"https://api.openai.com/v1/responses"}},
        "response":{{"status":200,"statusText":"OK",
            "headers":[{{"name":"Content-Type","value":"text/event-stream"}}],
            "content":{{"size":120,"text":{}}}}},
        "timings":{{"wait":90}}}}"#,
        serde_json::to_string(resp_sse).unwrap()
    ));
    let cap3 = parse_capture(&har3).unwrap();
    let rep3 = critique(&cap3, CritiqueFocus::All);
    let txt3 = format_critique(&rep3);
    assert!(txt3.contains("SSE_STREAM_MID_FLIGHT_FAULT"));
    assert!(txt3.contains("response.failed"));
}

#[test]
fn v13_cross_flow_causal_chains() {
    let har = har_wrap(
        r#"{"startedDateTime":"2026-12-18T10:02:00.000Z","time":30.0,
        "request":{"method":"POST","url":"https://api.acme.test/oauth/token",
            "headers":[{"name":"x-request-id","value":"req-chain-42"}]},
        "response":{"status":200,"statusText":"OK",
            "headers":[{"name":"Set-Cookie","value":"acme_sid=secret_cookie_val_99; Path=/"}],
            "content":{"size":48,"text":"{\"access_token\":\"sk_issued_tok_778899\"}"}},
        "timings":{"wait":30}},
        {"startedDateTime":"2026-12-18T10:02:00.500Z","time":45.0,
        "request":{"method":"POST","url":"https://api.acme.test/graphql",
            "headers":[
                {"name":"Cookie","value":"acme_sid=secret_cookie_val_99"},
                {"name":"x-request-id","value":"req-chain-42"}
            ]},
        "response":{"status":401,"statusText":"Unauthorized",
            "content":{"size":40,"text":"{\"error\":\"TENANT_SCOPE_MISSING\"}"}},
        "timings":{"wait":45}}"#,
    );
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    assert!(!rep.causal_chains.is_empty());
    let txt = format_critique(&rep);
    assert!(txt.contains("Causal chains:"));
    assert!(txt.contains("@f1 POST /oauth/token -> @f2 POST /graphql"));
    assert!(!txt.contains("secret_cookie_val_99"));
}

#[test]
fn v13_locator_pins_mcp_tool_and_custom_header() {
    let tmp = std::env::temp_dir().join("nxa_v13_locator_test");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src")).unwrap();
    fs::write(
        tmp.join("src/mcp_server.ts"),
        "export function handleTool(req: any) {\n  const tenant = req.headers['X-Tenant-Id'];\n  if (req.params.name === 'query_database') {\n    return runQuery(tenant);\n  }\n}\n",
    )
    .unwrap();

    let har = har_wrap(
        r#"{"startedDateTime":"2026-12-18T10:03:00.000Z","time":35.0,
        "request":{"method":"POST","url":"https://mcp.example.test/mcp",
            "headers":[
                {"name":"X-Tenant-Id","value":"acme-prod"},
                {"name":"Authorization","value":"Bearer sk_never_echo_9988"}
            ],
            "postData":{"text":"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"query_database\"}}"}},
        "response":{"status":200,"statusText":"OK",
            "headers":[{"name":"Content-Type","value":"application/json"}],
            "content":{"size":95,"text":"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"missing tenant\"}]}}"}},
        "timings":{"wait":35}}"#,
    );
    let cap = parse_capture(&har).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    let pointers = locate_code_pointers(&cap, &rep.anomalies, &tmp, 5);
    assert!(!pointers.is_empty());
    assert!(pointers[0].file.contains("mcp_server.ts"));
    assert!(pointers
        .iter()
        .all(|p| !p.preview.contains("sk_never_echo_9988")));
    let _ = fs::remove_dir_all(&tmp);
}
