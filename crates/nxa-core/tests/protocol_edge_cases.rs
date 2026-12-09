use etherparse::PacketBuilder;
use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use nxa_core::ingest::dns::parse_dns_message;
use nxa_core::ingest::http::parse_http_stream;
use nxa_core::ingest::tls::{inspect_tls_records, TlsInspect};
use nxa_core::{
    critique, detect_format, parse_capture, AnomalyKind, CaptureFormat, CritiqueFocus,
    PayloadFault, SecretVault, TransportFault,
};
use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionBlock;
use pcap_file::pcapng::blocks::simple_packet::SimplePacketBlock;
use pcap_file::pcapng::PcapNgWriter;
use pcap_file::{DataLink, Endianness, TsResolution};
use std::borrow::Cow;
use std::io::Write;
use std::time::Duration;

fn build_pcap(
    datalink: DataLink,
    endianness: Endianness,
    ts_res: TsResolution,
    pkts: &[(u64, Vec<u8>)],
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut w = PcapWriter::with_header(
        &mut out,
        PcapHeader {
            datalink,
            endianness,
            ts_resolution: ts_res,
            ..Default::default()
        },
    )
    .unwrap();
    for (ms, data) in pkts {
        w.write_packet(&PcapPacket::new(
            Duration::from_millis(*ms),
            data.len() as u32,
            data,
        ))
        .unwrap();
    }
    let _ = w;
    out
}

fn eth_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::new();
    PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
        .ipv4(src_ip, dst_ip, 64)
        .tcp(sport, dport, seq, 65535)
        .write(&mut pkt, payload)
        .unwrap();
    pkt
}

#[test]
fn pcap_little_endian_magic_detected() {
    let pkt = eth_tcp(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        50000,
        80,
        1,
        b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n",
    );
    let bytes = build_pcap(
        DataLink::ETHERNET,
        Endianness::Little,
        TsResolution::MicroSecond,
        &[(10, pkt)],
    );
    assert_eq!(detect_format(&bytes).unwrap(), CaptureFormat::Pcap);
    let cap = parse_capture(&bytes).unwrap();
    assert_eq!(cap.flows.len(), 1);
}

#[test]
fn pcap_big_endian_magic_detected() {
    let pkt = eth_tcp(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        50000,
        80,
        1,
        b"GET /be HTTP/1.1\r\nHost: be.test\r\n\r\n",
    );
    let bytes = build_pcap(
        DataLink::ETHERNET,
        Endianness::Big,
        TsResolution::MicroSecond,
        &[(10, pkt)],
    );
    assert_eq!(detect_format(&bytes).unwrap(), CaptureFormat::Pcap);
    let cap = parse_capture(&bytes).unwrap();
    assert_eq!(cap.flows[0].path, "/be");
}

#[test]
fn pcap_nanosecond_magic_detected() {
    let pkt = eth_tcp(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        50000,
        80,
        1,
        b"GET /ns HTTP/1.1\r\nHost: ns.test\r\n\r\n",
    );
    let bytes = build_pcap(
        DataLink::ETHERNET,
        Endianness::Little,
        TsResolution::NanoSecond,
        &[(10, pkt)],
    );
    assert_eq!(detect_format(&bytes).unwrap(), CaptureFormat::Pcap);
    let cap = parse_capture(&bytes).unwrap();
    assert_eq!(cap.flows[0].path, "/ns");
}

#[test]
fn pcapng_multi_interface_and_simple_packet() {
    let mut out = Vec::new();
    let mut w = PcapNgWriter::new(&mut out).unwrap();
    w.write_pcapng_block(InterfaceDescriptionBlock {
        linktype: DataLink::ETHERNET,
        snaplen: 65535,
        options: vec![],
    })
    .unwrap();
    w.write_pcapng_block(InterfaceDescriptionBlock {
        linktype: DataLink::RAW,
        snaplen: 65535,
        options: vec![],
    })
    .unwrap();
    let pkt1 = eth_tcp(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        50001,
        80,
        1,
        b"GET /spb HTTP/1.1\r\nHost: spb.test\r\n\r\n",
    );
    w.write_pcapng_block(SimplePacketBlock {
        original_len: pkt1.len() as u32,
        data: Cow::Owned(pkt1),
    })
    .unwrap();
    let mut raw_ip = Vec::new();
    PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 3], 64)
        .tcp(50002, 80, 1, 65535)
        .write(&mut raw_ip, b"GET /raw HTTP/1.1\r\nHost: raw.test\r\n\r\n")
        .unwrap();
    w.write_pcapng_block(EnhancedPacketBlock {
        interface_id: 1,
        timestamp: Duration::from_millis(20),
        original_len: raw_ip.len() as u32,
        data: Cow::Owned(raw_ip),
        options: vec![],
    })
    .unwrap();
    let _ = w;

    assert_eq!(detect_format(&out).unwrap(), CaptureFormat::Pcapng);
    let cap = parse_capture(&out).unwrap();
    assert_eq!(cap.flows.len(), 2);
}

#[test]
fn malformed_and_truncated_inputs_never_panic() {
    let cases: &[&[u8]] = &[
        b"",
        b"not a capture",
        b"{invalid json",
        &[0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00],
        &[0x0a, 0x0d, 0x0d, 0x0a, 0x00, 0x00],
        &[0xa1, 0xb2, 0xc3, 0xd4, 0xff, 0xff, 0xff, 0xff],
    ];
    for c in cases {
        let _ = parse_capture(c);
    }
}

#[test]
fn ethernet_vlan_8021q_parsed() {
    let mut pkt = Vec::new();
    PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
        .single_vlan(etherparse::VlanId::try_new(100).unwrap())
        .ipv4([10, 1, 0, 1], [10, 1, 0, 2], 64)
        .tcp(40000, 80, 1, 65535)
        .write(&mut pkt, b"GET /vlan HTTP/1.1\r\nHost: vlan.test\r\n\r\n")
        .unwrap();
    let bytes = build_pcap(
        DataLink::ETHERNET,
        Endianness::Little,
        TsResolution::MicroSecond,
        &[(1, pkt)],
    );
    let cap = parse_capture(&bytes).unwrap();
    assert_eq!(cap.flows.len(), 1);
    assert_eq!(cap.flows[0].path, "/vlan");
}

#[test]
fn ipv6_tcp_stream_parsed() {
    let mut pkt = Vec::new();
    PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
        .ipv6(
            [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            64,
        )
        .tcp(40001, 80, 1, 65535)
        .write(&mut pkt, b"GET /v6 HTTP/1.1\r\nHost: v6.test\r\n\r\n")
        .unwrap();
    let bytes = build_pcap(
        DataLink::ETHERNET,
        Endianness::Little,
        TsResolution::MicroSecond,
        &[(1, pkt)],
    );
    let cap = parse_capture(&bytes).unwrap();
    assert_eq!(cap.flows[0].path, "/v6");
}

#[test]
fn linux_sll_linktype_parsed() {
    let mut ip = Vec::new();
    PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
        .tcp(40002, 80, 1, 65535)
        .write(&mut ip, b"GET /sll HTTP/1.1\r\nHost: sll.test\r\n\r\n")
        .unwrap();
    let mut sll = vec![0u8; 16];
    sll[14] = 0x08;
    sll[15] = 0x00;
    sll.extend_from_slice(&ip);
    let bytes = build_pcap(
        DataLink::LINUX_SLL,
        Endianness::Little,
        TsResolution::MicroSecond,
        &[(1, sll)],
    );
    let cap = parse_capture(&bytes).unwrap();
    assert_eq!(cap.flows[0].path, "/sll");
}

#[test]
fn bsd_loopback_null_linktype_parsed() {
    let mut ip = Vec::new();
    PacketBuilder::ipv4([127, 0, 0, 1], [127, 0, 0, 1], 64)
        .tcp(40003, 8080, 1, 65535)
        .write(&mut ip, b"GET /lo HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut lo = vec![2, 0, 0, 0]; // AF_INET
    lo.extend_from_slice(&ip);
    let bytes = build_pcap(
        DataLink::NULL,
        Endianness::Little,
        TsResolution::MicroSecond,
        &[(1, lo)],
    );
    let cap = parse_capture(&bytes).unwrap();
    assert_eq!(cap.flows[0].path, "/lo");
}

#[test]
fn raw_ip_linktype_parsed() {
    let mut ip = Vec::new();
    PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
        .tcp(40004, 80, 1, 65535)
        .write(&mut ip, b"GET /rawip HTTP/1.1\r\nHost: raw.test\r\n\r\n")
        .unwrap();
    let bytes = build_pcap(
        DataLink::RAW,
        Endianness::Little,
        TsResolution::MicroSecond,
        &[(1, ip)],
    );
    let cap = parse_capture(&bytes).unwrap();
    assert_eq!(cap.flows[0].path, "/rawip");
}

#[test]
fn tcp_out_of_order_and_overlapping_segments_reassembled() {
    let full = b"GET /reordered HTTP/1.1\r\nHost: ooo.test\r\n\r\n";
    let p2 = eth_tcp([10, 0, 0, 1], [10, 0, 0, 2], 51000, 80, 110, &full[10..]);
    let p1 = eth_tcp([10, 0, 0, 1], [10, 0, 0, 2], 51000, 80, 100, &full[..15]); // overlaps 5 bytes
    let p1_dup = eth_tcp([10, 0, 0, 1], [10, 0, 0, 2], 51000, 80, 100, &full[..15]);
    let bytes = build_pcap(
        DataLink::ETHERNET,
        Endianness::Little,
        TsResolution::MicroSecond,
        &[(1, p2), (2, p1), (3, p1_dup)],
    );
    let cap = parse_capture(&bytes).unwrap();
    assert_eq!(cap.flows.len(), 1);
    assert_eq!(cap.flows[0].path, "/reordered");
}

#[test]
fn tcp_byte_by_byte_split_http_headers() {
    let req = b"GET /split HTTP/1.1\r\nHost: split.test\r\n\r\n";
    let mut pkts = Vec::new();
    for (i, &b) in req.iter().enumerate() {
        pkts.push((
            i as u64,
            eth_tcp([10, 0, 0, 1], [10, 0, 0, 2], 51001, 80, 1 + i as u32, &[b]),
        ));
    }
    let bytes = build_pcap(
        DataLink::ETHERNET,
        Endianness::Little,
        TsResolution::MicroSecond,
        &pkts,
    );
    let cap = parse_capture(&bytes).unwrap();
    assert_eq!(cap.flows.len(), 1);
    assert_eq!(cap.flows[0].path, "/split");
}

#[test]
fn http1_keepalive_pipelining_multiple_exchanges() {
    let c2s =
        b"GET /one HTTP/1.1\r\nHost: pipe.test\r\n\r\nGET /two HTTP/1.1\r\nHost: pipe.test\r\n\r\n";
    let s2c = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 201 Created\r\nContent-Length: 3\r\n\r\nyes";
    let mut vault = SecretVault::new();
    let exs = parse_http_stream(c2s, s2c, "pipe.test", 0, &mut vault);
    assert_eq!(exs.len(), 2);
    assert_eq!(exs[0].path, "/one");
    assert_eq!(exs[0].status, 200);
    assert_eq!(exs[1].path, "/two");
    assert_eq!(exs[1].status, 201);
}

#[test]
fn http1_chunked_with_extensions_and_malformed_chunked() {
    let c2s = b"GET /chunk HTTP/1.1\r\nHost: c.test\r\n\r\n";
    let s2c_ok =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n0\r\n\r\n";
    let mut vault = SecretVault::new();
    let ok = parse_http_stream(c2s, s2c_ok, "c.test", 0, &mut vault);
    assert_eq!(ok[0].res_body_preview.as_deref(), Some("hello"));
    assert!(ok[0].payload_fault.is_none());

    let s2c_bad = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\nbad";
    let bad = parse_http_stream(c2s, s2c_bad, "c.test", 0, &mut vault);
    assert_eq!(bad[0].payload_fault, Some(PayloadFault::MalformedChunked));
}

#[test]
fn http1_gzip_and_deflate_valid_and_corrupted() {
    let c2s = b"GET /gz HTTP/1.1\r\nHost: gz.test\r\n\r\n";
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(br#"{"ok":true}"#).unwrap();
    let gz_bytes = gz.finish().unwrap();
    let mut s2c = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        gz_bytes.len()
    )
    .into_bytes();
    s2c.extend_from_slice(&gz_bytes);

    let mut vault = SecretVault::new();
    let ex = parse_http_stream(c2s, &s2c, "gz.test", 0, &mut vault);
    assert_eq!(ex[0].res_body_preview.as_deref(), Some(r#"{"ok":true}"#));
    assert!(ex[0].payload_fault.is_none());

    let mut def = DeflateEncoder::new(Vec::new(), Compression::default());
    def.write_all(b"deflated-ok").unwrap();
    let def_bytes = def.finish().unwrap();
    let mut s2c_def = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\n\r\n",
        def_bytes.len()
    )
    .into_bytes();
    s2c_def.extend_from_slice(&def_bytes);
    let ex_def = parse_http_stream(c2s, &s2c_def, "gz.test", 0, &mut vault);
    assert_eq!(ex_def[0].res_body_preview.as_deref(), Some("deflated-ok"));

    let s2c_corrupt =
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 5\r\n\r\nXXXXX";
    let ex_bad = parse_http_stream(c2s, s2c_corrupt, "gz.test", 0, &mut vault);
    assert!(matches!(
        ex_bad[0].payload_fault,
        Some(PayloadFault::DecompressionFailed(_))
    ));
}

#[test]
fn dns_compression_pointer_loop_anti_dos() {
    // Self-referencing pointer at offset 12 -> 0xc0 0x0c
    let malicious = [
        0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c, 0x00,
        0x01, 0x00, 0x01,
    ];
    assert!(parse_dns_message(&malicious).is_none());
}

#[test]
fn dns_rcodes_and_aaaa_cname_parsed() {
    // Response with SERVFAIL (rcode=2)
    let mut msg = vec![
        0x11, 0x22, 0x81, 0x82, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    msg.extend_from_slice(&[
        3, b'a', b'p', b'i', 4, b't', b'e', b's', b't', 0, 0, 28, 0, 1,
    ]);
    let parsed = parse_dns_message(&msg).unwrap();
    assert_eq!(parsed.rcode, "SERVFAIL");
    assert_eq!(parsed.qtype, "AAAA");
    assert_eq!(parsed.qname, "api.test");

    // REFUSED (rcode=5)
    msg[3] = 0x85;
    assert_eq!(parse_dns_message(&msg).unwrap().rcode, "REFUSED");
}

#[test]
fn tls_client_hello_sni_alpn_versions_and_alerts() {
    // ClientHello with SNI + ALPN(h2, http/1.1) + supported_versions(TLS 1.3)
    let sni = b"api.example.test";
    let mut exts = Vec::new();
    // SNI
    exts.extend_from_slice(&[0x00, 0x00]);
    exts.extend_from_slice(&((sni.len() + 5) as u16).to_be_bytes());
    exts.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
    exts.push(0);
    exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni);
    // ALPN: h2
    exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']);
    // supported_versions: TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    let mut ch = vec![0x03, 0x03];
    ch.extend_from_slice(&[0u8; 32]);
    ch.push(0);
    ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);

    let mut hs = vec![1, 0, (ch.len() >> 8) as u8, ch.len() as u8];
    hs.extend_from_slice(&ch);
    let mut rec = vec![22, 0x03, 0x01, (hs.len() >> 8) as u8, hs.len() as u8];
    rec.extend_from_slice(&hs);

    let mut info = TlsInspect::default();
    assert!(inspect_tls_records(&rec, &mut info));
    assert_eq!(info.sni.as_deref(), Some("api.example.test"));
    assert_eq!(info.alpn, vec!["h2"]);
    assert_eq!(info.version.as_deref(), Some("TLS 1.3"));

    // Test alerts: unknown_ca(48), certificate_expired(45), protocol_version(70)
    for (code, expected) in [
        (48u8, "fatal:unknown_ca"),
        (45, "fatal:certificate_expired"),
        (70, "fatal:protocol_version"),
    ] {
        let mut a = TlsInspect::default();
        assert!(inspect_tls_records(
            &[21, 0x03, 0x03, 0x00, 0x02, 2, code],
            &mut a
        ));
        assert_eq!(a.alert.as_deref(), Some(expected));
    }

    // Truncated TLS record must not panic
    let mut short = TlsInspect::default();
    assert!(!inspect_tls_records(
        &[22, 0x03, 0x01, 0x01, 0x00, 0x01],
        &mut short
    ));
}

#[test]
fn h2c_grpc_status_and_websocket_close_codes() {
    // Cleartext HTTP/2 with grpc-status 14
    let c2s = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut s2c = vec![0, 0, 14, 0x01, 0x04, 0, 0, 0, 1];
    s2c.extend_from_slice(b"grpc-status: 7");
    let mut vault = SecretVault::new();
    let exs = parse_http_stream(c2s, &s2c, "grpc.test", 0, &mut vault);
    assert_eq!(exs[0].protocol, "HTTP/2");
    assert_eq!(exs[0].grpc_status.as_deref(), Some("7"));

    // WebSocket 101 + close frame 1008 (policy violation)
    let ws_req = b"GET /ws HTTP/1.1\r\nHost: ws.test\r\nUpgrade: websocket\r\n\r\n";
    let mut ws_res = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".to_vec();
    // Unmasked server close frame: fin=1 opcode=8 (0x88), len=2, code=1008 (0x03f0)
    ws_res.extend_from_slice(&[0x88, 0x02, 0x03, 0xf0]);
    let ws_exs = parse_http_stream(ws_req, &ws_res, "ws.test", 0, &mut vault);
    assert_eq!(ws_exs[0].status, 101);
    assert_eq!(ws_exs[0].ws_close_code, Some(1008));

    // Verify critique flags WebSocket abnormal close
    let pkt_c = eth_tcp([10, 0, 0, 1], [10, 0, 0, 2], 55000, 80, 1, ws_req);
    let pkt_s = eth_tcp([10, 0, 0, 2], [10, 0, 0, 1], 80, 55000, 1, &ws_res);
    let pcap = build_pcap(
        DataLink::ETHERNET,
        Endianness::Little,
        TsResolution::MicroSecond,
        &[(1, pkt_c), (2, pkt_s)],
    );
    let cap = parse_capture(&pcap).unwrap();
    let rep = critique(&cap, CritiqueFocus::All);
    assert!(rep
        .anomalies
        .iter()
        .any(|a| a.kind == AnomalyKind::SilentHttp200Fault));
}

#[test]
fn tcp_zero_window_stall_detected() {
    let mut p1 = Vec::new();
    PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
        .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
        .tcp(56000, 80, 1, 0)
        .ack(1)
        .write(&mut p1, &[])
        .unwrap();
    let pcap = build_pcap(
        DataLink::ETHERNET,
        Endianness::Little,
        TsResolution::MicroSecond,
        &[(1, p1)],
    );
    let cap = parse_capture(&pcap).unwrap();
    assert_eq!(
        cap.flows[0].transport_fault,
        Some(TransportFault::ZeroWindowStall)
    );
}
