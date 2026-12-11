//! `.pcap` and `.pcapng` parser with TCP stream reassembly, DNS, TLS, and HTTP inspection.

use crate::error::{NxaError, Result};
use crate::ingest::dns::parse_dns_message;
use crate::ingest::http::parse_http_stream;
use crate::ingest::tls::{inspect_tls_records, TlsInspect};
use crate::model::{
    Capture, CaptureFormat, DnsRecord, Flow, TimingPhases, TlsHandshake, TransportFault,
};
use crate::vault::SecretVault;
use etherparse::{LinkSlice, NetSlice, SlicedPacket, TransportSlice};
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::Block;
use pcap_file::pcapng::PcapNgReader;
use pcap_file::DataLink;
use std::collections::{BTreeMap, HashMap};
use std::io::Cursor;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpKey {
    a_ip: IpAddr,
    a_port: u16,
    b_ip: IpAddr,
    b_port: u16,
}

impl TcpKey {
    fn canonical(src_ip: IpAddr, src_port: u16, dst_ip: IpAddr, dst_port: u16) -> (Self, bool) {
        if (src_ip, src_port) <= (dst_ip, dst_port) {
            (
                Self {
                    a_ip: src_ip,
                    a_port: src_port,
                    b_ip: dst_ip,
                    b_port: dst_port,
                },
                true,
            )
        } else {
            (
                Self {
                    a_ip: dst_ip,
                    a_port: dst_port,
                    b_ip: src_ip,
                    b_port: src_port,
                },
                false,
            )
        }
    }
}

#[derive(Debug, Default)]
struct TcpStreamState {
    client_is_a: Option<bool>,
    server_ip: Option<IpAddr>,
    server_port: u16,
    first_ts_ms: f64,
    first_ts_sec: i64,
    last_ts_ms: f64,
    syn_ts_ms: Option<f64>,
    syn_count: usize,
    syn_ack_ts_ms: Option<f64>,
    ack_ts_ms: Option<f64>,
    saw_rst: bool,
    saw_zero_window: bool,
    c2s_segs: BTreeMap<u32, Vec<u8>>,
    s2c_segs: BTreeMap<u32, Vec<u8>>,
}

struct PendingDns {
    started_ms: f64,
    qname: String,
    qtype: String,
}

pub fn parse_pcap(bytes: &[u8], is_pcapng: bool, vault: &mut SecretVault) -> Result<Capture> {
    let mut raw_packets: Vec<(f64, i64, DataLink, Vec<u8>)> = Vec::new();

    if is_pcapng {
        let mut reader = PcapNgReader::new(Cursor::new(bytes))
            .map_err(|e| NxaError::PcapParse(e.to_string()))?;
        let mut if_links: Vec<DataLink> = Vec::new();
        while let Some(block) = reader.next_block() {
            let block = block.map_err(|e| NxaError::PcapParse(e.to_string()))?;
            match block {
                Block::InterfaceDescription(idb) => {
                    if_links.push(idb.linktype);
                }
                Block::EnhancedPacket(epb) => {
                    let link = if_links
                        .get(epb.interface_id as usize)
                        .copied()
                        .unwrap_or(DataLink::ETHERNET);
                    let secs = epb.timestamp.as_secs() as i64;
                    let ms = epb.timestamp.as_secs_f64() * 1000.0;
                    raw_packets.push((ms, secs, link, epb.data.into_owned()));
                }
                Block::SimplePacket(spb) => {
                    let link = if_links.first().copied().unwrap_or(DataLink::ETHERNET);
                    raw_packets.push((0.0, 0, link, spb.data.into_owned()));
                }
                _ => {}
            }
        }
    } else {
        let mut reader =
            PcapReader::new(Cursor::new(bytes)).map_err(|e| NxaError::PcapParse(e.to_string()))?;
        let link = reader.header().datalink;
        while let Some(pkt) = reader.next_packet() {
            let pkt = pkt.map_err(|e| NxaError::PcapParse(e.to_string()))?;
            let secs = pkt.timestamp.as_secs() as i64;
            let ms = pkt.timestamp.as_secs_f64() * 1000.0;
            raw_packets.push((ms, secs, link, pkt.data.into_owned()));
        }
    }

    let base_ms = raw_packets
        .iter()
        .map(|(ms, _, _, _)| *ms)
        .filter(|ms| *ms > 0.0)
        .fold(f64::INFINITY, f64::min);
    let base_ms = if base_ms.is_finite() { base_ms } else { 0.0 };

    let mut tcp_streams: HashMap<TcpKey, TcpStreamState> = HashMap::new();
    let mut tcp_order: Vec<TcpKey> = Vec::new();
    let mut dns_pending: HashMap<u16, PendingDns> = HashMap::new();
    let mut dns_records: Vec<DnsRecord> = Vec::new();

    for (abs_ms, ts_sec, link, data) in raw_packets {
        let rel_ms = (abs_ms - base_ms).max(0.0);
        let Some(sliced) = slice_packet(link, &data) else {
            continue;
        };

        let (src_ip, dst_ip) = match sliced.net {
            Some(NetSlice::Ipv4(v4)) => (
                IpAddr::V4(v4.header().source_addr()),
                IpAddr::V4(v4.header().destination_addr()),
            ),
            Some(NetSlice::Ipv6(v6)) => (
                IpAddr::V6(v6.header().source_addr()),
                IpAddr::V6(v6.header().destination_addr()),
            ),
            _ => continue,
        };

        match sliced.transport {
            Some(TransportSlice::Udp(udp)) => {
                let sport = udp.source_port();
                let dport = udp.destination_port();
                if sport == 53 || dport == 53 {
                    if let Some(dns) = parse_dns_message(udp.payload()) {
                        if !dns.is_response {
                            dns_pending.insert(
                                dns.tx_id,
                                PendingDns {
                                    started_ms: rel_ms,
                                    qname: dns.qname,
                                    qtype: dns.qtype,
                                },
                            );
                        } else {
                            let (started_ms, rtt_ms, qname, qtype) =
                                if let Some(p) = dns_pending.remove(&dns.tx_id) {
                                    (
                                        p.started_ms,
                                        (rel_ms - p.started_ms).max(0.0),
                                        p.qname,
                                        p.qtype,
                                    )
                                } else {
                                    (rel_ms, 0.0, dns.qname, dns.qtype)
                                };
                            dns_records.push(DnsRecord {
                                id: dns.tx_id,
                                started_ms,
                                rtt_ms,
                                qname,
                                qtype,
                                rcode: dns.rcode,
                                answers: dns.answers,
                            });
                        }
                    }
                }
            }
            Some(TransportSlice::Tcp(tcp)) => {
                let sport = tcp.source_port();
                let dport = tcp.destination_port();
                let (key, is_a_to_b) = TcpKey::canonical(src_ip, sport, dst_ip, dport);

                let state = tcp_streams.entry(key).or_insert_with(|| {
                    tcp_order.push(key);
                    TcpStreamState {
                        first_ts_ms: rel_ms,
                        first_ts_sec: ts_sec,
                        last_ts_ms: rel_ms,
                        ..Default::default()
                    }
                });
                state.last_ts_ms = rel_ms;

                if state.client_is_a.is_none() && (!tcp.syn() || !tcp.ack()) {
                    state.client_is_a = Some(is_a_to_b);
                    state.server_ip = Some(dst_ip);
                    state.server_port = dport;
                }

                if tcp.syn() && !tcp.ack() {
                    state.syn_count += 1;
                    if state.syn_ts_ms.is_none() {
                        state.syn_ts_ms = Some(rel_ms);
                    }
                } else if tcp.syn() && tcp.ack() {
                    if state.syn_ack_ts_ms.is_none() {
                        state.syn_ack_ts_ms = Some(rel_ms);
                    }
                } else if tcp.ack() && state.syn_ack_ts_ms.is_some() && state.ack_ts_ms.is_none() {
                    state.ack_ts_ms = Some(rel_ms);
                }

                if tcp.rst() {
                    state.saw_rst = true;
                }
                if tcp.window_size() == 0 && !tcp.syn() && !tcp.fin() && !tcp.rst() {
                    state.saw_zero_window = true;
                }

                let payload = tcp.payload();
                if !payload.is_empty() {
                    let from_client = state.client_is_a == Some(is_a_to_b);
                    let seq = tcp.sequence_number();
                    if from_client {
                        state
                            .c2s_segs
                            .entry(seq)
                            .or_insert_with(|| payload.to_vec());
                    } else {
                        state
                            .s2c_segs
                            .entry(seq)
                            .or_insert_with(|| payload.to_vec());
                    }
                }
            }
            _ => {}
        }
    }

    let mut flows = Vec::new();
    let mut tls_handshakes = Vec::new();
    let mut next_id = 1usize;

    // Emit failed DNS lookups as synthetic transport-fault flows so detectors & queries see them
    for dns in &dns_records {
        if dns.rcode != "NOERROR" {
            flows.push(Flow {
                id: next_id,
                started_ms: dns.started_ms,
                timestamp_sec: 0,
                duration_ms: dns.rtt_ms,
                method: "DNS".to_string(),
                scheme: "dns".to_string(),
                host: dns.qname.clone(),
                path: format!("/{}", dns.qtype),
                query: None,
                protocol: "DNS".to_string(),
                status: 0,
                status_text: dns.rcode.clone(),
                req_headers: Vec::new(),
                res_headers: Vec::new(),
                req_body_preview: None,
                res_body_preview: None,
                req_bytes: 0,
                res_bytes: 0,
                server_ip: None,
                timings: TimingPhases {
                    dns_ms: dns.rtt_ms,
                    ..Default::default()
                },
                transport_fault: Some(TransportFault::DnsFailure {
                    qname: dns.qname.clone(),
                    rcode: dns.rcode.clone(),
                }),
                payload_fault: None,
                grpc_status: None,
                ws_close_code: None,
                ws_error: None,
                req_tokens: Vec::new(),
                res_tokens: Vec::new(),
            });
            next_id += 1;
        }
    }

    for key in tcp_order {
        let Some(st) = tcp_streams.remove(&key) else {
            continue;
        };
        let connect_ms = match (st.syn_ts_ms, st.syn_ack_ts_ms) {
            (Some(s), Some(sa)) => (sa - s).max(0.0),
            _ => 0.0,
        };
        let duration_ms = (st.last_ts_ms - st.first_ts_ms).max(0.0);
        let server_ip_str = st.server_ip.map(|ip| ip.to_string());
        let default_host = match st.server_ip {
            Some(ip) if st.server_port != 80 && st.server_port != 443 => {
                format!("{ip}:{}", st.server_port)
            }
            Some(ip) => ip.to_string(),
            None => "unknown".to_string(),
        };

        let c2s = reassemble(&st.c2s_segs);
        let s2c = reassemble(&st.s2c_segs);

        // Check SYN timeout
        if st.syn_count >= 2 && st.syn_ack_ts_ms.is_none() {
            flows.push(Flow {
                id: next_id,
                started_ms: st.first_ts_ms,
                timestamp_sec: st.first_ts_sec,
                duration_ms,
                method: "TCP".to_string(),
                scheme: "tcp".to_string(),
                host: default_host,
                path: "/".to_string(),
                query: None,
                protocol: "TCP".to_string(),
                status: 0,
                status_text: "SYN_TIMEOUT".to_string(),
                req_headers: Vec::new(),
                res_headers: Vec::new(),
                req_body_preview: None,
                res_body_preview: None,
                req_bytes: 0,
                res_bytes: 0,
                server_ip: server_ip_str,
                timings: TimingPhases {
                    connect_ms: duration_ms,
                    ..Default::default()
                },
                transport_fault: Some(TransportFault::SynTimeout),
                payload_fault: None,
                grpc_status: None,
                ws_close_code: None,
                ws_error: None,
                req_tokens: Vec::new(),
                res_tokens: Vec::new(),
            });
            next_id += 1;
            continue;
        }

        // Check TLS handshake / alerts
        let mut tls_info = TlsInspect::default();
        let is_tls_c = inspect_tls_records(&c2s, &mut tls_info);
        let is_tls_s = inspect_tls_records(&s2c, &mut tls_info);
        if is_tls_c || is_tls_s {
            let sni = tls_info.sni.clone();
            let alert = tls_info.alert.clone();
            tls_handshakes.push(TlsHandshake {
                started_ms: st.first_ts_ms,
                sni: sni.clone(),
                alpn: tls_info.alpn.clone(),
                version: tls_info.version.clone(),
                cipher_suite: tls_info.cipher_suite.clone(),
                alert: alert.clone(),
            });

            let fault = if let Some(al) = alert {
                Some(TransportFault::TlsAlert {
                    sni: sni.clone(),
                    alert: al,
                })
            } else if st.saw_rst {
                Some(TransportFault::TcpReset)
            } else if st.saw_zero_window {
                Some(TransportFault::ZeroWindowStall)
            } else {
                None
            };

            flows.push(Flow {
                id: next_id,
                started_ms: st.first_ts_ms,
                timestamp_sec: st.first_ts_sec,
                duration_ms,
                method: "TLS".to_string(),
                scheme: "https".to_string(),
                host: sni.unwrap_or(default_host),
                path: "/".to_string(),
                query: None,
                protocol: tls_info.version.unwrap_or_else(|| "TLS".to_string()),
                status: if fault.is_some() { 0 } else { 200 },
                status_text: if fault.is_some() {
                    "TLS_FAULT".to_string()
                } else {
                    "OK".to_string()
                },
                req_headers: Vec::new(),
                res_headers: Vec::new(),
                req_body_preview: None,
                res_body_preview: None,
                req_bytes: c2s.len(),
                res_bytes: s2c.len(),
                server_ip: server_ip_str,
                timings: TimingPhases {
                    connect_ms,
                    ssl_ms: (duration_ms - connect_ms).max(0.0),
                    ..Default::default()
                },
                transport_fault: fault,
                payload_fault: None,
                grpc_status: None,
                ws_close_code: None,
                ws_error: None,
                req_tokens: Vec::new(),
                res_tokens: Vec::new(),
            });
            next_id += 1;
            continue;
        }

        // Try HTTP/1.x / h2c / WS
        let exchanges = parse_http_stream(&c2s, &s2c, &default_host, st.first_ts_sec, vault);
        if !exchanges.is_empty() {
            let count = exchanges.len();
            for (i, ex) in exchanges.into_iter().enumerate() {
                let transport_fault = if i + 1 == count && st.saw_rst && ex.status == 0 {
                    Some(TransportFault::TcpReset)
                } else if st.saw_zero_window {
                    Some(TransportFault::ZeroWindowStall)
                } else {
                    None
                };
                flows.push(Flow {
                    id: next_id,
                    started_ms: st.first_ts_ms,
                    timestamp_sec: st.first_ts_sec,
                    duration_ms,
                    method: ex.method,
                    scheme: "http".to_string(),
                    host: ex.host,
                    path: ex.path,
                    query: ex.query,
                    protocol: ex.protocol,
                    status: ex.status,
                    status_text: ex.status_text,
                    req_headers: ex.req_headers,
                    res_headers: ex.res_headers,
                    req_body_preview: ex.req_body_preview,
                    res_body_preview: ex.res_body_preview,
                    req_bytes: ex.req_bytes,
                    res_bytes: ex.res_bytes,
                    server_ip: server_ip_str.clone(),
                    timings: TimingPhases {
                        connect_ms: if i == 0 { connect_ms } else { 0.0 },
                        wait_ms: (duration_ms - if i == 0 { connect_ms } else { 0.0 }).max(0.0),
                        ..Default::default()
                    },
                    transport_fault,
                    payload_fault: ex.payload_fault,
                    grpc_status: ex.grpc_status,
                    ws_close_code: ex.ws_close_code,
                    ws_error: None,
                    req_tokens: ex.req_tokens,
                    res_tokens: ex.res_tokens,
                });
                next_id += 1;
            }
        } else if st.saw_rst || st.saw_zero_window {
            flows.push(Flow {
                id: next_id,
                started_ms: st.first_ts_ms,
                timestamp_sec: st.first_ts_sec,
                duration_ms,
                method: "TCP".to_string(),
                scheme: "tcp".to_string(),
                host: default_host,
                path: "/".to_string(),
                query: None,
                protocol: "TCP".to_string(),
                status: 0,
                status_text: if st.saw_rst { "RST" } else { "ZERO_WIN" }.to_string(),
                req_headers: Vec::new(),
                res_headers: Vec::new(),
                req_body_preview: None,
                res_body_preview: None,
                req_bytes: c2s.len(),
                res_bytes: s2c.len(),
                server_ip: server_ip_str,
                timings: TimingPhases {
                    connect_ms,
                    ..Default::default()
                },
                transport_fault: Some(if st.saw_rst {
                    TransportFault::TcpReset
                } else {
                    TransportFault::ZeroWindowStall
                }),
                payload_fault: None,
                grpc_status: None,
                ws_close_code: None,
                ws_error: None,
                req_tokens: Vec::new(),
                res_tokens: Vec::new(),
            });
            next_id += 1;
        }
    }

    Ok(Capture {
        format: if is_pcapng {
            CaptureFormat::Pcapng
        } else {
            CaptureFormat::Pcap
        },
        flows,
        dns_records,
        tls_handshakes,
        vault: vault.summary(),
    })
}

fn reassemble(segs: &BTreeMap<u32, Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut next_seq: Option<u32> = None;
    for (&seq, data) in segs {
        if data.is_empty() {
            continue;
        }
        match next_seq {
            None => {
                out.extend_from_slice(data);
                next_seq = Some(seq.wrapping_add(data.len() as u32));
            }
            Some(expected) => {
                let diff = seq.wrapping_sub(expected) as i32;
                if diff >= 0 {
                    out.extend_from_slice(data);
                    next_seq = Some(seq.wrapping_add(data.len() as u32));
                } else {
                    let overlap = (-diff) as usize;
                    if overlap < data.len() {
                        out.extend_from_slice(&data[overlap..]);
                        next_seq = Some(seq.wrapping_add(data.len() as u32));
                    }
                }
            }
        }
    }
    out
}

fn slice_packet(link: DataLink, data: &[u8]) -> Option<SlicedPacket<'_>> {
    match link {
        DataLink::ETHERNET => SlicedPacket::from_ethernet(data).ok(),
        DataLink::RAW | DataLink::IPV4 | DataLink::IPV6 => SlicedPacket::from_ip(data).ok(),
        DataLink::LINUX_SLL => {
            if data.len() > 16 {
                let proto = u16::from_be_bytes([data[14], data[15]]);
                if proto == 0x0800 || proto == 0x86DD {
                    return SlicedPacket::from_ip(&data[16..]).ok();
                }
            }
            None
        }
        DataLink::NULL | DataLink::LOOP => {
            if data.len() > 4 {
                return SlicedPacket::from_ip(&data[4..]).ok();
            }
            None
        }
        _ => {
            // Best-effort fallback
            SlicedPacket::from_ethernet(data)
                .ok()
                .filter(|p| matches!(p.link, Some(LinkSlice::Ethernet2(_))))
                .or_else(|| SlicedPacket::from_ip(data).ok())
        }
    }
}
