//! Pure-Rust zero-dependency DNS message parser (RFC 1035).

#[derive(Debug, Clone)]
pub struct ParsedDns {
    pub tx_id: u16,
    pub is_response: bool,
    pub rcode: String,
    pub qname: String,
    pub qtype: String,
    pub answers: Vec<String>,
}

pub fn parse_dns_message(buf: &[u8]) -> Option<ParsedDns> {
    if buf.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode_num = (flags & 0x000F) as u8;
    let rcode = rcode_name(rcode_num).to_string();

    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut offset = 12;
    let mut qname = String::new();
    let mut qtype = String::from("A");

    for i in 0..qdcount {
        let (name, next_off) = read_name(buf, offset)?;
        offset = next_off;
        if offset + 4 > buf.len() {
            return None;
        }
        let qt = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        offset += 4; // qtype + qclass
        if i == 0 {
            qname = name;
            qtype = qtype_name(qt).to_string();
        }
    }

    let mut answers = Vec::new();
    if is_response {
        for _ in 0..ancount {
            let (_, next_off) = match read_name(buf, offset) {
                Some(v) => v,
                None => break,
            };
            offset = next_off;
            if offset + 10 > buf.len() {
                break;
            }
            let rtype = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
            let rdlen = u16::from_be_bytes([buf[offset + 8], buf[offset + 9]]) as usize;
            offset += 10;
            if offset + rdlen > buf.len() {
                break;
            }
            let rdata = &buf[offset..offset + rdlen];
            match rtype {
                1 if rdlen == 4 => {
                    answers.push(format!(
                        "{}.{}.{}.{}",
                        rdata[0], rdata[1], rdata[2], rdata[3]
                    ));
                }
                28 if rdlen == 16 => {
                    let mut segs = Vec::with_capacity(8);
                    for i in (0..16).step_by(2) {
                        segs.push(format!(
                            "{:x}",
                            u16::from_be_bytes([rdata[i], rdata[i + 1]])
                        ));
                    }
                    answers.push(segs.join(":"));
                }
                5 => {
                    if let Some((cname, _)) = read_name(buf, offset) {
                        answers.push(format!("CNAME {cname}"));
                    }
                }
                _ => {
                    answers.push(format!("{}({}B)", qtype_name(rtype), rdlen));
                }
            }
            offset += rdlen;
        }
    }

    Some(ParsedDns {
        tx_id,
        is_response,
        rcode,
        qname,
        qtype,
        answers,
    })
}

fn read_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut off = start;
    let mut jumped = false;
    let mut end_off = start;
    let mut depth = 0;

    while off < buf.len() {
        if depth > 64 {
            return None;
        }
        let len = buf[off];
        if len == 0 {
            if !jumped {
                end_off = off + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= buf.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (buf[off + 1] as usize);
            if !jumped {
                end_off = off + 2;
                jumped = true;
            }
            off = ptr;
            depth += 1;
            continue;
        }
        let l = len as usize;
        off += 1;
        if off + l > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[off..off + l]).to_string());
        off += l;
        if !jumped {
            end_off = off;
        }
    }
    Some((labels.join("."), end_off))
}

fn rcode_name(code: u8) -> &'static str {
    match code {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "UNKNOWN",
    }
}

fn qtype_name(qt: u16) -> &'static str {
    match qt {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        65 => "HTTPS",
        _ => "OTHER",
    }
}
