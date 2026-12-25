use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct DohEndpointSpec {
    pub label: &'static str,
    pub ip: &'static str,
    pub is_russian: bool,
}

pub const DEFAULT_DOH_ENDPOINTS: &[DohEndpointSpec] = &[
    DohEndpointSpec {
        label: "cf",
        ip: "1.1.1.1",
        is_russian: false,
    },
    DohEndpointSpec {
        label: "google",
        ip: "8.8.8.8",
        is_russian: false,
    },
    DohEndpointSpec {
        label: "quad9",
        ip: "9.9.9.9",
        is_russian: false,
    },
    DohEndpointSpec {
        label: "yandex",
        ip: "77.88.8.8",
        is_russian: true,
    },
    DohEndpointSpec {
        label: "yandex2",
        ip: "77.88.8.1",
        is_russian: true,
    },
];

#[derive(Debug, Clone)]
pub struct DohProbeItem {
    pub label: &'static str,
    pub ip: &'static str,
    pub is_russian: bool,
    pub ok: bool,
    pub rtt_ms: Option<u64>,
    pub note: String,
}

#[derive(Debug, Clone, Default)]
pub struct DohProbeReport {
    pub working_xray_urls: Vec<String>,
    pub failed_xray_urls: Vec<String>,
    pub best_bootstrap_ip: Option<String>,
    pub summary: String,
}

/// Builds a minimal RFC 1035 DNS A query wire packet for `domain`.
pub fn build_dns_a_query(domain: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[
        0x12, 0x34, // ID
        0x01, 0x00, // RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, // ANCOUNT=0
        0x00, 0x00, // NSCOUNT=0
        0x00, 0x00, // ARCOUNT=0
    ]);
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    pkt
}

fn skip_dns_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    for _ in 0..32 {
        let len = *pkt.get(off)? as usize;
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= pkt.len() {
                return None;
            }
            return Some(off + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        off = off.checked_add(1 + len)?;
    }
    None
}

/// Returns true for private, loopback, unspecified, link-local, multicast, or CGNAT (`100.64.0.0/10`)
/// addresses commonly returned by ISP/TSPU DNS sinkholes.
pub fn is_sinkhole_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))
}

/// Validates that a DNS wire reply has NOERROR (`rcode == 0`) and at least one public,
/// non-sinkhole IPv4 A record.
pub fn has_valid_public_ipv4_answer(pkt: &[u8]) -> bool {
    if pkt.len() < 12 {
        return false;
    }
    if (pkt[3] & 0x0F) != 0 {
        return false;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if an == 0 {
        return false;
    }
    let mut off = 12usize;
    for _ in 0..qd {
        let Some(next) = skip_dns_name(pkt, off) else {
            return false;
        };
        if next + 4 > pkt.len() {
            return false;
        }
        off = next + 4;
    }
    for _ in 0..an {
        let Some(next) = skip_dns_name(pkt, off) else {
            return false;
        };
        if next + 10 > pkt.len() {
            return false;
        }
        let rr_type = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rr_class = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let rd_len = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_off = next + 10;
        if rdata_off + rd_len > pkt.len() {
            return false;
        }
        if rr_type == 1 && rr_class == 1 && rd_len == 4 {
            let ip = Ipv4Addr::new(
                pkt[rdata_off],
                pkt[rdata_off + 1],
                pkt[rdata_off + 2],
                pkt[rdata_off + 3],
            );
            if !is_sinkhole_ipv4(ip) {
                return true;
            }
        }
        off = rdata_off + rd_len;
    }
    false
}

/// Orders DoH probe outcomes: working foreign endpoints by RTT first, then working RU endpoints
/// by RTT, then failed endpoints last (matching Android `go-xray` policy).
pub fn order_doh_probe_items(mut items: Vec<DohProbeItem>) -> DohProbeReport {
    items.sort_by(|a, b| {
        b.ok.cmp(&a.ok)
            .then_with(|| {
                if a.ok && b.ok {
                    a.is_russian
                        .cmp(&b.is_russian)
                        .then_with(|| a.rtt_ms.unwrap_or(u64::MAX).cmp(&b.rtt_ms.unwrap_or(u64::MAX)))
                } else {
                    std::cmp::Ordering::Equal
                }
            })
    });

    let mut working_xray_urls = Vec::new();
    let mut failed_xray_urls = Vec::new();
    let mut best_bootstrap_ip = None;
    let mut parts = Vec::with_capacity(items.len());

    for it in &items {
        let xray_url = format!("https+local://{}/dns-query", it.ip);
        if it.ok {
            if best_bootstrap_ip.is_none() {
                best_bootstrap_ip = Some(it.ip.to_string());
            }
            working_xray_urls.push(xray_url);
        } else {
            failed_xray_urls.push(xray_url);
        }
        parts.push(format!("{}:{}", it.label, it.note));
    }

    DohProbeReport {
        working_xray_urls,
        failed_xray_urls,
        best_bootstrap_ip,
        summary: parts.join(", "),
    }
}

async fn probe_one_doh(client: reqwest::Client, spec: DohEndpointSpec, query: Vec<u8>) -> DohProbeItem {
    let url = format!("https://{}/dns-query", spec.ip);
    let t0 = Instant::now();
    let res = client
        .post(&url)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(query)
        .send()
        .await;

    match res {
        Ok(resp) if resp.status().is_success() => match resp.bytes().await {
            Ok(body) if has_valid_public_ipv4_answer(&body) => {
                let ms = t0.elapsed().as_millis().max(1) as u64;
                DohProbeItem {
                    label: spec.label,
                    ip: spec.ip,
                    is_russian: spec.is_russian,
                    ok: true,
                    rtt_ms: Some(ms),
                    note: format!("{ms}ms"),
                }
            }
            _ => DohProbeItem {
                label: spec.label,
                ip: spec.ip,
                is_russian: spec.is_russian,
                ok: false,
                rtt_ms: None,
                note: "sinkhole".to_string(),
            },
        },
        Ok(_) => DohProbeItem {
            label: spec.label,
            ip: spec.ip,
            is_russian: spec.is_russian,
            ok: false,
            rtt_ms: None,
            note: "http_err".to_string(),
        },
        Err(e) => DohProbeItem {
            label: spec.label,
            ip: spec.ip,
            is_russian: spec.is_russian,
            ok: false,
            rtt_ms: None,
            note: if e.is_timeout() {
                "timeout".to_string()
            } else {
                "fail".to_string()
            },
        },
    }
}

#[cfg(windows)]
fn parse_http1_headers(head: &str) -> Option<(u16, Option<usize>, bool)> {
    let status_code = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    let mut content_length = None;
    let mut is_chunked = false;
    for line in head.lines().skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("content-length") {
            if let Ok(len) = v.trim().parse::<usize>() {
                content_length = Some(len);
            }
        } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }
    Some((status_code, content_length, is_chunked))
}

#[cfg(windows)]
fn decode_http1_body(raw: &[u8]) -> Option<(u16, Vec<u8>)> {
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..sep]).ok()?;
    let (status_code, content_length, is_chunked) = parse_http1_headers(head)?;
    let rest = &raw[sep + 4..];
    if !is_chunked {
        let body = if let Some(cl) = content_length {
            if rest.len() < cl {
                return None;
            }
            &rest[..cl]
        } else {
            rest
        };
        return Some((status_code, body.to_vec()));
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < rest.len() {
        let crlf = rest[pos..].windows(2).position(|w| w == b"\r\n")?;
        let size_str = std::str::from_utf8(&rest[pos..pos + crlf])
            .ok()?
            .split(';')
            .next()?
            .trim();
        let chunk_len = usize::from_str_radix(size_str, 16).ok()?;
        pos += crlf + 2;
        if chunk_len == 0 {
            return Some((status_code, out));
        }
        if pos + chunk_len + 2 > rest.len() || out.len() + chunk_len > 16 * 1024 {
            return None;
        }
        out.extend_from_slice(&rest[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    None
}

#[cfg(windows)]
fn http1_response_complete(raw: &[u8]) -> bool {
    let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let Ok(head) = std::str::from_utf8(&raw[..sep]) else {
        return false;
    };
    let Some((_, content_length, is_chunked)) = parse_http1_headers(head) else {
        return false;
    };
    if is_chunked {
        return decode_http1_body(raw).is_some();
    }
    if let Some(cl) = content_length {
        return raw.len() >= sep + 4 + cl;
    }
    false
}

#[cfg(windows)]
async fn probe_one_doh_bound_to_nic(
    spec: DohEndpointSpec,
    query: Vec<u8>,
    if_index: u32,
) -> DohProbeItem {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::{SocketAddr, SocketAddrV4};
    use std::os::windows::io::AsRawSocket;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Ok(ip) = spec.ip.parse::<Ipv4Addr>() else {
        return DohProbeItem {
            label: spec.label,
            ip: spec.ip,
            is_russian: spec.is_russian,
            ok: false,
            rtt_ms: None,
            note: "fail".to_string(),
        };
    };

    let t0 = Instant::now();
    let total_res = tokio::time::timeout(Duration::from_millis(1800), async move {
        let addr = SocketAddr::V4(SocketAddrV4::new(ip, 443));
        let tcp_res = tokio::task::spawn_blocking(move || -> std::io::Result<std::net::TcpStream> {
            let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            crate::win_net::bind_ipv4_socket_to_if_index(sock.as_raw_socket(), if_index)?;
            sock.connect_timeout(&addr.into(), Duration::from_millis(1400))?;
            sock.set_nonblocking(true)?;
            Ok(sock.into())
        })
        .await
        .map_err(|_| "fail")?
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::TimedOut {
                "timeout"
            } else {
                "fail"
            }
        })?;

        let stream = tokio::net::TcpStream::from_std(tcp_res).map_err(|_| "fail")?;
        let native_conn = native_tls::TlsConnector::new().map_err(|_| "fail")?;
        let connector = tokio_native_tls::TlsConnector::from(native_conn);
        let mut tls_stream = connector
            .connect(spec.ip, stream)
            .await
            .map_err(|_| "fail")?;

        let req_head = format!(
            "POST /dns-query HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            spec.ip,
            query.len()
        );
        tls_stream
            .write_all(req_head.as_bytes())
            .await
            .map_err(|_| "fail")?;
        tls_stream.write_all(&query).await.map_err(|_| "fail")?;
        tls_stream.flush().await.map_err(|_| "fail")?;

        let mut raw = Vec::with_capacity(1024);
        let mut chunk = [0u8; 2048];
        while raw.len() < 16 * 1024 {
            match tls_stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(16 * 1024 - raw.len());
                    raw.extend_from_slice(&chunk[..take]);
                    if http1_response_complete(&raw) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let Some((status, body)) = decode_http1_body(&raw) else {
            return Err("fail");
        };
        if !(200..300).contains(&status) {
            return Err("http_err");
        }
        if !has_valid_public_ipv4_answer(&body) {
            return Err("sinkhole");
        }
        Ok(t0.elapsed().as_millis().max(1) as u64)
    })
    .await;

    match total_res {
        Ok(Ok(ms)) => DohProbeItem {
            label: spec.label,
            ip: spec.ip,
            is_russian: spec.is_russian,
            ok: true,
            rtt_ms: Some(ms),
            note: format!("{ms}ms"),
        },
        Ok(Err(note)) => DohProbeItem {
            label: spec.label,
            ip: spec.ip,
            is_russian: spec.is_russian,
            ok: false,
            rtt_ms: None,
            note: note.to_string(),
        },
        Err(_) => DohProbeItem {
            label: spec.label,
            ip: spec.ip,
            is_russian: spec.is_russian,
            ok: false,
            rtt_ms: None,
            note: "timeout".to_string(),
        },
    }
}

/// Runs a fast parallel DoH reachability probe directly over the physical network (`IP_UNICAST_IF`
/// on Windows to bypass active TUN/Variant B routing, falling back to `no_proxy()` elsewhere)
/// bounded to ~1.8s total so Windows startup and failover accurately detect ISP-blocked resolvers.
pub async fn probe_bootstrap_doh_async() -> DohProbeReport {
    let query = build_dns_a_query("cp.cloudflare.com");

    #[cfg(windows)]
    if let Ok(nic) = crate::win_net::detect_physical_nic() {
        if nic.interface_index > 0 {
            let mut handles = Vec::with_capacity(DEFAULT_DOH_ENDPOINTS.len());
            for spec in DEFAULT_DOH_ENDPOINTS {
                handles.push(tokio::spawn(probe_one_doh_bound_to_nic(
                    spec.clone(),
                    query.clone(),
                    nic.interface_index,
                )));
            }
            let mut items = Vec::with_capacity(handles.len());
            for (idx, h) in handles.into_iter().enumerate() {
                let spec = &DEFAULT_DOH_ENDPOINTS[idx];
                match h.await {
                    Ok(it) => items.push(it),
                    Err(_) => items.push(DohProbeItem {
                        label: spec.label,
                        ip: spec.ip,
                        is_russian: spec.is_russian,
                        ok: false,
                        rtt_ms: None,
                        note: "fail".to_string(),
                    }),
                }
            }
            return order_doh_probe_items(items);
        }
    }

    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_millis(1400))
        .timeout(Duration::from_millis(1800))
        .build()
    else {
        return DohProbeReport::default();
    };

    let mut handles = Vec::with_capacity(DEFAULT_DOH_ENDPOINTS.len());
    for spec in DEFAULT_DOH_ENDPOINTS {
        handles.push(tokio::spawn(probe_one_doh(
            client.clone(),
            spec.clone(),
            query.clone(),
        )));
    }

    let mut items = Vec::with_capacity(handles.len());
    for (idx, h) in handles.into_iter().enumerate() {
        let spec = &DEFAULT_DOH_ENDPOINTS[idx];
        match h.await {
            Ok(it) => items.push(it),
            Err(_) => items.push(DohProbeItem {
                label: spec.label,
                ip: spec.ip,
                is_russian: spec.is_russian,
                ok: false,
                rtt_ms: None,
                note: "fail".to_string(),
            }),
        }
    }
    order_doh_probe_items(items)
}

/// Synchronous wrapper for calling `probe_bootstrap_doh_async` from blocking config generation code.
pub fn probe_bootstrap_doh_blocking() -> DohProbeReport {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        handle.spawn(async move {
            let report = probe_bootstrap_doh_async().await;
            let _ = tx.send(report);
        });
        rx.recv_timeout(Duration::from_millis(2400))
            .unwrap_or_default()
    } else if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        rt.block_on(probe_bootstrap_doh_async())
    } else {
        DohProbeReport::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_dns_reply(rcode: u8, ip: Option<[u8; 4]>) -> Vec<u8> {
        let mut pkt = build_dns_a_query("cp.cloudflare.com");
        pkt[2] = 0x81; // QR=1, RD=1
        pkt[3] = 0x80 | (rcode & 0x0F);
        if let Some(octs) = ip {
            pkt[7] = 1; // ANCOUNT=1
            pkt.extend_from_slice(&[0xC0, 0x0C]); // Name pointer
            pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
            pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // TTL 60
            pkt.extend_from_slice(&[0x00, 0x04]); // RDLENGTH 4
            pkt.extend_from_slice(&octs);
        }
        pkt
    }

    #[test]
    fn rejects_sinkhole_and_accepts_public_dns_answers() {
        assert!(has_valid_public_ipv4_answer(&fake_dns_reply(
            0,
            Some([104, 16, 132, 229])
        )));
        assert!(!has_valid_public_ipv4_answer(&fake_dns_reply(
            0,
            Some([127, 0, 0, 1])
        )));
        assert!(!has_valid_public_ipv4_answer(&fake_dns_reply(
            0,
            Some([100, 64, 0, 1])
        )));
        assert!(!has_valid_public_ipv4_answer(&fake_dns_reply(
            0,
            Some([10, 10, 10, 10])
        )));
        assert!(!has_valid_public_ipv4_answer(&fake_dns_reply(
            3,
            Some([104, 16, 132, 229])
        )));
    }

    #[test]
    fn orders_working_foreign_before_russian_and_failed_last() {
        let report = order_doh_probe_items(vec![
            DohProbeItem {
                label: "yandex",
                ip: "77.88.8.8",
                is_russian: true,
                ok: true,
                rtt_ms: Some(15),
                note: "15ms".into(),
            },
            DohProbeItem {
                label: "google",
                ip: "8.8.8.8",
                is_russian: false,
                ok: true,
                rtt_ms: Some(80),
                note: "80ms".into(),
            },
            DohProbeItem {
                label: "cf",
                ip: "1.1.1.1",
                is_russian: false,
                ok: false,
                rtt_ms: None,
                note: "timeout".into(),
            },
            DohProbeItem {
                label: "quad9",
                ip: "9.9.9.9",
                is_russian: false,
                ok: true,
                rtt_ms: Some(55),
                note: "55ms".into(),
            },
        ]);
        assert_eq!(
            report.working_xray_urls,
            vec![
                "https+local://9.9.9.9/dns-query",
                "https+local://8.8.8.8/dns-query",
                "https+local://77.88.8.8/dns-query",
            ]
        );
        assert_eq!(
            report.failed_xray_urls,
            vec!["https+local://1.1.1.1/dns-query"]
        );
        assert_eq!(report.best_bootstrap_ip.as_deref(), Some("9.9.9.9"));
    }

    #[cfg(windows)]
    #[test]
    fn http1_decoder_handles_content_length_and_chunked_early_stop() {
        let cl_partial = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab";
        assert!(!http1_response_complete(cl_partial));
        assert!(decode_http1_body(cl_partial).is_none());

        let cl_full = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd";
        assert!(http1_response_complete(cl_full));
        assert_eq!(decode_http1_body(cl_full), Some((200, b"abcd".to_vec())));

        let chunked_partial = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n";
        assert!(!http1_response_complete(chunked_partial));
        assert!(decode_http1_body(chunked_partial).is_none());

        let chunked_full = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n";
        assert!(http1_response_complete(chunked_full));
        assert_eq!(decode_http1_body(chunked_full), Some((200, b"abcd".to_vec())));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "live network check for IP_UNICAST_IF DoH probe"]
    fn live_windows_nic_bound_doh_probe() {
        let nic = crate::win_net::detect_physical_nic().expect("detect physical nic");
        let report = probe_bootstrap_doh_blocking();
        eprintln!(
            "NIC='{}' if={} -> summary='{}' best={:?} working={:?}",
            nic.alias, nic.interface_index, report.summary, report.best_bootstrap_ip, report.working_xray_urls
        );
        assert!(
            !report.working_xray_urls.is_empty(),
            "expected at least one reachable DoH endpoint over physical NIC, got: {}",
            report.summary
        );
    }
}
