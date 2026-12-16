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

/// Runs a fast parallel DoH reachability probe directly over the physical network (`no_proxy()`)
/// bounded to ~1.8s total so Windows startup discovers working DoH endpoints and avoids multi-second
/// sequential timeouts on ISP-blocked resolvers.
pub async fn probe_bootstrap_doh_async() -> DohProbeReport {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_millis(1400))
        .timeout(Duration::from_millis(1800))
        .build()
    else {
        return DohProbeReport::default();
    };

    let query = build_dns_a_query("cp.cloudflare.com");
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
}
