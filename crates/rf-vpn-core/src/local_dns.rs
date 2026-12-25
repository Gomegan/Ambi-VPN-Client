use crate::doh_probe::is_sinkhole_ipv4;
use crate::win_net::bind_ipv4_socket_to_if_index;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_CACHE_ENTRIES: usize = 512;
const HEDGE_DELAY_MS: u64 = 450;
const QUERY_TOTAL_TIMEOUT_MS: u64 = 2_200;
const STALE_MAX_AGE_SECS: u64 = 600;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DnsCacheKey {
    qname: String,
    qtype: u16,
    qclass: u16,
}

#[derive(Debug, Clone)]
struct CachedDnsEntry {
    wire: Vec<u8>,
    expires_at: Instant,
    stale_until: Instant,
}

/// Resilient multi-upstream local UDP DNS forwarder for Windows (`dns-direct`).
/// Binds to `127.0.0.1:<ephemeral_port>` and forwards queries directly out the physical NIC
/// (`IP_UNICAST_IF`) with 450 ms hedged failover across `[user_direct_dns, backup_yandex, nic_dns...]`,
/// sinkhole filtering, and serve-stale caching so transient single-resolver blips never break `.ru` DNS.
pub struct LocalDirectDnsServer {
    pub port: u16,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl LocalDirectDnsServer {
    pub fn start(
        direct_dns_ip: &str,
        phys_if_index: Option<u32>,
        extra_nic_dns: &[String],
        external_stop: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let upstreams = build_direct_dns_upstreams(direct_dns_ip, extra_nic_dns);
        Self::start_with_upstreams(upstreams, phys_if_index, external_stop)
    }

    pub fn start_with_upstreams(
        upstreams: Vec<SocketAddrV4>,
        phys_if_index: Option<u32>,
        external_stop: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        if upstreams.is_empty() {
            return Err("Список апстримов локального DNS пуст".to_string());
        }
        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0")
            .map_err(|e| format!("Не удалось открыть локальный UDP DNS порт: {e}"))?;
        let port = std_sock
            .local_addr()
            .map_err(|e| format!("local_addr error: {e}"))?
            .port();
        std_sock
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking error: {e}"))?;

        let local_stop = Arc::new(AtomicBool::new(false));
        let stop_inner = Arc::clone(&local_stop);
        let handle = std::thread::Builder::new()
            .name("ambi-local-dns".to_string())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(run_dns_loop(
                    std_sock,
                    upstreams,
                    phys_if_index,
                    stop_inner,
                    external_stop,
                ));
            })
            .map_err(|e| format!("Не удалось запустить поток локального DNS: {e}"))?;

        Ok(Self {
            port,
            stop: local_stop,
            join: Some(handle),
        })
    }

    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Drop for LocalDirectDnsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

pub fn build_direct_dns_upstreams(direct_dns_ip: &str, extra_nic_dns: &[String]) -> Vec<SocketAddrV4> {
    let mut out = Vec::new();
    let mut push_ip = |raw: &str, allow_loopback: bool| -> bool {
        let Ok(ip) = raw.trim().parse::<Ipv4Addr>() else {
            return false;
        };
        if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
            return false;
        }
        if !allow_loopback && ip.is_loopback() {
            return false;
        }
        let addr = SocketAddrV4::new(ip, 53);
        if !out.contains(&addr) {
            out.push(addr);
            return true;
        }
        false
    };

    push_ip(direct_dns_ip, true);
    if direct_dns_ip.trim() == "77.88.8.8" {
        push_ip("77.88.8.1", false);
    } else {
        push_ip("77.88.8.8", false);
    }
    let mut added_nic = 0usize;
    for raw in extra_nic_dns {
        if added_nic >= 2 {
            break;
        }
        if push_ip(raw, false) {
            added_nic += 1;
        }
    }
    if out.is_empty() {
        out.push(SocketAddrV4::new(Ipv4Addr::new(77, 88, 8, 8), 53));
        out.push(SocketAddrV4::new(Ipv4Addr::new(77, 88, 8, 1), 53));
    }
    out
}

async fn run_dns_loop(
    std_sock: std::net::UdpSocket,
    upstreams: Vec<SocketAddrV4>,
    phys_if_index: Option<u32>,
    local_stop: Arc<AtomicBool>,
    external_stop: Arc<AtomicBool>,
) {
    let Ok(sock) = tokio::net::UdpSocket::from_std(std_sock) else {
        return;
    };
    let sock = Arc::new(sock);
    let upstreams = Arc::new(upstreams);
    let cache: Arc<Mutex<HashMap<DnsCacheKey, CachedDnsEntry>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let semaphore = Arc::new(tokio::sync::Semaphore::new(64));
    let mut buf = vec![0u8; 4096];

    while !local_stop.load(Ordering::Relaxed) && !external_stop.load(Ordering::Relaxed) {
        let recv = tokio::time::timeout(Duration::from_millis(250), sock.recv_from(&mut buf)).await;
        let Ok(Ok((n, peer))) = recv else {
            continue;
        };
        if !(12..=2048).contains(&n) {
            continue;
        }
        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
            continue;
        };
        let query = buf[..n].to_vec();
        let sock_c = Arc::clone(&sock);
        let up_c = Arc::clone(&upstreams);
        let cache_c = Arc::clone(&cache);
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(reply) = handle_dns_query(&query, &up_c, phys_if_index, &cache_c).await {
                let _ = sock_c.send_to(&reply, peer).await;
            }
        });
    }
}

async fn handle_dns_query(
    query: &[u8],
    upstreams: &[SocketAddrV4],
    phys_if_index: Option<u32>,
    cache: &Mutex<HashMap<DnsCacheKey, CachedDnsEntry>>,
) -> Option<Vec<u8>> {
    let key = parse_question_key(query);
    let now = Instant::now();
    let mut stale_fallback: Option<Vec<u8>> = None;

    if let Some(ref k) = key {
        if let Ok(guard) = cache.lock() {
            if let Some(entry) = guard.get(k) {
                if now < entry.expires_at {
                    return Some(patch_tx_id(&entry.wire, query[0], query[1]));
                }
                if now < entry.stale_until {
                    stale_fallback = Some(patch_tx_id(&entry.wire, query[0], query[1]));
                }
            }
        }
    }

    let check_sinkhole = key
        .as_ref()
        .is_some_and(|k| is_public_fqdn(&k.qname) && (k.qtype == 1 || k.qtype == 28));

    if let Some(resp) = query_upstreams_hedged(query, upstreams, phys_if_index, check_sinkhole).await
    {
        if let Some(k) = key {
            let rcode = resp[3] & 0x0F;
            let ancount = u16::from_be_bytes([resp[6], resp[7]]);
            if rcode == 0 && ancount > 0 {
                let ttl_secs = extract_min_ttl(&resp).unwrap_or(60).clamp(15, 300);
                if let Ok(mut guard) = cache.lock() {
                    if guard.len() >= MAX_CACHE_ENTRIES {
                        guard.retain(|_, v| now < v.stale_until);
                        if guard.len() >= MAX_CACHE_ENTRIES {
                            guard.clear();
                        }
                    }
                    guard.insert(
                        k,
                        CachedDnsEntry {
                            wire: resp.clone(),
                            expires_at: now + Duration::from_secs(ttl_secs),
                            stale_until: now + Duration::from_secs(STALE_MAX_AGE_SECS),
                        },
                    );
                }
            }
        }
        return Some(resp);
    }

    stale_fallback
}

async fn query_upstreams_hedged(
    query: &[u8],
    upstreams: &[SocketAddrV4],
    phys_if_index: Option<u32>,
    check_sinkhole: bool,
) -> Option<Vec<u8>> {
    if upstreams.is_empty() {
        return None;
    }
    let query_arc = Arc::new(query.to_vec());
    let mut set = tokio::task::JoinSet::new();

    // Always query primary upstream immediately.
    {
        let q = Arc::clone(&query_arc);
        let addr = upstreams[0];
        set.spawn(async move {
            query_single_udp_upstream(&q, addr, phys_if_index, check_sinkhole).await
        });
    }

    let deadline = tokio::time::Instant::now() + Duration::from_millis(QUERY_TOTAL_TIMEOUT_MS);
    let mut hedged = false;
    let mut fallback_nx: Option<Vec<u8>> = None;

    // Wait up to HEDGE_DELAY_MS for primary; if it fails fast or is slow, fan out to backups.
    let hedge_until = tokio::time::Instant::now() + Duration::from_millis(HEDGE_DELAY_MS);
    match tokio::time::timeout_at(hedge_until, set.join_next()).await {
        Ok(Some(Ok(Some((resp, is_authoritative_ok))))) => {
            if is_authoritative_ok {
                set.abort_all();
                return Some(resp);
            }
            fallback_nx = Some(resp);
        }
        Ok(Some(_)) => {}
        Ok(None) | Err(_) => {}
    }

    if upstreams.len() > 1 {
        hedged = true;
        for &addr in &upstreams[1..] {
            let q = Arc::clone(&query_arc);
            set.spawn(async move {
                query_single_udp_upstream(&q, addr, phys_if_index, check_sinkhole).await
            });
        }
    }

    let _ = hedged;
    while tokio::time::Instant::now() < deadline {
        let next = tokio::time::timeout_at(deadline, set.join_next()).await;
        match next {
            Ok(Some(Ok(Some((resp, is_authoritative_ok))))) => {
                if is_authoritative_ok {
                    set.abort_all();
                    return Some(resp);
                }
                if fallback_nx.is_none() {
                    fallback_nx = Some(resp);
                }
            }
            Ok(Some(_)) => continue,
            Ok(None) | Err(_) => break,
        }
    }
    set.abort_all();
    fallback_nx
}

async fn query_single_udp_upstream(
    query: &[u8],
    upstream: SocketAddrV4,
    phys_if_index: Option<u32>,
    check_sinkhole: bool,
) -> Option<(Vec<u8>, bool)> {
    let std_sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    if !upstream.ip().is_loopback() {
        if let Some(idx) = phys_if_index.filter(|&i| i > 0) {
            let _ = bind_ipv4_socket_to_if_index(std_sock.as_raw_socket(), idx);
        }
    }
    std_sock.set_nonblocking(true).ok()?;
    let sock = tokio::net::UdpSocket::from_std(std_sock).ok()?;
    sock.connect(SocketAddr::V4(upstream)).await.ok()?;
    sock.send(query).await.ok()?;

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_millis(1_800), sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n < 12 || buf[0] != query[0] || buf[1] != query[1] {
        return None;
    }
    let resp = buf[..n].to_vec();
    let rcode = resp[3] & 0x0F;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);

    if rcode == 0 && ancount > 0 && check_sinkhole && is_all_sinkhole_a_reply(&resp) {
        return None;
    }
    if rcode == 0 && ancount > 0 {
        return Some((resp, true));
    }
    if rcode == 0 || rcode == 3 {
        // Valid NODATA or NXDOMAIN: keep as fallback if no other server returns an answer.
        return Some((resp, !check_sinkhole));
    }
    None
}

fn patch_tx_id(wire: &[u8], id0: u8, id1: u8) -> Vec<u8> {
    let mut out = wire.to_vec();
    if out.len() >= 2 {
        out[0] = id0;
        out[1] = id1;
    }
    out
}

fn skip_dns_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    for _ in 0..32 {
        let len = *pkt.get(off)? as usize;
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (off + 1 < pkt.len()).then_some(off + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        off = off.checked_add(1 + len)?;
    }
    None
}

fn parse_question_key(pkt: &[u8]) -> Option<DnsCacheKey> {
    if pkt.len() < 12 || u16::from_be_bytes([pkt[4], pkt[5]]) != 1 {
        return None;
    }
    let mut off = 12usize;
    let mut labels = Vec::new();
    for _ in 0..64 {
        let len = *pkt.get(off)? as usize;
        if len == 0 {
            off += 1;
            break;
        }
        if (len & 0xC0) != 0 || off + 1 + len > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[off + 1..off + 1 + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        off += 1 + len;
    }
    if off + 4 > pkt.len() || labels.is_empty() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    let qclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
    Some(DnsCacheKey {
        qname: labels.join("."),
        qtype,
        qclass,
    })
}

fn is_public_fqdn(qname: &str) -> bool {
    let low = qname.trim_end_matches('.');
    if !low.contains('.') {
        return false;
    }
    !matches!(
        low.rsplit('.').next(),
        Some("local" | "lan" | "home" | "arpa" | "localhost" | "internal" | "localdomain")
    )
}

fn is_all_sinkhole_a_reply(pkt: &[u8]) -> bool {
    if pkt.len() < 12 {
        return false;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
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
    let mut seen_a = 0usize;
    let mut sink_a = 0usize;
    for _ in 0..an {
        let Some(next) = skip_dns_name(pkt, off) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rr_type = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rr_class = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let rd_len = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_off = next + 10;
        if rdata_off + rd_len > pkt.len() {
            break;
        }
        if rr_type == 1 && rr_class == 1 && rd_len == 4 {
            seen_a += 1;
            let ip = Ipv4Addr::new(
                pkt[rdata_off],
                pkt[rdata_off + 1],
                pkt[rdata_off + 2],
                pkt[rdata_off + 3],
            );
            if is_sinkhole_ipv4(ip) {
                sink_a += 1;
            }
        }
        off = rdata_off + rd_len;
    }
    seen_a > 0 && sink_a == seen_a
}

fn extract_min_ttl(pkt: &[u8]) -> Option<u64> {
    if pkt.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        let next = skip_dns_name(pkt, off)?;
        if next + 4 > pkt.len() {
            return None;
        }
        off = next + 4;
    }
    let mut min_ttl: Option<u64> = None;
    for _ in 0..an {
        let next = skip_dns_name(pkt, off)?;
        if next + 10 > pkt.len() {
            break;
        }
        let ttl = u32::from_be_bytes([pkt[next + 4], pkt[next + 5], pkt[next + 6], pkt[next + 7]])
            as u64;
        let rd_len = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_off = next + 10;
        if rdata_off + rd_len > pkt.len() {
            break;
        }
        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
        off = rdata_off + rd_len;
    }
    min_ttl
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doh_probe::build_dns_a_query;

    fn make_a_reply(query: &[u8], ip: [u8; 4], ttl: u32) -> Vec<u8> {
        let mut resp = query.to_vec();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01;
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&ttl.to_be_bytes());
        resp.extend_from_slice(&[0x00, 0x04]);
        resp.extend_from_slice(&ip);
        resp
    }

    #[test]
    fn hedged_dns_fails_over_on_blackhole_and_sinkhole_and_serves_cache() {
        let up_stop = Arc::new(AtomicBool::new(false));
        let srv_stop = Arc::new(AtomicBool::new(false));
        // Primary upstream: returns sinkhole IP 127.0.0.1 for "ya.ru" and drops "vk.com".
        let prim_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let prim_port = prim_sock.local_addr().unwrap().port();
        prim_sock
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let stop_p = Arc::clone(&up_stop);
        let prim_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop_p.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = prim_sock.recv_from(&mut buf) {
                    if let Some(k) = parse_question_key(&buf[..n]) {
                        if k.qname == "ya.ru" {
                            let sink = make_a_reply(&buf[..n], [127, 0, 0, 1], 60);
                            let _ = prim_sock.send_to(&sink, peer);
                        }
                        // For "vk.com", intentionally blackhole (no reply).
                    }
                }
            }
        });

        // Backup upstream: returns real public IP 77.88.55.88 for any query.
        let bak_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bak_port = bak_sock.local_addr().unwrap().port();
        bak_sock
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let stop_b = Arc::clone(&up_stop);
        let bak_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop_b.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = bak_sock.recv_from(&mut buf) {
                    let ok = make_a_reply(&buf[..n], [77, 88, 55, 88], 60);
                    let _ = bak_sock.send_to(&ok, peer);
                }
            }
        });

        let srv = LocalDirectDnsServer::start_with_upstreams(
            vec![
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, prim_port),
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, bak_port),
            ],
            None,
            Arc::clone(&srv_stop),
        )
        .unwrap();

        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let srv_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, srv.port);

        // 1. Primary returns sinkhole -> must pick backup public IP 77.88.55.88.
        let mut q1 = build_dns_a_query("ya.ru");
        q1[0] = 0xAA;
        q1[1] = 0x01;
        client.send_to(&q1, srv_addr).unwrap();
        let mut r1 = [0u8; 2048];
        let n1 = client.recv(&mut r1).unwrap();
        assert_eq!(&r1[..2], &[0xAA, 0x01]);
        assert_eq!(&r1[n1 - 4..n1], &[77, 88, 55, 88]);

        // 2. Primary blackholes "vk.com" -> hedge kicks in after ~450ms and gets backup answer.
        let mut q2 = build_dns_a_query("vk.com");
        q2[0] = 0xBB;
        q2[1] = 0x02;
        client.send_to(&q2, srv_addr).unwrap();
        let mut r2 = [0u8; 2048];
        let n2 = client.recv(&mut r2).unwrap();
        assert_eq!(&r2[..2], &[0xBB, 0x02]);
        assert_eq!(&r2[n2 - 4..n2], &[77, 88, 55, 88]);

        // 3. Shut down BOTH upstreams -> cached query with a fresh tx_id must still resolve instantly.
        up_stop.store(true, Ordering::SeqCst);
        let _ = prim_thread.join();
        let _ = bak_thread.join();

        let mut q3 = build_dns_a_query("vk.com");
        q3[0] = 0xCC;
        q3[1] = 0x03;
        client.send_to(&q3, srv_addr).unwrap();
        let mut r3 = [0u8; 2048];
        let n3 = client.recv(&mut r3).unwrap();
        assert_eq!(&r3[..2], &[0xCC, 0x03]);
        assert_eq!(&r3[n3 - 4..n3], &[77, 88, 55, 88]);

        srv_stop.store(true, Ordering::SeqCst);
        drop(srv);

        let upstreams = build_direct_dns_upstreams(
            "77.88.8.8",
            &["127.0.0.1".into(), "192.168.1.1".into(), "77.88.8.8".into()],
        );
        assert_eq!(
            upstreams,
            vec![
                SocketAddrV4::new(Ipv4Addr::new(77, 88, 8, 8), 53),
                SocketAddrV4::new(Ipv4Addr::new(77, 88, 8, 1), 53),
                SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 1), 53),
            ]
        );
    }
}
