use crate::doh_probe::{build_dns_a_query, is_sinkhole_ipv4};
use crate::win_net::bind_ipv4_socket_to_if_index;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_CACHE_ENTRIES: usize = 512;
const HEDGE_DELAY_MS: u64 = 450;
const QUERY_TOTAL_TIMEOUT_MS: u64 = 2_500;
const ATTEMPT_TIMEOUT_MS: u64 = 1_800;
const STALE_MAX_AGE_SECS: u64 = 600;
const DOT_POOL_MAX_IDLE_PER_HOST: usize = 4;
const DOT_POOL_MAX_IDLE_SECS: u64 = 25;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsUpstream {
    Udp(SocketAddrV4),
    Dot { addr: SocketAddrV4, sni: String },
    Doh { addr: SocketAddrV4, host: String },
}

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

type DotTlsStream = tokio_native_tls::TlsStream<tokio::net::TcpStream>;
type DotPoolKey = (SocketAddrV4, String);
type DotPool = Arc<tokio::sync::Mutex<HashMap<DotPoolKey, Vec<(DotTlsStream, Instant)>>>>;

/// Resilient multi-upstream local UDP DNS forwarder for Windows (`dns-direct`).
/// Binds to `127.0.0.1:<ephemeral_port>` and forwards queries directly out the physical NIC
/// (`IP_UNICAST_IF`) with 450 ms hedged failover, sinkhole filtering, and serve-stale caching.
///
/// In `TUN` mode (`strict_route: true`), `sing-box.exe` installs a Windows WFP rule blocking
/// outbound port 53 (`UDP:53`/`TCP:53`) for all external processes (including `rf-vpn-runner.exe`).
/// Therefore TUN mode uses encrypted DoT (`:853`, pooled keep-alive TLS) + DoH (`:443`) upstreams
/// over `IP_UNICAST_IF`, which bypass the WFP port-53 rule AND ISP DNS hijacking while preserving
/// Russian GeoDNS (Yandex `77.88.8.8:853` / `77.88.8.1:853` primary).
pub struct LocalDirectDnsServer {
    pub port: u16,
    pub mode_label: &'static str,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl LocalDirectDnsServer {
    /// Starts the local DNS forwarder with mode-aware upstreams:
    /// - `tun_strict_route == true`: uses encrypted DoT (`:853`) + DoH (`:443`) for known public
    ///   resolvers (e.g. `77.88.8.8`, `77.88.8.1`, `1.1.1.1`, `8.8.8.8`, `9.9.9.9`). Returns
    ///   `Ok(None)` when the user configured a custom plain-UDP IP so `sing-box.exe` queries it
    ///   directly (whitelisted in its own WFP rule).
    /// - `tun_strict_route == false` (`Proxy` mode): uses UDP:53 upstreams + DoH fallback.
    pub fn start_for_mode(
        direct_dns_ip: &str,
        phys_if_index: Option<u32>,
        extra_nic_dns: &[String],
        tun_strict_route: bool,
        external_stop: Arc<AtomicBool>,
    ) -> Result<Option<Self>, String> {
        let Some(upstreams) =
            build_direct_dns_upstreams_for_mode(direct_dns_ip, extra_nic_dns, tun_strict_route)
        else {
            return Ok(None);
        };
        let label = if tun_strict_route { "DoT/DoH" } else { "UDP+DoH" };
        Self::start_with_dns_upstreams(upstreams, label, phys_if_index, external_stop).map(Some)
    }

    pub fn start_with_upstreams(
        upstreams: Vec<SocketAddrV4>,
        phys_if_index: Option<u32>,
        external_stop: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let mapped = upstreams.into_iter().map(DnsUpstream::Udp).collect();
        Self::start_with_dns_upstreams(mapped, "UDP", phys_if_index, external_stop)
    }

    pub fn start_with_dns_upstreams(
        upstreams: Vec<DnsUpstream>,
        mode_label: &'static str,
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
            mode_label,
            stop: local_stop,
            join: Some(handle),
        })
    }

    /// Sends one lightweight warm-up query (`ya.ru`) through `127.0.0.1:<port>` before `sing-box`
    /// starts. Verifies DoT/DoH reachability on the current network and warms the primary TLS pool.
    pub fn probe_ready_blocking(&self, timeout: Duration) -> bool {
        let Ok(sock) = std::net::UdpSocket::bind("127.0.0.1:0") else {
            return false;
        };
        let _ = sock.set_read_timeout(Some(timeout));
        let q = build_dns_a_query("ya.ru");
        if sock
            .send_to(&q, SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.port))
            .is_err()
        {
            return false;
        }
        let mut buf = [0u8; 2048];
        match sock.recv(&mut buf) {
            Ok(n) if n >= 12 && buf[0] == q[0] && buf[1] == q[1] => (buf[3] & 0x0F) == 0,
            _ => false,
        }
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

fn known_encrypted_upstreams_for_ip(ip: Ipv4Addr) -> Vec<DnsUpstream> {
    match ip.octets() {
        [77, 88, 8, 8] => vec![DnsUpstream::Dot {
            addr: SocketAddrV4::new(ip, 853),
            sni: "common.dot.dns.yandex.net".to_string(),
        }],
        [77, 88, 8, 1] => vec![DnsUpstream::Dot {
            addr: SocketAddrV4::new(ip, 853),
            sni: "common.dot.dns.yandex.net".to_string(),
        }],
        [77, 88, 8, 88] | [77, 88, 8, 2] => vec![DnsUpstream::Dot {
            addr: SocketAddrV4::new(ip, 853),
            sni: "safe.dot.dns.yandex.net".to_string(),
        }],
        [77, 88, 8, 7] | [77, 88, 8, 3] => vec![DnsUpstream::Dot {
            addr: SocketAddrV4::new(ip, 853),
            sni: "family.dot.dns.yandex.net".to_string(),
        }],
        [1, 1, 1, 1] | [1, 0, 0, 1] => vec![
            DnsUpstream::Dot {
                addr: SocketAddrV4::new(ip, 853),
                sni: ip.to_string(),
            },
            DnsUpstream::Doh {
                addr: SocketAddrV4::new(ip, 443),
                host: ip.to_string(),
            },
        ],
        [8, 8, 8, 8] | [8, 8, 4, 4] => vec![
            DnsUpstream::Dot {
                addr: SocketAddrV4::new(ip, 853),
                sni: ip.to_string(),
            },
            DnsUpstream::Doh {
                addr: SocketAddrV4::new(ip, 443),
                host: ip.to_string(),
            },
        ],
        [9, 9, 9, 9] | [149, 112, 112, 112] => vec![DnsUpstream::Dot {
            addr: SocketAddrV4::new(ip, 853),
            sni: "dns.quad9.net".to_string(),
        }],
        _ => Vec::new(),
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

pub fn build_direct_dns_upstreams_for_mode(
    direct_dns_ip: &str,
    extra_nic_dns: &[String],
    tun_strict_route: bool,
) -> Option<Vec<DnsUpstream>> {
    if !tun_strict_route {
        let mut out: Vec<DnsUpstream> = build_direct_dns_upstreams(direct_dns_ip, extra_nic_dns)
            .into_iter()
            .map(DnsUpstream::Udp)
            .collect();
        out.push(DnsUpstream::Doh {
            addr: SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 443),
            host: "8.8.8.8".to_string(),
        });
        return Some(out);
    }

    let primary_ip: Ipv4Addr = if direct_dns_ip.trim().is_empty() {
        Ipv4Addr::new(77, 88, 8, 8)
    } else {
        direct_dns_ip.trim().parse().ok()?
    };
    let primary_enc = known_encrypted_upstreams_for_ip(primary_ip);
    if primary_enc.is_empty() {
        // Custom plain-UDP IP in TUN mode: let `sing-box.exe` query it natively (whitelisted in WFP).
        return None;
    }

    let mut out: Vec<DnsUpstream> = Vec::new();
    let mut push_unique = |u: DnsUpstream| {
        if !out.contains(&u) {
            out.push(u);
        }
    };

    for u in primary_enc {
        push_unique(u);
    }
    // Russian GeoDNS secondary Yandex DoT first so hedging stays inside RU CDNs whenever possible.
    if primary_ip == Ipv4Addr::new(77, 88, 8, 8) {
        for u in known_encrypted_upstreams_for_ip(Ipv4Addr::new(77, 88, 8, 1)) {
            push_unique(u);
        }
    } else {
        for u in known_encrypted_upstreams_for_ip(Ipv4Addr::new(77, 88, 8, 8)) {
            push_unique(u);
        }
    }
    // Port-443 DoH fallbacks guarantee direct DNS still works even if an ISP/Wi-Fi blocks TCP:853.
    push_unique(DnsUpstream::Doh {
        addr: SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 443),
        host: "8.8.8.8".to_string(),
    });
    push_unique(DnsUpstream::Doh {
        addr: SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443),
        host: "1.1.1.1".to_string(),
    });
    Some(out)
}

async fn run_dns_loop(
    std_sock: std::net::UdpSocket,
    upstreams: Vec<DnsUpstream>,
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
    let dot_pool: DotPool = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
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
        let pool_c = Arc::clone(&dot_pool);
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(reply) =
                handle_dns_query(&query, &up_c, phys_if_index, &cache_c, &pool_c).await
            {
                let _ = sock_c.send_to(&reply, peer).await;
            }
        });
    }
}

async fn handle_dns_query(
    query: &[u8],
    upstreams: &[DnsUpstream],
    phys_if_index: Option<u32>,
    cache: &Mutex<HashMap<DnsCacheKey, CachedDnsEntry>>,
    dot_pool: &DotPool,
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

    if let Some(resp) =
        query_upstreams_hedged(query, upstreams, phys_if_index, check_sinkhole, dot_pool).await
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
    upstreams: &[DnsUpstream],
    phys_if_index: Option<u32>,
    check_sinkhole: bool,
    dot_pool: &DotPool,
) -> Option<Vec<u8>> {
    if upstreams.is_empty() {
        return None;
    }
    let query_arc = Arc::new(query.to_vec());
    let mut set = tokio::task::JoinSet::new();

    {
        let q = Arc::clone(&query_arc);
        let up = upstreams[0].clone();
        let pool = Arc::clone(dot_pool);
        set.spawn(async move {
            query_single_upstream(&q, &up, phys_if_index, check_sinkhole, &pool).await
        });
    }

    let deadline = tokio::time::Instant::now() + Duration::from_millis(QUERY_TOTAL_TIMEOUT_MS);
    let mut fallback_nx: Option<Vec<u8>> = None;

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
        for up in &upstreams[1..] {
            let q = Arc::clone(&query_arc);
            let up_c = up.clone();
            let pool = Arc::clone(dot_pool);
            set.spawn(async move {
                query_single_upstream(&q, &up_c, phys_if_index, check_sinkhole, &pool).await
            });
        }
    }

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

fn validate_dns_reply(
    query: &[u8],
    resp: Vec<u8>,
    check_sinkhole: bool,
) -> Option<(Vec<u8>, bool)> {
    if resp.len() < 12 || resp[0] != query[0] || resp[1] != query[1] {
        return None;
    }
    let rcode = resp[3] & 0x0F;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);

    if rcode == 0 && ancount > 0 && check_sinkhole && is_all_sinkhole_a_reply(&resp) {
        return None;
    }
    if rcode == 0 && ancount > 0 {
        return Some((resp, true));
    }
    if rcode == 0 || rcode == 3 {
        return Some((resp, !check_sinkhole));
    }
    None
}

async fn query_single_upstream(
    query: &[u8],
    upstream: &DnsUpstream,
    phys_if_index: Option<u32>,
    check_sinkhole: bool,
    dot_pool: &DotPool,
) -> Option<(Vec<u8>, bool)> {
    let raw_resp = match upstream {
        DnsUpstream::Udp(addr) => query_udp_raw(query, *addr, phys_if_index).await?,
        DnsUpstream::Dot { addr, sni } => {
            query_dot_raw(query, *addr, sni, phys_if_index, dot_pool).await?
        }
        DnsUpstream::Doh { addr, host } => query_doh_raw(query, *addr, host, phys_if_index).await?,
    };
    validate_dns_reply(query, raw_resp, check_sinkhole)
}

async fn query_udp_raw(
    query: &[u8],
    upstream: SocketAddrV4,
    phys_if_index: Option<u32>,
) -> Option<Vec<u8>> {
    let sock_raw = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    if !upstream.ip().is_loopback() {
        if let Some(idx) = phys_if_index.filter(|&i| i > 0) {
            let _ = bind_ipv4_socket_to_if_index(sock_raw.as_raw_socket(), idx);
        }
    }
    let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    sock_raw.bind(&bind_addr.into()).ok()?;
    sock_raw.set_nonblocking(true).ok()?;
    let std_sock: std::net::UdpSocket = sock_raw.into();
    let sock = tokio::net::UdpSocket::from_std(std_sock).ok()?;
    sock.connect(SocketAddr::V4(upstream)).await.ok()?;
    sock.send(query).await.ok()?;

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_millis(ATTEMPT_TIMEOUT_MS), sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    buf.truncate(n);
    Some(buf)
}

async fn connect_tls_bound(
    addr: SocketAddrV4,
    sni: &str,
    phys_if_index: Option<u32>,
) -> Option<DotTlsStream> {
    let tcp_std = tokio::task::spawn_blocking(move || -> std::io::Result<std::net::TcpStream> {
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        if !addr.ip().is_loopback() {
            if let Some(idx) = phys_if_index.filter(|&i| i > 0) {
                bind_ipv4_socket_to_if_index(sock.as_raw_socket(), idx)?;
            }
        }
        let _ = sock.set_tcp_nodelay(true);
        sock.connect_timeout(&SocketAddr::V4(addr).into(), Duration::from_millis(1200))?;
        sock.set_nonblocking(true)?;
        Ok(sock.into())
    })
    .await
    .ok()?
    .ok()?;

    let stream = tokio::net::TcpStream::from_std(tcp_std).ok()?;
    let native_conn = native_tls::TlsConnector::new().ok()?;
    let connector = tokio_native_tls::TlsConnector::from(native_conn);
    connector.connect(sni, stream).await.ok()
}

async fn exchange_dot_on_stream(stream: &mut DotTlsStream, query: &[u8]) -> Option<Vec<u8>> {
    if query.len() > u16::MAX as usize {
        return None;
    }
    let len_be = (query.len() as u16).to_be_bytes();
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&len_be);
    frame.extend_from_slice(query);

    stream.write_all(&frame).await.ok()?;
    stream.flush().await.ok()?;

    let mut resp_len_buf = [0u8; 2];
    stream.read_exact(&mut resp_len_buf).await.ok()?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    if !(12..=4096).contains(&resp_len) {
        return None;
    }
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).await.ok()?;
    Some(resp)
}

async fn pop_dot_stream(pool: &DotPool, key: &DotPoolKey) -> Option<DotTlsStream> {
    let mut guard = pool.lock().await;
    let list = guard.get_mut(key)?;
    let now = Instant::now();
    while let Some((stream, last_used)) = list.pop() {
        if now.duration_since(last_used) < Duration::from_secs(DOT_POOL_MAX_IDLE_SECS) {
            return Some(stream);
        }
    }
    None
}

async fn push_dot_stream(pool: &DotPool, key: DotPoolKey, stream: DotTlsStream) {
    let mut guard = pool.lock().await;
    let list = guard.entry(key).or_default();
    let now = Instant::now();
    list.retain(|(_, ts)| now.duration_since(*ts) < Duration::from_secs(DOT_POOL_MAX_IDLE_SECS));
    if list.len() < DOT_POOL_MAX_IDLE_PER_HOST {
        list.push((stream, now));
    }
}

async fn query_dot_raw(
    query: &[u8],
    addr: SocketAddrV4,
    sni: &str,
    phys_if_index: Option<u32>,
    dot_pool: &DotPool,
) -> Option<Vec<u8>> {
    let key: DotPoolKey = (addr, sni.to_string());
    tokio::time::timeout(Duration::from_millis(ATTEMPT_TIMEOUT_MS), async {
        // Fast path: reuse a warm pooled TLS stream (~15-25ms RTT).
        if let Some(mut pooled) = pop_dot_stream(dot_pool, &key).await {
            if let Some(resp) = exchange_dot_on_stream(&mut pooled, query).await {
                push_dot_stream(dot_pool, key, pooled).await;
                return Some(resp);
            }
        }
        // Cold path / reconnect: dial fresh TLS stream bound to physical NIC.
        let mut fresh = connect_tls_bound(addr, sni, phys_if_index).await?;
        let resp = exchange_dot_on_stream(&mut fresh, query).await?;
        push_dot_stream(dot_pool, key, fresh).await;
        Some(resp)
    })
    .await
    .ok()?
}

async fn query_doh_raw(
    query: &[u8],
    addr: SocketAddrV4,
    host: &str,
    phys_if_index: Option<u32>,
) -> Option<Vec<u8>> {
    tokio::time::timeout(Duration::from_millis(ATTEMPT_TIMEOUT_MS), async {
        let mut tls = connect_tls_bound(addr, host, phys_if_index).await?;
        let head = format!(
            "POST /dns-query HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            query.len()
        );
        tls.write_all(head.as_bytes()).await.ok()?;
        tls.write_all(query).await.ok()?;
        tls.flush().await.ok()?;

        let mut raw = Vec::with_capacity(1024);
        let mut chunk = [0u8; 2048];
        while raw.len() < 16 * 1024 {
            match tls.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(16 * 1024 - raw.len());
                    raw.extend_from_slice(&chunk[..take]);
                    if let Some((status, body)) = try_decode_http1_dns(&raw) {
                        return if (200..300).contains(&status) {
                            Some(body)
                        } else {
                            None
                        };
                    }
                }
                Err(_) => break,
            }
        }
        let (status, body) = try_decode_http1_dns(&raw)?;
        if (200..300).contains(&status) {
            Some(body)
        } else {
            None
        }
    })
    .await
    .ok()?
}

fn try_decode_http1_dns(raw: &[u8]) -> Option<(u16, Vec<u8>)> {
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..sep]).ok()?;
    let status = head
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
            content_length = v.trim().parse::<usize>().ok();
        } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }
    let rest = &raw[sep + 4..];
    if is_chunked {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < rest.len() {
            let crlf = rest[pos..].windows(2).position(|w| w == b"\r\n")?;
            let size_str = std::str::from_utf8(&rest[pos..pos + crlf])
                .ok()?
                .split(';')
                .next()?
                .trim();
            let clen = usize::from_str_radix(size_str, 16).ok()?;
            pos += crlf + 2;
            if clen == 0 {
                return Some((status, out));
            }
            if pos + clen + 2 > rest.len() || out.len() + clen > 16 * 1024 {
                return None;
            }
            out.extend_from_slice(&rest[pos..pos + clen]);
            pos += clen + 2;
        }
        return None;
    }
    let cl = content_length?;
    if rest.len() < cl {
        return None;
    }
    Some((status, rest[..cl].to_vec()))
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
    let mut saw_a = false;
    let mut saw_public = false;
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
            saw_a = true;
            let ip = Ipv4Addr::new(
                pkt[rdata_off],
                pkt[rdata_off + 1],
                pkt[rdata_off + 2],
                pkt[rdata_off + 3],
            );
            if !is_sinkhole_ipv4(ip) {
                saw_public = true;
            }
        }
        off = rdata_off + rd_len;
    }
    saw_a && !saw_public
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
        if next + 10 + rd_len > pkt.len() {
            break;
        }
        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
        off = next + 10 + rd_len;
    }
    min_ttl
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_a_reply(query: &[u8], ip: [u8; 4], ttl: u32) -> Vec<u8> {
        let mut resp = query.to_vec();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0;
        resp[7] = 1;
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&ttl.to_be_bytes());
        resp.extend_from_slice(&[0x00, 0x04]);
        resp.extend_from_slice(&ip);
        resp
    }

    #[test]
    fn hedged_dns_fails_over_on_blackhole_and_sinkhole_and_serves_cache() {
        let srv_stop = Arc::new(AtomicBool::new(false));
        let up_stop = Arc::new(AtomicBool::new(false));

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
                    }
                }
            }
        });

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

        let mut q1 = build_dns_a_query("ya.ru");
        q1[0] = 0xAA;
        q1[1] = 0x01;
        client.send_to(&q1, srv_addr).unwrap();
        let mut r1 = [0u8; 2048];
        let n1 = client.recv(&mut r1).unwrap();
        assert_eq!(&r1[..2], &[0xAA, 0x01]);
        assert_eq!(&r1[n1 - 4..n1], &[77, 88, 55, 88]);

        let mut q2 = build_dns_a_query("vk.com");
        q2[0] = 0xBB;
        q2[1] = 0x02;
        client.send_to(&q2, srv_addr).unwrap();
        let mut r2 = [0u8; 2048];
        let n2 = client.recv(&mut r2).unwrap();
        assert_eq!(&r2[..2], &[0xBB, 0x02]);
        assert_eq!(&r2[n2 - 4..n2], &[77, 88, 55, 88]);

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

        let tun_yandex = build_direct_dns_upstreams_for_mode("77.88.8.8", &[], true).unwrap();
        assert!(matches!(
            &tun_yandex[0],
            DnsUpstream::Dot { addr, sni } if *addr == SocketAddrV4::new(Ipv4Addr::new(77, 88, 8, 8), 853) && sni == "common.dot.dns.yandex.net"
        ));
        assert!(tun_yandex.iter().any(|u| matches!(u, DnsUpstream::Doh { .. })));

        // Custom plain-UDP IP in TUN mode must return None so sing-box queries it natively.
        assert!(build_direct_dns_upstreams_for_mode("195.208.4.1", &[], true).is_none());

        // Proxy mode keeps UDP + DoH fallback even for custom IPs.
        let proxy_up = build_direct_dns_upstreams_for_mode("195.208.4.1", &[], false).unwrap();
        assert!(matches!(proxy_up[0], DnsUpstream::Udp(_)));
        assert!(proxy_up.iter().any(|u| matches!(u, DnsUpstream::Doh { .. })));
    }

    #[test]
    #[ignore = "live network check for DoT/DoH LocalDirectDnsServer under active strict_route TUN"]
    fn live_windows_local_dot_dns_under_active_tun() {
        let nic = crate::win_net::detect_physical_nic().expect("detect physical nic");
        let stop = Arc::new(AtomicBool::new(false));
        let srv = LocalDirectDnsServer::start_for_mode(
            "77.88.8.8",
            Some(nic.interface_index),
            &nic.dns_servers,
            true,
            Arc::clone(&stop),
        )
        .unwrap()
        .expect("TUN DoT/DoH server");

        let t0 = Instant::now();
        assert!(
            srv.probe_ready_blocking(Duration::from_secs(3)),
            "warm-up ya.ru DoT/DoH probe failed"
        );
        let cold_ms = t0.elapsed().as_millis();

        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, srv.port);

        // Fresh uncached domain over pooled warm TLS stream
        let t1 = Instant::now();
        let q = build_dns_a_query("dns.msftncsi.com");
        client.send_to(&q, addr).unwrap();
        let mut buf = [0u8; 2048];
        let n = client.recv(&mut buf).unwrap();
        let warm_ms = t1.elapsed().as_millis();
        assert!(n >= 12 && (buf[3] & 0x0F) == 0 && u16::from_be_bytes([buf[6], buf[7]]) > 0);
        eprintln!(
            "LIVE DoT/DoH LocalDirectDnsServer (if={}, mode={}): cold ya.ru={}ms, warm pooled dns.msftncsi.com={}ms ({}B)",
            nic.interface_index, srv.mode_label, cold_ms, warm_ms, n
        );
        stop.store(true, Ordering::SeqCst);
    }
}
