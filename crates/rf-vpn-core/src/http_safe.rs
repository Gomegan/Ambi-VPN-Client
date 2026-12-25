use crate::models::LocalProxyAuth;
use futures_util::StreamExt;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use url::Url;

/// Custom DNS resolver for direct outbound `reqwest` clients that blocks DNS rebinding to
/// loopback, RFC1918 private, CGNAT, link-local, ULA, or IPv4-mapped non-public addresses.
#[derive(Debug, Default, Clone)]
pub struct PublicIpOnlyResolver;

impl Resolve for PublicIpOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let cleaned = host.trim_matches(|c| c == '[' || c == ']');
            if is_forbidden_local_host(cleaned) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "blocked local or private host",
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            if let Ok(ip) = cleaned.parse::<IpAddr>() {
                if !is_public_routable_ip(ip) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "blocked non-public IP address",
                    )) as Box<dyn std::error::Error + Send + Sync>);
                }
                let addrs: Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
                return Ok(addrs);
            }
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((cleaned, 0))
                .await?
                .filter(|sa| is_public_routable_ip(sa.ip()))
                .collect();
            if resolved.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "DNS resolved to no public routable IP",
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

/// Builds a `reqwest::Proxy` targeting Ambi's authenticated loopback `mixed-in` SOCKS5h endpoint.
pub fn build_local_socks_proxy(auth: &LocalProxyAuth) -> Result<reqwest::Proxy, String> {
    if auth.port == 0 || auth.username.is_empty() || auth.password.is_empty() {
        return Err("Локальный прокси не настроен".to_string());
    }
    let url = format!(
        "socks5h://{}:{}@127.0.0.1:{}",
        auth.username, auth.password, auth.port
    );
    reqwest::Proxy::all(url).map_err(|_| "Ошибка настройки локального прокси".to_string())
}

/// Returns `true` only if `ip` is a globally routable public IP address
/// (rejecting loopback, RFC1918 private, CGNAT `100.64/10`, link-local, ULA, multicast, broadcast).
pub fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_routable_ipv4(v4),
        IpAddr::V6(v6) => is_public_routable_ipv6(v6),
    }
}

pub fn is_public_routable_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    if v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_unspecified()
        || v4.is_documentation()
    {
        return false;
    }
    // CGNAT 100.64.0.0/10
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return false;
    }
    // 0.0.0.0/8 ("this network") & 240.0.0.0/4 (reserved) & 192.0.0.0/24 & 198.18.0.0/15
    if o[0] == 0
        || o[0] >= 240
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
    {
        return false;
    }
    true
}

pub fn is_public_routable_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_public_routable_ipv4(mapped);
    }
    let segs = v6.segments();
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    // Unique local fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local unicast fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Deprecated IPv4-compatible ::/96
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return false;
    }
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48 (embed arbitrary IPv4)
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && (segs[2] == 0x0001 || segs[2..6] == [0, 0, 0, 0])
    {
        return false;
    }
    // 6to4 2002::/16 (embeds arbitrary IPv4)
    if segs[0] == 0x2002 {
        return false;
    }
    // Teredo 2001:0000::/32
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return false;
    }
    // Benchmarking 2001:2::/48
    if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000 {
        return false;
    }
    // Discard-only 100::/64
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return false;
    }
    // Documentation 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    true
}

pub fn is_forbidden_local_host(host: &str) -> bool {
    let cleaned = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cleaned.is_empty()
        || cleaned == "localhost"
        || cleaned.ends_with(".localhost")
        || cleaned.ends_with(".local")
    {
        return true;
    }
    if let Ok(ip) = cleaned.parse::<IpAddr>() {
        return !is_public_routable_ip(ip);
    }
    false
}

/// Validates a target/redirect URL for safe outbound HTTP(S) fetching.
pub fn validate_outbound_http_url(
    url: &Url,
    allow_http: bool,
    allowed_hosts: Option<&[&str]>,
) -> Result<(), String> {
    let scheme = url.scheme();
    if scheme != "https" && !(allow_http && scheme == "http") {
        return Err("Разрешены только защищённые HTTPS-адреса".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("URL не должен содержать учётные данные".to_string());
    }
    if let Some(port) = url.port() {
        let standard = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
        if !standard && allowed_hosts.is_some() {
            return Err(format!("Нестандартный порт в URL ({port}) запрещён"));
        }
    }
    let Some(host) = url.host_str() else {
        return Err("В URL отсутствует имя хоста".to_string());
    };
    if is_forbidden_local_host(host) {
        return Err("Локальные и приватные адреса запрещены".to_string());
    }
    if let Some(allow) = allowed_hosts {
        let host_low = host.to_ascii_lowercase();
        if !allow.iter().any(|h| *h == host_low) {
            return Err("Домен не входит в список доверенных".to_string());
        }
    }
    Ok(())
}

/// Builds a `reqwest::redirect::Policy` that prevents HTTPS->HTTP downgrade,
/// SSRF to loopback/private/CGNAT hosts, userinfo injection, and off-allowlist redirects.
pub fn safe_redirect_policy(
    max_hops: usize,
    allow_http: bool,
    allowed_hosts: Option<&'static [&'static str]>,
) -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= max_hops {
            return attempt.error("Слишком много перенаправлений");
        }
        let next = attempt.url();
        // Never allow HTTPS -> HTTP downgrade on any redirect chain
        if attempt.previous().iter().any(|u| u.scheme() == "https") && next.scheme() != "https" {
            return attempt.error("Запрещён переход с HTTPS на незащищённый HTTP");
        }
        if let Err(msg) = validate_outbound_http_url(next, allow_http, allowed_hosts) {
            return attempt.error(msg);
        }
        attempt.follow()
    })
}

/// Streams a `reqwest::Response` up to `max_bytes`, protecting against uncompressed/gzip memory bombs.
pub async fn read_response_bytes_bounded(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(format!(
                "Ответ сервера превышает допустимый размер ({} МБ)",
                max_bytes / (1024 * 1024)
            ));
        }
    }
    let mut out = Vec::with_capacity(
        resp.content_length()
            .map(|c| (c as usize).min(max_bytes).min(256 * 1024))
            .unwrap_or(8192),
    );
    let mut stream = resp.bytes_stream();
    while let Some(item) = stream.next().await {
        let chunk = item.map_err(|e| sanitize_reqwest_error(&e))?;
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "Ответ сервера превысил допустимый лимит ({} МБ)",
                max_bytes / (1024 * 1024)
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub async fn read_response_text_bounded(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<String, String> {
    let bytes = read_response_bytes_bounded(resp, max_bytes).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Produces a concise, user-safe Russian network error without leaking raw URLs/tokens.
pub fn sanitize_reqwest_error(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        return "Превышено время ожидания ответа сервера".to_string();
    }
    if e.is_connect() {
        return "Не удалось установить соединение с сервером".to_string();
    }
    if e.is_redirect() {
        return "Перенаправление отклонено политикой безопасности".to_string();
    }
    if let Some(status) = e.status() {
        return format!("Сервер вернул ошибку HTTP {}", status.as_u16());
    }
    if e.is_decode() || e.is_body() {
        return "Ошибка чтения ответа сервера".to_string();
    }
    "Сетевая ошибка при обращении к серверу".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_private_loopback_cgnat_and_mapped_ipv6() {
        assert!(!is_public_routable_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_routable_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_public_routable_ip("172.16.5.1".parse().unwrap()));
        assert!(!is_public_routable_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_public_routable_ip("100.64.1.2".parse().unwrap()));
        assert!(!is_public_routable_ip("169.254.169.254".parse().unwrap()));
        assert!(!is_public_routable_ip("::1".parse().unwrap()));
        assert!(!is_public_routable_ip("fe80::1".parse().unwrap()));
        assert!(!is_public_routable_ip("fc00::1".parse().unwrap()));
        assert!(!is_public_routable_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_public_routable_ip("64:ff9b::127.0.0.1".parse().unwrap()));
        assert!(!is_public_routable_ip("64:ff9b:1::10.0.0.1".parse().unwrap()));
        assert!(!is_public_routable_ip("2002:7f00:0001::1".parse().unwrap()));
        assert!(!is_public_routable_ip("2001:0000:4136:e378::1".parse().unwrap()));
        assert!(!is_public_routable_ip("100::1".parse().unwrap()));
        assert!(!is_public_routable_ip("::127.0.0.1".parse().unwrap()));
        assert!(is_public_routable_ip("1.1.1.1".parse().unwrap()));
        assert!(is_public_routable_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn outbound_url_validation_enforces_scheme_host_and_userinfo() {
        let ok = Url::parse("https://github.com/Gomegan/Ambi-VPN-Client").unwrap();
        assert!(validate_outbound_http_url(&ok, false, Some(&["github.com"])).is_ok());

        let http = Url::parse("http://github.com/Gomegan/Ambi-VPN-Client").unwrap();
        assert!(validate_outbound_http_url(&http, false, None).is_err());

        let local = Url::parse("https://127.0.0.1/secret").unwrap();
        assert!(validate_outbound_http_url(&local, false, None).is_err());

        let userinfo = Url::parse("https://user:pass@github.com/x").unwrap();
        assert!(validate_outbound_http_url(&userinfo, false, Some(&["github.com"])).is_err());
    }

    #[test]
    fn builds_authenticated_local_socks_proxy_and_rejects_incomplete() {
        let valid = LocalProxyAuth {
            port: 17808,
            username: "u123456789".into(),
            password: "AbCdEf1234567890".into(),
        };
        assert!(build_local_socks_proxy(&valid).is_ok());

        let zero_port = LocalProxyAuth { port: 0, ..valid.clone() };
        assert!(build_local_socks_proxy(&zero_port).is_err());

        let empty_pass = LocalProxyAuth {
            password: String::new(),
            ..valid
        };
        assert!(build_local_socks_proxy(&empty_pass).is_err());
    }
}
