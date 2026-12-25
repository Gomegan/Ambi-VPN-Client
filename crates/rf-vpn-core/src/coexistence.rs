use crate::http_safe::{is_forbidden_local_host, is_public_routable_ip};
use crate::models::{AppMode, ControlInfo, Node, NodeBackend, NodeRole};
use crate::singbox_gen::random_hex;
use crate::win_util::{
    atomic_replace_file, check_ancestors_and_self_no_reparse, check_optional_path_no_reparse,
    query_process_image_path_handle, read_file_no_reparse_bounded,
};
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

pub const COEXISTENCE_SCHEMA_VERSION: u32 = 1;
pub const MAX_COEXISTENCE_ENDPOINTS: usize = 256;
pub const MAX_AMBI_MARKER_BYTES: u64 = 128 * 1024;
pub const MAX_KORDON_MARKER_BYTES: u64 = 32 * 1024;
pub const MAX_FUTURE_SKEW_SECS: u64 = 300;
pub const MAX_PID_CREATE_SKEW_SECS: u64 = 60;
const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_millis(2500);
const DNS_RESOLVE_CONCURRENCY: usize = 6;
const STILL_ACTIVE_EXIT_CODE: u32 = 259;
const WINDOWS_TO_UNIX_EPOCH_SECS: u64 = 11_644_473_600;

pub const TUN_INTERFACE_NAME: &str = "rfvpn-tun";
pub const TUN_IPV4_CIDR: &str = "172.19.10.1/30";
pub const TUN_IPV6_CIDR: &str = "fdfe:dcba:9876::1/126";
pub const TUN_DNS_IPV4: &str = "172.19.10.2";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CoexistenceEndpoint {
    pub ip: String,
    pub port: u16,
    pub proto: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AmbiCoexistenceMarker {
    pub version: u32,
    pub runner_pid: u32,
    pub ui_pid: Option<u32>,
    pub updated_at_unix: u64,
    pub mode: String,
    pub proxy_port: u16,
    pub tun_interface: Option<String>,
    pub tun_ipv4_cidr: Option<String>,
    pub tun_ipv6_cidr: Option<String>,
    pub dns_ipv4: Option<String>,
    pub server_ips: Vec<String>,
    pub server_endpoints: Vec<CoexistenceEndpoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KordonCoexistenceMarker {
    pub version: u32,
    pub pid: u32,
    pub updated_at_unix: u64,
    pub ifidx_isolated: bool,
    #[serde(default)]
    pub bound_nic_ifindex: Option<u32>,
    pub dns_paused: bool,
    #[serde(default)]
    pub exclude_server_ips_active: bool,
}

struct OwnedProcHandle(HANDLE);
impl Drop for OwnedProcHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn local_app_data_dir() -> Option<PathBuf> {
    let raw = std::env::var_os("LOCALAPPDATA")?;
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        Some(p)
    } else {
        None
    }
}

pub fn ambi_coexistence_marker_path() -> Option<PathBuf> {
    Some(local_app_data_dir()?.join("Ambi").join("coexistence.json"))
}

pub fn kordon_coexistence_marker_path() -> Option<PathBuf> {
    Some(local_app_data_dir()?.join("Kordon").join("coexistence.json"))
}

pub fn effective_mode_str(mode: AppMode, local_proxy_only: bool) -> &'static str {
    match mode {
        AppMode::Tun => "tun",
        AppMode::Proxy if local_proxy_only => "proxy_only",
        AppMode::Proxy => "sysproxy",
    }
}

fn node_transport_proto(node: &Node) -> &'static str {
    let proto = node.protocol.trim().to_ascii_lowercase();
    if matches!(
        proto.as_str(),
        "hysteria" | "hysteria2" | "hy2" | "tuic" | "wireguard" | "wg"
    ) {
        return "udp";
    }
    match &node.backend {
        NodeBackend::SingBox(v) => {
            if v.get("transport")
                .and_then(|t| t.get("type"))
                .and_then(|t| t.as_str())
                .is_some_and(|t| t.eq_ignore_ascii_case("quic"))
            {
                return "udp";
            }
        }
        NodeBackend::XrayJson { outbound } => {
            if outbound
                .get("streamSettings")
                .and_then(|s| s.get("network"))
                .and_then(|t| t.as_str())
                .is_some_and(|t| {
                    matches!(
                        t.to_ascii_lowercase().as_str(),
                        "kcp" | "mkcp" | "quic"
                    )
                })
            {
                return "udp";
            }
        }
    }
    "tcp"
}

fn clean_server_host(raw: &str) -> Option<String> {
    let host = raw
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.');
    if host.is_empty() {
        return None;
    }
    let low = host.to_ascii_lowercase();
    if is_forbidden_local_host(&low)
        || low.ends_with(".invalid")
        || low.ends_with(".localhost")
        || low.ends_with(".local")
    {
        return None;
    }
    Some(host.to_string())
}

fn finalize_endpoints(endpoints: BTreeSet<CoexistenceEndpoint>) -> (Vec<String>, Vec<CoexistenceEndpoint>) {
    let mut capped_endpoints = Vec::with_capacity(endpoints.len().min(MAX_COEXISTENCE_ENDPOINTS));
    let mut ips = BTreeSet::new();
    for ep in endpoints {
        if capped_endpoints.len() >= MAX_COEXISTENCE_ENDPOINTS {
            break;
        }
        if let Ok(ip) = ep.ip.parse::<IpAddr>() {
            if is_public_routable_ip(ip) {
                let norm = ip.to_string();
                if ips.len() < MAX_COEXISTENCE_ENDPOINTS || ips.contains(&norm) {
                    ips.insert(norm.clone());
                    capped_endpoints.push(CoexistenceEndpoint {
                        ip: norm,
                        port: ep.port,
                        proto: ep.proto,
                    });
                }
            }
        }
    }
    (ips.into_iter().collect(), capped_endpoints)
}

/// Immediately extracts only literal public routable IP endpoints from active non-Direct nodes
/// without performing any DNS lookups.
pub fn collect_literal_server_endpoints(nodes: &[Node]) -> (Vec<String>, Vec<CoexistenceEndpoint>) {
    let mut endpoints = BTreeSet::new();
    for node in nodes {
        if node.role == NodeRole::Direct || node.port == 0 {
            continue;
        }
        let Some(host) = clean_server_host(&node.server) else {
            continue;
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_public_routable_ip(ip) {
                endpoints.insert(CoexistenceEndpoint {
                    ip: ip.to_string(),
                    port: node.port,
                    proto: node_transport_proto(node).to_string(),
                });
            }
        }
    }
    finalize_endpoints(endpoints)
}

/// Resolves active non-Direct node hosts (literal IPs + FQDNs) with bounded concurrency and timeout,
/// strictly filtering results through `is_public_routable_ip` and capping at 256 entries.
pub async fn resolve_server_endpoints_async(nodes: &[Node]) -> (Vec<String>, Vec<CoexistenceEndpoint>) {
    let mut endpoints = BTreeSet::new();
    // Map lowercase hostname -> unique (port, is_udp) pairs referencing it so each FQDN is resolved once.
    let mut fqdn_targets: HashMap<String, BTreeSet<(u16, bool)>> = HashMap::new();

    for node in nodes {
        if node.role == NodeRole::Direct || node.port == 0 {
            continue;
        }
        let Some(host) = clean_server_host(&node.server) else {
            continue;
        };
        let proto = node_transport_proto(node);
        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_public_routable_ip(ip) {
                endpoints.insert(CoexistenceEndpoint {
                    ip: ip.to_string(),
                    port: node.port,
                    proto: proto.to_string(),
                });
            }
        } else {
            fqdn_targets
                .entry(host.to_ascii_lowercase())
                .or_default()
                .insert((node.port, proto == "udp"));
        }
    }

    let lookup_jobs: Vec<(String, BTreeSet<(u16, bool)>)> = fqdn_targets.into_iter().collect();
    let resolved_batches: Vec<Vec<CoexistenceEndpoint>> = stream::iter(lookup_jobs)
        .map(|(host, targets)| async move {
            let port_hint = targets.iter().next().map(|(p, _)| *p).unwrap_or(443);
            let res = tokio::time::timeout(
                DNS_RESOLVE_TIMEOUT,
                tokio::net::lookup_host((host.as_str(), port_hint)),
            )
            .await;
            let mut out = Vec::new();
            if let Ok(Ok(addrs)) = res {
                let unique_ips: BTreeSet<IpAddr> = addrs
                    .map(|sa| sa.ip())
                    .filter(|ip| is_public_routable_ip(*ip))
                    .collect();
                for ip in unique_ips {
                    let ip_str = ip.to_string();
                    for &(port, is_udp) in &targets {
                        out.push(CoexistenceEndpoint {
                            ip: ip_str.clone(),
                            port,
                            proto: if is_udp { "udp" } else { "tcp" }.to_string(),
                        });
                    }
                }
            }
            out
        })
        .buffer_unordered(DNS_RESOLVE_CONCURRENCY)
        .collect()
        .await;

    for batch in resolved_batches {
        for ep in batch {
            endpoints.insert(ep);
        }
    }

    finalize_endpoints(endpoints)
}

/// Synchronous wrapper for CLI `rf-vpn-runner.exe` (spawns an isolated current-thread Tokio runtime).
pub fn resolve_server_endpoints_sync(nodes: &[Node]) -> (Vec<String>, Vec<CoexistenceEndpoint>) {
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(resolve_server_endpoints_async(nodes)),
        Err(_) => collect_literal_server_endpoints(nodes),
    }
}

pub fn build_ambi_marker(
    ctrl: &ControlInfo,
    ui_pid: Option<u32>,
    server_ips: Vec<String>,
    server_endpoints: Vec<CoexistenceEndpoint>,
    tun_has_ipv6: bool,
) -> AmbiCoexistenceMarker {
    let is_tun = ctrl.mode == AppMode::Tun;
    AmbiCoexistenceMarker {
        version: COEXISTENCE_SCHEMA_VERSION,
        runner_pid: ctrl.pid,
        ui_pid,
        updated_at_unix: unix_now_secs(),
        mode: effective_mode_str(ctrl.mode, ctrl.local_proxy_only).to_string(),
        proxy_port: ctrl.mixed_port,
        tun_interface: is_tun.then(|| TUN_INTERFACE_NAME.to_string()),
        tun_ipv4_cidr: is_tun.then(|| TUN_IPV4_CIDR.to_string()),
        tun_ipv6_cidr: (is_tun && tun_has_ipv6).then(|| TUN_IPV6_CIDR.to_string()),
        dns_ipv4: is_tun.then(|| TUN_DNS_IPV4.to_string()),
        server_ips,
        server_endpoints,
    }
}

pub fn write_ambi_coexistence_marker(marker: &AmbiCoexistenceMarker) -> Result<(), String> {
    let Some(path) = ambi_coexistence_marker_path() else {
        return Err("Переменная LOCALAPPDATA не задана".to_string());
    };
    write_ambi_coexistence_marker_to(&path, marker)
}

pub fn write_ambi_coexistence_marker_to(
    path: &Path,
    marker: &AmbiCoexistenceMarker,
) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Некорректный путь coexistence.json".to_string())?;
    if !check_optional_path_no_reparse(parent)? {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Не удалось создать папку {}: {e}", parent.display()))?;
    }
    check_ancestors_and_self_no_reparse(parent)?;
    check_optional_path_no_reparse(path)?;

    let bytes = serde_json::to_vec_pretty(marker)
        .map_err(|e| format!("Ошибка сериализации coexistence.json: {e}"))?;
    let tmp_path = parent.join(format!(
        "coexistence.{}.{}.tmp",
        std::process::id(),
        random_hex(4)
    ));

    let write_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("Не удалось создать временный coexistence.json: {e}"))?;
        f.write_all(&bytes)
            .map_err(|e| format!("Не удалось записать временный coexistence.json: {e}"))?;
        f.flush()
            .map_err(|e| format!("Не удалось сбросить буфер coexistence.json: {e}"))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = atomic_replace_file(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

pub fn remove_ambi_coexistence_marker_if_owner(
    runner_pid: Option<u32>,
    ui_pid: Option<u32>,
) -> Result<bool, String> {
    let Some(path) = ambi_coexistence_marker_path() else {
        return Ok(false);
    };
    remove_ambi_coexistence_marker_if_owner_at(&path, runner_pid, ui_pid)
}

pub fn remove_ambi_coexistence_marker_if_owner_at(
    path: &Path,
    runner_pid: Option<u32>,
    ui_pid: Option<u32>,
) -> Result<bool, String> {
    if runner_pid.is_none() && ui_pid.is_none() {
        return Ok(false);
    }
    let Some(parent) = path.parent() else {
        return Ok(false);
    };
    if !check_optional_path_no_reparse(parent)? {
        return Ok(false);
    }
    check_ancestors_and_self_no_reparse(parent)?;
    if !check_optional_path_no_reparse(path)? {
        return Ok(false);
    }

    let bytes = read_file_no_reparse_bounded(path, MAX_AMBI_MARKER_BYTES)?;
    let Ok(marker) = serde_json::from_slice::<AmbiCoexistenceMarker>(&bytes) else {
        return Ok(false);
    };
    let owned_by_runner = runner_pid.is_some_and(|rp| rp > 0 && marker.runner_pid == rp);
    let owned_by_ui = ui_pid.is_some_and(|up| up > 0 && marker.ui_pid == Some(up));
    if !owned_by_runner && !owned_by_ui {
        return Ok(false);
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("Не удалось удалить coexistence.json: {e}")),
    }
}

fn filetime_to_unix_secs(ft: FILETIME) -> Option<u64> {
    let raw = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    if raw == 0 {
        return None;
    }
    let secs_since_1601 = raw / 10_000_000;
    secs_since_1601.checked_sub(WINDOWS_TO_UNIX_EPOCH_SECS)
}

fn image_basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Verifies a Windows process is alive, its image basename matches `expected_basename`
/// (case-insensitive), and its creation timestamp is `<= updated_at_unix + MAX_PID_CREATE_SKEW_SECS`
/// to prevent PID recycling spoofing. Returns the full image path on success.
/// Uses only `PROCESS_QUERY_LIMITED_INFORMATION` so an unelevated UI can inspect an elevated Kordon process.
fn verify_process_matches_with_path(
    pid: u32,
    expected_basename: &str,
    updated_at_unix: u64,
) -> Option<String> {
    if pid <= 4 {
        return None;
    }
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return None;
        };
        let guard = OwnedProcHandle(h);

        let mut exit_code = 0u32;
        if GetExitCodeProcess(guard.0, &mut exit_code).is_err()
            || exit_code != STILL_ACTIVE_EXIT_CODE
        {
            return None;
        }

        let img_path = query_process_image_path_handle(guard.0)?;
        if !image_basename(&img_path).eq_ignore_ascii_case(expected_basename) {
            return None;
        }

        let mut creation = FILETIME::default();
        let mut exit_ft = FILETIME::default();
        let mut kernel_ft = FILETIME::default();
        let mut user_ft = FILETIME::default();
        if GetProcessTimes(
            guard.0,
            &mut creation,
            &mut exit_ft,
            &mut kernel_ft,
            &mut user_ft,
        )
        .is_err()
        {
            return None;
        }
        let created_unix = filetime_to_unix_secs(creation)?;
        if created_unix <= updated_at_unix.saturating_add(MAX_PID_CREATE_SKEW_SECS) {
            Some(img_path)
        } else {
            None
        }
    }
}

#[cfg(test)]
fn verify_process_matches(pid: u32, expected_basename: &str, updated_at_unix: u64) -> bool {
    verify_process_matches_with_path(pid, expected_basename, updated_at_unix).is_some()
}

fn validate_kordon_marker_with<F>(
    marker: KordonCoexistenceMarker,
    now_unix: u64,
    verify_proc: F,
) -> Option<KordonCoexistenceMarker>
where
    F: FnOnce(u32, u64) -> bool,
{
    if marker.version != COEXISTENCE_SCHEMA_VERSION
        || !marker.ifidx_isolated
        || !marker.dns_paused
        || marker.pid <= 4
        || marker.updated_at_unix == 0
        || marker.updated_at_unix > now_unix.saturating_add(MAX_FUTURE_SKEW_SECS)
    {
        return None;
    }
    if !verify_proc(marker.pid, marker.updated_at_unix) {
        return None;
    }
    Some(marker)
}

pub fn read_verified_kordon_coexistence_from_with<F>(
    path: &Path,
    now_unix: u64,
    verify_proc: F,
) -> Option<KordonCoexistenceMarker>
where
    F: FnOnce(u32, u64) -> bool,
{
    let parent = path.parent()?;
    if !check_optional_path_no_reparse(parent).ok()? {
        return None;
    }
    check_ancestors_and_self_no_reparse(parent).ok()?;
    if !check_optional_path_no_reparse(path).ok()? {
        return None;
    }
    let bytes = read_file_no_reparse_bounded(path, MAX_KORDON_MARKER_BYTES).ok()?;
    let marker: KordonCoexistenceMarker = serde_json::from_slice(&bytes).ok()?;
    validate_kordon_marker_with(marker, now_unix, verify_proc)
}

/// Returns the verified Kordon coexistence marker along with Kordon's install directory
/// (derived from the verified `kordon.exe` process image path) so conflict detection can
/// scope `winws2.exe` suppression strictly to Kordon's own binaries.
pub fn read_verified_kordon_coexistence_with_dir() -> Option<(KordonCoexistenceMarker, Option<String>)> {
    let path = kordon_coexistence_marker_path()?;
    let mut kordon_dir: Option<String> = None;
    let marker = read_verified_kordon_coexistence_from_with(&path, unix_now_secs(), |pid, updated| {
        if let Some(img) = verify_process_matches_with_path(pid, "kordon.exe", updated) {
            kordon_dir = Path::new(&img)
                .parent()
                .map(|p| p.to_string_lossy().into_owned());
            true
        } else {
            false
        }
    })?;
    Some((marker, kordon_dir))
}

pub fn read_verified_kordon_coexistence() -> Option<KordonCoexistenceMarker> {
    read_verified_kordon_coexistence_with_dir().map(|(m, _)| m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::NodeBackend;
    use serde_json::json;

    fn sample_node(server: &str, port: u16, protocol: &str, role: NodeRole) -> Node {
        Node {
            id: format!("{server}:{port}:{protocol}"),
            key: format!("k-{server}"),
            tag: format!("t-{server}"),
            name: format!("n-{server}"),
            display_name: String::new(),
            country_code: "DE".to_string(),
            country_name_ru: "Германия".to_string(),
            subscription_id: "sub1".to_string(),
            subscription_name: "Sub".to_string(),
            is_reserve: false,
            server: server.to_string(),
            port,
            auto_role: role,
            role,
            protocol: protocol.to_string(),
            needs_xray_bridge: false,
            bridge_reason: None,
            insecure_tls: false,
            backend: NodeBackend::SingBox(json!({ "type": protocol })),
            fallback_xray_outbound: None,
        }
    }

    fn sample_control(mode: AppMode, local_proxy_only: bool) -> ControlInfo {
        ControlInfo {
            pid: 4242,
            port: 17900,
            token: "secret-token".to_string(),
            mixed_port: 17808,
            local_proxy_user: "secret-user".to_string(),
            local_proxy_password: "secret-pass".to_string(),
            sysproxy_port: Some(17809),
            test_socks_port: 17810,
            test_socks_password: "secret-test".to_string(),
            telemetry_socks_port: 17811,
            telemetry_socks_user: "tel-user".to_string(),
            telemetry_socks_password: "tel-pass".to_string(),
            clash_port: 17901,
            clash_secret: "secret-clash".to_string(),
            mode,
            local_proxy_only,
            route_policy: crate::models::RoutePolicy::VariantA,
            stack: Some(crate::models::TunStack::Gvisor),
            tun_mtu: Some(1400),
            force_tls_fragment: Some(false),
            allow_insecure_tls: Some(false),
            role_overrides_hash: None,
            direct_dns: Some("77.88.8.8".to_string()),
            elevated: false,
            has_xray_bridge: true,
            system_proxy_applied: mode == AppMode::Proxy && !local_proxy_only,
            active_node_tags: vec!["DE-secret-tag".to_string()],
            app_rules_hash: None,
            managed_by_service: false,
            scan_only: false,
        }
    }

    #[test]
    fn literal_endpoint_filter_rejects_private_loopback_and_direct_nodes() {
        let nodes = vec![
            sample_node("127.0.0.1", 443, "vless", NodeRole::Eu),
            sample_node("10.0.0.5", 443, "vless", NodeRole::Eu),
            sample_node("192.168.1.10", 443, "vless", NodeRole::Eu),
            sample_node("172.16.0.1", 443, "vless", NodeRole::Eu),
            sample_node("169.254.1.1", 443, "vless", NodeRole::Eu),
            sample_node("0.0.0.0", 443, "vless", NodeRole::Eu),
            sample_node("224.0.0.1", 443, "vless", NodeRole::Eu),
            sample_node("100.64.0.1", 443, "vless", NodeRole::Eu),
            sample_node("::1", 443, "vless", NodeRole::Eu),
            sample_node("fc00::1", 443, "vless", NodeRole::Eu),
            sample_node("fe80::1", 443, "vless", NodeRole::Eu),
            sample_node("1.1.1.1", 443, "vless", NodeRole::Direct),
            sample_node("vpn.example.invalid", 443, "vless", NodeRole::Eu),
            sample_node("1.1.1.1", 0, "vless", NodeRole::Eu),
            sample_node("1.1.1.1", 443, "vless", NodeRole::Eu),
            sample_node("1.1.1.1", 443, "vless", NodeRole::Eu), // dup
            sample_node("8.8.8.8", 8443, "hysteria2", NodeRole::Eu),
            sample_node("[2606:4700:4700::1111]", 443, "tuic", NodeRole::AiUs),
        ];

        let (ips, eps) = collect_literal_server_endpoints(&nodes);
        assert_eq!(ips, vec!["1.1.1.1", "2606:4700:4700::1111", "8.8.8.8"]);
        assert_eq!(eps.len(), 3);
        assert_eq!(
            eps[0],
            CoexistenceEndpoint {
                ip: "1.1.1.1".to_string(),
                port: 443,
                proto: "tcp".to_string()
            }
        );
        assert_eq!(
            eps[1],
            CoexistenceEndpoint {
                ip: "2606:4700:4700::1111".to_string(),
                port: 443,
                proto: "udp".to_string()
            }
        );
        assert_eq!(
            eps[2],
            CoexistenceEndpoint {
                ip: "8.8.8.8".to_string(),
                port: 8443,
                proto: "udp".to_string()
            }
        );
    }

    #[test]
    fn ambi_marker_contains_no_secrets_and_roundtrips_modes() {
        let ctrl_po = sample_control(AppMode::Proxy, true);
        let m_po = build_ambi_marker(&ctrl_po, Some(9999), vec!["1.1.1.1".to_string()], vec![], true);
        let s_po = serde_json::to_string(&m_po).unwrap();
        assert_eq!(m_po.mode, "proxy_only");
        assert!(m_po.tun_interface.is_none());
        assert!(m_po.dns_ipv4.is_none());
        assert!(!s_po.contains("secret-"));
        assert!(!s_po.contains("tel-"));
        assert!(!s_po.contains("DE-secret-tag"));

        let ctrl_sp = sample_control(AppMode::Proxy, false);
        let m_sp = build_ambi_marker(&ctrl_sp, None, vec![], vec![], false);
        assert_eq!(m_sp.mode, "sysproxy");
        assert!(m_sp.tun_ipv4_cidr.is_none());

        let ctrl_tun = sample_control(AppMode::Tun, false);
        let m_tun = build_ambi_marker(&ctrl_tun, Some(1234), vec![], vec![], true);
        assert_eq!(m_tun.mode, "tun");
        assert_eq!(m_tun.tun_interface.as_deref(), Some("rfvpn-tun"));
        assert_eq!(m_tun.tun_ipv4_cidr.as_deref(), Some("172.19.10.1/30"));
        assert_eq!(m_tun.tun_ipv6_cidr.as_deref(), Some("fdfe:dcba:9876::1/126"));
        assert_eq!(m_tun.dns_ipv4.as_deref(), Some("172.19.10.2"));
    }

    #[test]
    fn atomic_write_and_owner_checked_delete() {
        let dir = std::env::temp_dir().join(format!("rfvpn_coex_test_{}", random_hex(6)));
        let path = dir.join("coexistence.json");
        let ctrl = sample_control(AppMode::Proxy, true);
        let m = build_ambi_marker(&ctrl, Some(777), vec!["1.1.1.1".to_string()], vec![], false);
        write_ambi_coexistence_marker_to(&path, &m).expect("write marker");
        let parsed: AmbiCoexistenceMarker =
            serde_json::from_slice(&fs::read(&path).unwrap()).expect("parse marker");
        assert_eq!(parsed.runner_pid, 4242);
        assert_eq!(parsed.ui_pid, Some(777));

        // Different owner must NOT delete marker
        assert!(!remove_ambi_coexistence_marker_if_owner_at(&path, Some(1111), Some(2222)).unwrap());
        assert!(path.exists());

        // Matching UI PID deletes marker
        assert!(remove_ambi_coexistence_marker_if_owner_at(&path, None, Some(777)).unwrap());
        assert!(!path.exists());

        // Re-write and delete via runner PID
        write_ambi_coexistence_marker_to(&path, &m).expect("rewrite marker");
        assert!(remove_ambi_coexistence_marker_if_owner_at(&path, Some(4242), None).unwrap());
        assert!(!path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn kordon_marker_validation_is_fail_closed() {
        let dir = std::env::temp_dir().join(format!("rfvpn_kordon_test_{}", random_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("coexistence.json");
        let now = 1_760_000_000u64;

        let write_raw = |s: &str| fs::write(&path, s.as_bytes()).unwrap();

        // Missing file
        assert!(read_verified_kordon_coexistence_from_with(&path, now, |_, _| true).is_none());

        // Valid marker (even hours old — long-running Kordon)
        write_raw(
            r#"{"version":1,"pid":5000,"updated_at_unix":1759900000,"ifidx_isolated":true,"bound_nic_ifindex":12,"dns_paused":true,"exclude_server_ips_active":true}"#,
        );
        let ok = read_verified_kordon_coexistence_from_with(&path, now, |pid, upd| {
            pid == 5000 && upd == 1_759_900_000
        });
        assert!(ok.is_some());
        assert_eq!(ok.unwrap().bound_nic_ifindex, Some(12));

        // Process verifier failure (dead / recycled PID / wrong exe)
        assert!(read_verified_kordon_coexistence_from_with(&path, now, |_, _| false).is_none());

        // Bad version
        write_raw(
            r#"{"version":2,"pid":5000,"updated_at_unix":1760000000,"ifidx_isolated":true,"dns_paused":true}"#,
        );
        assert!(read_verified_kordon_coexistence_from_with(&path, now, |_, _| true).is_none());

        // ifidx_isolated = false
        write_raw(
            r#"{"version":1,"pid":5000,"updated_at_unix":1760000000,"ifidx_isolated":false,"dns_paused":true}"#,
        );
        assert!(read_verified_kordon_coexistence_from_with(&path, now, |_, _| true).is_none());

        // dns_paused = false
        write_raw(
            r#"{"version":1,"pid":5000,"updated_at_unix":1760000000,"ifidx_isolated":true,"dns_paused":false}"#,
        );
        assert!(read_verified_kordon_coexistence_from_with(&path, now, |_, _| true).is_none());

        // Future timestamp > now + 300s
        write_raw(
            r#"{"version":1,"pid":5000,"updated_at_unix":1760000301,"ifidx_isolated":true,"dns_paused":true}"#,
        );
        assert!(read_verified_kordon_coexistence_from_with(&path, now, |_, _| true).is_none());

        // updated_at_unix == 0
        write_raw(
            r#"{"version":1,"pid":5000,"updated_at_unix":0,"ifidx_isolated":true,"dns_paused":true}"#,
        );
        assert!(read_verified_kordon_coexistence_from_with(&path, now, |_, _| true).is_none());

        // Oversized (> 32 KiB)
        let huge = format!("{}{}", " ".repeat(MAX_KORDON_MARKER_BYTES as usize + 16), "{}");
        write_raw(&huge);
        assert!(read_verified_kordon_coexistence_from_with(&path, now, |_, _| true).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn real_process_verifier_rejects_wrong_exe_and_accepts_current_basename() {
        let my_pid = std::process::id();
        let my_exe = {
            let p = std::env::current_exe().unwrap();
            p.file_name().unwrap().to_string_lossy().into_owned()
        };
        let now = unix_now_secs();
        assert!(!verify_process_matches(my_pid, "kordon.exe", now));
        assert!(verify_process_matches(my_pid, &my_exe, now));
        // Pretend marker was written 10 minutes before our process started -> PID recycle guard rejects
        assert!(!verify_process_matches(my_pid, &my_exe, now.saturating_sub(600)));
    }
}
