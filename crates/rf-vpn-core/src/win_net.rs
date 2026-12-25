use crate::models::PhysicalNicInfo;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::process::Child;
use std::ptr::{null, null_mut};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_MORE_DATA, HANDLE, WAIT_TIMEOUT,
};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetBestRoute2, GetIpForwardTable2,
    GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, WaitForSingleObject,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut core::ffi::c_void,
        dw_option: u32,
        lp_buffer: *mut core::ffi::c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

#[link(name = "dnsapi")]
extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

const INTERNET_OPTION_REFRESH: u32 = 37;
const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;

fn to_wide_null(s: &str) -> Vec<u16> {
    OsString::from(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

unsafe fn pwstr_to_string(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.0.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(p.0, len);
    OsString::from_wide(slice).to_string_lossy().into_owned()
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

pub fn flush_dns_cache() {
    unsafe {
        let _ = DnsFlushResolverCache();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveAdapterInfo {
    pub interface_index: u32,
    pub alias: String,
    pub description: String,
    pub if_type: u32,
    pub has_default_route: bool,
}

const VIRTUAL_OR_TUNNEL_TOKENS: &[&str] = &[
    "rfvpn",
    "happ",
    "happ tunnel",
    "wintun",
    "wireguard",
    "sing-tun",
    "tap-",
    "tap-windows",
    "openvpn",
    "amnezia",
    "cloudflare",
    "warp",
    "tailscale",
    "zerotier",
    "outline",
    "nordlynx",
    "mullvad",
    "hiddify",
    "nekoray",
    "nekobox",
    "v2ray",
    "clash",
    "proton",
    "radmin",
    "hamachi",
    "loopback",
    "vethernet",
    "hyper-v",
    "vmware",
    "virtualbox",
    "vbox",
    "wsl",
    "docker",
    "km-test",
    "wi-fi direct virtual",
];

const CONFLICTING_VPN_TOKENS: &[&str] = &[
    "happ",
    "happ tunnel",
    "wintun",
    "wireguard",
    "sing-tun",
    "amnezia",
    "cloudflare",
    "warp",
    "openvpn",
    "tap-windows",
    "tap-",
    "outline",
    "nordlynx",
    "mullvad",
    "tailscale",
    "hiddify",
    "nekoray",
    "nekobox",
    "clash",
    "proton",
];

const BENIGN_VIRTUAL_TOKENS: &[&str] = &[
    "vethernet",
    "hyper-v",
    "vmware",
    "virtualbox",
    "vbox",
    "wsl",
    "docker",
    "km-test",
    "wi-fi direct virtual",
];

pub fn is_virtual_or_tunnel_adapter(alias: &str, description: &str, if_type: u32) -> bool {
    if matches!(if_type, 24 | 53 | 131) {
        return true;
    }
    let alias_low = alias.to_lowercase();
    let desc_low = description.to_lowercase();
    VIRTUAL_OR_TUNNEL_TOKENS
        .iter()
        .any(|tok| alias_low.contains(tok) || desc_low.contains(tok))
}

pub fn is_conflicting_vpn_adapter(alias: &str, description: &str, if_type: u32) -> bool {
    let alias_low = alias.trim().to_lowercase();
    let desc_low = description.trim().to_lowercase();
    if alias_low == "rfvpn-tun" || if_type == 24 || alias_low.contains("loopback") || desc_low.contains("loopback") {
        return false;
    }
    if BENIGN_VIRTUAL_TOKENS
        .iter()
        .any(|tok| alias_low.contains(tok) || desc_low.contains(tok))
    {
        return false;
    }
    CONFLICTING_VPN_TOKENS
        .iter()
        .any(|tok| alias_low.contains(tok) || desc_low.contains(tok))
}

/// Lists all Up IPv4 network adapters with whether each has an active `0.0.0.0/0` default route.
pub fn list_up_ipv4_adapters() -> Result<Vec<ActiveAdapterInfo>, String> {
    unsafe {
        let mut default_route_ifs = std::collections::HashSet::new();
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        if GetIpForwardTable2(AF_INET, &mut table_ptr).is_ok() && !table_ptr.is_null() {
            let table = &*table_ptr;
            let rows = std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize);
            for row in rows {
                if row.DestinationPrefix.PrefixLength == 0 {
                    default_route_ifs.insert(row.InterfaceIndex);
                }
            }
            FreeMibTable(table_ptr as *const _);
        }

        let mut buf_len: u32 = 32 * 1024;
        let mut buf: Vec<u8> = vec![0; buf_len as usize];
        let flags = GAA_FLAG_INCLUDE_GATEWAYS;
        let mut ret = GetAdaptersAddresses(
            AF_INET.0 as u32,
            flags,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut buf_len,
        );
        if ret == 111 /* ERROR_BUFFER_OVERFLOW */ {
            buf.resize(buf_len as usize, 0);
            ret = GetAdaptersAddresses(
                AF_INET.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut buf_len,
            );
        }
        if ret != 0 {
            return Err(format!("GetAdaptersAddresses failed with error {ret}"));
        }

        let mut out = Vec::new();
        let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !ptr.is_null() {
            let ad = &*ptr;
            let if_idx = ad.Anonymous1.Anonymous.IfIndex;
            let is_up = ad.OperStatus.0 == 1; // IfOperStatusUp
            if is_up {
                let alias = pwstr_to_string(ad.FriendlyName);
                let desc = pwstr_to_string(ad.Description);
                let has_default_route =
                    default_route_ifs.contains(&if_idx) || !ad.FirstGatewayAddress.is_null();
                out.push(ActiveAdapterInfo {
                    interface_index: if_idx,
                    alias,
                    description: desc,
                    if_type: ad.IfType,
                    has_default_route,
                });
            }
            ptr = ad.Next;
        }
        Ok(out)
    }
}

/// Returns true if the given physical Windows adapter currently has a working global unicast
/// IPv6 default route (not loopback, link-local `fe80::`, or ULA `fc00::/7`).
fn detect_nic_has_global_ipv6(if_idx: u32) -> bool {
    unsafe {
        // 2606:4700:4700::1111 (Cloudflare global IPv6)
        let dst_bytes: [u8; 16] = [
            0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x11, 0x11,
        ];
        let mut dest = SOCKADDR_INET::default();
        dest.Ipv6 = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 { Byte: dst_bytes },
            },
            Anonymous: Default::default(),
        };
        let mut best_row = MIB_IPFORWARD_ROW2::default();
        let mut best_src = SOCKADDR_INET::default();
        if GetBestRoute2(None, if_idx, None, &dest, 0, &mut best_row, &mut best_src).is_err() {
            return false;
        }
        if best_row.InterfaceIndex != if_idx || best_src.si_family != AF_INET6 {
            return false;
        }
        if best_row.DestinationPrefix.PrefixLength != 0 || best_row.Loopback.as_bool() {
            return false;
        }
        // Reject MIB_IPPROTO_LOCAL (2) pseudo-routes; permit real gatewayed or point-to-point IPv6 default routes.
        if best_row.Protocol.0 == 2 {
            return false;
        }
        let next_hop = std::net::Ipv6Addr::from(best_row.NextHop.Ipv6.sin6_addr.u.Byte);
        if next_hop.is_loopback() {
            return false;
        }
        let src_bytes = best_src.Ipv6.sin6_addr.u.Byte;
        let ip = std::net::Ipv6Addr::from(src_bytes);
        // Require global unicast IPv6 (2000::/3), excluding loopback, ULA, and link-local.
        (src_bytes[0] & 0xe0) == 0x20
            && !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_multicast()
    }
}

/// Finds the active default physical network adapter using Win32 IP Helper API
/// (`GetBestRoute2` + `GetAdaptersAddresses`), completely independent of Windows UI locale/encoding.
pub fn detect_physical_nic() -> Result<PhysicalNicInfo, String> {
    unsafe {
        // 1. Ask Windows routing table for the best IPv4 route to 1.1.1.1
        let mut dest = SOCKADDR_INET::default();
        dest.Ipv4 = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: windows::Win32::Networking::WinSock::IN_ADDR_0 {
                    S_addr: u32::from_be_bytes([1, 1, 1, 1]).to_be(),
                },
            },
            sin_zero: [0; 8],
        };

        let mut best_row = MIB_IPFORWARD_ROW2::default();
        let mut best_src = SOCKADDR_INET::default();
        let route_status = GetBestRoute2(
            None,
            0,
            None,
            &dest,
            0,
            &mut best_row,
            &mut best_src,
        );
        let preferred_if_index = if route_status.is_ok() {
            Some(best_row.InterfaceIndex)
        } else {
            None
        };

        // 2. Enumerate adapters using GetAdaptersAddresses
        let mut buf_len: u32 = 32 * 1024;
        let mut buf: Vec<u8> = vec![0; buf_len as usize];
        let flags = GAA_FLAG_INCLUDE_GATEWAYS;
        let mut ret = GetAdaptersAddresses(
            AF_INET.0 as u32,
            flags,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut buf_len,
        );
        if ret == 111 /* ERROR_BUFFER_OVERFLOW */ {
            buf.resize(buf_len as usize, 0);
            ret = GetAdaptersAddresses(
                AF_INET.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut buf_len,
            );
        }
        if ret != 0 {
            return Err(format!("GetAdaptersAddresses failed with error {ret}"));
        }

        struct NicCandidate {
            sort_key: (u8, bool, u8, u8, u32, u8, u32),
            info: PhysicalNicInfo,
        }
        let mut candidates: Vec<NicCandidate> = Vec::new();
        let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !ptr.is_null() {
            let ad = &*ptr;
            let if_idx = ad.Anonymous1.Anonymous.IfIndex;
            let alias = pwstr_to_string(ad.FriendlyName);
            let desc = pwstr_to_string(ad.Description);
            let is_up = ad.OperStatus.0 == 1; // IfOperStatusUp

            let is_virtual_tunnel = is_virtual_or_tunnel_adapter(&alias, &desc, ad.IfType);
            let alias_low = alias.to_lowercase();
            let desc_low = desc.to_lowercase();
            let is_loopback_or_self = ad.IfType == 24
                || alias_low == "rfvpn-tun"
                || alias_low.contains("loopback")
                || desc_low.contains("loopback");
            let is_vm_fallback_nic = is_virtual_tunnel
                && !is_loopback_or_self
                && !is_conflicting_vpn_adapter(&alias, &desc, ad.IfType)
                && (ad.IfType == 6 || ad.IfType == 71);

            if is_up && (!is_virtual_tunnel || is_vm_fallback_nic) {
                let has_gateway = !ad.FirstGatewayAddress.is_null();
                let is_best = preferred_if_index == Some(if_idx);
                if is_vm_fallback_nic && !has_gateway && !is_best {
                    ptr = ad.Next;
                    continue;
                }
                let mut dns_servers = Vec::new();
                let mut dns_ptr = ad.FirstDnsServerAddress;
                while !dns_ptr.is_null() {
                    let dns_ad = &*dns_ptr;
                    let sa = dns_ad.Address.lpSockaddr;
                    if !sa.is_null() && (*sa).sa_family == AF_INET {
                        let sin = &*(sa as *const SOCKADDR_IN);
                        let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                        dns_servers.push(format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]));
                    }
                    dns_ptr = dns_ad.Next;
                }

                let tier = if is_virtual_tunnel { 1u8 } else { 0u8 };
                let dns_rank = if dns_servers.is_empty() { 1u8 } else { 0u8 };
                let metric = ad.Ipv4Metric;
                // Deterministic media tie-breaker when rfvpn-tun owns the default route (`is_best == false`):
                // prefer wired Ethernet (IfType 6) over Wi-Fi (IfType 71) over other links.
                let media_rank = if ad.IfType == 6 {
                    0u8
                } else if ad.IfType == 71 {
                    1u8
                } else {
                    2u8
                };
                let gw_rank = if has_gateway { 0u8 } else { 1u8 };
                candidates.push(NicCandidate {
                    sort_key: (tier, !is_best, gw_rank, dns_rank, metric, media_rank, if_idx),
                    info: PhysicalNicInfo {
                        interface_index: if_idx,
                        alias,
                        description: desc,
                        dns_servers,
                        has_ipv6: detect_nic_has_global_ipv6(if_idx),
                    },
                });
            }

            ptr = ad.Next;
        }

        candidates.sort_by_key(|c| c.sort_key);
        candidates
            .into_iter()
            .next()
            .map(|c| c.info)
            .ok_or_else(|| "Не найден активный физический сетевой адаптер".to_string())
    }
}

/// Binds an IPv4 Windows socket to a specific physical network adapter via `IP_UNICAST_IF`
/// (network byte order interface index), bypassing active TUN `0.0.0.0/0` routes.
pub fn bind_ipv4_socket_to_if_index(
    raw_sock: std::os::windows::io::RawSocket,
    if_index: u32,
) -> std::io::Result<()> {
    if if_index == 0 {
        return Ok(());
    }
    use windows::Win32::Networking::WinSock::{
        setsockopt, WSAGetLastError, IPPROTO_IP, IP_UNICAST_IF, SOCKET, SOCKET_ERROR,
    };
    let opt_bytes = if_index.to_be().to_ne_bytes();
    let rc = unsafe {
        setsockopt(
            SOCKET(raw_sock as usize),
            IPPROTO_IP.0,
            IP_UNICAST_IF,
            Some(&opt_bytes),
        )
    };
    if rc == SOCKET_ERROR {
        let code = unsafe { WSAGetLastError().0 };
        Err(std::io::Error::from_raw_os_error(code))
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WinInetProxyBackup {
    pub prev_enabled: bool,
    pub prev_server: Option<String>,
    pub prev_override: Option<String>,
    pub applied_server: String,
}

fn read_reg_sz(hkey: HKEY, name: &str) -> Option<String> {
    let wname = to_wide_null(name);
    let mut buf: Vec<u16> = vec![0; 512];
    let mut byte_size: u32 = (buf.len() * 2) as u32;
    let mut str_type = REG_SZ;
    unsafe {
        let mut status = RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut str_type),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut byte_size),
        );
        if status == ERROR_MORE_DATA && byte_size > 0 && byte_size <= 64 * 1024 {
            let needed_u16 = (byte_size as usize).div_ceil(2).max(1);
            buf.resize(needed_u16, 0);
            byte_size = (buf.len() * 2) as u32;
            status = RegQueryValueExW(
                hkey,
                PCWSTR(wname.as_ptr()),
                None,
                Some(&mut str_type),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut byte_size),
            );
        }
        if status.is_ok() {
            let chars = (byte_size as usize) / 2;
            let trimmed: Vec<u16> = buf[..chars.min(buf.len())]
                .iter()
                .take_while(|&&c| c != 0)
                .copied()
                .collect();
            Some(OsString::from_wide(&trimmed).to_string_lossy().into_owned())
        } else {
            None
        }
    }
}

pub fn read_system_proxy_backup_snapshot(applied_server: &str) -> WinInetProxyBackup {
    let subkey = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let enable_name = to_wide_null("ProxyEnable");
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(subkey.as_ptr()), 0, KEY_READ, &mut hkey).is_err()
        {
            return WinInetProxyBackup {
                applied_server: applied_server.to_string(),
                ..Default::default()
            };
        }
        let mut enabled_val: u32 = 0;
        let mut size: u32 = 4;
        let mut rtype = REG_DWORD;
        let prev_enabled = RegQueryValueExW(
            hkey,
            PCWSTR(enable_name.as_ptr()),
            None,
            Some(&mut rtype),
            Some(&mut enabled_val as *mut u32 as *mut u8),
            Some(&mut size),
        )
        .is_ok()
            && enabled_val != 0;
        let prev_server = read_reg_sz(hkey, "ProxyServer");
        let prev_override = read_reg_sz(hkey, "ProxyOverride");
        let _ = RegCloseKey(hkey);
        WinInetProxyBackup {
            prev_enabled,
            prev_server,
            prev_override,
            applied_server: applied_server.to_string(),
        }
    }
}

pub fn set_system_proxy_with_backup(runtime_dir: &Path, host_port: &str) -> Result<(), String> {
    let backup_path = runtime_dir.join("proxy-backup.json");
    if !backup_path.is_file() {
        let snap = read_system_proxy_backup_snapshot(host_port);
        if let Ok(text) = serde_json::to_string_pretty(&snap) {
            let _ = crate::store::atomic_write_with_retry(&backup_path, text.as_bytes());
        }
    }
    set_system_proxy(host_port)
}

pub fn restore_or_clear_system_proxy(runtime_dir: &Path) -> Result<(), String> {
    let backup_path = runtime_dir.join("proxy-backup.json");
    let backup = std::fs::read_to_string(&backup_path)
        .ok()
        .and_then(|s| serde_json::from_str::<WinInetProxyBackup>(&s).ok());
    let (cur_on, cur_srv) = get_system_proxy_status();
    let res = if let Some(b) = backup {
        if !b.applied_server.is_empty()
            && cur_on
            && !cur_srv.trim().is_empty()
            && !cur_srv.trim().eq_ignore_ascii_case(b.applied_server.trim())
        {
            // Another app changed the system proxy after Ambi enabled it: keep user's new proxy untouched.
            Ok(())
        } else {
            restore_system_proxy_snapshot(&b)
        }
    } else {
        clear_system_proxy()
    };
    let _ = std::fs::remove_file(&backup_path);
    res
}

pub fn restore_system_proxy_snapshot(snap: &WinInetProxyBackup) -> Result<(), String> {
    let subkey = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let enable_name = to_wide_null("ProxyEnable");
    let server_name = to_wide_null("ProxyServer");
    let override_name = to_wide_null("ProxyOverride");

    unsafe {
        let mut hkey = HKEY::default();
        let res = RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(subkey.as_ptr()), 0, KEY_WRITE, &mut hkey);
        if res.is_err() {
            return Err(format!("Не удалось открыть ключ реестра Internet Settings: {:?}", res));
        }

        let flag: u32 = if snap.prev_enabled { 1 } else { 0 };
        let flag_bytes = std::slice::from_raw_parts(&flag as *const u32 as *const u8, 4);
        let _ = RegSetValueExW(hkey, PCWSTR(enable_name.as_ptr()), 0, REG_DWORD, Some(flag_bytes));

        match snap.prev_server.as_deref() {
            Some(s) if !s.is_empty() => {
                let w = to_wide_null(s);
                let bytes = std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 2);
                let _ = RegSetValueExW(hkey, PCWSTR(server_name.as_ptr()), 0, REG_SZ, Some(bytes));
            }
            _ => {
                let _ = RegDeleteValueW(hkey, PCWSTR(server_name.as_ptr()));
            }
        }
        match snap.prev_override.as_deref() {
            Some(s) if !s.is_empty() => {
                let w = to_wide_null(s);
                let bytes = std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 2);
                let _ = RegSetValueExW(hkey, PCWSTR(override_name.as_ptr()), 0, REG_SZ, Some(bytes));
            }
            _ => {
                let _ = RegDeleteValueW(hkey, PCWSTR(override_name.as_ptr()));
            }
        }

        let _ = RegCloseKey(hkey);
        InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
        InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
    }
    Ok(())
}

pub fn set_system_proxy(host_port: &str) -> Result<(), String> {
    let subkey = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let enable_name = to_wide_null("ProxyEnable");
    let server_name = to_wide_null("ProxyServer");
    let override_name = to_wide_null("ProxyOverride");
    let server_val = to_wide_null(host_port);
    let override_val = to_wide_null(
        "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>",
    );

    unsafe {
        let mut hkey = HKEY::default();
        let res = RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(subkey.as_ptr()), 0, KEY_WRITE, &mut hkey);
        if res.is_err() {
            return Err(format!("Не удалось открыть ключ реестра Internet Settings: {:?}", res));
        }

        let one: u32 = 1;
        let one_bytes = std::slice::from_raw_parts(&one as *const u32 as *const u8, 4);
        let r1 = RegSetValueExW(hkey, PCWSTR(enable_name.as_ptr()), 0, REG_DWORD, Some(one_bytes));

        let server_bytes =
            std::slice::from_raw_parts(server_val.as_ptr() as *const u8, server_val.len() * 2);
        let r2 = RegSetValueExW(hkey, PCWSTR(server_name.as_ptr()), 0, REG_SZ, Some(server_bytes));

        let override_bytes =
            std::slice::from_raw_parts(override_val.as_ptr() as *const u8, override_val.len() * 2);
        let r3 = RegSetValueExW(hkey, PCWSTR(override_name.as_ptr()), 0, REG_SZ, Some(override_bytes));

        let _ = RegCloseKey(hkey);
        if r1.is_err() || r2.is_err() || r3.is_err() {
            return Err("Ошибка записи параметров системного прокси в реестр".to_string());
        }

        InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
        InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
    }
    Ok(())
}

pub fn clear_system_proxy() -> Result<(), String> {
    let subkey = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let enable_name = to_wide_null("ProxyEnable");
    let server_name = to_wide_null("ProxyServer");
    let override_name = to_wide_null("ProxyOverride");

    unsafe {
        let mut hkey = HKEY::default();
        let res = RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(subkey.as_ptr()), 0, KEY_WRITE, &mut hkey);
        if res.is_err() {
            return Err(format!("Не удалось открыть ключ реестра Internet Settings: {:?}", res));
        }
        let zero: u32 = 0;
        let zero_bytes = std::slice::from_raw_parts(&zero as *const u32 as *const u8, 4);
        let _ = RegSetValueExW(hkey, PCWSTR(enable_name.as_ptr()), 0, REG_DWORD, Some(zero_bytes));
        let _ = RegDeleteValueW(hkey, PCWSTR(server_name.as_ptr()));
        let _ = RegDeleteValueW(hkey, PCWSTR(override_name.as_ptr()));
        let _ = RegCloseKey(hkey);

        InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
        InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
    }
    Ok(())
}

pub fn get_system_proxy_status() -> (bool, String) {
    let subkey = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let enable_name = to_wide_null("ProxyEnable");
    let server_name = to_wide_null("ProxyServer");

    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(subkey.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
            return (false, String::new());
        }

        let mut enabled_val: u32 = 0;
        let mut size: u32 = 4;
        let mut rtype = REG_DWORD;
        let is_on = RegQueryValueExW(
            hkey,
            PCWSTR(enable_name.as_ptr()),
            None,
            Some(&mut rtype),
            Some(&mut enabled_val as *mut u32 as *mut u8),
            Some(&mut size),
        )
        .is_ok()
            && enabled_val != 0;

        let mut buf: Vec<u16> = vec![0; 512];
        let mut byte_size: u32 = (buf.len() * 2) as u32;
        let mut str_type = REG_SZ;
        let server = if RegQueryValueExW(
            hkey,
            PCWSTR(server_name.as_ptr()),
            None,
            Some(&mut str_type),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut byte_size),
        )
        .is_ok()
        {
            let chars = (byte_size as usize) / 2;
            let trimmed = buf[..chars.min(buf.len())]
                .iter()
                .take_while(|&&c| c != 0)
                .copied()
                .collect::<Vec<u16>>();
            OsString::from_wide(&trimmed).to_string_lossy().into_owned()
        } else {
            String::new()
        };

        let _ = RegCloseKey(hkey);
        (is_on, server)
    }
}

/// Opens a URL in the default browser.
/// - Only permits `http://` and `https://` URLs (prevents arbitrary shell/file execution).
/// - When running unelevated, uses native `ShellExecuteW("open")` without `cmd.exe` fallback
///   (avoids `&` command splitting on query parameters).
/// - When running elevated, uses `%SystemRoot%\explorer.exe` so the browser stays unelevated.
pub fn open_url_smart(url: &str, log_path: Option<&Path>) -> Result<(), String> {
    let trimmed = url.trim();
    let low = trimmed.to_ascii_lowercase();
    if !(low.starts_with("http://") || low.starts_with("https://")) {
        let msg = "Отклонён небезопасный URL (разрешены только http/https)".to_string();
        append_win_log(log_path, &format!("[WARN] {msg}"));
        return Err(msg);
    }

    if is_elevated() {
        let mut cmd = std::process::Command::new(crate::win_util::windows_binary_path("explorer.exe"));
        cmd.arg(trimmed);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        return cmd.spawn().map(|_| ()).map_err(|e| {
            let msg = format!("Не удалось открыть ссылку через explorer.exe: {e}");
            append_win_log(log_path, &format!("[WARN] {msg}"));
            msg
        });
    }

    let verb = to_wide_null("open");
    let target = to_wide_null(trimmed);
    let hinst = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(target.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (hinst.0 as isize) <= 32 {
        let msg = format!(
            "Не удалось открыть ссылку в браузере (код {})",
            hinst.0 as isize
        );
        append_win_log(log_path, &format!("[WARN] ShellExecuteW(\"open\", <url>) returned code {}", hinst.0 as isize));
        return Err(msg);
    }
    Ok(())
}

pub fn open_url_unelevated(url: &str) {
    let _ = open_url_smart(url, None);
}

fn append_win_log(log_path: Option<&Path>, line: &str) {
    if let Some(p) = log_path {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
            use std::io::Write;
            let _ = writeln!(f, "{line}");
        }
    }
}

/// Detaches from any console allocated during background/elevated daemon startup.
/// Must ONLY be called in the background `runner` subcommand, never in CLI commands.
pub fn detach_console() {
    unsafe {
        use windows::Win32::System::Console::{
            FreeConsole, SetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        let _ = FreeConsole();
        // Clear stale ConDrv handles left in PEB standard slots after FreeConsole(),
        // preventing ERROR_NOT_SUPPORTED (os error 50) when spawning child processes.
        let _ = SetStdHandle(STD_INPUT_HANDLE, HANDLE::default());
        let _ = SetStdHandle(STD_OUTPUT_HANDLE, HANDLE::default());
        let _ = SetStdHandle(STD_ERROR_HANDLE, HANDLE::default());
    }
}

/// Triggers a UAC prompt (`runas`) to launch `exe_path` with `args`.
pub fn launch_elevated(exe_path: &Path, args: &str, working_dir: &Path) -> Result<(), String> {
    let verb = to_wide_null("runas");
    let file = to_wide_null(&exe_path.to_string_lossy());
    let params = to_wide_null(args);
    let dir = to_wide_null(&working_dir.to_string_lossy());

    unsafe {
        let hinst = ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(params.as_ptr()),
            PCWSTR(dir.as_ptr()),
            SW_HIDE,
        );
        if (hinst.0 as isize) <= 32 {
            return Err(format!(
                "UAC отменён или не удалось запустить с повышением прав (код {})",
                hinst.0 as isize
            ));
        }
    }
    Ok(())
}

/// Win32 Job Object that guarantees all child processes (sing-box / xray) are killed
/// automatically if the parent runner exits or crashes.
pub struct JobGuard {
    handle: HANDLE,
}

unsafe impl Send for JobGuard {}
unsafe impl Sync for JobGuard {}

impl JobGuard {
    pub fn new() -> Result<Self, String> {
        unsafe {
            let job = CreateJobObjectW(None, PCWSTR(null()))
                .map_err(|e| format!("CreateJobObjectW failed: {e}"))?;
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .map_err(|e| {
                let _ = CloseHandle(job);
                format!("SetInformationJobObject failed: {e}")
            })?;
            Ok(Self { handle: job })
        }
    }

    pub fn assign(&self, child: &Child) -> Result<(), String> {
        unsafe {
            let proc_handle = HANDLE(child.as_raw_handle());
            AssignProcessToJobObject(self.handle, proc_handle)
                .map_err(|e| format!("AssignProcessToJobObject failed: {e}"))
        }
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_invalid() {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

/// Monitors an owning GUI process handle so background/elevated runners automatically
/// shut down if the UI is terminated abruptly (e.g., Taskbar "End task" / Task Manager).
pub struct OwnerProcessWatch {
    handle: Option<HANDLE>,
    pid: u32,
}

unsafe impl Send for OwnerProcessWatch {}
unsafe impl Sync for OwnerProcessWatch {}

impl OwnerProcessWatch {
    /// Opens a kernel handle to `owner_pid` (pinning the PID against reuse).
    /// Returns `None` if the owner process has already exited or `owner_pid` is invalid.
    pub fn acquire(owner_pid: u32) -> Option<Self> {
        if owner_pid == 0 || owner_pid == std::process::id() {
            return None;
        }
        unsafe {
            match OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                owner_pid,
            ) {
                Ok(h) => {
                    let watch = Self {
                        handle: Some(h),
                        pid: owner_pid,
                    };
                    if watch.is_alive() {
                        Some(watch)
                    } else {
                        None
                    }
                }
                Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => Some(Self {
                    handle: None,
                    pid: owner_pid,
                }),
                Err(_) => None,
            }
        }
    }

    pub fn is_alive(&self) -> bool {
        match self.handle {
            Some(h) => unsafe { WaitForSingleObject(h, 0) == WAIT_TIMEOUT },
            None => is_pid_alive(self.pid),
        }
    }
}

impl Drop for OwnerProcessWatch {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            if !h.is_invalid() {
                unsafe {
                    let _ = CloseHandle(h);
                }
            }
        }
    }
}

pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe {
        match OpenProcess(
            windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        ) {
            Ok(h) => {
                let mut exit_code = 0u32;
                let ok = windows::Win32::System::Threading::GetExitCodeProcess(h, &mut exit_code).is_ok();
                let _ = CloseHandle(h);
                ok && exit_code == 259 // STILL_ACTIVE
            }
            // AmbiService / SYSTEM processes return ERROR_ACCESS_DENIED (5) to unelevated callers,
            // whereas nonexistent PIDs return ERROR_INVALID_PARAMETER (87).
            Err(e) => e.code() == windows::Win32::Foundation::ERROR_ACCESS_DENIED.to_hresult(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_virtual_and_physical_adapters() {
        assert!(is_virtual_or_tunnel_adapter("rfvpn-tun", "Wintun Userspace Tunnel", 53));
        assert!(is_virtual_or_tunnel_adapter("Happ Tunnel", "Happ Tunnel", 1));
        assert!(is_virtual_or_tunnel_adapter("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", 6));
        assert!(is_virtual_or_tunnel_adapter("VMware Network Adapter VMnet8", "VMware Virtual Ethernet Adapter", 6));
        assert!(is_virtual_or_tunnel_adapter("Radmin VPN", "Famatech Radmin VPN Ethernet Adapter", 6));
        assert!(is_virtual_or_tunnel_adapter("CloudflareWARP", "Cloudflare WARP", 53));
        assert!(!is_virtual_or_tunnel_adapter("Ethernet", "Realtek PCIe GbE Family Controller", 6));
        assert!(!is_virtual_or_tunnel_adapter("Беспроводная сеть", "Intel(R) Wi-Fi 6 AX200 160MHz", 71));
    }

    #[test]
    fn classifies_conflicting_vpn_adapters() {
        assert!(!is_conflicting_vpn_adapter("rfvpn-tun", "Wintun Userspace Tunnel", 53));
        assert!(!is_conflicting_vpn_adapter("vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter", 6));
        assert!(!is_conflicting_vpn_adapter("Loopback Pseudo-Interface 1", "Software Loopback Interface", 24));
        assert!(is_conflicting_vpn_adapter("Happ Tunnel", "Happ Tunnel", 53));
        assert!(is_conflicting_vpn_adapter("CloudflareWARP", "Cloudflare WARP", 53));
        assert!(is_conflicting_vpn_adapter("AmneziaWG", "AmneziaWG Tunnel", 53));
        assert!(is_conflicting_vpn_adapter("OpenVPN Data Channel Offload", "TAP-Windows Adapter V9", 6));
    }

    #[test]
    fn owner_process_watch_detects_termination_and_invalid_pid() {
        assert!(OwnerProcessWatch::acquire(0).is_none());
        assert!(OwnerProcessWatch::acquire(std::process::id()).is_none());
        assert!(OwnerProcessWatch::acquire(999_999_999).is_none());

        use std::os::windows::process::CommandExt;
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "ping -n 6 127.0.0.1 >nul"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(0x08000000)
            .spawn()
            .expect("spawn cmd child");
        let watch = OwnerProcessWatch::acquire(child.id()).expect("should open live child");
        assert!(watch.is_alive());
        let _ = child.kill();
        let _ = child.wait();
        assert!(!watch.is_alive());
    }
}
