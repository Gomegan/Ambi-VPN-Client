use crate::paths::Paths;
use crate::runner::read_active_vpn_control;
use crate::win_net::{
    flush_dns_cache, get_system_proxy_status, is_conflicting_vpn_adapter, list_up_ipv4_adapters,
    ActiveAdapterInfo,
};
use crate::win_util::{
    query_process_image_path, query_process_image_path_handle, to_wide_null, OwnedHandle,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::mem::size_of;
use std::path::Path;
use std::time::{Duration, Instant};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    GetLastError, ERROR_ACCESS_DENIED, ERROR_SERVICE_DOES_NOT_EXIST, WAIT_OBJECT_0,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
    SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED,
};
use windows::Win32::System::Threading::{
    OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    VpnAdapter,
    AntiDpi,
    VpnProcess,
    ForeignSystemProxy,
}

impl ConflictKind {
    pub fn label_ru(self) -> &'static str {
        match self {
            Self::VpnAdapter => "VPN-туннель",
            Self::AntiDpi => "Анти-DPI",
            Self::VpnProcess => "VPN-клиент",
            Self::ForeignSystemProxy => "Системный прокси",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictItem {
    pub kind: ConflictKind,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub services_to_stop: Vec<String>,
    #[serde(default)]
    pub processes_to_stop: Vec<String>,
    #[serde(default)]
    pub stop_foreign_vpn_cores: bool,
    #[serde(default)]
    pub clear_system_proxy: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictReport {
    pub items: Vec<ConflictItem>,
}

impl ConflictReport {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn has_any_action(&self) -> bool {
        let plan = self.to_resolve_plan();
        !plan.services.is_empty()
            || !plan.processes.is_empty()
            || plan.stop_foreign_vpn_cores
            || plan.clear_system_proxy
    }

    pub fn to_resolve_plan(&self) -> ConflictResolvePlan {
        let mut services = BTreeSet::new();
        let mut processes = BTreeSet::new();
        let mut stop_foreign_vpn_cores = false;
        let mut clear_system_proxy = false;

        for item in &self.items {
            for svc in &item.services_to_stop {
                services.insert(svc.clone());
            }
            for proc_name in &item.processes_to_stop {
                processes.insert(proc_name.to_ascii_lowercase());
            }
            stop_foreign_vpn_cores |= item.stop_foreign_vpn_cores;
            clear_system_proxy |= item.clear_system_proxy;
        }

        sanitize_resolve_plan(&ConflictResolvePlan {
            services: services.into_iter().collect(),
            processes: processes.into_iter().collect(),
            stop_foreign_vpn_cores,
            clear_system_proxy,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictResolvePlan {
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub processes: Vec<String>,
    #[serde(default)]
    pub stop_foreign_vpn_cores: bool,
    #[serde(default)]
    pub clear_system_proxy: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictResolveResult {
    #[serde(default)]
    pub stopped_services: Vec<String>,
    #[serde(default)]
    pub stopped_processes: Vec<String>,
    #[serde(default)]
    pub cleared_system_proxy: bool,
    #[serde(default)]
    pub needs_elevation: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
}

const ALLOWED_APP_SERVICES: &[&str] = &[
    "zapret",
    "GoodbyeDPI",
    "goodbyedpi",
    "happd",
    "HappService",
    "Happ",
    "CloudflareWARP",
    "AmneziaVPN-service",
    "AmneziaWG",
    "WireGuardManager",
    "HiddifyService",
    "OpenVPNService",
    "OpenVPNServiceInteractive",
];

const ALLOWED_DRIVER_SERVICES: &[&str] = &["WinDivert", "WinDivert14", "WinDivert64"];

const ALLOWED_CONFLICT_PROCESSES: &[&str] = &[
    // Anti-DPI
    "winws.exe",
    "winws2.exe",
    "goodbyedpi.exe",
    "byedpi.exe",
    "ciadpi.exe",
    // Conflicting VPN clients & daemons
    "happ.exe",
    "happd.exe",
    "hiddify.exe",
    "hiddifycli.exe",
    "v2rayn.exe",
    "nekobox.exe",
    "nekoray.exe",
    "nekobox_core.exe",
    "amneziavpn.exe",
    "amneziavpn-service.exe",
    "amneziawg.exe",
    "warp-svc.exe",
    "cloudflare warp.exe",
    "clash-verge.exe",
    "verge-mihomo.exe",
    "flclash.exe",
    "flclashcore.exe",
    "outline.exe",
    "tun2socks.exe",
];

const FOREIGN_VPN_CORE_PATH_TOKENS: &[&str] = &[
    "\\happ\\",
    "\\v2rayn\\",
    "\\hiddify\\",
    "\\nekoray\\",
    "\\nekobox\\",
    "\\clash",
    "\\flclash",
    "\\amnezia",
    "\\sing-box\\",
];

fn normalize_win_path(p: &Path) -> String {
    p.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

pub fn is_foreign_vpn_core_exe(
    exe_name: &str,
    exe_path: Option<&str>,
    ambi_bin_root: &Path,
) -> bool {
    let exe_low = exe_name.trim().to_ascii_lowercase();
    if exe_low != "xray.exe" && exe_low != "sing-box.exe" {
        return false;
    }
    let Some(raw_path) = exe_path.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let path_low = raw_path.replace('/', "\\").to_ascii_lowercase();
    let ambi_root_low = normalize_win_path(ambi_bin_root);
    if !ambi_root_low.is_empty() && path_low.starts_with(&format!("{ambi_root_low}\\")) {
        return false;
    }
    FOREIGN_VPN_CORE_PATH_TOKENS
        .iter()
        .any(|tok| path_low.contains(tok))
}

fn canonical_allowed_service(raw: &str) -> Option<&'static str> {
    let t = raw.trim();
    ALLOWED_APP_SERVICES
        .iter()
        .chain(ALLOWED_DRIVER_SERVICES.iter())
        .copied()
        .find(|s| s.eq_ignore_ascii_case(t))
}

fn is_driver_service(svc: &str) -> bool {
    ALLOWED_DRIVER_SERVICES
        .iter()
        .any(|s| s.eq_ignore_ascii_case(svc))
}

pub fn sanitize_resolve_plan(plan: &ConflictResolvePlan) -> ConflictResolvePlan {
    let mut services = BTreeSet::new();
    for s in &plan.services {
        if let Some(canon) = canonical_allowed_service(s) {
            services.insert(canon.to_string());
        }
    }

    let mut processes = BTreeSet::new();
    for p in &plan.processes {
        let low = p.trim().to_ascii_lowercase();
        if ALLOWED_CONFLICT_PROCESSES.contains(&low.as_str()) {
            processes.insert(low);
        }
    }

    ConflictResolvePlan {
        services: services.into_iter().collect(),
        processes: processes.into_iter().collect(),
        stop_foreign_vpn_cores: plan.stop_foreign_vpn_cores,
        clear_system_proxy: plan.clear_system_proxy,
    }
}

#[derive(Debug, Clone)]
pub struct RunningProcessSnapshot {
    pub pid: u32,
    pub exe_name: String,
    pub exe_path: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SystemConflictSnapshot {
    pub adapters: Vec<ActiveAdapterInfo>,
    pub processes: Vec<RunningProcessSnapshot>,
    pub running_services: Vec<String>,
    pub system_proxy_enabled: bool,
    pub system_proxy_server: String,
    pub ambi_own_proxy_server: Option<String>,
    pub ambi_bin_root: String,
    pub kordon_coexistence_compatible: bool,
    pub kordon_install_dir: Option<String>,
}

fn is_kordon_owned_winws2(proc_info: &RunningProcessSnapshot, kordon_install_dir: Option<&str>) -> bool {
    let Some(kdir_raw) = kordon_install_dir.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(exe_raw) = proc_info.exe_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let kdir = normalize_win_path(Path::new(kdir_raw));
    let exe = exe_raw.replace('/', "\\").to_ascii_lowercase();
    !kdir.is_empty() && exe.starts_with(&format!("{kdir}\\"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FamilyKey {
    Happ,
    Zapret,
    GoodbyeDpi,
    ByeDpi,
    CloudflareWarp,
    Amnezia,
    Hiddify,
    V2rayN,
    Nekoray,
    Clash,
    WireGuard,
    OpenVpn,
    Outline,
    WinDivertOnly,
    OtherAdapter(u32),
}

struct FamilyAccum {
    kind: ConflictKind,
    title: String,
    details: Vec<String>,
    services: BTreeSet<String>,
    processes: BTreeSet<String>,
    stop_foreign_vpn_cores: bool,
}

fn push_unique_detail(details: &mut Vec<String>, text: String) {
    if !details.contains(&text) {
        details.push(text);
    }
}

fn classify_adapter_family(alias: &str, desc: &str, idx: u32) -> (FamilyKey, &'static str, Vec<&'static str>, bool) {
    let low = format!("{} {}", alias.to_lowercase(), desc.to_lowercase());
    if low.contains("happ") {
        (FamilyKey::Happ, "Обнаружен другой VPN: Happ", vec!["happd", "HappService", "Happ"], true)
    } else if low.contains("cloudflare") || low.contains("warp") {
        (FamilyKey::CloudflareWarp, "Обнаружен другой VPN: Cloudflare WARP", vec!["CloudflareWARP"], false)
    } else if low.contains("amnezia") {
        (FamilyKey::Amnezia, "Обнаружен другой VPN: AmneziaVPN", vec!["AmneziaVPN-service", "AmneziaWG"], true)
    } else if low.contains("hiddify") {
        (FamilyKey::Hiddify, "Обнаружен другой VPN: Hiddify", vec!["HiddifyService"], true)
    } else if low.contains("nekoray") || low.contains("nekobox") {
        (FamilyKey::Nekoray, "Обнаружен другой VPN: NekoBox / NekoRay", vec![], true)
    } else if low.contains("clash") {
        (FamilyKey::Clash, "Обнаружен другой VPN: Clash", vec![], true)
    } else if low.contains("outline") {
        (FamilyKey::Outline, "Обнаружен другой VPN: Outline", vec![], false)
    } else if low.contains("openvpn") || low.contains("tap-windows") || low.contains("tap-") {
        (FamilyKey::OpenVpn, "Обнаружен другой VPN: OpenVPN", vec!["OpenVPNService", "OpenVPNServiceInteractive"], false)
    } else if low.contains("wireguard") {
        (FamilyKey::WireGuard, "Обнаружен другой VPN: WireGuard", vec!["WireGuardManager"], false)
    } else {
        (FamilyKey::OtherAdapter(idx), "Обнаружен сторонний TUN/VPN-адаптер", vec![], false)
    }
}

fn ensure_family<'a>(
    map: &'a mut BTreeMap<FamilyKey, FamilyAccum>,
    key: FamilyKey,
    kind: ConflictKind,
    title: &str,
) -> &'a mut FamilyAccum {
    map.entry(key).or_insert_with(|| FamilyAccum {
        kind,
        title: title.to_string(),
        details: Vec::new(),
        services: BTreeSet::new(),
        processes: BTreeSet::new(),
        stop_foreign_vpn_cores: false,
    })
}

struct PrimaryProcessSpec {
    exes: &'static [&'static str],
    family: FamilyKey,
    kind: ConflictKind,
    title: &'static str,
    services: &'static [&'static str],
    stop_foreign_cores: bool,
}

const PRIMARY_PROCESS_SPECS: &[PrimaryProcessSpec] = &[
    PrimaryProcessSpec {
        exes: &["winws.exe", "winws2.exe"],
        family: FamilyKey::Zapret,
        kind: ConflictKind::AntiDpi,
        title: "Обнаружен анти-DPI: Zapret",
        services: &["zapret", "WinDivert", "WinDivert14"],
        stop_foreign_cores: false,
    },
    PrimaryProcessSpec {
        exes: &["goodbyedpi.exe"],
        family: FamilyKey::GoodbyeDpi,
        kind: ConflictKind::AntiDpi,
        title: "Обнаружен анти-DPI: GoodbyeDPI",
        services: &["GoodbyeDPI", "goodbyedpi", "WinDivert", "WinDivert14"],
        stop_foreign_cores: false,
    },
    PrimaryProcessSpec {
        exes: &["byedpi.exe", "ciadpi.exe"],
        family: FamilyKey::ByeDpi,
        kind: ConflictKind::AntiDpi,
        title: "Обнаружен анти-DPI: ByeDPI",
        services: &[],
        stop_foreign_cores: false,
    },
    PrimaryProcessSpec {
        exes: &["happ.exe"],
        family: FamilyKey::Happ,
        kind: ConflictKind::VpnProcess,
        title: "Обнаружен другой VPN: Happ",
        services: &["happd", "HappService", "Happ"],
        stop_foreign_cores: true,
    },
    PrimaryProcessSpec {
        exes: &["hiddify.exe", "hiddifycli.exe"],
        family: FamilyKey::Hiddify,
        kind: ConflictKind::VpnProcess,
        title: "Обнаружен другой VPN: Hiddify",
        services: &["HiddifyService"],
        stop_foreign_cores: true,
    },
    PrimaryProcessSpec {
        exes: &["v2rayn.exe"],
        family: FamilyKey::V2rayN,
        kind: ConflictKind::VpnProcess,
        title: "Обнаружен другой VPN: v2rayN",
        services: &[],
        stop_foreign_cores: true,
    },
    PrimaryProcessSpec {
        exes: &["nekobox.exe", "nekoray.exe", "nekobox_core.exe"],
        family: FamilyKey::Nekoray,
        kind: ConflictKind::VpnProcess,
        title: "Обнаружен другой VPN: NekoBox / NekoRay",
        services: &[],
        stop_foreign_cores: true,
    },
    PrimaryProcessSpec {
        exes: &["amneziavpn.exe", "amneziawg.exe"],
        family: FamilyKey::Amnezia,
        kind: ConflictKind::VpnProcess,
        title: "Обнаружен другой VPN: AmneziaVPN",
        services: &["AmneziaVPN-service", "AmneziaWG"],
        stop_foreign_cores: true,
    },
    PrimaryProcessSpec {
        exes: &["cloudflare warp.exe"],
        family: FamilyKey::CloudflareWarp,
        kind: ConflictKind::VpnProcess,
        title: "Обнаружен другой VPN: Cloudflare WARP",
        services: &["CloudflareWARP"],
        stop_foreign_cores: false,
    },
    PrimaryProcessSpec {
        exes: &["clash-verge.exe", "verge-mihomo.exe", "flclash.exe", "flclashcore.exe"],
        family: FamilyKey::Clash,
        kind: ConflictKind::VpnProcess,
        title: "Обнаружен другой VPN: Clash Verge / FlClash",
        services: &[],
        stop_foreign_cores: true,
    },
    PrimaryProcessSpec {
        exes: &["outline.exe", "tun2socks.exe"],
        family: FamilyKey::Outline,
        kind: ConflictKind::VpnProcess,
        title: "Обнаружен другой VPN: Outline",
        services: &[],
        stop_foreign_cores: false,
    },
];

struct CompanionDaemonSpec {
    exe: &'static str,
    family: FamilyKey,
    services: &'static [&'static str],
}

const COMPANION_DAEMON_SPECS: &[CompanionDaemonSpec] = &[
    CompanionDaemonSpec {
        exe: "happd.exe",
        family: FamilyKey::Happ,
        services: &["happd", "HappService", "Happ"],
    },
    CompanionDaemonSpec {
        exe: "amneziavpn-service.exe",
        family: FamilyKey::Amnezia,
        services: &["AmneziaVPN-service", "AmneziaWG"],
    },
    CompanionDaemonSpec {
        exe: "warp-svc.exe",
        family: FamilyKey::CloudflareWarp,
        services: &["CloudflareWARP"],
    },
];

pub fn analyze_tun_conflicts(snapshot: &SystemConflictSnapshot) -> ConflictReport {
    let mut families: BTreeMap<FamilyKey, FamilyAccum> = BTreeMap::new();
    let ambi_bin_root = Path::new(&snapshot.ambi_bin_root);

    // 1. Active conflicting VPN/TUN adapters
    for ad in &snapshot.adapters {
        if !is_conflicting_vpn_adapter(&ad.alias, &ad.description, ad.if_type) {
            continue;
        }
        let (key, title, svcs, foreign_core) =
            classify_adapter_family(&ad.alias, &ad.description, ad.interface_index);
        let acc = ensure_family(&mut families, key, ConflictKind::VpnAdapter, title);
        let route_note = if ad.has_default_route {
            "маршрут 0.0.0.0/0 активен"
        } else {
            "интерфейс активен"
        };
        push_unique_detail(
            &mut acc.details,
            format!("адаптер «{}» ({}, {})", ad.alias, ad.description, route_note),
        );
        for s in svcs {
            acc.services.insert(s.to_string());
        }
        acc.stop_foreign_vpn_cores |= foreign_core;
    }

    // 2a. Primary Anti-DPI & conflicting VPN processes (defer companion daemons to pass 2b so
    // Toolhelp32 PID ordering never prevents attaching happd/warp-svc/amneziavpn-service).
    let mut deferred_daemons: Vec<(String, String, &CompanionDaemonSpec)> = Vec::new();
    for proc_info in &snapshot.processes {
        let exe_low = proc_info.exe_name.trim().to_ascii_lowercase();
        if is_foreign_vpn_core_exe(&exe_low, proc_info.exe_path.as_deref(), ambi_bin_root) {
            let path_low = proc_info
                .exe_path
                .as_deref()
                .unwrap_or("")
                .replace('/', "\\")
                .to_ascii_lowercase();
            let (key, title) = if path_low.contains("\\happ\\") {
                (FamilyKey::Happ, "Обнаружен другой VPN: Happ")
            } else if path_low.contains("\\hiddify\\") {
                (FamilyKey::Hiddify, "Обнаружен другой VPN: Hiddify")
            } else if path_low.contains("\\v2rayn\\") {
                (FamilyKey::V2rayN, "Обнаружен другой VPN: v2rayN")
            } else if path_low.contains("\\nekoray\\") || path_low.contains("\\nekobox\\") {
                (FamilyKey::Nekoray, "Обнаружен другой VPN: NekoBox / NekoRay")
            } else if path_low.contains("\\amnezia") {
                (FamilyKey::Amnezia, "Обнаружен другой VPN: AmneziaVPN")
            } else {
                (FamilyKey::Clash, "Обнаружен сторонний прокси-клиент")
            };
            let acc = ensure_family(&mut families, key, ConflictKind::VpnProcess, title);
            push_unique_detail(&mut acc.details, format!("процесс {}", proc_info.exe_name));
            acc.stop_foreign_vpn_cores = true;
            continue;
        }

        if !ALLOWED_CONFLICT_PROCESSES.contains(&exe_low.as_str()) {
            continue;
        }
        if let Some(spec) = PRIMARY_PROCESS_SPECS
            .iter()
            .find(|s| s.exes.contains(&exe_low.as_str()))
        {
            if snapshot.kordon_coexistence_compatible
                && exe_low == "winws2.exe"
                && is_kordon_owned_winws2(proc_info, snapshot.kordon_install_dir.as_deref())
            {
                continue;
            }
            let acc = ensure_family(&mut families, spec.family, spec.kind, spec.title);
            push_unique_detail(&mut acc.details, format!("процесс {}", proc_info.exe_name));
            acc.processes.insert(exe_low);
            for svc in spec.services {
                if snapshot.kordon_coexistence_compatible && is_driver_service(svc) {
                    continue;
                }
                acc.services.insert((*svc).to_string());
            }
            acc.stop_foreign_vpn_cores |= spec.stop_foreign_cores;
        } else if let Some(daemon) = COMPANION_DAEMON_SPECS
            .iter()
            .find(|d| d.exe == exe_low.as_str())
        {
            deferred_daemons.push((exe_low, proc_info.exe_name.clone(), daemon));
        }
    }

    // 2b. Attach companion background daemons only when their family is actually active.
    for (exe_low, exe_display, daemon) in deferred_daemons {
        if let Some(acc) = families.get_mut(&daemon.family) {
            push_unique_detail(&mut acc.details, format!("процесс {exe_display}"));
            acc.processes.insert(exe_low);
            for svc in daemon.services {
                acc.services.insert((*svc).to_string());
            }
        }
    }

    // 3. Running SCM services (e.g., WinDivert left loaded after winws.exe crashed, or happd/zapret service)
    for svc in &snapshot.running_services {
        let Some(canon) = canonical_allowed_service(svc) else {
            continue;
        };
        if canon.eq_ignore_ascii_case("zapret") {
            let acc = ensure_family(
                &mut families,
                FamilyKey::Zapret,
                ConflictKind::AntiDpi,
                "Обнаружен анти-DPI: Zapret",
            );
            push_unique_detail(&mut acc.details, format!("служба {canon}"));
            acc.services.insert(canon.to_string());
            if !snapshot.kordon_coexistence_compatible {
                acc.services.insert("WinDivert".to_string());
                acc.services.insert("WinDivert14".to_string());
            }
        } else if canon.eq_ignore_ascii_case("goodbyedpi") {
            let acc = ensure_family(
                &mut families,
                FamilyKey::GoodbyeDpi,
                ConflictKind::AntiDpi,
                "Обнаружен анти-DPI: GoodbyeDPI",
            );
            push_unique_detail(&mut acc.details, format!("служба {canon}"));
            acc.services.insert(canon.to_string());
            if !snapshot.kordon_coexistence_compatible {
                acc.services.insert("WinDivert".to_string());
                acc.services.insert("WinDivert14".to_string());
            }
        } else if is_driver_service(canon) {
            if snapshot.kordon_coexistence_compatible {
                continue;
            }
            if let Some(acc) = families.get_mut(&FamilyKey::Zapret) {
                push_unique_detail(&mut acc.details, format!("драйвер {canon}"));
                acc.services.insert(canon.to_string());
            } else if let Some(acc) = families.get_mut(&FamilyKey::GoodbyeDpi) {
                push_unique_detail(&mut acc.details, format!("драйвер {canon}"));
                acc.services.insert(canon.to_string());
            } else {
                let acc = ensure_family(
                    &mut families,
                    FamilyKey::WinDivertOnly,
                    ConflictKind::AntiDpi,
                    "Обнаружен активный драйвер перехвата пакетов (WinDivert)",
                );
                push_unique_detail(&mut acc.details, format!("драйвер {canon}"));
                acc.services.insert(canon.to_string());
            }
        } else if canon.eq_ignore_ascii_case("happd")
            || canon.eq_ignore_ascii_case("HappService")
            || canon.eq_ignore_ascii_case("Happ")
        {
            if let Some(acc) = families.get_mut(&FamilyKey::Happ) {
                push_unique_detail(&mut acc.details, format!("служба {canon}"));
                acc.services.insert(canon.to_string());
                acc.stop_foreign_vpn_cores = true;
            }
        } else if canon.eq_ignore_ascii_case("CloudflareWARP") {
            if let Some(acc) = families.get_mut(&FamilyKey::CloudflareWarp) {
                push_unique_detail(&mut acc.details, format!("служба {canon}"));
                acc.services.insert(canon.to_string());
            }
        } else if canon.eq_ignore_ascii_case("AmneziaVPN-service")
            || canon.eq_ignore_ascii_case("AmneziaWG")
        {
            if let Some(acc) = families.get_mut(&FamilyKey::Amnezia) {
                push_unique_detail(&mut acc.details, format!("служба {canon}"));
                acc.services.insert(canon.to_string());
            }
        } else if canon.eq_ignore_ascii_case("HiddifyService") {
            if let Some(acc) = families.get_mut(&FamilyKey::Hiddify) {
                push_unique_detail(&mut acc.details, format!("служба {canon}"));
                acc.services.insert(canon.to_string());
            }
        } else if canon.eq_ignore_ascii_case("WireGuardManager") {
            if let Some(acc) = families.get_mut(&FamilyKey::WireGuard) {
                push_unique_detail(&mut acc.details, format!("служба {canon}"));
                acc.services.insert(canon.to_string());
            }
        } else if canon.eq_ignore_ascii_case("OpenVPNService")
            || canon.eq_ignore_ascii_case("OpenVPNServiceInteractive")
        {
            if let Some(acc) = families.get_mut(&FamilyKey::OpenVpn) {
                push_unique_detail(&mut acc.details, format!("служба {canon}"));
                acc.services.insert(canon.to_string());
            }
        }
    }

    let mut items: Vec<ConflictItem> = families
        .into_values()
        .map(|acc| ConflictItem {
            kind: acc.kind,
            title: acc.title,
            detail: acc.details.join(" · "),
            services_to_stop: acc.services.into_iter().collect(),
            processes_to_stop: acc.processes.into_iter().collect(),
            stop_foreign_vpn_cores: acc.stop_foreign_vpn_cores,
            clear_system_proxy: false,
        })
        .collect();

    // 4. Foreign Windows WinINET system proxy
    let proxy_srv = snapshot.system_proxy_server.trim();
    if snapshot.system_proxy_enabled && !proxy_srv.is_empty() {
        let is_ambi_own = snapshot
            .ambi_own_proxy_server
            .as_deref()
            .is_some_and(|own| own.eq_ignore_ascii_case(proxy_srv));
        if !is_ambi_own {
            items.push(ConflictItem {
                kind: ConflictKind::ForeignSystemProxy,
                title: "Включён сторонний системный прокси Windows".to_string(),
                detail: format!("WinINET ProxyServer = {proxy_srv}"),
                services_to_stop: Vec::new(),
                processes_to_stop: Vec::new(),
                stop_foreign_vpn_cores: false,
                clear_system_proxy: true,
            });
        }
    }

    ConflictReport { items }
}

struct OwnedScHandle(SC_HANDLE);
impl Drop for OwnedScHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

fn utf16_z_to_string(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end]).trim().to_string()
}

unsafe fn query_service_current_state(svc: SC_HANDLE) -> Option<windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    let buf = std::slice::from_raw_parts_mut(
        &mut status as *mut SERVICE_STATUS_PROCESS as *mut u8,
        size_of::<SERVICE_STATUS_PROCESS>(),
    );
    if QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(buf), &mut needed).is_ok() {
        Some(status.dwCurrentState)
    } else {
        None
    }
}

fn collect_running_processes() -> Vec<RunningProcessSnapshot> {
    let mut out = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return out;
        };
        let guard = OwnedHandle(snap);
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(guard.0, &mut entry).is_err() {
            return out;
        }
        loop {
            let pid = entry.th32ProcessID;
            if pid > 4 {
                let exe_name = utf16_z_to_string(&entry.szExeFile);
                let exe_low = exe_name.to_ascii_lowercase();
                if exe_low == "xray.exe"
                    || exe_low == "sing-box.exe"
                    || ALLOWED_CONFLICT_PROCESSES.contains(&exe_low.as_str())
                {
                    let exe_path = query_process_image_path(pid);
                    out.push(RunningProcessSnapshot {
                        pid,
                        exe_name,
                        exe_path,
                    });
                }
            }
            if Process32NextW(guard.0, &mut entry).is_err() {
                break;
            }
        }
    }
    out
}

fn collect_running_conflict_services() -> Vec<String> {
    let mut running = Vec::new();
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return running;
        };
        let scm_guard = OwnedScHandle(scm);

        for &svc_name in ALLOWED_APP_SERVICES.iter().chain(ALLOWED_DRIVER_SERVICES.iter()) {
            let svc_w = to_wide_null(svc_name);
            let Ok(svc) = OpenServiceW(scm_guard.0, PCWSTR(svc_w.as_ptr()), SERVICE_QUERY_STATUS)
            else {
                continue;
            };
            let svc_guard = OwnedScHandle(svc);
            if matches!(
                query_service_current_state(svc_guard.0),
                Some(SERVICE_RUNNING) | Some(SERVICE_START_PENDING)
            ) {
                running.push(svc_name.to_string());
            }
        }
    }
    running
}

pub fn detect_tun_conflicts(paths: &Paths) -> ConflictReport {
    let adapters = list_up_ipv4_adapters().unwrap_or_default();
    let processes = collect_running_processes();
    let running_services = collect_running_conflict_services();
    let (system_proxy_enabled, system_proxy_server) = get_system_proxy_status();
    let ambi_own_proxy_server = read_active_vpn_control(paths)
        .filter(|c| c.system_proxy_applied)
        .map(|c| format!("127.0.0.1:{}", c.sysproxy_port.unwrap_or(c.mixed_port)));

    let verified_kordon = crate::coexistence::read_verified_kordon_coexistence_with_dir();
    let kordon_coexistence_compatible = verified_kordon.is_some();
    let kordon_install_dir = verified_kordon.and_then(|(_, dir)| dir);

    let snapshot = SystemConflictSnapshot {
        adapters,
        processes,
        running_services,
        system_proxy_enabled,
        system_proxy_server,
        ambi_own_proxy_server,
        ambi_bin_root: paths.bin_root.to_string_lossy().into_owned(),
        kordon_coexistence_compatible,
        kordon_install_dir,
    };
    analyze_tun_conflicts(&snapshot)
}

fn stop_scm_service(scm: SC_HANDLE, svc_name: &str, wait_timeout: Duration) -> Result<bool, (bool, String)> {
    unsafe {
        let svc_w = to_wide_null(svc_name);
        let svc = match OpenServiceW(
            scm,
            PCWSTR(svc_w.as_ptr()),
            SERVICE_STOP | SERVICE_QUERY_STATUS,
        ) {
            Ok(h) => OwnedScHandle(h),
            Err(_) => {
                let err = GetLastError();
                if err == ERROR_SERVICE_DOES_NOT_EXIST {
                    return Ok(false);
                }
                if err == ERROR_ACCESS_DENIED {
                    return Err((true, format!("Нет прав администратора для остановки службы {svc_name}")));
                }
                return Err((false, format!("Не удалось открыть службу {svc_name}: {err:?}")));
            }
        };

        if query_service_current_state(svc.0) == Some(SERVICE_STOPPED) {
            return Ok(false);
        }

        let mut ctrl_status = SERVICE_STATUS::default();
        if ControlService(svc.0, SERVICE_CONTROL_STOP, &mut ctrl_status).is_err() {
            let err = GetLastError();
            if err == ERROR_ACCESS_DENIED {
                return Err((true, format!("Нет прав администратора для остановки службы {svc_name}")));
            }
            if query_service_current_state(svc.0) == Some(SERVICE_STOPPED) {
                return Ok(true);
            }
            return Err((false, format!("Не удалось остановить службу {svc_name} (код {})", err.0)));
        }

        let start = Instant::now();
        while start.elapsed() < wait_timeout {
            if query_service_current_state(svc.0) == Some(SERVICE_STOPPED) {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        Err((false, format!("Служба {svc_name} не остановилась за отведённое время")))
    }
}

fn terminate_pid_gracefully(
    pid: u32,
    expected_exe_name: &str,
    expected_exe_path: Option<&str>,
) -> Result<bool, (bool, String)> {
    unsafe {
        let proc_handle = match OpenProcess(
            PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        ) {
            Ok(h) => OwnedHandle(h),
            Err(_) => {
                let err = GetLastError();
                if err == ERROR_ACCESS_DENIED {
                    return Err((
                        true,
                        format!(
                            "Нет прав администратора для завершения {expected_exe_name} (PID {pid})"
                        ),
                    ));
                }
                return Ok(false);
            }
        };

        // Re-verify process identity on the opened handle to eliminate PID-reuse race before TerminateProcess.
        let Some(live_path) = query_process_image_path_handle(proc_handle.0) else {
            return Ok(false);
        };
        let live_name = Path::new(&live_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if !live_name.eq_ignore_ascii_case(expected_exe_name) {
            return Ok(false);
        }
        if let Some(exp_path) = expected_exe_path {
            if !live_path.eq_ignore_ascii_case(exp_path) {
                return Ok(false);
            }
        }

        if TerminateProcess(proc_handle.0, 0).is_err() {
            let err = GetLastError();
            if err == ERROR_ACCESS_DENIED {
                return Err((
                    true,
                    format!(
                        "Нет прав администратора для завершения {expected_exe_name} (PID {pid})"
                    ),
                ));
            }
            return Err((
                false,
                format!(
                    "Не удалось завершить {expected_exe_name} (PID {pid}, код {})",
                    err.0
                ),
            ));
        }
        let _ = WaitForSingleObject(proc_handle.0, 1500) == WAIT_OBJECT_0;
        Ok(true)
    }
}

/// Executes explicit user-confirmed cleanup of conflicting services and processes.
/// Never touches `WinINET` HKCU proxy (caller handles `clear_system_proxy` in user context).
pub fn resolve_conflicts_system(
    plan: &ConflictResolvePlan,
    ambi_bin_root: &Path,
) -> ConflictResolveResult {
    resolve_conflicts_system_for_session(plan, ambi_bin_root, None)
}

/// Same as `resolve_conflicts_system`, optionally restricting process termination to a single
/// interactive Windows session ID (used by `AmbiService` so non-admin users cannot kill another user's apps).
pub fn resolve_conflicts_system_for_session(
    plan: &ConflictResolvePlan,
    ambi_bin_root: &Path,
    session_id_filter: Option<u32>,
) -> ConflictResolveResult {
    let clean = sanitize_resolve_plan(plan);
    let mut res = ConflictResolveResult::default();

    let (app_services, driver_services): (Vec<String>, Vec<String>) = clean
        .services
        .into_iter()
        .partition(|s| !is_driver_service(s));

    // 1. Stop conflicting application/VPN services first
    if !app_services.is_empty() {
        unsafe {
            match OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) {
                Ok(scm) => {
                    let scm_guard = OwnedScHandle(scm);
                    for svc in &app_services {
                        match stop_scm_service(scm_guard.0, svc, Duration::from_millis(2500)) {
                            Ok(true) => res.stopped_services.push(svc.clone()),
                            Ok(false) => {}
                            Err((elev, msg)) => {
                                res.needs_elevation |= elev;
                                res.warnings.push(msg);
                            }
                        }
                    }
                }
                Err(e) => {
                    res.warnings.push(format!("OpenSCManagerW failed: {e}"));
                }
            }
        }
    }

    // 2. Terminate allowlisted conflicting processes (and foreign xray/sing-box cores if requested)
    if !clean.processes.is_empty() || clean.stop_foreign_vpn_cores {
        let running = collect_running_processes();
        let mut stopped_names = BTreeSet::new();
        for proc_info in running {
            let exe_low = proc_info.exe_name.to_ascii_lowercase();
            let should_stop = clean.processes.contains(&exe_low)
                || (clean.stop_foreign_vpn_cores
                    && is_foreign_vpn_core_exe(
                        &exe_low,
                        proc_info.exe_path.as_deref(),
                        ambi_bin_root,
                    ));
            if !should_stop {
                continue;
            }
            if let Some(target_session) = session_id_filter {
                if crate::win_util::process_session_id(proc_info.pid) != Some(target_session) {
                    continue;
                }
            }
            match terminate_pid_gracefully(
                proc_info.pid,
                &proc_info.exe_name,
                proc_info.exe_path.as_deref(),
            ) {
                Ok(true) => {
                    stopped_names.insert(proc_info.exe_name);
                }
                Ok(false) => {}
                Err((elev, msg)) => {
                    res.needs_elevation |= elev;
                    res.warnings.push(msg);
                }
            }
        }
        res.stopped_processes = stopped_names.into_iter().collect();
    }

    // 3. Stop kernel driver services (WinDivert) AFTER user-space anti-DPI processes exited
    if !driver_services.is_empty() {
        unsafe {
            match OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) {
                Ok(scm) => {
                    let scm_guard = OwnedScHandle(scm);
                    for svc in &driver_services {
                        match stop_scm_service(scm_guard.0, svc, Duration::from_millis(2000)) {
                            Ok(true) => res.stopped_services.push(svc.clone()),
                            Ok(false) => {}
                            Err((elev, msg)) => {
                                res.needs_elevation |= elev;
                                res.warnings.push(msg);
                            }
                        }
                    }
                }
                Err(e) => {
                    res.warnings.push(format!("OpenSCManagerW (drivers) failed: {e}"));
                }
            }
        }
    }

    // 4. Wait briefly for conflicting TUN adapters to tear down and flush DNS
    let wait_start = Instant::now();
    while wait_start.elapsed() < Duration::from_millis(1500) {
        let still_up = list_up_ipv4_adapters()
            .unwrap_or_default()
            .into_iter()
            .any(|a| is_conflicting_vpn_adapter(&a.alias, &a.description, a.if_type));
        if !still_up {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    flush_dns_cache();

    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_resolve_plan_enforces_strict_allowlist() {
        let dirty = ConflictResolvePlan {
            services: vec![
                "WinDivert".to_string(),
                "WinDefend".to_string(),
                "Dnscache".to_string(),
                "zapret".to_string(),
            ],
            processes: vec![
                "WINWS.EXE".to_string(),
                "explorer.exe".to_string(),
                "lsass.exe".to_string(),
                "happ.exe".to_string(),
            ],
            stop_foreign_vpn_cores: true,
            clear_system_proxy: true,
        };
        let clean = sanitize_resolve_plan(&dirty);
        assert_eq!(clean.services, vec!["WinDivert", "zapret"]);
        assert_eq!(clean.processes, vec!["happ.exe", "winws.exe"]);
        assert!(clean.stop_foreign_vpn_cores);
        assert!(clean.clear_system_proxy);
    }

    #[test]
    fn foreign_vpn_core_detection_never_matches_ambi_own_binaries() {
        let ambi_root = Path::new(r"C:\Program Files\Ambi");
        assert!(!is_foreign_vpn_core_exe(
            "xray.exe",
            Some(r"C:\Program Files\Ambi\bin\xray.exe"),
            ambi_root
        ));
        assert!(!is_foreign_vpn_core_exe(
            "sing-box.exe",
            Some(r"C:\Program Files\Ambi\bin\sing-box.exe"),
            ambi_root
        ));
        assert!(is_foreign_vpn_core_exe(
            "xray.exe",
            Some(r"C:\Users\Test\AppData\Local\Happ\xray.exe"),
            ambi_root
        ));
        assert!(is_foreign_vpn_core_exe(
            "sing-box.exe",
            Some(r"D:\Tools\v2rayN\bin\sing_box\sing-box.exe"),
            ambi_root
        ));
    }

    #[test]
    fn analyzes_happ_zapret_and_foreign_proxy_conflicts_with_dedup() {
        let snap = SystemConflictSnapshot {
            adapters: vec![
                ActiveAdapterInfo {
                    interface_index: 13,
                    alias: "Happ Tunnel".to_string(),
                    description: "Happ Tunnel".to_string(),
                    if_type: 53,
                    has_default_route: true,
                },
                ActiveAdapterInfo {
                    interface_index: 10,
                    alias: "rfvpn-tun".to_string(),
                    description: "Wintun Userspace Tunnel".to_string(),
                    if_type: 53,
                    has_default_route: false,
                },
            ],
            processes: vec![
                RunningProcessSnapshot {
                    pid: 100,
                    exe_name: "xray.exe".to_string(),
                    exe_path: Some(r"C:\Program Files\Ambi\bin\xray.exe".to_string()),
                },
                RunningProcessSnapshot {
                    pid: 101,
                    exe_name: "xray.exe".to_string(),
                    exe_path: Some(r"C:\Users\Test\AppData\Local\Happ\xray.exe".to_string()),
                },
                RunningProcessSnapshot {
                    pid: 102,
                    exe_name: "winws.exe".to_string(),
                    exe_path: Some(r"C:\zapret\winws.exe".to_string()),
                },
            ],
            running_services: vec!["WinDivert14".to_string(), "happd".to_string()],
            system_proxy_enabled: true,
            system_proxy_server: "127.0.0.1:10809".to_string(),
            ambi_own_proxy_server: Some("127.0.0.1:17808".to_string()),
            ambi_bin_root: r"C:\Program Files\Ambi".to_string(),
            kordon_coexistence_compatible: false,
            kordon_install_dir: None,
        };

        let report = analyze_tun_conflicts(&snap);
        assert_eq!(report.items.len(), 3);
        assert!(report.items.iter().any(|i| i.title.contains("Happ") && i.stop_foreign_vpn_cores));
        assert!(report
            .items
            .iter()
            .any(|i| i.title.contains("Zapret") && i.services_to_stop.contains(&"WinDivert14".to_string())));
        assert!(report
            .items
            .iter()
            .any(|i| i.kind == ConflictKind::ForeignSystemProxy && i.clear_system_proxy));

        let plan = report.to_resolve_plan();
        assert!(plan.processes.contains(&"winws.exe".to_string()));
        assert!(plan.services.contains(&"happd".to_string()));
        assert!(plan.services.contains(&"WinDivert14".to_string()));
        assert!(plan.stop_foreign_vpn_cores);
        assert!(plan.clear_system_proxy);
    }

    #[test]
    fn idle_vpn_helper_services_do_not_trigger_false_positive_conflicts() {
        let snap = SystemConflictSnapshot {
            adapters: vec![],
            processes: vec![
                RunningProcessSnapshot {
                    pid: 200,
                    exe_name: "happd.exe".to_string(),
                    exe_path: Some(r"C:\Program Files\Happ\happd.exe".to_string()),
                },
                RunningProcessSnapshot {
                    pid: 201,
                    exe_name: "warp-svc.exe".to_string(),
                    exe_path: None,
                },
            ],
            running_services: vec![
                "HappService".to_string(),
                "happd".to_string(),
                "CloudflareWARP".to_string(),
                "AmneziaVPN-service".to_string(),
            ],
            system_proxy_enabled: false,
            system_proxy_server: String::new(),
            ambi_own_proxy_server: None,
            ambi_bin_root: r"C:\Program Files\Ambi".to_string(),
            kordon_coexistence_compatible: false,
            kordon_install_dir: None,
        };

        let report = analyze_tun_conflicts(&snap);
        assert!(
            report.is_empty(),
            "idle background VPN services should not trigger conflicts: {:?}",
            report.items
        );
    }

    #[test]
    fn active_happ_tunnel_attaches_happ_service_and_daemon() {
        let snap = SystemConflictSnapshot {
            adapters: vec![ActiveAdapterInfo {
                interface_index: 21,
                alias: "Happ Tunnel".to_string(),
                description: "Happ Tunnel".to_string(),
                if_type: 53,
                has_default_route: true,
            }],
            processes: vec![RunningProcessSnapshot {
                pid: 200,
                exe_name: "happd.exe".to_string(),
                exe_path: Some(r"C:\Program Files\Happ\happd.exe".to_string()),
            }],
            running_services: vec!["HappService".to_string()],
            system_proxy_enabled: false,
            system_proxy_server: String::new(),
            ambi_own_proxy_server: None,
            ambi_bin_root: r"C:\Program Files\Ambi".to_string(),
            kordon_coexistence_compatible: false,
            kordon_install_dir: None,
        };

        let report = analyze_tun_conflicts(&snap);
        assert_eq!(report.items.len(), 1);
        let plan = report.to_resolve_plan();
        assert!(plan.services.contains(&"HappService".to_string()));
        assert!(plan.processes.contains(&"happd.exe".to_string()));
    }

    #[test]
    fn windivert_service_still_triggers_antidpi_conflict_without_adapter() {
        let snap = SystemConflictSnapshot {
            adapters: vec![],
            processes: vec![],
            running_services: vec!["WinDivert14".to_string()],
            system_proxy_enabled: false,
            system_proxy_server: String::new(),
            ambi_own_proxy_server: None,
            ambi_bin_root: r"C:\Program Files\Ambi".to_string(),
            kordon_coexistence_compatible: false,
            kordon_install_dir: None,
        };

        let report = analyze_tun_conflicts(&snap);
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].kind, ConflictKind::AntiDpi);
        assert!(report.to_resolve_plan().services.contains(&"WinDivert14".to_string()));
    }

    #[test]
    fn read_only_detect_tun_conflicts_smoke() {
        let tmp = std::env::temp_dir().join(format!(
            "rfvpn_conflicts_smoke_{}",
            std::process::id()
        ));
        let paths = Paths::from_data_root(&tmp).unwrap();
        let report = detect_tun_conflicts(&paths);
        // Read-only check must never panic or modify anything
        let _ = report.to_resolve_plan();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ambi_root_trailing_backslash_and_deferred_daemon_order() {
        let snap = SystemConflictSnapshot {
            adapters: vec![],
            processes: vec![
                // Own sing-box inside trailing-backslash root must NOT be flagged even if path has `\sing-box\`
                RunningProcessSnapshot {
                    pid: 100,
                    exe_name: "sing-box.exe".to_string(),
                    exe_path: Some(r"C:\Program Files\Ambi\sing-box\sing-box.exe".to_string()),
                },
                // Prefix-sibling directory `Ambi2` MUST be flagged as foreign
                RunningProcessSnapshot {
                    pid: 101,
                    exe_name: "sing-box.exe".to_string(),
                    exe_path: Some(r"C:\Program Files\Ambi2\sing-box\sing-box.exe".to_string()),
                },
                // Companion daemon listed BEFORE primary process must still attach via pass 2b
                RunningProcessSnapshot {
                    pid: 102,
                    exe_name: "happd.exe".to_string(),
                    exe_path: Some(r"C:\Program Files\Happ\happd.exe".to_string()),
                },
                RunningProcessSnapshot {
                    pid: 103,
                    exe_name: "Happ.exe".to_string(),
                    exe_path: Some(r"C:\Program Files\Happ\Happ.exe".to_string()),
                },
            ],
            running_services: vec![],
            system_proxy_enabled: false,
            system_proxy_server: String::new(),
            ambi_own_proxy_server: None,
            ambi_bin_root: r"C:\Program Files\Ambi\".to_string(),
            kordon_coexistence_compatible: false,
            kordon_install_dir: None,
        };

        let report = analyze_tun_conflicts(&snap);
        assert_eq!(report.items.len(), 2, "expected foreign Ambi2 core + Happ family");
        let plan = report.to_resolve_plan();
        assert!(plan.stop_foreign_vpn_cores);
        assert!(plan.processes.contains(&"happ.exe".to_string()));
        assert!(
            plan.processes.contains(&"happd.exe".to_string()),
            "deferred happd.exe must attach even when enumerated before Happ.exe"
        );
    }

    #[test]
    fn unverified_winws2_and_windivert_still_trigger_conflict() {
        let snap = SystemConflictSnapshot {
            adapters: vec![],
            processes: vec![RunningProcessSnapshot {
                pid: 401,
                exe_name: "winws2.exe".to_string(),
                exe_path: Some(r"C:\Kordon\winws2.exe".to_string()),
            }],
            running_services: vec!["WinDivert14".to_string()],
            system_proxy_enabled: false,
            system_proxy_server: String::new(),
            ambi_own_proxy_server: None,
            ambi_bin_root: r"C:\Program Files\Ambi".to_string(),
            kordon_coexistence_compatible: false,
            kordon_install_dir: None,
        };

        let report = analyze_tun_conflicts(&snap);
        assert_eq!(report.items.len(), 1);
        let plan = report.to_resolve_plan();
        assert!(plan.processes.contains(&"winws2.exe".to_string()));
        assert!(plan.services.contains(&"WinDivert14".to_string()));
    }

    #[test]
    fn verified_kordon_suppresses_winws2_and_windivert_but_keeps_goodbyedpi_and_legacy_zapret() {
        // Compatible Kordon alone -> zero conflicts (winws2 inside Kordon's install directory)
        let clean_snap = SystemConflictSnapshot {
            adapters: vec![],
            processes: vec![RunningProcessSnapshot {
                pid: 501,
                exe_name: "winws2.exe".to_string(),
                exe_path: Some(r"C:\Kordon\bin\winws2.exe".to_string()),
            }],
            running_services: vec!["WinDivert".to_string(), "WinDivert14".to_string()],
            system_proxy_enabled: false,
            system_proxy_server: String::new(),
            ambi_own_proxy_server: None,
            ambi_bin_root: r"C:\Program Files\Ambi".to_string(),
            kordon_coexistence_compatible: true,
            kordon_install_dir: Some(r"C:\Kordon".to_string()),
        };
        assert!(analyze_tun_conflicts(&clean_snap).is_empty());

        // Foreign winws2.exe outside Kordon's directory MUST still trigger a Zapret conflict
        // (and WinDivert service stays untouched while compatible Kordon is active).
        let foreign_winws2_snap = SystemConflictSnapshot {
            adapters: vec![],
            processes: vec![RunningProcessSnapshot {
                pid: 510,
                exe_name: "winws2.exe".to_string(),
                exe_path: Some(r"C:\zapret2\winws2.exe".to_string()),
            }],
            running_services: vec!["WinDivert".to_string(), "WinDivert14".to_string()],
            system_proxy_enabled: false,
            system_proxy_server: String::new(),
            ambi_own_proxy_server: None,
            ambi_bin_root: r"C:\Program Files\Ambi".to_string(),
            kordon_coexistence_compatible: true,
            kordon_install_dir: Some(r"C:\Kordon".to_string()),
        };
        let foreign_report = analyze_tun_conflicts(&foreign_winws2_snap);
        assert_eq!(foreign_report.items.len(), 1);
        assert!(foreign_report.to_resolve_plan().processes.contains(&"winws2.exe".to_string()));
        assert!(!foreign_report.to_resolve_plan().services.contains(&"WinDivert".to_string()));

        // Compatible Kordon + GoodbyeDPI + legacy winws.exe -> flags both, does NOT stop WinDivert
        let mixed_snap = SystemConflictSnapshot {
            adapters: vec![],
            processes: vec![
                RunningProcessSnapshot {
                    pid: 501,
                    exe_name: "winws2.exe".to_string(),
                    exe_path: Some(r"C:\Kordon\winws2.exe".to_string()),
                },
                RunningProcessSnapshot {
                    pid: 502,
                    exe_name: "winws.exe".to_string(),
                    exe_path: Some(r"C:\zapret\winws.exe".to_string()),
                },
                RunningProcessSnapshot {
                    pid: 503,
                    exe_name: "goodbyedpi.exe".to_string(),
                    exe_path: Some(r"C:\gdpi\goodbyedpi.exe".to_string()),
                },
            ],
            running_services: vec![
                "WinDivert".to_string(),
                "WinDivert14".to_string(),
                "zapret".to_string(),
            ],
            system_proxy_enabled: false,
            system_proxy_server: String::new(),
            ambi_own_proxy_server: None,
            ambi_bin_root: r"C:\Program Files\Ambi".to_string(),
            kordon_coexistence_compatible: true,
            kordon_install_dir: Some(r"C:\Kordon".to_string()),
        };
        let report = analyze_tun_conflicts(&mixed_snap);
        assert_eq!(report.items.len(), 2);
        let plan = report.to_resolve_plan();
        assert!(plan.processes.contains(&"winws.exe".to_string()));
        assert!(plan.processes.contains(&"goodbyedpi.exe".to_string()));
        assert!(!plan.processes.contains(&"winws2.exe".to_string()));
        assert!(plan.services.contains(&"zapret".to_string()));
        assert!(!plan.services.contains(&"WinDivert".to_string()));
        assert!(!plan.services.contains(&"WinDivert14".to_string()));
    }
}
