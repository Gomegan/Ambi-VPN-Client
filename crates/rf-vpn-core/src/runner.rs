use crate::ipc::{send_control_request, ControlServer};
use crate::local_dns::LocalDirectDnsServer;
use crate::models::{AppMode, AppState, ControlInfo, RoutePolicy, TunStack};
use crate::parser::parse_subscription_text;
use crate::singbox_gen::{
    build_selector_plan_for_paths, generate_singbox_config_desktop_with_local_dns,
    load_or_create_clash_secret, random_hex, RuntimePorts, DEFAULT_MIXED_INBOUND_PORT,
};
use crate::store::{load_state, resolve_nodes_from_state};
use crate::win_net::{
    clear_system_proxy, detect_physical_nic, flush_dns_cache, get_system_proxy_status, is_elevated,
    is_pid_alive, launch_elevated, open_url_unelevated, restore_or_clear_system_proxy,
    set_system_proxy_with_backup, JobGuard, OwnerProcessWatch, WinInetProxyBackup,
};
use crate::xray_gen::{generate_xray_config_ex, XrayGenOptions};

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static CONSOLE_STOP: AtomicBool = AtomicBool::new(false);
static PROXY_ACTIVE: AtomicBool = AtomicBool::new(false);
static CLEANUP_DONE: AtomicBool = AtomicBool::new(false);
static ACTIVE_PROXY_RUNTIME_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

fn clear_active_system_proxy_best_effort() {
    let dir_opt = ACTIVE_PROXY_RUNTIME_DIR
        .lock()
        .ok()
        .and_then(|g| g.clone());
    if let Some(dir) = dir_opt {
        let _ = restore_or_clear_system_proxy(&dir);
    } else {
        let _ = clear_system_proxy();
    }
}

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> windows::Win32::Foundation::BOOL {
    if PROXY_ACTIVE.swap(false, Ordering::SeqCst) {
        clear_active_system_proxy_best_effort();
    }
    CONSOLE_STOP.store(true, Ordering::SeqCst);

    let start = Instant::now();
    while !CLEANUP_DONE.load(Ordering::SeqCst) && start.elapsed() < Duration::from_millis(2500) {
        std::thread::sleep(Duration::from_millis(25));
    }
    windows::Win32::Foundation::TRUE
}

pub use crate::paths::Paths;

fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".ambi-write-probe-{}", std::process::id()));
    match fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn seed_rules_dir_if_needed(src_rules: &Path, dst_rules: &Path) {
    if !src_rules.is_dir() {
        return;
    }
    let _ = fs::create_dir_all(dst_rules);
    if let Ok(entries) = fs::read_dir(src_rules) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Some(name) = p.file_name() {
                    let target = dst_rules.join(name);
                    if !target.exists() {
                        let _ = fs::copy(&p, &target);
                    }
                }
            }
        }
    }
}

fn is_dir_under_program_files(dir: &Path) -> bool {
    let norm = dir
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(pf) = std::env::var(env_key) {
            let pf_norm = pf
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            if !pf_norm.is_empty() && (norm == pf_norm || norm.starts_with(&format!("{pf_norm}\\"))) {
                return true;
            }
        }
    }
    false
}

fn default_installed_data_root() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        if !local_app_data.trim().is_empty() {
            return PathBuf::from(local_app_data).join("Ambi");
        }
    }
    if let Ok(app_data) = std::env::var("APPDATA") {
        if !app_data.trim().is_empty() {
            return PathBuf::from(app_data).join("Ambi");
        }
    }
    std::env::temp_dir().join("Ambi")
}

fn resolve_bin_root() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    if let Some(exe_dir) = exe.parent() {
        for anc in exe_dir.ancestors().take(10) {
            if anc.join("bin").join("sing-box.exe").exists() {
                return Ok(anc.to_path_buf());
            }
        }
    }

    let cwd = std::env::current_dir().map_err(|e| format!("current_dir failed: {e}"))?;
    for anc in cwd.ancestors().take(8) {
        if anc.join("bin").join("sing-box.exe").exists() {
            return Ok(anc.to_path_buf());
        }
    }

    Err(format!(
        "Не найдена папка bin\\sing-box.exe рядом с проектом (искали от {})",
        exe.display()
    ))
}

pub fn format_dir_for_cli(path: &Path) -> String {
    let s = path.to_string_lossy();
    if s.len() > 3 && s.ends_with('\\') {
        s.trim_end_matches('\\').to_string()
    } else if s.ends_with('\\') {
        format!("{s}\\")
    } else {
        s.into_owned()
    }
}

/// Locates `rf-vpn-runner.exe` next to the current binary or in `paths.bin_root`.
/// Never trusts user-writable `paths.root` when installed separately from `paths.bin_root`.
pub fn resolve_runner_exe(paths: &Paths) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    if exe
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case("rf-vpn-runner.exe"))
        .unwrap_or(false)
    {
        return Ok(exe);
    }

    let mut candidates = Vec::new();
    if let Some(exe_dir) = exe.parent() {
        candidates.push(exe_dir.join("rf-vpn-runner.exe"));
    }
    candidates.push(paths.bin_root.join("rf-vpn-runner.exe"));
    if cfg!(debug_assertions) {
        candidates.push(paths.bin_root.join("target").join("debug").join("rf-vpn-runner.exe"));
        candidates.push(paths.bin_root.join("target").join("release").join("rf-vpn-runner.exe"));
    }

    for candidate in &candidates {
        if candidate.is_file() {
            return Ok(candidate.clone());
        }
    }

    Err(format!(
        "Не найден бинарник rf-vpn-runner.exe (проверено: {})",
        candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

impl Paths {
    pub fn resolve() -> Result<Self, String> {
        Self::resolve_with_data_dir(None)
    }

    /// Resolves isolated per-user paths for `AmbiService` (`LocalSystem`).
    /// Security: NEVER creates or writes anything under user-writable `data_dir`!
    /// - Secret configs, `clash-secret.txt`, `scan-cache.json`, and staged rule-sets go into
    ///   `%ProgramData%\Ambi\service-runtime\configs\<client_sid>\` (SYSTEM + Admins only).
    /// - `control.json` and logs go into `%ProgramData%\Ambi\service-runtime\state\<client_sid>\`
    ///   (SYSTEM + Admins write, `<client_sid>` read-only).
    pub fn resolve_for_service(
        service_bin_root: &Path,
        data_dir: &Path,
        client_sid: &str,
    ) -> Result<Self, String> {
        let bin_root = std::path::absolute(service_bin_root)
            .map_err(|e| format!("service bin_root failed: {e}"))?;
        crate::win_util::check_ancestors_and_self_no_reparse(&bin_root)?;
        if !bin_root.join("bin").join("sing-box.exe").is_file() {
            return Err("В каталоге службы отсутствует bin\\sing-box.exe".to_string());
        }
        let root = std::path::absolute(data_dir)
            .map_err(|e| format!("service data_dir failed: {e}"))?;
        let data_sub = root.join("data");
        let (configs_dir, state_dir) =
            crate::win_util::ensure_secure_service_user_dirs(client_sid)?;
        let service_rules_dir = configs_dir.join("rules");

        Ok(Self {
            ui_dir: bin_root.join("ui"),
            bin_singbox: bin_root.join("bin").join("sing-box.exe"),
            bin_xray: bin_root.join("bin").join("xray.exe"),
            singbox_cfg: configs_dir.join("sing-box.json"),
            xray_cfg: configs_dir.join("xray.json"),
            pending_meta: configs_dir.join("pending-meta.json"),
            control_file: state_dir.join("control.json"),
            singbox_log: state_dir.join("sing-box.log"),
            xray_log: state_dir.join("xray.log"),
            runner_log: state_dir.join("runner.log"),
            tray_log: state_dir.join("tray.log"),
            default_input: bin_root.join("templates").join("sample-nodes.txt"),
            state_file: data_sub.join("state.json"),
            bin_root,
            runtime_dir: configs_dir,
            data_dir: data_sub,
            rules_dir: service_rules_dir,
            root,
        })
    }

    pub fn resolve_with_data_dir(data_dir_override: Option<&Path>) -> Result<Self, String> {
        // Security: always locate executable binaries relative to current_exe(), NEVER from
        // a user-writable `--data-dir` (prevents `%LOCALAPPDATA%\Ambi\bin` UAC hijack).
        let bin_root = resolve_bin_root()?;

        let root = match data_dir_override {
            Some(dir) => std::path::absolute(dir).map_err(|e| format!("absolute path failed: {e}"))?,
            None => {
                if bin_root.join("portable.flag").exists() {
                    bin_root.clone()
                } else if is_dir_under_program_files(&bin_root) {
                    default_installed_data_root()
                } else if bin_root.join("data").join("state.json").exists() || is_dir_writable(&bin_root) {
                    bin_root.clone()
                } else {
                    default_installed_data_root()
                }
            }
        };

        if root != bin_root {
            seed_rules_dir_if_needed(&bin_root.join("rules"), &root.join("rules"));
        }

        let runtime_dir = root.join("runtime");
        let data_dir = root.join("data");
        let rules_dir = root.join("rules");
        fs::create_dir_all(&runtime_dir)
            .map_err(|e| format!("Не удалось создать runtime: {e}"))?;
        fs::create_dir_all(&data_dir)
            .map_err(|e| format!("Не удалось создать data: {e}"))?;

        Ok(Self {
            ui_dir: bin_root.join("ui"),
            bin_singbox: bin_root.join("bin").join("sing-box.exe"),
            bin_xray: bin_root.join("bin").join("xray.exe"),
            singbox_cfg: runtime_dir.join("sing-box.json"),
            xray_cfg: runtime_dir.join("xray.json"),
            pending_meta: runtime_dir.join("pending-meta.json"),
            control_file: runtime_dir.join("control.json"),
            singbox_log: runtime_dir.join("sing-box.log"),
            xray_log: runtime_dir.join("xray.log"),
            runner_log: runtime_dir.join("runner.log"),
            tray_log: runtime_dir.join("tray.log"),
            default_input: bin_root.join("templates").join("sample-nodes.txt"),
            state_file: data_dir.join("state.json"),
            bin_root,
            runtime_dir,
            data_dir,
            rules_dir,
            root,
        })
    }
}

const SERVICE_RULE_FILES_SRS: &[&str] = &[
    "geoip-ru.srs",
    "geosite-category-ru.srs",
    "geosite-category-gov-ru.srs",
    "geosite-category-bank-ru.srs",
    "geosite-category-ecommerce-ru.srs",
    "geosite-category-education-ru.srs",
    "geosite-category-media-ru.srs",
];

const SERVICE_RULE_FILES_JSON: &[&str] = &[
    "user-direct.json",
    "user-eu.json",
    "user-us.json",
    "user-block.json",
];

/// Writes pre-read, validated rule bytes (`*.srs` or `user-*.json`) into `AmbiService`'s
/// isolated SYSTEM-only `rules/` directory atomically.
pub fn write_staged_service_rule_bytes(
    dst_rules_dir: &Path,
    file_name: &str,
    bytes: &[u8],
    is_srs: bool,
) -> Result<(), String> {
    if is_srs {
        crate::geo_update::validate_srs_bytes(bytes)?;
    } else {
        let v: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|e| format!("Некорректный JSON правил {file_name}: {e}"))?;
        if !v.is_object() {
            return Err(format!("Ожидался JSON-объект в {file_name}"));
        }
    }
    fs::create_dir_all(dst_rules_dir)
        .map_err(|e| format!("Не удалось создать служебную папку правил: {e}"))?;
    let dst = dst_rules_dir.join(file_name);
    let tmp = dst_rules_dir.join(format!(
        "{file_name}.tmp.{}.{}",
        std::process::id(),
        random_hex(4)
    ));
    fs::write(&tmp, bytes)
        .map_err(|e| format!("Не удалось записать {}: {e}", tmp.display()))?;
    crate::win_util::atomic_replace_file(&tmp, &dst).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(())
}

/// Safely copies validated rule files (`.srs` and `user-*.json`) into `AmbiService`'s isolated
/// SYSTEM-only runtime directory without following symlinks/junctions.
#[allow(dead_code)]
pub fn stage_service_rules(
    bin_rules_dir: &Path,
    user_rules_dir: &Path,
    dst_rules_dir: &Path,
    only_user_json: bool,
) -> Result<(), String> {
    const MAX_RULE_FILE_BYTES: u64 = 16 * 1024 * 1024;
    fs::create_dir_all(dst_rules_dir)
        .map_err(|e| format!("Не удалось создать служебную папку правил: {e}"))?;

    let copy_checked = |src: &Path, dst: &Path, is_srs: bool| -> Result<(), String> {
        let exists = crate::win_util::check_optional_path_no_reparse(src)?;
        if !exists {
            return Ok(());
        }
        let meta = fs::symlink_metadata(src)
            .map_err(|e| format!("Не удалось прочитать метаданные {}: {e}", src.display()))?;
        if !meta.is_file() || meta.len() > MAX_RULE_FILE_BYTES {
            return Err(format!("Некорректный файл правил: {}", src.display()));
        }
        let bytes = fs::read(src)
            .map_err(|e| format!("Не удалось прочитать {}: {e}", src.display()))?;
        if is_srs {
            crate::geo_update::validate_srs_bytes(&bytes)?;
        } else {
            let v: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|e| format!("Некорректный JSON правил {}: {e}", src.display()))?;
            if !v.is_object() {
                return Err(format!("Ожидался JSON-объект в {}", src.display()));
            }
        }
        let tmp = dst.with_extension("stage.tmp");
        fs::write(&tmp, &bytes)
            .map_err(|e| format!("Не удалось записать {}: {e}", tmp.display()))?;
        crate::win_util::atomic_replace_file(&tmp, dst).inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })?;
        Ok(())
    };

    if !only_user_json {
        for name in SERVICE_RULE_FILES_SRS {
            let user_src = user_rules_dir.join(name);
            let bin_src = bin_rules_dir.join(name);
            let dst = dst_rules_dir.join(name);
            if user_src.is_file() {
                if copy_checked(&user_src, &dst, true).is_err() && bin_src.is_file() {
                    copy_checked(&bin_src, &dst, true)?;
                }
            } else if bin_src.is_file() {
                copy_checked(&bin_src, &dst, true)?;
            }
        }
    }

    for name in SERVICE_RULE_FILES_JSON {
        let user_src = user_rules_dir.join(name);
        let bin_src = bin_rules_dir.join(name);
        let dst = dst_rules_dir.join(name);
        if user_src.is_file() {
            copy_checked(&user_src, &dst, false)?;
        } else if !only_user_json && bin_src.is_file() {
            copy_checked(&bin_src, &dst, false)?;
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedMeta {
    pub node_count: usize,
    pub has_xray_bridge: bool,
    pub clash_secret: String,
    #[serde(default)]
    pub local_proxy_user: String,
    #[serde(default)]
    pub local_proxy_password: String,
    pub test_socks_password: String,
    #[serde(default)]
    pub telemetry_socks_user: String,
    #[serde(default)]
    pub telemetry_socks_password: String,
    pub ports: RuntimePorts,
    pub route_policy: RoutePolicy,
    #[serde(default)]
    pub active_node_tags: Vec<String>,
    #[serde(default)]
    pub app_rules_hash: Option<String>,
}

pub fn generate_from_state_and_validate(
    paths: &Paths,
    state: &AppState,
    mode_override: Option<AppMode>,
) -> Result<GeneratedMeta, String> {
    generate_from_state_with_sysproxy(paths, state, mode_override, false)
}

pub fn generate_from_state_with_sysproxy(
    paths: &Paths,
    state: &AppState,
    mode_override: Option<AppMode>,
    need_sysproxy: bool,
) -> Result<GeneratedMeta, String> {
    generate_from_state_with_options(paths, state, mode_override, need_sysproxy, None)
}

fn generate_from_state_with_options(
    paths: &Paths,
    state: &AppState,
    mode_override: Option<AppMode>,
    need_sysproxy: bool,
    local_direct_dns_port: Option<u16>,
) -> Result<GeneratedMeta, String> {
    let (nodes, _) = resolve_nodes_from_state(paths, state)?;
    let mode = mode_override.unwrap_or(state.mode);
    generate_for_nodes_inner(
        paths,
        &nodes,
        state,
        mode,
        need_sysproxy,
        local_direct_dns_port,
    )
}

pub fn generate_and_validate(
    paths: &Paths,
    input_path: Option<&Path>,
    mode: AppMode,
    stack: TunStack,
    direct_dns_ip: &str,
) -> Result<GeneratedMeta, String> {
    generate_and_validate_with_sysproxy(paths, input_path, mode, stack, direct_dns_ip, false)
}

pub fn generate_and_validate_with_sysproxy(
    paths: &Paths,
    input_path: Option<&Path>,
    mode: AppMode,
    stack: TunStack,
    direct_dns_ip: &str,
    need_sysproxy: bool,
) -> Result<GeneratedMeta, String> {
    generate_and_validate_with_options(
        paths,
        input_path,
        mode,
        stack,
        direct_dns_ip,
        need_sysproxy,
        None,
    )
}

fn generate_and_validate_with_options(
    paths: &Paths,
    input_path: Option<&Path>,
    mode: AppMode,
    stack: TunStack,
    direct_dns_ip: &str,
    need_sysproxy: bool,
    local_direct_dns_port: Option<u16>,
) -> Result<GeneratedMeta, String> {
    let mut state = load_state(paths);
    state.stack = stack;
    state.direct_dns = direct_dns_ip.to_string();

    let nodes = if let Some(p) = input_path {
        let raw = fs::read_to_string(p)
            .map_err(|e| format!("Не удалось прочитать файл узлов {}: {e}", p.display()))?;
        parse_subscription_text(&raw)?
    } else {
        let (n, _) = resolve_nodes_from_state(paths, &state)?;
        n
    };
    generate_for_nodes_inner(
        paths,
        &nodes,
        &state,
        mode,
        need_sysproxy,
        local_direct_dns_port,
    )
}

pub fn generate_for_nodes(
    paths: &Paths,
    nodes: &[crate::models::Node],
    state: &AppState,
    mode: AppMode,
) -> Result<GeneratedMeta, String> {
    generate_for_nodes_inner(paths, nodes, state, mode, false, None)
}

fn generate_for_nodes_inner(
    paths: &Paths,
    nodes: &[crate::models::Node],
    state: &AppState,
    mode: AppMode,
    need_sysproxy: bool,
    local_direct_dns_port: Option<u16>,
) -> Result<GeneratedMeta, String> {
    let ports = crate::singbox_gen::allocate_runtime_ports_with_sysproxy(
        need_sysproxy && mode == AppMode::Proxy,
    )?;
    let clash_secret = load_or_create_clash_secret(&paths.runtime_dir)?;
    let direct_dns_ip = if state.direct_dns.trim().is_empty() {
        "77.88.8.8"
    } else {
        state.direct_dns.trim()
    };

    let doh_report = crate::doh_probe::probe_bootstrap_doh_blocking();
    if !doh_report.summary.is_empty() {
        append_runner_log(
            paths,
            &format!("[INFO] DoH-зонд (Windows): {}", doh_report.summary),
        );
    }

    let scan_cache = crate::store::load_scan_cache_at(&paths.runtime_dir);
    let per_node_frag_ids: std::collections::HashSet<String> = nodes
        .iter()
        .filter(|n| {
            scan_cache
                .get(&n.key)
                .or_else(|| scan_cache.get(&n.tag))
                .filter(|m| {
                    m.measured_via_bridge.is_none()
                        || m.measured_via_bridge == Some(n.needs_xray_bridge)
                })
                .and_then(|m| m.needs_fragment)
                == Some(true)
        })
        .map(|n| n.id.clone())
        .collect();

    let xray_opts = XrayGenOptions {
        allow_insecure_tls: state.allow_insecure_tls,
        force_tls_fragment: state.force_tls_fragment,
        per_node_fragment_ids: if !per_node_frag_ids.is_empty() {
            Some(&per_node_frag_ids)
        } else {
            None
        },
        probed_doh_urls: if !doh_report.working_xray_urls.is_empty() {
            Some(doh_report.working_xray_urls.as_slice())
        } else {
            None
        },
        failed_doh_urls: if !doh_report.failed_xray_urls.is_empty() {
            Some(doh_report.failed_xray_urls.as_slice())
        } else {
            None
        },
    };
    let (xray_routes, has_xray_bridge) = match generate_xray_config_ex(
        nodes,
        ports.xray_bridge_port,
        direct_dns_ip,
        &xray_opts,
    ) {
            Some((xray_json, routes)) => {
                let text = serde_json::to_string_pretty(&xray_json)
                    .map_err(|e| format!("Ошибка сериализации xray.json: {e}"))?;
                fs::write(&paths.xray_cfg, text.as_bytes())
                    .map_err(|e| format!("Ошибка записи {}: {e}", paths.xray_cfg.display()))?;
                (routes, true)
            }
            None => {
                let _ = fs::remove_file(&paths.xray_cfg);
                (Vec::new(), false)
            }
        };

    let physical_nic = if mode == AppMode::Tun {
        detect_physical_nic().ok()
    } else {
        None
    };
    if let Some(ref nic) = physical_nic {
        append_runner_log(
            paths,
            &format!(
                "[INFO] Физический адаптер для исходящего трафика TUN: '{}' [IfIndex={}, IPv6={}]",
                nic.alias,
                nic.interface_index,
                if nic.has_ipv6 { "да" } else { "нет" }
            ),
        );
    }

    let sb_gen = generate_singbox_config_desktop_with_local_dns(
        &paths.root,
        &paths.ui_dir,
        Some(&paths.rules_dir),
        Some(&paths.runtime_dir),
        nodes,
        &xray_routes,
        state,
        mode,
        ports,
        clash_secret,
        physical_nic.as_ref().map(|n| n.alias.as_str()),
        doh_report.best_bootstrap_ip.as_deref(),
        physical_nic.as_ref().is_some_and(|n| n.has_ipv6),
        local_direct_dns_port,
    )?;
    let sb_text = serde_json::to_string_pretty(&sb_gen.config)
        .map_err(|e| format!("Ошибка сериализации sing-box.json: {e}"))?;
    fs::write(&paths.singbox_cfg, sb_text.as_bytes())
        .map_err(|e| format!("Ошибка записи {}: {e}", paths.singbox_cfg.display()))?;

    validate_configs(paths, has_xray_bridge)?;

    let meta = GeneratedMeta {
        node_count: nodes.len(),
        has_xray_bridge,
        clash_secret: sb_gen.clash_secret,
        local_proxy_user: sb_gen.local_proxy_user,
        local_proxy_password: sb_gen.local_proxy_password,
        test_socks_password: sb_gen.test_socks_password,
        telemetry_socks_user: sb_gen.telemetry_socks_user,
        telemetry_socks_password: sb_gen.telemetry_socks_password,
        ports,
        route_policy: state.route_policy,
        active_node_tags: sb_gen.all_tags,
        app_rules_hash: Some(crate::app_rules::compute_app_rules_hash(state)),
    };
    let meta_text = serde_json::to_string_pretty(&meta).map_err(|e| format!("{e}"))?;
    fs::write(&paths.pending_meta, meta_text.as_bytes())
        .map_err(|e| format!("Ошибка записи pending-meta.json: {e}"))?;

    Ok(meta)
}

pub fn validate_configs(paths: &Paths, check_xray: bool) -> Result<(), String> {
    let mut sb_cmd = Command::new(&paths.bin_singbox);
    sb_cmd
        .args(["check", "--disable-color", "-c"])
        .arg(&paths.singbox_cfg)
        .current_dir(&paths.bin_root)
        .stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        sb_cmd.creation_flags(0x08000000);
    }
    let sb_out = sb_cmd
        .output()
        .map_err(|e| format!("Не удалось запустить sing-box check: {e}"))?;

    if !sb_out.status.success() {
        let stderr = String::from_utf8_lossy(&sb_out.stderr);
        let stdout = String::from_utf8_lossy(&sb_out.stdout);
        return Err(format!("sing-box check завершился с ошибкой:\n{stdout}\n{stderr}"));
    }

    if check_xray && paths.xray_cfg.exists() {
        let mut xr_cmd = Command::new(&paths.bin_xray);
        xr_cmd
            .args(["run", "-test", "-c"])
            .arg(&paths.xray_cfg)
            .current_dir(&paths.bin_root)
            .stdin(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            xr_cmd.creation_flags(0x08000000);
        }
        let xr_out = xr_cmd
            .output()
            .map_err(|e| format!("Не удалось запустить xray run -test: {e}"))?;

        if !xr_out.status.success() {
            let stderr = String::from_utf8_lossy(&xr_out.stderr);
            let stdout = String::from_utf8_lossy(&xr_out.stdout);
            return Err(format!("xray run -test завершился с ошибкой:\n{stdout}\n{stderr}"));
        }
    }

    Ok(())
}

#[derive(Debug, Clone)]
pub struct CoreVersions {
    pub singbox: String,
    pub xray: String,
}

fn run_version_cmd(bin_path: &Path, args: &[&str]) -> Option<String> {
    if !bin_path.is_file() {
        return None;
    }
    let mut cmd = Command::new(bin_path);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let out = cmd.output().ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let trimmed = combined.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

pub fn parse_singbox_version(output: &str) -> Option<String> {
    for line in output.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("sing-box version ") {
            let v = rest.split_whitespace().next().unwrap_or("").trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub fn parse_xray_version(output: &str) -> Option<String> {
    for line in output.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Xray ") {
            let v = rest.split_whitespace().next().unwrap_or("").trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub fn detect_core_versions(paths: &Paths) -> CoreVersions {
    let singbox = run_version_cmd(&paths.bin_singbox, &["version"])
        .and_then(|o| parse_singbox_version(&o))
        .unwrap_or_else(|| "—".to_string());
    let xray = run_version_cmd(&paths.bin_xray, &["version"])
        .and_then(|o| parse_xray_version(&o))
        .unwrap_or_else(|| "—".to_string());
    CoreVersions { singbox, xray }
}

fn read_control_file_if_live(path: &Path, require_service: bool) -> Option<ControlInfo> {
    let raw = fs::read_to_string(path).ok()?;
    let info: ControlInfo = serde_json::from_str(&raw).ok()?;
    if require_service && !info.managed_by_service {
        return None;
    }
    if is_pid_alive(info.pid) {
        // Guard against PID reuse: if we can inspect the process image path, verify it is
        // actually `rf-vpn-runner.exe`; if access is denied (SYSTEM/elevated), confirm IPC port listens.
        if let Some(img) = crate::win_util::query_process_image_path(info.pid) {
            let is_runner = Path::new(&img)
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("rf-vpn-runner.exe"));
            if is_runner {
                return Some(info);
            }
            return None;
        }
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], info.port));
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
            return Some(info);
        }
        return None;
    }
    if info.managed_by_service {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], info.port));
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
            return Some(info);
        }
    }
    None
}

pub fn read_active_control(paths: &Paths) -> Option<ControlInfo> {
    if let Some(info) = read_control_file_if_live(&paths.control_file, false) {
        return Some(info);
    }
    // Check read-only per-SID service state dir ONLY for non-portable installs using `AmbiService`
    // (portable builds and isolated test roots must never attach to the system service's control.json).
    if !paths.is_portable() {
        if let Some(svc_state_dir) = crate::win_util::current_user_service_state_dir() {
            let svc_ctrl = svc_state_dir.join("control.json");
            if svc_ctrl != paths.control_file {
                if let Some(info) = read_control_file_if_live(&svc_ctrl, true) {
                    return Some(info);
                }
            }
        }
    }
    None
}

pub fn read_active_vpn_control(paths: &Paths) -> Option<ControlInfo> {
    read_active_control(paths).filter(|info| !info.scan_only)
}

pub fn stop_active(paths: &Paths) -> Result<(), String> {
    if let Some(ctrl) = read_active_control(paths) {
        if ctrl.managed_by_service {
            crate::service_ipc::service_stop_tun(paths)?;
            let svc_ctrl_path = crate::win_util::current_user_service_state_dir()
                .map(|d| d.join("control.json"));
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(3) {
                let still_exists = paths.control_file.exists()
                    || svc_ctrl_path.as_ref().is_some_and(|p| p.exists());
                if !still_exists {
                    break;
                }
                std::thread::sleep(Duration::from_millis(80));
            }
            flush_dns_cache();
            return Ok(());
        }
        send_control_request(&ctrl, "POST", "/stop")?;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if !is_pid_alive(ctrl.pid) {
                let _ = fs::remove_file(&paths.control_file);
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        return Err("Процесс не завершился за 5 секунд; используйте reset-network.ps1".to_string());
    }
    let _ = restore_or_clear_system_proxy(&paths.runtime_dir);
    let _ = fs::remove_file(&paths.control_file);
    let _ = fs::remove_file(&paths.singbox_cfg);
    let _ = fs::remove_file(&paths.xray_cfg);
    let _ = fs::remove_file(&paths.pending_meta);
    flush_dns_cache();
    println!("Активный раннер rf-vpn не найден (системный прокси и кэш DNS проверены).");
    Ok(())
}

/// Launches Proxy or TUN mode in background from a non-elevated Tray / Web Panel process,
/// returning ControlInfo once `/health` responds.
pub fn start_background_from_state(
    paths: &Paths,
    state: &AppState,
    mode: AppMode,
    apply_system_proxy: bool,
) -> Result<ControlInfo, String> {
    start_background_inner(paths, state, mode, apply_system_proxy, false, None)
}

pub fn start_background_from_state_with_conflict_plan(
    paths: &Paths,
    state: &AppState,
    mode: AppMode,
    apply_system_proxy: bool,
    resolve_plan_file: Option<&Path>,
) -> Result<ControlInfo, String> {
    start_background_inner(paths, state, mode, apply_system_proxy, false, resolve_plan_file)
}

/// Launches a temporary non-sysproxy Proxy runner exclusively for node scanning (`scan_only = true`),
/// so the UI and tray remain in Disconnected state until the user explicitly connects VPN.
pub fn start_scan_runner_from_state(paths: &Paths, state: &AppState) -> Result<ControlInfo, String> {
    start_background_inner(paths, state, AppMode::Proxy, false, true, None)
}

fn start_background_inner(
    paths: &Paths,
    state: &AppState,
    mode: AppMode,
    apply_system_proxy: bool,
    scan_only: bool,
    resolve_plan_file: Option<&Path>,
) -> Result<ControlInfo, String> {
    if let Some(existing) = read_active_control(paths) {
        if existing.scan_only && !scan_only {
            let _ = stop_active(paths);
        } else if send_control_request(&existing, "GET", "/health").is_ok() {
            return Err(format!(
                "VPN уже запущен (PID {}, режим {:?})",
                existing.pid, existing.mode
            ));
        }
    }

    let gui_pid = std::process::id();
    if !scan_only && mode == AppMode::Tun && resolve_plan_file.is_none() {
        match crate::service_ipc::try_service_start_tun_with_owner(paths, state, Some(gui_pid)) {
            crate::service_ipc::ServiceStartOutcome::Started(ctrl) => return Ok(*ctrl),
            crate::service_ipc::ServiceStartOutcome::Failed(err) => return Err(err),
            crate::service_ipc::ServiceStartOutcome::Unavailable => {}
        }
    }

    // Lightweight pre-flight validation (<5ms, zero DoH/core checks) so broken state fails
    // immediately before UAC/spawn, while actual config generation + resilient LocalDirectDnsServer
    // run EXACTLY ONCE inside the spawned `rf-vpn-runner.exe` process.
    {
        let (nodes, _) = resolve_nodes_from_state(paths, state)?;
        let _ = build_selector_plan_for_paths(paths, &nodes, state)?;
    }
    let _ = fs::remove_file(&paths.runner_log);

    let runner_exe = resolve_runner_exe(paths)?;
    let data_dir_arg = format_dir_for_cli(&paths.root);

    if mode == AppMode::Tun && !is_elevated() {
        let stack_arg = match state.stack {
            TunStack::Gvisor => "gvisor",
            TunStack::Mixed => "mixed",
            TunStack::System => "system",
        };
        let safe_dns: std::net::Ipv4Addr = state
            .direct_dns
            .trim()
            .parse()
            .unwrap_or(std::net::Ipv4Addr::new(77, 88, 8, 8));
        let mut args = format!(
            "--data-dir \"{}\" runner --mode tun --stack {} --dns \"{}\" --owner-pid {}",
            data_dir_arg, stack_arg, safe_dns, gui_pid
        );
        if let Some(plan_path) = resolve_plan_file {
            args.push_str(&format!(
                " --resolve-conflicts-file \"{}\"",
                format_dir_for_cli(plan_path)
            ));
        }
        launch_elevated(&runner_exe, &args, &paths.bin_root)?;
    } else {
        let safe_dns: std::net::Ipv4Addr = state
            .direct_dns
            .trim()
            .parse()
            .unwrap_or(std::net::Ipv4Addr::new(77, 88, 8, 8));
        let mut cmd = Command::new(&runner_exe);
        cmd.arg("--data-dir")
            .arg(&paths.root)
            .arg("runner")
            .arg("--mode")
            .arg(match mode {
                AppMode::Proxy => "proxy",
                AppMode::Tun => "tun",
            })
            .arg("--stack")
            .arg(match state.stack {
                TunStack::Gvisor => "gvisor",
                TunStack::Mixed => "mixed",
                TunStack::System => "system",
            })
            .arg("--dns")
            .arg(safe_dns.to_string())
            .arg("--owner-pid")
            .arg(gui_pid.to_string())
            .current_dir(&paths.bin_root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        if !apply_system_proxy {
            cmd.arg("--no-sysproxy");
        }
        if scan_only {
            cmd.arg("--scan-only");
        }
        if let Some(plan_path) = resolve_plan_file {
            cmd.arg("--resolve-conflicts-file").arg(plan_path);
        }

        // CREATE_NO_WINDOW (0x08000000) so background Proxy runner has no console flash
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }

        cmd.spawn()
            .map_err(|e| format!("Не удалось запустить фоновый раннер: {e}"))?;
    }

    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        if let Some(ctrl) = read_active_control(paths) {
            if send_control_request(&ctrl, "GET", "/health").is_ok() {
                return Ok(ctrl);
            }
        }
        if let Ok(rlog) = fs::read_to_string(&paths.runner_log) {
            if rlog.contains("[FATAL]") {
                return Err(format!("Раннер завершился с ошибкой:\n{rlog}"));
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    let rlog = fs::read_to_string(&paths.runner_log).unwrap_or_default();
    Err(format!(
        "Раннер не вышел на связь за 12 секунд.\nrunner.log:\n{rlog}"
    ))
}

pub fn start_orchestrated(
    paths: &Paths,
    input_path: Option<&Path>,
    mode: AppMode,
    stack: TunStack,
    direct_dns_ip: &str,
    open_ui: bool,
) -> Result<(), String> {
    if let Some(existing) = read_active_control(paths) {
        if existing.scan_only {
            let _ = stop_active(paths);
        } else if send_control_request(&existing, "GET", "/health").is_ok() {
            return Err(format!(
                "rf-vpn уже запущен (PID {}, режим {:?}). Сначала выполните: rf-vpn stop",
                existing.pid, existing.mode
            ));
        }
    }

    if mode == AppMode::Tun && input_path.is_none() {
        let mut st = load_state(paths);
        st.mode = AppMode::Tun;
        st.stack = stack;
        st.direct_dns = direct_dns_ip.to_string();
        match crate::service_ipc::try_service_start_tun(paths, &st) {
            crate::service_ipc::ServiceStartOutcome::Started(ctrl) => {
                println!("Запуск TUN-раннера через службу AmbiService (без UAC)...");
                let ui_url = zashboard_url(ctrl.clash_port, &ctrl.clash_secret);
                println!("TUN запущен через AmbiService (PID {}).", ctrl.pid);
                println!("Zashboard UI: {ui_url}");
                if open_ui {
                    open_url_unelevated(&ui_url);
                }
                return Ok(());
            }
            crate::service_ipc::ServiceStartOutcome::Failed(err) => return Err(err),
            crate::service_ipc::ServiceStartOutcome::Unavailable => {}
        }
    }

    if mode == AppMode::Tun && !is_elevated() {
        let _ = generate_and_validate(paths, input_path, mode, stack, direct_dns_ip)?;
        let _ = fs::remove_file(&paths.runner_log);

        let runner_exe = resolve_runner_exe(paths)?;
        let data_dir_arg = format_dir_for_cli(&paths.root);
        let stack_arg = match stack {
            TunStack::Gvisor => "gvisor",
            TunStack::Mixed => "mixed",
            TunStack::System => "system",
        };
        let safe_dns: std::net::Ipv4Addr = direct_dns_ip
            .trim()
            .parse()
            .unwrap_or(std::net::Ipv4Addr::new(77, 88, 8, 8));
        let mut args = format!(
            "--data-dir \"{}\" runner --mode tun --stack {} --dns \"{}\"",
            data_dir_arg, stack_arg, safe_dns
        );
        if let Some(p) = input_path {
            args.push_str(&format!(" --input \"{}\"", format_dir_for_cli(p)));
        }
        println!("Запуск TUN-раннера с запросом UAC...");
        launch_elevated(&runner_exe, &args, &paths.bin_root)?;

        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(12) {
            if let Some(ctrl) = read_active_control(paths) {
                if send_control_request(&ctrl, "GET", "/health").is_ok() {
                    let ui_url = zashboard_url(ctrl.clash_port, &ctrl.clash_secret);
                    println!("TUN запущен (PID {}).", ctrl.pid);
                    println!("Zashboard UI: {ui_url}");
                    println!("Остановка без Access Denied: rf-vpn stop");
                    if open_ui {
                        open_url_unelevated(&ui_url);
                    }
                    return Ok(());
                }
            }
            if let Ok(rlog) = fs::read_to_string(&paths.runner_log) {
                if rlog.contains("[FATAL]") {
                    return Err(format!(
                        "TUN-раннер завершился с ошибкой (runtime\\runner.log):\n{rlog}"
                    ));
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let rlog = fs::read_to_string(&paths.runner_log).unwrap_or_default();
        return Err(format!(
            "TUN-раннер не вышел на связь за 12 секунд.\nrunner.log:\n{rlog}"
        ));
    }

    run_runner_loop(
        paths,
        input_path,
        mode,
        stack,
        direct_dns_ip,
        open_ui,
        false,
        true,
        false,
        None,
    )
}

pub fn append_runner_log(paths: &Paths, line: &str) {
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.runner_log)
    {
        let _ = writeln!(f, "{line}");
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_runner_loop(
    paths: &Paths,
    input_path: Option<&Path>,
    mode: AppMode,
    stack: TunStack,
    direct_dns_ip: &str,
    open_ui: bool,
    skip_gen: bool,
    apply_system_proxy: bool,
    scan_only: bool,
    owner_pid: Option<u32>,
) -> Result<(), String> {
    let result = run_runner_inner(
        paths,
        input_path,
        mode,
        stack,
        direct_dns_ip,
        open_ui,
        skip_gen,
        apply_system_proxy,
        scan_only,
        owner_pid,
    );
    if let Err(ref e) = result {
        append_runner_log(paths, &format!("[FATAL] {e}"));
    }
    result
}

/// Clears or restores leftover Ambi/sing-box WinINET system proxy if no active runner exists.
/// Does NOT touch proxies pointing to external hosts/ports (such as Happ or corporate proxies).
pub fn cleanup_orphan_system_proxy(paths: &Paths) -> bool {
    if read_active_vpn_control(paths).is_some() {
        return false;
    }
    let backup_path = paths.runtime_dir.join("proxy-backup.json");
    let backup = fs::read_to_string(&backup_path)
        .ok()
        .and_then(|s| serde_json::from_str::<WinInetProxyBackup>(&s).ok());

    let (enabled, server) = get_system_proxy_status();
    if !enabled {
        let _ = fs::remove_file(&backup_path);
        return false;
    }
    let srv_trim = server.trim();
    let matches_backup = backup
        .as_ref()
        .is_some_and(|b| !b.applied_server.is_empty() && srv_trim.eq_ignore_ascii_case(&b.applied_server));
    let matches_ambi_port = matches_backup
        || srv_trim == format!("127.0.0.1:{DEFAULT_MIXED_INBOUND_PORT}")
        || srv_trim == format!("localhost:{DEFAULT_MIXED_INBOUND_PORT}")
        || srv_trim == "127.0.0.1:10808"
        || srv_trim == "localhost:10808";
    if matches_ambi_port && restore_or_clear_system_proxy(&paths.runtime_dir).is_ok() {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&paths.tray_log) {
            let _ = writeln!(
                f,
                "[WARN] Обнаружен остаточный системный прокси Ambi ({srv_trim}) без активного раннера — восстановлен при старте."
            );
        }
        return true;
    }
    false
}

struct ShutdownListenerGuard {
    hwnd_raw: isize,
    thread_id: u32,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ShutdownListenerGuard {
    fn spawn() -> Self {
        use std::sync::mpsc;
        let (tx, rx) = mpsc::channel::<(isize, u32)>();
        let thread = std::thread::spawn(move || unsafe {
            use std::ffi::OsStr;
            use std::os::windows::ffi::OsStrExt;
            use windows::core::PCWSTR;
            use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
            use windows::Win32::System::LibraryLoader::GetModuleHandleW;
            use windows::Win32::System::Threading::GetCurrentThreadId;
            use windows::Win32::UI::WindowsAndMessaging::{
                CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
                PostQuitMessage, RegisterClassW, TranslateMessage, CW_USEDEFAULT, MSG,
                WM_CLOSE, WM_DESTROY, WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSW,
                WS_OVERLAPPED,
            };

            unsafe extern "system" fn wnd_proc(
                hwnd: HWND,
                msg: u32,
                wparam: WPARAM,
                lparam: LPARAM,
            ) -> LRESULT {
                match msg {
                    WM_QUERYENDSESSION => {
                        if PROXY_ACTIVE.swap(false, Ordering::SeqCst) {
                            clear_active_system_proxy_best_effort();
                        }
                        CONSOLE_STOP.store(true, Ordering::SeqCst);
                        LRESULT(1)
                    }
                    WM_ENDSESSION => {
                        if wparam.0 != 0 {
                            if PROXY_ACTIVE.swap(false, Ordering::SeqCst) {
                                clear_active_system_proxy_best_effort();
                            }
                            CONSOLE_STOP.store(true, Ordering::SeqCst);
                            let start = Instant::now();
                            while !CLEANUP_DONE.load(Ordering::SeqCst)
                                && start.elapsed() < Duration::from_millis(2500)
                            {
                                std::thread::sleep(Duration::from_millis(25));
                            }
                        }
                        LRESULT(0)
                    }
                    WM_CLOSE => {
                        let _ = DestroyWindow(hwnd);
                        LRESULT(0)
                    }
                    WM_DESTROY => {
                        PostQuitMessage(0);
                        LRESULT(0)
                    }
                    _ => DefWindowProcW(hwnd, msg, wparam, lparam),
                }
            }

            let tid = GetCurrentThreadId();
            let hinst = GetModuleHandleW(None).unwrap_or_default();
            let class_name: Vec<u16> = OsStr::new("AmbiRunnerShutdownWnd\0").encode_wide().collect();
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wnd_proc),
                hInstance: hinst.into(),
                lpszClassName: PCWSTR(class_name.as_ptr()),
                ..Default::default()
            };
            let _ = RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                Default::default(),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(class_name.as_ptr()),
                WS_OVERLAPPED,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                0,
                0,
                None,
                None,
                hinst,
                None,
            )
            .unwrap_or_default();
            let _ = tx.send((hwnd.0 as isize, tid));
            if !hwnd.0.is_null() {
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        });
        let (hwnd_raw, thread_id) = rx.recv_timeout(Duration::from_secs(2)).unwrap_or((0, 0));
        Self {
            hwnd_raw,
            thread_id,
            thread: Some(thread),
        }
    }
}

impl Drop for ShutdownListenerGuard {
    fn drop(&mut self) {
        if self.hwnd_raw != 0 {
            unsafe {
                let hwnd = windows::Win32::Foundation::HWND(self.hwnd_raw as *mut core::ffi::c_void);
                let _ = windows::Win32::UI::WindowsAndMessaging::PostMessageW(
                    hwnd,
                    windows::Win32::UI::WindowsAndMessaging::WM_CLOSE,
                    windows::Win32::Foundation::WPARAM(0),
                    windows::Win32::Foundation::LPARAM(0),
                );
            }
        } else if self.thread_id != 0 {
            unsafe {
                let _ = windows::Win32::UI::WindowsAndMessaging::PostThreadMessageW(
                    self.thread_id,
                    windows::Win32::UI::WindowsAndMessaging::WM_QUIT,
                    windows::Win32::Foundation::WPARAM(0),
                    windows::Win32::Foundation::LPARAM(0),
                );
            }
        } else {
            // Channel timed out before window/thread registration; detach instead of deadlocking drop().
            let _ = self.thread.take();
            return;
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

const CORE_LOG_MAX_BYTES: u64 = 4 * 1024 * 1024;
const CORE_LOG_LINE_MAX_BYTES: usize = 16 * 1024;

struct SanitizedLogSink {
    file: fs::File,
    bytes_written: u64,
    max_bytes: u64,
}

impl SanitizedLogSink {
    fn create(path: &Path, max_bytes: u64) -> Result<Self, String> {
        let file = fs::File::create(path)
            .map_err(|e| format!("Не удалось создать {}: {e}", path.display()))?;
        Ok(Self {
            file,
            bytes_written: 0,
            max_bytes,
        })
    }

    fn write_line(&mut self, raw_line: &str) {
        let clean = crate::store::sanitize_log_line(raw_line);
        let needed = (clean.len() as u64).saturating_add(1);
        if self.bytes_written.saturating_add(needed) > self.max_bytes {
            let _ = self.file.set_len(0);
            let _ = self.file.seek(SeekFrom::Start(0));
            let marker = b"[WARN] log rotated (max size reached)\n";
            let _ = self.file.write_all(marker);
            self.bytes_written = marker.len() as u64;
        }
        let _ = self.file.write_all(clean.as_bytes());
        let _ = self.file.write_all(b"\n");
        let _ = self.file.flush();
        self.bytes_written = self.bytes_written.saturating_add(needed);
    }
}

fn spawn_sanitized_stream_reader<R: Read + Send + 'static>(
    stream: R,
    sink: Arc<Mutex<SanitizedLogSink>>,
    label: &'static str,
) {
    let _ = std::thread::Builder::new()
        .name(format!("ambi-log-{label}"))
        .spawn(move || {
            let mut reader = BufReader::with_capacity(8 * 1024, stream);
            let mut buf = Vec::with_capacity(512);
            loop {
                buf.clear();
                let mut total = 0usize;
                let mut hit_eof = false;
                while total < CORE_LOG_LINE_MAX_BYTES {
                    let avail = match reader.fill_buf() {
                        Ok(b) => b,
                        Err(_) => {
                            hit_eof = true;
                            break;
                        }
                    };
                    if avail.is_empty() {
                        hit_eof = true;
                        break;
                    }
                    let take_limit = avail.len().min(CORE_LOG_LINE_MAX_BYTES - total);
                    if let Some(pos) = avail[..take_limit].iter().position(|&b| b == b'\n') {
                        buf.extend_from_slice(&avail[..pos]);
                        reader.consume(pos + 1);
                        break;
                    }
                    buf.extend_from_slice(&avail[..take_limit]);
                    reader.consume(take_limit);
                    total += take_limit;
                }
                if !buf.is_empty() {
                    while matches!(buf.last(), Some(b'\r')) {
                        buf.pop();
                    }
                    let line = String::from_utf8_lossy(&buf);
                    if let Ok(mut guard) = sink.lock() {
                        guard.write_line(&line);
                    }
                }
                if hit_eof {
                    break;
                }
            }
        });
}

fn attach_sanitized_logs(
    path: &Path,
    child: &mut Child,
    label_prefix: &'static str,
) -> Result<(), String> {
    let sink = Arc::new(Mutex::new(SanitizedLogSink::create(path, CORE_LOG_MAX_BYTES)?));
    if let Some(stdout) = child.stdout.take() {
        spawn_sanitized_stream_reader(
            stdout,
            Arc::clone(&sink),
            if label_prefix == "xray" {
                "xray-out"
            } else {
                "sb-out"
            },
        );
    }
    if let Some(stderr) = child.stderr.take() {
        spawn_sanitized_stream_reader(
            stderr,
            sink,
            if label_prefix == "xray" {
                "xray-err"
            } else {
                "sb-err"
            },
        );
    }
    Ok(())
}

/// Spawns `xray.exe` (when needed) and `sing-box.exe` under `job` in isolated process groups,
/// piping their logs through `sanitize_log_line` with bounded rotation and verifying both
/// remain alive for 500ms.
fn spawn_core_children(
    paths: &Paths,
    has_xray_bridge: bool,
    job: &JobGuard,
) -> Result<Vec<(&'static str, Child)>, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW_AND_GROUP: u32 = 0x08000000 | 0x00000200;

    let mut children: Vec<(&'static str, Child)> = Vec::new();

    if has_xray_bridge {
        let mut cmd = Command::new(&paths.bin_xray);
        cmd.args(["run", "-c"])
            .arg(&paths.xray_cfg)
            .current_dir(&paths.bin_root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW_AND_GROUP);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Не удалось запустить xray.exe: {e}"))?;
        if let Err(e) = attach_sanitized_logs(&paths.xray_log, &mut child, "xray") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        if let Err(e) = job.assign(&child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        children.push(("xray", child));
        std::thread::sleep(Duration::from_millis(250));
    } else {
        let _ = fs::remove_file(&paths.xray_log);
    }

    let mut sb_cmd = Command::new(&paths.bin_singbox);
    sb_cmd
        .args(["run", "--disable-color", "-c"])
        .arg(&paths.singbox_cfg)
        .current_dir(&paths.bin_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW_AND_GROUP);

    let mut sb_child = match sb_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            shutdown_core_children(children);
            return Err(format!("Не удалось запустить sing-box.exe: {e}"));
        }
    };
    if let Err(e) = attach_sanitized_logs(&paths.singbox_log, &mut sb_child, "sb") {
        let _ = sb_child.kill();
        let _ = sb_child.wait();
        shutdown_core_children(children);
        return Err(e);
    }
    if let Err(e) = job.assign(&sb_child) {
        let _ = sb_child.kill();
        let _ = sb_child.wait();
        shutdown_core_children(children);
        return Err(e);
    }
    children.push(("sing-box", sb_child));

    std::thread::sleep(Duration::from_millis(500));
    let mut startup_err: Option<String> = None;
    for (name, ch) in &mut children {
        if let Ok(Some(status)) = ch.try_wait() {
            startup_err = Some(format!(
                "Процесс {name} завершился сразу после старта ({status}). Смотрите runtime\\{name}.log"
            ));
            break;
        }
    }
    if let Some(err) = startup_err {
        shutdown_core_children(children);
        return Err(err);
    }
    Ok(children)
}

/// Requests graceful shutdown (`CTRL_BREAK_EVENT`) only when attached to a console window;
/// headless runners (`CREATE_NO_WINDOW` + `FreeConsole`) terminate children directly without
/// burning 1.2s waiting on a console event that always fails.
fn shutdown_core_children(mut children: Vec<(&'static str, Child)>) {
    use windows::Win32::System::Console::{
        GenerateConsoleCtrlEvent, GetConsoleWindow, CTRL_BREAK_EVENT,
    };

    // Stop sing-box first (reverse order of spawn) so TUN tears down cleanly before xray exits.
    children.reverse();
    let has_console = unsafe { !GetConsoleWindow().0.is_null() };
    if has_console {
        for (_, ch) in &children {
            unsafe {
                let _ = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, ch.id());
            }
        }
        let deadline = Instant::now() + Duration::from_millis(1200);
        while Instant::now() < deadline {
            let all_done = children
                .iter_mut()
                .all(|(_, ch)| matches!(ch.try_wait(), Ok(Some(_))));
            if all_done {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    for (_, mut ch) in children {
        if matches!(ch.try_wait(), Ok(None)) {
            let _ = ch.kill();
        }
        let _ = ch.wait();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_runner_inner(
    paths: &Paths,
    input_path: Option<&Path>,
    mode: AppMode,
    stack: TunStack,
    direct_dns_ip: &str,
    open_ui: bool,
    skip_gen: bool,
    apply_system_proxy: bool,
    scan_only: bool,
    owner_pid: Option<u32>,
) -> Result<(), String> {
    let owner_watch = match owner_pid {
        Some(opid) => match OwnerProcessWatch::acquire(opid) {
            Some(w) => Some(w),
            None => {
                append_runner_log(
                    paths,
                    "[INFO] Родительский процесс Ambi уже завершился до старта ядра — выход.",
                );
                return Ok(());
            }
        },
        None => None,
    };

    if mode == AppMode::Tun && !is_elevated() {
        return Err("Режим TUN требует прав администратора".to_string());
    }

    append_runner_log(
        paths,
        &format!(
            "[INFO] Старт раннера (mode={mode:?}, skip_gen={skip_gen}, sysproxy={apply_system_proxy}, elevated={})",
            is_elevated()
        ),
    );

    let stop_flag = Arc::new(AtomicBool::new(false));
    let set_sysproxy = mode == AppMode::Proxy && apply_system_proxy && !scan_only;
    // Security: NEVER honor `--skip-gen` in elevated TUN mode (always regenerate & validate
    // configs inside the elevated boundary so user-writable pending-meta/configs cannot be swapped).
    let allow_skip_gen = skip_gen && mode != AppMode::Tun;
    let mut local_dns_srv: Option<LocalDirectDnsServer> = None;
    let meta = if allow_skip_gen && paths.pending_meta.exists() {
        let raw = fs::read_to_string(&paths.pending_meta)
            .map_err(|e| format!("Не удалось прочитать pending-meta.json: {e}"))?;
        let parsed = serde_json::from_str::<GeneratedMeta>(&raw)
            .map_err(|e| format!("Ошибка парсинга pending-meta.json: {e}"))?;
        let _ = fs::remove_file(&paths.pending_meta);
        parsed
    } else {
        if !scan_only {
            let nic_opt = detect_physical_nic().ok();
            let phys_if = nic_opt.as_ref().map(|n| n.interface_index);
            let extra_dns = nic_opt
                .as_ref()
                .map(|n| n.dns_servers.clone())
                .unwrap_or_default();
            match LocalDirectDnsServer::start_for_mode(
                direct_dns_ip,
                phys_if,
                &extra_dns,
                mode == AppMode::Tun,
                Arc::clone(&stop_flag),
            ) {
                Ok(Some(srv)) => {
                    if srv.probe_ready_blocking(Duration::from_millis(1800)) {
                        append_runner_log(
                            paths,
                            &format!(
                                "[INFO] Локальный резервный DNS-форвардер (dns-direct, {}): 127.0.0.1:{}",
                                srv.mode_label, srv.port
                            ),
                        );
                        local_dns_srv = Some(srv);
                    } else {
                        append_runner_log(
                            paths,
                            &format!(
                                "[WARN] Локальный DNS-форвардер ({}) не ответил на стартовый тест — используется встроенный UDP DNS sing-box ({direct_dns_ip})",
                                srv.mode_label
                            ),
                        );
                        srv.request_stop();
                        drop(srv);
                    }
                }
                Ok(None) => {
                    append_runner_log(
                        paths,
                        &format!(
                            "[INFO] Пользовательский прямой DNS ({direct_dns_ip}) в режиме TUN обслуживается напрямую через sing-box"
                        ),
                    );
                }
                Err(e) => {
                    append_runner_log(
                        paths,
                        &format!("[WARN] Локальный DNS-форвардер не запущен, используется прямой UDP DNS: {e}"),
                    );
                }
            }
        }
        let m = generate_and_validate_with_options(
            paths,
            input_path,
            mode,
            stack,
            direct_dns_ip,
            set_sysproxy,
            local_dns_srv.as_ref().map(|s| s.port),
        )?;
        let _ = fs::remove_file(&paths.pending_meta);
        m
    };

    let job = JobGuard::new()?;
    let mut children = spawn_core_children(paths, meta.has_xray_bridge, &job)?;

    CONSOLE_STOP.store(false, Ordering::SeqCst);
    CLEANUP_DONE.store(false, Ordering::SeqCst);
    PROXY_ACTIVE.store(set_sysproxy, Ordering::SeqCst);
    if let Ok(mut guard) = ACTIVE_PROXY_RUNTIME_DIR.lock() {
        *guard = if set_sysproxy {
            Some(paths.runtime_dir.clone())
        } else {
            None
        };
    }
    let _shutdown_guard = ShutdownListenerGuard::spawn();
    unsafe {
        let _ = windows::Win32::System::Console::SetConsoleCtrlHandler(Some(console_ctrl_handler), true);
    }

    let token = random_hex(32);
    let ctrl_srv = match ControlServer::start(token.clone(), Arc::clone(&stop_flag)) {
        Ok(s) => s,
        Err(e) => {
            shutdown_core_children(children);
    if let Some(ref srv) = local_dns_srv {
        srv.request_stop();
    }
    drop(local_dns_srv);
            return Err(e);
        }
    };

    let run_state = load_state(paths);
    let local_proxy_only = mode == AppMode::Proxy && !apply_system_proxy && !scan_only;
    let ctrl_info = ControlInfo {
        pid: std::process::id(),
        port: ctrl_srv.port,
        token,
        mixed_port: meta.ports.mixed_port,
        local_proxy_user: meta.local_proxy_user.clone(),
        local_proxy_password: meta.local_proxy_password.clone(),
        sysproxy_port: meta.ports.sysproxy_port,
        test_socks_port: meta.ports.test_socks_port,
        test_socks_password: meta.test_socks_password.clone(),
        telemetry_socks_port: meta.ports.telemetry_socks_port,
        telemetry_socks_user: meta.telemetry_socks_user.clone(),
        telemetry_socks_password: meta.telemetry_socks_password.clone(),
        clash_port: meta.ports.clash_port,
        clash_secret: meta.clash_secret.clone(),
        mode,
        local_proxy_only,
        route_policy: meta.route_policy,
        stack: Some(stack),
        tun_mtu: run_state.tun_mtu,
        force_tls_fragment: Some(run_state.force_tls_fragment),
        allow_insecure_tls: Some(run_state.allow_insecure_tls),
        role_overrides_hash: Some(ControlInfo::compute_role_overrides_hash(
            &run_state.role_overrides,
        )),
        direct_dns: Some(direct_dns_ip.trim().to_string()),
        elevated: is_elevated(),
        has_xray_bridge: meta.has_xray_bridge,
        system_proxy_applied: set_sysproxy,
        active_node_tags: meta.active_node_tags.clone(),
        app_rules_hash: meta.app_rules_hash.clone(),
        managed_by_service: false,
        scan_only,
    };
    let ctrl_json = serde_json::to_string_pretty(&ctrl_info).map_err(|e| format!("{e}"))?;
    if let Err(e) = fs::write(&paths.control_file, ctrl_json.as_bytes()) {
        ctrl_srv.request_stop();
        shutdown_core_children(children);
    if let Some(ref srv) = local_dns_srv {
        srv.request_stop();
    }
    drop(local_dns_srv);
        return Err(format!("Не удалось записать control.json: {e}"));
    }

    let sysproxy_listen_port = meta.ports.sysproxy_port.unwrap_or(meta.ports.mixed_port);
    if set_sysproxy {
        if let Err(e) = set_system_proxy_with_backup(
            &paths.runtime_dir,
            &format!("127.0.0.1:{sysproxy_listen_port}"),
        ) {
            ctrl_srv.request_stop();
            shutdown_core_children(children);
    if let Some(ref srv) = local_dns_srv {
        srv.request_stop();
    }
    drop(local_dns_srv);
            let _ = fs::remove_file(&paths.control_file);
            return Err(e);
        }
    }

    let ui_url = zashboard_url(meta.ports.clash_port, &meta.clash_secret);
    append_runner_log(
        paths,
        &format!("[INFO] Готов (PID {}, IPC port {})", ctrl_info.pid, ctrl_info.port),
    );
    println!(
        "rf-vpn запущен (режим: {:?}, узлов: {}, xray-мост: {}, PID: {}, порты: mixed={}, clash={}, test={}, xray-bridge={}).",
        mode,
        meta.node_count,
        meta.has_xray_bridge,
        ctrl_info.pid,
        meta.ports.mixed_port,
        meta.ports.clash_port,
        meta.ports.test_socks_port,
        meta.ports.xray_bridge_port
    );
    println!("Zashboard UI: {ui_url}");
    if set_sysproxy {
        println!("Системный прокси включён: 127.0.0.1:{sysproxy_listen_port}");
    }

    // For standalone CLI runs (`owner_pid == None`), publish coexistence.json directly.
    // When launched by Ambi.exe (`owner_pid.is_some()`), Ambi.exe owns publishing/cleanup
    // in the interactive user profile so ui_pid and FQDN updates stay authoritative.
    let cli_owns_coexistence = !scan_only && owner_pid.is_none();
    if cli_owns_coexistence {
        let nodes = crate::store::resolve_nodes_from_state(paths, &run_state)
            .map(|(n, _)| n)
            .unwrap_or_default();
        let tun_has_ipv6 = mode == AppMode::Tun
            && detect_physical_nic().map(|n| n.has_ipv6).unwrap_or(false);
        let (ips, eps) = crate::coexistence::resolve_server_endpoints_sync(&nodes);
        let marker = crate::coexistence::build_ambi_marker(&ctrl_info, None, ips, eps, tun_has_ipv6);
        if let Err(e) = crate::coexistence::write_ambi_coexistence_marker(&marker) {
            append_runner_log(paths, &format!("[WARN] coexistence.json: {e}"));
        }
    }

    if open_ui && !is_elevated() {
        open_url_unelevated(&ui_url);
    }

    while !stop_flag.load(Ordering::Relaxed) && !CONSOLE_STOP.load(Ordering::Relaxed) {
        if owner_watch.as_ref().is_some_and(|w| !w.is_alive()) {
            append_runner_log(
                paths,
                "[INFO] Родительский процесс Ambi завершился — остановка ядра.",
            );
            stop_flag.store(true, Ordering::SeqCst);
            break;
        }
        for (name, ch) in &mut children {
            if let Ok(Some(status)) = ch.try_wait() {
                let msg = format!("Дочерний процесс {name} завершился ({status}). Остановка...");
                eprintln!("Внимание: {msg}");
                append_runner_log(paths, &format!("[WARN] {msg}"));
                stop_flag.store(true, Ordering::SeqCst);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }

    ctrl_srv.request_stop();
    if set_sysproxy {
        let _ = restore_or_clear_system_proxy(&paths.runtime_dir);
        PROXY_ACTIVE.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = ACTIVE_PROXY_RUNTIME_DIR.lock() {
            *guard = None;
        }
    }
    shutdown_core_children(children);
    if let Some(ref srv) = local_dns_srv {
        srv.request_stop();
    }
    drop(local_dns_srv);
    if cli_owns_coexistence {
        let _ = crate::coexistence::remove_ambi_coexistence_marker_if_owner(
            Some(ctrl_info.pid),
            None,
        );
    }
    let _ = fs::remove_file(&paths.control_file);
    let _ = fs::remove_file(&paths.singbox_cfg);
    let _ = fs::remove_file(&paths.xray_cfg);
    let _ = fs::remove_file(&paths.pending_meta);
    flush_dns_cache();
    CLEANUP_DONE.store(true, Ordering::SeqCst);
    append_runner_log(paths, "[INFO] Остановка и очистка завершены.");
    println!("rf-vpn остановлен, сеть очищена.");
    Ok(())
}

/// Starts a TUN tunnel inside `AmbiService` and returns `(ControlInfo, monitor_join_handle)`.
/// Spawns `xray.exe` and `sing-box.exe` strictly from `paths.bin_xray` / `paths.bin_singbox`
/// under a `JobGuard` and tears down all child processes + runtime files when `stop_flag` is set.
pub fn spawn_tunnel_for_service(
    paths: &Paths,
    state: &AppState,
    stop_flag: Arc<AtomicBool>,
    owner_pid: Option<u32>,
) -> Result<(ControlInfo, std::thread::JoinHandle<()>), String> {
    if !is_elevated() {
        return Err("Служба AmbiService должна работать с повышенными правами".to_string());
    }

    let owner_watch = match owner_pid {
        Some(opid) => match OwnerProcessWatch::acquire(opid) {
            Some(w) => Some(w),
            None => return Err("Процесс Ambi уже завершился до старта TUN".to_string()),
        },
        None => None,
    };

    let _ = fs::remove_file(&paths.runner_log);
    append_runner_log(
        paths,
        "[INFO] Старт TUN через службу AmbiService (elevated=true)",
    );

    let nic_opt = detect_physical_nic().ok();
    let phys_if = nic_opt.as_ref().map(|n| n.interface_index);
    let extra_dns = nic_opt
        .as_ref()
        .map(|n| n.dns_servers.clone())
        .unwrap_or_default();
    let direct_dns_ip = if state.direct_dns.trim().is_empty() {
        "77.88.8.8"
    } else {
        state.direct_dns.trim()
    };
    let local_dns_srv = match LocalDirectDnsServer::start_for_mode(
        direct_dns_ip,
        phys_if,
        &extra_dns,
        true,
        Arc::clone(&stop_flag),
    ) {
        Ok(Some(srv)) => {
            if srv.probe_ready_blocking(Duration::from_millis(1800)) {
                append_runner_log(
                    paths,
                    &format!(
                        "[INFO] Локальный резервный DNS-форвардер (dns-direct, {}): 127.0.0.1:{}",
                        srv.mode_label, srv.port
                    ),
                );
                Some(srv)
            } else {
                append_runner_log(
                    paths,
                    &format!(
                        "[WARN] Локальный DNS-форвардер ({}) не ответил на стартовый тест — используется встроенный UDP DNS sing-box ({direct_dns_ip})",
                        srv.mode_label
                    ),
                );
                srv.request_stop();
                drop(srv);
                None
            }
        }
        Ok(None) => {
            append_runner_log(
                paths,
                &format!(
                    "[INFO] Пользовательский прямой DNS ({direct_dns_ip}) в режиме TUN обслуживается напрямую через sing-box"
                ),
            );
            None
        }
        Err(e) => {
            append_runner_log(
                paths,
                &format!("[WARN] Локальный DNS-форвардер не запущен, используется прямой UDP DNS: {e}"),
            );
            None
        }
    };

    let meta = generate_from_state_with_options(
        paths,
        state,
        Some(AppMode::Tun),
        false,
        local_dns_srv.as_ref().map(|s| s.port),
    )?;
    let _ = fs::remove_file(&paths.pending_meta);
    let job = JobGuard::new()?;
    let mut children = spawn_core_children(paths, meta.has_xray_bridge, &job)?;

    let token = random_hex(32);
    let ctrl_srv = match ControlServer::start(token.clone(), Arc::clone(&stop_flag)) {
        Ok(s) => s,
        Err(e) => {
            shutdown_core_children(children);
    if let Some(ref srv) = local_dns_srv {
        srv.request_stop();
    }
    drop(local_dns_srv);
            return Err(e);
        }
    };

    let ctrl_info = ControlInfo {
        pid: std::process::id(),
        port: ctrl_srv.port,
        token,
        mixed_port: meta.ports.mixed_port,
        local_proxy_user: meta.local_proxy_user.clone(),
        local_proxy_password: meta.local_proxy_password.clone(),
        sysproxy_port: meta.ports.sysproxy_port,
        test_socks_port: meta.ports.test_socks_port,
        test_socks_password: meta.test_socks_password.clone(),
        telemetry_socks_port: meta.ports.telemetry_socks_port,
        telemetry_socks_user: meta.telemetry_socks_user.clone(),
        telemetry_socks_password: meta.telemetry_socks_password.clone(),
        clash_port: meta.ports.clash_port,
        clash_secret: meta.clash_secret.clone(),
        mode: AppMode::Tun,
        local_proxy_only: false,
        route_policy: meta.route_policy,
        stack: Some(state.stack),
        tun_mtu: state.tun_mtu,
        force_tls_fragment: Some(state.force_tls_fragment),
        allow_insecure_tls: Some(state.allow_insecure_tls),
        role_overrides_hash: Some(ControlInfo::compute_role_overrides_hash(
            &state.role_overrides,
        )),
        direct_dns: Some(state.direct_dns.trim().to_string()),
        elevated: true,
        has_xray_bridge: meta.has_xray_bridge,
        system_proxy_applied: false,
        active_node_tags: meta.active_node_tags.clone(),
        app_rules_hash: meta.app_rules_hash.clone(),
        managed_by_service: true,
        scan_only: false,
    };
    let ctrl_json = serde_json::to_string_pretty(&ctrl_info).map_err(|e| format!("{e}"))?;
    if let Err(e) = fs::write(&paths.control_file, ctrl_json.as_bytes()) {
        ctrl_srv.request_stop();
        shutdown_core_children(children);
    if let Some(ref srv) = local_dns_srv {
        srv.request_stop();
    }
    drop(local_dns_srv);
        return Err(format!("Не удалось записать control.json: {e}"));
    }

    append_runner_log(
        paths,
        &format!(
            "[INFO] AmbiService TUN готов (PID {}, IPC port {})",
            ctrl_info.pid, ctrl_info.port
        ),
    );

    let paths_c = paths.clone();
    let monitor_handle = std::thread::spawn(move || {
        let _job_guard = job;
        let _local_dns_guard = local_dns_srv;
        while !stop_flag.load(Ordering::Relaxed) {
            if owner_watch.as_ref().is_some_and(|w| !w.is_alive()) {
                append_runner_log(
                    &paths_c,
                    "[INFO] Родительский процесс Ambi завершился — остановка AmbiService TUN.",
                );
                stop_flag.store(true, Ordering::SeqCst);
                break;
            }
            for (name, ch) in &mut children {
                if let Ok(Some(status)) = ch.try_wait() {
                    append_runner_log(
                        &paths_c,
                        &format!("[WARN] Дочерний процесс {name} завершился ({status}). Остановка..."),
                    );
                    stop_flag.store(true, Ordering::SeqCst);
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(120));
        }

        ctrl_srv.request_stop();
        shutdown_core_children(children);
        if let Some(ref srv) = _local_dns_guard {
            srv.request_stop();
        }
        drop(_local_dns_guard);
        let _ = fs::remove_file(&paths_c.control_file);
        let _ = fs::remove_file(&paths_c.singbox_cfg);
        let _ = fs::remove_file(&paths_c.xray_cfg);
        flush_dns_cache();
        append_runner_log(&paths_c, "[INFO] Остановка и очистка завершены.");
    });

    Ok((ctrl_info, monitor_handle))
}

pub fn zashboard_url(clash_port: u16, secret: &str) -> String {
    format!(
        "http://127.0.0.1:{clash_port}/ui/?hostname=127.0.0.1&port={clash_port}&secret={secret}&http=true"
    )
}

pub fn print_status(paths: &Paths) {
    println!("=== rf-vpn Статус ===");
    println!("Корень проекта: {}", paths.root.display());
    println!("Права администратора: {}", is_elevated());

    match detect_physical_nic() {
        Ok(nic) => println!(
            "Физический адаптер (Win32 IP Helper API): '{}' [IfIndex={}, DNS={:?}] ({})",
            nic.alias, nic.interface_index, nic.dns_servers, nic.description
        ),
        Err(e) => println!("Физический адаптер: ошибка ({e})"),
    }

    let (proxy_on, proxy_srv) = crate::win_net::get_system_proxy_status();
    println!("Системный прокси Windows: enabled={proxy_on}, server='{proxy_srv}'");

    match read_active_control(paths) {
        Some(ctrl) => {
            let health = send_control_request(&ctrl, "GET", "/health").is_ok();
            println!(
                "Активный раннер: PID={}, режим={:?}, elevated={}, xray-мост={}, IPC={}, test-socks=127.0.0.1:{}",
                ctrl.pid, ctrl.mode, ctrl.elevated, ctrl.has_xray_bridge, health, ctrl.test_socks_port
            );
            println!("Zashboard UI: {}", zashboard_url(ctrl.clash_port, &ctrl.clash_secret));
        }
        None => println!("Активный раннер: не запущен"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_custom_data_dir_while_keeping_bin_root() {
        let tmp = std::env::temp_dir().join(format!(
            "rfvpn_test_datadir_{}_{}",
            std::process::id(),
            random_hex(4)
        ));
        let paths = Paths::resolve_with_data_dir(Some(&tmp)).expect("resolve_with_data_dir");
        assert_eq!(paths.root, tmp);
        assert!(paths.data_dir.is_dir());
        assert!(paths.runtime_dir.is_dir());
        assert!(paths.bin_singbox.exists(), "bin_singbox should still resolve to repo bin/");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn normalizes_trailing_dot_in_data_dir_override() {
        let dot_root = resolve_bin_root().expect("bin root").join(".");
        let paths = Paths::resolve_with_data_dir(Some(&dot_root)).expect("resolve dot root");
        assert!(
            !paths.root.to_string_lossy().ends_with('.'),
            "trailing dot should be stripped: {}",
            paths.root.display()
        );
    }

    #[test]
    fn formats_cli_dir_without_trailing_backslash_escape_hazard() {
        assert_eq!(
            format_dir_for_cli(Path::new(r"C:\Tools\rf-vpn\")),
            r"C:\Tools\rf-vpn"
        );
        assert_eq!(format_dir_for_cli(Path::new(r"C:\")), r"C:\\");
    }

    #[test]
    fn parses_singbox_and_xray_versions() {
        assert_eq!(
            parse_singbox_version("sing-box version 1.12.12\n\nEnvironment: go1.25.3"),
            Some("1.12.12".to_string())
        );
        assert_eq!(
            parse_xray_version("Xray 26.10.31 (Xray, Penetrates Everything.) a4a3dff"),
            Some("26.10.31".to_string())
        );
        assert_eq!(parse_singbox_version("unknown"), None);
    }

    #[test]
    fn sanitized_log_sink_redacts_secrets_and_rotates() {
        let path = std::env::temp_dir().join(format!("rfvpn_log_sink_{}.log", random_hex(4)));
        let mut sink = SanitizedLogSink::create(&path, 160).expect("create sink");
        sink.write_line("http: authentication failed, username=uabc123456, password=SuperSecret99");
        let after_first = fs::read_to_string(&path).unwrap();
        assert!(!after_first.contains("uabc123456"));
        assert!(!after_first.contains("SuperSecret99"));
        assert!(after_first.contains("[REDACTED]"));

        // Exceeding 160 bytes must truncate/rotate and emit the rotation marker.
        for i in 0..5 {
            sink.write_line(&format!("line {i}: padding padding padding padding padding padding"));
        }
        let after_rot = fs::read_to_string(&path).unwrap();
        assert!(after_rot.contains("log rotated"));
        assert!(after_rot.len() <= 200);
        let _ = fs::remove_file(&path);
    }
}
