use crate::ipc::{send_control_request, ControlServer};
use crate::models::{AppMode, AppState, ControlInfo, RoutePolicy, TunStack};
use crate::parser::parse_subscription_text;
use crate::singbox_gen::{
    generate_singbox_config_desktop, load_or_create_clash_secret, random_hex, RuntimePorts,
    DEFAULT_CLASH_API_PORT, DEFAULT_MIXED_INBOUND_PORT, DEFAULT_TEST_SOCKS_PORT,
};
use crate::store::{load_state, resolve_nodes_from_state};
use crate::win_net::{
    clear_system_proxy, detect_physical_nic, flush_dns_cache, get_system_proxy_status, is_elevated,
    is_pid_alive, launch_elevated, open_url_unelevated, set_system_proxy, JobGuard,
    OwnerProcessWatch,
};
use crate::xray_gen::{generate_xray_config, DEFAULT_XRAY_BRIDGE_PORT};

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static CONSOLE_STOP: AtomicBool = AtomicBool::new(false);
static PROXY_ACTIVE: AtomicBool = AtomicBool::new(false);
static CLEANUP_DONE: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> windows::Win32::Foundation::BOOL {
    if PROXY_ACTIVE.load(Ordering::SeqCst) {
        let _ = clear_system_proxy();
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

fn format_dir_for_cli(path: &Path) -> String {
    let s = path.to_string_lossy();
    if s.len() > 3 && s.ends_with('\\') {
        s.trim_end_matches('\\').to_string()
    } else if s.ends_with('\\') {
        format!("{s}\\")
    } else {
        s.into_owned()
    }
}

/// Locates `rf-vpn-runner.exe` next to the current binary, in `paths.root`, or in `target/`.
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
    candidates.push(paths.root.join("rf-vpn-runner.exe"));
    if cfg!(debug_assertions) {
        candidates.push(paths.root.join("target").join("debug").join("rf-vpn-runner.exe"));
        candidates.push(paths.root.join("target").join("release").join("rf-vpn-runner.exe"));
    } else {
        candidates.push(paths.root.join("target").join("release").join("rf-vpn-runner.exe"));
        candidates.push(paths.root.join("target").join("debug").join("rf-vpn-runner.exe"));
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

    pub fn resolve_for_service(service_bin_root: &Path, data_dir: &Path) -> Result<Self, String> {
        let bin_root = std::path::absolute(service_bin_root)
            .map_err(|e| format!("service bin_root failed: {e}"))?;
        if !bin_root.join("bin").join("sing-box.exe").is_file() {
            return Err("В каталоге службы отсутствует bin\\sing-box.exe".to_string());
        }
        let root = std::path::absolute(data_dir)
            .map_err(|e| format!("service data_dir failed: {e}"))?;
        if root != bin_root {
            seed_rules_dir_if_needed(&bin_root.join("rules"), &root.join("rules"));
        }

        let runtime_dir = root.join("runtime");
        let data_sub = root.join("data");
        fs::create_dir_all(&runtime_dir)
            .map_err(|e| format!("Не удалось создать runtime: {e}"))?;
        fs::create_dir_all(&data_sub)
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
            state_file: data_sub.join("state.json"),
            bin_root,
            runtime_dir,
            data_dir: data_sub,
            root,
        })
    }

    pub fn resolve_with_data_dir(data_dir_override: Option<&Path>) -> Result<Self, String> {
        let bin_root = match data_dir_override {
            Some(dir) if dir.join("bin").join("sing-box.exe").exists() => {
                std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf())
            }
            _ => resolve_bin_root()?,
        };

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
            root,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedMeta {
    pub node_count: usize,
    pub has_xray_bridge: bool,
    pub clash_secret: String,
    pub test_socks_password: String,
    pub ports: RuntimePorts,
    pub route_policy: RoutePolicy,
    #[serde(default)]
    pub active_node_tags: Vec<String>,
    #[serde(default)]
    pub app_rules_hash: Option<String>,
}

fn pick_free_port(preferred: u16, held: &mut Vec<TcpListener>) -> Result<u16, String> {
    if let Ok(l) = TcpListener::bind(("127.0.0.1", preferred)) {
        let port = l.local_addr().map_err(|e| format!("{e}"))?.port();
        held.push(l);
        return Ok(port);
    }
    let l = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Не удалось выделить свободный локальный порт: {e}"))?;
    let port = l.local_addr().map_err(|e| format!("{e}"))?.port();
    held.push(l);
    Ok(port)
}

fn allocate_runtime_ports() -> Result<RuntimePorts, String> {
    let mut held = Vec::with_capacity(4);
    let mixed_port = pick_free_port(DEFAULT_MIXED_INBOUND_PORT, &mut held)?;
    let test_socks_port = pick_free_port(DEFAULT_TEST_SOCKS_PORT, &mut held)?;
    let clash_port = pick_free_port(DEFAULT_CLASH_API_PORT, &mut held)?;
    let xray_bridge_port = pick_free_port(DEFAULT_XRAY_BRIDGE_PORT, &mut held)?;
    drop(held);
    Ok(RuntimePorts {
        mixed_port,
        test_socks_port,
        clash_port,
        xray_bridge_port,
    })
}

pub fn generate_from_state_and_validate(
    paths: &Paths,
    state: &AppState,
    mode_override: Option<AppMode>,
) -> Result<GeneratedMeta, String> {
    let (nodes, _) = resolve_nodes_from_state(paths, state)?;
    let mode = mode_override.unwrap_or(state.mode);
    generate_for_nodes(paths, &nodes, state, mode)
}

pub fn generate_and_validate(
    paths: &Paths,
    input_path: Option<&Path>,
    mode: AppMode,
    stack: TunStack,
    direct_dns_ip: &str,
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
    generate_for_nodes(paths, &nodes, &state, mode)
}

pub fn generate_for_nodes(
    paths: &Paths,
    nodes: &[crate::models::Node],
    state: &AppState,
    mode: AppMode,
) -> Result<GeneratedMeta, String> {
    let ports = allocate_runtime_ports()?;
    let clash_secret = load_or_create_clash_secret(&paths.runtime_dir)?;
    let direct_dns_ip = if state.direct_dns.trim().is_empty() {
        "77.88.8.8"
    } else {
        state.direct_dns.trim()
    };

    let (xray_routes, has_xray_bridge) =
        match generate_xray_config(nodes, ports.xray_bridge_port, direct_dns_ip) {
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
                "[INFO] Физический адаптер для исходящего трафика TUN: '{}' [IfIndex={}]",
                nic.alias, nic.interface_index
            ),
        );
    }

    let sb_gen = generate_singbox_config_desktop(
        &paths.root,
        &paths.ui_dir,
        nodes,
        &xray_routes,
        state,
        mode,
        ports,
        clash_secret,
        physical_nic.as_ref().map(|n| n.alias.as_str()),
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
        test_socks_password: sb_gen.test_socks_password,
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
        .current_dir(&paths.root)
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
            .current_dir(&paths.root)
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

pub fn read_active_control(paths: &Paths) -> Option<ControlInfo> {
    let raw = fs::read_to_string(&paths.control_file).ok()?;
    let info: ControlInfo = serde_json::from_str(&raw).ok()?;
    if is_pid_alive(info.pid) {
        return Some(info);
    }
    if info.managed_by_service {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], info.port));
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
            return Some(info);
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
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(3) {
                if !paths.control_file.exists() {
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
    let _ = clear_system_proxy();
    let _ = fs::remove_file(&paths.control_file);
    let _ = fs::remove_file(&paths.singbox_cfg);
    let _ = fs::remove_file(&paths.xray_cfg);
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
            crate::service_ipc::ServiceStartOutcome::Started(ctrl) => return Ok(ctrl),
            crate::service_ipc::ServiceStartOutcome::Failed(err) => return Err(err),
            crate::service_ipc::ServiceStartOutcome::Unavailable => {}
        }
    }

    let _ = generate_from_state_and_validate(paths, state, Some(mode))?;
    let _ = fs::remove_file(&paths.runner_log);

    let runner_exe = resolve_runner_exe(paths)?;
    let data_dir_arg = format_dir_for_cli(&paths.root);

    if mode == AppMode::Tun && !is_elevated() {
        let stack_arg = match state.stack {
            TunStack::Gvisor => "gvisor",
            TunStack::Mixed => "mixed",
        };
        let mut args = format!(
            "--data-dir \"{}\" runner --mode tun --stack {} --dns \"{}\" --skip-gen --owner-pid {}",
            data_dir_arg, stack_arg, state.direct_dns, gui_pid
        );
        if let Some(plan_path) = resolve_plan_file {
            args.push_str(&format!(
                " --resolve-conflicts-file \"{}\"",
                plan_path.display()
            ));
        }
        launch_elevated(&runner_exe, &args, &paths.root)?;
    } else {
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
            })
            .arg("--dns")
            .arg(&state.direct_dns)
            .arg("--skip-gen")
            .arg("--owner-pid")
            .arg(gui_pid.to_string())
            .current_dir(&paths.root)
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
    while start.elapsed() < Duration::from_secs(12) {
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
        };
        let mut args = format!(
            "--data-dir \"{}\" runner --mode tun --stack {} --dns \"{}\" --skip-gen",
            data_dir_arg, stack_arg, direct_dns_ip
        );
        if let Some(p) = input_path {
            args.push_str(&format!(" --input \"{}\"", p.display()));
        }
        println!("Запуск TUN-раннера с запросом UAC...");
        launch_elevated(&runner_exe, &args, &paths.root)?;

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

/// Clears leftover Ambi/sing-box WinINET system proxy if no active runner exists.
/// Does NOT touch proxies pointing to external hosts/ports (such as Happ or corporate proxies).
pub fn cleanup_orphan_system_proxy(paths: &Paths) -> bool {
    if read_active_vpn_control(paths).is_some() {
        return false;
    }
    let (enabled, server) = get_system_proxy_status();
    if !enabled {
        return false;
    }
    let srv_trim = server.trim();
    let matches_ambi_port = srv_trim == format!("127.0.0.1:{DEFAULT_MIXED_INBOUND_PORT}")
        || srv_trim == format!("localhost:{DEFAULT_MIXED_INBOUND_PORT}")
        || srv_trim == "127.0.0.1:10808"
        || srv_trim == "localhost:10808";
    if matches_ambi_port && clear_system_proxy().is_ok() {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&paths.tray_log) {
            let _ = writeln!(
                f,
                "[WARN] Обнаружен остаточный системный прокси Ambi ({srv_trim}) без активного раннера — очищен при старте."
            );
        }
        return true;
    }
    false
}

struct ShutdownListenerGuard {
    hwnd_raw: isize,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ShutdownListenerGuard {
    fn spawn() -> Self {
        use std::sync::mpsc;
        let (tx, rx) = mpsc::channel::<isize>();
        let thread = std::thread::spawn(move || unsafe {
            use std::ffi::OsStr;
            use std::os::windows::ffi::OsStrExt;
            use windows::core::PCWSTR;
            use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
            use windows::Win32::System::LibraryLoader::GetModuleHandleW;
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
                        if PROXY_ACTIVE.load(Ordering::SeqCst) {
                            let _ = clear_system_proxy();
                        }
                        CONSOLE_STOP.store(true, Ordering::SeqCst);
                        LRESULT(1)
                    }
                    WM_ENDSESSION => {
                        if wparam.0 != 0 {
                            if PROXY_ACTIVE.load(Ordering::SeqCst) {
                                let _ = clear_system_proxy();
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
            let _ = tx.send(hwnd.0 as isize);
            if !hwnd.0.is_null() {
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        });
        let hwnd_raw = rx.recv_timeout(Duration::from_secs(2)).unwrap_or(0);
        Self {
            hwnd_raw,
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
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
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
        return Err("Режим TUN требует прав администратора".to_string());
    }

    append_runner_log(
        paths,
        &format!(
            "[INFO] Старт раннера (mode={mode:?}, skip_gen={skip_gen}, sysproxy={apply_system_proxy}, elevated={})",
            is_elevated()
        ),
    );

    let meta = if skip_gen && paths.pending_meta.exists() {
        let raw = fs::read_to_string(&paths.pending_meta)
            .map_err(|e| format!("Не удалось прочитать pending-meta.json: {e}"))?;
        serde_json::from_str::<GeneratedMeta>(&raw)
            .map_err(|e| format!("Ошибка парсинга pending-meta.json: {e}"))?
    } else {
        generate_and_validate(paths, input_path, mode, stack, direct_dns_ip)?
    };

    let job = JobGuard::new()?;
    let mut children: Vec<(&str, Child)> = Vec::new();

    if meta.has_xray_bridge {
        let log_file = fs::File::create(&paths.xray_log)
            .map_err(|e| format!("Не удалось создать xray.log: {e}"))?;
        let err_file = log_file.try_clone().map_err(|e| format!("{e}"))?;
        let mut cmd = Command::new(&paths.bin_xray);
        cmd.args(["run", "-c"])
            .arg(&paths.xray_cfg)
            .current_dir(&paths.root)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(err_file));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let child = cmd.spawn().map_err(|e| format!("Не удалось запустить xray.exe: {e}"))?;
        job.assign(&child)?;
        children.push(("xray", child));
        std::thread::sleep(Duration::from_millis(250));
    } else {
        let _ = fs::remove_file(&paths.xray_log);
    }

    let sb_log = fs::File::create(&paths.singbox_log)
        .map_err(|e| format!("Не удалось создать sing-box.log: {e}"))?;
    let sb_err = sb_log.try_clone().map_err(|e| format!("{e}"))?;
    let mut sb_cmd = Command::new(&paths.bin_singbox);
    sb_cmd
        .args(["run", "--disable-color", "-c"])
        .arg(&paths.singbox_cfg)
        .current_dir(&paths.root)
        .stdin(Stdio::null())
        .stdout(Stdio::from(sb_log))
        .stderr(Stdio::from(sb_err));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        sb_cmd.creation_flags(0x08000000);
    }
    let sb_child = sb_cmd
        .spawn()
        .map_err(|e| format!("Не удалось запустить sing-box.exe: {e}"))?;
    job.assign(&sb_child)?;
    children.push(("sing-box", sb_child));

    std::thread::sleep(Duration::from_millis(500));
    for (name, ch) in &mut children {
        if let Ok(Some(status)) = ch.try_wait() {
            return Err(format!(
                "Процесс {name} завершился сразу после старта ({status}). Смотрите runtime\\{name}.log"
            ));
        }
    }

    let set_sysproxy = mode == AppMode::Proxy && apply_system_proxy;
    let stop_flag = Arc::new(AtomicBool::new(false));
    CONSOLE_STOP.store(false, Ordering::SeqCst);
    CLEANUP_DONE.store(false, Ordering::SeqCst);
    PROXY_ACTIVE.store(set_sysproxy, Ordering::SeqCst);
    let _shutdown_guard = ShutdownListenerGuard::spawn();
    unsafe {
        let _ = windows::Win32::System::Console::SetConsoleCtrlHandler(Some(console_ctrl_handler), true);
    }

    let token = random_hex(32);
    let ctrl_srv = ControlServer::start(token.clone(), Arc::clone(&stop_flag))?;

    let ctrl_info = ControlInfo {
        pid: std::process::id(),
        port: ctrl_srv.port,
        token,
        mixed_port: meta.ports.mixed_port,
        test_socks_port: meta.ports.test_socks_port,
        test_socks_password: meta.test_socks_password.clone(),
        clash_port: meta.ports.clash_port,
        clash_secret: meta.clash_secret.clone(),
        mode,
        route_policy: meta.route_policy,
        elevated: is_elevated(),
        has_xray_bridge: meta.has_xray_bridge,
        system_proxy_applied: set_sysproxy,
        active_node_tags: meta.active_node_tags.clone(),
        app_rules_hash: meta.app_rules_hash.clone(),
        managed_by_service: false,
        scan_only,
    };
    let ctrl_json = serde_json::to_string_pretty(&ctrl_info).map_err(|e| format!("{e}"))?;
    fs::write(&paths.control_file, ctrl_json.as_bytes())
        .map_err(|e| format!("Не удалось записать control.json: {e}"))?;

    if set_sysproxy {
        set_system_proxy(&format!("127.0.0.1:{}", meta.ports.mixed_port))?;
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
        println!("Системный прокси включён: 127.0.0.1:{}", meta.ports.mixed_port);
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
        let _ = clear_system_proxy();
        PROXY_ACTIVE.store(false, Ordering::SeqCst);
    }
    for (_, mut ch) in children {
        let _ = ch.kill();
        let _ = ch.wait();
    }
    let _ = fs::remove_file(&paths.control_file);
    let _ = fs::remove_file(&paths.singbox_cfg);
    let _ = fs::remove_file(&paths.xray_cfg);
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

    let meta = generate_from_state_and_validate(paths, state, Some(AppMode::Tun))?;
    let job = JobGuard::new()?;
    let mut children: Vec<(&'static str, Child)> = Vec::new();

    if meta.has_xray_bridge {
        let log_file = fs::File::create(&paths.xray_log)
            .map_err(|e| format!("Не удалось создать xray.log: {e}"))?;
        let err_file = log_file.try_clone().map_err(|e| format!("{e}"))?;
        let mut cmd = Command::new(&paths.bin_xray);
        cmd.args(["run", "-c"])
            .arg(&paths.xray_cfg)
            .current_dir(&paths.root)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(err_file));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let child = cmd
            .spawn()
            .map_err(|e| format!("Не удалось запустить xray.exe: {e}"))?;
        job.assign(&child)?;
        children.push(("xray", child));
        std::thread::sleep(Duration::from_millis(250));
    } else {
        let _ = fs::remove_file(&paths.xray_log);
    }

    let sb_log = fs::File::create(&paths.singbox_log)
        .map_err(|e| format!("Не удалось создать sing-box.log: {e}"))?;
    let sb_err = sb_log.try_clone().map_err(|e| format!("{e}"))?;
    let mut sb_cmd = Command::new(&paths.bin_singbox);
    sb_cmd
        .args(["run", "--disable-color", "-c"])
        .arg(&paths.singbox_cfg)
        .current_dir(&paths.root)
        .stdin(Stdio::null())
        .stdout(Stdio::from(sb_log))
        .stderr(Stdio::from(sb_err));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        sb_cmd.creation_flags(0x08000000);
    }
    let sb_child = match sb_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            for (_, mut ch) in children {
                let _ = ch.kill();
                let _ = ch.wait();
            }
            return Err(format!("Не удалось запустить sing-box.exe: {e}"));
        }
    };
    job.assign(&sb_child)?;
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
        for (_, mut rem) in children {
            let _ = rem.kill();
            let _ = rem.wait();
        }
        return Err(err);
    }

    let token = random_hex(32);
    let ctrl_srv = match ControlServer::start(token.clone(), Arc::clone(&stop_flag)) {
        Ok(s) => s,
        Err(e) => {
            for (_, mut ch) in children {
                let _ = ch.kill();
                let _ = ch.wait();
            }
            return Err(e);
        }
    };

    let ctrl_info = ControlInfo {
        pid: std::process::id(),
        port: ctrl_srv.port,
        token,
        mixed_port: meta.ports.mixed_port,
        test_socks_port: meta.ports.test_socks_port,
        test_socks_password: meta.test_socks_password.clone(),
        clash_port: meta.ports.clash_port,
        clash_secret: meta.clash_secret.clone(),
        mode: AppMode::Tun,
        route_policy: meta.route_policy,
        elevated: true,
        has_xray_bridge: meta.has_xray_bridge,
        system_proxy_applied: false,
        active_node_tags: meta.active_node_tags.clone(),
        app_rules_hash: meta.app_rules_hash.clone(),
        managed_by_service: true,
        scan_only: false,
    };
    let ctrl_json = serde_json::to_string_pretty(&ctrl_info).map_err(|e| format!("{e}"))?;
    fs::write(&paths.control_file, ctrl_json.as_bytes())
        .map_err(|e| format!("Не удалось записать control.json: {e}"))?;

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
        for (_, mut ch) in children {
            let _ = ch.kill();
            let _ = ch.wait();
        }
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
}
