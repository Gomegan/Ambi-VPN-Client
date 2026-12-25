use rf_vpn_core::models::{AppMode, AppState, ControlInfo};
use rf_vpn_core::runner::{spawn_tunnel_for_service, write_staged_service_rule_bytes, Paths};
use rf_vpn_core::service_ipc::{
    read_ipc_line_bounded, validate_service_data_dir, ServiceRequest, ServiceResponse,
    AMBI_SERVICE_NAME, AMBI_SERVICE_PIPE, AMBI_SERVICE_PROTOCOL_VERSION, MAX_IPC_LINE_BYTES,
};
use rf_vpn_core::win_util::{
    check_ancestors_and_self_no_reparse, get_pipe_client_identity, read_file_no_reparse_bounded,
    to_wide_null, verify_path_owner_for_client, ImpersonationGuard, OwnedHandle,
    PipeClientIdentity,
};
use std::ffi::c_void;
use std::io::Cursor;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, FALSE, HANDLE,
    HLOCAL, INVALID_HANDLE_VALUE, NO_ERROR, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, INFINITE,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

// SDDL: LocalSystem (GA), Built-in Administrators (GA), Interactive logged-on user (GRGW)
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
const PIPE_CLIENT_IO_TIMEOUT_MS: u32 = 5_000;

struct ActiveTunnel {
    data_dir: PathBuf,
    service_rules_dir: PathBuf,
    client_sid: String,
    stop_flag: Arc<AtomicBool>,
    control: ControlInfo,
    monitor: Option<JoinHandle<()>>,
}

struct ServiceRuntime {
    service_bin_root: PathBuf,
    stop_requested: AtomicBool,
    stop_event: HANDLE,
    status_handle: Mutex<Option<SERVICE_STATUS_HANDLE>>,
    // Serializes all mutating tunnel lifecycle commands (Start, Stop, SyncUserRules, shutdown)
    // to eliminate TOCTOU races across concurrent named-pipe workers.
    lifecycle_mu: Mutex<()>,
    active: Mutex<Option<ActiveTunnel>>,
}

// HANDLE in `windows 0.58` is `*mut c_void`; our HANDLE is an auto/manual-reset Win32 Event shared across threads.
unsafe impl Send for ServiceRuntime {}
unsafe impl Sync for ServiceRuntime {}

static SERVICE_RUNTIME: OnceLock<Arc<ServiceRuntime>> = OnceLock::new();

type HandleGuard = OwnedHandle;

struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);
impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            unsafe {
                let _ = LocalFree(HLOCAL(self.0 .0));
            }
        }
    }
}

fn build_pipe_security_descriptor() -> Result<SecurityDescriptorGuard, String> {
    let sddl_w = to_wide_null(PIPE_SDDL);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_w.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"))?;
    }
    Ok(SecurityDescriptorGuard(sd))
}

fn resolve_service_bin_root() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| "Не найден каталог rf-vpn-runner.exe".to_string())?
        .to_path_buf();
    check_ancestors_and_self_no_reparse(&dir)?;
    let sb = dir.join("bin").join("sing-box.exe");
    check_ancestors_and_self_no_reparse(&sb)?;
    if !sb.is_file() {
        return Err(format!(
            "Рядом со службой отсутствует bin\\sing-box.exe ({})",
            dir.display()
        ));
    }
    Ok(dir)
}

fn set_status(
    handle: SERVICE_STATUS_HANDLE,
    state: SERVICE_STATUS_CURRENT_STATE,
    wait_hint: u32,
    win32_exit_code: u32,
) {
    let controls = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: win32_exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    };
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

fn stop_active_session(rt: &ServiceRuntime) {
    let taken = rt.active.lock().unwrap_or_else(|p| p.into_inner()).take();
    if let Some(mut sess) = taken {
        sess.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = sess.monitor.take() {
            let _ = handle.join();
        }
    }
}

fn prune_finished_session(rt: &ServiceRuntime) {
    let mut guard = rt.active.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(ref sess) = *guard {
        let finished = sess
            .monitor
            .as_ref()
            .map(|h| h.is_finished())
            .unwrap_or(false);
        if finished {
            if let Some(mut old) = guard.take() {
                if let Some(h) = old.monitor.take() {
                    let _ = h.join();
                }
            }
        }
    }
}

fn validate_dns_ipv4(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("77.88.8.8".to_string());
    }
    let ip: Ipv4Addr = trimmed
        .parse()
        .map_err(|_| "Некорректный IPv4-адрес прямого DNS".to_string())?;
    if !rf_vpn_core::http_safe::is_public_routable_ip(std::net::IpAddr::V4(ip)) {
        return Err("Укажите публичный IPv4-адрес прямого DNS (например, 77.88.8.8 или 1.1.1.1)".to_string());
    }
    Ok(ip.to_string())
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

const MAX_STATE_JSON_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SCAN_CACHE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_RULE_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CONCURRENT_PIPE_WORKERS: usize = 8;

fn is_path_under_dir(candidate: &Path, dir: &Path) -> bool {
    let c = candidate.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let d = dir
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    !d.is_empty() && c.starts_with(&format!("{d}\\"))
}

fn verify_client_image_for_request(
    rt: &ServiceRuntime,
    client: &PipeClientIdentity,
    allow_powershell_stop: bool,
) -> Result<(), String> {
    if client.is_privileged || cfg!(debug_assertions) {
        return Ok(());
    }
    let Some(ref img_raw) = client.image_path else {
        return Err("Не удалось определить образ процесса-клиента".to_string());
    };
    let img = Path::new(img_raw);
    if is_path_under_dir(img, &rt.service_bin_root) {
        return Ok(());
    }
    if allow_powershell_stop {
        let ps = rf_vpn_core::win_util::powershell_exe_path();
        if img
            .to_string_lossy()
            .eq_ignore_ascii_case(&ps.to_string_lossy())
        {
            return Ok(());
        }
    }
    Err("Подключение к AmbiService разрешено только официальному приложению Ambi".to_string())
}

struct ImpersonatedUserBundle {
    state_bytes: Vec<u8>,
    scan_cache_bytes: Option<Vec<u8>>,
    srs_rules: Vec<(&'static str, Vec<u8>)>,
    json_rules: Vec<(&'static str, Vec<u8>)>,
}

fn read_user_bundle_impersonated(
    hpipe: HANDLE,
    user_data_dir: &Path,
    include_state_and_srs: bool,
) -> Result<ImpersonatedUserBundle, String> {
    let _imp = ImpersonationGuard::impersonate_pipe_client(hpipe)?;
    let state_bytes = if include_state_and_srs {
        read_file_no_reparse_bounded(&user_data_dir.join("data").join("state.json"), MAX_STATE_JSON_BYTES)?
    } else {
        Vec::new()
    };
    let scan_cache_bytes = if include_state_and_srs {
        read_file_no_reparse_bounded(
            &user_data_dir.join("runtime").join("scan-cache.json"),
            MAX_SCAN_CACHE_BYTES,
        )
        .ok()
    } else {
        None
    };

    let user_rules_dir = user_data_dir.join("rules");
    let mut srs_rules = Vec::new();
    if include_state_and_srs {
        for &name in SERVICE_RULE_FILES_SRS {
            if let Ok(bytes) =
                read_file_no_reparse_bounded(&user_rules_dir.join(name), MAX_RULE_FILE_BYTES)
            {
                srs_rules.push((name, bytes));
            }
        }
    }
    let mut json_rules = Vec::new();
    for &name in SERVICE_RULE_FILES_JSON {
        if let Ok(bytes) =
            read_file_no_reparse_bounded(&user_rules_dir.join(name), MAX_RULE_FILE_BYTES)
        {
            json_rules.push((name, bytes));
        }
    }
    Ok(ImpersonatedUserBundle {
        state_bytes,
        scan_cache_bytes,
        srs_rules,
        json_rules,
    })
}

fn stage_bundle_into_service_dirs(
    bin_rules_dir: &Path,
    service_configs_dir: &Path,
    service_rules_dir: &Path,
    bundle: &ImpersonatedUserBundle,
    only_user_json: bool,
) -> Result<(), String> {
    if !only_user_json {
        if let Some(ref sc_bytes) = bundle.scan_cache_bytes {
            if serde_json::from_slice::<serde_json::Value>(sc_bytes)
                .is_ok_and(|v| v.is_object())
            {
                let dst = service_configs_dir.join("scan-cache.json");
                let _ = rf_vpn_core::store::atomic_write_with_retry(&dst, sc_bytes);
            }
        }
        let user_srs_map: std::collections::HashMap<&str, &[u8]> = bundle
            .srs_rules
            .iter()
            .map(|(n, b)| (*n, b.as_slice()))
            .collect();
        for &name in SERVICE_RULE_FILES_SRS {
            let staged_user = user_srs_map
                .get(name)
                .is_some_and(|b| write_staged_service_rule_bytes(service_rules_dir, name, b, true).is_ok());
            if !staged_user {
                if let Ok(bin_bytes) =
                    read_file_no_reparse_bounded(&bin_rules_dir.join(name), MAX_RULE_FILE_BYTES)
                {
                    let _ = write_staged_service_rule_bytes(service_rules_dir, name, &bin_bytes, true);
                }
            }
        }
    }

    let user_json_map: std::collections::HashMap<&str, &[u8]> = bundle
        .json_rules
        .iter()
        .map(|(n, b)| (*n, b.as_slice()))
        .collect();
    for &name in SERVICE_RULE_FILES_JSON {
        if let Some(bytes) = user_json_map.get(name) {
            write_staged_service_rule_bytes(service_rules_dir, name, bytes, false)?;
        } else if !only_user_json {
            if let Ok(bin_bytes) =
                read_file_no_reparse_bounded(&bin_rules_dir.join(name), MAX_RULE_FILE_BYTES)
            {
                let _ = write_staged_service_rule_bytes(service_rules_dir, name, &bin_bytes, false);
            }
        }
    }
    Ok(())
}

fn handle_service_request(
    rt: &ServiceRuntime,
    hpipe: HANDLE,
    client: &PipeClientIdentity,
    req: ServiceRequest,
) -> ServiceResponse {
    match req {
        ServiceRequest::Ping => {
            prune_finished_session(rt);
            let running = rt.active.lock().unwrap_or_else(|p| p.into_inner()).is_some();
            ServiceResponse {
                ok: true,
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                protocol_version: Some(AMBI_SERVICE_PROTOCOL_VERSION),
                running,
                control: None,
                resolve_result: None,
                error: None,
            }
        }
        ServiceRequest::Status => {
            prune_finished_session(rt);
            let guard = rt.active.lock().unwrap_or_else(|p| p.into_inner());
            let running = guard.is_some();
            // Never leak ControlInfo secrets (token/clash_secret/socks_passwords) to a different user SID.
            let ctrl = guard.as_ref().and_then(|s| {
                if client.is_privileged || s.client_sid.eq_ignore_ascii_case(&client.sid) {
                    Some(s.control.clone())
                } else {
                    None
                }
            });
            ServiceResponse {
                ok: true,
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                protocol_version: Some(AMBI_SERVICE_PROTOCOL_VERSION),
                running,
                control: ctrl,
                resolve_result: None,
                error: None,
            }
        }
        ServiceRequest::Start {
            data_dir,
            mode,
            stack,
            direct_dns,
            owner_pid,
        } => {
            if let Err(e) = verify_client_image_for_request(rt, client, false) {
                return ServiceResponse::err(e);
            }
            if mode != AppMode::Tun {
                return ServiceResponse::err("AmbiService запускает только режим TUN");
            }
            let validated_dns = match validate_dns_ipv4(&direct_dns) {
                Ok(d) => d,
                Err(e) => return ServiceResponse::err(e),
            };
            let validated_dir = match validate_service_data_dir(&data_dir) {
                Ok(d) => d,
                Err(e) => return ServiceResponse::err(e),
            };
            if let Err(e) = verify_path_owner_for_client(&validated_dir, client) {
                return ServiceResponse::err(e);
            }
            if let Err(e) =
                verify_path_owner_for_client(&validated_dir.join("data").join("state.json"), client)
            {
                return ServiceResponse::err(e);
            }

            let _lifecycle = rt.lifecycle_mu.lock().unwrap_or_else(|p| p.into_inner());
            prune_finished_session(rt);

            {
                let guard = rt.active.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(ref sess) = *guard {
                    if !client.is_privileged && !sess.client_sid.eq_ignore_ascii_case(&client.sid) {
                        return ServiceResponse::err(
                            "Активный туннель запущен другим пользователем Windows",
                        );
                    }
                }
            }

            let bundle = match read_user_bundle_impersonated(hpipe, &validated_dir, true) {
                Ok(b) => b,
                Err(e) => return ServiceResponse::err(e),
            };
            let raw_state = String::from_utf8_lossy(&bundle.state_bytes);
            let mut state: AppState =
                match serde_json::from_str(raw_state.trim_start_matches('\u{feff}')) {
                    Ok(s) => s,
                    Err(e) => {
                        return ServiceResponse::err(format!("Некорректный JSON state.json: {e}"))
                    }
                };
            state.mode = AppMode::Tun;
            state.stack = stack;
            state.direct_dns = validated_dns;

            stop_active_session(rt);

            let paths = match Paths::resolve_for_service(&rt.service_bin_root, &validated_dir, &client.sid) {
                Ok(p) => p,
                Err(e) => return ServiceResponse::err(e),
            };
            if let Err(e) = stage_bundle_into_service_dirs(
                &rt.service_bin_root.join("rules"),
                &paths.runtime_dir,
                &paths.rules_dir,
                &bundle,
                false,
            ) {
                return ServiceResponse::err(e);
            }

            let effective_owner_pid = owner_pid.filter(|&p| p == client.pid || client.is_privileged);
            let stop_flag = Arc::new(AtomicBool::new(false));
            match spawn_tunnel_for_service(&paths, &state, Arc::clone(&stop_flag), effective_owner_pid) {
                Ok((control, monitor)) => {
                    *rt.active.lock().unwrap_or_else(|p| p.into_inner()) = Some(ActiveTunnel {
                        data_dir: paths.root.clone(),
                        service_rules_dir: paths.rules_dir.clone(),
                        client_sid: client.sid.clone(),
                        stop_flag,
                        control: control.clone(),
                        monitor: Some(monitor),
                    });
                    ServiceResponse {
                        ok: true,
                        version: Some(env!("CARGO_PKG_VERSION").to_string()),
                        protocol_version: Some(AMBI_SERVICE_PROTOCOL_VERSION),
                        running: true,
                        control: Some(control),
                        resolve_result: None,
                        error: None,
                    }
                }
                Err(e) => ServiceResponse::err(e),
            }
        }
        ServiceRequest::Stop { data_dir } => {
            if let Err(e) = verify_client_image_for_request(rt, client, true) {
                return ServiceResponse::err(e);
            }
            let _lifecycle = rt.lifecycle_mu.lock().unwrap_or_else(|p| p.into_inner());
            prune_finished_session(rt);
            {
                let guard = rt.active.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(ref sess) = *guard {
                    if !client.is_privileged && !sess.client_sid.eq_ignore_ascii_case(&client.sid) {
                        return ServiceResponse::err(
                            "Недостаточно прав для остановки туннеля другого пользователя",
                        );
                    }
                }
            }
            if let Some(raw_dir) = data_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let req_dir = match validate_service_data_dir(raw_dir) {
                    Ok(d) => std::path::absolute(&d).unwrap_or(d),
                    Err(e) => return ServiceResponse::err(e),
                };
                let mismatch = {
                    let guard = rt.active.lock().unwrap_or_else(|p| p.into_inner());
                    guard.as_ref().is_some_and(|sess| {
                        let a = sess
                            .data_dir
                            .to_string_lossy()
                            .replace('/', "\\")
                            .trim_end_matches('\\')
                            .to_ascii_lowercase();
                        let b = req_dir
                            .to_string_lossy()
                            .replace('/', "\\")
                            .trim_end_matches('\\')
                            .to_ascii_lowercase();
                        a != b
                    })
                };
                if mismatch {
                    return ServiceResponse::err(
                        "Активный туннель запущен другим профилем данных (data_dir не совпадает)",
                    );
                }
            }
            stop_active_session(rt);
            ServiceResponse {
                ok: true,
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                protocol_version: Some(AMBI_SERVICE_PROTOCOL_VERSION),
                running: false,
                control: None,
                resolve_result: None,
                error: None,
            }
        }
        ServiceRequest::SyncUserRules { data_dir } => {
            if let Err(e) = verify_client_image_for_request(rt, client, false) {
                return ServiceResponse::err(e);
            }
            let validated_dir = match validate_service_data_dir(&data_dir) {
                Ok(d) => d,
                Err(e) => return ServiceResponse::err(e),
            };
            if let Err(e) = verify_path_owner_for_client(&validated_dir, client) {
                return ServiceResponse::err(e);
            }
            let _lifecycle = rt.lifecycle_mu.lock().unwrap_or_else(|p| p.into_inner());
            prune_finished_session(rt);
            let (target_rules, target_configs) = {
                let guard = rt.active.lock().unwrap_or_else(|p| p.into_inner());
                let Some(ref sess) = *guard else {
                    return ServiceResponse {
                        ok: true,
                        version: Some(env!("CARGO_PKG_VERSION").to_string()),
                        protocol_version: Some(AMBI_SERVICE_PROTOCOL_VERSION),
                        running: false,
                        control: None,
                        resolve_result: None,
                        error: None,
                    };
                };
                if !client.is_privileged && !sess.client_sid.eq_ignore_ascii_case(&client.sid) {
                    return ServiceResponse::err(
                        "Недостаточно прав для обновления правил другого пользователя",
                    );
                }
                let cfg_dir = sess
                    .service_rules_dir
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| sess.service_rules_dir.clone());
                (sess.service_rules_dir.clone(), cfg_dir)
            };
            let bundle = match read_user_bundle_impersonated(hpipe, &validated_dir, false) {
                Ok(b) => b,
                Err(e) => return ServiceResponse::err(e),
            };
            match stage_bundle_into_service_dirs(
                &rt.service_bin_root.join("rules"),
                &target_configs,
                &target_rules,
                &bundle,
                true,
            ) {
                Ok(()) => ServiceResponse {
                    ok: true,
                    version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    protocol_version: Some(AMBI_SERVICE_PROTOCOL_VERSION),
                    running: true,
                    control: None,
                    resolve_result: None,
                    error: None,
                },
                Err(e) => ServiceResponse::err(e),
            }
        }
        ServiceRequest::ResolveConflicts {
            services,
            processes,
            stop_foreign_vpn_cores,
        } => {
            if let Err(e) = verify_client_image_for_request(rt, client, false) {
                return ServiceResponse::err(e);
            }
            if !client.is_privileged && client.session_id == 0 {
                return ServiceResponse::err("Запрос ResolveConflicts разрешён только из интерактивной сессии");
            }
            let plan = rf_vpn_core::conflicts::ConflictResolvePlan {
                services,
                processes,
                stop_foreign_vpn_cores,
                clear_system_proxy: false,
            };
            let session_filter = if client.is_privileged {
                None
            } else {
                Some(client.session_id)
            };
            let res = rf_vpn_core::conflicts::resolve_conflicts_system_for_session(
                &plan,
                &rt.service_bin_root,
                session_filter,
            );
            ServiceResponse {
                ok: true,
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                protocol_version: Some(AMBI_SERVICE_PROTOCOL_VERSION),
                running: rt.active.lock().unwrap_or_else(|p| p.into_inner()).is_some(),
                control: None,
                resolve_result: Some(res),
                error: None,
            }
        }
    }
}

fn overlapped_read_chunk(
    hpipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    buf: &mut [u8],
    timeout_ms: u32,
) -> Result<usize, ()> {
    unsafe {
        let _ = ResetEvent(io_event);
    }
    let mut ov = OVERLAPPED {
        hEvent: io_event,
        ..Default::default()
    };
    let mut read_bytes = 0u32;
    let res = unsafe { ReadFile(hpipe, Some(buf), Some(&mut read_bytes), Some(&mut ov)) };
    match res {
        Ok(()) => Ok(read_bytes as usize),
        Err(_) => {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(());
            }
            let handles = [io_event, stop_event];
            let wait = unsafe { WaitForMultipleObjects(&handles, false, timeout_ms) };
            if wait == WAIT_OBJECT_0 {
                let ok = unsafe { GetOverlappedResult(hpipe, &ov, &mut read_bytes, false).is_ok() };
                if ok {
                    Ok(read_bytes as usize)
                } else {
                    Err(())
                }
            } else {
                unsafe {
                    let _ = CancelIoEx(hpipe, Some(&ov));
                    let _ = GetOverlappedResult(hpipe, &ov, &mut read_bytes, true);
                }
                Err(())
            }
        }
    }
}

fn overlapped_write_all(
    hpipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    data: &[u8],
    timeout_ms: u32,
) -> Result<(), ()> {
    let mut offset = 0usize;
    while offset < data.len() {
        unsafe {
            let _ = ResetEvent(io_event);
        }
        let mut ov = OVERLAPPED {
            hEvent: io_event,
            ..Default::default()
        };
        let mut written = 0u32;
        let res =
            unsafe { WriteFile(hpipe, Some(&data[offset..]), Some(&mut written), Some(&mut ov)) };
        match res {
            Ok(()) => {
                if written == 0 {
                    return Err(());
                }
                offset += written as usize;
            }
            Err(_) => {
                let err = unsafe { GetLastError() };
                if err != ERROR_IO_PENDING {
                    return Err(());
                }
                let handles = [io_event, stop_event];
                let wait = unsafe { WaitForMultipleObjects(&handles, false, timeout_ms) };
                if wait == WAIT_OBJECT_0 {
                    let ok =
                        unsafe { GetOverlappedResult(hpipe, &ov, &mut written, false).is_ok() };
                    if !ok || written == 0 {
                        return Err(());
                    }
                    offset += written as usize;
                } else {
                    unsafe {
                        let _ = CancelIoEx(hpipe, Some(&ov));
                        let _ = GetOverlappedResult(hpipe, &ov, &mut written, true);
                    }
                    return Err(());
                }
            }
        }
    }
    Ok(())
}

fn serve_pipe_client(rt: &ServiceRuntime, hpipe: HANDLE, io_event: HANDLE) {
    let client_id = match get_pipe_client_identity(hpipe) {
        Ok(id) => id,
        Err(e) => {
            let resp = ServiceResponse::err(format!("Отклонено подключение к AmbiService: {e}"));
            if let Ok(mut out) = serde_json::to_vec(&resp) {
                out.push(b'\n');
                let _ = overlapped_write_all(hpipe, io_event, rt.stop_event, &out, 1500);
                // Wait briefly for client to drain & close without DisconnectNamedPipe purging bytes.
                let mut drain_buf = [0u8; 1];
                let _ = overlapped_read_chunk(hpipe, io_event, rt.stop_event, &mut drain_buf, 300);
            }
            return;
        }
    };

    // Total wall-clock request deadline prevents single-byte Slowloris blocking pipe_server_loop.
    let read_deadline = Instant::now() + Duration::from_millis(PIPE_CLIENT_IO_TIMEOUT_MS as u64);
    let mut raw_buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    loop {
        let rem_ms = read_deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u32;
        if rem_ms == 0 {
            break;
        }
        match overlapped_read_chunk(
            hpipe,
            io_event,
            rt.stop_event,
            &mut chunk,
            rem_ms,
        ) {
            Ok(0) | Err(()) => break,
            Ok(read_bytes) => {
                let remaining = MAX_IPC_LINE_BYTES.saturating_sub(raw_buf.len());
                let take = remaining.min(read_bytes);
                raw_buf.extend_from_slice(&chunk[..take]);
                if raw_buf.contains(&b'\n') || raw_buf.len() >= MAX_IPC_LINE_BYTES {
                    break;
                }
            }
        }
    }

    let mut cursor = Cursor::new(&raw_buf);
    let resp = match read_ipc_line_bounded(&mut cursor, MAX_IPC_LINE_BYTES) {
        Ok(line) => match serde_json::from_str::<ServiceRequest>(line.trim()) {
            Ok(req) => handle_service_request(rt, hpipe, &client_id, req),
            Err(e) => ServiceResponse::err(format!("Некорректный JSON-запрос: {e}")),
        },
        Err(e) => ServiceResponse::err(e),
    };

    if let Ok(mut out) = serde_json::to_vec(&resp) {
        out.push(b'\n');
        let _ = overlapped_write_all(
            hpipe,
            io_event,
            rt.stop_event,
            &out,
            PIPE_CLIENT_IO_TIMEOUT_MS,
        );
        // Never call DisconnectNamedPipe right after WriteFile: Win32 DisconnectNamedPipe
        // immediately discards unread bytes from the kernel pipe buffer (causing clients reading
        // multi-KB responses to see truncated EOF). Wait up to 400ms for the client to finish
        // reading and close its handle, then let OwnedHandle drop via CloseHandle (which preserves
        // any remaining buffered bytes for the client).
        let mut drain_buf = [0u8; 1];
        let _ = overlapped_read_chunk(hpipe, io_event, rt.stop_event, &mut drain_buf, 400);
    }
}

fn create_service_pipe_instance(
    pipe_w: &[u16],
    sa: &SECURITY_ATTRIBUTES,
    first_instance: bool,
) -> Result<HandleGuard, String> {
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(pipe_w.as_ptr()),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            8,
            16384,
            16384,
            5000,
            Some(sa),
        )
    };
    if pipe_handle == INVALID_HANDLE_VALUE || pipe_handle.is_invalid() {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateNamedPipeW failed: {:?}", err));
    }
    Ok(OwnedHandle(pipe_handle))
}

fn pipe_server_loop(rt: &ServiceRuntime) -> Result<(), String> {
    let sd_guard = build_pipe_security_descriptor()?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_guard.0 .0,
        bInheritHandle: FALSE,
    };

    let pipe_w = to_wide_null(AMBI_SERVICE_PIPE);
    let connect_event = OwnedHandle(unsafe {
        CreateEventW(None, true, false, None)
            .map_err(|e| format!("CreateEventW connect_event failed: {e}"))?
    });
    let active_workers = Arc::new(AtomicUsize::new(0));
    struct WorkerGuard(Arc<AtomicUsize>);
    impl Drop for WorkerGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    // Always keep one listening pipe instance open before closing the handled client
    // so back-to-back Ping/Start calls never observe a zero-instance ERROR_FILE_NOT_FOUND gap.
    let mut pipe_guard = create_service_pipe_instance(&pipe_w, &sa, true)?;
    while !rt.stop_requested.load(Ordering::SeqCst) {
        let mut ov = OVERLAPPED {
            hEvent: connect_event.0,
            ..Default::default()
        };
        let conn_res = unsafe { ConnectNamedPipe(pipe_guard.0, Some(&mut ov)) };

        let connected = match conn_res {
            Ok(()) => true,
            Err(_) => {
                let err = unsafe { GetLastError() };
                if err == ERROR_PIPE_CONNECTED {
                    true
                } else if err == ERROR_IO_PENDING {
                    let handles = [connect_event.0, rt.stop_event];
                    let wait = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
                    let mut dummy = 0u32;
                    if wait == WAIT_OBJECT_0 {
                        unsafe {
                            GetOverlappedResult(pipe_guard.0, &ov, &mut dummy, false).is_ok()
                        }
                    } else {
                        unsafe {
                            let _ = CancelIoEx(pipe_guard.0, Some(&ov));
                            let _ = GetOverlappedResult(pipe_guard.0, &ov, &mut dummy, true);
                        }
                        false
                    }
                } else {
                    false
                }
            }
        };

        if rt.stop_requested.load(Ordering::SeqCst) {
            break;
        }
        unsafe {
            let _ = ResetEvent(connect_event.0);
        }
        let mut next_pipe_opt = None;
        for _ in 0..20 {
            if rt.stop_requested.load(Ordering::SeqCst) {
                break;
            }
            match create_service_pipe_instance(&pipe_w, &sa, false) {
                Ok(p) => {
                    next_pipe_opt = Some(p);
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
        let next_pipe = next_pipe_opt
            .ok_or_else(|| "Не удалось пересоздать экземпляр именованного канала AmbiService".to_string())?;
        if connected {
            let prev = active_workers.fetch_add(1, Ordering::AcqRel);
            if prev >= MAX_CONCURRENT_PIPE_WORKERS {
                active_workers.fetch_sub(1, Ordering::AcqRel);
                unsafe {
                    let _ = DisconnectNamedPipe(pipe_guard.0);
                }
                drop(pipe_guard);
            } else {
                let worker_rt = Arc::clone(SERVICE_RUNTIME.get().expect("SERVICE_RUNTIME initialized"));
                let worker_pipe_raw = pipe_guard.0 .0 as isize;
                std::mem::forget(pipe_guard);
                let guard = WorkerGuard(Arc::clone(&active_workers));
                std::thread::spawn(move || {
                    let _wguard = guard;
                    let client_pipe = OwnedHandle(HANDLE(worker_pipe_raw as *mut c_void));
                    if let Ok(ev) = unsafe { CreateEventW(None, true, false, None) } {
                        let io_ev = OwnedHandle(ev);
                        serve_pipe_client(&worker_rt, client_pipe.0, io_ev.0);
                    } else {
                        unsafe {
                            let _ = DisconnectNamedPipe(client_pipe.0);
                        }
                    }
                });
            }
        }
        pipe_guard = next_pipe;
    }

    Ok(())
}

unsafe extern "system" fn service_ctrl_handler_ex(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    let Some(rt) = SERVICE_RUNTIME.get() else {
        return NO_ERROR.0;
    };
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_PRESHUTDOWN | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(sh) = *rt.status_handle.lock().unwrap_or_else(|p| p.into_inner()) {
                set_status(sh, SERVICE_STOP_PENDING, 10000, 0);
            }
            rt.stop_requested.store(true, Ordering::SeqCst);
            let _ = SetEvent(rt.stop_event);
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => {
            if let Some(sh) = *rt.status_handle.lock().unwrap_or_else(|p| p.into_inner()) {
                let state = if rt.stop_requested.load(Ordering::SeqCst) {
                    SERVICE_STOP_PENDING
                } else {
                    SERVICE_RUNNING
                };
                set_status(sh, state, 0, 0);
            }
            NO_ERROR.0
        }
        _ => NO_ERROR.0,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let Some(rt) = SERVICE_RUNTIME.get().cloned() else {
        return;
    };
    let name_w = to_wide_null(AMBI_SERVICE_NAME);
    let Ok(status_handle) = RegisterServiceCtrlHandlerExW(
        PCWSTR(name_w.as_ptr()),
        Some(service_ctrl_handler_ex),
        Some(null()),
    ) else {
        return;
    };

    *rt.status_handle.lock().unwrap_or_else(|p| p.into_inner()) = Some(status_handle);
    set_status(status_handle, SERVICE_RUNNING, 0, 0);

    let exit_code = match pipe_server_loop(&rt) {
        Ok(()) => 0,
        Err(_) if rt.stop_requested.load(Ordering::SeqCst) => 0,
        Err(_) => 1,
    };

    set_status(status_handle, SERVICE_STOP_PENDING, 8000, exit_code);
    {
        let _lifecycle = rt.lifecycle_mu.lock().unwrap_or_else(|p| p.into_inner());
        stop_active_session(&rt);
    }
    set_status(status_handle, SERVICE_STOPPED, 0, exit_code);
}

pub fn run_windows_service() -> Result<(), String> {
    let service_bin_root = resolve_service_bin_root()?;
    let stop_event = unsafe {
        CreateEventW(None, true, false, None)
            .map_err(|e| format!("CreateEventW stop_event failed: {e}"))?
    };

    let rt = Arc::new(ServiceRuntime {
        service_bin_root,
        stop_requested: AtomicBool::new(false),
        stop_event,
        status_handle: Mutex::new(None),
        lifecycle_mu: Mutex::new(()),
        active: Mutex::new(None),
    });
    let _ = SERVICE_RUNTIME.set(Arc::clone(&rt));

    let mut name_w = to_wide_null(AMBI_SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name_w.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(null_mut()),
            lpServiceProc: None,
        },
    ];

    let dispatch_res = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    unsafe {
        let _ = CloseHandle(rt.stop_event);
    }

    dispatch_res.map_err(|e| {
        format!(
            "StartServiceCtrlDispatcherW failed (подкоманда `service` запускается диспетчером служб Windows): {e}"
        )
    })
}
