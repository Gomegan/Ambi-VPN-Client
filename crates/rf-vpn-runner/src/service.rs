use rf_vpn_core::models::{AppMode, AppState, ControlInfo};
use rf_vpn_core::runner::{spawn_tunnel_for_service, Paths};
use rf_vpn_core::service_ipc::{
    read_ipc_line_bounded, validate_service_data_dir, ServiceRequest, ServiceResponse,
    AMBI_SERVICE_NAME, AMBI_SERVICE_PIPE, MAX_IPC_LINE_BYTES,
};
use std::ffi::{c_void, OsString};
use std::fs;
use std::io::Cursor;
use std::net::Ipv4Addr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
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
    FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    PIPE_ACCESS_DUPLEX,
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
    stop_flag: Arc<AtomicBool>,
    control: ControlInfo,
    monitor: Option<JoinHandle<()>>,
}

struct ServiceRuntime {
    service_bin_root: PathBuf,
    stop_requested: AtomicBool,
    stop_event: HANDLE,
    status_handle: Mutex<Option<SERVICE_STATUS_HANDLE>>,
    active: Mutex<Option<ActiveTunnel>>,
}

// HANDLE in `windows 0.58` is `*mut c_void`; our HANDLE is an auto/manual-reset Win32 Event shared across threads.
unsafe impl Send for ServiceRuntime {}
unsafe impl Sync for ServiceRuntime {}

static SERVICE_RUNTIME: OnceLock<Arc<ServiceRuntime>> = OnceLock::new();

fn to_wide_null(s: &str) -> Vec<u16> {
    OsString::from(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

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
    if !dir.join("bin").join("sing-box.exe").is_file() {
        return Err(format!(
            "Рядом со службой отсутствует bin\\sing-box.exe ({})",
            dir.display()
        ));
    }
    Ok(dir)
}

fn set_status(handle: SERVICE_STATUS_HANDLE, state: SERVICE_STATUS_CURRENT_STATE, wait_hint: u32) {
    let controls = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: 0,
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
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return Err("Недопустимый IPv4-адрес прямого DNS".to_string());
    }
    Ok(ip.to_string())
}

fn handle_service_request(rt: &ServiceRuntime, req: ServiceRequest) -> ServiceResponse {
    match req {
        ServiceRequest::Ping => {
            prune_finished_session(rt);
            let running = rt.active.lock().unwrap_or_else(|p| p.into_inner()).is_some();
            ServiceResponse {
                ok: true,
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                running,
                control: None,
                resolve_result: None,
                error: None,
            }
        }
        ServiceRequest::Status => {
            prune_finished_session(rt);
            let guard = rt.active.lock().unwrap_or_else(|p| p.into_inner());
            let ctrl = guard.as_ref().map(|s| s.control.clone());
            ServiceResponse {
                ok: true,
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                running: ctrl.is_some(),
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

            stop_active_session(rt);

            let paths = match Paths::resolve_for_service(&rt.service_bin_root, &validated_dir) {
                Ok(p) => p,
                Err(e) => return ServiceResponse::err(e),
            };

            let raw_state = match fs::read_to_string(&paths.state_file) {
                Ok(s) => s,
                Err(e) => {
                    return ServiceResponse::err(format!("Не удалось прочитать state.json: {e}"))
                }
            };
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

            let stop_flag = Arc::new(AtomicBool::new(false));
            match spawn_tunnel_for_service(&paths, &state, Arc::clone(&stop_flag), owner_pid) {
                Ok((control, monitor)) => {
                    *rt.active.lock().unwrap_or_else(|p| p.into_inner()) = Some(ActiveTunnel {
                        data_dir: paths.root.clone(),
                        stop_flag,
                        control: control.clone(),
                        monitor: Some(monitor),
                    });
                    ServiceResponse {
                        ok: true,
                        version: Some(env!("CARGO_PKG_VERSION").to_string()),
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
                running: false,
                control: None,
                resolve_result: None,
                error: None,
            }
        }
        ServiceRequest::ResolveConflicts {
            services,
            processes,
            stop_foreign_vpn_cores,
        } => {
            let plan = rf_vpn_core::conflicts::ConflictResolvePlan {
                services,
                processes,
                stop_foreign_vpn_cores,
                clear_system_proxy: false,
            };
            let res = rf_vpn_core::conflicts::resolve_conflicts_system(&plan, &rt.service_bin_root);
            ServiceResponse {
                ok: true,
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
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
    let mut raw_buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    loop {
        match overlapped_read_chunk(
            hpipe,
            io_event,
            rt.stop_event,
            &mut chunk,
            PIPE_CLIENT_IO_TIMEOUT_MS,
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
            Ok(req) => handle_service_request(rt, req),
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
        unsafe {
            let _ = FlushFileBuffers(hpipe);
        }
    }
    unsafe {
        let _ = DisconnectNamedPipe(hpipe);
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
    Ok(HandleGuard(pipe_handle))
}

fn pipe_server_loop(rt: &ServiceRuntime) -> Result<(), String> {
    let sd_guard = build_pipe_security_descriptor()?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_guard.0 .0,
        bInheritHandle: FALSE,
    };

    let pipe_w = to_wide_null(AMBI_SERVICE_PIPE);
    let connect_event = HandleGuard(unsafe {
        CreateEventW(None, true, false, None)
            .map_err(|e| format!("CreateEventW connect_event failed: {e}"))?
    });
    let io_event = HandleGuard(unsafe {
        CreateEventW(None, true, false, None)
            .map_err(|e| format!("CreateEventW io_event failed: {e}"))?
    });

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
        let next_pipe = create_service_pipe_instance(&pipe_w, &sa, false)?;
        if connected {
            serve_pipe_client(rt, pipe_guard.0, io_event.0);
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
                set_status(sh, SERVICE_STOP_PENDING, 10000);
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
                set_status(sh, state, 0);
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
    set_status(status_handle, SERVICE_RUNNING, 0);

    let _ = pipe_server_loop(&rt);

    set_status(status_handle, SERVICE_STOP_PENDING, 8000);
    stop_active_session(&rt);
    set_status(status_handle, SERVICE_STOPPED, 0);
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
