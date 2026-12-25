use crate::models::{AppMode, AppState, ControlInfo, TunStack};
use crate::runner::Paths;
use crate::win_util::{
    check_ancestors_and_self_no_reparse, check_optional_path_no_reparse, to_wide_null,
    verify_pipe_server_is_system, OwnedHandle,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::{Duration, Instant};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    GetLastError, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_PIPE_BUSY,
    GENERIC_READ, GENERIC_WRITE, WAIT_OBJECT_0,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING,
};
use windows::Win32::System::Pipes::WaitNamedPipeW;
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

pub const AMBI_SERVICE_NAME: &str = "AmbiService";
pub const AMBI_SERVICE_PIPE: &str = r"\\.\pipe\AmbiService";
pub const AMBI_SERVICE_PROTOCOL_VERSION: u32 = 2;
pub const MAX_IPC_LINE_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ServiceRequest {
    Ping,
    Status,
    Start {
        data_dir: String,
        mode: AppMode,
        stack: TunStack,
        direct_dns: String,
        #[serde(default)]
        owner_pid: Option<u32>,
    },
    Stop {
        #[serde(default)]
        data_dir: Option<String>,
    },
    SyncUserRules {
        data_dir: String,
    },
    ResolveConflicts {
        #[serde(default)]
        services: Vec<String>,
        #[serde(default)]
        processes: Vec<String>,
        #[serde(default)]
        stop_foreign_vpn_cores: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceResponse {
    pub ok: bool,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub protocol_version: Option<u32>,
    #[serde(default)]
    pub running: bool,
    #[serde(default)]
    pub control: Option<ControlInfo>,
    #[serde(default)]
    pub resolve_result: Option<crate::conflicts::ConflictResolveResult>,
    #[serde(default)]
    pub error: Option<String>,
}

impl ServiceResponse {
    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            version: None,
            protocol_version: None,
            running: false,
            control: None,
            resolve_result: None,
            error: Some(msg.into()),
        }
    }
}

pub fn is_compatible_service_response(resp: &ServiceResponse) -> bool {
    resp.ok
        && resp.protocol_version == Some(AMBI_SERVICE_PROTOCOL_VERSION)
        && resp.version.as_deref() == Some(env!("CARGO_PKG_VERSION"))
}

/// Validates a user-supplied `data_dir` for `AmbiService`:
/// - local drive path (`C:\...`), no UNC/device prefixes, no `.` or `..` traversal
/// - no control characters or wildcard characters
/// - fail-closed reparse-point check across all ancestors, `data_dir`, `data`, `state.json`,
///   optional `runtime`, and `rules/` (+ every entry inside `rules/`)
pub fn validate_service_data_dir(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 260 {
        return Err("Некорректная длина пути data_dir".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '\0' | '"' | '*' | '?' | '<' | '>' | '|'))
    {
        return Err("Путь data_dir содержит недопустимые символы".to_string());
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err("Сетевые UNC-пути и device-префиксы запрещены для AmbiService".to_string());
    }

    let path = Path::new(trimmed);
    let mut comps = path.components();
    let Some(Component::Prefix(prefix)) = comps.next() else {
        return Err("Путь data_dir должен начинаться с буквы локального диска".to_string());
    };
    if !matches!(prefix.kind(), Prefix::Disk(_)) {
        return Err("Путь data_dir должен указывать на локальный диск".to_string());
    }
    if !matches!(comps.next(), Some(Component::RootDir)) {
        return Err("Путь data_dir должен быть абсолютным".to_string());
    }
    for comp in comps {
        match comp {
            Component::Normal(_) => {}
            Component::CurDir | Component::ParentDir => {
                return Err("Путь data_dir не должен содержать . или ..".to_string());
            }
            _ => {
                return Err("Недопустимый компонент пути data_dir".to_string());
            }
        }
    }

    check_ancestors_and_self_no_reparse(path)?;
    if !path.is_dir() {
        return Err("Указанный каталог data_dir не существует".to_string());
    }

    let data_sub = path.join("data");
    check_ancestors_and_self_no_reparse(&data_sub)?;
    if !data_sub.is_dir() {
        return Err("В data_dir отсутствует каталог data\\".to_string());
    }

    let state_file = data_sub.join("state.json");
    check_ancestors_and_self_no_reparse(&state_file)?;
    if !state_file.is_file() {
        return Err("В data_dir отсутствует файл data\\state.json".to_string());
    }

    let runtime_sub = path.join("runtime");
    let _ = check_optional_path_no_reparse(&runtime_sub)?;

    let rules_sub = path.join("rules");
    if check_optional_path_no_reparse(&rules_sub)? && rules_sub.is_dir() {
        let entries = fs::read_dir(&rules_sub)
            .map_err(|e| format!("Не удалось проверить каталог rules: {e}"))?;
        for entry in entries.flatten() {
            let _ = check_optional_path_no_reparse(&entry.path())?;
        }
    }

    Ok(path.to_path_buf())
}

#[derive(Debug)]
pub enum PipeCallError {
    Unavailable,
    Failed(String),
}

fn read_pipe_response_overlapped(
    handle: windows::Win32::Foundation::HANDLE,
    io_event: windows::Win32::Foundation::HANDLE,
    deadline: Instant,
) -> Result<Vec<u8>, PipeCallError> {
    let mut resp_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    loop {
        let rem_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u32;
        if rem_ms == 0 {
            return Err(PipeCallError::Failed(
                "Таймаут ожидания ответа от AmbiService".to_string(),
            ));
        }
        unsafe {
            let _ = ResetEvent(io_event);
        }
        let mut ov = OVERLAPPED {
            hEvent: io_event,
            ..Default::default()
        };
        let mut read_bytes = 0u32;
        let ok = unsafe { ReadFile(handle, Some(&mut chunk), Some(&mut read_bytes), Some(&mut ov)) };
        match ok {
            Ok(()) => {
                if read_bytes == 0 {
                    break;
                }
                resp_buf.extend_from_slice(&chunk[..read_bytes as usize]);
                if resp_buf.contains(&b'\n') || resp_buf.len() >= MAX_IPC_LINE_BYTES {
                    break;
                }
            }
            Err(_) => {
                let code = unsafe { GetLastError() };
                if code == ERROR_MORE_DATA {
                    if read_bytes > 0 {
                        resp_buf.extend_from_slice(&chunk[..read_bytes as usize]);
                        if resp_buf.contains(&b'\n') || resp_buf.len() >= MAX_IPC_LINE_BYTES {
                            break;
                        }
                    }
                    continue;
                }
                if code != ERROR_IO_PENDING {
                    break;
                }
                let wait = unsafe { WaitForSingleObject(io_event, rem_ms) };
                if wait == WAIT_OBJECT_0 {
                    let res = unsafe { GetOverlappedResult(handle, &ov, &mut read_bytes, false) };
                    let more = res.is_err() && unsafe { GetLastError() } == ERROR_MORE_DATA;
                    if (res.is_err() && !more) || read_bytes == 0 {
                        break;
                    }
                    resp_buf.extend_from_slice(&chunk[..read_bytes as usize]);
                    if resp_buf.contains(&b'\n') || resp_buf.len() >= MAX_IPC_LINE_BYTES {
                        break;
                    }
                } else {
                    unsafe {
                        let _ = CancelIoEx(handle, Some(&ov));
                        let _ = GetOverlappedResult(handle, &ov, &mut read_bytes, true);
                    }
                    return Err(PipeCallError::Failed(
                        "Таймаут ожидания ответа от AmbiService".to_string(),
                    ));
                }
            }
        }
    }
    Ok(resp_buf)
}

pub enum ServiceStartOutcome {
    Started(Box<ControlInfo>),
    Unavailable,
    Failed(String),
}

fn send_service_request_inner(
    req: &ServiceRequest,
    timeout: Duration,
) -> Result<ServiceResponse, PipeCallError> {
    let pipe_w = to_wide_null(AMBI_SERVICE_PIPE);
    let now = Instant::now();
    let deadline = now + timeout;
    let not_found_deadline = now + Duration::from_millis(250).min(timeout);

    let handle = loop {
        let open_res = unsafe {
            CreateFileW(
                PCWSTR(pipe_w.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                None,
            )
        };
        match open_res {
            Ok(h) => break OwnedHandle(h),
            Err(err) => {
                let code = unsafe { GetLastError() };
                if code == ERROR_FILE_NOT_FOUND {
                    let cur = Instant::now();
                    if cur >= not_found_deadline {
                        return Err(PipeCallError::Unavailable);
                    }
                    std::thread::sleep(Duration::from_millis(15));
                    continue;
                }
                if code == ERROR_PIPE_BUSY {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(PipeCallError::Failed(
                            "Таймаут ожидания канала AmbiService".to_string(),
                        ));
                    }
                    let wait_ms = rem.as_millis().min(500) as u32;
                    unsafe {
                        let _ = WaitNamedPipeW(PCWSTR(pipe_w.as_ptr()), wait_ms.max(1));
                    }
                    continue;
                }
                return Err(PipeCallError::Failed(format!(
                    "Не удалось подключиться к AmbiService: {err}"
                )));
            }
        }
    };

    verify_pipe_server_is_system(handle.0).map_err(PipeCallError::Failed)?;

    let mut wire = serde_json::to_vec(req).map_err(|e| {
        PipeCallError::Failed(format!("Ошибка сериализации запроса AmbiService: {e}"))
    })?;
    wire.push(b'\n');

    let io_event = OwnedHandle(unsafe {
        CreateEventW(None, true, false, None)
            .map_err(|e| PipeCallError::Failed(format!("CreateEventW failed: {e}")))?
    });

    // Write full request with bounded overlapped timeout (no blocking FlushFileBuffers).
    let mut off = 0usize;
    while off < wire.len() {
        let rem_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u32;
        if rem_ms == 0 {
            return Err(PipeCallError::Failed(
                "Таймаут записи запроса в AmbiService".to_string(),
            ));
        }
        unsafe {
            let _ = ResetEvent(io_event.0);
        }
        let mut ov = OVERLAPPED {
            hEvent: io_event.0,
            ..Default::default()
        };
        let mut written = 0u32;
        let res = unsafe {
            WriteFile(
                handle.0,
                Some(&wire[off..]),
                Some(&mut written),
                Some(&mut ov),
            )
        };
        match res {
            Ok(()) => {
                if written == 0 {
                    return Err(PipeCallError::Failed(
                        "Ошибка записи в AmbiService (0 байт)".to_string(),
                    ));
                }
                off += written as usize;
            }
            Err(e) => {
                let code = unsafe { GetLastError() };
                if code != ERROR_IO_PENDING {
                    return Err(PipeCallError::Failed(format!(
                        "Ошибка записи в AmbiService: {e}"
                    )));
                }
                let wait = unsafe { WaitForSingleObject(io_event.0, rem_ms) };
                if wait == WAIT_OBJECT_0 {
                    let ok = unsafe {
                        GetOverlappedResult(handle.0, &ov, &mut written, false).is_ok()
                    };
                    if !ok || written == 0 {
                        return Err(PipeCallError::Failed(
                            "Ошибка завершения записи в AmbiService".to_string(),
                        ));
                    }
                    off += written as usize;
                } else {
                    unsafe {
                        let _ = CancelIoEx(handle.0, Some(&ov));
                        let _ = GetOverlappedResult(handle.0, &ov, &mut written, true);
                    }
                    return Err(PipeCallError::Failed(
                        "Таймаут записи запроса в AmbiService".to_string(),
                    ));
                }
            }
        }
    }

    let resp_buf = read_pipe_response_overlapped(handle.0, io_event.0, deadline)?;
    // Close client handle immediately after reading full line so the server worker observing
    // client EOF releases the pipe instance without waiting for its drain timeout.
    drop(handle);

    let line = String::from_utf8_lossy(&resp_buf);
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(PipeCallError::Failed(
            "Пустой ответ от службы AmbiService".to_string(),
        ));
    }
    serde_json::from_str::<ServiceResponse>(trimmed)
        .map_err(|e| PipeCallError::Failed(format!("Некорректный ответ от AmbiService: {e}")))
}

pub fn send_service_request(
    req: &ServiceRequest,
    timeout: Duration,
) -> Result<ServiceResponse, String> {
    send_service_request_inner(req, timeout).map_err(|e| match e {
        PipeCallError::Unavailable => "Служба AmbiService не запущена".to_string(),
        PipeCallError::Failed(msg) => msg,
    })
}

pub fn is_service_available() -> bool {
    matches!(
        send_service_request_inner(&ServiceRequest::Ping, Duration::from_millis(800)),
        Ok(resp) if is_compatible_service_response(&resp)
    )
}

/// Returns `true` only for non-portable installs when the running `AmbiService` matches both
/// the client package version and IPC protocol version. Portable builds always use their own
/// bundled `rf-vpn-runner.exe` and cores instead of delegating to a system service.
pub fn is_service_available_for_paths(paths: &Paths) -> bool {
    if paths.is_portable() {
        return false;
    }
    is_service_available()
}

pub fn try_service_start_tun(paths: &Paths, state: &AppState) -> ServiceStartOutcome {
    try_service_start_tun_with_owner(paths, state, None)
}

pub fn try_service_start_tun_with_owner(
    paths: &Paths,
    state: &AppState,
    owner_pid: Option<u32>,
) -> ServiceStartOutcome {
    if paths.is_portable() {
        return ServiceStartOutcome::Unavailable;
    }
    match send_service_request_inner(&ServiceRequest::Ping, Duration::from_millis(800)) {
        Ok(resp) if is_compatible_service_response(&resp) => {}
        Ok(resp) => {
            crate::runner::append_runner_log(
                paths,
                &format!(
                    "[WARN] Служба AmbiService несовместима (version={:?}, protocol={:?}, ожидалось {} / {}) — используется встроенный rf-vpn-runner.exe",
                    resp.version,
                    resp.protocol_version,
                    env!("CARGO_PKG_VERSION"),
                    AMBI_SERVICE_PROTOCOL_VERSION
                ),
            );
            return ServiceStartOutcome::Unavailable;
        }
        Err(_) => return ServiceStartOutcome::Unavailable,
    }
    let req = ServiceRequest::Start {
        data_dir: paths.root.to_string_lossy().into_owned(),
        mode: AppMode::Tun,
        stack: state.stack,
        direct_dns: state.direct_dns.clone(),
        owner_pid,
    };
    match send_service_request_inner(&req, Duration::from_secs(15)) {
        Ok(resp) => {
            if !resp.ok {
                return ServiceStartOutcome::Failed(
                    resp.error
                        .unwrap_or_else(|| "AmbiService вернул ошибку при запуске TUN".to_string()),
                );
            }
            match resp.control {
                Some(ctrl) => ServiceStartOutcome::Started(Box::new(ctrl)),
                None => ServiceStartOutcome::Failed(
                    "AmbiService не вернул ControlInfo после запуска TUN".to_string(),
                ),
            }
        }
        Err(PipeCallError::Unavailable) => ServiceStartOutcome::Unavailable,
        Err(PipeCallError::Failed(err)) => ServiceStartOutcome::Failed(err),
    }
}

pub fn service_start_tun(paths: &Paths, state: &AppState) -> Result<ControlInfo, String> {
    match try_service_start_tun(paths, state) {
        ServiceStartOutcome::Started(ctrl) => Ok(*ctrl),
        ServiceStartOutcome::Unavailable => Err("Служба AmbiService не запущена".to_string()),
        ServiceStartOutcome::Failed(err) => Err(err),
    }
}

pub fn service_stop_tun(paths: &Paths) -> Result<(), String> {
    let req = ServiceRequest::Stop {
        data_dir: Some(paths.root.to_string_lossy().into_owned()),
    };
    let resp = send_service_request(&req, Duration::from_secs(10))?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "AmbiService вернул ошибку при остановке TUN".to_string()));
    }
    Ok(())
}

/// Syncs user domain rule JSONs (`user-*.json`) into `AmbiService`'s isolated runtime rules dir
/// so live edits in the GUI hot-reload `sing-box` when running under `AmbiService`.
pub fn try_service_sync_user_rules(paths: &Paths) -> bool {
    let req = ServiceRequest::SyncUserRules {
        data_dir: paths.root.to_string_lossy().into_owned(),
    };
    matches!(
        send_service_request_inner(&req, Duration::from_secs(4)),
        Ok(resp) if resp.ok
    )
}

pub enum ServiceResolveOutcome {
    Resolved(crate::conflicts::ConflictResolveResult),
    Unavailable,
    Unsupported,
    Failed(String),
}

pub fn try_service_resolve_conflicts(
    plan: &crate::conflicts::ConflictResolvePlan,
) -> ServiceResolveOutcome {
    let req = ServiceRequest::ResolveConflicts {
        services: plan.services.clone(),
        processes: plan.processes.clone(),
        stop_foreign_vpn_cores: plan.stop_foreign_vpn_cores,
    };
    match send_service_request_inner(&req, Duration::from_secs(15)) {
        Ok(resp) => {
            if !resp.ok {
                let err_msg = resp
                    .error
                    .unwrap_or_else(|| "AmbiService вернул ошибку при устранении конфликтов".to_string());
                if err_msg.contains("Некорректный JSON-запрос") || err_msg.contains("unknown variant") {
                    return ServiceResolveOutcome::Unsupported;
                }
                return ServiceResolveOutcome::Failed(err_msg);
            }
            match resp.resolve_result {
                Some(res) => ServiceResolveOutcome::Resolved(res),
                None => ServiceResolveOutcome::Unsupported,
            }
        }
        Err(PipeCallError::Unavailable) => ServiceResolveOutcome::Unavailable,
        Err(PipeCallError::Failed(err)) => ServiceResolveOutcome::Failed(err),
    }
}

/// Reads a single JSON line from a blocking reader up to `max_bytes` (exposed for pipe handler & tests).
pub fn read_ipc_line_bounded<R: Read>(reader: &mut R, max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < max_bytes {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                buf.push(byte[0]);
            }
            Err(e) => return Err(format!("IPC read error: {e}")),
        }
    }
    if buf.is_empty() {
        return Err("Пустое IPC-сообщение".to_string());
    }
    String::from_utf8(buf).map_err(|_| "IPC-сообщение не является корректным UTF-8".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::singbox_gen::random_hex;

    #[test]
    fn validate_service_data_dir_rejects_unc_traversal_and_missing_state() {
        assert!(validate_service_data_dir(r"\\server\share\Ambi").is_err());
        assert!(validate_service_data_dir(r"\\?\C:\Ambi").is_err());
        assert!(validate_service_data_dir(r"relative\Ambi").is_err());
        assert!(validate_service_data_dir(r"C:\Users\test\..\Ambi").is_err());
        assert!(validate_service_data_dir("C:\\Ambi\nBad").is_err());

        let tmp = std::env::temp_dir().join(format!("rfvpn_svc_dir_{}", random_hex(4)));
        let _ = fs::create_dir_all(&tmp);
        // Without data\state.json must fail
        assert!(validate_service_data_dir(&tmp.to_string_lossy()).is_err());

        let data = tmp.join("data");
        let _ = fs::create_dir_all(&data);
        fs::write(data.join("state.json"), b"{}").expect("write state.json");
        let ok = validate_service_data_dir(&tmp.to_string_lossy()).expect("valid data_dir");
        assert_eq!(ok, tmp);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn service_protocol_json_roundtrip() {
        let req = ServiceRequest::Start {
            data_dir: r"C:\Users\Test\AppData\Local\Ambi".into(),
            mode: AppMode::Tun,
            stack: TunStack::Mixed,
            direct_dns: "77.88.8.8".into(),
            owner_pid: Some(1234),
        };
        let raw = serde_json::to_string(&req).unwrap();
        assert!(raw.contains(r#""cmd":"start""#));
        let parsed: ServiceRequest = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed, req);

        assert_eq!(
            serde_json::to_string(&ServiceRequest::Ping).unwrap(),
            r#"{"cmd":"ping"}"#
        );
        assert_eq!(
            serde_json::to_string(&ServiceRequest::Stop { data_dir: None }).unwrap(),
            r#"{"cmd":"stop","data_dir":null}"#
        );

        let resp = ServiceResponse {
            ok: true,
            version: Some("1.0.0".into()),
            protocol_version: Some(AMBI_SERVICE_PROTOCOL_VERSION),
            running: true,
            control: None,
            resolve_result: None,
            error: None,
        };
        let resp_raw = serde_json::to_string(&resp).unwrap();
        let resp_parsed: ServiceResponse = serde_json::from_str(&resp_raw).unwrap();
        assert!(resp_parsed.ok);
        assert!(resp_parsed.running);
        assert_eq!(resp_parsed.version.as_deref(), Some("1.0.0"));
        assert_eq!(resp_parsed.protocol_version, Some(AMBI_SERVICE_PROTOCOL_VERSION));

        let compatible = ServiceResponse {
            ok: true,
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
            protocol_version: Some(AMBI_SERVICE_PROTOCOL_VERSION),
            running: false,
            control: None,
            resolve_result: None,
            error: None,
        };
        assert!(is_compatible_service_response(&compatible));
        let stale_proto = ServiceResponse {
            protocol_version: None,
            ..compatible.clone()
        };
        assert!(!is_compatible_service_response(&stale_proto));
        let stale_ver = ServiceResponse {
            version: Some("1.0.15".into()),
            ..compatible
        };
        assert!(!is_compatible_service_response(&stale_ver));

        let res_req = ServiceRequest::ResolveConflicts {
            services: vec!["WinDivert14".into(), "happd".into()],
            processes: vec!["winws.exe".into()],
            stop_foreign_vpn_cores: true,
        };
        let res_raw = serde_json::to_string(&res_req).unwrap();
        assert!(res_raw.contains(r#""cmd":"resolve_conflicts""#));
        let res_parsed: ServiceRequest = serde_json::from_str(&res_raw).unwrap();
        assert_eq!(res_parsed, res_req);
    }

    #[test]
    fn overlapped_pipe_read_preserves_large_multi_kb_response_without_truncation() {
        use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows::Win32::System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
        };

        let pipe_name = format!(
            r"\\.\pipe\AmbiServiceTestPipe_{}_{}",
            std::process::id(),
            crate::singbox_gen::random_hex(4)
        );
        let pipe_w = to_wide_null(&pipe_name);
        let large_tags: Vec<String> = (0..60)
            .map(|i| format!("EU-Country-Long-Node-Tag-Example-{i:03}"))
            .collect();
        let expected_resp = ServiceResponse {
            ok: true,
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
            protocol_version: Some(AMBI_SERVICE_PROTOCOL_VERSION),
            running: true,
            control: Some(ControlInfo {
                pid: 12345,
                port: 50000,
                token: "a".repeat(64),
                mixed_port: 17808,
                local_proxy_user: "user1234".into(),
                local_proxy_password: "pass1234567890".into(),
                sysproxy_port: None,
                test_socks_port: 17899,
                test_socks_password: "t".repeat(24),
                telemetry_socks_port: 17900,
                telemetry_socks_user: "tel12345".into(),
                telemetry_socks_password: "p".repeat(24),
                clash_port: 19097,
                clash_secret: "s".repeat(32),
                mode: AppMode::Tun,
                local_proxy_only: false,
                route_policy: crate::models::RoutePolicy::VariantA,
                stack: Some(TunStack::System),
                tun_mtu: Some(1400),
                force_tls_fragment: Some(false),
                allow_insecure_tls: Some(false),
                role_overrides_hash: Some("deadbeefcafebabe".into()),
                direct_dns: Some("77.88.8.8".into()),
                elevated: true,
                has_xray_bridge: true,
                system_proxy_applied: false,
                active_node_tags: large_tags,
                app_rules_hash: Some("0123456789abcdef".into()),
                managed_by_service: true,
                scan_only: false,
            }),
            resolve_result: None,
            error: None,
        };
        let mut wire = serde_json::to_vec(&expected_resp).unwrap();
        assert!(wire.len() > 2500, "test payload must exceed 1024B");
        wire.push(b'\n');

        for _ in 0..20 {
            let srv = OwnedHandle(unsafe {
                CreateNamedPipeW(
                    PCWSTR(pipe_w.as_ptr()),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    4,
                    16384,
                    16384,
                    2000,
                    None,
                )
            });
            assert!(!srv.0.is_invalid());
            let wire_c = wire.clone();
            let srv_raw = srv.0 .0 as isize;
            std::mem::forget(srv);
            let server_thread = std::thread::spawn(move || {
                let h = OwnedHandle(windows::Win32::Foundation::HANDLE(
                    srv_raw as *mut std::ffi::c_void,
                ));
                let _ = unsafe { ConnectNamedPipe(h.0, None) };
                let mut written = 0u32;
                let _ = unsafe { WriteFile(h.0, Some(&wire_c), Some(&mut written), None) };
                // Drop handle cleanly (CloseHandle) WITHOUT DisconnectNamedPipe so unread bytes stay readable!
                drop(h);
            });

            let client = OwnedHandle(unsafe {
                CreateFileW(
                    PCWSTR(pipe_w.as_ptr()),
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    None,
                )
                .expect("open test pipe")
            });
            let ev = OwnedHandle(unsafe { CreateEventW(None, true, false, None).unwrap() });
            let got = read_pipe_response_overlapped(
                client.0,
                ev.0,
                Instant::now() + Duration::from_secs(2),
            )
            .expect("read large response");
            drop(client);
            server_thread.join().unwrap();
            let parsed: ServiceResponse =
                serde_json::from_slice(got.trim_ascii_end()).expect("full JSON must parse");
            assert_eq!(parsed.control.unwrap().active_node_tags.len(), 60);
        }
    }
}
