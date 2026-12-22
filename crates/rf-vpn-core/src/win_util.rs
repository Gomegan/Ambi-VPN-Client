use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, BOOL, ERROR_ACCESS_DENIED, HANDLE, HLOCAL,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    CreateWellKnownSid, EqualSid, GetSecurityDescriptorDacl, GetSidSubAuthority,
    GetSidSubAuthorityCount, GetTokenInformation, RevertToSelf, TokenGroups,
    TokenIntegrityLevel, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACL,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, TOKEN_GROUPS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, MoveFileExW, ReadFile, BY_HANDLE_FILE_INFORMATION,
    FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, OPEN_EXISTING,
};
use windows::Win32::System::LibraryLoader::{
    SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows::Win32::System::Pipes::{
    GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, GetNamedPipeServerSessionId,
    ImpersonateNamedPipeClient,
};
use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

#[link(name = "kernel32")]
extern "system" {
    fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
}

pub fn process_session_id(pid: u32) -> Option<u32> {
    let mut sid = 0u32;
    let ok = unsafe { ProcessIdToSessionId(pid, &mut sid) };
    if ok != 0 {
        Some(sid)
    } else {
        None
    }
}

pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const SECURITY_MANDATORY_MEDIUM_RID: u32 = 0x2000;
const READ_CONTROL_FLAG: u32 = 0x0002_0000;
const WRITE_DAC_FLAG: u32 = 0x0004_0000;

/// Restricted SDDL for privileged service runtime directories (SYSTEM + Administrators only).
pub const SERVICE_RUNTIME_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";
/// Non-inheriting traverse + read-attributes for Builtin Users on parent directories so
/// each user can read only their own `state\<user-sid>\` directory without write/delete rights.
const SERVICE_PARENT_TRAVERSE_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;;0x1200a9;;;BU)";

/// Restricts default DLL search order to `System32` (prevents DLL side-loading from cwd/temp).
pub fn set_default_dll_directories_system32() {
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

pub fn is_valid_sid_string(sid: &str) -> bool {
    let mut parts = sid.split('-');
    if parts.next() != Some("S") || parts.next() != Some("1") {
        return false;
    }
    let rest: Vec<&str> = parts.collect();
    !rest.is_empty()
        && rest.len() <= 16
        && rest
            .iter()
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsString::from(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct LocalFreeGuard(*mut core::ffi::c_void);

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(HLOCAL(self.0));
            }
        }
    }
}

pub fn system32_dir() -> PathBuf {
    let mut buf = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if len > 0 && len < buf.len() {
        PathBuf::from(OsString::from_wide(&buf[..len]))
    } else {
        PathBuf::from(r"C:\Windows\System32")
    }
}

pub fn windows_dir() -> PathBuf {
    let mut buf = [0u16; 260];
    let len = unsafe { GetWindowsDirectoryW(Some(&mut buf)) } as usize;
    if len > 0 && len < buf.len() {
        PathBuf::from(OsString::from_wide(&buf[..len]))
    } else {
        PathBuf::from(r"C:\Windows")
    }
}

pub fn system_binary_path(exe_name: &str) -> PathBuf {
    system32_dir().join(exe_name)
}

pub fn windows_binary_path(exe_name: &str) -> PathBuf {
    windows_dir().join(exe_name)
}

pub fn powershell_exe_path() -> PathBuf {
    system32_dir()
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

pub fn query_process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let _guard = OwnedHandle(h);
        query_process_image_path_handle(h)
    }
}

pub fn query_process_image_path_handle(handle: HANDLE) -> Option<String> {
    unsafe {
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        if QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut size)
            .is_ok()
            && size > 0
        {
            Some(OsString::from_wide(&buf[..size as usize]).to_string_lossy().into_owned())
        } else {
            None
        }
    }
}

/// Atomically replaces `target` with `src` using `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
pub fn atomic_replace_file(src: &Path, target: &Path) -> Result<(), String> {
    let src_w = to_wide_null(&src.to_string_lossy());
    let dst_w = to_wide_null(&target.to_string_lossy());
    unsafe {
        MoveFileExW(
            PCWSTR(src_w.as_ptr()),
            PCWSTR(dst_w.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
        .map_err(|e| format!("MoveFileExW failed: {e}"))
    }
}

/// Fail-closed check ensuring that `path` and every ancestor component after the drive root
/// (`C:\a`, `C:\a\b`, ...) exists and is NOT a reparse point (symlink / NTFS junction).
pub fn check_ancestors_and_self_no_reparse(path: &Path) -> Result<(), String> {
    let mut current = PathBuf::new();
    let mut past_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                if !matches!(p.kind(), Prefix::Disk(_)) {
                    return Err("Путь должен указывать на локальный диск".to_string());
                }
                current.push(comp);
            }
            Component::RootDir => {
                current.push(comp);
                past_root = true;
            }
            Component::Normal(part) => {
                if !past_root {
                    return Err("Путь должен быть абсолютным".to_string());
                }
                current.push(part);
                let meta = fs::symlink_metadata(&current).map_err(|e| {
                    format!(
                        "Не удалось проверить метаданные пути {}: {e}",
                        current.display()
                    )
                })?;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(format!(
                        "Путь не должен содержать симлинки/junction: {}",
                        current.display()
                    ));
                }
            }
            Component::CurDir | Component::ParentDir => {
                return Err("Путь не должен содержать . или ..".to_string());
            }
        }
    }
    Ok(())
}

/// Fail-closed check for a single path that may optionally not exist yet (if it exists, it must
/// not be a reparse point; if `symlink_metadata` fails with any error other than `NotFound`,
/// returns `Err`).
pub fn check_optional_path_no_reparse(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(format!(
                    "Путь не должен содержать симлинки/junction: {}",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!(
            "Не удалось проверить метаданные пути {}: {e}",
            path.display()
        )),
    }
}

unsafe fn sid_to_string(psid: PSID) -> Result<String, String> {
    let mut pw = PWSTR::null();
    ConvertSidToStringSidW(psid, &mut pw).map_err(|e| format!("ConvertSidToStringSidW failed: {e}"))?;
    let _guard = LocalFreeGuard(pw.0 as *mut core::ffi::c_void);
    let mut len = 0usize;
    while *pw.0.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(pw.0, len);
    Ok(OsString::from_wide(slice).to_string_lossy().into_owned())
}

#[derive(Debug, Clone)]
pub struct PipeClientIdentity {
    pub pid: u32,
    pub session_id: u32,
    pub sid: String,
    pub is_privileged: bool,
    pub image_path: Option<String>,
}

unsafe fn token_integrity_rid(token: HANDLE) -> Result<u32, String> {
    let mut needed = 0u32;
    let _ = GetTokenInformation(token, TokenIntegrityLevel, None, 0, &mut needed);
    if needed == 0 {
        return Err("Не удалось определить уровень целостности клиента".to_string());
    }
    let mut buf = vec![0u8; needed as usize];
    GetTokenInformation(
        token,
        TokenIntegrityLevel,
        Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
        needed,
        &mut needed,
    )
    .map_err(|e| format!("GetTokenInformation(TokenIntegrityLevel) failed: {e}"))?;
    let tml = &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL);
    let count_ptr = GetSidSubAuthorityCount(tml.Label.Sid);
    if count_ptr.is_null() || *count_ptr == 0 {
        return Err("Некорректный Integrity SID клиента".to_string());
    }
    let last_idx = (*count_ptr - 1) as u32;
    let rid_ptr = GetSidSubAuthority(tml.Label.Sid, last_idx);
    if rid_ptr.is_null() {
        return Err("Некорректный Integrity RID клиента".to_string());
    }
    Ok(*rid_ptr)
}

/// Returns the string SID of the current process token (used to locate per-user service state).
pub fn current_process_sid_string() -> Result<String, String> {
    unsafe {
        let mut token_h = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_h)
            .map_err(|e| format!("OpenProcessToken(current) failed: {e}"))?;
        let _tok_guard = OwnedHandle(token_h);

        let mut needed = 0u32;
        let _ = GetTokenInformation(token_h, TokenUser, None, 0, &mut needed);
        if needed == 0 {
            return Err("Не удалось определить SID текущего пользователя".to_string());
        }
        let mut buf = vec![0u8; needed as usize];
        GetTokenInformation(
            token_h,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
            needed,
            &mut needed,
        )
        .map_err(|e| format!("GetTokenInformation(TokenUser) failed: {e}"))?;
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        let sid = sid_to_string(tu.User.Sid)?;
        if !is_valid_sid_string(&sid) {
            return Err("Получен некорректный SID".to_string());
        }
        Ok(sid)
    }
}

pub fn program_data_ambi_root() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("Ambi")
}

/// Returns `%ProgramData%\Ambi\service-runtime\state\<current-sid>` for reading `AmbiService`'s
/// read-only `control.json` and logs from an unelevated client process.
pub fn current_user_service_state_dir() -> Option<PathBuf> {
    let sid = current_process_sid_string().ok()?;
    Some(
        program_data_ambi_root()
            .join("service-runtime")
            .join("state")
            .join(sid),
    )
}

/// RAII guard for named-pipe client impersonation inside `AmbiService`.
/// Panics if `RevertToSelf` ever fails so a LocalSystem service never continues impersonating.
pub struct ImpersonationGuard;

impl ImpersonationGuard {
    pub fn impersonate_pipe_client(pipe_handle: HANDLE) -> Result<Self, String> {
        unsafe {
            ImpersonateNamedPipeClient(pipe_handle)
                .map_err(|e| format!("ImpersonateNamedPipeClient failed: {e}"))?;
        }
        Ok(Self)
    }
}

impl Drop for ImpersonationGuard {
    fn drop(&mut self) {
        unsafe {
            assert!(
                RevertToSelf().is_ok(),
                "FATAL: RevertToSelf failed in AmbiService"
            );
        }
    }
}

/// Opens a regular file without following symlinks/junctions (`FILE_FLAG_OPEN_REPARSE_POINT`),
/// verifies size bounds on the pinned handle, and reads up to `max_bytes`.
pub fn read_file_no_reparse_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let path_w = to_wide_null(&path.to_string_lossy());
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path_w.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        .map_err(|e| format!("Не удалось открыть {}: {e}", path.display()))?
    };
    let guard = OwnedHandle(handle);

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe {
        GetFileInformationByHandle(guard.0, &mut info)
            .map_err(|e| format!("GetFileInformationByHandle failed ({}): {e}", path.display()))?;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "Файл не должен быть симлинком/junction: {}",
            path.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
        return Err(format!("Ожидался обычный файл, а не каталог: {}", path.display()));
    }
    let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    if size > max_bytes {
        return Err(format!(
            "Файл {} превышает лимит размера ({max_bytes} Б)",
            path.display()
        ));
    }

    let mut out = Vec::with_capacity(size.min(64 * 1024) as usize);
    let mut chunk = [0u8; 8192];
    loop {
        let mut read_bytes = 0u32;
        let ok = unsafe { ReadFile(guard.0, Some(&mut chunk), Some(&mut read_bytes), None) };
        if let Err(e) = ok {
            return Err(format!("Ошибка чтения {}: {e}", path.display()));
        }
        if read_bytes == 0 {
            break;
        }
        if (out.len() as u64).saturating_add(read_bytes as u64) > max_bytes {
            return Err(format!(
                "Файл {} превысил лимит размера ({max_bytes} Б)",
                path.display()
            ));
        }
        out.extend_from_slice(&chunk[..read_bytes as usize]);
    }
    Ok(out)
}

unsafe fn token_is_system_or_admin(token: HANDLE) -> bool {
    let mut sys_sid_buf = [0u8; 68];
    let mut sys_len = sys_sid_buf.len() as u32;
    let sys_ok = CreateWellKnownSid(
        WinLocalSystemSid,
        None,
        PSID(sys_sid_buf.as_mut_ptr() as *mut core::ffi::c_void),
        &mut sys_len,
    )
    .is_ok();

    let mut admin_sid_buf = [0u8; 68];
    let mut admin_len = admin_sid_buf.len() as u32;
    let admin_ok = CreateWellKnownSid(
        WinBuiltinAdministratorsSid,
        None,
        PSID(admin_sid_buf.as_mut_ptr() as *mut core::ffi::c_void),
        &mut admin_len,
    )
    .is_ok();

    if sys_ok {
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        if needed > 0 {
            let mut buf = vec![0u8; needed as usize];
            if GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
                needed,
                &mut needed,
            )
            .is_ok()
            {
                let tu = &*(buf.as_ptr() as *const TOKEN_USER);
                if EqualSid(
                    tu.User.Sid,
                    PSID(sys_sid_buf.as_mut_ptr() as *mut core::ffi::c_void),
                )
                .is_ok()
                {
                    return true;
                }
            }
        }
    }

    if admin_ok {
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenGroups, None, 0, &mut needed);
        if needed > 0 {
            let mut buf = vec![0u8; needed as usize];
            if GetTokenInformation(
                token,
                TokenGroups,
                Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
                needed,
                &mut needed,
            )
            .is_ok()
            {
                let tg = &*(buf.as_ptr() as *const TOKEN_GROUPS);
                let groups =
                    std::slice::from_raw_parts(tg.Groups.as_ptr(), tg.GroupCount as usize);
                const SE_GROUP_ENABLED: u32 = 0x0000_0004;
                for g in groups {
                    if (g.Attributes & SE_GROUP_ENABLED) != 0
                        && EqualSid(
                            g.Sid,
                            PSID(admin_sid_buf.as_mut_ptr() as *mut core::ffi::c_void),
                        )
                        .is_ok()
                    {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// Identifies the local process connected to our named pipe server (`AmbiService`).
pub fn get_pipe_client_identity(pipe_handle: HANDLE) -> Result<PipeClientIdentity, String> {
    unsafe {
        let mut pid = 0u32;
        GetNamedPipeClientProcessId(pipe_handle, &mut pid)
            .map_err(|e| format!("GetNamedPipeClientProcessId failed: {e}"))?;
        let mut session_id = 0u32;
        let _ = ProcessIdToSessionId(pid, &mut session_id);

        let proc_h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
            .map_err(|e| format!("OpenProcess client failed: {e}"))?;
        let _proc_guard = OwnedHandle(proc_h);

        let mut token_h = HANDLE::default();
        OpenProcessToken(proc_h, TOKEN_QUERY, &mut token_h)
            .map_err(|e| format!("OpenProcessToken client failed: {e}"))?;
        let _tok_guard = OwnedHandle(token_h);

        let mut needed = 0u32;
        let _ = GetTokenInformation(token_h, TokenUser, None, 0, &mut needed);
        if needed == 0 {
            return Err("Не удалось определить SID клиента".to_string());
        }
        let mut buf = vec![0u8; needed as usize];
        GetTokenInformation(
            token_h,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
            needed,
            &mut needed,
        )
        .map_err(|e| format!("GetTokenInformation(TokenUser) failed: {e}"))?;
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        let sid = sid_to_string(tu.User.Sid)?;
        if !is_valid_sid_string(&sid) {
            return Err("Некорректный SID клиента".to_string());
        }
        let is_privileged = token_is_system_or_admin(token_h);
        let integrity_rid = token_integrity_rid(token_h)?;
        if !is_privileged && integrity_rid < SECURITY_MANDATORY_MEDIUM_RID {
            return Err(format!(
                "Отклонено подключение от процесса с пониженным уровнем целостности (RID 0x{integrity_rid:x})"
            ));
        }
        let image_path = query_process_image_path_handle(proc_h);

        Ok(PipeClientIdentity {
            pid,
            session_id,
            sid,
            is_privileged,
            image_path,
        })
    }
}

/// Verifies on the client side that `\\.\pipe\AmbiService` is hosted by a Session 0 / LocalSystem
/// service process (defends against a rogue local user pre-creating the pipe when service is stopped).
pub fn verify_pipe_server_is_system(pipe_handle: HANDLE) -> Result<(), String> {
    unsafe {
        let mut session_id = u32::MAX;
        GetNamedPipeServerSessionId(pipe_handle, &mut session_id)
            .map_err(|e| format!("Не удалось проверить сессию AmbiService: {e}"))?;
        if session_id != 0 {
            return Err(format!(
                "Подозрительный владелец канала AmbiService (сессия {session_id} != 0)"
            ));
        }

        let mut server_pid = 0u32;
        if GetNamedPipeServerProcessId(pipe_handle, &mut server_pid).is_ok() && server_pid > 0 {
            match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, server_pid) {
                Ok(proc_h) => {
                    let _proc_guard = OwnedHandle(proc_h);
                    let mut token_h = HANDLE::default();
                    if OpenProcessToken(proc_h, TOKEN_QUERY, &mut token_h).is_ok() {
                        let _tok_guard = OwnedHandle(token_h);
                        if !token_is_system_or_admin(token_h) {
                            return Err(
                                "Канал AmbiService принадлежит непривилегированному процессу"
                                    .to_string(),
                            );
                        }
                    }
                }
                Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                    // Protected/elevated Session 0 process inaccessible to standard user: OK.
                }
                Err(_) => {}
            }
        }
        Ok(())
    }
}

/// Verifies that the NTFS owner of `path` matches `expected_sid` (or LocalSystem / Builtin Administrators).
pub fn verify_path_owner_for_client(path: &Path, client: &PipeClientIdentity) -> Result<(), String> {
    if client.is_privileged {
        return Ok(());
    }
    let path_w = to_wide_null(&path.to_string_lossy());
    unsafe {
        let mut owner_sid = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let err = GetNamedSecurityInfoW(
            PCWSTR(path_w.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner_sid),
            None,
            None,
            None,
            &mut sd,
        );
        if err.0 != 0 {
            return Err(format!(
                "Не удалось проверить владельца пути {} (код {})",
                path.display(),
                err.0
            ));
        }
        let _sd_guard = LocalFreeGuard(sd.0);
        let owner_str = sid_to_string(owner_sid)?;
        let allowed = owner_str.eq_ignore_ascii_case(&client.sid)
            || owner_str.eq_ignore_ascii_case("S-1-5-18")
            || owner_str.eq_ignore_ascii_case("S-1-5-32-544");
        if !allowed {
            return Err(format!(
                "Каталог {} не принадлежит текущему пользователю",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Applies a protected SDDL DACL directly onto a pinned directory or regular-file handle opened
/// with `FILE_FLAG_OPEN_REPARSE_POINT`, eliminating path-swap TOCTOU races.
fn apply_protected_sddl_to_path(path: &Path, sddl: &str, expect_dir: bool) -> Result<(), String> {
    let sddl_w = to_wide_null(sddl);
    let path_w = to_wide_null(&path.to_string_lossy());
    let flags = if expect_dir {
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    } else {
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT
    };
    unsafe {
        let handle = CreateFileW(
            PCWSTR(path_w.as_ptr()),
            FILE_ACCESS_RIGHTS(READ_CONTROL_FLAG | WRITE_DAC_FLAG).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
        .map_err(|e| format!("Не удалось открыть {} для настройки ACL: {e}", path.display()))?;
        let guard = OwnedHandle(handle);

        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        GetFileInformationByHandle(guard.0, &mut info)
            .map_err(|e| format!("GetFileInformationByHandle failed ({}): {e}", path.display()))?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!(
                "Путь не должен быть симлинком/junction: {}",
                path.display()
            ));
        }
        let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
        if expect_dir && !is_dir {
            return Err(format!("Путь не является каталогом: {}", path.display()));
        }
        if !expect_dir && is_dir {
            return Err(format!("Ожидался обычный файл, а не каталог: {}", path.display()));
        }

        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_w.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| format!("SDDL parse failed: {e}"))?;
        let _sd_guard = LocalFreeGuard(sd.0);

        let mut dacl_present = BOOL(0);
        let mut dacl: *mut ACL = null_mut();
        let mut dacl_defaulted = BOOL(0);
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
            .map_err(|e| format!("GetSecurityDescriptorDacl failed: {e}"))?;
        if !dacl_present.as_bool() || dacl.is_null() {
            return Err("Отсутствует DACL в защищённом дескрипторе".to_string());
        }

        let rc = SetSecurityInfo(
            guard.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl),
            None,
        );
        if rc.0 != 0 {
            return Err(format!(
                "Не удалось применить защищённый ACL на {} (код {})",
                path.display(),
                rc.0
            ));
        }
    }
    let _ = null::<u8>();
    Ok(())
}

/// Applies a protected SDDL DACL directly onto a pinned directory handle opened with
/// `FILE_FLAG_OPEN_REPARSE_POINT`, eliminating path-swap TOCTOU races.
pub fn apply_protected_sddl_to_dir(dir: &Path, sddl: &str) -> Result<(), String> {
    apply_protected_sddl_to_path(dir, sddl, true)
}

/// Locks a sensitive file (such as an Ed25519 release signing key) to SYSTEM, Administrators,
/// and the current user SID only.
pub fn apply_private_key_acl(file: &Path) -> Result<(), String> {
    let sid = current_process_sid_string()?;
    let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})");
    apply_protected_sddl_to_path(file, &sddl, false)
}

/// Applies a protected SYSTEM + Administrators-only DACL to `dir`.
pub fn apply_service_only_acl(dir: &Path) -> Result<(), String> {
    apply_protected_sddl_to_dir(dir, SERVICE_RUNTIME_SDDL)
}

fn ensure_dir_with_sddl(dir: &Path, sddl: &str) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("Не удалось создать {}: {e}", dir.display()))?;
    check_ancestors_and_self_no_reparse(dir)?;
    apply_protected_sddl_to_dir(dir, sddl)
}

/// Creates and secures per-SID isolated directories under `%ProgramData%\Ambi\service-runtime`:
/// - `configs\<sid>` (and `rules\`): SYSTEM + Administrators Full Control only (no user access)
/// - `state\<sid>`: SYSTEM + Administrators Full Control, `<sid>` Read-only (control.json & logs)
pub fn ensure_secure_service_user_dirs(client_sid: &str) -> Result<(PathBuf, PathBuf), String> {
    if !is_valid_sid_string(client_sid) {
        return Err("Некорректный SID клиента для service-runtime".to_string());
    }
    let ambi_dir = program_data_ambi_root();
    let runtime_dir = ambi_dir.join("service-runtime");
    let configs_root = runtime_dir.join("configs");
    let configs_user = configs_root.join(client_sid);
    let configs_rules = configs_user.join("rules");
    let state_root = runtime_dir.join("state");
    let state_user = state_root.join(client_sid);

    ensure_dir_with_sddl(&ambi_dir, SERVICE_PARENT_TRAVERSE_SDDL)?;
    ensure_dir_with_sddl(&runtime_dir, SERVICE_PARENT_TRAVERSE_SDDL)?;
    ensure_dir_with_sddl(&configs_root, SERVICE_RUNTIME_SDDL)?;
    ensure_dir_with_sddl(&configs_user, SERVICE_RUNTIME_SDDL)?;
    ensure_dir_with_sddl(&configs_rules, SERVICE_RUNTIME_SDDL)?;
    ensure_dir_with_sddl(&state_root, SERVICE_PARENT_TRAVERSE_SDDL)?;

    let user_state_sddl = format!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GR;;;{client_sid})");
    ensure_dir_with_sddl(&state_user, &user_state_sddl)?;
    Ok((configs_user, state_user))
}

/// Creates and secures `%ProgramData%\Ambi\service-runtime` for privileged `AmbiService` configs/rules.
pub fn ensure_secure_service_runtime_dir() -> Result<PathBuf, String> {
    let ambi_dir = program_data_ambi_root();
    let runtime_dir = ambi_dir.join("service-runtime");
    let rules_dir = runtime_dir.join("rules");
    ensure_dir_with_sddl(&ambi_dir, SERVICE_PARENT_TRAVERSE_SDDL)?;
    ensure_dir_with_sddl(&runtime_dir, SERVICE_PARENT_TRAVERSE_SDDL)?;
    ensure_dir_with_sddl(&rules_dir, SERVICE_RUNTIME_SDDL)?;
    Ok(runtime_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_windows_sid_strings_strictly() {
        assert!(is_valid_sid_string("S-1-5-21-123456789-987654321-111111111-1001"));
        assert!(is_valid_sid_string("S-1-5-18"));
        assert!(!is_valid_sid_string(""));
        assert!(!is_valid_sid_string("../S-1-5-18"));
        assert!(!is_valid_sid_string("S-1-5-21\\evil"));
        assert!(!is_valid_sid_string("S-2-5-18"));
        assert!(!is_valid_sid_string("S-1-5-abc"));
    }
}
