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
    GetNamedSecurityInfoW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    CreateWellKnownSid, EqualSid, GetSecurityDescriptorDacl, GetTokenInformation, TokenGroups,
    TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACL, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};
use windows::Win32::System::Pipes::{
    GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, GetNamedPipeServerSessionId,
};
use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
use windows::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

#[link(name = "kernel32")]
extern "system" {
    fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
}

pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Restricted SDDL for privileged service runtime directories:
/// Protected DACL granting Full Control only to LocalSystem (SY) and Built-in Administrators (BA).
pub const SERVICE_RUNTIME_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";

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
        let is_privileged = token_is_system_or_admin(token_h);

        Ok(PipeClientIdentity {
            pid,
            session_id,
            sid,
            is_privileged,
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

/// Applies a protected SYSTEM + Administrators-only DACL to `dir`.
pub fn apply_service_only_acl(dir: &Path) -> Result<(), String> {
    let sddl_w = to_wide_null(SERVICE_RUNTIME_SDDL);
    let path_w = to_wide_null(&dir.to_string_lossy());
    unsafe {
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

        let rc = SetNamedSecurityInfoW(
            PCWSTR(path_w.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            PSID(null_mut()),
            PSID(null_mut()),
            Some(dacl),
            None,
        );
        if rc.0 != 0 {
            return Err(format!(
                "Не удалось применить защищённый ACL на {} (код {})",
                dir.display(),
                rc.0
            ));
        }
    }
    let _ = null::<u8>();
    Ok(())
}

/// Creates and secures `%ProgramData%\Ambi\service-runtime` for privileged `AmbiService` configs/rules.
pub fn ensure_secure_service_runtime_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("ProgramData")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let ambi_dir = base.join("Ambi");
    let runtime_dir = ambi_dir.join("service-runtime");
    fs::create_dir_all(&runtime_dir)
        .map_err(|e| format!("Не удалось создать {}: {e}", runtime_dir.display()))?;
    check_ancestors_and_self_no_reparse(&runtime_dir)?;
    apply_service_only_acl(&runtime_dir)?;
    let rules_dir = runtime_dir.join("rules");
    fs::create_dir_all(&rules_dir)
        .map_err(|e| format!("Не удалось создать {}: {e}", rules_dir.display()))?;
    check_ancestors_and_self_no_reparse(&rules_dir)?;
    apply_service_only_acl(&rules_dir)?;
    Ok(runtime_dir)
}
