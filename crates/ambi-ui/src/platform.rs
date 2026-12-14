use rf_vpn_core::runner::Paths;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HINSTANCE, HWND, LPARAM, WPARAM,
};
use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWINDOWATTRIBUTE};
use windows::Win32::System::DataExchange::COPYDATASTRUCT;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, GetSystemMetrics, LoadImageW, PostMessageW, RegisterWindowMessageW,
    SendMessageTimeoutW, SendMessageW, HWND_BROADCAST, ICON_BIG, ICON_SMALL, IMAGE_ICON,
    LR_DEFAULTCOLOR, LR_SHARED, SMTO_ABORTIFHUNG, SM_CXICON, SM_CXSMICON, SW_SHOWNORMAL,
    WM_COPYDATA, WM_SETICON,
};

pub const SHOW_MAIN_WINDOW_MSG_NAME: &str = "AmbiShowMainWindow";
pub const TRAY_WND_CLASS: &str = "AmbiNativeTrayWndClass";
pub const TRAY_WND_TITLE: &str = "AmbiTray";
pub const AMBI_COPYDATA_DEEPLINK: usize = 0x414D_4249;
const SINGLE_INSTANCE_MUTEX: &str = "Local\\AmbiDesktopSingleInstance";
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_VALUE_NAME: &str = "Ambi";
const APP_ICON_RES_ID: usize = 32512;

fn wide(s: &str) -> Vec<u16> {
    OsString::from(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub struct SingleInstanceGuard(HANDLE);

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub fn is_supported_deeplink(raw: &str) -> bool {
    let low = raw.trim().to_ascii_lowercase();
    low.starts_with("incy://") || low.starts_with("ambi://")
}

pub fn extract_deeplink_from_args(args: &[String]) -> Option<String> {
    for arg in args.iter().skip(1) {
        let trimmed = arg.trim();
        if is_supported_deeplink(trimmed) {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn send_deeplink_to_existing_tray(deeplink: &str) -> bool {
    let class_w = wide(TRAY_WND_CLASS);
    let title_w = wide(TRAY_WND_TITLE);
    let mut target = HWND::default();
    for _ in 0..10 {
        target = unsafe {
            FindWindowW(PCWSTR(class_w.as_ptr()), PCWSTR(title_w.as_ptr())).unwrap_or_default()
        };
        if !target.0.is_null() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if target.0.is_null() {
        return false;
    }

    let payload = deeplink.as_bytes();
    let cds = COPYDATASTRUCT {
        dwData: AMBI_COPYDATA_DEEPLINK,
        cbData: payload.len() as u32,
        lpData: payload.as_ptr() as *mut core::ffi::c_void,
    };
    let mut res = 0usize;
    unsafe {
        SendMessageTimeoutW(
            target,
            WM_COPYDATA,
            WPARAM(0),
            LPARAM(&cds as *const COPYDATASTRUCT as isize),
            SMTO_ABORTIFHUNG,
            1500,
            Some(&mut res),
        )
        .0 != 0
    }
}

/// Acquires single-instance mutex; if already running, notifies existing instance (either with
/// a `WM_COPYDATA` deeplink or window-focus broadcast) and returns `None`.
pub fn acquire_single_instance(
    notify_existing: bool,
    deeplink: Option<&str>,
) -> Option<SingleInstanceGuard> {
    let name = wide(SINGLE_INSTANCE_MUTEX);
    unsafe {
        let handle = CreateMutexW(None, false, PCWSTR(name.as_ptr())).ok()?;
        let already_exists = GetLastError() == ERROR_ALREADY_EXISTS;
        if already_exists {
            let _ = CloseHandle(handle);
            if let Some(link) = deeplink {
                if send_deeplink_to_existing_tray(link) {
                    return None;
                }
            }
            if notify_existing {
                let msg = RegisterWindowMessageW(PCWSTR(wide(SHOW_MAIN_WINDOW_MSG_NAME).as_ptr()));
                if msg != 0 {
                    let _ = PostMessageW(HWND_BROADCAST, msg, WPARAM(0), LPARAM(0));
                }
            }
            return None;
        }
        Some(SingleInstanceGuard(handle))
    }
}

/// Applies Win11 dark titlebar attributes (#121214 caption, #e6e8ec text) and loads
/// size-specific Win32 window icons (16x16 frameless axolotl for titlebar, 32x32 squircle for Alt+Tab).
pub fn apply_win32_window_chrome(hwnd_raw: isize, scale_factor: f32) {
    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
    unsafe {
        let dark: i32 = 1;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWINDOWATTRIBUTE(20), // DWMWA_USE_IMMERSIVE_DARK_MODE
            &dark as *const i32 as *const _,
            std::mem::size_of::<i32>() as u32,
        );
        let caption_bgr: u32 = 0x000F_0D0D; // #0d0d0f
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWINDOWATTRIBUTE(35), // DWMWA_CAPTION_COLOR
            &caption_bgr as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );
        let text_bgr: u32 = 0x00F6_F2F0; // #f0f2f6
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWINDOWATTRIBUTE(36), // DWMWA_TEXT_COLOR
            &text_bgr as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );

        let Ok(hmod) = GetModuleHandleW(None) else {
            return;
        };
        let hinst = HINSTANCE(hmod.0);
        let res_ptr = PCWSTR(APP_ICON_RES_ID as *const u16);

        let scale = scale_factor.max(1.0);
        let sm_size = if scale > 1.05 {
            ((16.0 * scale).round() as i32).max(16)
        } else {
            GetSystemMetrics(SM_CXSMICON).max(16)
        };
        let big_size = if scale > 1.05 {
            ((32.0 * scale).round() as i32).max(32)
        } else {
            GetSystemMetrics(SM_CXICON).max(32)
        };

        if let Ok(h_sm) = LoadImageW(
            hinst,
            res_ptr,
            IMAGE_ICON,
            sm_size,
            sm_size,
            LR_DEFAULTCOLOR | LR_SHARED,
        ) {
            let _ = SendMessageW(
                hwnd,
                WM_SETICON,
                WPARAM(ICON_SMALL as usize),
                LPARAM(h_sm.0 as isize),
            );
        }
        if let Ok(h_big) = LoadImageW(
            hinst,
            res_ptr,
            IMAGE_ICON,
            big_size,
            big_size,
            LR_DEFAULTCOLOR | LR_SHARED,
        ) {
            let _ = SendMessageW(
                hwnd,
                WM_SETICON,
                WPARAM(ICON_BIG as usize),
                LPARAM(h_big.0 as isize),
            );
        }
    }
}

pub fn apply_win32_chrome_to_tao_window(window: &tao::window::Window) {
    use tao::platform::windows::WindowExtWindows;
    apply_win32_window_chrome(window.hwnd(), window.scale_factor() as f32);
}

pub fn is_autostart_enabled() -> bool {
    let subkey = wide(RUN_SUBKEY);
    let val_name = wide(AUTOSTART_VALUE_NAME);
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(subkey.as_ptr()), 0, KEY_READ, &mut hkey).is_err()
        {
            return false;
        }
        let mut cb_data = 0u32;
        let exists = RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            None,
            None,
            Some(&mut cb_data),
        )
        .is_ok()
            && cb_data > 2;
        let _ = RegCloseKey(hkey);
        exists
    }
}

pub fn set_autostart_enabled(enabled: bool) -> Result<(), String> {
    let subkey = wide(RUN_SUBKEY);
    let val_name = wide(AUTOSTART_VALUE_NAME);
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_WRITE,
            &mut hkey,
        )
        .is_err()
        {
            return Err("Не удалось открыть ключ автозапуска Windows в реестре".to_string());
        }
        let res = if enabled {
            let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
            let cmd = format!("\"{}\" --autostart", exe.display());
            let cmd_w = wide(&cmd);
            let bytes =
                std::slice::from_raw_parts(cmd_w.as_ptr() as *const u8, cmd_w.len() * 2);
            RegSetValueExW(hkey, PCWSTR(val_name.as_ptr()), 0, REG_SZ, Some(bytes))
                .ok()
                .map_err(|e| format!("Не удалось записать автозапуск: {e}"))
        } else {
            let _ = RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr()));
            Ok(())
        };
        let _ = RegCloseKey(hkey);
        res
    }
}

pub fn spawn_reset_network_ps1(paths: &Paths) -> Result<(), String> {
    let candidate = paths.bin_root.join("reset-network.ps1");
    let script = if candidate.exists() {
        candidate
    } else {
        paths.root.join("reset-network.ps1")
    };
    if !script.exists() {
        return Err(format!(
            "Не найден скрипт сброса сети: {}",
            script.display()
        ));
    }
    let mut cmd = Command::new(rf_vpn_core::win_util::powershell_exe_path());
    cmd.args([
        "-NoProfile",
        "-WindowStyle",
        "Hidden",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
    ])
    .arg(&script)
    .arg("-UserRuntimeDir")
    .arg(&paths.runtime_dir);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd.spawn()
        .map_err(|e| format!("Не удалось запустить reset-network.ps1: {e}"))?;
    Ok(())
}

pub fn open_folder_in_explorer(dir: &Path) {
    let mut cmd = Command::new(rf_vpn_core::win_util::windows_binary_path("explorer.exe"));
    cmd.arg(dir);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let _ = cmd.spawn();
}

pub fn open_file_with_shell(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("Файл не найден: {}", path.display()));
    }
    let verb = wide("open");
    let target = wide(&path.to_string_lossy());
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
        return Err(format!("Не удалось открыть файл (код {})", hinst.0 as isize));
    }
    Ok(())
}

pub fn install_panic_hook(crash_log_path: std::path::PathBuf) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&crash_log_path)
        {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let _ = writeln!(f, "[{ts}] PANIC: {info}");
        }
        prev(info);
    }));
}
