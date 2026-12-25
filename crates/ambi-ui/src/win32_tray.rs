use crate::app_icons::render_ambi_tray_rgba;
use crate::controller::SharedApp;
use crate::platform::{
    is_supported_deeplink, AMBI_COPYDATA_DEEPLINK, SHOW_MAIN_WINDOW_MSG_NAME, TRAY_WND_CLASS,
    TRAY_WND_TITLE,
};
use rf_vpn_core::models::{AppMode, RoutePolicy, TrafficScenario};
use rf_vpn_core::runner::read_active_vpn_control;
use rf_vpn_core::store::load_state;
use rf_vpn_core::win_net::restore_or_clear_system_proxy;
use std::ffi::OsString;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{BOOL, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    CreateBitmap, CreateDIBSection, DeleteObject, BI_BITFIELDS, BITMAPV5HEADER, DIB_RGB_COLORS,
    HDC, HGDIOBJ,
};
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows::Win32::System::DataExchange::COPYDATASTRUCT;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
    GetWindowLongPtrW, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SetForegroundWindow, SetWindowLongPtrW, TrackPopupMenu,
    TranslateMessage, CW_USEDEFAULT, GWLP_USERDATA, HICON, HMENU, ICONINFO, MF_CHECKED, MF_GRAYED,
    MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON,
    WM_APP, WM_COMMAND, WM_CONTEXTMENU, WM_COPYDATA, WM_DESTROY, WM_ENDSESSION, WM_LBUTTONUP,
    WM_NULL, WM_QUERYENDSESSION, WM_RBUTTONUP, WNDCLASSW, WS_EX_TOOLWINDOW,
    WS_OVERLAPPED,
};

const WM_APP_TRAY: u32 = WM_APP + 1;
const WM_APP_SYNC_TRAY: u32 = WM_APP + 2;
const TRAY_UID: u32 = 1;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrayVisualState {
    pub connected: bool,
    pub mode: Option<AppMode>,
    pub local_proxy_only: bool,
    pub is_bypass: bool,
    pub is_busy: bool,
}

static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);
static TRAY_VISUAL_STATE: OnceLock<Mutex<TrayVisualState>> = OnceLock::new();

fn visual_state_slot() -> &'static Mutex<TrayVisualState> {
    TRAY_VISUAL_STATE.get_or_init(|| Mutex::new(TrayVisualState::default()))
}

pub fn notify_tray_state(
    connected: bool,
    mode: Option<AppMode>,
    local_proxy_only: bool,
    is_bypass: bool,
    is_busy: bool,
) {
    let next = TrayVisualState {
        connected,
        mode,
        local_proxy_only,
        is_bypass,
        is_busy,
    };
    let changed = {
        let mut g = match visual_state_slot().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if *g == next {
            false
        } else {
            *g = next;
            true
        }
    };
    if changed {
        let raw = TRAY_HWND.load(Ordering::Acquire);
        if raw != 0 {
            unsafe {
                let _ = PostMessageW(
                    HWND(raw as *mut core::ffi::c_void),
                    WM_APP_SYNC_TRAY,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
    }
}

unsafe fn remove_tray_icon_sync(hwnd: HWND) {
    let nid = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_UID,
        ..Default::default()
    };
    let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
}

const ID_STATUS: usize = 1001;
const ID_SHOW: usize = 1002;
const ID_TUN: usize = 1003;
const ID_PROXY: usize = 1004;
const ID_STOP: usize = 1005;
const ID_VAR_A: usize = 1006;
const ID_VAR_B: usize = 1007;
const ID_ZASH: usize = 1008;
const ID_RESET: usize = 1009;
const ID_EXIT: usize = 1010;

#[derive(Debug, Clone)]
pub enum TrayCommand {
    ShowWindow,
    OpenDeeplink(String),
    Connect(AppMode),
    Disconnect,
    SetPolicy(RoutePolicy),
    OpenZashboard,
    ResetNetwork,
    ExitApp,
}

fn wide(s: &str) -> Vec<u16> {
    OsString::from(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn create_badge_hicon(waking: bool, gill_rgb: [u8; 3]) -> Result<HICON, String> {
    let size = 32i32;
    let header = BITMAPV5HEADER {
        bV5Size: size_of::<BITMAPV5HEADER>() as u32,
        bV5Width: size,
        bV5Height: -size,
        bV5Planes: 1,
        bV5BitCount: 32,
        bV5Compression: BI_BITFIELDS,
        bV5RedMask: 0x00FF0000,
        bV5GreenMask: 0x0000FF00,
        bV5BlueMask: 0x000000FF,
        bV5AlphaMask: 0xFF000000,
        ..Default::default()
    };

    let rgba = render_ambi_tray_rgba(waking, gill_rgb);

    unsafe {
        let mut bits: *mut core::ffi::c_void = null_mut();
        let hbm_color = CreateDIBSection(
            HDC::default(),
            &header as *const _ as *const _,
            DIB_RGB_COLORS,
            &mut bits,
            None,
            0,
        )
        .map_err(|e| format!("CreateDIBSection failed: {e}"))?;

        let pixels = std::slice::from_raw_parts_mut(bits as *mut u32, (size * size) as usize);
        for (idx, px) in rgba.as_chunks::<4>().0.iter().enumerate() {
            pixels[idx] = ((px[3] as u32) << 24)
                | ((px[0] as u32) << 16)
                | ((px[1] as u32) << 8)
                | (px[2] as u32);
        }

        let mask_bytes = vec![0u8; ((size * size) / 8) as usize];
        let hbm_mask = CreateBitmap(size, size, 1, 1, Some(mask_bytes.as_ptr() as *const _));

        let ii = ICONINFO {
            fIcon: BOOL(1),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: hbm_mask,
            hbmColor: hbm_color,
        };
        let icon = CreateIconIndirect(&ii).map_err(|e| format!("CreateIconIndirect: {e}"))?;
        let _ = DeleteObject(HGDIOBJ(hbm_color.0));
        if !hbm_mask.is_invalid() {
            let _ = DeleteObject(HGDIOBJ(hbm_mask.0));
        }
        Ok(icon)
    }
}

struct NativeTray {
    shared: Arc<SharedApp>,
    on_command: Box<dyn Fn(TrayCommand) + Send + Sync>,
    icon_off: HICON,
    icon_normal: HICON,
    icon_bypass: HICON,
    taskbar_created_msg: u32,
    show_window_msg: u32,
    last_visual_key: std::cell::RefCell<String>,
}

impl NativeTray {
    fn register_icon(&self, hwnd: HWND) -> bool {
        let mut nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_UID,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_APP_TRAY,
            hIcon: self.icon_off,
            ..Default::default()
        };
        write_tip(&mut nid.szTip, "Ambi — Отключено");
        unsafe { Shell_NotifyIconW(NIM_ADD, &nid).as_bool() }
    }

    fn sync_visual(&self, hwnd: HWND) {
        if self.shared.exit_requested.load(Ordering::Relaxed) {
            unsafe {
                remove_tray_icon_sync(hwnd);
                let _ = DestroyWindow(hwnd);
            }
            return;
        }
        let vs = match visual_state_slot().lock() {
            Ok(g) => *g,
            Err(p) => *p.into_inner(),
        };
        let key = if vs.connected {
            format!(
                "on:{:?}:{}:{}:{}",
                vs.mode, vs.local_proxy_only, vs.is_bypass, vs.is_busy
            )
        } else {
            format!("off:{}", vs.is_busy)
        };
        {
            let mut last = self.last_visual_key.borrow_mut();
            if key == *last {
                return;
            }
            *last = key;
        }

        let (hicon, tip) = if vs.is_busy {
            (self.icon_bypass, "Ambi — Переключение…".to_string())
        } else if vs.connected {
            let ic = if vs.is_bypass {
                self.icon_bypass
            } else {
                self.icon_normal
            };
            match (vs.mode.unwrap_or(AppMode::Tun), vs.local_proxy_only, vs.is_bypass) {
                (AppMode::Tun, _, true) => (ic, "Ambi — Подключено (Автообход)".to_string()),
                (AppMode::Tun, _, false) => (ic, "Ambi — Подключено".to_string()),
                (AppMode::Proxy, true, true) => (ic, "Ambi — Лок. прокси (Автообход)".to_string()),
                (AppMode::Proxy, true, false) => (ic, "Ambi — Локальный прокси".to_string()),
                (AppMode::Proxy, false, true) => (ic, "Ambi — Proxy (Автообход)".to_string()),
                (AppMode::Proxy, false, false) => (ic, "Ambi — Proxy".to_string()),
            }
        } else {
            (self.icon_off, "Ambi — Отключено".to_string())
        };

        let mut nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_UID,
            uFlags: NIF_ICON | NIF_TIP,
            hIcon: hicon,
            ..Default::default()
        };
        write_tip(&mut nid.szTip, &tip);
        unsafe {
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn show_context_menu(&self, hwnd: HWND) {
        let st = {
            let _g = self.shared.lock_state();
            load_state(&self.shared.paths)
        };
        let ctrl = read_active_vpn_control(&self.shared.paths);
        let is_busy = self.shared.busy.load(Ordering::Relaxed);

        let is_bypass = self.shared.auto_failover_bypass.load(Ordering::Relaxed)
            || st.active_scenario == TrafficScenario::Bypass;

        let status_label = if is_busy {
            "Статус: Переключение…".to_string()
        } else if let Some(c) = &ctrl {
            match (c.mode, c.local_proxy_only, is_bypass) {
                (AppMode::Tun, _, true) => "Статус: TUN (Автообход)".to_string(),
                (AppMode::Tun, _, false) => "Статус: TUN".to_string(),
                (AppMode::Proxy, true, true) => "Статус: Лок. прокси (Автообход)".to_string(),
                (AppMode::Proxy, true, false) => "Статус: Локальный прокси".to_string(),
                (AppMode::Proxy, false, true) => "Статус: Proxy (Автообход)".to_string(),
                (AppMode::Proxy, false, false) => "Статус: Proxy".to_string(),
            }
        } else {
            "Статус: Отключено".to_string()
        };

        unsafe {
            let Ok(hmenu) = CreatePopupMenu() else {
                return;
            };
            append_item(hmenu, ID_STATUS, &status_label, false, false);
            append_item(hmenu, ID_SHOW, "Открыть окно Ambi", true, false);
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());

            let tun_enabled = !is_busy && ctrl.as_ref().map(|c| c.mode != AppMode::Tun).unwrap_or(true);
            let proxy_enabled = !is_busy
                && ctrl
                    .as_ref()
                    .map(|c| c.mode != AppMode::Proxy || c.local_proxy_only != st.local_proxy_only)
                    .unwrap_or(true);
            let stop_enabled = !is_busy && ctrl.is_some();
            let proxy_menu_label = if st.local_proxy_only {
                "Подключить (Локальный прокси)"
            } else {
                "Подключить (System Proxy)"
            };

            append_item(hmenu, ID_TUN, "Подключить (TUN)", tun_enabled, false);
            append_item(hmenu, ID_PROXY, proxy_menu_label, proxy_enabled, false);
            append_item(hmenu, ID_STOP, "Отключить VPN", stop_enabled, false);
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());

            append_item(
                hmenu,
                ID_VAR_A,
                "Охват: Выбранные программы",
                !is_busy,
                st.route_policy == RoutePolicy::VariantA,
            );
            append_item(
                hmenu,
                ID_VAR_B,
                "Охват: Все программы",
                !is_busy,
                st.route_policy == RoutePolicy::VariantB,
            );
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());

            append_item(hmenu, ID_ZASH, "Открыть Zashboard", ctrl.is_some(), false);
            append_item(hmenu, ID_RESET, "Сбросить сеть", true, false);
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
            append_item(hmenu, ID_EXIT, "Выход", true, false);

            let mut pt = POINT::default();
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(hwnd);
            let _ = TrackPopupMenu(
                hmenu,
                TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_LEFTALIGN,
                pt.x,
                pt.y,
                0,
                hwnd,
                None,
            );
            let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
            let _ = DestroyMenu(hmenu);
        }
    }

    fn handle_command(&self, hwnd: HWND, cmd_id: usize) {
        let cmd = match cmd_id {
            ID_SHOW => Some(TrayCommand::ShowWindow),
            ID_TUN => Some(TrayCommand::Connect(AppMode::Tun)),
            ID_PROXY => Some(TrayCommand::Connect(AppMode::Proxy)),
            ID_STOP => Some(TrayCommand::Disconnect),
            ID_VAR_A => Some(TrayCommand::SetPolicy(RoutePolicy::VariantA)),
            ID_VAR_B => Some(TrayCommand::SetPolicy(RoutePolicy::VariantB)),
            ID_ZASH => Some(TrayCommand::OpenZashboard),
            ID_RESET => Some(TrayCommand::ResetNetwork),
            ID_EXIT => {
                unsafe {
                    remove_tray_icon_sync(hwnd);
                    let _ = DestroyWindow(hwnd);
                }
                Some(TrayCommand::ExitApp)
            }
            _ => None,
        };
        if let Some(c) = cmd {
            (self.on_command)(c);
        }
    }
}

unsafe fn append_item(hmenu: HMENU, id: usize, text: &str, enabled: bool, checked: bool) {
    let w = wide(text);
    let mut flags = MF_STRING;
    if !enabled {
        flags |= MF_GRAYED;
    }
    if checked {
        flags |= MF_CHECKED;
    } else {
        flags |= MF_UNCHECKED;
    }
    let _ = AppendMenuW(hmenu, flags, id, PCWSTR(w.as_ptr()));
}

fn write_tip(dst: &mut [u16; 128], tip: &str) {
    dst.fill(0);
    let w: Vec<u16> = OsString::from(tip).encode_wide().collect();
    let n = w.len().min(127);
    dst[..n].copy_from_slice(&w[..n]);
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const NativeTray;
    if !ptr.is_null() {
        // Shared immutable reference prevents `&mut` aliasing UB when TrackPopupMenu
        // re-enters tray_wnd_proc via its nested modal message loop.
        let app = &*ptr;
        if msg == app.taskbar_created_msg && app.taskbar_created_msg != 0 {
            app.register_icon(hwnd);
            app.last_visual_key.borrow_mut().clear();
            app.sync_visual(hwnd);
            return LRESULT(0);
        }
        if msg == app.show_window_msg && app.show_window_msg != 0 {
            (app.on_command)(TrayCommand::ShowWindow);
            return LRESULT(0);
        }
        match msg {
            WM_COPYDATA => {
                let cds_ptr = lparam.0 as *const COPYDATASTRUCT;
                if !cds_ptr.is_null() {
                    let cds = &*cds_ptr;
                    if cds.dwData == AMBI_COPYDATA_DEEPLINK
                        && cds.cbData > 0
                        && cds.cbData <= 8192
                        && !cds.lpData.is_null()
                    {
                        let slice = std::slice::from_raw_parts(
                            cds.lpData as *const u8,
                            cds.cbData as usize,
                        );
                        if let Ok(s) = std::str::from_utf8(slice) {
                            let trimmed = s.trim();
                            if is_supported_deeplink(trimmed) {
                                (app.on_command)(TrayCommand::OpenDeeplink(trimmed.to_string()));
                                return LRESULT(1);
                            }
                        }
                    }
                }
                return LRESULT(0);
            }
            WM_APP_TRAY => {
                let ev = (lparam.0 & 0xFFFF) as u32;
                if ev == WM_LBUTTONUP {
                    (app.on_command)(TrayCommand::ShowWindow);
                } else if ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU {
                    app.show_context_menu(hwnd);
                }
                return LRESULT(0);
            }
            WM_COMMAND => {
                let cmd_id = wparam.0 & 0xFFFF;
                app.handle_command(hwnd, cmd_id);
                return LRESULT(0);
            }
            WM_APP_SYNC_TRAY => {
                app.sync_visual(hwnd);
                return LRESULT(0);
            }
            WM_QUERYENDSESSION => {
                if let Some(ctrl) = read_active_vpn_control(&app.shared.paths) {
                    if ctrl.system_proxy_applied {
                        let _ = restore_or_clear_system_proxy(&app.shared.paths.runtime_dir);
                    }
                }
                return LRESULT(1);
            }
            WM_ENDSESSION => {
                if wparam.0 != 0 {
                    app.shared.exit_requested.store(true, Ordering::SeqCst);
                    remove_tray_icon_sync(hwnd);
                    if let Some(ctrl) = read_active_vpn_control(&app.shared.paths) {
                        if ctrl.system_proxy_applied {
                            let _ = restore_or_clear_system_proxy(&app.shared.paths.runtime_dir);
                        }
                    }
                    (app.on_command)(TrayCommand::ExitApp);
                }
                return LRESULT(0);
            }
            WM_DESTROY => {
                TRAY_HWND.store(0, Ordering::SeqCst);
                remove_tray_icon_sync(hwnd);
                PostQuitMessage(0);
                return LRESULT(0);
            }
            _ => {}
        }
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

pub fn spawn_win32_tray<F>(shared: Arc<SharedApp>, on_command: F)
where
    F: Fn(TrayCommand) + Send + Sync + 'static,
{
    let on_command: Box<dyn Fn(TrayCommand) + Send + Sync> = Box::new(on_command);
    std::thread::spawn(move || {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        }
        let Ok(icon_off) = create_badge_hicon(false, [90, 94, 104]) else {
            return;
        };
        let Ok(icon_normal) = create_badge_hicon(true, [212, 122, 116]) else {
            return;
        };
        let Ok(icon_bypass) = create_badge_hicon(true, [212, 155, 84]) else {
            return;
        };

        let class_name = wide(TRAY_WND_CLASS);
        unsafe {
            let Ok(hinst) = GetModuleHandleW(None) else {
                return;
            };
            let wc = WNDCLASSW {
                lpfnWndProc: Some(tray_wnd_proc),
                hInstance: hinst.into(),
                lpszClassName: PCWSTR(class_name.as_ptr()),
                ..Default::default()
            };
            RegisterClassW(&wc);

            let Ok(hwnd) = CreateWindowExW(
                WS_EX_TOOLWINDOW,
                PCWSTR(class_name.as_ptr()),
                PCWSTR(wide(TRAY_WND_TITLE).as_ptr()),
                WS_OVERLAPPED,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                0,
                0,
                None,
                None,
                hinst,
                None,
            ) else {
                return;
            };

            let taskbar_msg = RegisterWindowMessageW(PCWSTR(wide("TaskbarCreated").as_ptr()));
            let show_msg = RegisterWindowMessageW(PCWSTR(wide(SHOW_MAIN_WINDOW_MSG_NAME).as_ptr()));
            let state = Box::new(NativeTray {
                shared,
                on_command,
                icon_off,
                icon_normal,
                icon_bypass,
                taskbar_created_msg: taskbar_msg,
                show_window_msg: show_msg,
                last_visual_key: std::cell::RefCell::new(String::new()),
            });
            let ptr = Box::into_raw(state);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize);

            let tray_ref = &*ptr;
            let init_ctrl = read_active_vpn_control(&tray_ref.shared.paths);
            let init_failover = tray_ref.shared.auto_failover_bypass.load(Ordering::Relaxed);
            let init_busy = tray_ref.shared.busy.load(Ordering::Relaxed);
            let init_scenario = {
                let _g = tray_ref.shared.lock_state();
                load_state(&tray_ref.shared.paths).active_scenario
            };
            {
                let mut g = match visual_state_slot().lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                *g = TrayVisualState {
                    connected: init_ctrl.is_some(),
                    mode: init_ctrl.as_ref().map(|c| c.mode),
                    local_proxy_only: init_ctrl.as_ref().is_some_and(|c| c.local_proxy_only),
                    is_bypass: init_failover || init_scenario == TrafficScenario::Bypass,
                    is_busy: init_busy,
                };
            }
            TRAY_HWND.store(hwnd.0 as isize, Ordering::SeqCst);
            tray_ref.register_icon(hwnd);
            tray_ref.sync_visual(hwnd);

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            TRAY_HWND.store(0, Ordering::SeqCst);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let boxed = Box::from_raw(ptr);
            let _ = DestroyIcon(boxed.icon_off);
            let _ = DestroyIcon(boxed.icon_normal);
            let _ = DestroyIcon(boxed.icon_bypass);
            CoUninitialize();
        }
    });
}
