use rf_vpn_core::app_rules::list_running_processes;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
};
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SAM_FLAGS,
    REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::UI::Shell::{
    SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGFI_SMALLICON,
};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

pub const ICON_SIZE: usize = 24;
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(5);
const INSTALLED_INDEX_TTL: Duration = Duration::from_secs(120);
const MAX_ICON_CACHE_ENTRIES: usize = 256;
static SHELL_ICON_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct CachedIconEntry {
    pub rgba: Option<Vec<u8>>,
    pub checked_at: Instant,
}

pub type AppIconCache = HashMap<String, CachedIconEntry>;

struct CoInitGuard(bool);
impl CoInitGuard {
    fn new() -> Self {
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        Self(hr.is_ok())
    }
}
impl Drop for CoInitGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

struct HiconGuard(HICON);
impl Drop for HiconGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = DestroyIcon(self.0);
            }
        }
    }
}

struct HbitmapGuard(HBITMAP);
impl Drop for HbitmapGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = DeleteObject(HGDIOBJ(self.0.0));
            }
        }
    }
}

struct HdcGuard(HDC);
impl Drop for HdcGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = DeleteDC(self.0);
            }
        }
    }
}

struct RegKeyGuard(HKEY);
impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsString::from(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn clean_registry_exe_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_str = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").trim()
    } else {
        let lower = trimmed.to_ascii_lowercase();
        let mut end = None;
        for (idx, _) in lower.match_indices(".exe") {
            let after = lower[idx + 4..].chars().next();
            if matches!(after, None | Some(' ' | '\t' | ',' | '/')) {
                end = Some(idx + 4);
                break;
            }
        }
        if let Some(e) = end {
            trimmed[..e].trim()
        } else if let Some((left, right)) = trimmed.rsplit_once(',') {
            let r = right.trim();
            let is_ico_idx = !r.is_empty()
                && r.strip_prefix('-').unwrap_or(r).chars().all(|c| c.is_ascii_digit());
            if is_ico_idx {
                left.trim()
            } else {
                trimmed
            }
        } else {
            trimmed
        }
    };
    if path_str.is_empty() {
        None
    } else {
        Some(path_str.to_string())
    }
}

fn expand_env_str(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }
    let wide = to_wide_null(input);
    unsafe {
        let needed = ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), None);
        if needed == 0 {
            return input.to_string();
        }
        let mut buf = vec![0u16; needed as usize];
        let written = ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), Some(&mut buf));
        if written == 0 {
            return input.to_string();
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }
}

fn is_safe_local_disk_path(p: &Path) -> bool {
    let mut comps = p.components();
    matches!(
        comps.next(),
        Some(Component::Prefix(pref)) if matches!(pref.kind(), Prefix::Disk(_))
    ) && matches!(comps.next(), Some(Component::RootDir))
}

fn is_usable_exe_file(p: &Path) -> bool {
    if !is_safe_local_disk_path(p) {
        return false;
    }
    // Reject 0-byte WindowsApps execution aliases so resolution reaches the real MSIX binary.
    matches!(std::fs::metadata(p), Ok(meta) if meta.is_file() && meta.len() > 0)
}

fn is_safe_local_dir(p: &Path) -> bool {
    is_safe_local_disk_path(p) && p.is_dir()
}

fn is_safe_bare_exe_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains("..")
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | '/' | '*' | '?' | '<' | '>' | '|' | ':' | '"'))
}

fn read_registry_string_value(hkey: HKEY, value_name: Option<&str>) -> Option<String> {
    let wide_name = value_name.map(to_wide_null);
    let name_ptr = match &wide_name {
        Some(w) => PCWSTR(w.as_ptr()),
        None => PCWSTR([0u16].as_ptr()),
    };

    let mut reg_type = REG_VALUE_TYPE::default();
    let mut cb_data: u32 = 0;
    let q1 = unsafe {
        RegQueryValueExW(
            hkey,
            name_ptr,
            None,
            Some(&mut reg_type),
            None,
            Some(&mut cb_data),
        )
    };
    if q1 != ERROR_SUCCESS || cb_data == 0 || cb_data > 8192 {
        return None;
    }
    if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
        return None;
    }

    let mut buf = vec![0u8; cb_data as usize];
    let q2 = unsafe {
        RegQueryValueExW(
            hkey,
            name_ptr,
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr()),
            Some(&mut cb_data),
        )
    };
    if q2 != ERROR_SUCCESS {
        return None;
    }

    let u16_slice: Vec<u16> = buf[..cb_data as usize]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let end = u16_slice
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(u16_slice.len());
    let raw_val = String::from_utf16_lossy(&u16_slice[..end]);
    let expanded = if reg_type == REG_EXPAND_SZ || raw_val.contains('%') {
        expand_env_str(&raw_val)
    } else {
        raw_val
    };
    let trimmed = expanded.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn read_app_paths_key(root: HKEY, exe_name: &str, wow64_sam: REG_SAM_FLAGS) -> Option<PathBuf> {
    let subkey = to_wide_null(&format!(
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{exe_name}"
    ));
    let mut hkey = HKEY::default();
    let status = unsafe { RegOpenKeyExW(root, PCWSTR(subkey.as_ptr()), 0, KEY_READ | wow64_sam, &mut hkey) };
    if status != ERROR_SUCCESS {
        return None;
    }
    let _guard = RegKeyGuard(hkey);

    let expanded = read_registry_string_value(hkey, None)?;
    let cleaned = clean_registry_exe_value(&expanded)?;
    let p = PathBuf::from(&cleaned);
    if is_usable_exe_file(&p) {
        Some(p)
    } else {
        None
    }
}

fn for_each_registry_subkey(
    root: HKEY,
    subkey_path: &str,
    wow64_sam: REG_SAM_FLAGS,
    mut f: impl FnMut(HKEY),
) {
    let wide_path = to_wide_null(subkey_path);
    let mut parent = HKEY::default();
    let sam = KEY_READ | wow64_sam;
    let status = unsafe { RegOpenKeyExW(root, PCWSTR(wide_path.as_ptr()), 0, sam, &mut parent) };
    if status != ERROR_SUCCESS {
        return;
    }
    let _parent_guard = RegKeyGuard(parent);

    let mut name_buf = [0u16; 260];
    for idx in 0..4096u32 {
        let mut name_len = name_buf.len() as u32;
        let enum_status = unsafe {
            RegEnumKeyExW(
                parent,
                idx,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if enum_status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if enum_status != ERROR_SUCCESS || name_len == 0 {
            continue;
        }
        let child_slice = &name_buf[..name_len as usize];
        let mut child_wide = Vec::with_capacity(child_slice.len() + 1);
        child_wide.extend_from_slice(child_slice);
        child_wide.push(0);

        let mut child = HKEY::default();
        if unsafe { RegOpenKeyExW(parent, PCWSTR(child_wide.as_ptr()), 0, sam, &mut child) }
            == ERROR_SUCCESS
        {
            let _child_guard = RegKeyGuard(child);
            f(child);
        }
    }
}

#[derive(Debug, Clone)]
struct InstalledExeIndex {
    built_at: Instant,
    exe_by_name: HashMap<String, PathBuf>,
    install_dirs: Vec<PathBuf>,
}

static INSTALLED_INDEX_CACHE: OnceLock<Mutex<Option<InstalledExeIndex>>> = OnceLock::new();

fn push_unique_dir(dirs: &mut Vec<PathBuf>, seen: &mut HashSet<String>, dir: PathBuf) {
    if !is_safe_local_dir(&dir) {
        return;
    }
    let norm = dir
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase();
    if seen.insert(norm) {
        dirs.push(dir);
    }
}

fn build_installed_exe_index() -> InstalledExeIndex {
    let mut exe_by_name: HashMap<String, PathBuf> = HashMap::new();
    let mut install_dirs: Vec<PathBuf> = Vec::new();
    let mut seen_dirs: HashSet<String> = HashSet::new();

    // 1. Classic desktop installers (Spotify, Chrome, Firefox, VS Code, Obsidian, Discord, Telegram, etc.)
    for (hive, wow64) in [
        (HKEY_CURRENT_USER, REG_SAM_FLAGS(0)),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY),
    ] {
        for_each_registry_subkey(
            hive,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            wow64,
            |child| {
                if let Some(raw_icon) = read_registry_string_value(child, Some("DisplayIcon")) {
                    if let Some(cleaned) = clean_registry_exe_value(&raw_icon) {
                        let p = PathBuf::from(&cleaned);
                        if is_usable_exe_file(&p) {
                            if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                                let k = fname.to_ascii_lowercase();
                                if k.ends_with(".exe") {
                                    exe_by_name.entry(k).or_insert(p);
                                }
                            }
                        }
                    }
                }
                if let Some(raw_loc) = read_registry_string_value(child, Some("InstallLocation")) {
                    let loc = PathBuf::from(raw_loc.trim().trim_matches('"'));
                    push_unique_dir(&mut install_dirs, &mut seen_dirs, loc);
                }
            },
        );
    }

    // 2. Microsoft Store / MSIX packages (Windows Terminal, Store Spotify, Store PowerShell, etc.)
    // Note: C:\Program Files\WindowsApps itself denies non-elevated directory listing,
    // whereas AppModel\Repository\Packages gives exact PackageRootFolder paths that ARE readable.
    for_each_registry_subkey(
        HKEY_CURRENT_USER,
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages",
        REG_SAM_FLAGS(0),
        |child| {
            if let Some(root_dir) = read_registry_string_value(child, Some("PackageRootFolder")) {
                let p = PathBuf::from(root_dir.trim().trim_matches('"'));
                push_unique_dir(&mut install_dirs, &mut seen_dirs, p);
            }
        },
    );

    // 3. Common user/program fallback directories when installers omit Uninstall/App Paths entries
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let base = PathBuf::from(&appdata);
        for sub in ["Spotify", "Telegram Desktop", "AyuGram Desktop"] {
            push_unique_dir(&mut install_dirs, &mut seen_dirs, base.join(sub));
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let base = PathBuf::from(&local);
        push_unique_dir(&mut install_dirs, &mut seen_dirs, base.join("Discord"));
        push_unique_dir(&mut install_dirs, &mut seen_dirs, base.join("Programs"));
    }
    for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(pf) = std::env::var_os(env_key) {
            let base = PathBuf::from(&pf);
            push_unique_dir(
                &mut install_dirs,
                &mut seen_dirs,
                base.join("Microsoft").join("Edge").join("Application"),
            );
            push_unique_dir(
                &mut install_dirs,
                &mut seen_dirs,
                base.join("PowerShell").join("7"),
            );
            push_unique_dir(
                &mut install_dirs,
                &mut seen_dirs,
                base.join("PowerShell").join("7-preview"),
            );
        }
    }

    InstalledExeIndex {
        built_at: Instant::now(),
        exe_by_name,
        install_dirs,
    }
}

fn find_exe_in_dir_tree(dir: &Path, exe_name: &str) -> Option<PathBuf> {
    let direct = dir.join(exe_name);
    if is_usable_exe_file(&direct) {
        return Some(direct);
    }
    // Check Squirrel / Electron versioned subdirectories (`app-1.0.x`, etc.) or `app\`
    let Ok(entries) = std::fs::read_dir(dir) else {
        return None;
    };
    let mut app_subdirs: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy().to_ascii_lowercase();
            if s.starts_with("app-") || s == "app" {
                let p = e.path();
                if p.is_dir() {
                    return Some(p);
                }
            }
            None
        })
        .collect();
    app_subdirs.sort_by(|a, b| b.cmp(a));
    for sub in app_subdirs {
        let candidate = sub.join(exe_name);
        if is_usable_exe_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

impl InstalledExeIndex {
    fn find(&self, exe_name: &str) -> Option<PathBuf> {
        if !is_safe_bare_exe_name(exe_name) {
            return None;
        }
        let key = exe_name.to_ascii_lowercase();
        if let Some(p) = self.exe_by_name.get(&key) {
            if is_usable_exe_file(p) {
                return Some(p.clone());
            }
        }
        for dir in &self.install_dirs {
            let direct = dir.join(exe_name);
            if is_usable_exe_file(&direct) {
                return Some(direct);
            }
        }
        // Second pass for versioned Squirrel subdirs (`app-*`) only if direct stats missed.
        for dir in &self.install_dirs {
            if let Some(found) = find_exe_in_dir_tree(dir, exe_name) {
                return Some(found);
            }
        }
        None
    }
}

fn lookup_in_installed_index(exe_name: &str) -> Option<PathBuf> {
    let lock = INSTALLED_INDEX_CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = match lock.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let now = Instant::now();
    let stale = match guard.as_ref() {
        Some(idx) => now.duration_since(idx.built_at) >= INSTALLED_INDEX_TTL,
        None => true,
    };
    if stale {
        *guard = Some(build_installed_exe_index());
    }
    guard.as_ref().and_then(|idx| idx.find(exe_name))
}

fn find_exe_in_path(exe_name: &str) -> Option<PathBuf> {
    if !is_safe_bare_exe_name(exe_name) {
        return None;
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if is_usable_exe_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub fn resolve_exe_path(
    target: &str,
    running_by_name: &HashMap<String, PathBuf>,
) -> Option<PathBuf> {
    let trimmed = target.trim().trim_matches('"');
    if trimmed.is_empty() || trimmed.len() > 300 || trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    // Security: strictly reject UNC network paths (`\\server\share`) and Win32 device prefixes
    // so `/icon/...` requests can never trigger SMB Net-NTLMv2 authentication or hang on LAN I/O.
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return None;
    }

    if trimmed.contains('\\') || trimmed.contains('/') {
        let direct = PathBuf::from(trimmed);
        return if is_usable_exe_file(&direct) {
            Some(direct)
        } else {
            None
        };
    }

    let exe_name = Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(trimmed);
    if !is_safe_bare_exe_name(exe_name) {
        return None;
    }
    let key = exe_name.to_ascii_lowercase();

    if let Some(p) = running_by_name.get(&key) {
        if is_usable_exe_file(p) {
            return Some(p.clone());
        }
    }

    if let Some(p) = read_app_paths_key(HKEY_CURRENT_USER, exe_name, REG_SAM_FLAGS(0)) {
        return Some(p);
    }
    if let Some(p) = read_app_paths_key(HKEY_LOCAL_MACHINE, exe_name, KEY_WOW64_64KEY) {
        return Some(p);
    }
    if let Some(p) = read_app_paths_key(HKEY_LOCAL_MACHINE, exe_name, KEY_WOW64_32KEY) {
        return Some(p);
    }

    if let Some(p) = find_exe_in_path(exe_name) {
        return Some(p);
    }

    if let Some(p) = lookup_in_installed_index(exe_name) {
        return Some(p);
    }

    None
}

fn read_dib_bgra(dc: HDC, hbm: HBITMAP, width: i32, height: i32) -> Option<Vec<u8>> {
    let mut bi = BITMAPINFO::default();
    bi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
    bi.bmiHeader.biWidth = width;
    bi.bmiHeader.biHeight = -height;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB.0;

    let mut buf = vec![0u8; (width as usize) * (height as usize) * 4];
    let lines = unsafe {
        GetDIBits(
            dc,
            hbm,
            0,
            height as u32,
            Some(buf.as_mut_ptr() as *mut _),
            &mut bi,
            DIB_RGB_COLORS,
        )
    };
    if lines <= 0 {
        None
    } else {
        Some(buf)
    }
}

fn resize_or_center_rgba(src: &[u8], src_w: usize, src_h: usize) -> Vec<u8> {
    let mut dst = vec![0u8; ICON_SIZE * ICON_SIZE * 4];
    if src_w == 0 || src_h == 0 {
        return dst;
    }

    if src_w <= ICON_SIZE && src_h <= ICON_SIZE {
        let ox = (ICON_SIZE - src_w) / 2;
        let oy = (ICON_SIZE - src_h) / 2;
        for y in 0..src_h {
            for x in 0..src_w {
                let si = (y * src_w + x) * 4;
                let di = ((y + oy) * ICON_SIZE + (x + ox)) * 4;
                dst[di..di + 4].copy_from_slice(&src[si..si + 4]);
            }
        }
        return dst;
    }

    for dy in 0..ICON_SIZE {
        let fy = ((dy as f32 + 0.5) * src_h as f32 / ICON_SIZE as f32) - 0.5;
        let y0 = (fy.floor().max(0.0) as usize).min(src_h - 1);
        let y1 = (y0 + 1).min(src_h - 1);
        let wy = (fy - y0 as f32).clamp(0.0, 1.0);

        for dx in 0..ICON_SIZE {
            let fx = ((dx as f32 + 0.5) * src_w as f32 / ICON_SIZE as f32) - 0.5;
            let x0 = (fx.floor().max(0.0) as usize).min(src_w - 1);
            let x1 = (x0 + 1).min(src_w - 1);
            let wx = (fx - x0 as f32).clamp(0.0, 1.0);

            let coords = [
                (x0, y0, (1.0 - wx) * (1.0 - wy)),
                (x1, y0, wx * (1.0 - wy)),
                (x0, y1, (1.0 - wx) * wy),
                (x1, y1, wx * wy),
            ];
            let mut pr = 0.0f32;
            let mut pg = 0.0f32;
            let mut pb = 0.0f32;
            let mut pa = 0.0f32;
            for (cx, cy, w) in coords {
                let si = (cy * src_w + cx) * 4;
                let a = src[si + 3] as f32 / 255.0;
                pr += src[si] as f32 * a * w;
                pg += src[si + 1] as f32 * a * w;
                pb += src[si + 2] as f32 * a * w;
                pa += src[si + 3] as f32 * w;
            }
            let di = (dy * ICON_SIZE + dx) * 4;
            if pa > 0.5 {
                let inv_a = 255.0 / pa;
                dst[di] = (pr * inv_a).round().clamp(0.0, 255.0) as u8;
                dst[di + 1] = (pg * inv_a).round().clamp(0.0, 255.0) as u8;
                dst[di + 2] = (pb * inv_a).round().clamp(0.0, 255.0) as u8;
                dst[di + 3] = pa.round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    dst
}

pub fn extract_exe_icon_rgba(path: &Path) -> Option<Vec<u8>> {
    // Serialize Shell image-list access across async custom-protocol worker threads so
    // concurrent `/icon/*.png` requests never race inside `SHGetFileInfoW` / GDI.
    let _shell_guard = SHELL_ICON_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let _com = CoInitGuard::new();
    extract_exe_icon_rgba_with_flags(path, SHGFI_ICON | SHGFI_LARGEICON)
        .or_else(|| extract_exe_icon_rgba_with_flags(path, SHGFI_ICON | SHGFI_SMALLICON))
}

fn extract_exe_icon_rgba_with_flags(
    path: &Path,
    flags: windows::Win32::UI::Shell::SHGFI_FLAGS,
) -> Option<Vec<u8>> {
    let path_str = path.to_str()?;
    let path_wide = to_wide_null(path_str);
    let mut sfi = SHFILEINFOW::default();

    let res = unsafe {
        SHGetFileInfoW(
            PCWSTR(path_wide.as_ptr()),
            Default::default(),
            Some(&mut sfi),
            size_of::<SHFILEINFOW>() as u32,
            flags,
        )
    };
    if res == 0 || sfi.hIcon.is_invalid() {
        return None;
    }
    let _icon_guard = HiconGuard(sfi.hIcon);

    let mut ii = ICONINFO::default();
    if unsafe { GetIconInfo(sfi.hIcon, &mut ii) }.is_err() {
        return None;
    }
    let _color_guard = HbitmapGuard(ii.hbmColor);
    let _mask_guard = HbitmapGuard(ii.hbmMask);

    let has_color = !ii.hbmColor.is_invalid();
    let target_hbm = if has_color { ii.hbmColor } else { ii.hbmMask };
    if target_hbm.is_invalid() {
        return None;
    }

    let mut bmp = BITMAP::default();
    let obj_bytes = unsafe {
        GetObjectW(
            HGDIOBJ(target_hbm.0),
            size_of::<BITMAP>() as i32,
            Some(&mut bmp as *mut _ as *mut _),
        )
    };
    if obj_bytes == 0 || bmp.bmWidth <= 0 || bmp.bmHeight <= 0 {
        return None;
    }

    let w = bmp.bmWidth;
    let h = if has_color {
        bmp.bmHeight
    } else {
        (bmp.bmHeight / 2).max(1)
    };
    if w > 128 || h > 128 {
        return None;
    }

    let dc = HdcGuard(unsafe { CreateCompatibleDC(HDC::default()) });
    if dc.0.is_invalid() {
        return None;
    }

    let rgba = if has_color {
        let bgra = read_dib_bgra(dc.0, ii.hbmColor, w, h)?;
        let mut out = vec![0u8; (w as usize) * (h as usize) * 4];
        let mut any_alpha = false;
        for (idx, px) in bgra.as_chunks::<4>().0.iter().enumerate() {
            let a = px[3];
            if a != 0 {
                any_alpha = true;
            }
            let di = idx * 4;
            out[di] = px[2];
            out[di + 1] = px[1];
            out[di + 2] = px[0];
            out[di + 3] = a;
        }
        if !any_alpha {
            if let Some(mask) = if !ii.hbmMask.is_invalid() {
                read_dib_bgra(dc.0, ii.hbmMask, w, h)
            } else {
                None
            } {
                for (idx, mpx) in mask.as_chunks::<4>().0.iter().enumerate() {
                    let is_transparent = mpx[0] > 127 && mpx[1] > 127 && mpx[2] > 127;
                    out[idx * 4 + 3] = if is_transparent { 0 } else { 255 };
                }
            } else {
                for px in out.as_chunks_mut::<4>().0 {
                    if px[0] != 0 || px[1] != 0 || px[2] != 0 {
                        px[3] = 255;
                    }
                }
            }
        }
        out
    } else {
        let mask = read_dib_bgra(dc.0, ii.hbmMask, w, h)?;
        let mut out = vec![0u8; (w as usize) * (h as usize) * 4];
        for (idx, px) in mask.as_chunks::<4>().0.iter().enumerate() {
            let is_transparent = px[0] > 127;
            if !is_transparent {
                let di = idx * 4;
                out[di] = 230;
                out[di + 1] = 232;
                out[di + 2] = 236;
                out[di + 3] = 255;
            }
        }
        out
    };

    if rgba.as_chunks::<4>().0.iter().all(|px| px[3] == 0) {
        return None;
    }

    Some(resize_or_center_rgba(&rgba, w as usize, h as usize))
}

fn build_running_exe_map() -> HashMap<String, PathBuf> {
    let mut map = HashMap::new();
    if let Ok(procs) = list_running_processes() {
        for proc in procs {
            if let Some(p) = proc.exe_path {
                let pb = PathBuf::from(&p);
                if pb.is_file() {
                    map.entry(proc.exe_name.to_ascii_lowercase()).or_insert(pb);
                }
            }
        }
    }
    map
}

pub fn fetch_app_icons_batch_rgba(
    targets: Vec<String>,
    cache: &Mutex<AppIconCache>,
) -> HashMap<String, Option<Vec<u8>>> {
    let _com = CoInitGuard::new();
    let mut result = HashMap::with_capacity(targets.len());
    let mut missing = Vec::new();
    let now = Instant::now();

    {
        let guard = match cache.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        for raw in &targets {
            let key = raw.trim().trim_matches('"').to_ascii_lowercase();
            if key.is_empty() {
                result.insert(raw.clone(), None);
                continue;
            }
            if let Some(cached) = guard.get(&key) {
                if cached.rgba.is_some()
                    || now.duration_since(cached.checked_at) < NEGATIVE_CACHE_TTL
                {
                    result.insert(raw.clone(), cached.rgba.clone());
                    continue;
                }
            }
            missing.push(raw.clone());
        }
    }

    if missing.is_empty() {
        return result;
    }

    let needs_proc_map = missing.iter().any(|t| !t.contains('\\') && !t.contains('/'));
    let running_map = if needs_proc_map {
        build_running_exe_map()
    } else {
        HashMap::new()
    };

    let mut newly_resolved = Vec::with_capacity(missing.len());
    for raw in missing {
        let key = raw.trim().trim_matches('"').to_ascii_lowercase();
        let rgba = resolve_exe_path(&raw, &running_map).and_then(|p| extract_exe_icon_rgba(&p));
        result.insert(raw, rgba.clone());
        newly_resolved.push((key, rgba));
    }

    let checked_at = Instant::now();
    let mut guard = match cache.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    for (key, rgba) in newly_resolved {
        guard.insert(
            key,
            CachedIconEntry { rgba, checked_at },
        );
    }
    if guard.len() > MAX_ICON_CACHE_ENTRIES {
        let mut overflow = guard.len() - MAX_ICON_CACHE_ENTRIES;
        let mut candidates: Vec<(String, bool, Instant)> = guard
            .iter()
            .map(|(k, v)| (k.clone(), v.rgba.is_none(), v.checked_at))
            .collect();
        // Evict expired/negative entries first, then oldest entries overall.
        candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));
        for (k, _, _) in candidates {
            if overflow == 0 {
                break;
            }
            if guard.remove(&k).is_some() {
                overflow -= 1;
            }
        }
    }

    result
}

fn sd_rounded_box(px: f32, py: f32, hx: f32, hy: f32, r: f32) -> f32 {
    let dx = px.abs() - (hx - r);
    let dy = py.abs() - (hy - r);
    let ox = dx.max(0.0);
    let oy = dy.max(0.0);
    (ox * ox + oy * oy).sqrt() + dx.max(dy).min(0.0) - r
}

fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32, r: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let denom = bax * bax + bay * bay;
    let h = if denom > 0.0 {
        ((pax * bax + pay * bay) / denom).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let dx = pax - bax * h;
    let dy = pay - bay * h;
    (dx * dx + dy * dy).sqrt() - r
}

fn blend_rgba(dst: &mut [u8; 4], src: [u8; 3], cov: f32) {
    let a = cov.clamp(0.0, 1.0);
    if a <= 0.0 {
        return;
    }
    let da = dst[3] as f32 / 255.0;
    let out_a = a + da * (1.0 - a);
    if out_a <= 0.0 {
        return;
    }
    for i in 0..3 {
        let s = src[i] as f32;
        let d = dst[i] as f32;
        dst[i] = ((s * a + d * da * (1.0 - a)) / out_a)
            .round()
            .clamp(0.0, 255.0) as u8;
    }
    dst[3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
}

type Point2D = (f32, f32);
type CubicSegment = (Point2D, Point2D, Point2D, Point2D);

fn sample_head_polygon() -> Vec<Point2D> {
    let segs: [CubicSegment; 4] = [
        ((256.0, 168.0), (334.0, 168.0), (386.0, 210.0), (386.0, 274.0)),
        ((386.0, 274.0), (386.0, 330.0), (336.0, 360.0), (256.0, 360.0)),
        ((256.0, 360.0), (176.0, 360.0), (126.0, 330.0), (126.0, 274.0)),
        ((126.0, 274.0), (126.0, 210.0), (178.0, 168.0), (256.0, 168.0)),
    ];
    let steps = 8usize;
    let mut pts = Vec::with_capacity(segs.len() * steps);
    for &(p0, p1, p2, p3) in &segs {
        for s in 0..steps {
            let t = s as f32 / steps as f32;
            let u = 1.0 - t;
            let u2 = u * u;
            let t2 = t * t;
            let x = u2 * u * p0.0 + 3.0 * u2 * t * p1.0 + 3.0 * u * t2 * p2.0 + t2 * t * p3.0;
            let y = u2 * u * p0.1 + 3.0 * u2 * t * p1.1 + 3.0 * u * t2 * p2.1 + t2 * t * p3.1;
            pts.push((x, y));
        }
    }
    pts
}

fn sd_polygon(px: f32, py: f32, poly: &[(f32, f32)]) -> f32 {
    let mut d = f32::MAX;
    let mut inside = false;
    let n = poly.len();
    for i in 0..n {
        let a = poly[i];
        let b = poly[(i + 1) % n];
        let ex = b.0 - a.0;
        let ey = b.1 - a.1;
        let wx = px - a.0;
        let wy = py - a.1;
        let denom = ex * ex + ey * ey;
        let proj = if denom > 0.0 {
            ((wx * ex + wy * ey) / denom).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let dx = wx - ex * proj;
        let dy = wy - ey * proj;
        d = d.min(dx * dx + dy * dy);

        let cond_a = a.1 > py;
        let cond_b = b.1 > py;
        if cond_a != cond_b {
            let x_cross = a.0 + (py - a.1) * ex / (b.1 - a.1);
            if px < x_cross {
                inside = !inside;
            }
        }
    }
    let dist = d.sqrt();
    if inside {
        -dist
    } else {
        dist
    }
}

pub fn render_ambi_tray_rgba(waking: bool, gill_rgb: [u8; 3]) -> Vec<u8> {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    let scale = 512.0 / size as f32;
    let aa = scale * 0.9;
    let head_poly = sample_head_polygon();

    let gills: [(f32, f32, f32, f32); 6] = [
        (156.0, 212.0, 108.0, 164.0),
        (144.0, 260.0, 84.0, 244.0),
        (152.0, 304.0, 102.0, 318.0),
        (356.0, 212.0, 404.0, 164.0),
        (368.0, 260.0, 428.0, 244.0),
        (360.0, 304.0, 410.0, 318.0),
    ];
    let head_rgb: [u8; 3] = if waking {
        [230, 232, 236]
    } else {
        [200, 204, 212]
    };
    let bg_rgb: [u8; 3] = [30, 30, 36];
    let border_rgb: [u8; 3] = [46, 46, 54];
    let eye_rgb: [u8; 3] = [24, 24, 28];

    for py in 0..size {
        for px in 0..size {
            let x = (px as f32 + 0.5) * scale;
            let y = (py as f32 + 0.5) * scale;
            let mut pixel = [0u8; 4];

            let d_bg = sd_rounded_box(x - 256.0, y - 256.0, 240.0, 240.0, 108.0);
            let bg_cov = (0.5 - d_bg / aa).clamp(0.0, 1.0);
            if bg_cov > 0.0 {
                let border_mix = ((-d_bg) / 14.0).clamp(0.0, 1.0);
                let col = [
                    (border_rgb[0] as f32 * (1.0 - border_mix) + bg_rgb[0] as f32 * border_mix)
                        as u8,
                    (border_rgb[1] as f32 * (1.0 - border_mix) + bg_rgb[1] as f32 * border_mix)
                        as u8,
                    (border_rgb[2] as f32 * (1.0 - border_mix) + bg_rgb[2] as f32 * border_mix)
                        as u8,
                ];
                blend_rgba(&mut pixel, col, bg_cov);
            }

            let mut d_gill = f32::MAX;
            for &(ax, ay, bx, by) in &gills {
                d_gill = d_gill.min(sd_segment(x, y, ax, ay, bx, by, 23.0));
            }
            blend_rgba(&mut pixel, gill_rgb, 0.5 - d_gill / aa);

            let d_head = sd_polygon(x, y, &head_poly);
            blend_rgba(&mut pixel, head_rgb, 0.5 - d_head / aa);

            let d_eyes = if waking {
                let d_l = ((x - 188.0).powi(2) + (y - 272.0).powi(2)).sqrt() - 18.5;
                let d_r = ((x - 324.0).powi(2) + (y - 272.0).powi(2)).sqrt() - 18.5;
                d_l.min(d_r)
            } else {
                let d_l = sd_segment(x, y, 168.0, 272.0, 208.0, 272.0, 7.0);
                let d_r = sd_segment(x, y, 304.0, 272.0, 344.0, 272.0, 7.0);
                d_l.min(d_r)
            };
            blend_rgba(&mut pixel, eye_rgb, 0.5 - d_eyes / aa);

            let off = (py * size + px) * 4;
            rgba[off..off + 4].copy_from_slice(&pixel);
        }
    }

    rgba
}

pub fn get_app_icon_png(exe_name: &str, cache: &Mutex<AppIconCache>) -> Option<Vec<u8>> {
    let key = exe_name.trim().trim_matches('"').to_ascii_lowercase();
    if key.is_empty() || !key.ends_with(".exe") {
        return None;
    }
    let map = fetch_app_icons_batch_rgba(vec![key.clone()], cache);
    let rgba = map.get(&key)?.as_ref()?;
    let mut out = Vec::with_capacity(2048);
    {
        let mut encoder = png::Encoder::new(&mut out, ICON_SIZE as u32, ICON_SIZE as u32);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(rgba).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_registry_exe_value_strips_quotes_args_and_icon_index() {
        assert_eq!(
            clean_registry_exe_value(r#""C:\Program Files\qBittorrent\qbittorrent.exe",0"#).as_deref(),
            Some(r"C:\Program Files\qBittorrent\qbittorrent.exe")
        );
        assert_eq!(
            clean_registry_exe_value(
                r"C:\Users\User\AppData\Local\Programs\FastSubs Code\FastSubs Code.exe,0"
            )
            .as_deref(),
            Some(r"C:\Users\User\AppData\Local\Programs\FastSubs Code\FastSubs Code.exe")
        );
        assert_eq!(
            clean_registry_exe_value(r"C:\Tools\My.exeFolder\App.exe --minimized").as_deref(),
            Some(r"C:\Tools\My.exeFolder\App.exe")
        );
        assert_eq!(clean_registry_exe_value("   "), None);
    }

    #[test]
    fn rejects_unc_and_traversal_targets() {
        let empty = HashMap::new();
        assert_eq!(resolve_exe_path(r"\\fileserver\share\app.exe", &empty), None);
        assert_eq!(resolve_exe_path("//fileserver/share/app.exe", &empty), None);
        assert_eq!(resolve_exe_path(r"..\cmd.exe", &empty), None);
        assert!(!is_safe_bare_exe_name("foo/bar.exe"));
        assert!(!is_safe_bare_exe_name("foo..exe"));
        assert!(is_safe_bare_exe_name("WindowsTerminal.exe"));
    }

    #[test]
    fn zero_byte_alias_is_ignored_and_squirrel_app_subdir_is_resolved() {
        let temp_root =
            std::env::temp_dir().join(format!("ambi_icon_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_root);
        let squirrel_old = temp_root.join("app-1.0.9001");
        let squirrel_new = temp_root.join("app-1.0.9002");
        std::fs::create_dir_all(&squirrel_old).unwrap();
        std::fs::create_dir_all(&squirrel_new).unwrap();

        let alias_zero = temp_root.join("wt.exe");
        std::fs::write(&alias_zero, b"").unwrap();
        assert!(!is_usable_exe_file(&alias_zero));

        let old_exe = squirrel_old.join("Discord.exe");
        let new_exe = squirrel_new.join("Discord.exe");
        std::fs::write(&old_exe, b"MZ").unwrap();
        std::fs::write(&new_exe, b"MZ").unwrap();

        let found = find_exe_in_dir_tree(&temp_root, "Discord.exe");
        assert_eq!(found, Some(new_exe));

        let _ = std::fs::remove_dir_all(&temp_root);
    }

    #[test]
    fn resolves_and_extracts_png_icons_for_system_and_present_apps() {
        let cache = Mutex::new(AppIconCache::new());

        for sys_exe in ["cmd.exe", "powershell.exe"] {
            let png = get_app_icon_png(sys_exe, &cache)
                .unwrap_or_else(|| panic!("expected PNG icon for {sys_exe}"));
            assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        }

        // If Spotify or Windows Terminal exist in the test environment, verify end-to-end resolution + PNG extraction.
        let index = build_installed_exe_index();
        for optional_exe in [
            "Spotify.exe",
            "WindowsTerminal.exe",
            "Telegram.exe",
            "chrome.exe",
            "Antigravity.exe",
        ] {
            if let Some(resolved) = resolve_exe_path(optional_exe, &HashMap::new()) {
                assert!(is_usable_exe_file(&resolved));
                let png = get_app_icon_png(optional_exe, &cache)
                    .unwrap_or_else(|| panic!("resolved {resolved:?} for {optional_exe} but icon extraction returned None"));
                assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
                eprintln!("[test] {optional_exe} -> {resolved:?} (PNG {} bytes)", png.len());
            } else {
                eprintln!(
                    "[test] {optional_exe} not installed (index entries={}, dirs={})",
                    index.exe_by_name.len(),
                    index.install_dirs.len()
                );
            }
        }
    }

    #[test]
    fn concurrent_icon_extraction_succeeds_for_multiple_apps() {
        let cache = std::sync::Arc::new(Mutex::new(AppIconCache::new()));
        let mut handles = Vec::new();
        for target in [
            "cmd.exe",
            "powershell.exe",
            "Antigravity.exe",
            "language_server.exe",
            "cmd.exe",
            "powershell.exe",
            "Antigravity.exe",
            "language_server.exe",
        ] {
            let c = std::sync::Arc::clone(&cache);
            handles.push(std::thread::spawn(move || {
                let png = get_app_icon_png(target, &c);
                (target, png)
            }));
        }
        for h in handles {
            let (target, png) = h.join().expect("icon worker panicked");
            if matches!(target, "cmd.exe" | "powershell.exe") {
                let bytes = png.unwrap_or_else(|| panic!("expected PNG for {target}"));
                assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
            }
        }
    }
}
