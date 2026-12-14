use rf_vpn_core::app_rules::list_running_processes;
use std::collections::HashMap;
use std::ffi::OsString;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
};
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    KEY_READ, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

pub const ICON_SIZE: usize = 24;
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(20);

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
    } else if let Some(idx) = trimmed.to_ascii_lowercase().find(".exe") {
        trimmed[..idx + 4].trim()
    } else {
        trimmed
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

fn read_app_paths_key(root: HKEY, exe_name: &str, wow64_flag: bool) -> Option<PathBuf> {
    let subkey = to_wide_null(&format!(
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{exe_name}"
    ));
    let mut sam = KEY_READ;
    if wow64_flag {
        sam |= KEY_WOW64_64KEY;
    }
    let mut hkey = HKEY::default();
    let status = unsafe { RegOpenKeyExW(root, PCWSTR(subkey.as_ptr()), 0, sam, &mut hkey) };
    if status != ERROR_SUCCESS {
        return None;
    }
    let _guard = RegKeyGuard(hkey);

    let mut reg_type = REG_VALUE_TYPE::default();
    let mut cb_data: u32 = 0;
    let empty_name = [0u16];
    let q1 = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(empty_name.as_ptr()),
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
            PCWSTR(empty_name.as_ptr()),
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
    let cleaned = clean_registry_exe_value(&expanded)?;
    let p = PathBuf::from(&cleaned);
    if p.is_file() {
        Some(p)
    } else {
        None
    }
}

fn find_exe_in_path(exe_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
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
        let mut comps = direct.components();
        let is_local_drive = matches!(
            comps.next(),
            Some(std::path::Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_))
        ) && matches!(comps.next(), Some(std::path::Component::RootDir));
        if !is_local_drive {
            return None;
        }
        return if direct.is_file() { Some(direct) } else { None };
    }

    let exe_name = Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(trimmed);
    let key = exe_name.to_ascii_lowercase();

    if let Some(p) = running_by_name.get(&key) {
        if p.is_file() {
            return Some(p.clone());
        }
    }

    if let Some(p) = read_app_paths_key(HKEY_CURRENT_USER, exe_name, false) {
        return Some(p);
    }
    if let Some(p) = read_app_paths_key(HKEY_LOCAL_MACHINE, exe_name, true) {
        return Some(p);
    }
    if let Some(p) = read_app_paths_key(HKEY_LOCAL_MACHINE, exe_name, false) {
        return Some(p);
    }

    if let Some(p) = find_exe_in_path(exe_name) {
        return Some(p);
    }

    if exe_name.eq_ignore_ascii_case("telegram.exe") {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let tg_path = PathBuf::from(appdata)
                .join("Telegram Desktop")
                .join("Telegram.exe");
            if tg_path.is_file() {
                return Some(tg_path);
            }
        }
    }

    if exe_name.eq_ignore_ascii_case("msedge.exe") {
        for env_key in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(pf) = std::env::var_os(env_key) {
                let edge_path = PathBuf::from(pf)
                    .join("Microsoft")
                    .join("Edge")
                    .join("Application")
                    .join("msedge.exe");
                if edge_path.is_file() {
                    return Some(edge_path);
                }
            }
        }
    }

    if exe_name.eq_ignore_ascii_case("pwsh.exe") {
        for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(pf) = std::env::var_os(env_key) {
                for sub in ["7", "7-preview"] {
                    let pwsh_path = PathBuf::from(&pf)
                        .join("PowerShell")
                        .join(sub)
                        .join("pwsh.exe");
                    if pwsh_path.is_file() {
                        return Some(pwsh_path);
                    }
                }
            }
        }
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
    let path_str = path.to_str()?;
    let path_wide = to_wide_null(path_str);
    let mut sfi = SHFILEINFOW::default();

    let res = unsafe {
        SHGetFileInfoW(
            PCWSTR(path_wide.as_ptr()),
            Default::default(),
            Some(&mut sfi),
            size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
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
    if key.is_empty() {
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
