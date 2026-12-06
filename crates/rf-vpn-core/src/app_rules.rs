use crate::models::{AppMatchKind, AppRuleEntry, AppState, RoutePolicy};
use crate::singbox_gen::random_hex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningProcessInfo {
    pub exe_name: String,
    pub display_name: String,
    pub exe_path: Option<String>,
    pub pid: u32,
    pub instance_count: usize,
    pub is_system: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppPresetId {
    Browsers,
    Messengers,
    Terminals,
    Games,
    Torrents,
}

const KNOWN_SYSTEM_BINARIES: &[&str] = &[
    "system",
    "registry",
    "memory compression",
    "secure system",
    "idle",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "winlogon.exe",
    "dwm.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "searchhost.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "spoolsv.exe",
    "audiodg.exe",
    "wudfhost.exe",
    "dashost.exe",
    "dllhost.exe",
    "conhost.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "smartscreen.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "wmiprvse.exe",
    "sppsvc.exe",
    "wlms.exe",
    "lockapp.exe",
    "applicationframehost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "textinputhost.exe",
    "widgetservice.exe",
    "widgets.exe",
    "backgroundtaskhost.exe",
    "usermgr.exe",
    "aggregatorhost.exe",
    "systemsettings.exe",
    "explorer.exe",
    "taskmgr.exe",
    "rf-vpn.exe",
    "ambi.exe",
    "rf-vpn-runner.exe",
    "sing-box.exe",
    "xray.exe",
];

const USER_TOOL_SYSTEM32_WHITELIST: &[&str] = &["cmd.exe", "powershell.exe", "pwsh.exe", "wt.exe"];

fn utf16_z_to_string(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end]).trim().to_string()
}

fn query_process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let guard = OwnedHandle(raw);
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        QueryFullProcessImageNameW(guard.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
            .ok()?;
        let s = String::from_utf16_lossy(&buf[..len as usize]).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

pub fn friendly_exe_display_name(exe_name: &str) -> String {
    match exe_name.to_ascii_lowercase().as_str() {
        "chrome.exe" => "Google Chrome".to_string(),
        "msedge.exe" => "Microsoft Edge".to_string(),
        "firefox.exe" => "Mozilla Firefox".to_string(),
        "opera.exe" => "Opera".to_string(),
        "brave.exe" => "Brave Browser".to_string(),
        "vivaldi.exe" => "Vivaldi".to_string(),
        "telegram.exe" => "Telegram Desktop".to_string(),
        "ayugram.exe" => "AyuGram Desktop".to_string(),
        "discord.exe" => "Discord".to_string(),
        "steam.exe" => "Steam".to_string(),
        "steamwebhelper.exe" => "Steam WebHelper".to_string(),
        "cs2.exe" => "Counter-Strike 2".to_string(),
        "faceitclient.exe" => "FACEIT Client".to_string(),
        "qbittorrent.exe" => "qBittorrent".to_string(),
        "utorrent.exe" => "uTorrent".to_string(),
        "code.exe" => "VS Code".to_string(),
        "antigravity.exe" => "Antigravity".to_string(),
        "obsidian.exe" => "Obsidian".to_string(),
        "cmd.exe" => "CMD".to_string(),
        "powershell.exe" => "Windows PowerShell".to_string(),
        "pwsh.exe" => "PowerShell 7+".to_string(),
        "windowsterminal.exe" => "Windows Terminal".to_string(),
        "conhost.exe" => "Conhost".to_string(),
        _ => {
            let stem = exe_name
                .strip_suffix(".exe")
                .or_else(|| exe_name.strip_suffix(".EXE"))
                .unwrap_or(exe_name);
            let mut chars = stem.chars();
            match chars.next() {
                Some(first) if first.is_ascii_lowercase() => {
                    format!("{}{}", first.to_ascii_uppercase(), chars.as_str())
                }
                _ => stem.to_string(),
            }
        }
    }
}

pub fn is_system_process(exe_name: &str, exe_path: Option<&str>) -> bool {
    let lower = exe_name.to_ascii_lowercase();
    if USER_TOOL_SYSTEM32_WHITELIST.contains(&lower.as_str()) {
        return false;
    }
    if KNOWN_SYSTEM_BINARIES.contains(&lower.as_str()) {
        return true;
    }
    if let Some(p) = exe_path {
        let lp = p.to_ascii_lowercase().replace('/', "\\");
        if lp.contains("\\windows\\system32\\")
            || lp.contains("\\windows\\syswow64\\")
            || lp.contains("\\windows\\winsxs\\")
            || lp.contains("\\windows\\servicing\\")
            || lp.contains("\\windows\\systemapps\\")
            || lp.contains("\\windows\\immersivecontrolpanel\\")
            || lp.contains("\\program files\\windows defender\\")
        {
            return true;
        }
    }
    false
}

/// Enumerates running Windows processes via Toolhelp32 + QueryFullProcessImageNameW,
/// deduplicating identical `.exe` names and flagging Windows system noise.
pub fn list_running_processes() -> Result<Vec<RunningProcessInfo>, String> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|e| format!("Не удалось получить список процессов Windows: {e}"))?;
    let _snap_guard = OwnedHandle(snap);

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    let mut by_key: HashMap<String, RunningProcessInfo> = HashMap::new();
    let mut ok = unsafe { Process32FirstW(snap, &mut entry).is_ok() };
    while ok {
        let pid = entry.th32ProcessID;
        if pid != 0 {
            let exe_name = utf16_z_to_string(&entry.szExeFile);
            if !exe_name.is_empty() {
                let key = exe_name.to_ascii_lowercase();
                let exe_path = query_process_image_path(pid);
                if let Some(existing) = by_key.get_mut(&key) {
                    existing.instance_count += 1;
                    if existing.exe_path.is_none() && exe_path.is_some() {
                        existing.exe_path = exe_path;
                        existing.is_system =
                            is_system_process(&existing.exe_name, existing.exe_path.as_deref());
                    }
                } else {
                    let is_sys = is_system_process(&exe_name, exe_path.as_deref());
                    by_key.insert(
                        key,
                        RunningProcessInfo {
                            display_name: friendly_exe_display_name(&exe_name),
                            exe_name,
                            exe_path,
                            pid,
                            instance_count: 1,
                            is_system: is_sys,
                        },
                    );
                }
            }
        }
        ok = unsafe { Process32NextW(snap, &mut entry).is_ok() };
    }

    let mut list: Vec<RunningProcessInfo> = by_key.into_values().collect();
    list.sort_by(|a, b| {
        a.is_system
            .cmp(&b.is_system)
            .then_with(|| a.display_name.to_ascii_lowercase().cmp(&b.display_name.to_ascii_lowercase()))
            .then_with(|| a.exe_name.to_ascii_lowercase().cmp(&b.exe_name.to_ascii_lowercase()))
    });
    Ok(list)
}

fn escape_re2_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for ch in s.chars() {
        match ch {
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Converts a chosen Windows application folder into a safe Go RE2 `process_path_regex`
/// for `sing-box`, rejecting bare drive roots like `C:\`.
pub fn build_folder_regex_from_str(raw_dir: &str) -> Result<(String, String), String> {
    let cleaned = raw_dir
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string();

    if cleaned.is_empty() {
        return Err("Укажите папку программы".to_string());
    }

    let is_drive_only =
        cleaned.len() == 2 && cleaned.as_bytes()[0].is_ascii_alphabetic() && cleaned.as_bytes()[1] == b':';
    if is_drive_only || cleaned.starts_with(r"\\") && cleaned.matches('\\').count() < 3 {
        return Err(
            "Нельзя выбрать корневой диск целиком — выберите конкретную папку программы".to_string(),
        );
    }

    let label = Path::new(&cleaned)
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cleaned.clone());

    let escaped = escape_re2_literal(&cleaned);
    let regex = format!(r"(?i)^{}\\.*\.exe$", escaped);
    Ok((label, regex))
}

/// Normalizes a `.exe` file path or binary filename into `(display_label, exe_filename)`.
pub fn normalize_exe_input(raw_exe: &str, custom_label: Option<&str>) -> Result<(String, String), String> {
    let trimmed = raw_exe.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err("Выберите исполняемый файл .exe".to_string());
    }
    let normalized = trimmed.replace('/', "\\");
    let exe_name = normalized
        .rsplit('\\')
        .next()
        .unwrap_or(&normalized)
        .trim()
        .to_string();
    if exe_name.is_empty() || !exe_name.to_ascii_lowercase().ends_with(".exe") {
        return Err("Нужен исполняемый файл с расширением .exe".to_string());
    }
    let label = custom_label
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| friendly_exe_display_name(&exe_name));
    Ok((label, exe_name))
}

pub fn preset_entries(preset: AppPresetId) -> Vec<(String, AppMatchKind, String)> {
    match preset {
        AppPresetId::Browsers => vec![
            ("Google Chrome".into(), AppMatchKind::ProcessName, "chrome.exe".into()),
            ("Microsoft Edge".into(), AppMatchKind::ProcessName, "msedge.exe".into()),
            ("Mozilla Firefox".into(), AppMatchKind::ProcessName, "firefox.exe".into()),
            ("Opera".into(), AppMatchKind::ProcessName, "opera.exe".into()),
            ("Brave Browser".into(), AppMatchKind::ProcessName, "brave.exe".into()),
            ("Vivaldi".into(), AppMatchKind::ProcessName, "vivaldi.exe".into()),
        ],
        AppPresetId::Messengers => vec![
            ("Telegram Desktop".into(), AppMatchKind::ProcessName, "Telegram.exe".into()),
            (
                "Discord (папка приложения)".into(),
                AppMatchKind::ProcessPathRegex,
                r"(?i).*\\discord\\.*\.exe$".into(),
            ),
        ],
        AppPresetId::Terminals => vec![
            ("CMD".into(), AppMatchKind::ProcessName, "cmd.exe".into()),
            ("Conhost".into(), AppMatchKind::ProcessName, "conhost.exe".into()),
            ("Windows PowerShell".into(), AppMatchKind::ProcessName, "powershell.exe".into()),
            ("PowerShell 7+".into(), AppMatchKind::ProcessName, "pwsh.exe".into()),
            ("Windows Terminal".into(), AppMatchKind::ProcessName, "WindowsTerminal.exe".into()),
        ],
        AppPresetId::Games => vec![
            (
                "Steam (клиент и загрузки)".into(),
                AppMatchKind::ProcessPathRegex,
                r"(?i).*\\steam\\.*\.exe$".into(),
            ),
            ("Counter-Strike 2".into(), AppMatchKind::ProcessName, "cs2.exe".into()),
            (
                "FACEIT Client / AC".into(),
                AppMatchKind::ProcessName,
                "faceitclient.exe".into(),
            ),
        ],
        AppPresetId::Torrents => vec![
            ("qBittorrent".into(), AppMatchKind::ProcessName, "qbittorrent.exe".into()),
            ("uTorrent".into(), AppMatchKind::ProcessName, "utorrent.exe".into()),
            ("Transmission".into(), AppMatchKind::ProcessName, "transmission-qt.exe".into()),
        ],
    }
}

pub fn upsert_app_rule(
    list: &mut Vec<AppRuleEntry>,
    label: String,
    kind: AppMatchKind,
    pattern: String,
) -> bool {
    let norm_pat = pattern.trim().to_ascii_lowercase();
    if let Some(existing) = list
        .iter_mut()
        .find(|r| r.kind == kind && r.pattern.trim().to_ascii_lowercase() == norm_pat)
    {
        if !existing.enabled {
            existing.enabled = true;
            return true;
        }
        return false;
    }

    list.push(AppRuleEntry {
        id: format!("app-{}", random_hex(4)),
        label,
        kind,
        pattern,
        enabled: true,
    });
    true
}

pub fn active_apps_list_mut(state: &mut AppState) -> &mut Vec<AppRuleEntry> {
    match state.route_policy {
        RoutePolicy::VariantA => &mut state.variant_a_apps,
        RoutePolicy::VariantB => &mut state.variant_b_excluded_apps,
    }
}

pub fn active_apps_list(state: &AppState) -> &[AppRuleEntry] {
    match state.route_policy {
        RoutePolicy::VariantA => &state.variant_a_apps,
        RoutePolicy::VariantB => &state.variant_b_excluded_apps,
    }
}

/// Computes a deterministic hash of active TUN app routing rules so the UI can detect
/// whether edited rules diverge from the running TUN runner without UAC spam per click.
pub fn compute_app_rules_hash(state: &AppState) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x100000001b3);
    };

    feed(match state.route_policy {
        RoutePolicy::VariantA => b"variant_a",
        RoutePolicy::VariantB => b"variant_b",
    });

    for entry in active_apps_list(state) {
        if !entry.enabled {
            continue;
        }
        feed(match entry.kind {
            AppMatchKind::ProcessName => b"process_name",
            AppMatchKind::ProcessPathRegex => b"process_path_regex",
        });
        feed(entry.pattern.trim().to_ascii_lowercase().as_bytes());
    }

    format!("{h:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_folder_to_valid_escaped_re2_and_rejects_drive_root() {
        assert!(build_folder_regex_from_str(r"C:\").is_err());
        assert!(build_folder_regex_from_str("C:").is_err());

        let (label, regex) = build_folder_regex_from_str(
            r"C:\Program Files (x86)\Test.App [Beta]\bin\",
        )
        .expect("folder path should convert");
        assert_eq!(label, "bin");
        assert_eq!(
            regex,
            r"(?i)^C:\\Program Files \(x86\)\\Test\.App \[Beta\]\\bin\\.*\.exe$"
        );
    }

    #[test]
    fn normalizes_exe_and_deduplicates_presets() {
        let (label, exe) = normalize_exe_input(r"C:\Program Files\App\Discord.exe", None).unwrap();
        assert_eq!(exe, "Discord.exe");
        assert_eq!(label, "Discord");
        assert!(normalize_exe_input(r"C:\Windows\notepad.txt", None).is_err());

        let mut list = crate::store::default_variant_a_apps();
        assert!(list.is_empty());
        let mut msg_added = 0;
        for (l, k, p) in preset_entries(AppPresetId::Messengers) {
            if upsert_app_rule(&mut list, l, k, p) {
                msg_added += 1;
            }
        }
        assert_eq!(msg_added, 2);
        assert_eq!(list.len(), 2);

        let mut msg_again = 0;
        for (l, k, p) in preset_entries(AppPresetId::Messengers) {
            if upsert_app_rule(&mut list, l, k, p) {
                msg_again += 1;
            }
        }
        assert_eq!(msg_again, 0);
        assert_eq!(list.len(), 2);

        // Torrents preset should add 3 rules once and then be idempotent
        let mut added = 0;
        for (l, k, p) in preset_entries(AppPresetId::Torrents) {
            if upsert_app_rule(&mut list, l, k, p) {
                added += 1;
            }
        }
        assert_eq!(added, 3);
        let mut added_again = 0;
        for (l, k, p) in preset_entries(AppPresetId::Torrents) {
            if upsert_app_rule(&mut list, l, k, p) {
                added_again += 1;
            }
        }
        assert_eq!(added_again, 0);
    }

    #[test]
    fn app_rules_hash_tracks_enabled_changes_only() {
        let mut st = AppState::default();
        let h1 = compute_app_rules_hash(&st);

        // Adding a disabled rule does not affect active TUN filter
        st.variant_a_apps.push(AppRuleEntry {
            id: "x1".into(),
            label: "Disabled".into(),
            kind: AppMatchKind::ProcessName,
            pattern: "foo.exe".into(),
            enabled: false,
        });
        assert_eq!(compute_app_rules_hash(&st), h1);

        // Enabling it changes the hash; disabling reverts back
        st.variant_a_apps.last_mut().unwrap().enabled = true;
        let h2 = compute_app_rules_hash(&st);
        assert_ne!(h1, h2);
        st.variant_a_apps.last_mut().unwrap().enabled = false;
        assert_eq!(compute_app_rules_hash(&st), h1);
    }

    #[test]
    fn systemapps_and_controlpanel_processes_are_marked_system() {
        assert!(is_system_process(
            "AppActions.exe",
            Some(r"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\AppActions.exe")
        ));
        assert!(is_system_process(
            "SystemSettings.exe",
            Some(r"C:\Windows\ImmersiveControlPanel\SystemSettings.exe")
        ));
        assert!(!is_system_process(
            "MyApp.exe",
            Some(r"C:\Users\User\AppData\Local\Programs\App\MyApp.exe")
        ));
    }

    #[test]
    fn enumerates_current_windows_processes() {
        let procs = list_running_processes().expect("process snapshot should succeed");
        assert!(!procs.is_empty());
        let has_svchost = procs.iter().any(|p| p.exe_name.eq_ignore_ascii_case("svchost.exe"));
        assert!(has_svchost);
        let svchost_count = procs
            .iter()
            .filter(|p| p.exe_name.eq_ignore_ascii_case("svchost.exe"))
            .count();
        assert_eq!(svchost_count, 1, "identical exe names must deduplicate");
    }
}
