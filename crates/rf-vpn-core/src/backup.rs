use crate::models::{
    AppMatchKind, AppMode, AppRuleEntry, AppState, RoleOverride, RoutePolicy, SubscriptionEntry,
    TrafficScenario, TunStack,
};
use crate::paths::Paths;
use crate::store::{
    atomic_write_with_retry, normalize_domain, read_user_rule_domains_split, save_state,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

pub const BACKUP_FORMAT: &str = "ambi-backup-v1";
pub const BACKUP_VERSION: u32 = 1;
const MAX_BACKUP_APPS: usize = 500;
const MAX_BACKUP_DOMAINS_PER_LIST: usize = 2000;
const MAX_BACKUP_OVERRIDES: usize = 2000;
const MAX_BACKUP_SUBS: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSettings {
    pub mode: AppMode,
    #[serde(default)]
    pub local_proxy_only: bool,
    pub stack: TunStack,
    pub route_policy: RoutePolicy,
    pub direct_dns: String,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default)]
    pub auto_connect_on_launch: bool,
    #[serde(default = "default_true")]
    pub auto_update_subscriptions: bool,
    #[serde(default = "default_interval")]
    pub sub_update_interval_hours: u32,
    #[serde(default)]
    pub active_scenario: TrafficScenario,
    #[serde(default)]
    pub tun_mtu: Option<u16>,
    #[serde(default)]
    pub force_tls_fragment: bool,
}

fn default_true() -> bool {
    true
}

fn default_interval() -> u32 {
    24
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackupDomainRules {
    #[serde(default)]
    pub direct: Vec<String>,
    #[serde(default)]
    pub direct_exact: Vec<String>,
    #[serde(default)]
    pub eu: Vec<String>,
    #[serde(default)]
    pub eu_exact: Vec<String>,
    #[serde(default)]
    pub us: Vec<String>,
    #[serde(default)]
    pub us_exact: Vec<String>,
    #[serde(default)]
    pub block: Vec<String>,
    #[serde(default)]
    pub block_exact: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmbiBackupV1 {
    pub format: String,
    pub version: u32,
    pub exported_at: u64,
    #[serde(default)]
    pub includes_subscriptions: bool,
    pub settings: BackupSettings,
    #[serde(default)]
    pub role_overrides: HashMap<String, RoleOverride>,
    #[serde(default)]
    pub variant_a_apps: Vec<AppRuleEntry>,
    #[serde(default)]
    pub variant_b_excluded_apps: Vec<AppRuleEntry>,
    #[serde(default)]
    pub has_android_packages: bool,
    #[serde(default)]
    pub android_selected_packages: Vec<String>,
    #[serde(default)]
    pub android_excluded_packages: Vec<String>,
    #[serde(default)]
    pub domain_rules: BackupDomainRules,
    #[serde(default)]
    pub subscriptions: Vec<SubscriptionEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupImportSummary {
    pub apps_count: usize,
    pub domains_count: usize,
    pub overrides_count: usize,
    pub subscriptions_imported: usize,
}

pub fn build_backup(
    paths: &Paths,
    state: &AppState,
    include_subscriptions: bool,
) -> Result<AmbiBackupV1, String> {
    let (direct, direct_exact) = read_user_rule_domains_split(paths, "direct")?;
    let (eu, eu_exact) = read_user_rule_domains_split(paths, "eu")?;
    let (us, us_exact) = read_user_rule_domains_split(paths, "us")?;
    let (block, block_exact) = read_user_rule_domains_split(paths, "block")?;
    let domain_rules = BackupDomainRules {
        direct,
        direct_exact,
        eu,
        eu_exact,
        us,
        us_exact,
        block,
        block_exact,
    };
    let exported_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    Ok(AmbiBackupV1 {
        format: BACKUP_FORMAT.to_string(),
        version: BACKUP_VERSION,
        exported_at,
        includes_subscriptions: include_subscriptions,
        settings: BackupSettings {
            mode: state.mode,
            local_proxy_only: state.local_proxy_only,
            stack: state.stack,
            route_policy: state.route_policy,
            direct_dns: state.direct_dns.clone(),
            minimize_to_tray: state.minimize_to_tray,
            auto_connect_on_launch: state.auto_connect_on_launch,
            auto_update_subscriptions: state.auto_update_subscriptions,
            sub_update_interval_hours: state.sub_update_interval_hours.clamp(1, 168),
            active_scenario: state.active_scenario,
            tun_mtu: state.tun_mtu,
            force_tls_fragment: state.force_tls_fragment,
        },
        role_overrides: state.role_overrides.clone(),
        variant_a_apps: state.variant_a_apps.clone(),
        variant_b_excluded_apps: state.variant_b_excluded_apps.clone(),
        has_android_packages: cfg!(target_os = "android")
            || !state.android_selected_packages.is_empty()
            || !state.android_excluded_packages.is_empty(),
        android_selected_packages: state.android_selected_packages.clone(),
        android_excluded_packages: state.android_excluded_packages.clone(),
        domain_rules,
        subscriptions: if include_subscriptions {
            state.subscriptions.clone()
        } else {
            Vec::new()
        },
    })
}

fn validate_ipv4_dns(raw: &str) -> Result<String, String> {
    let ip: std::net::Ipv4Addr = raw
        .trim()
        .parse()
        .map_err(|_| "В резервной копии указан некорректный direct_dns".to_string())?;
    if !crate::http_safe::is_public_routable_ipv4(ip) {
        return Err("В резервной копии указан непубличный direct_dns".to_string());
    }
    Ok(ip.to_string())
}

fn validate_tun_mtu(mtu: Option<u16>) -> Result<Option<u16>, String> {
    match mtu {
        None => Ok(None),
        Some(v) if (1280..=1500).contains(&v) => Ok(Some(v)),
        Some(v) => Err(format!(
            "В резервной копии указан некорректный tun_mtu ({v}): ожидается 1280–1500"
        )),
    }
}

fn validate_process_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let has_invalid_chars = trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '\\' | '/' | '*' | '?' | '<' | '>' | '|' | ':' | '"'));
    if trimmed.is_empty()
        || trimmed.len() > 128
        || has_invalid_chars
        || trimmed.len() <= 4
        || !trimmed.to_ascii_lowercase().ends_with(".exe")
    {
        return Err(format!(
            "Некорректное имя процесса в резервной копии: {trimmed}"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_android_package(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 || !trimmed.contains('.') {
        return Err(format!(
            "Некорректное имя Android-пакета в резервной копии: {trimmed}"
        ));
    }
    for (idx, seg) in trimmed.split('.').enumerate() {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return Err(format!(
                "Некорректное имя Android-пакета в резервной копии: {trimmed}"
            ));
        };
        let first_ok = if idx == 0 {
            first.is_ascii_alphabetic()
        } else {
            first.is_ascii_alphanumeric() || first == '_'
        };
        if !first_ok || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!(
                "Некорректное имя Android-пакета в резервной копии: {trimmed}"
            ));
        }
    }
    Ok(trimmed.to_string())
}

fn clean_android_package_list(raw: &[String]) -> Result<Vec<String>, String> {
    if raw.len() > MAX_BACKUP_APPS {
        return Err(format!(
            "Слишком много Android-пакетов в резервной копии (максимум {MAX_BACKUP_APPS})"
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let valid = validate_android_package(item)?;
        if !out.contains(&valid) {
            out.push(valid);
        }
    }
    Ok(out)
}

fn clean_domain_list(raw: &[String]) -> Result<Vec<String>, String> {
    if raw.len() > MAX_BACKUP_DOMAINS_PER_LIST {
        return Err(format!(
            "Слишком много доменов в одном списке резервной копии (максимум {MAX_BACKUP_DOMAINS_PER_LIST})"
        ));
    }
    let mut out = Vec::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = normalize_domain(trimmed)
            .ok_or_else(|| format!("Некорректный домен в резервной копии: {trimmed}"))?;
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    Ok(out)
}

fn validate_process_path_regex(pattern: &str) -> Result<(), String> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err("Некорректная длина регулярного выражения пути процесса".to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("Регулярное выражение содержит управляющие символы".to_string());
    }
    let mut paren_depth: i32 = 0;
    let mut in_class = false;
    let mut escaped = false;
    for ch in trimmed.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '[' if !in_class => in_class = true,
            ']' if in_class => in_class = false,
            '(' if !in_class => paren_depth += 1,
            ')' if !in_class => {
                paren_depth -= 1;
                if paren_depth < 0 {
                    return Err("Несбалансированные скобки в регулярном выражении".to_string());
                }
            }
            _ => {}
        }
    }
    if escaped || in_class || paren_depth != 0 {
        return Err("Некорректный синтаксис регулярного выражения в резервной копии".to_string());
    }
    Ok(())
}

pub fn parse_and_validate_backup(raw: &str) -> Result<AmbiBackupV1, String> {
    if raw.len() > 8 * 1024 * 1024 {
        return Err("Файл резервной копии превышает допустимый размер (8 МБ)".to_string());
    }
    let trimmed = raw.trim_start_matches('\u{feff}');
    let mut backup: AmbiBackupV1 = serde_json::from_str(trimmed)
        .map_err(|_| "Не удалось разобрать JSON резервной копии".to_string())?;

    if backup.format != BACKUP_FORMAT || backup.version != BACKUP_VERSION {
        return Err("Неподдерживаемый формат резервной копии (ожидался ambi-backup-v1)".to_string());
    }

    backup.settings.direct_dns = validate_ipv4_dns(&backup.settings.direct_dns)?;
    backup.settings.tun_mtu = validate_tun_mtu(backup.settings.tun_mtu)?;
    backup.settings.sub_update_interval_hours =
        backup.settings.sub_update_interval_hours.clamp(1, 168);

    if backup.role_overrides.len() > MAX_BACKUP_OVERRIDES {
        return Err(format!(
            "Слишком много ролей серверов в резервной копии (максимум {MAX_BACKUP_OVERRIDES})"
        ));
    }
    if backup.variant_a_apps.len() > MAX_BACKUP_APPS
        || backup.variant_b_excluded_apps.len() > MAX_BACKUP_APPS
    {
        return Err(format!(
            "Слишком много правил приложений в резервной копии (максимум {MAX_BACKUP_APPS})"
        ));
    }

    for entry in backup
        .variant_a_apps
        .iter_mut()
        .chain(backup.variant_b_excluded_apps.iter_mut())
    {
        if entry.id.trim().is_empty()
            || entry.id.len() > 128
            || entry.id.chars().any(|c| c.is_control())
            || entry.label.len() > 256
            || entry.label.chars().any(|c| c.is_control())
            || entry.pattern.trim().is_empty()
        {
            return Err("Некорректное правило приложения в резервной копии".to_string());
        }
        match entry.kind {
            AppMatchKind::ProcessName => {
                entry.pattern = validate_process_name(&entry.pattern)?;
            }
            AppMatchKind::ProcessPathRegex => {
                validate_process_path_regex(&entry.pattern)?;
            }
        }
    }

    backup.android_selected_packages =
        clean_android_package_list(&backup.android_selected_packages)?;
    backup.android_excluded_packages =
        clean_android_package_list(&backup.android_excluded_packages)?;

    backup.domain_rules.direct = clean_domain_list(&backup.domain_rules.direct)?;
    backup.domain_rules.direct_exact = clean_domain_list(&backup.domain_rules.direct_exact)?;
    backup.domain_rules.eu = clean_domain_list(&backup.domain_rules.eu)?;
    backup.domain_rules.eu_exact = clean_domain_list(&backup.domain_rules.eu_exact)?;
    backup.domain_rules.us = clean_domain_list(&backup.domain_rules.us)?;
    backup.domain_rules.us_exact = clean_domain_list(&backup.domain_rules.us_exact)?;
    backup.domain_rules.block = clean_domain_list(&backup.domain_rules.block)?;
    backup.domain_rules.block_exact = clean_domain_list(&backup.domain_rules.block_exact)?;

    if backup.includes_subscriptions {
        if backup.subscriptions.len() > MAX_BACKUP_SUBS {
            return Err(format!(
                "Слишком много подписок в резервной копии (максимум {MAX_BACKUP_SUBS})"
            ));
        }
        for sub in &mut backup.subscriptions {
            if sub.id.trim().is_empty()
                || sub.id.len() > 128
                || sub.id.chars().any(|c| c.is_control())
                || sub.name.trim().is_empty()
                || sub.name.len() > 128
                || sub.name.chars().any(|c| c.is_control())
            {
                return Err("Некорректная подписка в резервной копии (пустой id или имя)".to_string());
            }
            let stype = sub.source_type.trim().to_ascii_lowercase();
            if stype != "url" && stype != "raw" {
                return Err(format!(
                    "Неизвестный тип подписки в резервной копии: {}",
                    sub.source_type
                ));
            }
            sub.source_type = stype.clone();
            if stype == "url" {
                let raw_url = sub
                    .url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "URL-подписка в резервной копии не содержит ссылки".to_string())?;
                let parsed = url::Url::parse(raw_url)
                    .map_err(|_| "Некорректный URL подписки в резервной копии".to_string())?;
                crate::http_safe::validate_outbound_http_url(&parsed, true, None)?;
                sub.url = Some(raw_url.to_string());
            } else {
                sub.url = None;
            }
            sub.ua_profile = crate::subscriptions::normalize_ua_profile(&sub.ua_profile);
            sub.custom_ua = crate::subscriptions::sanitize_header_str(&sub.custom_ua);
            sub.update_interval_hours = sub.update_interval_hours.map(|h| h.clamp(1, 168));
        }
    } else {
        backup.subscriptions.clear();
    }

    Ok(backup)
}

pub fn summarize_backup(backup: &AmbiBackupV1) -> BackupImportSummary {
    #[cfg(target_os = "android")]
    let apps_count = if backup.has_android_packages {
        backup.android_selected_packages.len() + backup.android_excluded_packages.len()
    } else {
        0
    };
    #[cfg(not(target_os = "android"))]
    let apps_count = backup.variant_a_apps.len() + backup.variant_b_excluded_apps.len();
    let domains_count = backup.domain_rules.direct.len()
        + backup.domain_rules.direct_exact.len()
        + backup.domain_rules.eu.len()
        + backup.domain_rules.eu_exact.len()
        + backup.domain_rules.us.len()
        + backup.domain_rules.us_exact.len()
        + backup.domain_rules.block.len()
        + backup.domain_rules.block_exact.len();
    let subscriptions_imported = if backup.includes_subscriptions {
        backup.subscriptions.len()
    } else {
        0
    };
    BackupImportSummary {
        apps_count,
        domains_count,
        overrides_count: backup.role_overrides.len(),
        subscriptions_imported,
    }
}

fn serialize_domain_rule_file(suffixes: &[String], exact: &[String]) -> Result<Vec<u8>, String> {
    let mut rule_obj = serde_json::Map::new();
    if !exact.is_empty() {
        rule_obj.insert("domain".to_string(), json!(exact));
    }
    rule_obj.insert("domain_suffix".to_string(), json!(suffixes));
    let payload = json!({
        "version": 3,
        "rules": [serde_json::Value::Object(rule_obj)]
    });
    serde_json::to_vec_pretty(&payload).map_err(|e| format!("{e}"))
}

/// Applies validated backup transactionally onto `state` and `rules/user-*.json`, keeping existing
/// `device_hwid`, `allow_insecure_tls`, migration flags, and current subscriptions when omitted.
pub fn apply_backup(
    paths: &Paths,
    state: &mut AppState,
    backup: &AmbiBackupV1,
) -> Result<BackupImportSummary, String> {
    let rules_dir = paths.root.join("rules");
    fs::create_dir_all(&rules_dir)
        .map_err(|e| format!("Не удалось создать папку rules: {e}"))?;

    let rule_files: [(&str, Vec<u8>); 4] = [
        (
            "user-direct.json",
            serialize_domain_rule_file(&backup.domain_rules.direct, &backup.domain_rules.direct_exact)?,
        ),
        (
            "user-eu.json",
            serialize_domain_rule_file(&backup.domain_rules.eu, &backup.domain_rules.eu_exact)?,
        ),
        (
            "user-us.json",
            serialize_domain_rule_file(&backup.domain_rules.us, &backup.domain_rules.us_exact)?,
        ),
        (
            "user-block.json",
            serialize_domain_rule_file(&backup.domain_rules.block, &backup.domain_rules.block_exact)?,
        ),
    ];

    // Snapshot previous rule files so we can roll back cleanly if any write or save_state fails.
    let prev_snapshots: Vec<(std::path::PathBuf, Option<Vec<u8>>)> = rule_files
        .iter()
        .map(|(name, _)| {
            let p = rules_dir.join(name);
            let prev = fs::read(&p).ok();
            (p, prev)
        })
        .collect();

    let rollback = |snaps: &[(std::path::PathBuf, Option<Vec<u8>>)]| {
        for (p, prev) in snaps {
            if let Some(bytes) = prev {
                let _ = atomic_write_with_retry(p, bytes);
            } else {
                let _ = fs::remove_file(p);
            }
        }
    };

    for (name, bytes) in &rule_files {
        let target = rules_dir.join(name);
        if let Err(e) = atomic_write_with_retry(&target, bytes) {
            rollback(&prev_snapshots);
            return Err(e);
        }
    }

    let mut next_state = state.clone();
    next_state.mode = backup.settings.mode;
    next_state.local_proxy_only = backup.settings.local_proxy_only;
    next_state.stack = backup.settings.stack;
    next_state.route_policy = backup.settings.route_policy;
    next_state.direct_dns = backup.settings.direct_dns.clone();
    next_state.minimize_to_tray = backup.settings.minimize_to_tray;
    next_state.auto_connect_on_launch = backup.settings.auto_connect_on_launch;
    next_state.auto_update_subscriptions = backup.settings.auto_update_subscriptions;
    next_state.sub_update_interval_hours = backup.settings.sub_update_interval_hours.clamp(1, 168);
    next_state.active_scenario = backup.settings.active_scenario;
    next_state.tun_mtu = backup.settings.tun_mtu;
    next_state.force_tls_fragment = backup.settings.force_tls_fragment;
    next_state.role_overrides = backup.role_overrides.clone();
    next_state.variant_a_apps = backup.variant_a_apps.clone();
    next_state.variant_b_excluded_apps = backup.variant_b_excluded_apps.clone();
    if backup.has_android_packages {
        next_state.android_selected_packages = backup.android_selected_packages.clone();
        next_state.android_excluded_packages = backup.android_excluded_packages.clone();
    }

    if backup.includes_subscriptions && !backup.subscriptions.is_empty() {
        next_state.subscriptions = backup.subscriptions.clone();
    }

    if let Err(e) = save_state(paths, &next_state) {
        rollback(&prev_snapshots);
        return Err(e);
    }
    *state = next_state;
    Ok(summarize_backup(backup))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::SubscriptionPriority;
    use crate::singbox_gen::random_hex;
    use crate::store::{add_user_rule_domain, load_state, read_user_rule_domains};

    fn sample_sub(id: &str, url: &str) -> SubscriptionEntry {
        SubscriptionEntry {
            id: id.into(),
            name: "PrivateSub".into(),
            source_type: "url".into(),
            url: Some(url.into()),
            raw_content: "vless://11111111-1111-4111-8111-111111111111@de.example.invalid:443#DE".into(),
            node_count: 1,
            updated_at: Some(1_700_000_000),
            last_via: "direct".into(),
            last_error: None,
            ua_profile: "happ".into(),
            custom_ua: String::new(),
            priority: SubscriptionPriority::Primary,
            priority_manual: false,
            userinfo: None,
            update_interval_hours: Some(12),
        }
    }

    #[test]
    fn backup_roundtrip_without_subscriptions_preserves_existing_subs() {
        let tmp_a = std::env::temp_dir().join(format!("rfvpn_bk_a_{}", random_hex(4)));
        let tmp_b = std::env::temp_dir().join(format!("rfvpn_bk_b_{}", random_hex(4)));
        let paths_a = Paths::resolve_with_data_dir(Some(&tmp_a)).expect("paths_a");
        let paths_b = Paths::resolve_with_data_dir(Some(&tmp_b)).expect("paths_b");

        let mut st_a = load_state(&paths_a);
        st_a.direct_dns = "1.1.1.1".to_string();
        st_a.sub_update_interval_hours = 12;
        st_a.tun_mtu = Some(1380);
        st_a.force_tls_fragment = true;
        st_a.subscriptions.push(sample_sub("sub-1", "https://secret.example.invalid/token"));
        st_a.role_overrides.insert("node-key-1".into(), RoleOverride::AiUs);
        let _ = add_user_rule_domain(&paths_a, "us", "custom-ai.example.com").unwrap();

        let backup = build_backup(&paths_a, &st_a, false).expect("build_backup");
        assert!(!backup.includes_subscriptions);
        assert!(backup.subscriptions.is_empty());
        let json_str = serde_json::to_string_pretty(&backup).unwrap();
        assert!(!json_str.contains("secret.example.invalid"));

        let parsed = parse_and_validate_backup(&json_str).expect("parse backup");
        let mut st_b = load_state(&paths_b);
        st_b.subscriptions.push(sample_sub("sub-keep", "https://keep.example.invalid/abc"));

        let summary = apply_backup(&paths_b, &mut st_b, &parsed).expect("apply_backup");
        assert_eq!(summary.subscriptions_imported, 0);
        assert_eq!(st_b.direct_dns, "1.1.1.1");
        assert_eq!(st_b.sub_update_interval_hours, 12);
        assert_eq!(st_b.tun_mtu, Some(1380));
        assert!(st_b.force_tls_fragment);
        assert!(!st_b.local_proxy_only);
        assert_eq!(st_b.subscriptions.len(), 1);
        assert_eq!(st_b.subscriptions[0].id, "sub-keep");
        assert_eq!(st_b.role_overrides.get("node-key-1"), Some(&RoleOverride::AiUs));
        let us_b = read_user_rule_domains(&paths_b, "us").unwrap();
        assert!(us_b.iter().any(|d| d == "custom-ai.example.com"));

        let _ = fs::remove_dir_all(&tmp_a);
        let _ = fs::remove_dir_all(&tmp_b);
    }

    #[test]
    fn backup_rejects_private_dns_bad_mtu_bad_process_and_bad_android_pkg() {
        let base = |dns: &str, mtu: &str, proc_pat: &str, pkg: &str| {
            format!(
                r#"{{"format":"ambi-backup-v1","version":1,"exported_at":0,"settings":{{"mode":"tun","stack":"gvisor","route_policy":"variant_a","direct_dns":"{dns}","tun_mtu":{mtu}}},"variant_a_apps":[{{"id":"a1","label":"App","kind":"process_name","pattern":"{proc_pat}","enabled":true}}],"android_selected_packages":["{pkg}"]}}"#
            )
        };
        assert!(parse_and_validate_backup(&base("1.1.1.1", "1400", "chrome.exe", "com.example.app")).is_ok());
        assert!(parse_and_validate_backup(&base("127.0.0.1", "null", "chrome.exe", "com.example.app")).is_err());
        assert!(parse_and_validate_backup(&base("192.168.1.1", "null", "chrome.exe", "com.example.app")).is_err());
        assert!(parse_and_validate_backup(&base("1.1.1.1", "900", "chrome.exe", "com.example.app")).is_err());
        assert!(parse_and_validate_backup(&base("1.1.1.1", "1400", "bad/name.exe", "com.example.app")).is_err());
        assert!(parse_and_validate_backup(&base("1.1.1.1", "1400", "chrome.exe", "../evil.pkg")).is_err());
    }

    #[test]
    fn backup_roundtrip_with_subscriptions_and_rejects_invalid_schema() {
        let tmp = std::env::temp_dir().join(format!("rfvpn_bk_c_{}", random_hex(4)));
        let paths = Paths::resolve_with_data_dir(Some(&tmp)).expect("paths");
        let mut st = load_state(&paths);
        st.subscriptions.push(sample_sub("sub-1", "https://withsubs.example.invalid/tok"));

        let backup = build_backup(&paths, &st, true).expect("build_backup");
        assert!(backup.includes_subscriptions);
        assert_eq!(backup.subscriptions.len(), 1);
        let sum = summarize_backup(&backup);
        assert_eq!(sum.subscriptions_imported, 1);

        assert!(parse_and_validate_backup(r#"{"format":"other","version":1,"exported_at":0,"settings":{"mode":"tun","stack":"gvisor","route_policy":"variant_a","direct_dns":"77.88.8.8"}}"#).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
