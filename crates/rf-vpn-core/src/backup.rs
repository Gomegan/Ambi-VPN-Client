use crate::models::{
    AppMode, AppRuleEntry, AppState, RoleOverride, RoutePolicy, SubscriptionEntry, TrafficScenario,
    TunStack,
};
use crate::paths::Paths;
use crate::store::{atomic_write_with_retry, normalize_domain, read_user_rule_domains, save_state};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

pub const BACKUP_FORMAT: &str = "ambi-backup-v1";
pub const BACKUP_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSettings {
    pub mode: AppMode,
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
    pub eu: Vec<String>,
    #[serde(default)]
    pub us: Vec<String>,
    #[serde(default)]
    pub block: Vec<String>,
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
    let domain_rules = BackupDomainRules {
        direct: read_user_rule_domains(paths, "direct")?,
        eu: read_user_rule_domains(paths, "eu")?,
        us: read_user_rule_domains(paths, "us")?,
        block: read_user_rule_domains(paths, "block")?,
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
            stack: state.stack,
            route_policy: state.route_policy,
            direct_dns: state.direct_dns.clone(),
            minimize_to_tray: state.minimize_to_tray,
            auto_connect_on_launch: state.auto_connect_on_launch,
            auto_update_subscriptions: state.auto_update_subscriptions,
            sub_update_interval_hours: state.sub_update_interval_hours.clamp(1, 168),
            active_scenario: state.active_scenario,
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
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return Err("В резервной копии указан недопустимый direct_dns".to_string());
    }
    Ok(ip.to_string())
}

fn clean_domain_list(raw: &[String]) -> Result<Vec<String>, String> {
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

pub fn parse_and_validate_backup(raw: &str) -> Result<AmbiBackupV1, String> {
    let trimmed = raw.trim_start_matches('\u{feff}');
    let mut backup: AmbiBackupV1 = serde_json::from_str(trimmed)
        .map_err(|e| format!("Не удалось разобрать JSON резервной копии: {e}"))?;

    if backup.format != BACKUP_FORMAT || backup.version != BACKUP_VERSION {
        return Err("Неподдерживаемый формат резервной копии (ожидался ambi-backup-v1)".to_string());
    }

    backup.settings.direct_dns = validate_ipv4_dns(&backup.settings.direct_dns)?;
    backup.settings.sub_update_interval_hours =
        backup.settings.sub_update_interval_hours.clamp(1, 168);

    for entry in backup
        .variant_a_apps
        .iter()
        .chain(backup.variant_b_excluded_apps.iter())
    {
        if entry.id.trim().is_empty() || entry.pattern.trim().is_empty() {
            return Err("Некорректное правило приложения в резервной копии".to_string());
        }
    }

    backup.domain_rules.direct = clean_domain_list(&backup.domain_rules.direct)?;
    backup.domain_rules.eu = clean_domain_list(&backup.domain_rules.eu)?;
    backup.domain_rules.us = clean_domain_list(&backup.domain_rules.us)?;
    backup.domain_rules.block = clean_domain_list(&backup.domain_rules.block)?;

    if backup.includes_subscriptions {
        for sub in &mut backup.subscriptions {
            if sub.id.trim().is_empty() || sub.name.trim().is_empty() {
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
                if parsed.scheme() != "http" && parsed.scheme() != "https" {
                    return Err(
                        "В резервной копии допускаются только http:// и https:// подписки"
                            .to_string(),
                    );
                }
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
        + backup.domain_rules.eu.len()
        + backup.domain_rules.us.len()
        + backup.domain_rules.block.len();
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

fn write_domain_rule_file(paths: &Paths, file_name: &str, domains: &[String]) -> Result<(), String> {
    let rules_dir = paths.root.join("rules");
    fs::create_dir_all(&rules_dir)
        .map_err(|e| format!("Не удалось создать папку rules: {e}"))?;
    let target = rules_dir.join(file_name);
    let payload = json!({
        "version": 3,
        "rules": [{
            "domain_suffix": domains
        }]
    });
    let text = serde_json::to_string_pretty(&payload).map_err(|e| format!("{e}"))?;
    atomic_write_with_retry(&target, text.as_bytes())
}

/// Applies validated backup onto `state` and `rules/user-*.json`, keeping existing
/// `device_hwid`, migration flags, and current subscriptions when the backup omits them.
pub fn apply_backup(
    paths: &Paths,
    state: &mut AppState,
    backup: &AmbiBackupV1,
) -> Result<BackupImportSummary, String> {
    write_domain_rule_file(paths, "user-direct.json", &backup.domain_rules.direct)?;
    write_domain_rule_file(paths, "user-eu.json", &backup.domain_rules.eu)?;
    write_domain_rule_file(paths, "user-us.json", &backup.domain_rules.us)?;
    write_domain_rule_file(paths, "user-block.json", &backup.domain_rules.block)?;

    state.mode = backup.settings.mode;
    state.stack = backup.settings.stack;
    state.route_policy = backup.settings.route_policy;
    state.direct_dns = backup.settings.direct_dns.clone();
    state.minimize_to_tray = backup.settings.minimize_to_tray;
    state.auto_connect_on_launch = backup.settings.auto_connect_on_launch;
    state.auto_update_subscriptions = backup.settings.auto_update_subscriptions;
    state.sub_update_interval_hours = backup.settings.sub_update_interval_hours.clamp(1, 168);
    state.active_scenario = backup.settings.active_scenario;
    state.role_overrides = backup.role_overrides.clone();
    state.variant_a_apps = backup.variant_a_apps.clone();
    state.variant_b_excluded_apps = backup.variant_b_excluded_apps.clone();
    if backup.has_android_packages {
        state.android_selected_packages = backup.android_selected_packages.clone();
        state.android_excluded_packages = backup.android_excluded_packages.clone();
    }

    if backup.includes_subscriptions && !backup.subscriptions.is_empty() {
        state.subscriptions = backup.subscriptions.clone();
    }

    save_state(paths, state)?;
    Ok(summarize_backup(backup))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::SubscriptionPriority;
    use crate::singbox_gen::random_hex;
    use crate::store::{add_user_rule_domain, load_state};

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
        assert_eq!(st_b.subscriptions.len(), 1);
        assert_eq!(st_b.subscriptions[0].id, "sub-keep");
        assert_eq!(st_b.role_overrides.get("node-key-1"), Some(&RoleOverride::AiUs));
        let us_b = read_user_rule_domains(&paths_b, "us").unwrap();
        assert!(us_b.iter().any(|d| d == "custom-ai.example.com"));

        let _ = fs::remove_dir_all(&tmp_a);
        let _ = fs::remove_dir_all(&tmp_b);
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
