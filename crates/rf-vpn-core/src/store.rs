use crate::models::{
    AppMatchKind, AppMode, AppRuleEntry, AppState, Node, NodeRole, NodeScanMetrics, RoleOverride,
    RoutePolicy, SubscriptionPriority, TrafficScenario, TunStack,
};
use crate::parser::{
    assign_unique_readable_tags, deduplicate_display_names, populate_node_display_metadata,
};
use crate::paths::Paths;
use crate::singbox_gen::random_hex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn default_variant_a_apps() -> Vec<AppRuleEntry> {
    Vec::new()
}

pub fn default_variant_b_excluded_apps() -> Vec<AppRuleEntry> {
    vec![
        AppRuleEntry {
            id: "b-steam".into(),
            label: "Steam (клиент и загрузки)".into(),
            kind: AppMatchKind::ProcessPathRegex,
            pattern: r"(?i).*\\steam\\.*\.exe$".into(),
            enabled: true,
        },
        AppRuleEntry {
            id: "b-cs2".into(),
            label: "Counter-Strike 2".into(),
            kind: AppMatchKind::ProcessName,
            pattern: "cs2.exe".into(),
            enabled: true,
        },
        AppRuleEntry {
            id: "b-faceit".into(),
            label: "FACEIT Client / AC".into(),
            kind: AppMatchKind::ProcessName,
            pattern: "faceitclient.exe".into(),
            enabled: true,
        },
        AppRuleEntry {
            id: "b-qbit".into(),
            label: "qBittorrent".into(),
            kind: AppMatchKind::ProcessName,
            pattern: "qbittorrent.exe".into(),
            enabled: true,
        },
    ]
}

fn generate_device_hwid() -> String {
    random_hex(16)
}

fn random_alnum(len: usize, mixed_case: bool) -> String {
    use rand::Rng;
    const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    const MIXED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let alphabet = if mixed_case { MIXED } else { LOWER };
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| {
            let idx = rng.gen_range(0..alphabet.len());
            alphabet[idx] as char
        })
        .collect()
}

/// Generates a random, URL-safe ASCII username and password for the shared local proxy.
pub fn generate_local_proxy_credentials() -> (String, String) {
    let user = format!("u{}", random_alnum(9, false));
    let pass = random_alnum(16, true);
    (user, pass)
}

pub fn is_valid_local_proxy_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

const DEFAULT_DIRECT_DOMAINS: &[&str] = &[
    ".ru",
    ".su",
    ".xn--p1ai",
    "dnevnik.ru",
    "yandex.ru",
    "yandex.net",
    "yastatic.net",
    "ya.ru",
    "vk.com",
    "vk.ru",
    "vkvideo.ru",
    "userapi.com",
    "ozon.ru",
    "ozonusercontent.com",
    "wildberries.ru",
    "wb.ru",
    "wbstatic.net",
    "gosuslugi.ru",
    "tbank.ru",
    "tinkoff.ru",
    "sberbank.ru",
    "avito.ru",
    "kinopoisk.ru",
    "2gis.ru",
];

const DEFAULT_EU_DOMAINS: &[&str] = &[
    "youtube.com",
    "googlevideo.com",
    "ytimg.com",
    "discord.com",
    "discordapp.com",
    "discord.gg",
    "discord.media",
    "telegram.org",
    "t.me",
];

const DEFAULT_GEMINI_US_DOMAINS: &[&str] = &[
    "gemini.google.com",
    "bard.google.com",
    "clients6.google.com",
    "ogs.google.com",
    "aistudio.google.com",
    "generativelanguage.googleapis.com",
    "proactivebackend-pa.googleapis.com",
    "robinfrontend-pa.googleapis.com",
    "s3-pa.googleapis.com",
    "assistant-s3-pa.googleapis.com",
    "optimizationguide-pa.googleapis.com",
    "geller-pa.googleapis.com",
    "aisandbox-pa.googleapis.com",
    "notebooklm.google.com",
    "jules.google.com",
    "ai.google.dev",
    "makersuite.google.com",
    "alkalimakersuite-pa.clients6.google.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "antigravity.google",
    "labs.google",
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "anthropic.com",
    "claude.ai",
    "perplexity.ai",
    "grok.com",
    "x.ai",
    "google.com",
    "mail.google.com",
    "googleusercontent.com",
    "gstatic.com",
];

fn write_default_rule_file_if_missing(path: &Path, payload: Value) {
    if path.exists() {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(s) = serde_json::to_string_pretty(&payload) {
        let _ = atomic_write_with_retry(path, s.as_bytes());
    }
}

pub fn ensure_user_rule_files_exist(paths: &Paths) {
    let rules_dir = paths.root.join("rules");
    write_default_rule_file_if_missing(
        &rules_dir.join("user-direct.json"),
        json!({
            "version": 3,
            "rules": [{
                "domain": ["courier.push.apple.com"],
                "domain_suffix": DEFAULT_DIRECT_DOMAINS
            }]
        }),
    );
    write_default_rule_file_if_missing(
        &rules_dir.join("user-eu.json"),
        json!({
            "version": 3,
            "rules": [{
                "domain_suffix": DEFAULT_EU_DOMAINS
            }]
        }),
    );
    write_default_rule_file_if_missing(
        &rules_dir.join("user-us.json"),
        json!({
            "version": 3,
            "rules": [{
                "domain_suffix": DEFAULT_GEMINI_US_DOMAINS
            }]
        }),
    );
    write_default_rule_file_if_missing(
        &rules_dir.join("user-block.json"),
        json!({
            "version": 3,
            "rules": [{
                "domain_suffix": []
            }]
        }),
    );
}

fn ensure_user_us_domains_migrated(paths: &Paths) -> bool {
    let us_path = paths.root.join("rules").join("user-us.json");
    if !us_path.exists() {
        let initial = json!({
            "version": 3,
            "rules": [{
                "domain_suffix": DEFAULT_GEMINI_US_DOMAINS
            }]
        });
        if let Ok(s) = serde_json::to_string_pretty(&initial) {
            return atomic_write_with_retry(&us_path, s.as_bytes()).is_ok();
        }
        return false;
    }

    let mut all_ok = true;
    for dom in DEFAULT_GEMINI_US_DOMAINS {
        if add_user_rule_domain(paths, "us", dom).is_err() {
            all_ok = false;
        }
    }
    all_ok
}

pub fn reset_user_rule_files_to_defaults(paths: &Paths) -> Result<(), String> {
    let dst_rules = paths.root.join("rules");
    fs::create_dir_all(&dst_rules)
        .map_err(|e| format!("Не удалось создать папку rules: {e}"))?;

    let src_rules = paths.bin_root.join("rules");
    let user_files = [
        "user-direct.json",
        "user-eu.json",
        "user-us.json",
        "user-block.json",
    ];

    if paths.root != paths.bin_root && src_rules.is_dir() {
        for name in user_files {
            let src = src_rules.join(name);
            let dst = dst_rules.join(name);
            if src.is_file() {
                let data = fs::read(&src)
                    .map_err(|e| format!("Не удалось прочитать {}: {e}", src.display()))?;
                atomic_write_with_retry(&dst, &data)?;
                continue;
            }
            let empty = json!({ "version": 3, "rules": [{ "domain_suffix": [] }] });
            if let Ok(s) = serde_json::to_string_pretty(&empty) {
                atomic_write_with_retry(&dst, s.as_bytes())?;
            }
        }
        return Ok(());
    }

    let defaults = [
        (
            "user-direct.json",
            json!({
                "version": 3,
                "rules": [{
                    "domain": ["courier.push.apple.com"],
                    "domain_suffix": DEFAULT_DIRECT_DOMAINS
                }]
            }),
        ),
        (
            "user-eu.json",
            json!({
                "version": 3,
                "rules": [{
                    "domain_suffix": DEFAULT_EU_DOMAINS
                }]
            }),
        ),
        (
            "user-us.json",
            json!({
                "version": 3,
                "rules": [{
                    "domain_suffix": DEFAULT_GEMINI_US_DOMAINS
                }]
            }),
        ),
        (
            "user-block.json",
            json!({
                "version": 3,
                "rules": [{
                    "domain_suffix": []
                }]
            }),
        ),
    ];
    for (name, payload) in defaults {
        let dst = dst_rules.join(name);
        if let Ok(s) = serde_json::to_string_pretty(&payload) {
            atomic_write_with_retry(&dst, s.as_bytes())?;
        }
    }
    Ok(())
}

impl Default for AppState {
    fn default() -> Self {
        let (local_proxy_user, local_proxy_password) = generate_local_proxy_credentials();
        Self {
            mode: AppMode::Tun,
            local_proxy_only: false,
            stack: TunStack::Gvisor,
            #[cfg(target_os = "android")]
            route_policy: RoutePolicy::VariantB,
            #[cfg(not(target_os = "android"))]
            route_policy: RoutePolicy::VariantA,
            direct_dns: "77.88.8.8".to_string(),
            device_hwid: generate_device_hwid(),
            local_proxy_user,
            local_proxy_password,
            gemini_domains_migrated_v1: true,
            us_cleaned_2ip_v1: true,
            google_ai_migrated_v1: true,
            mobile_ai_domains_migrated_v1: true,
            mixed_sub_reserve_fixed_v1: true,
            google_cdn_ai_migrated_v1: true,
            minimize_to_tray: true,
            auto_connect_on_launch: false,
            allow_insecure_tls: false,
            force_tls_fragment: false,
            tun_mtu: None,
            auto_update_subscriptions: true,
            sub_update_interval_hours: 24,
            active_scenario: TrafficScenario::Normal,
            selected_main_tag: None,
            selected_bypass_tag: None,
            selected_ai_tag: None,
            subscriptions: Vec::new(),
            role_overrides: HashMap::new(),
            variant_a_apps: default_variant_a_apps(),
            variant_b_excluded_apps: default_variant_b_excluded_apps(),
            android_selected_packages: Vec::new(),
            android_excluded_packages: Vec::new(),
            transient_load_error: false,
        }
    }
}

fn read_state_file_with_retry(path: &Path) -> Result<String, std::io::Error> {
    let mut last_err = None;
    for attempt in 0..4 {
        match fs::read_to_string(path) {
            Ok(raw) => return Ok(raw),
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(e),
            Err(e) => {
                last_err = Some(e);
                if attempt < 3 {
                    std::thread::sleep(Duration::from_millis(40));
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("read failed")))
}

fn backup_corrupt_state_file(path: &Path) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup = path.with_file_name(format!("state.json.corrupt.{ts}.bak"));
    let _ = fs::copy(path, backup);
}

pub fn load_state(paths: &Paths) -> AppState {
    match read_state_file_with_retry(&paths.state_file) {
        Ok(raw) => {
            let trimmed = raw.trim_start_matches('\u{feff}');
            if let Ok(mut st) = serde_json::from_str::<AppState>(trimmed) {
                ensure_user_rule_files_exist(paths);
                let mut dirty = false;
                if st.device_hwid.trim().is_empty() {
                    st.device_hwid = generate_device_hwid();
                    dirty = true;
                }
                if !is_valid_local_proxy_token(&st.local_proxy_user)
                    || !is_valid_local_proxy_token(&st.local_proxy_password)
                {
                    let (user, pass) = generate_local_proxy_credentials();
                    st.local_proxy_user = user;
                    st.local_proxy_password = pass;
                    dirty = true;
                }
                if !st.gemini_domains_migrated_v1 && ensure_user_us_domains_migrated(paths) {
                    st.gemini_domains_migrated_v1 = true;
                    dirty = true;
                }
                if !st.us_cleaned_2ip_v1 {
                    let ok1 = remove_user_rule_domain(paths, "us", "2ip.ru").is_ok();
                    let ok2 = remove_user_rule_domain(paths, "us", "2ip.io").is_ok();
                    if ok1 && ok2 {
                        st.us_cleaned_2ip_v1 = true;
                        dirty = true;
                    }
                }
                if !st.google_ai_migrated_v1 && add_user_rule_domain(paths, "us", "google.com").is_ok() {
                    st.google_ai_migrated_v1 = true;
                    dirty = true;
                }
                if !st.mobile_ai_domains_migrated_v1 && ensure_user_us_domains_migrated(paths) {
                    st.mobile_ai_domains_migrated_v1 = true;
                    dirty = true;
                }
                if !st.mixed_sub_reserve_fixed_v1 {
                    for sub in &mut st.subscriptions {
                        if !sub.priority_manual {
                            crate::subscriptions::apply_fetched_userinfo(sub, None);
                        }
                    }
                    st.mixed_sub_reserve_fixed_v1 = true;
                    dirty = true;
                }
                if !st.google_cdn_ai_migrated_v1 {
                    let ok1 = add_user_rule_domain(paths, "us", "googleusercontent.com").is_ok();
                    let ok2 = add_user_rule_domain(paths, "us", "gstatic.com").is_ok();
                    if ok1 && ok2 {
                        st.google_cdn_ai_migrated_v1 = true;
                        dirty = true;
                    }
                }
                for sub in &mut st.subscriptions {
                    if sub.ua_profile.trim().is_empty() {
                        sub.ua_profile = "happ".to_string();
                        dirty = true;
                    }
                    if !sub.priority_manual && sub.userinfo.is_some() {
                        let prev = sub.priority;
                        crate::subscriptions::apply_fetched_userinfo(sub, None);
                        if sub.priority != prev {
                            dirty = true;
                        }
                    }
                }
                if dirty {
                    let _ = save_state(paths, &st);
                }
                return st;
            }
            // Corrupt JSON on disk: preserve a backup copy and NEVER silently overwrite the user's file.
            backup_corrupt_state_file(&paths.state_file);
            ensure_user_rule_files_exist(paths);
            AppState::default()
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            ensure_user_rule_files_exist(paths);
            let _ = ensure_user_us_domains_migrated(paths);
            let st = AppState::default();
            let _ = save_state(paths, &st);
            st
        }
        Err(_) => {
            // Transient sharing / I/O error: return in-memory defaults marked with
            // `transient_load_error = true` so subsequent `save_state` calls cannot clobber state.json!
            ensure_user_rule_files_exist(paths);
            AppState {
                transient_load_error: true,
                ..AppState::default()
            }
        }
    }
}

pub fn save_state(paths: &Paths, state: &AppState) -> Result<(), String> {
    if state.transient_load_error {
        return Err(
            "Не удалось прочитать state.json (файл временно заблокирован); сохранение отменено для защиты настроек"
                .to_string(),
        );
    }
    fs::create_dir_all(&paths.data_dir)
        .map_err(|e| format!("Не удалось создать папку data: {e}"))?;
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| format!("Ошибка сериализации state.json: {e}"))?;
    atomic_write_with_retry(&paths.state_file, json.as_bytes())
}

/// True atomic file write using a unique temporary sibling file and OS atomic replace
/// (`MoveFileExW` on Windows, `fs::rename` on Unix) with retry against transient sharing locks.
pub fn atomic_write_with_retry(target: &Path, content: &[u8]) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Не удалось создать папку {}: {e}", parent.display()))?;
    }
    let base_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp = target.with_file_name(format!(
        "{base_name}.tmp.{}.{}",
        std::process::id(),
        random_hex(4)
    ));
    fs::write(&tmp, content).map_err(|e| format!("Ошибка записи временного файла: {e}"))?;

    let mut last_err = None;
    for attempt in 0..6 {
        #[cfg(windows)]
        let res = crate::win_util::atomic_replace_file(&tmp, target);
        #[cfg(not(windows))]
        let res = fs::rename(&tmp, target).map_err(|e| format!("{e}"));

        match res {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 5 {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(format!(
        "Не удалось атомарно обновить {}: {}",
        target.display(),
        last_err.unwrap_or_else(|| "неизвестная ошибка".to_string())
    ))
}

pub fn resolve_nodes_from_state(paths: &Paths, state: &AppState) -> Result<(Vec<Node>, bool), String> {
    let (nodes, using_templates, _) = resolve_nodes_and_report_from_state(paths, state)?;
    Ok((nodes, using_templates))
}

pub fn resolve_nodes_and_report_from_state(
    paths: &Paths,
    state: &AppState,
) -> Result<(Vec<Node>, bool, Vec<String>), String> {
    let mut all_nodes: Vec<Node> = Vec::new();
    let mut using_templates = false;
    let mut unsupported_reasons: Vec<String> = Vec::new();

    for sub in &state.subscriptions {
        if sub.raw_content.trim().is_empty() {
            continue;
        }
        if let Ok(mut report) = crate::parser::parse_subscription_text_with_report(&sub.raw_content) {
            let is_res = sub.priority == SubscriptionPriority::Reserve;
            for node in &mut report.nodes {
                node.subscription_id = sub.id.clone();
                node.subscription_name = sub.name.clone();
                node.is_reserve = is_res;
                node.key = format!("{}|{}", sub.id, node.key);
            }
            for reason in report.unsupported_reasons {
                unsupported_reasons.push(format!("{}: {reason}", sub.name));
            }
            all_nodes.append(&mut report.nodes);
        }
    }

    if all_nodes.is_empty() {
        if paths.default_input.is_file() {
            using_templates = true;
            let raw = fs::read_to_string(&paths.default_input).map_err(|e| {
                format!(
                    "Не удалось прочитать {}: {e}",
                    paths.default_input.display()
                )
            })?;
            let report = crate::parser::parse_subscription_text_with_report(&raw)?;
            all_nodes = report.nodes;
            unsupported_reasons.extend(report.unsupported_reasons);
            for node in &mut all_nodes {
                node.subscription_id = "template".to_string();
                node.subscription_name = "Шаблон".to_string();
                node.is_reserve = false;
            }
        } else {
            return Err(
                "Нет активных подписок. Добавьте ссылку во вкладке «Серверы и подписки»."
                    .to_string(),
            );
        }
    }

    // Re-assign stable sequential IDs, manual role overrides (supporting both subscription-scoped
    // and legacy v1.0.x keys), clean display names, and globally unique tags.
    for (idx, node) in all_nodes.iter_mut().enumerate() {
        node.id = format!("node-{idx}");
        let legacy_key = format!("{}:{}:{}", node.server, node.port, node.name);
        if let Some(ov) = state
            .role_overrides
            .get(&node.key)
            .or_else(|| state.role_overrides.get(&legacy_key))
        {
            node.role = match ov {
                RoleOverride::Auto => node.auto_role,
                RoleOverride::Eu => NodeRole::Eu,
                RoleOverride::AiUs => NodeRole::AiUs,
                RoleOverride::Bypass => NodeRole::Bypass,
                RoleOverride::Voice => NodeRole::Voice,
                RoleOverride::Direct => NodeRole::Direct,
            };
        }
        populate_node_display_metadata(node);
    }
    deduplicate_display_names(&mut all_nodes);
    assign_unique_readable_tags(&mut all_nodes);
    Ok((all_nodes, using_templates, unsupported_reasons))
}

pub fn load_scan_cache_at(runtime_dir: &Path) -> HashMap<String, NodeScanMetrics> {
    let cache_path = runtime_dir.join("scan-cache.json");
    if let Ok(raw) = fs::read_to_string(cache_path) {
        if let Ok(map) = serde_json::from_str::<HashMap<String, NodeScanMetrics>>(&raw) {
            return map;
        }
    }
    HashMap::new()
}

pub fn load_scan_cache(paths: &Paths) -> HashMap<String, NodeScanMetrics> {
    load_scan_cache_at(&paths.runtime_dir)
}

pub fn save_scan_cache(paths: &Paths, cache: &HashMap<String, NodeScanMetrics>) {
    let cache_path = paths.runtime_dir.join("scan-cache.json");
    if let Ok(text) = serde_json::to_string_pretty(cache) {
        let _ = atomic_write_with_retry(&cache_path, text.as_bytes());
    }
}

pub fn build_node_public_views(
    nodes: &[Node],
    state: &AppState,
) -> Vec<crate::models::NodePublicView> {
    nodes
        .iter()
        .map(|n| {
            let legacy_key = format!("{}:{}:{}", n.server, n.port, n.name);
            let ov = state
                .role_overrides
                .get(&n.key)
                .or_else(|| state.role_overrides.get(&legacy_key))
                .copied()
                .unwrap_or(RoleOverride::Auto);
            crate::models::NodePublicView {
                id: n.id.clone(),
                key: n.key.clone(),
                tag: n.tag.clone(),
                raw_name: n.name.clone(),
                display_name: if n.display_name.is_empty() {
                    n.name.clone()
                } else {
                    n.display_name.clone()
                },
                country_code: if n.country_code.is_empty() {
                    "WW".to_string()
                } else {
                    n.country_code.clone()
                },
                country_name_ru: n.country_name_ru.clone(),
                subscription_id: n.subscription_id.clone(),
                subscription_name: n.subscription_name.clone(),
                is_reserve: n.is_reserve,
                server: n.server.clone(),
                port: n.port,
                auto_role: n.auto_role,
                role: n.role,
                override_role: ov,
                protocol: n.protocol.clone(),
                needs_xray_bridge: n.needs_xray_bridge,
                bridge_reason: n.bridge_reason.clone(),
                insecure_tls: n.insecure_tls,
            }
        })
        .collect()
}

pub fn user_rule_path(paths: &Paths, list_name: &str) -> Result<std::path::PathBuf, String> {
    let file = match list_name {
        "direct" => "user-direct.json",
        "eu" => "user-eu.json",
        "us" => "user-us.json",
        "block" => "user-block.json",
        _ => return Err(format!("Неизвестный список правил: {list_name}")),
    };
    Ok(paths.root.join("rules").join(file))
}

pub fn normalize_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host.to_string();
    }
    while let Some(rest) = s.strip_prefix("*.") {
        s = rest.to_string();
    }
    let cleaned = s
        .trim()
        .trim_end_matches('.')
        .to_string();
    if cleaned.is_empty() || cleaned == "." || cleaned.contains(' ') || cleaned.contains('*') {
        None
    } else {
        Some(cleaned)
    }
}

pub fn read_user_rule_domains(paths: &Paths, list_name: &str) -> Result<Vec<String>, String> {
    let path = user_rule_path(paths, list_name)?;
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("Не удалось прочитать {}: {e}", path.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Ошибка JSON в {}: {e}", path.display()))?;

    let mut out = Vec::new();
    if let Some(rules) = val.get("rules").and_then(|r| r.as_array()) {
        for r in rules {
            for field in ["domain_suffix", "domain"] {
                if let Some(arr) = r.get(field).and_then(|a| a.as_array()) {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            if !out.contains(&s.to_string()) {
                                out.push(s.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

pub fn add_user_rule_domain(
    paths: &Paths,
    list_name: &str,
    raw_domain: &str,
) -> Result<(String, Vec<String>), String> {
    let dom = normalize_domain(raw_domain)
        .ok_or_else(|| "Введите корректный домен (например, example.com или .ru)".to_string())?;
    let path = user_rule_path(paths, list_name)?;
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut val: Value = if path.exists() {
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("Не удалось прочитать {}: {e}", path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("Ошибка JSON в {}: {e}", path.display()))?
    } else {
        json!({"version": 3, "rules": [{"domain_suffix": []}]})
    };

    ensure_rule_structure(&mut val);
    let rule_obj = val["rules"][0]
        .as_object_mut()
        .ok_or_else(|| "Неверная структура rule_set".to_string())?;

    let in_domain = rule_obj
        .get("domain")
        .and_then(|d| d.as_array())
        .map(|a| a.iter().any(|x| x.as_str() == Some(dom.as_str())))
        .unwrap_or(false);

    let suffix_arr = rule_obj
        .entry("domain_suffix")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| "domain_suffix не является массивом".to_string())?;

    let already = in_domain || suffix_arr.iter().any(|x| x.as_str() == Some(dom.as_str()));

    if !already {
        suffix_arr.push(json!(dom));
        let out_str = serde_json::to_string_pretty(&val).map_err(|e| format!("{e}"))?;
        atomic_write_with_retry(&path, out_str.as_bytes())?;
    }

    let list = read_user_rule_domains(paths, list_name)?;
    Ok((dom, list))
}

pub fn read_user_rule_domains_split(
    paths: &Paths,
    list_name: &str,
) -> Result<(Vec<String>, Vec<String>), String> {
    let path = user_rule_path(paths, list_name)?;
    if !path.exists() {
        return Ok((Vec::new(), Vec::new()));
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("Не удалось прочитать {}: {e}", path.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Ошибка JSON в {}: {e}", path.display()))?;

    let mut suffixes = Vec::new();
    let mut exact = Vec::new();
    if let Some(rules) = val.get("rules").and_then(|r| r.as_array()) {
        for r in rules {
            if let Some(arr) = r.get("domain_suffix").and_then(|a| a.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let own = s.to_string();
                        if !suffixes.contains(&own) {
                            suffixes.push(own);
                        }
                    }
                }
            }
            if let Some(arr) = r.get("domain").and_then(|a| a.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let own = s.to_string();
                        if !exact.contains(&own) {
                            exact.push(own);
                        }
                    }
                }
            }
        }
    }
    Ok((suffixes, exact))
}

pub fn remove_user_rule_domain(
    paths: &Paths,
    list_name: &str,
    domain: &str,
) -> Result<Vec<String>, String> {
    let path = user_rule_path(paths, list_name)?;
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("Не удалось прочитать {}: {e}", path.display()))?;
    let mut val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Ошибка JSON в {}: {e}", path.display()))?;

    let norm = normalize_domain(domain);
    if let Some(rules) = val.get_mut("rules").and_then(|r| r.as_array_mut()) {
        for r in rules {
            for field in ["domain_suffix", "domain"] {
                if let Some(arr) = r.get_mut(field).and_then(|a| a.as_array_mut()) {
                    arr.retain(|x| {
                        let s = x.as_str();
                        s != Some(domain) && (norm.is_none() || s != norm.as_deref())
                    });
                }
            }
        }
    }

    let out_str = serde_json::to_string_pretty(&val).map_err(|e| format!("{e}"))?;
    atomic_write_with_retry(&path, out_str.as_bytes())?;
    read_user_rule_domains(paths, list_name)
}

/// Masks subscription URLs, proxy URIs, auth headers, UUIDs, JSON secret fields, and Windows
/// user profile names from diagnostic log lines in a UTF-8-safe single pass.
pub fn sanitize_log_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;

    while !rest.is_empty() {
        // 0. Strip ANSI CSI escape sequences (e.g. `\x1b[31m`)
        if rest.starts_with("\x1b[") {
            let after_csi = &rest[2..];
            if let Some(end_idx) = after_csi.find(|c: char| ('@'..='~').contains(&c)) {
                rest = &after_csi[end_idx + 1..];
                continue;
            }
        }

        // 1. Proxy / transport / subscription deeplink URIs: redact completely
        if let Some(prefix_len) = [
            "vless://",
            "vmess://",
            "trojan://",
            "shadowsocks://",
            "ss://",
            "hysteria2://",
            "hysteria://",
            "hy2://",
            "tuic://",
            "anytls://",
            "wireguard://",
            "wg://",
            "incy://",
            "ambi://",
            "happ://",
            "socks5h://",
            "socks5://",
            "socks4a://",
            "socks4://",
            "socks://",
            "wss://",
            "ws://",
        ]
        .iter()
        .find_map(|p| {
            rest.as_bytes()
                .get(..p.len())
                .filter(|h| h.eq_ignore_ascii_case(p.as_bytes()))
                .map(|_| p.len())
        }) {
            let end = rest[prefix_len..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>' | ',' | ';'))
                .map(|rel| prefix_len + rel)
                .unwrap_or(rest.len());
            out.push_str("[REDACTED_URI]");
            rest = &rest[end..];
            continue;
        }

        // 2. HTTP(S) URLs: preserve scheme + host, mask userinfo/path/query tokens
        if let Some(scheme_len) = ["https://", "http://"].iter().find_map(|p| {
            rest.as_bytes()
                .get(..p.len())
                .filter(|h| h.eq_ignore_ascii_case(p.as_bytes()))
                .map(|_| p.len())
        }) {
            let end = rest[scheme_len..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>' | ',' | ';'))
                .map(|rel| scheme_len + rel)
                .unwrap_or(rest.len());
            let full = &rest[..end];
            if let Ok(parsed) = url::Url::parse(full) {
                let host = parsed.host_str().unwrap_or("");
                let is_loopback = host.eq_ignore_ascii_case("localhost")
                    || host
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback());
                if is_loopback {
                    out.push_str(parsed.scheme());
                    out.push_str("://");
                    out.push_str(host);
                    if let Some(p) = parsed.port() {
                        out.push(':');
                        out.push_str(&p.to_string());
                    }
                    out.push_str(parsed.path());
                    if parsed.query().is_some() || parsed.fragment().is_some() {
                        out.push_str("?[REDACTED]");
                    }
                } else {
                    out.push_str("[REDACTED_URL]");
                }
            } else {
                out.push_str("[REDACTED_URL]");
            }
            rest = &rest[end..];
            continue;
        }

        // 3. Bearer / Basic auth tokens
        if let Some(hdr_len) = ["Bearer ", "Basic "].iter().find_map(|p| {
            rest.as_bytes()
                .get(..p.len())
                .filter(|h| h.eq_ignore_ascii_case(p.as_bytes()))
                .map(|_| p.len())
        }) {
            out.push_str(&rest[..hdr_len]);
            let after = &rest[hdr_len..];
            let tok_end = after
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '}'))
                .unwrap_or(after.len());
            out.push_str("[REDACTED]");
            rest = &after[tok_end..];
            continue;
        }

        // 4. Key-value secrets (JSON, headers, query/log pairs)
        let prev_char = out.chars().last();
        if let Some((key_raw, sep_end)) = match_secret_kv_prefix(rest, prev_char) {
            out.push_str(key_raw);
            let after = &rest[sep_end..];
            let (quoted, val_start) = if after.starts_with('"') || after.starts_with('\'') {
                (true, 1usize)
            } else {
                (false, 0usize)
            };
            if quoted {
                let quote_ch = after.as_bytes()[0] as char;
                out.push(quote_ch);
                let inner = &after[val_start..];
                let mut val_end = inner.len();
                let mut escaped = false;
                for (idx, ch) in inner.char_indices() {
                    if escaped {
                        escaped = false;
                        continue;
                    }
                    if ch == '\\' {
                        escaped = true;
                        continue;
                    }
                    if ch == quote_ch {
                        val_end = idx;
                        break;
                    }
                }
                out.push_str("[REDACTED]");
                if val_end < inner.len() {
                    out.push(quote_ch);
                    rest = &inner[val_end + 1..];
                } else {
                    rest = "";
                }
            } else if let Some(inner) = after.strip_prefix('[') {
                // Handle bracket-wrapped log values such as sing-box `username=[foo]` without
                // leaving a stray trailing `]` after `[REDACTED]`.
                let val_end = inner.find(']').unwrap_or(inner.len());
                out.push_str("[REDACTED]");
                if val_end < inner.len() {
                    rest = &inner[val_end + 1..];
                } else {
                    rest = "";
                }
            } else {
                let val_end = after
                    .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '}' | ']' | ')' | '&'))
                    .unwrap_or(after.len());
                out.push_str("[REDACTED]");
                rest = &after[val_end..];
            }
            continue;
        }

        // 5. Windows profile path usernames (`\Users\<name>\`)
        if rest
            .as_bytes()
            .get(..7)
            .is_some_and(|h| h.eq_ignore_ascii_case(b"\\users\\") || h.eq_ignore_ascii_case(b"/users/"))
        {
            let sep = rest.as_bytes()[0] as char;
            out.push_str(&rest[..7]);
            let after = &rest[7..];
            let name_end = after
                .find(|c: char| c == '\\' || c == '/' || c.is_whitespace() || c == '"' || c == '\'')
                .unwrap_or(after.len());
            if name_end > 0 {
                out.push_str("<USER>");
                rest = &after[name_end..];
            } else {
                let _ = sep;
                rest = after;
            }
            continue;
        }

        // 6. Standard UUIDs (`8-4-4-4-12` hex)
        if is_uuid_prefix(rest) {
            out.push_str("[REDACTED_UUID]");
            rest = &rest[36..];
            continue;
        }

        let ch = rest.chars().next().unwrap();
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

fn match_secret_kv_prefix(rest: &str, prev_char: Option<char>) -> Option<(&str, usize)> {
    const SECRET_KEYS: &[(&str, bool)] = &[
        ("x-hwid", false),
        ("device_hwid", false),
        ("local_proxy_user", false),
        ("local_proxy_password", false),
        ("username", false),
        ("password", false),
        ("secret", false),
        ("clash_secret", false),
        ("token", false),
        ("private_key", false),
        ("public_key", false),
        ("short_id", false),
        ("privatekey", false),
        ("publickey", false),
        ("shortid", false),
        ("pre_shared_key", false),
        ("exit_ip", false),
        ("authorization", false),
        // Short keys require a non-alphanumeric boundary so words like `bypass=` or `reside=` stay intact.
        ("pass", true),
        ("pbk", true),
        ("sid", true),
        ("auth", true),
        ("uuid", true),
        ("key", true),
    ];
    let bytes = rest.as_bytes();
    let (quote_offset, start_slice) = if bytes.first() == Some(&b'"') {
        (1usize, &rest[1..])
    } else {
        (0usize, rest)
    };
    let prev_is_alnum = quote_offset == 0 && prev_char.is_some_and(|c| c.is_ascii_alphanumeric());
    for &(key, require_word_boundary) in SECRET_KEYS {
        if require_word_boundary && prev_is_alnum {
            continue;
        }
        if start_slice
            .as_bytes()
            .get(..key.len())
            .is_some_and(|h| h.eq_ignore_ascii_case(key.as_bytes()))
        {
            let mut idx = quote_offset + key.len();
            if quote_offset == 1 {
                if bytes.get(idx) != Some(&b'"') {
                    continue;
                }
                idx += 1;
            }
            // Skip optional spaces before `:` or `=`
            while bytes.get(idx).is_some_and(|&b| b == b' ') {
                idx += 1;
            }
            if !matches!(bytes.get(idx), Some(b':') | Some(b'=')) {
                continue;
            }
            idx += 1;
            while bytes.get(idx).is_some_and(|&b| b == b' ') {
                idx += 1;
            }
            return Some((&rest[..idx], idx));
        }
    }
    None
}

fn is_uuid_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 36 {
        return false;
    }
    for (i, &ch) in b[..36].iter().enumerate() {
        let expect_dash = matches!(i, 8 | 13 | 18 | 23);
        if expect_dash {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Reads at most the trailing `max_bytes` of a log file, returning the last `max_lines` sanitized lines.
pub fn read_sanitized_log_tail(path: &Path, max_lines: usize, max_bytes: usize) -> String {
    let Ok(mut file) = fs::File::open(path) else {
        return String::new();
    };
    let Ok(meta) = file.metadata() else {
        return String::new();
    };
    let file_len = meta.len();
    let start_pos = file_len.saturating_sub(max_bytes as u64);
    if start_pos > 0 && file.seek(SeekFrom::Start(start_pos)).is_err() {
        return String::new();
    }
    let mut buf = Vec::with_capacity((file_len - start_pos).min(max_bytes as u64) as usize);
    if file.take(max_bytes as u64).read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    // Drop potentially truncated partial first line when we seeked past offset 0.
    if start_pos > 0 && !lines.is_empty() {
        lines.remove(0);
    }
    let start_idx = lines.len().saturating_sub(max_lines);
    lines[start_idx..]
        .iter()
        .map(|l| sanitize_log_line(l))
        .collect::<Vec<_>>()
        .join("\n")
}

fn ensure_rule_structure(val: &mut Value) {
    if val.get("version").is_none() {
        val["version"] = json!(3);
    }
    if !val.get("rules").map(|r| r.is_array()).unwrap_or(false)
        || val["rules"].as_array().map(|a| a.is_empty()).unwrap_or(true)
    {
        val["rules"] = json!([{"domain_suffix": []}]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{SubscriptionEntry, SubscriptionQuota};

    #[test]
    fn load_state_auto_migrates_limited_subscription_to_reserve_when_not_manual() {
        let tmp_root = std::env::temp_dir().join(format!("rf-vpn-test-store-{}", random_hex(4)));
        let _ = fs::remove_dir_all(&tmp_root);
        let _ = fs::create_dir_all(tmp_root.join("rules"));
        let paths = Paths::resolve_with_data_dir(Some(&tmp_root)).expect("paths should resolve");

        let mut st = AppState::default();
        st.subscriptions.push(SubscriptionEntry {
            id: "sub-limited".into(),
            name: "Ashley".into(),
            source_type: "url".into(),
            url: None,
            raw_content: String::new(),
            node_count: 5,
            updated_at: Some(1700000000),
            last_via: "direct".into(),
            last_error: None,
            ua_profile: "happ".into(),
            custom_ua: String::new(),
            priority: SubscriptionPriority::Primary,
            priority_manual: false,
            userinfo: Some(SubscriptionQuota {
                upload_bytes: 0,
                download_bytes: 500,
                total_bytes: 53_687_091_200, // 50 GiB <= 200 GiB
                expire_at: None,
                fetched_at: 1700000000,
            }),
            update_interval_hours: None,
        });
        st.subscriptions.push(SubscriptionEntry {
            id: "sub-manual".into(),
            name: "LockedPrimary".into(),
            source_type: "url".into(),
            url: None,
            raw_content: String::new(),
            node_count: 5,
            updated_at: Some(1700000000),
            last_via: "direct".into(),
            last_error: None,
            ua_profile: "happ".into(),
            custom_ua: String::new(),
            priority: SubscriptionPriority::Primary,
            priority_manual: true,
            userinfo: Some(SubscriptionQuota {
                upload_bytes: 0,
                download_bytes: 500,
                total_bytes: 53_687_091_200,
                expire_at: None,
                fetched_at: 1700000000,
            }),
            update_interval_hours: None,
        });
        save_state(&paths, &st).expect("save_state should succeed");

        let loaded = load_state(&paths);
        assert_eq!(loaded.subscriptions[0].priority, SubscriptionPriority::Reserve);
        assert_eq!(loaded.subscriptions[1].priority, SubscriptionPriority::Primary);
        let _ = fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn google_com_added_to_us_rules_on_fresh_install_and_once_on_legacy_state() {
        let tmp_fresh = std::env::temp_dir().join(format!("rf-vpn-test-google-fresh-{}", random_hex(4)));
        let _ = fs::remove_dir_all(&tmp_fresh);
        let _ = fs::create_dir_all(tmp_fresh.join("rules"));
        let fresh_paths = Paths::resolve_with_data_dir(Some(&tmp_fresh)).expect("fresh paths");

        let fresh_state = load_state(&fresh_paths);
        assert!(fresh_state.google_ai_migrated_v1);
        let fresh_us = read_user_rule_domains(&fresh_paths, "us").expect("read fresh us rules");
        assert!(fresh_us.iter().any(|d| d == "google.com"));
        let _ = fs::remove_dir_all(&tmp_fresh);

        let tmp_legacy = std::env::temp_dir().join(format!("rf-vpn-test-google-legacy-{}", random_hex(4)));
        let _ = fs::remove_dir_all(&tmp_legacy);
        let _ = fs::create_dir_all(tmp_legacy.join("rules"));
        let legacy_paths = Paths::resolve_with_data_dir(Some(&tmp_legacy)).expect("legacy paths");

        let _ = add_user_rule_domain(&legacy_paths, "us", "gemini.google.com").unwrap();
        let legacy = AppState {
            google_ai_migrated_v1: false,
            ..Default::default()
        };
        save_state(&legacy_paths, &legacy).expect("save legacy");

        let migrated = load_state(&legacy_paths);
        assert!(migrated.google_ai_migrated_v1);
        let domains = read_user_rule_domains(&legacy_paths, "us").expect("read migrated us");
        assert_eq!(domains.iter().filter(|d| d.as_str() == "google.com").count(), 1);

        // Removing google.com afterward must stick because migration flag is now true.
        let after_rm = remove_user_rule_domain(&legacy_paths, "us", "google.com").expect("remove google.com");
        assert!(!after_rm.iter().any(|d| d == "google.com"));
        let reloaded = load_state(&legacy_paths);
        assert!(reloaded.google_ai_migrated_v1);
        let final_domains = read_user_rule_domains(&legacy_paths, "us").expect("read final us");
        assert!(!final_domains.iter().any(|d| d == "google.com"));
        let _ = fs::remove_dir_all(&tmp_legacy);
    }

    #[test]
    fn google_cdn_domains_added_to_us_rules_on_fresh_install_and_once_on_legacy_state() {
        let tmp_fresh = std::env::temp_dir().join(format!("rf-vpn-test-gcdn-fresh-{}", random_hex(4)));
        let _ = fs::remove_dir_all(&tmp_fresh);
        let _ = fs::create_dir_all(tmp_fresh.join("rules"));
        let fresh_paths = Paths::resolve_with_data_dir(Some(&tmp_fresh)).expect("fresh paths");

        let fresh_state = load_state(&fresh_paths);
        assert!(fresh_state.google_cdn_ai_migrated_v1);
        let fresh_us = read_user_rule_domains(&fresh_paths, "us").expect("read fresh us rules");
        assert!(fresh_us.iter().any(|d| d == "googleusercontent.com"));
        assert!(fresh_us.iter().any(|d| d == "gstatic.com"));
        let _ = fs::remove_dir_all(&tmp_fresh);

        let tmp_legacy = std::env::temp_dir().join(format!("rf-vpn-test-gcdn-legacy-{}", random_hex(4)));
        let _ = fs::remove_dir_all(&tmp_legacy);
        let _ = fs::create_dir_all(tmp_legacy.join("rules"));
        let legacy_paths = Paths::resolve_with_data_dir(Some(&tmp_legacy)).expect("legacy paths");

        let _ = add_user_rule_domain(&legacy_paths, "us", "google.com").unwrap();
        let legacy = AppState {
            google_cdn_ai_migrated_v1: false,
            ..Default::default()
        };
        save_state(&legacy_paths, &legacy).expect("save legacy");

        let migrated = load_state(&legacy_paths);
        assert!(migrated.google_cdn_ai_migrated_v1);
        let domains = read_user_rule_domains(&legacy_paths, "us").expect("read migrated us");
        assert_eq!(domains.iter().filter(|d| d.as_str() == "googleusercontent.com").count(), 1);
        assert_eq!(domains.iter().filter(|d| d.as_str() == "gstatic.com").count(), 1);

        let after_rm = remove_user_rule_domain(&legacy_paths, "us", "gstatic.com").expect("remove gstatic.com");
        assert!(!after_rm.iter().any(|d| d == "gstatic.com"));
        let reloaded = load_state(&legacy_paths);
        assert!(reloaded.google_cdn_ai_migrated_v1);
        let final_domains = read_user_rule_domains(&legacy_paths, "us").expect("read final us");
        assert!(!final_domains.iter().any(|d| d == "gstatic.com"));
        assert!(final_domains.iter().any(|d| d == "googleusercontent.com"));
        let _ = fs::remove_dir_all(&tmp_legacy);
    }

    #[test]
    fn sanitize_log_line_masks_secrets_with_cyrillic_and_windows_paths() {
        let dirty = "\x1b[31mОшибка\x1b[0m: C:\\Users\\Иван\\AppData Bearer jwt123 token=tok_abc username=u12345 password=Secret https://sub.secret.invalid/path?k=1 http://127.0.0.1:19097/ui?secret=xyz vless://11111111-1111-4111-8111-111111111111@host:443#Тест uuid=22222222-2222-4222-8222-222222222222";
        let clean = sanitize_log_line(dirty);
        assert!(clean.contains("Ошибка:"));
        assert!(!clean.contains("\x1b["));
        assert!(!clean.contains("Иван"));
        assert!(clean.contains("C:\\Users\\<USER>\\AppData"));
        assert!(!clean.contains("jwt123"));
        assert!(!clean.contains("tok_abc"));
        assert!(!clean.contains("u12345"));
        assert!(!clean.contains("Secret"));
        assert!(!clean.contains("sub.secret.invalid"));
        assert!(clean.contains("[REDACTED_URL]"));
        assert!(clean.contains("http://127.0.0.1:19097/ui?[REDACTED]"));
        assert!(!clean.contains("11111111-1111-4111-8111-111111111111"));
        assert!(!clean.contains("22222222-2222-4222-8222-222222222222"));
    }

    #[test]
    fn load_state_quarantines_corrupt_json_without_silent_clobber() {
        let tmp = std::env::temp_dir().join(format!("rf-vpn-corrupt-state-{}", random_hex(4)));
        let _ = fs::remove_dir_all(&tmp);
        let paths = Paths::resolve_with_data_dir(Some(&tmp)).expect("paths");
        fs::create_dir_all(&paths.data_dir).unwrap();
        let corrupt_payload = "{ not valid json !!!";
        fs::write(&paths.state_file, corrupt_payload).unwrap();

        let loaded = load_state(&paths);
        assert!(loaded.subscriptions.is_empty());

        let backups: Vec<_> = fs::read_dir(&paths.data_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("state.json.corrupt.")
            })
            .collect();
        assert_eq!(backups.len(), 1, "corrupt state.json must be preserved as .corrupt.*.bak");
        assert_eq!(
            fs::read_to_string(backups[0].path()).unwrap(),
            corrupt_payload
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn load_state_migrates_missing_local_proxy_credentials_and_persists() {
        let tmp = std::env::temp_dir().join(format!("rf-vpn-proxy-creds-{}", random_hex(4)));
        let _ = fs::remove_dir_all(&tmp);
        let paths = Paths::resolve_with_data_dir(Some(&tmp)).expect("paths");
        fs::create_dir_all(&paths.data_dir).unwrap();
        let legacy = AppState {
            local_proxy_user: String::new(),
            local_proxy_password: String::new(),
            ..Default::default()
        };
        save_state(&paths, &legacy).unwrap();

        let loaded1 = load_state(&paths);
        assert!(is_valid_local_proxy_token(&loaded1.local_proxy_user));
        assert!(is_valid_local_proxy_token(&loaded1.local_proxy_password));
        assert!(loaded1.local_proxy_user.len() >= 8);
        assert!(loaded1.local_proxy_password.len() >= 12);

        // Second load must return the exact persisted credentials rather than rotating every boot.
        let loaded2 = load_state(&paths);
        assert_eq!(loaded1.local_proxy_user, loaded2.local_proxy_user);
        assert_eq!(loaded1.local_proxy_password, loaded2.local_proxy_password);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sanitize_log_line_covers_new_uris_short_keys_and_preserves_bypass() {
        let sample = "incy://crypt1/secret happ://add/https://sub.test/tok ambi://import?url=x tuic://u:p@h:443 anytls://p@h:443 wireguard://k@h wg://k@h socks4://u:p@h:1080 pbk=PUBKEY sid=abcd pass=mysecret smtp_password=topsecret bypass=true reside=1";
        let out = sanitize_log_line(sample);
        for leaked in ["crypt1/secret", "sub.test/tok", "u:p@h", "p@h", "k@h", "PUBKEY", "abcd", "mysecret", "topsecret"] {
            assert!(!out.contains(leaked), "secret leaked in sanitized line: {leaked} -> {out}");
        }
        assert!(out.contains("bypass=true"), "bypass=true must not be falsely redacted: {out}");
        assert!(out.contains("reside=1"), "reside=1 must not be falsely redacted: {out}");

        let sb_auth = "ERROR [123 1.1s] inbound/mixed[mixed-in]: process connection from 127.0.0.1:63532: http: authentication failed, username=uabc123456, password=SecretPassWord99";
        let sb_out = sanitize_log_line(sb_auth);
        assert!(!sb_out.contains("uabc123456"), "username leaked: {sb_out}");
        assert!(!sb_out.contains("SecretPassWord99"), "password leaked: {sb_out}");

        let sb_brackets = "ERROR [1 0ms] inbound/socks[socks-test]: socks5: authentication failed, username=[auto-eu], password=[SecretPass99]";
        let sb_b_out = sanitize_log_line(sb_brackets);
        assert!(
            sb_b_out.contains("username=[REDACTED], password=[REDACTED]"),
            "bracketed credentials must not leave stray ']': {sb_b_out}"
        );

        let escaped_json = r#"{"password":"ab\"leaked_mid\\ef\"tail","token":"ok\\","safe":"visible"}"#;
        let escaped_out = sanitize_log_line(escaped_json);
        assert!(!escaped_out.contains("leaked_mid"), "escaped quote leaked secret: {escaped_out}");
        assert!(!escaped_out.contains("tail"), "escaped quote tail leaked secret: {escaped_out}");
        assert!(escaped_out.contains(r#""safe":"visible""#), "following JSON field corrupted: {escaped_out}");
    }

    #[test]
    fn save_state_refuses_to_clobber_after_transient_load_error() {
        let tmp = std::env::temp_dir().join(format!("rf-vpn-transient-guard-{}", random_hex(4)));
        let _ = fs::remove_dir_all(&tmp);
        let paths = Paths::resolve_with_data_dir(Some(&tmp)).expect("paths");
        let initial = AppState {
            direct_dns: "1.1.1.1".to_string(),
            ..AppState::default()
        };
        save_state(&paths, &initial).unwrap();

        let guard_state = AppState {
            transient_load_error: true,
            ..AppState::default()
        };
        assert!(save_state(&paths, &guard_state).is_err());

        let preserved = load_state(&paths);
        assert_eq!(preserved.direct_dns, "1.1.1.1");
        let _ = fs::remove_dir_all(&tmp);
    }
}
