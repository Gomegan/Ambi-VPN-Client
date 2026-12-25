use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use rf_vpn_core::backup::{
    apply_backup, build_backup, parse_and_validate_backup, summarize_backup,
};
use rf_vpn_core::clash_api::{
    apply_selector_plan_via_clash, close_connections_for_domain, format_group_delays_line,
    get_connections, get_proxies_state, is_proxied_udp_connection, is_telemetry_connection,
    lookup_proxy_delay_ms, resolve_clash_chain,
};
use rf_vpn_core::geo_update::{read_geo_rules_updated_at, update_rf_geo_databases};
use rf_vpn_core::models::{
    AppMode, AppState, ControlInfo, LocalProxyAuth, NodeRole, RoleOverride, RoutePolicy,
    SubscriptionEntry, SubscriptionPriority, SubscriptionQuota, TrafficScenario, TunStack,
};
use rf_vpn_core::parser::parse_subscription_text;
use rf_vpn_core::paths::{read_control_file_checked, Paths};
use rf_vpn_core::scanner::{probe_node_128kb, ScannerManager};
use rf_vpn_core::singbox_gen::{
    allocate_runtime_ports, build_selector_plan_for_paths, generate_singbox_config_android,
    load_or_create_clash_secret, random_hex, resolve_effective_tun_mtu, SelectorPlan,
};
use rf_vpn_core::store::{
    add_user_rule_domain, atomic_write_with_retry, build_node_public_views,
    generate_local_proxy_credentials, load_scan_cache, load_state, read_sanitized_log_tail,
    read_user_rule_domains, remove_user_rule_domain, reset_user_rule_files_to_defaults,
    resolve_nodes_and_report_from_state, resolve_nodes_from_state, sanitize_log_line, save_state,
};
use rf_vpn_core::updater::{
    check_for_update, is_safe_asset_name, updater_download_file, updater_fetch_text,
    updater_resolve_latest_url, ReleaseAssetKind,
};
use rf_vpn_core::subscriptions::{
    apply_fetched_userinfo, apply_refreshed_userinfo, fetch_subscription_with_fallback,
    normalize_ua_profile, percent_decode_raw, resolve_subscription_input, sanitize_header_str,
    SubscriptionFetchOptions,
};
use rf_vpn_core::xray_gen::{generate_xray_config_ex, XrayGenOptions};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

static GLOBAL_CORE: OnceLock<Mutex<Option<Arc<AndroidCore>>>> = OnceLock::new();

pub struct AndroidCore {
    pub paths: Paths,
    state_lock: Mutex<()>,
    runtime: tokio::runtime::Runtime,
    scanner: ScannerManager,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SubscriptionPublicView {
    id: String,
    name: String,
    has_url: bool,
    node_count: usize,
    updated_at: Option<u64>,
    last_via: String,
    last_error: Option<String>,
    ua_profile: String,
    custom_ua: String,
    priority: SubscriptionPriority,
    priority_manual: bool,
    userinfo: Option<SubscriptionQuota>,
    update_interval_hours: Option<u32>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DomainRulesView {
    direct: Vec<String>,
    eu: Vec<String>,
    us: Vec<String>,
    block: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreparedTunnelPlan {
    singbox_config_path: String,
    xray_config_path: Option<String>,
    control_file_path: String,
    has_xray_bridge: bool,
    clash_port: u16,
    clash_secret: String,
    mixed_port: u16,
    test_socks_port: u16,
    test_socks_password: String,
    telemetry_socks_port: u16,
    telemetry_socks_user: String,
    telemetry_socks_password: String,
    xray_bridge_port: u16,
    mode: AppMode,
    route_policy: RoutePolicy,
    active_scenario: TrafficScenario,
    resolved_eu_target: String,
    resolved_ai_target: String,
    resolved_voice_target: String,
    resolved_udp_target: String,
    auto_mode_active: bool,
    auto_ai_mode_active: bool,
    tun_mtu: u16,
    android_selected_packages: Vec<String>,
    android_excluded_packages: Vec<String>,
    normal_eu_tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum ApiCommand {
    GetSnapshot {
        #[serde(default)]
        refresh_live: bool,
    },
    PrepareTunnel {
        #[serde(default)]
        mode: Option<AppMode>,
        #[serde(default)]
        scan_only: bool,
    },
    NotifyTunnelStopped,
    SetScenario {
        scenario: TrafficScenario,
    },
    SelectMainNode {
        tag: Option<String>,
        #[serde(default)]
        scenario_override: Option<TrafficScenario>,
    },
    SelectAiNode {
        tag: Option<String>,
    },
    SetNodeRole {
        key: String,
        role: RoleOverride,
    },
    AddSubscription {
        name: String,
        source_type: String,
        url_or_raw: String,
        #[serde(default = "default_ua_str")]
        ua_profile: String,
        #[serde(default)]
        custom_ua: String,
        #[serde(default)]
        force_reserve: Option<bool>,
        #[serde(default)]
        allow_http: bool,
    },
    UpdateSubscriptionMeta {
        id: String,
        name: String,
        ua_profile: String,
        #[serde(default)]
        custom_ua: String,
        priority_mode: String,
    },
    RefreshSubscription {
        id: String,
    },
    RefreshAllSubscriptions,
    DeleteSubscription {
        id: String,
    },
    ImportDeeplink {
        input: String,
        #[serde(default)]
        allow_http: bool,
    },
    SetRoutePolicy {
        policy: RoutePolicy,
    },
    SetAndroidPackages {
        selected_packages: Vec<String>,
        excluded_packages: Vec<String>,
    },
    AddDomainRule {
        list_name: String,
        domain: String,
    },
    RemoveDomainRule {
        list_name: String,
        domain: String,
    },
    ResetDomainRules,
    UpdateSettings {
        direct_dns: String,
        #[serde(default)]
        stack: Option<TunStack>,
        #[serde(default)]
        device_hwid: Option<String>,
        #[serde(default)]
        auto_connect_on_launch: Option<bool>,
        #[serde(default)]
        auto_update_subscriptions: Option<bool>,
        #[serde(default)]
        sub_update_interval_hours: Option<u32>,
        #[serde(default)]
        allow_insecure_tls: Option<bool>,
        #[serde(default)]
        force_tls_fragment: Option<bool>,
        #[serde(default)]
        tun_mtu: Option<u16>,
    },
    RegenLocalProxy,
    CheckForUpdate {
        current_version: String,
        #[serde(default)]
        use_active_proxy: bool,
    },
    UpdaterResolveLatestUrl {
        url: String,
        current_version: String,
        #[serde(default)]
        use_active_proxy: bool,
    },
    UpdaterFetchText {
        url: String,
        current_version: String,
        #[serde(default)]
        accept: Option<String>,
        #[serde(default)]
        use_active_proxy: bool,
    },
    UpdaterDownloadFile {
        url: String,
        current_version: String,
        dest_path: String,
        #[serde(default)]
        use_active_proxy: bool,
    },
    UpdateGeoRules,
    StartScan {
        #[serde(default)]
        kind: Option<String>,
        #[serde(default)]
        node_tag: Option<String>,
    },
    StopScan,
    GetScanSnapshot,
    ExportBackup {
        #[serde(default)]
        include_subscriptions: bool,
    },
    ImportBackup {
        raw_json: String,
    },
    ProbeNode128Kb {
        tag: String,
    },
    ReadDiagnostics {
        #[serde(default = "default_diag_lines")]
        max_lines: usize,
    },
}

fn default_ua_str() -> String {
    "happ".to_string()
}

fn default_diag_lines() -> usize {
    120
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_local_port_open(port: u16) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(250)).is_ok()
}

fn live_ctrl_exists(paths: &Paths) -> bool {
    read_control_file_checked(paths)
        .is_some_and(|c| !c.scan_only && is_local_port_open(c.clash_port))
}

fn normalize_package_list(input: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in input {
        let cleaned = raw.trim().to_string();
        if cleaned.is_empty() || cleaned.contains(['\r', '\n', ' ']) {
            continue;
        }
        if seen.insert(cleaned.clone()) {
            out.push(cleaned);
        }
    }
    out
}

fn validate_ipv4_dns(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let ip: std::net::Ipv4Addr = trimmed
        .parse()
        .map_err(|_| "Укажите корректный IPv4-адрес DNS (например, 77.88.8.8)".to_string())?;
    if !rf_vpn_core::http_safe::is_public_routable_ip(std::net::IpAddr::V4(ip)) {
        return Err(
            "Укажите публичный IPv4-адрес DNS-сервера (например, 77.88.8.8 или 1.1.1.1)"
                .to_string(),
        );
    }
    Ok(ip.to_string())
}

fn normalize_hwid(raw: &str) -> Result<String, String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0') && !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(64)
        .collect();
    if cleaned.len() < 4 {
        return Err("HWID должен содержать минимум 4 символа".to_string());
    }
    Ok(cleaned)
}

fn read_tail_sanitized(path: &Path, max_lines: usize) -> String {
    read_sanitized_log_tail(path, max_lines, 256 * 1024)
}

fn sub_public_view(sub: &SubscriptionEntry) -> SubscriptionPublicView {
    SubscriptionPublicView {
        id: sub.id.clone(),
        name: sub.name.clone(),
        has_url: sub.url.as_ref().is_some_and(|u| !u.trim().is_empty()),
        node_count: sub.node_count,
        updated_at: sub.updated_at,
        last_via: sub.last_via.clone(),
        last_error: sub.last_error.as_deref().map(sanitize_log_line),
        ua_profile: sub.ua_profile.clone(),
        custom_ua: sub.custom_ua.clone(),
        priority: sub.priority,
        priority_manual: sub.priority_manual,
        userinfo: sub.userinfo.clone(),
        update_interval_hours: sub.update_interval_hours,
    }
}

fn lock_or_recover<'a, T>(m: &'a Mutex<T>) -> std::sync::MutexGuard<'a, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn looks_like_raw_proxy_payload(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    low.starts_with('{')
        || [
            "vless://",
            "vmess://",
            "trojan://",
            "ss://",
            "shadowsocks://",
            "hysteria2://",
            "hy2://",
            "tuic://",
        ]
        .iter()
        .any(|p| low.starts_with(p))
}

fn extract_raw_proxy_title(raw: &str) -> Option<String> {
    let first_line = raw.lines().find(|l| !l.trim().is_empty())?.trim();
    let (_, frag) = first_line.rsplit_once('#')?;
    let decoded = percent_decode_raw(frag.trim()).unwrap_or_else(|| frag.trim().to_string());
    let cleaned: String = decoded
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(64)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn validate_bypass_plan_available(
    nodes: &[rf_vpn_core::models::Node],
    state: &AppState,
    plan: &SelectorPlan,
) -> Result<(), String> {
    if state.active_scenario != TrafficScenario::Bypass || plan.has_auto_bypass {
        return Ok(());
    }
    let manual_valid = state
        .selected_bypass_tag
        .as_deref()
        .map(|t| nodes.iter().any(|n| n.tag == t && n.role == NodeRole::Bypass))
        .unwrap_or(false);
    if manual_valid {
        return Ok(());
    }
    let has_reserve_bypass = nodes
        .iter()
        .any(|n| n.role == NodeRole::Bypass && n.is_reserve);
    if has_reserve_bypass {
        Err("Нет безлимитных узлов обхода. Лимитный узел обхода выберите вручную на карточке маршрута или в «Серверах».".to_string())
    } else {
        Err("В подписках не найдено узлов обхода белых списков (WL/LTE/Мост).".to_string())
    }
}

impl AndroidCore {
    pub fn new(data_root: &Path) -> Result<Self, String> {
        let paths = Paths::from_data_root(data_root)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .map_err(|e| format!("Не удалось создать Tokio runtime: {e}"))?;
        let scanner = ScannerManager::new();
        {
            let mut st = load_state(&paths);
            if st.stack != TunStack::Gvisor {
                st.stack = TunStack::Gvisor;
                let _ = save_state(&paths, &st);
            }
            scanner.load_cached_results(&paths, &st);
        }
        Ok(Self {
            paths,
            state_lock: Mutex::new(()),
            runtime,
            scanner,
        })
    }

    pub fn handle_command_json(&self, req_json: &str) -> String {
        let parsed: Result<ApiCommand, _> = serde_json::from_str(req_json);
        let cmd = match parsed {
            Ok(c) => c,
            Err(e) => {
                return json!({
                    "ok": false,
                    "error": format!("Некорректный JSON команды: {e}")
                })
                .to_string();
            }
        };

        match self.execute_command(cmd) {
            Ok(data) => json!({ "ok": true, "data": data }).to_string(),
            Err(err) => json!({ "ok": false, "error": err }).to_string(),
        }
    }

    fn validate_update_dest_path(&self, raw: &str) -> Result<PathBuf, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Путь назначения для загрузки пуст".to_string());
        }
        let dest = PathBuf::from(trimmed);
        if dest
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("Путь назначения не должен содержать ..".to_string());
        }
        let file_name = dest
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "Некорректное имя файла назначения".to_string())?;
        let base_name = file_name.strip_suffix(".tmp").unwrap_or(file_name);
        if !is_safe_asset_name(base_name) {
            return Err("Недопустимое имя файла обновления".to_string());
        }
        let parent = dest
            .parent()
            .ok_or_else(|| "Некорректный каталог назначения".to_string())?;
        fs::create_dir_all(parent)
            .map_err(|_| "Не удалось создать каталог для загрузки обновления".to_string())?;
        let parent_canon = fs::canonicalize(parent)
            .map_err(|_| "Не удалось проверить каталог назначения".to_string())?;

        let mut allowed_roots = vec![self.paths.root.join("updates")];
        if let Some(app_dir) = self.paths.root.parent() {
            allowed_roots.push(app_dir.join("cache").join("updates"));
        }
        let allowed = allowed_roots.iter().any(|root| {
            let _ = fs::create_dir_all(root);
            fs::canonicalize(root)
                .map(|r| parent_canon == r)
                .unwrap_or(false)
        });
        if !allowed {
            return Err("Путь загрузки выходит за пределы каталога обновлений Ambi".to_string());
        }
        Ok(parent_canon.join(file_name))
    }

    fn build_snapshot(&self, refresh_live: bool) -> Result<Value, String> {
        let ctrl = read_control_file_checked(&self.paths);
        let tunnel_running = ctrl.as_ref().is_some_and(|c| is_local_port_open(c.clash_port));
        let (resolved_eu_now, resolved_ai_now, resolved_udp_now, ai_delay_ms) =
            if refresh_live && tunnel_running {
                if let Some(ref c) = ctrl {
                    let c_clone = c.clone();
                    if let Ok(proxies) = self.runtime.block_on(get_proxies_state(&c_clone)) {
                        let eu = resolve_clash_chain(&proxies, "proxy-eu");
                        let ai = resolve_clash_chain(&proxies, "proxy-ai");
                        let udp = resolve_clash_chain(&proxies, "proxy-udp");
                        let ai_ms = ai.as_deref().and_then(|t| lookup_proxy_delay_ms(&proxies, t));
                        (eu, ai, udp, ai_ms)
                    } else {
                        (None, None, None, None)
                    }
                } else {
                    (None, None, None, None)
                }
            } else {
                (None, None, None, None)
            };

        let _g = lock_or_recover(&self.state_lock);
        let state = load_state(&self.paths);
        self.scanner.load_cached_results(&self.paths, &state);
        let resolved_raw = resolve_nodes_from_state(&self.paths, &state)
            .map(|(n, _)| n)
            .unwrap_or_default();
        let built_plan = build_selector_plan_for_paths(&self.paths, &resolved_raw, &state).ok();
        let applied_plan = built_plan.as_ref().map(|p| {
            json!({
                "activeScenario": state.active_scenario,
                "resolvedEuTarget": p.eu_target,
                "resolvedAiTarget": p.ai_target,
                "resolvedVoiceTarget": p.voice_target,
                "resolvedUdpTarget": p.udp_target,
                "autoModeActive": p.auto_mode_active,
                "autoAiModeActive": p.ai_auto_mode_active,
            })
        });
        let auto_ai_tag = built_plan
            .as_ref()
            .filter(|p| p.ai_auto_mode_active)
            .and_then(|p| {
                p.best_ai_tag
                    .clone()
                    .or_else(|| p.auto_ai_tags.first().cloned())
                    .or_else(|| p.best_eu_tag.clone())
            });
        let has_insecure_nodes = resolved_raw.iter().any(|n| n.insecure_tls);
        let nodes = build_node_public_views(&resolved_raw, &state);

        let subs: Vec<SubscriptionPublicView> =
            state.subscriptions.iter().map(sub_public_view).collect();
        let domain_rules = DomainRulesView {
            direct: read_user_rule_domains(&self.paths, "direct").unwrap_or_default(),
            eu: read_user_rule_domains(&self.paths, "eu").unwrap_or_default(),
            us: read_user_rule_domains(&self.paths, "us").unwrap_or_default(),
            block: read_user_rule_domains(&self.paths, "block").unwrap_or_default(),
        };

        let local_proxy_dirty = tunnel_running
            && ctrl.as_ref().is_some_and(|c| {
                !c.local_proxy_user.is_empty()
                    && !c.local_proxy_password.is_empty()
                    && (c.local_proxy_user != state.local_proxy_user
                        || c.local_proxy_password != state.local_proxy_password)
            });

        Ok(json!({
            "mode": state.mode,
            "stack": state.stack,
            "routePolicy": state.route_policy,
            "activeScenario": state.active_scenario,
            "directDns": state.direct_dns,
            "deviceHwid": state.device_hwid,
            "localProxyUser": state.local_proxy_user,
            "localProxyPassword": state.local_proxy_password,
            "localProxyDirty": local_proxy_dirty,
            "autoConnectOnLaunch": state.auto_connect_on_launch,
            "autoUpdateSubscriptions": state.auto_update_subscriptions,
            "subUpdateIntervalHours": state.sub_update_interval_hours,
            "allowInsecureTls": state.allow_insecure_tls,
            "forceTlsFragment": state.force_tls_fragment,
            "tunMtu": state.tun_mtu,
            "hasInsecureNodes": has_insecure_nodes,
            "selectedMainTag": state.selected_main_tag,
            "selectedBypassTag": state.selected_bypass_tag,
            "selectedAiTag": state.selected_ai_tag,
            "resolvedEuNow": resolved_eu_now,
            "resolvedAiNow": resolved_ai_now,
            "resolvedUdpNow": resolved_udp_now,
            "aiDelayMs": ai_delay_ms,
            "autoAiTag": auto_ai_tag,
            "androidSelectedPackages": state.android_selected_packages,
            "androidExcludedPackages": state.android_excluded_packages,
            "subscriptions": subs,
            "nodes": nodes,
            "domainRules": domain_rules,
            "geoUpdatedAt": read_geo_rules_updated_at(&self.paths),
            "tunnelRunning": tunnel_running,
            "scanOnly": ctrl.as_ref().is_some_and(|c| c.scan_only),
            "clashPort": ctrl.as_ref().map(|c| c.clash_port),
            "mixedPort": ctrl.as_ref().map(|c| c.mixed_port),
            "scan": self.scanner.get_snapshot(),
            "appliedPlan": applied_plan,
        }))
    }

    fn active_local_proxy_auth(&self) -> Option<LocalProxyAuth> {
        let ctrl = read_control_file_checked(&self.paths)?;
        let auth = ctrl.local_proxy_auth()?;
        if is_local_port_open(auth.port) {
            Some(auth)
        } else {
            None
        }
    }

    fn apply_plan_if_live(&self, plan: &SelectorPlan) -> Result<(), String> {
        if let Some(ctrl) = read_control_file_checked(&self.paths) {
            if is_local_port_open(ctrl.clash_port) {
                self.runtime
                    .block_on(apply_selector_plan_via_clash(&ctrl, plan))?;
            }
        }
        Ok(())
    }

    fn execute_command(&self, cmd: ApiCommand) -> Result<Value, String> {
        match cmd {
            ApiCommand::GetSnapshot { refresh_live } => self.build_snapshot(refresh_live),
            ApiCommand::PrepareTunnel { mode, scan_only } => {
                let ports = allocate_runtime_ports()?;
                let clash_secret = load_or_create_clash_secret(&self.paths.runtime_dir)?;
                let (
                    plan,
                    effective_mode,
                    state,
                    has_xray_bridge,
                    test_socks_password,
                    telemetry_socks_user,
                    telemetry_socks_password,
                ) = {
                    let _g = lock_or_recover(&self.state_lock);
                    let state = load_state(&self.paths);
                    let effective_mode = mode.unwrap_or(state.mode);
                    let (nodes, _) = resolve_nodes_from_state(&self.paths, &state)?;
                    let mut gen_state = state.clone();
                    let plan = if scan_only {
                        match build_selector_plan_for_paths(&self.paths, &nodes, &gen_state) {
                            Ok(p) => p,
                            Err(_) => {
                                gen_state.active_scenario = TrafficScenario::Bypass;
                                build_selector_plan_for_paths(&self.paths, &nodes, &gen_state)?
                            }
                        }
                    } else {
                        if effective_mode == AppMode::Tun
                            && state.route_policy == RoutePolicy::VariantA
                            && state.android_selected_packages.is_empty()
                        {
                            return Err("В режиме «Только выбранные» не выбрано ни одного приложения. Выберите приложения во вкладке «Приложения» или включите «Все, кроме исключений».".to_string());
                        }
                        match build_selector_plan_for_paths(&self.paths, &nodes, &gen_state) {
                            Ok(p) => {
                                validate_bypass_plan_available(&nodes, &gen_state, &p)?;
                                p
                            }
                            Err(e) if gen_state.active_scenario == TrafficScenario::Normal => {
                                gen_state.active_scenario = TrafficScenario::Bypass;
                                match build_selector_plan_for_paths(&self.paths, &nodes, &gen_state)
                                {
                                    Ok(p) => {
                                        validate_bypass_plan_available(&nodes, &gen_state, &p)?;
                                        p
                                    }
                                    Err(_) => return Err(e),
                                }
                            }
                            Err(e) => return Err(e),
                        }
                    };
                    let direct_dns = if state.direct_dns.trim().is_empty() {
                        "77.88.8.8"
                    } else {
                        state.direct_dns.trim()
                    };

                    let scan_cache = load_scan_cache(&self.paths);
                    let per_node_fragment_ids: HashSet<String> = nodes
                        .iter()
                        .filter(|n| {
                            scan_cache
                                .get(&n.key)
                                .or_else(|| scan_cache.get(&n.tag))
                                .filter(|m| {
                                    m.measured_via_bridge.is_none()
                                        || m.measured_via_bridge == Some(n.needs_xray_bridge)
                                })
                                .and_then(|m| m.needs_fragment)
                                == Some(true)
                        })
                        .map(|n| n.id.clone())
                        .collect();
                    let xray_opts = XrayGenOptions {
                        allow_insecure_tls: state.allow_insecure_tls,
                        force_tls_fragment: state.force_tls_fragment,
                        per_node_fragment_ids: (!per_node_fragment_ids.is_empty())
                            .then_some(&per_node_fragment_ids),
                        probed_doh_urls: None,
                        failed_doh_urls: None,
                    };
                    let (xray_routes, has_xray_bridge) = match generate_xray_config_ex(
                        &nodes,
                        ports.xray_bridge_port,
                        direct_dns,
                        &xray_opts,
                    ) {
                            Some((xray_json, routes)) => {
                                let text = serde_json::to_string_pretty(&xray_json)
                                    .map_err(|e| format!("Ошибка сериализации xray.json: {e}"))?;
                                atomic_write_with_retry(&self.paths.xray_cfg, text.as_bytes())
                                    .map_err(|e| {
                                        format!(
                                            "Ошибка записи {}: {e}",
                                            self.paths.xray_cfg.display()
                                        )
                                    })?;
                                (routes, true)
                            }
                            None => {
                                let _ = fs::remove_file(&self.paths.xray_cfg);
                                (Vec::new(), false)
                            }
                        };

                    let sb_gen = generate_singbox_config_android(
                        &self.paths.root,
                        &nodes,
                        &xray_routes,
                        &gen_state,
                        effective_mode,
                        ports,
                        clash_secret.clone(),
                    )?;
                    let sb_text = serde_json::to_string_pretty(&sb_gen.config)
                        .map_err(|e| format!("Ошибка сериализации sing-box.json: {e}"))?;
                    atomic_write_with_retry(&self.paths.singbox_cfg, sb_text.as_bytes()).map_err(
                        |e| format!("Ошибка записи {}: {e}", self.paths.singbox_cfg.display()),
                    )?;

                    let local_proxy_user = sb_gen.local_proxy_user.clone();
                    let local_proxy_password = sb_gen.local_proxy_password.clone();
                    let test_socks_password = sb_gen.test_socks_password.clone();
                    let telemetry_socks_user = sb_gen.telemetry_socks_user.clone();
                    let telemetry_socks_password = sb_gen.telemetry_socks_password.clone();
                    let ctrl = ControlInfo {
                        pid: std::process::id(),
                        port: ports.clash_port,
                        token: clash_secret.clone(),
                        mixed_port: ports.mixed_port,
                        local_proxy_user,
                        local_proxy_password,
                        sysproxy_port: ports.sysproxy_port,
                        test_socks_port: ports.test_socks_port,
                        test_socks_password: test_socks_password.clone(),
                        telemetry_socks_port: ports.telemetry_socks_port,
                        telemetry_socks_user: telemetry_socks_user.clone(),
                        telemetry_socks_password: telemetry_socks_password.clone(),
                        clash_port: ports.clash_port,
                        clash_secret: clash_secret.clone(),
                        mode: effective_mode,
                        local_proxy_only: false,
                        route_policy: state.route_policy,
                        stack: Some(state.stack),
                        tun_mtu: state.tun_mtu,
                        force_tls_fragment: Some(state.force_tls_fragment),
                        allow_insecure_tls: Some(state.allow_insecure_tls),
                        role_overrides_hash: Some(ControlInfo::compute_role_overrides_hash(
                            &state.role_overrides,
                        )),
                        direct_dns: Some(state.direct_dns.trim().to_string()),
                        elevated: true,
                        has_xray_bridge,
                        system_proxy_applied: false,
                        active_node_tags: sb_gen.all_tags,
                        app_rules_hash: None,
                        managed_by_service: true,
                        scan_only,
                    };
                    let ctrl_text = serde_json::to_string_pretty(&ctrl)
                        .map_err(|e| format!("Ошибка сериализации control.json: {e}"))?;
                    atomic_write_with_retry(&self.paths.control_file, ctrl_text.as_bytes())
                        .map_err(|e| {
                            format!(
                                "Ошибка записи {}: {e}",
                                self.paths.control_file.display()
                            )
                        })?;

                    (
                        plan,
                        effective_mode,
                        state,
                        has_xray_bridge,
                        test_socks_password,
                        telemetry_socks_user,
                        telemetry_socks_password,
                    )
                };

                let out = PreparedTunnelPlan {
                    singbox_config_path: self.paths.singbox_cfg.to_string_lossy().into_owned(),
                    xray_config_path: has_xray_bridge
                        .then(|| self.paths.xray_cfg.to_string_lossy().into_owned()),
                    control_file_path: self.paths.control_file.to_string_lossy().into_owned(),
                    has_xray_bridge,
                    clash_port: ports.clash_port,
                    clash_secret,
                    mixed_port: ports.mixed_port,
                    test_socks_port: ports.test_socks_port,
                    test_socks_password,
                    telemetry_socks_port: ports.telemetry_socks_port,
                    telemetry_socks_user,
                    telemetry_socks_password,
                    xray_bridge_port: ports.xray_bridge_port,
                    mode: effective_mode,
                    route_policy: state.route_policy,
                    active_scenario: state.active_scenario,
                    resolved_eu_target: plan.eu_target,
                    resolved_ai_target: plan.ai_target,
                    resolved_voice_target: plan.voice_target,
                    resolved_udp_target: plan.udp_target,
                    auto_mode_active: plan.auto_mode_active,
                    auto_ai_mode_active: plan.ai_auto_mode_active,
                    tun_mtu: resolve_effective_tun_mtu(&state, true),
                    android_selected_packages: state.android_selected_packages,
                    android_excluded_packages: state.android_excluded_packages,
                    normal_eu_tags: plan.normal_eu_tags,
                };
                serde_json::to_value(out).map_err(|e| format!("{e}"))
            }
            ApiCommand::NotifyTunnelStopped => {
                let _ = fs::remove_file(&self.paths.control_file);
                Ok(json!({ "stopped": true }))
            }
            ApiCommand::SetScenario { scenario } => {
                let live_ctrl = read_control_file_checked(&self.paths)
                    .filter(|c| !c.scan_only && is_local_port_open(c.clash_port));
                let plan_opt = {
                    let _g = lock_or_recover(&self.state_lock);
                    let mut s = load_state(&self.paths);
                    s.active_scenario = scenario;
                    if live_ctrl.is_some() {
                        let (nodes, _) = resolve_nodes_from_state(&self.paths, &s)?;
                        let plan = build_selector_plan_for_paths(&self.paths, &nodes, &s)?;
                        validate_bypass_plan_available(&nodes, &s, &plan)?;
                        Some(plan)
                    } else {
                        save_state(&self.paths, &s)?;
                        None
                    }
                };
                if let (Some(ctrl), Some(plan)) = (live_ctrl, plan_opt) {
                    self.runtime
                        .block_on(apply_selector_plan_via_clash(&ctrl, &plan))?;
                    let _g = lock_or_recover(&self.state_lock);
                    let mut s = load_state(&self.paths);
                    s.active_scenario = scenario;
                    save_state(&self.paths, &s)?;
                }
                self.build_snapshot(live_ctrl_exists(&self.paths))
            }
            ApiCommand::SelectMainNode {
                tag,
                scenario_override,
            } => {
                let live = live_ctrl_exists(&self.paths);
                let (next_state, plan_opt) = {
                    let _g = lock_or_recover(&self.state_lock);
                    let mut s = load_state(&self.paths);
                    if let Some(sc) = scenario_override {
                        s.active_scenario = sc;
                    }
                    let (nodes, _) = resolve_nodes_from_state(&self.paths, &s)?;
                    if let Some(ref target) = tag {
                        let Some(node) = nodes
                            .iter()
                            .find(|n| n.tag == *target && n.role != NodeRole::Direct)
                        else {
                            return Err("Выбранный сервер не найден".to_string());
                        };
                        if node.role == NodeRole::Bypass {
                            if scenario_override == Some(TrafficScenario::Normal) {
                                return Err(
                                    "Сервер обхода блокировок нельзя выбрать в обычном режиме"
                                        .to_string(),
                                );
                            }
                            if scenario_override.is_none() {
                                s.active_scenario = TrafficScenario::Bypass;
                            }
                            s.selected_bypass_tag = Some(target.clone());
                        } else {
                            if scenario_override == Some(TrafficScenario::Bypass) {
                                return Err(
                                    "В режиме обхода блокировок выберите сервер с ролью «Обход»"
                                        .to_string(),
                                );
                            }
                            if scenario_override.is_none() {
                                s.active_scenario = TrafficScenario::Normal;
                            }
                            s.selected_main_tag = Some(target.clone());
                        }
                    } else {
                        s.active_scenario = TrafficScenario::Normal;
                        s.selected_main_tag = None;
                        s.selected_bypass_tag = None;
                    }
                    if live {
                        let p = build_selector_plan_for_paths(&self.paths, &nodes, &s)?;
                        validate_bypass_plan_available(&nodes, &s, &p)?;
                        (
                            Some((
                                s.active_scenario,
                                s.selected_main_tag.clone(),
                                s.selected_bypass_tag.clone(),
                            )),
                            Some(p),
                        )
                    } else {
                        save_state(&self.paths, &s)?;
                        (None, None)
                    }
                };
                if let (Some((active_sc, sel_main, sel_bypass)), Some(plan)) = (next_state, plan_opt) {
                    self.apply_plan_if_live(&plan)?;
                    let _g = lock_or_recover(&self.state_lock);
                    let mut s = load_state(&self.paths);
                    s.active_scenario = active_sc;
                    s.selected_main_tag = sel_main;
                    s.selected_bypass_tag = sel_bypass;
                    save_state(&self.paths, &s)?;
                }
                self.build_snapshot(live)
            }
            ApiCommand::SelectAiNode { tag } => {
                let live = live_ctrl_exists(&self.paths);
                let plan_opt = {
                    let _g = lock_or_recover(&self.state_lock);
                    let mut s = load_state(&self.paths);
                    let (nodes, _) = resolve_nodes_from_state(&self.paths, &s)?;
                    if let Some(ref target) = tag {
                        let Some(node) = nodes
                            .iter()
                            .find(|n| n.tag == *target && n.role != NodeRole::Direct)
                        else {
                            return Err("Выбранный сервер для ИИ не найден".to_string());
                        };
                        if s.active_scenario == TrafficScenario::Normal
                            && node.role == NodeRole::Bypass
                        {
                            return Err(
                                "Сервер обхода блокировок нельзя назначить на ИИ в обычном режиме"
                                    .to_string(),
                            );
                        }
                    }
                    s.selected_ai_tag = tag.clone();
                    if live {
                        Some(build_selector_plan_for_paths(&self.paths, &nodes, &s)?)
                    } else {
                        save_state(&self.paths, &s)?;
                        None
                    }
                };
                if let Some(plan) = plan_opt {
                    self.apply_plan_if_live(&plan)?;
                    let _g = lock_or_recover(&self.state_lock);
                    let mut s = load_state(&self.paths);
                    s.selected_ai_tag = tag;
                    save_state(&self.paths, &s)?;
                }
                self.build_snapshot(live)
            }
            ApiCommand::SetNodeRole { key, role } => {
                let _g = lock_or_recover(&self.state_lock);
                let mut s = load_state(&self.paths);
                if role == RoleOverride::Auto {
                    s.role_overrides.remove(&key);
                } else {
                    s.role_overrides.insert(key, role);
                }
                save_state(&self.paths, &s)?;
                drop(_g);
                self.build_snapshot(false)
            }
            ApiCommand::AddSubscription {
                name,
                source_type,
                url_or_raw,
                ua_profile,
                custom_ua,
                force_reserve,
                allow_http,
            } => self.add_subscription_inner(
                name,
                source_type,
                url_or_raw,
                ua_profile,
                custom_ua,
                force_reserve,
                allow_http,
            ),
            ApiCommand::UpdateSubscriptionMeta {
                id,
                name,
                ua_profile,
                custom_ua,
                priority_mode,
            } => {
                let norm_ua = normalize_ua_profile(&ua_profile);
                let clean_custom_ua = sanitize_header_str(&custom_ua);
                if norm_ua == "custom" && clean_custom_ua.is_empty() {
                    return Err("Для профиля «Свой User-Agent» укажите строку User-Agent".to_string());
                }
                let _g = lock_or_recover(&self.state_lock);
                let mut s = load_state(&self.paths);
                let sub = s
                    .subscriptions
                    .iter_mut()
                    .find(|x| x.id == id)
                    .ok_or_else(|| "Подписка не найдена".to_string())?;
                let trimmed_name = name.trim();
                if !trimmed_name.is_empty() {
                    sub.name = trimmed_name.to_string();
                }
                sub.ua_profile = norm_ua;
                sub.custom_ua = clean_custom_ua;
                match priority_mode.trim().to_ascii_lowercase().as_str() {
                    "primary" => {
                        sub.priority = SubscriptionPriority::Primary;
                        sub.priority_manual = true;
                    }
                    "reserve" => {
                        sub.priority = SubscriptionPriority::Reserve;
                        sub.priority_manual = true;
                    }
                    _ => {
                        sub.priority_manual = false;
                        apply_fetched_userinfo(sub, None);
                    }
                }
                save_state(&self.paths, &s)?;
                drop(_g);
                self.build_snapshot(false)
            }
            ApiCommand::RefreshSubscription { id } => {
                self.refresh_subscription_inner(&id)?;
                self.build_snapshot(false)
            }
            ApiCommand::RefreshAllSubscriptions => {
                let subs_to_refresh: Vec<(String, String)> = {
                    let _g = lock_or_recover(&self.state_lock);
                    load_state(&self.paths)
                        .subscriptions
                        .into_iter()
                        .filter(|s| s.source_type == "url" && s.url.is_some())
                        .map(|s| (s.id, s.name))
                        .collect()
                };
                let mut ok_count = 0usize;
                let mut failures: Vec<String> = Vec::new();
                for (id, name) in subs_to_refresh {
                    match self.refresh_subscription_inner(&id) {
                        Ok(()) => ok_count += 1,
                        Err(e) => failures.push(format!("{name}: {e}")),
                    }
                }
                if ok_count == 0 && !failures.is_empty() {
                    return Err(format!(
                        "Не удалось обновить подписки: {}",
                        failures.join("; ")
                    ));
                }
                self.build_snapshot(false)
            }
            ApiCommand::DeleteSubscription { id } => {
                let _g = lock_or_recover(&self.state_lock);
                let mut s = load_state(&self.paths);
                let prev = s.subscriptions.len();
                s.subscriptions.retain(|x| x.id != id);
                if s.subscriptions.len() == prev {
                    return Err("Подписка не найдена".to_string());
                }
                save_state(&self.paths, &s)?;
                drop(_g);
                self.build_snapshot(false)
            }
            ApiCommand::ImportDeeplink { input, allow_http } => {
                if looks_like_raw_proxy_payload(&input) {
                    let name = extract_raw_proxy_title(&input)
                        .unwrap_or_else(|| "Импорт узлов".to_string());
                    return self.add_subscription_inner(
                        name,
                        "raw".to_string(),
                        input,
                        "happ".to_string(),
                        String::new(),
                        None,
                        allow_http,
                    );
                }
                let resolved = resolve_subscription_input(&input)?;
                let name = resolved.suggested_name.unwrap_or_default();
                let ua_profile = if resolved.from_incy_crypt {
                    "incy".to_string()
                } else {
                    "happ".to_string()
                };
                self.add_subscription_inner(
                    name,
                    "url".to_string(),
                    resolved.fetch_url,
                    ua_profile,
                    String::new(),
                    None,
                    allow_http,
                )
            }
            ApiCommand::SetRoutePolicy { policy } => {
                let _g = lock_or_recover(&self.state_lock);
                let mut s = load_state(&self.paths);
                s.route_policy = policy;
                save_state(&self.paths, &s)?;
                drop(_g);
                self.build_snapshot(false)
            }
            ApiCommand::SetAndroidPackages {
                selected_packages,
                excluded_packages,
            } => {
                let _g = lock_or_recover(&self.state_lock);
                let mut s = load_state(&self.paths);
                s.android_selected_packages = normalize_package_list(selected_packages);
                s.android_excluded_packages = normalize_package_list(excluded_packages);
                save_state(&self.paths, &s)?;
                drop(_g);
                self.build_snapshot(false)
            }
            ApiCommand::AddDomainRule { list_name, domain } => {
                let added_dom = {
                    let _g = lock_or_recover(&self.state_lock);
                    let (dom, _) = add_user_rule_domain(&self.paths, &list_name, &domain)?;
                    dom
                };
                if let Some(ctrl) = read_control_file_checked(&self.paths) {
                    let _ = self
                        .runtime
                        .block_on(close_connections_for_domain(&ctrl, &added_dom));
                }
                self.build_snapshot(false)
            }
            ApiCommand::RemoveDomainRule { list_name, domain } => {
                {
                    let _g = lock_or_recover(&self.state_lock);
                    let _ = remove_user_rule_domain(&self.paths, &list_name, &domain)?;
                }
                if let Some(ctrl) = read_control_file_checked(&self.paths) {
                    let _ = self
                        .runtime
                        .block_on(close_connections_for_domain(&ctrl, &domain));
                }
                self.build_snapshot(false)
            }
            ApiCommand::ResetDomainRules => {
                let _g = lock_or_recover(&self.state_lock);
                reset_user_rule_files_to_defaults(&self.paths)?;
                drop(_g);
                self.build_snapshot(false)
            }
            ApiCommand::UpdateSettings {
                direct_dns,
                stack,
                device_hwid,
                auto_connect_on_launch,
                auto_update_subscriptions,
                sub_update_interval_hours,
                allow_insecure_tls,
                force_tls_fragment,
                tun_mtu,
            } => {
                let valid_dns = validate_ipv4_dns(&direct_dns)?;
                let valid_hwid = match device_hwid {
                    Some(raw) => Some(normalize_hwid(&raw)?),
                    None => None,
                };
                let _g = lock_or_recover(&self.state_lock);
                let mut s = load_state(&self.paths);
                s.direct_dns = valid_dns;
                // Android VpnService always uses gVisor (Mixed TCP NAT fails under non-root per-app UID routing).
                let _ = stack;
                s.stack = TunStack::Gvisor;
                if let Some(hwid) = valid_hwid {
                    s.device_hwid = hwid;
                }
                if let Some(auto_conn) = auto_connect_on_launch {
                    s.auto_connect_on_launch = auto_conn;
                }
                if let Some(auto_upd) = auto_update_subscriptions {
                    s.auto_update_subscriptions = auto_upd;
                }
                if let Some(hours) = sub_update_interval_hours {
                    s.sub_update_interval_hours = hours.clamp(1, 168);
                }
                if let Some(allow_insecure) = allow_insecure_tls {
                    s.allow_insecure_tls = allow_insecure;
                }
                if let Some(force_frag) = force_tls_fragment {
                    s.force_tls_fragment = force_frag;
                }
                if let Some(mtu) = tun_mtu {
                    s.tun_mtu = if mtu == 0 {
                        None
                    } else {
                        Some(mtu.clamp(1280, 1500))
                    };
                }
                save_state(&self.paths, &s)?;
                drop(_g);
                self.build_snapshot(false)
            }
            ApiCommand::RegenLocalProxy => {
                {
                    let _g = lock_or_recover(&self.state_lock);
                    let mut s = load_state(&self.paths);
                    let (user, pass) = generate_local_proxy_credentials();
                    s.local_proxy_user = user;
                    s.local_proxy_password = pass;
                    save_state(&self.paths, &s)?;
                }
                self.build_snapshot(false)
            }
            ApiCommand::CheckForUpdate {
                current_version,
                use_active_proxy,
            } => {
                let proxy = if use_active_proxy {
                    self.active_local_proxy_auth()
                } else {
                    None
                };
                let info = self.runtime.block_on(check_for_update(
                    &current_version,
                    ReleaseAssetKind::AndroidApk,
                    proxy.as_ref(),
                ))?;
                Ok(json!({ "update": info }))
            }
            ApiCommand::UpdaterResolveLatestUrl {
                url,
                current_version,
                use_active_proxy,
            } => {
                let proxy = if use_active_proxy {
                    self.active_local_proxy_auth()
                } else {
                    None
                };
                let resolved = self.runtime.block_on(updater_resolve_latest_url(
                    &url,
                    &current_version,
                    proxy.as_ref(),
                ))?;
                Ok(json!({ "finalUrl": resolved }))
            }
            ApiCommand::UpdaterFetchText {
                url,
                current_version,
                accept,
                use_active_proxy,
            } => {
                let proxy = if use_active_proxy {
                    self.active_local_proxy_auth()
                } else {
                    None
                };
                let text = self.runtime.block_on(updater_fetch_text(
                    &url,
                    &current_version,
                    proxy.as_ref(),
                    accept.as_deref(),
                ))?;
                Ok(json!({ "text": text }))
            }
            ApiCommand::UpdaterDownloadFile {
                url,
                current_version,
                dest_path,
                use_active_proxy,
            } => {
                let safe_dest = self.validate_update_dest_path(&dest_path)?;
                let proxy = if use_active_proxy {
                    self.active_local_proxy_auth()
                } else {
                    None
                };
                let sha256 = self.runtime.block_on(updater_download_file(
                    &url,
                    &current_version,
                    &safe_dest,
                    proxy.as_ref(),
                ))?;
                Ok(json!({ "sha256": sha256 }))
            }
            ApiCommand::UpdateGeoRules => {
                let proxy = self.active_local_proxy_auth();
                let summary = self
                    .runtime
                    .block_on(update_rf_geo_databases(&self.paths, proxy.as_ref()))?;
                Ok(json!({
                    "geoipBytes": summary.geoip_bytes,
                    "geositeBytes": summary.geosite_bytes,
                    "via": summary.via,
                    "updatedAt": summary.updated_at,
                }))
            }
            ApiCommand::StartScan { kind, node_tag } => {
                let state = {
                    let _g = lock_or_recover(&self.state_lock);
                    load_state(&self.paths)
                };
                let handle = self.runtime.handle();
                match kind.as_deref().unwrap_or("full") {
                    "ping" => self
                        .scanner
                        .start_ping_scan(handle, self.paths.clone(), state)?,
                    "reserve" => self.scanner.start_reserve_scan(
                        handle,
                        self.paths.clone(),
                        state,
                    )?,
                    "single" => {
                        let tag = node_tag
                            .map(|t| t.trim().to_string())
                            .filter(|t| !t.is_empty())
                            .ok_or_else(|| "Не указан тег узла для теста скорости".to_string())?;
                        self.scanner.start_single_speed_test(
                            handle,
                            self.paths.clone(),
                            state,
                            tag,
                        )?;
                    }
                    _ => self
                        .scanner
                        .start_scan(handle, self.paths.clone(), state)?,
                }
                serde_json::to_value(self.scanner.get_snapshot()).map_err(|e| format!("{e}"))
            }
            ApiCommand::StopScan => {
                self.scanner.request_stop();
                serde_json::to_value(self.scanner.get_snapshot()).map_err(|e| format!("{e}"))
            }
            ApiCommand::GetScanSnapshot => {
                serde_json::to_value(self.scanner.get_snapshot()).map_err(|e| format!("{e}"))
            }
            ApiCommand::ExportBackup {
                include_subscriptions,
            } => {
                let _g = lock_or_recover(&self.state_lock);
                let state = load_state(&self.paths);
                let backup = build_backup(&self.paths, &state, include_subscriptions)?;
                let raw_json = serde_json::to_string_pretty(&backup)
                    .map_err(|e| format!("Ошибка сериализации бэкапа: {e}"))?;
                Ok(json!({ "backupJson": raw_json }))
            }
            ApiCommand::ImportBackup { raw_json } => {
                let parsed = parse_and_validate_backup(&raw_json)?;
                let summary = {
                    let _g = lock_or_recover(&self.state_lock);
                    let mut state = load_state(&self.paths);
                    let res = apply_backup(&self.paths, &mut state, &parsed)?;
                    if state.stack != TunStack::Gvisor {
                        state.stack = TunStack::Gvisor;
                        save_state(&self.paths, &state)?;
                    }
                    res
                };
                let info = summarize_backup(&parsed);
                Ok(json!({
                    "appsCount": summary.apps_count,
                    "domainsCount": summary.domains_count,
                    "overridesCount": summary.overrides_count,
                    "subscriptionsImported": info.subscriptions_imported,
                }))
            }
            ApiCommand::ProbeNode128Kb { tag } => {
                let ctrl = read_control_file_checked(&self.paths)
                    .ok_or_else(|| "Туннель не запущен".to_string())?;
                if ctrl.test_socks_port == 0 {
                    return Err("Тестовый SOCKS5-порт недоступен".to_string());
                }
                let (ok, ttfb_ms, probe_bytes, status_text) = self.runtime.block_on(
                    probe_node_128kb(&tag, &ctrl.test_socks_password, ctrl.test_socks_port, 12),
                );
                Ok(json!({
                    "ok": ok,
                    "ttfbMs": ttfb_ms,
                    "probeBytes": probe_bytes,
                    "statusText": status_text,
                }))
            }
            ApiCommand::ReadDiagnostics { max_lines } => {
                let ctrl = read_control_file_checked(&self.paths);
                let (st, resolved_nodes, unsupported_reasons) = {
                    let _g = lock_or_recover(&self.state_lock);
                    let st = load_state(&self.paths);
                    let (resolved_nodes, _, unsupported_reasons) =
                        resolve_nodes_and_report_from_state(&self.paths, &st)
                            .unwrap_or_else(|_| (Vec::new(), false, Vec::new()));
                    (st, resolved_nodes, unsupported_reasons)
                };
                let tunnel_live = ctrl.as_ref().is_some_and(|c| is_local_port_open(c.clash_port));
                let singbox_log = read_tail_sanitized(&self.paths.singbox_log, max_lines);
                let xray_log = read_tail_sanitized(&self.paths.xray_log, max_lines);
                let runner_log = read_tail_sanitized(&self.paths.runner_log, max_lines);
                let status_str = if tunnel_live {
                    if ctrl.as_ref().is_some_and(|c| c.scan_only) {
                        "Сканирование"
                    } else {
                        "Подключено"
                    }
                } else {
                    "Отключено"
                };
                let stack_str = match st.stack {
                    TunStack::Gvisor => "gVisor",
                    TunStack::Mixed => "Mixed",
                    TunStack::System => "System",
                };
                let effective_mtu = resolve_effective_tun_mtu(&st, true);
                let mtu_label = match st.tun_mtu {
                    Some(v) => format!("{v} (вручную)"),
                    None => format!("{effective_mtu} (авто)"),
                };
                let policy_str = match st.route_policy {
                    RoutePolicy::VariantA => "Только выбранные",
                    RoutePolicy::VariantB => "Все, кроме исключений",
                };
                let scenario_str = match st.active_scenario {
                    TrafficScenario::Normal => "Обычный",
                    TrafficScenario::Bypass => "Обход блокировок",
                };
                let xray_str = match ctrl.as_ref() {
                    Some(c) if c.has_xray_bridge => "активен",
                    Some(_) => "не требуется",
                    None => "—",
                };

                let node_by_tag: HashMap<&str, &rf_vpn_core::models::Node> =
                    resolved_nodes.iter().map(|n| (n.tag.as_str(), n)).collect();
                let describe_node = |tag: &str| -> String {
                    if let Some(n) = node_by_tag.get(tag) {
                        if n.needs_xray_bridge {
                            format!(
                                "{tag} [{} · Xray-мост: {}]",
                                n.protocol,
                                n.bridge_reason.as_deref().unwrap_or("bridge")
                            )
                        } else {
                            format!("{tag} [{} · sing-box]", n.protocol)
                        }
                    } else {
                        tag.to_string()
                    }
                };

                let mut live_route_lines = Vec::new();
                if tunnel_live {
                    if let Some(ref c) = ctrl {
                        if let Ok(proxies) = self.runtime.block_on(get_proxies_state(c)) {
                            let eu_chain = resolve_clash_chain(&proxies, "proxy-eu")
                                .map(|t| describe_node(&t))
                                .unwrap_or_else(|| "—".to_string());
                            let auto_eu_now = proxies
                                .get("auto-eu")
                                .and_then(|e| e.now.as_deref())
                                .map(describe_node)
                                .unwrap_or_else(|| "—".to_string());
                            let udp_chain = resolve_clash_chain(&proxies, "proxy-udp")
                                .map(|t| describe_node(&t))
                                .unwrap_or_else(|| "—".to_string());
                            let auto_udp_now = proxies
                                .get("auto-udp")
                                .and_then(|e| e.now.as_deref())
                                .map(describe_node)
                                .unwrap_or_else(|| "—".to_string());
                            let ai_chain = resolve_clash_chain(&proxies, "proxy-ai")
                                .map(|t| describe_node(&t))
                                .unwrap_or_else(|| "—".to_string());
                            let proxy_eu_sel = proxies
                                .get("proxy-eu")
                                .and_then(|e| e.now.as_deref())
                                .unwrap_or("—");
                            let proxy_udp_sel = proxies
                                .get("proxy-udp")
                                .and_then(|e| e.now.as_deref())
                                .unwrap_or("—");
                            let proxy_voice_sel = proxies
                                .get("proxy-voice")
                                .and_then(|e| e.now.as_deref())
                                .unwrap_or("—");
                            let voice_chain = resolve_clash_chain(&proxies, "proxy-voice")
                                .map(|t| describe_node(&t))
                                .unwrap_or_else(|| "—".to_string());
                            let proxy_ai_sel = proxies
                                .get("proxy-ai")
                                .and_then(|e| e.now.as_deref())
                                .unwrap_or("—");
                            let ai_resolved_tag = resolve_clash_chain(&proxies, "proxy-ai");
                            let ai_delay_str = ai_resolved_tag
                                .as_deref()
                                .and_then(|t| lookup_proxy_delay_ms(&proxies, t))
                                .map(|ms| format!(" ({ms}ms)"))
                                .unwrap_or_default();

                            live_route_lines.push(format!("proxy-eu ({proxy_eu_sel}) -> {eu_chain}"));
                            live_route_lines.push(format!("auto-eu -> now: {auto_eu_now}"));
                            live_route_lines.push(format!("proxy-udp ({proxy_udp_sel}) -> {udp_chain}"));
                            live_route_lines.push(format!("auto-udp -> now: {auto_udp_now}"));
                            live_route_lines.push(format!("proxy-voice ({proxy_voice_sel}) -> {voice_chain}"));
                            live_route_lines.push(format!(
                                "proxy-ai ({proxy_ai_sel}) -> {ai_chain}{ai_delay_str}"
                            ));

                            for grp in ["auto-eu", "auto-udp", "auto-ai"] {
                                if let Some(line) = format_group_delays_line(&proxies, grp, 12) {
                                    live_route_lines.push(line);
                                }
                            }
                        }

                        let scan_cache = load_scan_cache(&self.paths);
                        let udp_cache_parts: Vec<String> = resolved_nodes
                            .iter()
                            .filter_map(|n| {
                                let m = scan_cache.get(&n.key)?;
                                let ok = m.udp_ok?;
                                if !ok {
                                    Some(format!("{}:FAIL", n.tag))
                                } else {
                                    let loss = m.udp_loss_pct.unwrap_or(0);
                                    let rtt = m.udp_rtt_ms.unwrap_or(0);
                                    let jit = m.udp_jitter_ms.unwrap_or(0);
                                    Some(format!("{}:{}ms/j{}/loss{}%", n.tag, rtt, jit, loss))
                                }
                            })
                            .take(10)
                            .collect();
                        if !udp_cache_parts.is_empty() {
                            live_route_lines.push(format!("UDP STUN кэш: {}", udp_cache_parts.join(", ")));
                        }

                        if let Ok(conns) = self.runtime.block_on(get_connections(c)) {
                            let visible_conns: Vec<_> = conns
                                .iter()
                                .filter(|x| !is_telemetry_connection(x))
                                .collect();
                            let total_conns = visible_conns.len();
                            let udp_conns = visible_conns
                                .iter()
                                .filter(|x| x.metadata.network.eq_ignore_ascii_case("udp"))
                                .count();
                            let proxied_udp = visible_conns
                                .iter()
                                .filter(|x| is_proxied_udp_connection(x))
                                .count();
                            let bridge_conns = visible_conns
                                .iter()
                                .filter(|x| {
                                    x.chains.iter().any(|ch| {
                                        node_by_tag
                                            .get(ch.as_str())
                                            .is_some_and(|n| n.needs_xray_bridge)
                                    })
                                })
                                .count();
                            live_route_lines.push(format!(
                                "Соединения: всего {total_conns}, UDP: {udp_conns} (прокси: {proxied_udp}), через Xray-мост: {bridge_conns}"
                            ));
                        }
                    }
                }

                let watchdog_path = self.paths.runtime_dir.join("watchdog-diag.json");
                let mut watchdog_lines = Vec::new();
                let mut udp_timeline_lines = Vec::new();
                if let Ok(raw) = fs::read_to_string(&watchdog_path) {
                    if let Ok(wd) = serde_json::from_str::<Value>(&raw) {
                        if let Some(ping_ok) = wd.get("xrayPingOk").and_then(|v| v.as_bool()) {
                            let ms = wd.get("xrayPingMs").and_then(|v| v.as_i64()).unwrap_or(-1);
                            watchdog_lines.push(format!(
                                ":xray ping: {} ({ms} ms)",
                                if ping_ok { "ОК" } else { "нет ответа" }
                            ));
                        }
                        if let Some(doh) = wd.get("dohSummary").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                            watchdog_lines.push(format!("Xray DoH probe: {}", sanitize_log_line(doh)));
                        }
                        if let Some(p128) = wd.get("last128kb").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                            watchdog_lines.push(format!("Проба 128 КБ: {}", sanitize_log_line(p128)));
                        }
                        if let Some(dem) = wd.get("demoted").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                            watchdog_lines.push(format!("Пониженные узлы (30м): {}", sanitize_log_line(dem)));
                        }
                        if let Some(br) = wd.get("bypassReason").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                            watchdog_lines.push(format!("Автообход (причина): {}", sanitize_log_line(br)));
                        }
                        if let Some(arr) = wd.get("udpTimeline").and_then(|v| v.as_array()) {
                            for item in arr {
                                if let Some(line) = item.as_str().filter(|s| !s.trim().is_empty()) {
                                    udp_timeline_lines.push(sanitize_log_line(line));
                                }
                            }
                        }
                    }
                }

                let native_cnt = resolved_nodes.iter().filter(|n| !n.needs_xray_bridge).count();
                let bridge_cnt = resolved_nodes.iter().filter(|n| n.needs_xray_bridge).count();
                let pkg_info = match st.route_policy {
                    RoutePolicy::VariantA => format!("выбрано {}", st.android_selected_packages.len()),
                    RoutePolicy::VariantB => format!("исключено {}", st.android_excluded_packages.len()),
                };

                let mut extra_sections = Vec::new();
                extra_sections.push(format!(
                    "Узлов: {} (sing-box: {native_cnt}, Xray-мост: {bridge_cnt}, не распознано: {})",
                    resolved_nodes.len(),
                    unsupported_reasons.len()
                ));
                if !unsupported_reasons.is_empty() {
                    let preview: Vec<String> = unsupported_reasons
                        .iter()
                        .take(4)
                        .map(|s| sanitize_log_line(s))
                        .collect();
                    extra_sections.push(format!("Пропущено при парсинге: {}", preview.join("; ")));
                }
                extra_sections.extend(live_route_lines);
                extra_sections.extend(watchdog_lines);
                let extra_block = if extra_sections.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", extra_sections.join("\n"))
                };

                let udp_timeline_block = if udp_timeline_lines.is_empty() {
                    "активных UDP-сессий не фиксировалось".to_string()
                } else {
                    udp_timeline_lines.join("\n")
                };

                let report_text = format!(
                    "Ambi Android — Диагностический отчёт\n\
                     Статус: {status_str}\n\
                     Сценарий: {scenario_str}\n\
                     Стек TUN: {stack_str} (MTU: {mtu_label})\n\
                     Охват приложений: {policy_str} ({pkg_info})\n\
                     Прямой РФ DNS: {}\n\
                     Подписок: {}\n\
                     Xray-мост: {xray_str}\n\
                     {extra_block}\n\
                     === Мониторинг UDP (12с) и смены сети ===\n{udp_timeline_block}\n\n\
                     === sing-box.log ===\n{}\n\n\
                     === xray.log ===\n{}\n",
                    st.direct_dns,
                    st.subscriptions.len(),
                    if singbox_log.is_empty() { "пуст" } else { &singbox_log },
                    if xray_log.is_empty() { "пуст" } else { &xray_log },
                );
                Ok(json!({
                    "tunnelRunning": tunnel_live,
                    "mode": st.mode,
                    "stack": st.stack,
                    "routePolicy": st.route_policy,
                    "activeScenario": st.active_scenario,
                    "directDns": st.direct_dns,
                    "singboxLog": singbox_log,
                    "xrayLog": xray_log,
                    "runnerLog": runner_log,
                    "reportText": report_text,
                }))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_subscription_inner(
        &self,
        name: String,
        source_type: String,
        url_or_raw: String,
        ua_profile: String,
        custom_ua: String,
        force_reserve: Option<bool>,
        allow_http: bool,
    ) -> Result<Value, String> {
        let norm_ua = normalize_ua_profile(&ua_profile);
        let clean_custom_ua = sanitize_header_str(&custom_ua);
        if norm_ua == "custom" && clean_custom_ua.is_empty() {
            return Err("Для профиля «Свой User-Agent» укажите строку User-Agent".to_string());
        }

        let clean_input = url_or_raw.trim().to_string();
        if clean_input.is_empty() {
            return Err("Введите ссылку или список узлов".to_string());
        }

        let (hwid, active_proxy) = {
            let _g = lock_or_recover(&self.state_lock);
            let s = load_state(&self.paths);
            let mp = self.active_local_proxy_auth();
            (s.device_hwid, mp)
        };

        let is_url = source_type.trim().eq_ignore_ascii_case("url")
            && !looks_like_raw_proxy_payload(&clean_input);
        let entry = if is_url {
            let resolved = resolve_subscription_input(&clean_input)?;
            if resolved
                .fetch_url
                .trim()
                .to_ascii_lowercase()
                .starts_with("http://")
                && !allow_http
            {
                return Err(
                    "HTTP_CONFIRM_REQUIRED:Ссылка подписки использует незашифрованный HTTP. Токен подписки и HWID будут переданы без шифрования. Подтвердите добавление, если доверяете источнику."
                        .to_string(),
                );
            }
            let fetch_ua = if resolved.from_incy_crypt && norm_ua == "happ" {
                "incy".to_string()
            } else {
                norm_ua.clone()
            };
            let fetched = self.runtime.block_on(fetch_subscription_with_fallback(
                &resolved.fetch_url,
                active_proxy.as_ref(),
                SubscriptionFetchOptions {
                    ua_profile: &fetch_ua,
                    custom_ua: &clean_custom_ua,
                    device_hwid: &hwid,
                },
            ))?;

            let sub_name = if !name.trim().is_empty() {
                name.trim().to_string()
            } else {
                fetched
                    .profile_title
                    .or(resolved.suggested_name)
                    .unwrap_or_else(|| "Подписка".to_string())
            };

            let (priority, priority_manual) = match force_reserve {
                Some(true) => (SubscriptionPriority::Reserve, true),
                Some(false) => (SubscriptionPriority::Primary, true),
                None => (SubscriptionPriority::Primary, false),
            };

            let mut sub = SubscriptionEntry {
                id: format!("sub-{}-{}", unix_now(), self.next_sub_suffix()),
                name: sub_name,
                source_type: "url".to_string(),
                url: Some(resolved.fetch_url),
                raw_content: fetched.raw_content,
                node_count: fetched.node_count,
                updated_at: Some(fetched.updated_at),
                last_via: fetched.via,
                last_error: None,
                ua_profile: fetch_ua,
                custom_ua: clean_custom_ua,
                priority,
                priority_manual,
                userinfo: fetched.userinfo,
                update_interval_hours: fetched.update_interval_hours,
            };
            apply_fetched_userinfo(&mut sub, None);
            sub
        } else {
            let nodes = parse_subscription_text(&clean_input)?;
            let sub_name = if !name.trim().is_empty() {
                name.trim().to_string()
            } else {
                "Ручной список".to_string()
            };
            let (priority, priority_manual) = match force_reserve {
                Some(true) => (SubscriptionPriority::Reserve, true),
                Some(false) => (SubscriptionPriority::Primary, true),
                None => (SubscriptionPriority::Primary, false),
            };
            SubscriptionEntry {
                id: format!("sub-{}-{}", unix_now(), self.next_sub_suffix()),
                name: sub_name,
                source_type: "raw".to_string(),
                url: None,
                raw_content: clean_input,
                node_count: nodes.len(),
                updated_at: Some(unix_now()),
                last_via: "manual".to_string(),
                last_error: None,
                ua_profile: norm_ua,
                custom_ua: clean_custom_ua,
                priority,
                priority_manual,
                userinfo: None,
                update_interval_hours: None,
            }
        };

        {
            let _g = lock_or_recover(&self.state_lock);
            let mut s = load_state(&self.paths);
            s.subscriptions.push(entry);
            save_state(&self.paths, &s)?;
        }

        self.build_snapshot(false)
    }

    fn next_sub_suffix(&self) -> String {
        random_hex(4)
    }

    fn refresh_subscription_inner(&self, id: &str) -> Result<(), String> {
        let (url, ua_profile, custom_ua, hwid, active_proxy) = {
            let _g = lock_or_recover(&self.state_lock);
            let s = load_state(&self.paths);
            let sub = s
                .subscriptions
                .iter()
                .find(|x| x.id == id)
                .ok_or_else(|| "Подписка не найдена".to_string())?;
            let url = sub
                .url
                .as_ref()
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
                .ok_or_else(|| "У этой подписки нет URL для обновления".to_string())?;
            let mp = self.active_local_proxy_auth();
            (
                url,
                sub.ua_profile.clone(),
                sub.custom_ua.clone(),
                s.device_hwid.clone(),
                mp,
            )
        };

        let fetch_res = self.runtime.block_on(fetch_subscription_with_fallback(
            &url,
            active_proxy.as_ref(),
            SubscriptionFetchOptions {
                ua_profile: &ua_profile,
                custom_ua: &custom_ua,
                device_hwid: &hwid,
            },
        ));

        let _g = lock_or_recover(&self.state_lock);
        let mut s = load_state(&self.paths);
        let sub = s
            .subscriptions
            .iter_mut()
            .find(|x| x.id == id)
            .ok_or_else(|| "Подписка не найдена".to_string())?;
        match fetch_res {
            Ok(fetched) => {
                sub.raw_content = fetched.raw_content;
                sub.node_count = fetched.node_count;
                sub.updated_at = Some(fetched.updated_at);
                sub.last_via = fetched.via;
                sub.last_error = None;
                if let Some(hours) = fetched.update_interval_hours {
                    sub.update_interval_hours = Some(hours);
                }
                apply_refreshed_userinfo(sub, fetched.userinfo);
                save_state(&self.paths, &s)?;
                Ok(())
            }
            Err(e) => {
                sub.last_error = Some(e.clone());
                let _ = save_state(&self.paths, &s);
                Err(e)
            }
        }
    }
}

pub fn init_core(data_root: &Path) -> Result<Value, String> {
    let cell = GLOBAL_CORE.get_or_init(|| Mutex::new(None));
    let mut guard = lock_or_recover(cell);
    if let Some(ref existing) = *guard {
        let wanted = std::path::absolute(data_root).unwrap_or_else(|_| data_root.to_path_buf());
        if existing.paths.root == wanted {
            return existing.build_snapshot(false);
        }
    }
    let core = Arc::new(AndroidCore::new(data_root)?);
    let snap = core.build_snapshot(false)?;
    *guard = Some(core);
    Ok(snap)
}

pub fn handle_command_json(req_json: &str) -> String {
    let core = {
        let Some(cell) = GLOBAL_CORE.get() else {
            return json!({
                "ok": false,
                "error": "AmbiCore не инициализирован (вызовите nativeInit)"
            })
            .to_string();
        };
        let guard = lock_or_recover(cell);
        guard.clone()
    };

    let Some(core) = core else {
        return json!({
            "ok": false,
            "error": "AmbiCore не инициализирован (вызовите nativeInit)"
        })
        .to_string();
    };
    core.handle_command_json(req_json)
}

fn new_jstring_or_fallback(env: &mut JNIEnv<'_>, text: &str) -> jstring {
    if let Ok(s) = env.new_string(text) {
        return s.into_raw();
    }
    let _ = env.exception_clear();
    if let Ok(s) = env.new_string(r#"{"ok":false,"error":"Ошибка кодирования ответа ядра"}"#)
    {
        return s.into_raw();
    }
    let _ = env.exception_clear();
    env.new_string("")
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_ambi_vpn_core_AmbiCoreBridge_nativeInit(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    data_root: JString<'_>,
) -> jstring {
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let dir_str: String = match env.get_string(&data_root) {
            Ok(s) => s.into(),
            Err(e) => {
                let _ = env.exception_clear();
                return json!({ "ok": false, "error": format!("JNI get_string failed: {e}") })
                    .to_string();
            }
        };
        match init_core(&PathBuf::from(dir_str)) {
            Ok(data) => json!({ "ok": true, "data": data }).to_string(),
            Err(err) => json!({ "ok": false, "error": err }).to_string(),
        }
    }))
    .unwrap_or_else(|_| {
        r#"{"ok":false,"error":"Внутренняя ошибка инициализации AmbiCore"}"#.to_string()
    });
    new_jstring_or_fallback(&mut env, &payload)
}

#[no_mangle]
pub extern "system" fn Java_com_ambi_vpn_core_AmbiCoreBridge_nativeInvoke(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    req_json: JString<'_>,
) -> jstring {
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let req_str: String = match env.get_string(&req_json) {
            Ok(s) => s.into(),
            Err(e) => {
                let _ = env.exception_clear();
                return json!({ "ok": false, "error": format!("JNI get_string failed: {e}") })
                    .to_string();
            }
        };
        handle_command_json(&req_str)
    }))
    .unwrap_or_else(|_| {
        r#"{"ok":false,"error":"Внутренняя ошибка выполнения команды AmbiCore"}"#.to_string()
    });
    new_jstring_or_fallback(&mut env, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rf_vpn_core::singbox_gen::random_hex;

    fn unwrap_ok(resp: &str) -> Value {
        let v: Value = serde_json::from_str(resp).expect("valid JSON response");
        assert_eq!(v["ok"], true, "expected ok=true, got: {resp}");
        v["data"].clone()
    }

    #[test]
    fn android_core_lifecycle_xray_bridge_bypass_and_backup_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("ambi_android_ffi_{}", random_hex(4)));
        let _ = fs::remove_dir_all(&tmp);
        let core = AndroidCore::new(&tmp).expect("AndroidCore init");

        // 1. Snapshot initializes defaults cleanly
        let snap = unwrap_ok(&core.handle_command_json(r#"{"cmd":"get_snapshot"}"#));
        assert_eq!(snap["directDns"], "77.88.8.8");
        assert_eq!(snap["activeScenario"], "normal");
        let init_lp_user = snap["localProxyUser"].as_str().unwrap().to_string();
        let init_lp_pass = snap["localProxyPassword"].as_str().unwrap().to_string();
        assert!(init_lp_user.len() >= 8);
        assert!(init_lp_pass.len() >= 12);
        assert_eq!(snap["localProxyDirty"], false);

        // Regenerating local proxy credentials updates state cleanly
        let regen = unwrap_ok(&core.handle_command_json(r#"{"cmd":"regen_local_proxy"}"#));
        let lp_user = regen["localProxyUser"].as_str().unwrap().to_string();
        let lp_pass = regen["localProxyPassword"].as_str().unwrap().to_string();
        assert_ne!((&lp_user, &lp_pass), (&init_lp_user, &init_lp_pass));
        assert_eq!(regen["localProxyDirty"], false);

        // 2. Add raw subscription containing EU, Bypass, and an xhttp node (requires Xray bridge)
        let raw_nodes = concat!(
            "vless://11111111-1111-4111-8111-111111111111@de.example.invalid:443#Germany\n",
            "vless://22222222-2222-4222-8222-222222222222@pl.example.invalid:443?type=xhttp&path=%2Fsplit#WL-Poland-Obkhod"
        );
        let add_cmd = json!({
            "cmd": "add_subscription",
            "name": "TestSub",
            "source_type": "raw",
            "url_or_raw": raw_nodes
        });
        let snap2 = unwrap_ok(&core.handle_command_json(&add_cmd.to_string()));
        let nodes = snap2["nodes"].as_array().expect("nodes array");
        assert_eq!(nodes.len(), 2);

        // 3. Configure Android packages & prepare tunnel
        let pkg_cmd = json!({
            "cmd": "set_android_packages",
            "selected_packages": ["org.telegram.messenger", "com.android.chrome"],
            "excluded_packages": ["ru.sberbankmobile"]
        });
        let snap3 = unwrap_ok(&core.handle_command_json(&pkg_cmd.to_string()));
        assert_eq!(snap3["androidSelectedPackages"].as_array().unwrap().len(), 2);

        // Set explicit VariantA policy too so empty vs non-empty guard is exercised
        unwrap_ok(&core.handle_command_json(r#"{"cmd":"set_route_policy","policy":"variant_a"}"#));
        let prep = unwrap_ok(
            &core.handle_command_json(r#"{"cmd":"prepare_tunnel","mode":"tun","scan_only":false}"#),
        );
        assert_eq!(prep["hasXrayBridge"], true);
        assert!(Path::new(prep["singboxConfigPath"].as_str().unwrap()).is_file());
        assert!(Path::new(prep["xrayConfigPath"].as_str().unwrap()).is_file());
        assert!(Path::new(prep["controlFilePath"].as_str().unwrap()).is_file());

        let sb_text = fs::read_to_string(prep["singboxConfigPath"].as_str().unwrap()).unwrap();
        let sb_json: Value = serde_json::from_str(&sb_text).unwrap();
        assert_eq!(sb_json["inbounds"][0]["auto_route"], false);
        assert_eq!(sb_json["inbounds"][0]["strict_route"], false);

        // 4. Bypass isolation check in Normal scenario
        let bypass_tag = nodes
            .iter()
            .find(|n| n["role"] == "bypass")
            .unwrap()["tag"]
            .as_str()
            .unwrap();
        let bad_ai = json!({
            "cmd": "select_ai_node",
            "tag": bypass_tag
        });
        let err_resp: Value =
            serde_json::from_str(&core.handle_command_json(&bad_ai.to_string())).unwrap();
        assert_eq!(err_resp["ok"], false);

        // Selecting a bypass node routes to selectedBypassTag, never selectedMainTag
        let sel_bp = json!({
            "cmd": "select_main_node",
            "tag": bypass_tag
        });
        let snap_bp = unwrap_ok(&core.handle_command_json(&sel_bp.to_string()));
        assert_eq!(snap_bp["selectedBypassTag"], bypass_tag);
        assert!(snap_bp["selectedMainTag"].is_null());

        // Switch scenario to bypass
        let scen_resp = unwrap_ok(
            &core.handle_command_json(r#"{"cmd":"set_scenario","scenario":"bypass"}"#),
        );
        assert_eq!(scen_resp["activeScenario"], "bypass");

        // 5. Stop clears control file
        unwrap_ok(&core.handle_command_json(r#"{"cmd":"notify_tunnel_stopped"}"#));
        assert!(!core.paths.control_file.exists());

        // 6. Export + Import backup roundtrip
        let exported = unwrap_ok(
            &core.handle_command_json(r#"{"cmd":"export_backup","include_subscriptions":true}"#),
        );
        let backup_json = exported["backupJson"].as_str().unwrap().to_string();

        let tmp2 = std::env::temp_dir().join(format!("ambi_android_ffi_b_{}", random_hex(4)));
        let core2 = AndroidCore::new(&tmp2).expect("AndroidCore 2 init");
        let imp_cmd = json!({
            "cmd": "import_backup",
            "raw_json": backup_json
        });
        let imported = unwrap_ok(&core2.handle_command_json(&imp_cmd.to_string()));
        assert_eq!(imported["subscriptionsImported"], 1);
        let snap_b = unwrap_ok(&core2.handle_command_json(r#"{"cmd":"get_snapshot"}"#));
        assert_eq!(snap_b["androidSelectedPackages"].as_array().unwrap().len(), 2);
        assert_eq!(snap_b["androidExcludedPackages"][0], "ru.sberbankmobile");

        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&tmp2);
    }

    #[test]
    fn global_init_and_dispatch_work() {
        let tmp = std::env::temp_dir().join(format!("ambi_android_global_{}", random_hex(4)));
        let _ = fs::remove_dir_all(&tmp);
        let init_data = init_core(&tmp).expect("global init_core");
        assert!(init_data.get("directDns").is_some());
        let res = unwrap_ok(&handle_command_json(r#"{"cmd":"get_scan_snapshot"}"#));
        assert_eq!(res["running"], false);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sanitizes_logs_and_handles_raw_deeplink_and_scan_only_bypass() {
        let dirty = "\x1b[31mERR\x1b[0m Bearer secretjwt vless://11111111-1111-4111-8111-111111111111@host:443#N https://sub.example.invalid/a?token=abc http://127.0.0.1:19097/ui?secret=xyz";
        let clean = sanitize_log_line(dirty);
        assert!(!clean.contains("secretjwt"));
        assert!(!clean.contains("11111111-1111-4111-8111-111111111111"));
        assert!(!clean.contains("sub.example.invalid"));
        assert!(!clean.contains("secret=xyz"));
        assert!(clean.contains("http://127.0.0.1:19097/ui?[REDACTED]"));

        let tmp = std::env::temp_dir().join(format!("ambi_android_audit_{}", random_hex(4)));
        let _ = fs::remove_dir_all(&tmp);
        let core = AndroidCore::new(&tmp).expect("AndroidCore init");

        // Import raw vless:// directly via import_deeplink
        let imp = unwrap_ok(
            &core.handle_command_json(
                &json!({
                    "cmd": "import_deeplink",
                    "input": "vless://22222222-2222-4222-8222-222222222222@pl.example.invalid:443?type=xhttp&path=%2Fsplit#WL%20Poland"
                })
                .to_string(),
            ),
        );
        assert_eq!(imp["nodes"].as_array().unwrap().len(), 1);

        // Disconnected scan_only must succeed even when only Bypass nodes exist under Normal scenario
        let scan_prep = unwrap_ok(
            &core.handle_command_json(r#"{"cmd":"prepare_tunnel","mode":"proxy","scan_only":true}"#),
        );
        assert_eq!(scan_prep["hasXrayBridge"], true);

        // Switching scenario to normal while disconnected succeeds cleanly (like desktop)
        let sc = unwrap_ok(
            &core.handle_command_json(r#"{"cmd":"set_scenario","scenario":"bypass"}"#),
        );
        assert_eq!(sc["activeScenario"], "bypass");

        // Empty VariantA must reject TUN start with clear message
        unwrap_ok(&core.handle_command_json(r#"{"cmd":"set_route_policy","policy":"variant_a"}"#));
        let err_tun: Value = serde_json::from_str(
            &core.handle_command_json(r#"{"cmd":"prepare_tunnel","mode":"tun","scan_only":false}"#),
        )
        .unwrap();
        assert_eq!(err_tun["ok"], false);

        // Diagnostics includes non-empty reportText
        let diag = unwrap_ok(&core.handle_command_json(r#"{"cmd":"read_diagnostics"}"#));
        assert!(diag["reportText"].as_str().unwrap().contains("Диагностический отчёт"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn enforces_http_confirmation_gate_and_allow_insecure_tls_setting() {
        let tmp = std::env::temp_dir().join(format!("ambi_android_sec_{}", random_hex(4)));
        let _ = fs::remove_dir_all(&tmp);
        let core = AndroidCore::new(&tmp).expect("AndroidCore init");

        // 1. Plaintext http:// subscription without allow_http must require explicit confirmation
        let http_add: Value = serde_json::from_str(
            &core.handle_command_json(
                &json!({
                    "cmd": "add_subscription",
                    "name": "Insecure HTTP",
                    "source_type": "url",
                    "url_or_raw": "http://sub.example.invalid/feed",
                    "ua_profile": "ambi",
                    "custom_ua": ""
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(http_add["ok"], false);
        assert!(
            http_add["error"]
                .as_str()
                .unwrap_or("")
                .starts_with("HTTP_CONFIRM_REQUIRED:"),
            "expected HTTP_CONFIRM_REQUIRED gate, got: {:?}",
            http_add
        );

        let http_deep: Value = serde_json::from_str(
            &core.handle_command_json(
                &json!({
                    "cmd": "import_deeplink",
                    "input": "http://sub.example.invalid/feed"
                })
                .to_string(),
            ),
        )
        .unwrap();
        assert_eq!(http_deep["ok"], false);
        assert!(
            http_deep["error"]
                .as_str()
                .unwrap_or("")
                .starts_with("HTTP_CONFIRM_REQUIRED:"),
            "expected HTTP_CONFIRM_REQUIRED gate on deeplink, got: {:?}",
            http_deep
        );

        // 2. Importing a node with allowInsecure=1 sets hasInsecureNodes=true while allowInsecureTls stays false by default
        let imp = unwrap_ok(
            &core.handle_command_json(
                &json!({
                    "cmd": "import_deeplink",
                    "input": "vless://11111111-1111-4111-8111-111111111111@de.example.invalid:443?security=tls&allowInsecure=1#DE"
                })
                .to_string(),
            ),
        );
        assert_eq!(imp["allowInsecureTls"], false);
        assert_eq!(imp["hasInsecureNodes"], true);

        // 3. Explicit update_settings opt-in flips allowInsecureTls
        let upd = unwrap_ok(
            &core.handle_command_json(
                &json!({
                    "cmd": "update_settings",
                    "direct_dns": "77.88.8.8",
                    "allow_insecure_tls": true
                })
                .to_string(),
            ),
        );
        assert_eq!(upd["allowInsecureTls"], true);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn android_prepare_tunnel_maps_per_node_fragment_cache_keys_to_node_ids() {
        let tmp = std::env::temp_dir().join(format!("ambi_android_k1_{}", random_hex(4)));
        let _ = fs::remove_dir_all(&tmp);
        let core = AndroidCore::new(&tmp).expect("AndroidCore init");

        let raw_nodes = concat!(
            "vless://11111111-1111-4111-8111-111111111111@de.example.invalid:443?security=tls&type=xhttp&path=%2Fsplit#DE-Frag\n",
            "vless://22222222-2222-4222-8222-222222222222@nl.example.invalid:443?security=tls&type=xhttp&path=%2Fsplit#NL-Plain"
        );
        let snap = unwrap_ok(
            &core.handle_command_json(
                &json!({
                    "cmd": "add_subscription",
                    "name": "FragSub",
                    "source_type": "raw",
                    "url_or_raw": raw_nodes
                })
                .to_string(),
            ),
        );
        let nodes = snap["nodes"].as_array().unwrap();
        let frag_node = nodes.iter().find(|n| n["rawName"] == "DE-Frag").unwrap();
        let plain_node = nodes.iter().find(|n| n["rawName"] == "NL-Plain").unwrap();
        let frag_key = frag_node["key"].as_str().unwrap();
        let frag_tag = frag_node["tag"].as_str().unwrap();
        let plain_key = plain_node["key"].as_str().unwrap();
        let plain_tag = plain_node["tag"].as_str().unwrap();
        assert_ne!(frag_key, frag_node["id"].as_str().unwrap());

        // Write scan-cache.json keyed by node.key (real scanner format):
        // - DE-Frag has matching measured_via_bridge=true & needs_fragment=true -> must get fragment finalmask
        // - NL-Plain has mismatched measured_via_bridge=false & needs_fragment=true -> must NOT get fragment finalmask
        let cache = json!({
            frag_key: {
                "tag": frag_tag,
                "key": frag_key,
                "name": "DE-Frag",
                "status_text": "OK",
                "ttfb_ms": 120,
                "probe_bytes": 131072,
                "anti_tspu_ok": true,
                "measured_via_bridge": true,
                "needs_fragment": true
            },
            plain_key: {
                "tag": plain_tag,
                "key": plain_key,
                "name": "NL-Plain",
                "status_text": "OK",
                "ttfb_ms": 130,
                "probe_bytes": 131072,
                "anti_tspu_ok": true,
                "measured_via_bridge": false,
                "needs_fragment": true
            }
        });
        fs::write(
            core.paths.runtime_dir.join("scan-cache.json"),
            serde_json::to_string_pretty(&cache).unwrap(),
        )
        .unwrap();

        unwrap_ok(&core.handle_command_json(r#"{"cmd":"set_route_policy","policy":"variant_b"}"#));
        let prep = unwrap_ok(
            &core.handle_command_json(r#"{"cmd":"prepare_tunnel","mode":"tun","scan_only":false}"#),
        );
        let xray_text = fs::read_to_string(prep["xrayConfigPath"].as_str().unwrap()).unwrap();
        let xray_json: Value = serde_json::from_str(&xray_text).unwrap();
        let outbounds = xray_json["outbounds"].as_array().unwrap();

        let frag_ob = outbounds
            .iter()
            .find(|o| o["tag"] == format!("xray-{frag_tag}"))
            .expect("DE-Frag xray outbound");
        let plain_ob = outbounds
            .iter()
            .find(|o| o["tag"] == format!("xray-{plain_tag}"))
            .expect("NL-Plain xray outbound");

        let has_frag_mask = |ob: &Value| {
            ob["streamSettings"]["finalmask"]["tcp"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|m| m["type"] == "fragment"))
        };
        assert!(
            has_frag_mask(frag_ob),
            "expected fragment finalmask on DE-Frag outbound: {frag_ob}"
        );
        assert!(
            !has_frag_mask(plain_ob),
            "mismatched measured_via_bridge must not apply fragment finalmask on NL-Plain: {plain_ob}"
        );

        // Stale control.json with non-listening mixed_port must not be returned by active_local_proxy_auth.
        assert!(core.active_local_proxy_auth().is_none());

        let _ = fs::remove_dir_all(&tmp);
    }
}
