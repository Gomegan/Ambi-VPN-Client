use crate::app_icons::AppIconCache;
use crate::platform::{
    is_autostart_enabled, open_file_with_shell, open_folder_in_explorer, set_autostart_enabled,
    spawn_reset_network_ps1,
};
use rf_vpn_core::app_rules::{
    active_apps_list_mut, build_folder_regex_from_str, compute_app_rules_hash,
    list_running_processes, normalize_exe_input, preset_entries, upsert_app_rule, AppPresetId,
    RunningProcessInfo,
};
use rf_vpn_core::backup::{
    apply_backup, build_backup, parse_and_validate_backup, summarize_backup, AmbiBackupV1,
    BackupImportSummary,
};
use rf_vpn_core::clash_api::{
    apply_selector_plan_via_clash, close_connections_by_chains, close_connections_for_domain,
    compute_per_conn_byte_deltas, format_group_delays_line, get_connections, get_proxies_state,
    has_proxy_chain, is_clash_group_tag, is_dual_backend_selector, is_proxied_udp_connection,
    is_telemetry_connection, lookup_proxy_delay_ms, probe_first_alive_member,
    probe_proxy_delay_fast_ms, probe_proxy_delay_url_ms, resolve_clash_chain, select_proxy_group,
    stream_clash_traffic, ClashConnectionInfo, ClashProxyEntry, TrafficTick,
};
use rf_vpn_core::coexistence::{
    build_ambi_marker, collect_literal_server_endpoints, remove_ambi_coexistence_marker_if_owner,
    resolve_server_endpoints_async, write_ambi_coexistence_marker,
};
use rf_vpn_core::conflicts::{detect_tun_conflicts, resolve_conflicts_system, ConflictReport};
use rf_vpn_core::geo_update::{read_geo_rules_updated_at, update_rf_geo_databases};
use rf_vpn_core::ipc::send_control_request;
use rf_vpn_core::models::{
    AppMode, AppRuleEntry, AppState, ControlInfo, Node, NodePublicView, NodeRole, RoleOverride,
    RoutePolicy, ScanSnapshot, SubscriptionEntry, SubscriptionPriority, TrafficScenario, TunStack,
};
use rf_vpn_core::parser::parse_subscription_text;
use rf_vpn_core::runner::{
    detect_core_versions, read_active_control, read_active_vpn_control,
    start_background_from_state_with_conflict_plan, stop_active, zashboard_url, CoreVersions,
    Paths,
};
use rf_vpn_core::scanner::{probe_node_128kb, probe_udp_stun_burst, ScannerManager};
use rf_vpn_core::service_ipc::{
    is_service_available_for_paths, try_service_resolve_conflicts, try_service_sync_user_rules,
    ServiceResolveOutcome,
};
use rf_vpn_core::singbox_gen::{build_selector_plan_for_paths, random_hex, SelectorPlan};
use rf_vpn_core::store::{
    add_user_rule_domain, build_node_public_views, generate_local_proxy_credentials, load_state,
    read_sanitized_log_tail, read_user_rule_domains, remove_user_rule_domain,
    reset_user_rule_files_to_defaults, resolve_nodes_and_report_from_state,
    resolve_nodes_from_state, sanitize_log_line, save_state,
};
use rf_vpn_core::subscriptions::{
    apply_fetched_userinfo, apply_refreshed_userinfo, clean_host_fallback,
    fetch_subscription_with_fallback, format_subscription_error_short,
    is_subscription_due_for_auto_update, normalize_ua_profile, resolve_subscription_input,
    SubscriptionFetchOptions,
};
use rf_vpn_core::updater::{
    check_for_update, download_update_asset, launch_windows_update_and_prepare_exit,
    ReleaseAssetKind, UpdateInfo,
};
use rf_vpn_core::win_net::{clear_system_proxy, detect_physical_nic, is_elevated, open_url_smart};
use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn lock_or_recover<'a, T>(m: &'a Mutex<T>) -> MutexGuard<'a, T> {
    match m.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

struct BusyGuard<'a>(&'a AtomicBool);
impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct DomainRulesView {
    pub direct: Vec<String>,
    pub eu: Vec<String>,
    pub us: Vec<String>,
    pub block: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SubscriptionQuotaView {
    pub used_bytes: u64,
    pub total_bytes: u64,
    pub expire_at: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SubscriptionPublicView {
    pub id: String,
    pub name: String,
    pub source_type: String,
    pub has_url: bool,
    pub node_count: usize,
    pub updated_at: Option<u64>,
    pub last_error: Option<String>,
    pub ua_profile: String,
    pub custom_ua: String,
    pub priority: SubscriptionPriority,
    pub priority_manual: bool,
    pub userinfo: Option<SubscriptionQuotaView>,
}

#[derive(Debug, Clone, Default)]
pub struct ResolvedRoutesCache {
    pub eu_now: Option<String>,
    pub ai_now: Option<String>,
    pub udp_now: Option<String>,
    pub ai_delay_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct DiagnosticsLogs {
    pub runner_log: String,
    pub singbox_log: String,
    pub xray_log: String,
    pub tray_log: String,
    pub report_text: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AppSnapshot {
    pub connected: bool,
    pub busy: bool,
    pub status_text: String,
    pub mode: AppMode,
    pub local_proxy_only: bool,
    pub active_mode: Option<AppMode>,
    pub active_local_proxy_only: bool,
    pub stack: TunStack,
    pub route_policy: RoutePolicy,
    pub active_scenario: TrafficScenario,
    pub auto_failover_bypass: bool,
    pub bypass_failover_reason: Option<String>,
    pub selected_main_tag: Option<String>,
    pub selected_bypass_tag: Option<String>,
    pub selected_ai_tag: Option<String>,
    pub resolved_eu_now: Option<String>,
    pub resolved_ai_now: Option<String>,
    pub resolved_udp_now: Option<String>,
    pub ai_delay_ms: Option<u64>,
    pub auto_ai_tag: Option<String>,
    pub direct_dns: String,
    pub device_hwid: String,
    pub minimize_to_tray: bool,
    pub auto_connect_on_launch: bool,
    pub auto_update_subscriptions: bool,
    pub sub_update_interval_hours: u32,
    pub allow_insecure_tls: bool,
    pub force_tls_fragment: bool,
    pub tun_mtu: Option<u16>,
    pub has_insecure_nodes: bool,
    pub autostart_enabled: bool,
    pub is_portable: bool,
    pub has_uninstaller: bool,
    pub geo_rules_updated_at: Option<u64>,
    pub geo_updating: bool,
    pub singbox_version: String,
    pub xray_version: String,
    pub service_available: bool,
    pub subscriptions: Vec<SubscriptionPublicView>,
    pub nodes: Vec<NodePublicView>,
    pub scan: ScanSnapshot,
    pub variant_a_count: usize,
    pub variant_b_count: usize,
    pub app_rules_dirty: bool,
    pub variant_a_apps: Vec<AppRuleEntry>,
    pub variant_b_excluded_apps: Vec<AppRuleEntry>,
    pub domain_rules: DomainRulesView,
    pub elevated_runner: bool,
    pub runner_pid: Option<u32>,
    pub mixed_port: Option<u16>,
    pub local_proxy_user: String,
    pub local_proxy_password: String,
    pub local_proxy_dirty: bool,
    pub tunnel_settings_dirty: bool,
    pub clash_port: Option<u16>,
    pub has_xray_bridge: bool,
    pub adapter_summary: String,
    pub data_root: String,
    pub last_error: Option<String>,
    pub up_bps: u64,
    pub down_bps: u64,
}

pub struct SharedApp {
    pub paths: Paths,
    pub state_lock: Mutex<()>,
    pub busy: AtomicBool,
    pub exit_requested: AtomicBool,
    pub scanner: ScannerManager,
    pub last_error: Mutex<Option<String>>,
    pub resolved_routes: Mutex<ResolvedRoutesCache>,
    pub traffic_cancel: Mutex<Option<Arc<AtomicBool>>>,
    pub traffic_stats: Mutex<(u64, u64)>,
    pub failover_cancel: Mutex<Option<Arc<AtomicBool>>>,
    pub auto_failover_bypass: AtomicBool,
    pub bypass_failover_reason: Mutex<Option<String>>,
    pub demoted_until: Mutex<std::collections::HashMap<String, Instant>>,
    pub probe_128kb_running: AtomicBool,
    pub dual_bridge_switched_at: Mutex<std::collections::HashMap<String, Instant>>,
    pub udp_cancel: Mutex<Option<Arc<AtomicBool>>>,
    pub udp_timeline: Mutex<VecDeque<String>>,
    pub app_icons_cache: Mutex<AppIconCache>,
    pub adapter_summary_cache: Mutex<Option<String>>,
    pub service_available_cache: Mutex<Option<(Instant, bool)>>,
    pub core_versions_cache: OnceLock<CoreVersions>,
    pub auto_sub_updating: AtomicBool,
    pub geo_updating: AtomicBool,
    pub pending_update: Mutex<Option<UpdateInfo>>,
    pub pending_backup_path: Mutex<Option<std::path::PathBuf>>,
    pub pending_tun_conflicts: Mutex<Option<serde_json::Value>>,
}

impl SharedApp {
    pub fn lock_state(&self) -> MutexGuard<'_, ()> {
        lock_or_recover(&self.state_lock)
    }

    pub fn is_service_available_cached(&self) -> bool {
        let ttl = Duration::from_secs(10);
        {
            let guard = lock_or_recover(&self.service_available_cache);
            if let Some((checked_at, avail)) = *guard {
                if checked_at.elapsed() < ttl {
                    return avail;
                }
            }
        }
        let avail = is_service_available_for_paths(&self.paths);
        *lock_or_recover(&self.service_available_cache) = Some((Instant::now(), avail));
        avail
    }

    pub fn invalidate_service_cache(&self) {
        *lock_or_recover(&self.service_available_cache) = None;
    }
}

pub fn check_live_control(paths: &Paths) -> Option<ControlInfo> {
    let ctrl = read_active_vpn_control(paths)?;
    if send_control_request(&ctrl, "GET", "/health").is_ok() {
        Some(ctrl)
    } else {
        None
    }
}

fn build_subscription_views(subs: &[SubscriptionEntry]) -> Vec<SubscriptionPublicView> {
    subs.iter()
        .map(|s| SubscriptionPublicView {
            id: s.id.clone(),
            name: s.name.clone(),
            source_type: s.source_type.clone(),
            has_url: s.url.as_ref().map(|u| !u.trim().is_empty()).unwrap_or(false),
            node_count: s.node_count,
            updated_at: s.updated_at,
            last_error: s.last_error.as_deref().map(format_subscription_error_short),
            ua_profile: s.ua_profile.clone(),
            custom_ua: s.custom_ua.clone(),
            priority: s.priority,
            priority_manual: s.priority_manual,
            userinfo: s.userinfo.as_ref().map(|q| SubscriptionQuotaView {
                used_bytes: q.used_bytes(),
                total_bytes: q.total_bytes,
                expire_at: q.expire_at,
            }),
        })
        .collect()
}

pub fn build_snapshot(shared: &SharedApp) -> AppSnapshot {
    let st = {
        let _g = shared.lock_state();
        load_state(&shared.paths)
    };
    let (nodes, _) = resolve_nodes_from_state(&shared.paths, &st)
        .unwrap_or_else(|_| (Vec::new(), false));
    let has_insecure_nodes = nodes.iter().any(|n| n.insecure_tls);
    let node_views = build_node_public_views(&nodes, &st);
    let auto_ai_tag = build_selector_plan_for_paths(&shared.paths, &nodes, &st)
        .ok()
        .filter(|p| p.ai_auto_mode_active)
        .and_then(|p| {
            p.best_ai_tag
                .or_else(|| p.auto_ai_tags.first().cloned())
                .or(p.best_eu_tag)
        });

    let ctrl = check_live_control(&shared.paths);
    let busy = shared.busy.load(Ordering::Relaxed);
    let autostart_enabled = is_autostart_enabled();
    let last_error = lock_or_recover(&shared.last_error).clone();
    let resolved = lock_or_recover(&shared.resolved_routes).clone();
    let (up_bps, down_bps) = if ctrl.is_some() {
        *lock_or_recover(&shared.traffic_stats)
    } else {
        (0, 0)
    };
    let scan = shared.scanner.get_snapshot();

    let status_text = if busy {
        "Переключение…".to_string()
    } else if ctrl.is_some() {
        "Подключено".to_string()
    } else {
        "Отключено".to_string()
    };

    let expected_app_hash = compute_app_rules_hash(&st);
    let app_rules_dirty = ctrl
        .as_ref()
        .map(|c| {
            c.mode == AppMode::Tun
                && c.app_rules_hash
                    .as_deref()
                    .map(|h| h != expected_app_hash)
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    let local_proxy_dirty = ctrl.as_ref().is_some_and(|c| {
        !c.local_proxy_user.is_empty()
            && !c.local_proxy_password.is_empty()
            && (c.local_proxy_user != st.local_proxy_user
                || c.local_proxy_password != st.local_proxy_password)
    });
    let expected_role_hash = ControlInfo::compute_role_overrides_hash(&st.role_overrides);
    let tunnel_settings_dirty = ctrl.as_ref().is_some_and(|c| {
        let dns_changed = c
            .direct_dns
            .as_deref()
            .is_some_and(|d| d.trim() != st.direct_dns.trim());
        let frag_changed = c
            .force_tls_fragment
            .is_some_and(|f| f != st.force_tls_fragment);
        let insecure_changed = c
            .allow_insecure_tls
            .is_some_and(|v| v != st.allow_insecure_tls);
        let role_changed = c
            .role_overrides_hash
            .as_deref()
            .is_some_and(|h| h != expected_role_hash);
        let tun_params_changed = c.mode == AppMode::Tun
            && c.stack.is_some()
            && (c.stack != Some(st.stack) || c.tun_mtu != st.tun_mtu);
        let mode_changed = c.mode != st.mode;
        let proxy_mode_changed = c.mode == AppMode::Proxy && c.local_proxy_only != st.local_proxy_only;
        mode_changed
            || dns_changed
            || frag_changed
            || insecure_changed
            || role_changed
            || tun_params_changed
            || proxy_mode_changed
    });
    let domain_rules = DomainRulesView {
        direct: read_user_rule_domains(&shared.paths, "direct").unwrap_or_default(),
        eu: read_user_rule_domains(&shared.paths, "eu").unwrap_or_default(),
        us: read_user_rule_domains(&shared.paths, "us").unwrap_or_default(),
        block: read_user_rule_domains(&shared.paths, "block").unwrap_or_default(),
    };

    let core_versions = shared
        .core_versions_cache
        .get_or_init(|| detect_core_versions(&shared.paths));
    let geo_rules_updated_at = read_geo_rules_updated_at(&shared.paths);
    let geo_updating = shared.geo_updating.load(Ordering::Relaxed);
    let service_available = shared.is_service_available_cached();
    let has_uninstaller = shared.paths.bin_root.join("Uninstall.exe").is_file();

    AppSnapshot {
        connected: ctrl.is_some(),
        busy,
        status_text,
        mode: st.mode,
        local_proxy_only: st.local_proxy_only,
        active_mode: ctrl.as_ref().map(|c| c.mode),
        active_local_proxy_only: ctrl.as_ref().is_some_and(|c| c.local_proxy_only),
        stack: st.stack,
        route_policy: st.route_policy,
        active_scenario: st.active_scenario,
        auto_failover_bypass: ctrl.is_some()
            && shared.auto_failover_bypass.load(Ordering::Relaxed),
        bypass_failover_reason: if ctrl.is_some()
            && shared.auto_failover_bypass.load(Ordering::Relaxed)
        {
            lock_or_recover(&shared.bypass_failover_reason).clone()
        } else {
            None
        },
        selected_main_tag: st.selected_main_tag.clone(),
        selected_bypass_tag: st.selected_bypass_tag.clone(),
        selected_ai_tag: st.selected_ai_tag.clone(),
        resolved_eu_now: if ctrl.is_some() { resolved.eu_now } else { None },
        resolved_ai_now: if ctrl.is_some() { resolved.ai_now } else { None },
        resolved_udp_now: if ctrl.is_some() { resolved.udp_now } else { None },
        ai_delay_ms: if ctrl.is_some() { resolved.ai_delay_ms } else { None },
        auto_ai_tag,
        direct_dns: st.direct_dns.clone(),
        device_hwid: st.device_hwid.clone(),
        minimize_to_tray: st.minimize_to_tray,
        auto_connect_on_launch: st.auto_connect_on_launch,
        auto_update_subscriptions: st.auto_update_subscriptions,
        sub_update_interval_hours: st.sub_update_interval_hours.clamp(1, 168),
        allow_insecure_tls: st.allow_insecure_tls,
        force_tls_fragment: st.force_tls_fragment,
        tun_mtu: st.tun_mtu,
        has_insecure_nodes,
        autostart_enabled,
        is_portable: shared.paths.is_portable(),
        has_uninstaller,
        geo_rules_updated_at,
        geo_updating,
        singbox_version: core_versions.singbox.clone(),
        xray_version: core_versions.xray.clone(),
        service_available,
        subscriptions: build_subscription_views(&st.subscriptions),
        nodes: node_views,
        scan,
        variant_a_count: st.variant_a_apps.len(),
        variant_b_count: st.variant_b_excluded_apps.len(),
        app_rules_dirty,
        variant_a_apps: st.variant_a_apps,
        variant_b_excluded_apps: st.variant_b_excluded_apps,
        domain_rules,
        elevated_runner: ctrl.as_ref().map(|c| c.elevated).unwrap_or(false),
        runner_pid: ctrl.as_ref().map(|c| c.pid),
        mixed_port: ctrl.as_ref().map(|c| c.mixed_port),
        local_proxy_user: st.local_proxy_user.clone(),
        local_proxy_password: st.local_proxy_password.clone(),
        local_proxy_dirty,
        tunnel_settings_dirty,
        clash_port: ctrl.as_ref().map(|c| c.clash_port),
        has_xray_bridge: ctrl.as_ref().map(|c| c.has_xray_bridge).unwrap_or(false),
        adapter_summary: {
            let mut guard = lock_or_recover(&shared.adapter_summary_cache);
            if let Some(ref cached) = *guard {
                cached.clone()
            } else {
                let detected = detect_physical_nic()
                    .map(|n| format!("{} ({})", n.alias, n.description))
                    .unwrap_or_else(|_| "Не определён".to_string());
                *guard = Some(detected.clone());
                detected
            }
        },
        data_root: shared.paths.root.to_string_lossy().into_owned(),
        last_error,
        up_bps,
        down_bps,
    }
}

pub async fn refresh_clash_resolved_routes(shared: &SharedApp, ctrl: &ControlInfo) {
    let Ok(proxies) = get_proxies_state(ctrl).await else {
        return;
    };

    let cache = ResolvedRoutesCache {
        eu_now: resolve_clash_chain(&proxies, "proxy-eu"),
        ai_now: resolve_clash_chain(&proxies, "proxy-ai"),
        udp_now: resolve_clash_chain(&proxies, "proxy-udp"),
        ai_delay_ms: lookup_proxy_delay_ms(&proxies, "proxy-ai"),
    };
    *lock_or_recover(&shared.resolved_routes) = cache;
}

fn compute_plan_for_state(
    paths: &Paths,
    state: &AppState,
) -> Result<(Vec<Node>, SelectorPlan), String> {
    let (nodes, _) = resolve_nodes_from_state(paths, state)?;
    let plan = build_selector_plan_for_paths(paths, &nodes, state)?;
    Ok((nodes, plan))
}

fn validate_bypass_plan_available(
    nodes: &[Node],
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

pub fn spawn_coexistence_marker_refresh(
    shared: Arc<SharedApp>,
    target_runner_pid: Option<u32>,
) {
    tokio::spawn(async move {
        if shared.exit_requested.load(Ordering::Relaxed) {
            return;
        }
        let paths_c = shared.paths.clone();
        let Some(ctrl) = tokio::task::spawn_blocking(move || check_live_control(&paths_c))
            .await
            .ok()
            .flatten()
        else {
            return;
        };
        if ctrl.scan_only {
            return;
        }
        if let Some(expected) = target_runner_pid {
            if ctrl.pid != expected {
                return;
            }
        }
        let st = {
            let _g = shared.lock_state();
            load_state(&shared.paths)
        };
        let paths_nodes = shared.paths.clone();
        let nodes = tokio::task::spawn_blocking(move || {
            resolve_nodes_from_state(&paths_nodes, &st)
                .map(|(n, _)| n)
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default();

        let (ips, eps) = resolve_server_endpoints_async(&nodes).await;
        if shared.exit_requested.load(Ordering::Relaxed) {
            return;
        }
        let paths_recheck = shared.paths.clone();
        let expected_pid = ctrl.pid;
        let ui_pid = std::process::id();
        let _ = tokio::task::spawn_blocking(move || {
            // Re-verify runner is still alive with the same PID before writing so a fast
            // disconnect during DNS resolution can never resurrect a stale coexistence.json.
            let Some(live) = check_live_control(&paths_recheck) else {
                return;
            };
            if live.scan_only || live.pid != expected_pid {
                return;
            }
            let tun_has_ipv6 = live.mode == AppMode::Tun
                && detect_physical_nic().map(|n| n.has_ipv6).unwrap_or(false);
            let marker = build_ambi_marker(&live, Some(ui_pid), ips, eps, tun_has_ipv6);
            if let Err(e) = write_ambi_coexistence_marker(&marker) {
                rf_vpn_core::runner::append_runner_log(
                    &paths_recheck,
                    &format!("[WARN] coexistence.json: {e}"),
                );
            }
        })
        .await;
    });
}

pub async fn connect_vpn(shared: Arc<SharedApp>, mode: Option<AppMode>) -> Result<(), String> {
    connect_vpn_inner(shared, mode, None, None, false).await
}

pub async fn connect_vpn_profile(
    shared: Arc<SharedApp>,
    mode: Option<AppMode>,
    local_proxy_only: Option<bool>,
) -> Result<(), String> {
    connect_vpn_inner(shared, mode, local_proxy_only, None, false).await
}

pub async fn connect_vpn_with_conflict_plan(
    shared: Arc<SharedApp>,
    mode: Option<AppMode>,
    resolve_plan_file: Option<std::path::PathBuf>,
) -> Result<(), String> {
    connect_vpn_inner(shared, mode, None, resolve_plan_file, false).await
}

async fn connect_vpn_inner(
    shared: Arc<SharedApp>,
    mode: Option<AppMode>,
    local_proxy_only_override: Option<bool>,
    resolve_plan_file: Option<std::path::PathBuf>,
    preserve_timeline: bool,
) -> Result<(), String> {
    if shared
        .busy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Выполняется другая сетевая операция".to_string());
    }
    *lock_or_recover(&shared.last_error) = None;
    shared.scanner.request_stop();
    shared.invalidate_service_cache();

    let sh_block = Arc::clone(&shared);
    let res = tokio::task::spawn_blocking(move || -> Result<u32, String> {
        let _guard = BusyGuard(&sh_block.busy);
        let (st, target_mode, nodes) = {
            let _g = sh_block.lock_state();
            let mut s = load_state(&sh_block.paths);
            let m = mode.unwrap_or(s.mode);
            s.mode = m;
            if let Some(lp) = local_proxy_only_override {
                if m == AppMode::Proxy {
                    s.local_proxy_only = lp;
                }
            }
            if s.selected_bypass_tag.is_none() {
                s.active_scenario = TrafficScenario::Normal;
            }
            let (nodes, plan) = compute_plan_for_state(&sh_block.paths, &s)?;
            validate_bypass_plan_available(&nodes, &s, &plan)?;
            save_state(&sh_block.paths, &s)?;
            (s, m, nodes)
        };
        stop_all_watchers(&sh_block);
        *lock_or_recover(&sh_block.adapter_summary_cache) = None;
        if !preserve_timeline {
            lock_or_recover(&sh_block.udp_timeline).clear();
        }
        if read_active_control(&sh_block.paths).is_some() {
            stop_active(&sh_block.paths)?;
            std::thread::sleep(Duration::from_millis(200));
        }
        let apply_system_proxy = !st.local_proxy_only;
        let ctrl = start_background_from_state_with_conflict_plan(
            &sh_block.paths,
            &st,
            target_mode,
            apply_system_proxy,
            resolve_plan_file.as_deref(),
        )?;
        // Immediately publish a literal-IP coexistence.json so Kordon sees the active mode/port/TUN
        // even before async FQDN resolution finishes.
        let tun_has_ipv6 = ctrl.mode == AppMode::Tun
            && detect_physical_nic().map(|n| n.has_ipv6).unwrap_or(false);
        let (lit_ips, lit_eps) = collect_literal_server_endpoints(&nodes);
        let marker = build_ambi_marker(
            &ctrl,
            Some(std::process::id()),
            lit_ips,
            lit_eps,
            tun_has_ipv6,
        );
        if let Err(e) = write_ambi_coexistence_marker(&marker) {
            rf_vpn_core::runner::append_runner_log(
                &sh_block.paths,
                &format!("[WARN] coexistence.json: {e}"),
            );
        }
        Ok(ctrl.pid)
    })
    .await
    .map_err(|e| format!("Ошибка потока подключения: {e}"))?;

    if let Some(ctrl) = check_live_control(&shared.paths) {
        refresh_clash_resolved_routes(&shared, &ctrl).await;
    }
    match res {
        Ok(runner_pid) => {
            spawn_coexistence_marker_refresh(Arc::clone(&shared), Some(runner_pid));
            Ok(())
        }
        Err(e) => Err(e),
    }
}

pub async fn check_tun_conflicts_async(shared: Arc<SharedApp>) -> ConflictReport {
    let paths = shared.paths.clone();
    tokio::task::spawn_blocking(move || detect_tun_conflicts(&paths))
        .await
        .unwrap_or_default()
}

pub async fn resolve_conflicts_and_connect_vpn(
    shared: Arc<SharedApp>,
    mode: AppMode,
    report: ConflictReport,
) -> Result<Option<String>, String> {
    let plan = report.to_resolve_plan();
    let mut warnings: Vec<String> = Vec::new();

    if plan.clear_system_proxy {
        if let Err(e) = clear_system_proxy() {
            warnings.push(format!("Не удалось сбросить системный прокси: {e}"));
        }
    }

    let mut deferred_plan_file: Option<std::path::PathBuf> = None;
    let has_system_targets =
        !plan.services.is_empty() || !plan.processes.is_empty() || plan.stop_foreign_vpn_cores;

    if has_system_targets {
        let paths_c = shared.paths.clone();
        let plan_c = plan.clone();
        let outcome = tokio::task::spawn_blocking(move || -> Result<(Vec<String>, Option<std::path::PathBuf>), String> {
            let resolve_outcome = if is_service_available_for_paths(&paths_c) {
                try_service_resolve_conflicts(&plan_c)
            } else {
                ServiceResolveOutcome::Unavailable
            };
            match resolve_outcome {
                ServiceResolveOutcome::Resolved(res) => Ok((res.warnings, None)),
                ServiceResolveOutcome::Unsupported => {
                    let local = resolve_conflicts_system(&plan_c, &paths_c.bin_root);
                    if local.needs_elevation && !is_elevated() {
                        let plan_path = paths_c.runtime_dir.join("resolve-conflicts.json");
                        if let Ok(bytes) = serde_json::to_vec(&plan_c) {
                            if fs::write(&plan_path, bytes).is_ok() {
                                if let Ok(runner_exe) = rf_vpn_core::runner::resolve_runner_exe(&paths_c) {
                                    let args = format!(
                                        "--data-dir \"{}\" resolve-conflicts --plan-file \"{}\"",
                                        rf_vpn_core::runner::format_dir_for_cli(&paths_c.root),
                                        rf_vpn_core::runner::format_dir_for_cli(&plan_path)
                                    );
                                    rf_vpn_core::win_net::launch_elevated(
                                        &runner_exe,
                                        &args,
                                        &paths_c.bin_root,
                                    )?;
                                    let deadline = Instant::now() + Duration::from_secs(8);
                                    while plan_path.exists() && Instant::now() < deadline {
                                        std::thread::sleep(Duration::from_millis(120));
                                    }
                                    return Ok((Vec::new(), None));
                                }
                            }
                        }
                    }
                    Ok((local.warnings, None))
                }
                ServiceResolveOutcome::Unavailable => {
                    let local = resolve_conflicts_system(&plan_c, &paths_c.bin_root);
                    if local.needs_elevation && !is_elevated() {
                        let plan_path = paths_c.runtime_dir.join("resolve-conflicts.json");
                        if let Ok(bytes) = serde_json::to_vec(&plan_c) {
                            if fs::write(&plan_path, bytes).is_ok() {
                                return Ok((Vec::new(), Some(plan_path)));
                            }
                        }
                    }
                    Ok((local.warnings, None))
                }
                ServiceResolveOutcome::Failed(err) => Err(err),
            }
        })
        .await
        .map_err(|e| format!("Ошибка потока устранения конфликтов: {e}"))??;

        warnings.extend(outcome.0);
        deferred_plan_file = outcome.1;
    }

    connect_vpn_with_conflict_plan(shared, Some(mode), deferred_plan_file).await?;

    if warnings.is_empty() {
        Ok(None)
    } else {
        Ok(Some(warnings.join("; ")))
    }
}

pub async fn disconnect_vpn(shared: Arc<SharedApp>) -> Result<(), String> {
    if shared
        .busy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Выполняется другая сетевая операция".to_string());
    }
    *lock_or_recover(&shared.last_error) = None;

    let sh_block = Arc::clone(&shared);
    let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let _guard = BusyGuard(&sh_block.busy);
        let prev_pid = read_active_control(&sh_block.paths).map(|c| c.pid);
        let stop_res = stop_active(&sh_block.paths);
        let _ = remove_ambi_coexistence_marker_if_owner(prev_pid, Some(std::process::id()));
        *lock_or_recover(&sh_block.resolved_routes) = ResolvedRoutesCache::default();
        stop_all_watchers(&sh_block);
        stop_res
    })
    .await
    .map_err(|e| format!("Ошибка остановки: {e}"))?;

    if let Err(ref e) = res {
        *lock_or_recover(&shared.last_error) = Some(e.clone());
    }
    res
}

fn format_local_hms_now() -> String {
    #[cfg(windows)]
    {
        let st = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
        format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
    }
    #[cfg(not(windows))]
    {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            % 86_400;
        format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
    }
}

fn push_udp_timeline(shared: &SharedApp, event: String) {
    let line = format!("[{}] {event}", format_local_hms_now());
    let mut guard = lock_or_recover(&shared.udp_timeline);
    guard.push_back(line);
    while guard.len() > 300 {
        guard.pop_front();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TelemetryProbeOutcome {
    WarmupDone,
    Measured(u64),
    Timeout,
}

fn build_socks_telemetry_client(port: u16, user: &str, password: &str) -> Option<reqwest::Client> {
    if port == 0 || user.is_empty() || password.is_empty() {
        return None;
    }
    let u_enc: String = url::form_urlencoded::byte_serialize(user.as_bytes()).collect();
    let p_enc: String = url::form_urlencoded::byte_serialize(password.as_bytes()).collect();
    let proxy_url = format!("socks5h://{u_enc}:{p_enc}@127.0.0.1:{port}");
    let proxy = reqwest::Proxy::all(&proxy_url).ok()?;
    reqwest::Client::builder()
        .proxy(proxy)
        .pool_max_idle_per_host(1)
        .pool_idle_timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_millis(3500))
        .timeout(Duration::from_millis(3500))
        .build()
        .ok()
}

async fn probe_telemetry_http_once(
    client: &reqwest::Client,
    url: &str,
    is_warmup: bool,
) -> TelemetryProbeOutcome {
    let started = Instant::now();
    let Ok(resp) = client
        .get(url)
        .header(reqwest::header::CONNECTION, "keep-alive")
        .send()
        .await
    else {
        return TelemetryProbeOutcome::Timeout;
    };
    let status = resp.status();
    if resp.bytes().await.is_err() || !(status.is_success() || status.is_redirection()) {
        return TelemetryProbeOutcome::Timeout;
    }
    if is_warmup {
        TelemetryProbeOutcome::WarmupDone
    } else {
        TelemetryProbeOutcome::Measured(started.elapsed().as_millis().max(1) as u64)
    }
}

pub fn ensure_traffic_and_failover(shared: &Arc<SharedApp>, ctrl: &ControlInfo) {
    start_auto_failover_watcher(shared, ctrl);
    start_udp_telemetry_watcher(shared, ctrl);
    {
        let guard = lock_or_recover(&shared.traffic_cancel);
        if guard.is_some() {
            return;
        }
    }
    let cancel = Arc::new(AtomicBool::new(false));
    *lock_or_recover(&shared.traffic_cancel) = Some(Arc::clone(&cancel));

    let ctrl_c = ctrl.clone();
    let shared_c = Arc::clone(shared);
    let shared_cb = Arc::clone(shared);
    tokio::spawn(async move {
        stream_clash_traffic(ctrl_c, Arc::clone(&cancel), move |tick: TrafficTick| {
            *lock_or_recover(&shared_cb.traffic_stats) = (tick.up, tick.down);
        })
        .await;
        let mut g = lock_or_recover(&shared_c.traffic_cancel);
        if g.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &cancel)) {
            *g = None;
        }
    });
}

pub fn stop_all_watchers(shared: &SharedApp) {
    if let Some(prev) = lock_or_recover(&shared.traffic_cancel).take() {
        prev.store(true, Ordering::SeqCst);
    }
    *lock_or_recover(&shared.traffic_stats) = (0, 0);
    stop_auto_failover_watcher(shared);
    stop_udp_telemetry_watcher(shared);
}

pub fn stop_auto_failover_watcher(shared: &SharedApp) {
    if let Some(prev) = lock_or_recover(&shared.failover_cancel).take() {
        prev.store(true, Ordering::SeqCst);
    }
    shared.auto_failover_bypass.store(false, Ordering::SeqCst);
    *lock_or_recover(&shared.bypass_failover_reason) = None;
    lock_or_recover(&shared.demoted_until).clear();
    lock_or_recover(&shared.dual_bridge_switched_at).clear();
}

pub fn stop_udp_telemetry_watcher(shared: &SharedApp) {
    if let Some(prev) = lock_or_recover(&shared.udp_cancel).take() {
        prev.store(true, Ordering::SeqCst);
    }
}

fn classify_bypass_failover_reason(rep: &rf_vpn_core::doh_probe::DohProbeReport) -> &'static str {
    let has_ru = rep
        .working_xray_urls
        .iter()
        .any(|u| u.contains("77.88.8."));
    let has_foreign = rep
        .working_xray_urls
        .iter()
        .any(|u| !u.contains("77.88.8."));
    if has_ru && !has_foreign {
        "whitelist"
    } else {
        "upstream_down"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UdpStunSample {
    rtt_ms: u64,
    jitter_ms: u64,
    loss_pct: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpFailoverOutcome {
    Switched,
    KeptCooldown,
    Skipped,
}

fn udp_quality_score_ms(s: UdpStunSample) -> u64 {
    s.rtt_ms
        .saturating_add(s.jitter_ms.saturating_mul(3))
        .saturating_add((s.loss_pct.min(100) as u64).saturating_mul(50))
}

fn is_udp_stun_degraded(s: UdpStunSample) -> bool {
    s.loss_pct >= 20 || s.rtt_ms >= 450 || s.jitter_ms >= 70
}

fn is_udp_improvement_sufficient(cur: UdpStunSample, cand: UdpStunSample) -> bool {
    if is_udp_stun_degraded(cand) {
        return false;
    }
    let cur_score = udp_quality_score_ms(cur);
    let cand_score = udp_quality_score_ms(cand);
    let score_margin = cand_score.saturating_add(120) <= cur_score
        && cand_score.saturating_mul(100) <= cur_score.saturating_mul(75);
    let loss_recovery =
        cur.loss_pct >= 20 && cand.loss_pct == 0 && cand.rtt_ms <= cur.rtt_ms.saturating_add(50);
    score_margin || loss_recovery
}

fn is_auto_udp_leader_history_stale(
    proxies: &std::collections::HashMap<String, ClashProxyEntry>,
    udp_now: &str,
    leaf: &str,
) -> bool {
    if udp_now != "auto-udp" || is_clash_group_tag(leaf) {
        return false;
    }
    if lookup_proxy_delay_ms(proxies, leaf).is_some() {
        return false;
    }
    proxies
        .get("auto-udp")
        .map(|entry| {
            entry.all.iter().any(|m| {
                m != leaf && !is_clash_group_tag(m) && lookup_proxy_delay_ms(proxies, m).is_some()
            })
        })
        .unwrap_or(false)
}

fn order_udp_failover_candidates(
    auto_udp_tags: &[String],
    normal_eu_tags: &[String],
    proxies: &std::collections::HashMap<String, ClashProxyEntry>,
    demoted: &std::collections::HashMap<String, Instant>,
    leaf: &str,
) -> Vec<String> {
    let udp_all = proxies
        .get("proxy-udp")
        .map(|e| e.all.as_slice())
        .unwrap_or(&[]);
    let bypass_set: std::collections::HashSet<&str> = proxies
        .get("auto-bypass")
        .map(|e| e.all.iter().map(String::as_str).collect())
        .unwrap_or_default();

    let eligible = |t: &str, allow_bypass: bool| -> bool {
        t != leaf
            && !is_clash_group_tag(t)
            && !demoted.contains_key(t)
            && udp_all.iter().any(|a| a == t)
            && (allow_bypass || !bypass_set.contains(t))
    };

    let mut auto_udp_live: Vec<(String, u64)> = Vec::new();
    let mut auto_udp_unknown: Vec<String> = Vec::new();
    for t in auto_udp_tags {
        if !eligible(t, true) {
            continue;
        }
        if let Some(d) = lookup_proxy_delay_ms(proxies, t) {
            auto_udp_live.push((t.clone(), d));
        } else {
            auto_udp_unknown.push(t.clone());
        }
    }
    auto_udp_live.sort_by_key(|(_, d)| *d);

    let mut eu_live: Vec<(String, u64)> = Vec::new();
    let mut eu_unknown: Vec<String> = Vec::new();
    for t in normal_eu_tags {
        if !eligible(t, false) {
            continue;
        }
        if let Some(d) = lookup_proxy_delay_ms(proxies, t) {
            eu_live.push((t.clone(), d));
        } else {
            eu_unknown.push(t.clone());
        }
    }
    eu_live.sort_by_key(|(_, d)| *d);

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for t in auto_udp_live
        .into_iter()
        .map(|(t, _)| t)
        .chain(eu_live.into_iter().map(|(t, _)| t))
        .chain(auto_udp_unknown)
        .chain(eu_unknown)
    {
        if seen.insert(t.clone()) {
            out.push(t);
        }
    }
    out
}

struct UdpCandidateSelection {
    winner: Option<(String, UdpStunSample)>,
    best_observed: Option<(String, UdpStunSample)>,
}

fn select_best_udp_candidate(
    results: &[(String, Option<UdpStunSample>)],
    is_hard_fail: bool,
    current_sample: Option<UdpStunSample>,
) -> UdpCandidateSelection {
    let mut best_winner: Option<(String, UdpStunSample)> = None;
    let mut best_observed: Option<(String, UdpStunSample)> = None;
    for (cand, sample_opt) in results {
        let Some(sample) = *sample_opt else {
            continue;
        };
        if sample.loss_pct < 60 {
            let obs_key = (udp_quality_score_ms(sample), sample.loss_pct, sample.rtt_ms);
            let replace_obs = best_observed.as_ref().is_none_or(|(_, cur)| {
                obs_key < (udp_quality_score_ms(*cur), cur.loss_pct, cur.rtt_ms)
            });
            if replace_obs {
                best_observed = Some((cand.clone(), sample));
            }
        }
        let passes = if is_hard_fail {
            sample.loss_pct < 40
        } else {
            current_sample.is_some_and(|cur| is_udp_improvement_sufficient(cur, sample))
        };
        if !passes {
            continue;
        }
        let key = (udp_quality_score_ms(sample), sample.loss_pct, sample.rtt_ms);
        let replace = best_winner
            .as_ref()
            .is_none_or(|(_, cur)| key < (udp_quality_score_ms(*cur), cur.loss_pct, cur.rtt_ms));
        if replace {
            best_winner = Some((cand.clone(), sample));
        }
    }
    UdpCandidateSelection {
        winner: best_winner,
        best_observed,
    }
}

#[allow(clippy::too_many_arguments)]
async fn perform_udp_stun_failover(
    sh: &Arc<SharedApp>,
    ctrl: &ControlInfo,
    proxies: &std::collections::HashMap<String, ClashProxyEntry>,
    leaf: &str,
    udp_now: &str,
    is_hard_fail: bool,
    trigger_label: &str,
    current_sample: Option<UdpStunSample>,
    cancel: &Arc<AtomicBool>,
) -> UdpFailoverOutcome {
    if is_clash_group_tag(leaf)
        || sh.auto_failover_bypass.load(Ordering::Relaxed)
        || ctrl.test_socks_port == 0
    {
        return UdpFailoverOutcome::Skipped;
    }
    let plan_opt = {
        let _g = sh.lock_state();
        let s = load_state(&sh.paths);
        compute_plan_for_state(&sh.paths, &s).ok().map(|(_, p)| p)
    };
    let Some(plan) = plan_opt else {
        return UdpFailoverOutcome::Skipped;
    };
    let udp_auto_active = plan.auto_mode_active || udp_now == "auto-udp";
    if !udp_auto_active {
        return UdpFailoverOutcome::Skipped;
    }

    // 1. Dual-backend selector (`-native -> -bridge`): selector uses `interrupt_exist_connections: false`,
    // so verify `-bridge` via `socks-test` BEFORE closing live `-native` game sockets.
    if let Some(node_sel) = proxies.get(leaf) {
        let nat_tag = format!("{leaf}-native");
        let br_tag = format!("{leaf}-bridge");
        if is_dual_backend_selector(node_sel, leaf)
            && node_sel.now.as_deref() == Some(nat_tag.as_str())
            && select_proxy_group(ctrl, leaf, &br_tag).await.is_ok()
        {
            let br_sample = probe_udp_stun_burst(
                leaf,
                &ctrl.test_socks_password,
                ctrl.test_socks_port,
                5,
                30,
                cancel,
            )
            .await
            .and_then(|u| {
                if u.ok {
                    Some(UdpStunSample {
                        rtt_ms: u.rtt_ms?,
                        jitter_ms: u.jitter_ms.unwrap_or(0),
                        loss_pct: u.loss_pct.unwrap_or(100),
                    })
                } else {
                    None
                }
            });
            let accepted = if is_hard_fail {
                br_sample.is_some_and(|s| s.loss_pct < 40)
            } else {
                br_sample.is_some_and(|s| {
                    current_sample.is_some_and(|cur| is_udp_improvement_sufficient(cur, s))
                })
            };
            if let (true, Some(bs)) = (accepted, br_sample) {
                let _ = close_connections_by_chains(ctrl, &[nat_tag.as_str()]).await;
                lock_or_recover(&sh.dual_bridge_switched_at)
                    .insert(leaf.to_string(), Instant::now());
                let prefix = if is_hard_fail {
                    "UDP_FAILOVER_BRIDGE"
                } else {
                    "UDP_FAILOVER_DEGRADED_BRIDGE"
                };
                push_udp_timeline(
                    sh,
                    format!(
                        "{prefix}: {leaf} ({nat_tag} -> {br_tag}, STUN {}ms/{}%/jit{}ms)",
                        bs.rtt_ms, bs.loss_pct, bs.jitter_ms
                    ),
                );
                refresh_clash_resolved_routes(sh, ctrl).await;
                return UdpFailoverOutcome::Switched;
            }
            let _ = select_proxy_group(ctrl, leaf, &nat_tag).await;
            let _ = close_connections_by_chains(ctrl, &[br_tag.as_str()]).await;
        }
    }

    // 2. Probe top 5 ordered candidates in parallel via `socks-test` and choose lowest composite score.
    let now = Instant::now();
    let candidates: Vec<String> = {
        let mut demoted = lock_or_recover(&sh.demoted_until);
        demoted.retain(|_, exp| *exp > now);
        order_udp_failover_candidates(
            &plan.auto_udp_tags,
            &plan.normal_eu_tags,
            proxies,
            &demoted,
            leaf,
        )
        .into_iter()
        .take(5)
        .collect()
    };
    if candidates.is_empty() {
        if let (false, Some(cur)) = (is_hard_fail, current_sample) {
            push_udp_timeline(
                sh,
                format!(
                    "UDP_DEGRADED_KEEP: {leaf} (STUN {}ms/{}%/jit{}ms, score={}; no peers)",
                    cur.rtt_ms,
                    cur.loss_pct,
                    cur.jitter_ms,
                    udp_quality_score_ms(cur)
                ),
            );
            return UdpFailoverOutcome::KeptCooldown;
        }
        return UdpFailoverOutcome::Skipped;
    }

    let mut set = tokio::task::JoinSet::new();
    for cand in candidates {
        let pw = ctrl.test_socks_password.clone();
        let port = ctrl.test_socks_port;
        let cancel_c = Arc::clone(cancel);
        set.spawn(async move {
            let sample = probe_udp_stun_burst(&cand, &pw, port, 5, 30, &cancel_c)
                .await
                .and_then(|u| {
                    if u.ok {
                        Some(UdpStunSample {
                            rtt_ms: u.rtt_ms?,
                            jitter_ms: u.jitter_ms.unwrap_or(0),
                            loss_pct: u.loss_pct.unwrap_or(100),
                        })
                    } else {
                        None
                    }
                });
            (cand, sample)
        });
    }
    let mut probe_results: Vec<(String, Option<UdpStunSample>)> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            probe_results.push(item);
        }
    }
    if cancel.load(Ordering::Relaxed) || sh.exit_requested.load(Ordering::Relaxed) {
        return UdpFailoverOutcome::Skipped;
    }

    let UdpCandidateSelection {
        winner: best_winner,
        best_observed,
    } = select_best_udp_candidate(&probe_results, is_hard_fail, current_sample);
    let Some((cand, win_sample)) = best_winner else {
        if let (false, Some(cur)) = (is_hard_fail, current_sample) {
            let best_desc = match best_observed {
                Some((b_tag, bs)) => format!(
                    "{b_tag} {}ms/{}%/jit{}ms (score={})",
                    bs.rtt_ms,
                    bs.loss_pct,
                    bs.jitter_ms,
                    udp_quality_score_ms(bs)
                ),
                None => "none".to_string(),
            };
            push_udp_timeline(
                sh,
                format!(
                    "UDP_DEGRADED_KEEP: {leaf} (STUN {}ms/{}%/jit{}ms, score={}; best={best_desc})",
                    cur.rtt_ms,
                    cur.loss_pct,
                    cur.jitter_ms,
                    udp_quality_score_ms(cur)
                ),
            );
            return UdpFailoverOutcome::KeptCooldown;
        }
        return UdpFailoverOutcome::Skipped;
    };

    if select_proxy_group(ctrl, "proxy-udp", &cand).await.is_err() {
        return UdpFailoverOutcome::Skipped;
    }
    // Transactional demotion: demote `leaf` only after replacement switched cleanly.
    let demote_secs = if is_hard_fail { 1800 } else { 600 };
    lock_or_recover(&sh.demoted_until)
        .insert(leaf.to_string(), Instant::now() + Duration::from_secs(demote_secs));
    if let Some(voice_entry) = proxies.get("proxy-voice") {
        let v_now = voice_entry.now.as_deref().unwrap_or("");
        if (v_now == "auto-udp" || v_now == "proxy-udp" || v_now == leaf)
            && voice_entry.all.iter().any(|a| a == &cand)
        {
            let _ = select_proxy_group(ctrl, "proxy-voice", &cand).await;
        }
    }
    let _ = close_connections_by_chains(ctrl, &[leaf]).await;
    if is_hard_fail {
        push_udp_timeline(
            sh,
            format!(
                "UDP_FAILOVER: {leaf} -> {cand} ({trigger_label}, STUN {}ms/{}%/jit{}ms)",
                win_sample.rtt_ms, win_sample.loss_pct, win_sample.jitter_ms
            ),
        );
    } else {
        let cur_desc = current_sample
            .map(|c| format!("{}ms/{}%/jit{}ms", c.rtt_ms, c.loss_pct, c.jitter_ms))
            .unwrap_or_else(|| "degraded".to_string());
        push_udp_timeline(
            sh,
            format!(
                "UDP_FAILOVER_DEGRADED: {leaf} -> {cand} ({trigger_label}, {cur_desc} -> {}ms/{}%/jit{}ms)",
                win_sample.rtt_ms, win_sample.loss_pct, win_sample.jitter_ms
            ),
        );
    }
    refresh_clash_resolved_routes(sh, ctrl).await;
    UdpFailoverOutcome::Switched
}

pub fn start_udp_telemetry_watcher(shared: &Arc<SharedApp>, ctrl: &ControlInfo) {
    {
        let guard = lock_or_recover(&shared.udp_cancel);
        if guard.is_some() {
            return;
        }
    }
    let cancel = Arc::new(AtomicBool::new(false));
    *lock_or_recover(&shared.udp_cancel) = Some(Arc::clone(&cancel));

    let ctrl_c = ctrl.clone();
    let sh = Arc::clone(shared);
    tokio::spawn(async move {
        let detect_nic = || {
            detect_physical_nic().ok().map(|n| {
                (
                    n.interface_index,
                    format!("{} (#{}, {})", n.alias, n.interface_index, n.description),
                )
            })
        };
        let mut last_nic: Option<(u32, String)> = detect_nic();
        let mut nic_was_absent = last_nic.is_none();
        let mut last_leaf: Option<String> = None;
        let mut last_bytes_by_id: std::collections::HashMap<String, (u64, u64)> =
            std::collections::HashMap::new();
        let mut udp_active = false;
        let mut udp_ticks_active: u32 = 0;
        let mut consecutive_stun_fails: u32 = 0;
        let mut consecutive_stun_degraded: u32 = 0;
        let mut soft_failover_cooldown_until: Option<Instant> = None;
        let mut last_http_spike_stun: Option<Instant> = None;
        let mut stale_leader_next_check: Option<Instant> = None;
        let mut telemetry_client: Option<reqwest::Client> = None;
        let mut needs_warmup = true;

        tokio::time::sleep(Duration::from_secs(3)).await;
        while !cancel.load(Ordering::Relaxed) && !sh.exit_requested.load(Ordering::Relaxed) {
            let cur_nic = detect_nic();
            let mut should_reconnect_nic: Option<(Option<u32>, String)> = None;
            match (last_nic.as_ref(), cur_nic.as_ref()) {
                (Some((prev_idx, prev_desc)), Some((cur_idx, cur_desc))) => {
                    if prev_idx != cur_idx {
                        *lock_or_recover(&sh.adapter_summary_cache) = None;
                        push_udp_timeline(&sh, format!("NET_CHANGE: {prev_desc} -> {cur_desc}"));
                        should_reconnect_nic = Some((Some(*prev_idx), cur_desc.clone()));
                    } else if prev_desc != cur_desc || nic_was_absent {
                        *lock_or_recover(&sh.adapter_summary_cache) = None;
                        push_udp_timeline(&sh, format!("NET_CHANGE: {prev_desc} -> {cur_desc}"));
                        if nic_was_absent {
                            should_reconnect_nic = Some((None, cur_desc.clone()));
                        }
                    }
                    nic_was_absent = false;
                }
                (None, Some((_, cur_desc))) => {
                    *lock_or_recover(&sh.adapter_summary_cache) = None;
                    push_udp_timeline(&sh, format!("NET_CHANGE: none -> {cur_desc}"));
                    should_reconnect_nic = Some((None, cur_desc.clone()));
                    nic_was_absent = false;
                }
                (_, None) => {
                    nic_was_absent = true;
                }
            }
            if let Some((prev_idx_opt, _)) = should_reconnect_nic {
                // Rebind cleanly on adapter switch or link recovery when reconnect is silent
                // (Proxy mode, AmbiService, or already elevated TUN).
                let can_silent_reconnect = ctrl_c.mode == AppMode::Proxy
                    || sh.is_service_available_cached()
                    || is_elevated();
                if can_silent_reconnect && !sh.busy.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    if !cancel.load(Ordering::Relaxed) && !sh.exit_requested.load(Ordering::Relaxed)
                    {
                        if let Some((confirm_idx, confirm_desc)) = detect_nic() {
                            if prev_idx_opt.is_none_or(|p| confirm_idx != p) {
                                push_udp_timeline(
                                    &sh,
                                    format!(
                                        "NET_CHANGE_RECONNECT: переподключение на {confirm_desc}"
                                    ),
                                );
                                let sh_reconn = Arc::clone(&sh);
                                tokio::spawn(async move {
                                    if let Err(e) = connect_vpn_inner(
                                        Arc::clone(&sh_reconn),
                                        None,
                                        None,
                                        None,
                                        true,
                                    )
                                    .await
                                    {
                                        *lock_or_recover(&sh_reconn.last_error) = Some(e.clone());
                                        push_udp_timeline(
                                            &sh_reconn,
                                            format!("NET_CHANGE_RECONNECT_FAILED: {e}"),
                                        );
                                    }
                                    // Always re-ensure watchers (even if reconnect failed and old tunnel stayed up).
                                    if let Some(new_ctrl) = check_live_control(&sh_reconn.paths) {
                                        ensure_traffic_and_failover(&sh_reconn, &new_ctrl);
                                    }
                                });
                                break;
                            }
                        }
                    }
                }
            }
            if cur_nic.is_some() {
                last_nic = cur_nic;
            }

            let mut proxied_udp_count = 0usize;
            if let Ok(conns) = get_connections(&ctrl_c).await {
                let proxied_udp_conns: Vec<_> = conns
                    .iter()
                    .filter(|c| is_proxied_udp_connection(c))
                    .collect();
                proxied_udp_count = proxied_udp_conns.len();
                if proxied_udp_count > 0 {
                    let proxies_opt = get_proxies_state(&ctrl_c).await.ok();
                    let udp_now = proxies_opt
                        .as_ref()
                        .and_then(|p| p.get("proxy-udp"))
                        .and_then(|e| e.now.clone())
                        .unwrap_or_default();
                    let leaf = proxies_opt
                        .as_ref()
                        .and_then(|p| {
                            resolve_clash_chain(p, "proxy-udp")
                                .or_else(|| resolve_clash_chain(p, "proxy-eu"))
                        })
                        .unwrap_or_else(|| "proxy-udp".to_string());
                    let (drx_bytes, dtx_bytes) =
                        compute_per_conn_byte_deltas(&mut last_bytes_by_id, &proxied_udp_conns);
                    let (drx_kb, dtx_kb) = (drx_bytes / 1024, dtx_bytes / 1024);
                    if let Some(ref prev_l) = last_leaf {
                        if prev_l != &leaf {
                            telemetry_client = None;
                            needs_warmup = true;
                            udp_ticks_active = 0;
                            consecutive_stun_fails = 0;
                            consecutive_stun_degraded = 0;
                            stale_leader_next_check = None;
                            push_udp_timeline(
                                &sh,
                                format!(
                                    "ROUTE_CHANGE: {prev_l} -> {leaf} (proxy-udp={})",
                                    if udp_now.is_empty() { &leaf } else { &udp_now }
                                ),
                            );
                        }
                    }
                    last_leaf = Some(leaf.clone());
                    if telemetry_client.is_none() {
                        telemetry_client = build_socks_telemetry_client(
                            ctrl_c.telemetry_socks_port,
                            &ctrl_c.telemetry_socks_user,
                            &ctrl_c.telemetry_socks_password,
                        );
                        needs_warmup = true;
                    }
                    let outcome = match telemetry_client.as_ref() {
                        Some(cli) => {
                            probe_telemetry_http_once(
                                cli,
                                "https://cp.cloudflare.com/generate_204",
                                needs_warmup,
                            )
                            .await
                        }
                        None => TelemetryProbeOutcome::Timeout,
                    };
                    let via = if !udp_now.is_empty() && udp_now != leaf {
                        format!(" [{udp_now}]")
                    } else {
                        String::new()
                    };
                    let now_tick = Instant::now();
                    let in_soft_cooldown = soft_failover_cooldown_until
                        .is_some_and(|until| now_tick < until);
                    let stale_leader = proxies_opt
                        .as_ref()
                        .is_some_and(|p| is_auto_udp_leader_history_stale(p, &udp_now, &leaf));
                    let http_spike = matches!(
                        outcome,
                        TelemetryProbeOutcome::Timeout
                            | TelemetryProbeOutcome::Measured(900..)
                    );
                    let bypass_active = sh.auto_failover_bypass.load(Ordering::Relaxed);
                    // Run STUN on tick 1, every 6th tick (~30s), immediately on confirm-probe
                    // (1 hard fail or 1 soft degradation), when `auto-udp` leader has stale empty
                    // history while peers are live, or on a severe HTTP telemetry spike (>=900ms/timeout).
                    let mut run_stun_now = false;
                    if matches!(
                        outcome,
                        TelemetryProbeOutcome::Measured(_) | TelemetryProbeOutcome::Timeout
                    ) {
                        udp_ticks_active = udp_ticks_active.saturating_add(1);
                        let scheduled =
                            udp_ticks_active == 1 || udp_ticks_active.is_multiple_of(6);
                        let confirm_hard = consecutive_stun_fails == 1;
                        let confirm_soft =
                            !bypass_active && !in_soft_cooldown && consecutive_stun_degraded == 1;
                        let probe_stale = !bypass_active
                            && !in_soft_cooldown
                            && stale_leader
                            && stale_leader_next_check.is_none_or(|t| now_tick >= t);
                        let probe_http_spike = !bypass_active
                            && !in_soft_cooldown
                            && http_spike
                            && last_http_spike_stun
                                .is_none_or(|t| now_tick.saturating_duration_since(t) >= Duration::from_secs(15));
                        run_stun_now = scheduled
                            || confirm_hard
                            || confirm_soft
                            || probe_stale
                            || probe_http_spike;
                        if probe_stale && run_stun_now {
                            stale_leader_next_check = Some(now_tick + Duration::from_secs(30));
                        }
                        if probe_http_spike && run_stun_now {
                            last_http_spike_stun = Some(now_tick);
                        }
                    }
                    // Probe STUN directly via `socks-test` (`auth_user = leaf`) to bypass the
                    // upstream sing-box 1.12.12 bug where `urltest` silently drops SOCKS5 UDP
                    // domain (`ATYP=0x03`) datagrams. Never touches Clash delay API or urltest history.
                    let mut stun_suffix = String::new();
                    let mut stun_failed_real = false;
                    let mut stun_degraded_real = false;
                    let mut current_stun_sample: Option<UdpStunSample> = None;
                    if run_stun_now && !is_clash_group_tag(&leaf) && ctrl_c.test_socks_port > 0 {
                        match probe_udp_stun_burst(
                            &leaf,
                            &ctrl_c.test_socks_password,
                            ctrl_c.test_socks_port,
                            5,
                            30,
                            &cancel,
                        )
                        .await
                        {
                            Some(u) if u.ok && u.rtt_ms.is_some() && u.loss_pct.unwrap_or(100) < 60 => {
                                consecutive_stun_fails = 0;
                                let sample = UdpStunSample {
                                    rtt_ms: u.rtt_ms.unwrap_or(0),
                                    jitter_ms: u.jitter_ms.unwrap_or(0),
                                    loss_pct: u.loss_pct.unwrap_or(0),
                                };
                                current_stun_sample = Some(sample);
                                stun_suffix = format!(
                                    " · STUN {}ms/{}%/jit{}ms",
                                    sample.rtt_ms, sample.loss_pct, sample.jitter_ms
                                );
                                if is_udp_stun_degraded(sample) {
                                    consecutive_stun_degraded =
                                        consecutive_stun_degraded.saturating_add(1);
                                    stun_degraded_real = true;
                                } else {
                                    consecutive_stun_degraded = 0;
                                }
                            }
                            Some(u) => {
                                consecutive_stun_fails = consecutive_stun_fails.saturating_add(1);
                                consecutive_stun_degraded = 0;
                                stun_failed_real = true;
                                stun_suffix = format!(
                                    " · STUN FAIL (loss={}%)",
                                    u.loss_pct.unwrap_or(100)
                                );
                            }
                            None => {}
                        }
                    }
                    match outcome {
                        TelemetryProbeOutcome::WarmupDone => {
                            // Seed byte deltas above without burning a 5-packet STUN burst that would be discarded.
                            needs_warmup = false;
                        }
                        TelemetryProbeOutcome::Measured(ms) => {
                            needs_warmup = false;
                            push_udp_timeline(
                                &sh,
                                format!(
                                    "UDP({proxied_udp_count}x) -> {leaf}{via}: {ms}ms{stun_suffix} (+rx={drx_kb}KB, +tx={dtx_kb}KB)"
                                ),
                            );
                        }
                        TelemetryProbeOutcome::Timeout => {
                            telemetry_client = None;
                            needs_warmup = true;
                            push_udp_timeline(
                                &sh,
                                format!(
                                    "UDP({proxied_udp_count}x) -> {leaf}{via}: timeout{stun_suffix} (+rx={drx_kb}KB, +tx={dtx_kb}KB)"
                                ),
                            );
                        }
                    }
                    // Failover on 2 consecutive hard STUN failures, OR on severe TCP-HoL / jitter /
                    // latency / loss degradation (2 consecutive degraded samples, or 1 when `auto-udp`
                    // leader already has stale empty history while peers have live Clash history).
                    if stun_failed_real && consecutive_stun_fails >= 2 {
                        if let Some(proxies) = proxies_opt.as_ref() {
                            let label = format!("STUN FAIL x{consecutive_stun_fails}");
                            let res = perform_udp_stun_failover(
                                &sh,
                                &ctrl_c,
                                proxies,
                                &leaf,
                                &udp_now,
                                true,
                                &label,
                                None,
                                &cancel,
                            )
                            .await;
                            if res == UdpFailoverOutcome::Switched {
                                consecutive_stun_fails = 0;
                                consecutive_stun_degraded = 0;
                                telemetry_client = None;
                                needs_warmup = true;
                            }
                        }
                    } else if stun_degraded_real
                        && !bypass_active
                        && !in_soft_cooldown
                        && (consecutive_stun_degraded >= 2
                            || (stale_leader && consecutive_stun_degraded >= 1))
                    {
                        if let (Some(proxies), Some(cur_sample)) =
                            (proxies_opt.as_ref(), current_stun_sample)
                        {
                            let label = if stale_leader && consecutive_stun_degraded == 1 {
                                "auto-udp stale+degraded".to_string()
                            } else {
                                format!("STUN degraded x{consecutive_stun_degraded}")
                            };
                            match perform_udp_stun_failover(
                                &sh,
                                &ctrl_c,
                                proxies,
                                &leaf,
                                &udp_now,
                                false,
                                &label,
                                Some(cur_sample),
                                &cancel,
                            )
                            .await
                            {
                                UdpFailoverOutcome::Switched => {
                                    consecutive_stun_fails = 0;
                                    consecutive_stun_degraded = 0;
                                    soft_failover_cooldown_until =
                                        Some(Instant::now() + Duration::from_secs(60));
                                    telemetry_client = None;
                                    needs_warmup = true;
                                }
                                UdpFailoverOutcome::KeptCooldown => {
                                    consecutive_stun_degraded = 0;
                                    soft_failover_cooldown_until =
                                        Some(Instant::now() + Duration::from_secs(90));
                                }
                                UdpFailoverOutcome::Skipped => {
                                    consecutive_stun_degraded = 0;
                                    soft_failover_cooldown_until =
                                        Some(Instant::now() + Duration::from_secs(90));
                                }
                            }
                        }
                    }
                    udp_active = true;
                } else if udp_active {
                    push_udp_timeline(&sh, "UDP завершён".to_string());
                    udp_active = false;
                    udp_ticks_active = 0;
                    consecutive_stun_fails = 0;
                    consecutive_stun_degraded = 0;
                    stale_leader_next_check = None;
                    last_http_spike_stun = None;
                    telemetry_client = None;
                    needs_warmup = true;
                    last_bytes_by_id.clear();
                    last_leaf = None;
                }
            }

            let step_secs = if proxied_udp_count > 0 { 5 } else { 12 };
            for _ in 0..step_secs {
                if cancel.load(Ordering::Relaxed) || sh.exit_requested.load(Ordering::Relaxed) {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        {
            let mut g = lock_or_recover(&sh.udp_cancel);
            if g.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &cancel)) {
                *g = None;
            }
        }
    });
}

pub fn start_auto_failover_watcher(shared: &Arc<SharedApp>, ctrl: &ControlInfo) {
    {
        let guard = lock_or_recover(&shared.failover_cancel);
        if guard.is_some() {
            return;
        }
    }
    let cancel = Arc::new(AtomicBool::new(false));
    *lock_or_recover(&shared.failover_cancel) = Some(Arc::clone(&cancel));

    let ctrl_c = ctrl.clone();
    let sh = Arc::clone(shared);
    tokio::spawn(async move {
        let mut conn_progress: std::collections::HashMap<String, (u64, Instant)> =
            std::collections::HashMap::new();
        // Seed 128 KB timer at startup so cold-start doesn't immediately run a heavy download
        // and burn the 120s reactive cooldown before real traffic starts.
        let mut last_128kb_probe = Instant::now();
        let mut last_health_check: Option<Instant> = None;
        // Wait for sing-box `urltest` groups to finish their initial probe before watchdog checks,
        // preventing cold-start group tags from hitting `socks-test`.
        for _ in 0..12 {
            if cancel.load(Ordering::Relaxed) || sh.exit_requested.load(Ordering::Relaxed) {
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        while !cancel.load(Ordering::Relaxed) && !sh.exit_requested.load(Ordering::Relaxed) {
            let now_tick = Instant::now();
            let do_full_health = last_health_check
                .is_none_or(|t| now_tick.saturating_duration_since(t) >= Duration::from_secs(25));
            let should_check = {
                let _g = sh.lock_state();
                let s = load_state(&sh.paths);
                s.active_scenario == TrafficScenario::Normal
                    && (s.selected_main_tag.is_none() || s.selected_ai_tag.is_none())
            };
            if should_check {
                if let Ok(proxies) = get_proxies_state(&ctrl_c).await {
                    let plan_opt = {
                        let _g = sh.lock_state();
                        let s = load_state(&sh.paths);
                        compute_plan_for_state(&sh.paths, &s).ok().map(|(_, p)| p)
                    };
                    let has_auto_bypass = proxies.contains_key("auto-bypass");
                    let has_auto_eu = proxies.contains_key("auto-eu");
                    let has_auto_ai = proxies.contains_key("auto-ai");
                    let bypass_members: Vec<String> = proxies
                        .get("auto-bypass")
                        .map(|e| e.all.clone())
                        .unwrap_or_default();
                    let bypass_set: std::collections::HashSet<&str> =
                        bypass_members.iter().map(String::as_str).collect();

                    if let Some(plan) = plan_opt {
                        lock_or_recover(&sh.demoted_until).retain(|_, exp| *exp > now_tick);
                        if do_full_health {
                            last_health_check = Some(now_tick);
                        }
                        if do_full_health
                            && plan.auto_mode_active
                            && (has_auto_eu || has_auto_bypass)
                        {
                            let in_failover = sh.auto_failover_bypass.load(Ordering::Relaxed);
                            let proxy_eu_all = proxies
                                .get("proxy-eu")
                                .map(|e| e.all.as_slice())
                                .unwrap_or(&[]);

                            if !in_failover {
                                let primary_leaf = resolve_clash_chain(&proxies, "proxy-eu")
                                    .filter(|t| !is_clash_group_tag(t))
                                    .unwrap_or_else(|| {
                                        proxies
                                            .get("proxy-eu")
                                            .and_then(|e| e.now.clone())
                                            .filter(|t| t != "auto-bypass")
                                            .unwrap_or_else(|| plan.eu_target.clone())
                                    });
                                let primary_ok_1 = if !is_clash_group_tag(&primary_leaf) {
                                    probe_proxy_delay_fast_ms(&ctrl_c, &primary_leaf, 2800)
                                        .await
                                        .is_some()
                                } else {
                                    false
                                };
                                if !primary_ok_1 {
                                    tokio::time::sleep(Duration::from_millis(1500)).await;
                                    if cancel.load(Ordering::Relaxed) {
                                        break;
                                    }
                                    let primary_ok_2 = if !is_clash_group_tag(&primary_leaf) {
                                        probe_proxy_delay_url_ms(
                                            &ctrl_c,
                                            &primary_leaf,
                                            "https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204",
                                            2800,
                                        )
                                        .await
                                        .is_some()
                                    } else {
                                        false
                                    };
                                    if !primary_ok_2 {
                                        // Tier 1 -> Tier 2: race concrete normal candidates (`auto-eu.all` +
                                        // remaining `#6..N` in `plan.normal_eu_tags`) in parallel, bypassing
                                        // sing-box 1.12.12's stale `/proxies/auto-eu/delay`.
                                        let normal_cands: Vec<String> = {
                                            let demoted = lock_or_recover(&sh.demoted_until);
                                            let auto_eu_all = proxies
                                                .get("auto-eu")
                                                .map(|e| e.all.as_slice())
                                                .unwrap_or(&[]);
                                            let mut out = Vec::new();
                                            for t in auto_eu_all
                                                .iter()
                                                .chain(plan.normal_eu_tags.iter())
                                            {
                                                if t != &primary_leaf
                                                    && !is_clash_group_tag(t)
                                                    && !bypass_set.contains(t.as_str())
                                                    && !demoted.contains_key(t)
                                                    && (proxy_eu_all.is_empty()
                                                        || proxy_eu_all.iter().any(|a| a == t))
                                                    && !out.iter().any(|x| x == t)
                                                {
                                                    out.push(t.clone());
                                                }
                                            }
                                            out.truncate(10);
                                            out
                                        };
                                        if let Some((cand, cand_ms)) = probe_first_alive_member(
                                            &ctrl_c,
                                            &normal_cands,
                                            2800,
                                            5000,
                                        )
                                        .await
                                        {
                                            let auto_eu_now = proxies
                                                .get("auto-eu")
                                                .and_then(|e| e.now.as_deref())
                                                .unwrap_or("");
                                            let target = if has_auto_eu && auto_eu_now == cand {
                                                "auto-eu"
                                            } else {
                                                cand.as_str()
                                            };
                                            if select_proxy_group(&ctrl_c, "proxy-eu", target)
                                                .await
                                                .is_ok()
                                            {
                                                if !is_clash_group_tag(&primary_leaf) {
                                                    lock_or_recover(&sh.demoted_until).insert(
                                                        primary_leaf.clone(),
                                                        Instant::now() + Duration::from_secs(1800),
                                                    );
                                                }
                                                let _ = close_connections_by_chains(
                                                    &ctrl_c,
                                                    &[primary_leaf.as_str()],
                                                )
                                                .await;
                                                push_udp_timeline(
                                                    &sh,
                                                    format!(
                                                        "EU_FAILOVER: {primary_leaf} -> {cand} ({cand_ms}ms)"
                                                    ),
                                                );
                                                refresh_clash_resolved_routes(&sh, &ctrl_c).await;
                                            }
                                        } else if has_auto_bypass {
                                            // Tier 2 -> Tier 3: race concrete `auto-bypass` members in parallel.
                                            let bp_cands: Vec<String> =
                                                bypass_members.iter().take(8).cloned().collect();
                                            if let Some((bp_win, bp_ms)) =
                                                probe_first_alive_member(
                                                    &ctrl_c,
                                                    &bp_cands,
                                                    2800,
                                                    5000,
                                                )
                                                .await
                                            {
                                                let doh_rep = rf_vpn_core::doh_probe::probe_bootstrap_doh_async().await;
                                                if cancel.load(Ordering::Relaxed) {
                                                    break;
                                                }
                                                let bs_reason =
                                                    classify_bypass_failover_reason(&doh_rep)
                                                        .to_string();
                                                let auto_bp_now = proxies
                                                    .get("auto-bypass")
                                                    .and_then(|e| e.now.as_deref())
                                                    .unwrap_or("");
                                                let bp_target = if auto_bp_now == bp_win {
                                                    "auto-bypass"
                                                } else if proxy_eu_all.is_empty()
                                                    || proxy_eu_all.iter().any(|a| a == &bp_win)
                                                {
                                                    bp_win.as_str()
                                                } else {
                                                    "auto-bypass"
                                                };
                                                if select_proxy_group(
                                                    &ctrl_c,
                                                    "proxy-eu",
                                                    bp_target,
                                                )
                                                .await
                                                .is_ok()
                                                {
                                                    *lock_or_recover(&sh.bypass_failover_reason) =
                                                        Some(bs_reason.clone());
                                                    push_udp_timeline(
                                                        &sh,
                                                        format!(
                                                            "FAILOVER_BYPASS ({bs_reason}): обычные узлы недоступны, включён {bp_target} ({bp_ms}ms)"
                                                        ),
                                                    );
                                                    if plan.ai_auto_mode_active {
                                                        if let Some(ai_e) = proxies.get("proxy-ai")
                                                        {
                                                            let t = if ai_e.all.is_empty()
                                                                || ai_e
                                                                    .all
                                                                    .iter()
                                                                    .any(|x| x == bp_target)
                                                            {
                                                                bp_target
                                                            } else {
                                                                "auto-bypass"
                                                            };
                                                            let _ = select_proxy_group(
                                                                &ctrl_c, "proxy-ai", t,
                                                            )
                                                            .await;
                                                        }
                                                    }
                                                    if let Some(v_e) = proxies.get("proxy-voice") {
                                                        let t = if v_e.all.is_empty()
                                                            || v_e
                                                                .all
                                                                .iter()
                                                                .any(|x| x == bp_target)
                                                        {
                                                            bp_target
                                                        } else {
                                                            "auto-bypass"
                                                        };
                                                        let _ = select_proxy_group(
                                                            &ctrl_c,
                                                            "proxy-voice",
                                                            t,
                                                        )
                                                        .await;
                                                    }
                                                    if let Some(u_e) = proxies.get("proxy-udp") {
                                                        let t = if u_e.all.is_empty()
                                                            || u_e
                                                                .all
                                                                .iter()
                                                                .any(|x| x == bp_target)
                                                        {
                                                            bp_target
                                                        } else {
                                                            "auto-bypass"
                                                        };
                                                        let _ = select_proxy_group(
                                                            &ctrl_c,
                                                            "proxy-udp",
                                                            t,
                                                        )
                                                        .await;
                                                    }
                                                    let _ = close_connections_by_chains(
                                                        &ctrl_c,
                                                        &[
                                                            "proxy-eu",
                                                            "proxy-ai",
                                                            "proxy-voice",
                                                            "proxy-udp",
                                                        ],
                                                    )
                                                    .await;
                                                    sh.auto_failover_bypass
                                                        .store(true, Ordering::SeqCst);
                                                    refresh_clash_resolved_routes(&sh, &ctrl_c)
                                                        .await;
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                // Currently in BS bypass failover: race primary + `auto-eu` + `#6..N` normal nodes in parallel.
                                let restore_cands: Vec<String> = {
                                    let demoted = lock_or_recover(&sh.demoted_until);
                                    let auto_eu_all = proxies
                                        .get("auto-eu")
                                        .map(|e| e.all.as_slice())
                                        .unwrap_or(&[]);
                                    let mut out = Vec::new();
                                    for t in std::iter::once(&plan.eu_target)
                                        .chain(auto_eu_all.iter())
                                        .chain(plan.normal_eu_tags.iter())
                                    {
                                        if !is_clash_group_tag(t)
                                            && !bypass_set.contains(t.as_str())
                                            && !demoted.contains_key(t)
                                            && (proxy_eu_all.is_empty()
                                                || proxy_eu_all.iter().any(|a| a == t))
                                            && !out.iter().any(|x| x == t)
                                        {
                                            out.push(t.clone());
                                        }
                                    }
                                    out.truncate(8);
                                    out
                                };

                                if let Some((restore_win, restore_ms)) =
                                    probe_first_alive_member(&ctrl_c, &restore_cands, 2800, 5000)
                                        .await
                                {
                                    let auto_eu_now = proxies
                                        .get("auto-eu")
                                        .and_then(|e| e.now.as_deref())
                                        .unwrap_or("");
                                    let target_eu = if has_auto_eu && auto_eu_now == restore_win {
                                        "auto-eu"
                                    } else {
                                        restore_win.as_str()
                                    };
                                    if select_proxy_group(&ctrl_c, "proxy-eu", target_eu)
                                        .await
                                        .is_ok()
                                    {
                                        if plan.ai_auto_mode_active {
                                            if let Some(proxy_ai) = proxies.get("proxy-ai") {
                                                let ai_restore: String = {
                                                    let demoted = lock_or_recover(&sh.demoted_until);
                                                    std::iter::once(&plan.ai_target)
                                                        .chain(plan.auto_ai_tags.iter())
                                                        .find(|t| {
                                                            !demoted.contains_key(*t)
                                                                && (proxy_ai.all.is_empty()
                                                                    || proxy_ai
                                                                        .all
                                                                        .iter()
                                                                        .any(|x| x == *t))
                                                        })
                                                        .cloned()
                                                        .unwrap_or_else(|| "proxy-eu".to_string())
                                                };
                                                let _ = select_proxy_group(
                                                    &ctrl_c,
                                                    "proxy-ai",
                                                    &ai_restore,
                                                )
                                                .await;
                                            }
                                        }
                                        if let Some(v_e) = proxies.get("proxy-voice") {
                                            if v_e.all.is_empty()
                                                || v_e.all.iter().any(|x| x == &plan.voice_target)
                                            {
                                                let _ = select_proxy_group(
                                                    &ctrl_c,
                                                    "proxy-voice",
                                                    &plan.voice_target,
                                                )
                                                .await;
                                            }
                                        }
                                        if let Some(u_e) = proxies.get("proxy-udp") {
                                            if u_e.all.is_empty()
                                                || u_e.all.iter().any(|x| x == &plan.udp_target)
                                            {
                                                let _ = select_proxy_group(
                                                    &ctrl_c,
                                                    "proxy-udp",
                                                    &plan.udp_target,
                                                )
                                                .await;
                                            }
                                        }
                                        let mut close_tags: Vec<&str> = vec!["auto-bypass"];
                                        for bp in &bypass_members {
                                            close_tags.push(bp.as_str());
                                        }
                                        let _ = close_connections_by_chains(&ctrl_c, &close_tags)
                                            .await;
                                        sh.auto_failover_bypass.store(false, Ordering::SeqCst);
                                        *lock_or_recover(&sh.bypass_failover_reason) = None;
                                        push_udp_timeline(
                                            &sh,
                                            format!(
                                                "FAILOVER_RESTORE: возврат на {target_eu} ({restore_ms}ms)"
                                            ),
                                        );
                                        refresh_clash_resolved_routes(&sh, &ctrl_c).await;
                                    }
                                }
                            }
                        }

                        // Periodic (15m) + reactive 128 KB anti-TSPU probe launched asynchronously
                        // so heavy downloads NEVER block full health checks.
                        if plan.auto_mode_active
                            && !sh.auto_failover_bypass.load(Ordering::Relaxed)
                            && ctrl_c.test_socks_port > 0
                            && !sh.probe_128kb_running.load(Ordering::Relaxed)
                        {
                            let now = Instant::now();
                            let conns_opt = get_connections(&ctrl_c).await.ok();
                            if let Some(ref conns) = conns_opt {
                                let live_ids: std::collections::HashSet<&str> =
                                    conns.iter().map(|c| c.id.as_str()).collect();
                                conn_progress.retain(|id, _| live_ids.contains(id.as_str()));
                            }
                            let mut trigger_128kb =
                                now.saturating_duration_since(last_128kb_probe)
                                    >= Duration::from_secs(900);
                            if !trigger_128kb
                                && now.saturating_duration_since(last_128kb_probe)
                                    >= Duration::from_secs(120)
                            {
                                if let Some(ref conns) = conns_opt {
                                    let mut early_stalls = 0usize;
                                    for c in conns {
                                        if is_telemetry_connection(c)
                                            || !has_proxy_chain(&c.chains)
                                        {
                                            continue;
                                        }
                                        let is_tspu_window =
                                            (16_384..65_536).contains(&c.download);
                                        let is_zero_blackhole = c
                                            .metadata
                                            .network
                                            .eq_ignore_ascii_case("tcp")
                                            && c.download == 0
                                            && c.upload >= 512;
                                        if is_tspu_window || is_zero_blackhole {
                                            let entry = conn_progress
                                                .entry(c.id.clone())
                                                .or_insert((c.download, now));
                                            if c.download > entry.0 {
                                                *entry = (c.download, now);
                                            } else {
                                                let threshold = if is_zero_blackhole {
                                                    Duration::from_secs(8)
                                                } else {
                                                    Duration::from_secs(6)
                                                };
                                                if now.saturating_duration_since(entry.1)
                                                    >= threshold
                                                {
                                                    early_stalls += 1;
                                                }
                                            }
                                        }
                                    }
                                    if early_stalls >= 2 {
                                        trigger_128kb = true;
                                    }
                                }
                            }

                            if trigger_128kb {
                                last_128kb_probe = now;
                                spawn_128kb_watchdog_check(
                                    Arc::clone(&sh),
                                    ctrl_c.clone(),
                                    Arc::clone(&cancel),
                                    plan.clone(),
                                    proxies.clone(),
                                    conns_opt,
                                );
                            }
                        }

                        // Independent health check & AI_RESTORE for Auto AI (`proxy-ai`) when not in BS failover.
                        if do_full_health
                            && plan.ai_auto_mode_active
                            && !sh.auto_failover_bypass.load(Ordering::Relaxed)
                        {
                            if let Some(proxy_ai) = proxies.get("proxy-ai") {
                                let ai_now = proxy_ai.now.as_deref().unwrap_or("");
                                let ai_members = proxies
                                    .get("auto-ai")
                                    .map(|e| e.all.as_slice())
                                    .unwrap_or(&[]);
                                if ai_now == "auto-bypass"
                                    || ai_now == "proxy-eu"
                                    || bypass_set.contains(ai_now)
                                {
                                    // Restore `proxy-ai` once its primary AI node or any `auto-ai` member recovers.
                                    let restore_ai_cands: Vec<String> = {
                                        let demoted = lock_or_recover(&sh.demoted_until);
                                        let mut out = Vec::new();
                                        for t in std::iter::once(&plan.ai_target)
                                            .chain(ai_members.iter())
                                            .chain(plan.auto_ai_tags.iter())
                                        {
                                            if !is_clash_group_tag(t)
                                                && !bypass_set.contains(t.as_str())
                                                && !demoted.contains_key(t)
                                                && (proxy_ai.all.is_empty()
                                                    || proxy_ai.all.iter().any(|x| x == t))
                                                && !out.iter().any(|x| x == t)
                                            {
                                                out.push(t.clone());
                                            }
                                        }
                                        out.truncate(6);
                                        out
                                    };
                                    if let Some((ai_win, ai_ms)) = probe_first_alive_member(
                                        &ctrl_c,
                                        &restore_ai_cands,
                                        2800,
                                        2500,
                                    )
                                    .await
                                    {
                                        let auto_ai_now = proxies
                                            .get("auto-ai")
                                            .and_then(|e| e.now.as_deref())
                                            .unwrap_or("");
                                        let target_ai = if has_auto_ai && auto_ai_now == ai_win {
                                            "auto-ai"
                                        } else {
                                            ai_win.as_str()
                                        };
                                        if select_proxy_group(&ctrl_c, "proxy-ai", target_ai)
                                            .await
                                            .is_ok()
                                        {
                                            push_udp_timeline(
                                                &sh,
                                                format!(
                                                    "AI_RESTORE: {ai_now} -> {target_ai} ({ai_ms}ms)"
                                                ),
                                            );
                                            let _ = close_connections_by_chains(
                                                &ctrl_c,
                                                &["proxy-ai"],
                                            )
                                            .await;
                                            refresh_clash_resolved_routes(&sh, &ctrl_c).await;
                                        }
                                    }
                                } else if !ai_now.is_empty() {
                                    let ai_leaf = resolve_clash_chain(&proxies, "proxy-ai")
                                        .filter(|t| !is_clash_group_tag(t))
                                        .unwrap_or_else(|| ai_now.to_string());
                                    let ai_ms_1 = if !is_clash_group_tag(&ai_leaf) {
                                        probe_proxy_delay_fast_ms(&ctrl_c, &ai_leaf, 2800).await
                                    } else {
                                        None
                                    };
                                    if ai_ms_1.is_none_or(|ms| ms > 2500) {
                                        tokio::time::sleep(Duration::from_millis(1500)).await;
                                        if cancel.load(Ordering::Relaxed) {
                                            break;
                                        }
                                        let ai_ms_2 = if !is_clash_group_tag(&ai_leaf) {
                                            probe_proxy_delay_url_ms(
                                                &ctrl_c,
                                                &ai_leaf,
                                                "https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204",
                                                2800,
                                            )
                                            .await
                                        } else {
                                            None
                                        };
                                        if ai_ms_2.is_none_or(|ms| ms > 2500) {
                                            let alt_ai_cands: Vec<String> = ai_members
                                                .iter()
                                                .chain(plan.auto_ai_tags.iter())
                                                .filter(|t| {
                                                    *t != &ai_leaf
                                                        && !is_clash_group_tag(t)
                                                        && (proxy_ai.all.is_empty()
                                                            || proxy_ai
                                                                .all
                                                                .iter()
                                                                .any(|x| x == *t))
                                                })
                                                .take(6)
                                                .cloned()
                                                .collect();
                                            let fallback_ai: Option<String> = if let Some((
                                                win,
                                                _,
                                            )) =
                                                probe_first_alive_member(
                                                    &ctrl_c,
                                                    &alt_ai_cands,
                                                    2800,
                                                    2500,
                                                )
                                                .await
                                            {
                                                Some(win)
                                            } else {
                                                let eu_leaf =
                                                    resolve_clash_chain(&proxies, "proxy-eu")
                                                        .filter(|t| !is_clash_group_tag(t));
                                                let eu_ok = match eu_leaf.as_deref() {
                                                    Some(el)
                                                        if proxy_ai.all.is_empty()
                                                            || proxy_ai
                                                                .all
                                                                .iter()
                                                                .any(|x| x == "proxy-eu") =>
                                                    {
                                                        probe_proxy_delay_fast_ms(
                                                            &ctrl_c, el, 2800,
                                                        )
                                                        .await
                                                        .is_some()
                                                    }
                                                    _ => false,
                                                };
                                                if eu_ok {
                                                    Some("proxy-eu".to_string())
                                                } else if has_auto_bypass
                                                    && (proxy_ai.all.is_empty()
                                                        || proxy_ai
                                                            .all
                                                            .iter()
                                                            .any(|x| x == "auto-bypass"))
                                                    && probe_first_alive_member(
                                                        &ctrl_c,
                                                        &bypass_members
                                                            .iter()
                                                            .take(6)
                                                            .cloned()
                                                            .collect::<Vec<_>>(),
                                                        2800,
                                                        5000,
                                                    )
                                                    .await
                                                    .is_some()
                                                {
                                                    Some("auto-bypass".to_string())
                                                } else {
                                                    None
                                                }
                                            };

                                            if let Some(next_ai) = fallback_ai {
                                                if next_ai != ai_now
                                                    && select_proxy_group(
                                                        &ctrl_c,
                                                        "proxy-ai",
                                                        &next_ai,
                                                    )
                                                    .await
                                                    .is_ok()
                                                {
                                                    push_udp_timeline(
                                                        &sh,
                                                        format!(
                                                            "AI_FAILOVER: {ai_leaf} -> {next_ai}"
                                                        ),
                                                    );
                                                    let _ = close_connections_by_chains(
                                                        &ctrl_c,
                                                        &["proxy-ai"],
                                                    )
                                                    .await;
                                                    refresh_clash_resolved_routes(&sh, &ctrl_c)
                                                        .await;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Fast 5-second cadence catches real 0-byte blackholes & 16-64 KB TSPU stalls;
            // full upstream health probes run every 25s.
            for _ in 0..5 {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        {
            let mut g = lock_or_recover(&sh.failover_cancel);
            if g.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &cancel)) {
                *g = None;
            }
        }
    });
}

fn spawn_128kb_watchdog_check(
    sh: Arc<SharedApp>,
    ctrl_c: ControlInfo,
    cancel: Arc<AtomicBool>,
    plan: SelectorPlan,
    initial_proxies: std::collections::HashMap<String, ClashProxyEntry>,
    conns_opt: Option<Vec<ClashConnectionInfo>>,
) {
    if sh
        .probe_128kb_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    tokio::spawn(async move {
        let _guard = BusyGuard(&sh.probe_128kb_running);
        let mut cur_proxies = initial_proxies;
        let mut checked_leaf_ok: std::collections::HashMap<String, bool> =
            std::collections::HashMap::new();
        let mut check_pairs: Vec<(&str, &str, Vec<String>)> = vec![
            ("proxy-eu", "auto-eu", plan.auto_eu_tags.clone()),
            ("proxy-udp", "auto-udp", plan.auto_udp_tags.clone()),
        ];
        if plan.ai_auto_mode_active {
            check_pairs.push(("proxy-ai", "auto-ai", plan.auto_ai_tags.clone()));
        }

        for (sel_name, auto_name, pool) in check_pairs {
            if cancel.load(Ordering::Relaxed) || sh.exit_requested.load(Ordering::Relaxed) {
                break;
            }
            let Some(sel_entry) = cur_proxies.get(sel_name).cloned() else {
                continue;
            };
            if sel_entry.now.as_deref() == Some("auto-bypass") {
                continue;
            }
            let cur_leaf = resolve_clash_chain(&cur_proxies, sel_name).unwrap_or_default();
            if cur_leaf.is_empty() || is_clash_group_tag(&cur_leaf) {
                continue;
            }

            // Periodic `-bridge -> -native` return check: if a dual-backend node was moved to
            // `-bridge` >30m ago, test whether `-native` recovered without disrupting active UDP.
            if let Some(node_sel) = cur_proxies.get(&cur_leaf).cloned() {
                let nat_tag = format!("{cur_leaf}-native");
                let br_tag = format!("{cur_leaf}-bridge");
                let switched_ago = lock_or_recover(&sh.dual_bridge_switched_at)
                    .get(&cur_leaf)
                    .map(|t| t.elapsed());
                if is_dual_backend_selector(&node_sel, &cur_leaf)
                    && node_sel.now.as_deref() == Some(br_tag.as_str())
                    && switched_ago.is_some_and(|d| d >= Duration::from_secs(1800))
                {
                    let active_udp_on_leaf = conns_opt.as_ref().is_some_and(|conns| {
                        conns.iter().any(|c| {
                            is_proxied_udp_connection(c)
                                && c.chains.iter().any(|ch| ch == &cur_leaf)
                        })
                    });
                    if !active_udp_on_leaf
                        && probe_proxy_delay_fast_ms(&ctrl_c, &nat_tag, 2800)
                            .await
                            .is_some()
                        && select_proxy_group(&ctrl_c, &cur_leaf, &nat_tag)
                            .await
                            .is_ok()
                    {
                        let (nat_ok, _, _, _) = probe_node_128kb(
                            &cur_leaf,
                            &ctrl_c.test_socks_password,
                            ctrl_c.test_socks_port,
                            10,
                        )
                        .await;
                        if nat_ok {
                            lock_or_recover(&sh.dual_bridge_switched_at).remove(&cur_leaf);
                            push_udp_timeline(
                                &sh,
                                format!("BRIDGE_RETURN_NATIVE: {cur_leaf} ({br_tag} -> {nat_tag}) [OK]"),
                            );
                            checked_leaf_ok.insert(cur_leaf.clone(), true);
                            refresh_clash_resolved_routes(&sh, &ctrl_c).await;
                            if let Ok(fresh) = get_proxies_state(&ctrl_c).await {
                                cur_proxies = fresh;
                            }
                            continue;
                        } else {
                            let _ = select_proxy_group(&ctrl_c, &cur_leaf, &br_tag).await;
                            lock_or_recover(&sh.dual_bridge_switched_at)
                                .insert(cur_leaf.clone(), Instant::now());
                        }
                    }
                }
            }

            let leaf_ok = if let Some(&cached_ok) = checked_leaf_ok.get(&cur_leaf) {
                cached_ok
            } else {
                let (ok_first, _, _, _) = probe_node_128kb(
                    &cur_leaf,
                    &ctrl_c.test_socks_password,
                    ctrl_c.test_socks_port,
                    10,
                )
                .await;
                let ok = if ok_first {
                    true
                } else {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let (ok_second, _, _, _) = probe_node_128kb(
                        &cur_leaf,
                        &ctrl_c.test_socks_password,
                        ctrl_c.test_socks_port,
                        10,
                    )
                    .await;
                    ok_second
                };
                let final_ok = if ok {
                    true
                } else {
                    let mut bridge_verified = false;
                    if let Some(node_sel) = cur_proxies.get(&cur_leaf) {
                        let nat_tag = format!("{cur_leaf}-native");
                        let br_tag = format!("{cur_leaf}-bridge");
                        if is_dual_backend_selector(node_sel, &cur_leaf)
                            && node_sel.now.as_deref() == Some(nat_tag.as_str())
                            && select_proxy_group(&ctrl_c, &cur_leaf, &br_tag)
                                .await
                                .is_ok()
                        {
                            let _ = close_connections_by_chains(&ctrl_c, &[nat_tag.as_str()]).await;
                            let (br_ok, _, _, _) = probe_node_128kb(
                                &cur_leaf,
                                &ctrl_c.test_socks_password,
                                ctrl_c.test_socks_port,
                                10,
                            )
                            .await;
                            if br_ok {
                                lock_or_recover(&sh.dual_bridge_switched_at)
                                    .insert(cur_leaf.clone(), Instant::now());
                                push_udp_timeline(
                                    &sh,
                                    format!(
                                        "FALLBACK_BRIDGE: {cur_leaf} ({nat_tag} -> {br_tag}) [OK]"
                                    ),
                                );
                                refresh_clash_resolved_routes(&sh, &ctrl_c).await;
                                if let Ok(fresh) = get_proxies_state(&ctrl_c).await {
                                    cur_proxies = fresh;
                                }
                                bridge_verified = true;
                            } else {
                                let _ = select_proxy_group(&ctrl_c, &cur_leaf, &nat_tag).await;
                                let _ =
                                    close_connections_by_chains(&ctrl_c, &[br_tag.as_str()]).await;
                                push_udp_timeline(
                                    &sh,
                                    format!(
                                        "FALLBACK_BRIDGE_FAILED: {cur_leaf} (откат на {nat_tag})"
                                    ),
                                );
                            }
                        }
                    }
                    bridge_verified
                };
                checked_leaf_ok.insert(cur_leaf.clone(), final_ok);
                final_ok
            };

            if !leaf_ok {
                // Transactional demotion: find & verify replacement BEFORE inserting `demoted_until`.
                let candidates: Vec<String> = {
                    let demoted = lock_or_recover(&sh.demoted_until);
                    let mut out = Vec::new();
                    let extra_pool: &[String] = if sel_name == "proxy-eu" {
                        &plan.normal_eu_tags
                    } else {
                        &[]
                    };
                    for t in pool.iter().chain(extra_pool.iter()) {
                        if t != &cur_leaf
                            && !is_clash_group_tag(t)
                            && !demoted.contains_key(t)
                            && (sel_entry.all.is_empty() || sel_entry.all.iter().any(|a| a == t))
                            && !out.iter().any(|x| x == t)
                        {
                            out.push(t.clone());
                        }
                    }
                    out.truncate(8);
                    out
                };

                let mut replacement: Option<String> = None;
                if sel_name == "proxy-udp" {
                    for cand in candidates.iter().take(5) {
                        if cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        if probe_udp_stun_burst(
                            cand,
                            &ctrl_c.test_socks_password,
                            ctrl_c.test_socks_port,
                            5,
                            30,
                            &cancel,
                        )
                        .await
                        .is_some_and(|u| u.ok)
                        {
                            replacement = Some(cand.clone());
                            break;
                        }
                    }
                }
                if replacement.is_none() {
                    replacement = probe_first_alive_member(&ctrl_c, &candidates, 2800, 5000)
                        .await
                        .map(|(w, _)| w);
                }

                if let Some(cand) = replacement {
                    if select_proxy_group(&ctrl_c, sel_name, &cand).await.is_ok() {
                        lock_or_recover(&sh.demoted_until).insert(
                            cur_leaf.clone(),
                            Instant::now() + Duration::from_secs(1800),
                        );
                        if sel_name == "proxy-udp" {
                            if let Some(voice_entry) = cur_proxies.get("proxy-voice") {
                                let v_now = voice_entry.now.as_deref().unwrap_or("");
                                if (v_now == "auto-udp"
                                    || v_now == "proxy-udp"
                                    || v_now == cur_leaf)
                                    && voice_entry.all.iter().any(|a| a == &cand)
                                {
                                    let _ =
                                        select_proxy_group(&ctrl_c, "proxy-voice", &cand).await;
                                }
                            }
                        }
                        let _ = close_connections_by_chains(&ctrl_c, &[cur_leaf.as_str()]).await;
                        push_udp_timeline(
                            &sh,
                            format!("DEMOTE_128KB ({sel_name}): {cur_leaf} -> {cand}"),
                        );
                        refresh_clash_resolved_routes(&sh, &ctrl_c).await;
                        if let Ok(fresh) = get_proxies_state(&ctrl_c).await {
                            cur_proxies = fresh;
                        }
                    }
                }
            } else if sel_entry.now.as_deref() != Some(auto_name)
                && cur_proxies.contains_key(auto_name)
                && (sel_entry.all.is_empty() || sel_entry.all.iter().any(|a| a == auto_name))
            {
                let has_active_udp = sel_name == "proxy-udp"
                    && conns_opt.as_ref().is_some_and(|conns| {
                        conns.iter().any(|c| {
                            is_proxied_udp_connection(c)
                                && c.chains.iter().any(|ch| ch == "proxy-udp")
                        })
                    });
                let auto_leaf = resolve_clash_chain(&cur_proxies, auto_name)
                    .filter(|t| !is_clash_group_tag(t))
                    .unwrap_or_default();
                let auto_leaf_demoted =
                    lock_or_recover(&sh.demoted_until).contains_key(&auto_leaf);
                if !has_active_udp
                    && !auto_leaf.is_empty()
                    && !auto_leaf_demoted
                    && probe_proxy_delay_fast_ms(&ctrl_c, &auto_leaf, 2800)
                        .await
                        .is_some()
                    && select_proxy_group(&ctrl_c, sel_name, auto_name)
                        .await
                        .is_ok()
                {
                    if sel_name == "proxy-udp" {
                        if let Some(voice_entry) = cur_proxies.get("proxy-voice") {
                            if voice_entry.now.as_deref() != Some("auto-udp")
                                && voice_entry.all.iter().any(|a| a == "auto-udp")
                            {
                                let _ =
                                    select_proxy_group(&ctrl_c, "proxy-voice", "auto-udp").await;
                            }
                        }
                    }
                    refresh_clash_resolved_routes(&sh, &ctrl_c).await;
                    if let Ok(fresh) = get_proxies_state(&ctrl_c).await {
                        cur_proxies = fresh;
                    }
                }
            }
        }
    });
}

pub async fn select_main_node_impl(
    shared: Arc<SharedApp>,
    target_tag: Option<String>,
    _scenario_override: Option<TrafficScenario>,
) -> Result<(), String> {
    *lock_or_recover(&shared.last_error) = None;
    let ctrl = check_live_control(&shared.paths);
    if target_tag.is_none() && ctrl.is_none() {
        let _g = shared.lock_state();
        let mut s = load_state(&shared.paths);
        s.active_scenario = TrafficScenario::Normal;
        s.selected_main_tag = None;
        s.selected_bypass_tag = None;
        shared.auto_failover_bypass.store(false, Ordering::SeqCst);
        *lock_or_recover(&shared.bypass_failover_reason) = None;
        lock_or_recover(&shared.demoted_until).clear();
        lock_or_recover(&shared.dual_bridge_switched_at).clear();
        return save_state(&shared.paths, &s);
    }

    let plan = {
        let _g = shared.lock_state();
        let mut s = load_state(&shared.paths);
        let (nodes, _) = resolve_nodes_from_state(&shared.paths, &s)?;
        if let Some(ref tag) = target_tag {
            let Some(node) = nodes
                .iter()
                .find(|n| n.tag == *tag && n.role != NodeRole::Direct)
            else {
                return Err("Выбранный сервер не найден".to_string());
            };
            if node.role == NodeRole::Bypass {
                s.active_scenario = TrafficScenario::Bypass;
                s.selected_bypass_tag = Some(tag.clone());
                s.selected_main_tag = None;
            } else {
                s.active_scenario = TrafficScenario::Normal;
                s.selected_main_tag = Some(tag.clone());
                s.selected_bypass_tag = None;
            }
        } else {
            s.active_scenario = TrafficScenario::Normal;
            s.selected_main_tag = None;
            s.selected_bypass_tag = None;
        }
        let plan = build_selector_plan_for_paths(&shared.paths, &nodes, &s)?;
        save_state(&shared.paths, &s)?;
        plan
    };

    shared.auto_failover_bypass.store(false, Ordering::SeqCst);
    *lock_or_recover(&shared.bypass_failover_reason) = None;
    if let Some(ctrl) = ctrl {
        apply_selector_plan_via_clash(&ctrl, &plan).await?;
        refresh_clash_resolved_routes(&shared, &ctrl).await;
    }
    Ok(())
}

pub async fn select_ai_node_impl(
    shared: Arc<SharedApp>,
    target_tag: Option<String>,
) -> Result<(), String> {
    *lock_or_recover(&shared.last_error) = None;
    let ctrl = check_live_control(&shared.paths);
    if target_tag.is_none() && ctrl.is_none() {
        let _g = shared.lock_state();
        let mut s = load_state(&shared.paths);
        s.selected_ai_tag = None;
        return save_state(&shared.paths, &s);
    }

    let plan = {
        let _g = shared.lock_state();
        let mut s = load_state(&shared.paths);
        let (nodes, _) = resolve_nodes_from_state(&shared.paths, &s)?;
        if let Some(ref tag) = target_tag {
            if !nodes
                .iter()
                .any(|n| n.tag == *tag && n.role != NodeRole::Direct)
            {
                return Err("Выбранный сервер для ИИ не найден".to_string());
            }
        }
        s.selected_ai_tag = target_tag;
        let plan = build_selector_plan_for_paths(&shared.paths, &nodes, &s)?;
        save_state(&shared.paths, &s)?;
        plan
    };

    if let Some(ctrl) = ctrl {
        apply_selector_plan_via_clash(&ctrl, &plan).await?;
        refresh_clash_resolved_routes(&shared, &ctrl).await;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn add_subscription_impl(
    shared: Arc<SharedApp>,
    name: String,
    source_type: String,
    url_or_raw: String,
    ua_profile: String,
    custom_ua: String,
    force_reserve: Option<bool>,
    allow_http: bool,
) -> Result<(), String> {
    let clean_name = name.trim().to_string();
    let clean_input = url_or_raw.trim().to_string();
    if clean_input.is_empty() {
        return Err("Укажите ссылку на подписку или вставьте список серверов".to_string());
    }
    let mut ua_norm = normalize_ua_profile(&ua_profile);
    let custom_ua_clean = custom_ua.trim().to_string();
    let hwid = {
        let _g = shared.lock_state();
        load_state(&shared.paths).device_hwid
    };
    let active_proxy = check_live_control(&shared.paths).and_then(|c| c.local_proxy_auth());

    let entry = if source_type == "raw" {
        let parsed = parse_subscription_text(&clean_input)?;
        let derived_name = if clean_name.is_empty() {
            format!("Ручной список ({})", parsed.len())
        } else {
            clean_name
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        SubscriptionEntry {
            id: format!("sub-{}", random_hex(4)),
            name: derived_name,
            source_type: "raw".to_string(),
            url: None,
            raw_content: clean_input,
            node_count: parsed.len(),
            updated_at: Some(now),
            last_via: "manual".to_string(),
            last_error: None,
            ua_profile: ua_norm,
            custom_ua: custom_ua_clean,
            priority: if force_reserve == Some(true) {
                SubscriptionPriority::Reserve
            } else {
                SubscriptionPriority::Primary
            },
            priority_manual: force_reserve.is_some(),
            userinfo: None,
            update_interval_hours: None,
        }
    } else {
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
        if resolved.from_incy_crypt && ua_norm == "happ" {
            ua_norm = "incy".to_string();
        }
        let opts = SubscriptionFetchOptions {
            ua_profile: &ua_norm,
            custom_ua: &custom_ua_clean,
            device_hwid: &hwid,
        };
        let fetched =
            fetch_subscription_with_fallback(&resolved.fetch_url, active_proxy.as_ref(), opts)
                .await?;
        let derived_name = if !clean_name.is_empty() {
            clean_name
        } else {
            resolved
                .suggested_name
                .or(fetched.profile_title)
                .unwrap_or_else(|| clean_host_fallback(&resolved.fetch_url))
        };
        let mut sub = SubscriptionEntry {
            id: format!("sub-{}", random_hex(4)),
            name: derived_name,
            source_type: "url".to_string(),
            url: Some(resolved.fetch_url),
            raw_content: fetched.raw_content,
            node_count: fetched.node_count,
            updated_at: Some(fetched.updated_at),
            last_via: fetched.via,
            last_error: None,
            ua_profile: ua_norm,
            custom_ua: custom_ua_clean,
            priority: if force_reserve == Some(true) {
                SubscriptionPriority::Reserve
            } else {
                SubscriptionPriority::Primary
            },
            priority_manual: force_reserve.is_some(),
            userinfo: None,
            update_interval_hours: fetched.update_interval_hours,
        };
        apply_fetched_userinfo(&mut sub, fetched.userinfo);
        sub
    };

    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.subscriptions.push(entry);
    save_state(&shared.paths, &s)
}

pub async fn refresh_subscription_impl(
    shared: Arc<SharedApp>,
    sub_id: String,
) -> Result<(), String> {
    let (target_url, ua_profile, custom_ua, hwid) = {
        let _g = shared.lock_state();
        let s = load_state(&shared.paths);
        let sub = s
            .subscriptions
            .iter()
            .find(|x| x.id == sub_id)
            .ok_or_else(|| "Подписка не найдена".to_string())?;
        let url = sub
            .url
            .clone()
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| "У этой подписки нет URL для обновления".to_string())?;
        (
            url,
            sub.ua_profile.clone(),
            sub.custom_ua.clone(),
            s.device_hwid.clone(),
        )
    };

    let resolved = resolve_subscription_input(&target_url)?;
    let effective_ua = if resolved.from_incy_crypt && ua_profile == "happ" {
        "incy".to_string()
    } else {
        ua_profile
    };
    let active_proxy = check_live_control(&shared.paths).and_then(|c| c.local_proxy_auth());
    let opts = SubscriptionFetchOptions {
        ua_profile: &effective_ua,
        custom_ua: &custom_ua,
        device_hwid: &hwid,
    };
    let res =
        fetch_subscription_with_fallback(&resolved.fetch_url, active_proxy.as_ref(), opts).await;

    let save_res = {
        let _g = shared.lock_state();
        let mut s = load_state(&shared.paths);
        let Some(sub) = s.subscriptions.iter_mut().find(|x| x.id == sub_id) else {
            return Err("Подписка была удалена".to_string());
        };
        sub.url = Some(resolved.fetch_url);
        sub.ua_profile = effective_ua;
        match res {
            Ok(fetched) => {
                if sub.name.trim().is_empty() {
                    if let Some(title) = resolved.suggested_name.or(fetched.profile_title) {
                        sub.name = title;
                    }
                }
                sub.raw_content = fetched.raw_content;
                sub.node_count = fetched.node_count;
                sub.updated_at = Some(fetched.updated_at);
                sub.last_via = fetched.via;
                sub.last_error = None;
                if fetched.update_interval_hours.is_some() {
                    sub.update_interval_hours = fetched.update_interval_hours;
                }
                apply_refreshed_userinfo(sub, fetched.userinfo);
                save_state(&shared.paths, &s)
            }
            Err(err) => {
                sub.last_error = Some(err.clone());
                let _ = save_state(&shared.paths, &s);
                Err(err)
            }
        }
    };
    if save_res.is_ok() {
        spawn_coexistence_marker_refresh(Arc::clone(&shared), None);
    }
    save_res
}

pub async fn refresh_all_subscriptions_impl(shared: Arc<SharedApp>) -> Result<(), String> {
    let subs: Vec<(String, String)> = {
        let _g = shared.lock_state();
        load_state(&shared.paths)
            .subscriptions
            .into_iter()
            .filter(|s| s.url.as_ref().map(|u| !u.trim().is_empty()).unwrap_or(false))
            .map(|s| (s.id, s.name))
            .collect()
    };
    let mut first_err: Option<(String, String)> = None;
    let mut failed_count = 0usize;
    for (id, name) in subs {
        if let Err(e) = refresh_subscription_impl(Arc::clone(&shared), id).await {
            failed_count += 1;
            if first_err.is_none() {
                first_err = Some((name, e));
            }
        }
    }
    if let Some((name, e)) = first_err {
        let short = format_subscription_error_short(&e);
        if failed_count > 1 {
            Err(format!("{name}: {short} (и ещё {})", failed_count - 1))
        } else {
            Err(format!("{name}: {short}"))
        }
    } else {
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn update_subscription_settings_impl(
    shared: Arc<SharedApp>,
    sub_id: String,
    name: String,
    ua_profile: String,
    custom_ua: String,
    new_url_or_raw: Option<String>,
    force_reserve: Option<bool>,
    allow_http: bool,
) -> Result<(), String> {
    let should_refresh = {
        let _g = shared.lock_state();
        let mut s = load_state(&shared.paths);
        let sub = s
            .subscriptions
            .iter_mut()
            .find(|x| x.id == sub_id)
            .ok_or_else(|| "Подписка не найдена".to_string())?;
        let trimmed_name = name.trim();
        if !trimmed_name.is_empty() {
            sub.name = trimmed_name.to_string();
        }
        let new_ua_norm = normalize_ua_profile(&ua_profile);
        let new_custom_ua = custom_ua.trim().to_string();
        let ua_changed = sub.ua_profile != new_ua_norm || sub.custom_ua != new_custom_ua;
        sub.ua_profile = new_ua_norm;
        sub.custom_ua = new_custom_ua;
        if let Some(res) = force_reserve {
            sub.priority = if res {
                SubscriptionPriority::Reserve
            } else {
                SubscriptionPriority::Primary
            };
            sub.priority_manual = true;
        } else {
            sub.priority_manual = false;
        }

        let mut need_remote_fetch = false;
        if let Some(u) = new_url_or_raw {
            let t = u.trim();
            if !t.is_empty() {
                if sub.source_type == "raw" {
                    let parsed = parse_subscription_text(t)?;
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    sub.raw_content = t.to_string();
                    sub.node_count = parsed.len();
                    sub.updated_at = Some(now);
                    sub.last_via = "manual".to_string();
                    sub.last_error = None;
                } else {
                    let resolved = resolve_subscription_input(t)?;
                    if resolved
                        .fetch_url
                        .trim()
                        .to_ascii_lowercase()
                        .starts_with("http://")
                        && !allow_http
                    {
                        return Err(
                            "HTTP_CONFIRM_REQUIRED:Ссылка подписки использует незашифрованный HTTP. Токен подписки и HWID будут переданы без шифрования. Подтвердите сохранение, если доверяете источнику."
                                .to_string(),
                        );
                    }
                    if resolved.from_incy_crypt && sub.ua_profile == "happ" {
                        sub.ua_profile = "incy".to_string();
                    }
                    let url_changed = sub.url.as_deref() != Some(resolved.fetch_url.as_str());
                    sub.source_type = "url".to_string();
                    sub.url = Some(resolved.fetch_url);
                    if trimmed_name.is_empty() {
                        if let Some(suggested) = resolved.suggested_name {
                            sub.name = suggested;
                        }
                    }
                    if url_changed {
                        sub.priority_manual = force_reserve.is_some();
                        sub.userinfo = None;
                    }
                    need_remote_fetch = true;
                }
            }
        } else if sub.source_type == "url" && ua_changed && sub.url.is_some() {
            need_remote_fetch = true;
        }

        save_state(&shared.paths, &s)?;
        need_remote_fetch
    };

    if should_refresh {
        refresh_subscription_impl(shared, sub_id).await?;
    }
    Ok(())
}

pub fn delete_subscription_impl(shared: &SharedApp, sub_id: &str) -> Result<(), String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.subscriptions.retain(|x| x.id != sub_id);
    save_state(&shared.paths, &s)
}

pub fn set_node_role_impl(
    shared: &SharedApp,
    node_key: String,
    role: RoleOverride,
) -> Result<(), String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    if role == RoleOverride::Auto {
        s.role_overrides.remove(&node_key);
    } else {
        s.role_overrides.insert(node_key, role);
    }
    save_state(&shared.paths, &s)
}

fn mutate_active_apps_list<T>(
    shared: &SharedApp,
    f: impl FnOnce(&mut Vec<AppRuleEntry>) -> Result<T, String>,
) -> Result<T, String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    let out = {
        let list = active_apps_list_mut(&mut s);
        f(list)?
    };
    save_state(&shared.paths, &s)?;
    Ok(out)
}

pub fn add_app_rule_exe_impl(
    shared: &SharedApp,
    exe_path_or_name: &str,
    custom_label: Option<&str>,
) -> Result<(), String> {
    let (label, exe_name) = normalize_exe_input(exe_path_or_name, custom_label)?;
    mutate_active_apps_list(shared, |list| {
        upsert_app_rule(
            list,
            label,
            rf_vpn_core::models::AppMatchKind::ProcessName,
            exe_name,
        );
        Ok(())
    })
}

pub fn add_app_rule_folder_impl(shared: &SharedApp, folder_path: &str) -> Result<(), String> {
    let clean = folder_path.trim().trim_matches('"');
    if !Path::new(clean).is_dir() {
        return Err("Выбранный путь не является папкой".to_string());
    }
    let (label, regex) = build_folder_regex_from_str(clean)?;
    mutate_active_apps_list(shared, |list| {
        upsert_app_rule(
            list,
            label,
            rf_vpn_core::models::AppMatchKind::ProcessPathRegex,
            regex,
        );
        Ok(())
    })
}

pub fn apply_app_preset_impl(shared: &SharedApp, preset: AppPresetId) -> Result<usize, String> {
    let entries = preset_entries(preset);
    mutate_active_apps_list(shared, |list| {
        let mut changed = 0usize;
        for (label, kind, pattern) in entries {
            if upsert_app_rule(list, label, kind, pattern) {
                changed += 1;
            }
        }
        Ok(changed)
    })
}

pub fn toggle_app_rule_impl(
    shared: &SharedApp,
    rule_id: &str,
    enabled: bool,
) -> Result<(), String> {
    mutate_active_apps_list(shared, |list| {
        let entry = list
            .iter_mut()
            .find(|r| r.id == rule_id)
            .ok_or_else(|| "Правило программы не найдено".to_string())?;
        entry.enabled = enabled;
        Ok(())
    })
}

pub fn delete_app_rule_impl(shared: &SharedApp, rule_id: &str) -> Result<(), String> {
    mutate_active_apps_list(shared, |list| {
        let before = list.len();
        list.retain(|r| r.id != rule_id);
        if list.len() == before {
            return Err("Правило программы не найдено".to_string());
        }
        Ok(())
    })
}

pub async fn add_domain_rule_impl(
    shared: Arc<SharedApp>,
    list_name: String,
    raw_domain: String,
) -> Result<(), String> {
    let (normalized, _) = {
        let _g = shared.lock_state();
        add_user_rule_domain(&shared.paths, &list_name, &raw_domain)?
    };
    if let Some(ctrl) = check_live_control(&shared.paths) {
        if ctrl.managed_by_service {
            let _ = try_service_sync_user_rules(&shared.paths);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = close_connections_for_domain(&ctrl, &normalized).await;
    }
    Ok(())
}

pub async fn remove_domain_rule_impl(
    shared: Arc<SharedApp>,
    list_name: String,
    domain: String,
) -> Result<(), String> {
    {
        let _g = shared.lock_state();
        let _ = remove_user_rule_domain(&shared.paths, &list_name, &domain)?;
    }
    if let Some(ctrl) = check_live_control(&shared.paths) {
        if ctrl.managed_by_service {
            let _ = try_service_sync_user_rules(&shared.paths);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = close_connections_for_domain(&ctrl, &domain).await;
    }
    Ok(())
}

pub fn start_primary_scan_impl(shared: &SharedApp) -> Result<(), String> {
    let st = {
        let _g = shared.lock_state();
        load_state(&shared.paths)
    };
    let handle = tokio::runtime::Handle::current();
    shared.scanner.start_scan(&handle, shared.paths.clone(), st)
}

pub fn start_ping_scan_impl(shared: &SharedApp) -> Result<(), String> {
    let st = {
        let _g = shared.lock_state();
        load_state(&shared.paths)
    };
    let handle = tokio::runtime::Handle::current();
    shared
        .scanner
        .start_ping_scan(&handle, shared.paths.clone(), st)
}

pub fn start_reserve_scan_impl(shared: &SharedApp) -> Result<(), String> {
    let st = {
        let _g = shared.lock_state();
        load_state(&shared.paths)
    };
    let handle = tokio::runtime::Handle::current();
    shared
        .scanner
        .start_reserve_scan(&handle, shared.paths.clone(), st)
}

pub fn start_single_speed_test_impl(shared: &SharedApp, node_tag: String) -> Result<(), String> {
    let st = {
        let _g = shared.lock_state();
        load_state(&shared.paths)
    };
    let handle = tokio::runtime::Handle::current();
    shared
        .scanner
        .start_single_speed_test(&handle, shared.paths.clone(), st, node_tag)
}

pub fn stop_scan_impl(shared: &SharedApp) {
    shared.scanner.request_stop();
}

pub async fn list_running_processes_async() -> Result<Vec<RunningProcessInfo>, String> {
    tokio::task::spawn_blocking(list_running_processes)
        .await
        .map_err(|e| format!("Ошибка чтения процессов: {e}"))?
}

pub fn set_mode_profile_impl(
    shared: &SharedApp,
    mode: AppMode,
    local_proxy_only: Option<bool>,
) -> Result<(), String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.mode = mode;
    if let Some(lp) = local_proxy_only {
        if mode == AppMode::Proxy {
            s.local_proxy_only = lp;
        }
    }
    save_state(&shared.paths, &s)
}

pub fn set_stack_impl(shared: &SharedApp, stack: TunStack) -> Result<(), String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.stack = stack;
    save_state(&shared.paths, &s)
}

pub fn set_route_policy_impl(shared: &SharedApp, policy: RoutePolicy) -> Result<(), String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.route_policy = policy;
    save_state(&shared.paths, &s)
}

pub fn set_minimize_to_tray_impl(shared: &SharedApp, enabled: bool) -> Result<(), String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.minimize_to_tray = enabled;
    save_state(&shared.paths, &s)
}

pub fn set_auto_connect_on_launch_impl(shared: &SharedApp, enabled: bool) -> Result<(), String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.auto_connect_on_launch = enabled;
    save_state(&shared.paths, &s)
}

pub fn set_autostart_impl(enabled: bool) -> Result<(), String> {
    set_autostart_enabled(enabled)
}

pub fn set_auto_update_subscriptions_impl(
    shared: &SharedApp,
    enabled: bool,
) -> Result<(), String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.auto_update_subscriptions = enabled;
    save_state(&shared.paths, &s)
}

pub fn set_sub_update_interval_hours_impl(
    shared: &SharedApp,
    hours: u32,
) -> Result<(), String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.sub_update_interval_hours = hours.clamp(1, 168);
    save_state(&shared.paths, &s)
}

pub fn set_allow_insecure_tls_impl(shared: &SharedApp, enabled: bool) -> Result<(), String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.allow_insecure_tls = enabled;
    save_state(&shared.paths, &s)
}

pub fn set_force_tls_fragment_impl(shared: &SharedApp, enabled: bool) -> Result<(), String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.force_tls_fragment = enabled;
    save_state(&shared.paths, &s)
}

pub fn set_tun_mtu_impl(shared: &SharedApp, mtu: Option<u16>) -> Result<(), String> {
    let validated = match mtu {
        None | Some(0) => None,
        Some(v) if (1280..=1500).contains(&v) => Some(v),
        Some(v) => {
            return Err(format!(
                "Некорректный TUN MTU {v}: допустимый диапазон 1280–1500 (или Авто)"
            ));
        }
    };
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.tun_mtu = validated;
    save_state(&shared.paths, &s)
}

pub async fn auto_refresh_due_subscriptions_impl(shared: Arc<SharedApp>) -> usize {
    if shared
        .auto_sub_updating
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return 0;
    }
    let _guard = BusyGuard(&shared.auto_sub_updating);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let due_ids: Vec<String> = {
        let _g = shared.lock_state();
        let st = load_state(&shared.paths);
        if !st.auto_update_subscriptions {
            Vec::new()
        } else {
            st.subscriptions
                .iter()
                .filter(|sub| {
                    is_subscription_due_for_auto_update(sub, st.sub_update_interval_hours, now_secs)
                })
                .map(|sub| sub.id.clone())
                .collect()
        }
    };

    let mut refreshed = 0usize;
    for id in due_ids {
        if refresh_subscription_impl(Arc::clone(&shared), id)
            .await
            .is_ok()
        {
            refreshed += 1;
        }
    }
    refreshed
}

pub async fn update_rf_geo_databases_impl(shared: Arc<SharedApp>) -> Result<String, String> {
    if shared
        .geo_updating
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Обновление баз РФ уже выполняется".to_string());
    }
    let _guard = BusyGuard(&shared.geo_updating);

    let active_proxy = check_live_control(&shared.paths).and_then(|c| c.local_proxy_auth());
    let summary = update_rf_geo_databases(&shared.paths, active_proxy.as_ref()).await?;
    Ok(format!(
        "Базы РФ обновлены (geoip: {} КБ, geosite: {} КБ)",
        summary.geoip_bytes / 1024,
        summary.geosite_bytes / 1024
    ))
}

pub fn export_backup_to_file_impl(
    shared: &SharedApp,
    target_path: &Path,
    include_subscriptions: bool,
) -> Result<String, String> {
    let backup = {
        let _g = shared.lock_state();
        let st = load_state(&shared.paths);
        build_backup(&shared.paths, &st, include_subscriptions)?
    };
    let text = serde_json::to_string_pretty(&backup)
        .map_err(|e| format!("Ошибка сериализации резервной копии: {e}"))?;
    fs::write(target_path, text.as_bytes())
        .map_err(|e| format!("Не удалось записать файл {}: {e}", target_path.display()))?;
    Ok(if include_subscriptions {
        "Настройки и подписки экспортированы".to_string()
    } else {
        "Настройки экспортированы (без ссылок подписок)".to_string()
    })
}

pub fn load_and_validate_backup_file(
    source_path: &Path,
) -> Result<(AmbiBackupV1, BackupImportSummary), String> {
    let meta = fs::metadata(source_path)
        .map_err(|e| format!("Не удалось открыть файл {}: {e}", source_path.display()))?;
    if meta.len() > 8 * 1024 * 1024 {
        return Err("Файл резервной копии слишком большой (максимум 8 МБ)".to_string());
    }
    let raw = fs::read_to_string(source_path)
        .map_err(|e| format!("Не удалось прочитать файл {}: {e}", source_path.display()))?;
    let backup = parse_and_validate_backup(&raw)?;
    let summary = summarize_backup(&backup);
    Ok((backup, summary))
}

pub fn apply_backup_impl(
    shared: &SharedApp,
    backup: AmbiBackupV1,
) -> Result<String, String> {
    let _g = shared.lock_state();
    let mut st = load_state(&shared.paths);
    let sum = apply_backup(&shared.paths, &mut st, &backup)?;
    if sum.subscriptions_imported > 0 {
        Ok(format!(
            "Импортировано: программ {}, доменов {}, подписок {}",
            sum.apps_count, sum.domains_count, sum.subscriptions_imported
        ))
    } else {
        Ok(format!(
            "Импортировано: программ {}, доменов {} (текущие подписки сохранены)",
            sum.apps_count, sum.domains_count
        ))
    }
}

pub fn open_third_party_notices_impl(shared: &SharedApp) -> Result<(), String> {
    let candidate = shared.paths.bin_root.join("THIRD_PARTY_NOTICES.txt");
    let path = if candidate.exists() {
        candidate
    } else {
        shared.paths.root.join("THIRD_PARTY_NOTICES.txt")
    };
    open_file_with_shell(&path)
}

pub fn reset_all_settings_impl(
    shared: &SharedApp,
    delete_subscriptions: bool,
) -> Result<(), String> {
    if check_live_control(&shared.paths).is_some() {
        let _ = stop_active(&shared.paths);
    }
    let _ = set_autostart_enabled(false);

    {
        let _g = shared.lock_state();
        let cur = load_state(&shared.paths);
        let mut fresh = AppState::default();
        if !delete_subscriptions {
            fresh.subscriptions = cur.subscriptions;
            if !cur.device_hwid.trim().is_empty() {
                fresh.device_hwid = cur.device_hwid;
            }
        }
        save_state(&shared.paths, &fresh)?;
        reset_user_rule_files_to_defaults(&shared.paths)?;
    }

    let _ = fs::remove_file(shared.paths.runtime_dir.join("scan-cache.json"));
    let _ = rf_vpn_core::coexistence::remove_ambi_coexistence_marker_if_owner(
        None,
        Some(std::process::id()),
    );
    shared.scanner.load_cached_results(&shared.paths, &load_state(&shared.paths));
    *lock_or_recover(&shared.resolved_routes) = ResolvedRoutesCache::default();
    *lock_or_recover(&shared.last_error) = None;
    stop_all_watchers(shared);
    Ok(())
}

/// Stops active VPN & autostart and either launches NSIS `Uninstall.exe` (returning `Ok(true)` so UI exits)
/// or opens the portable folder (returning `Ok(false)`).
pub fn uninstall_ambi_impl(shared: &SharedApp) -> Result<bool, String> {
    if check_live_control(&shared.paths).is_some() {
        let _ = stop_active(&shared.paths);
    }
    let _ = set_autostart_enabled(false);
    let _ = rf_vpn_core::coexistence::remove_ambi_coexistence_marker_if_owner(
        None,
        Some(std::process::id()),
    );
    stop_all_watchers(shared);

    let uninst = shared.paths.bin_root.join("Uninstall.exe");
    if uninst.is_file() {
        open_file_with_shell(&uninst)?;
        Ok(true)
    } else {
        open_folder_in_explorer(&shared.paths.root);
        Ok(false)
    }
}

pub fn reset_device_hwid_impl(shared: &SharedApp) -> Result<String, String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.device_hwid = random_hex(16);
    save_state(&shared.paths, &s)?;
    Ok(s.device_hwid)
}

pub fn regenerate_local_proxy_credentials_impl(
    shared: &SharedApp,
) -> Result<(String, String), String> {
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    let (user, pass) = generate_local_proxy_credentials();
    s.local_proxy_user = user.clone();
    s.local_proxy_password = pass.clone();
    save_state(&shared.paths, &s)?;
    Ok((user, pass))
}

pub fn set_device_hwid_impl(shared: &SharedApp, hwid: &str) -> Result<String, String> {
    let valid = validate_device_hwid(hwid)?;
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.device_hwid = valid.clone();
    save_state(&shared.paths, &s)?;
    Ok(valid)
}

pub fn set_direct_dns_impl(shared: &SharedApp, dns: &str) -> Result<String, String> {
    let valid = validate_direct_dns(dns)?;
    let _g = shared.lock_state();
    let mut s = load_state(&shared.paths);
    s.direct_dns = valid.clone();
    save_state(&shared.paths, &s)?;
    Ok(valid)
}

pub fn open_zashboard_impl(shared: &SharedApp) -> Result<(), String> {
    let ctrl = check_live_control(&shared.paths)
        .ok_or_else(|| "VPN не подключён: Zashboard недоступен".to_string())?;
    let url = zashboard_url(ctrl.clash_port, &ctrl.clash_secret);
    open_url_smart(&url, Some(&shared.paths.tray_log))
}

pub fn open_data_dir_impl(shared: &SharedApp) {
    open_folder_in_explorer(&shared.paths.root);
}

pub fn reset_network_impl(shared: &SharedApp) -> Result<(), String> {
    spawn_reset_network_ps1(&shared.paths)
}

pub fn validate_direct_dns(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let ip: std::net::Ipv4Addr = trimmed
        .parse()
        .map_err(|_| "Введите корректный IPv4-адрес DNS (например, 77.88.8.8)".to_string())?;
    if !rf_vpn_core::http_safe::is_public_routable_ip(std::net::IpAddr::V4(ip)) {
        return Err(
            "Укажите публичный IPv4-адрес DNS-сервера (например, 77.88.8.8 или 1.1.1.1)"
                .to_string(),
        );
    }
    Ok(ip.to_string())
}

pub fn validate_device_hwid(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 4 || trimmed.len() > 64 {
        return Err("HWID должен содержать от 4 до 64 символов".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii() && !c.is_whitespace() && !c.is_control())
    {
        return Err("HWID должен состоять только из ASCII-символов без пробелов".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn read_diagnostics_logs(shared: &SharedApp) -> DiagnosticsLogs {
    let paths = &shared.paths;
    const LOG_TAIL_MAX_BYTES: usize = 256 * 1024;
    let ctrl = check_live_control(paths);
    let log_dir = if ctrl.as_ref().is_some_and(|c| c.managed_by_service) {
        rf_vpn_core::win_util::current_user_service_state_dir()
            .unwrap_or_else(|| paths.runtime_dir.clone())
    } else {
        paths.runtime_dir.clone()
    };
    let runner_log = read_sanitized_log_tail(&log_dir.join("runner.log"), 120, LOG_TAIL_MAX_BYTES);
    let singbox_log = read_sanitized_log_tail(&log_dir.join("sing-box.log"), 120, LOG_TAIL_MAX_BYTES);
    let xray_log = read_sanitized_log_tail(&log_dir.join("xray.log"), 80, LOG_TAIL_MAX_BYTES);
    let tray_log = read_sanitized_log_tail(&paths.tray_log, 60, LOG_TAIL_MAX_BYTES);

    let st = {
        let _g = shared.lock_state();
        load_state(paths)
    };
    let (resolved_nodes, _, unsupported_reasons) =
        resolve_nodes_and_report_from_state(paths, &st)
            .unwrap_or_else(|_| (Vec::new(), false, Vec::new()));
    let node_by_tag: std::collections::HashMap<&str, &Node> =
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

    let mut live_lines = Vec::new();
    let native_cnt = resolved_nodes.iter().filter(|n| !n.needs_xray_bridge).count();
    let bridge_cnt = resolved_nodes.iter().filter(|n| n.needs_xray_bridge).count();
    live_lines.push(format!(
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
        live_lines.push(format!("Пропущено при парсинге: {}", preview.join("; ")));
    }
    if let (Some(ref c), Ok(handle)) = (&ctrl, tokio::runtime::Handle::try_current()) {
        if let Ok(proxies) = handle.block_on(get_proxies_state(c)) {
            if let Some(eu) = resolve_clash_chain(&proxies, "proxy-eu") {
                let sel = proxies.get("proxy-eu").and_then(|e| e.now.as_deref()).unwrap_or("—");
                live_lines.push(format!("proxy-eu ({sel}) -> {}", describe_node(&eu)));
            }
            if let Some(aeu) = proxies.get("auto-eu").and_then(|e| e.now.as_deref()) {
                live_lines.push(format!("auto-eu -> now: {}", describe_node(aeu)));
            }
            if let Some(udp) = resolve_clash_chain(&proxies, "proxy-udp") {
                let sel = proxies.get("proxy-udp").and_then(|e| e.now.as_deref()).unwrap_or("—");
                live_lines.push(format!("proxy-udp ({sel}) -> {}", describe_node(&udp)));
            }
            if let Some(audp) = proxies.get("auto-udp").and_then(|e| e.now.as_deref()) {
                live_lines.push(format!("auto-udp -> now: {}", describe_node(audp)));
            }
            if let Some(voice) = resolve_clash_chain(&proxies, "proxy-voice") {
                let sel = proxies
                    .get("proxy-voice")
                    .and_then(|e| e.now.as_deref())
                    .unwrap_or("—");
                let v_delay = lookup_proxy_delay_ms(&proxies, "proxy-voice")
                    .map(|ms| format!(" ({ms}ms)"))
                    .unwrap_or_default();
                live_lines.push(format!("proxy-voice ({sel}) -> {}{v_delay}", describe_node(&voice)));
            }
            if let Some(ai) = resolve_clash_chain(&proxies, "proxy-ai") {
                let sel = proxies
                    .get("proxy-ai")
                    .and_then(|e| e.now.as_deref())
                    .unwrap_or("—");
                let pin_note = if st.selected_ai_tag.is_some() {
                    "вручную"
                } else {
                    "авто"
                };
                let ai_delay = lookup_proxy_delay_ms(&proxies, "proxy-ai")
                    .map(|ms| format!(" ({ms}ms)"))
                    .unwrap_or_default();
                live_lines.push(format!(
                    "proxy-ai ({sel}, {pin_note}) -> {}{ai_delay}",
                    describe_node(&ai)
                ));
            }
            for grp in ["auto-eu", "auto-udp", "auto-ai"] {
                if let Some(line) = format_group_delays_line(&proxies, grp, 12) {
                    live_lines.push(line);
                }
            }
            // Show cached UDP STUN metrics for active auto-udp members
            let scan_cache = rf_vpn_core::store::load_scan_cache_at(&paths.runtime_dir);
            let mut udp_stun_parts = Vec::new();
            if let Some(audp_entry) = proxies.get("auto-udp") {
                for tag in audp_entry.all.iter().take(6) {
                    if let Some(n) = node_by_tag.get(tag.as_str()) {
                        if let Some(m) = scan_cache.get(&n.key).or_else(|| scan_cache.get(&n.tag)) {
                            if let Some(u_ok) = m.udp_ok {
                                if u_ok {
                                    udp_stun_parts.push(format!(
                                        "{tag}:{}ms/{}%/jit{}ms",
                                        m.udp_rtt_ms.unwrap_or(0),
                                        m.udp_loss_pct.unwrap_or(0),
                                        m.udp_jitter_ms.unwrap_or(0)
                                    ));
                                } else {
                                    udp_stun_parts.push(format!("{tag}:FAIL"));
                                }
                            }
                        }
                    }
                }
            }
            if !udp_stun_parts.is_empty() {
                live_lines.push(format!("UDP STUN кэш: {}", udp_stun_parts.join(", ")));
            }
        }
        if let Ok(conns) = handle.block_on(get_connections(c)) {
            let visible: Vec<_> = conns
                .iter()
                .filter(|x| !is_telemetry_connection(x))
                .collect();
            let udp_cnt = visible
                .iter()
                .filter(|x| x.metadata.network.eq_ignore_ascii_case("udp"))
                .count();
            let proxied_udp = visible
                .iter()
                .filter(|x| is_proxied_udp_connection(x))
                .count();
            let br_cnt = visible
                .iter()
                .filter(|x| {
                    x.chains.iter().any(|ch| {
                        node_by_tag
                            .get(ch.as_str())
                            .is_some_and(|n| n.needs_xray_bridge)
                    })
                })
                .count();
            live_lines.push(format!(
                "Соединения: всего {}, UDP: {udp_cnt} (прокси: {proxied_udp}), через Xray-мост: {br_cnt}",
                visible.len()
            ));
        }
    }
    let extra_block = if live_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", live_lines.join("\n"))
    };
    let udp_timeline_block = {
        let guard = lock_or_recover(&shared.udp_timeline);
        if guard.is_empty() {
            "активных UDP-сессий не фиксировалось".to_string()
        } else {
            guard.iter().cloned().collect::<Vec<_>>().join("\n")
        }
    };

    let nic_info = detect_physical_nic().ok();
    let adapter = nic_info
        .as_ref()
        .map(|n| {
            format!(
                "{} ({}, IPv6={})",
                n.alias,
                n.description,
                if n.has_ipv6 { "да" } else { "нет" }
            )
        })
        .unwrap_or_else(|| "Не определён".to_string());
    let status_line = if ctrl.is_some() { "Подключено" } else { "Отключено" };
    let mode_line = match ctrl.as_ref().map(|c| c.mode).unwrap_or(st.mode) {
        AppMode::Tun => "TUN",
        AppMode::Proxy => "System Proxy",
    };
    let stack_line = match st.stack {
        TunStack::Gvisor => "gVisor",
        TunStack::Mixed => "Mixed",
        TunStack::System => "System",
    };
    let mtu_eff = rf_vpn_core::singbox_gen::resolve_effective_tun_mtu(&st, false);
    let mtu_line = if st.tun_mtu.is_some() {
        format!("{mtu_eff} (вручную)")
    } else {
        format!("{mtu_eff} (Авто)")
    };
    let policy_line = match st.route_policy {
        RoutePolicy::VariantA => "Выбранные программы",
        RoutePolicy::VariantB => "Все программы",
    };
    let pkg_kind = if paths.is_portable() {
        "Portable"
    } else {
        "Installed"
    };

    let report_text = format!(
        "Ambi v{APP_VERSION} ({pkg_kind}) — Диагностический отчёт\n\
         Статус: {status_line}\n\
         Режим: {mode_line} (стек TUN: {stack_line}, MTU: {mtu_line})\n\
         Охват: {policy_line}\n\
         Прямой РФ DNS: {}\n\
         Адаптер: {adapter}\n\
         Папка данных: {}\n\
         PID раннера: {}\n\
         Xray-мост: {}\n\
         {extra_block}\n\
         === Мониторинг UDP (12с) и смены сети ===\n{udp_timeline_block}\n\n\
         === runner.log ===\n{}\n\n\
         === sing-box.log ===\n{}\n\n\
         === xray.log ===\n{}\n",
        st.direct_dns,
        paths.root.display(),
        ctrl.as_ref()
            .map(|c| c.pid.to_string())
            .unwrap_or_else(|| "—".to_string()),
        ctrl.as_ref()
            .map(|c| if c.has_xray_bridge { "активен" } else { "не требуется" })
            .unwrap_or("—"),
        if runner_log.is_empty() { "пуст" } else { &runner_log },
        if singbox_log.is_empty() { "пуст" } else { &singbox_log },
        if xray_log.is_empty() { "пуст" } else { &xray_log },
    );

    DiagnosticsLogs {
        runner_log,
        singbox_log,
        xray_log,
        tray_log,
        report_text,
    }
}

/// Returns `Some((is_url, trimmed_text))` if clipboard text looks like a subscription URL/deeplink
/// or a valid raw node list; `None` if clipboard is empty or unrelated text.
pub fn try_classify_clipboard_subscription(raw: &str) -> Option<(bool, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with("http://")
        || low.starts_with("https://")
        || low.starts_with("incy://")
        || low.starts_with("ambi://")
        || low.starts_with("happ://")
    {
        return Some((true, trimmed.to_string()));
    }
    if resolve_subscription_input(trimmed).is_ok() && !trimmed.contains('\n') {
        return Some((true, trimmed.to_string()));
    }
    if parse_subscription_text(trimmed).is_ok() {
        return Some((false, trimmed.to_string()));
    }
    None
}

pub async fn check_desktop_update_async(
    shared: Arc<SharedApp>,
) -> Result<Option<UpdateInfo>, String> {
    let kind = if shared.paths.is_portable() {
        ReleaseAssetKind::WindowsPortable
    } else {
        ReleaseAssetKind::WindowsSetup
    };
    let proxy_auth = check_live_control(&shared.paths).and_then(|c| c.local_proxy_auth());
    check_for_update(APP_VERSION, kind, proxy_auth.as_ref()).await
}

pub async fn download_and_launch_desktop_update(
    shared: Arc<SharedApp>,
    info: UpdateInfo,
) -> Result<(), String> {
    if !rf_vpn_core::updater::is_safe_asset_name(&info.asset_name) {
        return Err("Недопустимое имя файла обновления".to_string());
    }
    let expected_sha = info
        .expected_sha256
        .clone()
        .filter(|s| s.trim().len() == 64)
        .ok_or_else(|| {
            "Отсутствует контрольная сумма SHA-256 обновления — установка заблокирована".to_string()
        })?;
    let proxy_auth = check_live_control(&shared.paths).and_then(|c| c.local_proxy_auth());
    let updates_dir = shared.paths.runtime_dir.join("updates");
    let dest = updates_dir.join(&info.asset_name);
    let downloaded = download_update_asset(&info, &dest, proxy_auth.as_ref()).await?;
    let paths = shared.paths.clone();
    let kind = info.kind;
    tokio::task::spawn_blocking(move || {
        launch_windows_update_and_prepare_exit(&paths, &downloaded, &expected_sha, kind)
    })
    .await
    .map_err(|e| format!("Ошибка потока установки обновления: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_urls_uuids_bearer_and_secrets_in_logs() {
        let raw = "\x1b[31mERROR\x1b[0m GET https://sub.example.invalid/api/v1/sub?token=secret123 vless://12345678-1234-4321-8765-1234567890ab@1.2.3.4:443#Node Bearer topsecretjwt http://127.0.0.1:19097/ui/?secret=xyz";
        let clean = sanitize_log_line(raw);
        assert!(!clean.contains("sub.example.invalid"));
        assert!(!clean.contains("secret123"));
        assert!(!clean.contains("12345678-1234-4321-8765-1234567890ab"));
        assert!(!clean.contains("topsecretjwt"));
        assert!(!clean.contains("secret=xyz"));
        assert!(!clean.contains("\x1b["));
        assert!(clean.contains("ERROR"));
        assert!(clean.contains("[REDACTED_URL]"));
        assert!(clean.contains("http://127.0.0.1:19097/ui/?[REDACTED]"));
    }

    #[test]
    fn validates_direct_dns_and_hwid() {
        assert_eq!(validate_direct_dns(" 77.88.8.8 ").unwrap(), "77.88.8.8");
        assert_eq!(validate_direct_dns("1.1.1.1").unwrap(), "1.1.1.1");
        assert!(validate_direct_dns("0.0.0.0").is_err());
        assert!(validate_direct_dns("127.0.0.1").is_err());
        assert!(validate_direct_dns("192.168.1.1").is_err());
        assert!(validate_direct_dns("10.0.0.1").is_err());
        assert!(validate_direct_dns("100.64.0.1").is_err());
        assert!(validate_direct_dns("abc.def").is_err());

        assert_eq!(validate_device_hwid(" PC-WIN11-01 ").unwrap(), "PC-WIN11-01");
        assert!(validate_device_hwid("abc").is_err());
        assert!(validate_device_hwid("bad hwid").is_err());
    }

    #[test]
    fn telemetry_watchers_do_not_call_clash_delay_endpoints() {
        let controller_src = include_str!("controller.rs");
        let start = controller_src
            .find("pub fn start_udp_telemetry_watcher")
            .expect("start_udp_telemetry_watcher present");
        let end = controller_src[start..]
            .find("pub fn start_auto_failover_watcher")
            .expect("watcher boundary present");
        let desktop_tel = &controller_src[start..start + end];
        assert!(
            !desktop_tel.contains("probe_proxy") && !desktop_tel.contains("/delay"),
            "desktop telemetry must not invoke Clash /delay endpoints"
        );

        let android_src = include_str!(
            "../../../android/app/src/main/java/com/ambi/vpn/service/AmbiVpnService.kt"
        );
        let a_start = android_src
            .find("private fun startUdpTelemetrySampler")
            .expect("startUdpTelemetrySampler present");
        let a_end = android_src[a_start..]
            .find("private fun writeWatchdogDiagSnapshot")
            .expect("sampler boundary present");
        let android_tel = &android_src[a_start..a_start + a_end];
        assert!(
            !android_tel.contains("probeClashGroupDelay")
                && !android_tel.contains("measureClashProxyDelayMs")
                && !android_tel.contains("/delay"),
            "Android telemetry must not invoke Clash /delay endpoints"
        );
        assert!(android_src.contains("SocksKeepAliveProber"));
    }

    #[tokio::test]
    async fn telemetry_http_probe_reuses_keepalive_skips_warmup_and_handles_timeout() {
        use std::sync::atomic::{AtomicUsize, Ordering as AOrd};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let reqs = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);
        let reqs_srv = Arc::clone(&reqs);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                accepts_srv.fetch_add(1, AOrd::SeqCst);
                let reqs_conn = Arc::clone(&reqs_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let cur = reqs_conn.fetch_add(1, AOrd::SeqCst) + 1;
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        assert!(
                            req_str.starts_with("GET /generate_204 "),
                            "unexpected probe path: {req_str}"
                        );
                        if cur == 3 {
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            break;
                        }
                        let resp = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                        if sock.write_all(resp).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(1)
            .timeout(Duration::from_millis(120))
            .build()
            .unwrap();
        let url = format!("http://{addr}/generate_204");

        // Request 1: warmup -> skipped from timeline
        assert_eq!(
            probe_telemetry_http_once(&client, &url, true).await,
            TelemetryProbeOutcome::WarmupDone
        );
        // Request 2: reuses the exact same keep-alive TCP connection -> measured
        assert!(matches!(
            probe_telemetry_http_once(&client, &url, false).await,
            TelemetryProbeOutcome::Measured(_)
        ));
        assert_eq!(
            accepts.load(AOrd::SeqCst),
            1,
            "keep-alive must reuse the same TCP connection across warmup + probe"
        );
        // Request 3: server hangs > client timeout -> Timeout
        assert_eq!(
            probe_telemetry_http_once(&client, &url, false).await,
            TelemetryProbeOutcome::Timeout
        );
        srv_task.abort();
    }

    #[test]
    fn udp_degradation_scoring_and_anti_flapping_margins() {
        let good_wifi = UdpStunSample { rtt_ms: 25, jitter_ms: 12, loss_pct: 0 };
        let normal_lte = UdpStunSample { rtt_ms: 238, jitter_ms: 50, loss_pct: 0 };
        let hol_stall = UdpStunSample { rtt_ms: 506, jitter_ms: 80, loss_pct: 0 };
        let jitter_spike = UdpStunSample { rtt_ms: 379, jitter_ms: 117, loss_pct: 0 };
        let loss_20 = UdpStunSample { rtt_ms: 140, jitter_ms: 15, loss_pct: 20 };

        assert!(!is_udp_stun_degraded(good_wifi));
        assert!(!is_udp_stun_degraded(normal_lte));
        assert!(is_udp_stun_degraded(hol_stall));
        assert!(is_udp_stun_degraded(jitter_spike));
        assert!(is_udp_stun_degraded(loss_20));

        assert_eq!(udp_quality_score_ms(hol_stall), 746);
        assert_eq!(udp_quality_score_ms(loss_20), 1185);

        // Clean peer on LTE beats TCP-HoL stall comfortably.
        let clean_poland = UdpStunSample { rtt_ms: 128, jitter_ms: 24, loss_pct: 0 };
        assert!(is_udp_improvement_sufficient(hol_stall, clean_poland));
        assert!(is_udp_improvement_sufficient(jitter_spike, clean_poland));

        // Congested LTE tower (peers also degraded or only marginally better) must NOT flap.
        let congested_peer = UdpStunSample { rtt_ms: 460, jitter_ms: 72, loss_pct: 0 };
        let marginal_peer = UdpStunSample { rtt_ms: 410, jitter_ms: 60, loss_pct: 0 }; // score 590 vs 746 -> 590*100 > 746*75 (55950)
        assert!(!is_udp_improvement_sufficient(hol_stall, congested_peer));
        assert!(!is_udp_improvement_sufficient(hol_stall, marginal_peer));

        // Packet loss recovery (20% -> 0% with slightly higher RTT <= +50ms) passes.
        let clean_higher_rtt = UdpStunSample { rtt_ms: 185, jitter_ms: 20, loss_pct: 0 };
        assert!(is_udp_improvement_sufficient(loss_20, clean_higher_rtt));

        // Candidate selection chooses the best composite score, not the first one.
        let probes = vec![
            ("DE-slow".to_string(), Some(UdpStunSample { rtt_ms: 240, jitter_ms: 40, loss_pct: 0 })),
            ("WL-fast".to_string(), Some(clean_poland)),
            ("FR-dead".to_string(), None),
        ];
        let sel = select_best_udp_candidate(&probes, false, Some(hol_stall));
        assert_eq!(sel.winner.map(|(t, _)| t), Some("WL-fast".to_string()));
    }

    #[test]
    fn auto_udp_stale_leader_and_candidate_ordering() {
        use rf_vpn_core::clash_api::ClashDelayHistoryEntry;
        let mk = |now: Option<&str>, all: &[&str], delay: Option<u64>| ClashProxyEntry {
            proxy_type: "VLESS".to_string(),
            now: now.map(str::to_string),
            all: all.iter().map(|s| (*s).to_string()).collect(),
            history: delay
                .map(|d| vec![ClashDelayHistoryEntry { delay: d }])
                .unwrap_or_default(),
        };

        let mut proxies = std::collections::HashMap::new();
        proxies.insert(
            "auto-udp".to_string(),
            mk(Some("NL-stale"), &["NL-stale", "PL-live", "SE-unknown", "DE-live"], None),
        );
        proxies.insert(
            "proxy-udp".to_string(),
            mk(Some("auto-udp"), &["auto-udp", "NL-stale", "PL-live", "SE-unknown", "DE-live", "WL-eu"], None),
        );
        proxies.insert("NL-stale".to_string(), mk(None, &[], None));
        proxies.insert("SE-unknown".to_string(), mk(None, &[], None));
        proxies.insert("PL-live".to_string(), mk(None, &[], Some(350)));
        proxies.insert("DE-live".to_string(), mk(None, &[], Some(316)));
        proxies.insert("WL-eu".to_string(), mk(None, &[], Some(180)));

        // Leader has empty history while peers have live history -> stale!
        assert!(is_auto_udp_leader_history_stale(&proxies, "auto-udp", "NL-stale"));
        // Manual selection of NL-stale must NOT be treated as stale auto-udp leader.
        assert!(!is_auto_udp_leader_history_stale(&proxies, "NL-stale", "NL-stale"));
        // Live leader -> not stale.
        assert!(!is_auto_udp_leader_history_stale(&proxies, "auto-udp", "DE-live"));

        // Candidate ordering prioritizes live auto-udp (fastest first), then live normal-eu, then unknown.
        let demoted = std::collections::HashMap::new();
        let ordered = order_udp_failover_candidates(
            &[
                "NL-stale".to_string(),
                "PL-live".to_string(),
                "SE-unknown".to_string(),
                "DE-live".to_string(),
            ],
            &["WL-eu".to_string()],
            &proxies,
            &demoted,
            "NL-stale",
        );
        assert_eq!(
            ordered,
            vec![
                "DE-live".to_string(),
                "PL-live".to_string(),
                "WL-eu".to_string(),
                "SE-unknown".to_string(),
            ]
        );

        // Cold start (all empty) must NOT be treated as stale.
        proxies.get_mut("PL-live").unwrap().history.clear();
        proxies.get_mut("DE-live").unwrap().history.clear();
        assert!(!is_auto_udp_leader_history_stale(&proxies, "auto-udp", "NL-stale"));
    }
}
