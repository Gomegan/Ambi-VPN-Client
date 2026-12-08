#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app_icons;
mod controller;
mod flags;
mod icons;
mod platform;
mod state;
mod theme;
mod views;
mod win32_tray;

use app_icons::{fetch_app_icons_batch_rgba, AppIconCache};
use controller::{
    add_app_rule_exe_impl, add_app_rule_folder_impl, add_domain_rule_impl,
    add_subscription_impl, apply_app_preset_impl, apply_backup_impl,
    auto_refresh_due_subscriptions_impl, build_snapshot, check_desktop_update_async,
    check_live_control, check_tun_conflicts_async, connect_vpn, delete_app_rule_impl,
    delete_subscription_impl, disconnect_vpn, download_and_launch_desktop_update,
    export_backup_to_file_impl, list_running_processes_async, load_and_validate_backup_file,
    lock_or_recover, open_data_dir_impl, open_third_party_notices_impl, open_zashboard_impl,
    read_diagnostics_logs, refresh_all_subscriptions_impl, refresh_clash_resolved_routes,
    refresh_subscription_impl, remove_domain_rule_impl, reset_all_settings_impl,
    reset_device_hwid_impl, reset_network_impl, resolve_conflicts_and_connect_vpn,
    select_ai_node_impl, select_main_node_impl, set_auto_connect_on_launch_impl,
    set_auto_update_subscriptions_impl, set_autostart_impl, set_device_hwid_impl,
    set_direct_dns_impl, set_minimize_to_tray_impl, set_mode_impl, set_node_role_impl,
    set_route_policy_impl, set_stack_impl, set_sub_update_interval_hours_impl,
    start_ping_scan_impl, start_primary_scan_impl, start_reserve_scan_impl,
    start_single_speed_test_impl, stop_scan_impl, toggle_app_rule_impl,
    try_classify_clipboard_subscription, uninstall_ambi_impl, update_rf_geo_databases_impl,
    update_subscription_settings_impl, validate_and_apply_scenario, AppSnapshot, DiagnosticsLogs,
    ResolvedRoutesCache, SharedApp,
};
use iced::futures::SinkExt;
use iced::widget::{container, image, space, stack};
use iced::window;
use iced::{keyboard, stream, Element, Length, Size, Subscription, Task, Theme};
use platform::{
    acquire_single_instance, apply_win32_chrome_to_iced_window, extract_deeplink_from_args,
    install_panic_hook, SingleInstanceGuard,
};
use rf_vpn_core::clash_api::{stream_clash_traffic, TrafficTick};
use rf_vpn_core::models::AppMatchKind;
use rf_vpn_core::models::SubscriptionPriority;
use rf_vpn_core::runner::{cleanup_orphan_system_proxy, stop_active, Paths};
use rf_vpn_core::scanner::ScannerManager;
use rf_vpn_core::store::load_state;
use rf_vpn_core::subscriptions::resolve_subscription_input;
use state::{
    icon_handle_map_insert, AppsSubTab, DomainCategory, LogKind, Message, Modal, PickerTarget,
    RunningProcessesState, ServerFilter, ServerSort, SubPriorityChoice, SubSourceType,
    SubscriptionFormState, Tab, UaProfileChoice,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use theme::{ambi_theme, app_bg_style, font_medium, font_semibold, TEXT_PRIMARY};
use views::UiViewCtx;
use win32_tray::{spawn_win32_tray, TrayCommand};

const INTER_REGULAR: &[u8] = include_bytes!("../assets/fonts/Inter-Regular.ttf");
const INTER_MEDIUM: &[u8] = include_bytes!("../assets/fonts/Inter-Medium.ttf");
const INTER_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/Inter-SemiBold.ttf");
const INTER_BOLD: &[u8] = include_bytes!("../assets/fonts/Inter-Bold.ttf");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootModal {
    None,
    AddSub,
    PickerMain,
    PickerAi,
    ConfirmDelete,
}

static TRAY_RX: OnceLock<Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<TrayCommand>>>> =
    OnceLock::new();
static BOOT_SHARED: OnceLock<Arc<SharedApp>> = OnceLock::new();
static BOOT_START_MINIMIZED: OnceLock<bool> = OnceLock::new();
static BOOT_INITIAL_TAB: OnceLock<Tab> = OnceLock::new();
static BOOT_INITIAL_MODAL: OnceLock<BootModal> = OnceLock::new();
static BOOT_SUBS_EXPANDED: OnceLock<bool> = OnceLock::new();
static BOOT_DIAG_EXPANDED: OnceLock<bool> = OnceLock::new();
static BOOT_INITIAL_SORT: OnceLock<ServerSort> = OnceLock::new();
static BOOT_INITIAL_DEEPLINK: OnceLock<String> = OnceLock::new();

fn build_deeplink_sub_modal(raw_link: &str) -> Modal {
    let clean = raw_link.trim();
    let is_incy = clean.to_ascii_lowercase().starts_with("incy://");
    let suggested_name = resolve_subscription_input(clean)
        .ok()
        .and_then(|r| r.suggested_name)
        .unwrap_or_default();
    Modal::Subscription(SubscriptionFormState {
        edit_id: None,
        name: suggested_name,
        source_type: SubSourceType::Url,
        url_or_raw: clean.to_string(),
        ua_profile: if is_incy {
            UaProfileChoice::Incy
        } else {
            UaProfileChoice::Happ
        },
        custom_ua: String::new(),
        priority: SubPriorityChoice::Auto,
        saving: false,
        error: None,
    })
}

fn tray_stream_worker() -> impl iced::futures::Stream<Item = Message> {
    stream::channel(64, async move |mut output| {
        let rx_opt = TRAY_RX
            .get()
            .and_then(|m| lock_or_recover(m).take());
        if let Some(mut rx) = rx_opt {
            while let Some(cmd) = rx.recv().await {
                let _ = output.send(Message::TrayEvent(cmd)).await;
            }
        }
        futures_pending().await;
    })
}

async fn futures_pending() {
    std::future::pending::<()>().await;
}

fn main_window_settings() -> window::Settings {
    window::Settings {
        size: Size::new(980.0, 680.0),
        min_size: Some(Size::new(820.0, 560.0)),
        position: window::Position::Centered,
        exit_on_close_request: false,
        ..window::Settings::default()
    }
}

fn ensure_traffic_watcher(shared: &Arc<SharedApp>, ctrl: &rf_vpn_core::models::ControlInfo) {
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
        *lock_or_recover(&shared_c.traffic_cancel) = None;
    });
}

fn stop_traffic_watcher(shared: &SharedApp) {
    if let Some(prev) = lock_or_recover(&shared.traffic_cancel).take() {
        prev.store(true, Ordering::SeqCst);
    }
    *lock_or_recover(&shared.traffic_stats) = (0, 0);
}

async fn refresh_and_build_snapshot(shared: Arc<SharedApp>) -> AppSnapshot {
    if let Some(ctrl) = check_live_control(&shared.paths) {
        refresh_clash_resolved_routes(&shared, &ctrl).await;
        ensure_traffic_watcher(&shared, &ctrl);
    } else {
        stop_traffic_watcher(&shared);
        *lock_or_recover(&shared.resolved_routes) = ResolvedRoutesCache::default();
    }
    tokio::task::spawn_blocking(move || build_snapshot(&shared))
        .await
        .unwrap_or_else(|_| unreachable!())
}

async fn refresh_light_tick(shared: Arc<SharedApp>) -> (bool, Option<String>, Option<String>) {
    let paths = shared.paths.clone();
    let ctrl_opt = tokio::task::spawn_blocking(move || check_live_control(&paths))
        .await
        .ok()
        .flatten();
    if let Some(ctrl) = ctrl_opt {
        refresh_clash_resolved_routes(&shared, &ctrl).await;
        ensure_traffic_watcher(&shared, &ctrl);
        let resolved = lock_or_recover(&shared.resolved_routes).clone();
        (true, resolved.eu_now, resolved.ai_now)
    } else {
        stop_traffic_watcher(&shared);
        *lock_or_recover(&shared.resolved_routes) = ResolvedRoutesCache::default();
        (false, None, None)
    }
}

async fn build_snapshot_async(shared: Arc<SharedApp>) -> AppSnapshot {
    tokio::task::spawn_blocking(move || build_snapshot(&shared))
        .await
        .expect("snapshot worker failed")
}

async fn load_app_icons_task(
    shared: Arc<SharedApp>,
    targets: Vec<String>,
) -> HashMap<String, Option<Vec<u8>>> {
    if targets.is_empty() {
        return HashMap::new();
    }
    tokio::task::spawn_blocking(move || fetch_app_icons_batch_rgba(targets, &shared.app_icons_cache))
        .await
        .unwrap_or_default()
}

struct AmbiApp {
    shared: Arc<SharedApp>,
    main_window: Option<window::Id>,
    snap: AppSnapshot,
    tab: Tab,
    apps_subtab: AppsSubTab,
    domain_category: DomainCategory,
    domain_input: String,
    server_search: String,
    server_filter: ServerFilter,
    server_sort: ServerSort,
    subs_expanded: bool,
    diagnostics_expanded: bool,
    log_kind: LogKind,
    dns_input: String,
    hwid_input: String,
    modal: Option<Modal>,
    notice: Option<(bool, String)>,
    notice_seq: u64,
    notice_last_val: Option<(bool, String)>,
    icon_handles: HashMap<String, image::Handle>,
    diagnostics_logs: DiagnosticsLogs,
    last_state_mtime: Option<std::time::SystemTime>,
    monitor_tick_count: u64,
    available_update: Option<rf_vpn_core::updater::UpdateInfo>,
    update_checking: bool,
    update_installing: bool,
    update_banner_dismissed: bool,
}

fn read_file_mtime(path: &std::path::Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

impl AmbiApp {
    fn boot() -> (Self, Task<Message>) {
        let shared = Arc::clone(BOOT_SHARED.get().expect("BOOT_SHARED initialized"));
        let start_minimized = *BOOT_START_MINIMIZED.get().unwrap_or(&false);
        let initial_tab = *BOOT_INITIAL_TAB.get().unwrap_or(&Tab::Connect);
        let initial_modal = *BOOT_INITIAL_MODAL.get().unwrap_or(&BootModal::None);
        let force_subs_expanded = *BOOT_SUBS_EXPANDED.get().unwrap_or(&false);
        let diagnostics_expanded = *BOOT_DIAG_EXPANDED.get().unwrap_or(&false);
        let initial_sort = *BOOT_INITIAL_SORT.get().unwrap_or(&ServerSort::Default);
        let last_state_mtime = read_file_mtime(&shared.paths.state_file);
        let snap = build_snapshot(&shared);
        let diagnostics_logs = if diagnostics_expanded {
            read_diagnostics_logs(&shared)
        } else {
            DiagnosticsLogs::default()
        };

        let dns_input = snap.direct_dns.clone();
        let hwid_input = snap.device_hwid.clone();
        let boot_deeplink = BOOT_INITIAL_DEEPLINK.get().cloned();
        let initial_tab = if boot_deeplink.is_some() {
            Tab::Servers
        } else {
            initial_tab
        };
        let subs_expanded =
            force_subs_expanded || boot_deeplink.is_some() || snap.subscriptions.is_empty();
        let auto_connect = snap.auto_connect_on_launch && !snap.connected;

        let mut tasks: Vec<Task<Message>> = Vec::new();
        let main_window = if !start_minimized {
            let (id, open_task) = window::open(main_window_settings());
            tasks.push(open_task.map(Message::WindowOpened));
            Some(id)
        } else {
            None
        };

        let icon_targets: Vec<String> = snap
            .variant_a_apps
            .iter()
            .chain(snap.variant_b_excluded_apps.iter())
            .filter(|e| e.kind == AppMatchKind::ProcessName)
            .map(|e| e.pattern.clone())
            .collect();
        if !icon_targets.is_empty() {
            tasks.push(Task::perform(
                load_app_icons_task(Arc::clone(&shared), icon_targets),
                Message::IconsLoaded,
            ));
        }

        if auto_connect {
            let sh = Arc::clone(&shared);
            let mode = snap.mode;
            if mode == rf_vpn_core::models::AppMode::Tun {
                tasks.push(Task::perform(
                    async move { check_tun_conflicts_async(sh).await },
                    move |report| Message::TunPreflightChecked(mode, report),
                ));
            } else {
                tasks.push(Task::perform(
                    async move { connect_vpn(sh, Some(mode)).await },
                    Message::ActionFinished,
                ));
            }
        }

        let modal = if let Some(ref link) = boot_deeplink {
            Some(build_deeplink_sub_modal(link))
        } else {
            match initial_modal {
                BootModal::None => None,
                BootModal::AddSub => Some(Modal::Subscription(SubscriptionFormState {
                    edit_id: None,
                    name: String::new(),
                    source_type: SubSourceType::Url,
                    url_or_raw: String::new(),
                    ua_profile: UaProfileChoice::Happ,
                    custom_ua: String::new(),
                    priority: SubPriorityChoice::Auto,
                    saving: false,
                    error: None,
                })),
                BootModal::PickerMain => Some(Modal::Picker {
                    target: PickerTarget::Main,
                    search: String::new(),
                }),
                BootModal::PickerAi => Some(Modal::Picker {
                    target: PickerTarget::Ai,
                    search: String::new(),
                }),
                BootModal::ConfirmDelete => {
                    let (id, name) = snap
                        .subscriptions
                        .first()
                        .map(|s| (s.id.clone(), s.name.clone()))
                        .unwrap_or_else(|| ("demo".to_string(), "Phantom VPN".to_string()));
                    Some(Modal::ConfirmDeleteSubscription { id, name })
                }
            }
        };

        tasks.push(Task::perform(
            async {
                tokio::time::sleep(Duration::from_secs(3)).await;
                false
            },
            Message::CheckForUpdates,
        ));

        let app = Self {
            shared,
            main_window,
            snap,
            tab: initial_tab,
            apps_subtab: AppsSubTab::Apps,
            domain_category: DomainCategory::Us,
            domain_input: String::new(),
            server_search: String::new(),
            server_filter: ServerFilter::All,
            server_sort: initial_sort,
            subs_expanded,
            diagnostics_expanded,
            log_kind: LogKind::Runner,
            dns_input,
            hwid_input,
            modal,
            notice: None,
            notice_seq: 0,
            notice_last_val: None,
            icon_handles: HashMap::new(),
            diagnostics_logs,
            last_state_mtime,
            monitor_tick_count: 0,
            available_update: None,
            update_checking: false,
            update_installing: false,
            update_banner_dismissed: false,
        };

        (app, Task::batch(tasks))
    }

    fn title(&self, _id: window::Id) -> String {
        "Ambi".to_string()
    }

    fn theme(&self, _id: window::Id) -> Theme {
        ambi_theme()
    }

    fn reload_snapshot_task(&self) -> Task<Message> {
        Task::perform(
            refresh_and_build_snapshot(Arc::clone(&self.shared)),
            |s| Message::SnapshotLoaded(Box::new(s)),
        )
    }

    fn fast_snapshot_task(&self) -> Task<Message> {
        Task::perform(
            build_snapshot_async(Arc::clone(&self.shared)),
            |s| Message::SnapshotLoaded(Box::new(s)),
        )
    }

    fn refresh_icons_for_snap(&self, snap: &AppSnapshot) -> Task<Message> {
        let mut missing = Vec::new();
        for e in snap
            .variant_a_apps
            .iter()
            .chain(snap.variant_b_excluded_apps.iter())
        {
            if e.kind == AppMatchKind::ProcessName {
                let k = e.pattern.trim().to_ascii_lowercase();
                if !self.icon_handles.contains_key(&k) && !missing.contains(&e.pattern) {
                    missing.push(e.pattern.clone());
                }
            }
        }
        if missing.is_empty() {
            Task::none()
        } else {
            Task::perform(
                load_app_icons_task(Arc::clone(&self.shared), missing),
                Message::IconsLoaded,
            )
        }
    }

    fn open_or_focus_window(&mut self) -> Task<Message> {
        if let Some(id) = self.main_window {
            window::gain_focus(id)
        } else {
            let (id, task) = window::open(main_window_settings());
            self.main_window = Some(id);
            task.map(Message::WindowOpened)
        }
    }

    fn update(&mut self, msg: Message) -> Task<Message> {
        let task = self.update_inner(msg);
        if self.notice.as_ref() != self.notice_last_val.as_ref() {
            self.notice_last_val = self.notice.clone();
            if self.notice.is_some() {
                self.notice_seq = self.notice_seq.wrapping_add(1);
                let seq = self.notice_seq;
                let timer = Task::perform(
                    async move {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        seq
                    },
                    Message::AutoDismissNotice,
                );
                return Task::batch([task, timer]);
            }
        }
        task
    }

    fn update_inner(&mut self, msg: Message) -> Task<Message> {
        match msg {
            Message::Noop => Task::none(),

            Message::WindowOpened(id) => {
                self.main_window = Some(id);
                window::run(id, apply_win32_chrome_to_iced_window).discard()
            }

            Message::WindowCloseRequested(id) => {
                if self.snap.minimize_to_tray && !self.shared.exit_requested.load(Ordering::Relaxed)
                {
                    if self.main_window == Some(id) {
                        self.main_window = None;
                    }
                    window::close(id)
                } else {
                    self.update(Message::ForceExit)
                }
            }

            Message::WindowClosed(id) => {
                if self.main_window == Some(id) {
                    self.main_window = None;
                }
                Task::none()
            }

            Message::KeyPressed(key, mods) => {
                if key == keyboard::Key::Named(keyboard::key::Named::Escape)
                    && self.modal.is_some()
                {
                    if !matches!(
                        self.modal,
                        Some(Modal::TunConflictWarning {
                            resolving: true,
                            ..
                        })
                    ) {
                        self.modal = None;
                    }
                    return Task::none();
                }
                if mods.control() {
                    if let keyboard::Key::Character(ref ch) = key {
                        match ch.as_str() {
                            "1" => return self.update(Message::SwitchTab(Tab::Connect)),
                            "2" => return self.update(Message::SwitchTab(Tab::Servers)),
                            "3" => return self.update(Message::SwitchTab(Tab::Apps)),
                            "4" => return self.update(Message::SwitchTab(Tab::Settings)),
                            _ => {}
                        }
                    }
                }
                Task::none()
            }

            Message::TrayEvent(cmd) => match cmd {
                TrayCommand::ShowWindow => self.open_or_focus_window(),
                TrayCommand::OpenDeeplink(link) => {
                    self.tab = Tab::Servers;
                    self.subs_expanded = true;
                    self.modal = Some(build_deeplink_sub_modal(&link));
                    self.open_or_focus_window()
                }
                TrayCommand::Connect(mode) => self.update(Message::ConnectWithMode(mode)),
                TrayCommand::Disconnect => self.update(Message::Disconnect),
                TrayCommand::SetScenario(sc) => self.update(Message::SetScenario(sc)),
                TrayCommand::SetPolicy(pol) => self.update(Message::SetRoutePolicy(pol)),
                TrayCommand::OpenZashboard => self.update(Message::OpenZashboard),
                TrayCommand::ResetNetwork => self.update(Message::ResetNetwork),
                TrayCommand::ExitApp => self.update(Message::ForceExit),
            },

            Message::MonitorTick => {
                if !self.snap.connected
                    && !self.snap.scan.running
                    && !self.snap.busy
                    && !self.snap.geo_updating
                {
                    let ctrl_exists = self.shared.paths.control_file.exists();
                    let cur_mtime = read_file_mtime(&self.shared.paths.state_file);
                    if !ctrl_exists && cur_mtime == self.last_state_mtime {
                        return Task::none();
                    }
                    self.last_state_mtime = cur_mtime;
                    return self.reload_snapshot_task();
                }

                let cur_mtime = read_file_mtime(&self.shared.paths.state_file);
                if self.snap.connected
                    && !self.snap.scan.running
                    && !self.snap.busy
                    && !self.snap.geo_updating
                    && cur_mtime == self.last_state_mtime
                {
                    let (up, down) = *lock_or_recover(&self.shared.traffic_stats);
                    self.snap.up_bps = up;
                    self.snap.down_bps = down;
                    self.monitor_tick_count = self.monitor_tick_count.wrapping_add(1);
                    if self.monitor_tick_count.is_multiple_of(4) {
                        let sh = Arc::clone(&self.shared);
                        return Task::perform(
                            async move { refresh_light_tick(sh).await },
                            |(still_connected, eu_now, ai_now)| Message::LightTickFinished {
                                still_connected,
                                eu_now,
                                ai_now,
                            },
                        );
                    }
                    return Task::none();
                }

                self.last_state_mtime = cur_mtime;
                self.reload_snapshot_task()
            }

            Message::LightTickFinished {
                still_connected,
                eu_now,
                ai_now,
            } => {
                if still_connected {
                    self.snap.resolved_eu_now = eu_now;
                    self.snap.resolved_ai_now = ai_now;
                    let (up, down) = *lock_or_recover(&self.shared.traffic_stats);
                    self.snap.up_bps = up;
                    self.snap.down_bps = down;
                    Task::none()
                } else {
                    self.reload_snapshot_task()
                }
            }

            Message::SnapshotLoaded(snap) => {
                let snap = *snap;
                let icons_task = self.refresh_icons_for_snap(&snap);
                if self.dns_input.trim().is_empty() {
                    self.dns_input = snap.direct_dns.clone();
                }
                if self.hwid_input.trim().is_empty() {
                    self.hwid_input = snap.device_hwid.clone();
                }
                self.snap = snap;
                icons_task
            }

            Message::ActionFinished(res) => {
                if let Err(e) = res {
                    self.notice = Some((true, e));
                }
                self.reload_snapshot_task()
            }

            Message::IconsLoaded(raw_map) => {
                icon_handle_map_insert(&mut self.icon_handles, raw_map);
                Task::none()
            }

            Message::SwitchTab(tab) => {
                self.tab = tab;
                if tab == Tab::Settings && self.diagnostics_expanded {
                    return self.update(Message::LoadDiagnosticsLogs);
                }
                Task::none()
            }

            Message::OpenAppsRules => {
                self.tab = Tab::Apps;
                self.apps_subtab = AppsSubTab::Apps;
                Task::none()
            }

            Message::ToggleConnect => {
                if self.snap.connected {
                    self.update(Message::Disconnect)
                } else {
                    self.update(Message::ConnectWithMode(self.snap.mode))
                }
            }

            Message::ConnectWithMode(mode) => {
                self.notice = None;
                let sh = Arc::clone(&self.shared);
                if mode == rf_vpn_core::models::AppMode::Tun {
                    Task::perform(
                        async move { check_tun_conflicts_async(sh).await },
                        move |report| Message::TunPreflightChecked(mode, report),
                    )
                } else {
                    Task::perform(
                        async move { connect_vpn(sh, Some(mode)).await },
                        Message::ActionFinished,
                    )
                }
            }

            Message::TunPreflightChecked(mode, report) => {
                if report.is_empty() {
                    let sh = Arc::clone(&self.shared);
                    Task::perform(
                        async move { connect_vpn(sh, Some(mode)).await },
                        Message::ActionFinished,
                    )
                } else {
                    self.modal = Some(Modal::TunConflictWarning {
                        mode,
                        report,
                        resolving: false,
                        error: None,
                    });
                    self.open_or_focus_window()
                }
            }

            Message::ResolveConflictsAndConnect => {
                let Some(Modal::TunConflictWarning {
                    mode,
                    ref report,
                    ref mut resolving,
                    ref mut error,
                }) = self.modal
                else {
                    return Task::none();
                };
                if *resolving {
                    return Task::none();
                }
                *resolving = true;
                *error = None;
                let sh = Arc::clone(&self.shared);
                let report_c = report.clone();
                Task::perform(
                    async move { resolve_conflicts_and_connect_vpn(sh, mode, report_c).await },
                    Message::ConflictResolveAndConnectFinished,
                )
            }

            Message::ConnectIgnoringConflicts => {
                let Some(Modal::TunConflictWarning { mode, resolving, .. }) = self.modal.take()
                else {
                    return Task::none();
                };
                if resolving {
                    return Task::none();
                }
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move { connect_vpn(sh, Some(mode)).await },
                    Message::ActionFinished,
                )
            }

            Message::ConflictResolveAndConnectFinished(res) => {
                match res {
                    Ok(warn_opt) => {
                        self.modal = None;
                        if let Some(w) = warn_opt {
                            self.notice = Some((true, w));
                        }
                    }
                    Err(e) => {
                        if let Some(Modal::TunConflictWarning {
                            ref mut resolving,
                            ref mut error,
                            ..
                        }) = self.modal
                        {
                            *resolving = false;
                            *error = Some(e);
                        } else {
                            self.notice = Some((true, e));
                        }
                    }
                }
                self.reload_snapshot_task()
            }

            Message::Disconnect => {
                self.notice = None;
                let sh = Arc::clone(&self.shared);
                Task::perform(async move { disconnect_vpn(sh).await }, Message::ActionFinished)
            }

            Message::ReconnectTun => {
                self.notice = None;
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move { check_tun_conflicts_async(sh).await },
                    move |report| {
                        Message::TunPreflightChecked(rf_vpn_core::models::AppMode::Tun, report)
                    },
                )
            }

            Message::SetScenario(sc) => {
                self.notice = None;
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move { validate_and_apply_scenario(sh, sc).await },
                    Message::ActionFinished,
                )
            }

            Message::SetMode(mode) => {
                let res = set_mode_impl(&self.shared, mode);
                if let Err(e) = res {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::SetStack(stack) => {
                let res = set_stack_impl(&self.shared, stack);
                if let Err(e) = res {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::SetRoutePolicy(pol) => {
                let res = set_route_policy_impl(&self.shared, pol);
                if let Err(e) = res {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::OpenPicker(target) => {
                self.modal = Some(Modal::Picker {
                    target,
                    search: String::new(),
                });
                Task::none()
            }

            Message::PickerSearchChanged(val) => {
                if let Some(Modal::Picker { ref mut search, .. }) = self.modal {
                    *search = val;
                }
                Task::none()
            }

            Message::SelectMainNode(tag) => {
                self.modal = None;
                self.notice = None;
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move { select_main_node_impl(sh, tag, None).await },
                    Message::ActionFinished,
                )
            }

            Message::SelectAiNode(tag) => {
                self.modal = None;
                self.notice = None;
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move { select_ai_node_impl(sh, tag).await },
                    Message::ActionFinished,
                )
            }

            Message::ToggleSubscriptionsExpanded => {
                self.subs_expanded = !self.subs_expanded;
                Task::none()
            }

            Message::ServerSearchChanged(val) => {
                self.server_search = val;
                Task::none()
            }

            Message::SetServerFilter(f) => {
                self.server_filter = f;
                Task::none()
            }

            Message::SetServerSort(s) => {
                self.server_sort = s;
                Task::none()
            }

            Message::StartPingScan => {
                if let Err(e) = start_ping_scan_impl(&self.shared) {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::StartPrimaryScan => {
                if let Err(e) = start_primary_scan_impl(&self.shared) {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::StartReserveScan => {
                if let Err(e) = start_reserve_scan_impl(&self.shared) {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::StartSingleTest(tag) => {
                if let Err(e) = start_single_speed_test_impl(&self.shared, tag) {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::StopScan => {
                stop_scan_impl(&self.shared);
                self.fast_snapshot_task()
            }

            Message::RefreshSubscription(id) => {
                self.notice = None;
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move { refresh_subscription_impl(sh, id).await },
                    Message::ActionFinished,
                )
            }

            Message::RefreshAllSubscriptions => {
                self.notice = None;
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move { refresh_all_subscriptions_impl(sh).await },
                    Message::ActionFinished,
                )
            }

            Message::RequestDeleteSubscription(id, name) => {
                self.modal = Some(Modal::ConfirmDeleteSubscription { id, name });
                Task::none()
            }

            Message::DeleteSubscription(id) => {
                self.modal = None;
                let res = delete_subscription_impl(&self.shared, &id);
                if let Err(e) = res {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::OpenAddSubscription => {
                self.modal = Some(Modal::Subscription(SubscriptionFormState {
                    edit_id: None,
                    name: String::new(),
                    source_type: SubSourceType::Url,
                    url_or_raw: String::new(),
                    ua_profile: UaProfileChoice::Happ,
                    custom_ua: String::new(),
                    priority: SubPriorityChoice::Auto,
                    saving: false,
                    error: None,
                }));
                Task::none()
            }

            Message::QuickAddSubscriptionFromClipboard => {
                iced::clipboard::read().map(Message::QuickAddClipboardRead)
            }

            Message::QuickAddClipboardRead(opt) => {
                let Some(raw) = opt else {
                    self.notice = Some((
                        true,
                        "Буфер обмена пуст — вставьте ссылку подписки вручную".to_string(),
                    ));
                    return self.update_inner(Message::OpenAddSubscription);
                };
                let Some((is_url, clean)) = try_classify_clipboard_subscription(&raw) else {
                    self.notice = Some((
                        true,
                        "В буфере нет ссылки подписки — добавьте вручную".to_string(),
                    ));
                    return self.update_inner(Message::OpenAddSubscription);
                };
                let source_type = if is_url { "url" } else { "raw" }.to_string();
                let ua_profile = if clean.to_ascii_lowercase().starts_with("incy://") {
                    "incy"
                } else {
                    "happ"
                }
                .to_string();
                self.notice = Some((false, "Добавление подписки из буфера…".to_string()));
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move {
                        add_subscription_impl(
                            sh,
                            String::new(),
                            source_type,
                            clean,
                            ua_profile,
                            String::new(),
                            None,
                        )
                        .await
                        .map(|_| "Подписка добавлена из буфера".to_string())
                    },
                    Message::QuickAddSubscriptionFinished,
                )
            }

            Message::QuickAddSubscriptionFinished(res) => {
                match res {
                    Ok(msg) => {
                        self.notice = Some((false, msg));
                    }
                    Err(e) => {
                        self.notice = Some((true, e));
                    }
                }
                self.reload_snapshot_task()
            }

            Message::OpenEditSubscription(id) => {
                if let Some(sub) = self.snap.subscriptions.iter().find(|s| s.id == id) {
                    let priority = if !sub.priority_manual {
                        SubPriorityChoice::Auto
                    } else if sub.priority == SubscriptionPriority::Reserve {
                        SubPriorityChoice::Reserve
                    } else {
                        SubPriorityChoice::Primary
                    };
                    self.modal = Some(Modal::Subscription(SubscriptionFormState {
                        edit_id: Some(sub.id.clone()),
                        name: sub.name.clone(),
                        source_type: if sub.source_type == "raw" {
                            SubSourceType::Raw
                        } else {
                            SubSourceType::Url
                        },
                        url_or_raw: String::new(),
                        ua_profile: UaProfileChoice::from_profile_str(&sub.ua_profile),
                        custom_ua: sub.custom_ua.clone(),
                        priority,
                        saving: false,
                        error: None,
                    }));
                }
                Task::none()
            }

            Message::SubFormNameChanged(v) => {
                if let Some(Modal::Subscription(ref mut f)) = self.modal {
                    f.name = v;
                }
                Task::none()
            }

            Message::SubFormSourceChanged(st) => {
                if let Some(Modal::Subscription(ref mut f)) = self.modal {
                    f.source_type = st;
                    f.error = None;
                }
                Task::none()
            }

            Message::SubFormUrlChanged(v) => {
                if let Some(Modal::Subscription(ref mut f)) = self.modal {
                    let low = v.trim().to_ascii_lowercase();
                    if low.starts_with("incy://") && f.ua_profile == UaProfileChoice::Happ {
                        f.ua_profile = UaProfileChoice::Incy;
                    }
                    f.url_or_raw = v;
                    f.error = None;
                }
                Task::none()
            }

            Message::SubFormPasteUrl => iced::clipboard::read().map(Message::ClipboardTextRead),

            Message::ClipboardTextRead(opt) => {
                if let Some(txt) = opt {
                    if let Some(Modal::Subscription(ref mut f)) = self.modal {
                        let trimmed = txt.trim().to_string();
                        if trimmed.to_ascii_lowercase().starts_with("incy://")
                            && f.ua_profile == UaProfileChoice::Happ
                        {
                            f.ua_profile = UaProfileChoice::Incy;
                        }
                        f.url_or_raw = trimmed;
                        f.error = None;
                    }
                }
                Task::none()
            }

            Message::SubFormUaChanged(ua) => {
                if let Some(Modal::Subscription(ref mut f)) = self.modal {
                    f.ua_profile = ua;
                }
                Task::none()
            }

            Message::SubFormCustomUaChanged(v) => {
                if let Some(Modal::Subscription(ref mut f)) = self.modal {
                    f.custom_ua = v;
                }
                Task::none()
            }

            Message::SubFormPriorityChanged(p) => {
                if let Some(Modal::Subscription(ref mut f)) = self.modal {
                    f.priority = p;
                }
                Task::none()
            }

            Message::SubmitSubscriptionForm => {
                let Some(Modal::Subscription(ref mut f)) = self.modal else {
                    return Task::none();
                };
                if f.saving {
                    return Task::none();
                }
                f.saving = true;
                f.error = None;

                let edit_id = f.edit_id.clone();
                let name = f.name.clone();
                let source_type = match f.source_type {
                    SubSourceType::Url => "url".to_string(),
                    SubSourceType::Raw => "raw".to_string(),
                };
                let url_or_raw = f.url_or_raw.clone();
                let ua_profile = f.ua_profile.as_profile_str().to_string();
                let custom_ua = f.custom_ua.clone();
                let force_reserve = match f.priority {
                    SubPriorityChoice::Auto => None,
                    SubPriorityChoice::Primary => Some(false),
                    SubPriorityChoice::Reserve => Some(true),
                };

                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move {
                        if let Some(id) = edit_id {
                            let new_url_or_raw = if url_or_raw.trim().is_empty() {
                                None
                            } else {
                                Some(url_or_raw)
                            };
                            update_subscription_settings_impl(
                                sh,
                                id,
                                name,
                                ua_profile,
                                custom_ua,
                                new_url_or_raw,
                                force_reserve,
                            )
                            .await
                        } else {
                            add_subscription_impl(
                                sh,
                                name,
                                source_type,
                                url_or_raw,
                                ua_profile,
                                custom_ua,
                                force_reserve,
                            )
                            .await
                        }
                    },
                    Message::SubscriptionSaved,
                )
            }

            Message::SubscriptionSaved(res) => match res {
                Ok(()) => {
                    self.modal = None;
                    self.subs_expanded = true;
                    self.fast_snapshot_task()
                }
                Err(e) => {
                    if let Some(Modal::Subscription(ref mut f)) = self.modal {
                        f.saving = false;
                        f.error = Some(e);
                    }
                    Task::none()
                }
            },

            Message::OpenNodeRoleModal(key, name, current) => {
                self.modal = Some(Modal::NodeRole(state::NodeRoleFormState {
                    node_key: key,
                    node_name: name,
                    current,
                }));
                Task::none()
            }

            Message::SetNodeRole(key, role) => {
                self.modal = None;
                let res = set_node_role_impl(&self.shared, key, role);
                if let Err(e) = res {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::SetAppsSubTab(st) => {
                self.apps_subtab = st;
                Task::none()
            }

            Message::OpenRunningProcesses => {
                self.modal = Some(Modal::RunningProcesses(RunningProcessesState {
                    search: String::new(),
                    show_system: false,
                    loading: true,
                    error: None,
                    items: Vec::new(),
                }));
                Task::perform(
                    list_running_processes_async(),
                    Message::RunningProcessesLoaded,
                )
            }

            Message::RunningProcessesLoaded(res) => match res {
                Ok(items) => {
                    let targets: Vec<String> = items.iter().map(|p| p.exe_name.clone()).collect();
                    if let Some(Modal::RunningProcesses(ref mut st)) = self.modal {
                        st.loading = false;
                        st.items = items;
                    }
                    Task::perform(
                        load_app_icons_task(Arc::clone(&self.shared), targets),
                        Message::IconsLoaded,
                    )
                }
                Err(e) => {
                    if let Some(Modal::RunningProcesses(ref mut st)) = self.modal {
                        st.loading = false;
                        st.error = Some(e);
                    }
                    Task::none()
                }
            },

            Message::RunningProcSearchChanged(val) => {
                if let Some(Modal::RunningProcesses(ref mut st)) = self.modal {
                    st.search = val;
                }
                Task::none()
            }

            Message::ToggleRunningProcShowSystem(v) => {
                if let Some(Modal::RunningProcesses(ref mut st)) = self.modal {
                    st.show_system = v;
                }
                Task::none()
            }

            Message::AddAppByExeInput(exe, label) => {
                self.modal = None;
                let res = add_app_rule_exe_impl(&self.shared, &exe, label.as_deref());
                if let Err(e) = res {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::PickExeFile => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Выберите программу (.exe)")
                        .add_filter("Исполняемые файлы", &["exe"])
                        .pick_file()
                        .await
                        .map(|h| h.path().to_path_buf())
                },
                Message::ExePicked,
            ),

            Message::PickFolder => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Выберите папку с программами")
                        .pick_folder()
                        .await
                        .map(|h| h.path().to_path_buf())
                },
                Message::FolderPicked,
            ),

            Message::ExePicked(opt) => {
                if let Some(p) = opt {
                    if let Err(e) =
                        add_app_rule_exe_impl(&self.shared, &p.to_string_lossy(), None)
                    {
                        self.notice = Some((true, e));
                    }
                    return self.fast_snapshot_task();
                }
                Task::none()
            }

            Message::FolderPicked(opt) => {
                if let Some(p) = opt {
                    if let Err(e) =
                        add_app_rule_folder_impl(&self.shared, &p.to_string_lossy())
                    {
                        self.notice = Some((true, e));
                    }
                    return self.fast_snapshot_task();
                }
                Task::none()
            }

            Message::ApplyAppPreset(preset) => {
                let res = apply_app_preset_impl(&self.shared, preset);
                if let Err(e) = res {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::ToggleAppRule(id, enabled) => {
                let res = toggle_app_rule_impl(&self.shared, &id, enabled);
                if let Err(e) = res {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::DeleteAppRule(id) => {
                let res = delete_app_rule_impl(&self.shared, &id);
                if let Err(e) = res {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::SetDomainCategory(cat) => {
                self.domain_category = cat;
                Task::none()
            }

            Message::DomainInputChanged(val) => {
                self.domain_input = val;
                Task::none()
            }

            Message::AddDomainRule => {
                let domain = self.domain_input.trim().to_string();
                if domain.is_empty() {
                    return Task::none();
                }
                let list_name = self.domain_category.api_name().to_string();
                self.domain_input.clear();
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move { add_domain_rule_impl(sh, list_name, domain).await },
                    Message::ActionFinished,
                )
            }

            Message::RemoveDomainRule(domain) => {
                let list_name = self.domain_category.api_name().to_string();
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move { remove_domain_rule_impl(sh, list_name, domain).await },
                    Message::ActionFinished,
                )
            }

            Message::DirectDnsInputChanged(val) => {
                self.dns_input = val;
                Task::none()
            }

            Message::ApplyDirectDns => {
                match set_direct_dns_impl(&self.shared, &self.dns_input) {
                    Ok(valid) => {
                        self.dns_input = valid;
                        self.notice = Some((false, "Прямой РФ DNS сохранён".to_string()));
                    }
                    Err(e) => self.notice = Some((true, e)),
                }
                self.fast_snapshot_task()
            }

            Message::HwidInputChanged(val) => {
                self.hwid_input = val;
                Task::none()
            }

            Message::ApplyHwid => {
                match set_device_hwid_impl(&self.shared, &self.hwid_input) {
                    Ok(valid) => {
                        self.hwid_input = valid;
                        self.notice = Some((false, "Device HWID обновлён".to_string()));
                    }
                    Err(e) => self.notice = Some((true, e)),
                }
                self.fast_snapshot_task()
            }

            Message::ResetHwid => {
                match reset_device_hwid_impl(&self.shared) {
                    Ok(new_id) => {
                        self.hwid_input = new_id;
                        self.notice = Some((false, "Сгенерирован новый Device HWID".to_string()));
                    }
                    Err(e) => self.notice = Some((true, e)),
                }
                self.fast_snapshot_task()
            }

            Message::SetMinimizeToTray(v) => {
                if let Err(e) = set_minimize_to_tray_impl(&self.shared, v) {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::SetAutoConnect(v) => {
                if let Err(e) = set_auto_connect_on_launch_impl(&self.shared, v) {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::SetAutostart(v) => {
                if let Err(e) = set_autostart_impl(v) {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::SetAutoUpdateSubs(v) => {
                if let Err(e) = set_auto_update_subscriptions_impl(&self.shared, v) {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::SetSubUpdateInterval(hours) => {
                if let Err(e) = set_sub_update_interval_hours_impl(&self.shared, hours) {
                    self.notice = Some((true, e));
                }
                self.fast_snapshot_task()
            }

            Message::AutoUpdateSubsTick => {
                if !self.snap.auto_update_subscriptions {
                    return Task::none();
                }
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move { auto_refresh_due_subscriptions_impl(sh).await },
                    Message::AutoUpdateSubsFinished,
                )
            }

            Message::AutoUpdateSubsFinished(updated) => {
                if updated > 0 {
                    self.reload_snapshot_task()
                } else {
                    Task::none()
                }
            }

            Message::UpdateGeoDatabases => {
                self.notice = None;
                let sh = Arc::clone(&self.shared);
                let update_task = Task::perform(
                    async move { update_rf_geo_databases_impl(sh).await },
                    Message::GeoUpdateFinished,
                );
                Task::batch([self.fast_snapshot_task(), update_task])
            }

            Message::GeoUpdateFinished(res) => {
                match res {
                    Ok(msg) => self.notice = Some((false, msg)),
                    Err(e) => self.notice = Some((true, e)),
                }
                self.fast_snapshot_task()
            }

            Message::OpenExportBackupModal => {
                self.modal = Some(Modal::ExportBackup {
                    include_subscriptions: false,
                });
                Task::none()
            }

            Message::ToggleExportIncludeSubs(v) => {
                if let Some(Modal::ExportBackup {
                    ref mut include_subscriptions,
                }) = self.modal
                {
                    *include_subscriptions = v;
                }
                Task::none()
            }

            Message::ConfirmExportBackup => {
                let include_subs = matches!(
                    self.modal,
                    Some(Modal::ExportBackup {
                        include_subscriptions: true
                    })
                );
                self.modal = None;
                Task::perform(
                    async move {
                        let path = rfd::AsyncFileDialog::new()
                            .set_title("Экспорт настроек Ambi")
                            .set_file_name("ambi-backup-v1.json")
                            .add_filter("Резервная копия Ambi (JSON)", &["json"])
                            .save_file()
                            .await
                            .map(|h| h.path().to_path_buf());
                        (path, include_subs)
                    },
                    |(p, inc)| Message::ExportBackupPathPicked(p, inc),
                )
            }

            Message::ExportBackupPathPicked(opt, include_subs) => {
                if let Some(path) = opt {
                    match export_backup_to_file_impl(&self.shared, &path, include_subs) {
                        Ok(msg) => self.notice = Some((false, msg)),
                        Err(e) => self.notice = Some((true, e)),
                    }
                }
                Task::none()
            }

            Message::PickImportBackupFile => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Импорт настроек Ambi")
                        .add_filter("Резервная копия Ambi (JSON)", &["json"])
                        .pick_file()
                        .await
                        .map(|h| h.path().to_path_buf())
                },
                Message::ImportBackupPathPicked,
            ),

            Message::ImportBackupPathPicked(opt) => {
                if let Some(path) = opt {
                    match load_and_validate_backup_file(&path) {
                        Ok((backup, summary)) => {
                            let file_name = path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "backup.json".to_string());
                            self.modal = Some(Modal::ConfirmImportBackup {
                                file_name,
                                summary,
                                backup: Box::new(backup),
                            });
                        }
                        Err(e) => self.notice = Some((true, e)),
                    }
                }
                Task::none()
            }

            Message::ConfirmImportBackup => {
                let Some(Modal::ConfirmImportBackup { backup, .. }) = self.modal.take() else {
                    return Task::none();
                };
                match apply_backup_impl(&self.shared, *backup) {
                    Ok(msg) => {
                        self.notice = Some((false, msg));
                        self.dns_input.clear();
                        self.reload_snapshot_task()
                    }
                    Err(e) => {
                        self.notice = Some((true, e));
                        Task::none()
                    }
                }
            }

            Message::OpenThirdPartyNotices => {
                if let Err(e) = open_third_party_notices_impl(&self.shared) {
                    self.notice = Some((true, e));
                }
                Task::none()
            }

            Message::OpenResetSettingsModal => {
                self.modal = Some(Modal::ConfirmResetSettings {
                    delete_subscriptions: false,
                });
                Task::none()
            }

            Message::ToggleResetDeleteSubs(v) => {
                if let Some(Modal::ConfirmResetSettings {
                    ref mut delete_subscriptions,
                }) = self.modal
                {
                    *delete_subscriptions = v;
                }
                Task::none()
            }

            Message::ConfirmResetSettings => {
                let delete_subs = matches!(
                    self.modal,
                    Some(Modal::ConfirmResetSettings {
                        delete_subscriptions: true
                    })
                );
                self.modal = None;
                match reset_all_settings_impl(&self.shared, delete_subs) {
                    Ok(()) => {
                        self.dns_input.clear();
                        self.hwid_input.clear();
                        self.notice = Some((false, "Настройки сброшены".to_string()));
                        self.reload_snapshot_task()
                    }
                    Err(e) => {
                        self.notice = Some((true, e));
                        Task::none()
                    }
                }
            }

            Message::OpenUninstallModal => {
                self.modal = Some(Modal::ConfirmUninstall {
                    has_uninstaller: self.snap.has_uninstaller,
                });
                Task::none()
            }

            Message::ConfirmUninstall => {
                self.modal = None;
                match uninstall_ambi_impl(&self.shared) {
                    Ok(true) => {
                        self.shared.exit_requested.store(true, Ordering::SeqCst);
                        iced::exit()
                    }
                    Ok(false) => {
                        self.notice = Some((
                            false,
                            "Портативная версия: автозапуск отключён, удалите открытую папку программы."
                                .to_string(),
                        ));
                        self.fast_snapshot_task()
                    }
                    Err(e) => {
                        self.notice = Some((true, e));
                        Task::none()
                    }
                }
            }

            Message::ToggleDiagnosticsExpanded => {
                self.diagnostics_expanded = !self.diagnostics_expanded;
                if self.diagnostics_expanded {
                    return self.update(Message::LoadDiagnosticsLogs);
                }
                Task::none()
            }

            Message::LoadDiagnosticsLogs => {
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || read_diagnostics_logs(&sh))
                            .await
                            .unwrap_or_default()
                    },
                    Message::DiagnosticsLogsLoaded,
                )
            }

            Message::DiagnosticsLogsLoaded(logs) => {
                self.diagnostics_logs = logs;
                Task::none()
            }

            Message::SelectLogKind(kind) => {
                self.log_kind = kind;
                Task::none()
            }

            Message::CopyDiagnosticsReport => {
                let report = if self.diagnostics_logs.report_text.is_empty() {
                    read_diagnostics_logs(&self.shared).report_text
                } else {
                    self.diagnostics_logs.report_text.clone()
                };
                self.notice = Some((false, "Диагностический отчёт скопирован".to_string()));
                iced::clipboard::write(report)
            }

            Message::OpenDataDir => {
                open_data_dir_impl(&self.shared);
                Task::none()
            }

            Message::OpenZashboard => {
                if let Err(e) = open_zashboard_impl(&self.shared) {
                    self.notice = Some((true, e));
                }
                Task::none()
            }

            Message::ResetNetwork => {
                match reset_network_impl(&self.shared) {
                    Ok(()) => {
                        self.notice = Some((
                            false,
                            "Сброс сети запущен".to_string(),
                        ));
                    }
                    Err(e) => self.notice = Some((true, e)),
                }
                Task::none()
            }

            Message::CloseModal => {
                if !matches!(
                    self.modal,
                    Some(Modal::TunConflictWarning {
                        resolving: true,
                        ..
                    })
                ) {
                    self.modal = None;
                }
                Task::none()
            }

            Message::DismissNotice => {
                self.notice = None;
                Task::none()
            }

            Message::AutoDismissNotice(seq) => {
                if self.notice_seq == seq {
                    self.notice = None;
                }
                Task::none()
            }

            Message::CopyText(val, label) => {
                self.notice = Some((false, label));
                iced::clipboard::write(val)
            }

            Message::CheckForUpdates(manual) => {
                if self.update_checking || self.update_installing {
                    return Task::none();
                }
                self.update_checking = true;
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move { check_desktop_update_async(sh).await },
                    move |res| Message::UpdateCheckFinished(manual, res),
                )
            }

            Message::UpdateCheckFinished(manual, res) => {
                self.update_checking = false;
                match res {
                    Ok(Some(info)) => {
                        self.update_banner_dismissed = false;
                        self.available_update = Some(info.clone());
                        if manual {
                            self.notice = Some((
                                false,
                                format!("Доступно обновление Ambi v{}", info.latest_version),
                            ));
                        }
                    }
                    Ok(None) => {
                        self.available_update = None;
                        if manual {
                            self.notice = Some((
                                false,
                                format!("Установлена последняя версия Ambi v{}", controller::APP_VERSION),
                            ));
                        }
                    }
                    Err(e) => {
                        if manual {
                            self.notice = Some((true, format!("Не удалось проверить обновления: {e}")));
                        }
                    }
                }
                Task::none()
            }

            Message::InstallAvailableUpdate => {
                let Some(info) = self.available_update.clone() else {
                    return Task::none();
                };
                if self.update_installing {
                    return Task::none();
                }
                self.update_installing = true;
                self.notice = Some((
                    false,
                    format!("Загрузка обновления Ambi v{}…", info.latest_version),
                ));
                let sh = Arc::clone(&self.shared);
                Task::perform(
                    async move { download_and_launch_desktop_update(sh, info).await },
                    Message::InstallUpdateFinished,
                )
            }

            Message::InstallUpdateFinished(res) => {
                self.update_installing = false;
                match res {
                    Ok(()) => {
                        self.shared.exit_requested.store(true, Ordering::SeqCst);
                        stop_traffic_watcher(&self.shared);
                        iced::exit()
                    }
                    Err(e) => {
                        self.notice = Some((true, format!("Ошибка установки обновления: {e}")));
                        Task::none()
                    }
                }
            }

            Message::DismissUpdateBanner => {
                self.update_banner_dismissed = true;
                Task::none()
            }

            Message::ForceExit => {
                self.shared.exit_requested.store(true, Ordering::SeqCst);
                stop_traffic_watcher(&self.shared);
                let paths = self.shared.paths.clone();
                Task::perform(
                    async move {
                        let _ = tokio::task::spawn_blocking(move || stop_active(&paths)).await;
                    },
                    |_| Message::Noop,
                )
                .chain(iced::exit())
            }
        }
    }

    fn view(&self, _window_id: window::Id) -> Element<'_, Message, Theme> {
        let ctx = UiViewCtx {
            tab: self.tab,
            apps_subtab: self.apps_subtab,
            domain_category: self.domain_category,
            domain_input: &self.domain_input,
            server_search: &self.server_search,
            server_filter: self.server_filter,
            server_sort: self.server_sort,
            subs_expanded: self.subs_expanded,
            diagnostics_expanded: self.diagnostics_expanded,
            log_kind: self.log_kind,
            dns_input: &self.dns_input,
            hwid_input: &self.hwid_input,
            modal: self.modal.as_ref(),
            icon_handles: &self.icon_handles,
            diagnostics_logs: &self.diagnostics_logs,
            available_update: self.available_update.as_ref(),
            update_checking: self.update_checking,
            update_installing: self.update_installing,
            snap: &self.snap,
        };

        let main_area = match self.tab {
            Tab::Connect => views::connect::view_connect(&ctx),
            Tab::Servers => views::servers::view_servers(&ctx),
            Tab::Apps => views::apps::view_apps(&ctx),
            Tab::Settings => views::settings::view_settings(&ctx),
        };

        let mut base_col = iced::widget::column![];
        if let Some(ref upd) = self.available_update {
            if !self.update_banner_dismissed {
                let install_lbl = if self.update_installing {
                    "Установка…"
                } else {
                    "Обновить"
                };
                let mut upd_btn = iced::widget::button(
                    iced::widget::text(install_lbl)
                        .size(13)
                        .font(font_semibold()),
                )
                .padding([5, 12])
                .style(theme::accent_button_style);
                if !self.update_installing {
                    upd_btn = upd_btn.on_press(Message::InstallAvailableUpdate);
                }

                let upd_bar = container(
                    iced::widget::row![
                        iced::widget::text(format!(
                            "Доступно обновление Ambi v{} (текущая v{})",
                            upd.latest_version, upd.current_version
                        ))
                        .size(13)
                        .font(font_semibold())
                        .color(TEXT_PRIMARY)
                        .width(Length::Fill),
                        upd_btn,
                        iced::widget::button(iced::widget::text("×").size(16))
                            .padding([2, 8])
                            .style(theme::ghost_button_style)
                            .on_press(Message::DismissUpdateBanner),
                    ]
                    .spacing(8)
                    .align_y(iced::Alignment::Center),
                )
                .width(Length::Fill)
                .padding([8, 14])
                .style(theme::card_style);

                base_col = base_col.push(
                    container(upd_bar)
                        .padding(iced::Padding {
                            top: 12.0,
                            right: 22.0,
                            bottom: 0.0,
                            left: 22.0,
                        })
                        .width(Length::Fill),
                );
            }
        }
        if let Some((is_err, ref text_msg)) = self.notice {
            let banner = container(
                iced::widget::row![
                    iced::widget::text(text_msg).size(13).width(Length::Fill),
                    iced::widget::button(iced::widget::text("×").size(16))
                        .padding([2, 8])
                        .style(theme::ghost_button_style)
                        .on_press(Message::DismissNotice),
                ]
                .align_y(iced::Alignment::Center),
            )
            .width(Length::Fill)
            .padding([8, 14])
            .style(if is_err {
                theme::banner_error_style
            } else {
                theme::badge_ok_style
            });
            base_col = base_col.push(
                container(banner)
                    .padding(iced::Padding {
                        top: 12.0,
                        right: 22.0,
                        bottom: 0.0,
                        left: 22.0,
                    })
                    .width(Length::Fill),
            );
        }
        base_col = base_col.push(container(main_area).height(Length::Fill).width(Length::Fill));

        let shell = container(
            iced::widget::row![
                views::sidebar::view_sidebar(&ctx),
                iced::widget::rule::vertical(1).style(theme::subtle_rule_style),
                base_col
            ]
            .height(Length::Fill)
            .width(Length::Fill),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .style(app_bg_style);

        let _ = (font_semibold, TEXT_PRIMARY, space::horizontal);

        if let Some(modal_overlay) = views::modals::view_modal(&ctx) {
            stack![shell, modal_overlay].into()
        } else {
            shell.into()
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        let tick_ms = if self.snap.scan.running {
            400
        } else if self.snap.connected && self.main_window.is_some() {
            1200
        } else {
            1600
        };

        let mut subs = vec![
            Subscription::run(tray_stream_worker),
            window::close_requests().map(Message::WindowCloseRequested),
            window::close_events().map(Message::WindowClosed),
            iced::time::every(Duration::from_millis(tick_ms)).map(|_| Message::MonitorTick),
            iced::time::every(Duration::from_secs(15 * 60)).map(|_| Message::AutoUpdateSubsTick),
        ];

        if self.main_window.is_some() {
            subs.push(keyboard::listen().filter_map(|ev| match ev {
                keyboard::Event::KeyPressed { key, modifiers, .. } => {
                    Some(Message::KeyPressed(key, modifiers))
                }
                _ => None,
            }));
        }

        Subscription::batch(subs)
    }
}

fn parse_cli_tab(args: &[String]) -> Tab {
    for arg in args {
        if let Some(val) = arg.strip_prefix("--tab=") {
            return match val.trim().to_ascii_lowercase().as_str() {
                "servers" => Tab::Servers,
                "apps" | "sites" => Tab::Apps,
                "settings" => Tab::Settings,
                _ => Tab::Connect,
            };
        }
    }
    Tab::Connect
}

fn main() -> iced::Result {
    let args: Vec<String> = std::env::args().collect();
    let boot_deeplink = extract_deeplink_from_args(&args);
    let start_minimized = args
        .iter()
        .any(|a| a == "--autostart" || a == "--minimized")
        && boot_deeplink.is_none();

    let _single_instance: SingleInstanceGuard =
        match acquire_single_instance(!start_minimized, boot_deeplink.as_deref()) {
            Some(g) => g,
            None => return Ok(()),
        };

    if let Some(link) = boot_deeplink {
        let _ = BOOT_INITIAL_DEEPLINK.set(link);
    }

    let paths = match Paths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Ошибка инициализации путей Ambi: {e}");
            std::process::exit(1);
        }
    };

    install_panic_hook(paths.runtime_dir.join("crash.log"));
    let _ = std::fs::remove_file(&paths.tray_log);
    let _ = cleanup_orphan_system_proxy(&paths);

    let scanner = ScannerManager::new();
    {
        let st = load_state(&paths);
        scanner.load_cached_results(&paths, &st);
    }

    let shared = Arc::new(SharedApp {
        paths,
        state_lock: Mutex::new(()),
        busy: AtomicBool::new(false),
        exit_requested: AtomicBool::new(false),
        scanner,
        last_error: Mutex::new(None),
        resolved_routes: Mutex::new(ResolvedRoutesCache::default()),
        traffic_cancel: Mutex::new(None),
        traffic_stats: Mutex::new((0, 0)),
        app_icons_cache: Mutex::new(AppIconCache::new()),
        adapter_summary_cache: Mutex::new(None),
        service_available_cache: Mutex::new(None),
        core_versions_cache: OnceLock::new(),
        auto_sub_updating: AtomicBool::new(false),
        geo_updating: AtomicBool::new(false),
    });

    let (tray_tx, tray_rx) = tokio::sync::mpsc::unbounded_channel();
    TRAY_RX.get_or_init(|| Mutex::new(Some(tray_rx)));
    spawn_win32_tray(Arc::clone(&shared), tray_tx);

    let boot_modal = if args.iter().any(|a| a == "--modal=add-sub") {
        BootModal::AddSub
    } else if args.iter().any(|a| a == "--modal=picker-main") {
        BootModal::PickerMain
    } else if args.iter().any(|a| a == "--modal=picker-ai") {
        BootModal::PickerAi
    } else if args.iter().any(|a| a == "--modal=confirm-delete") {
        BootModal::ConfirmDelete
    } else {
        BootModal::None
    };

    let _ = BOOT_SHARED.set(shared);
    let _ = BOOT_START_MINIMIZED.set(start_minimized);
    let _ = BOOT_INITIAL_TAB.set(parse_cli_tab(&args));
    let _ = BOOT_INITIAL_MODAL.set(boot_modal);
    let _ = BOOT_SUBS_EXPANDED.set(args.iter().any(|a| a == "--subs-expanded"));
    let _ = BOOT_DIAG_EXPANDED.set(args.iter().any(|a| a == "--diag-expanded"));
    let initial_sort = if args.iter().any(|a| a == "--sort=speed") {
        ServerSort::Speed
    } else if args.iter().any(|a| a == "--sort=ping") {
        ServerSort::Ping
    } else {
        ServerSort::Default
    };
    let _ = BOOT_INITIAL_SORT.set(initial_sort);

    iced::daemon(AmbiApp::boot, AmbiApp::update, AmbiApp::view)
        .title(AmbiApp::title)
        .theme(AmbiApp::theme)
        .subscription(AmbiApp::subscription)
        .font(INTER_REGULAR)
        .font(INTER_MEDIUM)
        .font(INTER_SEMIBOLD)
        .font(INTER_BOLD)
        .default_font(font_medium())
        .antialiasing(false)
        .run()
}
