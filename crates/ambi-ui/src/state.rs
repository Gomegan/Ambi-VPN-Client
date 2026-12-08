use crate::controller::{AppSnapshot, DiagnosticsLogs};
use iced::widget::image;
use rf_vpn_core::app_rules::{AppPresetId, RunningProcessInfo};
use rf_vpn_core::backup::{AmbiBackupV1, BackupImportSummary};
use rf_vpn_core::conflicts::ConflictReport;
use rf_vpn_core::models::{AppMode, RoleOverride, RoutePolicy, TrafficScenario, TunStack};
use rf_vpn_core::updater::UpdateInfo;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Connect,
    Servers,
    Apps,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppsSubTab {
    Apps,
    Sites,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainCategory {
    Us,
    Eu,
    Direct,
    Block,
}

impl DomainCategory {
    pub fn api_name(self) -> &'static str {
        match self {
            Self::Us => "us",
            Self::Eu => "eu",
            Self::Direct => "direct",
            Self::Block => "block",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Us => "Через ИИ",
            Self::Eu => "Через основной VPN",
            Self::Direct => "Напрямую",
            Self::Block => "Заблокировать",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerFilter {
    All,
    Primary,
    Reserve,
    Ai,
    Bypass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerSort {
    Default,
    Ping,
    Speed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    Runner,
    SingBox,
    Xray,
    Tray,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickerTarget {
    Main,
    Ai,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubPriorityChoice {
    Auto,
    Primary,
    Reserve,
}

impl std::fmt::Display for SubPriorityChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Auto => "Авто (по лимиту трафика)",
            Self::Primary => "Основная (безлимитная)",
            Self::Reserve => "Резервная (лимитная)",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UaProfileChoice {
    Happ,
    Incy,
    Ambi,
    Hiddify,
    V2rayN,
    Clash,
    Custom,
}

impl UaProfileChoice {
    pub const ALL: [UaProfileChoice; 7] = [
        Self::Happ,
        Self::Incy,
        Self::Ambi,
        Self::Hiddify,
        Self::V2rayN,
        Self::Clash,
        Self::Custom,
    ];

    pub fn as_profile_str(self) -> &'static str {
        match self {
            Self::Happ => "happ",
            Self::Incy => "incy",
            Self::Ambi => "ambi",
            Self::Hiddify => "hiddify",
            Self::V2rayN => "v2rayn",
            Self::Clash => "clash",
            Self::Custom => "custom",
        }
    }

    pub fn from_profile_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "incy" => Self::Incy,
            "ambi" => Self::Ambi,
            "hiddify" => Self::Hiddify,
            "v2rayn" => Self::V2rayN,
            "clash" | "flclash" => Self::Clash,
            "custom" => Self::Custom,
            _ => Self::Happ,
        }
    }
}

impl std::fmt::Display for UaProfileChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Happ => "Happ (по умолчанию)",
            Self::Incy => "INCY",
            Self::Ambi => "Ambi",
            Self::Hiddify => "Hiddify",
            Self::V2rayN => "v2rayN",
            Self::Clash => "Clash",
            Self::Custom => "Свой User-Agent",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubSourceType {
    Url,
    Raw,
}

#[derive(Debug, Clone)]
pub struct SubscriptionFormState {
    pub edit_id: Option<String>,
    pub name: String,
    pub source_type: SubSourceType,
    pub url_or_raw: String,
    pub ua_profile: UaProfileChoice,
    pub custom_ua: String,
    pub priority: SubPriorityChoice,
    pub saving: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NodeRoleFormState {
    pub node_key: String,
    pub node_name: String,
    pub current: RoleOverride,
}

#[derive(Debug, Clone)]
pub struct RunningProcessesState {
    pub search: String,
    pub show_system: bool,
    pub loading: bool,
    pub error: Option<String>,
    pub items: Vec<RunningProcessInfo>,
}

#[derive(Debug, Clone)]
pub enum Modal {
    Picker {
        target: PickerTarget,
        search: String,
    },
    Subscription(SubscriptionFormState),
    ConfirmDeleteSubscription {
        id: String,
        name: String,
    },
    RunningProcesses(RunningProcessesState),
    NodeRole(NodeRoleFormState),
    ExportBackup {
        include_subscriptions: bool,
    },
    ConfirmImportBackup {
        file_name: String,
        summary: BackupImportSummary,
        backup: Box<AmbiBackupV1>,
    },
    ConfirmResetSettings {
        delete_subscriptions: bool,
    },
    ConfirmUninstall {
        has_uninstaller: bool,
    },
    TunConflictWarning {
        mode: AppMode,
        report: ConflictReport,
        resolving: bool,
        error: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub enum Message {
    Noop,
    WindowOpened(iced::window::Id),
    WindowCloseRequested(iced::window::Id),
    WindowClosed(iced::window::Id),
    TrayEvent(crate::win32_tray::TrayCommand),
    KeyPressed(iced::keyboard::Key, iced::keyboard::Modifiers),

    MonitorTick,
    LightTickFinished {
        still_connected: bool,
        eu_now: Option<String>,
        ai_now: Option<String>,
    },
    SnapshotLoaded(Box<AppSnapshot>),
    ActionFinished(Result<(), String>),
    IconsLoaded(HashMap<String, Option<Vec<u8>>>),

    SwitchTab(Tab),
    OpenAppsRules,
    ToggleConnect,
    ConnectWithMode(AppMode),
    TunPreflightChecked(AppMode, ConflictReport),
    ResolveConflictsAndConnect,
    ConnectIgnoringConflicts,
    ConflictResolveAndConnectFinished(Result<Option<String>, String>),
    Disconnect,
    ReconnectTun,
    SetScenario(TrafficScenario),
    SetMode(AppMode),
    SetStack(TunStack),
    SetRoutePolicy(RoutePolicy),

    OpenPicker(PickerTarget),
    PickerSearchChanged(String),
    SelectMainNode(Option<String>),
    SelectAiNode(Option<String>),

    ToggleSubscriptionsExpanded,
    ServerSearchChanged(String),
    SetServerFilter(ServerFilter),
    SetServerSort(ServerSort),
    StartPingScan,
    StartPrimaryScan,
    StartReserveScan,
    StartSingleTest(String),
    StopScan,
    RefreshSubscription(String),
    RefreshAllSubscriptions,
    RequestDeleteSubscription(String, String),
    DeleteSubscription(String),

    OpenAddSubscription,
    QuickAddSubscriptionFromClipboard,
    QuickAddClipboardRead(Option<String>),
    QuickAddSubscriptionFinished(Result<String, String>),
    OpenEditSubscription(String),
    SubFormNameChanged(String),
    SubFormSourceChanged(SubSourceType),
    SubFormUrlChanged(String),
    SubFormPasteUrl,
    ClipboardTextRead(Option<String>),
    SubFormUaChanged(UaProfileChoice),
    SubFormCustomUaChanged(String),
    SubFormPriorityChanged(SubPriorityChoice),
    SubmitSubscriptionForm,
    SubscriptionSaved(Result<(), String>),

    OpenNodeRoleModal(String, String, RoleOverride),
    SetNodeRole(String, RoleOverride),

    SetAppsSubTab(AppsSubTab),
    OpenRunningProcesses,
    RunningProcessesLoaded(Result<Vec<RunningProcessInfo>, String>),
    RunningProcSearchChanged(String),
    ToggleRunningProcShowSystem(bool),
    AddAppByExeInput(String, Option<String>),
    PickExeFile,
    PickFolder,
    ExePicked(Option<std::path::PathBuf>),
    FolderPicked(Option<std::path::PathBuf>),
    ApplyAppPreset(AppPresetId),
    ToggleAppRule(String, bool),
    DeleteAppRule(String),

    SetDomainCategory(DomainCategory),
    DomainInputChanged(String),
    AddDomainRule,
    RemoveDomainRule(String),

    DirectDnsInputChanged(String),
    ApplyDirectDns,
    HwidInputChanged(String),
    ApplyHwid,
    ResetHwid,
    SetMinimizeToTray(bool),
    SetAutoConnect(bool),
    SetAutostart(bool),
    SetAutoUpdateSubs(bool),
    SetSubUpdateInterval(u32),
    AutoUpdateSubsTick,
    AutoUpdateSubsFinished(usize),
    UpdateGeoDatabases,
    GeoUpdateFinished(Result<String, String>),
    OpenExportBackupModal,
    ToggleExportIncludeSubs(bool),
    ConfirmExportBackup,
    ExportBackupPathPicked(Option<std::path::PathBuf>, bool),
    PickImportBackupFile,
    ImportBackupPathPicked(Option<std::path::PathBuf>),
    ConfirmImportBackup,
    OpenThirdPartyNotices,
    OpenResetSettingsModal,
    ToggleResetDeleteSubs(bool),
    ConfirmResetSettings,
    OpenUninstallModal,
    ConfirmUninstall,

    ToggleDiagnosticsExpanded,
    LoadDiagnosticsLogs,
    DiagnosticsLogsLoaded(DiagnosticsLogs),
    SelectLogKind(LogKind),
    CopyDiagnosticsReport,
    OpenDataDir,
    OpenZashboard,
    ResetNetwork,
    CloseModal,
    DismissNotice,
    AutoDismissNotice(u64),
    CopyText(String, String),
    CheckForUpdates(bool),
    UpdateCheckFinished(bool, Result<Option<UpdateInfo>, String>),
    InstallAvailableUpdate,
    InstallUpdateFinished(Result<(), String>),
    DismissUpdateBanner,
    ForceExit,
}

pub fn format_speed(bps: u64) -> String {
    if bps < 1024 {
        format!("{bps} Б/с")
    } else if bps < 1024 * 1024 {
        format!("{:.0} КБ/с", bps as f64 / 1024.0)
    } else {
        format!("{:.1} МБ/с", bps as f64 / (1024.0 * 1024.0))
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.1} ТБ", b / TB)
    } else if b >= GB {
        format!("{:.1} ГБ", b / GB)
    } else if b >= MB {
        format!("{:.0} МБ", b / MB)
    } else if b >= KB {
        format!("{:.0} КБ", b / KB)
    } else {
        format!("{bytes} Б")
    }
}

pub fn format_expire_short(ts: u64) -> String {
    // Civil date conversion (Howard Hinnant algorithm) without extra crate dependency
    let days = (ts / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if m <= 2 { y + 1 } else { y };
    format!("{d:02}.{m:02}.{yr}")
}

pub fn icon_handle_map_insert(
    map: &mut HashMap<String, image::Handle>,
    raw_map: HashMap<String, Option<Vec<u8>>>,
) {
    for (k, v) in raw_map {
        if let Some(rgba) = v {
            map.insert(k.to_ascii_lowercase(), image::Handle::from_rgba(24, 24, rgba));
        }
    }
}
