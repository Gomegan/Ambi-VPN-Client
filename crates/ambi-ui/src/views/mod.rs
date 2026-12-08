pub mod apps;
pub mod connect;
pub mod modals;
pub mod servers;
pub mod settings;
pub mod sidebar;

use crate::controller::AppSnapshot;
use crate::state::{AppsSubTab, DomainCategory, LogKind, Message, ServerFilter, ServerSort, Tab};
use crate::theme::{badge_neutral_style, badge_ok_style, badge_warn_style, font_semibold};
use iced::widget::{container, text};
use iced::{Element, Theme};

pub struct UiViewCtx<'a> {
    pub tab: Tab,
    pub apps_subtab: AppsSubTab,
    pub domain_category: DomainCategory,
    pub domain_input: &'a str,
    pub server_search: &'a str,
    pub server_filter: ServerFilter,
    pub server_sort: ServerSort,
    pub subs_expanded: bool,
    pub diagnostics_expanded: bool,
    pub log_kind: LogKind,
    pub dns_input: &'a str,
    pub hwid_input: &'a str,
    pub modal: Option<&'a crate::state::Modal>,
    pub icon_handles: &'a std::collections::HashMap<String, iced::widget::image::Handle>,
    pub diagnostics_logs: &'a crate::controller::DiagnosticsLogs,
    pub available_update: Option<&'a rf_vpn_core::updater::UpdateInfo>,
    pub update_checking: bool,
    pub update_installing: bool,
    pub snap: &'a AppSnapshot,
}

#[derive(Debug, Clone, Copy)]
pub enum BadgeTone {
    Ok,
    Neutral,
    Warn,
}

pub fn node_scan<'a>(
    snap: &'a AppSnapshot,
    node: &rf_vpn_core::models::NodePublicView,
) -> Option<&'a rf_vpn_core::models::NodeScanMetrics> {
    snap.scan
        .results
        .get(&node.tag)
        .or_else(|| snap.scan.results.get(&node.key))
}

pub fn is_gemini_ok(metrics: Option<&rf_vpn_core::models::NodeScanMetrics>) -> bool {
    metrics
        .and_then(|m| m.gemini_status.as_deref())
        .map(|s| s.starts_with("ОК") || s.starts_with("OK"))
        .unwrap_or(false)
}

pub fn gemini_badge_label(metrics: Option<&rf_vpn_core::models::NodeScanMetrics>) -> Option<String> {
    let status = metrics?.gemini_status.as_deref()?;
    if !(status.starts_with("ОК") || status.starts_with("OK")) {
        return None;
    }
    if let (Some(a), Some(b)) = (status.find('('), status.find(')')) {
        if b > a + 1 {
            return Some(format!("Gemini · {}", &status[a + 1..b]));
        }
    }
    Some("Gemini".to_string())
}

pub fn badge<'a>(label: String, tone: BadgeTone) -> Element<'a, Message, Theme> {
    let style_fn = match tone {
        BadgeTone::Ok => badge_ok_style,
        BadgeTone::Neutral => badge_neutral_style,
        BadgeTone::Warn => badge_warn_style,
    };
    container(
        text(label)
            .size(11.5)
            .font(font_semibold())
            .wrapping(text::Wrapping::None),
    )
    .padding([3, 7])
    .style(style_fn)
    .into()
}
