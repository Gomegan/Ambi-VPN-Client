use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum AppMode {
    Proxy,
    Tun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum TunStack {
    Gvisor,
    Mixed,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum RoutePolicy {
    VariantA,
    VariantB,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrafficScenario {
    #[default]
    Normal,
    Bypass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionPriority {
    #[default]
    Primary,
    Reserve,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubscriptionQuota {
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub total_bytes: u64,
    pub expire_at: Option<u64>,
    pub fetched_at: u64,
}

impl SubscriptionQuota {
    pub fn used_bytes(&self) -> u64 {
        self.upload_bytes.saturating_add(self.download_bytes)
    }

    pub fn is_unlimited(&self) -> bool {
        self.total_bytes == 0
    }

    pub fn remaining_bytes_opt(&self) -> Option<u64> {
        if self.total_bytes == 0 {
            None
        } else {
            Some(self.total_bytes.saturating_sub(self.used_bytes()))
        }
    }

    pub fn remaining_bytes(&self) -> u64 {
        self.remaining_bytes_opt().unwrap_or(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    Eu,
    AiUs,
    Bypass,
    Voice,
    Other,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoleOverride {
    Auto,
    Eu,
    AiUs,
    Bypass,
    Voice,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppMatchKind {
    ProcessName,
    ProcessPathRegex,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRuleEntry {
    pub id: String,
    pub label: String,
    pub kind: AppMatchKind,
    pub pattern: String,
    pub enabled: bool,
}

fn default_ua_profile() -> String {
    "happ".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionEntry {
    pub id: String,
    pub name: String,
    pub source_type: String, // "url" or "raw"
    pub url: Option<String>,
    pub raw_content: String,
    pub node_count: usize,
    pub updated_at: Option<u64>,
    pub last_via: String,
    pub last_error: Option<String>,
    #[serde(default = "default_ua_profile")]
    pub ua_profile: String,
    #[serde(default)]
    pub custom_ua: String,
    #[serde(default)]
    pub priority: SubscriptionPriority,
    #[serde(default)]
    pub priority_manual: bool,
    #[serde(default)]
    pub userinfo: Option<SubscriptionQuota>,
    #[serde(default)]
    pub update_interval_hours: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NodeBackend {
    SingBox(serde_json::Value),
    XrayJson { outbound: serde_json::Value },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub key: String,
    pub tag: String,
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub country_name_ru: String,
    #[serde(default)]
    pub subscription_id: String,
    #[serde(default)]
    pub subscription_name: String,
    #[serde(default)]
    pub is_reserve: bool,
    pub server: String,
    pub port: u16,
    pub auto_role: NodeRole,
    pub role: NodeRole,
    pub protocol: String,
    pub needs_xray_bridge: bool,
    #[serde(default)]
    pub bridge_reason: Option<String>,
    #[serde(default)]
    pub insecure_tls: bool,
    pub backend: NodeBackend,
    /// Original Xray outbound JSON retained when a profile converted cleanly to native `sing-box`
    /// so `sing-box` + watchdog can provide live per-node `native <-> bridge` fallback without restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_xray_outbound: Option<serde_json::Value>,
}

impl Node {
    /// Returns true for specialty-purpose relays (TikTok, YouTube no-ads / ad-free)
    /// that often use geo-restricted exit IPs (e.g., Albania for ad-free YouTube) or
    /// app-specific routing and therefore should not be auto-selected in general pools
    /// (`auto-eu`, `auto-ai`, `auto-udp`) or Phase-2 primary speed ranking while normal
    /// nodes exist. They remain available for manual selection and as a fallback when no
    /// regular nodes are present.
    pub fn is_specialty_auto_excluded(&self) -> bool {
        fn has_specialty_marker(raw: &str) -> bool {
            let low = raw.to_lowercase();
            low.contains("tiktok")
                || low.contains("тикток")
                || low.contains("youtube")
                || low.contains("без рекламы")
                || low.contains("bez-reklamy")
                || low.contains("bez_reklamy")
                || low.contains("bez reklamy")
                || low.contains("no-ads")
                || low.contains("no_ads")
                || low.contains("no ads")
                || low.contains("noads")
                || low.contains("ad-free")
                || low.contains("ad_free")
                || low.contains("adfree")
                || low.contains("антиреклам")
        }

        has_specialty_marker(&self.name)
            || has_specialty_marker(&self.display_name)
            || has_specialty_marker(&self.tag)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodePublicView {
    pub id: String,
    pub key: String,
    pub tag: String,
    pub raw_name: String,
    pub display_name: String,
    pub country_code: String,
    pub country_name_ru: String,
    pub subscription_id: String,
    pub subscription_name: String,
    pub is_reserve: bool,
    pub server: String,
    pub port: u16,
    pub auto_role: NodeRole,
    pub role: NodeRole,
    pub override_role: RoleOverride,
    pub protocol: String,
    pub needs_xray_bridge: bool,
    #[serde(default)]
    pub bridge_reason: Option<String>,
    #[serde(default)]
    pub insecure_tls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrayBridgeRoute {
    pub node_id: String,
    pub outbound_tag: String,
    pub username: String,
    pub password: String,
    pub port: u16,
    /// True when this route serves as the Xray fallback backend for a dual-capable native node.
    #[serde(default)]
    pub is_fallback: bool,
    /// True when this route is a test-only fragmented variant (`<tag>-frag`) for Phase 1 auto-detect.
    #[serde(default)]
    pub is_frag_variant: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalProxyAuth {
    pub port: u16,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlInfo {
    pub pid: u32,
    pub port: u16,
    pub token: String,
    pub mixed_port: u16,
    #[serde(default)]
    pub local_proxy_user: String,
    #[serde(default)]
    pub local_proxy_password: String,
    #[serde(default)]
    pub sysproxy_port: Option<u16>,
    pub test_socks_port: u16,
    pub test_socks_password: String,
    #[serde(default)]
    pub telemetry_socks_port: u16,
    #[serde(default)]
    pub telemetry_socks_user: String,
    #[serde(default)]
    pub telemetry_socks_password: String,
    pub clash_port: u16,
    pub clash_secret: String,
    pub mode: AppMode,
    #[serde(default)]
    pub local_proxy_only: bool,
    pub route_policy: RoutePolicy,
    #[serde(default)]
    pub stack: Option<TunStack>,
    #[serde(default)]
    pub tun_mtu: Option<u16>,
    #[serde(default)]
    pub force_tls_fragment: Option<bool>,
    #[serde(default)]
    pub allow_insecure_tls: Option<bool>,
    #[serde(default)]
    pub role_overrides_hash: Option<String>,
    #[serde(default)]
    pub direct_dns: Option<String>,
    pub elevated: bool,
    pub has_xray_bridge: bool,
    pub system_proxy_applied: bool,
    #[serde(default)]
    pub active_node_tags: Vec<String>,
    #[serde(default)]
    pub app_rules_hash: Option<String>,
    #[serde(default)]
    pub managed_by_service: bool,
    #[serde(default)]
    pub scan_only: bool,
}

impl ControlInfo {
    /// Computes a deterministic hash of user node role overrides for `tunnel_settings_dirty` checks.
    pub fn compute_role_overrides_hash(overrides: &HashMap<String, RoleOverride>) -> String {
        use sha2::{Digest, Sha256};
        let mut pairs: Vec<(&String, &RoleOverride)> = overrides.iter().collect();
        pairs.sort_by(|a, b| a.0.cmp(b.0));
        let mut h = Sha256::new();
        for (k, v) in pairs {
            h.update(k.as_bytes());
            h.update(b"=");
            h.update(format!("{v:?}").as_bytes());
            h.update(b"\n");
        }
        let digest = h.finalize();
        digest.iter().take(12).map(|b| format!("{b:02x}")).collect()
    }

    /// Returns the authenticated local mixed proxy endpoint for internal Rust/Android HTTP callers.
    pub fn local_proxy_auth(&self) -> Option<LocalProxyAuth> {
        if self.mixed_port > 0
            && !self.local_proxy_user.is_empty()
            && !self.local_proxy_password.is_empty()
        {
            Some(LocalProxyAuth {
                port: self.mixed_port,
                username: self.local_proxy_user.clone(),
                password: self.local_proxy_password.clone(),
            })
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhysicalNicInfo {
    pub interface_index: u32,
    pub alias: String,
    pub description: String,
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub has_ipv6: bool,
}

fn default_true() -> bool {
    true
}

fn default_sub_update_interval_hours() -> u32 {
    24
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppState {
    pub mode: AppMode,
    #[serde(default)]
    pub local_proxy_only: bool,
    pub stack: TunStack,
    pub route_policy: RoutePolicy,
    pub direct_dns: String,
    #[serde(default)]
    pub device_hwid: String,
    #[serde(default)]
    pub local_proxy_user: String,
    #[serde(default)]
    pub local_proxy_password: String,
    #[serde(default)]
    pub gemini_domains_migrated_v1: bool,
    #[serde(default)]
    pub us_cleaned_2ip_v1: bool,
    #[serde(default)]
    pub google_ai_migrated_v1: bool,
    #[serde(default)]
    pub mobile_ai_domains_migrated_v1: bool,
    #[serde(default)]
    pub mixed_sub_reserve_fixed_v1: bool,
    #[serde(default)]
    pub google_cdn_ai_migrated_v1: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default)]
    pub auto_connect_on_launch: bool,
    #[serde(default)]
    pub allow_insecure_tls: bool,
    #[serde(default)]
    pub force_tls_fragment: bool,
    #[serde(default)]
    pub tun_mtu: Option<u16>,
    #[serde(default = "default_true")]
    pub auto_update_subscriptions: bool,
    #[serde(default = "default_sub_update_interval_hours")]
    pub sub_update_interval_hours: u32,
    #[serde(default)]
    pub active_scenario: TrafficScenario,
    #[serde(default)]
    pub selected_main_tag: Option<String>,
    #[serde(default)]
    pub selected_bypass_tag: Option<String>,
    #[serde(default)]
    pub selected_ai_tag: Option<String>,
    pub subscriptions: Vec<SubscriptionEntry>,
    pub role_overrides: HashMap<String, RoleOverride>,
    pub variant_a_apps: Vec<AppRuleEntry>,
    pub variant_b_excluded_apps: Vec<AppRuleEntry>,
    #[serde(default)]
    pub android_selected_packages: Vec<String>,
    #[serde(default)]
    pub android_excluded_packages: Vec<String>,
    /// Internal runtime guard set when `load_state` encountered a non-NotFound I/O error.
    /// Prevents subsequent `save_state` calls from silently clobbering `state.json` with defaults.
    #[serde(skip)]
    pub transient_load_error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeScanMetrics {
    pub tag: String,
    #[serde(default)]
    pub key: String,
    pub name: String,
    pub status_text: String,
    pub ttfb_ms: Option<u64>,
    pub probe_bytes: usize,
    pub anti_tspu_ok: Option<bool>,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub gemini_status: Option<String>,
    pub openai_status: Option<String>,
    pub phase2_mbps: Option<f64>,
    #[serde(default)]
    pub measured_via_bridge: Option<bool>,
    #[serde(default)]
    pub udp_ok: Option<bool>,
    #[serde(default)]
    pub udp_rtt_ms: Option<u64>,
    #[serde(default)]
    pub udp_jitter_ms: Option<u64>,
    #[serde(default)]
    pub udp_loss_pct: Option<u8>,
    #[serde(default)]
    pub needs_fragment: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSnapshot {
    pub running: bool,
    pub phase: String,
    pub message: String,
    pub completed: usize,
    pub total: usize,
    pub results: HashMap<String, NodeScanMetrics>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserializes_legacy_state_json_without_hwid_or_ua_fields() {
        let legacy = r#"{
          "mode": "tun",
          "stack": "gvisor",
          "route_policy": "variant_a",
          "direct_dns": "77.88.8.8",
          "subscriptions": [{
            "id": "sub-1",
            "name": "Legacy",
            "source_type": "url",
            "url": "https://example.invalid/sub",
            "raw_content": "",
            "node_count": 0,
            "updated_at": null,
            "last_via": "direct",
            "last_error": null
          }],
          "role_overrides": {},
          "variant_a_apps": [],
          "variant_b_excluded_apps": []
        }"#;
        let st: AppState = serde_json::from_str(legacy).expect("legacy AppState must parse");
        assert_eq!(st.device_hwid, "");
        assert!(st.minimize_to_tray);
        assert!(st.auto_update_subscriptions);
        assert_eq!(st.sub_update_interval_hours, 24);
        assert_eq!(st.active_scenario, TrafficScenario::Normal);
        assert_eq!(st.subscriptions[0].ua_profile, "happ");
        assert_eq!(st.subscriptions[0].custom_ua, "");
        assert_eq!(st.subscriptions[0].priority, SubscriptionPriority::Primary);
        assert!(!st.subscriptions[0].priority_manual);
        assert!(st.subscriptions[0].userinfo.is_none());
        assert!(st.subscriptions[0].update_interval_hours.is_none());
    }
}
