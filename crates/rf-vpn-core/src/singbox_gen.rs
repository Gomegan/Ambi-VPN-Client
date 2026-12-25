use crate::models::{
    AppMatchKind, AppMode, AppRuleEntry, AppState, Node, NodeBackend, NodeRole, NodeScanMetrics,
    RoutePolicy, TrafficScenario, TunStack, XrayBridgeRoute,
};
use crate::paths::Paths;
use crate::store::{load_scan_cache, load_scan_cache_at};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, TcpListener};
use std::path::Path;

pub const DEFAULT_MIXED_INBOUND_PORT: u16 = 17808;
pub const DEFAULT_TEST_SOCKS_PORT: u16 = 17899;
pub const DEFAULT_CLASH_API_PORT: u16 = 19097;

const OPTIONAL_RU_GEOSITE_TAGS: &[&str] = &[
    "geosite-category-gov-ru",
    "geosite-category-bank-ru",
    "geosite-category-ecommerce-ru",
    "geosite-category-education-ru",
    "geosite-category-media-ru",
];

const RU_DIRECT_DOMAIN_SUFFIXES: &[&str] = &[
    ".ru",
    ".su",
    ".xn--p1ai",
    ".xn--p1acf",
    ".xn--80asehdb",
    ".xn--80aswg",
    ".moscow",
    ".tatar",
    "dnevnik.ru",
    "userapi.com",
    "vk.com",
    "vk.me",
    "vk.cc",
    "vkuser.net",
    "vk-cdn.net",
    "mycdn.me",
    "yastatic.net",
    "yandex.net",
    "yandex.com",
    "imgsmail.ru",
    "avito.st",
    "wbstatic.net",
    "wbbasket.ru",
    "ozonusercontent.com",
    "2gis.com",
    "tildacdn.com",
    "tilda.ws",
    "ngenix.net",
    "ddos-guard.net",
    "qrator.net",
    "ivi.tv",
    "okko.tv",
    "premier.one",
    "more.tv",
    "boosty.to",
    "sberbank.com",
    "tinkoff.com",
    "alfabank.com",
    "vtb.com",
    "habr.com",
    "championat.com",
    "lenta.com",
    "dodopizza.com",
    "pobeda.aero",
    "gismeteo.net",
];

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct RuntimePorts {
    pub mixed_port: u16,
    #[serde(default)]
    pub sysproxy_port: Option<u16>,
    pub test_socks_port: u16,
    #[serde(default)]
    pub telemetry_socks_port: u16,
    pub clash_port: u16,
    pub xray_bridge_port: u16,
}

fn pick_free_port(preferred: u16, held: &mut Vec<TcpListener>) -> Result<u16, String> {
    if preferred > 0 {
        if let Ok(l) = TcpListener::bind(("127.0.0.1", preferred)) {
            let port = l.local_addr().map_err(|e| format!("{e}"))?.port();
            held.push(l);
            return Ok(port);
        }
    }
    let l = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Не удалось выделить свободный локальный порт: {e}"))?;
    let port = l.local_addr().map_err(|e| format!("{e}"))?.port();
    held.push(l);
    Ok(port)
}

/// Allocates non-overlapping loopback TCP ports for sing-box and Xray bridge.
/// When `need_sysproxy` is `true` (Desktop Windows System Proxy mode), allocates a separate
/// unauthenticated loopback port for WinINET while keeping `mixed-in` authenticated.
pub fn allocate_runtime_ports_with_sysproxy(need_sysproxy: bool) -> Result<RuntimePorts, String> {
    let mut held = Vec::with_capacity(6);
    let mixed_port = pick_free_port(DEFAULT_MIXED_INBOUND_PORT, &mut held)?;
    let sysproxy_port = if need_sysproxy {
        Some(pick_free_port(0, &mut held)?)
    } else {
        None
    };
    let test_socks_port = pick_free_port(DEFAULT_TEST_SOCKS_PORT, &mut held)?;
    let telemetry_socks_port = pick_free_port(0, &mut held)?;
    let clash_port = pick_free_port(DEFAULT_CLASH_API_PORT, &mut held)?;
    let xray_bridge_port = pick_free_port(crate::xray_gen::DEFAULT_XRAY_BRIDGE_PORT, &mut held)?;
    drop(held);
    Ok(RuntimePorts {
        mixed_port,
        sysproxy_port,
        test_socks_port,
        telemetry_socks_port,
        clash_port,
        xray_bridge_port,
    })
}

/// Allocates five non-overlapping loopback TCP ports for sing-box and Xray bridge.
pub fn allocate_runtime_ports() -> Result<RuntimePorts, String> {
    allocate_runtime_ports_with_sysproxy(false)
}

pub fn random_hex(len_bytes: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..len_bytes)
        .map(|_| format!("{:02x}", rng.gen::<u8>()))
        .collect()
}

pub fn load_or_create_clash_secret(runtime_dir: &Path) -> Result<String, String> {
    let secret_path = runtime_dir.join("clash-secret.txt");
    if let Ok(existing) = fs::read_to_string(&secret_path) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() && trimmed.len() >= 16 {
            return Ok(trimmed.to_string());
        }
    }
    let secret = random_hex(16);
    fs::write(&secret_path, secret.as_bytes())
        .map_err(|e| format!("Не удалось сохранить clash-secret.txt: {e}"))?;
    Ok(secret)
}

pub struct GeneratedSingBox {
    pub config: Value,
    pub clash_secret: String,
    pub local_proxy_user: String,
    pub local_proxy_password: String,
    pub test_socks_password: String,
    pub telemetry_socks_user: String,
    pub telemetry_socks_password: String,
    pub all_tags: Vec<String>,
}

fn build_tun_app_matcher(entries: &[AppRuleEntry], invert: bool) -> Option<Value> {
    let mut names: Vec<String> = Vec::new();
    let mut regexes: Vec<String> = Vec::new();

    for e in entries {
        if !e.enabled || e.pattern.trim().is_empty() {
            continue;
        }
        match e.kind {
            AppMatchKind::ProcessName => names.push(e.pattern.trim().to_string()),
            AppMatchKind::ProcessPathRegex => regexes.push(e.pattern.trim().to_string()),
        }
    }

    let mut subrules = Vec::new();
    if !names.is_empty() {
        subrules.push(json!({ "process_name": names }));
    }
    if !regexes.is_empty() {
        subrules.push(json!({ "process_path_regex": regexes }));
    }

    if subrules.is_empty() {
        return None;
    }

    let app_filter = json!({
        "type": "logical",
        "mode": "or",
        "invert": invert,
        "rules": subrules
    });

    // Scope strictly to `tun-in` so subscription downloads via `mixed-in` (127.0.0.1:mixed_port)
    // from rf-vpn.exe are NEVER bypassed to `direct` by Variant A's `invert: true` rule!
    Some(json!({
        "type": "logical",
        "mode": "and",
        "rules": [
            { "inbound": ["tun-in"] },
            app_filter
        ]
    }))
}

fn push_unique_with_set(list: &mut Vec<String>, seen: &mut HashSet<String>, item: String) {
    if seen.insert(item.clone()) {
        list.push(item);
    }
}

fn lookup_node_metric<'a>(
    cache: &'a HashMap<String, NodeScanMetrics>,
    node: &Node,
) -> Option<&'a NodeScanMetrics> {
    if let Some(m) = cache.get(&node.key) {
        return Some(m);
    }
    let legacy = format!("{}:{}:{}", node.server, node.port, node.name);
    if legacy != node.key {
        cache.get(&legacy)
    } else {
        None
    }
}

const TOP5_SPEED_POOL_SIZE: usize = 5;
// Penalize Xray-bridge nodes slightly so direct sing-box outbounds win on comparable metrics (more stable UDP).
const XRAY_BRIDGE_SCORE_FACTOR: f64 = 0.85;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectorPlan {
    pub auto_mode_active: bool,
    pub ai_auto_mode_active: bool,
    pub best_eu_tag: Option<String>,
    pub best_ai_tag: Option<String>,
    pub has_auto_eu: bool,
    pub has_auto_ai: bool,
    pub has_auto_udp: bool,
    pub has_auto_bypass: bool,
    pub auto_eu_tags: Vec<String>,
    pub normal_eu_tags: Vec<String>,
    pub auto_ai_tags: Vec<String>,
    pub auto_udp_tags: Vec<String>,
    pub auto_bypass_tags: Vec<String>,
    pub eu_target: String,
    pub ai_target: String,
    pub voice_target: String,
    pub udp_target: String,
    pub eu_outbounds: Vec<String>,
    pub ai_outbounds: Vec<String>,
    pub voice_outbounds: Vec<String>,
    pub udp_outbounds: Vec<String>,
}

pub fn is_gemini_ok_status(status: Option<&str>) -> bool {
    status.is_some_and(|s| s.starts_with("ОК") || s.starts_with("OK"))
}

pub fn is_gemini_geoblocked_status(status: Option<&str>) -> bool {
    status.is_some_and(|s| s.starts_with("Геоблок") || s.starts_with("Нет доступа"))
}

fn is_xhttp_node(node: &Node) -> bool {
    if node.bridge_reason.as_deref().is_some_and(|r| {
        let low = r.to_ascii_lowercase();
        low.contains("xhttp") || low.contains("splithttp")
    }) {
        return true;
    }
    match &node.backend {
        NodeBackend::XrayJson { outbound } => outbound
            .get("streamSettings")
            .and_then(|s| s.get("network"))
            .and_then(|n| n.as_str())
            .is_some_and(|n| matches!(n.to_ascii_lowercase().as_str(), "xhttp" | "splithttp")),
        NodeBackend::SingBox(v) => v
            .get("transport")
            .and_then(|t| t.get("type"))
            .and_then(|n| n.as_str())
            .is_some_and(|n| matches!(n.to_ascii_lowercase().as_str(), "xhttp" | "splithttp")),
    }
}

pub fn is_openai_ok_status(status: Option<&str>) -> bool {
    status.is_some_and(|s| s.starts_with("ОК") || s.starts_with("OK"))
}

#[derive(Clone, Copy)]
struct ScoredCandidate<'a> {
    tag: &'a str,
    ttfb_ms: u64,
    mbps: f64,
    needs_xray_bridge: bool,
    score: f64,
}

/// Ranks the Top-5 lowest-latency candidate nodes that completed a Phase 2 speed test
/// (`anti_tspu_ok == Some(true)` and positive finite `phase2_mbps`) by balanced latency + speed,
/// giving a small preference factor (`XRAY_BRIDGE_SCORE_FACTOR = 0.85`) to direct sing-box nodes
/// over Xray-bridge transports when metrics are comparable.
/// Returns ordered node tags, best first, or empty when no speed-tested candidates exist yet.
pub fn select_best_top5_tags(
    nodes: &[Node],
    candidates: &[String],
    scan_cache: &HashMap<String, NodeScanMetrics>,
) -> Vec<String> {
    let node_by_tag: HashMap<&str, &Node> = nodes
        .iter()
        .map(|n| (n.tag.as_str(), n))
        .collect();

    let mut top5: Vec<ScoredCandidate<'_>> = candidates
        .iter()
        .filter_map(|tag| {
            let node = node_by_tag.get(tag.as_str()).copied()?;
            let metrics = lookup_node_metric(scan_cache, node)?;
            // Never mix Xray-bridge and native sing-box measurements across path changes.
            if metrics.measured_via_bridge != Some(node.needs_xray_bridge) {
                return None;
            }
            if metrics.anti_tspu_ok != Some(true) {
                return None;
            }
            let ttfb_ms = metrics.ttfb_ms?;
            let mbps = metrics.phase2_mbps?;
            if !mbps.is_finite() || mbps <= 0.0 {
                return None;
            }
            Some(ScoredCandidate {
                tag: tag.as_str(),
                ttfb_ms,
                mbps,
                needs_xray_bridge: node.needs_xray_bridge,
                score: 0.0,
            })
        })
        .collect();

    if top5.is_empty() {
        return Vec::new();
    }

    // Take up to the 5 fastest-responding nodes by latency (matching Phase 2 Top-5).
    top5.sort_by(|a, b| {
        a.ttfb_ms
            .cmp(&b.ttfb_ms)
            .then_with(|| a.needs_xray_bridge.cmp(&b.needs_xray_bridge))
            .then_with(|| b.mbps.total_cmp(&a.mbps))
    });
    top5.truncate(TOP5_SPEED_POOL_SIZE);

    let min_ttfb = top5.iter().map(|c| c.ttfb_ms).min().unwrap_or(1).max(1) as f64;
    let max_mbps = top5.iter().map(|c| c.mbps).fold(0.0_f64, f64::max);
    if max_mbps <= 0.0 || !max_mbps.is_finite() {
        return Vec::new();
    }

    for c in &mut top5 {
        let latency_ratio = (min_ttfb / (c.ttfb_ms.max(1) as f64)).clamp(0.0, 1.0);
        let speed_ratio = (c.mbps / max_mbps).clamp(0.0, 1.0);
        let base_score = latency_ratio.powf(0.45) * speed_ratio.powf(0.55);
        c.score = if c.needs_xray_bridge {
            base_score * XRAY_BRIDGE_SCORE_FACTOR
        } else {
            base_score
        };
    }

    top5.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.needs_xray_bridge.cmp(&b.needs_xray_bridge))
            .then_with(|| a.ttfb_ms.cmp(&b.ttfb_ms))
            .then_with(|| b.mbps.total_cmp(&a.mbps))
    });

    top5.into_iter().map(|c| c.tag.to_string()).collect()
}

pub fn select_best_top5_eu_tags(
    nodes: &[Node],
    eu_candidates: &[String],
    scan_cache: &HashMap<String, NodeScanMetrics>,
) -> Vec<String> {
    select_best_top5_tags(nodes, eu_candidates, scan_cache)
}

fn sort_tags_by_latency(
    nodes: &[Node],
    candidates: &[String],
    scan_cache: Option<&HashMap<String, NodeScanMetrics>>,
) -> Vec<String> {
    let Some(cache) = scan_cache else {
        return candidates.to_vec();
    };
    let node_by_tag: HashMap<&str, &Node> = nodes
        .iter()
        .map(|n| (n.tag.as_str(), n))
        .collect();
    let mut ordered: Vec<(u8, u64, bool, usize, String)> = candidates
        .iter()
        .enumerate()
        .map(|(idx, tag)| {
            let (alive_rank, ttfb, needs_xray) = node_by_tag
                .get(tag.as_str())
                .copied()
                .map(|node| {
                    let metric = lookup_node_metric(cache, node)
                        .filter(|m| m.measured_via_bridge == Some(node.needs_xray_bridge));
                    let rank = match metric.and_then(|m| m.anti_tspu_ok) {
                        Some(true) => 0u8,
                        None => 1u8,
                        Some(false) => 2u8,
                    };
                    let raw = metric.and_then(|m| m.ttfb_ms).unwrap_or(u64::MAX);
                    let eff = if node.needs_xray_bridge && raw != u64::MAX {
                        ((raw as f64) / XRAY_BRIDGE_SCORE_FACTOR).round() as u64
                    } else {
                        raw
                    };
                    (rank, eff, node.needs_xray_bridge)
                })
                .unwrap_or((1, u64::MAX, false));
            (alive_rank, ttfb, needs_xray, idx, tag.clone())
        })
        .collect();
    ordered.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    ordered.into_iter().map(|(_, _, _, _, tag)| tag).collect()
}

/// Computes `proxy-eu`, `proxy-ai`, `proxy-voice` outbound lists and targets identically
/// for both initial `sing-box.json` generation and live Clash API switching.
/// Reserve/limited nodes are NEVER placed into `auto-eu` or `auto-bypass` urltest groups.
pub fn build_selector_plan(nodes: &[Node], state: &AppState) -> Result<SelectorPlan, String> {
    build_selector_plan_with_cache(nodes, state, None)
}

pub fn build_selector_plan_for_paths(
    paths: &Paths,
    nodes: &[Node],
    state: &AppState,
) -> Result<SelectorPlan, String> {
    let scan_cache = load_scan_cache(paths);
    build_selector_plan_with_cache(nodes, state, Some(&scan_cache))
}

pub fn build_selector_plan_with_cache(
    nodes: &[Node],
    state: &AppState,
    scan_cache: Option<&HashMap<String, NodeScanMetrics>>,
) -> Result<SelectorPlan, String> {
    let mut all_active_tags: Vec<String> = Vec::new();
    let mut non_bypass_active_tags: Vec<String> = Vec::new();
    let mut primary_non_bypass_tags: Vec<String> = Vec::new();
    let mut primary_regular_non_specialty_tags: Vec<String> = Vec::new();
    let mut eu_urltest_tags: Vec<String> = Vec::new();
    let mut bypass_urltest_tags: Vec<String> = Vec::new();
    let mut all_bypass_tags: Vec<String> = Vec::new();
    let mut primary_ai_tags: Vec<String> = Vec::new();
    let mut all_ai_tags: Vec<String> = Vec::new();
    let mut primary_voice_tags: Vec<String> = Vec::new();
    let mut all_voice_tags: Vec<String> = Vec::new();

    let node_by_tag: HashMap<&str, &Node> = nodes
        .iter()
        .map(|n| (n.tag.as_str(), n))
        .collect();

    for node in nodes {
        if node.role == NodeRole::Direct {
            continue;
        }
        let sb_tag = node.tag.clone();
        let is_specialty = node.is_specialty_auto_excluded();
        all_active_tags.push(sb_tag.clone());
        if node.role != NodeRole::Bypass {
            non_bypass_active_tags.push(sb_tag.clone());
            if !node.is_reserve {
                primary_non_bypass_tags.push(sb_tag.clone());
                if !is_specialty {
                    primary_regular_non_specialty_tags.push(sb_tag.clone());
                }
            }
        }

        match node.role {
            NodeRole::Eu => {
                if !is_specialty && !node.is_reserve {
                    eu_urltest_tags.push(sb_tag);
                }
            }
            NodeRole::Bypass => {
                all_bypass_tags.push(sb_tag.clone());
                if !node.is_reserve {
                    bypass_urltest_tags.push(sb_tag);
                }
            }
            NodeRole::AiUs => {
                all_ai_tags.push(sb_tag.clone());
                if !node.is_reserve {
                    primary_ai_tags.push(sb_tag);
                }
            }
            NodeRole::Voice => {
                all_voice_tags.push(sb_tag.clone());
                if !node.is_reserve {
                    primary_voice_tags.push(sb_tag);
                }
            }
            NodeRole::Other | NodeRole::Direct => {}
        }
    }

    if all_active_tags.is_empty() {
        return Err("Нет ни одного активного прокси-узла (все узлы помечены как Direct)".to_string());
    }

    let is_tag_specialty = |tag: &str| {
        node_by_tag
            .get(tag)
            .is_some_and(|n| n.is_specialty_auto_excluded())
    };

    if eu_urltest_tags.is_empty() {
        eu_urltest_tags = primary_non_bypass_tags
            .iter()
            .filter(|t| !is_tag_specialty(t))
            .cloned()
            .collect();
        if eu_urltest_tags.is_empty() {
            eu_urltest_tags = primary_non_bypass_tags.clone();
        }
        if eu_urltest_tags.is_empty() {
            eu_urltest_tags = non_bypass_active_tags
                .iter()
                .filter(|t| !is_tag_specialty(t))
                .cloned()
                .collect();
        }
        if eu_urltest_tags.is_empty() {
            eu_urltest_tags = non_bypass_active_tags.clone();
        }
    }

    let has_auto_eu = !eu_urltest_tags.is_empty();
    let has_auto_bypass = !bypass_urltest_tags.is_empty();

    // When all non-bypass nodes are marked `is_reserve` (e.g., user only has limited/reserve
    // subscriptions), fall back to non-bypass reserve nodes for `auto-ai` just like `auto-eu`
    // does, while still strictly preserving Gemini-geoblock filtering.
    let ai_regular_pool: Vec<String> = if !primary_regular_non_specialty_tags.is_empty() {
        primary_regular_non_specialty_tags.clone()
    } else {
        let non_spec: Vec<String> = non_bypass_active_tags
            .iter()
            .filter(|t| !is_tag_specialty(t))
            .cloned()
            .collect();
        if !non_spec.is_empty() {
            non_spec
        } else {
            non_bypass_active_tags.clone()
        }
    };
    let effective_ai_explicit_tags: Vec<String> = if !primary_ai_tags.is_empty() {
        primary_ai_tags.clone()
    } else {
        all_ai_tags.clone()
    };

    let ai_urltest_tags: Vec<String> = if let Some(cache) = scan_cache {
        let node_metric = |tag: &str| {
            node_by_tag.get(tag).copied().and_then(|n| {
                lookup_node_metric(cache, n)
                    .filter(|m| m.measured_via_bridge == Some(n.needs_xray_bridge))
            })
        };
        let gemini_ok: Vec<String> = ai_regular_pool
            .iter()
            .filter(|tag| {
                node_metric(tag).is_some_and(|m| {
                    m.anti_tspu_ok == Some(true) && is_gemini_ok_status(m.gemini_status.as_deref())
                })
            })
            .cloned()
            .collect();
        if !gemini_ok.is_empty() {
            gemini_ok
        } else {
            // Never silently populate `auto-ai` with nodes confirmed Gemini-geoblocked (e.g. EU nodes
            // returning `Геоблок (RUS)` even when `api.openai.com` returns 401 OK).
            let explicit_ai_openai_ok: Vec<String> = effective_ai_explicit_tags
                .iter()
                .filter(|tag| {
                    node_metric(tag).is_some_and(|m| {
                        m.anti_tspu_ok == Some(true)
                            && is_openai_ok_status(m.openai_status.as_deref())
                            && !is_gemini_geoblocked_status(m.gemini_status.as_deref())
                    })
                })
                .cloned()
                .collect();
            if !explicit_ai_openai_ok.is_empty() {
                explicit_ai_openai_ok
            } else {
                let non_geoblocked_openai_ok: Vec<String> = ai_regular_pool
                    .iter()
                    .filter(|tag| {
                        node_metric(tag).is_some_and(|m| {
                            m.anti_tspu_ok == Some(true)
                                && is_openai_ok_status(m.openai_status.as_deref())
                                && !is_gemini_geoblocked_status(m.gemini_status.as_deref())
                        })
                    })
                    .cloned()
                    .collect();
                if !non_geoblocked_openai_ok.is_empty() {
                    non_geoblocked_openai_ok
                } else {
                    let alive_explicit_ai: Vec<String> = effective_ai_explicit_tags
                        .iter()
                        .filter(|tag| {
                            node_metric(tag).is_none_or(|m| {
                                m.anti_tspu_ok != Some(false)
                                    && !is_gemini_geoblocked_status(m.gemini_status.as_deref())
                            })
                        })
                        .cloned()
                        .collect();
                    if !alive_explicit_ai.is_empty() {
                        alive_explicit_ai
                    } else {
                        effective_ai_explicit_tags.clone()
                    }
                }
            }
        }
    } else {
        effective_ai_explicit_tags.clone()
    };
    let has_auto_ai = !ai_urltest_tags.is_empty();

    let mut eu_outbounds = Vec::new();
    let mut eu_seen = HashSet::new();
    if has_auto_eu {
        push_unique_with_set(&mut eu_outbounds, &mut eu_seen, "auto-eu".to_string());
    }
    if has_auto_bypass {
        push_unique_with_set(&mut eu_outbounds, &mut eu_seen, "auto-bypass".to_string());
    }
    for t in &eu_urltest_tags {
        push_unique_with_set(&mut eu_outbounds, &mut eu_seen, t.clone());
    }
    for t in &all_bypass_tags {
        push_unique_with_set(&mut eu_outbounds, &mut eu_seen, t.clone());
    }
    for t in &all_active_tags {
        push_unique_with_set(&mut eu_outbounds, &mut eu_seen, t.clone());
    }

    let mut ai_outbounds = Vec::new();
    let mut ai_seen = HashSet::new();
    if has_auto_ai {
        push_unique_with_set(&mut ai_outbounds, &mut ai_seen, "auto-ai".to_string());
    }
    if has_auto_bypass {
        push_unique_with_set(&mut ai_outbounds, &mut ai_seen, "auto-bypass".to_string());
    }
    for t in &ai_urltest_tags {
        push_unique_with_set(&mut ai_outbounds, &mut ai_seen, t.clone());
    }
    for t in &all_ai_tags {
        push_unique_with_set(&mut ai_outbounds, &mut ai_seen, t.clone());
    }
    push_unique_with_set(&mut ai_outbounds, &mut ai_seen, "proxy-eu".to_string());
    for t in &all_bypass_tags {
        push_unique_with_set(&mut ai_outbounds, &mut ai_seen, t.clone());
    }
    for t in &all_active_tags {
        push_unique_with_set(&mut ai_outbounds, &mut ai_seen, t.clone());
    }

    let mut voice_outbounds = Vec::new();
    let mut voice_seen = HashSet::new();
    if has_auto_bypass {
        push_unique_with_set(&mut voice_outbounds, &mut voice_seen, "auto-bypass".to_string());
    }
    for t in &all_voice_tags {
        push_unique_with_set(&mut voice_outbounds, &mut voice_seen, t.clone());
    }
    push_unique_with_set(&mut voice_outbounds, &mut voice_seen, "proxy-eu".to_string());
    for t in &all_bypass_tags {
        push_unique_with_set(&mut voice_outbounds, &mut voice_seen, t.clone());
    }
    for t in &all_active_tags {
        push_unique_with_set(&mut voice_outbounds, &mut voice_seen, t.clone());
    }

    let udp_base_pool = if !primary_regular_non_specialty_tags.is_empty() {
        &primary_regular_non_specialty_tags
    } else if !primary_non_bypass_tags.is_empty() {
        &primary_non_bypass_tags
    } else {
        &non_bypass_active_tags
    };
    let udp_protocol_bonus_ms = |n: &Node| -> u64 {
        if !n.needs_xray_bridge
            && matches!(
                n.protocol.as_str(),
                "hysteria2" | "hysteria" | "tuic" | "shadowsocks"
            )
        {
            20
        } else if !n.needs_xray_bridge {
            10
        } else {
            0
        }
    };
    let has_alive_udp = scan_cache.is_some_and(|cache| {
        udp_base_pool.iter().any(|tag| {
            node_by_tag
                .get(tag.as_str())
                .and_then(|n| {
                    lookup_node_metric(cache, n)
                        .filter(|m| m.measured_via_bridge == Some(n.needs_xray_bridge))
                })
                .is_some_and(|m| m.anti_tspu_ok == Some(true))
        })
    });
    let mut udp_untested_fallbacks: Vec<(u8, u8, usize, String)> = Vec::new();
    let mut udp_ranked: Vec<(bool, u8, u8, u64, u8, usize, String)> = udp_base_pool
        .iter()
        .enumerate()
        .filter_map(|(idx, tag)| {
            let node = node_by_tag.get(tag.as_str()).copied()?;
            let metric = scan_cache.and_then(|c| {
                lookup_node_metric(c, node)
                    .filter(|m| m.measured_via_bridge == Some(node.needs_xray_bridge))
            });
            let transport_rank = if !node.needs_xray_bridge {
                0u8
            } else if !is_xhttp_node(node) {
                1u8
            } else {
                2u8
            };
            let proto_bonus = udp_protocol_bonus_ms(node);
            let proto_tie_rank = 255u8.saturating_sub(proto_bonus.min(255) as u8);
            let alive_rank = match metric.and_then(|m| m.anti_tspu_ok) {
                Some(true) => 0u8,
                None => {
                    if has_alive_udp {
                        udp_untested_fallbacks.push((
                            transport_rank,
                            proto_tie_rank,
                            idx,
                            tag.clone(),
                        ));
                        return None;
                    }
                    1u8
                }
                Some(false) => {
                    if has_alive_udp {
                        return None;
                    }
                    2u8
                }
            };
            let loss_pct = metric.and_then(|m| m.udp_loss_pct).unwrap_or(0);
            let udp_broken_or_lossy =
                metric.and_then(|m| m.udp_ok) == Some(false) || loss_pct >= 3;
            let udp_health_rank = match metric.and_then(|m| m.udp_ok) {
                Some(true) if loss_pct < 3 => 0u8,
                None => alive_rank + 1,
                Some(true) => 3u8, // working UDP but >=3% packet loss
                Some(false) => 4u8,
            };
            let ttfb = metric.and_then(|m| m.ttfb_ms).unwrap_or(u64::MAX);
            let raw_score_ms = if metric.and_then(|m| m.udp_ok) == Some(true) {
                let rtt = metric.and_then(|m| m.udp_rtt_ms).unwrap_or(ttfb);
                let jitter = metric.and_then(|m| m.udp_jitter_ms).unwrap_or(0);
                rtt.saturating_add(jitter.saturating_mul(3))
                    .saturating_add((loss_pct as u64).saturating_mul(50))
            } else {
                ttfb
            };
            // Soft bonus for native UDP / native sing-box ONLY when there is zero measured packet loss
            // so a laggy or lossy Hysteria2 never outranks a clean, lower-latency VLESS/TUIC node.
            let effective_score_ms = if !udp_broken_or_lossy && loss_pct == 0 && raw_score_ms < u64::MAX {
                raw_score_ms.saturating_sub(proto_bonus)
            } else {
                raw_score_ms
            };
            Some((
                udp_broken_or_lossy,
                udp_health_rank,
                transport_rank,
                effective_score_ms,
                proto_tie_rank,
                idx,
                tag.clone(),
            ))
        })
        .collect();
    udp_ranked.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.4.cmp(&b.4))
            .then_with(|| a.5.cmp(&b.5))
    });
    // Exclude Xray-bridge / XHTTP nodes from `auto-udp` when healthy native UDP nodes exist so
    // HTTP `urltest` spikes never dump Discord voice / games onto an XHTTP double-hop.
    let healthy_native_count = udp_ranked
        .iter()
        .filter(|item| !item.0 && item.1 == 0 && item.2 == 0)
        .count();
    let healthy_non_xhttp_count = udp_ranked
        .iter()
        .filter(|item| !item.0 && item.1 == 0 && item.2 <= 1)
        .count();
    let healthy_any_count = udp_ranked
        .iter()
        .filter(|item| !item.0 && item.1 == 0)
        .count();
    let mut auto_udp_tags: Vec<String> = udp_ranked
        .into_iter()
        .filter(|item| {
            if healthy_native_count >= 2 {
                !item.0 && item.1 == 0 && item.2 == 0
            } else if healthy_non_xhttp_count >= 2 {
                !item.0 && item.1 == 0 && item.2 <= 1
            } else if healthy_any_count >= 1 {
                !item.0 && item.1 == 0
            } else {
                true
            }
        })
        .take(TOP5_SPEED_POOL_SIZE + 1)
        .map(|(_, _, _, _, _, _, tag)| tag)
        .collect();
    // If partial scanning left fewer than 2 verified UDP nodes, top up with untested nodes
    // (preferring native sing-box > non-XHTTP > XHTTP) so `auto-udp` always has live redundancy.
    if auto_udp_tags.len() < 2 && !udp_untested_fallbacks.is_empty() {
        udp_untested_fallbacks.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        let cap = TOP5_SPEED_POOL_SIZE + 1;
        for (_, _, _, tag) in udp_untested_fallbacks {
            if auto_udp_tags.len() >= cap {
                break;
            }
            if !auto_udp_tags.contains(&tag) {
                auto_udp_tags.push(tag);
            }
        }
    }
    let has_auto_udp = !auto_udp_tags.is_empty();
    if has_auto_udp {
        // Place `auto-udp` at the front of `voice_outbounds` (after `auto-bypass`) so Discord voice
        // uses live loss/jitter-aware `urltest` instead of sticking to a degraded static Voice node.
        let insert_pos = if has_auto_bypass { 1 } else { 0 };
        if voice_seen.insert("auto-udp".to_string()) {
            voice_outbounds.insert(insert_pos, "auto-udp".to_string());
        }
    }
    let mut udp_outbounds = Vec::new();
    let mut udp_seen = HashSet::new();
    if has_auto_udp {
        push_unique_with_set(&mut udp_outbounds, &mut udp_seen, "auto-udp".to_string());
    }
    for t in &auto_udp_tags {
        push_unique_with_set(&mut udp_outbounds, &mut udp_seen, t.clone());
    }
    push_unique_with_set(&mut udp_outbounds, &mut udp_seen, "proxy-eu".to_string());
    if has_auto_bypass {
        push_unique_with_set(&mut udp_outbounds, &mut udp_seen, "auto-bypass".to_string());
    }
    for t in &all_bypass_tags {
        push_unique_with_set(&mut udp_outbounds, &mut udp_seen, t.clone());
    }
    for t in &all_active_tags {
        push_unique_with_set(&mut udp_outbounds, &mut udp_seen, t.clone());
    }

    let scored_top5 = if has_auto_eu {
        scan_cache
            .map(|cache| select_best_top5_tags(nodes, &eu_urltest_tags, cache))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let best_eu_tag = scored_top5.first().cloned();
    // Preserve failover redundancy: if only 1 node has Phase 2 speed metrics (e.g. after single-node
    // test), backfill remaining slots up to Top-5 from latency-sorted candidates.
    let effective_auto_eu_tags = if scored_top5.is_empty() {
        sort_tags_by_latency(nodes, &eu_urltest_tags, scan_cache)
    } else if scored_top5.len() == 1 && eu_urltest_tags.len() > 1 {
        let mut pool = scored_top5;
        let mut pool_seen: HashSet<String> = pool.iter().cloned().collect();
        for t in sort_tags_by_latency(nodes, &eu_urltest_tags, scan_cache) {
            if pool.len() >= TOP5_SPEED_POOL_SIZE {
                break;
            }
            push_unique_with_set(&mut pool, &mut pool_seen, t);
        }
        pool
    } else {
        scored_top5
    };

    let scored_ai_top5 = if has_auto_ai {
        scan_cache
            .map(|cache| select_best_top5_tags(nodes, &ai_urltest_tags, cache))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let best_ai_tag = scored_ai_top5.first().cloned();
    let effective_auto_ai_tags = if scored_ai_top5.is_empty() {
        let mut sorted = sort_tags_by_latency(nodes, &ai_urltest_tags, scan_cache);
        sorted.truncate(TOP5_SPEED_POOL_SIZE);
        sorted
    } else if scored_ai_top5.len() == 1 && ai_urltest_tags.len() > 1 {
        let mut pool = scored_ai_top5;
        let mut pool_seen: HashSet<String> = pool.iter().cloned().collect();
        for t in sort_tags_by_latency(nodes, &ai_urltest_tags, scan_cache) {
            if pool.len() >= TOP5_SPEED_POOL_SIZE {
                break;
            }
            push_unique_with_set(&mut pool, &mut pool_seen, t);
        }
        pool
    } else {
        scored_ai_top5
    };

    let scored_voice_top5 = if !primary_voice_tags.is_empty() {
        scan_cache
            .map(|cache| select_best_top5_tags(nodes, &primary_voice_tags, cache))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let best_voice_tag = scored_voice_top5.first().cloned().or_else(|| {
        sort_tags_by_latency(nodes, &primary_voice_tags, scan_cache)
            .into_iter()
            .next()
    });

    let is_reserved_auto_tag = |tag: &str| {
        matches!(tag, "auto-eu" | "auto-ai" | "auto-udp" | "auto-bypass")
    };
    let manual_main_tag = state
        .selected_main_tag
        .as_deref()
        .filter(|tag| {
            !is_reserved_auto_tag(tag)
                && !all_bypass_tags.iter().any(|b| b == *tag)
                && eu_outbounds.iter().any(|x| x == tag)
        })
        .map(|s| s.to_string());
    let manual_ai_tag = state
        .selected_ai_tag
        .as_deref()
        .filter(|tag| {
            !is_reserved_auto_tag(tag)
                && !all_bypass_tags.iter().any(|b| b == *tag)
                && ai_outbounds.iter().any(|x| x == tag)
        })
        .map(|s| s.to_string());
    let auto_mode_active =
        state.active_scenario == TrafficScenario::Normal && manual_main_tag.is_none();
    let ai_auto_mode_active =
        state.active_scenario == TrafficScenario::Normal && manual_ai_tag.is_none();

    let fallback_normal_eu: Option<String> = if has_auto_eu {
        Some("auto-eu".to_string())
    } else {
        non_bypass_active_tags.first().cloned()
    };

    let fallback_normal_ai: String = if has_auto_ai {
        "auto-ai".to_string()
    } else {
        "proxy-eu".to_string()
    };

    let fallback_normal_udp: String = if has_auto_udp {
        "auto-udp".to_string()
    } else {
        "proxy-eu".to_string()
    };

    let (eu_target, ai_target, voice_target, udp_target) = match state.active_scenario {
        TrafficScenario::Normal => {
            let Some(norm_fallback) = fallback_normal_eu.clone() else {
                return Err("Нет ни одного обычного (не-Обход) сервера. Переключите сценарий на «Обход блокировок» или добавьте обычный сервер.".to_string());
            };
            let udp = match manual_main_tag.as_deref() {
                Some(manual) if udp_outbounds.iter().any(|x| x == manual) => manual.to_string(),
                _ => fallback_normal_udp,
            };
            let voice = match manual_main_tag.as_deref() {
                Some(manual) if voice_outbounds.iter().any(|x| x == manual) => manual.to_string(),
                _ => {
                    if has_auto_udp {
                        "auto-udp".to_string()
                    } else {
                        best_voice_tag.unwrap_or_else(|| "proxy-eu".to_string())
                    }
                }
            };
            let eu = manual_main_tag.unwrap_or(norm_fallback);
            let ai = manual_ai_tag.unwrap_or(fallback_normal_ai);
            (eu, ai, voice, udp)
        }
        TrafficScenario::Bypass => {
            let manual_bypass = state
                .selected_bypass_tag
                .as_deref()
                .filter(|tag| {
                    all_bypass_tags.iter().any(|b| b == *tag)
                        && eu_outbounds.iter().any(|x| x == tag)
                })
                .map(|s| s.to_string());
            if let Some(tag) = manual_bypass {
                let ai_route = if ai_outbounds.iter().any(|x| x == &tag) {
                    tag.clone()
                } else if has_auto_bypass {
                    "auto-bypass".to_string()
                } else {
                    "proxy-eu".to_string()
                };
                let voice_route = if voice_outbounds.iter().any(|x| x == &tag) {
                    tag.clone()
                } else if has_auto_bypass {
                    "auto-bypass".to_string()
                } else {
                    "proxy-eu".to_string()
                };
                let udp_route = if udp_outbounds.iter().any(|x| x == &tag) {
                    tag.clone()
                } else if has_auto_bypass {
                    "auto-bypass".to_string()
                } else {
                    "proxy-eu".to_string()
                };
                (tag, ai_route, voice_route, udp_route)
            } else if has_auto_bypass {
                (
                    "auto-bypass".to_string(),
                    "auto-bypass".to_string(),
                    "auto-bypass".to_string(),
                    "auto-bypass".to_string(),
                )
            } else {
                return Err(
                    "Нет серверов для режима «Обход блокировок». Добавьте сервер обхода или переключитесь на «Обычный режим»."
                        .to_string(),
                );
            }
        }
    };

    let sorted_bypass_tags = sort_tags_by_latency(nodes, &bypass_urltest_tags, scan_cache);
    let sorted_normal_eu_tags = sort_tags_by_latency(nodes, &eu_urltest_tags, scan_cache);
    Ok(SelectorPlan {
        auto_mode_active,
        ai_auto_mode_active,
        best_eu_tag,
        best_ai_tag,
        has_auto_eu,
        has_auto_ai,
        has_auto_udp,
        has_auto_bypass,
        auto_eu_tags: effective_auto_eu_tags,
        normal_eu_tags: sorted_normal_eu_tags,
        auto_ai_tags: effective_auto_ai_tags,
        auto_udp_tags,
        auto_bypass_tags: sorted_bypass_tags,
        eu_target,
        ai_target,
        voice_target,
        udp_target,
        eu_outbounds,
        ai_outbounds,
        voice_outbounds,
        udp_outbounds,
    })
}

pub fn generate_singbox_config(
    project_root: &Path,
    nodes: &[Node],
    xray_routes: &[XrayBridgeRoute],
    state: &AppState,
    mode: AppMode,
    ports: RuntimePorts,
    clash_secret: String,
) -> Result<GeneratedSingBox, String> {
    generate_singbox_config_with_ui(
        project_root,
        &project_root.join("ui"),
        nodes,
        xray_routes,
        state,
        mode,
        ports,
        clash_secret,
    )
}

#[derive(Clone, Copy)]
enum ConfigTarget<'a> {
    Desktop {
        ui_dir: &'a Path,
        rules_dir: Option<&'a Path>,
        runtime_dir: Option<&'a Path>,
        bind_interface: Option<&'a str>,
        bootstrap_doh_ip: Option<&'a str>,
        has_ipv6: bool,
        local_direct_dns_port: Option<u16>,
    },
    Android,
}

/// Returns true if a node can be retried with client-side TLS ClientHello fragmentation
/// (`<tag>-frag`) in Phase 1 when unfragmented probing fails.
pub fn node_supports_frag_retry(node: &Node) -> bool {
    if node.needs_xray_bridge {
        if let NodeBackend::XrayJson { outbound } = &node.backend {
            return crate::xray_gen::xray_outbound_supports_frag_retry(outbound);
        }
        return false;
    }
    let NodeBackend::SingBox(val) = &node.backend else {
        return false;
    };
    let ob_type = val
        .get("type")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(ob_type.as_str(), "vless" | "trojan" | "vmess" | "anytls") {
        return false;
    }
    let Some(tls) = val.get("tls").and_then(|v| v.as_object()) else {
        return false;
    };
    if tls.get("enabled").and_then(|b| b.as_bool()) != Some(true) {
        return false;
    }
    let is_reality = tls
        .get("reality")
        .and_then(|r| r.get("enabled"))
        .and_then(|b| b.as_bool())
        == Some(true);
    let already_frag = tls.get("fragment").and_then(|b| b.as_bool()) == Some(true);
    !is_reality && !already_frag
}

/// Resolves effective TUN MTU (validated `1280..=1500`) for Desktop (`1400` default) or Android (`1280` default).
pub fn resolve_effective_tun_mtu(state: &AppState, is_android: bool) -> u16 {
    state
        .tun_mtu
        .filter(|&m| (1280..=1500).contains(&m))
        .unwrap_or(if is_android { 1280 } else { 1400 })
}

#[allow(clippy::too_many_arguments)]
pub fn generate_singbox_config_with_ui(
    project_root: &Path,
    ui_dir: &Path,
    nodes: &[Node],
    xray_routes: &[XrayBridgeRoute],
    state: &AppState,
    mode: AppMode,
    ports: RuntimePorts,
    clash_secret: String,
) -> Result<GeneratedSingBox, String> {
    generate_singbox_config_desktop(
        project_root,
        ui_dir,
        nodes,
        xray_routes,
        state,
        mode,
        ports,
        clash_secret,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn generate_singbox_config_desktop(
    project_root: &Path,
    ui_dir: &Path,
    nodes: &[Node],
    xray_routes: &[XrayBridgeRoute],
    state: &AppState,
    mode: AppMode,
    ports: RuntimePorts,
    clash_secret: String,
    bind_interface: Option<&str>,
) -> Result<GeneratedSingBox, String> {
    generate_singbox_config_desktop_with_rules(
        project_root,
        ui_dir,
        None,
        nodes,
        xray_routes,
        state,
        mode,
        ports,
        clash_secret,
        bind_interface,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn generate_singbox_config_desktop_with_rules(
    project_root: &Path,
    ui_dir: &Path,
    rules_dir_override: Option<&Path>,
    nodes: &[Node],
    xray_routes: &[XrayBridgeRoute],
    state: &AppState,
    mode: AppMode,
    ports: RuntimePorts,
    clash_secret: String,
    bind_interface: Option<&str>,
) -> Result<GeneratedSingBox, String> {
    generate_singbox_config_desktop_ex(
        project_root,
        ui_dir,
        rules_dir_override,
        nodes,
        xray_routes,
        state,
        mode,
        ports,
        clash_secret,
        bind_interface,
        None,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn generate_singbox_config_desktop_ex(
    project_root: &Path,
    ui_dir: &Path,
    rules_dir_override: Option<&Path>,
    nodes: &[Node],
    xray_routes: &[XrayBridgeRoute],
    state: &AppState,
    mode: AppMode,
    ports: RuntimePorts,
    clash_secret: String,
    bind_interface: Option<&str>,
    bootstrap_doh_ip: Option<&str>,
    has_ipv6: bool,
) -> Result<GeneratedSingBox, String> {
    generate_singbox_config_desktop_with_local_dns(
        project_root,
        ui_dir,
        rules_dir_override,
        None,
        nodes,
        xray_routes,
        state,
        mode,
        ports,
        clash_secret,
        bind_interface,
        bootstrap_doh_ip,
        has_ipv6,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn generate_singbox_config_desktop_with_local_dns(
    project_root: &Path,
    ui_dir: &Path,
    rules_dir_override: Option<&Path>,
    runtime_dir_override: Option<&Path>,
    nodes: &[Node],
    xray_routes: &[XrayBridgeRoute],
    state: &AppState,
    mode: AppMode,
    ports: RuntimePorts,
    clash_secret: String,
    bind_interface: Option<&str>,
    bootstrap_doh_ip: Option<&str>,
    has_ipv6: bool,
    local_direct_dns_port: Option<u16>,
) -> Result<GeneratedSingBox, String> {
    generate_singbox_config_inner(
        project_root,
        ConfigTarget::Desktop {
            ui_dir,
            rules_dir: rules_dir_override,
            runtime_dir: runtime_dir_override,
            bind_interface,
            bootstrap_doh_ip,
            has_ipv6,
            local_direct_dns_port,
        },
        nodes,
        xray_routes,
        state,
        mode,
        ports,
        clash_secret,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn generate_singbox_config_android(
    project_root: &Path,
    nodes: &[Node],
    xray_routes: &[XrayBridgeRoute],
    state: &AppState,
    mode: AppMode,
    ports: RuntimePorts,
    clash_secret: String,
) -> Result<GeneratedSingBox, String> {
    generate_singbox_config_inner(
        project_root,
        ConfigTarget::Android,
        nodes,
        xray_routes,
        state,
        mode,
        ports,
        clash_secret,
    )
}

#[allow(clippy::too_many_arguments)]
fn generate_singbox_config_inner(
    project_root: &Path,
    target: ConfigTarget<'_>,
    nodes: &[Node],
    xray_routes: &[XrayBridgeRoute],
    state: &AppState,
    mode: AppMode,
    ports: RuntimePorts,
    clash_secret: String,
) -> Result<GeneratedSingBox, String> {
    let (desktop_bind_iface, desktop_bootstrap_doh_ip, desktop_has_ipv6, desktop_local_dns_port): (
        Option<&str>,
        Option<&str>,
        bool,
        Option<u16>,
    ) = match target {
        ConfigTarget::Desktop {
            bind_interface,
            bootstrap_doh_ip,
            has_ipv6,
            local_direct_dns_port,
            ..
        } => (
            bind_interface.map(str::trim).filter(|s| !s.is_empty()),
            bootstrap_doh_ip
                .map(str::trim)
                .filter(|s| s.parse::<IpAddr>().is_ok_and(crate::http_safe::is_public_routable_ip)),
            has_ipv6,
            local_direct_dns_port.filter(|&p| p > 0),
        ),
        ConfigTarget::Android => (None, None, false, None),
    };

    let (local_proxy_user, local_proxy_password) = if crate::store::is_valid_local_proxy_token(
        &state.local_proxy_user,
    ) && crate::store::is_valid_local_proxy_token(&state.local_proxy_password)
    {
        (
            state.local_proxy_user.clone(),
            state.local_proxy_password.clone(),
        )
    } else {
        crate::store::generate_local_proxy_credentials()
    };
    let test_socks_password = random_hex(12);
    let telemetry_socks_user = random_hex(6);
    let telemetry_socks_password = random_hex(12);
    if ports.telemetry_socks_port == 0 {
        return Err("Порт локальной телеметрии socks-telemetry не выделен".to_string());
    }
    let bridge_map: HashMap<&str, &XrayBridgeRoute> = xray_routes
        .iter()
        .filter(|r| !r.is_fallback && !r.is_frag_variant)
        .map(|r| (r.node_id.as_str(), r))
        .collect();
    let fallback_bridge_map: HashMap<&str, &XrayBridgeRoute> = xray_routes
        .iter()
        .filter(|r| r.is_fallback && !r.is_frag_variant)
        .map(|r| (r.node_id.as_str(), r))
        .collect();
    let frag_bridge_map: HashMap<&str, &XrayBridgeRoute> = xray_routes
        .iter()
        .filter(|r| r.is_frag_variant)
        .map(|r| (r.node_id.as_str(), r))
        .collect();

    let scan_cache_dir = match target {
        ConfigTarget::Desktop {
            runtime_dir: Some(dir),
            ..
        } => dir.to_path_buf(),
        _ => project_root.join("runtime"),
    };
    let scan_cache = load_scan_cache_at(&scan_cache_dir);

    let mut outbounds: Vec<Value> = Vec::new();
    let mut all_tags: Vec<String> = Vec::new();
    let mut frag_test_tags: Vec<String> = Vec::new();

    for node in nodes {
        if node.role == NodeRole::Direct {
            continue;
        }

        let sb_tag = node.tag.clone();
        let node_needs_frag = lookup_node_metric(&scan_cache, node)
            .filter(|m| {
                m.measured_via_bridge.is_none()
                    || m.measured_via_bridge == Some(node.needs_xray_bridge)
            })
            .and_then(|m| m.needs_fragment)
            == Some(true);
        let apply_frag = state.force_tls_fragment || node_needs_frag;

        if node.needs_xray_bridge {
            let route = bridge_map
                .get(node.id.as_str())
                .ok_or_else(|| format!("Отсутствует маршрут xray-моста для {}", node.tag))?;
            let mut socks_ob = json!({
                "type": "socks",
                "tag": sb_tag,
                "server": "127.0.0.1",
                "server_port": route.port,
                "version": "5",
                "username": route.username,
                "password": route.password
            });
            if matches!(target, ConfigTarget::Android) {
                socks_ob["inet4_bind_address"] = json!("127.0.0.1");
            }
            outbounds.push(socks_ob);
            if let Some(frag_route) = frag_bridge_map.get(node.id.as_str()) {
                let frag_tag = format!("{sb_tag}-frag");
                let mut f_ob = json!({
                    "type": "socks",
                    "tag": frag_tag,
                    "server": "127.0.0.1",
                    "server_port": frag_route.port,
                    "version": "5",
                    "username": frag_route.username,
                    "password": frag_route.password
                });
                if matches!(target, ConfigTarget::Android) {
                    f_ob["inet4_bind_address"] = json!("127.0.0.1");
                }
                outbounds.push(f_ob);
                frag_test_tags.push(frag_tag);
            }
        } else if let NodeBackend::SingBox(val) = &node.backend {
            let mut v = val.clone();
            let ob_type = v
                .get("type")
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let mut can_emit_native_frag = false;
            if let Some(tls_map) = v.get_mut("tls").and_then(|t| t.as_object_mut()) {
                if !state.allow_insecure_tls {
                    tls_map.remove("insecure");
                }
                if matches!(ob_type.as_str(), "vless" | "trojan" | "vmess" | "anytls")
                    && tls_map.get("enabled").and_then(|b| b.as_bool()) == Some(true)
                {
                    let is_reality = tls_map
                        .get("reality")
                        .and_then(|r| r.get("enabled"))
                        .and_then(|b| b.as_bool())
                        == Some(true);
                    let already_frag = tls_map.get("fragment").and_then(|b| b.as_bool()) == Some(true);
                    if !is_reality {
                        if apply_frag {
                            tls_map.insert("fragment".to_string(), json!(true));
                            tls_map.insert("record_fragment".to_string(), json!(true));
                        } else if !already_frag {
                            can_emit_native_frag = true;
                        }
                    }
                }
            }
            if let Some(iface) = desktop_bind_iface {
                if v.get("bind_interface").is_none() && v.get("detour").is_none() {
                    v["bind_interface"] = json!(iface);
                }
            }

            if can_emit_native_frag {
                let frag_tag = format!("{sb_tag}-frag");
                let mut f_v = v.clone();
                f_v["tag"] = json!(frag_tag);
                if let Some(tls_map) = f_v.get_mut("tls").and_then(|t| t.as_object_mut()) {
                    tls_map.insert("fragment".to_string(), json!(true));
                    tls_map.insert("record_fragment".to_string(), json!(true));
                }
                outbounds.push(f_v);
                frag_test_tags.push(frag_tag);
            }

            if let Some(fb_route) = fallback_bridge_map.get(node.id.as_str()) {
                // Dual-capable node: expose `<tag>` as a Selector (`<tag>-native` default -> `<tag>-bridge`)
                // so watchdog can switch a stalled native node to Xray without restarting sing-box.
                let native_tag = format!("{sb_tag}-native");
                let bridge_tag = format!("{sb_tag}-bridge");
                v["tag"] = json!(native_tag);
                outbounds.push(v);

                let mut b_ob = json!({
                    "type": "socks",
                    "tag": bridge_tag,
                    "server": "127.0.0.1",
                    "server_port": fb_route.port,
                    "version": "5",
                    "username": fb_route.username,
                    "password": fb_route.password
                });
                if matches!(target, ConfigTarget::Android) {
                    b_ob["inet4_bind_address"] = json!("127.0.0.1");
                }
                outbounds.push(b_ob);

                outbounds.push(json!({
                    "type": "selector",
                    "tag": sb_tag,
                    "outbounds": [native_tag, bridge_tag],
                    "default": native_tag,
                    "interrupt_exist_connections": false
                }));
            } else {
                v["tag"] = json!(sb_tag);
                outbounds.push(v);
            }
        } else {
            return Err(format!(
                "Внутренний бэкенд узла '{}' ({}) несовместим с прямым запуском sing-box",
                node.display_name, node.tag
            ));
        }

        all_tags.push(sb_tag);
    }

    let plan = build_selector_plan_with_cache(nodes, state, Some(&scan_cache))?;

    let (urltest_interval, urltest_idle_timeout) = match target {
        ConfigTarget::Android => ("3m", "10m"),
        ConfigTarget::Desktop { .. } => ("90s", "5m"),
    };

    if plan.has_auto_eu {
        outbounds.push(json!({
            "type": "urltest",
            "tag": "auto-eu",
            "outbounds": plan.auto_eu_tags,
            "url": "https://cp.cloudflare.com/generate_204",
            "interval": urltest_interval,
            "tolerance": 150,
            "idle_timeout": urltest_idle_timeout,
            "interrupt_exist_connections": false
        }));
    }

    if plan.has_auto_ai {
        outbounds.push(json!({
            "type": "urltest",
            "tag": "auto-ai",
            "outbounds": plan.auto_ai_tags,
            "url": "https://cp.cloudflare.com/generate_204",
            "interval": urltest_interval,
            "tolerance": 150,
            "idle_timeout": urltest_idle_timeout,
            "interrupt_exist_connections": false
        }));
    }

    if plan.has_auto_udp {
        outbounds.push(json!({
            "type": "urltest",
            "tag": "auto-udp",
            "outbounds": plan.auto_udp_tags,
            "url": "https://cp.cloudflare.com/generate_204",
            "interval": urltest_interval,
            "tolerance": 150,
            "idle_timeout": urltest_idle_timeout,
            "interrupt_exist_connections": false
        }));
    }

    if plan.has_auto_bypass {
        outbounds.push(json!({
            "type": "urltest",
            "tag": "auto-bypass",
            "outbounds": plan.auto_bypass_tags,
            "url": "https://cp.cloudflare.com/generate_204",
            "interval": urltest_interval,
            "tolerance": 80,
            "idle_timeout": urltest_idle_timeout,
            "interrupt_exist_connections": true
        }));
    }

    outbounds.push(json!({
        "type": "selector",
        "tag": "proxy-eu",
        "outbounds": plan.eu_outbounds,
        "default": plan.eu_target,
        "interrupt_exist_connections": false
    }));

    outbounds.push(json!({
        "type": "selector",
        "tag": "proxy-ai",
        "outbounds": plan.ai_outbounds,
        "default": plan.ai_target,
        "interrupt_exist_connections": true
    }));

    outbounds.push(json!({
        "type": "selector",
        "tag": "proxy-voice",
        "outbounds": plan.voice_outbounds,
        "default": plan.voice_target,
        "interrupt_exist_connections": true
    }));

    outbounds.push(json!({
        "type": "selector",
        "tag": "proxy-udp",
        "outbounds": plan.udp_outbounds,
        "default": plan.udp_target,
        "interrupt_exist_connections": false
    }));

    if let Some(iface) = desktop_bind_iface {
        outbounds.push(json!({
            "type": "direct",
            "tag": "direct",
            "bind_interface": iface
        }));
        outbounds.push(json!({
            "type": "direct",
            "tag": "direct-local"
        }));
    } else {
        outbounds.push(json!({
            "type": "direct",
            "tag": "direct"
        }));
    }

    // Dedicated socks-test inbound with shared per-run password for isolated node probes
    let mut test_users = Vec::new();
    let mut test_rules = Vec::new();
    for tag in all_tags.iter().chain(frag_test_tags.iter()) {
        test_users.push(json!({
            "username": tag,
            "password": test_socks_password
        }));
        test_rules.push(json!({
            "inbound": ["socks-test"],
            "auth_user": [tag],
            "outbound": tag
        }));
    }

    let mut inbounds = vec![
        json!({
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": ports.mixed_port,
            "users": [{
                "username": local_proxy_user,
                "password": local_proxy_password
            }]
        }),
        json!({
            "type": "socks",
            "tag": "socks-test",
            "listen": "127.0.0.1",
            "listen_port": ports.test_socks_port,
            "users": test_users
        }),
        json!({
            "type": "socks",
            "tag": "socks-telemetry",
            "listen": "127.0.0.1",
            "listen_port": ports.telemetry_socks_port,
            "users": [{
                "username": telemetry_socks_user,
                "password": telemetry_socks_password
            }]
        }),
    ];

    let active_sysproxy_port =
        if matches!(target, ConfigTarget::Desktop { .. }) && mode == AppMode::Proxy {
            ports.sysproxy_port.filter(|&p| p > 0)
        } else {
            None
        };
    if let Some(sp) = active_sysproxy_port {
        inbounds.push(json!({
            "type": "mixed",
            "tag": "sysproxy-in",
            "listen": "127.0.0.1",
            "listen_port": sp
        }));
    }

    if mode == AppMode::Tun {
        let stack_str = match state.stack {
            TunStack::Gvisor => "gvisor",
            TunStack::Mixed => "mixed",
            TunStack::System => "system",
        };
        let is_android = matches!(target, ConfigTarget::Android);
        let tun_mtu = resolve_effective_tun_mtu(state, is_android);
        let tun_inbound = match target {
            ConfigTarget::Desktop { .. } => {
                let tun_addrs = if desktop_has_ipv6 {
                    json!(["172.19.10.1/30", "fdfe:dcba:9876::1/126"])
                } else {
                    json!(["172.19.10.1/30"])
                };
                json!({
                    "type": "tun",
                    "tag": "tun-in",
                    "interface_name": "rfvpn-tun",
                    "address": tun_addrs,
                    "mtu": tun_mtu,
                    "auto_route": true,
                    "strict_route": true,
                    "stack": stack_str,
                    "route_exclude_address": [
                        "10.0.0.0/8",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                        "169.254.0.0/16",
                        "127.0.0.0/8",
                        "224.0.0.0/4",
                        "255.255.255.255/32",
                        "::1/128",
                        "fe80::/10",
                        "fc00::/7",
                        "ff00::/8"
                    ]
                })
            }
            ConfigTarget::Android => json!({
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.10.1/30"],
                "mtu": tun_mtu,
                "auto_route": false,
                "strict_route": false,
                // Always use gVisor on unprivileged Android VpnService: Mixed/System TCP NAT
                // requires SO_BINDTODEVICE(tun0) which fails with EPERM without root, causing
                // netd per-UID policy routing in VariantA to drop SYN-ACK replies from Ambi's UID.
                // UDP inside Mixed already used gVisor anyway, so pure gVisor loses zero UDP perf.
                "stack": "gvisor"
            }),
        };
        inbounds.insert(0, tun_inbound);
    }

    let direct_dns_ip: String = state
        .direct_dns
        .trim()
        .parse::<IpAddr>()
        .ok()
        .filter(|ip| crate::http_safe::is_public_routable_ip(*ip))
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "77.88.8.8".to_string());

    let mut dns_rules: Vec<Value> = match target {
        ConfigTarget::Desktop { .. } => vec![json!({
            "process_name": ["xray.exe"],
            "server": "dns-direct"
        })],
        ConfigTarget::Android => Vec::new(),
    };

    // Rule-based policies stay above Desktop VariantA's inverted matcher so system DNS
    // client (`svchost.exe`) lookups for selected apps do not leak to `dns-direct`,
    // while non-selected apps (e.g. Steam CDN) still fall through to `VariantA -> dns-direct`.
    dns_rules.push(json!({
        "rule_set": ["user-block"],
        "action": "predefined",
        "rcode": "NXDOMAIN"
    }));
    dns_rules.push(json!({
        "domain_suffix": ["resolver.arpa", "in-addr.arpa", "ip6.arpa"],
        "action": "predefined",
        "rcode": "NXDOMAIN"
    }));
    dns_rules.push(json!({
        "query_type": ["HTTPS", "SVCB"],
        "action": "predefined",
        "rcode": "NOERROR"
    }));

    let mut deferred_variant_a_dns_rule: Option<Value> = None;
    if mode == AppMode::Tun {
        match target {
            ConfigTarget::Desktop { .. } => match state.route_policy {
                RoutePolicy::VariantA => {
                    if let Some(mut m) = build_tun_app_matcher(&state.variant_a_apps, true) {
                        m["server"] = json!("dns-direct");
                        deferred_variant_a_dns_rule = Some(m);
                    } else {
                        // No selected apps in VariantA: keep all TUN DNS queries on direct DNS
                        dns_rules.push(json!({
                            "inbound": ["tun-in"],
                            "server": "dns-direct"
                        }));
                    }
                }
                RoutePolicy::VariantB => {
                    // Explicit user exclusions in VariantB stay above proxy domain rules.
                    if let Some(mut m) =
                        build_tun_app_matcher(&state.variant_b_excluded_apps, false)
                    {
                        m["server"] = json!("dns-direct");
                        dns_rules.push(m);
                    }
                }
            },
            ConfigTarget::Android => {
                if state.route_policy == RoutePolicy::VariantA
                    && state.android_selected_packages.is_empty()
                {
                    dns_rules.push(json!({
                        "inbound": ["tun-in"],
                        "server": "dns-direct"
                    }));
                }
            }
        }
    }

    dns_rules.push(json!({
        "rule_set": ["user-direct"],
        "server": "dns-direct"
    }));
    dns_rules.push(json!({
        "rule_set": ["user-us"],
        "server": "dns-ai"
    }));
    let rules_dir = match target {
        ConfigTarget::Desktop {
            rules_dir: Some(override_dir),
            ..
        } => override_dir.to_path_buf(),
        _ => project_root.join("rules"),
    };
    let present_extra_ru_tags: Vec<&'static str> = OPTIONAL_RU_GEOSITE_TAGS
        .iter()
        .copied()
        .filter(|tag| rules_dir.join(format!("{tag}.srs")).is_file())
        .collect();
    let mut ru_dns_rule_sets = vec!["geosite-category-ru".to_string()];
    let mut ru_route_rule_sets = vec!["geosite-category-ru".to_string(), "geoip-ru".to_string()];
    for tag in &present_extra_ru_tags {
        ru_dns_rule_sets.push((*tag).to_string());
        ru_route_rule_sets.push((*tag).to_string());
    }

    dns_rules.push(json!({
        "rule_set": ["user-eu"],
        "server": "dns-proxy"
    }));
    dns_rules.push(json!({
        "rule_set": ru_dns_rule_sets,
        "server": "dns-direct"
    }));
    dns_rules.push(json!({
        "domain_suffix": RU_DIRECT_DOMAIN_SUFFIXES,
        "server": "dns-direct"
    }));
    if let Some(va_dns_rule) = deferred_variant_a_dns_rule {
        dns_rules.push(va_dns_rule);
    }

    let direct_dns_server = match target {
        ConfigTarget::Desktop { .. } => {
            if let Some(local_port) = desktop_local_dns_port {
                json!({
                    "type": "udp",
                    "tag": "dns-direct",
                    "server": "127.0.0.1",
                    "server_port": local_port
                })
            } else {
                let mut srv = json!({
                    "type": "udp",
                    "tag": "dns-direct",
                    "server": direct_dns_ip
                });
                if let Some(iface) = desktop_bind_iface {
                    let is_loopback = direct_dns_ip
                        .parse::<IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback());
                    if !is_loopback {
                        srv["bind_interface"] = json!(iface);
                    }
                }
                srv
            }
        }
        ConfigTarget::Android => json!({
            "type": "local",
            "tag": "dns-direct"
        }),
    };

    let mut dns_servers_list = vec![direct_dns_server];
    if let Some(boot_ip) = desktop_bootstrap_doh_ip {
        let mut boot_srv = json!({
            "type": "https",
            "tag": "dns-bootstrap",
            "server": boot_ip,
            "path": "/dns-query"
        });
        if let Some(iface) = desktop_bind_iface {
            boot_srv["bind_interface"] = json!(iface);
        }
        dns_servers_list.push(boot_srv);
    }
    dns_servers_list.push(json!({
        "type": "https",
        "tag": "dns-proxy",
        "server": "1.1.1.1",
        "path": "/dns-query",
        "detour": "proxy-eu"
    }));
    dns_servers_list.push(json!({
        "type": "https",
        "tag": "dns-ai",
        "server": "8.8.8.8",
        "path": "/dns-query",
        "detour": "proxy-ai"
    }));

    let dns = json!({
        "servers": dns_servers_list,
        "rules": dns_rules,
        "final": "dns-proxy",
        "strategy": "ipv4_only",
        "independent_cache": true,
        "cache_capacity": 4096
    });

    let mut rules: Vec<Value> = vec![
        json!({"action": "sniff"}),
        json!({"protocol": "dns", "action": "hijack-dns"}),
        // Reject Android netd / OS Opportunistic DoT probes on virtual TUN DNS and localhost
        // before `ip_is_private -> direct`. Do NOT globally reject external TCP/UDP:853 or
        // Android's Private DNS (strict DoT mode) breaks all name resolution on the device.
        json!({
            "ip_cidr": ["172.19.10.0/30", "fdfe:dcba:9876::/126"],
            "port": [853],
            "action": "reject"
        }),
        json!({
            "ip_cidr": ["127.0.0.0/8"],
            "network": ["tcp", "udp"],
            "port": [853],
            "action": "reject"
        }),
        // Prevent SSRF to loopback / unspecified / link-local / ULA / IPv4-mapped IPv6 / local TUN subnets
        // via local `mixed-in` (and `sysproxy-in`). Keep private LAN blocked strictly on `mixed-in` so
        // system-proxy users can still reach local devices if WinINET bypass does not catch them.
        json!({
            "inbound": if active_sysproxy_port.is_some() {
                json!(["mixed-in", "sysproxy-in"])
            } else {
                json!(["mixed-in"])
            },
            "ip_cidr": [
                "0.0.0.0/8",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "172.19.10.0/30",
                "::/128",
                "::1/128",
                "::ffff:0:0/96",
                "fe80::/10",
                "fc00::/7",
                "fdfe:dcba:9876::/126"
            ],
            "action": "reject"
        }),
        json!({
            "inbound": if active_sysproxy_port.is_some() {
                json!(["mixed-in", "sysproxy-in"])
            } else {
                json!(["mixed-in"])
            },
            "domain": ["localhost"],
            "domain_suffix": [".localhost", ".local"],
            "action": "reject"
        }),
        json!({
            "inbound": ["mixed-in"],
            "ip_is_private": true,
            "action": "reject"
        }),
    ];
    rules.extend(test_rules);
    rules.push(json!({
        "inbound": ["socks-telemetry"],
        "outbound": "proxy-udp"
    }));
    rules.push(json!({
        "rule_set": ["user-block"],
        "action": "reject"
    }));

    rules.push(json!({
        "ip_is_private": true,
        "outbound": if desktop_bind_iface.is_some() {
            "direct-local"
        } else {
            "direct"
        }
    }));
    if matches!(target, ConfigTarget::Desktop { .. }) {
        rules.push(json!({
            "process_name": ["xray.exe"],
            "outbound": "direct"
        }));
    }

    if mode == AppMode::Tun {
        match target {
            ConfigTarget::Desktop { .. } => match state.route_policy {
                RoutePolicy::VariantA => {
                    if let Some(mut m) = build_tun_app_matcher(&state.variant_a_apps, true) {
                        m["outbound"] = json!("direct");
                        rules.push(m);
                    } else {
                        // No selected apps in VariantA: bypass all TUN traffic directly instead of proxying everything
                        rules.push(json!({
                            "inbound": ["tun-in"],
                            "outbound": "direct"
                        }));
                    }
                }
                RoutePolicy::VariantB => {
                    if let Some(mut m) =
                        build_tun_app_matcher(&state.variant_b_excluded_apps, false)
                    {
                        m["outbound"] = json!("direct");
                        rules.push(m);
                    }
                }
            },
            ConfigTarget::Android => {
                if state.route_policy == RoutePolicy::VariantA
                    && state.android_selected_packages.is_empty()
                {
                    rules.push(json!({
                        "inbound": ["tun-in"],
                        "outbound": "direct"
                    }));
                }
            }
        }
    }

    // Only bypass BitTorrent automatically in VariantB ("all apps") so users who explicitly add
    // a torrent client in VariantA ("selected apps only") do not silently leak their real IP.
    if state.route_policy == RoutePolicy::VariantB {
        rules.push(json!({
            "protocol": "bittorrent",
            "outbound": "direct"
        }));
    }

    rules.push(json!({
        "rule_set": ["user-direct"],
        "outbound": "direct"
    }));

    // Reject Discord HTTP/3 QUIC on UDP/443 BEFORE `proxy-voice` so Discord web/CDN requests
    // fall back to TCP (`proxy-eu`) instead of mixing into voice UDP streams.
    rules.push(json!({
        "domain_suffix": ["discord.com", "discordapp.com", "discord.gg", "discordapp.net", "discord.media"],
        "network": ["udp"],
        "port": [443],
        "action": "reject"
    }));
    // Separate VOICE-UDP outbound for Discord UDP calls BEFORE `user-eu` so `discord.media`
    // in `user-eu` never swallows Discord voice UDP onto TCP-centric `proxy-eu`.
    match target {
        ConfigTarget::Desktop { .. } => {
            rules.push(json!({
                "type": "logical",
                "mode": "and",
                "rules": [
                    {"network": ["udp"]},
                    {"port": [443]},
                    {"process_path_regex": [r"(?i).*\\(discord|discordptb|discordcanary|vesktop)\\.*\.exe$"]}
                ],
                "action": "reject"
            }));
            rules.push(json!({
                "type": "logical",
                "mode": "and",
                "rules": [
                    {"network": ["udp"]},
                    {"process_path_regex": [r"(?i).*\\(discord|discordptb|discordcanary|vesktop)\\.*\.exe$"]}
                ],
                "outbound": "proxy-voice"
            }));
            rules.push(json!({
                "domain_suffix": ["discord.media", "discordapp.net"],
                "network": ["udp"],
                "outbound": "proxy-voice"
            }));
        }
        ConfigTarget::Android => {
            if plan.voice_target != "proxy-eu"
                && plan.voice_target != plan.eu_target
                && plan.voice_target != plan.udp_target
            {
                rules.push(json!({
                    "type": "logical",
                    "mode": "and",
                    "rules": [
                        {"network": ["udp"]},
                        {"port": [443]},
                        {"package_name": ["com.discord"]}
                    ],
                    "action": "reject"
                }));
                rules.push(json!({
                    "type": "logical",
                    "mode": "and",
                    "rules": [
                        {"network": ["udp"]},
                        {"package_name": ["com.discord"]}
                    ],
                    "outbound": "proxy-voice"
                }));
            }
            rules.push(json!({
                "domain_suffix": ["discord.media", "discordapp.net"],
                "network": ["udp"],
                "outbound": "proxy-voice"
            }));
        }
    }

    // Reject HTTP/3 QUIC for Gemini/AI, YouTube, and user-eu domains so browsers stay on TCP/HTTP2.
    rules.push(json!({
        "rule_set": ["user-us"],
        "network": ["udp"],
        "port": [443],
        "action": "reject"
    }));
    rules.push(json!({
        "domain_suffix": ["youtube.com", "googlevideo.com", "ytimg.com"],
        "network": ["udp"],
        "port": [443],
        "action": "reject"
    }));
    rules.push(json!({
        "rule_set": ["user-eu"],
        "network": ["udp"],
        "port": [443],
        "action": "reject"
    }));
    rules.push(json!({
        "rule_set": ["user-us"],
        "outbound": "proxy-ai"
    }));
    rules.push(json!({
        "rule_set": ["user-eu"],
        "outbound": "proxy-eu"
    }));
    rules.push(json!({
        "rule_set": ru_route_rule_sets,
        "outbound": "direct"
    }));
    rules.push(json!({
        "domain_suffix": RU_DIRECT_DOMAIN_SUFFIXES,
        "outbound": "direct"
    }));

    // Reject browser HTTP/3 QUIC on UDP/443 across all remaining proxied traffic so browsers fall back
    // to clean TCP/HTTP2 rather than queueing QUIC-over-TCP inside VLESS/Trojan streams.
    rules.push(json!({
        "network": ["udp"],
        "port": [443],
        "action": "reject"
    }));
    // Route all remaining proxied UDP (games, VoIP, STUN/TURN) through UDP-optimized selector.
    rules.push(json!({
        "network": ["udp"],
        "outbound": "proxy-udp"
    }));

    let path_str = |p: &Path| p.to_string_lossy().replace('\\', "/");

    let mut rule_set_entries = vec![
        json!({
            "tag": "geosite-category-ru",
            "type": "local",
            "format": "binary",
            "path": path_str(&rules_dir.join("geosite-category-ru.srs"))
        }),
        json!({
            "tag": "geoip-ru",
            "type": "local",
            "format": "binary",
            "path": path_str(&rules_dir.join("geoip-ru.srs"))
        }),
        json!({
            "tag": "user-direct",
            "type": "local",
            "format": "source",
            "path": path_str(&rules_dir.join("user-direct.json"))
        }),
        json!({
            "tag": "user-eu",
            "type": "local",
            "format": "source",
            "path": path_str(&rules_dir.join("user-eu.json"))
        }),
        json!({
            "tag": "user-us",
            "type": "local",
            "format": "source",
            "path": path_str(&rules_dir.join("user-us.json"))
        }),
        json!({
            "tag": "user-block",
            "type": "local",
            "format": "source",
            "path": path_str(&rules_dir.join("user-block.json"))
        }),
    ];
    for tag in &present_extra_ru_tags {
        rule_set_entries.push(json!({
            "tag": tag,
            "type": "local",
            "format": "binary",
            "path": path_str(&rules_dir.join(format!("{tag}.srs")))
        }));
    }

    let default_resolver_tag = if desktop_bootstrap_doh_ip.is_some() {
        "dns-bootstrap"
    } else {
        "dns-direct"
    };
    let route = json!({
        "auto_detect_interface": true,
        "default_domain_resolver": default_resolver_tag,
        "rule_set": rule_set_entries,
        "rules": rules,
        "final": "proxy-eu"
    });

    let log_level = if std::env::var("AMBI_VERBOSE_LOGS").as_deref() == Ok("1") {
        "info"
    } else {
        "error"
    };

    let clash_api = match target {
        ConfigTarget::Desktop { ui_dir, .. } => json!({
            "external_controller": format!("127.0.0.1:{}", ports.clash_port),
            "external_ui": path_str(ui_dir),
            "secret": clash_secret,
            "access_control_allow_origin": ["http://127.0.0.1"]
        }),
        ConfigTarget::Android => json!({
            "external_controller": format!("127.0.0.1:{}", ports.clash_port),
            "secret": clash_secret
        }),
    };

    let config = json!({
        "log": {
            "level": log_level,
            "timestamp": true
        },
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route,
        "experimental": {
            "clash_api": clash_api
        }
    });

    Ok(GeneratedSingBox {
        config,
        clash_secret,
        local_proxy_user,
        local_proxy_password,
        test_socks_password,
        telemetry_socks_user,
        telemetry_socks_password,
        all_tags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Node, NodeBackend, NodeRole};

    fn mk_node(id: &str, tag: &str, role: NodeRole, is_reserve: bool) -> Node {
        Node {
            id: id.into(),
            key: tag.into(),
            tag: tag.into(),
            name: tag.into(),
            display_name: tag.into(),
            country_code: "XX".into(),
            country_name_ru: "Тест".into(),
            subscription_id: if is_reserve { "res".into() } else { "pri".into() },
            subscription_name: "test".into(),
            is_reserve,
            server: "example.invalid".into(),
            port: 443,
            auto_role: role,
            role,
            protocol: "vless".into(),
            needs_xray_bridge: false,
            bridge_reason: None,
            insecure_tls: false,
            backend: NodeBackend::SingBox(json!({
                "type": "vless",
                "tag": tag,
                "server": "example.invalid",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111"
            })),
            fallback_xray_outbound: None,
        }
    }

    #[test]
    fn excludes_direct_ru_nodes_from_auto_eu_defaults_proxy_eu_and_rejects_quic_for_us() {
        let nodes = vec![
            mk_node("n0", "SE-shvetsiya", NodeRole::Eu, false),
            mk_node("n1", "US-ssha-ii-Gemini", NodeRole::AiUs, false),
            mk_node("n2", "RU-rossiya", NodeRole::Direct, false),
            mk_node("n3", "WL-LTE-1", NodeRole::Bypass, false),
            mk_node("n4", "EU-TikTok-PL", NodeRole::Eu, false),
            mk_node("n5", "DE-reserve", NodeRole::Eu, true),
            mk_node("n6", "WL-Poland-reserve", NodeRole::Bypass, true),
        ];
        let mut state = AppState::default();
        let ports = RuntimePorts {
            mixed_port: 17808,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
            sysproxy_port: None,
        };
        let gen = generate_singbox_config(
            Path::new("."),
            &nodes,
            &[],
            &state,
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();

        let outbounds = gen.config["outbounds"].as_array().unwrap();
        let auto_eu = outbounds.iter().find(|o| o["tag"] == "auto-eu").unwrap();
        assert_eq!(auto_eu["interval"], "90s");
        assert_eq!(auto_eu["idle_timeout"], "5m");
        assert_eq!(auto_eu["tolerance"], 150);
        assert_eq!(auto_eu["interrupt_exist_connections"], false);
        let auto_list: Vec<&str> = auto_eu["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(auto_list, vec!["SE-shvetsiya"]);
        assert!(!auto_list.contains(&"RU-rossiya"));
        assert!(!auto_list.contains(&"WL-LTE-1"));
        assert!(!auto_list.contains(&"EU-TikTok-PL"));
        assert!(!auto_list.contains(&"DE-reserve"));

        let auto_bypass = outbounds.iter().find(|o| o["tag"] == "auto-bypass").unwrap();
        assert_eq!(auto_bypass["interval"], "90s");
        assert_eq!(auto_bypass["idle_timeout"], "5m");
        assert_eq!(auto_bypass["tolerance"], 80);
        assert_eq!(auto_bypass["interrupt_exist_connections"], true);
        let bypass_list: Vec<&str> = auto_bypass["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(bypass_list, vec!["WL-LTE-1"]);
        assert!(!bypass_list.contains(&"WL-Poland-reserve"));

        let proxy_eu = outbounds.iter().find(|o| o["tag"] == "proxy-eu").unwrap();
        assert_eq!(proxy_eu["default"], "auto-eu");
        assert_eq!(proxy_eu["interrupt_exist_connections"], false);
        let proxy_udp = outbounds.iter().find(|o| o["tag"] == "proxy-udp").unwrap();
        assert_eq!(proxy_udp["interrupt_exist_connections"], false);
        let eu_sel: Vec<&str> = proxy_eu["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(!eu_sel.contains(&"RU-rossiya"));
        assert!(eu_sel.contains(&"auto-bypass"));
        assert!(eu_sel.contains(&"WL-LTE-1"));
        assert!(eu_sel.contains(&"DE-reserve"));
        assert!(eu_sel.contains(&"WL-Poland-reserve"));

        // Bypass scenario must route eu, ai, and voice through auto-bypass while remembering normal choice
        state.active_scenario = TrafficScenario::Bypass;
        let plan_bypass = build_selector_plan(&nodes, &state).unwrap();
        assert_eq!(plan_bypass.eu_target, "auto-bypass");
        assert_eq!(plan_bypass.ai_target, "auto-bypass");
        assert_eq!(plan_bypass.voice_target, "auto-bypass");
        assert_eq!(plan_bypass.udp_target, "auto-bypass");

        let rules = gen.config["route"]["rules"].as_array().unwrap();
        let quic_idx = rules
            .iter()
            .position(|r| {
                r["rule_set"] == json!(["user-us"])
                    && r["network"] == json!(["udp"])
                    && r["port"] == json!([443])
                    && r["action"] == "reject"
            })
            .expect("QUIC reject rule for user-us missing");
        let ai_idx = rules
            .iter()
            .position(|r| r["rule_set"] == json!(["user-us"]) && r["outbound"] == "proxy-ai")
            .expect("proxy-ai rule missing");
        let yt_quic_idx = rules
            .iter()
            .position(|r| {
                r["domain_suffix"] == json!(["youtube.com", "googlevideo.com", "ytimg.com"])
                    && r["network"] == json!(["udp"])
                    && r["port"] == json!([443])
                    && r["action"] == "reject"
            })
            .expect("QUIC reject rule for YouTube missing");
        let eu_idx = rules
            .iter()
            .position(|r| r["rule_set"] == json!(["user-eu"]) && r["outbound"] == "proxy-eu")
            .expect("proxy-eu rule missing");
        assert!(quic_idx < ai_idx, "QUIC reject must come before proxy-ai");
        assert!(yt_quic_idx < eu_idx, "YouTube QUIC reject must come before proxy-eu");
    }

    #[test]
    fn empty_variant_a_bypasses_all_tun_traffic_to_direct() {
        let nodes = vec![mk_node("n1", "SE-shvetsiya", NodeRole::Eu, false)];
        let mut state = AppState::default();
        assert!(
            state.variant_a_apps.is_empty(),
            "default variant_a_apps must be empty"
        );
        state.route_policy = RoutePolicy::VariantA;
        let ports = RuntimePorts {
            mixed_port: 17808,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
            sysproxy_port: None,
        };
        let gen = generate_singbox_config(
            Path::new("."),
            &nodes,
            &[],
            &state,
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();

        let rules = gen.config["route"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|r| r["inbound"] == json!(["tun-in"]) && r["outbound"] == "direct"),
            "empty VariantA must direct all tun-in traffic"
        );

        let dns_rules = gen.config["dns"]["rules"].as_array().unwrap();
        assert!(
            dns_rules
                .iter()
                .any(|r| r["inbound"] == json!(["tun-in"]) && r["server"] == "dns-direct"),
            "empty VariantA must direct all tun-in DNS queries"
        );
    }

    #[test]
    fn normal_scenario_never_uses_bypass_nodes_even_if_selected_or_fallback() {
        let state_with_normal = AppState {
            active_scenario: TrafficScenario::Normal,
            selected_main_tag: Some("wl-poland".to_string()),
            selected_ai_tag: Some("wl-poland".to_string()),
            ..AppState::default()
        };

        let bypass_only = vec![mk_node("n1", "wl-poland", NodeRole::Bypass, false)];

        let err = build_selector_plan(&bypass_only, &state_with_normal)
            .expect_err("Normal mode must refuse to run with only Bypass nodes");
        assert!(err.contains("Обход блокировок"), "unexpected err: {err}");

        let mixed = vec![
            bypass_only[0].clone(),
            mk_node("n2", "eu-de", NodeRole::Eu, false),
        ];

        let plan = build_selector_plan(&mixed, &state_with_normal).unwrap();
        assert_eq!(plan.eu_target, "auto-eu");
        assert_eq!(plan.ai_target, "proxy-eu");
        assert!(plan.has_auto_eu);
    }

    #[test]
    fn generates_valid_android_singbox_config_and_handles_empty_variant_a() {
        let nodes = vec![mk_node("n1", "SE-shvetsiya", NodeRole::Eu, false)];
        let ports = RuntimePorts {
            mixed_port: 17808,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
            sysproxy_port: None,
        };

        let empty_state = AppState {
            route_policy: RoutePolicy::VariantA,
            ..AppState::default()
        };
        let gen_empty = generate_singbox_config_android(
            Path::new("/data/user/0/com.ambi.vpn/files"),
            &nodes,
            &[],
            &empty_state,
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();

        let tun = gen_empty.config["inbounds"][0].clone();
        assert_eq!(tun["tag"], "tun-in");
        assert_eq!(tun["auto_route"], false);
        assert_eq!(tun["strict_route"], false);
        assert!(gen_empty.config["experimental"]["clash_api"]
            .get("external_ui")
            .is_none());

        let rules_empty = gen_empty.config["route"]["rules"].as_array().unwrap();
        assert!(rules_empty
            .iter()
            .any(|r| r["inbound"] == json!(["tun-in"]) && r["outbound"] == "direct"));
        assert!(!rules_empty
            .iter()
            .any(|r| r["process_name"] == json!(["xray.exe"])));

        let mut active_state = empty_state;
        active_state
            .android_selected_packages
            .push("org.telegram.messenger".to_string());
        let gen_active = generate_singbox_config_android(
            Path::new("/data/user/0/com.ambi.vpn/files"),
            &nodes,
            &[],
            &active_state,
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();
        let rules_active = gen_active.config["route"]["rules"].as_array().unwrap();
        assert!(!rules_active
            .iter()
            .any(|r| r["inbound"] == json!(["tun-in"]) && r["outbound"] == "direct"));
        assert!(rules_active
            .iter()
            .any(|r| r["outbound"] == "proxy-voice"
                && r["domain_suffix"] == json!(["discord.media", "discordapp.net"])));
    }

    #[test]
    fn android_xray_bridge_outbound_binds_loopback_inet4_addr() {
        let mut node = mk_node("n1", "DE-xhttp", NodeRole::Eu, false);
        node.needs_xray_bridge = true;
        node.backend = NodeBackend::XrayJson {
            outbound: json!({
                "protocol": "vless",
                "settings": { "vnext": [] }
            }),
        };
        let xray_routes = vec![XrayBridgeRoute {
            node_id: "n1".to_string(),
            outbound_tag: "xray-DE-xhttp".to_string(),
            username: "xuser-0".to_string(),
            password: "secret".to_string(),
            port: 20170,
            is_fallback: false,
            is_frag_variant: false,
        }];
        let ports = RuntimePorts {
            mixed_port: 17808,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
            sysproxy_port: None,
        };
        let gen = generate_singbox_config_android(
            Path::new("/data/user/0/com.ambi.vpn/files"),
            &[node],
            &xray_routes,
            &AppState::default(),
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();

        let ob = gen.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "DE-xhttp")
            .expect("xray bridge socks outbound must exist");
        assert_eq!(ob["type"], "socks");
        assert_eq!(ob["server"], "127.0.0.1");
        assert_eq!(ob["inet4_bind_address"], "127.0.0.1");
    }

    #[test]
    fn desktop_tun_binds_physical_nic_safely() {
        let sb_node = mk_node("n1", "SE-shvetsiya", NodeRole::Eu, false);
        let mut xr_node = mk_node("n2", "DE-xhttp", NodeRole::Eu, false);
        xr_node.needs_xray_bridge = true;
        xr_node.backend = NodeBackend::XrayJson {
            outbound: json!({
                "protocol": "vless",
                "settings": { "vnext": [] }
            }),
        };
        let xray_routes = vec![XrayBridgeRoute {
            node_id: "n2".to_string(),
            outbound_tag: "xray-DE-xhttp".to_string(),
            username: "xuser-0".to_string(),
            password: "secret".to_string(),
            port: 20170,
            is_fallback: false,
            is_frag_variant: false,
        }];
        let ports = RuntimePorts {
            mixed_port: 17808,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
            sysproxy_port: None,
        };
        let gen = generate_singbox_config_desktop(
            Path::new(r"C:\Ambi"),
            Path::new(r"C:\Ambi\ui"),
            &[sb_node, xr_node],
            &xray_routes,
            &AppState::default(),
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
            Some("Ethernet"),
        )
        .unwrap();

        let route = &gen.config["route"];
        assert_eq!(route["auto_detect_interface"], true);
        assert!(route.get("default_interface").is_none(), "must not set route.default_interface");

        let outbounds = gen.config["outbounds"].as_array().unwrap();
        let se = outbounds.iter().find(|o| o["tag"] == "SE-shvetsiya").unwrap();
        assert_eq!(se["bind_interface"], "Ethernet");

        let xr = outbounds.iter().find(|o| o["tag"] == "DE-xhttp").unwrap();
        assert_eq!(xr["type"], "socks");
        assert!(xr.get("bind_interface").is_none(), "socks 127.0.0.1 bridge must not bind_interface");

        let direct = outbounds.iter().find(|o| o["tag"] == "direct").unwrap();
        assert_eq!(direct["bind_interface"], "Ethernet");

        let direct_local = outbounds.iter().find(|o| o["tag"] == "direct-local").unwrap();
        assert!(direct_local.get("bind_interface").is_none());

        let dns_direct = gen.config["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "dns-direct")
            .unwrap();
        assert_eq!(dns_direct["bind_interface"], "Ethernet");

        let rules = route["rules"].as_array().unwrap();
        let priv_idx = rules
            .iter()
            .position(|r| r["ip_is_private"] == true && r["outbound"] == "direct-local")
            .expect("ip_is_private -> direct-local must exist");
        let xray_idx = rules
            .iter()
            .position(|r| r["process_name"] == json!(["xray.exe"]) && r["outbound"] == "direct")
            .expect("xray.exe -> direct must exist");
        assert!(priv_idx < xray_idx, "ip_is_private -> direct-local must precede xray.exe -> direct");
    }

    #[test]
    fn android_uses_battery_friendly_urltest_and_ru_direct_suffixes() {
        let nodes = vec![
            mk_node("n1", "DE-eu", NodeRole::Eu, false),
            mk_node("n2", "WL-bypass", NodeRole::Bypass, false),
        ];
        let ports = RuntimePorts {
            mixed_port: 17808,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
            sysproxy_port: None,
        };
        let xray_routes = vec![XrayBridgeRoute {
            node_id: "n3".to_string(),
            outbound_tag: "xray-NL-xhttp".to_string(),
            username: "xuser-0".to_string(),
            password: "secret".to_string(),
            port: 20170,
            is_fallback: false,
            is_frag_variant: false,
        }];
        let gen = generate_singbox_config_android(
            Path::new("/nonexistent/android/files"),
            &nodes,
            &xray_routes,
            &AppState::default(),
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();

        let auto_eu = gen.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "auto-eu")
            .unwrap();
        assert_eq!(auto_eu["interval"], "3m");
        assert_eq!(auto_eu["idle_timeout"], "10m");
        assert_eq!(auto_eu["tolerance"], 150);
        assert_eq!(auto_eu["interrupt_exist_connections"], false);
        // sing-box enforces interval <= idle_timeout on urltest outbounds
        let parse_mins = |s: &str| s.trim_end_matches('m').parse::<u32>().unwrap();
        assert!(
            parse_mins(auto_eu["interval"].as_str().unwrap())
                <= parse_mins(auto_eu["idle_timeout"].as_str().unwrap())
        );

        let route_rules = gen.config["route"]["rules"].as_array().unwrap();
        let ru_idx = route_rules
            .iter()
            .position(|r| {
                r["outbound"] == "direct"
                    && r["domain_suffix"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|v| v == "dnevnik.ru") && a.iter().any(|v| v == ".ru"))
            })
            .expect("RU_DIRECT_DOMAIN_SUFFIXES direct rule must exist");
        let us_idx = route_rules
            .iter()
            .position(|r| r["rule_set"] == json!(["user-us"]))
            .unwrap();
        assert!(us_idx < ru_idx, "user-us must precede built-in RU direct suffixes");
    }

    #[test]
    fn auto_eu_picks_top5_balanced_latency_and_speed_over_throttled_low_ping() {
        let mk_metric = |tag: &str, ttfb_ms: u64, mbps: f64| NodeScanMetrics {
            tag: tag.into(),
            key: tag.into(),
            name: tag.into(),
            status_text: "OK".into(),
            ttfb_ms: Some(ttfb_ms),
            probe_bytes: 131_072,
            anti_tspu_ok: Some(true),
            exit_ip: None,
            country: None,
            gemini_status: None,
            openai_status: None,
            phase2_mbps: Some(mbps),
            measured_via_bridge: Some(false),
            udp_ok: None,
            udp_rtt_ms: None,
            udp_jitter_ms: None,
            udp_loss_pct: None,
            needs_fragment: None,
        };

        let nodes = vec![
            mk_node("n1", "DE-throttled", NodeRole::Eu, false),
            mk_node("n2", "SE-balanced", NodeRole::Eu, false),
            mk_node("n3", "NL-mid", NodeRole::Eu, false),
            mk_node("n4", "PL-mid", NodeRole::Eu, false),
            mk_node("n5", "FI-mid", NodeRole::Eu, false),
            mk_node("n6", "FR-6th-ultra-fast", NodeRole::Eu, false),
            mk_node("n7", "DE-TikTok-1", NodeRole::Eu, false),
            mk_node("n8", "US-reserve", NodeRole::Eu, true),
            mk_node("n9", "LTE-bypass", NodeRole::Bypass, false),
        ];

        let mut cache = HashMap::new();
        // Top-5 lowest ping EU candidates:
        cache.insert("DE-throttled".into(), mk_metric("DE-throttled", 120, 8.0));
        cache.insert("SE-balanced".into(), mk_metric("SE-balanced", 150, 210.0));
        cache.insert("NL-mid".into(), mk_metric("NL-mid", 165, 110.0));
        cache.insert("PL-mid".into(), mk_metric("PL-mid", 180, 95.0));
        cache.insert("FI-mid".into(), mk_metric("FI-mid", 200, 130.0));
        // 6th highest-ping node must NOT displace Top-5 even if faster
        cache.insert("FR-6th-ultra-fast".into(), mk_metric("FR-6th-ultra-fast", 350, 400.0));
        // TikTok, Reserve, and Bypass nodes are excluded from auto-eu
        cache.insert("DE-TikTok-1".into(), mk_metric("DE-TikTok-1", 80, 300.0));
        cache.insert("US-reserve".into(), mk_metric("US-reserve", 70, 350.0));
        cache.insert("LTE-bypass".into(), mk_metric("LTE-bypass", 40, 250.0));

        let plan = build_selector_plan_with_cache(&nodes, &AppState::default(), Some(&cache)).unwrap();
        assert!(plan.auto_mode_active);
        assert_eq!(plan.best_eu_tag.as_deref(), Some("SE-balanced"));
        assert_eq!(plan.eu_target, "auto-eu");
        assert_eq!(plan.auto_eu_tags.len(), 5);
        assert_eq!(plan.auto_eu_tags[0], "SE-balanced");
        assert!(!plan.auto_eu_tags.contains(&"FR-6th-ultra-fast".to_string()));
        assert!(!plan.auto_eu_tags.contains(&"DE-TikTok-1".to_string()));
        assert!(!plan.auto_eu_tags.contains(&"US-reserve".to_string()));
        assert!(!plan.auto_eu_tags.contains(&"LTE-bypass".to_string()));
    }

    #[test]
    fn auto_eu_and_udp_exclude_youtube_noads_specialty_nodes_when_regular_eu_exist() {
        let mk_node_ext = |id: &str, tag: &str, name: &str, display_name: &str, bridge: bool| Node {
            id: id.into(),
            key: tag.into(),
            tag: tag.into(),
            name: name.into(),
            display_name: display_name.into(),
            country_code: "EU".into(),
            country_name_ru: "Европа".into(),
            subscription_id: "sub1".into(),
            subscription_name: "Sub 1".into(),
            is_reserve: false,
            server: "example.com".into(),
            port: 443,
            auto_role: NodeRole::Eu,
            role: NodeRole::Eu,
            protocol: "vless".into(),
            needs_xray_bridge: bridge,
            bridge_reason: if bridge {
                Some("reality_finalmask".into())
            } else {
                None
            },
            insecure_tls: false,
            backend: NodeBackend::SingBox(json!({ "type": "vless", "tag": tag })),
            fallback_xray_outbound: None,
        };

        // Even when the Albania YouTube-no-ads relay is native sing-box (bridge=false)
        // and regular EU servers go through Xray bridge (bridge=true), auto-eu and auto-udp
        // must NOT pick the specialty YouTube-no-ads node while regular EU nodes exist.
        let nodes = vec![
            mk_node_ext(
                "n1",
                "EU-albaniya-YouTube-bez-reklamy",
                "🇦🇱 Албания · YouTube без рекламы",
                "Албания · без рекламы",
                false,
            ),
            mk_node_ext(
                "n2",
                "EU-no-ads-relay",
                "No-Ads Video Relay",
                "Европа · без рекламы",
                false,
            ),
            mk_node_ext("n3", "DE-germaniya", "🇩🇪 Германия", "Германия", true),
            mk_node_ext("n4", "NL-niderlandy", "🇳🇱 Нидерланды", "Нидерланды", true),
        ];

        let plan = build_selector_plan_with_cache(&nodes, &AppState::default(), None).unwrap();
        assert!(plan.auto_mode_active);
        assert!(!plan
            .auto_eu_tags
            .contains(&"EU-albaniya-YouTube-bez-reklamy".to_string()));
        assert!(!plan.auto_eu_tags.contains(&"EU-no-ads-relay".to_string()));
        assert!(!plan
            .auto_udp_tags
            .contains(&"EU-albaniya-YouTube-bez-reklamy".to_string()));
        assert!(plan.auto_eu_tags.contains(&"DE-germaniya".to_string()));
        assert!(plan.auto_eu_tags.contains(&"NL-niderlandy".to_string()));
        // Specialty nodes remain selectable manually in proxy-eu outbounds.
        assert!(plan
            .eu_outbounds
            .contains(&"EU-albaniya-YouTube-bez-reklamy".to_string()));

        // Manual selection of a specialty node must still work.
        let manual_state = AppState {
            selected_main_tag: Some("EU-albaniya-YouTube-bez-reklamy".into()),
            ..AppState::default()
        };
        let manual_plan = build_selector_plan_with_cache(&nodes, &manual_state, None).unwrap();
        assert!(!manual_plan.auto_mode_active);
        assert_eq!(manual_plan.eu_target, "EU-albaniya-YouTube-bez-reklamy");

        // Fallback: if a subscription has ONLY specialty YouTube-no-ads nodes, auto-eu still works.
        let only_specialty = vec![nodes[0].clone()];
        let fallback_plan =
            build_selector_plan_with_cache(&only_specialty, &AppState::default(), None).unwrap();
        assert_eq!(
            fallback_plan.auto_eu_tags,
            vec!["EU-albaniya-YouTube-bez-reklamy".to_string()]
        );
        assert_eq!(
            fallback_plan.auto_udp_tags,
            vec!["EU-albaniya-YouTube-bez-reklamy".to_string()]
        );
    }

    #[test]
    fn auto_ai_picks_top5_balanced_latency_and_speed_among_gemini_ok_nodes() {
        let mk_ai_metric = |tag: &str, ttfb_ms: u64, mbps: f64, gemini: Option<&str>| {
            NodeScanMetrics {
                tag: tag.into(),
                key: tag.into(),
                name: tag.into(),
                status_text: "OK".into(),
                ttfb_ms: Some(ttfb_ms),
                probe_bytes: 131_072,
                anti_tspu_ok: Some(true),
                exit_ip: None,
                country: None,
                gemini_status: gemini.map(str::to_string),
                openai_status: Some("ОК".into()),
                phase2_mbps: Some(mbps),
                measured_via_bridge: Some(false),
                udp_ok: None,
                udp_rtt_ms: None,
                udp_jitter_ms: None,
                udp_loss_pct: None,
                needs_fragment: None,
            }
        };

        let nodes = vec![
            mk_node("n1", "SE-fast-no-ai", NodeRole::Eu, false),
            mk_node("n2", "DE-gem-throttled", NodeRole::Eu, false),
            mk_node("n3", "FR-gem-balanced", NodeRole::Eu, false),
            mk_node("n4", "NL-gem-mid", NodeRole::Eu, false),
            mk_node("n5", "FI-gem-mid", NodeRole::Eu, false),
            mk_node("n6", "US-gem-mid", NodeRole::AiUs, false),
            mk_node("n7", "CH-gem-6th", NodeRole::Eu, false),
            mk_node("n8", "US-res-gem", NodeRole::AiUs, true),
        ];

        let mut cache = HashMap::new();
        // Main winner has no Gemini
        cache.insert("SE-fast-no-ai".into(), mk_ai_metric("SE-fast-no-ai", 130, 220.0, Some("Геоблок (RUS)")));
        // Top-5 Gemini-OK nodes:
        cache.insert("DE-gem-throttled".into(), mk_ai_metric("DE-gem-throttled", 140, 12.0, Some("ОК (DEU)")));
        cache.insert("FR-gem-balanced".into(), mk_ai_metric("FR-gem-balanced", 160, 195.0, Some("ОК (FRA)")));
        cache.insert("NL-gem-mid".into(), mk_ai_metric("NL-gem-mid", 175, 120.0, Some("ОК (NLD)")));
        cache.insert("FI-gem-mid".into(), mk_ai_metric("FI-gem-mid", 190, 110.0, Some("ОК (FIN)")));
        cache.insert("US-gem-mid".into(), mk_ai_metric("US-gem-mid", 220, 140.0, Some("ОК (USA)")));
        // 6th Gemini-OK must not displace Top-5 even if faster
        cache.insert("CH-gem-6th".into(), mk_ai_metric("CH-gem-6th", 320, 350.0, Some("ОК (CHE)")));
        // Reserve node must not enter auto-ai
        cache.insert("US-res-gem".into(), mk_ai_metric("US-res-gem", 90, 300.0, Some("ОК (USA)")));

        let plan = build_selector_plan_with_cache(&nodes, &AppState::default(), Some(&cache)).unwrap();
        assert_eq!(plan.best_eu_tag.as_deref(), Some("SE-fast-no-ai"));
        assert_eq!(plan.eu_target, "auto-eu");
        assert!(plan.ai_auto_mode_active);
        assert!(plan.has_auto_ai);
        assert_eq!(plan.best_ai_tag.as_deref(), Some("FR-gem-balanced"));
        assert_eq!(plan.ai_target, "auto-ai");
        assert_eq!(plan.auto_ai_tags.len(), 5);
        assert_eq!(plan.auto_ai_tags[0], "FR-gem-balanced");
        assert!(!plan.auto_ai_tags.contains(&"SE-fast-no-ai".to_string()));
        assert!(!plan.auto_ai_tags.contains(&"CH-gem-6th".to_string()));
        assert!(!plan.auto_ai_tags.contains(&"US-res-gem".to_string()));
    }

    #[test]
    fn auto_ai_never_falls_back_to_gemini_geoblocked_eu_nodes() {
        let mk_m = |tag: &str, anti: bool, ttfb: Option<u64>, gem: Option<&str>, oai: Option<&str>| {
            NodeScanMetrics {
                tag: tag.into(),
                key: tag.into(),
                name: tag.into(),
                status_text: "OK".into(),
                ttfb_ms: ttfb,
                probe_bytes: 131_072,
                anti_tspu_ok: Some(anti),
                exit_ip: None,
                country: None,
                gemini_status: gem.map(str::to_string),
                openai_status: oai.map(str::to_string),
                phase2_mbps: None,
                measured_via_bridge: Some(false),
                udp_ok: None,
                udp_rtt_ms: None,
                udp_jitter_ms: None,
                udp_loss_pct: None,
                needs_fragment: None,
            }
        };

        let nodes = vec![
            mk_node("eu1", "EU-Lithuania", NodeRole::Eu, false),
            mk_node("eu2", "SE-shvetsiya", NodeRole::Eu, false),
            mk_node("us1", "US-ssha-ii-Gemini", NodeRole::AiUs, false),
        ];
        let mut cache = HashMap::new();
        cache.insert(
            "EU-Lithuania".into(),
            mk_m("EU-Lithuania", true, Some(170), Some("Геоблок (RUS)"), Some("ОК")),
        );
        cache.insert(
            "SE-shvetsiya".into(),
            mk_m("SE-shvetsiya", true, Some(220), Some("Геоблок (RUS)"), Some("ОК")),
        );
        cache.insert(
            "US-ssha-ii-Gemini".into(),
            mk_m("US-ssha-ii-Gemini", false, None, None, None),
        );
        let plan = build_selector_plan_with_cache(&nodes, &AppState::default(), Some(&cache)).unwrap();
        assert_eq!(plan.auto_ai_tags, vec!["US-ssha-ii-Gemini"]);
        assert!(!plan.auto_ai_tags.contains(&"EU-Lithuania".to_string()));
        assert!(!plan.auto_ai_tags.contains(&"SE-shvetsiya".to_string()));

        // Without any explicit AiUs node, confirmed geoblocked EU nodes must not enter auto-ai.
        let eu_only = vec![
            mk_node("eu1", "EU-Lithuania", NodeRole::Eu, false),
            mk_node("eu2", "SE-shvetsiya", NodeRole::Eu, false),
        ];
        let eu_plan = build_selector_plan_with_cache(&eu_only, &AppState::default(), Some(&cache)).unwrap();
        assert!(!eu_plan.has_auto_ai);
        assert!(eu_plan.auto_ai_tags.is_empty());
    }

    #[test]
    fn auto_udp_excludes_xhttp_bridge_when_healthy_native_nodes_exist_and_uses_400_tolerance() {
        let se = mk_node("n1", "SE-shvetsiya", NodeRole::Eu, false);
        let nl = mk_node("n2", "NL-Netherland", NodeRole::Eu, false);
        let mut lt = mk_node("n3", "EU-Lithuania", NodeRole::Eu, false);
        lt.needs_xray_bridge = true;
        lt.bridge_reason = Some("xhttp_transport".to_string());

        let mk_u = |tag: &str, ttfb: u64, rtt: u64, jit: u64, bridge: bool| NodeScanMetrics {
            tag: tag.into(),
            key: tag.into(),
            name: tag.into(),
            status_text: "OK".into(),
            ttfb_ms: Some(ttfb),
            probe_bytes: 131_072,
            anti_tspu_ok: Some(true),
            exit_ip: None,
            country: None,
            gemini_status: None,
            openai_status: None,
            phase2_mbps: Some(80.0),
            measured_via_bridge: Some(bridge),
            udp_ok: Some(true),
            udp_rtt_ms: Some(rtt),
            udp_jitter_ms: Some(jit),
            udp_loss_pct: Some(0),
            needs_fragment: None,
        };
        let mut cache = HashMap::new();
        cache.insert("SE-shvetsiya".into(), mk_u("SE-shvetsiya", 240, 45, 8, false));
        cache.insert("NL-Netherland".into(), mk_u("NL-Netherland", 260, 107, 12, false));
        cache.insert("EU-Lithuania".into(), mk_u("EU-Lithuania", 170, 96, 8, true));

        let nodes = vec![lt.clone(), se, nl];
        let plan = build_selector_plan_with_cache(&nodes, &AppState::default(), Some(&cache)).unwrap();
        assert_eq!(plan.auto_udp_tags, vec!["SE-shvetsiya", "NL-Netherland"]);
        assert!(!plan.auto_udp_tags.contains(&"EU-Lithuania".to_string()));

        // When only 1 healthy non-XHTTP node exists alongside a broken/lossy non-XHTTP node
        // and a healthy XHTTP node, broken non-XHTTP must be excluded while healthy XHTTP stays as fallback.
        let broken_de = mk_node("n4", "DE-broken", NodeRole::Eu, false);
        let mut cache_single_native = HashMap::new();
        cache_single_native.insert("SE-shvetsiya".into(), mk_u("SE-shvetsiya", 240, 45, 8, false));
        cache_single_native.insert("EU-Lithuania".into(), mk_u("EU-Lithuania", 170, 96, 8, true));
        let mut broken_m = mk_u("DE-broken", 200, 50, 5, false);
        broken_m.udp_ok = Some(false);
        broken_m.udp_loss_pct = Some(100);
        cache_single_native.insert("DE-broken".into(), broken_m);
        let single_plan = build_selector_plan_with_cache(
            &[broken_de, lt.clone(), mk_node("n1", "SE-shvetsiya", NodeRole::Eu, false)],
            &AppState::default(),
            Some(&cache_single_native),
        )
        .unwrap();
        assert_eq!(single_plan.auto_udp_tags, vec!["SE-shvetsiya", "EU-Lithuania"]);
        assert!(!single_plan.auto_udp_tags.contains(&"DE-broken".to_string()));

        let ports = RuntimePorts {
            mixed_port: 17808,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
            sysproxy_port: None,
        };
        let xray_routes = vec![XrayBridgeRoute {
            node_id: "n3".to_string(),
            outbound_tag: "xray-EU-Lithuania".to_string(),
            username: "xuser-0".to_string(),
            password: "secret".to_string(),
            port: 20170,
            is_fallback: false,
            is_frag_variant: false,
        }];
        let gen = generate_singbox_config_android(
            Path::new("/nonexistent/android/files"),
            &nodes,
            &xray_routes,
            &AppState::default(),
            AppMode::Tun,
            ports,
            "clash-secret".to_string(),
        )
        .unwrap();
        let auto_udp = gen.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "auto-udp")
            .expect("auto-udp outbound");
        assert_eq!(auto_udp["tolerance"], 150);
    }

    #[test]
    fn android_omits_discord_package_rule_unless_dedicated_voice_node_configured() {
        let ports = RuntimePorts {
            mixed_port: 17808,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
            sysproxy_port: None,
        };
        let has_pkg_rule = |rules: &[Value]| {
            rules.iter().any(|r| {
                r["rules"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|sub| sub["package_name"] == json!(["com.discord"])))
            })
        };

        // Without Voice nodes, proxy-voice points to proxy-eu -> omit package_name to avoid FindConnectionOwner IPC
        let eu_only = vec![mk_node("n1", "DE-1", NodeRole::Eu, false)];
        let gen_eu = generate_singbox_config_android(
            Path::new("/nonexistent/android/files"),
            &eu_only,
            &[],
            &AppState::default(),
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();
        assert!(!has_pkg_rule(gen_eu.config["route"]["rules"].as_array().unwrap()));

        // Even with a Voice node present, Normal mode routes proxy-voice via auto-udp (same as
        // proxy-udp), so Android omits unnecessary com.discord FindConnectionOwner IPC while still
        // rejecting Discord QUIC udp/443 and routing discord.media UDP cleanly.
        let with_voice = vec![
            mk_node("n1", "DE-1", NodeRole::Eu, false),
            mk_node("n2", "VOICE-1", NodeRole::Voice, false),
        ];
        let gen_voice = generate_singbox_config_android(
            Path::new("/nonexistent/android/files"),
            &with_voice,
            &[],
            &AppState::default(),
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();
        let voice_rules = gen_voice.config["route"]["rules"].as_array().unwrap();
        assert!(!has_pkg_rule(voice_rules));
        assert!(voice_rules.iter().any(|r| {
            r["action"] == "reject"
                && r["network"] == json!(["udp"])
                && r["port"] == json!([443])
                && r["domain_suffix"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|d| d == "discord.com"))
        }));
    }

    #[test]
    fn auto_prefers_direct_singbox_over_xray_bridge_at_comparable_metrics() {
        let mk_xray = |id: &str, tag: &str| {
            let mut n = mk_node(id, tag, NodeRole::Eu, false);
            n.needs_xray_bridge = true;
            n
        };
        let mk_metric = |tag: &str, ttfb_ms: u64, mbps: f64| NodeScanMetrics {
            tag: tag.into(),
            key: tag.into(),
            name: tag.into(),
            status_text: "OK".into(),
            ttfb_ms: Some(ttfb_ms),
            probe_bytes: 131_072,
            anti_tspu_ok: Some(true),
            exit_ip: None,
            country: None,
            gemini_status: None,
            openai_status: None,
            phase2_mbps: Some(mbps),
            measured_via_bridge: Some(tag.contains("xray")),
            udp_ok: None,
            udp_rtt_ms: None,
            udp_jitter_ms: None,
            udp_loss_pct: None,
            needs_fragment: None,
        };

        // Case 1: Comparable metrics -> direct sing-box beats Xray bridge even when Xray is slightly faster
        let nodes = vec![
            mk_xray("n1", "DE-xray"),
            mk_node("n2", "NL-direct", NodeRole::Eu, false),
        ];
        let mut cache = HashMap::new();
        cache.insert("DE-xray".into(), mk_metric("DE-xray", 150, 150.0));
        cache.insert("NL-direct".into(), mk_metric("NL-direct", 155, 140.0));
        let plan = build_selector_plan_with_cache(&nodes, &AppState::default(), Some(&cache)).unwrap();
        assert_eq!(plan.best_eu_tag.as_deref(), Some("NL-direct"));

        // Case 2: Direct node is severely throttled -> fast Xray bridge still wins cleanly
        cache.insert("NL-direct".into(), mk_metric("NL-direct", 150, 25.0));
        cache.insert("DE-xray".into(), mk_metric("DE-xray", 160, 180.0));
        let plan_fast_xray =
            build_selector_plan_with_cache(&nodes, &AppState::default(), Some(&cache)).unwrap();
        assert_eq!(plan_fast_xray.best_eu_tag.as_deref(), Some("DE-xray"));

        // Case 3: Cross-path or legacy None metrics must be ignored cleanly
        let mut legacy_cache = HashMap::new();
        let mut mismatched = mk_metric("NL-direct", 100, 300.0);
        mismatched.measured_via_bridge = None;
        legacy_cache.insert("NL-direct".into(), mismatched);
        let plan_legacy =
            build_selector_plan_with_cache(&nodes, &AppState::default(), Some(&legacy_cache)).unwrap();
        assert_eq!(plan_legacy.best_eu_tag, None);
    }

    #[test]
    fn auto_udp_prioritizes_hysteria2_then_native_then_bridged_and_rejects_udp443() {
        let mut hy = mk_node("n1", "VOICE-hy2", NodeRole::Voice, false);
        hy.protocol = "hysteria2".into();
        let mut native_vless = mk_node("n2", "DE-vless", NodeRole::Eu, false);
        native_vless.protocol = "vless".into();
        let mut bridged = mk_node("n3", "NL-xhttp", NodeRole::Eu, false);
        bridged.needs_xray_bridge = true;

        let nodes = vec![bridged, native_vless, hy];
        let plan = build_selector_plan(&nodes, &AppState::default()).unwrap();
        assert!(plan.has_auto_udp);
        assert_eq!(plan.udp_target, "auto-udp");
        assert_eq!(
            plan.auto_udp_tags,
            vec!["VOICE-hy2", "DE-vless", "NL-xhttp"]
        );
        assert!(plan.udp_outbounds.contains(&"DE-vless".to_string()));
        assert!(plan.udp_outbounds.contains(&"proxy-eu".to_string()));

        let ports = RuntimePorts {
            mixed_port: 17808,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
            sysproxy_port: None,
        };
        let xray_routes = vec![XrayBridgeRoute {
            node_id: "n3".to_string(),
            outbound_tag: "xray-NL-xhttp".to_string(),
            username: "xuser-0".to_string(),
            password: "secret".to_string(),
            port: 20170,
            is_fallback: false,
            is_frag_variant: false,
        }];
        let gen = generate_singbox_config_android(
            Path::new("/nonexistent/android/files"),
            &nodes,
            &xray_routes,
            &AppState::default(),
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();
        let rules = gen.config["route"]["rules"].as_array().unwrap();
        let udp443_rej_idx = rules
            .iter()
            .position(|r| {
                r["network"] == json!(["udp"])
                    && r["port"] == json!([443])
                    && r["action"] == "reject"
                    && r.get("rule_set").is_none()
                    && r.get("domain_suffix").is_none()
            })
            .expect("global proxied udp/443 reject rule missing");
        let udp_proxy_idx = rules
            .iter()
            .position(|r| r["network"] == json!(["udp"]) && r["outbound"] == "proxy-udp")
            .expect("proxy-udp rule missing");
        assert!(udp443_rej_idx < udp_proxy_idx);
    }

    #[cfg(windows)]
    #[test]
    fn real_binaries_validate_converted_singbox_and_xray_configs() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let singbox_exe = repo_root.join("bin").join("sing-box.exe");
        let xray_exe = repo_root.join("bin").join("xray.exe");
        if !singbox_exe.is_file() || !xray_exe.is_file() {
            return;
        }

        let sub_json = json!([
            {
                "remarks": "NL-Reality",
                "outbounds": [{
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": { "vnext": [{ "address": "nl1.example.invalid", "port": 443, "users": [{ "id": "11111111-1111-4111-8111-111111111111", "flow": "xtls-rprx-vision" }] }] },
                    "streamSettings": { "network": "tcp", "security": "reality", "realitySettings": { "serverName": "dl.google.com", "publicKey": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "shortId": "abcd" } }
                }]
            },
            {
                "remarks": "DE-WS-Frag",
                "outbounds": [{
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": { "vnext": [{ "address": "de-ws.example.invalid", "port": 443, "users": [{ "id": "22222222-2222-4222-8222-222222222222" }] }] },
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": { "serverName": "de-ws.example.invalid", "alpn": ["h2"] },
                        "wsSettings": { "path": "/ws", "headers": { "Host": "de-ws.example.invalid" } },
                        "finalmask": { "tcp": [{ "type": "fragment", "settings": { "packets": "tlshello" } }] }
                    }
                }]
            },
            {
                "remarks": "FR-gRPC",
                "outbounds": [{
                    "tag": "proxy",
                    "protocol": "trojan",
                    "settings": { "servers": [{ "address": "fr.example.invalid", "port": 443, "password": "pw" }] },
                    "streamSettings": {
                        "network": "grpc",
                        "security": "tls",
                        "tlsSettings": { "serverName": "fr.example.invalid" },
                        "grpcSettings": { "serviceName": "svc" }
                    }
                }]
            },
            {
                "remarks": "FI-HY2",
                "outbounds": [{
                    "tag": "proxy",
                    "protocol": "hysteria",
                    "settings": { "version": 2, "address": "fi.example.invalid", "port": 8443 },
                    "streamSettings": {
                        "network": "hysteria",
                        "security": "tls",
                        "tlsSettings": { "serverName": "fi.example.invalid" },
                        "hysteriaSettings": { "version": 2, "auth": "secret-auth" },
                        "finalmask": { "udp": [{ "type": "salamander", "settings": { "password": "sal" } }] }
                    }
                }]
            },
            {
                "remarks": "PL-XHTTP-Bridge",
                "outbounds": [{
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": { "vnext": [{ "address": "pl.example.invalid", "port": 443, "users": [{ "id": "33333333-3333-4333-8333-333333333333", "encryption": "none" }] }] },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "reality",
                        "realitySettings": { "serverName": "dl.google.com", "publicKey": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" },
                        "xhttpSettings": { "path": "/" }
                    }
                }]
            }
        ])
        .to_string();

        let nodes = crate::parser::parse_subscription_text(&sub_json).expect("sample sub must parse");
        let (xray_cfg, xray_routes) =
            crate::xray_gen::generate_xray_config(&nodes, 20170, "77.88.8.8")
                .expect("xhttp bridge must generate xray config");

        let tmp = std::env::temp_dir().join(format!("ambi_bin_chk_{}", random_hex(4)));
        let _ = std::fs::remove_dir_all(&tmp);
        let rules_dir = tmp.join("rules");
        let runtime_dir = tmp.join("runtime");
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::create_dir_all(&runtime_dir).unwrap();

        let paths = crate::paths::Paths::from_data_root(&tmp).unwrap();
        crate::store::ensure_user_rule_files_exist(&paths);
        for srs in ["geosite-category-ru.srs", "geoip-ru.srs"] {
            let src = repo_root.join("rules").join(srs);
            if src.is_file() {
                let _ = std::fs::copy(src, rules_dir.join(srs));
            }
        }

        let sb_gen = generate_singbox_config(
            &tmp,
            &nodes,
            &xray_routes,
            &AppState::default(),
            AppMode::Proxy,
            RuntimePorts {
                mixed_port: 17808,
                test_socks_port: 17899,
                telemetry_socks_port: 17901,
                clash_port: 19097,
                xray_bridge_port: 20170,
                sysproxy_port: None,
            },
            "secret1234567890".into(),
        )
        .unwrap();

        let sb_path = runtime_dir.join("sing-box.json");
        let xr_path = runtime_dir.join("xray.json");
        std::fs::write(&sb_path, serde_json::to_vec_pretty(&sb_gen.config).unwrap()).unwrap();
        std::fs::write(&xr_path, serde_json::to_vec_pretty(&xray_cfg).unwrap()).unwrap();

        let sb_out = std::process::Command::new(&singbox_exe)
            .args(["check", "-c"])
            .arg(&sb_path)
            .output()
            .expect("run sing-box check");
        assert!(
            sb_out.status.success(),
            "sing-box check failed: {}{}",
            String::from_utf8_lossy(&sb_out.stdout),
            String::from_utf8_lossy(&sb_out.stderr)
        );

        let xr_out = std::process::Command::new(&xray_exe)
            .args(["run", "-test", "-c"])
            .arg(&xr_path)
            .output()
            .expect("run xray -test");
        assert!(
            xr_out.status.success(),
            "xray -test failed: {}{}",
            String::from_utf8_lossy(&xr_out.stdout),
            String::from_utf8_lossy(&xr_out.stderr)
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn telemetry_inbound_auth_route_and_localhost_dot_reject_are_configured() {
        let nodes = vec![mk_node("n1", "DE-eu", NodeRole::Eu, false)];
        let ports = allocate_runtime_ports().expect("allocate_runtime_ports must succeed");
        assert!(ports.telemetry_socks_port > 0);
        let gen1 = generate_singbox_config_android(
            Path::new("/nonexistent/android/files"),
            &nodes,
            &[],
            &AppState::default(),
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();
        let gen2 = generate_singbox_config_android(
            Path::new("/nonexistent/android/files"),
            &nodes,
            &[],
            &AppState::default(),
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();

        assert!(!gen1.telemetry_socks_user.is_empty());
        assert!(!gen1.telemetry_socks_password.is_empty());
        assert_ne!(gen1.telemetry_socks_user, gen2.telemetry_socks_user);
        assert_ne!(gen1.telemetry_socks_password, gen2.telemetry_socks_password);

        let tel_in = gen1.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "socks-telemetry")
            .expect("socks-telemetry inbound must exist");
        assert_eq!(tel_in["type"], "socks");
        assert_eq!(tel_in["listen"], "127.0.0.1");
        assert_eq!(tel_in["listen_port"], ports.telemetry_socks_port);
        assert_eq!(
            tel_in["users"],
            json!([{
                "username": gen1.telemetry_socks_user,
                "password": gen1.telemetry_socks_password
            }])
        );

        let rules = gen1.config["route"]["rules"].as_array().unwrap();
        let dot_localhost_idx = rules
            .iter()
            .position(|r| {
                r["ip_cidr"] == json!(["127.0.0.0/8"])
                    && r["network"] == json!(["tcp", "udp"])
                    && r["port"] == json!([853])
                    && r["action"] == "reject"
            })
            .expect("127.0.0.0/8:853 reject rule must exist");
        let tel_route_idx = rules
            .iter()
            .position(|r| r["inbound"] == json!(["socks-telemetry"]) && r["outbound"] == "proxy-udp")
            .expect("socks-telemetry -> proxy-udp rule must exist");
        let priv_idx = rules
            .iter()
            .position(|r| r["inbound"].is_null() && r["ip_is_private"] == true)
            .expect("global ip_is_private rule must exist");

        assert!(
            dot_localhost_idx < priv_idx,
            "127.0.0.0/8:853 reject must precede ip_is_private"
        );
        assert!(
            tel_route_idx < priv_idx,
            "socks-telemetry -> proxy-udp must precede ip_is_private"
        );
    }

    #[test]
    fn ipv6_tun_security_guards_and_real_singbox_tun_check() {
        let mut insecure_node = mk_node("n1", "DE-insecure", NodeRole::Eu, false);
        insecure_node.insecure_tls = true;
        if let NodeBackend::SingBox(ref mut v) = insecure_node.backend {
            v["tls"] = json!({
                "enabled": true,
                "server_name": "de.example.invalid",
                "insecure": true
            });
        }
        let nodes = vec![insecure_node];

        // 1. Reserved selector tag "auto-eu" as manual_main_tag must not create a self-loop
        let state_loop = AppState {
            selected_main_tag: Some("auto-eu".to_string()),
            allow_insecure_tls: false,
            ..AppState::default()
        };
        let plan = build_selector_plan(&nodes, &state_loop).unwrap();
        assert!(plan.auto_mode_active);
        assert_eq!(plan.eu_target, "auto-eu");

        // 2. TrafficScenario::Bypass with no bypass nodes must fail explicitly
        let state_bypass = AppState {
            active_scenario: TrafficScenario::Bypass,
            ..AppState::default()
        };
        assert!(
            build_selector_plan(&nodes, &state_bypass).is_err(),
            "Bypass scenario without bypass nodes must return Err"
        );

        // 3. allow_insecure_tls = false strips tls.insecure; true preserves it
        let tmp = std::env::temp_dir().join(format!("ambi_ipv6_tun_{}", random_hex(4)));
        let _ = std::fs::remove_dir_all(&tmp);
        let paths = crate::paths::Paths::from_data_root(&tmp).unwrap();
        crate::store::ensure_user_rule_files_exist(&paths);
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
        for srs in ["geosite-category-ru.srs", "geoip-ru.srs"] {
            let src = repo_root.join("rules").join(srs);
            if src.is_file() {
                let _ = std::fs::copy(src, paths.rules_dir.join(srs));
            }
        }

        let ports = RuntimePorts {
            mixed_port: 17808,
            test_socks_port: 17899,
            telemetry_socks_port: 17902,
            clash_port: 19097,
            xray_bridge_port: 20170,
            sysproxy_port: None,
        };
        let gen_strict = generate_singbox_config(
            &tmp,
            &nodes,
            &[],
            &state_loop,
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();

        let ob_strict = gen_strict.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "DE-insecure")
            .unwrap();
        assert!(
            ob_strict["tls"].get("insecure").is_none(),
            "tls.insecure must be stripped when allow_insecure_tls=false"
        );

        // IPv4-only default Desktop TUN address (no fake IPv6 when NIC lacks IPv6) + mixed-in SSRF reject + user-block DNS NXDOMAIN
        let tun_in = gen_strict.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "tun-in")
            .unwrap();
        let tun_addrs = tun_in["address"].as_array().unwrap();
        assert_eq!(tun_addrs, &vec![json!("172.19.10.1/30")]);

        let dns_rules = gen_strict.config["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules
            .iter()
            .any(|r| r["rule_set"] == json!(["user-block"]) && r["rcode"] == "NXDOMAIN"));

        let route_rules = gen_strict.config["route"]["rules"].as_array().unwrap();
        assert!(route_rules
            .iter()
            .any(|r| r["inbound"] == json!(["mixed-in"]) && r["action"] == "reject"));

        let state_allow_insecure = AppState {
            allow_insecure_tls: true,
            ..AppState::default()
        };
        let gen_relaxed = generate_singbox_config(
            &tmp,
            &nodes,
            &[],
            &state_allow_insecure,
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();
        let ob_relaxed = gen_relaxed.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "DE-insecure")
            .unwrap();
        assert_eq!(ob_relaxed["tls"]["insecure"], true);

        // Validate generated Desktop IPv6 TUN config against real sing-box binary if present
        let singbox_exe = repo_root.join("bin").join("sing-box.exe");
        if singbox_exe.is_file() {
            let sb_path = paths.runtime_dir.join("sing-box-tun-check.json");
            std::fs::create_dir_all(&paths.runtime_dir).unwrap();
            std::fs::write(&sb_path, serde_json::to_vec_pretty(&gen_strict.config).unwrap())
                .unwrap();
            let sb_out = std::process::Command::new(&singbox_exe)
                .args(["check", "-c"])
                .arg(&sb_path)
                .output()
                .expect("run sing-box check on IPv6 TUN config");
            assert!(
                sb_out.status.success(),
                "sing-box check failed on IPv6 TUN config: {}{}",
                String::from_utf8_lossy(&sb_out.stdout),
                String::from_utf8_lossy(&sb_out.stderr)
            );
        }

        // Never globally reject external port 853 (breaks Android Private DNS / strict DoT).
        assert!(
            !route_rules.iter().any(|r| {
                r["port"] == json!([853])
                    && r["action"] == "reject"
                    && r.get("ip_cidr").is_none()
            }),
            "must not globally reject external port 853"
        );

        // Android TUN must remain IPv4-only gVisor with `local` dns-direct (even if state.stack is Mixed)
        let state_mixed = AppState {
            stack: TunStack::Mixed,
            ..state_loop.clone()
        };
        let gen_android = generate_singbox_config_android(
            &tmp,
            &nodes,
            &[],
            &state_mixed,
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();
        let android_tun = gen_android.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "tun-in")
            .unwrap();
        assert_eq!(android_tun["address"], json!(["172.19.10.1/30"]));
        assert_eq!(android_tun["stack"], "gvisor");
        let android_dns_direct = gen_android.config["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["tag"] == "dns-direct")
            .unwrap();
        assert_eq!(android_dns_direct["type"], "local");

        // mixed-in must always require configured random credentials on Desktop & Android,
        // and never expose unauthenticated sysproxy-in in TUN mode or on Android.
        for gen_cfg in [&gen_strict, &gen_android] {
            let inbounds = gen_cfg.config["inbounds"].as_array().unwrap();
            let mixed = inbounds.iter().find(|i| i["tag"] == "mixed-in").unwrap();
            assert_eq!(
                mixed["users"],
                json!([{
                    "username": state_loop.local_proxy_user,
                    "password": state_loop.local_proxy_password
                }])
            );
            assert!(inbounds.iter().all(|i| i["tag"] != "sysproxy-in"));
        }

        // Desktop Proxy mode with sysproxy_port keeps mixed-in authenticated and exposes sysproxy-in with SSRF guard.
        let proxy_ports = RuntimePorts {
            sysproxy_port: Some(17812),
            ..ports
        };
        let gen_desktop_proxy = generate_singbox_config(
            &tmp,
            &nodes,
            &[],
            &state_loop,
            AppMode::Proxy,
            proxy_ports,
            "secret1234567890".into(),
        )
        .unwrap();
        let dp_inbounds = gen_desktop_proxy.config["inbounds"].as_array().unwrap();
        let dp_mixed = dp_inbounds.iter().find(|i| i["tag"] == "mixed-in").unwrap();
        assert_eq!(dp_mixed["users"][0]["username"], state_loop.local_proxy_user);
        let dp_sys = dp_inbounds.iter().find(|i| i["tag"] == "sysproxy-in").unwrap();
        assert_eq!(dp_sys["listen_port"], 17812);
        assert!(dp_sys.get("users").is_none());
        let dp_rules = gen_desktop_proxy.config["route"]["rules"].as_array().unwrap();
        assert!(dp_rules.iter().any(|r| {
            r["inbound"] == json!(["mixed-in", "sysproxy-in"]) && r["action"] == "reject"
        }));
        if singbox_exe.is_file() {
            let dp_path = paths.runtime_dir.join("sing-box-proxy-check.json");
            std::fs::write(
                &dp_path,
                serde_json::to_vec_pretty(&gen_desktop_proxy.config).unwrap(),
            )
            .unwrap();
            let sb_out = std::process::Command::new(&singbox_exe)
                .args(["check", "-c"])
                .arg(&dp_path)
                .output()
                .expect("run sing-box check on Desktop Proxy config");
            assert!(
                sb_out.status.success(),
                "sing-box check failed on Desktop Proxy config: {}{}",
                String::from_utf8_lossy(&sb_out.stdout),
                String::from_utf8_lossy(&sb_out.stderr)
            );
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn anti_tspu_v2_dns_ai_mtu_udp_ranking_bypass_sort_and_real_core_validation() {
        let parsed = crate::parser::parse_subscription_text(
            "hy2://secret@hy.example.invalid:443?sni=cdn.example.invalid&obfs=salamander&obfs-password=obfspw&mport=20000-20010,8443&hop_interval=30s#DE-HY2-Hop\n\
             anytls://anypw@any.example.invalid:443?sni=any.example.invalid&fp=chrome#NL-AnyTLS\n\
             tuic://11111111-1111-4111-8111-111111111111:tuicpw@tuic.example.invalid:8443?sni=tuic.example.invalid&congestion_control=bbr&udp_relay_mode=native#FI-TUIC\n\
             vless://22222222-2222-4222-8222-222222222222@us.example.invalid:443?security=tls&sni=us.example.invalid#US-AI-TLS\n\
             vless://33333333-3333-4333-8333-333333333333@wl1.example.invalid:443?security=tls&sni=wl1.example.invalid#LTE-Slow\n\
             vless://44444444-4444-4444-8444-444444444444@wl2.example.invalid:443?security=tls&sni=wl2.example.invalid#LTE-Fast\n"
        )
        .expect("v2 nodes must parse");

        // Verify UDP quality ranking + sorted auto-bypass
        let mut cache = HashMap::new();
        for n in &parsed {
            let mut m = NodeScanMetrics {
                tag: n.tag.clone(),
                key: n.key.clone(),
                name: n.display_name.clone(),
                status_text: "OK".into(),
                ttfb_ms: Some(120),
                probe_bytes: 131_072,
                anti_tspu_ok: Some(true),
                exit_ip: None,
                country: None,
                gemini_status: None,
                openai_status: None,
                phase2_mbps: Some(100.0),
                measured_via_bridge: Some(false),
                udp_ok: Some(true),
                udp_rtt_ms: Some(80),
                udp_jitter_ms: Some(5),
                udp_loss_pct: Some(0),
                needs_fragment: None,
            };
            if n.protocol == "hysteria2" {
                // Broken UDP on HY2 must be demoted below working TUIC / VLESS
                m.udp_ok = Some(false);
                m.udp_rtt_ms = None;
                m.udp_loss_pct = Some(100);
            } else if n.protocol == "tuic" {
                m.udp_rtt_ms = Some(60);
                m.udp_jitter_ms = Some(3);
                m.udp_loss_pct = Some(0);
            } else if n.name.contains("LTE-Slow") {
                m.ttfb_ms = Some(420);
            } else if n.name.contains("LTE-Fast") {
                m.ttfb_ms = Some(95);
            }
            cache.insert(n.key.clone(), m);
        }

        let state = AppState {
            force_tls_fragment: true,
            ..AppState::default()
        };
        let plan = build_selector_plan_with_cache(&parsed, &state, Some(&cache)).unwrap();
        assert!(
            plan.auto_udp_tags.first().is_some_and(|t| t.contains("TUIC")),
            "Working TUIC must beat broken-UDP HY2 in auto-udp: {:?}",
            plan.auto_udp_tags
        );
        assert!(
            plan.auto_bypass_tags
                .first()
                .is_some_and(|t| t.contains("Fast")),
            "auto-bypass must be sorted by scan latency: {:?}",
            plan.auto_bypass_tags
        );

        let ports = RuntimePorts {
            mixed_port: 17808,
            sysproxy_port: None,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
        };
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let tmp = std::env::temp_dir().join(format!("ambi-v2-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("runtime")).unwrap();
        std::fs::create_dir_all(tmp.join("rules")).unwrap();
        for f in ["geosite-category-ru.srs", "geoip-ru.srs"] {
            let src = repo_root.join("rules").join(f);
            if src.is_file() {
                std::fs::copy(&src, tmp.join("rules").join(f)).unwrap();
            }
        }
        for name in ["user-direct.json", "user-eu.json", "user-us.json", "user-block.json"] {
            std::fs::write(
                tmp.join("rules").join(name),
                r#"{"version":2,"rules":[{"domain_suffix":["example.invalid"]}]}"#,
            )
            .unwrap();
        }

        // Desktop config: MTU 1400, dns-ai, dns-proxy, dns-bootstrap, force_tls_fragment, has_ipv6=true
        let gen_desk = generate_singbox_config_desktop_ex(
            &tmp,
            &repo_root.join("ui"),
            Some(&tmp.join("rules")),
            &parsed,
            &[],
            &state,
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
            None,
            Some("1.1.1.1"),
            true,
        )
        .unwrap();
        let desk_tun = gen_desk.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "tun-in")
            .unwrap();
        assert_eq!(desk_tun["mtu"], 1400);
        assert_eq!(
            desk_tun["address"],
            json!(["172.19.10.1/30", "fdfe:dcba:9876::1/126"])
        );
        assert_eq!(gen_desk.config["route"]["default_domain_resolver"], "dns-bootstrap");
        let dns_srvs = gen_desk.config["dns"]["servers"].as_array().unwrap();
        assert!(dns_srvs.iter().any(|s| s["tag"] == "dns-ai" && s["detour"] == "proxy-ai"));
        assert!(!dns_srvs.iter().any(|s| s["tag"] == "dns-proxy-backup"));
        assert!(dns_srvs.iter().any(|s| s["tag"] == "dns-proxy" && s["server"] == "1.1.1.1" && s["detour"] == "proxy-eu"));
        assert!(dns_srvs.iter().any(|s| s["tag"] == "dns-bootstrap" && s["server"] == "1.1.1.1"));
        let dns_rules = gen_desk.config["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().any(|r| r["rule_set"] == json!(["user-us"]) && r["server"] == "dns-ai"));
        assert!(dns_rules.iter().any(|r| r["rule_set"] == json!(["user-eu"]) && r["server"] == "dns-proxy"));
        let route_rules = gen_desk.config["route"]["rules"].as_array().unwrap();
        assert!(route_rules.iter().any(|r| r["inbound"] == json!(["mixed-in"]) && r["ip_is_private"] == true && r["action"] == "reject"));
        assert!(route_rules.iter().any(|r| r["inbound"] == json!(["mixed-in"]) && r["domain"] == json!(["localhost"]) && r["action"] == "reject"));
        assert!(route_rules.iter().any(|r| r["inbound"] == json!(["mixed-in"]) && r["ip_cidr"].as_array().is_some_and(|a| a.iter().any(|x| x == "::ffff:0:0/96") && a.iter().any(|x| x == "0.0.0.0/8"))));

        let anytls_ob = gen_desk.config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["type"] == "anytls")
            .unwrap();
        assert_eq!(anytls_ob["tls"]["fragment"], true);
        assert_eq!(anytls_ob["tls"]["record_fragment"], true);

        // Android config: MTU 1280, default_domain_resolver = dns-direct
        let gen_and = generate_singbox_config_android(
            &tmp,
            &parsed,
            &[],
            &state,
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
        )
        .unwrap();
        let and_tun = gen_and.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "tun-in")
            .unwrap();
        assert_eq!(and_tun["mtu"], 1280);
        assert_eq!(gen_and.config["route"]["default_domain_resolver"], "dns-direct");

        // Validate against the real sing-box binary when present
        let singbox_exe = repo_root.join("bin").join("sing-box.exe");
        if singbox_exe.is_file() && tmp.join("rules").join("geosite-category-ru.srs").is_file() {
            let cfg_path = tmp.join("runtime").join("v2-check.json");
            std::fs::write(&cfg_path, serde_json::to_vec_pretty(&gen_desk.config).unwrap()).unwrap();
            let sb_out = std::process::Command::new(&singbox_exe)
                .args(["check", "-c"])
                .arg(&cfg_path)
                .output()
                .expect("run sing-box check");
            assert!(
                sb_out.status.success(),
                "sing-box check failed on v2 config: {}{}",
                String::from_utf8_lossy(&sb_out.stdout),
                String::from_utf8_lossy(&sb_out.stderr)
            );
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn v1_0_16_udp_lossy_hy2_demoted_voice_follows_auto_udp_system_stack_and_dual_backend() {
        let sub = "\
            hy2://pw@hy2.example.invalid:443?sni=hy2.example.invalid#DE-HY2\n\
            vless://11111111-1111-4111-8111-111111111111@lt.example.invalid:443?type=xhttp&security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&sni=google.com#EU-Lithuania\n\
            vless://22222222-2222-4222-8222-222222222222@nl.example.invalid:443?type=tcp&security=tls&sni=nl.example.invalid#NL-TLS\n";
        let mut parsed = crate::parser::parse_subscription_text(sub).expect("parse v16 nodes");
        parsed[0].fallback_xray_outbound = Some(json!({
            "protocol": "hysteria",
            "settings": { "version": 2, "address": "hy2.example.invalid", "port": 443 },
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": { "serverName": "hy2.example.invalid" },
                "hysteriaSettings": { "version": 2, "auth": "pw" }
            }
        }));

        let mut cache = HashMap::new();
        cache.insert(
            parsed[0].key.clone(),
            NodeScanMetrics {
                tag: parsed[0].tag.clone(),
                key: parsed[0].key.clone(),
                name: parsed[0].display_name.clone(),
                status_text: "OK".into(),
                ttfb_ms: Some(150),
                probe_bytes: 131_072,
                anti_tspu_ok: Some(true),
                exit_ip: None,
                country: None,
                gemini_status: None,
                openai_status: None,
                phase2_mbps: Some(80.0),
                measured_via_bridge: Some(false),
                udp_ok: Some(true),
                udp_rtt_ms: Some(152),
                udp_jitter_ms: Some(11),
                udp_loss_pct: Some(5),
                needs_fragment: None,
            },
        );
        cache.insert(
            parsed[1].key.clone(),
            NodeScanMetrics {
                tag: parsed[1].tag.clone(),
                key: parsed[1].key.clone(),
                name: parsed[1].display_name.clone(),
                status_text: "OK".into(),
                ttfb_ms: Some(180),
                probe_bytes: 131_072,
                anti_tspu_ok: Some(true),
                exit_ip: None,
                country: None,
                gemini_status: None,
                openai_status: None,
                phase2_mbps: Some(95.0),
                measured_via_bridge: Some(true),
                udp_ok: Some(true),
                udp_rtt_ms: Some(60),
                udp_jitter_ms: Some(4),
                udp_loss_pct: Some(0),
                needs_fragment: None,
            },
        );

        let state = AppState {
            stack: TunStack::System,
            tun_mtu: Some(1360),
            ..AppState::default()
        };
        let plan = build_selector_plan_with_cache(&parsed, &state, Some(&cache)).unwrap();
        assert_eq!(plan.auto_udp_tags.first().map(String::as_str), Some(parsed[1].tag.as_str()));
        assert_eq!(plan.voice_target, "auto-udp");

        let manual_state = AppState {
            selected_main_tag: Some(parsed[1].tag.clone()),
            ..state.clone()
        };
        let manual_plan = build_selector_plan_with_cache(&parsed, &manual_state, Some(&cache)).unwrap();
        assert_eq!(manual_plan.udp_target, parsed[1].tag);
        assert_eq!(manual_plan.voice_target, parsed[1].tag);

        let xray_opts = crate::xray_gen::XrayGenOptions::default();
        let (xray_cfg, xray_routes) = crate::xray_gen::generate_xray_config_ex(&parsed, 20170, "77.88.8.8", &xray_opts)
            .expect("xray config must generate");
        assert!(xray_routes.iter().any(|r| r.node_id == parsed[0].id && r.is_fallback));

        let ports = RuntimePorts {
            mixed_port: 17808,
            sysproxy_port: None,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
        };
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let tmp = std::env::temp_dir().join(format!("ambi-v16-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("runtime")).unwrap();
        std::fs::create_dir_all(tmp.join("rules")).unwrap();
        for f in ["geosite-category-ru.srs", "geoip-ru.srs"] {
            let src = repo_root.join("rules").join(f);
            if src.is_file() {
                std::fs::copy(&src, tmp.join("rules").join(f)).unwrap();
            }
        }
        for name in ["user-direct.json", "user-eu.json", "user-us.json", "user-block.json"] {
            std::fs::write(
                tmp.join("rules").join(name),
                r#"{"version":2,"rules":[{"domain_suffix":["example.invalid"]}]}"#,
            )
            .unwrap();
        }

        let gen = generate_singbox_config_desktop_ex(
            &tmp,
            &repo_root.join("ui"),
            Some(&tmp.join("rules")),
            &parsed,
            &xray_routes,
            &state,
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
            None,
            Some("8.8.8.8"),
            false,
        )
        .unwrap();

        let tun = gen.config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == "tun-in")
            .unwrap();
        assert_eq!(tun["stack"], "system");
        assert_eq!(tun["mtu"], 1360);
        assert_eq!(tun["address"], json!(["172.19.10.1/30"]));

        let outbounds = gen.config["outbounds"].as_array().unwrap();
        let hy2_sel = outbounds.iter().find(|o| o["tag"] == parsed[0].tag).expect("dual selector");
        assert_eq!(hy2_sel["type"], "selector");
        assert_eq!(hy2_sel["default"], format!("{}-native", parsed[0].tag));
        assert!(outbounds.iter().any(|o| o["tag"] == format!("{}-bridge", parsed[0].tag)));
        assert!(outbounds.iter().any(|o| o["tag"] == format!("{}-frag", parsed[2].tag)));

        let singbox_exe = repo_root.join("bin").join("sing-box.exe");
        if singbox_exe.is_file() && tmp.join("rules").join("geosite-category-ru.srs").is_file() {
            let cfg_path = tmp.join("runtime").join("v16-sb.json");
            std::fs::write(&cfg_path, serde_json::to_vec_pretty(&gen.config).unwrap()).unwrap();
            let sb_out = std::process::Command::new(&singbox_exe)
                .args(["check", "-c"])
                .arg(&cfg_path)
                .output()
                .expect("run sing-box check");
            assert!(
                sb_out.status.success(),
                "sing-box check failed on v16 config: {}{}",
                String::from_utf8_lossy(&sb_out.stdout),
                String::from_utf8_lossy(&sb_out.stderr)
            );
        }
        let xray_exe = repo_root.join("bin").join("xray.exe");
        if xray_exe.is_file() {
            let x_path = tmp.join("runtime").join("v16-xray.json");
            std::fs::write(&x_path, serde_json::to_vec_pretty(&xray_cfg).unwrap()).unwrap();
            let xr_out = std::process::Command::new(&xray_exe)
                .args(["run", "-test", "-config"])
                .arg(&x_path)
                .output()
                .expect("run xray -test");
            assert!(
                xr_out.status.success(),
                "xray run -test failed on v16 config: {}{}",
                String::from_utf8_lossy(&xr_out.stdout),
                String::from_utf8_lossy(&xr_out.stderr)
            );
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn variant_a_dns_places_domain_policies_above_inverted_app_rule_and_variant_b_keeps_exclusions_first() {
        let tmp = std::env::temp_dir().join(format!("rfvpn_dns_ord_{}", random_hex(4)));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("rules")).unwrap();
        std::fs::create_dir_all(tmp.join("runtime")).unwrap();
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
        for name in ["user-direct.json", "user-eu.json", "user-us.json", "user-block.json"] {
            std::fs::write(
                tmp.join("rules").join(name),
                r#"{"version":2,"rules":[{"domain_suffix":["example.invalid"]}]}"#,
            )
            .unwrap();
        }
        let parsed = crate::parser::parse_subscription_text(
            "vless://11111111-1111-4111-8111-111111111111@de.example.invalid:443?encryption=none&security=tls&sni=de.example.invalid#DE",
        )
        .unwrap();
        let ports = RuntimePorts {
            mixed_port: 17808,
            sysproxy_port: None,
            test_socks_port: 17899,
            telemetry_socks_port: 17900,
            clash_port: 19097,
            xray_bridge_port: 18080,
        };

        let st_a = AppState {
            route_policy: RoutePolicy::VariantA,
            variant_a_apps: vec![AppRuleEntry {
                id: "a1".into(),
                label: "Chrome".into(),
                kind: AppMatchKind::ProcessName,
                pattern: "chrome.exe".into(),
                enabled: true,
            }],
            ..Default::default()
        };
        let gen_a = generate_singbox_config_desktop_ex(
            &tmp,
            &repo_root.join("ui"),
            Some(&tmp.join("rules")),
            &parsed,
            &[],
            &st_a,
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
            None,
            None,
            false,
        )
        .unwrap();
        let rules_a = gen_a.config["dns"]["rules"].as_array().unwrap();
        let idx_block = rules_a.iter().position(|r| r["rule_set"] == json!(["user-block"])).unwrap();
        let idx_us = rules_a.iter().position(|r| r["rule_set"] == json!(["user-us"])).unwrap();
        let idx_eu = rules_a.iter().position(|r| r["rule_set"] == json!(["user-eu"])).unwrap();
        let idx_ru = rules_a.iter().position(|r| r["domain_suffix"] == json!(RU_DIRECT_DOMAIN_SUFFIXES)).unwrap();
        let idx_va = rules_a
            .iter()
            .position(|r| {
                r["rules"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|sub| sub["invert"] == true))
            })
            .unwrap();
        assert!(idx_block < idx_va && idx_us < idx_va && idx_eu < idx_va && idx_ru < idx_va);

        let st_b = AppState {
            route_policy: RoutePolicy::VariantB,
            variant_b_excluded_apps: vec![AppRuleEntry {
                id: "b1".into(),
                label: "Game".into(),
                kind: AppMatchKind::ProcessName,
                pattern: "game.exe".into(),
                enabled: true,
            }],
            ..Default::default()
        };
        let gen_b = generate_singbox_config_desktop_ex(
            &tmp,
            &repo_root.join("ui"),
            Some(&tmp.join("rules")),
            &parsed,
            &[],
            &st_b,
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
            None,
            None,
            false,
        )
        .unwrap();
        let rules_b = gen_b.config["dns"]["rules"].as_array().unwrap();
        let idx_us_b = rules_b.iter().position(|r| r["rule_set"] == json!(["user-us"])).unwrap();
        let idx_vb = rules_b
            .iter()
            .position(|r| {
                r["rules"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|sub| sub["invert"] == false))
            })
            .unwrap();
        assert!(idx_vb < idx_us_b);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn desktop_local_direct_dns_and_cache_pass_real_singbox_check() {
        let tmp = std::env::temp_dir().join(format!("rfvpn_ldns_{}", random_hex(4)));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("rules")).unwrap();
        std::fs::create_dir_all(tmp.join("runtime")).unwrap();
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
        for name in ["geosite-category-ru.srs", "geoip-ru.srs"] {
            let src = repo_root.join("rules").join(name);
            if src.is_file() {
                std::fs::copy(&src, tmp.join("rules").join(name)).unwrap();
            }
        }
        for name in ["user-direct.json", "user-eu.json", "user-us.json", "user-block.json"] {
            std::fs::write(
                tmp.join("rules").join(name),
                r#"{"version":2,"rules":[{"domain_suffix":["example.invalid"]}]}"#,
            )
            .unwrap();
        }
        let parsed = crate::parser::parse_subscription_text(
            "vless://11111111-1111-4111-8111-111111111111@de.example.invalid:443?encryption=none&security=tls&sni=de.example.invalid#DE",
        )
        .unwrap();
        let ports = RuntimePorts {
            mixed_port: 17808,
            sysproxy_port: None,
            test_socks_port: 17899,
            telemetry_socks_port: 17900,
            clash_port: 19097,
            xray_bridge_port: 18080,
        };
        let gen = generate_singbox_config_desktop_with_local_dns(
            &tmp,
            &repo_root.join("ui"),
            Some(&tmp.join("rules")),
            Some(&tmp.join("runtime")),
            &parsed,
            &[],
            &AppState::default(),
            AppMode::Tun,
            ports,
            "secret1234567890".into(),
            None,
            Some("1.1.1.1"),
            false,
            Some(15353),
        )
        .unwrap();

        assert_eq!(gen.config["dns"]["independent_cache"], true);
        assert_eq!(gen.config["dns"]["cache_capacity"], 4096);
        let servers = gen.config["dns"]["servers"].as_array().unwrap();
        let dns_direct = servers.iter().find(|s| s["tag"] == "dns-direct").unwrap();
        assert_eq!(dns_direct["server"], "127.0.0.1");
        assert_eq!(dns_direct["server_port"], 15353);

        let sb_exe = repo_root.join("bin").join("sing-box.exe");
        if sb_exe.is_file() && tmp.join("rules").join("geosite-category-ru.srs").is_file() {
            let cfg_path = tmp.join("runtime").join("ldns-sb.json");
            std::fs::write(&cfg_path, serde_json::to_vec_pretty(&gen.config).unwrap()).unwrap();
            let sb_out = std::process::Command::new(&sb_exe)
                .args(["check", "-c"])
                .arg(&cfg_path)
                .output()
                .expect("run sing-box check");
            assert!(
                sb_out.status.success(),
                "sing-box check failed with local_direct_dns_port: {}{}",
                String::from_utf8_lossy(&sb_out.stdout),
                String::from_utf8_lossy(&sb_out.stderr)
            );
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn auto_ai_falls_back_when_all_nodes_are_reserve_and_udp_tops_up_untested() {
        let reserve_nodes = vec![
            mk_node("r1", "US-reserve-ai", NodeRole::AiUs, true),
            mk_node("r2", "DE-reserve-eu", NodeRole::Eu, true),
        ];
        let plan_all_reserve =
            build_selector_plan_with_cache(&reserve_nodes, &AppState::default(), None).unwrap();
        assert!(plan_all_reserve.has_auto_ai);
        assert_eq!(plan_all_reserve.auto_ai_tags, vec!["US-reserve-ai"]);

        // Single tested healthy UDP node + 2 untested native nodes: untested nodes top up auto-udp
        // right behind the tested leader so auto-udp never has a single point of failure.
        let partial_nodes = vec![
            mk_node("p1", "DE-tested", NodeRole::Eu, false),
            mk_node("p2", "NL-untested", NodeRole::Eu, false),
            mk_node("p3", "SE-untested", NodeRole::Eu, false),
        ];
        let mut partial_cache = HashMap::new();
        partial_cache.insert(
            "DE-tested".to_string(),
            NodeScanMetrics {
                tag: "DE-tested".into(),
                key: "DE-tested".into(),
                name: "DE-tested".into(),
                status_text: "OK".into(),
                ttfb_ms: Some(120),
                probe_bytes: 131_072,
                anti_tspu_ok: Some(true),
                exit_ip: None,
                country: None,
                gemini_status: None,
                openai_status: None,
                phase2_mbps: Some(90.0),
                measured_via_bridge: Some(false),
                udp_ok: Some(true),
                udp_rtt_ms: Some(40),
                udp_jitter_ms: Some(3),
                udp_loss_pct: Some(0),
                needs_fragment: None,
            },
        );
        let partial_plan =
            build_selector_plan_with_cache(&partial_nodes, &AppState::default(), Some(&partial_cache))
                .unwrap();
        assert_eq!(
            partial_plan.auto_udp_tags,
            vec!["DE-tested", "NL-untested", "SE-untested"]
        );
    }
}
