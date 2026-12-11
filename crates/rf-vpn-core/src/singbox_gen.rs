use crate::models::{
    AppMatchKind, AppMode, AppRuleEntry, AppState, Node, NodeBackend, NodeRole, NodeScanMetrics,
    RoutePolicy, TrafficScenario, TunStack, XrayBridgeRoute,
};
use crate::paths::Paths;
use crate::store::{load_scan_cache, load_scan_cache_at};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::TcpListener;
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

/// Allocates five non-overlapping loopback TCP ports for sing-box and Xray bridge.
pub fn allocate_runtime_ports() -> Result<RuntimePorts, String> {
    let mut held = Vec::with_capacity(5);
    let mixed_port = pick_free_port(DEFAULT_MIXED_INBOUND_PORT, &mut held)?;
    let test_socks_port = pick_free_port(DEFAULT_TEST_SOCKS_PORT, &mut held)?;
    let telemetry_socks_port = pick_free_port(0, &mut held)?;
    let clash_port = pick_free_port(DEFAULT_CLASH_API_PORT, &mut held)?;
    let xray_bridge_port = pick_free_port(crate::xray_gen::DEFAULT_XRAY_BRIDGE_PORT, &mut held)?;
    drop(held);
    Ok(RuntimePorts {
        mixed_port,
        test_socks_port,
        telemetry_socks_port,
        clash_port,
        xray_bridge_port,
    })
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

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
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
    let meta_by_tag: HashMap<&str, (&str, bool)> = nodes
        .iter()
        .map(|n| (n.tag.as_str(), (n.key.as_str(), n.needs_xray_bridge)))
        .collect();

    let mut top5: Vec<ScoredCandidate<'_>> = candidates
        .iter()
        .filter_map(|tag| {
            let (key, needs_xray_bridge) = meta_by_tag.get(tag.as_str()).copied()?;
            let metrics = scan_cache.get(key)?;
            // Never mix Xray-bridge and native sing-box measurements across path changes.
            if metrics.measured_via_bridge != Some(needs_xray_bridge) {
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
                needs_xray_bridge,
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
    let meta_by_tag: HashMap<&str, (&str, bool)> = nodes
        .iter()
        .map(|n| (n.tag.as_str(), (n.key.as_str(), n.needs_xray_bridge)))
        .collect();
    let mut ordered: Vec<(usize, u64, bool, String)> = candidates
        .iter()
        .enumerate()
        .map(|(idx, tag)| {
            let (ttfb, needs_xray) = meta_by_tag
                .get(tag.as_str())
                .copied()
                .map(|(k, xr)| {
                    let raw = cache.get(k).and_then(|m| m.ttfb_ms).unwrap_or(u64::MAX);
                    let eff = if xr && raw != u64::MAX {
                        ((raw as f64) / XRAY_BRIDGE_SCORE_FACTOR).round() as u64
                    } else {
                        raw
                    };
                    (eff, xr)
                })
                .unwrap_or((u64::MAX, false));
            (idx, ttfb, needs_xray, tag.clone())
        })
        .collect();
    ordered.sort_by(|a, b| {
        a.1.cmp(&b.1)
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.0.cmp(&b.0))
    });
    ordered.into_iter().map(|(_, _, _, tag)| tag).collect()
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
    let mut primary_regular_non_tiktok_tags: Vec<String> = Vec::new();
    let mut eu_urltest_tags: Vec<String> = Vec::new();
    let mut bypass_urltest_tags: Vec<String> = Vec::new();
    let mut all_bypass_tags: Vec<String> = Vec::new();
    let mut primary_ai_tags: Vec<String> = Vec::new();
    let mut all_ai_tags: Vec<String> = Vec::new();
    let mut primary_voice_tags: Vec<String> = Vec::new();
    let mut all_voice_tags: Vec<String> = Vec::new();

    for node in nodes {
        if node.role == NodeRole::Direct {
            continue;
        }
        let sb_tag = node.tag.clone();
        let is_tiktok = node.name.to_lowercase().contains("tiktok")
            || sb_tag.to_lowercase().contains("tiktok");
        all_active_tags.push(sb_tag.clone());
        if node.role != NodeRole::Bypass {
            non_bypass_active_tags.push(sb_tag.clone());
            if !node.is_reserve {
                primary_non_bypass_tags.push(sb_tag.clone());
                if !is_tiktok {
                    primary_regular_non_tiktok_tags.push(sb_tag.clone());
                }
            }
        }

        match node.role {
            NodeRole::Eu => {
                if !is_tiktok && !node.is_reserve {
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

    if eu_urltest_tags.is_empty() {
        eu_urltest_tags = primary_non_bypass_tags
            .iter()
            .filter(|t| !t.to_lowercase().contains("tiktok"))
            .cloned()
            .collect();
        if eu_urltest_tags.is_empty() {
            eu_urltest_tags = primary_non_bypass_tags.clone();
        }
        if eu_urltest_tags.is_empty() {
            eu_urltest_tags = non_bypass_active_tags
                .iter()
                .filter(|t| !t.to_lowercase().contains("tiktok"))
                .cloned()
                .collect();
        }
        if eu_urltest_tags.is_empty() {
            eu_urltest_tags = non_bypass_active_tags.clone();
        }
    }

    let has_auto_eu = !eu_urltest_tags.is_empty();
    let has_auto_bypass = !bypass_urltest_tags.is_empty();

    let key_by_tag: HashMap<&str, &str> = nodes
        .iter()
        .map(|n| (n.tag.as_str(), n.key.as_str()))
        .collect();
    let ai_urltest_tags: Vec<String> = if let Some(cache) = scan_cache {
        let gemini_ok: Vec<String> = primary_regular_non_tiktok_tags
            .iter()
            .filter(|tag| {
                key_by_tag
                    .get(tag.as_str())
                    .and_then(|k| cache.get(*k))
                    .is_some_and(|m| {
                        m.anti_tspu_ok == Some(true)
                            && is_gemini_ok_status(m.gemini_status.as_deref())
                    })
            })
            .cloned()
            .collect();
        if !gemini_ok.is_empty() {
            gemini_ok
        } else {
            let openai_ok: Vec<String> = primary_regular_non_tiktok_tags
                .iter()
                .filter(|tag| {
                    key_by_tag
                        .get(tag.as_str())
                        .and_then(|k| cache.get(*k))
                        .is_some_and(|m| {
                            m.anti_tspu_ok == Some(true)
                                && is_openai_ok_status(m.openai_status.as_deref())
                        })
                })
                .cloned()
                .collect();
            if !openai_ok.is_empty() {
                openai_ok
            } else {
                let alive_explicit_ai: Vec<String> = primary_ai_tags
                    .iter()
                    .filter(|tag| {
                        key_by_tag
                            .get(tag.as_str())
                            .and_then(|k| cache.get(*k))
                            .is_none_or(|m| m.anti_tspu_ok != Some(false))
                    })
                    .cloned()
                    .collect();
                if !alive_explicit_ai.is_empty() {
                    alive_explicit_ai
                } else {
                    primary_ai_tags.clone()
                }
            }
        }
    } else {
        primary_ai_tags.clone()
    };
    let has_auto_ai = !ai_urltest_tags.is_empty();

    let mut eu_outbounds = Vec::new();
    if has_auto_eu {
        eu_outbounds.push("auto-eu".to_string());
    }
    if has_auto_bypass {
        eu_outbounds.push("auto-bypass".to_string());
    }
    for t in &eu_urltest_tags {
        push_unique(&mut eu_outbounds, t.clone());
    }
    for t in &all_bypass_tags {
        push_unique(&mut eu_outbounds, t.clone());
    }
    for t in &all_active_tags {
        push_unique(&mut eu_outbounds, t.clone());
    }

    let mut ai_outbounds = Vec::new();
    if has_auto_ai {
        ai_outbounds.push("auto-ai".to_string());
    }
    if has_auto_bypass {
        ai_outbounds.push("auto-bypass".to_string());
    }
    for t in &ai_urltest_tags {
        push_unique(&mut ai_outbounds, t.clone());
    }
    for t in &all_ai_tags {
        push_unique(&mut ai_outbounds, t.clone());
    }
    push_unique(&mut ai_outbounds, "proxy-eu".to_string());
    for t in &all_bypass_tags {
        push_unique(&mut ai_outbounds, t.clone());
    }
    for t in &all_active_tags {
        push_unique(&mut ai_outbounds, t.clone());
    }

    let mut voice_outbounds = Vec::new();
    if has_auto_bypass {
        voice_outbounds.push("auto-bypass".to_string());
    }
    for t in &all_voice_tags {
        push_unique(&mut voice_outbounds, t.clone());
    }
    push_unique(&mut voice_outbounds, "proxy-eu".to_string());
    for t in &all_bypass_tags {
        push_unique(&mut voice_outbounds, t.clone());
    }
    for t in &all_active_tags {
        push_unique(&mut voice_outbounds, t.clone());
    }

    let node_by_tag: HashMap<&str, &Node> = nodes
        .iter()
        .map(|n| (n.tag.as_str(), n))
        .collect();
    let udp_base_pool = if !primary_regular_non_tiktok_tags.is_empty() {
        &primary_regular_non_tiktok_tags
    } else if !primary_non_bypass_tags.is_empty() {
        &primary_non_bypass_tags
    } else {
        &non_bypass_active_tags
    };
    let udp_protocol_tier = |n: &Node| -> u8 {
        if !n.needs_xray_bridge
            && matches!(
                n.protocol.as_str(),
                "hysteria2" | "hysteria" | "tuic" | "shadowsocks"
            )
        {
            0
        } else if !n.needs_xray_bridge {
            1
        } else {
            2
        }
    };
    let has_alive_udp = scan_cache.is_some_and(|cache| {
        udp_base_pool.iter().any(|tag| {
            node_by_tag
                .get(tag.as_str())
                .and_then(|n| {
                    cache
                        .get(&n.key)
                        .filter(|m| m.measured_via_bridge == Some(n.needs_xray_bridge))
                })
                .is_some_and(|m| m.anti_tspu_ok == Some(true))
        })
    });
    let mut udp_ranked: Vec<(u8, u8, u64, usize, String)> = udp_base_pool
        .iter()
        .enumerate()
        .filter_map(|(idx, tag)| {
            let node = node_by_tag.get(tag.as_str()).copied()?;
            let metric = scan_cache.and_then(|c| {
                c.get(&node.key)
                    .filter(|m| m.measured_via_bridge == Some(node.needs_xray_bridge))
            });
            let alive_rank = match metric.and_then(|m| m.anti_tspu_ok) {
                Some(true) => 0u8,
                None => {
                    if has_alive_udp {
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
            let ttfb = metric.and_then(|m| m.ttfb_ms).unwrap_or(u64::MAX);
            Some((udp_protocol_tier(node), alive_rank, ttfb, idx, tag.clone()))
        })
        .collect();
    udp_ranked.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    let mut auto_udp_tags: Vec<String> = Vec::new();
    let mut non_tier0_udp = 0usize;
    for (tier, _, _, _, tag) in udp_ranked {
        if tier == 0 {
            auto_udp_tags.push(tag);
        } else if non_tier0_udp < TOP5_SPEED_POOL_SIZE {
            auto_udp_tags.push(tag);
            non_tier0_udp += 1;
        }
    }
    let has_auto_udp = !auto_udp_tags.is_empty();
    let mut udp_outbounds = Vec::new();
    if has_auto_udp {
        udp_outbounds.push("auto-udp".to_string());
    }
    for t in &auto_udp_tags {
        push_unique(&mut udp_outbounds, t.clone());
    }
    push_unique(&mut udp_outbounds, "proxy-eu".to_string());
    if has_auto_bypass {
        push_unique(&mut udp_outbounds, "auto-bypass".to_string());
    }
    for t in &all_bypass_tags {
        push_unique(&mut udp_outbounds, t.clone());
    }
    for t in &all_active_tags {
        push_unique(&mut udp_outbounds, t.clone());
    }

    let scored_top5 = if has_auto_eu {
        scan_cache
            .map(|cache| select_best_top5_tags(nodes, &eu_urltest_tags, cache))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let best_eu_tag = scored_top5.first().cloned();
    let effective_auto_eu_tags = if scored_top5.is_empty() {
        eu_urltest_tags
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
    let effective_auto_ai_tags = if !scored_ai_top5.is_empty() {
        scored_ai_top5
    } else {
        let mut sorted = sort_tags_by_latency(nodes, &ai_urltest_tags, scan_cache);
        sorted.truncate(TOP5_SPEED_POOL_SIZE);
        sorted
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

    let manual_main_tag = state
        .selected_main_tag
        .as_deref()
        .filter(|tag| {
            *tag != "auto-bypass"
                && !all_bypass_tags.iter().any(|b| b == *tag)
                && eu_outbounds.iter().any(|x| x == tag)
        })
        .map(|s| s.to_string());
    let manual_ai_tag = state
        .selected_ai_tag
        .as_deref()
        .filter(|tag| {
            *tag != "auto-bypass"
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
    } else if let Some(ref best) = best_eu_tag {
        Some(best.clone())
    } else {
        non_bypass_active_tags.first().cloned()
    };

    let fallback_normal_ai: String = if has_auto_ai {
        "auto-ai".to_string()
    } else if let Some(ref best) = best_ai_tag {
        best.clone()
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
            let udp = if let Some(ref manual) = manual_main_tag {
                manual.clone()
            } else {
                fallback_normal_udp
            };
            let eu = manual_main_tag.unwrap_or(norm_fallback);
            let ai = manual_ai_tag.unwrap_or(fallback_normal_ai);
            let voice = best_voice_tag.unwrap_or_else(|| "proxy-eu".to_string());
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
                let ai_route = if has_auto_bypass && all_bypass_tags.iter().all(|b| b != &tag) {
                    "auto-bypass".to_string()
                } else if ai_outbounds.iter().any(|x| x == &tag) {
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
                let fb = fallback_normal_eu.unwrap_or_else(|| eu_outbounds[0].clone());
                // Never auto-switch onto Reserve without explicit user action
                (
                    fb,
                    "proxy-eu".to_string(),
                    "proxy-eu".to_string(),
                    "proxy-eu".to_string(),
                )
            }
        }
    };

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
        auto_ai_tags: effective_auto_ai_tags,
        auto_udp_tags,
        auto_bypass_tags: bypass_urltest_tags,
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
        bind_interface: Option<&'a str>,
    },
    Android,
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
    generate_singbox_config_inner(
        project_root,
        ConfigTarget::Desktop {
            ui_dir,
            bind_interface,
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
    let desktop_bind_iface: Option<&str> = match target {
        ConfigTarget::Desktop { bind_interface, .. } => {
            bind_interface.map(str::trim).filter(|s| !s.is_empty())
        }
        ConfigTarget::Android => None,
    };

    let test_socks_password = random_hex(12);
    let telemetry_socks_user = random_hex(6);
    let telemetry_socks_password = random_hex(12);
    if ports.telemetry_socks_port == 0 {
        return Err("Порт локальной телеметрии socks-telemetry не выделен".to_string());
    }
    let bridge_map: HashMap<&str, &XrayBridgeRoute> = xray_routes
        .iter()
        .map(|r| (r.node_id.as_str(), r))
        .collect();

    let mut outbounds: Vec<Value> = Vec::new();
    let mut all_tags: Vec<String> = Vec::new();
    let mut server_domains: BTreeSet<String> = BTreeSet::new();

    for node in nodes {
        if node.server.parse::<std::net::IpAddr>().is_err() {
            server_domains.insert(node.server.clone());
        }

        let sb_tag = node.tag.clone();
        let outbound_val = if node.needs_xray_bridge {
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
            socks_ob
        } else if let NodeBackend::SingBox(val) = &node.backend {
            let mut v = val.clone();
            v["tag"] = json!(sb_tag);
            if let Some(iface) = desktop_bind_iface {
                if v.get("bind_interface").is_none() && v.get("detour").is_none() {
                    v["bind_interface"] = json!(iface);
                }
            }
            v
        } else {
            return Err(format!(
                "Внутренний бэкенд узла '{}' ({}) несовместим с прямым запуском sing-box",
                node.display_name, node.tag
            ));
        };

        outbounds.push(outbound_val);
        all_tags.push(sb_tag);
    }

    let scan_cache = load_scan_cache_at(&project_root.join("runtime"));
    let plan = build_selector_plan_with_cache(nodes, state, Some(&scan_cache))?;

    let (urltest_interval, urltest_idle_timeout) = match target {
        ConfigTarget::Android => ("5m", "15m"),
        ConfigTarget::Desktop { .. } => ("3m", "10m"),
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
    for tag in &all_tags {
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
            "listen_port": ports.mixed_port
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

    if mode == AppMode::Tun {
        let stack_str = match state.stack {
            TunStack::Gvisor => "gvisor",
            TunStack::Mixed => "mixed",
        };
        let tun_inbound = match target {
            ConfigTarget::Desktop { .. } => json!({
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "rfvpn-tun",
                "address": ["172.19.10.1/30"],
                "mtu": 1480,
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
                    "255.255.255.255/32"
                ]
            }),
            ConfigTarget::Android => json!({
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.10.1/30"],
                "mtu": 1480,
                "auto_route": false,
                "strict_route": false,
                "stack": stack_str
            }),
        };
        inbounds.insert(0, tun_inbound);
    }

    let direct_dns_ip = if state.direct_dns.trim().is_empty() {
        "77.88.8.8"
    } else {
        state.direct_dns.trim()
    };

    let mut dns_rules: Vec<Value> = match target {
        ConfigTarget::Desktop { .. } => vec![json!({
            "process_name": ["xray.exe"],
            "server": "dns-direct"
        })],
        ConfigTarget::Android => Vec::new(),
    };
    if !server_domains.is_empty() {
        dns_rules.push(json!({
            "domain": server_domains.into_iter().collect::<Vec<_>>(),
            "server": "dns-direct"
        }));
    }

    if mode == AppMode::Tun {
        match target {
            ConfigTarget::Desktop { .. } => match state.route_policy {
                RoutePolicy::VariantA => {
                    if let Some(mut m) = build_tun_app_matcher(&state.variant_a_apps, true) {
                        m["server"] = json!("dns-direct");
                        dns_rules.push(m);
                    } else {
                        // No selected apps in VariantA: keep all TUN DNS queries on direct DNS
                        dns_rules.push(json!({
                            "inbound": ["tun-in"],
                            "server": "dns-direct"
                        }));
                    }
                }
                RoutePolicy::VariantB => {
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
        "domain_suffix": ["resolver.arpa", "in-addr.arpa", "ip6.arpa"],
        "action": "predefined",
        "rcode": "NXDOMAIN"
    }));
    dns_rules.push(json!({
        "query_type": ["HTTPS", "SVCB"],
        "action": "predefined",
        "rcode": "NOERROR"
    }));
    dns_rules.push(json!({
        "rule_set": ["user-direct"],
        "server": "dns-direct"
    }));
    dns_rules.push(json!({
        "rule_set": ["user-us"],
        "server": "dns-proxy"
    }));
    let rules_dir = project_root.join("rules");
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

    let direct_dns_server = match target {
        ConfigTarget::Desktop { .. } => {
            let mut srv = json!({
                "type": "udp",
                "tag": "dns-direct",
                "server": direct_dns_ip
            });
            if let Some(iface) = desktop_bind_iface {
                let is_loopback = direct_dns_ip
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
                if !is_loopback {
                    srv["bind_interface"] = json!(iface);
                }
            }
            srv
        }
        ConfigTarget::Android => json!({
            "type": "local",
            "tag": "dns-direct"
        }),
    };

    let dns = json!({
        "servers": [
            direct_dns_server,
            {
                "type": "https",
                "tag": "dns-proxy",
                "server": "1.1.1.1",
                "path": "/dns-query",
                "detour": "proxy-eu"
            }
        ],
        "rules": dns_rules,
        "final": "dns-proxy",
        "strategy": "ipv4_only"
    });

    let mut rules: Vec<Value> = vec![
        json!({"action": "sniff"}),
        json!({"protocol": "dns", "action": "hijack-dns"}),
        // Reject Android netd Opportunistic DoT probes to virtual TUN DNS subnet immediately
        // instead of letting `ip_is_private -> direct` time out on port 853.
        json!({
            "ip_cidr": ["172.19.10.0/30"],
            "port": [853],
            "action": "reject"
        }),
        json!({
            "ip_cidr": ["127.0.0.0/8"],
            "network": ["tcp", "udp"],
            "port": [853],
            "action": "reject"
        }),
    ];
    rules.extend(test_rules);
    rules.push(json!({
        "inbound": ["socks-telemetry"],
        "outbound": "proxy-udp"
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
    rules.push(json!({
        "protocol": "bittorrent",
        "outbound": "direct"
    }));
    rules.push(json!({
        "rule_set": ["user-block"],
        "action": "reject"
    }));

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

    rules.push(json!({
        "rule_set": ["user-direct"],
        "outbound": "direct"
    }));
    // Reject HTTP/3 QUIC for Gemini/AI domains so Chrome falls back to TCP rules reliably
    rules.push(json!({
        "rule_set": ["user-us"],
        "network": ["udp"],
        "port": [443],
        "action": "reject"
    }));
    // Reject HTTP/3 QUIC for YouTube so playback stays on smooth TCP/HTTP2 without UDP-over-TCP drops
    rules.push(json!({
        "domain_suffix": ["youtube.com", "googlevideo.com", "ytimg.com"],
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

    // Separate VOICE-UDP outbound for Discord UDP calls
    match target {
        ConfigTarget::Desktop { .. } => {
            rules.push(json!({
                "type": "logical",
                "mode": "and",
                "rules": [
                    {"network": ["udp"]},
                    {"process_path_regex": [r"(?i).*\\discord\\.*\.exe$"]}
                ],
                "outbound": "proxy-voice"
            }));
        }
        ConfigTarget::Android => {
            if plan.voice_target != "proxy-eu" && plan.voice_target != plan.eu_target {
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

    // Reject browser HTTP/3 QUIC on UDP/443 across all proxied traffic so browsers fall back to
    // clean TCP/HTTP2 rather than queueing QUIC-over-TCP inside VLESS/Trojan streams.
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

    let route = json!({
        "auto_detect_interface": true,
        "default_domain_resolver": "dns-direct",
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
            "secret": clash_secret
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
            backend: NodeBackend::SingBox(json!({
                "type": "vless",
                "tag": tag,
                "server": "example.invalid",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111"
            })),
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
        assert_eq!(auto_eu["interval"], "3m");
        assert_eq!(auto_eu["idle_timeout"], "10m");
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
        assert_eq!(auto_bypass["interval"], "3m");
        assert_eq!(auto_bypass["idle_timeout"], "10m");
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
        }];
        let ports = RuntimePorts {
            mixed_port: 17808,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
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
        }];
        let ports = RuntimePorts {
            mixed_port: 17808,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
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
        };
        let xray_routes = vec![XrayBridgeRoute {
            node_id: "n3".to_string(),
            outbound_tag: "xray-NL-xhttp".to_string(),
            username: "xuser-0".to_string(),
            password: "secret".to_string(),
            port: 20170,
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
        assert_eq!(auto_eu["interval"], "5m");
        assert_eq!(auto_eu["idle_timeout"], "15m");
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
    fn android_omits_discord_package_rule_unless_dedicated_voice_node_configured() {
        let ports = RuntimePorts {
            mixed_port: 17808,
            test_socks_port: 17899,
            telemetry_socks_port: 17901,
            clash_port: 19097,
            xray_bridge_port: 20170,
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

        // With dedicated Voice node, preserve com.discord UDP package matching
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
        assert!(has_pkg_rule(gen_voice.config["route"]["rules"].as_array().unwrap()));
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
        };
        let xray_routes = vec![XrayBridgeRoute {
            node_id: "n3".to_string(),
            outbound_tag: "xray-NL-xhttp".to_string(),
            username: "xuser-0".to_string(),
            password: "secret".to_string(),
            port: 20170,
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
            .position(|r| r["ip_is_private"] == true)
            .expect("ip_is_private rule must exist");

        assert!(
            dot_localhost_idx < priv_idx,
            "127.0.0.0/8:853 reject must precede ip_is_private"
        );
        assert!(
            tel_route_idx < priv_idx,
            "socks-telemetry -> proxy-udp must precede ip_is_private"
        );
    }
}
