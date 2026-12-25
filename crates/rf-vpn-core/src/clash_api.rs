use crate::models::ControlInfo;
use crate::singbox_gen::SelectorPlan;
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

#[derive(Debug, Deserialize)]
struct ConnectionsResponse {
    connections: Option<Vec<ClashConnectionInfo>>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClashConnectionInfo {
    pub id: String,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub start: Option<String>,
    pub metadata: ClashMetadataInfo,
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub rule: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClashMetadataInfo {
    #[serde(default)]
    pub network: String,
    #[serde(default, rename = "type")]
    pub conn_type: Option<String>,
    pub host: Option<String>,
    pub destination_ip: Option<String>,
    pub destination_port: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProxiesResponse {
    #[serde(default)]
    proxies: HashMap<String, ClashProxyEntry>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ClashDelayHistoryEntry {
    #[serde(default)]
    pub delay: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClashProxyEntry {
    #[serde(default, rename = "type")]
    pub proxy_type: String,
    pub now: Option<String>,
    #[serde(default)]
    pub all: Vec<String>,
    #[serde(default)]
    pub history: Vec<ClashDelayHistoryEntry>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, Default)]
pub struct TrafficTick {
    #[serde(default)]
    pub up: u64,
    #[serde(default)]
    pub down: u64,
}

static CLASH_HTTP_CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();

fn clash_http_client() -> Result<&'static reqwest::Client, String> {
    CLASH_HTTP_CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .no_proxy()
                .connect_timeout(Duration::from_secs(2))
                .pool_max_idle_per_host(16)
                .pool_idle_timeout(Duration::from_secs(60))
                .build()
                .map_err(|e| format!("{e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn encode_uri_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Fetches active connections from sing-box Clash API (`GET /connections`).
pub async fn get_connections(ctrl: &ControlInfo) -> Result<Vec<ClashConnectionInfo>, String> {
    let client = clash_http_client()?;
    let base = format!("http://127.0.0.1:{}", ctrl.clash_port);
    let resp = client
        .get(format!("{base}/connections"))
        .bearer_auth(&ctrl.clash_secret)
        .timeout(Duration::from_secs(3))
        .send()
        .await
        .map_err(|e| format!("Не удалось получить список соединений: {}", crate::http_safe::sanitize_reqwest_error(&e)))?;

    if !resp.status().is_success() {
        return Err(format!("Ядро вернуло ошибку HTTP {} при запросе соединений", resp.status().as_u16()));
    }

    let body: ConnectionsResponse = resp
        .json()
        .await
        .map_err(|_| "Ошибка разбора ответа ядра (/connections)".to_string())?;
    Ok(body.connections.unwrap_or_default())
}

/// Closes the given connection IDs in parallel (up to 16 concurrent `DELETE /connections/{id}`)
/// and returns the closed count.
pub async fn close_connections_by_ids(ctrl: &ControlInfo, ids: &[String]) -> Result<usize, String> {
    if ids.is_empty() {
        return Ok(0);
    }
    let client = clash_http_client()?.clone();
    let base = format!("http://127.0.0.1:{}", ctrl.clash_port);
    let secret = ctrl.clash_secret.clone();
    let results = stream::iter(ids.iter().cloned())
        .map(|id| {
            let client = client.clone();
            let base = base.clone();
            let secret = secret.clone();
            async move {
                client
                    .delete(format!("{base}/connections/{}", encode_uri_segment(&id)))
                    .bearer_auth(&secret)
                    .timeout(Duration::from_secs(3))
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
            }
        })
        .buffer_unordered(16)
        .collect::<Vec<bool>>()
        .await;
    Ok(results.into_iter().filter(|&ok| ok).count())
}

/// Queries active connections in sing-box Clash API and closes (`DELETE /connections/{id}`)
/// any socket matching `domain` so browsers/apps pick up updated `user-*.json` rules immediately.
pub async fn close_connections_for_domain(ctrl: &ControlInfo, domain: &str) -> Result<usize, String> {
    let clean_dom = domain.trim().trim_start_matches('.').to_lowercase();
    if clean_dom.is_empty() {
        return Ok(0);
    }

    let conns = get_connections(ctrl).await?;
    let ids: Vec<String> = conns
        .into_iter()
        .filter(|c| {
            let host_match = c
                .metadata
                .host
                .as_deref()
                .map(|h| {
                    let hl = h.to_lowercase();
                    hl == clean_dom || hl.ends_with(&format!(".{clean_dom}"))
                })
                .unwrap_or(false);
            let ip_match = c
                .metadata
                .destination_ip
                .as_deref()
                .map(|ip| ip.eq_ignore_ascii_case(&clean_dom))
                .unwrap_or(false);
            host_match || ip_match
        })
        .map(|c| c.id)
        .collect();
    close_connections_by_ids(ctrl, &ids).await
}

/// Selectively closes active sing-box connections whose `chains` include any tag
/// in `target_chains` (for example `proxy-eu`, `proxy-ai`, `proxy-udp`, or a demoted node tag)
/// so long-lived TCP/UDP sockets immediately move onto the newly chosen node.
pub async fn close_connections_by_chains(
    ctrl: &ControlInfo,
    target_chains: &[&str],
) -> Result<usize, String> {
    if target_chains.is_empty() {
        return Ok(0);
    }
    let conns = get_connections(ctrl).await?;
    let ids: Vec<String> = conns
        .into_iter()
        .filter(|c| c.chains.iter().any(|ch| target_chains.iter().any(|t| ch == t)))
        .map(|c| c.id)
        .collect();
    close_connections_by_ids(ctrl, &ids).await
}

pub async fn get_proxies_state(
    ctrl: &ControlInfo,
) -> Result<HashMap<String, ClashProxyEntry>, String> {
    let client = clash_http_client()?;
    let base = format!("http://127.0.0.1:{}", ctrl.clash_port);
    let resp = client
        .get(format!("{base}/proxies"))
        .bearer_auth(&ctrl.clash_secret)
        .timeout(Duration::from_secs(3))
        .send()
        .await
        .map_err(|e| format!("Не удалось получить состояние маршрутов: {}", crate::http_safe::sanitize_reqwest_error(&e)))?;

    if !resp.status().is_success() {
        return Err(format!("Ядро вернуло ошибку HTTP {} при запросе маршрутов", resp.status().as_u16()));
    }

    let parsed: ProxiesResponse = resp
        .json()
        .await
        .map_err(|_| "Ошибка разбора ответа ядра (/proxies)".to_string())?;
    Ok(parsed.proxies)
}

pub async fn select_proxy_group(
    ctrl: &ControlInfo,
    group: &str,
    target: &str,
) -> Result<(), String> {
    let client = clash_http_client()?;
    let base = format!("http://127.0.0.1:{}", ctrl.clash_port);
    let url = format!("{base}/proxies/{}", encode_uri_segment(group));
    let resp = client
        .put(url)
        .bearer_auth(&ctrl.clash_secret)
        .timeout(Duration::from_secs(3))
        .json(&json!({ "name": target }))
        .send()
        .await
        .map_err(|e| format!("Не удалось переключить группу {group}: {}", crate::http_safe::sanitize_reqwest_error(&e)))?;

    if !resp.status().is_success() {
        let st = resp.status();
        return Err(format!(
            "Не удалось переключить {group} на {target} (HTTP {})",
            st.as_u16()
        ));
    }
    Ok(())
}

/// Returns true when `entry` is an internal per-node dual-backend selector (`<tag>-native` / `<tag>-bridge`).
pub fn is_clash_group_tag(tag: &str) -> bool {
    matches!(
        tag,
        "auto-eu"
            | "auto-ai"
            | "auto-udp"
            | "auto-bypass"
            | "proxy-eu"
            | "proxy-ai"
            | "proxy-voice"
            | "proxy-udp"
            | "direct"
            | "direct-local"
    )
}

pub fn is_dual_backend_selector(entry: &ClashProxyEntry, tag: &str) -> bool {
    let nat = format!("{tag}-native");
    let br = format!("{tag}-bridge");
    entry.all.iter().any(|m| m == &nat) && entry.all.iter().any(|m| m == &br)
}

/// Resolves a selector/`urltest` outbound tag down to its active canonical node tag (up to 4 hops),
/// stopping at per-node dual-backend selectors (`<tag>-native` / `<tag>-bridge`) so callers always
/// receive the user-facing node tag `<tag>`.
pub fn resolve_clash_chain(
    proxies: &HashMap<String, ClashProxyEntry>,
    group: &str,
) -> Option<String> {
    let mut cur = proxies
        .get(group)?
        .now
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    for _ in 0..4 {
        if let Some(sub) = proxies.get(&cur) {
            if is_dual_backend_selector(sub, &cur) {
                break;
            }
            if let Some(inner) = sub.now.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                cur = inner.to_string();
                continue;
            }
        }
        break;
    }
    Some(cur)
}

/// Returns the latest non-zero Clash delay (ms) for a proxy or selector/urltest group.
pub fn lookup_proxy_delay_ms(
    proxies: &HashMap<String, ClashProxyEntry>,
    member: &str,
) -> Option<u64> {
    if let Some(d) = proxies
        .get(member)
        .and_then(|m| m.history.last())
        .map(|h| h.delay)
        .filter(|&d| d > 0)
    {
        return Some(d);
    }
    if let Some(sub_now) = proxies
        .get(member)
        .and_then(|m| m.now.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(d) = proxies
            .get(sub_now)
            .and_then(|m| m.history.last())
            .map(|h| h.delay)
            .filter(|&d| d > 0)
        {
            return Some(d);
        }
    }
    let leaf = resolve_clash_chain(proxies, member)?;
    if leaf == member {
        return None;
    }
    if let Some(d) = proxies
        .get(&leaf)
        .and_then(|m| m.history.last())
        .map(|h| h.delay)
        .filter(|&d| d > 0)
    {
        return Some(d);
    }
    let sub_now = proxies
        .get(&leaf)
        .and_then(|m| m.now.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    proxies
        .get(sub_now)
        .and_then(|m| m.history.last())
        .map(|h| h.delay)
        .filter(|&d| d > 0)
}

/// Computes positive byte deltas `(delta_rx_bytes, delta_tx_bytes)` across a set of currently
/// active connections tracked by `conn.id`, pruning closed IDs so closing a short UDP socket
/// never causes a false cumulative jump in telemetry logs.
pub fn compute_per_conn_byte_deltas(
    prev_by_id: &mut HashMap<String, (u64, u64)>,
    conns: &[&ClashConnectionInfo],
) -> (u64, u64) {
    let mut active_ids = std::collections::HashSet::with_capacity(conns.len());
    let mut delta_rx = 0u64;
    let mut delta_tx = 0u64;
    for c in conns {
        active_ids.insert(c.id.as_str());
        if let Some(&(prx, ptx)) = prev_by_id.get(&c.id) {
            delta_rx = delta_rx.saturating_add(c.download.saturating_sub(prx));
            delta_tx = delta_tx.saturating_add(c.upload.saturating_sub(ptx));
        } else {
            delta_rx = delta_rx.saturating_add(c.download);
            delta_tx = delta_tx.saturating_add(c.upload);
        }
    }
    prev_by_id.retain(|id, _| active_ids.contains(id.as_str()));
    for c in conns {
        prev_by_id.insert(c.id.clone(), (c.download, c.upload));
    }
    (delta_rx, delta_tx)
}

/// Formats `{group} delays: ...` for diagnostic reports.
/// Unlike the old `filter_map`, timed-out/untested members (`history` deleted by sing-box on error)
/// are preserved as `—`, the active `now` member is prefixed with `*` (never clipped by `max_members`),
/// and the line is always emitted whenever the group exists and has members.
pub fn format_group_delays_line(
    proxies: &HashMap<String, ClashProxyEntry>,
    group: &str,
    max_members: usize,
) -> Option<String> {
    let entry = proxies.get(group)?;
    if entry.all.is_empty() {
        return None;
    }
    let active = entry.now.as_deref();
    let limit = max_members.max(1);
    let mut selected: Vec<&str> = entry
        .all
        .iter()
        .take(limit)
        .map(String::as_str)
        .collect();
    if let Some(act) = active {
        if !act.is_empty() && !selected.contains(&act) && entry.all.iter().any(|m| m == act) {
            selected.push(act);
        }
    }
    let formatted: Vec<String> = selected
        .iter()
        .map(|&member| {
            let prefix = if active == Some(member) { "*" } else { "" };
            match lookup_proxy_delay_ms(proxies, member) {
                Some(ms) => format!("{prefix}{member}:{ms}ms"),
                None => format!("{prefix}{member}:—"),
            }
        })
        .collect();
    let omitted = entry.all.len().saturating_sub(selected.len());
    let suffix = if omitted > 0 {
        format!(" (+{omitted})")
    } else {
        String::new()
    };
    Some(format!("{group} delays: {}{suffix}", formatted.join(", ")))
}

pub const TELEMETRY_INBOUND_TAG: &str = "socks-telemetry";

/// Returns true when a Clash connection originated from the internal `socks-telemetry` probe inbound.
pub fn is_telemetry_connection(conn: &ClashConnectionInfo) -> bool {
    let type_match = conn.metadata.conn_type.as_deref().is_some_and(|t| {
        t.eq_ignore_ascii_case(TELEMETRY_INBOUND_TAG)
            || t.to_ascii_lowercase()
                .ends_with(&format!("/{TELEMETRY_INBOUND_TAG}"))
    });
    let rule_match = conn
        .rule
        .as_deref()
        .is_some_and(|r| r.contains(&format!("inbound={TELEMETRY_INBOUND_TAG}")));
    type_match || rule_match
}

/// Returns true when `chains` contains at least one proxied outbound (excluding `direct`, `direct-local`, `reject`, `dns-out`).
pub fn has_proxy_chain(chains: &[String]) -> bool {
    !chains.is_empty()
        && chains
            .iter()
            .any(|ch| !matches!(ch.as_str(), "direct" | "direct-local" | "reject" | "dns-out"))
}

/// Returns true when the Clash connection is a proxied UDP session (excluding telemetry, `direct`, `reject`, `dns-out`).
pub fn is_proxied_udp_connection(conn: &ClashConnectionInfo) -> bool {
    !is_telemetry_connection(conn)
        && conn.metadata.network.eq_ignore_ascii_case("udp")
        && has_proxy_chain(&conn.chains)
}

/// Switches `proxy-eu`, `proxy-ai`, `proxy-voice`, and `proxy-udp` in-place via Clash API without
/// restarting TUN, closing stale sockets only on selectors whose active target changed.
pub async fn apply_selector_plan_via_clash(
    ctrl: &ControlInfo,
    plan: &SelectorPlan,
) -> Result<usize, String> {
    let proxies = get_proxies_state(ctrl).await?;
    let mut desired = vec![
        ("proxy-eu", plan.eu_target.as_str()),
        ("proxy-ai", plan.ai_target.as_str()),
        ("proxy-voice", plan.voice_target.as_str()),
    ];
    if proxies.contains_key("proxy-udp") {
        desired.push(("proxy-udp", plan.udp_target.as_str()));
    }

    for &(group, target) in &desired {
        let entry = proxies.get(group).ok_or_else(|| {
            format!("Группа {group} отсутствует в запущенном ядре — переподключите VPN.")
        })?;
        if !entry.all.is_empty() && !entry.all.iter().any(|x| x == target) {
            return Err(format!(
                "Узел {target} ещё не загружен в запущенный VPN ({group}). Отключите и подключите VPN один раз для обновления конфигурации."
            ));
        }
    }

    let mut changed_groups: Vec<&str> = Vec::new();
    let mut switch_err: Option<String> = None;
    for &(group, target) in &desired {
        let cur = proxies.get(group).and_then(|e| e.now.as_deref());
        if cur != Some(target) {
            match select_proxy_group(ctrl, group, target).await {
                Ok(()) => changed_groups.push(group),
                Err(e) => {
                    switch_err = Some(e);
                    break;
                }
            }
        }
    }

    let closed = if changed_groups.is_empty() {
        0
    } else {
        close_connections_by_chains(ctrl, &changed_groups)
            .await
            .unwrap_or(0)
    };

    if let Some(err) = switch_err {
        return Err(err);
    }
    Ok(closed)
}

#[derive(Debug, Deserialize)]
struct DelayProbeResponse {
    #[serde(default)]
    delay: u64,
}

async fn probe_proxy_group_delay_url_ms(
    client: &reqwest::Client,
    ctrl: &ControlInfo,
    group: &str,
    timeout_ms: u64,
    encoded_probe_url: &str,
) -> Option<u64> {
    let url = format!(
        "http://127.0.0.1:{}/proxies/{}/delay?timeout={}&url={}",
        ctrl.clash_port,
        encode_uri_segment(group),
        timeout_ms,
        encoded_probe_url
    );
    let client_timeout = Duration::from_millis(timeout_ms.saturating_add(700).max(1500));
    let resp = client
        .get(url)
        .bearer_auth(&ctrl.clash_secret)
        .timeout(client_timeout)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<DelayProbeResponse>()
        .await
        .ok()
        .map(|d| d.delay)
        .filter(|&ms| ms > 0)
}

/// Fast single-URL Clash delay probe against one explicit URL (`https://...`).
/// Reserved for failover/watchdog only (never telemetry).
pub async fn probe_proxy_delay_url_ms(
    ctrl: &ControlInfo,
    proxy_name: &str,
    encoded_probe_url: &str,
    timeout_ms: u64,
) -> Option<u64> {
    let client = clash_http_client().ok()?;
    probe_proxy_group_delay_url_ms(client, ctrl, proxy_name, timeout_ms, encoded_probe_url).await
}

/// Fast single-URL Clash delay probe (`cp.cloudflare.com/generate_204`) with tight timeout.
/// Reserved for failover/watchdog only.
pub async fn probe_proxy_delay_fast_ms(
    ctrl: &ControlInfo,
    proxy_name: &str,
    timeout_ms: u64,
) -> Option<u64> {
    probe_proxy_delay_url_ms(
        ctrl,
        proxy_name,
        "https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204",
        timeout_ms,
    )
    .await
}

/// Probes concrete candidate proxy tags in parallel and returns as soon as the first healthy
/// member replies within `max_delay_ms`, immediately aborting all slower/hanging probes.
/// Bypasses sing-box 1.12.12's stale `/proxies/auto-*/delay` and `/group/auto-*/delay` behavior.
pub async fn probe_first_alive_member(
    ctrl: &ControlInfo,
    candidates: &[String],
    timeout_ms: u64,
    max_delay_ms: u64,
) -> Option<(String, u64)> {
    let mut seen = HashSet::new();
    let unique: Vec<String> = candidates
        .iter()
        .filter(|t| !t.is_empty() && !is_clash_group_tag(t) && seen.insert((*t).clone()))
        .cloned()
        .collect();
    if unique.is_empty() {
        return None;
    }

    let mut set = tokio::task::JoinSet::new();
    for member in unique {
        let ctrl_c = ctrl.clone();
        set.spawn(async move {
            let ms = probe_proxy_delay_fast_ms(&ctrl_c, &member, timeout_ms).await?;
            if ms <= max_delay_ms {
                Some((member, ms))
            } else {
                None
            }
        });
    }

    while let Some(res) = set.join_next().await {
        if let Ok(Some(winner)) = res {
            set.abort_all();
            return Some(winner);
        }
    }
    None
}

/// Probes a Clash proxy group or outbound via `GET /proxies/{group}/delay` using two independent
/// probe targets (`cp.cloudflare.com` with fallback to `www.gstatic.com`) and returns the latency
/// in milliseconds when reachable. Reserved for failover/watchdog only.
pub async fn probe_proxy_group_delay_ms(
    ctrl: &ControlInfo,
    group: &str,
    timeout_ms: u64,
) -> Option<u64> {
    let client = clash_http_client().ok()?;
    if let Some(ms) = probe_proxy_group_delay_url_ms(
        client,
        ctrl,
        group,
        timeout_ms,
        "https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204",
    )
    .await
    {
        return Some(ms);
    }
    probe_proxy_group_delay_url_ms(
        client,
        ctrl,
        group,
        timeout_ms,
        "https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204",
    )
    .await
}

/// Boolean convenience wrapper over `probe_proxy_group_delay_ms`.
pub async fn probe_proxy_group_delay(ctrl: &ControlInfo, group: &str, timeout_ms: u64) -> bool {
    probe_proxy_group_delay_ms(ctrl, group, timeout_ms)
        .await
        .is_some()
}

/// Reads newline-delimited JSON ticks (`{"up":u64,"down":u64}`) from sing-box 1.12 Clash API
/// `GET /traffic` HTTP stream until cancelled or disconnected.
pub async fn stream_clash_traffic<F>(
    ctrl: ControlInfo,
    cancel: Arc<AtomicBool>,
    mut on_tick: F,
) where
    F: FnMut(TrafficTick),
{
    let Ok(client) = clash_http_client() else {
        return;
    };
    let url = format!("http://127.0.0.1:{}/traffic", ctrl.clash_port);
    let Ok(resp) = client
        .get(url)
        .bearer_auth(&ctrl.clash_secret)
        .send()
        .await
    else {
        return;
    };
    if !resp.status().is_success() {
        return;
    }

    const MAX_TRAFFIC_BUF: usize = 64 * 1024;
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut stream = resp.bytes_stream();
    while !cancel.load(Ordering::Relaxed) {
        let next = tokio::time::timeout(Duration::from_secs(2), stream.next()).await;
        match next {
            Ok(Some(Ok(chunk))) => {
                if buf.len().saturating_add(chunk.len()) > MAX_TRAFFIC_BUF {
                    buf.clear();
                    if chunk.len() > MAX_TRAFFIC_BUF {
                        continue;
                    }
                }
                buf.extend_from_slice(&chunk);
                let mut cursor = 0usize;
                while let Some(rel_pos) = buf[cursor..].iter().position(|&b| b == b'\n') {
                    let line = &buf[cursor..cursor + rel_pos];
                    cursor += rel_pos + 1;
                    let trimmed = std::str::from_utf8(line).unwrap_or("").trim();
                    if !trimmed.is_empty() {
                        if let Ok(tick) = serde_json::from_str::<TrafficTick>(trimmed) {
                            on_tick(tick);
                        }
                    }
                }
                if cursor > 0 {
                    buf.drain(..cursor);
                }
            }
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => {
                // Keep looping so cancel_flag is rechecked cleanly even when idle
                continue;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy_entry(
        proxy_type: &str,
        now: Option<&str>,
        all: &[&str],
        delay: Option<u64>,
    ) -> ClashProxyEntry {
        ClashProxyEntry {
            proxy_type: proxy_type.to_string(),
            now: now.map(str::to_string),
            all: all.iter().map(|s| (*s).to_string()).collect(),
            history: delay
                .map(|d| vec![ClashDelayHistoryEntry { delay: d }])
                .unwrap_or_default(),
        }
    }

    #[test]
    fn format_group_delays_preserves_untested_zero_and_active_beyond_cap() {
        let mut proxies = HashMap::new();
        proxies.insert(
            "auto-udp".to_string(),
            proxy_entry(
                "URLTest",
                Some("DE-Fallback"),
                &["HY2-A", "HY2-B", "NL-Main", "DE-Fallback"],
                None,
            ),
        );
        proxies.insert("HY2-A".to_string(), proxy_entry("Hysteria2", None, &[], None));
        proxies.insert(
            "HY2-B".to_string(),
            proxy_entry("Hysteria2", None, &[], Some(0)),
        );
        proxies.insert(
            "NL-Main".to_string(),
            proxy_entry("VLESS", None, &[], Some(138)),
        );
        proxies.insert(
            "DE-Fallback".to_string(),
            proxy_entry("VLESS", None, &[], Some(112)),
        );

        let line = format_group_delays_line(&proxies, "auto-udp", 2).expect("line must exist");
        assert_eq!(
            line,
            "auto-udp delays: HY2-A:—, HY2-B:—, *DE-Fallback:112ms (+1)"
        );

        proxies.get_mut("NL-Main").unwrap().history.clear();
        proxies.insert(
            "auto-udp".to_string(),
            proxy_entry("URLTest", Some("HY2-A"), &["HY2-A", "HY2-B"], None),
        );
        let all_missing = format_group_delays_line(&proxies, "auto-udp", 8).unwrap();
        assert_eq!(all_missing, "auto-udp delays: *HY2-A:—, HY2-B:—");
    }

    #[test]
    fn resolve_clash_chain_and_udp_conn_filter() {
        let mut proxies = HashMap::new();
        proxies.insert(
            "proxy-udp".to_string(),
            proxy_entry("Selector", Some("auto-udp"), &["auto-udp"], None),
        );
        proxies.insert(
            "auto-udp".to_string(),
            proxy_entry("URLTest", Some("HY2-Node"), &["HY2-Node"], None),
        );
        proxies.insert(
            "HY2-Node".to_string(),
            proxy_entry("Hysteria2", None, &[], Some(74)),
        );
        assert_eq!(
            resolve_clash_chain(&proxies, "proxy-udp").as_deref(),
            Some("HY2-Node")
        );
        assert!(is_clash_group_tag("auto-eu"));
        assert!(is_clash_group_tag("auto-udp"));
        assert!(is_clash_group_tag("proxy-voice"));
        assert!(!is_clash_group_tag("HY2-Node"));
        assert!(!is_clash_group_tag("EU-Lithuania"));

        let proxied_udp = ClashConnectionInfo {
            id: "1".to_string(),
            upload: 100,
            download: 200,
            start: None,
            metadata: ClashMetadataInfo {
                network: "udp".to_string(),
                conn_type: Some("tun/tun-in".to_string()),
                host: None,
                destination_ip: None,
                destination_port: Some("9339".to_string()),
            },
            chains: vec!["HY2-Node".to_string(), "auto-udp".to_string(), "proxy-udp".to_string()],
            rule: Some("network=udp => route(proxy-udp)".to_string()),
        };
        let direct_udp = ClashConnectionInfo {
            chains: vec!["direct".to_string()],
            ..proxied_udp.clone()
        };
        let tcp_proxy = ClashConnectionInfo {
            metadata: ClashMetadataInfo {
                network: "tcp".to_string(),
                ..proxied_udp.metadata.clone()
            },
            ..proxied_udp.clone()
        };
        let telemetry_conn = ClashConnectionInfo {
            metadata: ClashMetadataInfo {
                network: "tcp".to_string(),
                conn_type: Some("socks/socks-telemetry".to_string()),
                ..proxied_udp.metadata.clone()
            },
            rule: Some("inbound=socks-telemetry => route(proxy-udp)".to_string()),
            ..proxied_udp.clone()
        };
        assert!(is_proxied_udp_connection(&proxied_udp));
        assert!(!is_proxied_udp_connection(&direct_udp));
        assert!(!is_proxied_udp_connection(&tcp_proxy));
        assert!(is_telemetry_connection(&telemetry_conn));
        assert!(!is_telemetry_connection(&proxied_udp));
    }

    #[test]
    fn per_conn_byte_deltas_ignore_closed_sockets_and_dual_selector_resolves_canonical_tag() {
        let mut prev = HashMap::new();
        let c1 = ClashConnectionInfo {
            id: "c1".into(),
            upload: 1000,
            download: 5000,
            start: None,
            metadata: ClashMetadataInfo {
                network: "udp".into(),
                conn_type: None,
                host: None,
                destination_ip: None,
                destination_port: None,
            },
            chains: vec!["EU-LT".into(), "auto-udp".into()],
            rule: None,
        };
        let c2 = ClashConnectionInfo {
            id: "c2".into(),
            upload: 200,
            download: 400,
            ..c1.clone()
        };
        let (rx1, tx1) = compute_per_conn_byte_deltas(&mut prev, &[&c1, &c2]);
        assert_eq!((rx1, tx1), (5400, 1200));

        // Short socket c2 closes while c1 grows by only +500/+100 -> must NOT jump to 5500!
        let c1_next = ClashConnectionInfo {
            upload: 1100,
            download: 5500,
            ..c1.clone()
        };
        let (rx2, tx2) = compute_per_conn_byte_deltas(&mut prev, &[&c1_next]);
        assert_eq!((rx2, tx2), (500, 100));
        assert_eq!(prev.len(), 1);

        // Dual-backend selector stops at canonical node tag and reads delay from `-native`
        let mut proxies = HashMap::new();
        proxies.insert(
            "proxy-udp".into(),
            proxy_entry("Selector", Some("auto-udp"), &["auto-udp"], None),
        );
        proxies.insert(
            "auto-udp".into(),
            proxy_entry("URLTest", Some("DE-HY2"), &["DE-HY2"], None),
        );
        proxies.insert(
            "DE-HY2".into(),
            proxy_entry("Selector", Some("DE-HY2-native"), &["DE-HY2-native", "DE-HY2-bridge"], None),
        );
        proxies.insert(
            "DE-HY2-native".into(),
            proxy_entry("Hysteria2", None, &[], Some(62)),
        );
        assert_eq!(resolve_clash_chain(&proxies, "proxy-udp").as_deref(), Some("DE-HY2"));
        assert_eq!(lookup_proxy_delay_ms(&proxies, "DE-HY2"), Some(62));
    }

    #[tokio::test]
    async fn probe_first_alive_member_returns_fast_winner_and_parallel_close_succeeds() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("GET /proxies/hang-node/delay") {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        let _ = sock.write_all(b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n").await;
                    } else if first_line.starts_with("GET /proxies/dead-node/delay") {
                        let _ = sock.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n").await;
                    } else if first_line.starts_with("GET /proxies/fast-node/delay") {
                        let body = r#"{"delay":85}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("DELETE /connections/") {
                        let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
                    }
                });
            }
        });

        let ctrl = ControlInfo {
            pid: 1,
            port: 0,
            token: String::new(),
            mixed_port: 0,
            local_proxy_user: String::new(),
            local_proxy_password: String::new(),
            sysproxy_port: None,
            test_socks_port: 0,
            test_socks_password: String::new(),
            telemetry_socks_port: 0,
            telemetry_socks_user: String::new(),
            telemetry_socks_password: String::new(),
            clash_port: port,
            clash_secret: "test-secret".to_string(),
            mode: crate::models::AppMode::Tun,
            local_proxy_only: false,
            route_policy: crate::models::RoutePolicy::VariantB,
            stack: None,
            tun_mtu: None,
            force_tls_fragment: None,
            allow_insecure_tls: None,
            role_overrides_hash: None,
            direct_dns: None,
            elevated: true,
            has_xray_bridge: false,
            system_proxy_applied: false,
            active_node_tags: Vec::new(),
            app_rules_hash: None,
            managed_by_service: false,
            scan_only: false,
        };

        let t0 = std::time::Instant::now();
        let winner = probe_first_alive_member(
            &ctrl,
            &[
                "auto-eu".to_string(), // must be ignored as group tag
                "hang-node".to_string(),
                "dead-node".to_string(),
                "fast-node".to_string(),
            ],
            2500,
            3000,
        )
        .await;
        assert_eq!(winner, Some(("fast-node".to_string(), 85)));
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "probe_first_alive_member must abort hanging probes immediately, took {:?}",
            t0.elapsed()
        );

        let ids: Vec<String> = (0..12).map(|i| format!("conn-{i}")).collect();
        let closed = close_connections_by_ids(&ctrl, &ids).await.unwrap();
        assert_eq!(closed, 12);

        server_task.abort();
    }
}
