use crate::models::ControlInfo;
use crate::singbox_gen::SelectorPlan;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Deserialize)]
struct ConnectionsResponse {
    connections: Option<Vec<ClashConnection>>,
}

#[derive(Debug, Deserialize)]
struct ClashConnection {
    id: String,
    metadata: ClashMetadata,
    #[serde(default)]
    chains: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClashMetadata {
    host: Option<String>,
    destination_ip: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProxiesResponse {
    #[serde(default)]
    proxies: HashMap<String, ClashProxyEntry>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClashProxyEntry {
    #[serde(default, rename = "type")]
    pub proxy_type: String,
    pub now: Option<String>,
    #[serde(default)]
    pub all: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, Default)]
pub struct TrafficTick {
    #[serde(default)]
    pub up: u64,
    #[serde(default)]
    pub down: u64,
}

fn build_clash_client(timeout_secs: Option<u64>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(2));
    if let Some(secs) = timeout_secs {
        builder = builder.timeout(Duration::from_secs(secs));
    }
    builder.build().map_err(|e| format!("{e}"))
}

fn encode_uri_segment(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Queries active connections in sing-box Clash API and closes (`DELETE /connections/{id}`)
/// any socket matching `domain` so browsers/apps pick up updated `user-*.json` rules immediately.
pub async fn close_connections_for_domain(ctrl: &ControlInfo, domain: &str) -> Result<usize, String> {
    let clean_dom = domain.trim().trim_start_matches('.').to_lowercase();
    if clean_dom.is_empty() {
        return Ok(0);
    }

    let client = build_clash_client(Some(3))?;
    let base = format!("http://127.0.0.1:{}", ctrl.clash_port);
    let resp = client
        .get(format!("{base}/connections"))
        .bearer_auth(&ctrl.clash_secret)
        .send()
        .await
        .map_err(|e| format!("Clash API GET /connections failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Clash API вернул статус {}", resp.status()));
    }

    let body: ConnectionsResponse = resp
        .json()
        .await
        .map_err(|e| format!("Ошибка разбора /connections: {e}"))?;

    let mut closed = 0usize;
    if let Some(conns) = body.connections {
        for c in conns {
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

            if host_match || ip_match {
                let del_res = client
                    .delete(format!("{base}/connections/{}", c.id))
                    .bearer_auth(&ctrl.clash_secret)
                    .send()
                    .await;
                if let Ok(r) = del_res {
                    if r.status().is_success() {
                        closed += 1;
                    }
                }
            }
        }
    }

    Ok(closed)
}

/// Selectively closes active sing-box connections whose `chains` include any selector
/// in `target_chains` (for example `proxy-eu`, `proxy-ai`, `proxy-voice`) so long-lived
/// TCP/QUIC sockets immediately move onto the newly chosen node without dropping `direct` sockets.
pub async fn close_connections_by_chains(
    ctrl: &ControlInfo,
    target_chains: &[&str],
) -> Result<usize, String> {
    if target_chains.is_empty() {
        return Ok(0);
    }
    let client = build_clash_client(Some(3))?;
    let base = format!("http://127.0.0.1:{}", ctrl.clash_port);
    let resp = client
        .get(format!("{base}/connections"))
        .bearer_auth(&ctrl.clash_secret)
        .send()
        .await
        .map_err(|e| format!("Clash API GET /connections failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Clash API вернул статус {}", resp.status()));
    }

    let body: ConnectionsResponse = resp
        .json()
        .await
        .map_err(|e| format!("Ошибка разбора /connections: {e}"))?;

    let mut closed = 0usize;
    if let Some(conns) = body.connections {
        for c in conns {
            let matches_chain = c
                .chains
                .iter()
                .any(|ch| target_chains.iter().any(|t| ch == t));
            if matches_chain {
                let del_res = client
                    .delete(format!("{base}/connections/{}", c.id))
                    .bearer_auth(&ctrl.clash_secret)
                    .send()
                    .await;
                if let Ok(r) = del_res {
                    if r.status().is_success() {
                        closed += 1;
                    }
                }
            }
        }
    }

    Ok(closed)
}

pub async fn get_proxies_state(
    ctrl: &ControlInfo,
) -> Result<HashMap<String, ClashProxyEntry>, String> {
    let client = build_clash_client(Some(3))?;
    let base = format!("http://127.0.0.1:{}", ctrl.clash_port);
    let resp = client
        .get(format!("{base}/proxies"))
        .bearer_auth(&ctrl.clash_secret)
        .send()
        .await
        .map_err(|e| format!("Clash API GET /proxies failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Clash API GET /proxies статус {}", resp.status()));
    }

    let parsed: ProxiesResponse = resp
        .json()
        .await
        .map_err(|e| format!("Ошибка разбора /proxies: {e}"))?;
    Ok(parsed.proxies)
}

pub async fn select_proxy_group(
    ctrl: &ControlInfo,
    group: &str,
    target: &str,
) -> Result<(), String> {
    let client = build_clash_client(Some(3))?;
    let base = format!("http://127.0.0.1:{}", ctrl.clash_port);
    let url = format!("{base}/proxies/{}", encode_uri_segment(group));
    let resp = client
        .put(url)
        .bearer_auth(&ctrl.clash_secret)
        .json(&json!({ "name": target }))
        .send()
        .await
        .map_err(|e| format!("Clash API PUT /proxies/{group} failed: {e}"))?;

    if !resp.status().is_success() {
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "Не удалось переключить {group} на {target} ({st}): {body}"
        ));
    }
    Ok(())
}

/// Switches `proxy-eu`, `proxy-ai`, and `proxy-voice` in-place via Clash API without
/// restarting TUN, closing stale sockets only on selectors whose active target changed.
pub async fn apply_selector_plan_via_clash(
    ctrl: &ControlInfo,
    plan: &SelectorPlan,
) -> Result<usize, String> {
    let proxies = get_proxies_state(ctrl).await?;
    let desired = [
        ("proxy-eu", plan.eu_target.as_str()),
        ("proxy-ai", plan.ai_target.as_str()),
        ("proxy-voice", plan.voice_target.as_str()),
    ];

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
    for &(group, target) in &desired {
        let cur = proxies.get(group).and_then(|e| e.now.as_deref());
        if cur != Some(target) {
            select_proxy_group(ctrl, group, target).await?;
            changed_groups.push(group);
        }
    }

    if changed_groups.is_empty() {
        return Ok(0);
    }

    Ok(close_connections_by_chains(ctrl, &changed_groups)
        .await
        .unwrap_or(0))
}

#[derive(Debug, Deserialize)]
struct DelayProbeResponse {
    #[serde(default)]
    delay: u64,
}

/// Probes a Clash proxy group or outbound via `GET /proxies/{group}/delay` and returns `true`
/// when sing-box reports a positive latency within `timeout_ms`.
pub async fn probe_proxy_group_delay(ctrl: &ControlInfo, group: &str, timeout_ms: u64) -> bool {
    let client_timeout_secs = ((timeout_ms / 1000) + 2).max(3);
    let Ok(client) = build_clash_client(Some(client_timeout_secs)) else {
        return false;
    };
    let url = format!(
        "http://127.0.0.1:{}/proxies/{}/delay?timeout={}&url=https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204",
        ctrl.clash_port,
        encode_uri_segment(group),
        timeout_ms
    );
    let Ok(resp) = client
        .get(url)
        .bearer_auth(&ctrl.clash_secret)
        .send()
        .await
    else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    resp.json::<DelayProbeResponse>()
        .await
        .map(|d| d.delay > 0)
        .unwrap_or(false)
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
    let Ok(client) = build_clash_client(None) else {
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

    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let mut stream = resp.bytes_stream();
    while !cancel.load(Ordering::Relaxed) {
        let next = tokio::time::timeout(Duration::from_secs(2), stream.next()).await;
        match next {
            Ok(Some(Ok(chunk))) => {
                buf.extend_from_slice(&chunk);
                while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = buf.drain(..=pos).collect();
                    let trimmed = std::str::from_utf8(&line).unwrap_or("").trim();
                    if !trimmed.is_empty() {
                        if let Ok(tick) = serde_json::from_str::<TrafficTick>(trimmed) {
                            on_tick(tick);
                        }
                    }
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
