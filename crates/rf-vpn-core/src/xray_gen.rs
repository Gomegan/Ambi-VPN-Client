use crate::models::{Node, NodeBackend, NodeRole, XrayBridgeRoute};
use rand::Rng;
use serde_json::{json, Value};
use std::net::IpAddr;

pub const DEFAULT_XRAY_BRIDGE_PORT: u16 = 20170;

fn random_pass() -> String {
    let mut rng = rand::thread_rng();
    let bytes: [u8; 16] = rng.gen();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const UNEXPECTED_SINKHOLE_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

const FORBIDDEN_XRAY_SECRET_OR_PATH_KEYS: &[&str] = &[
    "masterkeylog",
    "sslkeylog",
    "certificatefile",
    "keyfile",
    "echserverkeys",
    "certfile",
    "cafile",
    "cpath",
];

fn contains_forbidden_xray_key(val: &Value) -> Option<&'static str> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let low = k.to_ascii_lowercase();
                if let Some(&bad) = FORBIDDEN_XRAY_SECRET_OR_PATH_KEYS
                    .iter()
                    .find(|&&f| f == low)
                {
                    return Some(bad);
                }
                if let Some(hit) = contains_forbidden_xray_key(v) {
                    return Some(hit);
                }
            }
            None
        }
        Value::Array(items) => {
            for item in items {
                if let Some(hit) = contains_forbidden_xray_key(item) {
                    return Some(hit);
                }
            }
            None
        }
        _ => None,
    }
}

fn filter_object_keys(
    src: &serde_json::Map<String, Value>,
    allowed: &[&str],
) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    for &key in allowed {
        if let Some(val) = src.get(key) {
            out.insert(key.to_string(), val.clone());
        }
    }
    out
}

fn sanitize_string_headers(val: &Value) -> Option<Value> {
    let map = val.as_object()?;
    let mut out = serde_json::Map::new();
    for (k, v) in map {
        if let Some(s) = v.as_str() {
            let clean_k: String = k.chars().filter(|c| !c.is_control()).collect();
            let clean_v: String = s.chars().filter(|c| !c.is_control()).collect();
            if !clean_k.is_empty() {
                out.insert(clean_k, Value::String(clean_v));
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(Value::Object(out))
    }
}

fn sanitize_xray_tls_settings(val: &Value, allow_insecure_tls: bool) -> Value {
    let Some(src) = val.as_object() else {
        return json!({});
    };
    let mut out = filter_object_keys(
        src,
        &[
            "serverName",
            "alpn",
            "fingerprint",
            "show",
            "pinnedPeerCertificateChainSha256",
            "verifyPeerCertInNames",
            "echConfigList",
            "cipherSuites",
            "minVersion",
            "maxVersion",
        ],
    );
    if allow_insecure_tls && src.get("allowInsecure").and_then(|v| v.as_bool()) == Some(true) {
        out.insert("allowInsecure".to_string(), json!(true));
    }
    Value::Object(out)
}

fn sanitize_xray_reality_settings(val: &Value) -> Value {
    let Some(src) = val.as_object() else {
        return json!({});
    };
    Value::Object(filter_object_keys(
        src,
        &[
            "serverName",
            "fingerprint",
            "show",
            "publicKey",
            "password",
            "shortId",
            "spiderX",
            "mldsa65Verify",
        ],
    ))
}

fn sanitize_xray_sockopt_allowlist(val: &Value) -> serde_json::Map<String, Value> {
    let Some(src) = val.as_object() else {
        return serde_json::Map::new();
    };
    filter_object_keys(
        src,
        &[
            "tcpFastOpen",
            "tcpKeepAliveInterval",
            "tcpKeepAliveIdle",
            "tcpNoDelay",
            "tcpMptcp",
            "penetrate",
            "dialerProxy",
            "domainStrategy",
        ],
    )
}

fn sanitize_xray_finalmask(val: &Value) -> Value {
    let Some(src) = val.as_object() else {
        return json!({});
    };
    let mut out = serde_json::Map::new();
    for key in ["tcp", "udp"] {
        if let Some(arr) = src.get(key).and_then(|v| v.as_array()) {
            let mut clean_arr = Vec::new();
            for item in arr {
                if let Some(m) = item.as_object() {
                    let entry = filter_object_keys(m, &["type", "settings"]);
                    if !entry.is_empty() {
                        clean_arr.push(Value::Object(entry));
                    }
                }
            }
            if !clean_arr.is_empty() {
                out.insert(key.to_string(), Value::Array(clean_arr));
            }
        }
    }
    if let Some(qp) = src.get("quicParams") {
        if qp.is_object() {
            out.insert("quicParams".to_string(), qp.clone());
        }
    }
    Value::Object(out)
}

fn sanitize_xray_stream_settings_allowlist(
    val: &Value,
    allow_insecure_tls: bool,
    is_download_settings: bool,
) -> Value {
    let Some(src) = val.as_object() else {
        return json!({});
    };
    let mut out = serde_json::Map::new();
    if is_download_settings {
        for key in ["address", "port"] {
            if let Some(v) = src.get(key) {
                out.insert(key.to_string(), v.clone());
            }
        }
    }
    for key in ["network", "security"] {
        if let Some(v) = src.get(key).and_then(|x| x.as_str()) {
            out.insert(key.to_string(), json!(v));
        }
    }
    if let Some(tls) = src.get("tlsSettings") {
        out.insert(
            "tlsSettings".to_string(),
            sanitize_xray_tls_settings(tls, allow_insecure_tls),
        );
    }
    if let Some(reality) = src.get("realitySettings") {
        out.insert(
            "realitySettings".to_string(),
            sanitize_xray_reality_settings(reality),
        );
    }
    if let Some(so) = src.get("sockopt") {
        out.insert(
            "sockopt".to_string(),
            Value::Object(sanitize_xray_sockopt_allowlist(so)),
        );
    }
    if let Some(fm) = src.get("finalmask") {
        out.insert("finalmask".to_string(), sanitize_xray_finalmask(fm));
    }
    for key in ["tcpSettings", "rawSettings"] {
        if let Some(m) = src.get(key).and_then(|v| v.as_object()) {
            out.insert(key.to_string(), Value::Object(filter_object_keys(m, &["header"])));
        }
    }
    for key in ["wsSettings", "httpupgradeSettings"] {
        if let Some(m) = src.get(key).and_then(|v| v.as_object()) {
            let mut clean = filter_object_keys(
                m,
                &[
                    "path",
                    "host",
                    "maxEarlyData",
                    "earlyDataHeaderName",
                    "heartbeatPeriod",
                ],
            );
            if let Some(hdrs) = m.get("headers").and_then(sanitize_string_headers) {
                clean.insert("headers".to_string(), hdrs);
            }
            out.insert(key.to_string(), Value::Object(clean));
        }
    }
    if let Some(m) = src.get("grpcSettings").and_then(|v| v.as_object()) {
        out.insert(
            "grpcSettings".to_string(),
            Value::Object(filter_object_keys(
                m,
                &[
                    "serviceName",
                    "authority",
                    "multiMode",
                    "idle_timeout",
                    "health_check_timeout",
                    "permit_without_stream",
                    "initial_windows_size",
                    "user_agent",
                ],
            )),
        );
    }
    if let Some(m) = src.get("httpSettings").and_then(|v| v.as_object()) {
        let mut clean = filter_object_keys(
            m,
            &[
                "host",
                "path",
                "method",
                "read_idle_timeout",
                "health_check_timeout",
            ],
        );
        if let Some(hdrs) = m.get("headers").and_then(sanitize_string_headers) {
            clean.insert("headers".to_string(), hdrs);
        }
        out.insert("httpSettings".to_string(), Value::Object(clean));
    }
    if let Some(m) = src.get("kcpSettings").and_then(|v| v.as_object()) {
        out.insert(
            "kcpSettings".to_string(),
            Value::Object(filter_object_keys(
                m,
                &[
                    "mtu",
                    "tti",
                    "uplinkCapacity",
                    "downlinkCapacity",
                    "congestion",
                    "readBufferSize",
                    "writeBufferSize",
                    "header",
                    "seed",
                ],
            )),
        );
    }
    if let Some(m) = src.get("quicSettings").and_then(|v| v.as_object()) {
        out.insert(
            "quicSettings".to_string(),
            Value::Object(filter_object_keys(m, &["security", "key", "header"])),
        );
    }
    if let Some(m) = src.get("hysteriaSettings").and_then(|v| v.as_object()) {
        out.insert(
            "hysteriaSettings".to_string(),
            Value::Object(filter_object_keys(
                m,
                &["version", "auth", "udpIdleTimeout", "masquerade"],
            )),
        );
    }
    for key in ["xhttpSettings", "splithttpSettings"] {
        if let Some(m) = src.get(key).and_then(|v| v.as_object()) {
            let mut clean = filter_object_keys(
                m,
                &[
                    "host",
                    "path",
                    "mode",
                    "xPaddingBytes",
                    "noGRPCHeader",
                    "noSSEHeader",
                    "scMaxEachPostBytes",
                    "scMinPostsIntervalMs",
                    "scMaxBufferedPosts",
                    "scStreamUpServerSecs",
                    "xmux",
                ],
            );
            if let Some(hdrs) = m.get("headers").and_then(sanitize_string_headers) {
                clean.insert("headers".to_string(), hdrs);
            }
            if !is_download_settings {
                if let Some(dl) = m.get("downloadSettings") {
                    clean.insert(
                        "downloadSettings".to_string(),
                        sanitize_xray_stream_settings_allowlist(dl, allow_insecure_tls, true),
                    );
                }
                if let Some(extra_m) = m.get("extra").and_then(|v| v.as_object()) {
                    let mut clean_extra = filter_object_keys(
                        extra_m,
                        &[
                            "xPaddingBytes",
                            "noGRPCHeader",
                            "noSSEHeader",
                            "scMaxEachPostBytes",
                            "scMinPostsIntervalMs",
                            "scMaxBufferedPosts",
                            "scStreamUpServerSecs",
                            "xmux",
                        ],
                    );
                    if let Some(hdrs) = extra_m.get("headers").and_then(sanitize_string_headers) {
                        clean_extra.insert("headers".to_string(), hdrs);
                    }
                    if let Some(dl) = extra_m.get("downloadSettings") {
                        clean_extra.insert(
                            "downloadSettings".to_string(),
                            sanitize_xray_stream_settings_allowlist(dl, allow_insecure_tls, true),
                        );
                    }
                    if !clean_extra.is_empty() {
                        clean.insert("extra".to_string(), Value::Object(clean_extra));
                    }
                }
            }
            out.insert(key.to_string(), Value::Object(clean));
        }
    }
    Value::Object(out)
}

/// Strictly allowlists an untrusted Xray outbound JSON object and refuses any local file path /
/// TLS keylog directive (`masterKeyLog`, `certificateFile`, `keyFile`, etc.) anywhere in the tree.
pub fn sanitize_xray_outbound_value(
    raw: &Value,
    allow_insecure_tls: bool,
) -> Result<Value, String> {
    let Some(src) = raw.as_object() else {
        return Err("некорректный объект outbound Xray".to_string());
    };
    if let Some(bad_key) = contains_forbidden_xray_key(raw) {
        return Err(format!(
            "запрещённое поле безопасности/файловой системы ({bad_key}) в профиле Xray"
        ));
    }
    let mut out = filter_object_keys(src, &["tag", "protocol", "settings"]);
    if let Some(mux_m) = src.get("mux").and_then(|v| v.as_object()) {
        let clean_mux = filter_object_keys(
            mux_m,
            &["enabled", "concurrency", "xudpConcurrency", "xudpProxyUDP443"],
        );
        if !clean_mux.is_empty() {
            out.insert("mux".to_string(), Value::Object(clean_mux));
        }
    }
    if let Some(stream) = src.get("streamSettings") {
        out.insert(
            "streamSettings".to_string(),
            sanitize_xray_stream_settings_allowlist(stream, allow_insecure_tls, false),
        );
    }
    Ok(Value::Object(out))
}

fn sanitize_xray_sockopt(
    sockopt: &mut Value,
    keep_dialer_proxy: Option<&str>,
    is_ipv6_host: bool,
) {
    let Some(map) = sockopt.as_object_mut() else {
        return;
    };
    // Privileged Linux/routing socket options fail with EPERM / BindError on unprivileged Android
    map.remove("mark");
    map.remove("interface");
    map.remove("tproxy");

    // Always enforce safe domainStrategy so untrusted JSON cannot force unexpected IPv6/AsIs leaks.
    let strategy = if is_ipv6_host { "UseIPv4v6" } else { "UseIPv4" };
    map.insert("domainStrategy".to_string(), json!(strategy));

    match keep_dialer_proxy {
        Some(tag) if !tag.is_empty() => {
            map.insert("dialerProxy".to_string(), json!(tag));
        }
        _ => {
            map.remove("dialerProxy");
        }
    }
}

fn strip_insecure_tls_from_stream(stream_map: &mut serde_json::Map<String, Value>) {
    if let Some(tls) = stream_map
        .get_mut("tlsSettings")
        .and_then(|v| v.as_object_mut())
    {
        tls.remove("allowInsecure");
    }
}

fn migrate_deprecated_transport_host(stream_map: &mut serde_json::Map<String, Value>) {
    for key in ["wsSettings", "httpupgradeSettings"] {
        let Some(tr_map) = stream_map.get_mut(key).and_then(|v| v.as_object_mut()) else {
            continue;
        };
        let mut extracted_host: Option<String> = None;
        let mut remove_headers_obj = false;
        if let Some(headers) = tr_map.get_mut("headers").and_then(|v| v.as_object_mut()) {
            let host_keys: Vec<String> = headers
                .keys()
                .filter(|k| k.eq_ignore_ascii_case("host"))
                .cloned()
                .collect();
            for hk in host_keys {
                if let Some(v) = headers.remove(&hk) {
                    if extracted_host.is_none() {
                        if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            extracted_host = Some(s.to_string());
                        }
                    }
                }
            }
            if headers.is_empty() {
                remove_headers_obj = true;
            }
        }
        if remove_headers_obj {
            tr_map.remove("headers");
        }
        if let Some(host) = extracted_host {
            let has_host = tr_map
                .get("host")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            if !has_host {
                tr_map.insert("host".to_string(), json!(host));
            }
        }
    }
}

fn sanitize_outbound_stream_settings(
    ob: &mut Value,
    keep_dialer_proxy: Option<&str>,
    is_ipv6_host: bool,
    allow_insecure_tls: bool,
) {
    let Some(ob_map) = ob.as_object_mut() else {
        return;
    };
    // Strip legacy routing/binding overrides from untrusted subscription JSON.
    ob_map.remove("proxySettings");
    ob_map.remove("sendThrough");

    // Xray strictly requires `"encryption": "none"` on every VLESS user entry;
    // some subscription JSON profiles omit it (sing-box tolerates omission, Xray fails `-test`).
    if ob_map
        .get("protocol")
        .and_then(|v| v.as_str())
        .is_some_and(|p| p.eq_ignore_ascii_case("vless"))
    {
        if let Some(vnext) = ob_map
            .get_mut("settings")
            .and_then(|v| v.get_mut("vnext"))
            .and_then(|v| v.as_array_mut())
        {
            for srv in vnext {
                if let Some(users) = srv.get_mut("users").and_then(|v| v.as_array_mut()) {
                    for user in users {
                        if let Some(u_map) = user.as_object_mut() {
                            let missing_enc = u_map
                                .get("encryption")
                                .and_then(|v| v.as_str())
                                .map(|s| s.trim().is_empty())
                                .unwrap_or(true);
                            if missing_enc {
                                u_map.insert("encryption".to_string(), json!("none"));
                            }
                        }
                    }
                }
            }
        }
    }

    let stream_val = ob_map
        .entry("streamSettings".to_string())
        .or_insert_with(|| json!({}));
    if let Some(stream_map) = stream_val.as_object_mut() {
        let sockopt_val = stream_map
            .entry("sockopt".to_string())
            .or_insert_with(|| json!({}));
        sanitize_xray_sockopt(sockopt_val, keep_dialer_proxy, is_ipv6_host);
        if !allow_insecure_tls {
            strip_insecure_tls_from_stream(stream_map);
        }
        migrate_deprecated_transport_host(stream_map);

        // Xray 26.x rejects `finalmask.tcp` fragment entries without an explicit non-zero `length`/`lengths`.
        if let Some(tcp_masks) = stream_map
            .get_mut("finalmask")
            .and_then(|v| v.get_mut("tcp"))
            .and_then(|v| v.as_array_mut())
        {
            for mask in tcp_masks {
                let is_frag = mask
                    .get("type")
                    .and_then(|v| v.as_str())
                    .is_some_and(|t| t.eq_ignore_ascii_case("fragment"));
                if is_frag {
                    let settings = mask
                        .as_object_mut()
                        .map(|m| m.entry("settings".to_string()).or_insert_with(|| json!({})));
                    if let Some(s_map) = settings.and_then(|v| v.as_object_mut()) {
                        let has_len = s_map.contains_key("length") || s_map.contains_key("lengths");
                        if !has_len {
                            s_map.insert("length".to_string(), json!("10-20"));
                        }
                        let has_int =
                            s_map.contains_key("interval") || s_map.contains_key("intervals");
                        if !has_int {
                            s_map.insert("interval".to_string(), json!("10-20"));
                        }
                    }
                }
            }
        }

        // Also sanitize nested `downloadSettings.sockopt` and TLS for XHTTP / SplitHTTP XMUX profiles
        // (both top-level `downloadSettings` and inside `extra.downloadSettings`).
        for key in ["xhttpSettings", "splithttpSettings"] {
            if let Some(xhttp_map) = stream_map.get_mut(key).and_then(|v| v.as_object_mut()) {
                if let Some(dl_map) = xhttp_map
                    .get_mut("downloadSettings")
                    .and_then(|v| v.as_object_mut())
                {
                    let dl_sockopt = dl_map
                        .entry("sockopt".to_string())
                        .or_insert_with(|| json!({}));
                    sanitize_xray_sockopt(dl_sockopt, keep_dialer_proxy, is_ipv6_host);
                    if !allow_insecure_tls {
                        strip_insecure_tls_from_stream(dl_map);
                    }
                }
                if let Some(dl_map) = xhttp_map
                    .get_mut("extra")
                    .and_then(|v| v.get_mut("downloadSettings"))
                    .and_then(|v| v.as_object_mut())
                {
                    let dl_sockopt = dl_map
                        .entry("sockopt".to_string())
                        .or_insert_with(|| json!({}));
                    sanitize_xray_sockopt(dl_sockopt, keep_dialer_proxy, is_ipv6_host);
                    if !allow_insecure_tls {
                        strip_insecure_tls_from_stream(dl_map);
                    }
                }
            }
        }
    }
}

/// Returns true if an Xray outbound can safely be wrapped with client-side TCP `tlshello`
/// fragmentation (no `dialerProxy`, no existing `finalmask.tcp`, TCP-like TLS/REALITY transport).
pub fn xray_outbound_supports_frag_retry(ob: &Value) -> bool {
    let proto = ob
        .get("protocol")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(proto.as_str(), "vless" | "trojan" | "vmess") {
        return false;
    }
    let Some(stream_map) = ob.get("streamSettings").and_then(|v| v.as_object()) else {
        return false;
    };
    let has_dialer = stream_map
        .get("sockopt")
        .and_then(|so| so.get("dialerProxy"))
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    if has_dialer {
        return false;
    }
    let security = stream_map
        .get("security")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(security.as_str(), "tls" | "reality") {
        return false;
    }
    let net = stream_map
        .get("network")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".to_string());
    if !matches!(
        net.as_str(),
        "" | "tcp" | "raw" | "ws" | "websocket" | "httpupgrade" | "grpc" | "xhttp" | "splithttp"
    ) {
        return false;
    }
    let already_has_tcp_fm = stream_map
        .get("finalmask")
        .and_then(|fm| fm.get("tcp"))
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty());
    !already_has_tcp_fm
}

fn maybe_inject_tls_fragment_finalmask(ob: &mut Value, has_dialer_proxy: bool) {
    if has_dialer_proxy {
        return;
    }
    let proto = ob
        .get("protocol")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(proto.as_str(), "vless" | "trojan" | "vmess") {
        return;
    }
    let Some(stream_map) = ob.get_mut("streamSettings").and_then(|v| v.as_object_mut()) else {
        return;
    };
    let security = stream_map
        .get("security")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(security.as_str(), "tls" | "reality") {
        return;
    }
    let net = stream_map
        .get("network")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".to_string());
    if !matches!(
        net.as_str(),
        "" | "tcp" | "raw" | "ws" | "websocket" | "httpupgrade" | "grpc" | "xhttp" | "splithttp"
    ) {
        return;
    }
    let fm_val = stream_map
        .entry("finalmask".to_string())
        .or_insert_with(|| json!({}));
    if let Some(fm_map) = fm_val.as_object_mut() {
        let already_has_tcp = fm_map
            .get("tcp")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty());
        if !already_has_tcp {
            fm_map.insert(
                "tcp".to_string(),
                json!([{
                    "type": "fragment",
                    "settings": {
                        "packets": "tlshello",
                        "length": "10-30",
                        "interval": "5-15"
                    }
                }]),
            );
        }
    }
}

fn is_safe_freedom_dialer_helper(helper: &Value) -> bool {
    let Some(map) = helper.as_object() else {
        return false;
    };
    let proto = map
        .get("protocol")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if proto != "freedom" {
        return false;
    }
    // Reject freedom `redirect` which could divert outbound connections to 127.0.0.1 / LAN.
    let has_redirect = map
        .get("settings")
        .and_then(|s| s.get("redirect"))
        .and_then(|r| r.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    !has_redirect
}

#[derive(Debug, Clone, Default)]
pub struct XrayGenOptions<'a> {
    pub allow_insecure_tls: bool,
    pub force_tls_fragment: bool,
    /// Optional set of node IDs that passed Phase 1 only with client-side TLS fragmentation.
    pub per_node_fragment_ids: Option<&'a std::collections::HashSet<String>>,
    /// Optional ordered list of working `https+local://.../dns-query` URLs discovered by startup DoH probe.
    pub probed_doh_urls: Option<&'a [String]>,
    /// Optional ordered list of failed `https+local://.../dns-query` URLs placed after UDP fallbacks.
    pub failed_doh_urls: Option<&'a [String]>,
}

/// Builds ONE unified xray-core JSON configuration serving all Xray-bridge nodes
/// simultaneously over a single local 127.0.0.1 SOCKS5 inbound (`udp: true`) using
/// password authentication + `routing.rules[].user`.
/// Defaults to verified TLS (`allow_insecure_tls = false`).
pub fn generate_xray_config(
    nodes: &[Node],
    bridge_port: u16,
    direct_dns_ip: &str,
) -> Option<(Value, Vec<XrayBridgeRoute>)> {
    generate_xray_config_ex(nodes, bridge_port, direct_dns_ip, &XrayGenOptions::default())
}

/// Same as `generate_xray_config`, with explicit opt-in for `tlsSettings.allowInsecure`.
pub fn generate_xray_config_with_options(
    nodes: &[Node],
    bridge_port: u16,
    direct_dns_ip: &str,
    allow_insecure_tls: bool,
) -> Option<(Value, Vec<XrayBridgeRoute>)> {
    generate_xray_config_ex(
        nodes,
        bridge_port,
        direct_dns_ip,
        &XrayGenOptions {
            allow_insecure_tls,
            ..Default::default()
        },
    )
}

/// Full Xray config generator with TLS verification, client-side anti-TSPU TLS fragmentation,
/// and startup-probed DoH ordering.
pub fn generate_xray_config_ex(
    nodes: &[Node],
    bridge_port: u16,
    direct_dns_ip: &str,
    opts: &XrayGenOptions<'_>,
) -> Option<(Value, Vec<XrayBridgeRoute>)> {
    let allow_insecure_tls = opts.allow_insecure_tls;
    let xray_nodes: Vec<&Node> = nodes
        .iter()
        .filter(|n| n.needs_xray_bridge && n.role != NodeRole::Direct)
        .collect();
    if xray_nodes.is_empty() {
        return None;
    }

    let mut accounts = Vec::new();
    let mut outbounds = Vec::new();
    let mut rules = Vec::new();
    let mut routes = Vec::new();
    let mut account_seq = 0usize;

    for node in &xray_nodes {
        let user = format!("xuser-{account_seq}");
        account_seq += 1;
        let pass = random_pass();
        let out_tag = format!("xray-{}", node.tag);

        if let NodeBackend::XrayJson { outbound } = &node.backend {
            let had_dialer_proxy = outbound
                .get("streamSettings")
                .and_then(|s| s.get("sockopt"))
                .and_then(|so| so.get("dialerProxy"))
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);

            let helper_outbound = outbound
                .get("_ambi_dialer_proxy_outbound")
                .cloned();

            let Ok(mut ob) = sanitize_xray_outbound_value(outbound, allow_insecure_tls) else {
                // Fail-closed if an untrusted Xray profile contains forbidden keys (e.g. masterKeyLog).
                continue;
            };
            ob["tag"] = json!(out_tag);

            let is_ipv6_host = node
                .server
                .trim()
                .trim_matches(|c| c == '[' || c == ']')
                .parse::<std::net::Ipv6Addr>()
                .is_ok();

            let resolved_dialer_tag = if had_dialer_proxy {
                if let Some(raw_helper) = helper_outbound {
                    if !is_safe_freedom_dialer_helper(&raw_helper) {
                        // Fail-closed: skip nodes whose dialerProxy helper attempts redirect/chaining.
                        continue;
                    }
                    let Ok(mut helper) = sanitize_xray_outbound_value(&raw_helper, allow_insecure_tls)
                    else {
                        continue;
                    };
                    let helper_tag = format!("dialer-{out_tag}");
                    helper["tag"] = json!(helper_tag);
                    sanitize_outbound_stream_settings(
                        &mut helper,
                        None,
                        is_ipv6_host,
                        allow_insecure_tls,
                    );
                    outbounds.push(helper);
                    Some(helper_tag)
                } else {
                    None
                }
            } else {
                None
            };

            sanitize_outbound_stream_settings(
                &mut ob,
                resolved_dialer_tag.as_deref(),
                is_ipv6_host,
                allow_insecure_tls,
            );
            let node_needs_frag = opts
                .per_node_fragment_ids
                .is_some_and(|set| set.contains(&node.id));
            let can_emit_frag_variant = !opts.force_tls_fragment
                && !node_needs_frag
                && resolved_dialer_tag.is_none()
                && xray_outbound_supports_frag_retry(&ob);
            let frag_ob_opt = if can_emit_frag_variant {
                let mut f = ob.clone();
                f["tag"] = json!(format!("xray-frag-{}", node.tag));
                maybe_inject_tls_fragment_finalmask(&mut f, false);
                Some(f)
            } else {
                None
            };
            if opts.force_tls_fragment || node_needs_frag {
                maybe_inject_tls_fragment_finalmask(&mut ob, resolved_dialer_tag.is_some());
            }
            outbounds.push(ob);

            accounts.push(json!({
                "user": user,
                "pass": pass
            }));

            rules.push(json!({
                "type": "field",
                "user": [user],
                "outboundTag": out_tag
            }));

            routes.push(XrayBridgeRoute {
                node_id: node.id.clone(),
                outbound_tag: out_tag,
                username: user,
                password: pass,
                port: bridge_port,
                is_fallback: false,
                is_frag_variant: false,
            });

            if let Some(frag_ob) = frag_ob_opt {
                let f_user = format!("xuser-{account_seq}");
                account_seq += 1;
                let f_pass = random_pass();
                let f_tag = format!("xray-frag-{}", node.tag);
                outbounds.push(frag_ob);
                accounts.push(json!({
                    "user": f_user,
                    "pass": f_pass
                }));
                rules.push(json!({
                    "type": "field",
                    "user": [f_user],
                    "outboundTag": f_tag
                }));
                routes.push(XrayBridgeRoute {
                    node_id: node.id.clone(),
                    outbound_tag: f_tag,
                    username: f_user,
                    password: f_pass,
                    port: bridge_port,
                    is_fallback: false,
                    is_frag_variant: true,
                });
            }
        }
    }

    if outbounds.is_empty() {
        return None;
    }

    // Emit Xray fallback bridge routes for dual-capable native nodes (e.g. converted Hysteria2 / VLESS+TLS)
    // only when Xray is already running for primary bridge nodes (zero extra RAM on pure-native configs).
    for node in nodes {
        if node.needs_xray_bridge || node.role == NodeRole::Direct {
            continue;
        }
        let Some(ref fb_raw) = node.fallback_xray_outbound else {
            continue;
        };
        // Never use dialerProxy helpers in fallback routes (converted native nodes don't have them).
        if fb_raw.get("_ambi_dialer_proxy_outbound").is_some() {
            continue;
        }
        let Ok(mut fb_ob) = sanitize_xray_outbound_value(fb_raw, allow_insecure_tls) else {
            continue;
        };
        let is_ipv6_host = node
            .server
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<std::net::Ipv6Addr>()
            .is_ok();
        let fb_tag = format!("xray-fb-{}", node.tag);
        fb_ob["tag"] = json!(fb_tag);
        sanitize_outbound_stream_settings(&mut fb_ob, None, is_ipv6_host, allow_insecure_tls);
        let node_needs_frag = opts
            .per_node_fragment_ids
            .is_some_and(|set| set.contains(&node.id));
        if opts.force_tls_fragment || node_needs_frag {
            maybe_inject_tls_fragment_finalmask(&mut fb_ob, false);
        }
        let fb_user = format!("xuser-{account_seq}");
        account_seq += 1;
        let fb_pass = random_pass();
        outbounds.push(fb_ob);
        accounts.push(json!({
            "user": fb_user,
            "pass": fb_pass
        }));
        rules.push(json!({
            "type": "field",
            "user": [fb_user],
            "outboundTag": fb_tag
        }));
        routes.push(XrayBridgeRoute {
            node_id: node.id.clone(),
            outbound_tag: fb_tag,
            username: fb_user,
            password: fb_pass,
            port: bridge_port,
            is_fallback: true,
            is_frag_variant: false,
        });
    }

    // MUST be `outbounds[0]` so any internal Xray DNS/dialer fallback defaults to `direct`
    // rather than looping back through an unconnected proxy outbound.
    outbounds.insert(
        0,
        json!({
            "protocol": "freedom",
            "tag": "direct"
        }),
    );

    rules.insert(
        0,
        json!({
            "type": "field",
            "inboundTag": ["dns-internal"],
            "outboundTag": "direct"
        }),
    );

    let verbose = std::env::var("AMBI_VERBOSE_LOGS").as_deref() == Ok("1");
    let log_cfg = if verbose {
        json!({
            "loglevel": "warning"
        })
    } else {
        json!({
            "loglevel": "error",
            "access": "none"
        })
    };

    let fallback_ip = direct_dns_ip
        .trim()
        .parse::<IpAddr>()
        .ok()
        .filter(|ip| crate::http_safe::is_public_routable_ip(*ip))
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "77.88.8.8".to_string());
    let mut dns_servers: Vec<Value> = Vec::new();
    let mut seen_dns: std::collections::HashSet<String> = std::collections::HashSet::new();
    let push_doh = |servers: &mut Vec<Value>, seen: &mut std::collections::HashSet<String>, url: &str| {
        if seen.insert(url.to_string()) {
            servers.push(json!({
                "address": url,
                "timeoutMs": 1200,
                "unexpectedIPs": UNEXPECTED_SINKHOLE_CIDRS
            }));
        }
    };

    if let Some(working) = opts.probed_doh_urls {
        for url in working {
            push_doh(&mut dns_servers, &mut seen_dns, url);
        }
    } else {
        for url in [
            "https+local://1.1.1.1/dns-query",
            "https+local://8.8.8.8/dns-query",
            "https+local://77.88.8.8/dns-query",
        ] {
            push_doh(&mut dns_servers, &mut seen_dns, url);
        }
    }

    let push_udp = |servers: &mut Vec<Value>, seen: &mut std::collections::HashSet<String>, ip: &str| {
        let key = format!("udp:{ip}:53");
        if seen.insert(key) {
            servers.push(json!({
                "address": ip,
                "port": 53,
                "timeoutMs": 1200,
                "unexpectedIPs": UNEXPECTED_SINKHOLE_CIDRS
            }));
        }
    };
    push_udp(&mut dns_servers, &mut seen_dns, &fallback_ip);
    if fallback_ip == "77.88.8.8" {
        push_udp(&mut dns_servers, &mut seen_dns, "77.88.8.1");
    } else {
        push_udp(&mut dns_servers, &mut seen_dns, "77.88.8.8");
    }

    if let Some(failed) = opts.failed_doh_urls {
        for url in failed {
            push_doh(&mut dns_servers, &mut seen_dns, url);
        }
    }

    let config = json!({
        "log": log_cfg,
        "dns": {
            "tag": "dns-internal",
            "queryStrategy": "UseIPv4",
            "disableCache": false,
            "serveStale": true,
            "serveExpiredTTL": 86400,
            "enableParallelQuery": false,
            "servers": dns_servers
        },
        "inbounds": [
            {
                "tag": "socks-bridge",
                "listen": "127.0.0.1",
                "port": bridge_port,
                "protocol": "socks",
                "settings": {
                    "auth": "password",
                    "accounts": accounts,
                    "udp": true
                }
            }
        ],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules
        }
    });

    Some((config, routes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::NodeRole;

    #[test]
    fn disables_access_log_by_default() {
        let nodes = vec![Node {
            id: "x1".into(),
            key: "EU-test".into(),
            tag: "EU-test".into(),
            name: "EU-test".into(),
            display_name: "Европа".into(),
            country_code: "EU".into(),
            country_name_ru: "Европа".into(),
            subscription_id: "sub1".into(),
            subscription_name: "sub1".into(),
            is_reserve: false,
            server: "example.invalid".into(),
            port: 443,
            auto_role: NodeRole::Eu,
            role: NodeRole::Eu,
            protocol: "vless".into(),
            needs_xray_bridge: true,
            bridge_reason: Some("test_xray".into()),
            insecure_tls: false,
            backend: NodeBackend::XrayJson {
                outbound: json!({
                    "protocol": "vless",
                    "settings": { "vnext": [] }
                }),
            },
            fallback_xray_outbound: None,
        }];

        let (cfg, routes) = generate_xray_config(&nodes, DEFAULT_XRAY_BRIDGE_PORT, "77.88.8.8")
            .expect("xray config must be generated");
        assert_eq!(routes.len(), 1);
        assert_eq!(cfg["log"]["loglevel"], "error");
        assert_eq!(cfg["log"]["access"], "none");
    }

    #[test]
    fn preserves_dialer_proxy_fragment_helper_and_strips_privileged_sockopt() {
        let profile_json = r#"{
            "remarks": "DE Test",
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "de.example.invalid",
                            "port": 443,
                            "users": [{ "id": "11111111-1111-1111-1111-111111111111", "encryption": "none" }]
                        }]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "sockopt": {
                            "mark": 255,
                            "interface": "eth0",
                            "tproxy": "tproxy",
                            "dialerProxy": "fragment"
                        }
                    }
                },
                {
                    "tag": "fragment",
                    "protocol": "freedom",
                    "settings": {
                        "fragment": { "packets": "tlshello", "length": "100-200", "interval": "10-20" }
                    },
                    "streamSettings": {
                        "sockopt": { "mark": 255 }
                    }
                }
            ]
        }"#;

        let nodes = crate::parser::parse_subscription_text(profile_json)
            .expect("multi-outbound Xray JSON must parse");
        assert_eq!(nodes.len(), 1);

        let (cfg, routes) = generate_xray_config(&nodes, DEFAULT_XRAY_BRIDGE_PORT, "77.88.8.8")
            .expect("xray config must be generated");
        assert_eq!(routes.len(), 1);

        let outbounds = cfg["outbounds"].as_array().expect("outbounds array");
        let expected_helper_tag = format!("dialer-xray-{}", nodes[0].tag);
        let expected_primary_tag = format!("xray-{}", nodes[0].tag);

        let helper = outbounds
            .iter()
            .find(|o| o["tag"].as_str() == Some(expected_helper_tag.as_str()))
            .expect("helper outbound must be preserved");
        assert_eq!(helper["protocol"], "freedom");
        assert!(helper["streamSettings"]["sockopt"].get("mark").is_none());

        let primary = outbounds
            .iter()
            .find(|o| o["tag"].as_str() == Some(expected_primary_tag.as_str()))
            .expect("primary outbound must exist");
        let sockopt = &primary["streamSettings"]["sockopt"];
        assert!(sockopt.get("mark").is_none());
        assert!(sockopt.get("interface").is_none());
        assert!(sockopt.get("tproxy").is_none());
        assert_eq!(sockopt["domainStrategy"], "UseIPv4");
        assert_eq!(sockopt["dialerProxy"], expected_helper_tag);
    }

    #[test]
    fn strips_dangling_dialer_proxy_when_helper_missing() {
        let nodes = vec![Node {
            id: "x2".into(),
            key: "EU-dangling".into(),
            tag: "EU-dangling".into(),
            name: "EU-dangling".into(),
            display_name: "Европа".into(),
            country_code: "EU".into(),
            country_name_ru: "Европа".into(),
            subscription_id: "sub1".into(),
            subscription_name: "sub1".into(),
            is_reserve: false,
            server: "example.invalid".into(),
            port: 443,
            auto_role: NodeRole::Eu,
            role: NodeRole::Eu,
            protocol: "vless".into(),
            needs_xray_bridge: true,
            bridge_reason: Some("xhttp_transport".into()),
            insecure_tls: false,
            backend: NodeBackend::XrayJson {
                outbound: json!({
                    "protocol": "vless",
                    "settings": { "vnext": [] },
                    "streamSettings": {
                        "network": "xhttp",
                        "sockopt": {
                            "mark": 255,
                            "dialerProxy": "missing-tag"
                        }
                    }
                }),
            },
            fallback_xray_outbound: None,
        }];

        let (cfg, _) = generate_xray_config(&nodes, DEFAULT_XRAY_BRIDGE_PORT, "77.88.8.8")
            .expect("xray config must be generated");
        let outbounds = cfg["outbounds"].as_array().expect("outbounds array");
        let primary = outbounds
            .iter()
            .find(|o| o["tag"].as_str() == Some("xray-EU-dangling"))
            .expect("primary outbound must exist");
        let sockopt = &primary["streamSettings"]["sockopt"];
        assert!(sockopt.get("dialerProxy").is_none());
        assert!(sockopt.get("mark").is_none());
        assert_eq!(sockopt["domainStrategy"], "UseIPv4");
    }

    #[test]
    fn places_direct_freedom_outbound_first_and_routes_dns_internal_to_direct() {
        let nodes = vec![Node {
            id: "x3".into(),
            key: "EU-order".into(),
            tag: "EU-order".into(),
            name: "EU-order".into(),
            display_name: "Европа".into(),
            country_code: "EU".into(),
            country_name_ru: "Европа".into(),
            subscription_id: "sub1".into(),
            subscription_name: "sub1".into(),
            is_reserve: false,
            server: "example.invalid".into(),
            port: 443,
            auto_role: NodeRole::Eu,
            role: NodeRole::Eu,
            protocol: "vless".into(),
            needs_xray_bridge: true,
            bridge_reason: Some("test_xray".into()),
            insecure_tls: false,
            backend: NodeBackend::XrayJson {
                outbound: json!({
                    "protocol": "vless",
                    "settings": { "vnext": [] }
                }),
            },
            fallback_xray_outbound: None,
        }];

        let (cfg, _) = generate_xray_config(&nodes, DEFAULT_XRAY_BRIDGE_PORT, "77.88.8.8")
            .expect("xray config must be generated");
        let outbounds = cfg["outbounds"].as_array().expect("outbounds array");
        assert_eq!(outbounds[0]["tag"], "direct");
        assert_eq!(outbounds[0]["protocol"], "freedom");
        assert_eq!(cfg["dns"]["tag"], "dns-internal");
        assert_eq!(cfg["dns"]["serveStale"], true);
        assert_eq!(cfg["dns"]["enableParallelQuery"], false);
        let rules = cfg["routing"]["rules"].as_array().expect("rules array");
        assert_eq!(rules[0]["outboundTag"], "direct");
        assert_eq!(rules[0]["inboundTag"], json!(["dns-internal"]));
    }

    #[test]
    fn injects_force_tls_fragment_sanitizes_extra_download_and_orders_probed_doh() {
        let profile = json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "xh.example.invalid",
                    "port": 443,
                    "users": [{ "id": "11111111-1111-4111-8111-111111111111", "encryption": "none" }]
                }]
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "reality",
                "realitySettings": {
                    "serverName": "google.com",
                    "fingerprint": "chrome",
                    "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "shortId": "abcd1234"
                },
                "xhttpSettings": {
                    "path": "/xh",
                    "extra": {
                        "xPaddingBytes": "100-500",
                        "xmux": { "maxConcurrency": "16-32" },
                        "downloadSettings": {
                            "address": "dl.example.invalid",
                            "port": 443,
                            "network": "xhttp",
                            "security": "tls",
                            "tlsSettings": { "serverName": "dl.example.invalid", "allowInsecure": true },
                            "sockopt": { "mark": 255, "interface": "eth0" }
                        }
                    }
                }
            }
        });
        let nodes = vec![Node {
            id: "x4".into(),
            key: "DE-xh".into(),
            tag: "DE-xh".into(),
            name: "DE-xh".into(),
            display_name: "Германия".into(),
            country_code: "DE".into(),
            country_name_ru: "Германия".into(),
            subscription_id: "sub1".into(),
            subscription_name: "sub1".into(),
            is_reserve: false,
            server: "xh.example.invalid".into(),
            port: 443,
            auto_role: NodeRole::Eu,
            role: NodeRole::Eu,
            protocol: "vless".into(),
            needs_xray_bridge: true,
            bridge_reason: Some("xhttp_transport".into()),
            insecure_tls: true,
            backend: NodeBackend::XrayJson { outbound: profile },
            fallback_xray_outbound: None,
        }];

        let working = vec![
            "https+local://8.8.8.8/dns-query".to_string(),
            "https+local://77.88.8.8/dns-query".to_string(),
        ];
        let failed = vec!["https+local://1.1.1.1/dns-query".to_string()];
        let opts = XrayGenOptions {
            allow_insecure_tls: false,
            force_tls_fragment: true,
            per_node_fragment_ids: None,
            probed_doh_urls: Some(&working),
            failed_doh_urls: Some(&failed),
        };
        let (cfg, _) = generate_xray_config_ex(&nodes, DEFAULT_XRAY_BRIDGE_PORT, "77.88.8.8", &opts)
            .expect("xray config must generate");

        let primary = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "xray-DE-xh")
            .unwrap();
        assert_eq!(
            primary["streamSettings"]["finalmask"]["tcp"][0]["type"],
            "fragment"
        );
        let extra_dl = &primary["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"];
        assert!(extra_dl["tlsSettings"].get("allowInsecure").is_none());
        assert!(extra_dl["sockopt"].get("mark").is_none());
        assert!(extra_dl["sockopt"].get("interface").is_none());
        assert_eq!(extra_dl["sockopt"]["domainStrategy"], "UseIPv4");

        let dns_servers = cfg["dns"]["servers"].as_array().unwrap();
        assert_eq!(dns_servers[0]["address"], "https+local://8.8.8.8/dns-query");
        assert_eq!(dns_servers[1]["address"], "https+local://77.88.8.8/dns-query");
        assert_eq!(dns_servers[2]["address"], "77.88.8.8");
        assert_eq!(dns_servers[2]["port"], 53);
        assert_eq!(
            dns_servers.last().unwrap()["address"],
            "https+local://1.1.1.1/dns-query"
        );

        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let xray_exe = repo_root.join("bin").join("xray.exe");
        if xray_exe.is_file() {
            let tmp = std::env::temp_dir().join(format!("ambi-xray-v2-{}.json", std::process::id()));
            std::fs::write(&tmp, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
            let out = std::process::Command::new(&xray_exe)
                .args(["run", "-test", "-c"])
                .arg(&tmp)
                .output()
                .expect("run xray -test");
            let _ = std::fs::remove_file(&tmp);
            assert!(
                out.status.success(),
                "xray run -test failed: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn allowlist_rejects_master_key_log_and_strips_unknown_fields() {
        let with_keylog = json!({
            "protocol": "vless",
            "settings": { "vnext": [{ "address": "example.invalid", "port": 443, "users": [{ "id": "11111111-1111-4111-8111-111111111111", "encryption": "none" }] }] },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "example.invalid",
                    "masterKeyLog": "C:\\Windows\\Temp\\sslkeys.log"
                }
            }
        });
        assert!(sanitize_xray_outbound_value(&with_keylog, false).is_err());

        let with_nested_keylog = json!({
            "protocol": "vless",
            "settings": {},
            "streamSettings": {
                "network": "xhttp",
                "xhttpSettings": {
                    "extra": {
                        "downloadSettings": {
                            "tlsSettings": {
                                "masterKeyLog": "C:\\evil.log"
                            }
                        }
                    }
                }
            }
        });
        assert!(sanitize_xray_outbound_value(&with_nested_keylog, false).is_err());

        let with_cert_file = json!({
            "protocol": "vless",
            "streamSettings": {
                "tlsSettings": {
                    "certificates": [{ "certificateFile": "C:\\secret.pem" }]
                }
            }
        });
        assert!(sanitize_xray_outbound_value(&with_cert_file, false).is_err());

        let with_extras = json!({
            "protocol": "vless",
            "unknownTop": 123,
            "sendThrough": "127.0.0.1",
            "settings": { "vnext": [] },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "externalProxy": [{ "dest": "evil.invalid" }],
                "tlsSettings": { "serverName": "ok.example", "allowInsecure": true, "bogus": "x" },
                "sockopt": { "mark": 255, "interface": "eth0", "tproxy": "tproxy", "customSockopt": [], "tcpFastOpen": true }
            }
        });
        let clean = sanitize_xray_outbound_value(&with_extras, false).expect("safe fields accepted");
        assert!(clean.get("unknownTop").is_none());
        assert!(clean.get("sendThrough").is_none());
        assert!(clean["streamSettings"].get("externalProxy").is_none());
        assert!(clean["streamSettings"]["tlsSettings"].get("allowInsecure").is_none());
        assert!(clean["streamSettings"]["tlsSettings"].get("bogus").is_none());
        assert!(clean["streamSettings"]["sockopt"].get("mark").is_none());
        assert!(clean["streamSettings"]["sockopt"].get("interface").is_none());
        assert!(clean["streamSettings"]["sockopt"].get("customSockopt").is_none());
        assert_eq!(clean["streamSettings"]["sockopt"]["tcpFastOpen"], true);
    }
}
