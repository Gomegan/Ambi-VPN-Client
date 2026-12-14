use serde_json::{json, Map, Value};
use std::collections::HashSet;

#[derive(Debug, Clone, Default)]
pub struct ConvertOptions {
    pub allow_brutal_hysteria: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConvertOutcome {
    Native { outbound: Value },
    Bridge { reason: String },
}

fn bridge<S: Into<String>>(reason: S) -> ConvertOutcome {
    ConvertOutcome::Bridge {
        reason: reason.into(),
    }
}

fn find_unknown_key<'a>(obj: &'a Map<String, Value>, allowed: &[&str]) -> Option<&'a str> {
    obj.keys()
        .find(|k| !allowed.iter().any(|a| a == &k.as_str()))
        .map(String::as_str)
}

fn non_empty_str(v: Option<&Value>) -> Option<String> {
    v.and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn sanitize_header_str(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect::<String>()
        .trim()
        .to_string()
}

fn has_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn is_non_empty_value(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_u64() != Some(0) && n.as_f64() != Some(0.0),
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn parse_port_u16(v: &Value) -> Option<u16> {
    match v {
        Value::Number(n) => u16::try_from(n.as_u64()?).ok().filter(|&p| p > 0),
        Value::String(s) => s.trim().parse::<u16>().ok().filter(|&p| p > 0),
        _ => None,
    }
}

pub fn extract_xray_server_port(outbound: &Value, protocol: &str) -> Option<(String, u16)> {
    let settings = outbound.get("settings")?;
    match protocol {
        "vless" | "vmess" => {
            if let Some(vnext) = settings.get("vnext").and_then(|v| v.as_array()).and_then(|a| a.first()) {
                let addr = non_empty_str(vnext.get("address"))?;
                let port = vnext.get("port").and_then(parse_port_u16)?;
                return Some((addr, port));
            }
            let addr = non_empty_str(settings.get("address"))?;
            let port = settings.get("port").and_then(parse_port_u16)?;
            Some((addr, port))
        }
        "trojan" | "shadowsocks" | "socks" => {
            if let Some(srv) = settings.get("servers").and_then(|v| v.as_array()).and_then(|a| a.first()) {
                let addr = non_empty_str(srv.get("address"))?;
                let port = srv.get("port").and_then(parse_port_u16)?;
                return Some((addr, port));
            }
            let addr = non_empty_str(settings.get("address"))?;
            let port = settings.get("port").and_then(parse_port_u16)?;
            Some((addr, port))
        }
        "hysteria" | "hysteria2" => {
            let addr = non_empty_str(settings.get("address"))?;
            let port = settings.get("port").and_then(parse_port_u16)?;
            Some((addr, port))
        }
        _ => None,
    }
}

fn check_allowed_utls_fingerprint(fp: &str) -> bool {
    matches!(
        fp.trim().to_ascii_lowercase().as_str(),
        "" | "none"
            | "chrome"
            | "firefox"
            | "safari"
            | "ios"
            | "android"
            | "edge"
            | "360"
            | "qq"
            | "random"
            | "randomized"
    )
}

fn finalmask_is_tls_fragment_only(finalmask: &Value) -> bool {
    let Some(fm) = finalmask.as_object() else {
        return false;
    };
    if let Some(unknown) = find_unknown_key(fm, &["tcp", "udp", "quicParams"]) {
        let _ = unknown;
        return false;
    }
    if let Some(udp) = fm.get("udp").and_then(|v| v.as_array()) {
        if !udp.is_empty() {
            return false;
        }
    } else if fm.get("udp").is_some_and(is_non_empty_value) {
        return false;
    }
    if fm.get("quicParams").is_some_and(is_non_empty_value) {
        return false;
    }
    let Some(tcp) = fm.get("tcp").and_then(|v| v.as_array()) else {
        return false;
    };
    if tcp.is_empty() {
        return false;
    }
    tcp.iter().all(|mask| {
        let Some(m) = mask.as_object() else {
            return false;
        };
        if find_unknown_key(m, &["type", "settings", "packets", "length", "interval"]).is_some() {
            return false;
        }
        let m_type = m.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if !m_type.eq_ignore_ascii_case("fragment") {
            return false;
        }
        if let Some(settings) = m.get("settings").and_then(|s| s.as_object()) {
            if find_unknown_key(settings, &["packets", "length", "interval", "maxSplit"]).is_some() {
                return false;
            }
        }
        let packets = m
            .get("settings")
            .and_then(|s| s.get("packets"))
            .or_else(|| m.get("packets"))
            .and_then(|p| p.as_str())
            .map(str::trim)
            .unwrap_or("");
        packets.eq_ignore_ascii_case("tlshello")
            || (!packets.is_empty() && packets.chars().all(|c| c.is_ascii_digit() || c == '-'))
    })
}

fn check_sockopt(stream: Option<&Map<String, Value>>) -> Result<(), String> {
    let Some(sockopt) = stream.and_then(|s| s.get("sockopt")) else {
        return Ok(());
    };
    if sockopt.is_null() {
        return Ok(());
    }
    let Some(so) = sockopt.as_object() else {
        return Err("invalid_sockopt".to_string());
    };
    if non_empty_str(so.get("dialerProxy")).is_some() {
        return Err("dialer_proxy".to_string());
    }
    if let Some(unknown) = find_unknown_key(
        so,
        &[
            "mark",
            "tcpFastOpen",
            "tcpKeepAliveInterval",
            "tcpKeepAliveIdle",
            "tcpNoDelay",
            "domainStrategy",
            "dialerProxy",
            "interface",
            "tcpUserTimeout",
            "tcpWindowClamp",
            "tcpMaxSeg",
        ],
    ) {
        return Err(format!("unknown_sockopt:{unknown}"));
    }
    Ok(())
}

fn build_tls_object(
    tls_val: Option<&Value>,
    default_sni: &str,
    transport_type: &str,
    tls_fragment: bool,
    with_utls: bool,
) -> Result<Value, String> {
    let tls_map = match tls_val {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => Some(m),
        Some(_) => return Err("invalid_tls_settings".to_string()),
    };

    if let Some(m) = tls_map {
        if let Some(unknown) = find_unknown_key(
            m,
            &[
                "serverName",
                "allowInsecure",
                "alpn",
                "fingerprint",
                "disableSystemRoot",
                "rejectUnknownSni",
                "verifyPeerCertByName",
                "pinnedPeerCertificateChainSha256",
                "echConfigList",
                "certificates",
                "minVersion",
                "maxVersion",
                "cipherSuites",
                "enableSessionResumption",
            ],
        ) {
            return Err(format!("unknown_tls_field:{unknown}"));
        }
        if m.get("disableSystemRoot").and_then(|v| v.as_bool()) == Some(true) {
            return Err("tls_disable_system_root".to_string());
        }
        for adv in [
            "pinnedPeerCertificateChainSha256",
            "echConfigList",
            "certificates",
            "verifyPeerCertByName",
            "minVersion",
            "maxVersion",
            "cipherSuites",
        ] {
            if m.get(adv).is_some_and(is_non_empty_value) {
                return Err(format!("tls_advanced:{adv}"));
            }
        }
    }

    let sni = sanitize_header_str(
        &tls_map
            .and_then(|m| non_empty_str(m.get("serverName")))
            .unwrap_or_else(|| default_sni.to_string()),
    );
    let allow_insecure = tls_map
        .and_then(|m| m.get("allowInsecure"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut tls_out = Map::new();
    tls_out.insert("enabled".to_string(), json!(true));
    if !sni.is_empty() {
        tls_out.insert("server_name".to_string(), json!(sni));
    }
    if allow_insecure {
        tls_out.insert("insecure".to_string(), json!(true));
    }

    // ALPN matching transport overrides upstream hints that could break WS/HTTPUpgrade/gRPC.
    let alpn_override = match transport_type {
        "ws" | "httpupgrade" => Some(vec!["http/1.1".to_string()]),
        "grpc" => Some(vec!["h2".to_string()]),
        _ => None,
    };
    if let Some(alpn) = alpn_override {
        tls_out.insert("alpn".to_string(), json!(alpn));
    } else if let Some(alpn_arr) = tls_map.and_then(|m| m.get("alpn")).and_then(|v| v.as_array()) {
        let cleaned: Vec<String> = alpn_arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(sanitize_header_str)
            .filter(|s| !s.is_empty())
            .collect();
        if !cleaned.is_empty() {
            tls_out.insert("alpn".to_string(), json!(cleaned));
        }
    }

    if with_utls {
        let raw_fp = tls_map
            .and_then(|m| non_empty_str(m.get("fingerprint")))
            .unwrap_or_else(|| "chrome".to_string());
        if !check_allowed_utls_fingerprint(&raw_fp) {
            return Err(format!("unsupported_utls_fp:{raw_fp}"));
        }
        if !raw_fp.eq_ignore_ascii_case("none") {
            tls_out.insert(
                "utls".to_string(),
                json!({
                    "enabled": true,
                    "fingerprint": raw_fp.to_ascii_lowercase()
                }),
            );
        }
    }

    if tls_fragment {
        // sing-box v1.12.12 only wraps tlsfragment.NewConn when record_fragment is ALSO true.
        tls_out.insert("fragment".to_string(), json!(true));
        tls_out.insert("record_fragment".to_string(), json!(true));
    }

    Ok(Value::Object(tls_out))
}

fn build_reality_object(reality_val: Option<&Value>, default_sni: &str) -> Result<Value, String> {
    let Some(m) = reality_val.and_then(|v| v.as_object()) else {
        return Err("missing_reality_settings".to_string());
    };
    if let Some(unknown) = find_unknown_key(
        m,
        &[
            "serverName",
            "fingerprint",
            "publicKey",
            "shortId",
            "spiderX",
            "show",
            "mldsa65Verify",
        ],
    ) {
        return Err(format!("unknown_reality_field:{unknown}"));
    }
    if non_empty_str(m.get("mldsa65Verify")).is_some() {
        return Err("reality_mldsa65".to_string());
    }
    let public_key = non_empty_str(m.get("publicKey")).ok_or_else(|| "reality_missing_pbk".to_string())?;
    let sni = non_empty_str(m.get("serverName")).unwrap_or_else(|| default_sni.to_string());
    let raw_fp = non_empty_str(m.get("fingerprint")).unwrap_or_else(|| "chrome".to_string());
    if !check_allowed_utls_fingerprint(&raw_fp) || raw_fp.eq_ignore_ascii_case("none") {
        return Err(format!("unsupported_reality_fp:{raw_fp}"));
    }
    let short_id = non_empty_str(m.get("shortId")).unwrap_or_default();

    Ok(json!({
        "enabled": true,
        "server_name": sni,
        "utls": {
            "enabled": true,
            "fingerprint": raw_fp.to_ascii_lowercase()
        },
        "reality": {
            "enabled": true,
            "public_key": public_key,
            "short_id": short_id
        }
    }))
}

fn build_transport_object(
    stream: Option<&Map<String, Value>>,
    net_raw: &str,
) -> Result<(Option<Value>, &'static str), String> {
    let net_norm = match net_raw.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => "tcp",
        "ws" | "websocket" => "ws",
        "httpupgrade" => "httpupgrade",
        "grpc" => "grpc",
        "xhttp" | "splithttp" => return Err("xhttp_transport".to_string()),
        other => return Err(format!("unsupported_transport:{other}")),
    };

    match net_norm {
        "tcp" => {
            for key in ["rawSettings", "tcpSettings"] {
                if let Some(cfg) = stream.and_then(|s| s.get(key)) {
                    if cfg.is_null() {
                        continue;
                    }
                    let Some(m) = cfg.as_object() else {
                        return Err(format!("invalid_{key}"));
                    };
                    if let Some(unknown) = find_unknown_key(m, &["header", "acceptProxyProtocol"]) {
                        return Err(format!("unknown_tcp_field:{unknown}"));
                    }
                    if m.get("acceptProxyProtocol").and_then(|v| v.as_bool()) == Some(true) {
                        return Err("tcp_proxy_protocol".to_string());
                    }
                    if let Some(hdr) = m.get("header") {
                        if let Some(hm) = hdr.as_object() {
                            let htype = hm.get("type").and_then(|t| t.as_str()).unwrap_or("none");
                            if !htype.eq_ignore_ascii_case("none") && !htype.trim().is_empty() {
                                return Err(format!("tcp_header:{htype}"));
                            }
                        } else if !hdr.is_null() {
                            return Err("invalid_tcp_header".to_string());
                        }
                    }
                }
            }
            Ok((None, "tcp"))
        }
        "ws" => {
            let ws_map = match stream.and_then(|s| s.get("wsSettings")) {
                None | Some(Value::Null) => None,
                Some(Value::Object(m)) => Some(m),
                Some(_) => return Err("invalid_ws_settings".to_string()),
            };
            if let Some(m) = ws_map {
                if let Some(unknown) =
                    find_unknown_key(m, &["path", "headers", "host", "acceptProxyProtocol", "heartbeatPeriod"])
                {
                    return Err(format!("unknown_ws_field:{unknown}"));
                }
                if m.get("acceptProxyProtocol").and_then(|v| v.as_bool()) == Some(true) {
                    return Err("ws_proxy_protocol".to_string());
                }
                if m.get("heartbeatPeriod").is_some_and(is_non_empty_value) {
                    return Err("ws_heartbeat_period".to_string());
                }
            }
            let path_raw = ws_map
                .and_then(|m| non_empty_str(m.get("path")))
                .unwrap_or_else(|| "/".to_string());
            let path = sanitize_header_str(&path_raw);
            let path = if path.is_empty() { "/".to_string() } else { path };
            let mut headers_out = Map::new();
            if let Some(hdrs) = ws_map.and_then(|m| m.get("headers")).and_then(|v| v.as_object()) {
                for (k, v) in hdrs {
                    if has_crlf_or_nul(k) {
                        continue;
                    }
                    let clean_k = k.trim();
                    if clean_k.is_empty() {
                        continue;
                    }
                    if let Some(vs) = v.as_str() {
                        let clean_v = sanitize_header_str(vs);
                        headers_out.insert(clean_k.to_string(), json!(clean_v));
                    }
                }
            }
            if !headers_out.keys().any(|k| k.eq_ignore_ascii_case("host")) {
                if let Some(h) = ws_map.and_then(|m| non_empty_str(m.get("host"))) {
                    let clean_h = sanitize_header_str(&h);
                    if !clean_h.is_empty() {
                        headers_out.insert("Host".to_string(), json!(clean_h));
                    }
                }
            }
            let mut tr = json!({
                "type": "ws",
                "path": path
            });
            if !headers_out.is_empty() {
                tr["headers"] = Value::Object(headers_out);
            }
            Ok((Some(tr), "ws"))
        }
        "httpupgrade" => {
            let hu_map = match stream.and_then(|s| s.get("httpupgradeSettings")) {
                None | Some(Value::Null) => None,
                Some(Value::Object(m)) => Some(m),
                Some(_) => return Err("invalid_httpupgrade_settings".to_string()),
            };
            if let Some(m) = hu_map {
                if let Some(unknown) =
                    find_unknown_key(m, &["path", "host", "headers", "acceptProxyProtocol"])
                {
                    return Err(format!("unknown_httpupgrade_field:{unknown}"));
                }
                if m.get("acceptProxyProtocol").and_then(|v| v.as_bool()) == Some(true) {
                    return Err("httpupgrade_proxy_protocol".to_string());
                }
            }
            let path_raw = hu_map
                .and_then(|m| non_empty_str(m.get("path")))
                .unwrap_or_else(|| "/".to_string());
            let path = sanitize_header_str(&path_raw);
            let path = if path.is_empty() { "/".to_string() } else { path };
            let mut tr = json!({
                "type": "httpupgrade",
                "path": path
            });
            if let Some(h) = hu_map.and_then(|m| non_empty_str(m.get("host"))) {
                let clean_h = sanitize_header_str(&h);
                if !clean_h.is_empty() {
                    tr["host"] = json!(clean_h);
                }
            }
            if let Some(hdrs) = hu_map.and_then(|m| m.get("headers")).and_then(|v| v.as_object()) {
                let mut headers_out = Map::new();
                for (k, v) in hdrs {
                    if has_crlf_or_nul(k) {
                        continue;
                    }
                    let clean_k = k.trim();
                    if clean_k.is_empty() {
                        continue;
                    }
                    if let Some(vs) = v.as_str() {
                        headers_out.insert(clean_k.to_string(), json!(sanitize_header_str(vs)));
                    }
                }
                if !headers_out.is_empty() {
                    tr["headers"] = Value::Object(headers_out);
                }
            }
            Ok((Some(tr), "httpupgrade"))
        }
        "grpc" => {
            let grpc_map = match stream.and_then(|s| s.get("grpcSettings")) {
                None | Some(Value::Null) => None,
                Some(Value::Object(m)) => Some(m),
                Some(_) => return Err("invalid_grpc_settings".to_string()),
            };
            if let Some(m) = grpc_map {
                if let Some(unknown) = find_unknown_key(
                    m,
                    &[
                        "serviceName",
                        "multiMode",
                        "idle_timeout",
                        "health_check_timeout",
                        "permit_without_stream",
                        "initial_windows_size",
                        "user_agent",
                        "authority",
                    ],
                ) {
                    return Err(format!("unknown_grpc_field:{unknown}"));
                }
                if non_empty_str(m.get("authority")).is_some() {
                    return Err("grpc_authority".to_string());
                }
                if m.get("multiMode").and_then(|v| v.as_bool()) == Some(true) {
                    return Err("grpc_multi_mode".to_string());
                }
            }
            let service_name = grpc_map
                .and_then(|m| non_empty_str(m.get("serviceName")))
                .unwrap_or_default();
            let mut tr = json!({
                "type": "grpc",
                "service_name": service_name
            });
            if let Some(idle) = grpc_map.and_then(|m| m.get("idle_timeout")).and_then(|v| v.as_u64()) {
                if idle > 0 {
                    tr["idle_timeout"] = json!(format!("{idle}s"));
                }
            }
            if let Some(pws) = grpc_map
                .and_then(|m| m.get("permit_without_stream"))
                .and_then(|v| v.as_bool())
            {
                if pws {
                    tr["permit_without_stream"] = json!(true);
                }
            }
            Ok((Some(tr), "grpc"))
        }
        _ => unreachable!(),
    }
}

fn convert_hysteria2(
    outbound: &Map<String, Value>,
    stream: Option<&Map<String, Value>>,
    tag: &str,
    opts: &ConvertOptions,
) -> ConvertOutcome {
    let Some(settings) = outbound.get("settings").and_then(|v| v.as_object()) else {
        return bridge("hysteria_missing_settings");
    };
    if let Some(unknown) = find_unknown_key(
        settings,
        &["version", "address", "port", "auth", "udpIdleTimeout", "masquerade"],
    ) {
        return bridge(format!("hysteria_unknown_setting:{unknown}"));
    }

    let Some(host) = non_empty_str(settings.get("address")) else {
        return bridge("hysteria_missing_address");
    };
    let Some(port) = settings.get("port").and_then(parse_port_u16) else {
        return bridge("hysteria_missing_port");
    };

    let hy_stream = stream.and_then(|s| s.get("hysteriaSettings"));
    let hy_map = match hy_stream {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => Some(m),
        Some(_) => return bridge("hysteria_invalid_stream_settings"),
    };
    if let Some(hm) = hy_map {
        if let Some(unknown) = find_unknown_key(hm, &["version", "auth", "udpIdleTimeout", "masquerade"]) {
            return bridge(format!("hysteria_unknown_stream_field:{unknown}"));
        }
    }

    let version_settings = settings.get("version").and_then(|v| v.as_i64());
    let version_stream = hy_map.and_then(|hm| hm.get("version")).and_then(|v| v.as_i64());
    let version = version_stream.or(version_settings).unwrap_or(0);
    if version != 2 {
        return bridge(format!("hysteria_unsupported_version:{version}"));
    }

    for masq in [settings.get("masquerade"), hy_map.and_then(|hm| hm.get("masquerade"))]
        .into_iter()
        .flatten()
    {
        let active = match masq {
            Value::Null => false,
            Value::String(s) => !s.trim().is_empty(),
            Value::Object(m) => m
                .get("type")
                .and_then(|t| t.as_str())
                .map(|t| !t.trim().is_empty() && !t.eq_ignore_ascii_case("none"))
                .unwrap_or(!m.is_empty()),
            _ => true,
        };
        if active {
            return bridge("hysteria_masquerade");
        }
    }

    let net_raw = stream
        .and_then(|s| non_empty_str(s.get("network")).or_else(|| non_empty_str(s.get("method"))))
        .unwrap_or_else(|| "hysteria".to_string());
    if !matches!(net_raw.to_ascii_lowercase().as_str(), "hysteria" | "hysteria2" | "udp" | "") {
        return bridge(format!("hysteria_unsupported_network:{net_raw}"));
    }
    let security = stream
        .and_then(|s| non_empty_str(s.get("security")))
        .unwrap_or_else(|| "tls".to_string())
        .to_ascii_lowercase();
    if !matches!(security.as_str(), "tls" | "" | "none") {
        return bridge(format!("hysteria_unsupported_security:{security}"));
    }

    let mut obfs_out: Option<Value> = None;
    if let Some(fm_val) = stream.and_then(|s| s.get("finalmask")) {
        if !fm_val.is_null() {
            let Some(fm) = fm_val.as_object() else {
                return bridge("hysteria_invalid_finalmask");
            };
            if let Some(unknown) = find_unknown_key(fm, &["tcp", "udp", "quicParams"]) {
                return bridge(format!("hysteria_unknown_finalmask:{unknown}"));
            }
            // Deliberately ignore `finalmask.tcp` on UDP Hysteria2 (some panels attach bogus TCP fragment masks).
            if let Some(udp_val) = fm.get("udp") {
                if !udp_val.is_null() {
                    let Some(udp_arr) = udp_val.as_array() else {
                        return bridge("hysteria_invalid_udp_mask");
                    };
                    if udp_arr.len() > 1 {
                        return bridge("hysteria_multiple_udp_masks");
                    }
                    if let Some(mask) = udp_arr.first() {
                        let Some(mm) = mask.as_object() else {
                            return bridge("hysteria_invalid_udp_mask");
                        };
                        if let Some(unknown) = find_unknown_key(mm, &["type", "settings"]) {
                            return bridge(format!("hysteria_unknown_udp_mask_field:{unknown}"));
                        }
                        let mtype = mm
                            .get("type")
                            .and_then(|t| t.as_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if mtype != "salamander" {
                            return bridge(format!("hysteria_unsupported_udp_mask:{mtype}"));
                        }
                        let Some(ms) = mm.get("settings").and_then(|s| s.as_object()) else {
                            return bridge("hysteria_salamander_missing_settings");
                        };
                        if let Some(unknown) = find_unknown_key(ms, &["password", "packetSize"]) {
                            return bridge(format!("hysteria_unknown_salamander_field:{unknown}"));
                        }
                        if ms.get("packetSize").is_some_and(is_non_empty_value) {
                            return bridge("hysteria_salamander_gecko");
                        }
                        let Some(pwd) = non_empty_str(ms.get("password")) else {
                            return bridge("hysteria_salamander_empty_password");
                        };
                        obfs_out = Some(json!({
                            "type": "salamander",
                            "password": pwd
                        }));
                    }
                }
            }

            if let Some(qp_val) = fm.get("quicParams") {
                if !qp_val.is_null() {
                    let Some(qp) = qp_val.as_object() else {
                        return bridge("hysteria_invalid_quic_params");
                    };
                    if let Some(unknown) = find_unknown_key(
                        qp,
                        &[
                            "congestion",
                            "debug",
                            "bbrProfile",
                            "brutalUp",
                            "brutalDown",
                            "brutalDisableLossCompensation",
                            "initStreamReceiveWindow",
                            "maxStreamReceiveWindow",
                            "initConnectionReceiveWindow",
                            "maxConnectionReceiveWindow",
                            "maxIdleTimeout",
                            "keepAlivePeriod",
                            "disablePathMTUDiscovery",
                            "disableChromeParrot",
                            "disableGSO",
                            "maxIncomingStreams",
                            "disableStatelessReset",
                        ],
                    ) {
                        return bridge(format!("hysteria_unknown_quic_param:{unknown}"));
                    }
                    let congestion = non_empty_str(qp.get("congestion"))
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    match congestion.as_str() {
                        "" | "bbr" | "reno" => {
                            // Window sizes, keepalive/idle timeouts, and disableChromeParrot have no
                            // sing-box hysteria2 equivalents; omit up_mbps/down_mbps so sing-box uses BBR.
                        }
                        "brutal" | "force-brutal" => {
                            if !opts.allow_brutal_hysteria {
                                return bridge("hysteria2_brutal_congestion");
                            }
                        }
                        other => return bridge(format!("hysteria_unsupported_congestion:{other}")),
                    }
                }
            }
        }
    }

    let tls_val = stream.and_then(|s| s.get("tlsSettings"));
    let tls_obj = match build_tls_object(tls_val, &host, "hysteria", false, false) {
        Ok(v) => v,
        Err(reason) => return bridge(reason),
    };

    let auth = hy_map
        .and_then(|hm| non_empty_str(hm.get("auth")))
        .or_else(|| non_empty_str(settings.get("auth")))
        .unwrap_or_default();

    let mut out = json!({
        "type": "hysteria2",
        "tag": tag,
        "server": host,
        "server_port": port,
        "password": auth,
        "tls": tls_obj
    });
    if let Some(obfs) = obfs_out {
        out["obfs"] = obfs;
    }
    ConvertOutcome::Native { outbound: out }
}

pub fn xray_outbound_to_singbox(
    outbound: &Value,
    tag: &str,
    opts: &ConvertOptions,
) -> ConvertOutcome {
    let Some(ob) = outbound.as_object() else {
        return bridge("invalid_outbound_object");
    };

    if ob.get("_ambi_dialer_proxy_outbound").is_some()
        || ob.get("proxySettings").is_some_and(is_non_empty_value)
    {
        return bridge("dialer_proxy");
    }

    if let Some(unknown) = find_unknown_key(
        ob,
        &[
            "tag",
            "protocol",
            "settings",
            "streamSettings",
            "mux",
            "remarks",
            "proxySettings",
            "sendThrough",
            "domainStrategy",
        ],
    ) {
        return bridge(format!("unknown_top_field:{unknown}"));
    }

    if non_empty_str(ob.get("sendThrough")).is_some_and(|s| s != "0.0.0.0" && s != "::") {
        return bridge("send_through");
    }
    if let Some(ds) = non_empty_str(ob.get("domainStrategy")) {
        if !ds.eq_ignore_ascii_case("AsIs") {
            return bridge(format!("outbound_domain_strategy:{ds}"));
        }
    }

    if let Some(mux) = ob.get("mux").and_then(|v| v.as_object()) {
        if let Some(unknown) =
            find_unknown_key(mux, &["enabled", "concurrency", "xudpConcurrency", "xudpProxyUDP443"])
        {
            return bridge(format!("unknown_mux_field:{unknown}"));
        }
        if mux.get("enabled").and_then(|v| v.as_bool()) == Some(true) {
            return bridge("mux_enabled");
        }
    } else if ob.get("mux").is_some_and(is_non_empty_value) {
        return bridge("invalid_mux");
    }

    let stream = match ob.get("streamSettings") {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => Some(m),
        Some(_) => return bridge("invalid_stream_settings"),
    };

    if let Some(sm) = stream {
        if let Some(unknown) = find_unknown_key(
            sm,
            &[
                "network",
                "method",
                "security",
                "finalmask",
                "tlsSettings",
                "realitySettings",
                "rawSettings",
                "tcpSettings",
                "grpcSettings",
                "wsSettings",
                "httpupgradeSettings",
                "xhttpSettings",
                "splithttpSettings",
                "hysteriaSettings",
                "sockopt",
                "address",
                "port",
            ],
        ) {
            return bridge(format!("unknown_stream_field:{unknown}"));
        }
        if non_empty_str(sm.get("address")).is_some()
            || sm.get("port").and_then(parse_port_u16).is_some()
        {
            return bridge("stream_endpoint_override");
        }
    }
    if let Err(reason) = check_sockopt(stream) {
        return bridge(reason);
    }

    let proto = non_empty_str(ob.get("protocol"))
        .unwrap_or_default()
        .to_ascii_lowercase();

    if proto == "hysteria" || proto == "hysteria2" {
        return convert_hysteria2(ob, stream, tag, opts);
    }

    if !matches!(proto.as_str(), "vless" | "trojan" | "vmess" | "shadowsocks") {
        return bridge(format!("unsupported_protocol:{proto}"));
    }

    let net_raw = stream
        .and_then(|s| non_empty_str(s.get("network")).or_else(|| non_empty_str(s.get("method"))))
        .unwrap_or_else(|| "tcp".to_string());
    let security = stream
        .and_then(|s| non_empty_str(s.get("security")))
        .unwrap_or_else(|| {
            if proto == "trojan" {
                "tls".to_string()
            } else {
                "none".to_string()
            }
        })
        .to_ascii_lowercase();

    if proto == "shadowsocks" {
        if stream.is_some()
            && (!matches!(net_raw.to_ascii_lowercase().as_str(), "tcp" | "raw" | "")
                || !matches!(security.as_str(), "none" | "")
                || stream.and_then(|s| s.get("finalmask")).is_some_and(is_non_empty_value))
        {
            return bridge("ss_custom_stream");
        }
        let Some(settings) = ob.get("settings").and_then(|v| v.as_object()) else {
            return bridge("ss_missing_settings");
        };
        if let Some(unknown) = find_unknown_key(settings, &["servers", "address", "port", "method", "password", "uot"]) {
            return bridge(format!("ss_unknown_setting:{unknown}"));
        }
        if let Some(servers_arr) = settings.get("servers").and_then(|v| v.as_array()) {
            if servers_arr.len() > 1 {
                return bridge("ss_multi_servers");
            }
        }
        let srv = settings
            .get("servers")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_object())
            .unwrap_or(settings);
        if let Some(unknown) = find_unknown_key(
            srv,
            &["address", "port", "method", "password", "uot", "email", "level", "ivCheck"],
        ) {
            return bridge(format!("ss_unknown_server_field:{unknown}"));
        }
        let Some(host) = non_empty_str(srv.get("address")) else {
            return bridge("ss_missing_address");
        };
        let Some(port) = srv.get("port").and_then(parse_port_u16) else {
            return bridge("ss_missing_port");
        };
        let method = non_empty_str(srv.get("method")).unwrap_or_default().to_ascii_lowercase();
        let supported_methods: HashSet<&str> = HashSet::from([
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
            "aes-128-gcm",
            "aes-192-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
        ]);
        if !supported_methods.contains(method.as_str()) {
            return bridge(format!("ss_unsupported_method:{method}"));
        }
        let password = srv.get("password").and_then(|v| v.as_str()).unwrap_or("");
        let mut out = json!({
            "type": "shadowsocks",
            "tag": tag,
            "server": host,
            "server_port": port,
            "method": method,
            "password": password
        });
        if srv.get("uot").and_then(|v| v.as_bool()) == Some(true) {
            out["udp_over_tcp"] = json!(true);
        } else if srv.get("uot").is_some_and(|v| !v.is_null() && v.as_bool() != Some(false)) {
            return bridge("ss_uot_object");
        }
        return ConvertOutcome::Native { outbound: out };
    }

    let (transport_opt, transport_type) = match build_transport_object(stream, &net_raw) {
        Ok(res) => res,
        Err(reason) => return bridge(reason),
    };

    let has_finalmask = stream
        .and_then(|s| s.get("finalmask"))
        .is_some_and(is_non_empty_value);
    let mut tls_fragment = false;
    if has_finalmask {
        if security == "reality" {
            return bridge("reality_finalmask");
        }
        if security == "tls" {
            if let Some(fm) = stream.and_then(|s| s.get("finalmask")) {
                if finalmask_is_tls_fragment_only(fm) {
                    tls_fragment = true;
                } else {
                    return bridge("finalmask_non_fragment");
                }
            }
        } else {
            return bridge("finalmask_non_tls");
        }
    }

    let Some(settings) = ob.get("settings").and_then(|v| v.as_object()) else {
        return bridge("missing_settings");
    };

    let (host, port, mut sb) = match proto.as_str() {
        "vless" => {
            if let Some(unknown) = find_unknown_key(settings, &["vnext", "address", "port", "id", "encryption", "flow"]) {
                return bridge(format!("vless_unknown_setting:{unknown}"));
            }
            if let Some(vnext_arr) = settings.get("vnext").and_then(|v| v.as_array()) {
                if vnext_arr.len() > 1 {
                    return bridge("vless_multi_vnext");
                }
            }
            let (host, port, user_obj) = if let Some(vnext) = settings
                .get("vnext")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
            {
                if let Some(unknown) = find_unknown_key(vnext, &["address", "port", "users"]) {
                    return bridge(format!("vless_unknown_vnext:{unknown}"));
                }
                let Some(host) = non_empty_str(vnext.get("address")) else {
                    return bridge("vless_missing_address");
                };
                let Some(port) = vnext.get("port").and_then(parse_port_u16) else {
                    return bridge("vless_missing_port");
                };
                if let Some(users_arr) = vnext.get("users").and_then(|u| u.as_array()) {
                    if users_arr.len() > 1 {
                        return bridge("vless_multi_users");
                    }
                }
                let Some(user) = vnext
                    .get("users")
                    .and_then(|u| u.as_array())
                    .and_then(|a| a.first())
                    .and_then(|u| u.as_object())
                else {
                    return bridge("vless_missing_user");
                };
                (host, port, user)
            } else {
                let Some(host) = non_empty_str(settings.get("address")) else {
                    return bridge("vless_missing_address");
                };
                let Some(port) = settings.get("port").and_then(parse_port_u16) else {
                    return bridge("vless_missing_port");
                };
                (host, port, settings)
            };

            if let Some(unknown) =
                find_unknown_key(user_obj, &["id", "encryption", "flow", "level", "email", "address", "port"])
            {
                return bridge(format!("vless_unknown_user_field:{unknown}"));
            }
            let Some(uuid) = non_empty_str(user_obj.get("id")) else {
                return bridge("vless_missing_uuid");
            };
            let encryption = non_empty_str(user_obj.get("encryption"))
                .unwrap_or_else(|| "none".to_string())
                .to_ascii_lowercase();
            if encryption != "none" {
                return bridge(format!("vless_encryption:{encryption}"));
            }
            let flow = non_empty_str(user_obj.get("flow")).unwrap_or_default();
            if !flow.is_empty() && flow != "xtls-rprx-vision" {
                return bridge(format!("vless_unsupported_flow:{flow}"));
            }
            let mut sb = json!({
                "type": "vless",
                "tag": tag,
                "server": host,
                "server_port": port,
                "uuid": uuid
            });
            if !flow.is_empty() {
                sb["flow"] = json!(flow);
            }
            (host, port, sb)
        }
        "trojan" => {
            if let Some(unknown) = find_unknown_key(settings, &["servers", "address", "port", "password"]) {
                return bridge(format!("trojan_unknown_setting:{unknown}"));
            }
            if let Some(servers_arr) = settings.get("servers").and_then(|v| v.as_array()) {
                if servers_arr.len() > 1 {
                    return bridge("trojan_multi_servers");
                }
            }
            let srv = settings
                .get("servers")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
                .unwrap_or(settings);
            if let Some(unknown) =
                find_unknown_key(srv, &["address", "port", "password", "email", "level", "flow"])
            {
                return bridge(format!("trojan_unknown_server_field:{unknown}"));
            }
            if non_empty_str(srv.get("flow")).is_some() {
                return bridge("trojan_flow");
            }
            let Some(host) = non_empty_str(srv.get("address")) else {
                return bridge("trojan_missing_address");
            };
            let Some(port) = srv.get("port").and_then(parse_port_u16) else {
                return bridge("trojan_missing_port");
            };
            let Some(password) = non_empty_str(srv.get("password")) else {
                return bridge("trojan_missing_password");
            };
            let sb = json!({
                "type": "trojan",
                "tag": tag,
                "server": host,
                "server_port": port,
                "password": password
            });
            (host, port, sb)
        }
        "vmess" => {
            if let Some(unknown) = find_unknown_key(settings, &["vnext"]) {
                return bridge(format!("vmess_unknown_setting:{unknown}"));
            }
            let Some(vnext_arr) = settings.get("vnext").and_then(|v| v.as_array()) else {
                return bridge("vmess_missing_vnext");
            };
            if vnext_arr.len() > 1 {
                return bridge("vmess_multi_vnext");
            }
            let Some(vnext) = vnext_arr.first().and_then(|v| v.as_object()) else {
                return bridge("vmess_missing_vnext");
            };
            if let Some(unknown) = find_unknown_key(vnext, &["address", "port", "users"]) {
                return bridge(format!("vmess_unknown_vnext:{unknown}"));
            }
            let Some(host) = non_empty_str(vnext.get("address")) else {
                return bridge("vmess_missing_address");
            };
            let Some(port) = vnext.get("port").and_then(parse_port_u16) else {
                return bridge("vmess_missing_port");
            };
            let Some(users_arr) = vnext.get("users").and_then(|u| u.as_array()) else {
                return bridge("vmess_missing_user");
            };
            if users_arr.len() > 1 {
                return bridge("vmess_multi_users");
            }
            let Some(user) = users_arr.first().and_then(|u| u.as_object()) else {
                return bridge("vmess_missing_user");
            };
            if let Some(unknown) =
                find_unknown_key(user, &["id", "alterId", "security", "level", "email"])
            {
                return bridge(format!("vmess_unknown_user_field:{unknown}"));
            }
            let Some(uuid) = non_empty_str(user.get("id")) else {
                return bridge("vmess_missing_uuid");
            };
            let alter_id = match user.get("alterId") {
                Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
                Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
                _ => 0,
            };
            let scy = non_empty_str(user.get("security"))
                .unwrap_or_else(|| "auto".to_string())
                .to_ascii_lowercase();
            if !matches!(
                scy.as_str(),
                "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero"
            ) {
                return bridge(format!("vmess_unsupported_security:{scy}"));
            }
            let sb = json!({
                "type": "vmess",
                "tag": tag,
                "server": host,
                "server_port": port,
                "uuid": uuid,
                "security": scy,
                "alter_id": alter_id
            });
            (host, port, sb)
        }
        _ => unreachable!(),
    };

    let _ = port;
    match security.as_str() {
        "none" | "" => {}
        "tls" => {
            let tls_val = stream.and_then(|s| s.get("tlsSettings"));
            match build_tls_object(tls_val, &host, transport_type, tls_fragment, true) {
                Ok(tls_obj) => sb["tls"] = tls_obj,
                Err(reason) => return bridge(reason),
            }
        }
        "reality" => {
            let reality_val = stream.and_then(|s| s.get("realitySettings"));
            match build_reality_object(reality_val, &host) {
                Ok(tls_obj) => sb["tls"] = tls_obj,
                Err(reason) => return bridge(reason),
            }
        }
        other => return bridge(format!("unsupported_security:{other}")),
    }

    if let Some(tr) = transport_opt {
        sb["transport"] = tr;
    }

    ConvertOutcome::Native { outbound: sb }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_vless_tcp_reality_to_native() {
        let ob = json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "nl1.example.invalid",
                    "port": 443,
                    "users": [{
                        "id": "11111111-1111-4111-8111-111111111111",
                        "encryption": "none",
                        "flow": "xtls-rprx-vision"
                    }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "serverName": "dl.google.com",
                    "fingerprint": "chrome",
                    "publicKey": "PUBLIC_KEY_SAMPLE",
                    "shortId": "abcd1234"
                }
            }
        });
        match xray_outbound_to_singbox(&ob, "nl-1", &ConvertOptions::default()) {
            ConvertOutcome::Native { outbound } => {
                assert_eq!(outbound["type"], "vless");
                assert_eq!(outbound["flow"], "xtls-rprx-vision");
                assert_eq!(outbound["tls"]["reality"]["enabled"], true);
                assert_eq!(outbound["tls"]["reality"]["public_key"], "PUBLIC_KEY_SAMPLE");
                assert_eq!(outbound["tls"]["server_name"], "dl.google.com");
            }
            ConvertOutcome::Bridge { reason } => panic!("expected native, got bridge: {reason}"),
        }
    }

    #[test]
    fn routes_vless_xhttp_and_reality_finalmask_to_bridge() {
        let xhttp = json!({
            "protocol": "vless",
            "settings": { "vnext": [{ "address": "de.example.invalid", "port": 443, "users": [{ "id": "11111111-1111-4111-8111-111111111111" }] }] },
            "streamSettings": { "network": "xhttp", "security": "reality", "realitySettings": { "publicKey": "PK" }, "xhttpSettings": { "path": "/" } }
        });
        assert_eq!(
            xray_outbound_to_singbox(&xhttp, "x1", &ConvertOptions::default()),
            ConvertOutcome::Bridge {
                reason: "xhttp_transport".to_string()
            }
        );

        let reality_fm = json!({
            "protocol": "vless",
            "settings": { "vnext": [{ "address": "de.example.invalid", "port": 443, "users": [{ "id": "11111111-1111-4111-8111-111111111111" }] }] },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": { "publicKey": "PK" },
                "finalmask": { "tcp": [{ "type": "fragment", "settings": { "packets": "tlshello", "length": "10-20" } }] }
            }
        });
        assert_eq!(
            xray_outbound_to_singbox(&reality_fm, "x2", &ConvertOptions::default()),
            ConvertOutcome::Bridge {
                reason: "reality_finalmask".to_string()
            }
        );
    }

    #[test]
    fn converts_tls_fragment_only_with_both_fragment_flags_and_normalizes_alpn() {
        let ws_frag = json!({
            "protocol": "vless",
            "settings": { "vnext": [{ "address": "ws.example.invalid", "port": 443, "users": [{ "id": "11111111-1111-4111-8111-111111111111" }] }] },
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": { "serverName": "ws.example.invalid", "alpn": ["h2", "http/1.1"] },
                "wsSettings": { "path": "/ws", "headers": { "Host": "ws.example.invalid" } },
                "finalmask": { "tcp": [{ "type": "fragment", "settings": { "packets": "tlshello", "length": "10-20" } }] }
            }
        });
        match xray_outbound_to_singbox(&ws_frag, "ws1", &ConvertOptions::default()) {
            ConvertOutcome::Native { outbound } => {
                assert_eq!(outbound["tls"]["fragment"], true);
                assert_eq!(outbound["tls"]["record_fragment"], true);
                assert_eq!(outbound["tls"]["alpn"], json!(["http/1.1"]));
                assert_eq!(outbound["transport"]["type"], "ws");
            }
            ConvertOutcome::Bridge { reason } => panic!("expected native, got bridge: {reason}"),
        }

        let grpc_tls = json!({
            "protocol": "trojan",
            "settings": { "servers": [{ "address": "g.example.invalid", "port": 443, "password": "secret" }] },
            "streamSettings": {
                "network": "grpc",
                "security": "tls",
                "tlsSettings": { "serverName": "g.example.invalid", "alpn": ["http/1.1"] },
                "grpcSettings": { "serviceName": "grpcSvc" }
            }
        });
        match xray_outbound_to_singbox(&grpc_tls, "g1", &ConvertOptions::default()) {
            ConvertOutcome::Native { outbound } => {
                assert_eq!(outbound["tls"]["alpn"], json!(["h2"]));
                assert_eq!(outbound["transport"]["type"], "grpc");
                assert_eq!(outbound["transport"]["service_name"], "grpcSvc");
            }
            ConvertOutcome::Bridge { reason } => panic!("expected native, got bridge: {reason}"),
        }
    }

    #[test]
    fn converts_hysteria2_with_salamander_and_ignores_tcp_mask_and_handles_congestion_policy() {
        let trust_style_hy2 = json!({
            "protocol": "hysteria",
            "settings": {
                "version": 2,
                "address": "hy2-tr.example.invalid",
                "port": 443
            },
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": { "serverName": "sni.example.invalid", "alpn": ["h3"] },
                "hysteriaSettings": { "version": 2, "auth": "user:pass", "udpIdleTimeout": 60 },
                "finalmask": {
                    "udp": [{ "type": "salamander", "settings": { "password": "obfs-secret" } }],
                    "quicParams": {
                        "congestion": "bbr",
                        "maxIdleTimeout": 30,
                        "keepAlivePeriod": 10,
                        "initStreamReceiveWindow": 8388608,
                        "disableChromeParrot": true
                    }
                }
            }
        });
        match xray_outbound_to_singbox(&trust_style_hy2, "hy-tr", &ConvertOptions::default()) {
            ConvertOutcome::Native { outbound } => {
                assert_eq!(outbound["type"], "hysteria2");
                assert_eq!(outbound["server"], "hy2-tr.example.invalid");
                assert_eq!(outbound["server_port"], 443);
                assert_eq!(outbound["password"], "user:pass");
                assert_eq!(outbound["obfs"]["type"], "salamander");
                assert_eq!(outbound["obfs"]["password"], "obfs-secret");
                assert!(outbound.get("up_mbps").is_none());
                assert!(outbound["tls"].get("utls").is_none());
            }
            ConvertOutcome::Bridge { reason } => panic!("expected native hy2, got bridge: {reason}"),
        }

        let phantom_style_hy2 = json!({
            "protocol": "hysteria",
            "settings": { "version": 2, "address": "hy2-ph.example.invalid", "port": 8443 },
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": { "serverName": "ph.example.invalid" },
                "hysteriaSettings": { "version": 2, "auth": "token123" },
                "finalmask": {
                    "tcp": [{ "type": "fragment", "settings": { "packets": "tlshello" } }]
                }
            }
        });
        assert!(matches!(
            xray_outbound_to_singbox(&phantom_style_hy2, "hy-ph", &ConvertOptions::default()),
            ConvertOutcome::Native { .. }
        ));

        let brutal_hy2 = json!({
            "protocol": "hysteria",
            "settings": { "version": 2, "address": "hy2-br.example.invalid", "port": 443 },
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "hysteriaSettings": { "version": 2, "auth": "tok" },
                "finalmask": {
                    "quicParams": { "congestion": "brutal", "brutalUp": "50 mbps" }
                }
            }
        });
        assert_eq!(
            xray_outbound_to_singbox(&brutal_hy2, "hy-br", &ConvertOptions::default()),
            ConvertOutcome::Bridge {
                reason: "hysteria2_brutal_congestion".to_string()
            }
        );
    }

    #[test]
    fn routes_dialer_proxy_mux_and_unknown_fields_to_bridge() {
        let mux_ob = json!({
            "protocol": "trojan",
            "settings": { "servers": [{ "address": "tr.example.invalid", "port": 443, "password": "pw" }] },
            "streamSettings": { "network": "tcp", "security": "tls" },
            "mux": { "enabled": true, "concurrency": 8 }
        });
        assert_eq!(
            xray_outbound_to_singbox(&mux_ob, "m1", &ConvertOptions::default()),
            ConvertOutcome::Bridge {
                reason: "mux_enabled".to_string()
            }
        );

        let dp_ob = json!({
            "protocol": "vless",
            "settings": { "vnext": [{ "address": "exit.example.invalid", "port": 443, "users": [{ "id": "11111111-1111-4111-8111-111111111111" }] }] },
            "streamSettings": { "network": "tcp", "security": "tls", "sockopt": { "dialerProxy": "entry-node" } }
        });
        assert_eq!(
            xray_outbound_to_singbox(&dp_ob, "dp1", &ConvertOptions::default()),
            ConvertOutcome::Bridge {
                reason: "dialer_proxy".to_string()
            }
        );
    }
}
