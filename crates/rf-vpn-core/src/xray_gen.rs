use crate::models::{Node, NodeBackend, XrayBridgeRoute};
use rand::Rng;
use serde_json::{json, Value};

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

    let needs_domain_strategy = map
        .get("domainStrategy")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().is_empty() || s.eq_ignore_ascii_case("AsIs"))
        .unwrap_or(true);
    if needs_domain_strategy {
        let strategy = if is_ipv6_host { "UseIPv4v6" } else { "UseIPv4" };
        map.insert("domainStrategy".to_string(), json!(strategy));
    }

    match keep_dialer_proxy {
        Some(tag) if !tag.is_empty() => {
            map.insert("dialerProxy".to_string(), json!(tag));
        }
        _ => {
            map.remove("dialerProxy");
        }
    }
}

fn sanitize_outbound_stream_settings(
    ob: &mut Value,
    keep_dialer_proxy: Option<&str>,
    is_ipv6_host: bool,
) {
    let Some(ob_map) = ob.as_object_mut() else {
        return;
    };
    let stream_val = ob_map
        .entry("streamSettings".to_string())
        .or_insert_with(|| json!({}));
    if let Some(stream_map) = stream_val.as_object_mut() {
        let sockopt_val = stream_map
            .entry("sockopt".to_string())
            .or_insert_with(|| json!({}));
        sanitize_xray_sockopt(sockopt_val, keep_dialer_proxy, is_ipv6_host);

        // Also sanitize nested `downloadSettings.sockopt` for XHTTP / SplitHTTP XMUX profiles.
        for key in ["xhttpSettings", "splithttpSettings"] {
            if let Some(dl_sockopt) = stream_map
                .get_mut(key)
                .and_then(|v| v.get_mut("downloadSettings"))
                .and_then(|v| v.get_mut("sockopt"))
            {
                sanitize_xray_sockopt(dl_sockopt, keep_dialer_proxy, is_ipv6_host);
            }
        }
    }
}

/// Builds ONE unified xray-core JSON configuration serving all Xray-bridge nodes
/// simultaneously over a single local 127.0.0.1 SOCKS5 inbound (`udp: true`) using
/// password authentication + `routing.rules[].user`.
/// Uses explicit `direct_dns_ip` (never "localhost") so DNS queries originate from
/// `xray.exe` directly rather than Windows `svchost.exe` (`Dnscache`).
pub fn generate_xray_config(
    nodes: &[Node],
    bridge_port: u16,
    direct_dns_ip: &str,
) -> Option<(Value, Vec<XrayBridgeRoute>)> {
    let xray_nodes: Vec<&Node> = nodes.iter().filter(|n| n.needs_xray_bridge).collect();
    if xray_nodes.is_empty() {
        return None;
    }

    let mut accounts = Vec::new();
    let mut outbounds = Vec::new();
    let mut rules = Vec::new();
    let mut routes = Vec::new();

    for (idx, node) in xray_nodes.iter().enumerate() {
        let user = format!("xuser-{idx}");
        let pass = random_pass();
        let out_tag = format!("xray-{}", node.tag);

        if let NodeBackend::XrayJson { outbound } = &node.backend {
            let mut ob = outbound.clone();
            ob["tag"] = json!(out_tag);

            let had_dialer_proxy = ob
                .get("streamSettings")
                .and_then(|s| s.get("sockopt"))
                .and_then(|so| so.get("dialerProxy"))
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);

            let helper_outbound = ob
                .as_object_mut()
                .and_then(|m| m.remove("_ambi_dialer_proxy_outbound"));

            let is_ipv6_host = node
                .server
                .trim()
                .trim_matches(|c| c == '[' || c == ']')
                .parse::<std::net::Ipv6Addr>()
                .is_ok();

            let resolved_dialer_tag = if had_dialer_proxy {
                if let Some(mut helper) = helper_outbound {
                    let helper_tag = format!("dialer-{out_tag}");
                    helper["tag"] = json!(helper_tag);
                    sanitize_outbound_stream_settings(&mut helper, None, is_ipv6_host);
                    outbounds.push(helper);
                    Some(helper_tag)
                } else {
                    None
                }
            } else {
                None
            };

            sanitize_outbound_stream_settings(&mut ob, resolved_dialer_tag.as_deref(), is_ipv6_host);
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
            });
        }
    }

    if outbounds.is_empty() {
        return None;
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

    let fallback_ip = if direct_dns_ip.trim().is_empty() {
        "77.88.8.8"
    } else {
        direct_dns_ip.trim()
    };
    let mut dns_servers = vec![
        json!({
            "address": "https+local://1.1.1.1/dns-query",
            "timeoutMs": 1500,
            "unexpectedIPs": UNEXPECTED_SINKHOLE_CIDRS
        }),
        json!({
            "address": "https+local://8.8.8.8/dns-query",
            "timeoutMs": 1500,
            "unexpectedIPs": UNEXPECTED_SINKHOLE_CIDRS
        }),
        json!({
            "address": "https+local://77.88.8.8/dns-query",
            "timeoutMs": 1500,
            "unexpectedIPs": UNEXPECTED_SINKHOLE_CIDRS
        }),
        json!({
            "address": fallback_ip,
            "port": 53,
            "timeoutMs": 1500,
            "unexpectedIPs": UNEXPECTED_SINKHOLE_CIDRS
        }),
    ];
    if fallback_ip != "77.88.8.8" {
        dns_servers.push(json!({
            "address": "77.88.8.8",
            "port": 53,
            "timeoutMs": 1500,
            "unexpectedIPs": UNEXPECTED_SINKHOLE_CIDRS
        }));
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
            backend: NodeBackend::XrayJson {
                outbound: json!({
                    "protocol": "vless",
                    "settings": { "vnext": [] }
                }),
            },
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
            backend: NodeBackend::XrayJson {
                outbound: json!({
                    "protocol": "vless",
                    "settings": { "vnext": [] }
                }),
            },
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
}
