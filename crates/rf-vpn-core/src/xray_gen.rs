use crate::models::{Node, NodeBackend, XrayBridgeRoute};
use rand::Rng;
use serde_json::{json, Value};

pub const DEFAULT_XRAY_BRIDGE_PORT: u16 = 20170;

fn random_pass() -> String {
    let mut rng = rand::thread_rng();
    let bytes: [u8; 16] = rng.gen();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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

    outbounds.push(json!({
        "protocol": "freedom",
        "tag": "direct"
    }));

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

    let config = json!({
        "log": log_cfg,
        "dns": {
            "queryStrategy": "UseIPv4",
            "servers": [direct_dns_ip]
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
}
