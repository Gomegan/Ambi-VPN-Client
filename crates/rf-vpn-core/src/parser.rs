use crate::models::{Node, NodeBackend, NodeRole};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use url::Url;

enum ParsedItem {
    Node(Box<Node>),
    Placeholder(String),
    Unsupported(String),
}

#[derive(Debug, Clone, Default)]
pub struct ParsedSubscriptionReport {
    pub nodes: Vec<Node>,
    pub placeholder_count: usize,
    pub unsupported_reasons: Vec<String>,
}

pub const MAX_SUBSCRIPTION_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PARSED_NODES: usize = 1000;

pub fn is_placeholder_endpoint(server: &str, port: u16) -> bool {
    let cleaned = server.trim().trim_matches(|c| c == '[' || c == ']');
    cleaned.is_empty()
        || cleaned == "0.0.0.0"
        || cleaned == "::"
        || port <= 1
        || crate::http_safe::is_forbidden_local_host(cleaned)
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn sanitize_header_str(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect::<String>()
        .trim()
        .to_string()
}

fn clean_host_str(s: &str) -> String {
    sanitize_header_str(s)
        .trim_matches(|c| c == '[' || c == ']')
        .to_string()
}

fn normalize_utls_fp(raw: &str) -> String {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "chrome" | "firefox" | "safari" | "ios" | "android" | "edge" | "360" | "qq" | "random"
        | "randomized" => norm,
        _ => "chrome".to_string(),
    }
}

fn is_supported_ss_cipher(method: &str) -> bool {
    matches!(
        method.trim().to_ascii_lowercase().as_str(),
        "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
            | "aes-128-gcm"
            | "aes-192-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "xchacha20-ietf-poly1305"
    )
}

fn node_backend_is_insecure_tls(backend: &NodeBackend) -> bool {
    match backend {
        NodeBackend::SingBox(sb) => sb
            .get("tls")
            .and_then(|t| t.get("insecure"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        NodeBackend::XrayJson { outbound } => {
            let main_insecure = outbound
                .get("streamSettings")
                .and_then(|s| s.get("tlsSettings"))
                .and_then(|t| t.get("allowInsecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if main_insecure {
                return true;
            }
            for key in ["xhttpSettings", "splithttpSettings"] {
                let xhttp = outbound.get("streamSettings").and_then(|s| s.get(key));
                let dl_insecure = xhttp
                    .and_then(|x| x.get("downloadSettings"))
                    .and_then(|d| d.get("tlsSettings"))
                    .and_then(|t| t.get("allowInsecure"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let extra_dl_insecure = xhttp
                    .and_then(|x| x.get("extra"))
                    .and_then(|e| e.get("downloadSettings"))
                    .and_then(|d| d.get("tlsSettings"))
                    .and_then(|t| t.get("allowInsecure"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if dl_insecure || extra_dl_insecure {
                    return true;
                }
            }
            false
        }
    }
}

fn is_emoji_or_pictograph(c: char) -> bool {
    let cp = c as u32;
    matches!(
        cp,
        0x200B..=0x200F
            | 0x20E3
            | 0x2300..=0x23FF
            | 0x2600..=0x27BF
            | 0x2B00..=0x2BFF
            | 0xFE0E..=0xFE0F
            | 0x1F000..=0x1FAFF
    )
}

pub fn strip_emojis_and_symbols(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_control() || is_emoji_or_pictograph(c) {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn sanitize_placeholder_label(raw: &str) -> String {
    let compact = strip_emojis_and_symbols(raw);
    let trimmed = compact.trim_matches(|c: char| {
        matches!(c, '|' | '•' | '·' | '—' | '–' | '-' | ':' | '/' | '!' | ' ')
    });
    let clipped: String = trimmed.chars().take(80).collect();
    let clipped = clipped.trim();
    if clipped.is_empty() {
        "неизвестная причина".to_string()
    } else {
        clipped.to_string()
    }
}

pub fn parse_subscription_text(raw: &str) -> Result<Vec<Node>, String> {
    Ok(parse_subscription_text_with_report(raw)?.nodes)
}

pub fn parse_subscription_text_with_report(raw: &str) -> Result<ParsedSubscriptionReport, String> {
    if raw.len() > MAX_SUBSCRIPTION_BYTES {
        return Err("Размер подписки превышает допустимый лимит (4 МБ)".to_string());
    }
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("Входной файл/текст пуст".to_string());
    }

    // Strip leading metadata comments (e.g. `#profile-title: {VIP}`) before checking for base64
    // so both `#profile-title: {VIP}\n<base64 URIs>` and `<base64 JSON>` decode cleanly.
    let mut working = trimmed.to_string();
    let non_comments: String = working
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("//"))
        .collect::<Vec<_>>()
        .join("");
    if !non_comments.is_empty() && !non_comments.contains("://") && !non_comments.contains('{') {
        if let Some(decoded) = try_decode_base64_str(&non_comments) {
            working = decoded;
        }
    }

    let mut nodes: Vec<Node> = Vec::new();
    let mut placeholders: Vec<String> = Vec::new();
    let mut unsupported_reasons: Vec<String> = Vec::new();
    let mut remaining_lines = String::new();

    let w_trimmed = working.trim();
    if w_trimmed.starts_with('[') {
        if let Ok(val) = serde_json::from_str::<Value>(w_trimmed) {
            for item in parse_json_config_value(val, nodes.len()) {
                if nodes.len() >= MAX_PARSED_NODES {
                    break;
                }
                match item {
                    ParsedItem::Node(node) => nodes.push(*node),
                    ParsedItem::Placeholder(label) => placeholders.push(label),
                    ParsedItem::Unsupported(reason) => unsupported_reasons.push(reason),
                }
            }
        } else {
            remaining_lines = working.clone();
        }
    } else if working.contains('{') {
        let (json_objs, rest) = split_json_objects_and_text(&working);
        for obj_str in json_objs {
            if nodes.len() >= MAX_PARSED_NODES {
                break;
            }
            if let Ok(val) = serde_json::from_str::<Value>(&obj_str) {
                for item in parse_json_config_value(val, nodes.len()) {
                    if nodes.len() >= MAX_PARSED_NODES {
                        break;
                    }
                    match item {
                        ParsedItem::Node(node) => nodes.push(*node),
                        ParsedItem::Placeholder(label) => placeholders.push(label),
                        ParsedItem::Unsupported(reason) => unsupported_reasons.push(reason),
                    }
                }
            }
        }
        remaining_lines = rest;
    } else {
        remaining_lines = working.clone();
    }

    let rem_trimmed = remaining_lines.trim();
    if !rem_trimmed.is_empty() && !rem_trimmed.contains("://") && !rem_trimmed.starts_with('#') {
        if let Some(decoded) = try_decode_base64_str(rem_trimmed) {
            remaining_lines = decoded;
        }
    }

    for line in remaining_lines.lines() {
        if nodes.len() >= MAX_PARSED_NODES {
            break;
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        match parse_uri_line(line, nodes.len()) {
            Some(ParsedItem::Node(node)) => nodes.push(*node),
            Some(ParsedItem::Placeholder(label)) => placeholders.push(label),
            Some(ParsedItem::Unsupported(reason)) => unsupported_reasons.push(reason),
            None => {
                if let Some((scheme, _)) = line.split_once("://") {
                    let sch = scheme.trim().to_ascii_lowercase();
                    if !sch.is_empty()
                        && sch.len() <= 24
                        && !sch.starts_with("http")
                    {
                        unsupported_reasons.push(format!("неподдерживаемая ссылка: {sch}://"));
                    }
                }
            }
        }
    }

    if nodes.is_empty() {
        if let Some(first_label) = placeholders.first() {
            let clean = sanitize_placeholder_label(first_label);
            return Err(format!("Сервер отклонил запрос: {clean}"));
        }
        if trimmed.starts_with("proxies:") || trimmed.contains("\nproxies:") {
            return Err(
                "Сервер вернул формат Clash YAML. Смените профиль User-Agent на Happ или v2rayN."
                    .to_string(),
            );
        }
        if let Some(first_unsup) = unsupported_reasons.first() {
            return Err(format!(
                "Не удалось распознать ни одного прокси-узла ({first_unsup})"
            ));
        }
        return Err("Не удалось распознать ни одного прокси-узла".to_string());
    }

    assign_unique_readable_tags(&mut nodes);
    Ok(ParsedSubscriptionReport {
        nodes,
        placeholder_count: placeholders.len(),
        unsupported_reasons,
    })
}

pub fn assign_unique_readable_tags(nodes: &mut [Node]) {
    let mut used: HashSet<String> = HashSet::with_capacity(nodes.len());
    let mut next_suffix: HashMap<String, usize> = HashMap::new();
    for (idx, node) in nodes.iter_mut().enumerate() {
        let prefix = role_prefix(&node.name, node.role);
        let slug = translit_slug(&node.name);
        let prefix_dash = format!("{}-", prefix.to_lowercase());
        let base = if slug.is_empty() {
            format!("{prefix}-node-{idx}")
        } else if slug.to_lowercase().starts_with(&prefix_dash) {
            slug
        } else {
            format!("{prefix}-{slug}")
        };
        let mut candidate: String = base.chars().take(34).collect();
        candidate = candidate.trim_matches('-').to_string();
        if candidate.is_empty() {
            candidate = format!("{prefix}-node-{idx}");
        }

        let unique = if !used.contains(&candidate) {
            candidate.clone()
        } else {
            let counter = next_suffix.entry(candidate.clone()).or_insert(2);
            loop {
                let try_tag = format!("{candidate}-{}", *counter);
                *counter += 1;
                if !used.contains(&try_tag) {
                    break try_tag;
                }
            }
        };
        used.insert(unique.clone());
        node.tag = unique;
    }
}

/// Ensures human-readable `country_code`, `country_name_ru`, and `display_name`
/// are derived cleanly from `node.name` and current `node.role`.
pub fn populate_node_display_metadata(node: &mut Node) {
    let (code, country_ru) = extract_country(&node.name, node.role);
    node.country_code = code.to_string();
    node.country_name_ru = country_ru.to_string();
    node.display_name = build_display_name(&node.name, code, country_ru, node.role);
}

/// Disambiguates identical `display_name` entries within the same subscription
/// (for example two servers in Germany -> `Германия #1`, `Германия #2`).
pub fn deduplicate_display_names(nodes: &mut [Node]) {
    let mut counts: HashMap<(String, String), usize> = HashMap::new();
    for n in nodes.iter() {
        *counts
            .entry((n.subscription_id.clone(), n.display_name.clone()))
            .or_insert(0) += 1;
    }

    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    for n in nodes.iter_mut() {
        let key = (n.subscription_id.clone(), n.display_name.clone());
        if counts.get(&key).copied().unwrap_or(0) > 1 {
            let idx = seen.entry(key).or_insert(0);
            *idx += 1;
            n.display_name = format!("{} #{}", n.display_name, *idx);
        }
    }
}

fn has_word_token(low_name: &str, token: &str) -> bool {
    low_name
        .split(|c: char| !c.is_alphanumeric())
        .any(|part| {
            part == token
                || (part.len() > token.len()
                    && part.starts_with(token)
                    && part[token.len()..].chars().all(|c| c.is_ascii_digit()))
        })
}

fn has_uppercase_word_token(raw_name: &str, token_upper: &str) -> bool {
    raw_name
        .split(|c: char| !c.is_alphanumeric())
        .any(|part| {
            part == token_upper
                || (part.len() > token_upper.len()
                    && part.starts_with(token_upper)
                    && part[token_upper.len()..].chars().all(|c| c.is_ascii_digit()))
        })
}

pub fn is_bypass_node_name(name: &str) -> bool {
    let low = name.to_lowercase();
    // Avoid classifying carrier ISP names like "T-Mobile DE" as whitelist bypass nodes.
    let low_no_isp = low.replace("t-mobile", "").replace("tmobile", "");
    [
        "whitelist",
        "белый",
        "белые",
        "белых",
        "автообход",
        "обход",
        "mobile",
        "мобил",
    ]
    .iter()
    .any(|kw| low_no_isp.contains(kw))
        || ["wl", "lte", "моб", "bypass"]
            .iter()
            .any(|t| has_word_token(&low_no_isp, t))
}

fn has_non_ru_country_signal(name: &str) -> bool {
    let low = name.to_lowercase();
    for rule in COUNTRY_RULES {
        if rule.code == "RU" {
            continue;
        }
        if let Some(fl) = rule.flag {
            if name.contains(fl) {
                return true;
            }
        }
        if rule.substrings.iter().any(|sub| low.contains(sub)) {
            return true;
        }
    }
    false
}

pub fn is_russian_node_name(name: &str) -> bool {
    if is_bypass_node_name(name) {
        return false;
    }
    let low = name.to_lowercase();
    // Bridge / relay nodes (e.g. "🇪🇺 Мост 🇷🇺 ➡️ 🇪🇺") exit outside Russia, so never treat as RU Direct
    if name.contains("->")
        || name.contains('➡')
        || name.contains('→')
        || name.contains("🇪🇺")
        || has_word_token(&low, "eu")
    {
        return false;
    }
    // Foreign servers annotated as "Finland [for RU]" / "DE для РФ" exit outside Russia.
    if (low.contains("for ru")
        || low.contains("для рф")
        || low.contains("для росси")
        || low.contains("из рф")
        || low.contains("из росси")
        || has_non_ru_country_signal(name))
        && !name.contains("🇷🇺")
    {
        return false;
    }
    if name.contains("🇷🇺")
        || low.contains("россия")
        || low.contains("rossiya")
        || low.contains("rossia")
        || low.contains("moscow")
        || low.contains("москва")
        || low.contains("petersburg")
        || low.contains("петербург")
        || low.contains("питер")
    {
        return true;
    }
    ["ru", "rus", "russia", "msk", "мск", "spb", "спб", "рф"]
        .iter()
        .any(|t| has_word_token(&low, t))
}

struct CountryRule {
    code: &'static str,
    name_ru: &'static str,
    flag: Option<&'static str>,
    substrings: &'static [&'static str],
    tokens: &'static [&'static str],
}

const COUNTRY_RULES: &[CountryRule] = &[
    CountryRule {
        code: "US",
        name_ru: "США",
        flag: Some("🇺🇸"),
        substrings: &["сша", "америк", "united states", "ssha"],
        tokens: &["us", "usa"],
    },
    CountryRule {
        code: "DE",
        name_ru: "Германия",
        flag: Some("🇩🇪"),
        substrings: &["герман", "germany", "frankfurt", "germaniya"],
        tokens: &["de", "deu"],
    },
    CountryRule {
        code: "SE",
        name_ru: "Швеция",
        flag: Some("🇸🇪"),
        substrings: &["швец", "sweden", "stockholm"],
        tokens: &["se", "swe"],
    },
    CountryRule {
        code: "FI",
        name_ru: "Финляндия",
        flag: Some("🇫🇮"),
        substrings: &["финлянд", "finland", "helsinki"],
        tokens: &["fi", "fin"],
    },
    CountryRule {
        code: "NL",
        name_ru: "Нидерланды",
        flag: Some("🇳🇱"),
        substrings: &["нидерланд", "голлан", "netherland", "amsterdam"],
        tokens: &["nl", "nld"],
    },
    CountryRule {
        code: "PL",
        name_ru: "Польша",
        flag: Some("🇵🇱"),
        substrings: &["польш", "poland", "warsaw", "варшав"],
        tokens: &["pl", "pol"],
    },
    CountryRule {
        code: "FR",
        name_ru: "Франция",
        flag: Some("🇫🇷"),
        substrings: &["франц", "france", "paris", "frantsiya"],
        tokens: &["fr", "fra"],
    },
    CountryRule {
        code: "GB",
        name_ru: "Великобритания",
        flag: Some("🇬🇧"),
        substrings: &["великобрит", "британи", "britain", "london", "england"],
        tokens: &["gb", "uk", "gbr"],
    },
    CountryRule {
        code: "CH",
        name_ru: "Швейцария",
        flag: Some("🇨🇭"),
        substrings: &["швейцар", "swiss", "zurich"],
        tokens: &["ch", "che"],
    },
    CountryRule {
        code: "AT",
        name_ru: "Австрия",
        flag: Some("🇦🇹"),
        substrings: &["австри", "austria", "vienna"],
        tokens: &["at", "aut"],
    },
    CountryRule {
        code: "AU",
        name_ru: "Австралия",
        flag: Some("🇦🇺"),
        substrings: &["австрал", "australia", "sydney", "melbourne"],
        tokens: &["au", "aus"],
    },
    CountryRule {
        code: "CZ",
        name_ru: "Чехия",
        flag: Some("🇨🇿"),
        substrings: &["чехи", "czech", "prague"],
        tokens: &["cz", "cze"],
    },
    CountryRule {
        code: "LT",
        name_ru: "Литва",
        flag: Some("🇱🇹"),
        substrings: &["литв", "lithuania", "vilnius"],
        tokens: &["lt", "ltu"],
    },
    CountryRule {
        code: "LV",
        name_ru: "Латвия",
        flag: Some("🇱🇻"),
        substrings: &["латв", "latvia", "riga"],
        tokens: &["lv", "lva"],
    },
    CountryRule {
        code: "EE",
        name_ru: "Эстония",
        flag: Some("🇪🇪"),
        substrings: &["эстон", "estonia", "tallinn"],
        tokens: &["ee", "est"],
    },
    CountryRule {
        code: "TR",
        name_ru: "Турция",
        flag: Some("🇹🇷"),
        substrings: &["турц", "turkey", "turkiye", "istanbul"],
        tokens: &["tr", "tur"],
    },
    CountryRule {
        code: "KZ",
        name_ru: "Казахстан",
        flag: Some("🇰🇿"),
        substrings: &["казах", "kazakh"],
        tokens: &["kz"],
    },
    CountryRule {
        code: "IT",
        name_ru: "Италия",
        flag: Some("🇮🇹"),
        substrings: &["итал", "italy", "milan"],
        tokens: &["it", "ita"],
    },
    CountryRule {
        code: "ES",
        name_ru: "Испания",
        flag: Some("🇪🇸"),
        substrings: &["испан", "spain", "madrid"],
        tokens: &["es", "esp"],
    },
    CountryRule {
        code: "NO",
        name_ru: "Норвегия",
        flag: Some("🇳🇴"),
        substrings: &["норвег", "norway"],
        tokens: &["no", "nor"],
    },
    CountryRule {
        code: "JP",
        name_ru: "Япония",
        flag: Some("🇯🇵"),
        substrings: &["япон", "japan", "tokyo"],
        tokens: &["jp", "jpn"],
    },
    CountryRule {
        code: "SG",
        name_ru: "Сингапур",
        flag: Some("🇸🇬"),
        substrings: &["сингапур", "singapore"],
        tokens: &["sg", "sgp"],
    },
    CountryRule {
        code: "CA",
        name_ru: "Канада",
        flag: Some("🇨🇦"),
        substrings: &["канад", "canada"],
        tokens: &["ca", "can"],
    },
    CountryRule {
        code: "CY",
        name_ru: "Кипр",
        flag: Some("🇨🇾"),
        substrings: &["кипр", "cyprus"],
        tokens: &["cy"],
    },
    CountryRule {
        code: "AE",
        name_ru: "ОАЭ",
        flag: Some("🇦🇪"),
        substrings: &["оаэ", "dubai", "emirates"],
        tokens: &["ae"],
    },
    CountryRule {
        code: "AL",
        name_ru: "Албания",
        flag: Some("🇦🇱"),
        substrings: &["албан", "albania", "albaniya", "tirana"],
        tokens: &["al", "alb"],
    },
    CountryRule {
        code: "MD",
        name_ru: "Молдова",
        flag: Some("🇲🇩"),
        substrings: &["молдов", "moldova"],
        tokens: &["md"],
    },
    CountryRule {
        code: "RS",
        name_ru: "Сербия",
        flag: Some("🇷🇸"),
        substrings: &["серби", "serbia", "belgrade"],
        tokens: &["rs"],
    },
    CountryRule {
        code: "RO",
        name_ru: "Румыния",
        flag: Some("🇷🇴"),
        substrings: &["румын", "romania"],
        tokens: &["ro"],
    },
    CountryRule {
        code: "BG",
        name_ru: "Болгария",
        flag: Some("🇧🇬"),
        substrings: &["болгар", "bulgaria"],
        tokens: &["bg"],
    },
    CountryRule {
        code: "HU",
        name_ru: "Венгрия",
        flag: Some("🇭🇺"),
        substrings: &["венгр", "hungary"],
        tokens: &["hu"],
    },
    CountryRule {
        code: "PT",
        name_ru: "Португалия",
        flag: Some("🇵🇹"),
        substrings: &["португал", "portugal"],
        tokens: &["pt"],
    },
    CountryRule {
        code: "RU",
        name_ru: "Россия",
        flag: Some("🇷🇺"),
        substrings: &["россия", "rossiya", "rossia", "москва", "moscow", "петербург"],
        tokens: &["ru", "rus", "russia", "msk", "spb"],
    },
];

const EU_COUNTRY_CODES: &[&str] = &[
    "EU", "DE", "SE", "FI", "NL", "PL", "FR", "GB", "CH", "AT", "CZ", "LT", "LV", "EE", "IT",
    "ES", "NO", "PT", "RO", "BG", "HU", "RS", "MD", "AL",
];

fn match_country_segment(seg: &str) -> Option<(&'static str, &'static str)> {
    let low = seg.to_lowercase();
    // Pass 1: unambiguous emoji flags win over everything.
    for rule in COUNTRY_RULES {
        if let Some(fl) = rule.flag {
            if seg.contains(fl) {
                return Some((rule.code, rule.name_ru));
            }
        }
    }
    if seg.contains("🇪🇺") {
        return Some(("EU", "Европа"));
    }
    // Pass 2: full country/city name substrings beat 2-letter tokens ("Tokyo No Logs" -> JP, "at Milan" -> IT).
    for rule in COUNTRY_RULES {
        if rule.substrings.iter().any(|sub| low.contains(sub)) {
            return Some((rule.code, rule.name_ru));
        }
    }
    if low.contains("европ") {
        return Some(("EU", "Европа"));
    }
    // Pass 3: ISO word tokens (ambiguous English stopwords like "no"/"at"/"it" require uppercase in raw text).
    for rule in COUNTRY_RULES {
        for &tok in rule.tokens {
            let matched = if matches!(tok, "no" | "at" | "it") {
                has_uppercase_word_token(seg, &tok.to_ascii_uppercase())
            } else {
                has_word_token(&low, tok)
            };
            if matched {
                return Some((rule.code, rule.name_ru));
            }
        }
    }
    if has_word_token(&low, "eu") {
        return Some(("EU", "Европа"));
    }
    None
}

fn is_auto_vendor_name(low: &str) -> bool {
    low.contains("автовыбор") || low.contains("auto-select") || low.contains("autoselect")
}

pub fn extract_country(name: &str, role: NodeRole) -> (&'static str, &'static str) {
    let low = name.to_lowercase();
    if is_auto_vendor_name(&low) {
        return ("AUTO", "Автовыбор");
    }

    // For bridge/relay paths like "EU Мост RU -> DE", prefer destination after the arrow.
    for sep in ["➡️", "→", "->"] {
        if let Some((_, rhs)) = name.rsplit_once(sep) {
            if let Some(found) = match_country_segment(rhs) {
                return found;
            }
        }
    }

    if let Some(found) = match_country_segment(name) {
        if found.0 == "RU" && role == NodeRole::Bypass {
            return ("EU", "Мост");
        }
        return found;
    }

    match role {
        NodeRole::Direct => ("RU", "Россия"),
        NodeRole::AiUs => ("US", "США"),
        NodeRole::Eu => ("EU", "Европа"),
        NodeRole::Bypass | NodeRole::Voice | NodeRole::Other => ("WW", "Другой регион"),
    }
}

fn extract_lte_label(raw_name: &str) -> Option<String> {
    let low = raw_name.to_lowercase();
    if let Some(pos) = low.find("lte") {
        let rest = low[pos + 3..]
            .trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        let digits: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let trimmed = digits.trim_end_matches('.');
        if !trimmed.is_empty() {
            return Some(format!("LTE-{trimmed}"));
        }
        return Some("LTE".to_string());
    }
    None
}

fn is_bridge_relay_name(raw_name: &str) -> bool {
    let low = raw_name.to_lowercase();
    ["мост", "bridge", "relay", "cascade", "каскад"]
        .iter()
        .any(|kw| low.contains(kw))
}

fn extract_bridge_display_name(raw_name: &str, code: &str) -> Option<String> {
    if !is_bridge_relay_name(raw_name) {
        return None;
    }
    for sep in ["➡️", "→", "->"] {
        if let Some((lhs, rhs)) = raw_name.rsplit_once(sep) {
            if let Some((dst_code, _)) = match_country_segment(rhs) {
                let lhs_low = lhs.to_lowercase();
                let src_code = if lhs.contains("🇷🇺")
                    || has_word_token(&lhs_low, "ru")
                    || lhs_low.contains("росси")
                {
                    "RU"
                } else {
                    match_country_segment(lhs).map(|c| c.0).unwrap_or("RU")
                };
                return Some(format!("Мост ({src_code} → {dst_code})"));
            }
        }
    }
    if code != "WW" && code != "AUTO" {
        Some(format!("Мост ({code})"))
    } else {
        Some("Мост".to_string())
    }
}

pub fn build_display_name(
    raw_name: &str,
    code: &str,
    country_ru: &str,
    role: NodeRole,
) -> String {
    let low = raw_name.to_lowercase();
    if is_auto_vendor_name(&low) {
        return match role {
            NodeRole::Bypass => "Автовыбор · Обход".to_string(),
            _ => "Автовыбор провайдера".to_string(),
        };
    }

    let mut base = if let Some(bridge_name) = extract_bridge_display_name(raw_name, code) {
        bridge_name
    } else if let Some(lte) = extract_lte_label(raw_name) {
        lte
    } else if code != "WW" && code != "AUTO" {
        country_ru.to_string()
    } else if role == NodeRole::Bypass {
        if low.contains("автообход") {
            "Автообход".to_string()
        } else if low.contains("мобил") || low.contains("mobile") || has_word_token(&low, "моб") {
            "Мобильный канал".to_string()
        } else {
            "Обход".to_string()
        }
    } else {
        let cleaned = strip_noise_for_fallback(raw_name);
        if cleaned.is_empty() {
            country_ru.to_string()
        } else {
            cleaned
        }
    };

    if low.contains("tiktok") && !base.to_lowercase().contains("tiktok") {
        base.push_str(" · TikTok");
    } else if low.contains("без рекламы") {
        base.push_str(" · без рекламы");
    }

    match role {
        NodeRole::Bypass => {
            if !base.to_lowercase().contains("обход") {
                format!("{base} · Обход")
            } else {
                base
            }
        }
        NodeRole::AiUs => format!("{base} · ИИ"),
        NodeRole::Voice => format!("{base} · Голос"),
        NodeRole::Eu | NodeRole::Other | NodeRole::Direct => base,
    }
}

fn strip_noise_for_fallback(raw_name: &str) -> String {
    raw_name
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn role_prefix(name: &str, role: NodeRole) -> &'static str {
    if role == NodeRole::Bypass {
        return "WL";
    }
    if role == NodeRole::Direct || is_russian_node_name(name) {
        return "RU";
    }
    let (code, _) = extract_country(name, role);
    match code {
        "US" => "US",
        "DE" => "DE",
        "SE" => "SE",
        "FI" => "FI",
        "NL" => "NL",
        "PL" => "PL",
        "FR" => "FR",
        "GB" => "GB",
        _ => match role {
            NodeRole::Eu => "EU",
            NodeRole::AiUs => "US",
            NodeRole::Bypass => "WL",
            NodeRole::Voice => "VOICE",
            NodeRole::Other => "NODE",
            NodeRole::Direct => "DIR",
        },
    }
}

fn translit_slug(input: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = true;
    for ch in input.chars() {
        let piece: Option<&str> = match ch {
            'а' | 'А' => Some("a"),
            'б' | 'Б' => Some("b"),
            'в' | 'В' => Some("v"),
            'г' | 'Г' => Some("g"),
            'д' | 'Д' => Some("d"),
            'е' | 'Е' | 'ё' | 'Ё' => Some("e"),
            'ж' | 'Ж' => Some("zh"),
            'з' | 'З' => Some("z"),
            'и' | 'И' | 'й' | 'Й' => Some("i"),
            'к' | 'К' => Some("k"),
            'л' | 'Л' => Some("l"),
            'м' | 'М' => Some("m"),
            'н' | 'Н' => Some("n"),
            'о' | 'О' => Some("o"),
            'п' | 'П' => Some("p"),
            'р' | 'Р' => Some("r"),
            'с' | 'С' => Some("s"),
            'т' | 'Т' => Some("t"),
            'у' | 'У' => Some("u"),
            'ф' | 'Ф' => Some("f"),
            'х' | 'Х' => Some("kh"),
            'ц' | 'Ц' => Some("ts"),
            'ч' | 'Ч' => Some("ch"),
            'ш' | 'Ш' => Some("sh"),
            'щ' | 'Щ' => Some("shch"),
            'ы' | 'Ы' => Some("y"),
            'э' | 'Э' => Some("e"),
            'ю' | 'Ю' => Some("yu"),
            'я' | 'Я' => Some("ya"),
            'ъ' | 'Ъ' | 'ь' | 'Ь' => None,
            c if c.is_ascii_alphanumeric() => {
                out.push(c);
                prev_dash = false;
                continue;
            }
            _ => {
                if !prev_dash && !out.is_empty() {
                    out.push('-');
                    prev_dash = true;
                }
                continue;
            }
        };
        if let Some(p) = piece {
            out.push_str(p);
            prev_dash = false;
        }
    }
    out.trim_matches('-').to_string()
}

fn try_decode_base64_str(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&compact) {
            if let Ok(s) = String::from_utf8(bytes) {
                if s.contains("://") || s.contains('{') {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn split_json_objects_and_text(input: &str) -> (Vec<String>, String) {
    let mut objects = Vec::new();
    let mut rest = String::new();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut obj_start: Option<usize> = None;

    let mut pos = 0usize;
    let bytes = input.as_bytes();
    while pos < input.len() {
        if obj_start.is_none() {
            // Find end of current line so comments (`#...`, `//...`) and proxy URIs (`vless://...#{VIP}`)
            // never accidentally start JSON object extraction.
            let line_end = input[pos..]
                .find('\n')
                .map(|rel| pos + rel + 1)
                .unwrap_or(input.len());
            let line = &input[pos..line_end];
            let trimmed_line = line.trim_start();
            let is_comment = trimmed_line.starts_with('#') || trimmed_line.starts_with("//");
            let is_uri_before_brace = match (trimmed_line.find("://"), trimmed_line.find('{')) {
                (Some(scheme_idx), Some(brace_idx)) => scheme_idx < brace_idx,
                _ => false,
            };
            if is_comment || is_uri_before_brace || !line.contains('{') {
                rest.push_str(line);
                pos = line_end;
                continue;
            }
        }

        let Some(ch) = input[pos..].chars().next() else {
            break;
        };
        let next_pos = pos + ch.len_utf8();
        if obj_start.is_none() {
            if ch == '{' {
                obj_start = Some(pos);
                depth = 1;
                in_string = false;
                escaped = false;
            } else {
                rest.push(ch);
            }
            pos = next_pos;
            continue;
        }

        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else {
            match ch {
                '"' => in_string = true,
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        if let Some(start) = obj_start.take() {
                            objects.push(input[start..next_pos].to_string());
                            rest.push('\n');
                        }
                    }
                }
                _ => {}
            }
        }
        let _ = bytes;
        pos = next_pos;
    }

    if let Some(start) = obj_start {
        rest.push_str(&input[start..]);
    }
    (objects, rest)
}

fn has_negated_ai_marker(low: &str) -> bool {
    [
        "no gemini",
        "no openai",
        "no ai",
        "no chatgpt",
        "без ии",
        "без gemini",
        "без openai",
    ]
    .iter()
    .any(|neg| low.contains(neg))
}

fn classify_role(name: &str, protocol: &str) -> NodeRole {
    // Bypass / Whitelist markers MUST win BEFORE country/Direct matching so e.g. "WL Poland"
    // or "LTE-1.0" routes into auto-bypass cleanly.
    if is_bypass_node_name(name) {
        return NodeRole::Bypass;
    }

    // Check Russian endpoints next so substrings like "russia" ("us") never match AiUs
    // and Russian nodes never end up inside auto-eu / proxy-eu.
    if is_russian_node_name(name) {
        return NodeRole::Direct;
    }

    let low = name.to_lowercase();
    let is_us_geo = name.contains("🇺🇸")
        || low.contains("сша")
        || low.contains("америк")
        || low.contains("united states")
        || ["us", "usa"].iter().any(|t| has_word_token(&low, t));
    let is_ai_tagged = !has_negated_ai_marker(&low)
        && (low.contains("gemini")
            || low.contains("openai")
            || ["ai", "ии"].iter().any(|t| has_word_token(&low, t)));
    if is_us_geo || is_ai_tagged {
        return NodeRole::AiUs;
    }
    if low.contains("voice") || low.contains("голос") || protocol == "hysteria2" {
        return NodeRole::Voice;
    }
    let (code, _) = extract_country(name, NodeRole::Other);
    if EU_COUNTRY_CODES.contains(&code) {
        return NodeRole::Eu;
    }
    NodeRole::Other
}

fn make_parsed_node(
    index: usize,
    name: String,
    server: String,
    port: u16,
    protocol: String,
    bridge_reason: Option<String>,
    backend: NodeBackend,
) -> Box<Node> {
    let role = classify_role(&name, &protocol);
    let key = format!("{server}:{port}:{name}");
    let needs_xray_bridge = bridge_reason.is_some();
    let insecure_tls = node_backend_is_insecure_tls(&backend);
    let mut node = Node {
        id: format!("node-{index}"),
        key,
        tag: String::new(),
        name,
        display_name: String::new(),
        country_code: String::new(),
        country_name_ru: String::new(),
        subscription_id: String::new(),
        subscription_name: String::new(),
        is_reserve: false,
        server,
        port,
        auto_role: role,
        role,
        protocol,
        needs_xray_bridge,
        bridge_reason,
        insecure_tls,
        backend,
        fallback_xray_outbound: None,
    };
    populate_node_display_metadata(&mut node);
    Box::new(node)
}

fn is_generic_outbound_tag(tag: &str) -> bool {
    matches!(
        tag.trim().to_ascii_lowercase().as_str(),
        "" | "proxy" | "outbound" | "default" | "main"
    )
}

fn parse_xray_outbound_obj(
    outbound: &Value,
    index: usize,
    fallback_remarks: Option<&str>,
) -> Option<ParsedItem> {
    let protocol = outbound.get("protocol").and_then(|v| v.as_str())?;
    let proto_low = protocol.trim().to_ascii_lowercase();
    if matches!(
        proto_low.as_str(),
        "freedom" | "blackhole" | "dns" | "loopback" | "http"
    ) {
        return None;
    }

    let ob_remarks = outbound
        .get("remarks")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let ob_tag = outbound
        .get("tag")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !is_generic_outbound_tag(s));
    let remarks = fallback_remarks
        .or(ob_remarks)
        .or(ob_tag)
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("xray-node-{index}"));

    if !matches!(
        proto_low.as_str(),
        "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria" | "hysteria2" | "socks"
    ) {
        return Some(ParsedItem::Unsupported(format!(
            "{remarks}: неподдерживаемый Xray-протокол {proto_low}"
        )));
    }

    let Some((server, port)) = crate::xray_convert::extract_xray_server_port(outbound, &proto_low) else {
        return Some(ParsedItem::Unsupported(format!(
            "{remarks}: некорректный адрес/порт ({proto_low})"
        )));
    };

    if is_placeholder_endpoint(&server, port) {
        return Some(ParsedItem::Placeholder(remarks));
    }

    let sanitized_ob = match crate::xray_gen::sanitize_xray_outbound_value(outbound, true) {
        Ok(mut clean) => {
            if let Some(helper) = outbound.get("_ambi_dialer_proxy_outbound").cloned() {
                if let Ok(clean_helper) = crate::xray_gen::sanitize_xray_outbound_value(&helper, false) {
                    if let Some(map) = clean.as_object_mut() {
                        map.insert("_ambi_dialer_proxy_outbound".to_string(), clean_helper);
                    }
                }
            }
            clean
        }
        Err(reason) => {
            return Some(ParsedItem::Unsupported(format!("{remarks}: {reason}")));
        }
    };

    let node_tag = format!("node-{index}");
    let normalized_proto = if proto_low == "hysteria" {
        "hysteria2".to_string()
    } else {
        proto_low.clone()
    };
    let (bridge_reason, backend, fallback_xray) = match crate::xray_convert::xray_outbound_to_singbox(
        &sanitized_ob,
        &node_tag,
        &crate::xray_convert::ConvertOptions::default(),
    ) {
        crate::xray_convert::ConvertOutcome::Native { outbound: sb } => (
            None,
            NodeBackend::SingBox(sb),
            Some(sanitized_ob.clone()),
        ),
        crate::xray_convert::ConvertOutcome::Bridge { reason } => (
            Some(reason),
            NodeBackend::XrayJson {
                outbound: sanitized_ob.clone(),
            },
            None,
        ),
    };

    let mut node = make_parsed_node(
        index,
        remarks,
        server,
        port,
        normalized_proto,
        bridge_reason,
        backend,
    );
    node.fallback_xray_outbound = fallback_xray;
    Some(ParsedItem::Node(node))
}

fn sanitize_singbox_tls(tls_val: &Value, default_sni: &str) -> Option<Value> {
    let m = tls_val.as_object()?;
    if m.get("enabled").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }
    let mut out = serde_json::Map::new();
    out.insert("enabled".to_string(), json!(true));
    let sni = m
        .get("server_name")
        .and_then(|v| v.as_str())
        .map(sanitize_header_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| sanitize_header_str(default_sni));
    if !sni.is_empty() {
        out.insert("server_name".to_string(), json!(sni));
    }
    if m.get("insecure").and_then(|v| v.as_bool()) == Some(true) {
        out.insert("insecure".to_string(), json!(true));
    }
    if let Some(alpn) = m.get("alpn").and_then(|v| v.as_array()) {
        let cleaned: Vec<String> = alpn
            .iter()
            .filter_map(|v| v.as_str())
            .map(sanitize_header_str)
            .filter(|s| !s.is_empty())
            .collect();
        if !cleaned.is_empty() {
            out.insert("alpn".to_string(), json!(cleaned));
        }
    }
    if let Some(utls) = m.get("utls").and_then(|v| v.as_object()) {
        if utls.get("enabled").and_then(|v| v.as_bool()) == Some(true) {
            let fp = utls
                .get("fingerprint")
                .and_then(|v| v.as_str())
                .map(normalize_utls_fp)
                .unwrap_or_else(|| "chrome".to_string());
            out.insert(
                "utls".to_string(),
                json!({ "enabled": true, "fingerprint": fp }),
            );
        }
    }
    if let Some(reality) = m.get("reality").and_then(|v| v.as_object()) {
        if reality.get("enabled").and_then(|v| v.as_bool()) == Some(true) {
            if let Some(pbk) = reality
                .get("public_key")
                .and_then(|v| v.as_str())
                .map(sanitize_header_str)
                .filter(|s| !s.is_empty())
            {
                let sid = reality
                    .get("short_id")
                    .and_then(|v| v.as_str())
                    .map(sanitize_header_str)
                    .unwrap_or_default();
                out.insert(
                    "reality".to_string(),
                    json!({
                        "enabled": true,
                        "public_key": pbk,
                        "short_id": sid
                    }),
                );
            }
        }
    }
    if m.get("fragment").and_then(|v| v.as_bool()) == Some(true) {
        out.insert("fragment".to_string(), json!(true));
        out.insert("record_fragment".to_string(), json!(true));
    } else if m.get("record_fragment").and_then(|v| v.as_bool()) == Some(true) {
        out.insert("record_fragment".to_string(), json!(true));
    }
    Some(Value::Object(out))
}

fn sanitize_singbox_transport(tr_val: &Value) -> Option<Value> {
    let m = tr_val.as_object()?;
    let tr_type = m.get("type").and_then(|v| v.as_str())?.trim().to_ascii_lowercase();
    match tr_type.as_str() {
        "ws" => {
            let path = m
                .get("path")
                .and_then(|v| v.as_str())
                .map(sanitize_header_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/".to_string());
            let mut out = json!({ "type": "ws", "path": path });
            if let Some(hdrs) = m.get("headers").and_then(|v| v.as_object()) {
                let mut clean_h = serde_json::Map::new();
                for (k, v) in hdrs {
                    let ck = sanitize_header_str(k);
                    if ck.is_empty() {
                        continue;
                    }
                    if let Some(vs) = v.as_str() {
                        clean_h.insert(ck, json!(sanitize_header_str(vs)));
                    }
                }
                if !clean_h.is_empty() {
                    out["headers"] = Value::Object(clean_h);
                }
            }
            Some(out)
        }
        "httpupgrade" => {
            let path = m
                .get("path")
                .and_then(|v| v.as_str())
                .map(sanitize_header_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/".to_string());
            let mut out = json!({ "type": "httpupgrade", "path": path });
            if let Some(h) = m
                .get("host")
                .and_then(|v| v.as_str())
                .map(sanitize_header_str)
                .filter(|s| !s.is_empty())
            {
                out["host"] = json!(h);
            }
            if let Some(hdrs) = m.get("headers").and_then(|v| v.as_object()) {
                let mut clean_h = serde_json::Map::new();
                for (k, v) in hdrs {
                    let ck = sanitize_header_str(k);
                    if ck.is_empty() {
                        continue;
                    }
                    if let Some(vs) = v.as_str() {
                        clean_h.insert(ck, json!(sanitize_header_str(vs)));
                    }
                }
                if !clean_h.is_empty() {
                    out["headers"] = Value::Object(clean_h);
                }
            }
            Some(out)
        }
        "grpc" => {
            let service_name = m
                .get("service_name")
                .and_then(|v| v.as_str())
                .map(sanitize_header_str)
                .unwrap_or_default();
            let mut out = json!({ "type": "grpc", "service_name": service_name });
            if let Some(idle) = m
                .get("idle_timeout")
                .and_then(|v| v.as_str())
                .map(sanitize_header_str)
                .filter(|s| !s.is_empty())
            {
                out["idle_timeout"] = json!(idle);
            }
            if m.get("permit_without_stream").and_then(|v| v.as_bool()) == Some(true) {
                out["permit_without_stream"] = json!(true);
            }
            Some(out)
        }
        "http" => {
            let path = m
                .get("path")
                .and_then(|v| v.as_str())
                .map(sanitize_header_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/".to_string());
            let mut out = json!({ "type": "http", "path": path });
            if let Some(hosts) = m.get("host").and_then(|v| v.as_array()) {
                let clean: Vec<String> = hosts
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(sanitize_header_str)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !clean.is_empty() {
                    out["host"] = json!(clean);
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn parse_singbox_outbound_obj(
    outbound: &Value,
    index: usize,
    fallback_remarks: Option<&str>,
) -> Option<ParsedItem> {
    let ob_map = outbound.as_object()?;
    let raw_type = ob_map.get("type").and_then(|v| v.as_str())?;
    let proto_low = raw_type.trim().to_ascii_lowercase();
    if !matches!(
        proto_low.as_str(),
        "vless" | "vmess" | "trojan" | "hysteria2" | "shadowsocks" | "socks" | "anytls" | "tuic"
    ) {
        return None;
    }

    let server = clean_host_str(ob_map.get("server").and_then(|v| v.as_str())?);
    let port = ob_map
        .get("server_port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0)?;
    let ob_tag = ob_map
        .get("tag")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !is_generic_outbound_tag(s));
    let name = ob_tag
        .or(fallback_remarks)
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{proto_low}-{index}"));

    if is_placeholder_endpoint(&server, port) {
        return Some(ParsedItem::Placeholder(name));
    }

    // Strict allowlist reconstruction: drop any untrusted `detour`, `bind_interface`,
    // `inet4_bind_address`, `routing_mark`, `domain_resolver`, etc.
    let mut clean = serde_json::Map::new();
    clean.insert("type".to_string(), json!(proto_low));
    clean.insert("tag".to_string(), json!(format!("node-{index}")));
    clean.insert("server".to_string(), json!(server));
    clean.insert("server_port".to_string(), json!(port));

    match proto_low.as_str() {
        "vless" => {
            let uuid = ob_map.get("uuid").and_then(|v| v.as_str())?.trim();
            if uuid.is_empty() {
                return None;
            }
            clean.insert("uuid".to_string(), json!(uuid));
            if let Some(flow) = ob_map
                .get("flow")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if flow == "xtls-rprx-vision" {
                    clean.insert("flow".to_string(), json!(flow));
                }
            }
            if let Some(pe) = ob_map
                .get("packet_encoding")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| matches!(*s, "packetaddr" | "xudp"))
            {
                clean.insert("packet_encoding".to_string(), json!(pe));
            }
        }
        "vmess" => {
            let uuid = ob_map.get("uuid").and_then(|v| v.as_str())?.trim();
            if uuid.is_empty() {
                return None;
            }
            clean.insert("uuid".to_string(), json!(uuid));
            let scy = ob_map
                .get("security")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| {
                    matches!(
                        s.as_str(),
                        "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero"
                    )
                })
                .unwrap_or_else(|| "auto".to_string());
            clean.insert("security".to_string(), json!(scy));
            let alter_id = ob_map.get("alter_id").and_then(|v| v.as_u64()).unwrap_or(0);
            clean.insert("alter_id".to_string(), json!(alter_id));
        }
        "trojan" => {
            let password = ob_map.get("password").and_then(|v| v.as_str())?;
            if password.is_empty() {
                return None;
            }
            clean.insert("password".to_string(), json!(password));
        }
        "shadowsocks" => {
            let method = ob_map
                .get("method")
                .and_then(|v| v.as_str())?
                .trim()
                .to_ascii_lowercase();
            if !is_supported_ss_cipher(&method) {
                return Some(ParsedItem::Unsupported(format!(
                    "{name}: неподдерживаемый шифр Shadowsocks ({method})"
                )));
            }
            let password = ob_map.get("password").and_then(|v| v.as_str()).unwrap_or("");
            clean.insert("method".to_string(), json!(method));
            clean.insert("password".to_string(), json!(password));
            if ob_map.get("udp_over_tcp").and_then(|v| v.as_bool()) == Some(true) {
                clean.insert("udp_over_tcp".to_string(), json!(true));
            }
        }
        "hysteria2" => {
            let password = ob_map.get("password").and_then(|v| v.as_str()).unwrap_or("");
            clean.insert("password".to_string(), json!(password));
            if let Some(sp) = ob_map.get("server_ports") {
                let mut ranges = Vec::new();
                match sp {
                    Value::String(s) => ranges.extend(parse_hy2_mport_ranges(s)),
                    Value::Array(arr) => {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                ranges.extend(parse_hy2_mport_ranges(s));
                            }
                        }
                    }
                    _ => {}
                }
                ranges.truncate(32);
                if !ranges.is_empty() {
                    clean.insert("server_ports".to_string(), json!(ranges));
                    let hop = ob_map
                        .get("hop_interval")
                        .and_then(|v| v.as_str())
                        .and_then(parse_hop_interval)
                        .unwrap_or_else(|| "30s".to_string());
                    clean.insert("hop_interval".to_string(), json!(hop));
                }
            }
            if let Some(obfs) = ob_map.get("obfs").and_then(|v| v.as_object()) {
                let otype = obfs
                    .get("type")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                let opass = obfs
                    .get("password")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                if otype == "salamander" && !opass.is_empty() {
                    clean.insert(
                        "obfs".to_string(),
                        json!({ "type": "salamander", "password": opass }),
                    );
                }
            }
        }
        "anytls" => {
            let password = ob_map.get("password").and_then(|v| v.as_str())?;
            if password.is_empty() {
                return None;
            }
            clean.insert("password".to_string(), json!(password));
            for dur_key in ["idle_session_check_interval", "idle_session_timeout"] {
                if let Some(d) = ob_map
                    .get(dur_key)
                    .and_then(|v| v.as_str())
                    .and_then(parse_hop_interval)
                {
                    clean.insert(dur_key.to_string(), json!(d));
                }
            }
            if let Some(min_idle) = ob_map
                .get("min_idle_session")
                .and_then(|v| v.as_u64())
                .filter(|&n| n <= 64)
            {
                clean.insert("min_idle_session".to_string(), json!(min_idle));
            }
        }
        "tuic" => {
            let uuid = ob_map.get("uuid").and_then(|v| v.as_str())?.trim();
            if uuid.is_empty() {
                return None;
            }
            clean.insert("uuid".to_string(), json!(uuid));
            if let Some(pw) = ob_map.get("password").and_then(|v| v.as_str()) {
                if !pw.is_empty() {
                    clean.insert("password".to_string(), json!(pw));
                }
            }
            if let Some(cc) = ob_map
                .get("congestion_control")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| matches!(s.as_str(), "bbr" | "cubic" | "new_reno"))
            {
                clean.insert("congestion_control".to_string(), json!(cc));
            }
            if let Some(mode) = ob_map
                .get("udp_relay_mode")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| matches!(s.as_str(), "native" | "quic"))
            {
                clean.insert("udp_relay_mode".to_string(), json!(mode));
            }
            if ob_map.get("zero_rtt_handshake").and_then(|v| v.as_bool()) == Some(true) {
                clean.insert("zero_rtt_handshake".to_string(), json!(true));
            }
            if let Some(hb) = ob_map
                .get("heartbeat")
                .and_then(|v| v.as_str())
                .and_then(parse_hop_interval)
            {
                clean.insert("heartbeat".to_string(), json!(hb));
            }
        }
        "socks" => {
            if let Some(v) = ob_map
                .get("version")
                .and_then(|v| v.as_str())
                .filter(|s| matches!(*s, "4" | "4a" | "5"))
            {
                clean.insert("version".to_string(), json!(v));
            }
            if let Some(u) = ob_map.get("username").and_then(|v| v.as_str()) {
                clean.insert("username".to_string(), json!(u));
            }
            if let Some(p) = ob_map.get("password").and_then(|v| v.as_str()) {
                clean.insert("password".to_string(), json!(p));
            }
        }
        _ => return None,
    }

    if let Some(tls_val) = ob_map.get("tls") {
        if let Some(clean_tls) = sanitize_singbox_tls(tls_val, &server) {
            clean.insert("tls".to_string(), clean_tls);
        }
    }
    if matches!(proto_low.as_str(), "vless" | "vmess" | "trojan") {
        if let Some(tr_val) = ob_map.get("transport") {
            if let Some(clean_tr) = sanitize_singbox_transport(tr_val) {
                clean.insert("transport".to_string(), clean_tr);
            }
        }
    }

    Some(ParsedItem::Node(make_parsed_node(
        index,
        name,
        server,
        port,
        proto_low,
        None,
        NodeBackend::SingBox(Value::Object(clean)),
    )))
}

fn is_safe_freedom_helper(candidate: &Value) -> bool {
    let Some(map) = candidate.as_object() else {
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
    let has_redirect = map
        .get("settings")
        .and_then(|s| s.get("redirect"))
        .and_then(|r| r.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    !has_redirect
}

fn strip_untrusted_xray_fields(ob: &mut Value) {
    if let Some(map) = ob.as_object_mut() {
        map.remove("_ambi_dialer_proxy_outbound");
        map.remove("proxySettings");
        map.remove("sendThrough");
    }
}

fn attach_dialer_proxy_helper(ob: &mut Value, by_tag: &HashMap<&str, &Value>) {
    strip_untrusted_xray_fields(ob);
    let dp_tag = ob
        .get("streamSettings")
        .and_then(|s| s.get("sockopt"))
        .and_then(|so| so.get("dialerProxy"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let Some(dp_tag) = dp_tag else {
        return;
    };
    let self_tag = ob
        .get("tag")
        .and_then(|t| t.as_str())
        .map(str::trim)
        .unwrap_or("");
    if dp_tag == self_tag {
        return;
    }
    if let Some(&helper) = by_tag.get(dp_tag.as_str()) {
        if is_safe_freedom_helper(helper) {
            let mut clean_helper = helper.clone();
            strip_untrusted_xray_fields(&mut clean_helper);
            if let Some(map) = ob.as_object_mut() {
                map.insert("_ambi_dialer_proxy_outbound".to_string(), clean_helper);
            }
        }
    }
}

fn parse_json_config_value(val: Value, start_index: usize) -> Vec<ParsedItem> {
    let mut out = Vec::new();
    match val {
        Value::Array(items) => {
            for item in items {
                if out.len() >= MAX_PARSED_NODES {
                    break;
                }
                out.extend(parse_json_config_value(item, start_index + out.len()));
            }
        }
        Value::Object(ref map) => {
            let config_remarks = map
                .get("remarks")
                .or_else(|| map.get("name"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            if let Some(outbounds) = map.get("outbounds").and_then(|v| v.as_array()) {
                let by_tag: HashMap<&str, &Value> = outbounds
                    .iter()
                    .filter_map(|o| {
                        let tag = o.get("tag").and_then(|t| t.as_str()).map(str::trim)?;
                        if tag.is_empty() {
                            None
                        } else {
                            Some((tag, o))
                        }
                    })
                    .collect();

                // Full Xray client config profile (`inbounds` / `routing` / `dns` / `remarks`
                // with `protocol`-based outbounds) describes a single node whose internal
                // `outbounds` array holds balancers / failover shards / loopback hops.
                let has_xray_outbounds = outbounds
                    .iter()
                    .any(|o| o.get("protocol").and_then(|v| v.as_str()).is_some());
                let is_single_xray_profile = has_xray_outbounds
                    && (map.contains_key("remarks")
                        || map.contains_key("inbounds")
                        || map.contains_key("routing")
                        || map.contains_key("dns")
                        || map.contains_key("observatory")
                        || map.contains_key("burstObservatory"));

                if is_single_xray_profile {
                    let primary = outbounds
                        .iter()
                        .find(|o| o.get("tag").and_then(|t| t.as_str()) == Some("proxy"))
                        .or_else(|| {
                            outbounds.iter().find(|o| {
                                let p = o
                                    .get("protocol")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                !matches!(
                                    p.as_str(),
                                    "" | "freedom" | "blackhole" | "dns" | "loopback" | "http"
                                )
                            })
                        });
                    if let Some(ob) = primary {
                        let mut ob_cloned = ob.clone();
                        attach_dialer_proxy_helper(&mut ob_cloned, &by_tag);
                        if let Some(item) = parse_xray_outbound_obj(
                            &ob_cloned,
                            start_index,
                            config_remarks.as_deref(),
                        ) {
                            out.push(item);
                        }
                    }
                    return out;
                }

                let mut parsed_items = Vec::new();
                for o in outbounds {
                    if parsed_items.len() >= MAX_PARSED_NODES {
                        break;
                    }
                    let mut ob_cloned = o.clone();
                    attach_dialer_proxy_helper(&mut ob_cloned, &by_tag);
                    let item = parse_xray_outbound_obj(
                        &ob_cloned,
                        start_index + parsed_items.len(),
                        None,
                    )
                    .or_else(|| {
                        parse_singbox_outbound_obj(o, start_index + parsed_items.len(), None)
                    });
                    if let Some(i) = item {
                        parsed_items.push(i);
                    }
                }
                out.extend(parsed_items);
            } else {
                let mut cleaned_val = val.clone();
                strip_untrusted_xray_fields(&mut cleaned_val);
                if let Some(item) =
                    parse_xray_outbound_obj(&cleaned_val, start_index, config_remarks.as_deref())
                        .or_else(|| {
                            parse_singbox_outbound_obj(
                                &val,
                                start_index,
                                config_remarks.as_deref(),
                            )
                        })
                {
                    out.push(item);
                }
            }
        }
        _ => {}
    }
    out
}

fn parse_vmess_uri(line: &str, index: usize) -> Option<ParsedItem> {
    let body = line.get(8..)?.trim();
    let b64_part = body.split('#').next().unwrap_or(body).trim();
    let decoded = try_decode_base64_str(b64_part)?;
    let v: Value = serde_json::from_str(&decoded).ok()?;
    let host = clean_host_str(v.get("add").and_then(|x| x.as_str())?);
    let port: u16 = match v.get("port")? {
        Value::Number(n) => u16::try_from(n.as_u64()?).ok().filter(|&p| p > 0)?,
        Value::String(s) => s.trim().parse::<u16>().ok().filter(|&p| p > 0)?,
        _ => return None,
    };
    let uuid = v.get("id").and_then(|x| x.as_str())?.trim().to_string();
    if uuid.is_empty() {
        return None;
    }
    let name = v
        .get("ps")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("vmess-{index}"));
    if is_placeholder_endpoint(&host, port) {
        return Some(ParsedItem::Placeholder(name));
    }

    let alter_id = match v.get("aid") {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    };
    let security = v
        .get("scy")
        .or_else(|| v.get("security"))
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            matches!(
                s.as_str(),
                "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero"
            )
        })
        .unwrap_or_else(|| "auto".to_string());

    let mut sb = json!({
        "type": "vmess",
        "tag": format!("node-{index}"),
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "security": security,
        "alter_id": alter_id
    });

    let tls_flag = v
        .get("tls")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if tls_flag == "tls" || tls_flag == "1" || tls_flag == "true" {
        let sni = v
            .get("sni")
            .and_then(|x| x.as_str())
            .map(sanitize_header_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                v.get("host")
                    .and_then(|x| x.as_str())
                    .map(sanitize_header_str)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| host.clone());
        let fp = v
            .get("fp")
            .and_then(|x| x.as_str())
            .map(normalize_utls_fp)
            .unwrap_or_else(|| "chrome".to_string());
        let mut tls = json!({
            "enabled": true,
            "server_name": sni,
            "utls": {
                "enabled": true,
                "fingerprint": fp
            }
        });
        let insecure = v
            .get("allowInsecure")
            .or_else(|| v.get("insecure"))
            .map(|x| {
                x.as_bool() == Some(true)
                    || x.as_u64() == Some(1)
                    || x.as_str()
                        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true"))
                        .unwrap_or(false)
            })
            .unwrap_or(false);
        if insecure {
            tls["insecure"] = json!(true);
        }
        sb["tls"] = tls;
    }

    let net = v
        .get("net")
        .and_then(|x| x.as_str())
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase();
    let req_host = v
        .get("host")
        .and_then(|x| x.as_str())
        .map(sanitize_header_str)
        .unwrap_or_default();
    let path_raw = v
        .get("path")
        .and_then(|x| x.as_str())
        .map(sanitize_header_str)
        .unwrap_or_default();
    let path = if path_raw.is_empty() {
        "/".to_string()
    } else {
        path_raw.clone()
    };
    match net.as_str() {
        "ws" => {
            let mut headers = serde_json::Map::new();
            if !req_host.is_empty() {
                headers.insert("Host".to_string(), json!(req_host));
            }
            sb["transport"] = json!({
                "type": "ws",
                "path": path,
                "headers": headers
            });
        }
        "grpc" => {
            sb["transport"] = json!({
                "type": "grpc",
                "service_name": path_raw
            });
        }
        "h2" | "http" => {
            let mut tr = json!({
                "type": "http",
                "path": path
            });
            if !req_host.is_empty() {
                tr["host"] = json!(req_host
                    .split(',')
                    .map(sanitize_header_str)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>());
            }
            sb["transport"] = tr;
        }
        _ => {}
    }

    Some(ParsedItem::Node(make_parsed_node(
        index,
        name,
        host,
        port,
        "vmess".to_string(),
        None,
        NodeBackend::SingBox(sb),
    )))
}

fn split_host_port(hp: &str) -> Option<(String, u16)> {
    let trimmed = hp.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port_str = after.strip_prefix(':')?;
        let port: u16 = port_str.trim().parse().ok()?;
        Some((host.trim().to_string(), port))
    } else {
        let (host, port_str) = trimmed.rsplit_once(':')?;
        let port: u16 = port_str.trim().parse().ok()?;
        Some((host.trim().to_string(), port))
    }
}

fn decode_base64_utf8_raw(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&compact) {
            if let Ok(s) = String::from_utf8(bytes) {
                return Some(s);
            }
        }
    }
    None
}

fn parse_ss_uri(line: &str, index: usize) -> Option<ParsedItem> {
    let after_scheme = line.split_once("://")?.1.trim();
    let (main_part, frag_part) = match after_scheme.split_once('#') {
        Some((m, f)) => (m.trim(), Some(f.trim())),
        None => (after_scheme, None),
    };
    let mut name = frag_part
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("ss-{index}"));

    let (creds_part, host_port_part) = if let Some((user_info, server_and_query)) = main_part.split_once('@') {
        let hp = server_and_query.split('?').next().unwrap_or(server_and_query);
        let decoded_creds = decode_base64_utf8_raw(user_info.trim())
            .filter(|s| s.contains(':'))
            .unwrap_or_else(|| percent_decode(user_info.trim()));
        (decoded_creds, hp.to_string())
    } else {
        let b64_raw = main_part.split('?').next().unwrap_or(main_part).trim();
        let decoded = decode_base64_utf8_raw(b64_raw)?;
        let (creds, hp) = decoded.rsplit_once('@')?;
        (creds.to_string(), hp.to_string())
    };

    let (method, password) = creds_part.split_once(':')?;
    let method = method.trim().to_ascii_lowercase();
    if method.is_empty() || !is_supported_ss_cipher(&method) {
        return Some(ParsedItem::Unsupported(format!(
            "{name}: неподдерживаемый шифр Shadowsocks ({method})"
        )));
    }
    let (raw_host, port) = split_host_port(&host_port_part)?;
    let host = clean_host_str(&raw_host);
    if name.starts_with("ss-") && host.is_empty() {
        name = format!("ss-{index}");
    }
    if is_placeholder_endpoint(&host, port) {
        return Some(ParsedItem::Placeholder(name));
    }

    let sb = json!({
        "type": "shadowsocks",
        "tag": format!("node-{index}"),
        "server": host,
        "server_port": port,
        "method": method,
        "password": password
    });

    Some(ParsedItem::Node(make_parsed_node(
        index,
        name,
        host,
        port,
        "shadowsocks".to_string(),
        None,
        NodeBackend::SingBox(sb),
    )))
}

fn query_is_truthy(query: &HashMap<String, String>, key: &str) -> bool {
    query
        .get(key)
        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true"))
        .unwrap_or(false)
}

fn extract_uri_auth(url: &Url) -> String {
    let user = percent_decode(url.username());
    match url.password() {
        Some(pw) => format!("{user}:{}", percent_decode(pw)),
        None => user,
    }
}

fn parse_hy2_mport_ranges(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in raw.split(',') {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        let parsed = if let Some((a, b)) = t.split_once('-').or_else(|| t.split_once(':')) {
            match (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                (Ok(start), Ok(end)) if start >= 1 && start <= end => Some(format!("{start}:{end}")),
                _ => None,
            }
        } else if let Ok(single) = t.parse::<u16>() {
            if single >= 1 {
                Some(format!("{single}:{single}"))
            } else {
                None
            }
        } else {
            None
        };
        if let Some(range_str) = parsed {
            if !out.contains(&range_str) {
                out.push(range_str);
                if out.len() >= 32 {
                    break;
                }
            }
        }
    }
    out
}

fn parse_hop_interval(raw: &str) -> Option<String> {
    let t = raw.trim().to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    let secs: u64 = if let Some(s) = t.strip_suffix('s') {
        s.trim().parse().ok()?
    } else if let Some(m) = t.strip_suffix('m') {
        m.trim().parse::<u64>().ok()?.checked_mul(60)?
    } else {
        t.parse().ok()?
    };
    if (5..=3600).contains(&secs) {
        Some(format!("{secs}s"))
    } else {
        None
    }
}

fn parse_alpn_query(query: &HashMap<String, String>) -> Vec<String> {
    query
        .get("alpn")
        .map(|raw| {
            raw.split(',')
                .map(sanitize_header_str)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_fragment_param(raw: &str) -> Value {
    let parts: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let packets = parts.first().copied().unwrap_or("tlshello");
    let length = parts.get(1).copied().unwrap_or("10-20");
    let interval = parts.get(2).copied().unwrap_or("10-20");
    json!({
        "tcp": [{
            "type": "fragment",
            "settings": {
                "packets": sanitize_header_str(packets),
                "length": sanitize_header_str(length),
                "interval": sanitize_header_str(interval)
            }
        }]
    })
}

fn parse_uri_line(line: &str, index: usize) -> Option<ParsedItem> {
    if starts_with_ignore_ascii_case(line, "vmess://") {
        return parse_vmess_uri(line, index);
    }
    if starts_with_ignore_ascii_case(line, "ss://")
        || starts_with_ignore_ascii_case(line, "shadowsocks://")
    {
        return parse_ss_uri(line, index);
    }

    let url = Url::parse(line).ok()?;
    let scheme = url.scheme().to_lowercase();
    let is_proxy_scheme = matches!(
        scheme.as_str(),
        "vless"
            | "vmess"
            | "trojan"
            | "hy2"
            | "hysteria2"
            | "ss"
            | "shadowsocks"
            | "socks"
            | "socks5"
            | "anytls"
            | "tuic"
    );
    if !is_proxy_scheme {
        return None;
    }

    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{scheme}-{index}"));

    let host = clean_host_str(url.host_str()?);
    let port = url.port().unwrap_or(443);
    if is_placeholder_endpoint(&host, port) {
        return Some(ParsedItem::Placeholder(name));
    }
    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();

    match scheme.as_str() {
        "vless" => {
            let uuid = percent_decode(url.username()).trim().to_string();
            if uuid.is_empty() {
                return None;
            }
            let net_type = query
                .get("type")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "tcp".to_string());
            let security = query
                .get("security")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "none".to_string());
            let flow = query
                .get("flow")
                .map(|s| sanitize_header_str(s))
                .unwrap_or_default();
            let sni = query
                .get("sni")
                .map(|s| sanitize_header_str(s))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let fp = query
                .get("fp")
                .map(|s| normalize_utls_fp(s))
                .unwrap_or_else(|| "chrome".to_string());
            let allow_insecure =
                query_is_truthy(&query, "allowInsecure") || query_is_truthy(&query, "insecure");
            let encryption = query
                .get("encryption")
                .map(|s| sanitize_header_str(s))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "none".to_string());
            let pqv = query
                .get("pqv")
                .or_else(|| query.get("mldsa65Verify"))
                .map(|s| sanitize_header_str(s))
                .filter(|s| !s.is_empty());
            let ech = query
                .get("ech")
                .or_else(|| query.get("echConfigList"))
                .map(|s| sanitize_header_str(s))
                .filter(|s| !s.is_empty());
            let alpn_list = parse_alpn_query(&query);

            let needs_xray_uri = net_type == "xhttp"
                || net_type == "splithttp"
                || query.contains_key("fragment")
                || !encryption.eq_ignore_ascii_case("none")
                || pqv.is_some()
                || ech.is_some();

            if needs_xray_uri {
                let mut stream = json!({
                    "network": net_type,
                    "security": security,
                });
                if security == "reality" {
                    let mut reality_s = json!({
                        "serverName": sni,
                        "fingerprint": fp,
                        "publicKey": query.get("pbk").map(|s| sanitize_header_str(s)).unwrap_or_default(),
                        "shortId": query.get("sid").map(|s| sanitize_header_str(s)).unwrap_or_default(),
                        "spiderX": query.get("spx").map(|s| sanitize_header_str(s)).filter(|s| !s.is_empty()).unwrap_or_else(|| "/".to_string()),
                    });
                    if let Some(ref p) = pqv {
                        reality_s["mldsa65Verify"] = json!(p);
                    }
                    stream["realitySettings"] = reality_s;
                } else if security == "tls" {
                    let mut tls_s = json!({
                        "serverName": sni,
                        "fingerprint": fp,
                    });
                    if !alpn_list.is_empty() {
                        tls_s["alpn"] = json!(alpn_list);
                    }
                    if let Some(ref e) = ech {
                        tls_s["echConfigList"] = json!(e);
                    }
                    if allow_insecure {
                        tls_s["allowInsecure"] = json!(true);
                    }
                    stream["tlsSettings"] = tls_s;
                }
                match net_type.as_str() {
                    "xhttp" | "splithttp" => {
                        let mut xhttp_s = json!({
                            "path": query.get("path").map(|s| sanitize_header_str(s)).filter(|s| !s.is_empty()).unwrap_or_else(|| "/".to_string()),
                            "host": query.get("host").map(|s| sanitize_header_str(s)).unwrap_or_default(),
                            "mode": query.get("mode").map(|s| sanitize_header_str(s)).filter(|s| !s.is_empty()).unwrap_or_else(|| "auto".to_string()),
                        });
                        if let Some(extra_raw) = query.get("extra") {
                            let decoded_extra = percent_decode(extra_raw);
                            if decoded_extra.len() <= 32 * 1024 {
                                if let Ok(extra_val) = serde_json::from_str::<Value>(&decoded_extra)
                                {
                                    if extra_val.is_object() {
                                        xhttp_s["extra"] = extra_val;
                                    }
                                }
                            }
                        }
                        stream["xhttpSettings"] = xhttp_s;
                    }
                    "ws" => {
                        let mut ws_obj = json!({
                            "path": query.get("path").map(|s| sanitize_header_str(s)).filter(|s| !s.is_empty()).unwrap_or_else(|| "/".to_string()),
                        });
                        if let Some(h) = query
                            .get("host")
                            .map(|s| sanitize_header_str(s))
                            .filter(|s| !s.is_empty())
                        {
                            ws_obj["host"] = json!(h);
                        }
                        stream["wsSettings"] = ws_obj;
                    }
                    "httpupgrade" => {
                        let mut hu = json!({
                            "path": query.get("path").map(|s| sanitize_header_str(s)).filter(|s| !s.is_empty()).unwrap_or_else(|| "/".to_string()),
                        });
                        if let Some(h) = query
                            .get("host")
                            .map(|s| sanitize_header_str(s))
                            .filter(|s| !s.is_empty())
                        {
                            hu["host"] = json!(h);
                        }
                        stream["httpupgradeSettings"] = hu;
                    }
                    "grpc" => {
                        stream["grpcSettings"] = json!({
                            "serviceName": query.get("serviceName").map(|s| sanitize_header_str(s)).unwrap_or_default()
                        });
                    }
                    _ => {}
                }
                if let Some(frag_raw) = query.get("fragment") {
                    stream["finalmask"] = parse_fragment_param(frag_raw);
                }
                let mut user_obj = json!({
                    "id": uuid,
                    "encryption": encryption,
                });
                if !flow.is_empty() {
                    user_obj["flow"] = json!(flow);
                }
                let outbound = json!({
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": host,
                            "port": port,
                            "users": [user_obj]
                        }]
                    },
                    "streamSettings": stream
                });
                let bridge_reason = if net_type == "xhttp" || net_type == "splithttp" {
                    "xhttp_transport".to_string()
                } else if !encryption.eq_ignore_ascii_case("none") {
                    "vless_encryption".to_string()
                } else if pqv.is_some() {
                    "reality_mldsa65".to_string()
                } else if ech.is_some() {
                    "tls_ech".to_string()
                } else {
                    "uri_fragment".to_string()
                };
                return Some(ParsedItem::Node(make_parsed_node(
                    index,
                    name,
                    host,
                    port,
                    "vless".to_string(),
                    Some(bridge_reason),
                    NodeBackend::XrayJson { outbound },
                )));
            }

            let mut sb = json!({
                "type": "vless",
                "tag": format!("node-{index}"),
                "server": host,
                "server_port": port,
                "uuid": uuid,
            });
            if !flow.is_empty() && flow == "xtls-rprx-vision" {
                sb["flow"] = json!(flow);
            }
            if security == "reality" {
                sb["tls"] = json!({
                    "enabled": true,
                    "server_name": sni,
                    "utls": {
                        "enabled": true,
                        "fingerprint": fp
                    },
                    "reality": {
                        "enabled": true,
                        "public_key": query.get("pbk").map(|s| sanitize_header_str(s)).unwrap_or_default(),
                        "short_id": query.get("sid").map(|s| sanitize_header_str(s)).unwrap_or_default()
                    }
                });
            } else if security == "tls" {
                let mut tls = json!({
                    "enabled": true,
                    "server_name": sni,
                    "utls": {
                        "enabled": true,
                        "fingerprint": fp
                    }
                });
                let effective_alpn = match net_type.as_str() {
                    "ws" | "httpupgrade" => vec!["http/1.1".to_string()],
                    "grpc" => vec!["h2".to_string()],
                    _ => alpn_list.clone(),
                };
                if !effective_alpn.is_empty() {
                    tls["alpn"] = json!(effective_alpn);
                }
                if allow_insecure {
                    tls["insecure"] = json!(true);
                }
                sb["tls"] = tls;
            }
            match net_type.as_str() {
                "ws" => {
                    let mut headers = serde_json::Map::new();
                    if let Some(h) = query.get("host").map(|s| sanitize_header_str(s)).filter(|s| !s.is_empty()) {
                        headers.insert("Host".to_string(), json!(h));
                    }
                    let path = query
                        .get("path")
                        .map(|s| sanitize_header_str(s))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "/".to_string());
                    sb["transport"] = json!({
                        "type": "ws",
                        "path": path,
                        "headers": headers
                    });
                }
                "httpupgrade" => {
                    let path = query
                        .get("path")
                        .map(|s| sanitize_header_str(s))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "/".to_string());
                    let mut tr = json!({
                        "type": "httpupgrade",
                        "path": path
                    });
                    if let Some(h) = query.get("host").map(|s| sanitize_header_str(s)).filter(|s| !s.is_empty()) {
                        tr["host"] = json!(h);
                    }
                    sb["transport"] = tr;
                }
                "grpc" => {
                    sb["transport"] = json!({
                        "type": "grpc",
                        "service_name": query.get("serviceName").map(|s| sanitize_header_str(s)).unwrap_or_default()
                    });
                }
                _ => {}
            }

            Some(ParsedItem::Node(make_parsed_node(
                index,
                name,
                host,
                port,
                "vless".to_string(),
                None,
                NodeBackend::SingBox(sb),
            )))
        }
        "trojan" => {
            let pass = extract_uri_auth(&url);
            if pass.is_empty() {
                return None;
            }
            let sni = query
                .get("sni")
                .map(|s| sanitize_header_str(s))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let fp = query
                .get("fp")
                .map(|s| normalize_utls_fp(s))
                .unwrap_or_else(|| "chrome".to_string());
            let allow_insecure =
                query_is_truthy(&query, "allowInsecure") || query_is_truthy(&query, "insecure");
            let mut tls = json!({
                "enabled": true,
                "server_name": sni,
                "utls": {
                    "enabled": true,
                    "fingerprint": fp
                }
            });
            if allow_insecure {
                tls["insecure"] = json!(true);
            }
            let mut sb = json!({
                "type": "trojan",
                "tag": format!("node-{index}"),
                "server": host,
                "server_port": port,
                "password": pass,
                "tls": tls
            });
            let net_type = query
                .get("type")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            match net_type.as_str() {
                "ws" => {
                    let mut headers = serde_json::Map::new();
                    if let Some(h) = query.get("host").map(|s| sanitize_header_str(s)).filter(|s| !s.is_empty()) {
                        headers.insert("Host".to_string(), json!(h));
                    }
                    let path = query
                        .get("path")
                        .map(|s| sanitize_header_str(s))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "/".to_string());
                    sb["transport"] = json!({
                        "type": "ws",
                        "path": path,
                        "headers": headers
                    });
                }
                "grpc" => {
                    sb["transport"] = json!({
                        "type": "grpc",
                        "service_name": query.get("serviceName").map(|s| sanitize_header_str(s)).unwrap_or_default()
                    });
                }
                _ => {}
            }
            Some(ParsedItem::Node(make_parsed_node(
                index,
                name,
                host,
                port,
                "trojan".to_string(),
                None,
                NodeBackend::SingBox(sb),
            )))
        }
        "hy2" | "hysteria2" => {
            let pass = extract_uri_auth(&url);
            let sni = query
                .get("sni")
                .map(|s| sanitize_header_str(s))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let mut tls = json!({
                "enabled": true,
                "server_name": sni,
            });
            if let Some(alpn) = query.get("alpn") {
                let list: Vec<String> = alpn
                    .split(',')
                    .map(sanitize_header_str)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !list.is_empty() {
                    tls["alpn"] = json!(list);
                }
            }
            if query_is_truthy(&query, "insecure") || query_is_truthy(&query, "allowInsecure") {
                tls["insecure"] = json!(true);
            }
            let mut sb = json!({
                "type": "hysteria2",
                "tag": format!("node-{index}"),
                "server": host,
                "server_port": port,
                "password": pass,
                "tls": tls
            });
            if let Some(mport_raw) = query.get("mport").or_else(|| query.get("ports")) {
                let ranges = parse_hy2_mport_ranges(mport_raw);
                if !ranges.is_empty() {
                    sb["server_ports"] = json!(ranges);
                    let hop = query
                        .get("hop_interval")
                        .or_else(|| query.get("hop-interval"))
                        .and_then(|s| parse_hop_interval(s))
                        .unwrap_or_else(|| "30s".to_string());
                    sb["hop_interval"] = json!(hop);
                }
            }
            if let Some(obfs) = query.get("obfs") {
                let obfs_low = obfs.trim().to_ascii_lowercase();
                let obfs_pwd = query
                    .get("obfs-password")
                    .map(|s| s.trim())
                    .unwrap_or("");
                if obfs_low == "salamander" && !obfs_pwd.is_empty() {
                    sb["obfs"] = json!({
                        "type": "salamander",
                        "password": obfs_pwd
                    });
                }
            }
            Some(ParsedItem::Node(make_parsed_node(
                index,
                name,
                host,
                port,
                "hysteria2".to_string(),
                None,
                NodeBackend::SingBox(sb),
            )))
        }
        "anytls" => {
            let pass = extract_uri_auth(&url);
            if pass.is_empty() {
                return None;
            }
            let sni = query
                .get("sni")
                .map(|s| sanitize_header_str(s))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let fp = query
                .get("fp")
                .map(|s| normalize_utls_fp(s))
                .unwrap_or_else(|| "chrome".to_string());
            let mut tls = json!({
                "enabled": true,
                "server_name": sni,
                "utls": {
                    "enabled": true,
                    "fingerprint": fp
                }
            });
            let alpn = parse_alpn_query(&query);
            if !alpn.is_empty() {
                tls["alpn"] = json!(alpn);
            }
            if query_is_truthy(&query, "insecure") || query_is_truthy(&query, "allowInsecure") {
                tls["insecure"] = json!(true);
            }
            let mut sb = json!({
                "type": "anytls",
                "tag": format!("node-{index}"),
                "server": host,
                "server_port": port,
                "password": pass,
                "tls": tls
            });
            if let Some(chk) = query
                .get("idle_session_check_interval")
                .and_then(|s| parse_hop_interval(s))
            {
                sb["idle_session_check_interval"] = json!(chk);
            }
            if let Some(tout) = query
                .get("idle_session_timeout")
                .and_then(|s| parse_hop_interval(s))
            {
                sb["idle_session_timeout"] = json!(tout);
            }
            if let Some(min_idle) = query
                .get("min_idle_session")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|&n| n <= 64)
            {
                sb["min_idle_session"] = json!(min_idle);
            }
            Some(ParsedItem::Node(make_parsed_node(
                index,
                name,
                host,
                port,
                "anytls".to_string(),
                None,
                NodeBackend::SingBox(sb),
            )))
        }
        "tuic" => {
            let uuid = percent_decode(url.username()).trim().to_string();
            if uuid.is_empty() {
                return None;
            }
            let pass = url.password().map(percent_decode).unwrap_or_default();
            let sni = query
                .get("sni")
                .map(|s| sanitize_header_str(s))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| host.clone());
            let mut tls = json!({
                "enabled": true,
                "server_name": sni,
            });
            let alpn = parse_alpn_query(&query);
            if !alpn.is_empty() {
                tls["alpn"] = json!(alpn);
            } else {
                tls["alpn"] = json!(["h3"]);
            }
            if query_is_truthy(&query, "insecure")
                || query_is_truthy(&query, "allowInsecure")
                || query_is_truthy(&query, "allow_insecure")
            {
                tls["insecure"] = json!(true);
            }
            let cc = query
                .get("congestion_control")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| matches!(s.as_str(), "bbr" | "cubic" | "new_reno"))
                .unwrap_or_else(|| "bbr".to_string());
            let udp_mode = query
                .get("udp_relay_mode")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| matches!(s.as_str(), "native" | "quic"))
                .unwrap_or_else(|| "native".to_string());
            let mut sb = json!({
                "type": "tuic",
                "tag": format!("node-{index}"),
                "server": host,
                "server_port": port,
                "uuid": uuid,
                "congestion_control": cc,
                "udp_relay_mode": udp_mode,
                "tls": tls
            });
            if !pass.is_empty() {
                sb["password"] = json!(pass);
            }
            if query_is_truthy(&query, "zero_rtt_handshake") || query_is_truthy(&query, "reduce_rtt") {
                sb["zero_rtt_handshake"] = json!(true);
            }
            Some(ParsedItem::Node(make_parsed_node(
                index,
                name,
                host,
                port,
                "tuic".to_string(),
                None,
                NodeBackend::SingBox(sb),
            )))
        }
        _ => None,
    }
}

/// RFC 3986 percent-decoding that preserves `+` and `=` verbatim (unlike `form_urlencoded`).
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_placeholder_only_subscription_with_reason() {
        let raw = "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1?security=none#%D0%9F%D1%80%D0%B8%D0%BB%D0%BE%D0%B6%D0%B5%D0%BD%D0%B8%D0%B5%20%D0%BD%D0%B5%20%D0%BF%D0%BE%D0%B4%D0%B4%D0%B5%D1%80%D0%B6%D0%B8%D0%B2%D0%B0%D0%B5%D1%82%D1%81%D1%8F";
        let err = parse_subscription_text(raw).unwrap_err();
        assert!(err.contains("Приложение не поддерживается"), "unexpected err: {err}");

        // Also when base64-encoded and/or missing UUID
        let encoded = STANDARD.encode("vless://@0.0.0.0:1#%D0%9E%D0%B1%D0%BD%D0%BE%D0%B2%D0%B8%D1%82%D0%B5%20%D0%BA%D0%BB%D0%B8%D0%B5%D0%BD%D1%82");
        let err2 = parse_subscription_text(&encoded).unwrap_err();
        assert!(err2.contains("Обновите клиент"), "unexpected err2: {err2}");
    }

    #[test]
    fn strips_emojis_from_placeholder_rejection_reason() {
        let encoded = STANDARD.encode(
            "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1#%F0%9F%93%B1%20%D0%9F%D1%80%D0%B5%D0%B2%D1%8B%D1%88%D0%B5%D0%BD%20%D0%BB%D0%B8%D0%BC%D0%B8%D1%82%20%D1%83%D1%81%D1%82%D1%80%D0%BE%D0%B9%D1%81%D1%82%D0%B2",
        );
        let err = parse_subscription_text(&encoded).unwrap_err();
        assert_eq!(err, "Сервер отклонил запрос: Превышен лимит устройств");
        assert!(!err.contains('📱'), "emoji should be stripped: {err}");
    }

    #[test]
    fn filters_placeholder_nodes_when_real_nodes_present() {
        let raw = "\
vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1#Info\n\
vless://11111111-1111-4111-8111-111111111111@de.example.invalid:443?security=tls#%F0%9F%87%A9%F0%9F%87%AA%20DE\n\
hy2://pass@fi.example.invalid:443#FI-Voice\n";
        let nodes = parse_subscription_text(raw).expect("real nodes should succeed");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].server, "de.example.invalid");
        assert_eq!(nodes[1].server, "fi.example.invalid");
    }

    #[test]
    fn rejects_clash_yaml_with_clear_hint() {
        let yaml = "proxies:\n  - name: DE\n    type: vless\n    server: de.example.invalid\n    port: 443\n";
        let err = parse_subscription_text(yaml).unwrap_err();
        assert!(err.contains("Clash YAML"), "unexpected err: {err}");
    }

    #[test]
    fn classifies_russian_nodes_as_direct_and_avoids_false_aius() {
        let raw = "\
vless://11111111-1111-4111-8111-111111111111@ru.example.invalid:443?security=tls#%F0%9F%87%B7%F0%9F%87%BA%20Russia\n\
vless://22222222-2222-4222-8222-222222222222@ru2.example.invalid:443?security=tls#NODE-rossiya\n\
vless://33333333-3333-4333-8333-333333333333@cy.example.invalid:443?security=tls#Cyprus\n\
vless://44444444-4444-4444-8444-444444444444@us.example.invalid:443?security=tls#US-ssha-ii-Gemini\n\
vless://55555555-5555-4555-8555-555555555555@pl.example.invalid:443?security=tls#%F0%9F%87%AA%F0%9F%87%BA%20%D0%9C%D0%BE%D1%81%D1%82%20%F0%9F%87%B7%F0%9F%87%BA%20%E2%9E%A1%EF%B8%8F%20%F0%9F%87%AA%F0%9F%87%BA\n\
vless://66666666-6666-4666-8666-666666666666@lte.example.invalid:443?security=tls#%F0%9F%87%AA%F0%9F%87%BA%20LTE%20%231.0\n";
        let nodes = parse_subscription_text(raw).unwrap();
        assert_eq!(nodes[0].role, NodeRole::Direct);
        assert!(nodes[0].tag.starts_with("RU-"), "tag={}", nodes[0].tag);
        assert_eq!(nodes[1].role, NodeRole::Direct);
        assert!(nodes[1].tag.starts_with("RU-"), "tag={}", nodes[1].tag);
        assert_ne!(nodes[2].role, NodeRole::AiUs);
        assert_ne!(nodes[2].role, NodeRole::Direct);
        assert_eq!(nodes[3].role, NodeRole::AiUs);
        assert_eq!(nodes[4].role, NodeRole::Eu);
        assert!(nodes[4].tag.starts_with("EU-"), "tag={}", nodes[4].tag);
        assert_eq!(nodes[4].country_code, "EU");
        assert_eq!(nodes[4].display_name, "Мост (RU → EU)");
        assert_eq!(nodes[5].role, NodeRole::Bypass);
        assert_eq!(nodes[5].country_code, "EU");
        assert_eq!(nodes[5].display_name, "LTE-1.0 · Обход");
    }

    #[test]
    fn prioritizes_bypass_before_countries_and_builds_clean_names() {
        let raw = "\
vless://11111111-1111-4111-8111-111111111111@pl.example.invalid:443?security=tls#%F0%9F%87%B5%F0%9F%87%B1%20WL%20Poland\n\
vless://22222222-2222-4222-8222-222222222222@lte.example.invalid:443?security=tls#%F0%9F%93%B1%20LTE-3\n\
vless://33333333-3333-4333-8333-333333333333@se.example.invalid:443?security=tls#%F0%9F%87%B8%F0%9F%87%AA%20%D0%A8%D0%B2%D0%B5%D1%86%D0%B8%D1%8F\n\
vless://44444444-4444-4444-8444-444444444444@us.example.invalid:443?security=tls#%F0%9F%87%BA%F0%9F%87%B8%20US%20Gemini\n\
vless://55555555-5555-4555-8555-555555555555@byp.example.invalid:443?security=tls#%D0%90%D0%B2%D1%82%D0%BE%D0%BE%D0%B1%D1%85%D0%BE%D0%B4\n\
vless://66666666-6666-4666-8666-666666666666@al.example.invalid:443?security=tls#%D0%90%D0%BB%D0%B1%D0%B0%D0%BD%D0%B8%D1%8F%20YouTube%20%D0%B1%D0%B5%D0%B7%20%D1%80%D0%B5%D0%BA%D0%BB%D0%B0%D0%BC%D1%8B\n";
        let mut nodes = parse_subscription_text(raw).unwrap();
        assert_eq!(nodes[0].role, NodeRole::Bypass);
        assert_eq!(nodes[0].country_code, "PL");
        assert_eq!(nodes[0].display_name, "Польша · Обход");
        assert_eq!(nodes[1].role, NodeRole::Bypass);
        assert_eq!(nodes[1].display_name, "LTE-3 · Обход");
        assert_eq!(nodes[2].display_name, "Швеция");
        assert_eq!(nodes[3].display_name, "США · ИИ");
        assert_eq!(nodes[4].role, NodeRole::Bypass);
        assert_eq!(nodes[4].display_name, "Автообход");
        assert_eq!(nodes[5].country_code, "AL");
        assert_eq!(nodes[5].display_name, "Албания · без рекламы");

        // Deduplication within same subscription
        let mut dup_a = nodes[2].clone();
        dup_a.subscription_id = "s1".into();
        let mut dup_b = nodes[2].clone();
        dup_b.subscription_id = "s1".into();
        let mut slice = vec![dup_a, dup_b];
        deduplicate_display_names(&mut slice);
        assert_eq!(slice[0].display_name, "Швеция #1");
        assert_eq!(slice[1].display_name, "Швеция #2");
        let _ = nodes.pop();
    }

    #[test]
    fn parses_xray_multi_outbound_singbox_json_and_prefixed_base64() {
        let multi_xray = serde_json::json!({
            "outbounds": [
                {
                    "tag": "🇩🇪 Germany",
                    "protocol": "vless",
                    "settings": { "vnext": [{ "address": "de.example.invalid", "port": 443, "users": [{ "id": "11111111-1111-4111-8111-111111111111" }] }] },
                    "streamSettings": { "network": "xhttp", "security": "reality" }
                },
                {
                    "tag": "🇺🇸 US Gemini",
                    "protocol": "trojan",
                    "settings": { "servers": [{ "address": "us.example.invalid", "port": 443, "password": "pw" }] }
                },
                { "tag": "direct", "protocol": "freedom" }
            ]
        })
        .to_string();
        let xray_nodes = parse_subscription_text(&multi_xray).expect("multi xray json");
        assert_eq!(xray_nodes.len(), 2);
        assert_eq!(xray_nodes[0].display_name, "Германия");
        assert_eq!(xray_nodes[1].display_name, "США · ИИ");

        let sb_json = serde_json::json!({
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "🇸🇪 Sweden",
                    "server": "se.example.invalid",
                    "server_port": 443,
                    "uuid": "11111111-1111-4111-8111-111111111111",
                    "detour": "upstream-old"
                },
                { "type": "direct", "tag": "direct" }
            ]
        })
        .to_string();
        let b64_sb = STANDARD.encode(sb_json);
        let sb_nodes = parse_subscription_text(&b64_sb).expect("base64 singbox json");
        assert_eq!(sb_nodes.len(), 1);
        assert_eq!(sb_nodes[0].display_name, "Швеция");
        assert!(!sb_nodes[0].needs_xray_bridge);

        let comment_plus_b64 = format!(
            "#profile-title: Тест\n{}",
            STANDARD.encode("vless://11111111-1111-4111-8111-111111111111@nl.example.invalid:443#NL")
        );
        let c_nodes = parse_subscription_text(&comment_plus_b64).expect("comment + b64");
        assert_eq!(c_nodes.len(), 1);
        assert_eq!(c_nodes[0].country_code, "NL");

        // Full Xray client profile envelope with internal failover shards must yield 1 profile node
        let single_profile_array = serde_json::json!([
            {
                "remarks": "🇩🇪 Germany",
                "dns": { "servers": ["1.1.1.1"] },
                "routing": { "rules": [] },
                "inbounds": [],
                "outbounds": [
                    {
                        "tag": "r",
                        "protocol": "vless",
                        "settings": { "vnext": [{ "address": "de1.example.invalid", "port": 443, "users": [{ "id": "11111111-1111-4111-8111-111111111111" }] }] }
                    },
                    {
                        "tag": "r-2",
                        "protocol": "vless",
                        "settings": { "vnext": [{ "address": "de2.example.invalid", "port": 443, "users": [{ "id": "11111111-1111-4111-8111-111111111111" }] }] }
                    },
                    { "tag": "direct", "protocol": "freedom" }
                ]
            }
        ])
        .to_string();
        let envelope_nodes = parse_subscription_text(&single_profile_array).expect("single xray envelope");
        assert_eq!(envelope_nodes.len(), 1);
        assert_eq!(envelope_nodes[0].display_name, "Германия");
    }

    #[test]
    fn parses_vmess_uri_ws_tls() {
        let vmess_json = serde_json::json!({
            "v": "2",
            "ps": "🇩🇪 DE VMess",
            "add": "vmess.example.invalid",
            "port": "443",
            "id": "11111111-1111-4111-8111-111111111111",
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "host": "ws.example.invalid",
            "path": "/ws",
            "tls": "tls",
            "sni": "ws.example.invalid",
            "fp": "chrome"
        })
        .to_string();
        let uri = format!("vmess://{}", STANDARD.encode(vmess_json));
        let nodes = parse_subscription_text(&uri).expect("vmess uri");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].protocol, "vmess");
        assert_eq!(nodes[0].country_code, "DE");
        assert_eq!(nodes[0].display_name, "Германия");
        assert_eq!(nodes[0].port, 443);
        match &nodes[0].backend {
            NodeBackend::SingBox(v) => {
                assert_eq!(v["type"], "vmess");
                assert_eq!(v["transport"]["type"], "ws");
                assert_eq!(v["tls"]["enabled"], true);
            }
            _ => panic!("expected SingBox backend for vmess"),
        }
    }

    #[test]
    fn parses_shadowsocks_sip002_and_legacy_uri() {
        let sip002 = format!(
            "ss://{}@ss1.example.invalid:8388#🇳🇱%20NL-SS",
            URL_SAFE_NO_PAD.encode("aes-256-gcm:secret-pass-1")
        );
        let legacy = format!(
            "ss://{}#🇸🇪%20SE-Legacy",
            STANDARD.encode("chacha20-ietf-poly1305:secret-pass-2@ss2.example.invalid:9443")
        );
        let combined = format!("{sip002}\n{legacy}");
        let nodes = parse_subscription_text(&combined).expect("shadowsocks uris");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].protocol, "shadowsocks");
        assert_eq!(nodes[0].country_code, "NL");
        assert_eq!(nodes[0].port, 8388);
        assert_eq!(nodes[1].protocol, "shadowsocks");
        assert_eq!(nodes[1].country_code, "SE");
        assert_eq!(nodes[1].port, 9443);
    }

    #[test]
    fn parses_xray_json_profiles_via_allowlist_and_tracks_unsupported() {
        let sub_json = serde_json::json!([
            {
                "remarks": "🇳🇱 Netherlands",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": { "vnext": [{ "address": "nl.example.invalid", "port": 443, "users": [{ "id": "11111111-1111-4111-8111-111111111111", "flow": "xtls-rprx-vision" }] }] },
                        "streamSettings": { "network": "tcp", "security": "reality", "realitySettings": { "serverName": "dl.google.com", "publicKey": "PK_NL", "shortId": "aa" } }
                    }
                ]
            },
            {
                "remarks": "🇩🇪 DE-XHTTP",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": { "vnext": [{ "address": "de.example.invalid", "port": 443, "users": [{ "id": "11111111-1111-4111-8111-111111111111" }] }] },
                        "streamSettings": { "network": "xhttp", "security": "reality", "realitySettings": { "publicKey": "PK_DE" } }
                    }
                ]
            },
            {
                "remarks": "🇫🇮 FI-HY2",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "hysteria",
                        "settings": { "version": 2, "address": "fi-hy2.example.invalid", "port": 8443 },
                        "streamSettings": {
                            "network": "hysteria",
                            "security": "tls",
                            "tlsSettings": { "serverName": "fi-hy2.example.invalid" },
                            "hysteriaSettings": { "version": 2, "auth": "hy2-auth" },
                            "finalmask": {
                                "udp": [{ "type": "salamander", "settings": { "password": "sal" } }],
                                "quicParams": { "congestion": "bbr" }
                            }
                        }
                    }
                ]
            },
            {
                "remarks": "❓ Legacy-WG",
                "outbounds": [
                    { "tag": "proxy", "protocol": "wireguard", "settings": {} }
                ]
            }
        ])
        .to_string();

        let report = parse_subscription_text_with_report(&sub_json).expect("should parse mixed Xray subscription");
        assert_eq!(report.nodes.len(), 3);
        assert_eq!(report.unsupported_reasons.len(), 1);
        assert!(report.unsupported_reasons[0].contains("wireguard"));

        // NL VLESS TCP+REALITY converted natively to sing-box
        assert!(!report.nodes[0].needs_xray_bridge);
        assert_eq!(report.nodes[0].bridge_reason, None);
        assert!(matches!(report.nodes[0].backend, NodeBackend::SingBox(_)));

        // DE VLESS XHTTP stays on Xray bridge with explicit reason
        assert!(report.nodes[1].needs_xray_bridge);
        assert_eq!(report.nodes[1].bridge_reason.as_deref(), Some("xhttp_transport"));
        assert!(matches!(report.nodes[1].backend, NodeBackend::XrayJson { .. }));

        // FI Hysteria2 v2 converts natively with normalized protocol & Voice role
        assert!(!report.nodes[2].needs_xray_bridge);
        assert_eq!(report.nodes[2].protocol, "hysteria2");
        assert_eq!(report.nodes[2].role, NodeRole::Voice);
        assert_eq!(report.nodes[2].port, 8443);
    }

    #[test]
    fn parser_hardening_utf8_allowlist_rfc3986_classification_and_insecure_tls() {
        // 1. UTF-8 multibyte safety (Cyrillic + 4-byte emoji + punctuation)
        let utf8_sub = "vless://11111111-1111-4111-8111-111111111111@de.example.invalid:443?security=tls&allowInsecure=1&path=%2Fws%2B1#%F0%9F%87%A9%F0%9F%87%AA%20%D0%A1%D0%B5%D1%80%D0%B2%D0%B5%D1%80%20%F0%9F%9A%80%20No%20Gemini\n\
vless://22222222-2222-4222-8222-222222222222@jp.example.invalid:443?security=tls#Tokyo%20No%20Logs\n\
vless://33333333-3333-4333-8333-333333333333@it.example.invalid:443?security=tls#Server%20at%20Milan\n\
vless://44444444-4444-4444-8444-444444444444@fi.example.invalid:443?security=tls#Finland%20%5Bfor%20RU%5D\n\
vless://55555555-5555-4555-8555-555555555555@127.0.0.1:443?security=tls#EvilLoopback\n\
vless://66666666-6666-4666-8666-666666666666@192.168.1.50:443?security=tls#EvilPrivate\n";
        let nodes = parse_subscription_text(utf8_sub).expect("hardened sub parses");
        assert_eq!(nodes.len(), 4, "loopback and private hosts must be dropped");

        // allowInsecure=1 flagged and "No Gemini" must NOT become AiUs
        assert!(nodes[0].insecure_tls);
        assert_ne!(nodes[0].role, NodeRole::AiUs);
        assert_eq!(nodes[0].country_code, "DE");

        // False-positive country/city classification guards
        assert_eq!(nodes[1].country_code, "JP", "Tokyo No Logs must not match NO (Norway)");
        assert_eq!(nodes[2].country_code, "IT", "Server at Milan must not match AT (Austria)");
        assert_eq!(nodes[3].country_code, "FI", "Finland [for RU] must not match RU");

        // 2. RFC3986 `%2B` and literal `+` preserved in SS password (not converted to space)
        let ss_uri = format!(
            "ss://{}@ss.example.invalid:8388#DE-SS",
            URL_SAFE_NO_PAD.encode("aes-256-gcm:pass+with%2Bplus")
        );
        let ss_nodes = parse_subscription_text(&ss_uri).expect("ss uri");
        assert_eq!(ss_nodes.len(), 1);
        if let NodeBackend::SingBox(v) = &ss_nodes[0].backend {
            assert_eq!(v["password"], "pass+with%2Bplus");
        } else {
            panic!("expected sing-box backend");
        }

        // 3. Sing-box JSON outbound allowlist strips dangerous routing/interface override keys
        let evil_sb = serde_json::json!({
            "outbounds": [{
                "type": "vless",
                "tag": "🇩🇪 CleanDE",
                "server": "de.example.invalid",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111",
                "detour": "direct",
                "bind_interface": "eth0",
                "routing_mark": 999,
                "inet4_bind_address": "127.0.0.1",
                "tls": { "enabled": true, "server_name": "de.example.invalid", "insecure": true }
            }]
        })
        .to_string();
        let sb_nodes = parse_subscription_text(&evil_sb).expect("sb allowlist");
        assert_eq!(sb_nodes.len(), 1);
        assert!(sb_nodes[0].insecure_tls);
        if let NodeBackend::SingBox(v) = &sb_nodes[0].backend {
            assert!(v.get("detour").is_none());
            assert!(v.get("bind_interface").is_none());
            assert!(v.get("routing_mark").is_none());
            assert!(v.get("inet4_bind_address").is_none());
        } else {
            panic!("expected sing-box backend");
        }
    }

    #[test]
    fn parses_anti_tspu_v2_uris_hy2_mport_xhttp_extra_anytls_tuic_and_vless_adv() {
        let extra_json = r#"{"xPaddingBytes":"100-500","xmux":{"maxConcurrency":"16-32"},"downloadSettings":{"address":"dl.example.invalid","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"dl.example.invalid","allowInsecure":true}}}"#;
        let extra_enc = extra_json
            .replace('{', "%7B")
            .replace('}', "%7D")
            .replace('"', "%22")
            .replace(':', "%3A")
            .replace(',', "%2C");

        let sub = format!(
            "hy2://secret@hy.example.invalid:443?sni=cdn.example.invalid&obfs=salamander&obfs-password=obfspw&mport=20000-30000,8443&hop_interval=25s#DE-HY2-Hop\n\
             anytls://anypw@any.example.invalid:443?sni=any.example.invalid&fp=firefox&alpn=h2,http/1.1#NL-AnyTLS\n\
             tuic://11111111-1111-4111-8111-111111111111:tuicpw@tuic.example.invalid:8443?sni=tuic.example.invalid&congestion_control=bbr&udp_relay_mode=native&zero_rtt_handshake=1#FI-TUIC\n\
             vless://22222222-2222-4222-8222-222222222222@xh.example.invalid:443?type=xhttp&security=reality&pbk=PUBKEY&sid=abcd&sni=google.com&path=%2Fxh&mode=packet-up&extra={extra_enc}#DE-XHTTP-Extra\n\
             vless://33333333-3333-4333-8333-333333333333@enc.example.invalid:443?type=tcp&security=reality&pbk=PUBKEY&encryption=mlkem768x25519plus.native.0rtt.TEST#US-VLESS-PQ\n"
        );
        let nodes = parse_subscription_text(&sub).expect("v2 anti-tspu URIs must parse");
        assert_eq!(nodes.len(), 5);

        // 1. Hysteria2 port hopping
        assert_eq!(nodes[0].protocol, "hysteria2");
        assert!(!nodes[0].needs_xray_bridge);
        if let NodeBackend::SingBox(v) = &nodes[0].backend {
            assert_eq!(v["server_ports"], json!(["20000:30000", "8443:8443"]));
            assert_eq!(v["hop_interval"], "25s");
            assert_eq!(v["obfs"]["type"], "salamander");
        } else {
            panic!("expected native sing-box hy2");
        }

        // 2. AnyTLS native
        assert_eq!(nodes[1].protocol, "anytls");
        assert!(!nodes[1].needs_xray_bridge);
        if let NodeBackend::SingBox(v) = &nodes[1].backend {
            assert_eq!(v["type"], "anytls");
            assert_eq!(v["password"], "anypw");
            assert_eq!(v["tls"]["utls"]["fingerprint"], "firefox");
            assert_eq!(v["tls"]["alpn"], json!(["h2", "http/1.1"]));
        } else {
            panic!("expected native sing-box anytls");
        }

        // 3. TUIC native
        assert_eq!(nodes[2].protocol, "tuic");
        assert!(!nodes[2].needs_xray_bridge);
        if let NodeBackend::SingBox(v) = &nodes[2].backend {
            assert_eq!(v["type"], "tuic");
            assert_eq!(v["congestion_control"], "bbr");
            assert_eq!(v["udp_relay_mode"], "native");
            assert_eq!(v["zero_rtt_handshake"], true);
        } else {
            panic!("expected native sing-box tuic");
        }

        // 4. XHTTP with `extra` + nested allowInsecure flagged
        assert!(nodes[3].needs_xray_bridge);
        assert!(nodes[3].insecure_tls, "extra.downloadSettings allowInsecure must be detected");
        if let NodeBackend::XrayJson { outbound } = &nodes[3].backend {
            assert_eq!(
                outbound["streamSettings"]["xhttpSettings"]["extra"]["xPaddingBytes"],
                "100-500"
            );
            assert_eq!(
                outbound["streamSettings"]["xhttpSettings"]["extra"]["xmux"]["maxConcurrency"],
                "16-32"
            );
        } else {
            panic!("expected xray xhttp backend");
        }

        // 5. VLESS with non-"none" encryption routed to Xray bridge (not dropped to broken sing-box)
        assert!(nodes[4].needs_xray_bridge);
        assert_eq!(nodes[4].bridge_reason.as_deref(), Some("vless_encryption"));
        if let NodeBackend::XrayJson { outbound } = &nodes[4].backend {
            assert_eq!(
                outbound["settings"]["vnext"][0]["users"][0]["encryption"],
                "mlkem768x25519plus.native.0rtt.TEST"
            );
        } else {
            panic!("expected xray backend for vless encryption");
        }
    }
}
