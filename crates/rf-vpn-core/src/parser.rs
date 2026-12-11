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

pub fn is_placeholder_endpoint(server: &str, port: u16) -> bool {
    let cleaned = server.trim().trim_matches(|c| c == '[' || c == ']');
    cleaned.is_empty() || cleaned == "0.0.0.0" || cleaned == "::" || port <= 1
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
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("Входной файл/текст пуст".to_string());
    }

    // Strip leading metadata comments (e.g. `#profile-title: ...`) before base64 auto-decode
    // so both `#profile-title: ...\n<base64 URIs>` and `<base64 JSON>` decode cleanly.
    let mut working = trimmed.to_string();
    if !working.contains("://") && !working.contains('{') {
        let non_comments: String = working
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("//"))
            .collect::<Vec<_>>()
            .join("");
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
            if let Ok(val) = serde_json::from_str::<Value>(&obj_str) {
                for item in parse_json_config_value(val, nodes.len()) {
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
    let mut used: HashSet<String> = HashSet::new();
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

        let mut unique = candidate.clone();
        let mut n = 2usize;
        while used.contains(&unique) {
            unique = format!("{candidate}-{n}");
            n += 1;
        }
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

pub fn is_bypass_node_name(name: &str) -> bool {
    let low = name.to_lowercase();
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
    .any(|kw| low.contains(kw))
        || ["wl", "lte", "моб", "bypass"]
            .iter()
            .any(|t| has_word_token(&low, t))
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
        substrings: &["австр", "austria", "vienna"],
        tokens: &["at", "aut"],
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

fn match_country_segment(seg: &str) -> Option<(&'static str, &'static str)> {
    let low = seg.to_lowercase();
    for rule in COUNTRY_RULES {
        if let Some(fl) = rule.flag {
            if seg.contains(fl) {
                return Some((rule.code, rule.name_ru));
            }
        }
        if rule.substrings.iter().any(|sub| low.contains(sub))
            || rule.tokens.iter().any(|tok| has_word_token(&low, tok))
        {
            return Some((rule.code, rule.name_ru));
        }
    }
    if seg.contains("🇪🇺") || low.contains("европ") || has_word_token(&low, "eu") {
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
        let rest = raw_name[pos + 3..]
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

    for (idx, ch) in input.char_indices() {
        if obj_start.is_none() {
            if ch == '{' {
                obj_start = Some(idx);
                depth = 1;
                in_string = false;
                escaped = false;
            } else {
                rest.push(ch);
            }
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
                            let end = idx + ch.len_utf8();
                            objects.push(input[start..end].to_string());
                            rest.push('\n');
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(start) = obj_start {
        rest.push_str(&input[start..]);
    }
    (objects, rest)
}

fn classify_role(name: &str, protocol: &str) -> NodeRole {
    // Bypass / Whitelist markers MUST win BEFORE country/Direct matching so e.g. "WL Poland"
    // or "EU Мост RU -> EU" routes into auto-bypass cleanly.
    if is_bypass_node_name(name) {
        return NodeRole::Bypass;
    }

    // Check Russian endpoints next so substrings like "russia" ("us") never match AiUs
    // and Russian nodes never end up inside auto-eu / proxy-eu.
    if is_russian_node_name(name) {
        return NodeRole::Direct;
    }

    let low = name.to_lowercase();
    if name.contains("🇺🇸")
        || low.contains("сша")
        || low.contains("gemini")
        || low.contains("openai")
        || low.contains("америк")
        || ["us", "usa", "ai", "ии"].iter().any(|t| has_word_token(&low, t))
    {
        return NodeRole::AiUs;
    }
    if low.contains("voice") || low.contains("голос") || protocol == "hysteria2" {
        return NodeRole::Voice;
    }
    if low.contains("sweden")
        || low.contains("швец")
        || low.contains("germany")
        || low.contains("герман")
        || low.contains("finland")
        || low.contains("финлянд")
        || low.contains("netherland")
        || low.contains("нидерланд")
        || low.contains("голлан")
        || low.contains("poland")
        || low.contains("польш")
        || low.contains("warsaw")
        || low.contains("варшав")
        || low.contains("lithuania")
        || low.contains("литв")
        || low.contains("latvia")
        || low.contains("латв")
        || low.contains("estonia")
        || low.contains("эстон")
        || low.contains("france")
        || low.contains("франц")
        || low.contains("европ")
        || low.contains("britain")
        || low.contains("austria")
        || low.contains("австр")
        || low.contains("swiss")
        || low.contains("швейцар")
        || low.contains("czech")
        || low.contains("чехи")
        || low.contains("frankfurt")
        || low.contains("amsterdam")
        || low.contains("stockholm")
        || low.contains("helsinki")
        || low.contains("vilnius")
        || name.contains("🇸🇪")
        || name.contains("🇩🇪")
        || name.contains("🇫🇮")
        || name.contains("🇳🇱")
        || name.contains("🇵🇱")
        || name.contains("🇱🇹")
        || name.contains("🇱🇻")
        || name.contains("🇪🇪")
        || name.contains("🇫🇷")
        || name.contains("🇬🇧")
        || name.contains("🇨🇭")
        || name.contains("🇦🇹")
        || name.contains("🇨🇿")
        || name.contains("🇪🇺")
        || ["eu", "de", "se", "fi", "nl", "pl", "lt", "lv", "ee", "fr", "uk", "gb", "cz", "at", "ch"]
            .iter()
            .any(|t| has_word_token(&low, t))
    {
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
        backend,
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

    let node_tag = format!("node-{index}");
    let normalized_proto = if proto_low == "hysteria" {
        "hysteria2".to_string()
    } else {
        proto_low.clone()
    };
    let bridge_reason = match crate::xray_convert::xray_outbound_to_singbox(
        outbound,
        &node_tag,
        &crate::xray_convert::ConvertOptions::default(),
    ) {
        crate::xray_convert::ConvertOutcome::Native { outbound: sb } => {
            (None, NodeBackend::SingBox(sb))
        }
        crate::xray_convert::ConvertOutcome::Bridge { reason } => (
            Some(reason),
            NodeBackend::XrayJson {
                outbound: outbound.clone(),
            },
        ),
    };

    Some(ParsedItem::Node(make_parsed_node(
        index,
        remarks,
        server,
        port,
        normalized_proto,
        bridge_reason.0,
        bridge_reason.1,
    )))
}

fn parse_singbox_outbound_obj(
    outbound: &Value,
    index: usize,
    fallback_remarks: Option<&str>,
) -> Option<ParsedItem> {
    let raw_type = outbound.get("type").and_then(|v| v.as_str())?;
    let proto_low = raw_type.trim().to_ascii_lowercase();
    if !matches!(
        proto_low.as_str(),
        "vless" | "vmess" | "trojan" | "hysteria2" | "shadowsocks" | "socks"
    ) {
        return None;
    }

    let server = outbound
        .get("server")
        .and_then(|v| v.as_str())?
        .trim()
        .to_string();
    let port = outbound.get("server_port").and_then(|v| v.as_u64())? as u16;
    let ob_tag = outbound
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

    let mut sb_obj = outbound.clone();
    if let Some(map) = sb_obj.as_object_mut() {
        map.remove("detour");
    }

    Some(ParsedItem::Node(make_parsed_node(
        index,
        name,
        server,
        port,
        proto_low,
        None,
        NodeBackend::SingBox(sb_obj),
    )))
}

fn attach_dialer_proxy_helper(ob: &mut Value, all_outbounds: &[Value]) {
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
    if let Some(helper) = all_outbounds
        .iter()
        .find(|cand| cand.get("tag").and_then(|t| t.as_str()).map(str::trim) == Some(dp_tag.as_str()))
    {
        if let Some(map) = ob.as_object_mut() {
            map.insert("_ambi_dialer_proxy_outbound".to_string(), helper.clone());
        }
    }
}

fn parse_json_config_value(val: Value, start_index: usize) -> Vec<ParsedItem> {
    let mut out = Vec::new();
    match val {
        Value::Array(items) => {
            for item in items {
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
                        attach_dialer_proxy_helper(&mut ob_cloned, outbounds);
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
                    let mut ob_cloned = o.clone();
                    attach_dialer_proxy_helper(&mut ob_cloned, outbounds);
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
            } else if let Some(item) =
                parse_xray_outbound_obj(&val, start_index, config_remarks.as_deref()).or_else(|| {
                    parse_singbox_outbound_obj(&val, start_index, config_remarks.as_deref())
                })
            {
                out.push(item);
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
    let host = v.get("add").and_then(|x| x.as_str())?.trim().to_string();
    let port: u16 = match v.get("port")? {
        Value::Number(n) => n.as_u64()? as u16,
        Value::String(s) => s.trim().parse().ok()?,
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
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");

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
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                v.get("host")
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or(&host);
        let fp = v
            .get("fp")
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("chrome");
        sb["tls"] = json!({
            "enabled": true,
            "server_name": sni,
            "utls": {
                "enabled": true,
                "fingerprint": fp
            }
        });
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
        .map(str::trim)
        .unwrap_or("");
    let path = v
        .get("path")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/");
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
                "service_name": v.get("path").and_then(|x| x.as_str()).unwrap_or("").trim()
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
                    .map(str::trim)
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
    let method = method.trim();
    if method.is_empty() {
        return None;
    }
    let (host, port) = split_host_port(&host_port_part)?;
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

fn parse_uri_line(line: &str, index: usize) -> Option<ParsedItem> {
    if line.len() > 8 && line[..8].eq_ignore_ascii_case("vmess://") {
        return parse_vmess_uri(line, index);
    }
    if (line.len() > 5 && line[..5].eq_ignore_ascii_case("ss://"))
        || (line.len() > 14 && line[..14].eq_ignore_ascii_case("shadowsocks://"))
    {
        return parse_ss_uri(line, index);
    }

    let url = Url::parse(line).ok()?;
    let scheme = url.scheme().to_lowercase();
    let is_proxy_scheme = matches!(
        scheme.as_str(),
        "vless" | "vmess" | "trojan" | "hy2" | "hysteria2" | "ss" | "shadowsocks" | "socks" | "socks5"
    );
    if !is_proxy_scheme {
        return None;
    }

    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{scheme}-{index}"));

    let host = url.host_str()?.to_string();
    let port = url.port().unwrap_or(443);
    if is_placeholder_endpoint(&host, port) {
        return Some(ParsedItem::Placeholder(name));
    }
    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();

    match scheme.as_str() {
        "vless" => {
            let uuid = url.username().to_string();
            if uuid.is_empty() {
                return None;
            }
            let net_type = query.get("type").map(|s| s.as_str()).unwrap_or("tcp");
            let security = query.get("security").map(|s| s.as_str()).unwrap_or("none");
            let flow = query.get("flow").cloned().unwrap_or_default();
            let sni = query.get("sni").cloned().unwrap_or_else(|| host.clone());
            let fp = query.get("fp").cloned().unwrap_or_else(|| "chrome".to_string());

            if net_type == "xhttp" || net_type == "splithttp" || query.contains_key("fragment") {
                let mut stream = json!({
                    "network": net_type,
                    "security": security,
                });
                if security == "reality" {
                    stream["realitySettings"] = json!({
                        "serverName": sni,
                        "fingerprint": fp,
                        "publicKey": query.get("pbk").cloned().unwrap_or_default(),
                        "shortId": query.get("sid").cloned().unwrap_or_default(),
                        "spiderX": query.get("spx").cloned().unwrap_or_else(|| "/".to_string()),
                    });
                } else if security == "tls" {
                    stream["tlsSettings"] = json!({
                        "serverName": sni,
                        "fingerprint": fp,
                    });
                }
                if net_type == "xhttp" || net_type == "splithttp" {
                    stream["xhttpSettings"] = json!({
                        "path": query.get("path").cloned().unwrap_or_else(|| "/".to_string()),
                        "host": query.get("host").cloned().unwrap_or_default(),
                        "mode": query.get("mode").cloned().unwrap_or_else(|| "auto".to_string()),
                    });
                }
                let mut user_obj = json!({
                    "id": uuid,
                    "encryption": query.get("encryption").cloned().unwrap_or_else(|| "none".to_string()),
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
            if !flow.is_empty() {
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
                        "public_key": query.get("pbk").cloned().unwrap_or_default(),
                        "short_id": query.get("sid").cloned().unwrap_or_default()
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
                if query.get("allowInsecure").map(|s| s.as_str()) == Some("1") {
                    tls["insecure"] = json!(true);
                }
                sb["tls"] = tls;
            }
            match net_type {
                "ws" => {
                    let mut headers = serde_json::Map::new();
                    if let Some(h) = query.get("host") {
                        if !h.is_empty() {
                            headers.insert("Host".to_string(), json!(h));
                        }
                    }
                    sb["transport"] = json!({
                        "type": "ws",
                        "path": query.get("path").cloned().unwrap_or_else(|| "/".to_string()),
                        "headers": headers
                    });
                }
                "grpc" => {
                    sb["transport"] = json!({
                        "type": "grpc",
                        "service_name": query.get("serviceName").cloned().unwrap_or_default()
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
            let pass = url.username().to_string();
            let sni = query.get("sni").cloned().unwrap_or_else(|| host.clone());
            let fp = query.get("fp").cloned().unwrap_or_else(|| "chrome".to_string());
            let sb = json!({
                "type": "trojan",
                "tag": format!("node-{index}"),
                "server": host,
                "server_port": port,
                "password": pass,
                "tls": {
                    "enabled": true,
                    "server_name": sni,
                    "utls": {
                        "enabled": true,
                        "fingerprint": fp
                    }
                }
            });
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
            let pass = url.username().to_string();
            let sni = query.get("sni").cloned().unwrap_or_else(|| host.clone());
            let mut tls = json!({
                "enabled": true,
                "server_name": sni,
            });
            if let Some(alpn) = query.get("alpn") {
                let list: Vec<String> = alpn.split(',').map(|s| s.trim().to_string()).collect();
                tls["alpn"] = json!(list);
            }
            if query.get("insecure").map(|s| s.as_str()) == Some("1") {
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
            if let Some(obfs) = query.get("obfs") {
                sb["obfs"] = json!({
                    "type": obfs,
                    "password": query.get("obfs-password").cloned().unwrap_or_default()
                });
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
        _ => None,
    }
}

fn percent_decode(s: &str) -> String {
    url::form_urlencoded::parse(s.as_bytes())
        .map(|(k, v)| {
            if v.is_empty() {
                k.into_owned()
            } else {
                format!("{k}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join("&")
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
}
