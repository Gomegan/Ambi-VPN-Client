use crate::icons::{ai_star_svg, globe_route_svg};
use iced::widget::svg::Handle;
use std::collections::HashMap;
use std::sync::OnceLock;

static FLAG_CACHE: OnceLock<HashMap<&'static str, Handle>> = OnceLock::new();

fn build_flag_cache() -> HashMap<&'static str, Handle> {
    let entries: &[(&'static str, &'static [u8])] = &[
        ("AE", include_bytes!("../assets/flags/ae.svg")),
        ("AL", include_bytes!("../assets/flags/al.svg")),
        ("AM", include_bytes!("../assets/flags/am.svg")),
        ("AT", include_bytes!("../assets/flags/at.svg")),
        ("AU", include_bytes!("../assets/flags/au.svg")),
        ("BG", include_bytes!("../assets/flags/bg.svg")),
        ("BR", include_bytes!("../assets/flags/br.svg")),
        ("BY", include_bytes!("../assets/flags/by.svg")),
        ("CA", include_bytes!("../assets/flags/ca.svg")),
        ("CH", include_bytes!("../assets/flags/ch.svg")),
        ("CY", include_bytes!("../assets/flags/cy.svg")),
        ("CZ", include_bytes!("../assets/flags/cz.svg")),
        ("DE", include_bytes!("../assets/flags/de.svg")),
        ("EE", include_bytes!("../assets/flags/ee.svg")),
        ("ES", include_bytes!("../assets/flags/es.svg")),
        ("EU", include_bytes!("../assets/flags/eu.svg")),
        ("FI", include_bytes!("../assets/flags/fi.svg")),
        ("FR", include_bytes!("../assets/flags/fr.svg")),
        ("GB", include_bytes!("../assets/flags/gb.svg")),
        ("GE", include_bytes!("../assets/flags/ge.svg")),
        ("HK", include_bytes!("../assets/flags/hk.svg")),
        ("HU", include_bytes!("../assets/flags/hu.svg")),
        ("IE", include_bytes!("../assets/flags/ie.svg")),
        ("IL", include_bytes!("../assets/flags/il.svg")),
        ("IT", include_bytes!("../assets/flags/it.svg")),
        ("JP", include_bytes!("../assets/flags/jp.svg")),
        ("KR", include_bytes!("../assets/flags/kr.svg")),
        ("KZ", include_bytes!("../assets/flags/kz.svg")),
        ("LT", include_bytes!("../assets/flags/lt.svg")),
        ("LV", include_bytes!("../assets/flags/lv.svg")),
        ("MD", include_bytes!("../assets/flags/md.svg")),
        ("NL", include_bytes!("../assets/flags/nl.svg")),
        ("NO", include_bytes!("../assets/flags/no.svg")),
        ("PL", include_bytes!("../assets/flags/pl.svg")),
        ("PT", include_bytes!("../assets/flags/pt.svg")),
        ("RO", include_bytes!("../assets/flags/ro.svg")),
        ("RS", include_bytes!("../assets/flags/rs.svg")),
        ("RU", include_bytes!("../assets/flags/ru.svg")),
        ("SE", include_bytes!("../assets/flags/se.svg")),
        ("SG", include_bytes!("../assets/flags/sg.svg")),
        ("TR", include_bytes!("../assets/flags/tr.svg")),
        ("UA", include_bytes!("../assets/flags/ua.svg")),
        ("US", include_bytes!("../assets/flags/us.svg")),
    ];
    let mut map = HashMap::with_capacity(entries.len());
    for &(code, bytes) in entries {
        map.insert(code, Handle::from_memory(bytes));
    }
    map
}

pub fn flag_svg(country_code: &str, fallback_ai: bool) -> Handle {
    let norm = match country_code.trim().to_ascii_uppercase().as_str() {
        "UK" => "GB".to_string(),
        other => other.to_string(),
    };
    let cache = FLAG_CACHE.get_or_init(build_flag_cache);
    if let Some(handle) = cache.get(norm.as_str()) {
        handle.clone()
    } else if fallback_ai {
        ai_star_svg()
    } else {
        globe_route_svg()
    }
}
