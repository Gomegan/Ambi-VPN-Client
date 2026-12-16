use std::collections::HashMap;
use std::sync::OnceLock;

static FONT_CACHE: OnceLock<HashMap<&'static str, &'static [u8]>> = OnceLock::new();

fn build_font_cache() -> HashMap<&'static str, &'static [u8]> {
    let entries: &[(&'static str, &'static [u8])] = &[
        (
            "onest-cyrillic-400-normal.woff2",
            include_bytes!("../assets/fonts/onest-cyrillic-400-normal.woff2"),
        ),
        (
            "onest-cyrillic-500-normal.woff2",
            include_bytes!("../assets/fonts/onest-cyrillic-500-normal.woff2"),
        ),
        (
            "onest-cyrillic-600-normal.woff2",
            include_bytes!("../assets/fonts/onest-cyrillic-600-normal.woff2"),
        ),
        (
            "onest-cyrillic-700-normal.woff2",
            include_bytes!("../assets/fonts/onest-cyrillic-700-normal.woff2"),
        ),
        (
            "onest-cyrillic-ext-400-normal.woff2",
            include_bytes!("../assets/fonts/onest-cyrillic-ext-400-normal.woff2"),
        ),
        (
            "onest-cyrillic-ext-500-normal.woff2",
            include_bytes!("../assets/fonts/onest-cyrillic-ext-500-normal.woff2"),
        ),
        (
            "onest-cyrillic-ext-600-normal.woff2",
            include_bytes!("../assets/fonts/onest-cyrillic-ext-600-normal.woff2"),
        ),
        (
            "onest-cyrillic-ext-700-normal.woff2",
            include_bytes!("../assets/fonts/onest-cyrillic-ext-700-normal.woff2"),
        ),
        (
            "onest-latin-400-normal.woff2",
            include_bytes!("../assets/fonts/onest-latin-400-normal.woff2"),
        ),
        (
            "onest-latin-500-normal.woff2",
            include_bytes!("../assets/fonts/onest-latin-500-normal.woff2"),
        ),
        (
            "onest-latin-600-normal.woff2",
            include_bytes!("../assets/fonts/onest-latin-600-normal.woff2"),
        ),
        (
            "onest-latin-700-normal.woff2",
            include_bytes!("../assets/fonts/onest-latin-700-normal.woff2"),
        ),
        (
            "onest-latin-ext-400-normal.woff2",
            include_bytes!("../assets/fonts/onest-latin-ext-400-normal.woff2"),
        ),
        (
            "onest-latin-ext-500-normal.woff2",
            include_bytes!("../assets/fonts/onest-latin-ext-500-normal.woff2"),
        ),
        (
            "onest-latin-ext-600-normal.woff2",
            include_bytes!("../assets/fonts/onest-latin-ext-600-normal.woff2"),
        ),
        (
            "onest-latin-ext-700-normal.woff2",
            include_bytes!("../assets/fonts/onest-latin-ext-700-normal.woff2"),
        ),
        (
            "jetbrains-mono-cyrillic-400-normal.woff2",
            include_bytes!("../assets/fonts/jetbrains-mono-cyrillic-400-normal.woff2"),
        ),
        (
            "jetbrains-mono-cyrillic-500-normal.woff2",
            include_bytes!("../assets/fonts/jetbrains-mono-cyrillic-500-normal.woff2"),
        ),
        (
            "jetbrains-mono-cyrillic-ext-400-normal.woff2",
            include_bytes!("../assets/fonts/jetbrains-mono-cyrillic-ext-400-normal.woff2"),
        ),
        (
            "jetbrains-mono-cyrillic-ext-500-normal.woff2",
            include_bytes!("../assets/fonts/jetbrains-mono-cyrillic-ext-500-normal.woff2"),
        ),
        (
            "jetbrains-mono-latin-400-normal.woff2",
            include_bytes!("../assets/fonts/jetbrains-mono-latin-400-normal.woff2"),
        ),
        (
            "jetbrains-mono-latin-500-normal.woff2",
            include_bytes!("../assets/fonts/jetbrains-mono-latin-500-normal.woff2"),
        ),
        (
            "jetbrains-mono-latin-ext-400-normal.woff2",
            include_bytes!("../assets/fonts/jetbrains-mono-latin-ext-400-normal.woff2"),
        ),
        (
            "jetbrains-mono-latin-ext-500-normal.woff2",
            include_bytes!("../assets/fonts/jetbrains-mono-latin-ext-500-normal.woff2"),
        ),
    ];

    let mut map = HashMap::with_capacity(entries.len());
    for &(name, bytes) in entries {
        map.insert(name, bytes);
    }
    map
}

pub fn font_woff2_bytes(name: &str) -> Option<&'static [u8]> {
    FONT_CACHE.get_or_init(build_font_cache).get(name).copied()
}
