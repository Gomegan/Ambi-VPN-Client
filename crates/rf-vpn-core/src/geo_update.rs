use crate::paths::Paths;
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SRS_MIN_BYTES: usize = 128;
pub const SRS_MAX_BYTES: usize = 32 * 1024 * 1024;

pub const GEOIP_RU_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geoip/geoip-ru.srs",
    "https://cdn.jsdelivr.net/gh/runetfreedom/russia-v2ray-rules-dat@release/sing-box/rule-set-geoip/geoip-ru.srs",
    "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs",
    "https://cdn.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-ru.srs",
];

pub const GEOSITE_RU_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite/geosite-category-ru.srs",
    "https://cdn.jsdelivr.net/gh/runetfreedom/russia-v2ray-rules-dat@release/sing-box/rule-set-geosite/geosite-category-ru.srs",
    "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs",
    "https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-category-ru.srs",
];

pub const EXTRA_RU_GEOSITE_FILES: &[(&str, &[&str])] = &[
    (
        "geosite-category-gov-ru.srs",
        &[
            "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite/geosite-category-gov-ru.srs",
            "https://cdn.jsdelivr.net/gh/runetfreedom/russia-v2ray-rules-dat@release/sing-box/rule-set-geosite/geosite-category-gov-ru.srs",
            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-gov-ru.srs",
        ],
    ),
    (
        "geosite-category-bank-ru.srs",
        &[
            "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite/geosite-category-bank-ru.srs",
            "https://cdn.jsdelivr.net/gh/runetfreedom/russia-v2ray-rules-dat@release/sing-box/rule-set-geosite/geosite-category-bank-ru.srs",
        ],
    ),
    (
        "geosite-category-ecommerce-ru.srs",
        &[
            "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite/geosite-category-ecommerce-ru.srs",
            "https://cdn.jsdelivr.net/gh/runetfreedom/russia-v2ray-rules-dat@release/sing-box/rule-set-geosite/geosite-category-ecommerce-ru.srs",
        ],
    ),
    (
        "geosite-category-education-ru.srs",
        &[
            "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite/geosite-category-education-ru.srs",
            "https://cdn.jsdelivr.net/gh/runetfreedom/russia-v2ray-rules-dat@release/sing-box/rule-set-geosite/geosite-category-education-ru.srs",
        ],
    ),
    (
        "geosite-category-media-ru.srs",
        &[
            "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite/geosite-category-media-ru.srs",
            "https://cdn.jsdelivr.net/gh/runetfreedom/russia-v2ray-rules-dat@release/sing-box/rule-set-geosite/geosite-category-media-ru.srs",
        ],
    ),
];

#[derive(Debug, Clone)]
pub struct GeoUpdateSummary {
    pub geoip_bytes: usize,
    pub geosite_bytes: usize,
    pub via: String,
    pub updated_at: u64,
}

/// Validates sing-box binary rule-set (`.srs`) header (`"SRS"` + version `1..=5`) and size bounds.
pub fn validate_srs_bytes(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < SRS_MIN_BYTES {
        return Err(format!(
            "Файл .srs слишком мал ({} Б, минимум {} Б)",
            bytes.len(),
            SRS_MIN_BYTES
        ));
    }
    if bytes.len() > SRS_MAX_BYTES {
        return Err(format!(
            "Файл .srs превышает допустимый размер ({} Б)",
            bytes.len()
        ));
    }
    if !bytes.starts_with(b"SRS") || !(1..=5).contains(&bytes[3]) {
        return Err("Некорректная сигнатура файла sing-box .srs (ожидался заголовок SRS)".to_string());
    }
    Ok(())
}

/// Atomically writes validated `.srs` bytes via a `.srs.tmp` staging file with readback verification
/// and Windows sharing-violation retry so working rule-sets are never left corrupted.
pub fn write_validated_srs_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    validate_srs_bytes(bytes)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Не удалось создать папку правил {}: {e}", parent.display()))?;
    }

    let base_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("rules.srs");
    let tmp = target.with_file_name(format!(
        "{base_name}.tmp.{}.{}",
        std::process::id(),
        crate::singbox_gen::random_hex(4)
    ));
    fs::write(&tmp, bytes)
        .map_err(|e| format!("Ошибка записи временного файла {}: {e}", tmp.display()))?;

    let verify = fs::read(&tmp)
        .map_err(|e| format!("Не удалось перечитать временный файл {}: {e}", tmp.display()))?;
    if verify.len() != bytes.len() || validate_srs_bytes(&verify).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Проверка временного файла {} не пройдена", tmp.display()));
    }

    let mut last_err: Option<String> = None;
    for attempt in 0..5 {
        #[cfg(windows)]
        let replace_res = crate::win_util::atomic_replace_file(&tmp, target);
        #[cfg(not(windows))]
        let replace_res = fs::rename(&tmp, target).map_err(|e| format!("{e}"));

        match replace_res {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 4 {
                    std::thread::sleep(Duration::from_millis(60));
                }
            }
        }
    }

    let _ = fs::remove_file(&tmp);
    let _ = last_err;
    Err("Не удалось безопасно обновить базу правил РФ (файл занят)".to_string())
}

/// Returns latest modification timestamp (Unix seconds) among RF `.srs` files in `rules/`.
pub fn read_geo_rules_updated_at(paths: &Paths) -> Option<u64> {
    let rules_dir = paths.root.join("rules");
    let mut best: Option<u64> = None;
    for name in [
        "geoip-ru.srs",
        "geosite-category-ru.srs",
        "geosite-category-gov-ru.srs",
        "geosite-category-bank-ru.srs",
        "geosite-category-ecommerce-ru.srs",
        "geosite-category-education-ru.srs",
        "geosite-category-media-ru.srs",
    ] {
        if let Ok(meta) = fs::metadata(rules_dir.join(name)) {
            if let Ok(mod_time) = meta.modified() {
                if let Ok(dur) = mod_time.duration_since(UNIX_EPOCH) {
                    let secs = dur.as_secs();
                    best = Some(best.map(|prev| prev.max(secs)).unwrap_or(secs));
                }
            }
        }
    }
    best
}

const ALLOWED_GEO_HOSTS: &[&str] = &["raw.githubusercontent.com", "cdn.jsdelivr.net"];

async fn download_srs_once(
    url: &str,
    socks_proxy: Option<&crate::models::LocalProxyAuth>,
) -> Result<Vec<u8>, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .connect_timeout(Duration::from_secs(6))
        .redirect(crate::http_safe::safe_redirect_policy(
            5,
            false,
            Some(ALLOWED_GEO_HOSTS),
        ))
        .user_agent("Ambi/1.0");

    if let Some(auth) = socks_proxy {
        let proxy = crate::http_safe::build_local_socks_proxy(auth)?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder
            .no_proxy()
            .dns_resolver(std::sync::Arc::new(crate::http_safe::PublicIpOnlyResolver));
    }

    let client = builder
        .build()
        .map_err(|_| "Не удалось создать HTTP-клиент".to_string())?;

    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| crate::http_safe::sanitize_reqwest_error(&e))?;
    if !resp.status().is_success() {
        return Err(format!("Сервер вернул HTTP {}", resp.status().as_u16()));
    }
    let bytes = crate::http_safe::read_response_bytes_bounded(resp, SRS_MAX_BYTES).await?;
    validate_srs_bytes(&bytes)?;
    Ok(bytes)
}

async fn download_srs_with_mirrors(
    urls: &[&str],
    active_proxy: Option<&crate::models::LocalProxyAuth>,
    prefer_proxy: &mut bool,
) -> Result<(Vec<u8>, &'static str), String> {
    let valid_proxy = active_proxy.filter(|p| p.port > 0);
    let mut last_err = String::new();
    for &url in urls {
        if *prefer_proxy {
            if let Some(auth) = valid_proxy {
                if let Ok(bytes) = download_srs_once(url, Some(auth)).await {
                    return Ok((bytes, "proxy-fallback"));
                }
            }
            match download_srs_once(url, None).await {
                Ok(bytes) => {
                    *prefer_proxy = false;
                    return Ok((bytes, "direct"));
                }
                Err(e) => {
                    last_err = e;
                }
            }
        } else {
            match download_srs_once(url, None).await {
                Ok(bytes) => return Ok((bytes, "direct")),
                Err(e) => {
                    last_err = e;
                }
            }
            if let Some(auth) = valid_proxy {
                // Once direct fails on the first mirror, prefer active proxy for remaining mirrors
                // and files instead of burning sequential direct timeouts against blocked CDNs.
                *prefer_proxy = true;
                match download_srs_once(url, Some(auth)).await {
                    Ok(bytes) => return Ok((bytes, "proxy-fallback")),
                    Err(e) => {
                        last_err = e;
                    }
                }
            }
        }
    }
    Err(if last_err.is_empty() {
        "Нет доступных зеркал для загрузки баз РФ".to_string()
    } else {
        last_err
    })
}

/// Downloads, validates, and atomically replaces `geoip-ru.srs`, `geosite-category-ru.srs`,
/// and extra Russian category `.srs` rule-sets.
pub async fn update_rf_geo_databases(
    paths: &Paths,
    active_proxy: Option<&crate::models::LocalProxyAuth>,
) -> Result<GeoUpdateSummary, String> {
    let mut prefer_proxy = false;
    let (geoip_bytes, via_ip) =
        download_srs_with_mirrors(GEOIP_RU_URLS, active_proxy, &mut prefer_proxy).await?;
    let (geosite_bytes, via_site) =
        download_srs_with_mirrors(GEOSITE_RU_URLS, active_proxy, &mut prefer_proxy).await?;

    let rules_dir = paths.root.join("rules");
    write_validated_srs_atomic(&rules_dir.join("geoip-ru.srs"), &geoip_bytes)?;
    write_validated_srs_atomic(&rules_dir.join("geosite-category-ru.srs"), &geosite_bytes)?;

    let mut total_geosite_bytes = geosite_bytes.len();
    for (file_name, urls) in EXTRA_RU_GEOSITE_FILES {
        if let Ok((extra_bytes, _)) =
            download_srs_with_mirrors(urls, active_proxy, &mut prefer_proxy).await
        {
            if write_validated_srs_atomic(&rules_dir.join(file_name), &extra_bytes).is_ok() {
                total_geosite_bytes += extra_bytes.len();
            }
        }
    }

    let updated_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let via = if via_ip == "direct" && via_site == "direct" {
        "direct".to_string()
    } else {
        "proxy-fallback".to_string()
    };

    Ok(GeoUpdateSummary {
        geoip_bytes: geoip_bytes.len(),
        geosite_bytes: total_geosite_bytes,
        via,
        updated_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::singbox_gen::random_hex;

    fn valid_synthetic_srs(payload_len: usize) -> Vec<u8> {
        let mut v = vec![0x78u8; payload_len.max(SRS_MIN_BYTES)];
        v[0] = b'S';
        v[1] = b'R';
        v[2] = b'S';
        v[3] = 1;
        v
    }

    #[test]
    fn validates_srs_magic_and_minimum_size() {
        assert!(validate_srs_bytes(b"SRS\x01short").is_err());
        let html = vec![b'<'; 1024];
        assert!(validate_srs_bytes(&html).is_err());

        let mut bad_ver = valid_synthetic_srs(600);
        bad_ver[3] = 0;
        assert!(validate_srs_bytes(&bad_ver).is_err());

        let ok = valid_synthetic_srs(512);
        assert!(validate_srs_bytes(&ok).is_ok());
    }

    #[test]
    fn atomic_srs_write_preserves_existing_on_invalid_input() {
        let tmp_dir = std::env::temp_dir().join(format!("rfvpn_srs_test_{}", random_hex(4)));
        let _ = fs::create_dir_all(&tmp_dir);
        let target = tmp_dir.join("geoip-ru.srs");

        let initial = valid_synthetic_srs(700);
        write_validated_srs_atomic(&target, &initial).expect("initial write");
        assert!(write_validated_srs_atomic(&target, b"<html>502</html>").is_err());

        let preserved = fs::read(&target).expect("readback");
        assert_eq!(preserved, initial);
        assert!(!target.with_extension("srs.tmp").exists());

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
