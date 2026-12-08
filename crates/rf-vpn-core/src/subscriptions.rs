use crate::models::{SubscriptionEntry, SubscriptionPriority, SubscriptionQuota};
use crate::parser::parse_subscription_text;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 200 GiB threshold: dedicated bypass/metered limits `0 < total <= 200 GiB` auto-default to Reserve.
pub const RESERVE_AUTO_LIMIT_BYTES: u64 = 200 * 1024 * 1024 * 1024;
/// 10 GiB threshold for mixed/multi-region subscriptions that contain regular non-Bypass servers.
pub const TINY_TRIAL_RESERVE_LIMIT_BYTES: u64 = 10 * 1024 * 1024 * 1024;

// Embedded slices from official INCY-DEV/incy-link-encoder `assets/*.bin`
const INCY_SALT: &[u8] = b"incydeepcrypt1v2026.06";
const INCY_KEYMAT_A_SLICE: [u8; 32] = [
    0xee, 0x87, 0x6a, 0x06, 0x3a, 0xf7, 0x04, 0xd7, 0xb4, 0x09, 0xf1, 0x91, 0x0d, 0x97, 0x31, 0xcc,
    0x14, 0x19, 0x08, 0x1e, 0xc0, 0x89, 0x93, 0xa0, 0x12, 0x70, 0x55, 0x68, 0x73, 0xe1, 0xef, 0x2d,
];
const INCY_KEYMAT_B_SLICE: [u8; 32] = [
    0xcf, 0x51, 0x0d, 0xf4, 0x3b, 0x2a, 0xb9, 0x7e, 0xa9, 0x84, 0x78, 0xee, 0xe5, 0xf1, 0xb1, 0xcf,
    0x80, 0xe3, 0xa4, 0x84, 0xfc, 0x93, 0x69, 0x31, 0x6c, 0xcd, 0x87, 0xe5, 0x4b, 0x79, 0x97, 0xb7,
];
const INCY_EXPECTED_KEY_FINGERPRINT: [u8; 32] = [
    0xb6, 0xbf, 0x70, 0x84, 0x71, 0xcc, 0x90, 0x04, 0x32, 0x32, 0x96, 0x76, 0x60, 0xaa, 0xde, 0x86,
    0xa5, 0x0b, 0x4e, 0x57, 0x92, 0x9d, 0xb2, 0xe5, 0x3c, 0x5f, 0xa3, 0x4d, 0xb6, 0x24, 0xc0, 0x8c,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSubscriptionInput {
    pub fetch_url: String,
    pub suggested_name: Option<String>,
    pub from_incy_crypt: bool,
}

pub struct FetchedSubscription {
    pub raw_content: String,
    pub node_count: usize,
    pub via: String,
    pub updated_at: u64,
    pub userinfo: Option<SubscriptionQuota>,
    pub profile_title: Option<String>,
    pub update_interval_hours: Option<u32>,
}

/// Decodes RFC 3986 `%XX` byte sequences as UTF-8 without turning `+` into space.
pub fn percent_decode_raw(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn clean_title_candidate(raw: &str, max_chars: usize) -> Option<String> {
    let cleaned: String = raw
        .trim_start_matches('\u{feff}')
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(max_chars)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn try_base64_decode_utf8(encoded: &str) -> Option<String> {
    let compact: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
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

fn contains_pct_escape(s: &str) -> bool {
    let b = s.as_bytes();
    b.windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit())
}

pub fn decode_profile_title_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("base64:") {
        let rest = trimmed[7..].trim();
        try_base64_decode_utf8(rest)?
    } else if contains_pct_escape(trimmed) {
        percent_decode_raw(trimmed).unwrap_or_else(|| trimmed.to_string())
    } else {
        trimmed.to_string()
    };
    clean_title_candidate(&decoded, 80)
}

fn extract_profile_title_from_lines(text: &str) -> Option<String> {
    for line in text.lines().take(30) {
        let t = line.trim().trim_start_matches('\u{feff}');
        let rest_opt = if let Some(after_hash) = t.strip_prefix('#') {
            Some(after_hash.trim_start())
        } else {
            t.strip_prefix("//").map(|s| s.trim_start())
        };
        let Some(after_comment) = rest_opt else {
            continue;
        };
        let prefix = "profile-title:";
        if after_comment.len() > prefix.len()
            && after_comment[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            if let Some(title) = decode_profile_title_value(&after_comment[prefix.len()..]) {
                return Some(title);
            }
        }
    }
    None
}

pub fn parse_profile_update_interval(raw: &str) -> Option<u32> {
    let mut trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.ends_with('h') || trimmed.ends_with('H') {
        trimmed = trimmed[..trimmed.len() - 1].trim();
    }
    let val = if let Ok(n) = trimmed.parse::<u32>() {
        n
    } else if let Ok(f) = trimmed.parse::<f64>() {
        if !f.is_finite() || f < 1.0 {
            return None;
        }
        f.floor() as u32
    } else {
        return None;
    };
    if val == 0 {
        None
    } else {
        Some(val.clamp(1, 168))
    }
}

fn extract_update_interval_from_lines(text: &str) -> Option<u32> {
    for line in text.lines().take(30) {
        let t = line.trim().trim_start_matches('\u{feff}');
        let rest_opt = if let Some(after_hash) = t.strip_prefix('#') {
            Some(after_hash.trim_start())
        } else {
            t.strip_prefix("//").map(|s| s.trim_start())
        };
        let Some(after_comment) = rest_opt else {
            continue;
        };
        let prefix = "profile-update-interval:";
        if after_comment.len() > prefix.len()
            && after_comment[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            if let Some(hours) = parse_profile_update_interval(&after_comment[prefix.len()..]) {
                return Some(hours);
            }
        }
    }
    None
}

pub fn extract_update_interval_from_body(body: &str) -> Option<u32> {
    if let Some(found) = extract_update_interval_from_lines(body) {
        return Some(found);
    }
    if let Some(decoded) = try_base64_decode_utf8(body.trim()) {
        return extract_update_interval_from_lines(&decoded);
    }
    None
}

pub fn is_subscription_due_for_auto_update(
    sub: &SubscriptionEntry,
    default_interval_hours: u32,
    now_secs: u64,
) -> bool {
    if sub.priority == SubscriptionPriority::Reserve {
        return false;
    }
    if sub.source_type != "url"
        || sub
            .url
            .as_deref()
            .map(|u| u.trim().is_empty())
            .unwrap_or(true)
    {
        return false;
    }
    let hours = sub
        .update_interval_hours
        .unwrap_or(default_interval_hours)
        .clamp(1, 168);
    let interval_secs = u64::from(hours) * 3600;
    match sub.updated_at {
        None => true,
        Some(ts) => now_secs.saturating_sub(ts) >= interval_secs,
    }
}

pub fn extract_profile_title_from_body(body: &str) -> Option<String> {
    if let Some(found) = extract_profile_title_from_lines(body) {
        return Some(found);
    }
    if let Some(decoded) = try_base64_decode_utf8(body.trim()) {
        return extract_profile_title_from_lines(&decoded);
    }
    None
}

pub fn extract_filename_from_content_disposition(raw: &str) -> Option<String> {
    let mut plain_name: Option<String> = None;
    for part in raw.split(';') {
        let p = part.trim();
        let Some((k, v)) = p.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().trim_matches('"').trim();
        if key == "filename*" {
            let encoded_part = if let Some((_, rhs)) = val.split_once("''") {
                rhs
            } else {
                val
            };
            if let Some(decoded) = percent_decode_raw(encoded_part) {
                let stem = strip_subscription_file_ext(&decoded);
                if let Some(clean) = clean_title_candidate(stem, 80) {
                    return Some(clean);
                }
            }
        } else if key == "filename" && plain_name.is_none() {
            let decoded = percent_decode_raw(val).unwrap_or_else(|| val.to_string());
            let stem = strip_subscription_file_ext(&decoded);
            plain_name = clean_title_candidate(stem, 80);
        }
    }
    plain_name
}

fn strip_subscription_file_ext(name: &str) -> &str {
    let low = name.to_ascii_lowercase();
    for ext in [".json", ".yaml", ".yml", ".txt", ".conf", ".sub"] {
        if low.ends_with(ext) && name.len() > ext.len() {
            return &name[..name.len() - ext.len()];
        }
    }
    name
}

pub fn clean_host_fallback(url_str: &str) -> String {
    url::Url::parse(url_str.trim())
        .ok()
        .and_then(|u| {
            u.host_str().map(|h| {
                if h.len() > 4 && h[..4].eq_ignore_ascii_case("www.") {
                    h[4..].to_string()
                } else {
                    h.to_string()
                }
            })
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Подписка".to_string())
}

#[cfg(windows)]
mod incy_crypto {
    use super::*;
    use windows::Win32::Security::Cryptography::{
        BCryptCloseAlgorithmProvider, BCryptDecrypt, BCryptDestroyKey, BCryptGenerateSymmetricKey,
        BCryptHash, BCryptOpenAlgorithmProvider, BCryptSetProperty, BCRYPT_AES_ALGORITHM,
        BCRYPT_ALG_HANDLE, BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO,
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION, BCRYPT_CHAINING_MODE, BCRYPT_CHAIN_MODE_GCM,
        BCRYPT_FLAGS, BCRYPT_KEY_HANDLE, BCRYPT_SHA256_ALG_HANDLE,
    };

    struct AlgGuard(BCRYPT_ALG_HANDLE);
    impl Drop for AlgGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = BCryptCloseAlgorithmProvider(self.0, 0);
            }
        }
    }

    struct KeyGuard(BCRYPT_KEY_HANDLE);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = BCryptDestroyKey(self.0);
            }
        }
    }

    fn sha256_bytes(data: &[u8]) -> Result<[u8; 32], String> {
        let mut out = [0u8; 32];
        unsafe {
            BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, data, &mut out)
                .ok()
                .map_err(|e| format!("BCryptHash SHA-256 failed: {e}"))?;
        }
        Ok(out)
    }

    pub fn derive_crypt1_key() -> Result<[u8; 32], String> {
        let mut seed =
            Vec::with_capacity(INCY_SALT.len() + INCY_KEYMAT_A_SLICE.len() + INCY_KEYMAT_B_SLICE.len());
        seed.extend_from_slice(INCY_SALT);
        seed.extend_from_slice(&INCY_KEYMAT_A_SLICE);
        seed.extend_from_slice(&INCY_KEYMAT_B_SLICE);
        let key = sha256_bytes(&seed)?;
        let fp = sha256_bytes(&key)?;
        if fp != INCY_EXPECTED_KEY_FINGERPRINT {
            return Err("Несовпадение отпечатка ключа incy://crypt1/".to_string());
        }
        Ok(key)
    }

    fn open_aes_gcm_key(key: &[u8; 32]) -> Result<(AlgGuard, KeyGuard), String> {
        let mut h_alg = BCRYPT_ALG_HANDLE::default();
        unsafe {
            BCryptOpenAlgorithmProvider(
                &mut h_alg,
                BCRYPT_AES_ALGORITHM,
                None,
                Default::default(),
            )
            .ok()
            .map_err(|e| format!("BCryptOpenAlgorithmProvider AES failed: {e}"))?;
        }
        let alg = AlgGuard(h_alg);

        let mode_utf16: Vec<u16> = "ChainingModeGCM\0".encode_utf16().collect();
        let mode_bytes = unsafe {
            std::slice::from_raw_parts(mode_utf16.as_ptr() as *const u8, mode_utf16.len() * 2)
        };
        let _ = BCRYPT_CHAIN_MODE_GCM;
        unsafe {
            BCryptSetProperty(alg.0.into(), BCRYPT_CHAINING_MODE, mode_bytes, 0)
                .ok()
                .map_err(|e| format!("BCryptSetProperty GCM failed: {e}"))?;
        }

        let mut h_key = BCRYPT_KEY_HANDLE::default();
        unsafe {
            BCryptGenerateSymmetricKey(alg.0, &mut h_key, None, key, 0)
                .ok()
                .map_err(|e| format!("BCryptGenerateSymmetricKey failed: {e}"))?;
        }
        Ok((alg, KeyGuard(h_key)))
    }

    pub fn aes_gcm_decrypt(
        key: &[u8; 32],
        iv: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
    ) -> Result<Vec<u8>, String> {
        let (_alg, h_key) = open_aes_gcm_key(key)?;
        let mut iv_buf = iv.to_vec();
        let mut tag_buf = tag.to_vec();
        let mut plaintext = vec![0u8; ciphertext.len()];
        let mut out_len = 0u32;

        let auth_info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            cbSize: std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
            dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
            pbNonce: iv_buf.as_mut_ptr(),
            cbNonce: iv_buf.len() as u32,
            pbTag: tag_buf.as_mut_ptr(),
            cbTag: tag_buf.len() as u32,
            ..Default::default()
        };

        unsafe {
            BCryptDecrypt(
                h_key.0,
                Some(ciphertext),
                Some(&auth_info as *const _ as *const core::ffi::c_void),
                None,
                Some(&mut plaintext),
                &mut out_len,
                BCRYPT_FLAGS(0),
            )
            .ok()
            .map_err(|_| {
                "Не удалось расшифровать ссылку incy://crypt1/ (повреждена или неверный формат)"
                    .to_string()
            })?;
        }
        plaintext.truncate(out_len as usize);
        Ok(plaintext)
    }

    #[cfg(test)]
    pub fn aes_gcm_encrypt(
        key: &[u8; 32],
        iv: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; 16]), String> {
        use windows::Win32::Security::Cryptography::BCryptEncrypt;

        let (_alg, h_key) = open_aes_gcm_key(key)?;
        let mut iv_buf = iv.to_vec();
        let mut tag = [0u8; 16];
        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut out_len = 0u32;

        let auth_info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            cbSize: std::mem::size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
            dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
            pbNonce: iv_buf.as_mut_ptr(),
            cbNonce: iv_buf.len() as u32,
            pbTag: tag.as_mut_ptr(),
            cbTag: tag.len() as u32,
            ..Default::default()
        };

        unsafe {
            BCryptEncrypt(
                h_key.0,
                Some(plaintext),
                Some(&auth_info as *const _ as *const core::ffi::c_void),
                None,
                Some(&mut ciphertext),
                &mut out_len,
                BCRYPT_FLAGS(0),
            )
            .ok()
            .map_err(|e| format!("BCryptEncrypt failed: {e}"))?;
        }
        ciphertext.truncate(out_len as usize);
        Ok((ciphertext, tag))
    }
}

#[cfg(not(windows))]
mod incy_crypto {
    use super::*;
    use aes_gcm::aead::{AeadInPlace, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce, Tag};
    use sha2::{Digest, Sha256};

    fn sha256_bytes(data: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher.finalize().into()
    }

    pub fn derive_crypt1_key() -> Result<[u8; 32], String> {
        let mut seed = Vec::with_capacity(
            INCY_SALT.len() + INCY_KEYMAT_A_SLICE.len() + INCY_KEYMAT_B_SLICE.len(),
        );
        seed.extend_from_slice(INCY_SALT);
        seed.extend_from_slice(&INCY_KEYMAT_A_SLICE);
        seed.extend_from_slice(&INCY_KEYMAT_B_SLICE);
        let key = sha256_bytes(&seed);
        let fp = sha256_bytes(&key);
        if fp != INCY_EXPECTED_KEY_FINGERPRINT {
            return Err("Несовпадение отпечатка ключа incy://crypt1/".to_string());
        }
        Ok(key)
    }

    pub fn aes_gcm_decrypt(
        key: &[u8; 32],
        iv: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
    ) -> Result<Vec<u8>, String> {
        if iv.len() != 12 || tag.len() != 16 {
            return Err(
                "Не удалось расшифровать ссылку incy://crypt1/ (повреждена или неверный формат)"
                    .to_string(),
            );
        }
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|e| format!("Aes256Gcm init failed: {e}"))?;
        let mut buf = ciphertext.to_vec();
        let nonce = Nonce::from_slice(iv);
        let tag = Tag::from_slice(tag);
        cipher.decrypt_in_place_detached(nonce, &[], &mut buf, tag).map_err(|_| {
            "Не удалось расшифровать ссылку incy://crypt1/ (повреждена или неверный формат)"
                .to_string()
        })?;
        Ok(buf)
    }

    #[cfg(test)]
    pub fn aes_gcm_encrypt(
        key: &[u8; 32],
        iv: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; 16]), String> {
        if iv.len() != 12 {
            return Err("invalid IV length".to_string());
        }
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|e| format!("Aes256Gcm init failed: {e}"))?;
        let mut buf = plaintext.to_vec();
        let nonce = Nonce::from_slice(iv);
        let tag = cipher
            .encrypt_in_place_detached(nonce, &[], &mut buf)
            .map_err(|e| format!("Aes256Gcm encrypt failed: {e}"))?;
        let mut out_tag = [0u8; 16];
        out_tag.copy_from_slice(&tag);
        Ok((buf, out_tag))
    }
}

/// Decrypts an `incy://crypt1/<base64url(iv[12] || ct || tag[16])>` deep link.
pub fn decrypt_incy_crypt1(link: &str) -> Result<(String, Option<String>), String> {
    let trimmed = link.trim();
    let prefix = "incy://crypt1/";
    if trimmed.len() <= prefix.len() || !trimmed[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return Err("Ожидалась ссылка формата incy://crypt1/...".to_string());
    }
    let payload = trimmed[prefix.len()..].trim_end_matches('/').trim();
    if payload.is_empty() {
        return Err("Пустой payload в ссылке incy://crypt1/".to_string());
    }

    let wire = URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| URL_SAFE.decode(payload))
        .map_err(|_| "Некорректная base64url-кодировка в ссылке incy://crypt1/".to_string())?;

    if wire.len() < 12 + 16 + 1 {
        return Err("Слишком короткий payload в ссылке incy://crypt1/".to_string());
    }
    let iv = &wire[..12];
    let ct = &wire[12..wire.len() - 16];
    let tag = &wire[wire.len() - 16..];

    let key = incy_crypto::derive_crypt1_key()?;
    let plaintext = incy_crypto::aes_gcm_decrypt(&key, iv, ct, tag)?;

    let parsed: serde_json::Value = serde_json::from_slice(&plaintext)
        .map_err(|_| "Некорректный JSON внутри ссылки incy://crypt1/".to_string())?;
    let url_str = parsed
        .get("url")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "В ссылке incy://crypt1/ отсутствует поле url".to_string())?;

    let name = parsed
        .get("n")
        .and_then(|v| v.as_str())
        .and_then(|s| clean_title_candidate(s, 128));

    Ok((url_str, name))
}

fn validate_http_url(raw: &str) -> Result<url::Url, String> {
    let parsed =
        url::Url::parse(raw.trim()).map_err(|_| "Некорректный URL подписки".to_string())?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("Поддерживаются только http:// и https:// ссылки подписок".to_string());
    }
    Ok(parsed)
}

fn extract_fragment_name(url: &url::Url) -> Option<String> {
    url.fragment().and_then(decode_profile_title_value)
}

/// Resolves plain `http(s)://`, `incy://crypt1/...`, unencrypted deeplinks (`happ://add/...`,
/// `v2raytun://import/...`, `sing-box://import-remote-profile?url=...`, etc.), and returns
/// a clear localized error for private `happ://crypt*` links.
pub fn resolve_subscription_input(raw: &str) -> Result<ResolvedSubscriptionInput, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Укажите ссылку на подписку".to_string());
    }
    let low = trimmed.to_ascii_lowercase();

    if low.starts_with("happ://crypt") {
        return Err(
            "Ссылки happ://crypt* зашифрованы закрытым ключом только для приложения Happ. Скопируйте у провайдера универсальную ссылку (https://...) для других клиентов."
                .to_string(),
        );
    }

    if low.starts_with("incy://crypt1/") {
        let (inner_url, name) = decrypt_incy_crypt1(trimmed)?;
        let parsed = validate_http_url(&inner_url)?;
        let suggested_name = name.or_else(|| extract_fragment_name(&parsed));
        return Ok(ResolvedSubscriptionInput {
            fetch_url: inner_url,
            suggested_name,
            from_incy_crypt: true,
        });
    }

    if low.starts_with("incy://crypt") {
        return Err(
            "Неподдерживаемая версия зашифрованной ссылки incy:// (поддерживается incy://crypt1/)."
                .to_string(),
        );
    }

    // Query-based deeplinks: `sing-box://import-remote-profile?url=...&name=...`,
    // `ambi://import?url=...`, `incy://add?url=...`, etc.
    for prefix in [
        "sing-box://import-remote-profile",
        "v2rayng://install-config",
        "clash://install-config",
        "flclash://install-config",
        "hiddify://import?",
        "ambi://import?",
        "ambi://add?",
        "incy://import?",
        "incy://add?",
    ] {
        if low.starts_with(prefix) {
            let deeplink = url::Url::parse(trimmed)
                .map_err(|_| "Не удалось разобрать диплинк подписки".to_string())?;
            let mut inner_url: Option<String> = None;
            let mut query_name: Option<String> = None;
            for (k, v) in deeplink.query_pairs() {
                if k.eq_ignore_ascii_case("url") && inner_url.is_none() {
                    let candidate = v.trim().to_string();
                    if !candidate.is_empty() {
                        inner_url = Some(candidate);
                    }
                } else if k.eq_ignore_ascii_case("name") && query_name.is_none() {
                    query_name = clean_title_candidate(&v, 80);
                }
            }
            let extracted = inner_url.ok_or_else(|| {
                "В диплинке отсутствует параметр url= со ссылкой подписки".to_string()
            })?;
            let parsed = validate_http_url(&extracted)?;
            let suggested_name = query_name.or_else(|| extract_fragment_name(&parsed));
            return Ok(ResolvedSubscriptionInput {
                fetch_url: extracted,
                suggested_name,
                from_incy_crypt: false,
            });
        }
    }

    // Prefix-based plain deeplinks: `<scheme>://add/<url>` or `<scheme>://import/<url>`
    for prefix in [
        "happ://add/",
        "happ://import/",
        "v2raytun://import/",
        "v2raytun://add/",
        "hiddify://import/",
        "incy://add/",
        "incy://import/",
        "ambi://add/",
        "ambi://import/",
        "ambi://sub/",
    ] {
        if low.starts_with(prefix) {
            let mut rest = trimmed[prefix.len()..].trim().to_string();
            let rest_low = rest.to_ascii_lowercase();
            if !rest_low.starts_with("http://") && !rest_low.starts_with("https://") {
                if let Some(decoded) = percent_decode_raw(&rest) {
                    rest = decoded.trim().to_string();
                }
            }
            let parsed = validate_http_url(&rest)?;
            let suggested_name = extract_fragment_name(&parsed);
            return Ok(ResolvedSubscriptionInput {
                fetch_url: rest,
                suggested_name,
                from_incy_crypt: false,
            });
        }
    }

    // Legacy `hiddify://import` without trailing slash or `?`
    if low.starts_with("hiddify://import") {
        let deeplink = url::Url::parse(trimmed)
            .map_err(|_| "Не удалось разобрать диплинк подписки".to_string())?;
        let mut inner_url: Option<String> = None;
        let mut query_name: Option<String> = None;
        for (k, v) in deeplink.query_pairs() {
            if k.eq_ignore_ascii_case("url") && inner_url.is_none() {
                let candidate = v.trim().to_string();
                if !candidate.is_empty() {
                    inner_url = Some(candidate);
                }
            } else if k.eq_ignore_ascii_case("name") && query_name.is_none() {
                query_name = clean_title_candidate(&v, 80);
            }
        }
        let extracted = inner_url.ok_or_else(|| {
            "В диплинке отсутствует параметр url= со ссылкой подписки".to_string()
        })?;
        let parsed = validate_http_url(&extracted)?;
        let suggested_name = query_name.or_else(|| extract_fragment_name(&parsed));
        return Ok(ResolvedSubscriptionInput {
            fetch_url: extracted,
            suggested_name,
            from_incy_crypt: false,
        });
    }

    let parsed = validate_http_url(trimmed)?;
    let suggested_name = extract_fragment_name(&parsed);
    Ok(ResolvedSubscriptionInput {
        fetch_url: trimmed.to_string(),
        suggested_name,
        from_incy_crypt: false,
    })
}

/// Parses standard `Subscription-Userinfo` header:
/// `upload=123; download=456; total=53687091200; expire=1799000000`
pub fn parse_subscription_userinfo(raw: &str, now_secs: u64) -> Option<SubscriptionQuota> {
    let mut upload_bytes = 0u64;
    let mut download_bytes = 0u64;
    let mut total_bytes = 0u64;
    let mut expire_at: Option<u64> = None;
    let mut saw_any = false;

    for part in raw.split([';', ',']) {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val_str = v.trim();
        let parsed = val_str.parse::<u64>().ok().or_else(|| {
            val_str
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n >= 0.0)
                .map(|n| n as u64)
        });
        let Some(num) = parsed else {
            continue;
        };
        match key.as_str() {
            "upload" => {
                upload_bytes = num;
                saw_any = true;
            }
            "download" => {
                download_bytes = num;
                saw_any = true;
            }
            "total" => {
                total_bytes = num;
                saw_any = true;
            }
            "expire" => {
                if num > 0 {
                    expire_at = Some(num);
                }
                saw_any = true;
            }
            _ => {}
        }
    }

    if saw_any {
        Some(SubscriptionQuota {
            upload_bytes,
            download_bytes,
            total_bytes,
            expire_at,
            fetched_at: now_secs,
        })
    } else {
        None
    }
}

/// Applies fetched `Subscription-Userinfo` and auto-classifies `Reserve` priority
/// unless the user already locked priority manually.
/// Mixed subscriptions containing normal non-Bypass nodes (e.g. EU/AI + 1 metered Bypass server)
/// stay `Primary` unless the total quota is tiny (`<= 10 GiB`). Dedicated Bypass-only or
/// metadata-only metered subscriptions (`<= 200 GiB`) auto-default to `Reserve`.
pub fn apply_fetched_userinfo(sub: &mut SubscriptionEntry, quota: Option<SubscriptionQuota>) {
    if quota.is_some() {
        sub.userinfo = quota;
    }
    if !sub.priority_manual {
        if let Some(ref q) = sub.userinfo {
            if q.total_bytes == 0 {
                sub.priority = SubscriptionPriority::Primary;
                return;
            }
            let threshold = if !sub.raw_content.trim().is_empty() {
                let has_normal_nodes = parse_subscription_text(&sub.raw_content)
                    .map(|nodes| {
                        nodes.iter().any(|n| {
                            !matches!(
                                n.role,
                                crate::models::NodeRole::Direct | crate::models::NodeRole::Bypass
                            )
                        })
                    })
                    .unwrap_or(false);
                if has_normal_nodes {
                    TINY_TRIAL_RESERVE_LIMIT_BYTES
                } else {
                    RESERVE_AUTO_LIMIT_BYTES
                }
            } else {
                RESERVE_AUTO_LIMIT_BYTES
            };

            if q.total_bytes <= threshold {
                sub.priority = SubscriptionPriority::Reserve;
            } else {
                sub.priority = SubscriptionPriority::Primary;
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct SubscriptionFetchOptions<'a> {
    pub ua_profile: &'a str,
    pub custom_ua: &'a str,
    pub device_hwid: &'a str,
}

pub fn normalize_ua_profile(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "incy" => "incy".to_string(),
        "ambi" => "ambi".to_string(),
        "v2rayn" => "v2rayn".to_string(),
        "hiddify" => "hiddify".to_string(),
        "clash" => "clash".to_string(),
        "flclash" => "flclash".to_string(),
        "custom" => "custom".to_string(),
        _ => "happ".to_string(),
    }
}

pub fn sanitize_header_str(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0') && !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn resolve_user_agent(ua_profile: &str, custom_ua: &str) -> Result<String, String> {
    match ua_profile.trim().to_ascii_lowercase().as_str() {
        "incy" => {
            #[cfg(target_os = "android")]
            {
                Ok("INCY/3.3.6/android".to_string())
            }
            #[cfg(not(target_os = "android"))]
            {
                Ok("INCY/3.3.6/windows".to_string())
            }
        }
        "ambi" => Ok("Ambi/1.0.3".to_string()),
        "v2rayn" => Ok("v2rayN/7.11".to_string()),
        "hiddify" => Ok("HiddifyNext/2.5.7".to_string()),
        "clash" => Ok("clash.meta/1.18.0".to_string()),
        "flclash" => Ok("FlClash/0.8.80".to_string()),
        "custom" => {
            let cleaned = sanitize_header_str(custom_ua);
            if cleaned.is_empty() {
                Err("Для выбранного профиля «Свой User-Agent» укажите строку User-Agent".to_string())
            } else {
                Ok(cleaned)
            }
        }
        _ => Ok("Happ/4.8.11".to_string()),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resolves unpoisoned IPv4 `A` records via public DoH (`dns.google` / `1.1.1.1`)
/// to bypass ISP DNS sinkholes and broken IPv6 blackholes on direct subscription fetches.
async fn resolve_ipv4_via_doh(host: &str) -> Vec<std::net::Ipv4Addr> {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(4))
        .build()
    else {
        return Vec::new();
    };

    let endpoints = [
        format!("https://dns.google/resolve?name={host}&type=A"),
        format!("https://1.1.1.1/dns-query?name={host}&type=A"),
    ];

    for ep in endpoints {
        let Ok(resp) = client
            .get(&ep)
            .header("Accept", "application/dns-json")
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(val) = resp.json::<serde_json::Value>().await else {
            continue;
        };
        let Some(answers) = val.get("Answer").and_then(|v| v.as_array()) else {
            continue;
        };
        let mut ips = Vec::new();
        for ans in answers {
            if ans.get("type").and_then(|v| v.as_u64()) != Some(1) {
                continue;
            }
            if let Some(data) = ans.get("data").and_then(|v| v.as_str()) {
                if let Ok(ip) = data.trim().parse::<std::net::Ipv4Addr>() {
                    if !ip.is_unspecified() && !ip.is_loopback() && !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
        }
        if !ips.is_empty() {
            return ips;
        }
    }
    Vec::new()
}

/// Fetches a subscription URL directly first; if blocked/unreachable (e.g., ISP DNS poisoning
/// or TSPU block on subscription domain), retries with DoH IPv4 override and then via active
/// local mixed proxy `socks5h://127.0.0.1:<mixed_port>`.
/// Never logs the subscription URL or keys.
pub async fn fetch_subscription_with_fallback(
    sub_url: &str,
    active_mixed_port: Option<u16>,
    opts: SubscriptionFetchOptions<'_>,
) -> Result<FetchedSubscription, String> {
    let parsed_url = validate_http_url(sub_url)?;
    let user_agent = resolve_user_agent(opts.ua_profile, opts.custom_ua)?;

    // Attempt 1: Direct (no proxy)
    let direct_err = match fetch_once(
        sub_url.trim(),
        None,
        12,
        &user_agent,
        opts.device_hwid,
        None,
    )
    .await
    {
        Ok((body, count, userinfo, profile_title, update_interval_hours)) => {
            return Ok(FetchedSubscription {
                raw_content: body,
                node_count: count,
                via: "direct".to_string(),
                updated_at: unix_now(),
                userinfo,
                profile_title,
                update_interval_hours,
            });
        }
        Err(e) => e,
    };

    // If INCY profile got an unusable/rejected response directly (not HWID limit), retry once with Happ UA
    if opts.ua_profile.eq_ignore_ascii_case("incy") && !direct_err.contains("Превышен лимит") {
        if let Ok((body, count, userinfo, profile_title, update_interval_hours)) =
            fetch_once(sub_url.trim(), None, 12, "Happ/4.8.11", opts.device_hwid, None).await
        {
            return Ok(FetchedSubscription {
                raw_content: body,
                node_count: count,
                via: "direct (UA fallback)".to_string(),
                updated_at: unix_now(),
                userinfo,
                profile_title,
                update_interval_hours,
            });
        }
    }

    // If the subscription server responded and explicitly rejected the client/HWID,
    // retrying via DoH or local proxy will only produce the exact same rejection.
    if is_server_rejection_error(&direct_err) {
        return Err(format_subscription_error_short(&direct_err));
    }

    // Attempt 1b: Bypass ISP DNS poisoning & IPv6 blackholes via DoH IPv4 override
    if let Some(host) = parsed_url.host_str() {
        if host.parse::<std::net::IpAddr>().is_err() {
            let ips = resolve_ipv4_via_doh(host).await;
            if !ips.is_empty() {
                let port = parsed_url.port_or_known_default().unwrap_or(443);
                let addrs: Vec<std::net::SocketAddr> = ips
                    .into_iter()
                    .map(|ip| std::net::SocketAddr::new(std::net::IpAddr::V4(ip), port))
                    .collect();
                if let Ok((body, count, userinfo, profile_title, update_interval_hours)) =
                    fetch_once(
                        sub_url.trim(),
                        None,
                        10,
                        &user_agent,
                        opts.device_hwid,
                        Some((host, &addrs)),
                    )
                    .await
                {
                    return Ok(FetchedSubscription {
                        raw_content: body,
                        node_count: count,
                        via: "direct (DoH IPv4)".to_string(),
                        updated_at: unix_now(),
                        userinfo,
                        profile_title,
                        update_interval_hours,
                    });
                }
                if opts.ua_profile.eq_ignore_ascii_case("incy") {
                    if let Ok((body, count, userinfo, profile_title, update_interval_hours)) =
                        fetch_once(
                            sub_url.trim(),
                            None,
                            10,
                            "Happ/4.8.11",
                            opts.device_hwid,
                            Some((host, &addrs)),
                        )
                        .await
                    {
                        return Ok(FetchedSubscription {
                            raw_content: body,
                            node_count: count,
                            via: "direct (DoH IPv4 + UA fallback)".to_string(),
                            updated_at: unix_now(),
                            userinfo,
                            profile_title,
                            update_interval_hours,
                        });
                    }
                }
            }
        }
    }

    // Attempt 2: Fallback via active local mixed proxy
    if let Some(mixed_port) = active_mixed_port {
        match fetch_once(
            sub_url.trim(),
            Some(mixed_port),
            12,
            &user_agent,
            opts.device_hwid,
            None,
        )
        .await
        {
            Ok((body, count, userinfo, profile_title, update_interval_hours)) => {
                return Ok(FetchedSubscription {
                    raw_content: body,
                    node_count: count,
                    via: format!("proxy-fallback (127.0.0.1:{mixed_port})"),
                    updated_at: unix_now(),
                    userinfo,
                    profile_title,
                    update_interval_hours,
                });
            }
            Err(proxy_err) => {
                let d_clean = format_subscription_error_short(&direct_err);
                let p_clean = format_subscription_error_short(&proxy_err);
                if p_clean == d_clean || is_server_rejection_error(&p_clean) {
                    return Err(p_clean);
                }
                return Err(format!(
                    "Не удалось обновить: {d_clean} (через прокси: {p_clean})"
                ));
            }
        }
    }

    Err(format!(
        "Не удалось загрузить: {}",
        format_subscription_error_short(&direct_err)
    ))
}

const ERR_HWID_LIMIT: &str = "Превышен лимит устройств (HWID). Смените HWID в настройках.";
const ERR_HWID_REJECTED: &str = "Сервер отклонил HWID. Смените HWID или User-Agent.";

pub fn is_server_rejection_error(err: &str) -> bool {
    err.contains("Превышен лимит")
        || err.contains("Сервер отклонил")
        || err.contains("отклонил клиент")
        || err.contains("x-hwid-max-devices-reached")
        || err.contains("Clash YAML")
        || err.contains("Clash/Mihomo")
        || err.contains("HTTP 401")
        || err.contains("HTTP 403")
        || err.contains("HTTP 404")
        || err.contains("HTTP 410")
}

pub fn format_subscription_error_short(raw: &str) -> String {
    let cleaned = crate::parser::strip_emojis_and_symbols(raw);
    let low = cleaned.to_lowercase();
    if low.contains("x-hwid-max-devices-reached")
        || low.contains("превышен лимит устройств")
        || low.contains("превышен лимит подключ")
    {
        return ERR_HWID_LIMIT.to_string();
    }
    if low.contains("x-hwid-not-supported") || low.contains("отклонил hwid") {
        return ERR_HWID_REJECTED.to_string();
    }
    let clipped: String = cleaned.chars().take(140).collect();
    if clipped.len() < cleaned.len() {
        format!("{}…", clipped.trim_end())
    } else {
        clipped
    }
}

fn header_utf8<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
}

async fn fetch_once(
    sub_url: &str,
    socks_port: Option<u16>,
    timeout_secs: u64,
    user_agent: &str,
    device_hwid: &str,
    override_addrs: Option<(&str, &[std::net::SocketAddr])>,
) -> Result<(String, usize, Option<SubscriptionQuota>, Option<String>, Option<u32>), String> {
    let mut headers = HeaderMap::new();
    let hwid_clean = sanitize_header_str(device_hwid);
    if !hwid_clean.is_empty() {
        if let Ok(v) = HeaderValue::from_str(&hwid_clean) {
            headers.insert(HeaderName::from_static("x-hwid"), v);
        }
    }
    #[cfg(target_os = "android")]
    {
        headers.insert(
            HeaderName::from_static("x-device-os"),
            HeaderValue::from_static("Android"),
        );
        headers.insert(
            HeaderName::from_static("x-ver-os"),
            HeaderValue::from_static("15"),
        );
        headers.insert(
            HeaderName::from_static("x-device-model"),
            HeaderValue::from_static("Android"),
        );
    }
    #[cfg(not(target_os = "android"))]
    {
        headers.insert(
            HeaderName::from_static("x-device-os"),
            HeaderValue::from_static("Windows"),
        );
        headers.insert(
            HeaderName::from_static("x-ver-os"),
            HeaderValue::from_static("11"),
        );
        headers.insert(
            HeaderName::from_static("x-device-model"),
            HeaderValue::from_static("PC"),
        );
    }

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .connect_timeout(Duration::from_secs(6))
        .user_agent(user_agent)
        .default_headers(headers);

    if let Some((host, addrs)) = override_addrs {
        builder = builder.resolve_to_addrs(host, addrs);
    }

    if let Some(port) = socks_port {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))
            .map_err(|e| format!("Ошибка конфигурации прокси: {e}"))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }

    let client = builder
        .build()
        .map_err(|e| format!("Ошибка HTTP-клиента: {e}"))?;

    let resp = client
        .get(sub_url)
        .send()
        .await
        .map_err(|e| sanitize_reqwest_err(&e))?;

    let userinfo = header_utf8(resp.headers(), "subscription-userinfo")
        .and_then(|raw| parse_subscription_userinfo(raw, unix_now()));

    let header_title = header_utf8(resp.headers(), "profile-title")
        .or_else(|| header_utf8(resp.headers(), "x-profile-title"))
        .and_then(decode_profile_title_value);

    let cd_title = header_utf8(resp.headers(), "content-disposition")
        .and_then(extract_filename_from_content_disposition);

    let header_update_interval =
        header_utf8(resp.headers(), "profile-update-interval").and_then(parse_profile_update_interval);

    let status = resp.status();
    let hwid_limit_reached = resp
        .headers()
        .get("x-hwid-max-devices-reached")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("true") || s.trim() == "1")
        .unwrap_or(false);
    let hwid_not_supported = resp
        .headers()
        .get("x-hwid-not-supported")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("true") || s.trim() == "1")
        .unwrap_or(false);

    if !status.is_success() {
        if hwid_limit_reached {
            return Err(ERR_HWID_LIMIT.to_string());
        }
        if hwid_not_supported {
            return Err(ERR_HWID_REJECTED.to_string());
        }
        return Err(format!("Ошибка сервера: HTTP {}", status.as_u16()));
    }

    let body = resp
        .text()
        .await
        .map_err(|e| format!("Ошибка чтения ответа: {}", sanitize_reqwest_err(&e)))?;

    let body_title = extract_profile_title_from_body(&body);
    let profile_title = header_title.or(body_title).or(cd_title);
    let update_interval_hours =
        header_update_interval.or_else(|| extract_update_interval_from_body(&body));

    let nodes = parse_subscription_text(&body).map_err(|parse_err| {
        if hwid_limit_reached {
            ERR_HWID_LIMIT.to_string()
        } else if hwid_not_supported {
            ERR_HWID_REJECTED.to_string()
        } else {
            format_subscription_error_short(&parse_err)
        }
    })?;
    Ok((
        body,
        nodes.len(),
        userinfo,
        profile_title,
        update_interval_hours,
    ))
}

fn sanitize_reqwest_err(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        "таймаут соединения".to_string()
    } else if err.is_connect() {
        "ошибка подключения к хосту".to_string()
    } else if err.is_redirect() {
        "ошибка редиректа".to_string()
    } else {
        "сетевая ошибка".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encrypt_incy_crypt1_deterministic(
        url: &str,
        name: Option<&str>,
        iv: [u8; 12],
    ) -> Result<String, String> {
        let mut obj = serde_json::Map::new();
        if let Some(n) = name.filter(|s| !s.is_empty()) {
            let clipped: String = n.chars().take(128).collect();
            obj.insert("n".to_string(), serde_json::Value::String(clipped));
        }
        obj.insert("url".to_string(), serde_json::Value::String(url.to_string()));
        obj.insert("v".to_string(), serde_json::json!(1));
        let plaintext =
            serde_json::to_vec(&serde_json::Value::Object(obj)).map_err(|e| format!("{e}"))?;

        let key = incy_crypto::derive_crypt1_key()?;
        let (ct, tag) = incy_crypto::aes_gcm_encrypt(&key, &iv, &plaintext)?;
        let mut wire = Vec::with_capacity(12 + ct.len() + 16);
        wire.extend_from_slice(&iv);
        wire.extend_from_slice(&ct);
        wire.extend_from_slice(&tag);
        Ok(format!("incy://crypt1/{}", URL_SAFE_NO_PAD.encode(wire)))
    }

    #[test]
    fn resolves_all_ua_presets_and_sanitizes_custom() {
        assert_eq!(resolve_user_agent("happ", "").unwrap(), "Happ/4.8.11");
        assert_eq!(resolve_user_agent("incy", "").unwrap(), "INCY/3.3.6/windows");
        assert_eq!(normalize_ua_profile("INCY"), "incy");
        assert_eq!(resolve_user_agent("v2rayn", "").unwrap(), "v2rayN/7.11");
        assert_eq!(resolve_user_agent("hiddify", "").unwrap(), "HiddifyNext/2.5.7");
        assert_eq!(resolve_user_agent("ambi", "").unwrap(), "Ambi/1.0.3");
        assert_eq!(resolve_user_agent("clash", "").unwrap(), "clash.meta/1.18.0");
        assert_eq!(resolve_user_agent("flclash", "").unwrap(), "FlClash/0.8.80");
        assert_eq!(normalize_ua_profile("Ambi"), "ambi");
        assert_eq!(normalize_ua_profile("Clash"), "clash");
        assert_eq!(
            resolve_user_agent("custom", "  v2rayTUN/3.1\r\nX-Injected: 1 ").unwrap(),
            "v2rayTUN/3.1X-Injected: 1"
        );
        assert!(resolve_user_agent("custom", "   \r\n  ").is_err());
    }

    #[test]
    fn incy_crypt1_matches_pinned_vector_and_roundtrips_with_name() {
        let pinned_vector = "incy://crypt1/AAECAwQFBgcICQoLNyIQL3rDwRZqnyoD8pGKSLXP6o8NdSXQVSSALNbbUyIr__tWGFUexdIfKvvmDnuDGbmBvuppfNef6aKNZUwOm4c-Sg";
        let (dec_url, dec_name) = decrypt_incy_crypt1(pinned_vector).expect("pinned vector decrypts");
        assert_eq!(dec_url, "https://sub.example.com/test-vector");
        assert_eq!(dec_name, None);

        let reencoded = encrypt_incy_crypt1_deterministic(
            "https://sub.example.com/test-vector",
            None,
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        )
        .expect("reencode");
        assert_eq!(reencoded, pinned_vector);

        let synthetic_link = encrypt_incy_crypt1_deterministic(
            "https://sub.example.invalid/api/v1/token",
            Some("Тестовый Провайдер"),
            [0x10; 12],
        )
        .expect("encrypt synthetic");
        let resolved = resolve_subscription_input(&synthetic_link).expect("resolve synthetic incy");
        assert_eq!(resolved.fetch_url, "https://sub.example.invalid/api/v1/token");
        assert_eq!(resolved.suggested_name.as_deref(), Some("Тестовый Провайдер"));
        assert!(resolved.from_incy_crypt);

        // Tampered ciphertext must fail authentication
        let mut tampered = synthetic_link.clone();
        tampered.pop();
        tampered.push(if synthetic_link.ends_with('A') { 'B' } else { 'A' });
        assert!(decrypt_incy_crypt1(&tampered).is_err());
    }

    #[test]
    fn resolves_plain_deeplinks_and_rejects_happ_crypt_with_clear_message() {
        let r1 = resolve_subscription_input("happ://add/https://sub.example.invalid/abc")
            .expect("happ://add");
        assert_eq!(r1.fetch_url, "https://sub.example.invalid/abc");
        assert!(!r1.from_incy_crypt);

        let r2 = resolve_subscription_input(
            "v2raytun://import/https%3A%2F%2Fsub.example.invalid%2Fsub%3Fk%3D1",
        )
        .expect("v2raytun://import");
        assert_eq!(r2.fetch_url, "https://sub.example.invalid/sub?k=1");

        let r3 = resolve_subscription_input(
            "sing-box://import-remote-profile?url=https%3A%2F%2Fsub.example.invalid%2Fsb&name=%D0%9C%D0%BE%D0%B9%20VPN",
        )
        .expect("sing-box://import-remote-profile");
        assert_eq!(r3.fetch_url, "https://sub.example.invalid/sb");
        assert_eq!(r3.suggested_name.as_deref(), Some("Мой VPN"));

        let err3 = resolve_subscription_input("happ://crypt3/abcdef123456").unwrap_err();
        assert!(err3.contains("happ://crypt*"));
        let err5 = resolve_subscription_input("happ://crypt5/abcdef123456").unwrap_err();
        assert!(err5.contains("универсальную ссылку"));
    }

    #[test]
    fn extracts_auto_subscription_title_in_priority_order() {
        let b64_title = format!("base64:{}", STANDARD.encode("Облако VPN"));
        assert_eq!(
            decode_profile_title_value(&b64_title).as_deref(),
            Some("Облако VPN")
        );
        assert_eq!(
            decode_profile_title_value("%D0%9F%D1%80%D0%B8%D0%B2%D0%B5%D1%82+1").as_deref(),
            Some("Привет+1")
        );

        let raw_body = "#profile-title: base64:0J/RgNC+0LLQtdGA0LrQsA==\nvless://11111111-1111-4111-8111-111111111111@de.example.invalid:443#DE\n";
        assert_eq!(
            extract_profile_title_from_body(raw_body).as_deref(),
            Some("Проверка")
        );

        let b64_body = STANDARD.encode("# profile-title: Мой Сервис\nvless://11111111-1111-4111-8111-111111111111@de.example.invalid:443#DE\n");
        assert_eq!(
            extract_profile_title_from_body(&b64_body).as_deref(),
            Some("Мой Сервис")
        );

        assert_eq!(
            extract_filename_from_content_disposition(
                "attachment; filename=\"fallback.txt\"; filename*=UTF-8''%D0%9F%D0%BE%D0%B4%D0%BF%D0%B8%D1%81%D0%BA%D0%B0.json"
            )
            .as_deref(),
            Some("Подписка")
        );
        assert_eq!(
            clean_host_fallback("https://www.sub.example.invalid/path/token?a=1"),
            "sub.example.invalid"
        );
    }

    #[test]
    fn parses_subscription_userinfo_and_auto_marks_reserve() {
        let quota = parse_subscription_userinfo(
            "upload=1073741824; download=2147483648; total=53687091200; expire=1799000000",
            1700000000,
        )
        .expect("userinfo should parse");
        assert_eq!(quota.upload_bytes, 1_073_741_824);
        assert_eq!(quota.download_bytes, 2_147_483_648);
        assert_eq!(quota.total_bytes, 53_687_091_200); // 50 GiB
        assert_eq!(quota.used_bytes(), 3_221_225_472);
        assert_eq!(quota.remaining_bytes(), 50_465_865_728);
        assert_eq!(quota.expire_at, Some(1_799_000_000));

        let mut sub = SubscriptionEntry {
            id: "s1".into(),
            name: "ashley.vpn".into(),
            source_type: "url".into(),
            url: None,
            raw_content: String::new(),
            node_count: 0,
            updated_at: None,
            last_via: "direct".into(),
            last_error: None,
            ua_profile: "happ".into(),
            custom_ua: String::new(),
            priority: SubscriptionPriority::Primary,
            priority_manual: false,
            userinfo: None,
            update_interval_hours: None,
        };
        apply_fetched_userinfo(&mut sub, Some(quota.clone()));
        assert_eq!(sub.priority, SubscriptionPriority::Reserve);

        // Manual override must be respected across future updates
        sub.priority = SubscriptionPriority::Primary;
        sub.priority_manual = true;
        apply_fetched_userinfo(&mut sub, Some(quota));
        assert_eq!(sub.priority, SubscriptionPriority::Primary);
    }

    #[test]
    fn parses_and_clamps_profile_update_interval() {
        assert_eq!(parse_profile_update_interval("12"), Some(12));
        assert_eq!(parse_profile_update_interval(" 24h "), Some(24));
        assert_eq!(parse_profile_update_interval("6H"), Some(6));
        assert_eq!(parse_profile_update_interval("500"), Some(168));
        assert_eq!(parse_profile_update_interval("0"), None);
        assert_eq!(parse_profile_update_interval("-4"), None);
        assert_eq!(parse_profile_update_interval("abc"), None);

        let body = "#profile-update-interval: 6\nvless://11111111-1111-4111-8111-111111111111@de.example.invalid:443#DE\n";
        assert_eq!(extract_update_interval_from_body(body), Some(6));
    }

    #[test]
    fn auto_update_due_skips_reserve_and_respects_provider_interval() {
        let now = 2_000_000_000u64;
        let mut sub = SubscriptionEntry {
            id: "s-auto".into(),
            name: "Main".into(),
            source_type: "url".into(),
            url: Some("https://example.invalid/sub".into()),
            raw_content: String::new(),
            node_count: 1,
            updated_at: Some(now - 7 * 3600),
            last_via: "direct".into(),
            last_error: None,
            ua_profile: "happ".into(),
            custom_ua: String::new(),
            priority: SubscriptionPriority::Primary,
            priority_manual: false,
            userinfo: None,
            update_interval_hours: Some(6),
        };
        assert!(is_subscription_due_for_auto_update(&sub, 24, now));

        sub.updated_at = Some(now - 5 * 3600);
        assert!(!is_subscription_due_for_auto_update(&sub, 24, now));

        sub.priority = SubscriptionPriority::Reserve;
        sub.updated_at = Some(now - 200 * 3600);
        assert!(!is_subscription_due_for_auto_update(&sub, 24, now));
    }

    #[test]
    fn resolves_ambi_deeplinks() {
        let r1 = resolve_subscription_input("ambi://add/https://sub.example.invalid/one")
            .expect("ambi://add");
        assert_eq!(r1.fetch_url, "https://sub.example.invalid/one");
        let r2 = resolve_subscription_input(
            "ambi://import?url=https%3A%2F%2Fsub.example.invalid%2Ftwo&name=AmbiSub",
        )
        .expect("ambi://import?url=...");
        assert_eq!(r2.fetch_url, "https://sub.example.invalid/two");
        assert_eq!(r2.suggested_name.as_deref(), Some("AmbiSub"));
    }

    #[test]
    fn formats_verbose_legacy_hwid_error_cleanly_without_emoji() {
        let legacy = "Не удалось скачать ни напрямую (Превышен лимит устройств по HWID (x-hwid-max-devices-reached). Сервер подписки отклонил клиент («📱 Превышен лимит подключённых устройств»). Попробуйте сменить профиль User-Agent или HWID.), ни через прокси (Превышен лимит устройств по HWID (x-hwid-max-devices-reached).)";
        let short = format_subscription_error_short(legacy);
        assert_eq!(
            short,
            "Превышен лимит устройств (HWID). Смените HWID в настройках."
        );
        assert!(is_server_rejection_error(&short));
        assert!(!short.contains('📱'));
    }
}
