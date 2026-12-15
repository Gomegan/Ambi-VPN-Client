use crate::http_safe::{
    build_local_socks_proxy, read_response_text_bounded, safe_redirect_policy,
    sanitize_reqwest_error, validate_outbound_http_url,
};
use crate::models::LocalProxyAuth;
#[cfg(windows)]
use crate::paths::Paths;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

pub const GITHUB_OWNER: &str = "Gomegan";
pub const GITHUB_REPO: &str = "Ambi-VPN-Client";
pub const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/Gomegan/Ambi-VPN-Client/releases/latest";
pub const GITHUB_LATEST_RELEASE_WEB: &str =
    "https://github.com/Gomegan/Ambi-VPN-Client/releases/latest";

/// Optional build-time pinned Ed25519 public key (64 hex chars = 32 bytes).
/// When baked in at build time (`AMBI_UPDATE_PUBKEY_HEX`), the updater strictly requires a valid
/// `SHA256SUMS.txt.sig` Ed25519 signature over `SHA256SUMS.txt` (fail-closed).
pub const UPDATE_SIGNING_PUBLIC_KEY_HEX: Option<&str> = option_env!("AMBI_UPDATE_PUBKEY_HEX");

const ALLOWED_DOWNLOAD_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

const ALLOWED_METADATA_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

const MAX_METADATA_BYTES: usize = 2 * 1024 * 1024; // 2 MiB max for release JSON / HTML / sums
const MAX_ASSET_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB max for installer / zip / apk

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseAssetKind {
    WindowsSetup,
    WindowsPortable,
    AndroidApk,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub release_url: String,
    pub notes: String,
    pub asset_name: String,
    pub download_url: String,
    pub asset_size: u64,
    pub expected_sha256: Option<String>,
    pub kind: ReleaseAssetKind,
}

#[derive(Debug, Deserialize)]
pub struct GitHubReleaseDto {
    pub tag_name: String,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub assets: Vec<GitHubAssetDto>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GitHubAssetDto {
    pub name: String,
    pub browser_download_url: String,
    #[serde(default)]
    pub size: u64,
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?.trim();
    if core.is_empty() {
        return None;
    }
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_prerelease_tag(tag: &str) -> bool {
    tag.trim().trim_start_matches(['v', 'V']).contains('-')
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// Validates that `asset_name` is a single safe filename without traversal, slashes, or control chars.
pub fn is_safe_asset_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 160 {
        return false;
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains(':')
        || trimmed.starts_with('.')
    {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub fn is_allowed_download_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    if let Some(port) = parsed.port() {
        if port != 443 {
            return false;
        }
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_low = host.to_ascii_lowercase();
    if !ALLOWED_DOWNLOAD_HOSTS
        .iter()
        .any(|allowed| host_low == *allowed)
    {
        return false;
    }
    if host_low == "github.com" {
        let expected_prefix = format!(
            "/{}/{}/releases/download/",
            GITHUB_OWNER.to_ascii_lowercase(),
            GITHUB_REPO.to_ascii_lowercase()
        );
        if !parsed.path().to_ascii_lowercase().starts_with(&expected_prefix) {
            return false;
        }
    }
    true
}

pub fn is_allowed_release_web_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    if parsed.port().is_some_and(|p| p != 443) {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if !host.eq_ignore_ascii_case("github.com") {
        return false;
    }
    let expected_prefix = format!(
        "/{}/{}/releases",
        GITHUB_OWNER.to_ascii_lowercase(),
        GITHUB_REPO.to_ascii_lowercase()
    );
    parsed.path().to_ascii_lowercase().starts_with(&expected_prefix)
}

fn hex_decode(raw: &str) -> Result<Vec<u8>, String> {
    let cleaned = raw.trim();
    if !cleaned.len().is_multiple_of(2) {
        return Err("Некорректная длина hex-строки".to_string());
    }
    let bytes = cleaned.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "Некорректный hex".to_string())?;
        let b = u8::from_str_radix(s, 16).map_err(|_| "Некорректный hex".to_string())?;
        out.push(b);
    }
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Generates a fresh Ed25519 release signing keypair `(secret_hex_64, public_hex_64)`.
pub fn generate_ed25519_keypair_hex() -> (String, String) {
    let mut rng = rand::rngs::OsRng;
    let signing = SigningKey::generate(&mut rng);
    let verifying = signing.verifying_key();
    (
        hex_encode(&signing.to_bytes()),
        hex_encode(&verifying.to_bytes()),
    )
}

/// Signs `message` (e.g. `SHA256SUMS.txt` bytes) with a 32-byte hex Ed25519 secret key,
/// returning a canonical signature string `ambi-ed25519:<128 hex chars>`.
pub fn sign_ed25519_bytes(message: &[u8], secret_hex: &str) -> Result<String, String> {
    let key_bytes = hex_decode(secret_hex.trim())?;
    let arr: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| "Секретный ключ Ed25519 должен быть длиной 32 байта (64 hex-символа)".to_string())?;
    let signing = SigningKey::from_bytes(&arr);
    let sig = signing.sign(message);
    Ok(format!("ambi-ed25519:{}", hex_encode(&sig.to_bytes())))
}

/// Verifies `sig_text` against `message` and a 32-byte hex Ed25519 public key.
pub fn verify_ed25519_signature(
    message: &[u8],
    sig_text: &str,
    pubkey_hex: &str,
) -> Result<(), String> {
    let pk_bytes = hex_decode(pubkey_hex.trim())?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| "Некорректная длина публичного ключа Ed25519".to_string())?;
    let verifying = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|_| "Некорректный публичный ключ Ed25519".to_string())?;

    let first_line = sig_text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| "Пустой файл подписи SHA256SUMS.txt.sig".to_string())?;
    let sig_hex = first_line
        .strip_prefix("ambi-ed25519:")
        .unwrap_or(first_line)
        .trim();
    let sig_bytes = hex_decode(sig_hex)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Некорректная длина подписи Ed25519".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    verifying
        .verify(message, &sig)
        .map_err(|_| "Цифровая подпись релиза Ed25519 не прошла проверку".to_string())
}

pub fn parse_sha256sums(text: &str, filename: &str) -> Option<String> {
    let target_name = Path::new(filename)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(filename)
        .trim();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let hash = parts.next()?.trim();
        let rest = parts.next()?.trim().trim_start_matches('*').trim();
        let rest_file = Path::new(rest)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(rest);
        if hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
            && rest_file.eq_ignore_ascii_case(target_name)
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn select_release_asset(
    assets: &[GitHubAssetDto],
    kind: ReleaseAssetKind,
) -> Option<&GitHubAssetDto> {
    assets.iter().find(|asset| {
        if !is_safe_asset_name(&asset.name) {
            return false;
        }
        let low = asset.name.trim().to_ascii_lowercase();
        match kind {
            ReleaseAssetKind::WindowsSetup => {
                low.starts_with("ambi-") && low.ends_with("-win64-setup.exe")
            }
            ReleaseAssetKind::WindowsPortable => {
                low.starts_with("ambi-") && low.ends_with("-win64-portable.zip")
            }
            ReleaseAssetKind::AndroidApk => {
                low.starts_with("ambi-") && low.ends_with(".apk")
            }
        }
    })
}

fn build_http_client(
    current_version: &str,
    timeout: Duration,
    socks_proxy: Option<&LocalProxyAuth>,
    allowed_hosts: &'static [&'static str],
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(8))
        .redirect(safe_redirect_policy(8, false, Some(allowed_hosts)))
        .user_agent(format!("Ambi/{current_version}"));
    if let Some(auth) = socks_proxy {
        builder = builder.proxy(build_local_socks_proxy(auth)?);
    } else {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|_| "Не удалось создать HTTP-клиент".to_string())
}

fn proxy_attempt_order(active_proxy: Option<&LocalProxyAuth>) -> Vec<Option<&LocalProxyAuth>> {
    match active_proxy.filter(|p| p.port > 0 && !p.username.is_empty() && !p.password.is_empty()) {
        Some(auth) => vec![Some(auth), None],
        None => vec![None],
    }
}

async fn get_text_with_fallback(
    url: &str,
    current_version: &str,
    active_proxy: Option<&LocalProxyAuth>,
    accept_header: Option<&str>,
) -> Result<String, String> {
    let mut last_err = String::new();
    for proxy_auth in proxy_attempt_order(active_proxy) {
        let Ok(client) = build_http_client(
            current_version,
            Duration::from_secs(10),
            proxy_auth,
            ALLOWED_METADATA_HOSTS,
        ) else {
            continue;
        };
        let mut req = client.get(url);
        if let Some(acc) = accept_header {
            req = req.header("Accept", acc);
        }
        match req.send().await {
            Ok(resp) => {
                if resp.status().is_success() {
                    return read_response_text_bounded(resp, MAX_METADATA_BYTES).await;
                }
                last_err = format!("HTTP {}", resp.status().as_u16());
            }
            Err(e) => {
                last_err = sanitize_reqwest_error(&e);
            }
        }
    }
    Err(if last_err.is_empty() {
        "Не удалось подключиться к GitHub Releases".to_string()
    } else {
        last_err
    })
}

async fn resolve_final_url_with_fallback(
    url: &str,
    current_version: &str,
    active_proxy: Option<&LocalProxyAuth>,
) -> Result<String, String> {
    let mut last_err = String::new();
    for proxy_auth in proxy_attempt_order(active_proxy) {
        let Ok(client) = build_http_client(
            current_version,
            Duration::from_secs(10),
            proxy_auth,
            &["github.com"],
        ) else {
            continue;
        };
        match client.get(url).header("Accept", "text/html").send().await {
            Ok(resp) => {
                if resp.status().is_success() {
                    let final_url = resp.url().as_str().to_string();
                    if is_allowed_release_web_url(&final_url) {
                        return Ok(final_url);
                    }
                    last_err = "Недопустимый адрес страницы релиза".to_string();
                } else {
                    last_err = format!("HTTP {}", resp.status().as_u16());
                }
            }
            Err(e) => {
                last_err = sanitize_reqwest_error(&e);
            }
        }
    }
    Err(if last_err.is_empty() {
        "Не удалось подключиться к GitHub".to_string()
    } else {
        last_err
    })
}

pub fn extract_release_tag_from_web_url(final_url: &str) -> Option<String> {
    let marker = "/releases/tag/";
    let pos = final_url.find(marker)?;
    let raw = &final_url[pos + marker.len()..];
    let tag = raw
        .split(['?', '#', '/'])
        .next()
        .unwrap_or("")
        .trim();
    if tag.is_empty()
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        None
    } else {
        Some(tag.to_string())
    }
}

pub fn parse_expanded_assets_html(html: &str, tag: &str) -> Vec<GitHubAssetDto> {
    let needle = format!("/{GITHUB_OWNER}/{GITHUB_REPO}/releases/download/{tag}/");
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut rest = html;

    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        let Some(end) = after.find(['"', '\'', '<', ' ', '?']) else {
            break;
        };
        let filename = after[..end].trim();
        if is_safe_asset_name(filename) && seen.insert(filename.to_string()) {
            out.push(GitHubAssetDto {
                name: filename.to_string(),
                browser_download_url: format!("https://github.com{needle}{filename}"),
                size: 0,
            });
        }
        rest = &after[end..];
    }
    out
}

async fn fetch_verified_sha256_for_asset(
    assets: &[GitHubAssetDto],
    asset_name: &str,
    current_version: &str,
    active_proxy: Option<&LocalProxyAuth>,
) -> Result<String, String> {
    let sums_asset = assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        .ok_or_else(|| {
            "В релизе отсутствует файл контрольных сумм SHA256SUMS.txt — установка отклонена"
                .to_string()
        })?;
    if !is_allowed_download_url(&sums_asset.browser_download_url) {
        return Err("URL файла SHA256SUMS.txt не прошёл проверку безопасности".to_string());
    }
    let sums_txt = get_text_with_fallback(
        &sums_asset.browser_download_url,
        current_version,
        active_proxy,
        None,
    )
    .await
    .map_err(|_| "Не удалось загрузить SHA256SUMS.txt для проверки обновления".to_string())?;

    if let Some(pubkey_hex) = UPDATE_SIGNING_PUBLIC_KEY_HEX.filter(|k| !k.trim().is_empty()) {
        let sig_asset = assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt.sig"))
            .ok_or_else(|| {
                "В релизе отсутствует цифровая подпись SHA256SUMS.txt.sig — установка отклонена"
                    .to_string()
            })?;
        if !is_allowed_download_url(&sig_asset.browser_download_url) {
            return Err("URL файла подписи не прошёл проверку безопасности".to_string());
        }
        let sig_txt = get_text_with_fallback(
            &sig_asset.browser_download_url,
            current_version,
            active_proxy,
            None,
        )
        .await
        .map_err(|_| "Не удалось загрузить цифровую подпись обновления".to_string())?;
        verify_ed25519_signature(sums_txt.as_bytes(), &sig_txt, pubkey_hex)?;
    }

    parse_sha256sums(&sums_txt, asset_name).ok_or_else(|| {
        format!("В SHA256SUMS.txt не найдена контрольная сумма для файла {asset_name}")
    })
}

async fn check_for_update_via_web(
    current_version: &str,
    kind: ReleaseAssetKind,
    active_proxy: Option<&LocalProxyAuth>,
) -> Result<Option<UpdateInfo>, String> {
    let final_url =
        resolve_final_url_with_fallback(GITHUB_LATEST_RELEASE_WEB, current_version, active_proxy)
            .await?;

    let Some(tag) = extract_release_tag_from_web_url(&final_url) else {
        return Ok(None);
    };
    if is_prerelease_tag(&tag) {
        return Ok(None);
    }

    let latest_clean = tag.trim().trim_start_matches(['v', 'V']).to_string();
    if !is_newer_version(current_version, &latest_clean) {
        return Ok(None);
    }

    let expanded_url =
        format!("https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases/expanded_assets/{tag}");
    let html = get_text_with_fallback(
        &expanded_url,
        current_version,
        active_proxy,
        Some("text/html"),
    )
    .await?;
    let assets = parse_expanded_assets_html(&html, &tag);
    let Some(asset) = select_release_asset(&assets, kind) else {
        return Ok(None);
    };
    if !is_allowed_download_url(&asset.browser_download_url) {
        return Err("URL файла обновления не прошёл проверку домена GitHub".to_string());
    }

    let expected_sha256 =
        fetch_verified_sha256_for_asset(&assets, &asset.name, current_version, active_proxy)
            .await?;

    Ok(Some(UpdateInfo {
        current_version: current_version.trim().trim_start_matches(['v', 'V']).to_string(),
        latest_version: latest_clean,
        release_url: final_url,
        notes: String::new(),
        asset_name: asset.name.clone(),
        download_url: asset.browser_download_url.clone(),
        asset_size: asset.size,
        expected_sha256: Some(expected_sha256),
        kind,
    }))
}

pub async fn check_for_update(
    current_version: &str,
    kind: ReleaseAssetKind,
    active_proxy: Option<&LocalProxyAuth>,
) -> Result<Option<UpdateInfo>, String> {
    let body = match get_text_with_fallback(
        GITHUB_LATEST_RELEASE_API,
        current_version,
        active_proxy,
        Some("application/vnd.github+json"),
    )
    .await
    {
        Ok(b) => b,
        Err(api_err) => {
            if let Ok(web_res) =
                check_for_update_via_web(current_version, kind, active_proxy).await
            {
                return Ok(web_res);
            }
            if api_err.contains("HTTP 403") || api_err.contains("HTTP 429") {
                return Err(
                    "GitHub временно ограничил число запросов. Повторите проверку через пару минут."
                        .to_string(),
                );
            }
            return Err(api_err);
        }
    };

    let release: GitHubReleaseDto = serde_json::from_str(&body)
        .map_err(|_| "Получен некорректный ответ от сервиса обновлений".to_string())?;

    if release.draft || release.prerelease || is_prerelease_tag(&release.tag_name) {
        return Ok(None);
    }

    let latest_clean = release.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    if !is_newer_version(current_version, &latest_clean) {
        return Ok(None);
    }

    let Some(asset) = select_release_asset(&release.assets, kind) else {
        return Ok(None);
    };
    if !is_allowed_download_url(&asset.browser_download_url) {
        return Err("URL файла обновления не прошёл проверку домена GitHub".to_string());
    }

    let expected_sha256 = fetch_verified_sha256_for_asset(
        &release.assets,
        &asset.name,
        current_version,
        active_proxy,
    )
    .await?;

    let safe_release_url = if is_allowed_release_web_url(&release.html_url) {
        release.html_url
    } else {
        format!(
            "https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases/tag/{}",
            release.tag_name.trim()
        )
    };

    Ok(Some(UpdateInfo {
        current_version: current_version.trim().trim_start_matches(['v', 'V']).to_string(),
        latest_version: latest_clean,
        release_url: safe_release_url,
        notes: release.body.unwrap_or_default(),
        asset_name: asset.name.clone(),
        download_url: asset.browser_download_url.clone(),
        asset_size: asset.size,
        expected_sha256: Some(expected_sha256),
        kind,
    }))
}

async fn download_stream_once(
    url: &str,
    current_version: &str,
    tmp_path: &Path,
    expected_size: u64,
    socks_proxy: Option<&LocalProxyAuth>,
) -> Result<(String, u64), String> {
    let client = build_http_client(
        current_version,
        Duration::from_secs(180),
        socks_proxy,
        ALLOWED_DOWNLOAD_HOSTS,
    )?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| sanitize_reqwest_error(&e))?;
    if !resp.status().is_success() {
        return Err(format!("Сервер вернул HTTP {}", resp.status().as_u16()));
    }
    if let Some(cl) = resp.content_length() {
        if cl > MAX_ASSET_BYTES {
            return Err("Файл обновления превышает допустимый размер".to_string());
        }
    }

    if let Some(parent) = tmp_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|_| "Не удалось создать папку для загрузки обновления".to_string())?;
    }
    let mut file = fs::File::create(tmp_path)
        .map_err(|_| "Не удалось создать временный файл обновления".to_string())?;
    let mut hasher = Sha256::new();
    let mut total_written: u64 = 0;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| sanitize_reqwest_error(&e))?;
        total_written = total_written.saturating_add(bytes.len() as u64);
        if total_written > MAX_ASSET_BYTES {
            return Err("Загрузка остановлена: превышен допустимый размер файла".to_string());
        }
        hasher.update(&bytes);
        file.write_all(&bytes)
            .map_err(|_| "Ошибка записи файла обновления на диск".to_string())?;
    }
    file.flush()
        .map_err(|_| "Ошибка сохранения файла обновления на диск".to_string())?;

    if expected_size > 0 && total_written != expected_size {
        return Err("Размер загруженного файла обновления не совпал с ожидаемым".to_string());
    }

    let digest = hasher.finalize();
    Ok((hex_encode(&digest), total_written))
}

/// Computes lowercase SHA-256 hex digest of a file on disk.
pub fn compute_file_sha256_hex(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut f = fs::File::open(path)
        .map_err(|_| "Не удалось открыть файл обновления для проверки".to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|_| "Ошибка чтения файла обновления".to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

pub async fn updater_resolve_latest_url(
    url: &str,
    current_version: &str,
    active_proxy: Option<&LocalProxyAuth>,
) -> Result<String, String> {
    let parsed = Url::parse(url.trim()).map_err(|_| "Недопустимый URL обновления".to_string())?;
    validate_outbound_http_url(&parsed, false, Some(&["github.com"]))?;
    resolve_final_url_with_fallback(parsed.as_str(), current_version, active_proxy).await
}

pub async fn updater_fetch_text(
    url: &str,
    current_version: &str,
    active_proxy: Option<&LocalProxyAuth>,
    accept_header: Option<&str>,
) -> Result<String, String> {
    let parsed = Url::parse(url.trim()).map_err(|_| "Недопустимый URL обновления".to_string())?;
    validate_outbound_http_url(&parsed, false, Some(ALLOWED_METADATA_HOSTS))?;
    get_text_with_fallback(parsed.as_str(), current_version, active_proxy, accept_header).await
}

pub async fn updater_download_file(
    url: &str,
    current_version: &str,
    dest_path: &Path,
    active_proxy: Option<&LocalProxyAuth>,
) -> Result<String, String> {
    if !is_allowed_download_url(url) {
        return Err("Недопустимый URL загрузки обновления".to_string());
    }
    let mut last_err = None;
    let tmp_path = dest_path.with_extension("download.tmp");
    for proxy_auth in proxy_attempt_order(active_proxy) {
        let _ = fs::remove_file(&tmp_path);
        match download_stream_once(url, current_version, &tmp_path, 0, proxy_auth).await {
            Ok((sha, _)) => {
                let _ = fs::remove_file(dest_path);
                fs::rename(&tmp_path, dest_path).map_err(|_| {
                    let _ = fs::remove_file(&tmp_path);
                    "Не удалось сохранить загруженный файл обновления".to_string()
                })?;
                return Ok(sha);
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    let _ = fs::remove_file(&tmp_path);
    Err(last_err.unwrap_or_else(|| "Ошибка загрузки обновления".to_string()))
}

pub async fn download_update_asset(
    info: &UpdateInfo,
    dest_path: &Path,
    active_proxy: Option<&LocalProxyAuth>,
) -> Result<PathBuf, String> {
    if !is_safe_asset_name(&info.asset_name) {
        return Err("Недопустимое имя файла обновления".to_string());
    }
    if !is_allowed_download_url(&info.download_url) {
        return Err("Недопустимый URL загрузки обновления".to_string());
    }
    // Fail-closed: refuse to install any update without a valid 64-hex SHA-256 digest.
    let expected_sha256 = info
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| {
            "Отсутствует контрольная сумма SHA-256 обновления — установка заблокирована"
                .to_string()
        })?;

    let tmp_path = dest_path.with_extension("download.tmp");
    let _ = fs::remove_file(&tmp_path);

    let mut last_err = None;
    let mut actual_sha256_opt = None;
    for proxy_auth in proxy_attempt_order(active_proxy) {
        let _ = fs::remove_file(&tmp_path);
        match download_stream_once(
            &info.download_url,
            &info.current_version,
            &tmp_path,
            info.asset_size,
            proxy_auth,
        )
        .await
        {
            Ok((h, _)) => {
                actual_sha256_opt = Some(h);
                break;
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }

    let actual_sha256 = match actual_sha256_opt {
        Some(h) => h,
        None => {
            let _ = fs::remove_file(&tmp_path);
            return Err(last_err.unwrap_or_else(|| "Ошибка загрузки обновления".to_string()));
        }
    };

    if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
        let _ = fs::remove_file(&tmp_path);
        return Err(
            "Контрольная сумма файла обновления не совпала. Установка отменена из соображений безопасности."
                .to_string(),
        );
    }

    let _ = fs::remove_file(dest_path);
    fs::rename(&tmp_path, dest_path).map_err(|_| {
        let _ = fs::remove_file(&tmp_path);
        "Не удалось сохранить проверенный файл обновления".to_string()
    })?;
    Ok(dest_path.to_path_buf())
}

#[cfg(windows)]
fn escape_ps_single_quoted(s: &str) -> String {
    s.replace('\'', "''")
}

#[cfg(windows)]
pub fn launch_windows_update_and_prepare_exit(
    paths: &Paths,
    downloaded_file: &Path,
    expected_sha256: &str,
    kind: ReleaseAssetKind,
) -> Result<(), String> {
    use std::os::windows::process::CommandExt;

    let expected_norm = expected_sha256.trim().to_ascii_lowercase();
    if expected_norm.len() != 64 || !expected_norm.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Отсутствует проверенная контрольная сумма SHA-256 обновления".to_string());
    }

    let updates_dir = paths.runtime_dir.join("updates");
    fs::create_dir_all(&updates_dir)
        .map_err(|_| "Не удалось подготовить папку обновлений".to_string())?;
    crate::win_util::check_ancestors_and_self_no_reparse(&updates_dir)?;
    crate::win_util::check_ancestors_and_self_no_reparse(downloaded_file)?;

    // Re-verify SHA-256 right before spawning updater script (reduces TOCTOU window).
    let actual_now = compute_file_sha256_hex(downloaded_file)?;
    if !actual_now.eq_ignore_ascii_case(&expected_norm) {
        return Err("Файл обновления был изменён после проверки. Установка отменена.".to_string());
    }

    let _ = crate::runner::stop_active(paths);

    let exe_path = std::env::current_exe()
        .map_err(|_| "Не удалось определить путь к Ambi.exe".to_string())?;
    let exe_str = escape_ps_single_quoted(&exe_path.to_string_lossy());
    let file_str = escape_ps_single_quoted(&downloaded_file.to_string_lossy());
    let bin_root_str = escape_ps_single_quoted(&paths.bin_root.to_string_lossy());
    let updates_dir_str = escape_ps_single_quoted(&updates_dir.to_string_lossy());
    let expected_ps = escape_ps_single_quoted(&expected_norm);
    let pid = std::process::id();

    // Place update script inside user-private `runtime\updates` with random suffix instead of shared `%TEMP%`.
    let nonce = crate::singbox_gen::random_hex(8);
    let script_path = updates_dir.join(format!("ambi-update-{pid}-{nonce}.ps1"));
    let hash_guard = format!(
        "$actualHash = (Get-FileHash -LiteralPath '{file_str}' -Algorithm SHA256).Hash.ToLowerInvariant()\r\n\
         if ($actualHash -ne '{expected_ps}') {{\r\n\
           Remove-Item -LiteralPath $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue\r\n\
           exit 2\r\n\
         }}\r\n"
    );
    let script_body = match kind {
        ReleaseAssetKind::WindowsSetup => format!(
            "$ErrorActionPreference = 'SilentlyContinue'\r\n\
             for ($i = 0; $i -lt 40; $i++) {{\r\n\
               if (-not (Get-Process -Id {pid} -ErrorAction SilentlyContinue)) {{ break }}\r\n\
               Start-Sleep -Milliseconds 250\r\n\
             }}\r\n\
             {hash_guard}\
             Start-Process -FilePath '{file_str}' -ArgumentList '/S' -Verb RunAs -Wait\r\n\
             Start-Sleep -Seconds 1\r\n\
             if (Test-Path '{exe_str}') {{\r\n\
               Start-Process -FilePath '{exe_str}'\r\n\
             }} elseif (Test-Path (Join-Path '{bin_root_str}' 'Ambi.exe')) {{\r\n\
               Start-Process -FilePath (Join-Path '{bin_root_str}' 'Ambi.exe')\r\n\
             }}\r\n\
             Remove-Item -LiteralPath $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue\r\n"
        ),
        ReleaseAssetKind::WindowsPortable => format!(
            "$ErrorActionPreference = 'SilentlyContinue'\r\n\
             for ($i = 0; $i -lt 40; $i++) {{\r\n\
               if (-not (Get-Process -Id {pid} -ErrorAction SilentlyContinue)) {{ break }}\r\n\
               Start-Sleep -Milliseconds 250\r\n\
             }}\r\n\
             {hash_guard}\
             $stage = Join-Path '{updates_dir_str}' ('stage_' + [System.Guid]::NewGuid().ToString('N'))\r\n\
             Expand-Archive -LiteralPath '{file_str}' -DestinationPath $stage -Force\r\n\
             $srcRoot = $stage\r\n\
             $subDirs = Get-ChildItem -LiteralPath $stage -Directory\r\n\
             if ($subDirs.Count -eq 1 -and (Test-Path (Join-Path $subDirs[0].FullName 'Ambi.exe'))) {{\r\n\
               $srcRoot = $subDirs[0].FullName\r\n\
             }}\r\n\
             Get-ChildItem -LiteralPath $srcRoot -Force | ForEach-Object {{\r\n\
               if ($_.Name -eq 'data' -or $_.Name -eq 'portable.flag') {{ return }}\r\n\
               if ($_.Name -eq 'rules') {{\r\n\
                 New-Item -ItemType Directory -Path (Join-Path '{bin_root_str}' 'rules') -Force | Out-Null\r\n\
                 Get-ChildItem -LiteralPath $_.FullName -Filter '*.srs' | ForEach-Object {{\r\n\
                   Copy-Item -LiteralPath $_.FullName -Destination (Join-Path (Join-Path '{bin_root_str}' 'rules') $_.Name) -Force\r\n\
                 }}\r\n\
                 return\r\n\
               }}\r\n\
               Copy-Item -LiteralPath $_.FullName -Destination '{bin_root_str}' -Recurse -Force\r\n\
             }}\r\n\
             Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue\r\n\
             $targetExe = Join-Path '{bin_root_str}' 'Ambi.exe'\r\n\
             if (Test-Path $targetExe) {{ Start-Process -FilePath $targetExe }}\r\n\
             Remove-Item -LiteralPath $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue\r\n"
        ),
        ReleaseAssetKind::AndroidApk => {
            return Err("Android APK не устанавливается на Windows".to_string());
        }
    };

    fs::write(&script_path, script_body.as_bytes())
        .map_err(|_| "Не удалось подготовить скрипт установки обновления".to_string())?;

    let mut cmd = std::process::Command::new(crate::win_util::powershell_exe_path());
    cmd.args([
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-WindowStyle",
        "Hidden",
        "-File",
    ])
    .arg(&script_path)
    .creation_flags(0x08000000);

    cmd.spawn()
        .map_err(|_| "Не удалось запустить установщик обновления".to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_compares_semver() {
        assert_eq!(parse_semver("v1.0.3"), Some((1, 0, 3)));
        assert_eq!(parse_semver("1.2.0-beta.1"), Some((1, 2, 0)));
        assert!(is_prerelease_tag("v1.2.0-beta.1"));
        assert!(!is_prerelease_tag("v1.2.0"));
        assert_eq!(parse_semver("invalid"), None);
        assert!(is_newer_version("1.0.3", "v1.0.4"));
        assert!(is_newer_version("1.0.3", "1.1.0"));
        assert!(!is_newer_version("1.0.3", "v1.0.3"));
        assert!(!is_newer_version("1.0.4", "1.0.3"));
    }

    #[test]
    fn validates_github_download_urls_and_asset_names_strictly() {
        assert!(is_allowed_download_url(
            "https://github.com/Gomegan/Ambi-VPN-Client/releases/download/v1.0.4/Ambi-1.0.4-win64-setup.exe"
        ));
        assert!(is_allowed_download_url(
            "https://objects.githubusercontent.com/github-production-release-asset/123"
        ));
        // Arbitrary third-party repo on github.com must be rejected
        assert!(!is_allowed_download_url(
            "https://github.com/Attacker/Malware/releases/download/v1.0.4/setup.exe"
        ));
        // Userinfo and non-443 ports must be rejected
        assert!(!is_allowed_download_url(
            "https://user@github.com/Gomegan/Ambi-VPN-Client/releases/download/v1.0.4/setup.exe"
        ));
        assert!(!is_allowed_download_url(
            "https://github.com:8443/Gomegan/Ambi-VPN-Client/releases/download/v1.0.4/setup.exe"
        ));
        assert!(!is_allowed_download_url(
            "http://github.com/Gomegan/Ambi-VPN-Client/releases/download/v1.0.4/setup.exe"
        ));
        assert!(!is_allowed_download_url("https://evil.example.com/setup.exe"));

        assert!(is_safe_asset_name("Ambi-1.0.11-win64-setup.exe"));
        assert!(!is_safe_asset_name("..\\..\\evil.exe"));
        assert!(!is_safe_asset_name("sub/evil.exe"));
        assert!(!is_safe_asset_name("C:evil.exe"));
    }

    #[test]
    fn ed25519_keygen_sign_and_verify_roundtrip() {
        let (sk, pk) = generate_ed25519_keypair_hex();
        let msg = b"deadbeef  Ambi-1.0.12-win64-setup.exe\n";
        let sig = sign_ed25519_bytes(msg, &sk).expect("sign");
        assert!(verify_ed25519_signature(msg, &sig, &pk).is_ok());
        assert!(verify_ed25519_signature(b"tampered", &sig, &pk).is_err());
    }

    #[test]
    fn parses_sha256sums_and_selects_assets() {
        let sums = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  Ambi-1.0.4-win64-setup.exe\n\
                    bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *Ambi-1.0.4-android-arm64-v8a.apk\n";
        assert_eq!(
            parse_sha256sums(sums, "Ambi-1.0.4-win64-setup.exe").as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            parse_sha256sums(sums, "Ambi-1.0.4-android-arm64-v8a.apk").as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert_eq!(parse_sha256sums(sums, "missing.zip"), None);

        let assets = vec![
            GitHubAssetDto {
                name: "Ambi-1.0.4-win64-portable.zip".into(),
                browser_download_url: "https://github.com/x".into(),
                size: 10,
            },
            GitHubAssetDto {
                name: "Ambi-1.0.4-win64-setup.exe".into(),
                browser_download_url: "https://github.com/y".into(),
                size: 20,
            },
            GitHubAssetDto {
                name: "Ambi-1.0.4-android-arm64-v8a.apk".into(),
                browser_download_url: "https://github.com/z".into(),
                size: 30,
            },
        ];
        assert_eq!(
            select_release_asset(&assets, ReleaseAssetKind::WindowsSetup)
                .unwrap()
                .name,
            "Ambi-1.0.4-win64-setup.exe"
        );
        assert_eq!(
            select_release_asset(&assets, ReleaseAssetKind::WindowsPortable)
                .unwrap()
                .name,
            "Ambi-1.0.4-win64-portable.zip"
        );
        assert_eq!(
            select_release_asset(&assets, ReleaseAssetKind::AndroidApk)
                .unwrap()
                .name,
            "Ambi-1.0.4-android-arm64-v8a.apk"
        );
    }

    #[test]
    fn parses_web_release_fallback_urls_and_expanded_assets() {
        assert_eq!(
            extract_release_tag_from_web_url(
                "https://github.com/Gomegan/Ambi-VPN-Client/releases/tag/v1.0.4"
            )
            .as_deref(),
            Some("v1.0.4")
        );
        assert_eq!(
            extract_release_tag_from_web_url("https://github.com/Gomegan/Ambi-VPN-Client/releases"),
            None
        );

        let html = r#"
          <ul>
            <li><a href="/Gomegan/Ambi-VPN-Client/releases/download/v1.0.4/Ambi-1.0.4-win64-setup.exe">setup</a></li>
            <li><a href="/Gomegan/Ambi-VPN-Client/releases/download/v1.0.4/Ambi-1.0.4-win64-portable.zip">portable</a></li>
            <li><a href="/Gomegan/Ambi-VPN-Client/releases/download/v1.0.4/SHA256SUMS.txt">sums</a></li>
          </ul>
        "#;
        let parsed = parse_expanded_assets_html(html, "v1.0.4");
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            select_release_asset(&parsed, ReleaseAssetKind::WindowsPortable)
                .unwrap()
                .browser_download_url,
            "https://github.com/Gomegan/Ambi-VPN-Client/releases/download/v1.0.4/Ambi-1.0.4-win64-portable.zip"
        );
    }

    #[test]
    fn proxy_attempt_order_prefers_active_vpn_before_direct() {
        let valid = LocalProxyAuth {
            port: 17808,
            username: "u123456789".into(),
            password: "SecretPassword12".into(),
        };
        assert_eq!(proxy_attempt_order(Some(&valid)), vec![Some(&valid), None]);
        let invalid_port = LocalProxyAuth { port: 0, ..valid.clone() };
        assert_eq!(proxy_attempt_order(Some(&invalid_port)), vec![None]);
        let empty_creds = LocalProxyAuth {
            password: String::new(),
            ..valid
        };
        assert_eq!(proxy_attempt_order(Some(&empty_creds)), vec![None]);
        assert_eq!(proxy_attempt_order(None), vec![None]);
    }
}
