#[cfg(windows)]
use crate::paths::Paths;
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

const ALLOWED_DOWNLOAD_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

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

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

pub fn is_allowed_download_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_low = host.to_ascii_lowercase();
    ALLOWED_DOWNLOAD_HOSTS
        .iter()
        .any(|allowed| host_low == *allowed)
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
    socks_port: Option<u16>,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(8))
        .user_agent(format!("Ambi/{current_version}"));
    if let Some(port) = socks_port {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))
            .map_err(|e| format!("Ошибка прокси: {e}"))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| format!("Ошибка HTTP-клиента: {e}"))
}

fn proxy_attempt_order(active_mixed_port: Option<u16>) -> Vec<Option<u16>> {
    match active_mixed_port.filter(|&port| port > 0) {
        Some(port) => vec![Some(port), None],
        None => vec![None],
    }
}

async fn get_text_with_fallback(
    url: &str,
    current_version: &str,
    active_mixed_port: Option<u16>,
    accept_header: Option<&str>,
) -> Result<String, String> {
    let mut last_err = String::new();
    for proxy_port in proxy_attempt_order(active_mixed_port) {
        let Ok(client) = build_http_client(current_version, Duration::from_secs(10), proxy_port)
        else {
            continue;
        };
        let mut req = client.get(url);
        if let Some(acc) = accept_header {
            req = req.header("Accept", acc);
        }
        match req.send().await {
            Ok(resp) => {
                if resp.status().is_success() {
                    return resp
                        .text()
                        .await
                        .map_err(|e| format!("Ошибка чтения ответа: {e}"));
                }
                last_err = format!("HTTP {}", resp.status());
            }
            Err(e) => {
                last_err = format!("ошибка сети: {e}");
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
    active_mixed_port: Option<u16>,
) -> Result<String, String> {
    let mut last_err = String::new();
    for proxy_port in proxy_attempt_order(active_mixed_port) {
        let Ok(client) = build_http_client(current_version, Duration::from_secs(10), proxy_port)
        else {
            continue;
        };
        match client.get(url).header("Accept", "text/html").send().await {
            Ok(resp) => {
                if resp.status().is_success() {
                    return Ok(resp.url().as_str().to_string());
                }
                last_err = format!("HTTP {}", resp.status());
            }
            Err(e) => {
                last_err = format!("ошибка сети: {e}");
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
    if tag.is_empty() {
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
        if !filename.is_empty() && !filename.contains('/') && seen.insert(filename.to_string()) {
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

async fn check_for_update_via_web(
    current_version: &str,
    kind: ReleaseAssetKind,
    active_mixed_port: Option<u16>,
) -> Result<Option<UpdateInfo>, String> {
    let final_url =
        resolve_final_url_with_fallback(GITHUB_LATEST_RELEASE_WEB, current_version, active_mixed_port)
            .await?;

    let Some(tag) = extract_release_tag_from_web_url(&final_url) else {
        // Redirected to `/releases` without `/tag/...` -> no published releases yet.
        return Ok(None);
    };

    let latest_clean = tag.trim().trim_start_matches(['v', 'V']).to_string();
    if !is_newer_version(current_version, &latest_clean) {
        return Ok(None);
    }

    let expanded_url =
        format!("https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases/expanded_assets/{tag}");
    let html = get_text_with_fallback(&expanded_url, current_version, active_mixed_port, Some("text/html")).await?;
    let assets = parse_expanded_assets_html(&html, &tag);
    let Some(asset) = select_release_asset(&assets, kind) else {
        return Ok(None);
    };
    if !is_allowed_download_url(&asset.browser_download_url) {
        return Err("URL файла обновления не прошёл проверку домена GitHub".to_string());
    }

    let mut expected_sha256 = None;
    if let Some(sums_asset) = assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
    {
        if is_allowed_download_url(&sums_asset.browser_download_url) {
            if let Ok(sums_txt) = get_text_with_fallback(
                &sums_asset.browser_download_url,
                current_version,
                active_mixed_port,
                None,
            )
            .await
            {
                expected_sha256 = parse_sha256sums(&sums_txt, &asset.name);
            }
        }
    }

    Ok(Some(UpdateInfo {
        current_version: current_version.trim().trim_start_matches(['v', 'V']).to_string(),
        latest_version: latest_clean,
        release_url: final_url,
        notes: String::new(),
        asset_name: asset.name.clone(),
        download_url: asset.browser_download_url.clone(),
        asset_size: asset.size,
        expected_sha256,
        kind,
    }))
}

pub async fn check_for_update(
    current_version: &str,
    kind: ReleaseAssetKind,
    active_mixed_port: Option<u16>,
) -> Result<Option<UpdateInfo>, String> {
    let body = match get_text_with_fallback(
        GITHUB_LATEST_RELEASE_API,
        current_version,
        active_mixed_port,
        Some("application/vnd.github+json"),
    )
    .await
    {
        Ok(b) => b,
        Err(api_err) => {
            // Unauthenticated api.github.com is strictly capped at 60 req/hr per IP (HTTP 403/429).
            // Fall back to standard github.com release URLs which have no API rate limit.
            return match check_for_update_via_web(current_version, kind, active_mixed_port).await {
                Ok(v) => Ok(v),
                Err(_) => {
                    if api_err.contains("403") || api_err.contains("429") {
                        Err("GitHub временно ограничил запросы. Повторите чуть позже.".to_string())
                    } else {
                        Err(api_err)
                    }
                }
            };
        }
    };

    let release: GitHubReleaseDto = serde_json::from_str(&body)
        .map_err(|e| format!("Некорректный JSON GitHub Release: {e}"))?;

    if release.draft || release.prerelease {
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

    let mut expected_sha256 = None;
    if let Some(sums_asset) = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
    {
        if is_allowed_download_url(&sums_asset.browser_download_url) {
            if let Ok(sums_txt) = get_text_with_fallback(
                &sums_asset.browser_download_url,
                current_version,
                active_mixed_port,
                None,
            )
            .await
            {
                expected_sha256 = parse_sha256sums(&sums_txt, &asset.name);
            }
        }
    }

    Ok(Some(UpdateInfo {
        current_version: current_version.trim().trim_start_matches(['v', 'V']).to_string(),
        latest_version: latest_clean,
        release_url: release.html_url,
        notes: release.body.unwrap_or_default(),
        asset_name: asset.name.clone(),
        download_url: asset.browser_download_url.clone(),
        asset_size: asset.size,
        expected_sha256,
        kind,
    }))
}

async fn download_stream_once(
    url: &str,
    current_version: &str,
    tmp_path: &Path,
    socks_port: Option<u16>,
) -> Result<String, String> {
    let client = build_http_client(current_version, Duration::from_secs(180), socks_port)?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("ошибка сети: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }

    if let Some(parent) = tmp_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Не удалось создать папку обновлений: {e}"))?;
    }
    let mut file = fs::File::create(tmp_path)
        .map_err(|e| format!("Не удалось создать временный файл обновления: {e}"))?;
    let mut hasher = Sha256::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| format!("Ошибка загрузки обновления: {e}"))?;
        hasher.update(&bytes);
        file.write_all(&bytes)
            .map_err(|e| format!("Ошибка записи обновления на диск: {e}"))?;
    }
    file.flush()
        .map_err(|e| format!("Ошибка завершения записи обновления: {e}"))?;

    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

pub async fn download_update_asset(
    info: &UpdateInfo,
    dest_path: &Path,
    active_mixed_port: Option<u16>,
) -> Result<PathBuf, String> {
    if !is_allowed_download_url(&info.download_url) {
        return Err("Недопустимый URL загрузки обновления".to_string());
    }
    let tmp_path = dest_path.with_extension("download.tmp");
    let _ = fs::remove_file(&tmp_path);

    let mut last_err = None;
    let mut actual_sha256_opt = None;
    for port in proxy_attempt_order(active_mixed_port) {
        let _ = fs::remove_file(&tmp_path);
        match download_stream_once(&info.download_url, &info.current_version, &tmp_path, port).await
        {
            Ok(h) => {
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

    if let Some(ref expected) = info.expected_sha256 {
        if !actual_sha256.eq_ignore_ascii_case(expected.trim()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Контрольная сумма SHA-256 не совпала (ожидалась {expected}, получена {actual_sha256})"
            ));
        }
    }

    let _ = fs::remove_file(dest_path);
    fs::rename(&tmp_path, dest_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Не удалось сохранить файл обновления: {e}")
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
    kind: ReleaseAssetKind,
) -> Result<(), String> {
    use std::os::windows::process::CommandExt;

    let _ = crate::runner::stop_active(paths);

    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Не удалось определить путь к Ambi.exe: {e}"))?;
    let exe_str = escape_ps_single_quoted(&exe_path.to_string_lossy());
    let file_str = escape_ps_single_quoted(&downloaded_file.to_string_lossy());
    let bin_root_str = escape_ps_single_quoted(&paths.bin_root.to_string_lossy());
    let pid = std::process::id();

    let script_path = std::env::temp_dir().join(format!("ambi-update-{pid}.ps1"));
    let script_body = match kind {
        ReleaseAssetKind::WindowsSetup => format!(
            "$ErrorActionPreference = 'SilentlyContinue'\r\n\
             for ($i = 0; $i -lt 40; $i++) {{\r\n\
               if (-not (Get-Process -Id {pid} -ErrorAction SilentlyContinue)) {{ break }}\r\n\
               Start-Sleep -Milliseconds 250\r\n\
             }}\r\n\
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
             $stage = Join-Path $env:TEMP ('ambi_stage_' + [System.Guid]::NewGuid().ToString('N'))\r\n\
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
        .map_err(|e| format!("Не удалось подготовить скрипт обновления: {e}"))?;

    let mut cmd = std::process::Command::new("powershell.exe");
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
        .map_err(|e| format!("Не удалось запустить установщик обновления: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_compares_semver() {
        assert_eq!(parse_semver("v1.0.3"), Some((1, 0, 3)));
        assert_eq!(parse_semver("1.2.0-beta.1"), Some((1, 2, 0)));
        assert_eq!(parse_semver("invalid"), None);
        assert!(is_newer_version("1.0.3", "v1.0.4"));
        assert!(is_newer_version("1.0.3", "1.1.0"));
        assert!(!is_newer_version("1.0.3", "v1.0.3"));
        assert!(!is_newer_version("1.0.4", "1.0.3"));
    }

    #[test]
    fn validates_github_download_urls_strictly() {
        assert!(is_allowed_download_url(
            "https://github.com/Gomegan/Ambi-VPN-Client/releases/download/v1.0.4/Ambi-1.0.4-win64-setup.exe"
        ));
        assert!(is_allowed_download_url(
            "https://objects.githubusercontent.com/github-production-release-asset/123"
        ));
        assert!(!is_allowed_download_url(
            "http://github.com/Gomegan/Ambi-VPN-Client/releases/download/v1.0.4/setup.exe"
        ));
        assert!(!is_allowed_download_url("https://evil.example.com/setup.exe"));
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
        assert_eq!(proxy_attempt_order(Some(17808)), vec![Some(17808), None]);
        assert_eq!(proxy_attempt_order(Some(0)), vec![None]);
        assert_eq!(proxy_attempt_order(None), vec![None]);
    }
}
