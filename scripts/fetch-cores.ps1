[CmdletBinding()]
param(
    [string]$SingBoxVersion = "1.12.12",
    [string]$XrayVersion = "26.10.31",
    [string]$WintunVersion = "0.14.1",
    [switch]$Force,
    [switch]$AllowUnpinned
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$BinDir = Join-Path $Root "bin"
New-Item -ItemType Directory -Path $BinDir -Force | Out-Null

# Pinned SHA-256 hashes of extracted amd64 core binaries for reproducible, tamper-evident CI builds
$PinnedHashes = @{
    "sing-box:1.12.12" = "f1e6453b62482a95c9461d2c84d8e1a95567609f739adf6a1227a9b96c578747"
    "xray:26.10.31"    = "d5b558191cccb1e92a5772b68b8cab67717b26f634b0f15153215f65ae982a7e"
    "wintun:0.14.1"    = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
}

function Assert-PinnedHash {
    param(
        [string]$Key,
        [string]$FilePath
    )
    $actual = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($PinnedHashes.ContainsKey($Key)) {
        $expected = $PinnedHashes[$Key]
        if ($actual -ne $expected) {
            Remove-Item -LiteralPath $FilePath -Force -ErrorAction SilentlyContinue
            throw "SHA-256 mismatch for $Key! Expected $expected, got $actual"
        }
        Write-Host "  [OK] SHA-256 verified ($Key): $actual" -ForegroundColor DarkGreen
    } elseif (-not $AllowUnpinned) {
        Remove-Item -LiteralPath $FilePath -Force -ErrorAction SilentlyContinue
        throw "No pinned SHA-256 for '$Key'. Update `$PinnedHashes or pass -AllowUnpinned explicitly (got $actual)."
    } else {
        Write-Host "  [WARN] Unpinned binary ($Key) SHA-256: $actual" -ForegroundColor Yellow
    }
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ambi-fetch-cores-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

function Get-GitHubReleaseAssetUrl {
    param(
        [string]$Repo,
        [string]$Tag,
        [string]$Pattern
    )
    if ([string]::IsNullOrWhiteSpace($Tag)) {
        if (-not $AllowUnpinned) {
            throw "Refusing unpinned 'releases/latest' fetch for $Repo without -AllowUnpinned"
        }
        $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
    } else {
        $normTag = if ($Tag.StartsWith("v")) { $Tag } else { "v$Tag" }
        $apiUrl = "https://api.github.com/repos/$Repo/releases/tags/$normTag"
    }
    $headers = @{ "User-Agent" = "Ambi-Build-Script" }
    if ($env:GITHUB_TOKEN) {
        $headers["Authorization"] = "Bearer $($env:GITHUB_TOKEN)"
    }
    $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers
    $asset = $release.assets | Where-Object { $_.name -like $Pattern } | Select-Object -First 1
    if (-not $asset) {
        throw "Не найден релизный архив '$Pattern' в $Repo ($apiUrl)"
    }
    return @{
        Tag = $release.tag_name
        Url = $asset.browser_download_url
        Name = $asset.name
    }
}

try {
    $singboxDst = Join-Path $BinDir "sing-box.exe"
    if ($Force -or -not (Test-Path -LiteralPath $singboxDst)) {
        $info = Get-GitHubReleaseAssetUrl -Repo "SagerNet/sing-box" -Tag $SingBoxVersion -Pattern "*windows-amd64.zip"
        Write-Host "Скачивание sing-box ($($info.Tag))..." -ForegroundColor Cyan
        $zipPath = Join-Path $TempDir $info.Name
        Invoke-WebRequest -Uri $info.Url -OutFile $zipPath -UseBasicParsing
        $extDir = Join-Path $TempDir "sing-box"
        Expand-Archive -LiteralPath $zipPath -DestinationPath $extDir -Force
        $exe = Get-ChildItem -LiteralPath $extDir -Recurse -Filter "sing-box.exe" | Select-Object -First 1
        if (-not $exe) { throw "sing-box.exe не найден в архиве $($info.Name)" }
        Copy-Item -LiteralPath $exe.FullName -Destination $singboxDst -Force
        Assert-PinnedHash -Key "sing-box:$($SingBoxVersion.TrimStart('v'))" -FilePath $singboxDst
    } else {
        Assert-PinnedHash -Key "sing-box:$($SingBoxVersion.TrimStart('v'))" -FilePath $singboxDst
    }

    $xrayDst = Join-Path $BinDir "xray.exe"
    if ($Force -or -not (Test-Path -LiteralPath $xrayDst)) {
        $info = Get-GitHubReleaseAssetUrl -Repo "XTLS/Xray-core" -Tag $XrayVersion -Pattern "Xray-windows-64.zip"
        Write-Host "Скачивание Xray-core ($($info.Tag))..." -ForegroundColor Cyan
        $zipPath = Join-Path $TempDir $info.Name
        Invoke-WebRequest -Uri $info.Url -OutFile $zipPath -UseBasicParsing
        $extDir = Join-Path $TempDir "xray"
        Expand-Archive -LiteralPath $zipPath -DestinationPath $extDir -Force
        $exe = Get-ChildItem -LiteralPath $extDir -Recurse -Filter "xray.exe" | Select-Object -First 1
        if (-not $exe) { throw "xray.exe не найден в архиве $($info.Name)" }
        Copy-Item -LiteralPath $exe.FullName -Destination $xrayDst -Force
        Assert-PinnedHash -Key "xray:$($XrayVersion.TrimStart('v'))" -FilePath $xrayDst
    } else {
        Assert-PinnedHash -Key "xray:$($XrayVersion.TrimStart('v'))" -FilePath $xrayDst
    }

    $wintunDst = Join-Path $BinDir "wintun.dll"
    if ($Force -or -not (Test-Path -LiteralPath $wintunDst)) {
        $wintunUrl = "https://www.wintun.net/builds/wintun-$WintunVersion.zip"
        Write-Host "Скачивание Wintun ($WintunVersion)..." -ForegroundColor Cyan
        $zipPath = Join-Path $TempDir "wintun.zip"
        Invoke-WebRequest -Uri $wintunUrl -OutFile $zipPath -UseBasicParsing
        $extDir = Join-Path $TempDir "wintun"
        Expand-Archive -LiteralPath $zipPath -DestinationPath $extDir -Force
        $dll = Join-Path $extDir "wintun\bin\amd64\wintun.dll"
        if (-not (Test-Path -LiteralPath $dll)) {
            $dllObj = Get-ChildItem -LiteralPath $extDir -Recurse -Filter "wintun.dll" | Where-Object { $_.FullName -match "amd64" } | Select-Object -First 1
            if (-not $dllObj) { throw "amd64 wintun.dll не найден в архиве" }
            $dll = $dllObj.FullName
        }
        Copy-Item -LiteralPath $dll -Destination $wintunDst -Force
        Assert-PinnedHash -Key "wintun:$WintunVersion" -FilePath $wintunDst
    } else {
        Assert-PinnedHash -Key "wintun:$WintunVersion" -FilePath $wintunDst
    }

    Write-Host "Ядра в bin\ готовы и проверены:" -ForegroundColor Green
    Get-ChildItem -LiteralPath $BinDir -File | Where-Object { $_.Name -ne ".gitkeep" } | Select-Object Name, Length
} finally {
    if (Test-Path -LiteralPath $TempDir) {
        Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
