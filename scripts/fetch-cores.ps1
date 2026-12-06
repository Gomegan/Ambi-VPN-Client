[CmdletBinding()]
param(
    [string]$SingBoxVersion = "",
    [string]$XrayVersion = "",
    [string]$WintunVersion = "0.14.1",
    [switch]$Force
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$BinDir = Join-Path $Root "bin"
New-Item -ItemType Directory -Path $BinDir -Force | Out-Null

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ambi-fetch-cores-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

function Get-GitHubReleaseAssetUrl {
    param(
        [string]$Repo,
        [string]$Tag,
        [string]$Pattern
    )
    $apiUrl = if ([string]::IsNullOrWhiteSpace($Tag)) {
        "https://api.github.com/repos/$Repo/releases/latest"
    } else {
        $normTag = if ($Tag.StartsWith("v")) { $Tag } else { "v$Tag" }
        "https://api.github.com/repos/$Repo/releases/tags/$normTag"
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
    } else {
        Write-Host "sing-box.exe уже есть в bin\ (пропуск)" -ForegroundColor DarkGray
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
    } else {
        Write-Host "xray.exe уже есть в bin\ (пропуск)" -ForegroundColor DarkGray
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
    } else {
        Write-Host "wintun.dll уже есть в bin\ (пропуск)" -ForegroundColor DarkGray
    }

    Write-Host "Ядра в bin\ готовы:" -ForegroundColor Green
    Get-ChildItem -LiteralPath $BinDir -File | Where-Object { $_.Name -ne ".gitkeep" } | Select-Object Name, Length
} finally {
    if (Test-Path -LiteralPath $TempDir) {
        Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
