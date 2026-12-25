[CmdletBinding()]
param(
    [string]$Version = "",
    [switch]$SkipCargoBuild,
    [string]$NsisPath = "",
    [string]$SigningKeyPath = ""
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$CargoTomlPath = Join-Path $Root "Cargo.toml"
$CargoText = Get-Content -LiteralPath $CargoTomlPath -Raw
$CargoVerMatch = [regex]::Match($CargoText, '(?ms)\[workspace\.package\].*?^version\s*=\s*"([^"]+)"')
if (-not $CargoVerMatch.Success) {
    throw "Не удалось определить версию из Cargo.toml"
}
$CargoVersion = $CargoVerMatch.Groups[1].Value.Trim()
if ([string]::IsNullOrWhiteSpace($Version)) {
    $Version = $CargoVersion
} elseif ($Version.Trim().TrimStart('v') -ne $CargoVersion) {
    throw "Версия -Version ($Version) не совпадает с Cargo.toml ($CargoVersion)"
} else {
    $Version = $Version.Trim().TrimStart('v')
}
$DistDir = Join-Path $Root "dist-release"
$StagingCommon = Join-Path $DistDir "staging-common"
$StagingPortable = Join-Path $DistDir "staging-portable"
$ControlJson = Join-Path $Root "runtime\control.json"

function Resolve-MakeNsis {
    param([string]$OverridePath)
    $candidates = @()
    if ($OverridePath) {
        $candidates += $OverridePath
    }
    $cmd = Get-Command "makensis.exe" -ErrorAction SilentlyContinue
    if ($cmd) {
        $candidates += $cmd.Source
    }
    $candidates += @(
        "C:\Program Files (x86)\NSIS\makensis.exe",
        "C:\Program Files\NSIS\makensis.exe",
        (Join-Path (Split-Path -Parent $Root) "tools\nsis\makensis.exe")
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $c).Path
        }
    }
    throw "makensis.exe (NSIS) не найден. Установите NSIS или передайте -NsisPath."
}

function Assert-NoActiveAmbiControl {
    param([string]$Stage)
    $candidates = New-Object System.Collections.Generic.List[string]
    $candidates.Add((Join-Path $Root "runtime\control.json"))
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $candidates.Add((Join-Path $env:LOCALAPPDATA "Ambi\runtime\control.json"))
    }
    if (-not [string]::IsNullOrWhiteSpace($env:ProgramData)) {
        $svcStateDir = Join-Path $env:ProgramData "Ambi\service-runtime\state"
        if (Test-Path -LiteralPath $svcStateDir) {
            Get-ChildItem -LiteralPath $svcStateDir -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $candidates.Add((Join-Path $_.FullName "control.json"))
            }
        }
    }
    foreach ($ctrlPath in $candidates) {
        if (Test-Path -LiteralPath $ctrlPath) {
            throw "Обнаружен активный $ctrlPath ($Stage)! Остановите Ambi / AmbiService перед сборкой и заменой бинарников."
        }
    }
}

Assert-NoActiveAmbiControl -Stage "старт сборки"

if (-not $SkipCargoBuild) {
    Write-Host "[1/5] Сборка release-бинарников (ambi-ui, rf-vpn-runner)..." -ForegroundColor Cyan
    Push-Location $Root
    try {
        & cargo build --release -p ambi-ui -p rf-vpn-runner
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release завершился с кодом $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

$TargetAmbi = Join-Path $Root "target\release\Ambi.exe"
$TargetRunner = Join-Path $Root "target\release\rf-vpn-runner.exe"
if (-not (Test-Path -LiteralPath $TargetAmbi) -or -not (Test-Path -LiteralPath $TargetRunner)) {
    throw "Не найдены собранные release-бинарники в target\release\."
}

Assert-NoActiveAmbiControl -Stage "перед копированием бинарников в корень проекта"

$RootAmbi = Join-Path $Root "Ambi.exe"
if (-not (Test-Path -LiteralPath $RootAmbi) -or ((Get-FileHash -LiteralPath $TargetAmbi).Hash -ne (Get-FileHash -LiteralPath $RootAmbi).Hash)) {
    Copy-Item -LiteralPath $TargetAmbi -Destination $RootAmbi -Force
}
$RootRunner = Join-Path $Root "rf-vpn-runner.exe"
if (-not (Test-Path -LiteralPath $RootRunner) -or ((Get-FileHash -LiteralPath $TargetRunner).Hash -ne (Get-FileHash -LiteralPath $RootRunner).Hash)) {
    Copy-Item -LiteralPath $TargetRunner -Destination $RootRunner -Force
}

$MakeNsis = Resolve-MakeNsis -OverridePath $NsisPath
Write-Host "NSIS найден: $MakeNsis" -ForegroundColor DarkGray

Write-Host "[2/5] Подготовка чистого staging-каталога..." -ForegroundColor Cyan
if (Test-Path -LiteralPath $DistDir) {
    Remove-Item -LiteralPath $DistDir -Recurse -Force
}
New-Item -ItemType Directory -Path $StagingCommon -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $StagingCommon "bin") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $StagingCommon "rules") -Force | Out-Null

Copy-Item -LiteralPath $TargetAmbi -Destination (Join-Path $StagingCommon "Ambi.exe") -Force
Copy-Item -LiteralPath $TargetRunner -Destination (Join-Path $StagingCommon "rf-vpn-runner.exe") -Force

# Top-level release files (strictly include GPL-3.0 LICENSE + THIRD_PARTY_NOTICES.txt; zero dev artifacts)
foreach ($f in @("LICENSE", "THIRD_PARTY_NOTICES.txt", "reset-network.ps1", "Reset-Network.cmd")) {
    $src = Join-Path $Root $f
    if (-not (Test-Path -LiteralPath $src)) {
        throw "Отсутствует обязательный файл релиза: $src"
    }
    Copy-Item -LiteralPath $src -Destination (Join-Path $StagingCommon $f) -Force
}

# Cores
foreach ($b in @("sing-box.exe", "xray.exe", "wintun.dll")) {
    $src = Join-Path $Root "bin\$b"
    if (-not (Test-Path -LiteralPath $src)) {
        throw "Отсутствует обязательный бинарник ядра: $src"
    }
    Copy-Item -LiteralPath $src -Destination (Join-Path $StagingCommon "bin\$b") -Force
}

# Initial rule-sets and user rule templates
foreach ($r in @(
    "geoip-ru.srs",
    "geosite-category-ru.srs",
    "geosite-category-gov-ru.srs",
    "geosite-category-bank-ru.srs",
    "geosite-category-ecommerce-ru.srs",
    "geosite-category-education-ru.srs",
    "geosite-category-media-ru.srs",
    "user-direct.json",
    "user-eu.json",
    "user-us.json",
    "user-block.json"
)) {
    $src = Join-Path $Root "rules\$r"
    if (-not (Test-Path -LiteralPath $src)) {
        throw "Отсутствует файл правил: $src"
    }
    Copy-Item -LiteralPath $src -Destination (Join-Path $StagingCommon "rules\$r") -Force
}

# Zashboard UI (proprietary Apple/Xiaomi fonts already removed from repo; only drop optional Earth textures if present)
$UiSrc = Join-Path $Root "ui"
if (Test-Path -LiteralPath $UiSrc) {
    $UiDst = Join-Path $StagingCommon "ui"
    Copy-Item -LiteralPath $UiSrc -Destination $UiDst -Recurse -Force
    Get-ChildItem -LiteralPath $UiDst -Recurse -File | Where-Object {
        $_.Name -like "PingFangSC-*" -or $_.Name -like "MiSans-VF*"
    } | Remove-Item -Force
}

# Verify zero dev garbage in staging
foreach ($forbidden in @("src-tauri", "frontend", "data", "runtime", "templates", "Start-Tray.cmd", "Start-TUN.cmd", "Start-Proxy.cmd", "Stop-VPN.cmd")) {
    if (Test-Path -LiteralPath (Join-Path $StagingCommon $forbidden)) {
        throw "В staging обнаружен лишний dev-артефакт: $forbidden"
    }
}

Write-Host "[3/5] Сборка Portable ZIP..." -ForegroundColor Cyan
Copy-Item -LiteralPath $StagingCommon -Destination $StagingPortable -Recurse -Force
Set-Content -LiteralPath (Join-Path $StagingPortable "portable.flag") -Value "portable" -NoNewline -Encoding ASCII

$PortableZipName = "Ambi-$Version-win64-portable.zip"
$PortableZipPath = Join-Path $DistDir $PortableZipName
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $StagingPortable,
    $PortableZipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false
)

Write-Host "[4/5] Сборка NSIS-установщика..." -ForegroundColor Cyan
$SetupExeName = "Ambi-$Version-win64-setup.exe"
$SetupExePath = Join-Path $DistDir $SetupExeName
$NsiScript = Join-Path $Root "installer\ambi.nsi"
$IconFile = Join-Path $Root "assets\icon.ico"

& $MakeNsis `
    "/INPUTCHARSET" "UTF8" `
    "/DVERSION=$Version" `
    "/DSTAGING_DIR=$StagingCommon" `
    "/DOUT_FILE=$SetupExePath" `
    "/DICON_FILE=$IconFile" `
    "$NsiScript"
if ($LASTEXITCODE -ne 0) {
    throw "makensis завершился с кодом $LASTEXITCODE"
}

Write-Host "[5/5] Генерация SHA256SUMS.txt и очистка staging..." -ForegroundColor Cyan
Remove-Item -LiteralPath $StagingCommon -Recurse -Force
Remove-Item -LiteralPath $StagingPortable -Recurse -Force

$hashLines = @()
foreach ($artifactName in @($PortableZipName, $SetupExeName)) {
    $artifactPath = Join-Path $DistDir $artifactName
    if (-not (Test-Path -LiteralPath $artifactPath)) {
        throw "Не найден релизный артефакт: $artifactPath"
    }
    $hash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $hashLines += "$hash  $artifactName"
}
$SumsPath = Join-Path $DistDir "SHA256SUMS.txt"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($SumsPath, ($hashLines -join "`n") + "`n", $utf8NoBom)

# Ed25519 signature over SHA256SUMS.txt (via -SigningKeyPath or $env:AMBI_UPDATE_SIGNING_KEY)
$SigPath = Join-Path $DistDir "SHA256SUMS.txt.sig"
if (-not [string]::IsNullOrWhiteSpace($SigningKeyPath)) {
    if (-not (Test-Path -LiteralPath $SigningKeyPath -PathType Leaf)) {
        throw "Указанный файл ключа подписи не найден: $SigningKeyPath"
    }
    & $TargetRunner update-sign --key-file $SigningKeyPath --input $SumsPath --output $SigPath
    if ($LASTEXITCODE -ne 0) { throw "Не удалось подписать SHA256SUMS.txt" }
} elseif (-not [string]::IsNullOrWhiteSpace($env:AMBI_UPDATE_SIGNING_KEY)) {
    & $TargetRunner update-sign --input $SumsPath --output $SigPath
    if ($LASTEXITCODE -ne 0) { throw "Не удалось подписать SHA256SUMS.txt через AMBI_UPDATE_SIGNING_KEY" }
} elseif (-not [string]::IsNullOrWhiteSpace($env:AMBI_UPDATE_PUBKEY_HEX)) {
    throw "Задана переменная AMBI_UPDATE_PUBKEY_HEX, но отсутствует приватный ключ подписи (-SigningKeyPath или AMBI_UPDATE_SIGNING_KEY)"
}

if ((Test-Path -LiteralPath $SigPath) -and (-not [string]::IsNullOrWhiteSpace($env:AMBI_UPDATE_PUBKEY_HEX))) {
    & $TargetRunner update-verify --input $SumsPath --sig $SigPath
    if ($LASTEXITCODE -ne 0) { throw "Проверка созданной подписи SHA256SUMS.txt.sig не прошла" }
}

Write-Host "Готово! Артефакты в $DistDir :" -ForegroundColor Green
Get-ChildItem -LiteralPath $DistDir | Select-Object Name, Length
Get-Content -LiteralPath $SumsPath
